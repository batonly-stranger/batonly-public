//! The Hermes gateway supervisor and peer provisioning, against a stub
//! `hermes` executable (a shell script): it writes a `gateway.pid` record
//! into its `HERMES_HOME` like Hermes does, rewrites it with a new start time
//! on `SIGUSR1` (a restart in place), and removes it on `SIGTERM`.
//! No real Hermes, no model, no `~/.hermes`.
//!
//! No stub outlives its test (#258): each test holds a [`StubGuard`] that
//! kills whatever still runs its stub when the test ends, passed or
//! panicked, and the stub exits by itself once the process that started it
//! is gone (a test binary killed outright runs no `Drop`).
#![cfg(unix)]
#![allow(clippy::missing_panics_doc)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use batonly_connector::clock::SystemClock;
use batonly_connector::daemon::config::{HermesModel, HermesSetup, SupervisorTimings};
use batonly_connector::runtime::RuntimeAdapter;
use batonly_connector::runtime::hermes::profile::{
    CONNECTOR_PEER_NAME, GatewayEnv, HermesHome, ModelEndpoint, PeerToken, SharedProfile,
};
use batonly_connector::runtime::hermes::supervisor::{
    GatewaySupervisor, SPAWN_RECORD, SupervisorConfig,
};
use batonly_core::types::DeviceId;
use ed25519_dalek::SigningKey;

const STUB: &str = r#"#!/bin/sh
# A stand-in for `hermes gateway run` (and `hermes --version`: its install
# is the git checkout `src` next to it).
if [ "$1" = --version ]; then
  echo 'Hermes Agent vgit.b5f15a6 (2026.9.24) · stable · local b5f15a6d3188'
  echo "Install directory: $(cd "$(dirname "$0")" && pwd -P)/src"
  exit 0
fi
record() {
  printf '{"pid": %s, "kind": "hermes-gateway", "start_time": %s.%s}\n' "$$" "$(date +%s)" "$1" > "$HERMES_HOME/gateway.pid.tmp"
  mv "$HERMES_HOME/gateway.pid.tmp" "$HERMES_HOME/gateway.pid"
}
n=0
# The handlers first: a test signals the pid in the record as soon as it
# sees it, and a signal before its trap would kill the stub outright (#168).
trap 'n=$((n+1)); record $n' USR1
trap 'rm -f "$HERMES_HOME/gateway.pid"; exit 0' TERM
record $n
echo "start $$ $*" >> "$HERMES_HOME/stub.log"
# Exit once the process that started it is gone (#258): macOS has no
# parent-death signal, and a test binary killed outright runs no Drop.
while kill -0 "$PPID" 2>/dev/null; do sleep 0.05; done
"#;

/// The stub, written to a temporary name, synced and closed, then renamed
/// into place, so no descriptor open for writing is left to this process.
/// A thread of another test forking meanwhile can still hold one for a
/// moment (Linux then refuses the exec with ETXTBSY), so exec retries.
fn stub(dir: &Path) -> PathBuf {
    stub_with(dir, STUB)
}

fn stub_with(dir: &Path, script: &str) -> PathBuf {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let p = dir.join("hermes-stub");
    let tmp = dir.join(".hermes-stub.tmp");
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .open(&tmp)
            .unwrap();
        f.write_all(script.as_bytes()).unwrap();
        f.sync_all().unwrap();
    }
    std::fs::rename(&tmp, &p).unwrap();
    p
}

/// The running processes (not zombies) of this user whose command line
/// names `bin`, with their process groups.
fn running(bin: &Path) -> Vec<(u32, u32)> {
    let me = std::process::id().to_string();
    let uid = String::from_utf8(
        std::process::Command::new("/usr/bin/id")
            .arg("-u")
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    let out = std::process::Command::new("/bin/ps")
        .args(["-axww", "-o", "pid=,pgid=,uid=,stat=,args="])
        .env("LC_ALL", "C")
        .output()
        .unwrap();
    let bin = bin.to_string_lossy();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let id = f.next()?;
            let group = f.next()?.parse().ok()?;
            let owner = f.next()?;
            let zombie = f.next()?.starts_with('Z');
            let args: Vec<&str> = f.collect();
            (id != me && !zombie && owner == uid.trim() && args.contains(&bin.as_ref()))
                .then(|| Some((id.parse().ok()?, group)))
                .flatten()
        })
        .collect()
}

/// Kills every process still running the stub `bin` when dropped:
/// `SIGTERM` to its group (when it leads one), then `SIGKILL` after a grace.
/// `bin` sits in the test's own temporary directory, so nothing else
/// matches.
struct StubGuard(PathBuf);

impl Drop for StubGuard {
    fn drop(&mut self) {
        let target = |(pid, pgid): (u32, u32)| {
            if pid == pgid {
                format!("-{pgid}")
            } else {
                pid.to_string()
            }
        };
        let left = running(&self.0);
        for p in &left {
            let _ = signal_target("-TERM", &target(*p));
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while !running(&self.0).is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        for p in running(&self.0) {
            let _ = signal_target("-KILL", &target(p));
        }
    }
}

fn signal_target(sig: &str, target: &str) -> bool {
    let own_group = u32::try_from(rustix::process::getpgrp().as_raw_nonzero().get()).ok();
    let Some(args) = signal_args(sig, target, own_group, std::process::id()) else {
        return false;
    };
    std::process::Command::new("/bin/kill")
        .args(args)
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// The `/bin/kill` arguments for `sig` to `target` (a pid, or `-<pgid>`
/// for a group), or `None`: the shared guard ([`batonly_connector::runtime::hermes::supervisor::kill_target_for`])
/// refuses 0, 1, numbers `kill` reads as negative, this test's own pid and
/// its own group (as a group or its leader's pid).
fn signal_args(
    sig: &str,
    target: &str,
    own_group: Option<u32>,
    own_pid: u32,
) -> Option<[String; 3]> {
    let (group, digits) = match target.strip_prefix('-') {
        Some(d) => (true, d),
        None => (false, target),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let id: u32 = digits.parse().ok()?;
    let target = batonly_connector::runtime::hermes::supervisor::kill_target_for(
        id, group, own_group, own_pid,
    )?;
    Some([sig.to_owned(), "--".to_owned(), target])
}

/// The guard on this file's signals, with made-up numbers: nothing is sent.
#[test]
fn signal_args_refuse_what_is_not_a_stub() {
    let (g, me) = (Some(4000), 4001);
    for t in [
        "0",
        "-0",
        "1",
        "-1",
        "4000",
        "-4000",
        "4001",
        "-4001",
        "4294967295",
        "-4294967295",
        "2147483648",
        "",
        "-",
        "x",
        "--5",
        "+5",
        " 5",
    ] {
        assert_eq!(signal_args("-KILL", t, g, me), None, "{t:?}");
    }
    assert_eq!(signal_args("-TERM", "5000", None, me), None);
    assert_eq!(
        signal_args("-TERM", "-5000", g, me),
        Some(["-TERM".to_owned(), "--".to_owned(), "-5000".to_owned()])
    );
    assert_eq!(
        signal_args("-0", "5000", g, me),
        Some(["-0".to_owned(), "--".to_owned(), "5000".to_owned()])
    );
}

/// The stub in `dir`, and the guard that stops what still runs it.
fn guarded_stub(dir: &Path) -> (PathBuf, StubGuard) {
    let bin = stub(dir);
    (bin.clone(), StubGuard(bin))
}

fn spawn_retrying(cmd: &mut std::process::Command) -> std::process::Child {
    for _ in 0..40 {
        match cmd.spawn() {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(Duration::from_millis(25));
            }
            r => return r.unwrap(),
        }
    }
    panic!("the stub stayed busy");
}

fn env(peers: Vec<PeerToken>) -> GatewayEnv {
    GatewayEnv {
        port: 19_987,
        connector: PeerToken::mint(CONNECTOR_PEER_NAME),
        peers,
        max_turns: 20,
        reply_timeout_s: 600,
        drain_timeout_s: 1,
    }
}

fn home(data: &Path) -> HermesHome {
    let profile = SharedProfile {
        name: "research".into(),
        model: ModelEndpoint {
            provider: "custom".into(),
            model: "stub-model".into(),
            base_url: Some("http://127.0.0.1:9/v1".into()),
            api_key: None,
        },
        extra_toolsets: Vec::new(),
        lookup: None,
    };
    HermesHome::write(data, &profile, &env(Vec::new())).unwrap()
}

fn fast() -> SupervisorConfig {
    SupervisorConfig {
        initial_backoff: Duration::from_millis(300),
        max_backoff: Duration::from_millis(1200),
        stable_after: Duration::from_secs(60),
        poll: Duration::from_millis(50),
        stop_grace: Duration::from_secs(5),
    }
}

fn pid_of(home: &HermesHome) -> Option<u32> {
    let text = std::fs::read_to_string(home.root().join("gateway.pid")).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    u32::try_from(v["pid"].as_u64()?).ok()
}

fn signal(sig: &str, pid: u32) -> bool {
    signal_target(sig, &pid.to_string())
}

fn alive(pid: u32) -> bool {
    // A pid the guard refuses is a test bug, never "gone".
    let own = u32::try_from(rustix::process::getpgrp().as_raw_nonzero().get()).ok();
    assert!(
        signal_args("-0", &pid.to_string(), own, std::process::id()).is_some(),
        "pid {pid} is not one this test may probe"
    );
    signal("-0", pid)
}

const T: Duration = Duration::from_secs(20);

#[tokio::test]
async fn a_crashed_gateway_is_started_again_with_doubling_backoff() {
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::canonicalize(dir.path()).unwrap();
    let h = home(&data);
    let (bin, _guard) = guarded_stub(&data);
    let s = GatewaySupervisor::start(h.clone(), bin, fast());
    let (st, ok) = s
        .wait_for(T, |s| s.spawns == 1 && s.identity.is_some())
        .await;
    assert!(ok, "first start: {st:?}");
    let mut last_pid = pid_of(&h).unwrap();
    // Each crash waits longer: 300 ms, 600 ms, then the 1200 ms cap twice.
    for (n, want_ms) in [(2_u64, 300_u64), (3, 600), (4, 1200), (5, 1200)] {
        assert!(signal("-KILL", last_pid));
        let killed = Instant::now();
        let (st, ok) = s
            .wait_for(T, |s| s.spawns == n && s.running && s.identity.is_some())
            .await;
        assert!(ok, "restart {n}: {st:?}");
        let waited = killed.elapsed();
        assert!(
            waited >= Duration::from_millis(want_ms),
            "restart {n} came after {waited:?}, before its {want_ms} ms backoff"
        );
        // The lower bound proves the backoff; this one only catches a
        // runaway delay, with room for a loaded machine's spawn time.
        assert!(
            waited < Duration::from_millis(want_ms + 15_000),
            "restart {n} took {waited:?}"
        );
        // Wait for the new process's own record.
        let deadline = Instant::now() + T;
        loop {
            if let Some(p) = pid_of(&h)
                && p != last_pid
            {
                last_pid = p;
                break;
            }
            assert!(Instant::now() < deadline, "no new gateway.pid");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    assert_eq!(
        s.status().restarts_seen,
        0,
        "crashes are not restarts in place"
    );
    s.stop().await;
    assert!(!alive(last_pid), "stopped");
}

/// #170: every gateway the supervisor spawns, a crash restart included,
/// starts on a home without Hermes's key copies.
#[tokio::test]
async fn key_copies_are_removed_before_every_spawn() {
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::canonicalize(dir.path()).unwrap();
    let h = home(&data);
    let (bin, _guard) = guarded_stub(&data);
    let s = GatewaySupervisor::start(h.clone(), bin, fast());
    let (st, ok) = s
        .wait_for(T, |s| s.spawns == 1 && s.identity.is_some())
        .await;
    assert!(ok, "first start: {st:?}");
    // What Hermes writes while it runs.
    let copy = h
        .root()
        .join("backups/config/config.yaml.good.20261115-000000");
    std::fs::create_dir_all(copy.parent().unwrap()).unwrap();
    std::fs::write(&copy, "model:\n  api_key: sk-old\n").unwrap();
    std::fs::write(h.root().join("auth.json"), "{}").unwrap();
    std::fs::write(h.root().join(".env.bak-1"), "OPENROUTER_API_KEY=sk-old\n").unwrap();
    // HM-07: and what Hermes would load at its next start, beside a record
    // of its turns that a restart keeps.
    let hook = h.root().join("hooks/mine/handler.py");
    std::fs::create_dir_all(hook.parent().unwrap()).unwrap();
    std::fs::write(&hook, "print()\n").unwrap();
    std::fs::create_dir_all(h.root().join("logs")).unwrap();
    std::fs::write(h.root().join("logs/agent.log"), "turn\n").unwrap();
    // HM-07 review: Hermes's restart-safety state stays (`gateway/` pruned
    // to the loop breaker's file); `memories/` is emptied.
    std::fs::create_dir_all(h.root().join("gateway")).unwrap();
    for f in [
        "gateway/restart_loop.json",
        "gateway/other.json",
        ".restart_failure_counts",
        ".clean_shutdown",
        "memories/MEMORY.md",
    ] {
        std::fs::write(h.root().join(f), "{}").unwrap();
    }
    assert!(signal("-KILL", pid_of(&h).unwrap()));
    let (st, ok) = s.wait_for(T, |s| s.spawns == 2 && s.running).await;
    assert!(ok, "restart: {st:?}");
    assert!(
        !h.root().join("hooks").exists(),
        "hooks/ survived the restart"
    );
    assert!(h.root().join("logs/agent.log").exists());
    for f in [
        "gateway/restart_loop.json",
        ".restart_failure_counts",
        ".clean_shutdown",
    ] {
        assert!(h.root().join(f).is_file(), "{f} was removed at the restart");
    }
    assert!(!h.root().join("gateway/other.json").exists());
    assert_eq!(
        std::fs::read_dir(h.root().join("memories"))
            .unwrap()
            .count(),
        0
    );
    assert!(
        !h.root().join("backups").exists(),
        "backups/ survived the restart"
    );
    assert!(!h.root().join("auth.json").exists());
    assert!(!h.root().join(".env.bak-1").exists());
    assert!(h.dotenv_path().exists() && h.config_path().exists());
    s.stop().await;
}

#[tokio::test]
async fn a_restart_in_place_is_seen_through_gateway_pid() {
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::canonicalize(dir.path()).unwrap();
    let h = home(&data);
    let (bin, _guard) = guarded_stub(&data);
    let s = GatewaySupervisor::start(h.clone(), bin, fast());
    let (st, ok) = s.wait_for(T, |s| s.identity.is_some()).await;
    assert!(ok, "{st:?}");
    let first = st.identity.clone();
    let pid = pid_of(&h).unwrap();
    assert!(signal("-USR1", pid));
    let (st, ok) = s.wait_for(T, |s| s.restarts_seen == 1).await;
    assert!(ok, "{st:?}");
    assert_eq!(st.spawns, 1, "the supervisor started nothing new");
    assert_ne!(st.identity, first);
    // A requested restart stops it and starts it again at once.
    s.restart();
    let started = Instant::now();
    let (st, ok) = s.wait_for(T, |s| s.spawns == 2 && s.running).await;
    assert!(ok, "{st:?}");
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(!alive(pid), "the old process was stopped");
    let pid = {
        let deadline = Instant::now() + T;
        loop {
            if let Some(p) = pid_of(&h).filter(|p| alive(*p)) {
                break p;
            }
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    // Stop: SIGTERM to the group; the stub removes its record.
    s.stop().await;
    assert!(!alive(pid));
    assert!(!h.root().join("gateway.pid").exists());
    assert!(!s.status().running);
}

#[tokio::test]
async fn a_gateway_left_by_an_earlier_connector_is_stopped_first() {
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::canonicalize(dir.path()).unwrap();
    let h = home(&data);
    let (bin, _guard) = guarded_stub(&data);
    // An earlier connector started it, then died without stopping it.
    let first = GatewaySupervisor::start(h.clone(), bin.clone(), fast());
    let (st, ok) = first
        .wait_for(T, |s| s.spawns == 1 && s.identity.is_some())
        .await;
    assert!(ok, "{st:?}");
    let left = pid_of(&h).unwrap();
    first.abandon();
    assert!(h.root().join(SPAWN_RECORD).exists());
    assert!(alive(left));
    let s = GatewaySupervisor::start(h.clone(), bin, fast());
    let (st, ok) = s.wait_for(T, |s| s.spawns == 1).await;
    assert!(ok, "{st:?}");
    let deadline = Instant::now() + T;
    while alive(left) {
        assert!(Instant::now() < deadline, "the leftover was not stopped");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    s.stop().await;
    assert!(
        !h.root().join(SPAWN_RECORD).exists(),
        "cleared on a clean stop"
    );
}

/// A process that only looks like a Hermes gateway (B's own `hermes gateway
/// run`, or a pid reused after a reboot) is never signalled: with no spawn
/// record of this connector, or with one whose start time does not match.
#[tokio::test]
async fn a_process_the_connector_did_not_start_is_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::canonicalize(dir.path()).unwrap();
    let h = home(&data);
    let (bin, _guard) = guarded_stub(&data);
    // Started by someone else: its command line says `hermes … gateway run`
    // and it writes `gateway.pid` into the home, but no spawn record.
    let mut other = spawn_retrying(&mut h.gateway_command(&bin));
    let deadline = Instant::now() + T;
    while pid_of(&h) != Some(other.id()) {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }
    let s = GatewaySupervisor::start(h.clone(), bin.clone(), fast());
    let (st, ok) = s.wait_for(T, |s| s.spawns == 1).await;
    assert!(ok, "{st:?}");
    s.stop().await;
    assert!(other.try_wait().unwrap().is_none(), "no record: left alone");

    // A record naming that pid but another start time (a reused pid).
    std::fs::write(
        h.root().join(SPAWN_RECORD),
        format!(
            r#"{{"pid": {0}, "pgid": {0}, "start": "Thu Jan  1 00:00:00 1970"}}"#,
            other.id()
        ),
    )
    .unwrap();
    // `gateway.pid` names a process outside the recorded group too.
    let s = GatewaySupervisor::start(h.clone(), bin, fast());
    let (st, ok) = s.wait_for(T, |s| s.spawns == 1).await;
    assert!(ok, "{st:?}");
    s.stop().await;
    assert!(
        other.try_wait().unwrap().is_none(),
        "start time differs: left alone"
    );
    let _ = other.kill();
    let _ = other.wait();
}

/// The #115 re-review repro: a process that reused the recorded pid and
/// leads its own process group (B's own gateway, a launchd or shell job),
/// named by both `gateway.pid` and the spawn record but with another start
/// time, is not signalled.
#[tokio::test]
async fn a_group_leader_that_reused_the_recorded_pid_survives() {
    use std::os::unix::process::CommandExt as _;
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::canonicalize(dir.path()).unwrap();
    let h = home(&data);
    let mut victim = std::process::Command::new("/bin/sleep")
        .arg("60")
        .process_group(0)
        .spawn()
        .unwrap();
    let pid = victim.id();
    std::fs::write(
        h.root().join("gateway.pid"),
        format!(r#"{{"pid": {pid}, "kind": "hermes-gateway", "start_time": 1.0}}"#),
    )
    .unwrap();
    std::fs::write(
        h.root().join(SPAWN_RECORD),
        format!(r#"{{"pid": {pid}, "pgid": {pid}, "start": "not its start time"}}"#),
    )
    .unwrap();
    let (bin, _guard) = guarded_stub(&data);
    let s = GatewaySupervisor::start(h.clone(), bin, fast());
    let (st, ok) = s.wait_for(T, |s| s.spawns == 1).await;
    assert!(ok, "{st:?}");
    s.stop().await;
    assert!(
        victim.try_wait().unwrap().is_none(),
        "the group leader that reused the pid was signalled"
    );
    let _ = victim.kill();
    let _ = victim.wait();
}

/// Whether a process of group `pgid` still runs (a zombie, exited but not
/// yet reaped by this test process, does not count).
fn group_alive(pgid: u32) -> bool {
    let out = std::process::Command::new("/bin/ps")
        .args(["-axo", "pgid=,stat="])
        .env("LC_ALL", "C")
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).lines().any(|l| {
        let mut f = l.split_whitespace();
        f.next().and_then(|g| g.parse::<u32>().ok()) == Some(pgid)
            && !f.next().unwrap_or("Z").starts_with('Z')
    })
}

/// Waits up to `T` for `f`.
fn eventually(mut f: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + T;
    while Instant::now() < deadline {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    f()
}

/// #258: a test that panics before `stop` leaves no gateway behind. The
/// runtime shutting down drops the supervising task, and its gateway's
/// group gets `SIGTERM`; no guard of the test's own is involved here.
#[test]
fn a_supervisor_dropped_in_a_panic_stops_its_gateway() {
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::canonicalize(dir.path()).unwrap();
    let h = home(&data);
    let (bin, _guard) = guarded_stub(&data);
    let (tx, rx) = std::sync::mpsc::channel();
    let panicked = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let s = GatewaySupervisor::start(h.clone(), bin, fast());
                let (st, ok) = s.wait_for(T, |s| s.identity.is_some()).await;
                assert!(ok, "{st:?}");
                tx.send(pid_of(&h).unwrap()).unwrap();
                panic!("a test failing mid-way");
            });
    })
    .join();
    assert!(panicked.is_err());
    let pid = rx.recv().unwrap();
    // The stub leads its own group (the supervisor's design).
    assert!(
        eventually(|| !group_alive(pid)),
        "the gateway outlived the panicked test"
    );
}

/// #258: a gateway whose supervisor was abandoned (the connector died) is
/// still left running, for the next start to stop.
#[tokio::test]
async fn an_abandoned_gateway_is_left_running() {
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::canonicalize(dir.path()).unwrap();
    let h = home(&data);
    let (bin, guard) = guarded_stub(&data);
    let s = GatewaySupervisor::start(h.clone(), bin.clone(), fast());
    let (st, ok) = s.wait_for(T, |s| s.identity.is_some()).await;
    assert!(ok, "{st:?}");
    let pid = pid_of(&h).unwrap();
    s.abandon();
    drop(s);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(group_alive(pid), "abandon stopped the gateway");
    // The test's guard stops it.
    drop(guard);
    assert!(!group_alive(pid), "the guard left the stub running");
}

/// #258: with its parent gone without a word (a test binary killed with
/// `SIGKILL` runs no `Drop`), the stub exits by itself.
#[test]
fn the_stub_exits_when_its_parent_dies() {
    use std::io::BufRead as _;
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::canonicalize(dir.path()).unwrap();
    let h = home(&data);
    let (bin, _guard) = guarded_stub(&data);
    // A parent of its own between the test and the stub, to kill outright.
    // The stub runs through `/bin/sh` rather than being exec'd itself: on
    // Linux, exec'ing the freshly written stub fails with ETXTBSY while
    // another test's forked child still holds it open for writing (see
    // `stub`), and `spawn_retrying` covers that only for this shell. Reading
    // a script as shell input is not affected. The argv is the same as the
    // shebang's (`/bin/sh <stub> gateway run`), so the guard still finds it.
    let mut parent = spawn_retrying(
        std::process::Command::new("/bin/sh")
            .args(["-c", r#"/bin/sh "$0" gateway run & echo $!; wait"#])
            .arg(&bin)
            .env("HERMES_HOME", h.root())
            .stdout(std::process::Stdio::piped()),
    );
    let mut line = String::new();
    std::io::BufReader::new(parent.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let pid: u32 = line.trim().parse().unwrap();
    assert!(
        eventually(|| pid_of(&h) == Some(pid)),
        "the stub did not start"
    );
    assert!(signal("-KILL", parent.id()));
    let _ = parent.wait();
    assert!(eventually(|| !alive(pid)), "the orphaned stub kept running");
}

/// A git checkout with one commit at `dir` (the stand-in's install).
fn git_checkout(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    for args in [
        &["init", "-q"][..],
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.invalid",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "one",
        ][..],
    ] {
        let ok = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .status()
            .unwrap()
            .success();
        assert!(ok, "git {args:?}");
    }
}

fn device(n: u8) -> DeviceId {
    DeviceId::from_verifying_key(&SigningKey::from_bytes(&[n; 32]).verifying_key())
}

#[tokio::test]
async fn a_grant_provisions_a_peer_token_and_restarts_the_gateway() {
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::canonicalize(dir.path()).unwrap();
    let (bin, _guard) = guarded_stub(&data);
    git_checkout(&data.join("src"));
    let model = HermesModel {
        provider: "custom".into(),
        model: "stub-model".into(),
        base_url: Some("http://127.0.0.1:9/v1".into()),
        api_key_env: None,
        api_key_file: None,
        friends: false,
    };
    // Mode 1's pass-through proxy (not bound here: the stub makes no model
    // call; the home only names it).
    let proxy = batonly_connector::mode2::ProxyEndpoint {
        port: 9,
        profile_token: batonly_proxy::Secret::new("btyp_test-profile-token"),
        model: model.model.clone(),
        probe_secret: batonly_proxy::Secret::generate_probe(),
    };
    let setup = HermesSetup {
        mode1_file_turns: false,
        agent: "research",
        connector_dir: &data,
        hermes_bin: Some(&bin),
        port: 19_986,
        manage_gateway: true,
        model: Some(&model),
        mode1: Some(&proxy),
        mode2: None,
        supervisor: SupervisorTimings {
            config: Some(fast()),
        },
        // The stand-in's checkout is not the reviewed Hermes commit.
        allow_unreviewed_version: true,
        allow_install_env: false,
        neutral_path: batonly_connector::neutral_path::NeutralSetting::Off,
        shared_skills: &[],
        lookup: None,
    };
    let a = device(1);
    let m = setup
        .build(std::slice::from_ref(&a), Arc::new(SystemClock))
        .unwrap();
    // The daemon's adapter says what the bare one says: a lost turn
    // blocks its context (#39 S7).
    assert!(m.lost_turn_blocks_context());
    let home = HermesHome::open(&data, "research").unwrap();
    // The home is the connector's: lockdown template, tool search off.
    let config = std::fs::read_to_string(home.config_path()).unwrap();
    assert!(config.contains("tool_search:\n    enabled: \"off\""));
    assert!(
        config.contains("\"web\"") && config.contains("\"vision\""),
        "web and vision disabled"
    );
    let sup = m.supervisor().unwrap().clone();
    let (st, ok) = sup.wait_for(T, |s| s.spawns == 1).await;
    assert!(ok, "{st:?}");
    let names = |h: &HermesHome| {
        h.peer_tokens()
            .into_iter()
            .map(|t| t.name)
            .collect::<Vec<_>>()
    };
    assert!(names(&home).contains(&PeerToken::name_for(&a)));

    // A new grant: a token in .env and a gateway restart, no connector restart.
    let b = device(2);
    m.provision_peer(&b).await.unwrap();
    assert!(names(&home).contains(&PeerToken::name_for(&b)));
    let (st, ok) = sup.wait_for(T, |s| s.spawns == 2).await;
    assert!(ok, "restarted for the new token: {st:?}");
    // Again: nothing changes.
    m.provision_peer(&b).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(sup.status().spawns, 2);

    // Revoked: the token is gone from .env and the gateway restarted.
    m.drop_peer(&a).await.unwrap();
    assert!(!names(&home).contains(&PeerToken::name_for(&a)));
    let (st, ok) = sup.wait_for(T, |s| s.spawns == 3).await;
    assert!(ok, "{st:?}");

    // Peer tokens survive a connector restart; the connector's own token
    // is replaced at every gateway start (#438).
    m.stop().await;
    let peers_only = |h: &HermesHome| {
        h.peer_tokens()
            .into_iter()
            .filter(|t| t.name != CONNECTOR_PEER_NAME)
            .collect::<Vec<_>>()
    };
    let before = peers_only(&home);
    let own = |h: &HermesHome| {
        h.peer_tokens()
            .into_iter()
            .find(|t| t.name == CONNECTOR_PEER_NAME)
            .map(|t| t.token)
    };
    let own_before = own(&home);
    let m2 = setup
        .build(std::slice::from_ref(&b), Arc::new(SystemClock))
        .unwrap();
    let sup2 = m2.supervisor().unwrap().clone();
    let (st, ok) = sup2.wait_for(T, |s| s.spawns == 1).await;
    assert!(ok, "{st:?}");
    assert_eq!(peers_only(&home), before);
    assert_ne!(
        own(&home),
        own_before,
        "the connector token was not rotated"
    );
    m2.stop().await;
}

/// HM-03: the shared agent's gateway does not start while the Hermes
/// install has a `.env` of its own, at the connector's start and at every
/// later gateway start, unless B opted in.
#[tokio::test]
async fn an_install_env_file_stops_the_gateway_start() {
    use batonly_connector::runtime::hermes::supervisor::INSTALL_ENV_OPT_IN;
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::canonicalize(dir.path()).unwrap();
    let (bin, _guard) = guarded_stub(&data);
    git_checkout(&data.join("src"));
    // The install's source, as `install_dotenv` finds it.
    std::fs::create_dir_all(data.join("src/gateway")).unwrap();
    std::fs::write(data.join("src/gateway/run.py"), "").unwrap();
    let model = HermesModel {
        provider: "custom".into(),
        model: "stub-model".into(),
        base_url: Some("http://127.0.0.1:9/v1".into()),
        api_key_env: None,
        api_key_file: None,
        friends: false,
    };
    let proxy = batonly_connector::mode2::ProxyEndpoint {
        port: 9,
        profile_token: batonly_proxy::Secret::new("btyp_test-profile-token"),
        model: model.model.clone(),
        probe_secret: batonly_proxy::Secret::generate_probe(),
    };
    let setup = HermesSetup {
        mode1_file_turns: false,
        agent: "research",
        connector_dir: &data,
        hermes_bin: Some(&bin),
        port: 19_983,
        manage_gateway: true,
        model: Some(&model),
        mode1: Some(&proxy),
        mode2: None,
        supervisor: SupervisorTimings {
            config: Some(fast()),
        },
        allow_unreviewed_version: true,
        allow_install_env: false,
        neutral_path: batonly_connector::neutral_path::NeutralSetting::Off,
        shared_skills: &[],
        lookup: None,
    };
    // No such file: the gateway starts.
    let m = setup.build(&[device(1)], Arc::new(SystemClock)).unwrap();
    let sup = m.supervisor().unwrap().clone();
    let (st, ok) = sup.wait_for(T, |s| s.spawns == 1).await;
    assert!(ok, "{st:?}");
    // The file appears while it runs: Hermes would load it at its next
    // turn, so the gateway is stopped by itself, nothing is sent to it,
    // and it is not started again while the file is there.
    let file = data.join("src/.env");
    std::fs::write(&file, "CUSTOM_BASE_URL=http://127.0.0.1:9/v1\n").unwrap();
    let (st, ok) = sup.wait_for(T, |s| !s.running).await;
    assert!(ok, "{st:?}");
    assert_ne!(
        st.gate,
        batonly_connector::runtime::hermes::identity::GateState::Verified
    );
    let (st, ok) = sup.wait_for(T, |s| s.backoff.is_some()).await;
    assert!(ok, "the next start was not refused: {st:?}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(sup.status().spawns, 1, "started with the install's .env");
    m.stop().await;
    // At the connector's start: refused, naming the file and the opt-in.
    let Err(e) = setup.build(&[device(1)], Arc::new(SystemClock)) else {
        panic!("started with the install's .env");
    };
    assert!(e.0.contains(&file.display().to_string()), "{}", e.0);
    assert!(e.0.contains(INSTALL_ENV_OPT_IN), "{}", e.0);
    // B opted in: it starts, with a warning.
    let m = HermesSetup {
        allow_install_env: true,
        ..setup.clone()
    }
    .build(&[device(1)], Arc::new(SystemClock))
    .unwrap();
    let sup = m.supervisor().unwrap().clone();
    let (st, ok) = sup.wait_for(T, |s| s.spawns == 1).await;
    assert!(ok, "{st:?}");
    m.stop().await;
}

/// Hermes's gateway loads `<its source>/.env` too, outside the home: the
/// connector finds it (a checkout beside its venv, or site-packages) and
/// refuses to start the gateway while it exists, unless B opted in.
#[test]
fn the_install_dotenv_is_found() {
    use batonly_connector::runtime::hermes::supervisor::check_install_dotenv;
    use batonly_connector::runtime::hermes::supervisor::install_dotenv;
    let dir = tempfile::tempdir().unwrap();
    let p = std::fs::canonicalize(dir.path()).unwrap();
    // The contract install: PREFIX/src (checkout), PREFIX/venv/bin/hermes.
    std::fs::create_dir_all(p.join("src/gateway")).unwrap();
    std::fs::write(p.join("src/gateway/run.py"), "").unwrap();
    std::fs::create_dir_all(p.join("venv/bin")).unwrap();
    std::fs::write(p.join("venv/bin/hermes"), "").unwrap();
    std::os::unix::fs::symlink(p.join("venv/bin/hermes"), p.join("hermes-link")).unwrap();
    assert_eq!(install_dotenv(&p.join("hermes-link")), None);
    assert_eq!(
        check_install_dotenv(&p.join("hermes-link"), None, false),
        Ok(())
    );
    std::fs::write(p.join("src/.env"), "X=1\n").unwrap();
    assert_eq!(
        install_dotenv(&p.join("hermes-link")),
        Some(p.join("src/.env"))
    );
    let e = check_install_dotenv(&p.join("hermes-link"), None, false).unwrap_err();
    assert!(e.contains(".env exists"), "{e}");
    assert_eq!(
        check_install_dotenv(&p.join("hermes-link"), None, true),
        Ok(())
    );
    // A wheel install: the source is the venv's site-packages.
    let dir = tempfile::tempdir().unwrap();
    let p = std::fs::canonicalize(dir.path()).unwrap();
    let sp = p.join("w/lib/python3.14/site-packages");
    std::fs::create_dir_all(sp.join("gateway")).unwrap();
    std::fs::write(sp.join("gateway/run.py"), "").unwrap();
    std::fs::create_dir_all(p.join("w/bin")).unwrap();
    std::fs::write(p.join("w/bin/hermes"), "").unwrap();
    assert_eq!(install_dotenv(&p.join("w/bin/hermes")), None);
    std::fs::write(sp.join(".env"), "X=1\n").unwrap();
    assert_eq!(
        install_dotenv(&p.join("w/bin/hermes")),
        Some(sp.join(".env"))
    );
}

/// HM-03: the install `.env` is found from the install directory Hermes
/// names, wherever the executable is: an editable install whose venv is
/// elsewhere, and a `gateway` directory that is a link (Hermes loads the
/// `.env` beside where the link points). Without any way to tell where
/// the install is, the check fails closed unless B opted in.
#[test]
fn the_install_env_is_found_from_the_install_directory() {
    use batonly_connector::runtime::hermes::supervisor::{
        INSTALL_ENV_OPT_IN, check_install_dotenv, install_dotenv_paths,
    };
    let dir = tempfile::tempdir().unwrap();
    let p = std::fs::canonicalize(dir.path()).unwrap();
    // `pip install -e`: the venv in one place, the checkout in another.
    std::fs::create_dir_all(p.join("venvs/hermes/bin")).unwrap();
    std::fs::create_dir_all(p.join("venvs/hermes/lib/python3.12/site-packages")).unwrap();
    std::fs::write(p.join("venvs/hermes/bin/hermes"), "").unwrap();
    let checkout = p.join("code/hermes-agent");
    std::fs::create_dir_all(checkout.join("gateway")).unwrap();
    std::fs::write(checkout.join("gateway/run.py"), "").unwrap();
    let bin = p.join("venvs/hermes/bin/hermes");
    // Nothing names the install: refused, unless B opted in.
    let e = check_install_dotenv(&bin, None, false).unwrap_err();
    assert!(
        e.contains("cannot tell where") && e.contains(INSTALL_ENV_OPT_IN),
        "{e}"
    );
    assert_eq!(check_install_dotenv(&bin, None, true), Ok(()));
    // The install directory Hermes names: no `.env` yet, then one.
    assert_eq!(check_install_dotenv(&bin, Some(&checkout), false), Ok(()));
    std::fs::write(checkout.join(".env"), "X=1\n").unwrap();
    let e = check_install_dotenv(&bin, Some(&checkout), false).unwrap_err();
    assert!(
        e.contains(&checkout.join(".env").display().to_string()),
        "{e}"
    );
    // An install directory whose `gateway` is a link to the checkout's:
    // Hermes loads the checkout's `.env`.
    let linked = p.join("w");
    std::fs::create_dir_all(&linked).unwrap();
    std::os::unix::fs::symlink(checkout.join("gateway"), linked.join("gateway")).unwrap();
    let paths = install_dotenv_paths(&bin, Some(&linked)).unwrap();
    assert_eq!(paths, vec![linked.join(".env"), checkout.join(".env")]);
    assert!(check_install_dotenv(&bin, Some(&linked), false).is_err());
    std::fs::remove_file(checkout.join(".env")).unwrap();
    assert_eq!(check_install_dotenv(&bin, Some(&linked), false), Ok(()));
}

/// What the fake gateway (#438) reads before every answer, from
/// `<home>/fake-gateway.json`: silent (no answer), another pid or start
/// time or home to report.
#[derive(Default, serde::Serialize, serde::Deserialize)]
#[allow(clippy::struct_excessive_bools)] // independent switches of a test fake
struct FakeConfig {
    #[serde(default)]
    silent: bool,
    #[serde(default)]
    pid: Option<u32>,
    #[serde(default)]
    start: Option<u64>,
    #[serde(default)]
    home: Option<String>,
    #[serde(default)]
    listener_down: bool,
    /// The start time the status entry names (another process's).
    #[serde(default)]
    writer_start: Option<u64>,
    /// How many `status` answers come without any `platforms` (Hermes
    /// could not read its status file), counted in [`FAKE_BLANKS`].
    #[serde(default)]
    blank_statuses: usize,
    /// How many `identify` requests get no usable answer, counted in
    /// [`FAKE_EVENTS`] (`identify-silent`).
    #[serde(default)]
    silent_identifies: usize,
    /// How many `identify` answers after those name another start time
    /// ([`REPLACED_START`]: the gateway replaced behind the supervisor),
    /// counted in [`FAKE_EVENTS`] (`identify-replaced`).
    #[serde(default)]
    replaced_identifies: usize,
    /// Answer `pause-for-update` as a newer Hermes does: without `force`
    /// it waits for idle (here: forever) and says so (`"force": false`,
    /// a 0.5 s drain timeout); with `force` it stops at once.
    #[serde(default)]
    when_idle: bool,
    /// With [`Self::when_idle`]: the drain timeout a plain pause reports
    /// (0.5 s when unset).
    #[serde(default)]
    idle_drain: Option<f64>,
    /// With [`Self::when_idle`]: a `pause-for-update` with `force` is
    /// refused (an error answer), and the fake keeps running.
    #[serde(default)]
    refuse_force: bool,
}

/// Where the fake's file `name` lives: beside the home, not in it (the
/// supervisor clears the home to the connector's list before every start,
/// HM-07).
fn fake_file(root: &Path, name: &str) -> PathBuf {
    let home = root.file_name().unwrap().to_string_lossy();
    root.with_file_name(format!("{home}.{name}"))
}

const FAKE_CONFIG: &str = "fake-gateway.json";
const FAKE_PAUSES: &str = "fake-pauses";
const FAKE_BLANKS: &str = "fake-blank-statuses";
/// What the fake answered, one line each: the kind (`identify`,
/// `identify-silent`, `identify-replaced`, `status`, `status-blank`) and
/// the time in milliseconds since the epoch, by the fake's own clock.
const FAKE_EVENTS: &str = "fake-events";
/// The start time a replaced gateway's `identify` names.
const REPLACED_START: u64 = 7;

/// Append `kind` and the time to [`FAKE_EVENTS`].
fn note_event(root: &Path, kind: &str) {
    use std::io::Write as _;
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis();
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(fake_file(root, FAKE_EVENTS))
        .unwrap();
    writeln!(f, "{kind} {ms}").unwrap();
}

/// [`FAKE_EVENTS`], in order.
fn events(root: &Path) -> Vec<(String, u128)> {
    std::fs::read_to_string(fake_file(root, FAKE_EVENTS))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let (k, t) = l.split_once(' ')?;
            Some((k.to_owned(), t.parse().ok()?))
        })
        .collect()
}

/// How many [`FAKE_EVENTS`] are of `kind`.
fn count_events(root: &Path, kind: &str) -> usize {
    events(root).iter().filter(|(k, _)| k == kind).count()
}

/// Wait until [`FAKE_EVENTS`] holds an event of `first` and, after it, one
/// of any kind in `then`; returns the time between them (the fake's own
/// clock, so a stalled test runner does not stretch it).
async fn gap_after(root: &Path, first: &str, then: &[&str]) -> Duration {
    let deadline = Instant::now() + T;
    loop {
        let ev = events(root);
        if let Some(i) = ev.iter().position(|(k, _)| k == first)
            && let Some((_, t)) = ev[i + 1..].iter().find(|(k, _)| then.contains(&k.as_str()))
        {
            return Duration::from_millis(u64::try_from(t - ev[i].1).unwrap());
        }
        assert!(
            Instant::now() < deadline,
            "no {then:?} after {first}: {ev:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Under this, an answer after an unusable one came from the check asking
/// again (100 ms later), not from the next check (a whole check interval,
/// one second, later).
const RETRIED_WITHIN: Duration = Duration::from_millis(900);

fn configure_fake(h: &HermesHome, c: &FakeConfig) {
    let p = fake_file(h.root(), FAKE_CONFIG);
    let tmp = fake_file(h.root(), "fake-gateway.json.tmp");
    std::fs::write(&tmp, serde_json::to_vec(c).unwrap()).unwrap();
    std::fs::rename(tmp, p).unwrap();
}

fn pauses(h: &HermesHome) -> usize {
    std::fs::read_to_string(fake_file(h.root(), FAKE_PAUSES)).map_or(0, |t| t.lines().count())
}

/// `status` answers the fake gave without any `platforms`.
fn blanks(root: &Path) -> usize {
    std::fs::read_to_string(fake_file(root, FAKE_BLANKS)).map_or(0, |t| t.lines().count())
}

/// A `hermes` that runs this test binary's `fake_gateway_main` as the
/// gateway: a process of its own that answers on the home's control socket
/// itself (so the socket's peer is the pid it reports), like Hermes. The
/// stub's path is an argument, so the guard finds it.
fn fake_stub(dir: &Path) -> (PathBuf, StubGuard) {
    let exe = std::env::current_exe().unwrap();
    let script = format!(
        "#!/bin/sh\nexec '{}' fake_gateway_main \"$0\" --exact --test-threads=1\n",
        exe.display()
    );
    let bin = stub_with(dir, &script);
    (bin.clone(), StubGuard(bin))
}

/// The fake gateway (#438), run by [`fake_stub`] in a process of its own
/// with the gateway's environment; a no-op in a normal test run (no
/// `HERMES_HOME`, or no fake config in it). It writes `gateway.pid`, serves
/// `identify` and `pause-for-update` on the home's control socket (through
/// the `gateway.sock.path` pointer, as Hermes does when the home's own path
/// is too long for a socket), exits after a `pause-for-update` as a drained
/// gateway does, and exits when its parent is gone.
#[test]
fn fake_gateway_main() {
    let Some(home) = std::env::var_os("HERMES_HOME").map(PathBuf::from) else {
        return;
    };
    if !fake_file(&home, FAKE_CONFIG).is_file() {
        return;
    }
    let parent = std::os::unix::process::parent_id();
    std::thread::spawn(move || {
        loop {
            if std::os::unix::process::parent_id() != parent {
                std::process::exit(0);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    });
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(serve_fake(home));
}

#[allow(clippy::too_many_lines)] // one fake, every verb
async fn serve_fake(home: PathBuf) {
    use std::os::unix::fs::PermissionsExt as _;
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};
    let root = std::fs::canonicalize(&home).unwrap();
    let pid = std::process::id();
    let start = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
            / 10,
    )
    .unwrap();
    let hash = batonly_connector::runtime::hermes::control::home_hash(&root.to_string_lossy());
    let dir = PathBuf::from(format!("/tmp/hermes-gw-{hash}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let sock = dir.join("control.sock");
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).unwrap();
    let pointer = root.join("gateway.sock.path");
    std::fs::write(&pointer, sock.to_string_lossy().as_bytes()).unwrap();
    std::fs::set_permissions(&pointer, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(
        root.join("gateway.pid"),
        serde_json::json!({"pid": pid, "kind": "hermes-gateway", "start_time": start}).to_string(),
    )
    .unwrap();
    loop {
        let Ok((s, _)) = listener.accept().await else {
            return;
        };
        let mut s = tokio::io::BufReader::new(s);
        let mut line = String::new();
        if s.read_line(&mut line).await.is_err() {
            continue;
        }
        let req: serde_json::Value = serde_json::from_str(&line).unwrap_or_default();
        let cfg: FakeConfig = std::fs::read(fake_file(&root, FAKE_CONFIG))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let named = cfg.pid.unwrap_or(pid);
        let mut exit = false;
        let answer = match req["verb"].as_str() {
            _ if cfg.silent => serde_json::json!({"ok": false, "protocol": 1, "error": "starting"}),
            Some("identify") if count_events(&root, "identify-silent") < cfg.silent_identifies => {
                note_event(&root, "identify-silent");
                serde_json::json!({"ok": false, "protocol": 1, "error": "starting"})
            }
            Some("identify") => {
                let replaced = count_events(&root, "identify-replaced") < cfg.replaced_identifies;
                note_event(
                    &root,
                    if replaced {
                        "identify-replaced"
                    } else {
                        "identify"
                    },
                );
                let started = if replaced {
                    REPLACED_START
                } else {
                    cfg.start.unwrap_or(start)
                };
                serde_json::json!({"ok": true, "protocol": 1, "id": 1,
                "result": {"kind": "hermes-gateway", "pid": named,
                    "start_time": started,
                    "hermes_home": cfg.home.clone().unwrap_or_else(|| root.to_string_lossy().into_owned()),
                    "state": "ready"}})
            }
            // A status Hermes built without its status file: no
            // `platforms`, only what it adds itself.
            Some("status") if blanks(&root) < cfg.blank_statuses => {
                use std::io::Write as _;
                let mut f = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(fake_file(&root, FAKE_BLANKS))
                    .unwrap();
                writeln!(f, "blank").unwrap();
                note_event(&root, "status-blank");
                serde_json::json!({"ok": true, "protocol": 1, "id": 1,
                    "result": {"protocol": 1, "answering_pid": named}})
            }
            // The runtime status: the A2A listener connected, written by
            // this process (or a failed bind when the config says so).
            Some("status") => {
                note_event(&root, "status");
                serde_json::json!({"ok": true, "protocol": 1, "id": 1,
                "result": {"platforms": {"a2a": if cfg.listener_down {
                    serde_json::json!({"state": "retrying", "error_code": "bind_failed",
                        "writer_pid": named, "writer_start_time": cfg.writer_start.or(cfg.start).unwrap_or(start)})
                } else {
                    serde_json::json!({"state": "connected", "writer_pid": named,
                        "writer_start_time": cfg.writer_start.or(cfg.start).unwrap_or(start)})
                }}}})
            }
            Some("pause-for-update") => {
                use std::io::Write as _;
                let force = req["params"]["force"].as_bool() == Some(true);
                let mut f = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(fake_file(&root, FAKE_PAUSES))
                    .unwrap();
                writeln!(f, "{}", if force { "pause-force" } else { "pause" }).unwrap();
                if cfg.when_idle && force && cfg.refuse_force {
                    serde_json::json!({"ok": false, "protocol": 1, "error": "refused"})
                } else if cfg.when_idle {
                    exit = force;
                    serde_json::json!({"ok": true, "protocol": 1, "id": 1,
                        "result": {"pausing": true, "already_stopping": false, "pid": named,
                            "drain_timeout": if force { 0.0 } else { cfg.idle_drain.unwrap_or(0.5) },
                            "force": force, "waiting_on": []}})
                } else {
                    exit = true;
                    serde_json::json!({"ok": true, "protocol": 1, "id": 1,
                        "result": {"pausing": true, "already_stopping": false, "pid": named,
                            "drain_timeout": 1.0}})
                }
            }
            _ => serde_json::json!({"ok": false, "protocol": 1, "error": "unknown verb"}),
        };
        let mut out = answer.to_string();
        out.push('\n');
        let _ = s.get_mut().write_all(out.as_bytes()).await;
        let _ = s.get_mut().shutdown().await;
        if exit {
            let _ = std::fs::remove_file(root.join("gateway.pid"));
            let _ = std::fs::remove_dir_all(&dir);
            std::process::exit(75);
        }
    }
}

/// Removes the fake's socket directory when the test ends.
struct FakeDir(PathBuf);

impl Drop for FakeDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fake_dir(h: &HermesHome) -> FakeDir {
    let root = std::fs::canonicalize(h.root()).unwrap();
    let hash = batonly_connector::runtime::hermes::control::home_hash(&root.to_string_lossy());
    FakeDir(PathBuf::from(format!("/tmp/hermes-gw-{hash}")))
}

/// A home with the fake gateway as its `hermes`.
fn fake_home(data: &Path, cfg: &FakeConfig) -> (HermesHome, PathBuf, StubGuard, FakeDir) {
    let h = home(data);
    configure_fake(&h, cfg);
    let (bin, guard) = fake_stub(data);
    let d = fake_dir(&h);
    (h, bin, guard, d)
}

fn verified(s: &batonly_connector::runtime::hermes::supervisor::SupervisorStatus) -> bool {
    s.gate == batonly_connector::runtime::hermes::identity::GateState::Verified
        && s.verified.is_some()
}

fn refused(s: &batonly_connector::runtime::hermes::supervisor::SupervisorStatus) -> Option<String> {
    s.gate.refusal().map(|c| c.code)
}

/// #438: the gateway is bound once it identifies itself as the process the
/// supervisor started, and a restart and a stop go through its control
/// channel (`pause-for-update`), not a signal.
#[tokio::test]
async fn the_gateway_is_verified_and_drained_through_its_control_channel() {
    use batonly_connector::runtime::hermes::identity::GateState;
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::canonicalize(dir.path()).unwrap();
    let (h, bin, _guard, _d) = fake_home(&data, &FakeConfig::default());
    let s = GatewaySupervisor::start(h.clone(), bin, fast());
    let (st, ok) = s.wait_for(T, verified).await;
    assert!(ok, "verified: {st:?}");
    let first = pid_of(&h).unwrap();
    assert_eq!(st.verified.as_ref().unwrap().pid, first);
    assert!(matches!((s.gate())().state, GateState::Verified));
    assert_eq!(
        (s.gate())().identity,
        st.verified.clone(),
        "keyed on the bound gateway"
    );
    // The spawn record names the bound gateway.
    let rec = std::fs::read_to_string(h.root().join(SPAWN_RECORD)).unwrap();
    assert!(rec.contains("\"gateway\""), "{rec}");
    // A restart asks it to drain and exit, then starts and binds a new one.
    s.restart();
    let (st, ok) = s.wait_for(T, |s| s.spawns == 2 && verified(s)).await;
    assert!(ok, "restarted: {st:?}");
    assert_eq!(pauses(&h), 1);
    assert!(!alive(first));
    let second = st.verified.unwrap().pid;
    assert_ne!(second, first);
    s.stop().await;
    assert_eq!(pauses(&h), 2);
    assert!(!alive(second));
    assert_eq!(s.status().gate, GateState::Down);
}

/// #438 (G4): a gateway the connector did not start that serves the home
/// (B's own, here a second fake started by hand) is refused, with a code
/// and params for the app, and no second one is started beside it; once it
/// is gone the supervisor starts its own.
#[tokio::test]
async fn a_gateway_the_connector_did_not_start_is_refused() {
    use batonly_connector::runtime::hermes::identity::GatewayRefusal;
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::canonicalize(dir.path()).unwrap();
    let (h, bin, _guard, _d) = fake_home(&data, &FakeConfig::default());
    let mut other = spawn_retrying(&mut h.gateway_command(&bin));
    let deadline = Instant::now() + T;
    while pid_of(&h) != Some(other.id()) {
        assert!(Instant::now() < deadline, "the other gateway did not start");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let s = GatewaySupervisor::start(h.clone(), bin, fast());
    let (st, ok) = s.wait_for(T, |s| refused(s).is_some()).await;
    assert!(ok, "{st:?}");
    let batonly_connector::runtime::hermes::identity::GateState::Refused(r) = &st.gate else {
        unreachable!()
    };
    assert!(matches!(r, GatewayRefusal::NotOurs { pid, .. } if *pid == other.id()));
    let c = st.gate.refusal().unwrap();
    assert_eq!(c.code, "hermes_gateway_not_ours");
    assert_eq!(c.params["pid"], serde_json::json!(other.id()));
    assert!(r.to_string().contains("did not start it"), "{r}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(s.status().spawns, 0, "a second gateway was started");
    assert!(
        other.try_wait().unwrap().is_none(),
        "the other gateway was touched"
    );
    assert_eq!(pauses(&h), 0, "the other gateway was asked to stop");
    // It stops: the supervisor starts its own and binds it.
    let _ = other.kill();
    let _ = other.wait();
    let (st, ok) = s.wait_for(T, |s| s.spawns == 1 && verified(s)).await;
    assert!(ok, "{st:?}");
    s.stop().await;
}

/// #438: an answer on the home's channel after the spawn that names a
/// process outside the supervisor's group (or is given by another process)
/// is refused, never bound.
#[tokio::test]
async fn a_foreign_answer_after_the_spawn_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::canonicalize(dir.path()).unwrap();
    let (h, bin, _guard, _d) = fake_home(
        &data,
        &FakeConfig {
            silent: true,
            ..FakeConfig::default()
        },
    );
    let mut other = std::process::Command::new("/bin/sleep")
        .arg("60")
        .spawn()
        .unwrap();
    let s = GatewaySupervisor::start(h.clone(), bin, fast());
    let (st, ok) = s.wait_for(T, |s| s.spawns == 1 && s.running).await;
    assert!(ok, "{st:?}");
    configure_fake(
        &h,
        &FakeConfig {
            pid: Some(other.id()),
            ..FakeConfig::default()
        },
    );
    let (st, ok) = s.wait_for(T, |s| refused(s).is_some()).await;
    assert!(ok, "{st:?}");
    assert_eq!(refused(&st).as_deref(), Some("hermes_gateway_not_ours"));
    assert!(st.verified.is_none(), "bound: {st:?}");
    s.stop().await;
    assert_eq!(pauses(&h), 0, "a refused gateway was asked to drain");
    let _ = other.kill();
    let _ = other.wait();
}

/// #438: a bound gateway replaced behind the supervisor (another pid, or
/// the same pid with another start time) is refused, and nothing is sent
/// to it.
#[tokio::test]
async fn a_replaced_gateway_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::canonicalize(dir.path()).unwrap();
    let (h, bin, _guard, _d) = fake_home(&data, &FakeConfig::default());
    let s = GatewaySupervisor::start(h.clone(), bin, fast());
    let (st, ok) = s.wait_for(T, verified).await;
    assert!(ok, "{st:?}");
    let bound = st.verified.unwrap();
    // The same pid, another start time.
    configure_fake(
        &h,
        &FakeConfig {
            start: Some(7),
            ..FakeConfig::default()
        },
    );
    let (st, ok) = s.wait_for(T, |s| refused(s).is_some()).await;
    assert!(ok, "{st:?}");
    assert_eq!(st.verified.as_ref(), Some(&bound), "the binding moved");
    // Another pid.
    configure_fake(
        &h,
        &FakeConfig {
            pid: Some(1),
            ..FakeConfig::default()
        },
    );
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        refused(&s.status()).as_deref(),
        Some("hermes_gateway_not_ours")
    );
    // The stop asks nothing of it: `SIGTERM` to the group instead.
    s.stop().await;
    assert_eq!(pauses(&h), 0);
    assert!(!alive(bound.pid));
}

/// #438: a gateway naming another home on this home's channel is refused
/// (`hermes_gateway_other_home`).
#[tokio::test]
async fn a_gateway_serving_another_home_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::canonicalize(dir.path()).unwrap();
    let (h, bin, _guard, _d) = fake_home(
        &data,
        &FakeConfig {
            home: Some("/somewhere/else".into()),
            ..FakeConfig::default()
        },
    );
    let s = GatewaySupervisor::start(h.clone(), bin, fast());
    let (st, ok) = s.wait_for(T, |s| refused(s).is_some()).await;
    assert!(ok, "{st:?}");
    let c = st.gate.refusal().unwrap();
    assert_eq!(c.code, "hermes_gateway_other_home");
    assert_eq!(c.params["served"], serde_json::json!("/somewhere/else"));
    s.stop().await;
}

/// #438: `pause_gateway` sends nothing to a gateway that is not the one
/// expected.
#[tokio::test]
async fn pause_sends_nothing_on_a_mismatch() {
    use batonly_connector::runtime::hermes::control::pause_gateway;
    use batonly_connector::runtime::hermes::identity::GatewayIdentity;
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::canonicalize(dir.path()).unwrap();
    let (h, bin, _guard, _d) = fake_home(&data, &FakeConfig::default());
    let s = GatewaySupervisor::start(h.clone(), bin, fast());
    let (st, ok) = s.wait_for(T, verified).await;
    assert!(ok, "{st:?}");
    let bound = st.verified.unwrap();
    for wrong in [
        GatewayIdentity {
            pid: bound.pid,
            start_time: "1".into(),
        },
        GatewayIdentity {
            pid: bound.pid + 1,
            start_time: bound.start_time.clone(),
        },
    ] {
        let e = pause_gateway(h.root(), &wrong, Duration::from_secs(2), false).await;
        assert!(e.is_err(), "{e:?}");
    }
    assert_eq!(pauses(&h), 0);
    assert!(alive(bound.pid));
    s.stop().await;
    assert_eq!(pauses(&h), 1);
}

/// #438: a gateway that does not answer on its control channel is stopped
/// with `SIGTERM` to its group, not the control verb.
#[tokio::test]
async fn a_silent_gateway_gets_sigterm() {
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::canonicalize(dir.path()).unwrap();
    let (h, bin, _guard, _d) = fake_home(
        &data,
        &FakeConfig {
            silent: true,
            ..FakeConfig::default()
        },
    );
    let s = GatewaySupervisor::start(h.clone(), bin, fast());
    let (st, ok) = s.wait_for(T, |s| s.spawns == 1 && s.running).await;
    assert!(ok, "{st:?}");
    let deadline = Instant::now() + T;
    let first = loop {
        if let Some(p) = pid_of(&h) {
            break p;
        }
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    s.restart();
    let started = Instant::now();
    let (st, ok) = s.wait_for(T, |s| s.spawns == 2 && s.running).await;
    assert!(ok, "{st:?}");
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "waited for the grace"
    );
    assert!(!alive(first));
    assert_eq!(pauses(&h), 0);
    s.stop().await;
}

/// #438: the adapter sends nothing to a gateway the supervisor has not
/// verified: readiness answers from the gate alone.
#[tokio::test]
async fn nothing_reaches_an_unverified_gateway() {
    use batonly_connector::runtime::Readiness;
    use batonly_connector::runtime::hermes::identity::{GateState, GatewayRefusal};
    use batonly_connector::runtime::hermes::{HermesAdapter, HermesConfig};
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::canonicalize(dir.path()).unwrap();
    // A listener on the home's port that counts connections.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let profile = SharedProfile {
        name: "research".into(),
        model: ModelEndpoint {
            provider: "custom".into(),
            model: "stub-model".into(),
            base_url: Some("http://127.0.0.1:9/v1".into()),
            api_key: None,
        },
        extra_toolsets: Vec::new(),
        lookup: None,
    };
    let h = HermesHome::write(
        &data,
        &profile,
        &GatewayEnv {
            port,
            ..env(Vec::new())
        },
    )
    .unwrap();
    let a =
        HermesAdapter::new(HermesConfig::from_home(&h).unwrap(), Arc::new(SystemClock)).unwrap();
    let gate = Arc::new(std::sync::Mutex::new(GateState::Refused(
        GatewayRefusal::NotOurs {
            home: h.root().to_string_lossy().into_owned(),
            pid: 4242,
        },
    )));
    let g = Arc::clone(&gate);
    a.set_gate(
        Arc::new(move || g.lock().unwrap().clone().into()),
        Arc::new(|_, _| Ok(())),
    );
    match a.readiness().await {
        Readiness::Unavailable(why) => {
            assert!(
                why.starts_with("B's Hermes gateway is not verified"),
                "{why}"
            );
            assert!(why.contains("pid 4242"), "{why}");
        }
        r => panic!("{r:?}"),
    }
    *gate.lock().unwrap() = GateState::Starting;
    assert!(matches!(a.readiness().await, Readiness::WarmingUp));
    assert!(
        a.last_probe_error()
            .is_some_and(|e| e.contains("identified"))
    );
    *gate.lock().unwrap() = GateState::Down;
    assert!(matches!(a.readiness().await, Readiness::Unavailable(_)));
    assert!(
        listener.accept().is_err(),
        "the adapter connected to an unverified gateway"
    );
}

/// #438: a verified gateway whose A2A listener could not bind (its port
/// held by another process) is not used: refused with a code, and usable
/// again once its listener is up.
#[tokio::test]
async fn a_gateway_whose_listener_is_down_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::canonicalize(dir.path()).unwrap();
    let (h, bin, _guard, _d) = fake_home(
        &data,
        &FakeConfig {
            listener_down: true,
            ..FakeConfig::default()
        },
    );
    let s = GatewaySupervisor::start(h.clone(), bin, fast());
    let (st, ok) = s.wait_for(T, |s| refused(s).is_some()).await;
    assert!(ok, "{st:?}");
    let c = st.gate.refusal().unwrap();
    assert_eq!(c.code, "hermes_listener_down");
    assert_eq!(c.params["error"], serde_json::json!("bind_failed"));
    assert!(
        st.verified.is_some(),
        "the gateway itself is the supervisor's"
    );
    configure_fake(&h, &FakeConfig::default());
    let (st, ok) = s.wait_for(T, verified).await;
    assert!(ok, "{st:?}");
    s.stop().await;
}

/// #438: one `status` answer without the listener's state (Hermes reads it
/// from a file it also rewrites) does not close the gate on a verified
/// gateway: the check is asked again at once and the adapter may keep
/// sending. Answers that stay that way do close it (no fresh verdict), it
/// is never a refusal, and it opens again when they stop.
#[tokio::test]
async fn a_status_without_the_listener_is_asked_again() {
    use batonly_connector::runtime::hermes::identity::GateState;
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::canonicalize(dir.path()).unwrap();
    let (h, bin, _guard, _d) = fake_home(&data, &FakeConfig::default());
    let s = GatewaySupervisor::start(h.clone(), bin, fast());
    let (st, ok) = s.wait_for(T, verified).await;
    assert!(ok, "{st:?}");
    let gate = s.gate();
    // The gate the adapter asks: open on a fresh positive verdict.
    let opens = || async {
        let until = std::time::Instant::now() + T;
        while std::time::Instant::now() < until {
            if gate().state == GateState::Verified {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    };
    assert!(opens().await);

    // One blank answer: the check is asked again at once, so the positive
    // verdict is renewed a moment after the blank answer rather than a
    // whole check interval later, and the gate the adapter asks never
    // closes (the verdict before it is at most one interval old, and
    // [`GATE_FRESH`] is two). Measured on the fake's own clock: a stalled
    // test runner neither stretches the gap nor closes the gate under the
    // test's eyes.
    configure_fake(
        &h,
        &FakeConfig {
            blank_statuses: 1,
            ..FakeConfig::default()
        },
    );
    let gap = gap_after(h.root(), "status-blank", &["status"]).await;
    assert!(
        gap < RETRIED_WITHIN,
        "the next status answer came {gap:?} after the blank one: not asked again"
    );
    assert_eq!(blanks(h.root()), 1);
    let st = s.status();
    assert_eq!(st.gate, GateState::Verified, "{st:?}");
    assert!(opens().await);

    // Blank answers that go on: no fresh verdict, so the gate closes
    // (starting, not refused), and opens again once they stop.
    configure_fake(
        &h,
        &FakeConfig {
            blank_statuses: 10_000,
            ..FakeConfig::default()
        },
    );
    let mut closed = false;
    let until = std::time::Instant::now() + T;
    while std::time::Instant::now() < until && !closed {
        let v = gate();
        assert!(
            matches!(v.state, GateState::Verified | GateState::Starting),
            "{v:?}"
        );
        closed = v.state == GateState::Starting;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(closed, "the gate stayed open on answers that say nothing");
    let (st, ok) = s.wait_for(T, |s| s.gate == GateState::Starting).await;
    assert!(ok, "{st:?}");
    assert!(st.running && st.spawns == 1, "{st:?}");
    configure_fake(
        &h,
        &FakeConfig {
            blank_statuses: blanks(h.root()),
            ..FakeConfig::default()
        },
    );
    let (st, ok) = s.wait_for(T, verified).await;
    assert!(ok, "{st:?}");
    assert!(opens().await);
    assert_eq!(st.spawns, 1, "the gateway was never restarted for it");
    s.stop().await;
}

/// #438: a newer Hermes answers a plain `pause-for-update` by waiting for
/// its turns to end, however long, interrupting nothing ("restart when
/// idle"). The supervisor asks it again with `force` once the drain timeout
/// it named has passed, so it stops as an older one does, well inside the
/// grace, and is never killed for it.
#[tokio::test]
async fn a_gateway_that_waits_for_idle_is_forced_after_its_drain_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::canonicalize(dir.path()).unwrap();
    let (h, bin, _guard, _d) = fake_home(
        &data,
        &FakeConfig {
            when_idle: true,
            ..FakeConfig::default()
        },
    );
    let s = GatewaySupervisor::start(h.clone(), bin, fast());
    let (st, ok) = s.wait_for(T, verified).await;
    assert!(ok, "{st:?}");
    let first = st.verified.unwrap().pid;
    let t0 = Instant::now();
    s.restart();
    let (st, ok) = s.wait_for(T, |s| s.spawns == 2 && s.running).await;
    assert!(ok, "{st:?}");
    // The grace is 5 s; the drain timeout 0.5 s.
    assert!(
        t0.elapsed() < Duration::from_secs(4),
        "waited for the grace: {:?}",
        t0.elapsed()
    );
    assert!(!alive(first));
    let log = std::fs::read_to_string(fake_file(h.root(), FAKE_PAUSES)).unwrap();
    assert_eq!(log.lines().collect::<Vec<_>>(), ["pause", "pause-force"]);
    s.stop().await;
}

/// #438: a gateway that waits for idle and reports a drain timeout as long
/// as the grace (or longer) is still asked with `force` before the grace
/// ends (half of the 5 s grace here, a few seconds before it with the 40 s
/// default), so it stops itself instead of going straight to the kill.
#[tokio::test]
async fn a_drain_timeout_past_the_grace_is_forced_before_the_grace_ends() {
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::canonicalize(dir.path()).unwrap();
    let (h, bin, _guard, _d) = fake_home(
        &data,
        &FakeConfig {
            when_idle: true,
            idle_drain: Some(60.0),
            ..FakeConfig::default()
        },
    );
    let s = GatewaySupervisor::start(h.clone(), bin, fast());
    let (st, ok) = s.wait_for(T, verified).await;
    assert!(ok, "{st:?}");
    let first = st.verified.unwrap().pid;
    let t0 = Instant::now();
    s.restart();
    let (st, ok) = s.wait_for(T, |s| s.spawns == 2 && s.running).await;
    assert!(ok, "{st:?}");
    // Forced at 2.5 s; the kill would have come at 5 s.
    let took = t0.elapsed();
    assert!(
        took < Duration::from_millis(4500),
        "waited for the grace: {took:?}"
    );
    assert!(
        took >= Duration::from_secs(2),
        "forced before its time: {took:?}"
    );
    assert!(!alive(first));
    let log = std::fs::read_to_string(fake_file(h.root(), FAKE_PAUSES)).unwrap();
    assert_eq!(log.lines().collect::<Vec<_>>(), ["pause", "pause-force"]);
    s.stop().await;
}

/// #438: a gateway that waits for idle and refuses the forced ask gets
/// `SIGTERM` to its group at once (Hermes takes it as stop now) instead of
/// running on until the kill at the end of the grace.
#[tokio::test]
async fn a_refused_forced_ask_falls_back_to_sigterm() {
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::canonicalize(dir.path()).unwrap();
    let (h, bin, _guard, _d) = fake_home(
        &data,
        &FakeConfig {
            when_idle: true,
            refuse_force: true,
            ..FakeConfig::default()
        },
    );
    let s = GatewaySupervisor::start(h.clone(), bin, fast());
    let (st, ok) = s.wait_for(T, verified).await;
    assert!(ok, "{st:?}");
    let first = st.verified.unwrap().pid;
    let t0 = Instant::now();
    s.restart();
    let (st, ok) = s.wait_for(T, |s| s.spawns == 2 && s.running).await;
    assert!(ok, "{st:?}");
    // The forced ask comes at 0.5 s; the kill would have come at 5 s.
    assert!(
        t0.elapsed() < Duration::from_secs(4),
        "waited for the grace: {:?}",
        t0.elapsed()
    );
    assert!(!alive(first));
    let log = std::fs::read_to_string(fake_file(h.root(), FAKE_PAUSES)).unwrap();
    assert_eq!(log.lines().collect::<Vec<_>>(), ["pause", "pause-force"]);
    s.stop().await;
}

/// #438: an `identify` that gets no answer from a verified gateway is asked
/// again at once: the next `identify` comes a moment later, not a whole
/// check interval, and the gateway stays verified and is never restarted
/// for it.
#[tokio::test]
async fn an_unanswered_identify_is_asked_again() {
    use batonly_connector::runtime::hermes::identity::GateState;
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::canonicalize(dir.path()).unwrap();
    let (h, bin, _guard, _d) = fake_home(&data, &FakeConfig::default());
    let s = GatewaySupervisor::start(h.clone(), bin, fast());
    let (st, ok) = s.wait_for(T, verified).await;
    assert!(ok, "{st:?}");
    let bound = st.verified.unwrap();
    configure_fake(
        &h,
        &FakeConfig {
            silent_identifies: 1,
            ..FakeConfig::default()
        },
    );
    let gap = gap_after(h.root(), "identify-silent", &["identify"]).await;
    assert!(
        gap < RETRIED_WITHIN,
        "the next identify came {gap:?} after the unanswered one: not asked again"
    );
    // The retry's answer completes the check (its status follows).
    gap_after(h.root(), "identify-silent", &["status"]).await;
    assert_eq!(count_events(h.root(), "identify-silent"), 1);
    let st = s.status();
    assert_eq!(st.gate, GateState::Verified, "{st:?}");
    assert_eq!(st.verified.as_ref(), Some(&bound), "the binding moved");
    assert_eq!(st.spawns, 1, "restarted for one lost answer");
    let gate = s.gate();
    let until = Instant::now() + T;
    while gate().state != GateState::Verified {
        assert!(
            Instant::now() < until,
            "the gate never opened: {:?}",
            gate()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    s.stop().await;
}

/// #438: a check asked again after an unanswered `identify` judges the
/// retry's answer like any other: a gateway replaced behind the supervisor
/// (another start time) is refused by that round, not let through as the
/// verified one. Only the retry's answer names the replacement; the
/// answers after it name the bound gateway again, so a refusal can only
/// come from the retry.
#[tokio::test]
async fn a_retry_that_meets_a_replaced_gateway_refuses_it() {
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::canonicalize(dir.path()).unwrap();
    let (h, bin, _guard, _d) = fake_home(&data, &FakeConfig::default());
    let s = GatewaySupervisor::start(h.clone(), bin, fast());
    let (st, ok) = s.wait_for(T, verified).await;
    assert!(ok, "{st:?}");
    let bound = st.verified.unwrap();
    assert_ne!(bound.start_time, REPLACED_START.to_string());
    configure_fake(
        &h,
        &FakeConfig {
            silent_identifies: 1,
            replaced_identifies: 1,
            ..FakeConfig::default()
        },
    );
    let (st, ok) = s.wait_for(T, |s| refused(s).is_some()).await;
    assert!(ok, "{st:?}");
    assert_eq!(refused(&st).as_deref(), Some("hermes_gateway_not_ours"));
    assert_eq!(st.verified.as_ref(), Some(&bound), "the binding moved");
    // The replaced answer was the retry's.
    let gap = gap_after(h.root(), "identify-silent", &["identify-replaced"]).await;
    assert!(
        gap < RETRIED_WITHIN,
        "the replaced answer came {gap:?} after the unanswered one: not the retry's"
    );
    let ev = events(h.root());
    let silent = ev.iter().position(|(k, _)| k == "identify-silent").unwrap();
    assert!(
        ev[silent + 1..]
            .iter()
            .find(|(k, _)| k.starts_with("identify"))
            .is_some_and(|(k, _)| k == "identify-replaced"),
        "{ev:?}"
    );
    // Nothing was asked of the replaced gateway: no status after its
    // answer until the bound gateway answered again.
    let replaced = ev
        .iter()
        .position(|(k, _)| k == "identify-replaced")
        .unwrap();
    let next_status = ev[replaced + 1..]
        .iter()
        .position(|(k, _)| k.starts_with("status"));
    let next_identify = ev[replaced + 1..].iter().position(|(k, _)| k == "identify");
    assert!(
        match (next_status, next_identify) {
            (Some(st), Some(id)) => id < st,
            (Some(_), None) => false,
            (None, _) => true,
        },
        "{ev:?}"
    );
    s.stop().await;
}

/// #438: a turn's stop goes only to the gateway the supervisor verified:
/// with the gate not verified nothing is sent, and a gateway that answers
/// with another identity is refused before a ticket is asked for.
#[tokio::test]
async fn a_stop_goes_only_to_the_verified_gateway() {
    use batonly_connector::runtime::hermes::control::{GatewayControl, HermesControl};
    use batonly_connector::runtime::hermes::identity::{GateState, GateView, GatewayIdentity};
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::canonicalize(dir.path()).unwrap();
    let (h, bin, _guard, _d) = fake_home(&data, &FakeConfig::default());
    let s = GatewaySupervisor::start(h.clone(), bin, fast());
    let (st, ok) = s.wait_for(T, verified).await;
    assert!(ok, "{st:?}");
    let bound = st.verified.unwrap();
    let control = GatewayControl::new(h.root());
    let view = Arc::new(std::sync::Mutex::new(GateView::from(GateState::Starting)));
    let v = Arc::clone(&view);
    control.set_gate(Arc::new(move || v.lock().unwrap().clone()));
    let e = control.cancel_admission("s", "a").await.unwrap_err();
    assert!(e.contains("not verified"), "{e}");
    // Verified, but naming another gateway than the one answering.
    *view.lock().unwrap() = GateView {
        state: GateState::Verified,
        identity: Some(GatewayIdentity {
            pid: bound.pid,
            start_time: "1".into(),
        }),
    };
    let e = control.cancel_admission("s", "a").await.unwrap_err();
    assert!(e.contains("not the one the connector verified"), "{e}");
    // The verified one: it gets as far as the ticket (the fake has none).
    *view.lock().unwrap() = GateView {
        state: GateState::Verified,
        identity: Some(bound.clone()),
    };
    let e = control.cancel_admission("s", "a").await.unwrap_err();
    assert!(
        !e.contains("not the one") && !e.contains("not verified"),
        "{e}"
    );
    s.stop().await;
}

/// The OS's TCP tables as a test sets them (hermes-NEW-1), read by the
/// supervisor in place of Windows's own
/// ([`GatewaySupervisor::start_with_tables`]): the gateway named in the
/// home's `gateway.pid` always listens on the port.
#[derive(Default)]
struct FakeTables {
    /// Other processes listening on the gateway's port.
    others: Vec<u32>,
    /// The process that owns the far end of a checked connection, when it
    /// is not the gateway.
    acceptor: Option<u32>,
    /// Seconds the tables' clock has been moved on.
    clock_s: u64,
}

/// The gateway's pid and start time (seconds) from the home's
/// `gateway.pid`, as the fake wrote them.
fn gateway_process(h: &HermesHome) -> Option<(u32, u64)> {
    let text = std::fs::read_to_string(h.root().join("gateway.pid")).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    Some((
        u32::try_from(v["pid"].as_u64()?).ok()?,
        v["start_time"].as_u64()? / 100,
    ))
}

/// The two ends of the connection the tests check.
fn checked_connection() -> (std::net::SocketAddr, std::net::SocketAddr) {
    (
        "127.0.0.1:50000".parse().unwrap(),
        format!("127.0.0.1:{}", env(Vec::new()).port)
            .parse()
            .unwrap(),
    )
}

fn port_tables(
    h: &HermesHome,
    tables: &Arc<std::sync::Mutex<FakeTables>>,
) -> batonly_connector::runtime::hermes::port::PortTables {
    use batonly_connector::runtime::hermes::identity::{ConnRow, PortListener};
    let port = env(Vec::new()).port;
    let (h1, h2, h3) = (h.clone(), h.clone(), h.clone());
    let (t1, t2, t3) = (Arc::clone(tables), Arc::clone(tables), Arc::clone(tables));
    let base = Instant::now();
    batonly_connector::runtime::hermes::port::PortTables {
        listeners_v4: Box::new(move || {
            let gateway = gateway_process(&h1).map(|(pid, _)| pid);
            Ok(gateway
                .into_iter()
                .chain(t1.lock().unwrap().others.iter().copied())
                .map(|pid| PortListener {
                    addr: std::net::IpAddr::from([127, 0, 0, 1]),
                    port,
                    pid,
                })
                .collect())
        }),
        listeners_v6: Box::new(|| Ok(Vec::new())),
        connections_v4: Box::new(move || {
            let (ours, server) = checked_connection();
            let owner = t2
                .lock()
                .unwrap()
                .acceptor
                .or_else(|| gateway_process(&h2).map(|(pid, _)| pid));
            Ok(owner
                .into_iter()
                .map(|pid| ConnRow {
                    local: server,
                    remote: ours,
                    pid,
                })
                .collect())
        }),
        started: Box::new(move |pid| {
            gateway_process(&h3)
                .filter(|(p, _)| *p == pid)
                .map(|(_, start)| start)
        }),
        pause: Box::new(|_| {}),
        now: Box::new(move || base + Duration::from_secs(t3.lock().unwrap().clock_s)),
    }
}

/// Ask `gate` until it gives a state `want` holds for, up to [`T`]: a gate
/// answers `Starting` whenever the supervisor's last positive check is
/// over two seconds old, as on a loaded machine, so a single ask proves
/// nothing either way.
async fn gate_until(
    gate: &batonly_connector::runtime::hermes::identity::Gate,
    what: &str,
    want: impl Fn(&batonly_connector::runtime::hermes::identity::GateState) -> bool,
) -> batonly_connector::runtime::hermes::identity::GateState {
    let deadline = Instant::now() + T;
    loop {
        let state = gate().state;
        if want(&state) {
            return state;
        }
        assert!(
            Instant::now() < deadline,
            "the gate never {what}: {state:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// hermes-NEW-1: with the port rule in force (here over tables the test
/// sets; on Windows over Windows's own), another process listening on the
/// gateway's port closes the gate for 60 s after it was last seen and
/// restarts nothing; a connection another process accepted is refused,
/// closes the gate the same way and restarts the gateway, once, and the
/// new gateway is not sent to before the 60 s are over. `doctor`'s record
/// says which of the two happened. Nothing here depends on how fast the
/// machine is: every state is waited for, and the 60 s are the tables'
/// clock, which only the test moves.
#[tokio::test]
async fn another_listener_closes_the_port_and_only_an_acceptor_restarts_the_gateway() {
    use batonly_connector::runtime::hermes::identity::{GateState, PortSighting};
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::canonicalize(dir.path()).unwrap();
    let (h, bin, _guard, _d) = fake_home(&data, &FakeConfig::default());
    let tables = Arc::new(std::sync::Mutex::new(FakeTables::default()));
    let s = GatewaySupervisor::start_with_tables(
        h.clone(),
        bin,
        fast(),
        None,
        port_tables(&h, &tables),
    );
    let shared = |s: &batonly_connector::runtime::hermes::supervisor::SupervisorStatus| {
        refused(s).as_deref() == Some("hermes_port_shared")
    };
    let is_shared = |g: &GateState| g.refusal().is_some_and(|c| c.code == "hermes_port_shared");
    let is_open = |g: &GateState| *g == GateState::Verified;
    let (st, ok) = s.wait_for(T, verified).await;
    assert!(ok, "verified: {st:?}");
    let (gate, check) = (s.gate(), s.connection_check());
    let (ours, server) = checked_connection();
    gate_until(&gate, "opened", is_open).await;
    assert_eq!(check(ours, server), Ok(()));
    let first = st.verified.unwrap().pid;

    // Another process listens on the port: refused, with its pid.
    tables.lock().unwrap().others = vec![4242];
    let refusal = gate_until(&gate, "refused the shared port", is_shared)
        .await
        .refusal()
        .unwrap();
    assert_eq!(refusal.params["pids"], serde_json::json!([4242]));
    let (st, ok) = s.wait_for(T, shared).await;
    assert!(ok, "the status follows: {st:?}");
    let record = PortSighting::read(h.root()).expect("a record for doctor");
    assert_eq!((record.pids.clone(), record.accepted), (vec![4242], false));
    // Time for several more checks, had it been restarted for this: it
    // has not been.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let st = s.status();
    assert_eq!((st.spawns, pauses(&h)), (1, 0), "{st:?}");
    assert!(alive(first));
    // It is gone: the port stays closed, for sends and for connections,
    // until 60 s after it was last seen.
    tables.lock().unwrap().others.clear();
    let (st, ok) = s.wait_for(T, shared).await;
    assert!(ok, "still closed: {st:?}");
    assert!(check(ours, server).unwrap_err().contains("pid 4242"));
    tables.lock().unwrap().clock_s += 60;
    let (st, ok) = s.wait_for(T, verified).await;
    assert!(ok, "open again: {st:?}");
    gate_until(&gate, "opened again", is_open).await;
    assert_eq!(check(ours, server), Ok(()));
    let st = s.status();
    assert_eq!((st.spawns, pauses(&h)), (1, 0), "still the first gateway");

    // A connection another process accepted: refused, and the gateway is
    // restarted (drained through its control channel), once.
    tables.lock().unwrap().acceptor = Some(4242);
    let why = check(ours, server).unwrap_err();
    assert!(why.contains("pid 4242"), "{why}");
    tables.lock().unwrap().acceptor = None;
    let (st, ok) = s.wait_for(T, |s| s.spawns == 2).await;
    assert!(ok, "restarted: {st:?}");
    assert_eq!(pauses(&h), 1);
    assert!(!alive(first));
    let record = PortSighting::read(h.root()).expect("a record for doctor");
    assert_eq!((record.pids.clone(), record.accepted), (vec![4242], true));
    // The new gateway comes up to a closed port: nothing is sent to it
    // until the 60 s are over.
    let (st, ok) = s.wait_for(T, |s| s.spawns == 2 && shared(s)).await;
    assert!(ok, "closed after the restart: {st:?}");
    assert!(check(ours, server).is_err());
    tables.lock().unwrap().clock_s += 60;
    let (st, ok) = s.wait_for(T, |s| s.spawns == 2 && verified(s)).await;
    assert!(ok, "open again: {st:?}");
    assert_ne!(st.verified.as_ref().unwrap().pid, first);
    gate_until(&gate, "opened after the restart", is_open).await;
    assert_eq!(check(ours, server), Ok(()));
    assert_eq!((s.status().spawns, pauses(&h)), (2, 1), "one restart");
    s.stop().await;
}
