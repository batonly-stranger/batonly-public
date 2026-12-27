//! The supervisor's Windows backend (#438).
//!
//! `hermes` on Windows is a launcher (an `.exe` or `.cmd`) that starts
//! Python as a child (through a venv's `python.exe` redirector, often), so
//! the pid the supervisor spawns is not the gateway's. The supervisor binds
//! the gateway that reports itself on the home's control pipe only when the
//! OS confirms it ([`windows_bind_check`], through `sysinfo`, a safe process
//! API): its start time is the reported one and not before the spawn, it
//! belongs to the connector's user, and it descends from the launcher. It
//! stops the gateway there (`pause-for-update`).
//!
//! Only the launcher's tree is ever killed (`taskkill /T /F`, a system tool,
//! as Unix uses `/bin/kill`), and only while the supervisor's child handle
//! holds the launcher open (Windows does not reuse a pid with an open
//! handle). A pid that came from the control pipe is never killed: a
//! gateway that outlived its launcher can only be asked to drain, and is
//! otherwise reported. A job object with kill-on-close would be stronger
//! but needs Win32 calls (the crate forbids `unsafe`), and Hermes's own
//! restarts break away from jobs, so it is not relied on.

use std::os::windows::process::CommandExt as _;
use std::process::Stdio;
use std::time::Duration;

use tokio::process::Command;
use tokio::time::Instant;

use super::{CONTROL_TIMEOUT, SpawnRecord, clear_spawn_record, identify, log, read_spawn_record};
use crate::runtime::hermes::control::{Pause, pause_gateway};
use crate::runtime::hermes::identity::{
    GatewayIdentity, ProcFacts, Verdict, WINDOWS_MAX_DEPTH, judge, windows_bind_check,
};
use crate::runtime::hermes::profile::{HermesHome, windows_system_root};

/// `CREATE_NEW_PROCESS_GROUP`: a Ctrl+C in the connector's console does
/// not reach the gateway (the supervisor stops it).
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
/// `CREATE_NO_WINDOW`: no console window for the gateway.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Whether the gateway serving `home` now is `id` (pid and start time).
async fn answers_as(home: &HermesHome, id: &GatewayIdentity) -> bool {
    identify(home)
        .await
        .is_some_and(|f| judge(&f.answer, &f.home, true, Some(id), false) == Verdict::Ours)
}

/// Windows's TCP tables and process start times, for the port rule
/// (hermes-NEW-1, [`crate::runtime::hermes::port::PortWatch`]): the IPv4
/// and IPv6 listener tables and the IPv4 connection table
/// (`batonly_winpipe`, `GetExtendedTcpTable`), and a process's start time
/// (`sysinfo`). Only readers: every decision is the rule's.
pub(super) fn port_tables() -> crate::runtime::hermes::port::PortTables {
    use crate::runtime::hermes::identity::{ConnRow, PortListener};
    let listener = |t: batonly_winpipe::TcpListen| PortListener {
        addr: t.addr,
        port: t.port,
        pid: t.pid,
    };
    crate::runtime::hermes::port::PortTables {
        listeners_v4: Box::new(move || {
            batonly_winpipe::tcp_listeners_v4()
                .map(|rows| rows.into_iter().map(listener).collect())
                .map_err(|e| e.to_string())
        }),
        listeners_v6: Box::new(move || {
            batonly_winpipe::tcp_listeners_v6()
                .map(|rows| rows.into_iter().map(listener).collect())
                .map_err(|e| e.to_string())
        }),
        connections_v4: Box::new(|| {
            batonly_winpipe::tcp_connections_v4()
                .map(|rows| {
                    rows.into_iter()
                        .map(|c| ConnRow {
                            local: c.local.into(),
                            remote: c.remote.into(),
                            pid: c.pid,
                        })
                        .collect()
                })
                .map_err(|e| e.to_string())
        }),
        started: Box::new(started_secs),
        pause: Box::new(std::thread::sleep),
        now: Box::new(std::time::Instant::now),
    }
}

/// When the process `pid` started, seconds since the Unix epoch, as the OS
/// reads it now; `None` when no such process runs. `sysinfo` gives 0 for a
/// process it could not open: that is no start time, here and again in
/// the rule itself ([`crate::runtime::hermes::port::PortTables::started`]).
fn started_secs(pid: u32) -> Option<u64> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
    let pid = Pid::from_u32(pid);
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[pid]),
        true,
        ProcessRefreshKind::nothing(),
    );
    sys.process(pid)
        .map(sysinfo::Process::start_time)
        .filter(|secs| *secs != 0)
}

/// No console window, a console process group of its own.
pub(super) fn configure(cmd: &mut Command) {
    cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
}

/// The spawn record of the launcher just started (its pid; the gateway is
/// added once it identifies itself).
#[allow(clippy::unused_async, clippy::unnecessary_wraps)] // the same signature as Unix's
pub(super) async fn spawn_record(pid: u32) -> Option<SpawnRecord> {
    Some(SpawnRecord {
        pid,
        pgid: 0,
        start: String::new(),
        gateway: None,
        boot: None,
    })
}

/// The launcher has exited: whether the gateway it started still serves
/// the home.
pub(super) async fn rest_alive(
    _launcher: u32,
    home: &HermesHome,
    bound: Option<&GatewayIdentity>,
) -> bool {
    match bound {
        Some(id) => answers_as(home, id).await,
        None => false,
    }
}

/// The OS's facts on `launcher` and on `pid` and its ancestors, nearest
/// first, up to [`WINDOWS_MAX_DEPTH`] links or the launcher.
fn chain_facts(launcher: u32, pid: u32) -> Option<(ProcFacts, Vec<ProcFacts>)> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_user(UpdateKind::Always),
    );
    let me = sys
        .process(sysinfo::get_current_pid().ok()?)?
        .user_id()?
        .clone();
    let facts = |p: &sysinfo::Process| ProcFacts {
        pid: p.pid().as_u32(),
        parent: p.parent().map(Pid::as_u32),
        start_secs: p.start_time(),
        same_user: p.user_id() == Some(&me),
    };
    let launcher_facts = facts(sys.process(Pid::from_u32(launcher))?);
    let mut chain = Vec::new();
    let mut next = Some(Pid::from_u32(pid));
    while let Some(at) = next {
        if chain.len() > WINDOWS_MAX_DEPTH {
            break;
        }
        let Some(p) = sys.process(at) else { break };
        chain.push(facts(p));
        if p.parent() == Some(Pid::from_u32(launcher)) {
            break;
        }
        next = p.parent();
    }
    Some((launcher_facts, chain))
}

/// Whether the gateway that identified itself as `gateway` is the one the
/// launcher started ([`windows_bind_check`]). Never once the launcher has
/// exited: nothing then ties a pid to this spawn.
pub(super) async fn may_bind(
    launcher: u32,
    exited: bool,
    spawned_secs: u64,
    gateway: &GatewayIdentity,
) -> bool {
    if exited {
        return false;
    }
    let pid = gateway.pid;
    let Ok(Some((launcher_facts, chain))) =
        tokio::task::spawn_blocking(move || chain_facts(launcher, pid)).await
    else {
        log("could not read the process table to check the gateway");
        return false;
    };
    match windows_bind_check(gateway, &launcher_facts, &chain, spawned_secs) {
        Ok(()) => true,
        Err(why) => {
            log(&format!("not binding the gateway that answered: {why}"));
            false
        }
    }
}

/// Windows has no signal to drain with: the control verb is the only
/// graceful stop. Nothing sent.
#[allow(clippy::unused_async)] // the same signature as Unix's
pub(super) async fn signal_stop(_launcher: u32) -> bool {
    false
}

/// `taskkill` with a fixed system path.
fn taskkill() -> std::path::PathBuf {
    let root = windows_system_root(std::env::var_os("SystemRoot"));
    std::path::Path::new(&root)
        .join("System32")
        .join("taskkill.exe")
}

/// `taskkill /T /F` on `pid`'s tree. Not cleared (Windows tools need
/// `SystemRoot`), but without B's starter key's or Mode 1 model key's
/// variables (#1598).
fn kill_command(pid: u32) -> Command {
    let mut kill = Command::new(taskkill());
    crate::starter::scrub_env_tokio(&mut kill);
    kill.args(["/T", "/F", "/PID", &pid.to_string()])
        .creation_flags(CREATE_NO_WINDOW);
    kill
}

/// [`kill_command`] for the synchronous drop path.
fn kill_command_sync(pid: u32) -> std::process::Command {
    let mut kill = std::process::Command::new(taskkill());
    crate::starter::scrub_env(&mut kill);
    kill.args(["/T", "/F", "/PID", &pid.to_string()])
        .creation_flags(CREATE_NO_WINDOW);
    kill
}

/// Kill the launcher's tree while it runs (its handle keeps the pid the
/// supervisor's). A gateway that outlived its launcher is not killed (its
/// pid came from the control pipe): it is reported.
pub(super) async fn force_stop(
    launcher: u32,
    exited: bool,
    home: &HermesHome,
    bound: Option<&GatewayIdentity>,
) {
    if !exited {
        let _ = kill_command(launcher)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
    }
    if let Some(id) = bound
        && answers_as(home, id).await
    {
        log(&format!(
            "the gateway ({id}) outlived its launcher and still serves the home; stop it yourself"
        ));
    }
}

/// The drop path (#258): kill the launcher's tree, synchronously, while the
/// launcher runs. Once it has exited nothing is killed; the next start asks
/// what is left to drain through the spawn record.
pub(super) fn drop_stop(launcher: u32, exited: bool) {
    if exited {
        return;
    }
    let _ = kill_command_sync(launcher)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// Stop a gateway an earlier connector process left running on `home`.
///
/// Only the gateway the spawn record ([`super::SPAWN_RECORD`]) bound is
/// touched, and only while it identifies itself on the home's control pipe
/// with that pid and start time: it is asked to drain and exit
/// (`pause-for-update`). It is never killed (its pid came from the pipe);
/// one still answering after `stop_grace` keeps its record (the next start
/// asks again) and the supervisor refuses it meanwhile. Returns the
/// gateway's pid once it has stopped.
pub async fn stop_recorded_gateway(home: &HermesHome, stop_grace: Duration) -> Option<u32> {
    let rec = read_spawn_record(home)?;
    let Some(gateway) = rec.gateway else {
        clear_spawn_record(home);
        return None;
    };
    if !answers_as(home, &gateway).await {
        clear_spawn_record(home);
        return None;
    }
    log(&format!(
        "asking a gateway left running on this home to stop ({gateway})"
    ));
    // Forced: a newer Hermes would otherwise wait for its turns to end,
    // however long; nobody is waiting for them any more.
    if pause_gateway(home.root(), &gateway, CONTROL_TIMEOUT, true)
        .await
        .is_ok_and(Pause::stopping)
    {
        let deadline = Instant::now() + stop_grace;
        while Instant::now() < deadline && answers_as(home, &gateway).await {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
    if answers_as(home, &gateway).await {
        log(&format!(
            "the gateway left running on this home ({gateway}) did not stop; stop it yourself"
        ));
        return None;
    }
    clear_spawn_record(home);
    Some(gateway.pid)
}

#[cfg(test)]
mod model_key_tests {
    /// #1598: both `taskkill` children of the Hermes supervisor (the async
    /// stop and the drop path) are started without B's Mode 1 model key's
    /// variables.
    #[test]
    fn taskkill_gets_no_model_key() {
        use crate::starter::model_key_check::assert_scrubbed;
        assert_scrubbed(|| super::kill_command(1).into_std());
        assert_scrubbed(|| super::kill_command_sync(1));
    }
}
