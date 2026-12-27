//! The supervisor's Unix backend: a process group per gateway, signals
//! through `/bin/kill`, process facts through `/proc` or `/bin/ps`.

use std::process::Stdio;
use std::time::Duration;

use tokio::process::Command;
use tokio::time::Instant;

use super::{SpawnRecord, clear_spawn_record, log, read_spawn_record, read_spawn_record_checked};
use crate::runtime::hermes::identity::GatewayIdentity;
use crate::runtime::hermes::profile::HermesHome;

/// The gateway leads a process group of its own.
pub(super) fn configure(cmd: &mut Command) {
    cmd.process_group(0);
}

/// The spawn record of the group `pgid` just started: its leader's pid and
/// start time.
pub(super) async fn spawn_record(pgid: u32) -> Option<SpawnRecord> {
    let start = process_start(pgid).await?;
    Some(SpawnRecord {
        pid: pgid,
        pgid,
        start,
        gateway: None,
        boot: boot_id().await,
    })
}

/// This boot of the machine, as an opaque string: Linux's
/// `/proc/sys/kernel/random/boot_id`, macOS's `kern.boottime`. `None`
/// elsewhere, or when it can't be read.
pub async fn boot_id() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        tokio::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .await
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    }
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("/usr/sbin/sysctl")
            .args(["-n", "kern.boottime"])
            .env_clear()
            .env("LC_ALL", "C")
            .env("TZ", "UTC")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .await
            .ok()?;
        if !out.status.success() {
            return None;
        }
        parse_boottime(&String::from_utf8_lossy(&out.stdout))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

/// The boot identity in macOS's `kern.boottime` (`{ sec = N, usec = M }`
/// and a date in the local time zone): `N.M` only, so it reads the same
/// in every time zone.
#[must_use]
pub fn parse_boottime(text: &str) -> Option<String> {
    let num = |key: &str| -> Option<u64> {
        let rest = text.split(key).nth(1)?;
        rest.trim_start_matches([' ', '='])
            .split(|c: char| !c.is_ascii_digit())
            .next()?
            .parse()
            .ok()
    };
    Some(format!("{}.{:06}", num("sec")?, num("usec")?))
}

/// Stop the gateway group a per-requester copy's spawn record names, for a
/// copy whose home may be gone (quarantined by the instance sweep). The
/// record lies beside the home, out of the gateway's reach. The group is
/// signalled only when it is proven the copy's:
/// - its leader still runs with the recorded start time; or
/// - no process holds the leader's pid, the record's boot is this boot (a
///   process group id is not reused while the group has members), and at
///   least one live member names this copy's home in its command line or
///   environment (`HERMES_HOME`, or `HOME` inside it).
///
/// A group that is not alive: its record is cleared, success. A live group
/// that is not proven the copy's (another start time, another or no boot,
/// no member naming the home, or any reading that failed): nothing is
/// signalled, the record stays, and `Err(pgid)` (it may still be ours;
/// never reported gone). Ours: `SIGTERM`, then `SIGKILL` after
/// `stop_grace`; `Err(pgid)` while it still lives. Every identity reads the
/// same in any time zone (start times through `ps` in UTC, or `/proc`).
///
/// A record that exists but can't be read or parsed is never "no record":
/// `Err(None)`, the record kept.
///
/// # Errors
///
/// The group id (`None` for an unreadable record), while it may still
/// live.
pub async fn stop_copy_group(home: &HermesHome, stop_grace: Duration) -> Result<(), Option<u32>> {
    let rec = match read_spawn_record_checked(home) {
        Ok(Some(rec)) => rec,
        Ok(None) => return Ok(()),
        Err(e) => {
            log(&format!(
                "the spawn record can't be read ({e}); not reported gone, record kept"
            ));
            return Err(None);
        }
    };
    if rec.pgid == 0 {
        clear_spawn_record(home);
        return Ok(());
    }
    let pgid = rec.pgid;
    match group_state(pgid).await {
        Some(false) => {
            clear_spawn_record(home);
            return Ok(());
        }
        Some(true) => {}
        None => return Err(Some(pgid)),
    }
    let this_boot = boot_id().await;
    // Both boots known (the record's format since #425 PR 5) and different:
    // the group is provably not ours, whatever lives under its id now.
    if let (Some(recorded), Some(now)) = (&rec.boot, &this_boot)
        && recorded != now
    {
        log(&format!(
            "process group {pgid} was recorded in another boot; not ours, record cleared"
        ));
        clear_spawn_record(home);
        return Ok(());
    }
    let same_boot = rec.boot.is_some() && rec.boot == this_boot;
    let ours = match process_start_checked(rec.pid).await {
        // Linux's start time counts from boot: it proves the leader only
        // within the same boot.
        Some(Some(start)) => start == rec.start && (same_boot || !cfg!(target_os = "linux")),
        Some(None) => same_boot && member_names_home(pgid, home).await == Some(true),
        None => false,
    };
    if !ours {
        log(&format!(
            "process group {pgid} lives but is not proven this copy's (its leader's start time, the boot, or a member naming the home); not signalled, record kept"
        ));
        return Err(Some(pgid));
    }
    log(&format!(
        "stopping a copy's gateway left running (process group {pgid})"
    ));
    let _ = kill("TERM", pgid, true).await;
    let deadline = Instant::now() + stop_grace;
    while Instant::now() < deadline && group_state(pgid).await != Some(false) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if group_state(pgid).await != Some(false) {
        let _ = kill("KILL", pgid, true).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    if group_state(pgid).await != Some(false) {
        return Err(Some(pgid));
    }
    clear_spawn_record(home);
    Ok(())
}

/// Whether group `pgid` has a live member: `None` when `kill` itself
/// could not be run (unknown, never "gone").
async fn group_state(pgid: u32) -> Option<bool> {
    Command::new("/bin/kill")
        .args(["-0", "--", &format!("-{pgid}")])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .ok()
        .map(|s| s.success())
}

/// When process `pid` started ([`process_start`]): `Some(None)` when no
/// process holds the pid, `None` when it could not be read (unknown, never
/// "free").
async fn process_start_checked(pid: u32) -> Option<Option<String>> {
    #[cfg(target_os = "linux")]
    {
        match tokio::fs::read_to_string(format!("/proc/{pid}/stat")).await {
            Ok(stat) => {
                let rest = stat.rsplit_once(')')?.1;
                rest.split_whitespace().nth(19).map(|s| Some(s.to_owned()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(None),
            Err(_) => None,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let out = ps_output(&["-o", "lstart=", "-p", &pid.to_string()]).await?;
        let text = out.1.trim().to_owned();
        match (out.0, text.is_empty()) {
            (true, false) => Some(Some(text)),
            // `ps -p` exits 1 with nothing for a pid no process holds.
            (false, true) => Some(None),
            _ => None,
        }
    }
}

/// `ps <args>` in the C locale and UTC: (success, stdout), or `None` when
/// it could not be run.
async fn ps_output(args: &[&str]) -> Option<(bool, String)> {
    let out = Command::new("/bin/ps")
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .await
        .ok()?;
    Some((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    ))
}

/// Whether a live member of group `pgid` names `home` (its `HERMES_HOME`,
/// or a `HOME` inside it) in its command line or environment, as every
/// gateway the connector starts there does: `Some(false)` when no member
/// does, `None` when the processes could not be read.
async fn member_names_home(pgid: u32, home: &HermesHome) -> Option<bool> {
    let (ok, list) = ps_output(&["-A", "-o", "pid=,pgid="]).await?;
    if !ok {
        return None;
    }
    let members: Vec<u32> = list
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let member: u32 = it.next()?.parse().ok()?;
            let group: u32 = it.next()?.parse().ok()?;
            (group == pgid).then_some(member)
        })
        .collect();
    let root = home.root().to_string_lossy().into_owned();
    let wants = [format!("HERMES_HOME={root}"), format!("HOME={root}/home")];
    let mut unknown = false;
    for pid in members {
        match process_env_text(pid).await {
            Some(text) if names(&text, &wants) => return Some(true),
            Some(_) => {}
            None => unknown = true,
        }
    }
    if unknown { None } else { Some(false) }
}

/// Whether `text` (NUL- or space-separated entries) holds one of `wants` as
/// a whole entry.
fn names(text: &str, wants: &[String]) -> bool {
    wants.iter().any(|w| {
        text.match_indices(w.as_str()).any(|(i, _)| {
            let before = text[..i].chars().next_back();
            let after = text[i + w.len()..].chars().next();
            matches!(before, None | Some(' ' | '\0'))
                && matches!(after, None | Some(' ' | '\0' | '\n'))
        })
    })
}

/// Process `pid`'s command line and environment as text: `/proc` on Linux,
/// `ps -E` (the environment after the command, for one's own processes)
/// elsewhere. `None` when it could not be read.
async fn process_env_text(pid: u32) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let env = tokio::fs::read(format!("/proc/{pid}/environ")).await.ok()?;
        let cmd = tokio::fs::read(format!("/proc/{pid}/cmdline"))
            .await
            .unwrap_or_default();
        Some(format!(
            "{}\0{}",
            String::from_utf8_lossy(&cmd),
            String::from_utf8_lossy(&env)
        ))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let (ok, text) =
            ps_output(&["-E", "-ww", "-o", "command=", "-p", &pid.to_string()]).await?;
        ok.then_some(text)
    }
}

/// Whether any process of group `pgid` is alive (the leader has exited).
pub(super) async fn rest_alive(
    pgid: u32,
    _home: &HermesHome,
    _bound: Option<&GatewayIdentity>,
) -> bool {
    kill("0", pgid, true).await
}

/// Whether the gateway that identified itself as `gateway` can be the one
/// the supervisor started: it is in group `pgid`. Also once the leader has
/// exited (`_exited`): Hermes's launcher may leave the gateway in a child,
/// and a group id is not reused while it has members. The control channel
/// already checked that the socket's peer is that pid.
pub(super) async fn may_bind(
    pgid: u32,
    _exited: bool,
    _spawned_secs: u64,
    gateway: &GatewayIdentity,
) -> bool {
    process_group(gateway.pid).await == Some(pgid)
}

/// `SIGTERM` to group `pgid`, for a gateway that could not be asked to
/// drain (Hermes drains on it too). Whether it was sent.
pub(super) async fn signal_stop(pgid: u32) -> bool {
    kill("TERM", pgid, true).await
}

/// `SIGKILL` to group `pgid`: the leader, the gateway and its children.
pub(super) async fn force_stop(
    pgid: u32,
    _exited: bool,
    _home: &HermesHome,
    _bound: Option<&GatewayIdentity>,
) {
    let _ = kill("KILL", pgid, true).await;
}

/// The drop path (#258): `SIGTERM` the group, synchronously and without
/// waiting. Also once the leader has been reaped (`exited`): Hermes's
/// launcher may leave the gateway running in a child of the group, and a
/// group id is not reused while the group has members. The one gap, the
/// group emptying and its id being taken by a new group within the last
/// poll interval, is accepted; a group that is already gone makes `kill`
/// fail harmlessly.
pub(super) fn drop_stop(pgid: u32, _exited: bool) {
    let Some(args) = kill_args("TERM", pgid, true) else {
        return;
    };
    let _ = std::process::Command::new("/bin/kill")
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// `kill -<sig> -- -<pgid>` (or a plain pid when `group` is false).
/// Returns whether `kill` succeeded (for signal `0`: the target exists).
async fn kill(sig: &str, id: u32, group: bool) -> bool {
    let Some(args) = kill_args(sig, id, group) else {
        return false;
    };
    Command::new("/bin/kill")
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success())
}

/// The arguments of `/bin/kill` for signal `sig` to process `id`, or to
/// process group `id` when `group` is set: `-<sig> -- <target>`
/// ([`kill_target`]). `None`, and nothing is sent, for a target that is
/// never the gateway's.
///
/// **Every signal this file sends goes through here:** [`kill`] and
/// [`drop_stop`] build their `/bin/kill` arguments only from it. Keep it
/// that way; those two can't be tested without sending a signal, so the
/// guard is tested here ([`kill_target_for`]).
fn kill_args(sig: &str, id: u32, group: bool) -> Option<[String; 3]> {
    let target = kill_target(id, group)?;
    Some([format!("-{sig}"), "--".to_owned(), target])
}

pub use batonly_core::signal_guard::{kill_target, kill_target_for};

/// The command line of process `pid`, if it exists.
async fn command_line(pid: u32) -> Option<String> {
    ps_field(pid, "command=").await
}

/// When process `pid` started, as an opaque string to compare: the
/// `starttime` field of `/proc/<pid>/stat` on Linux, `ps -o lstart=`
/// elsewhere. `None` if there is no such process.
async fn process_start(pid: u32) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let stat = tokio::fs::read_to_string(format!("/proc/{pid}/stat"))
            .await
            .ok()?;
        // Fields after the command name (which may hold spaces) start at
        // field 3; `starttime` is field 22.
        let rest = stat.rsplit_once(')')?.1;
        rest.split_whitespace().nth(19).map(str::to_owned)
    }
    #[cfg(not(target_os = "linux"))]
    {
        ps_field(pid, "lstart=").await
    }
}

/// The process group of `pid`.
async fn process_group(pid: u32) -> Option<u32> {
    ps_field(pid, "pgid=").await?.trim().parse().ok()
}

async fn ps_field(pid: u32, field: &str) -> Option<String> {
    // A clean environment and the C locale: `lstart` is printed in the
    // locale, and must read the same from any launch context.
    let out = Command::new("/bin/ps")
        .args(["-o", field, "-p", &pid.to_string()])
        .env_clear()
        .env("LC_ALL", "C")
        // `lstart` is printed in the local time zone: UTC, so a start time
        // reads the same whatever zone the reader runs in.
        .env("TZ", "UTC")
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .await
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn gateway_pid(home: &HermesHome) -> Option<u32> {
    let text = std::fs::read_to_string(home.root().join("gateway.pid")).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    u32::try_from(v.get("pid")?.as_u64()?).ok()
}

/// [`recorded_group`], telling a missing record (`Ok(None)`) from one that
/// can't be read (`Err`).
///
/// # Errors
///
/// The record exists but can't be read or parsed.
pub fn recorded_group_checked(home: &HermesHome) -> Result<Option<u32>, String> {
    Ok(read_spawn_record_checked(home)?
        .map(|r| r.pgid)
        .filter(|g| *g != 0))
}

/// The process group the spawn record of `home` names, if any.
#[must_use]
pub fn recorded_group(home: &HermesHome) -> Option<u32> {
    // Group 0 would mean the caller's own group to `kill`.
    read_spawn_record(home).map(|r| r.pgid).filter(|g| *g != 0)
}

/// Whether any process of group `pgid` is alive.
pub async fn group_alive(pgid: u32) -> bool {
    kill("0", pgid, true).await
}

/// Stop a gateway an earlier connector process (or a supervisor that
/// was dropped) left running on `home`: the Mode 3 orphan sweep uses it too.
///
/// Only a process group this connector started is touched: the spawn
/// record ([`super::SPAWN_RECORD`]) names its leader's pid, its group and
/// the leader's start time. The group is stopped when the leader still runs
/// with that start time, or, once no process has the leader's pid at all,
/// when the process `gateway.pid` names is still in that group. Anything
/// else (a pid reused after a reboot, B's own Hermes gateway, any other
/// process that merely looks like one) is left alone and logged. Returns the
/// group it signalled, if it was ours.
pub async fn stop_recorded_gateway(home: &HermesHome, stop_grace: Duration) -> Option<u32> {
    let Some(rec) = read_spawn_record(home) else {
        if let Some(pid) = gateway_pid(home)
            && command_line(pid).await.is_some()
        {
            log(&format!(
                "pid {pid} in gateway.pid was not started by this connector; leaving it alone"
            ));
        }
        return None;
    };
    let leader_start = process_start(rec.pid).await;
    let leader_ours = leader_start.as_deref() == Some(rec.start.as_str());
    // The group without its leader: only when no process has the
    // leader's pid at all. A process group's ID is not reused while the
    // group has members, but a live pid N with another start time is
    // someone else, and may lead a group N of its own.
    let member_ours = leader_start.is_none()
        && match gateway_pid(home) {
            Some(pid) => process_group(pid).await == Some(rec.pgid),
            None => false,
        };
    if !(leader_ours || member_ours) || rec.pgid == 0 {
        if command_line(rec.pid).await.is_some() {
            log(&format!(
                "pid {} no longer is the gateway this connector started; leaving it alone",
                rec.pid
            ));
        }
        clear_spawn_record(home);
        return None;
    }
    log(&format!(
        "stopping a gateway left running on this home (process group {})",
        rec.pgid
    ));
    let _ = kill("TERM", rec.pgid, true).await;
    let deadline = Instant::now() + stop_grace;
    while Instant::now() < deadline && kill("0", rec.pgid, true).await {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if kill("0", rec.pgid, true).await {
        let _ = kill("KILL", rec.pgid, true).await;
    }
    clear_spawn_record(home);
    // It ran on the home after the connector rewrote it, and may have
    // written a credential pool or config copies meanwhile: `spawn`
    // removes them before the next gateway starts.
    Some(rec.pgid)
}

#[cfg(test)]
mod tests {
    use super::kill_target_for;

    /// No signal ever goes to 0, 1, a number `kill` would read as negative,
    /// the connector's own group (or its leader) or its own pid: the target
    /// is refused before anything is run.
    #[test]
    fn signals_never_reach_the_connectors_own_group_or_every_process() {
        let (own_group, own_pid) = (Some(4000), 4001);
        for (id, group) in [
            (0, true),
            (1, true),
            (4000, true),
            (4001, true),
            (0, false),
            (1, false),
            (4000, false),
            (4001, false),
            (u32::MAX, false),
            (u32::MAX, true),
            (2_147_483_648, false),
            (2_147_483_648, true),
        ] {
            assert_eq!(
                kill_target_for(id, group, own_group, own_pid),
                None,
                "{id} group={group}"
            );
        }
        // The caller's group unknown: nothing either.
        assert_eq!(kill_target_for(5000, true, None, own_pid), None);
        assert_eq!(kill_target_for(5000, false, None, own_pid), None);
        // A gateway's own group, and a plain pid.
        assert_eq!(
            kill_target_for(5000, true, own_group, own_pid).as_deref(),
            Some("-5000")
        );
        assert_eq!(
            kill_target_for(5000, false, own_group, own_pid).as_deref(),
            Some("5000")
        );
        assert_eq!(
            kill_target_for(2_147_483_647, false, own_group, own_pid).as_deref(),
            Some("2147483647")
        );
    }
}
