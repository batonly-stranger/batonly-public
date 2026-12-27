//! Who owns a Mode 3 attempt gateway's A2A port (audit M3-09, § 7.2).
//!
//! The connector picks the attempt gateway's ports ahead of the start
//! ([`super::hermes_home::free_loopback_port`]), so another local process
//! could hold one by the time the gateway binds. **After every gateway
//! start** (crash restarts included) the supervisor therefore proves that
//! the A2A port is that start's own before its gate lets anything be sent
//! (`runtime::hermes::supervisor`, `mode3_port_gate`), and
//! [`super::hermes_home::AttemptHome::check_before_turn`] requires the proof
//! for the current start before every submit. [`check_port_owner`] opens a
//! connection to `127.0.0.1:<port>` and looks for the accepted end of that
//! very connection among the sockets of the start's process group (the
//! group its spawn record names). Only the gateway's own sockets are read,
//! and they belong to B's user, so the proof does not depend on seeing
//! other users' processes. Nothing is written on the connection.
//!
//! A connection to `127.0.0.1:<port>` reaches the one socket that listens
//! on that address. The pinned Hermes's A2A listener is the standard
//! library's `ThreadingHTTPServer` (`plugins/platforms/a2a/adapter.py`),
//! which sets `SO_REUSEADDR` and not `SO_REUSEPORT`, so while it listens no
//! other process can bind the same address beside it. A connection the
//! gateway accepted therefore shows that the gateway, and nothing else,
//! serves the port.
//!
//! **Limits of the check.** It is IPv4 only: the connector must submit to
//! the literal `127.0.0.1` (the Hermes adapter's base URL for a home is
//! built as `http://127.0.0.1:<A2A_PORT>/`), never `localhost` or `[::1]`.
//! It covers the A2A port only: if the connector ever sends
//! `API_SERVER_KEY` to the API server's port, that port needs the same
//! check first.
//!
//! How the sockets are read:
//! - **Linux:** `/proc/net/tcp` gives the socket inode of the accepted end
//!   (local `127.0.0.1:<port>`, remote the probe's own address), and the
//!   `/proc/<pid>/fd` links of the group's processes name the inodes they
//!   hold.
//! - **macOS:** `/usr/sbin/lsof`, run by absolute path with a cleared
//!   environment, lists the TCP sockets of the group (`-g`) that involve
//!   the probe's address.
//! - Anything else, or a table that can't be read: refused.

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::time::{Duration, Instant};

/// How long the check waits for the gateway to accept the probe.
pub const ACCEPT_WAIT: Duration = Duration::from_secs(3);

/// How long between two looks at the socket tables.
const RETRY: Duration = Duration::from_millis(50);

/// How long the probe's connect may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// Why the port is not shown to be the gateway's.
#[derive(Debug, thiserror::Error)]
pub enum PortOwnerError {
    /// Nothing accepts connections on the port.
    #[error("nothing listens on 127.0.0.1:{port}: {source}")]
    NotListening {
        /// The port.
        port: u16,
        /// The connect error.
        source: io::Error,
    },
    /// A connection to the port was not accepted by a process of the
    /// gateway's group within [`ACCEPT_WAIT`]: another process holds it.
    #[error(
        "127.0.0.1:{port} is not the gateway's: a connection to it was not accepted by the gateway's process group {pgid}"
    )]
    NotTheGateway {
        /// The port.
        port: u16,
        /// The gateway's process group.
        pgid: u32,
    },
    /// The socket tables could not be read.
    #[error("the owner of 127.0.0.1:{port} could not be read: {reason}")]
    Unreadable {
        /// The port.
        port: u16,
        /// Why.
        reason: String,
    },
}

/// Checks that the process group `pgid` (the attempt gateway's, from its
/// spawn record) accepted a connection to `127.0.0.1:port`, waiting at most
/// `wait` for it to accept. Blocking: run it off the async runtime.
///
/// # Errors
///
/// [`PortOwnerError`]: nothing listens, someone else accepted, or the
/// tables could not be read.
pub fn check_port_owner(port: u16, pgid: u32, wait: Duration) -> Result<(), PortOwnerError> {
    check_port_owner_with(port, pgid, wait, &Reader::system())
}

/// How the socket tables are read: the system's, or (tests) a stand-in
/// `lsof`.
#[derive(Debug, Clone)]
pub struct Reader {
    /// The `lsof` program (macOS only).
    pub lsof: std::path::PathBuf,
    /// How long one `lsof` run may take before it is killed and the check
    /// fails closed (macOS only).
    pub lsof_timeout: Duration,
}

impl Reader {
    /// The system's: `/usr/sbin/lsof`, [`LSOF_TIMEOUT`].
    #[must_use]
    pub fn system() -> Self {
        Self {
            lsof: std::path::PathBuf::from("/usr/sbin/lsof"),
            lsof_timeout: LSOF_TIMEOUT,
        }
    }
}

/// How long one `lsof` run may take by default.
pub const LSOF_TIMEOUT: Duration = Duration::from_secs(2);

/// [`check_port_owner`] reading the tables through `reader`.
///
/// # Errors
///
/// As [`check_port_owner`].
pub fn check_port_owner_with(
    port: u16,
    pgid: u32,
    wait: Duration,
    reader: &Reader,
) -> Result<(), PortOwnerError> {
    if pgid == 0 {
        return Err(PortOwnerError::NotTheGateway { port, pgid });
    }
    let server = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    let probe = TcpStream::connect_timeout(&server.into(), CONNECT_TIMEOUT)
        .map_err(|source| PortOwnerError::NotListening { port, source })?;
    let ours = match probe.local_addr() {
        Ok(std::net::SocketAddr::V4(a)) => a,
        Ok(_) => {
            return Err(PortOwnerError::Unreadable {
                port,
                reason: "the probe is not IPv4".into(),
            });
        }
        Err(e) => {
            return Err(PortOwnerError::Unreadable {
                port,
                reason: e.to_string(),
            });
        }
    };
    let deadline = Instant::now() + wait;
    loop {
        match group_holds_accepted(reader, pgid, server, ours) {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(reason) => return Err(PortOwnerError::Unreadable { port, reason }),
        }
        if Instant::now() >= deadline {
            return Err(PortOwnerError::NotTheGateway { port, pgid });
        }
        std::thread::sleep(RETRY);
    }
    // `probe` is dropped here, unused: nothing was written on it.
}

/// Whether a process of group `pgid` holds the accepted end of the
/// connection from `ours` to `server`.
#[cfg(target_os = "linux")]
fn group_holds_accepted(
    _reader: &Reader,
    pgid: u32,
    server: SocketAddrV4,
    ours: SocketAddrV4,
) -> Result<bool, String> {
    let table =
        std::fs::read_to_string("/proc/net/tcp").map_err(|e| format!("/proc/net/tcp: {e}"))?;
    let Some(inode) = accepted_inode(&table, server, ours) else {
        // Not accepted yet (no inode until it is), or not by this port.
        return Ok(false);
    };
    let want = format!("socket:[{inode}]");
    for pid in group_pids(pgid)? {
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if std::fs::read_link(fd.path()).is_ok_and(|l| l.as_os_str() == want.as_str()) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// The processes of group `group`, from `/proc/<pid>/stat`.
#[cfg(target_os = "linux")]
fn group_pids(group: u32) -> Result<Vec<u32>, String> {
    let mut out = Vec::new();
    for e in std::fs::read_dir("/proc").map_err(|e| format!("/proc: {e}"))? {
        let Ok(e) = e else { continue };
        let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(e.path().join("stat")) else {
            continue;
        };
        if stat_pgrp(&stat) == Some(group) {
            out.push(pid);
        }
    }
    Ok(out)
}

/// The process group field of a `/proc/<pid>/stat` line: the third field
/// after the command name, which is in parentheses and may hold anything.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn stat_pgrp(stat: &str) -> Option<u32> {
    let rest = &stat[stat.rfind(')')? + 1..];
    rest.split_whitespace().nth(2)?.parse().ok()
}

/// The inode of the established socket whose local end is `server` and
/// remote end `ours`, from a `/proc/net/tcp` table; `None` when there is
/// none, or it has no inode yet (not accepted).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn accepted_inode(table: &str, server: SocketAddrV4, ours: SocketAddrV4) -> Option<u64> {
    const ESTABLISHED: &str = "01";
    table.lines().skip(1).find_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        let (local, remote, state, inode) = (f.get(1)?, f.get(2)?, f.get(3)?, f.get(9)?);
        (*state == ESTABLISHED && proc_addr(local)? == server && proc_addr(remote)? == ours)
            .then(|| inode.parse().ok())
            .flatten()
            .filter(|i| *i != 0)
    })
}

/// A `/proc/net/tcp` address: the IPv4 address as the kernel's `%08X` of
/// its bytes in memory order, `:`, the port in hex.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn proc_addr(s: &str) -> Option<SocketAddrV4> {
    let (ip, port) = s.split_once(':')?;
    if ip.len() != 8 || port.len() != 4 {
        return None;
    }
    let ip = u32::from_str_radix(ip, 16).ok()?;
    let port = u16::from_str_radix(port, 16).ok()?;
    Some(SocketAddrV4::new(Ipv4Addr::from(ip.to_ne_bytes()), port))
}

#[cfg(target_os = "macos")]
fn group_holds_accepted(
    reader: &Reader,
    pgid: u32,
    server: SocketAddrV4,
    ours: SocketAddrV4,
) -> Result<bool, String> {
    use std::io::Read as _;
    let lsof = reader.lsof.display();
    let mut child = std::process::Command::new(&reader.lsof)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        // -b: no kernel calls that may block; -w: no warnings about it.
        .args(["-b", "-nP", "-w", "-a", "-g", &pgid.to_string()])
        .arg(format!("-iTCP@{}:{}", ours.ip(), ours.port()))
        .args(["-F", "n"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("{lsof}: {e}"))?;
    let deadline = Instant::now() + reader.lsof_timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "{lsof} did not answer within {:?}",
                    reader.lsof_timeout
                ));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{lsof}: {e}"));
            }
        }
    };
    let mut text = String::new();
    if let Some(mut out) = child.stdout.take() {
        out.read_to_string(&mut text)
            .map_err(|e| format!("{lsof}: {e}"))?;
    }
    // `lsof` exits 1 when it lists nothing.
    if !status.success() && !text.is_empty() {
        return Err(format!("{lsof} failed: {status}"));
    }
    Ok(lsof_holds_accepted(&text, server, ours))
}

/// Whether `lsof -F n` output names the accepted end of the connection
/// from `ours` to `server`: `n<server>-><ours>` (the probe's own end is
/// `n<ours>-><server>`).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn lsof_holds_accepted(text: &str, server: SocketAddrV4, ours: SocketAddrV4) -> bool {
    let want = format!("n{server}->{ours}");
    text.lines().any(|l| l == want)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn group_holds_accepted(
    _reader: &Reader,
    _pgid: u32,
    _server: SocketAddrV4,
    _ours: SocketAddrV4,
) -> Result<bool, String> {
    Err("not supported on this platform".into())
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::process::{Child, Command};

    use super::*;

    /// A listener on 127.0.0.1 that accepts and holds every connection,
    /// in a thread of this process.
    fn listen() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for c in l.incoming() {
                held.push(c);
            }
        });
        port
    }

    fn own_group() -> u32 {
        u32::try_from(rustix::process::getpgrp().as_raw_nonzero().get()).unwrap()
    }

    /// A process in a group of its own: the group of a gateway that did
    /// not take the port.
    fn other_group() -> Child {
        use std::os::unix::process::CommandExt as _;
        Command::new("/bin/sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .unwrap()
    }

    /// Audit M3-09: the port is accepted when the given group holds the
    /// listener, and refused when another process does.
    #[test]
    fn the_port_must_be_the_gateways() {
        let port = listen();
        // This test process holds the listener: its group is the owner.
        check_port_owner(port, own_group(), ACCEPT_WAIT).unwrap();
        // A group that does not hold it (the gateway that lost the port).
        let mut other = other_group();
        let pgid = other.id();
        let e = check_port_owner(port, pgid, Duration::from_millis(500)).unwrap_err();
        assert!(
            matches!(e, PortOwnerError::NotTheGateway { port: p, pgid: g } if p == port && g == pgid),
            "{e}"
        );
        let _ = other.kill();
        let _ = other.wait();
    }

    /// A hung `lsof` is killed within its timeout and the check fails
    /// closed (a coded refusal in the supervisor), instead of waiting.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_hung_lsof_fails_closed_within_its_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let lsof = dir.path().join("lsof");
        crate::runtime::hermes::write_test_executable(&lsof, "#!/bin/sh\nexec /bin/sleep 30\n");
        let reader = Reader {
            lsof,
            lsof_timeout: Duration::from_millis(300),
        };
        let port = listen();
        let began = Instant::now();
        let e = check_port_owner_with(port, own_group(), ACCEPT_WAIT, &reader).unwrap_err();
        assert!(matches!(e, PortOwnerError::Unreadable { .. }), "{e}");
        assert!(
            began.elapsed() < Duration::from_secs(3),
            "{:?}",
            began.elapsed()
        );
    }

    #[test]
    fn nothing_listening_is_refused() {
        let port = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let e = check_port_owner(port, own_group(), Duration::from_millis(200)).unwrap_err();
        assert!(matches!(e, PortOwnerError::NotListening { .. }), "{e}");
        assert!(matches!(
            check_port_owner(listen(), 0, ACCEPT_WAIT).unwrap_err(),
            PortOwnerError::NotTheGateway { .. }
        ));
    }

    #[test]
    fn proc_net_tcp_rows() {
        let server = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0x4C5F);
        let ours = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0xD2A1);
        // 127.0.0.1 in memory order, as the kernel prints it on this machine.
        let lo = format!("{:08X}", u32::from_ne_bytes([127, 0, 0, 1]));
        let row = |l: &str, r: &str, st: &str, inode: &str| {
            format!(
                "   1: {l} {r} {st} 00000000:00000000 00:00000000 00000000   501        0 {inode} 1 0000000000000000 20 4 30 10 -1"
            )
        };
        let table = [
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode".to_owned(),
            // The listener itself.
            row(&format!("{lo}:4C5F"), "00000000:0000", "0A", "111"),
            // The probe's own end.
            row(&format!("{lo}:D2A1"), &format!("{lo}:4C5F"), "01", "222"),
            // The accepted end.
            row(&format!("{lo}:4C5F"), &format!("{lo}:D2A1"), "01", "333"),
        ]
        .join("\n");
        assert_eq!(accepted_inode(&table, server, ours), Some(333));
        // Not accepted yet: no inode.
        let pending = table.replace(" 333 ", " 0 ");
        assert_eq!(accepted_inode(&pending, server, ours), None);
        // Another probe.
        let other = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1);
        assert_eq!(accepted_inode(&table, server, other), None);
        assert_eq!(stat_pgrp("42 (a) b) c) S 1 4242 4242 0"), Some(4242));
        assert_eq!(stat_pgrp("no parenthesis"), None);
    }

    #[test]
    fn lsof_rows() {
        let server = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 19611);
        let ours = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 50123);
        let accepted = "p1234\nf7\nn127.0.0.1:19611->127.0.0.1:50123\n";
        assert!(lsof_holds_accepted(accepted, server, ours));
        // Only the probe's own end, or only the listener: not accepted.
        let own_end = "p99\nf3\nn127.0.0.1:50123->127.0.0.1:19611\n";
        assert!(!lsof_holds_accepted(own_end, server, ours));
        assert!(!lsof_holds_accepted(
            "p1\nf5\nn127.0.0.1:19611\n",
            server,
            ours
        ));
        assert!(!lsof_holds_accepted("", server, ours));
    }
}
