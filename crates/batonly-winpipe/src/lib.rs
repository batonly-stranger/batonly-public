//! Which process is at the other end of a Windows named pipe, and which
//! processes listen on a TCP port (#438).
//!
//! The connector talks to the Hermes gateway's control pipe
//! (`\\.\pipe\hermes-gateway-<hash>`). Before it trusts what the pipe says
//! about the gateway (`identify`: its pid), it asks Windows which process
//! created the pipe instance it is connected to, and requires the two to
//! match. That needs one Win32 call, `GetNamedPipeServerProcessId`. Before
//! it sends anything to the gateway's port, it asks Windows which
//! processes listen on that port ([`tcp_listeners`]), and before it writes
//! a byte on a connection, which process accepted it
//! ([`tcp_connections_v4`]): one more call, `GetExtendedTcpTable`. Neither has a safe binding; this crate is the
//! only place in Batonly allowed to make them. It is one of the four shipped
//! crates that may use `unsafe` (with batonly-sharing-icon,
//! batonly-mac-notices and batonly-core-wasm); every other crate that ships
//! keeps `unsafe_code = "forbid"`. `batonly-winjob` is test support only (a
//! dev-dependency, never shipped).
//!
//! It also sets and checks owner-only access lists on folders ([`acl`],
//! #20 R2, audit CN-15), which have no safe binding either.
//!
//! And it serves the connector's control pipe (#387 PR E2c, `pipe`):
//! instances made with an access list for this user only, the server's
//! check of each client's user (the token user of the process that opened
//! the client end, [`client_pid`]: no impersonation, nothing read) and the
//! client's check of the server process's user ([`server_pid`]).
//!
//! And the desktop app's "it runs" sign (#1316, `mutex`): a named mutex it
//! holds for its life ([`NamedMutex`]), which the sharing icon looks for.
//!
//! And a named event the app waits on, so the installer can ask it to close
//! (C109 #1943, `event`): the app holds it, and the installer's `stop` step
//! signals it by name ([`NamedEvent`], [`signal_event`]).
//!
//! And, for an older app that has no such event (the first rollout from the
//! pre-C109 beta, `close`): the installer ends this install's app process —
//! by its full path, not its file name — once nothing is in the way
//! ([`terminate_by_image`]) and, with a connector still in the way, asks its
//! owner, in a Retry box, to turn sharing off and close it ([`ask_retry`]).
//!
//! And the route Windows would take to an address ([`best_route`], C26:
//! the connector's lookup tool opens only what goes through the default
//! route), `GetBestRoute2`, which has no safe binding either.
//!
//! And a child that inherits exactly one handle, its input pipe
//! ([`spawn_isolated`], #1316: the sharing icon), which `std` can't start
//! yet; the command line and environment block for it are plain Rust
//! ([`cmdline`]).
//!
//! And typing that is not shown ([`console::echo_off`], C102): the
//! console's echo off while a key is typed.
//!
//! And the full name of this process's user ([`user::full_name`], C12):
//! the owner's name an invite link carries.
//!
//! On other platforms the crate holds only [`sid`]: a SID as plain bytes,
//! the same-user comparison and the pipe's access list in SDDL, which are
//! plain Rust and tested everywhere.

#[cfg(windows)]
pub mod acl;
#[cfg(windows)]
mod close;
pub mod cmdline;
#[cfg(windows)]
pub mod console;
#[cfg(windows)]
mod event;
mod image_path;
#[cfg(windows)]
mod mutex;
#[cfg(windows)]
mod pipe;
#[cfg(windows)]
pub mod profiles;
#[cfg(windows)]
mod route;
pub mod sid;
#[cfg(windows)]
mod spawn;
#[cfg(windows)]
pub mod user;
mod warning;

#[cfg(windows)]
pub use close::terminate_by_image;
#[cfg(windows)]
pub use event::{NamedEvent, signal as signal_event};
pub use image_path::app_exe_path;
#[cfg(windows)]
pub use mutex::{NamedMutex, mutex_exists};
#[cfg(windows)]
pub use pipe::{OwnerOnlyPipe, account_name, client_user, current_user, open_client, server_user};
#[cfg(windows)]
pub use route::{BestRoute, best_route};
pub use sid::{UserSid, pipe_sddl};
#[cfg(windows)]
pub use spawn::{IsolatedChild, spawn_isolated};
#[cfg(windows)]
pub use warning::{ask_retry, show_warning};
pub use warning::{installer_class, installer_image};

#[cfg(windows)]
mod imp {
    use std::os::windows::io::AsRawHandle;

    /// The pid of the process that created the server end of the named
    /// pipe `pipe` (a connected client handle).
    ///
    /// # Errors
    ///
    /// Windows's error when the handle is not a connected named pipe client.
    pub fn server_pid(pipe: &impl AsRawHandle) -> std::io::Result<u32> {
        let handle = pipe.as_raw_handle();
        let mut pid: u32 = 0;
        // SAFETY: `handle` is borrowed from `pipe`, which outlives this call,
        // so it is a valid open handle for its whole duration (Windows checks
        // that it is a named pipe and fails otherwise). `pid` is a live, owned
        // `u32` on this stack frame, the only memory Windows writes through
        // the pointer, and it is read only after the call returns.
        #[allow(unsafe_code)]
        let ok = unsafe {
            windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId(
                handle.cast(),
                &raw mut pid,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(pid)
    }

    /// The pid of the process that opened the client end of the named
    /// pipe `pipe` (a connected server instance). Only the handle is used:
    /// nothing is read from the pipe.
    ///
    /// # Errors
    ///
    /// Windows's error when the handle is not a named pipe server instance
    /// with a client.
    pub fn client_pid(pipe: &impl AsRawHandle) -> std::io::Result<u32> {
        let handle = pipe.as_raw_handle();
        let mut pid: u32 = 0;
        // SAFETY: as in `server_pid`: `handle` is borrowed from `pipe`,
        // which outlives this call; `pid` is a live `u32` on this frame,
        // the only memory Windows writes through the pointer, read after
        // the call returns.
        #[allow(unsafe_code)]
        let ok = unsafe {
            windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId(
                handle.cast(),
                &raw mut pid,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(pid)
    }
}

/// How many 32-bit words to give `GetExtendedTcpTable` after it asked for
/// `size` bytes, on the `retry`-th ask (0 first): what it asked for and an
/// eighth of that per ask so far, at least 16 words more. The table can
/// grow between the size query and the read, and by more on a busy
/// machine, so each retry leaves more room than the last.
#[cfg(any(windows, test))]
fn padded_words(size: u32, retry: u32) -> usize {
    let need = (size as usize).div_ceil(4);
    let pad = (need / 8).saturating_mul(retry as usize + 1).max(16);
    need.saturating_add(pad)
}

#[cfg(windows)]
mod listeners {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4};

    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, TCP_TABLE_CLASS, TCP_TABLE_OWNER_PID_CONNECTIONS,
        TCP_TABLE_OWNER_PID_LISTENER,
    };

    /// `AF_INET` and `AF_INET6`.
    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    /// `ERROR_INSUFFICIENT_BUFFER`.
    const TOO_SMALL: u32 = 122;
    /// Words in one `MIB_TCPROW_OWNER_PID` and one `MIB_TCP6ROW_OWNER_PID`.
    const ROW4_WORDS: usize = 6;
    const ROW6_WORDS: usize = 14;

    /// One listening TCP socket, from Windows's table.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct TcpListen {
        /// The local address it is bound to.
        pub addr: IpAddr,
        /// The local port.
        pub port: u16,
        /// The process that owns it.
        pub pid: u32,
    }

    /// One TCP connection (not a listener) over IPv4, from Windows's
    /// table: both ends and the process that owns this end.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct TcpConn {
        /// This end.
        pub local: SocketAddrV4,
        /// The other end.
        pub remote: SocketAddrV4,
        /// The process that owns this end. For a connection a listener
        /// has not accepted yet, the listener's process.
        pub pid: u32,
    }

    /// Every listening TCP socket on this machine, IPv4 and IPv6, with the
    /// process that owns it.
    ///
    /// # Errors
    ///
    /// Windows's error when either table cannot be read.
    pub fn tcp_listeners() -> std::io::Result<Vec<TcpListen>> {
        let mut out = tcp_listeners_v4()?;
        out.extend(tcp_listeners_v6()?);
        Ok(out)
    }

    /// The IPv4 listening TCP sockets, with their processes.
    ///
    /// # Errors
    ///
    /// Windows's error when the table cannot be read.
    pub fn tcp_listeners_v4() -> std::io::Result<Vec<TcpListen>> {
        Ok(parse4(&table(AF_INET, TCP_TABLE_OWNER_PID_LISTENER)?))
    }

    /// The IPv6 listening TCP sockets, with their processes.
    ///
    /// # Errors
    ///
    /// Windows's error when the table cannot be read.
    pub fn tcp_listeners_v6() -> std::io::Result<Vec<TcpListen>> {
        Ok(parse6(&table(AF_INET6, TCP_TABLE_OWNER_PID_LISTENER)?))
    }

    /// The IPv4 TCP connections (listeners excluded), each end with the
    /// process that owns it.
    ///
    /// # Errors
    ///
    /// Windows's error when the table cannot be read.
    pub fn tcp_connections_v4() -> std::io::Result<Vec<TcpConn>> {
        Ok(parse_conn4(&table(
            AF_INET,
            TCP_TABLE_OWNER_PID_CONNECTIONS,
        )?))
    }

    /// The owner-pid table `class` of family `af`, as 32-bit words.
    fn table(af: u32, class: TCP_TABLE_CLASS) -> std::io::Result<Vec<u32>> {
        let mut size: u32 = 0;
        let mut buf: Vec<u32> = Vec::new();
        // The table may grow between the size query and the read: every
        // retry pads the buffer more ([`super::padded_words`]).
        for retry in 0..8 {
            let ptr = if buf.is_empty() {
                std::ptr::null_mut()
            } else {
                buf.as_mut_ptr().cast()
            };
            // SAFETY: `ptr` is null (a size query: Windows writes only
            // `size`) or points at `buf`, an owned, 4-byte aligned buffer of
            // `buf.len() * 4` bytes, and `size` says no more than that, so
            // Windows writes inside it; `size` is a live `u32` on this stack
            // frame. Both are read only after the call returns, and `buf` is
            // not touched during it.
            #[allow(unsafe_code)]
            let rc = unsafe { GetExtendedTcpTable(ptr, &raw mut size, 0, af, class, 0) };
            match rc {
                0 if !buf.is_empty() => return Ok(buf),
                0 => return Ok(vec![0]),
                TOO_SMALL => {
                    let words = super::padded_words(size, retry);
                    buf = vec![0; words];
                    size = u32::try_from(words * 4).unwrap_or(u32::MAX);
                }
                #[allow(clippy::cast_possible_wrap)]
                e => return Err(std::io::Error::from_raw_os_error(e as i32)),
            }
        }
        Err(std::io::Error::other("the TCP table kept growing"))
    }

    /// The port in a row: network byte order in the low 16 bits.
    fn port(w: u32) -> u16 {
        let b = w.to_ne_bytes();
        u16::from_be_bytes([b[0], b[1]])
    }

    /// Rows of `n` words each, after the leading count, as far as the
    /// buffer holds them.
    fn rows(buf: &[u32], words: usize) -> impl Iterator<Item = &[u32]> {
        let n = buf.first().map_or(0, |n| *n as usize);
        buf.get(1..).unwrap_or_default().chunks_exact(words).take(n)
    }

    /// An IPv4 address and port as a row holds them.
    fn addr4(addr: u32, port_word: u32) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::from(addr.to_ne_bytes()), port(port_word))
    }

    /// `MIB_TCPTABLE_OWNER_PID`, connections.
    pub(super) fn parse_conn4(buf: &[u32]) -> Vec<TcpConn> {
        rows(buf, ROW4_WORDS)
            .map(|r| TcpConn {
                local: addr4(r[1], r[2]),
                remote: addr4(r[3], r[4]),
                pid: r[5],
            })
            .collect()
    }

    /// `MIB_TCPTABLE_OWNER_PID`.
    pub(super) fn parse4(buf: &[u32]) -> Vec<TcpListen> {
        rows(buf, ROW4_WORDS)
            .map(|r| TcpListen {
                addr: IpAddr::V4(Ipv4Addr::from(r[1].to_ne_bytes())),
                port: port(r[2]),
                pid: r[5],
            })
            .collect()
    }

    /// `MIB_TCP6TABLE_OWNER_PID`.
    pub(super) fn parse6(buf: &[u32]) -> Vec<TcpListen> {
        rows(buf, ROW6_WORDS)
            .map(|r| {
                let mut a = [0u8; 16];
                for (i, w) in r[..4].iter().enumerate() {
                    a[i * 4..i * 4 + 4].copy_from_slice(&w.to_ne_bytes());
                }
                TcpListen {
                    addr: IpAddr::V6(Ipv6Addr::from(a)),
                    port: port(r[5]),
                    pid: r[13],
                }
            })
            .collect()
    }
}

#[cfg(windows)]
pub use imp::{client_pid, server_pid};
#[cfg(windows)]
pub use listeners::{
    TcpConn, TcpListen, tcp_connections_v4, tcp_listeners, tcp_listeners_v4, tcp_listeners_v6,
};

#[cfg(test)]
mod padding_tests {
    use super::padded_words;

    /// The table buffer is what Windows asked for and a share of it that
    /// grows with every retry, never less than a few rows more.
    #[test]
    fn every_retry_pads_the_table_buffer_more() {
        // 4000 bytes asked: 1000 words, and an eighth more per ask.
        assert_eq!(padded_words(4000, 0), 1125);
        assert_eq!(padded_words(4000, 1), 1250);
        assert_eq!(padded_words(4000, 7), 2000);
        // A size that is not whole words rounds up.
        assert_eq!(padded_words(4001, 0), 1001 + 125);
        // A small or empty table still gets room for a few more rows.
        assert_eq!(padded_words(0, 0), 16);
        assert_eq!(padded_words(40, 3), 10 + 16);
        for size in [0, 24, 4000, 1 << 20, u32::MAX] {
            let need = (size as usize).div_ceil(4);
            let mut last = need;
            for retry in 0..8 {
                let words = padded_words(size, retry);
                assert!(words >= need + 16, "{size} {retry}");
                assert!(words >= last, "{size} {retry}");
                last = words;
            }
        }
    }
}

#[cfg(test)]
mod child {
    //! A listener in a process of its own, for the table tests: this test
    //! binary run again for one test (a "child half"), which listens, says
    //! so on a `READY <pid> <port>` line and waits until its stdin closes.
    //! The halves do nothing in a normal test run. Nothing here is
    //! Windows-only, so the handshake is tested on every platform.

    use std::io::BufRead as _;
    use std::time::Duration;

    /// The variable that makes a child half listen: the port (0: any free
    /// port).
    pub(crate) const PORT: &str = "BATONLY_WINPIPE_TEST_CHILD_PORT";

    /// How long a parent waits for its child's `READY` line: generous, a
    /// loaded machine takes long to start a process.
    pub(crate) const READY_WITHIN: Duration = Duration::from_secs(60);

    /// The pid and port of a `READY <pid> <port>` line, wherever on the
    /// line it stands (the test harness may print the test's name before
    /// it on the same line); `None` for any other line.
    pub(crate) fn ready(line: &str) -> Option<(u32, u16)> {
        let (_, rest) = line.split_once("READY ")?;
        let mut words = rest.split_whitespace();
        Some((words.next()?.parse().ok()?, words.next()?.parse().ok()?))
    }

    /// In a child half: the port the variable names; `None` in a normal
    /// test run.
    pub(crate) fn asked_port() -> Option<u16> {
        std::env::var(PORT).ok()?.parse().ok()
    }

    /// In a child half that listens on `port`: say so, then wait until the
    /// parent closes stdin (or is gone).
    pub(crate) fn serve(port: u16) {
        println!("READY {} {port}", std::process::id());
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
    }

    /// A running child half. Dropping it ends the child, on every path:
    /// its stdin is closed, it is killed and it is reaped.
    pub(crate) struct Listening {
        child: std::process::Child,
        /// The pid the child reported.
        pub(crate) pid: u32,
        /// The port it listens on.
        pub(crate) port: u16,
    }

    impl Drop for Listening {
        fn drop(&mut self) {
            drop(self.child.stdin.take());
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    /// Run the test `half` of this binary in a process of its own, asked
    /// for `port`, with `extra` arguments for the test harness, and wait
    /// up to `within` for its `READY` line.
    ///
    /// # Errors
    ///
    /// The child could not be started, ended without the line, or did not
    /// print it in time; it is killed and reaped before this returns.
    pub(crate) fn spawn(
        half: &str,
        port: &str,
        extra: &[&str],
        within: Duration,
    ) -> Result<Listening, String> {
        let mut child =
            std::process::Command::new(std::env::current_exe().map_err(|e| e.to_string())?)
                .args(["--exact", half, "--nocapture"])
                .args(extra)
                .env(PORT, port)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .map_err(|e| e.to_string())?;
        let out = child.stdout.take();
        // Under the guard from here on.
        let mut child = Listening {
            child,
            pid: 0,
            port: 0,
        };
        let out = out.ok_or("the child has no stdout")?;
        let (found, line) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            // Read to the end, so the child never waits on a full pipe.
            for l in std::io::BufReader::new(out).lines().map_while(Result::ok) {
                if let Some(said) = ready(&l) {
                    let _ = found.send(said);
                }
            }
        });
        match line.recv_timeout(within) {
            Ok((pid, port)) => {
                child.pid = pid;
                child.port = port;
                Ok(child)
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                Err(format!("{half} did not say READY within {within:?}"))
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                Err(format!("{half} ended without saying READY"))
            }
        }
    }

    /// The `READY` line is found alone on its line and after the harness's
    /// own text; anything else is not one.
    #[test]
    fn the_ready_line_is_found_wherever_it_stands() {
        assert_eq!(ready("READY 4242 19900"), Some((4242, 19900)));
        assert_eq!(
            ready("test child::a_listener_in_a_child_process ... READY 4242 19900"),
            Some((4242, 19900))
        );
        assert_eq!(ready("READY 4242 19900 and more"), Some((4242, 19900)));
        for other in [
            "",
            "running 1 test",
            "READY",
            "READY 4242",
            "READY x 19900",
            "READY 4242 70000",
            "ready 4242 19900",
        ] {
            assert_eq!(ready(other), None, "{other:?}");
        }
    }

    /// A child half that runs everywhere: listen on the port the variable
    /// names. With the value `silent` it says nothing and only waits.
    #[test]
    fn a_listener_in_a_child_process() {
        if std::env::var(PORT).as_deref() == Ok("silent") {
            let mut line = String::new();
            let _ = std::io::stdin().read_line(&mut line);
            return;
        }
        let Some(port) = asked_port() else {
            return;
        };
        let l = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
        serve(l.local_addr().unwrap().port());
    }

    /// The handshake the Windows table tests rely on, on every platform:
    /// the parent learns the child's pid and port whether or not the
    /// harness prints the test's name before the line (it does with one
    /// test thread), the child listens, and dropping the guard ends it.
    #[test]
    fn a_child_half_reports_its_process_and_port() {
        const HALF: &str = "child::a_listener_in_a_child_process";
        for extra in [&[][..], &["--test-threads=1"][..]] {
            let child = spawn(HALF, "0", extra, READY_WITHIN).unwrap();
            assert_eq!(child.pid, child.child.id(), "{extra:?}");
            let port = child.port;
            assert_ne!(port, 0);
            std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            drop(child);
            assert!(
                std::net::TcpStream::connect(("127.0.0.1", port)).is_err(),
                "the child is gone with its guard"
            );
        }
    }

    /// A child that never reports fails its parent in bounded time, and one
    /// that ends without reporting fails it at once; neither is waited for
    /// for ever.
    #[test]
    fn a_child_half_that_does_not_report_is_an_error() {
        const HALF: &str = "child::a_listener_in_a_child_process";
        let waited = spawn(HALF, "silent", &[], Duration::from_millis(300))
            .err()
            .expect("a silent child is an error");
        assert!(waited.contains("did not say READY"), "{waited}");
        // Not a port: the half returns at once, as in a normal test run.
        let ended = spawn(HALF, "none", &[], READY_WITHIN)
            .err()
            .expect("a child that ends is an error");
        assert!(ended.contains("ended without"), "{ended}");
    }
}

#[cfg(all(test, windows))]
mod tests {
    use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};

    #[tokio::test]
    async fn the_server_of_a_pipe_this_process_created_is_this_process() {
        let name = format!(r"\\.\pipe\batonly-winpipe-test-{}", std::process::id());
        let _server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&name)
            .unwrap();
        let client = ClientOptions::new().open(&name).unwrap();
        assert_eq!(super::server_pid(&client).unwrap(), std::process::id());
    }

    #[tokio::test]
    async fn the_client_of_a_pipe_this_process_opened_is_this_process() {
        let name = format!(
            r"\\.\pipe\batonly-winpipe-test-client-{}",
            std::process::id()
        );
        let server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&name)
            .unwrap();
        let _client = ClientOptions::new().open(&name).unwrap();
        server.connect().await.unwrap();
        assert_eq!(super::client_pid(&server).unwrap(), std::process::id());
    }

    #[test]
    fn a_socket_this_process_listens_on_is_in_the_table() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let found = super::tcp_listeners().unwrap();
        assert!(
            found.iter().any(|t| t.port == port
                && t.pid == std::process::id()
                && t.addr == std::net::IpAddr::from([127, 0, 0, 1])),
            "{found:?}"
        );
        let l6 = std::net::TcpListener::bind("[::1]:0").unwrap();
        let port6 = l6.local_addr().unwrap().port();
        assert!(
            super::tcp_listeners()
                .unwrap()
                .iter()
                .any(|t| t.port == port6 && t.pid == std::process::id() && t.addr.is_ipv6())
        );
        drop(l);
        assert!(
            !super::tcp_listeners()
                .unwrap()
                .iter()
                .any(|t| t.port == port && t.pid == std::process::id())
        );
    }

    /// A listener on `port` (0: any free port), as the next test opens in
    /// two processes.
    fn listener_on(port: u16) -> std::io::Result<tokio::net::TcpListener> {
        let s = tokio::net::TcpSocket::new_v4()?;
        s.set_reuseaddr(true)?;
        s.bind(std::net::SocketAddr::from(([127, 0, 0, 1], port)))?;
        s.listen(16)
    }

    /// The child half of the next test ([`crate::child`]): a
    /// [`listener_on`] on the port the variable names.
    #[tokio::test]
    async fn a_second_listener_in_a_child_process() {
        let Some(port) = crate::child::asked_port() else {
            return;
        };
        let l = listener_on(port).unwrap();
        crate::child::serve(l.local_addr().unwrap().port());
    }

    /// hermes-NEW-1: the listener table shows every process that listens
    /// on a port, each with its pid.
    #[tokio::test]
    async fn every_listener_on_a_port_shows_in_the_table_with_its_process() {
        let l = listener_on(0).unwrap();
        let port = l.local_addr().unwrap().port();
        let child = crate::child::spawn(
            "tests::a_second_listener_in_a_child_process",
            &port.to_string(),
            &[],
            crate::child::READY_WITHIN,
        )
        .unwrap();
        assert_eq!(child.port, port);
        let pids: Vec<u32> = super::tcp_listeners_v4()
            .unwrap()
            .into_iter()
            .filter(|t| t.port == port)
            .map(|t| t.pid)
            .collect();
        let child_pid = child.pid;
        drop(child);
        assert!(pids.contains(&std::process::id()), "{pids:?}");
        assert!(pids.contains(&child_pid), "{pids:?}");
    }

    /// #573: one process with two listeners on a port shows two rows under
    /// its one pid (the connector's port rule reads that as shared, even
    /// with the gateway's pid). Windows-only: it needs the OS table.
    #[tokio::test]
    async fn one_process_with_two_listeners_on_a_port_shows_two_rows() {
        let first = listener_on(0).unwrap();
        let port = first.local_addr().unwrap().port();
        let second = listener_on(port).unwrap();
        let rows: Vec<u32> = super::tcp_listeners_v4()
            .unwrap()
            .into_iter()
            .filter(|t| t.port == port)
            .map(|t| t.pid)
            .collect();
        drop((first, second));
        assert_eq!(rows, vec![std::process::id(); 2], "{rows:?}");
    }

    /// hermes-NEW-1: a connection this process makes to a listener in
    /// another process shows, in the connection table, that process as the
    /// owner of the listening end (it has not accepted the connection), and
    /// this process as the owner of its own end.
    #[test]
    fn a_connection_to_another_process_shows_that_process() {
        let child = crate::child::spawn(
            "child::a_listener_in_a_child_process",
            "0",
            &[],
            crate::child::READY_WITHIN,
        )
        .unwrap();
        let server = std::net::SocketAddr::from(([127, 0, 0, 1], child.port));
        let c = std::net::TcpStream::connect(server).unwrap();
        let ours = c.local_addr().unwrap();
        let rows = super::tcp_connections_v4().unwrap();
        let child_pid = child.pid;
        drop(child);
        let far = rows
            .iter()
            .find(|r| {
                std::net::SocketAddr::V4(r.local) == server
                    && std::net::SocketAddr::V4(r.remote) == ours
            })
            .unwrap_or_else(|| panic!("no row for the listening end: {rows:?}"));
        assert_eq!(
            far.pid, child_pid,
            "the listener's process owns the far end"
        );
        let near = rows
            .iter()
            .find(|r| {
                std::net::SocketAddr::V4(r.local) == ours
                    && std::net::SocketAddr::V4(r.remote) == server
            })
            .unwrap_or_else(|| panic!("no row for this end: {rows:?}"));
        assert_eq!(near.pid, std::process::id());
    }

    /// A connection a listener has not accepted yet is in the connection
    /// table, its listener's end owned by the listener's process.
    #[tokio::test]
    async fn a_connection_shows_who_owns_its_listening_end() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let server = l.local_addr().unwrap();
        let c = std::net::TcpStream::connect(server).unwrap();
        let ours = c.local_addr().unwrap();
        let rows = super::tcp_connections_v4().unwrap();
        let theirs = rows
            .iter()
            .find(|r| {
                std::net::SocketAddr::V4(r.local) == server
                    && std::net::SocketAddr::V4(r.remote) == ours
            })
            .unwrap_or_else(|| panic!("no row for the listening end: {rows:?}"));
        assert_eq!(theirs.pid, std::process::id());
        assert!(
            rows.iter()
                .any(|r| std::net::SocketAddr::V4(r.local) == ours)
        );
    }

    #[test]
    fn rows_are_read_as_windows_lays_them_out() {
        // Port 19900 (0x4dbc) in network byte order, 127.0.0.1, pid 42.
        let port = u32::from_ne_bytes([0x4d, 0xbc, 0, 0]);
        let addr = u32::from_ne_bytes([127, 0, 0, 1]);
        let v4 = [1, 2, addr, port, 0, 0, 42];
        assert_eq!(
            super::listeners::parse4(&v4),
            vec![super::TcpListen {
                addr: std::net::IpAddr::from([127, 0, 0, 1]),
                port: 19900,
                pid: 42
            }]
        );
        // A count larger than the rows the buffer holds reads what is there.
        assert_eq!(
            super::listeners::parse4(&[5, 2, addr, port, 0, 0, 42]).len(),
            1
        );
        assert_eq!(super::listeners::parse4(&[]), Vec::new());
        let one = u32::from_ne_bytes([0, 0, 0, 1]);
        let v6 = [1, 0, 0, 0, one, 0, port, 0, 0, 0, 0, 0, 0, 2, 7];
        let got = super::listeners::parse6(&v6);
        assert_eq!(got.len(), 1);
        assert_eq!(
            got[0].addr,
            std::net::IpAddr::from(std::net::Ipv6Addr::LOCALHOST)
        );
        assert_eq!((got[0].port, got[0].pid), (19900, 7));
        // A connection row: 127.0.0.1:19900 to 127.0.0.1:50000, pid 9.
        let far = u32::from_ne_bytes([0xc3, 0x50, 0, 0]);
        let conns = super::listeners::parse_conn4(&[1, 5, addr, port, addr, far, 9]);
        assert_eq!(
            conns,
            vec![super::TcpConn {
                local: std::net::SocketAddrV4::new([127, 0, 0, 1].into(), 19900),
                remote: std::net::SocketAddrV4::new([127, 0, 0, 1].into(), 50000),
                pid: 9
            }]
        );
    }

    #[test]
    fn a_handle_that_is_not_a_pipe_is_an_error() {
        let file = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
        assert!(super::server_pid(&file).is_err());
    }
}
