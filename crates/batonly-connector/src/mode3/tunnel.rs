//! B's local end of the tunnel (§ 7.5), `tunnel attach`, and the wrapper's
//! refusing fallback.
//!
//! - `batonly-connector tunnel attach <attempt>` is the master's
//!   `ProxyCommand` (the program is the connector's own executable, which
//!   the connector writes into the master's config). It reads and deletes
//!   the master's token file, connects to the attempt's attach socket (a
//!   Unix socket in the `0700` socket directory; there is no TCP listener),
//!   presents the token, and then copies its stdin and stdout to and from
//!   the socket.
//! - The connector's [`AttachServer`] listens on that socket. It accepts only
//!   this user's processes, only the token of the master it is expecting
//!   (each token once), and only **one live connection per attempt**; it
//!   then opens connection `conn` of the attempt's stream through a
//!   [`TunnelTransport`] and splices the two, counting the bytes in each
//!   direction against the attempt's `[mode3] max_stream_bytes` (§ 7.7,
//!   audit M3-07): past it, the connection is closed, no later master is
//!   admitted, and the supervisor ends the attempt
//!   ([`AttachEvent::LimitExceeded`]).
//! - [`REFUSE_PROXY_COMMAND`] is the wrapper's refusing `ProxyCommand`
//!   (§ 7.3): `/bin/sh` printing an error and failing, so a runtime
//!   call without a live master fails instead of opening a second
//!   connection (§ 7.3), and no program a record or an install directory
//!   could name ever runs.

use std::io;
#[cfg(unix)]
use std::path::Path;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite};

use super::AttemptName;

/// A byte stream to the sandbox's sshd: one connection (`conn`) of the
/// attempt's stream.
pub trait TunnelStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> TunnelStream for T {}

/// Opens connection `conn` of an attempt's stream (§ 3.1). The stream crate
/// implements this over the relay; [`TcpDevTransport`] is for tests and
/// development.
///
/// Contract:
/// - `connect` returns once the connection is usable (the stream attached),
///   or fails; the caller bounds how long it waits.
/// - Reading EOF means the sandbox side closed the connection (FIN); an error
///   means it is dead (RST).
/// - Shutting down writes sends FIN. **Dropping the stream ends connection
///   `conn` for good** (RST, § 3.1): the next master uses `conn + 1`, and the
///   attach side never reuses a `conn`.
#[async_trait]
pub trait TunnelTransport: Send + Sync {
    /// Opens connection `conn` of `attempt`'s stream.
    ///
    /// # Errors
    ///
    /// The connection couldn't be opened.
    async fn connect(&self, attempt: &AttemptName, conn: u32) -> io::Result<Box<dyn TunnelStream>>;
}

/// A development transport that dials a fixed local TCP address (a test
/// sshd) for every connection. **Never for production**: it has no
/// encryption, no resume, and no notion of attempts.
#[derive(Debug, Clone)]
pub struct TcpDevTransport {
    addr: std::net::SocketAddr,
}

impl TcpDevTransport {
    /// Dials `addr` for every connection.
    #[must_use]
    pub fn new(addr: std::net::SocketAddr) -> Self {
        Self { addr }
    }
}

#[async_trait]
impl TunnelTransport for TcpDevTransport {
    async fn connect(
        &self,
        _attempt: &AttemptName,
        _conn: u32,
    ) -> io::Result<Box<dyn TunnelStream>> {
        let s = tokio::net::TcpStream::connect(self.addr).await?;
        s.set_nodelay(true)?;
        Ok(Box::new(s))
    }
}

/// The first line `tunnel attach` sends: `batonly-attach-v1 <attempt> <token>`.
pub const ATTACH_HELLO: &str = "batonly-attach-v1";

/// The attach side's answer once the stream connection is open.
pub const ATTACH_OK: &str = "ok";

/// What the wrapper's fallback `ProxyCommand` prints before it fails.
pub const REFUSE_MESSAGE: &str =
    "batonly: no SSH master for this Mode 3 attempt; the tool call fails";

/// The wrapper's refusing `ProxyCommand` (§ 7.3): absolute
/// `/bin/sh`, a fixed message, exit 1. No `%`, so `ssh` expands nothing.
pub const REFUSE_PROXY_COMMAND: &str = "/bin/sh -c 'echo \"batonly: no SSH master for this Mode 3 attempt; the tool call fails\" >&2; exit 1'";

#[cfg(unix)]
pub use unix::*;

#[cfg(unix)]
mod unix {
    use std::io::{self, BufRead as _, Read as _, Write as _};
    use std::os::unix::net::UnixStream as StdUnixStream;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::Duration;

    use tokio::io::{
        AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _,
        BufReader,
    };
    use tokio::net::{UnixListener, UnixStream};
    use tokio::sync::{mpsc, oneshot};

    use super::{ATTACH_HELLO, ATTACH_OK, TunnelStream, TunnelTransport};
    use crate::mode3::registry::AttemptLookup;
    use crate::mode3::sockdir::SocketDir;
    use crate::mode3::{AttemptName, DEFAULT_MAX_STREAM_BYTES, MasterToken};

    /// How long the attach side waits for `tunnel attach`'s first line.
    const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
    /// How long the attach side waits for the stream connection to open
    /// (§ 3.4's 120 s rendezvous, plus margin).
    const CONNECT_TIMEOUT: Duration = Duration::from_secs(150);
    /// How many connections may wait in the hello phase at once.
    const MAX_PENDING: usize = 4;
    /// How long `tunnel attach` waits for the attach side's answer.
    const REPLY_TIMEOUT: Duration = Duration::from_secs(180);

    /// What the attach side reports to the master supervisor.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum AttachEvent {
        /// The master for `conn` attached and its stream connection is open.
        Attached {
            /// The connection number.
            conn: u32,
        },
        /// The live connection `conn` ended (the master exited, the stream
        /// ended, or the connector dropped it).
        Ended {
            /// The connection number.
            conn: u32,
        },
        /// The attempt's stream passed `[mode3] max_stream_bytes` in one
        /// direction on connection `conn` (§ 7.7, audit M3-07). The
        /// connection is closed ([`Self::Ended`] follows) and no later
        /// master is admitted: the attempt ends `FAILED`, and its
        /// `tunnel.close` carries `error` with the detail `limit_exceeded`.
        LimitExceeded {
            /// The connection number.
            conn: u32,
        },
    }

    struct Live {
        conn: u32,
        kill: Option<oneshot::Sender<()>>,
    }

    /// Which way bytes go through the attach side.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Dir {
        /// From B's master to A's sandbox.
        Up,
        /// From A's sandbox to B's master.
        Down,
    }

    struct State {
        expected: Option<(MasterToken, u32)>,
        live: Option<Live>,
        /// `[mode3] max_stream_bytes`: the most bytes the attempt's stream
        /// carries in each direction, over all its connections.
        limit: u64,
        /// Bytes carried so far from B to A, over all connections.
        up: u64,
        /// Bytes carried so far from A to B, over all connections.
        down: u64,
        /// The limit was reached: no master is admitted any more.
        exceeded: bool,
    }

    impl State {
        fn new(limit: u64) -> Self {
            Self {
                expected: None,
                live: None,
                limit,
                up: 0,
                down: 0,
                exceeded: false,
            }
        }

        /// Counts `n` more bytes going `dir`; `false` (and nothing counted)
        /// when they would take that direction past the limit.
        fn count(&mut self, dir: Dir, n: usize) -> bool {
            let limit = self.limit;
            let total = match dir {
                Dir::Up => &mut self.up,
                Dir::Down => &mut self.down,
            };
            if let Some(t) = total.checked_add(n as u64).filter(|t| *t <= limit) {
                *total = t;
                true
            } else {
                self.exceeded = true;
                false
            }
        }
    }

    /// The connector's end of one attempt's attach socket.
    pub struct AttachServer {
        state: Arc<Mutex<State>>,
        accept: tokio::task::JoinHandle<()>,
        path: PathBuf,
    }

    impl std::fmt::Debug for AttachServer {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("AttachServer")
                .field("path", &self.path)
                .finish_non_exhaustive()
        }
    }

    fn lock(s: &Mutex<State>) -> std::sync::MutexGuard<'_, State> {
        s.lock().unwrap_or_else(PoisonError::into_inner)
    }

    impl AttachServer {
        /// Listens on `path` (the attempt's attach socket, in its checked
        /// socket directory) for `attempt`, with the default stream limit
        /// ([`DEFAULT_MAX_STREAM_BYTES`]). Must run inside a Tokio runtime.
        ///
        /// # Errors
        ///
        /// The socket can't be bound.
        pub fn bind(
            path: &Path,
            attempt: AttemptName,
            transport: Arc<dyn TunnelTransport>,
        ) -> io::Result<(Self, mpsc::UnboundedReceiver<AttachEvent>)> {
            Self::bind_limited(path, attempt, transport, DEFAULT_MAX_STREAM_BYTES)
        }

        /// [`Self::bind`] with the attempt's `[mode3] max_stream_bytes`:
        /// the most bytes its stream carries in each direction, counted
        /// over all its connections (§ 7.7, M3-07).
        ///
        /// The attempt host binds with the connector's `[mode3]
        /// max_stream_bytes` and ends the attempt when the supervisor
        /// reports [`crate::mode3::master::SupervisorError::StreamLimit`].
        ///
        /// # Errors
        ///
        /// The socket can't be bound.
        pub fn bind_limited(
            path: &Path,
            attempt: AttemptName,
            transport: Arc<dyn TunnelTransport>,
            max_stream_bytes: u64,
        ) -> io::Result<(Self, mpsc::UnboundedReceiver<AttachEvent>)> {
            let listener = UnixListener::bind(path)?;
            let state = Arc::new(Mutex::new(State::new(max_stream_bytes)));
            let (tx, rx) = mpsc::unbounded_channel();
            let accept = tokio::spawn(accept_loop(listener, attempt, transport, state.clone(), tx));
            Ok((
                Self {
                    state,
                    accept,
                    path: path.to_owned(),
                },
                rx,
            ))
        }

        /// Expects the master for `conn`, with `token`, replacing any earlier
        /// expectation. The token is good for one connection.
        pub fn expect(&self, token: MasterToken, conn: u32) {
            lock(&self.state).expected = Some((token, conn));
        }

        /// Stops expecting a master.
        pub fn revoke(&self) {
            lock(&self.state).expected = None;
        }

        /// The live connection, if any.
        #[must_use]
        pub fn live_conn(&self) -> Option<u32> {
            lock(&self.state).live.as_ref().map(|l| l.conn)
        }

        /// The bytes the attempt's stream has carried so far, over all its
        /// connections: `(up, down)`, B to A and A to B.
        #[must_use]
        pub fn stream_bytes(&self) -> (u64, u64) {
            let st = lock(&self.state);
            (st.up, st.down)
        }

        /// Whether the stream reached `[mode3] max_stream_bytes`.
        #[must_use]
        pub fn limit_exceeded(&self) -> bool {
            lock(&self.state).exceeded
        }

        /// Ends the live connection, if any: `tunnel attach` sees EOF and
        /// exits, so its master loses its connection and exits too.
        pub fn drop_live(&self) {
            if let Some(kill) = lock(&self.state).live.as_mut().and_then(|l| l.kill.take()) {
                let _ = kill.send(());
            }
        }
    }

    impl Drop for AttachServer {
        fn drop(&mut self) {
            self.drop_live();
            self.accept.abort();
            let _ = std::fs::remove_file(&self.path);
        }
    }

    async fn accept_loop(
        listener: UnixListener,
        attempt: AttemptName,
        transport: Arc<dyn TunnelTransport>,
        state: Arc<Mutex<State>>,
        events: mpsc::UnboundedSender<AttachEvent>,
    ) {
        let pending = Arc::new(tokio::sync::Semaphore::new(MAX_PENDING));
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            // Only this user's processes; checked before taking a slot.
            let uid = rustix::process::geteuid().as_raw();
            if sock.peer_cred().ok().map(|c| c.uid()) != Some(uid) {
                continue;
            }
            // At most MAX_PENDING connections may sit in the hello phase;
            // more are closed at once.
            let Ok(permit) = pending.clone().try_acquire_owned() else {
                continue;
            };
            tokio::spawn(serve(
                permit,
                sock,
                attempt.clone(),
                transport.clone(),
                state.clone(),
                events.clone(),
            ));
        }
    }

    /// Reads and checks the first line; on success the connection is the
    /// attempt's live one, for the returned `conn`.
    async fn admit(
        reader: &mut BufReader<UnixStream>,
        attempt: &AttemptName,
        state: &Mutex<State>,
    ) -> Option<(u32, oneshot::Receiver<()>)> {
        let mut line = Vec::new();
        let mut limited = (&mut *reader).take(256);
        tokio::time::timeout(HELLO_TIMEOUT, limited.read_until(b'\n', &mut line))
            .await
            .ok()?
            .ok()?;
        let line = std::str::from_utf8(&line).ok()?.strip_suffix('\n')?;
        let mut parts = line.split(' ');
        let (Some(ATTACH_HELLO), Some(a), Some(t), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return None;
        };
        if a != attempt.as_str() {
            return None;
        }
        let mut st = lock(state);
        if st.live.is_some() || st.exceeded {
            return None;
        }
        let (token, conn) = st.expected.as_ref()?;
        if !token.matches(t) {
            return None;
        }
        let conn = *conn;
        st.expected = None;
        let (kill, killed) = oneshot::channel();
        st.live = Some(Live {
            conn,
            kill: Some(kill),
        });
        Some((conn, killed))
    }

    async fn serve(
        permit: tokio::sync::OwnedSemaphorePermit,
        sock: UnixStream,
        attempt: AttemptName,
        transport: Arc<dyn TunnelTransport>,
        state: Arc<Mutex<State>>,
        events: mpsc::UnboundedSender<AttachEvent>,
    ) {
        let mut reader = BufReader::new(sock);
        let admitted = admit(&mut reader, &attempt, &state).await;
        drop(permit);
        let Some((conn, mut killed)) = admitted else {
            return;
        };
        let opened = tokio::select! {
            r = tokio::time::timeout(CONNECT_TIMEOUT, transport.connect(&attempt, conn)) => r.ok().and_then(Result::ok),
            _ = &mut killed => None,
        };
        if let Some(stream) = opened {
            let mut sock = reader;
            if sock
                .write_all(format!("{ATTACH_OK}\n").as_bytes())
                .await
                .is_ok()
            {
                let _ = events.send(AttachEvent::Attached { conn });
                let exceeded = tokio::select! {
                    end = splice_counted(sock, stream, &state) => end == Spliced::Exceeded,
                    _ = &mut killed => false,
                };
                if exceeded {
                    let limit = lock(&state).limit;
                    batonly_core::elog!(
                        "mode3: attempt {attempt}: the stream reached [mode3] max_stream_bytes ({limit} bytes in one direction); connection {conn} is closed and the attempt ends"
                    );
                    let _ = events.send(AttachEvent::LimitExceeded { conn });
                }
            }
            // Dropping the stream (in `splice_counted`, or here when it
            // was never spliced) ends connection `conn` for good.
        }
        {
            let mut st = lock(&state);
            if st.live.as_ref().is_some_and(|l| l.conn == conn) {
                st.live = None;
            }
        }
        let _ = events.send(AttachEvent::Ended { conn });
    }

    /// How a splice ended.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Spliced {
        /// Both directions ended, or one failed.
        Ended,
        /// A direction would have passed the attempt's stream limit.
        Exceeded,
    }

    /// How one direction of a splice ended.
    enum Pumped {
        Eof,
        Failed,
        Exceeded,
    }

    /// Copies `from` to `to`, counting every chunk against the attempt's
    /// limit for `dir` before it is written: a chunk that would pass the
    /// limit is not written. At EOF it shuts `to` down for writing.
    async fn pump<R, W>(mut from: R, mut to: W, state: &Mutex<State>, dir: Dir) -> Pumped
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = match from.read(&mut buf).await {
                Ok(0) => {
                    let _ = to.shutdown().await;
                    return Pumped::Eof;
                }
                Ok(n) => n,
                Err(_) => return Pumped::Failed,
            };
            if !lock(state).count(dir, n) {
                return Pumped::Exceeded;
            }
            if to.write_all(&buf[..n]).await.is_err() || to.flush().await.is_err() {
                return Pumped::Failed;
            }
        }
    }

    /// Splices the master's socket and the stream connection in both
    /// directions, as `copy_bidirectional` does (an EOF one way shuts the
    /// other end down for writing, and the other way keeps going), counting
    /// the bytes against the attempt's limit. Both are dropped on return.
    async fn splice_counted(
        sock: BufReader<UnixStream>,
        stream: Box<dyn TunnelStream>,
        state: &Mutex<State>,
    ) -> Spliced {
        let (sock_r, sock_w) = tokio::io::split(sock);
        let (stream_r, stream_w) = tokio::io::split(stream);
        let up = pump(sock_r, stream_w, state, Dir::Up);
        let down = pump(stream_r, sock_w, state, Dir::Down);
        tokio::pin!(up, down);
        let (mut up_done, mut down_done) = (false, false);
        while !(up_done && down_done) {
            let pumped = tokio::select! {
                p = &mut up, if !up_done => {
                    up_done = true;
                    p
                }
                p = &mut down, if !down_done => {
                    down_done = true;
                    p
                }
            };
            match pumped {
                Pumped::Eof => {}
                Pumped::Failed => return Spliced::Ended,
                Pumped::Exceeded => return Spliced::Exceeded,
            }
        }
        Spliced::Ended
    }

    /// The master's token file in the socket directory. The connector writes
    /// it (`0600`) before starting the master; `tunnel attach` reads and
    /// deletes it, so the token is never on a command line.
    pub const TOKEN_FILE: &str = "tok";

    /// Writes the token file for the next master, replacing any old one.
    ///
    /// # Errors
    ///
    /// The file can't be written.
    pub fn write_token(dir: &SocketDir, token: &MasterToken) -> io::Result<()> {
        use std::os::unix::fs::OpenOptionsExt as _;
        let p = dir.path().join(TOKEN_FILE);
        let _ = std::fs::remove_file(&p);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&p)?;
        f.write_all(token.as_str().as_bytes())
    }

    /// Reads and deletes the token file.
    ///
    /// # Errors
    ///
    /// It is missing, unsafe or malformed.
    pub fn take_token(dir: &SocketDir) -> io::Result<MasterToken> {
        use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
        let p = dir.path().join(TOKEN_FILE);
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&p)?;
        let _ = std::fs::remove_file(&p);
        let m = f.metadata()?;
        if !m.is_file() || m.uid() != rustix::process::geteuid().as_raw() || m.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unsafe token file",
            ));
        }
        let mut text = String::new();
        (&mut f).take(128).read_to_string(&mut text)?;
        MasterToken::parse(text.trim_end())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad token file"))
    }

    /// `batonly-connector tunnel attach <attempt>`: the master's
    /// `ProxyCommand`. Returns the exit code.
    #[must_use]
    pub fn attach_main(lookup: &dyn AttemptLookup, attempt: &str) -> i32 {
        match attach(lookup, attempt) {
            Ok(()) => 0,
            Err(e) => {
                batonly_core::elog!("batonly: tunnel attach: {e}");
                1
            }
        }
    }

    fn attach(lookup: &dyn AttemptLookup, attempt: &str) -> io::Result<()> {
        let invalid = |m: &str| io::Error::new(io::ErrorKind::InvalidInput, m.to_owned());
        let attempt = AttemptName::new(attempt).map_err(|_| invalid("bad attempt name"))?;
        let live = lookup
            .live(&attempt)?
            .ok_or_else(|| invalid("the attempt is not running"))?;
        let dir = crate::mode3::trust::check_socket_dir(&live.socket_dir)?;
        let token = take_token(&dir)?;
        let mut sock = StdUnixStream::connect(dir.attach_socket())?;
        sock.write_all(format!("{ATTACH_HELLO} {attempt} {}\n", token.as_str()).as_bytes())?;
        sock.set_read_timeout(Some(REPLY_TIMEOUT))?;
        let mut reply = Vec::new();
        io::BufReader::new((&sock).take(16)).read_until(b'\n', &mut reply)?;
        if reply != format!("{ATTACH_OK}\n").as_bytes() {
            return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "refused"));
        }
        sock.set_read_timeout(None)?;
        splice_stdio(sock)
    }

    /// Copies stdin to `sock` and `sock` to stdout until either direction
    /// ends. SSH needs no half-close: when one side is gone, the connection is.
    fn splice_stdio(sock: StdUnixStream) -> io::Result<()> {
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let mut up = sock.try_clone()?;
        let tx = done_tx.clone();
        std::thread::spawn(move || {
            let _ = io::copy(&mut io::stdin().lock(), &mut up);
            let _ = up.shutdown(std::net::Shutdown::Write);
            let _ = tx.send(());
        });
        let mut down = sock;
        std::thread::spawn(move || {
            let mut out = io::stdout().lock();
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                match down.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if out.write_all(&buf[..n]).and_then(|()| out.flush()).is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = done_tx.send(());
        });
        let _ = done_rx.recv();
        Ok(())
    }

    #[cfg(test)]
    mod count_tests {
        use super::{Dir, State};

        /// Audit M3-07: exactly the limit is carried; one byte more is not,
        /// and nothing of a refused chunk is counted.
        #[test]
        fn the_limit_is_inclusive() {
            let mut st = State::new(10);
            assert!(st.count(Dir::Up, 10));
            assert!(!st.exceeded);
            assert!(!st.count(Dir::Up, 1));
            assert!(st.exceeded);
            assert_eq!(st.up, 10);
            let mut st = State::new(10);
            assert!(!st.count(Dir::Down, 11));
            assert_eq!(st.down, 0);
            let mut st = State::new(10);
            assert!(st.count(Dir::Down, 4) && st.count(Dir::Down, 6));
            assert!(st.count(Dir::Up, 10), "each direction has its own limit");
            assert!(!st.count(Dir::Down, 1));
        }
    }
}

/// `tunnel attach` on a platform without Mode 3 B.
#[cfg(not(unix))]
#[must_use]
pub fn attach_main(_lookup: &dyn super::registry::AttemptLookup, _attempt: &str) -> i32 {
    eprintln!("batonly: tunnel attach: Mode 3 is not available on this platform");
    1
}

/// Checks that `path` is short enough for a Unix socket on macOS, with
/// `ssh`'s temporary suffix.
#[cfg(unix)]
#[must_use]
pub fn socket_path_fits(path: &Path) -> bool {
    path.as_os_str().len() + super::sockdir::SSH_TEMP_SUFFIX < super::sockdir::SUN_PATH_MAX
}

#[cfg(all(test, unix))]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::net::UnixStream;

    use super::*;
    use crate::mode3::MasterToken;
    use crate::mode3::sockdir::SocketDir;

    /// An in-memory transport: each connection is a duplex pipe whose far
    /// end echoes.
    #[derive(Default)]
    struct Echo {
        connects: AtomicU32,
        last_conn: AtomicU32,
    }

    #[async_trait]
    impl TunnelTransport for Echo {
        async fn connect(&self, _a: &AttemptName, conn: u32) -> io::Result<Box<dyn TunnelStream>> {
            self.connects.fetch_add(1, Ordering::SeqCst);
            self.last_conn.store(conn, Ordering::SeqCst);
            let (near, mut far) = tokio::io::duplex(1024);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = far.read(&mut buf).await {
                    if n == 0 || far.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
            Ok(Box::new(near))
        }
    }

    async fn hello(path: &Path, attempt: &str, token: &str) -> Option<BufReader<UnixStream>> {
        let mut s = BufReader::new(UnixStream::connect(path).await.ok()?);
        s.get_mut()
            .write_all(format!("{ATTACH_HELLO} {attempt} {token}\n").as_bytes())
            .await
            .ok()?;
        let mut line = String::new();
        s.read_line(&mut line).await.ok()?;
        (line == "ok\n").then_some(s)
    }

    #[tokio::test]
    async fn one_live_connection_with_the_expected_token_once() {
        let dir = SocketDir::create().unwrap();
        let attempt = AttemptName::new("abc").unwrap();
        let echo = Arc::new(Echo::default());
        let (server, mut events) =
            AttachServer::bind(&dir.attach_socket(), attempt, echo.clone()).unwrap();
        let sock = dir.attach_socket();
        let t = MasterToken::generate();

        // Nothing expected yet.
        assert!(hello(&sock, "abc", t.as_str()).await.is_none());
        server.expect(t.clone(), 7);
        // Wrong token, wrong attempt, malformed.
        assert!(
            hello(&sock, "abc", MasterToken::generate().as_str())
                .await
                .is_none()
        );
        assert!(hello(&sock, "xyz", t.as_str()).await.is_none());
        assert!(hello(&sock, "abc", "").await.is_none());
        // The right one.
        let mut live = hello(&sock, "abc", t.as_str()).await.unwrap();
        assert_eq!(events.recv().await, Some(AttachEvent::Attached { conn: 7 }));
        assert_eq!(echo.last_conn.load(Ordering::SeqCst), 7);
        assert_eq!(server.live_conn(), Some(7));
        live.get_mut().write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        live.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        // The token was good once, and a second connection is refused even
        // with a fresh token while the first is live.
        assert!(hello(&sock, "abc", t.as_str()).await.is_none());
        let t2 = MasterToken::generate();
        server.expect(t2.clone(), 8);
        assert!(hello(&sock, "abc", t2.as_str()).await.is_none());
        assert_eq!(echo.connects.load(Ordering::SeqCst), 1);
        // Dropping the live connection ends it.
        server.drop_live();
        assert_eq!(events.recv().await, Some(AttachEvent::Ended { conn: 7 }));
        let mut rest = Vec::new();
        live.read_to_end(&mut rest).await.unwrap();
        assert_eq!(server.live_conn(), None);
        // Now the next master can attach.
        server.expect(t2.clone(), 8);
        let live2 = hello(&sock, "abc", t2.as_str()).await.unwrap();
        assert_eq!(events.recv().await, Some(AttachEvent::Attached { conn: 8 }));
        drop(live2);
        assert_eq!(events.recv().await, Some(AttachEvent::Ended { conn: 8 }));
        drop(server);
        assert!(!sock.exists());
        dir.remove().unwrap();
    }

    /// A transport whose far end answers every byte it reads with
    /// `factor` bytes, so the downward direction grows faster than the
    /// upward one.
    struct Amplify {
        factor: usize,
    }

    #[async_trait]
    impl TunnelTransport for Amplify {
        async fn connect(&self, _a: &AttemptName, _c: u32) -> io::Result<Box<dyn TunnelStream>> {
            let (near, mut far) = tokio::io::duplex(64 * 1024);
            let factor = self.factor;
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = far.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let out = vec![b'x'; n * factor];
                    if far.write_all(&out).await.is_err() {
                        break;
                    }
                }
            });
            Ok(Box::new(near))
        }
    }

    /// The next attach event, failing the test after 10 s instead of
    /// hanging.
    async fn next(
        events: &mut tokio::sync::mpsc::UnboundedReceiver<AttachEvent>,
    ) -> Option<AttachEvent> {
        tokio::time::timeout(std::time::Duration::from_secs(10), events.recv())
            .await
            .expect("no attach event within 10 s")
    }

    /// Audit M3-07: the attach side counts the stream's bytes per
    /// direction over all the attempt's connections, and past
    /// `max_stream_bytes` it closes the connection, reports it, and admits
    /// no later master.
    #[tokio::test]
    async fn the_stream_byte_cap_ends_the_attempt() {
        let dir = SocketDir::create().unwrap();
        let attempt = AttemptName::new("cap").unwrap();
        let (server, mut events) = AttachServer::bind_limited(
            &dir.attach_socket(),
            attempt,
            Arc::new(Amplify { factor: 4 }),
            1000,
        )
        .unwrap();
        let sock = dir.attach_socket();

        // Connection 0 carries 100 bytes up and 400 down, then ends.
        let t0 = MasterToken::generate();
        server.expect(t0.clone(), 0);
        let mut live = hello(&sock, "cap", t0.as_str()).await.unwrap();
        assert_eq!(
            next(&mut events).await,
            Some(AttachEvent::Attached { conn: 0 })
        );
        live.get_mut().write_all(&[b'a'; 100]).await.unwrap();
        let mut got = vec![0u8; 400];
        live.read_exact(&mut got).await.unwrap();
        drop(live);
        assert_eq!(
            next(&mut events).await,
            Some(AttachEvent::Ended { conn: 0 })
        );
        assert_eq!(server.stream_bytes(), (100, 400));
        assert!(!server.limit_exceeded());

        // Connection 1 goes on counting from there: 200 more bytes up
        // bring 800 more down, past 1000 in total.
        let t1 = MasterToken::generate();
        server.expect(t1.clone(), 1);
        let mut live = hello(&sock, "cap", t1.as_str()).await.unwrap();
        assert_eq!(
            next(&mut events).await,
            Some(AttachEvent::Attached { conn: 1 })
        );
        live.get_mut().write_all(&[b'a'; 200]).await.unwrap();
        assert_eq!(
            next(&mut events).await,
            Some(AttachEvent::LimitExceeded { conn: 1 })
        );
        assert_eq!(
            next(&mut events).await,
            Some(AttachEvent::Ended { conn: 1 })
        );
        // The master's side is closed, and what was forwarded stayed
        // within the limit.
        let mut rest = Vec::new();
        let _ = live.read_to_end(&mut rest).await;
        let (up, down) = server.stream_bytes();
        assert!(up <= 1000 && down <= 1000, "{up} {down}");
        assert!(rest.len() as u64 <= 1000 - 400, "{}", rest.len());
        assert!(server.limit_exceeded());

        // No later master is admitted.
        let t2 = MasterToken::generate();
        server.expect(t2.clone(), 2);
        assert!(hello(&sock, "cap", t2.as_str()).await.is_none());
        drop(server);
        dir.remove().unwrap();
    }

    #[tokio::test]
    async fn the_upward_direction_is_capped_too() {
        let dir = SocketDir::create().unwrap();
        let (server, mut events) = AttachServer::bind_limited(
            &dir.attach_socket(),
            AttemptName::new("up").unwrap(),
            Arc::new(Echo::default()),
            256,
        )
        .unwrap();
        let t = MasterToken::generate();
        server.expect(t.clone(), 0);
        let mut live = hello(&dir.attach_socket(), "up", t.as_str()).await.unwrap();
        assert_eq!(
            next(&mut events).await,
            Some(AttachEvent::Attached { conn: 0 })
        );
        // Within the limit, echoed whole.
        live.get_mut().write_all(&[b'a'; 200]).await.unwrap();
        let mut buf = vec![0u8; 200];
        live.read_exact(&mut buf).await.unwrap();
        // Past it: refused, not forwarded.
        live.get_mut().write_all(&[b'b'; 100]).await.unwrap();
        assert_eq!(
            next(&mut events).await,
            Some(AttachEvent::LimitExceeded { conn: 0 })
        );
        assert_eq!(server.stream_bytes(), (200, 200));
        drop(server);
        dir.remove().unwrap();
    }

    #[test]
    fn socket_paths_fit() {
        let dir = SocketDir::create().unwrap();
        assert!(socket_path_fits(&dir.attach_socket()));
        assert!(socket_path_fits(&dir.control_path()));
        assert!(!socket_path_fits(&Path::new("/").join("x".repeat(90))));
        dir.remove().unwrap();
    }

    #[test]
    fn the_token_file_is_read_once() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = SocketDir::create().unwrap();
        let t = MasterToken::generate();
        write_token(&dir, &t).unwrap();
        let p = dir.path().join(TOKEN_FILE);
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(take_token(&dir).unwrap(), t);
        assert!(!p.exists());
        assert!(take_token(&dir).is_err());
        write_token(&dir, &t).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(take_token(&dir).is_err());
        std::os::unix::fs::symlink("/etc/hosts", &p).unwrap();
        assert!(take_token(&dir).is_err());
        dir.remove().unwrap();
    }

    #[tokio::test]
    async fn pending_hellos_are_capped() {
        let dir = SocketDir::create().unwrap();
        let (server, _events) = AttachServer::bind(
            &dir.attach_socket(),
            AttemptName::new("abc").unwrap(),
            Arc::new(Echo::default()),
        )
        .unwrap();
        let t = MasterToken::generate();
        server.expect(t.clone(), 0);
        // Four silent connections fill the hello phase; a fifth is closed.
        let mut idle = Vec::new();
        for _ in 0..4 {
            idle.push(UnixStream::connect(dir.attach_socket()).await.unwrap());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let mut fifth = UnixStream::connect(dir.attach_socket()).await.unwrap();
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), fifth.read(&mut buf))
            .await
            .unwrap()
            .unwrap_or(0);
        assert_eq!(n, 0, "the fifth pending connection was not closed");
        // Once they go away, the real master gets in.
        drop(idle);
        // The server frees the slots as it sees the sockets end: ask until
        // it has.
        let mut got_in = false;
        for _ in 0..500 {
            if hello(&dir.attach_socket(), "abc", t.as_str())
                .await
                .is_some()
            {
                got_in = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(got_in, "the real master never got in");
        drop(server);
        dir.remove().unwrap();
    }

    #[test]
    fn the_refusing_proxy_command_fails_with_its_message() {
        let out = std::process::Command::new("/bin/sh")
            .args(["-c", &format!("exec {REFUSE_PROXY_COMMAND}")])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(
            String::from_utf8_lossy(&out.stderr).trim_end(),
            REFUSE_MESSAGE
        );
        assert!(!REFUSE_PROXY_COMMAND.contains('%'));
    }
}
