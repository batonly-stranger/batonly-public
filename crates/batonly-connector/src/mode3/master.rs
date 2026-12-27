//! The attempt's SSH master: started, checked and stopped only by the
//! connector (§ 7.3), and restarted as `conn + 1` with bounded backoff
//! (§ 7.5).

use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::process::Command;
use tokio::sync::{mpsc, watch};

use super::policy::{RestartDecision, RestartPolicy, RestartState};
use super::sockdir::SocketDir;
use super::sshconf::{MasterConfig, QuoteError};
use super::tunnel::{AttachEvent, AttachServer};
use super::{AttemptName, MasterToken, SSH_PROGRAM, SSH_USER};

/// How long `ssh -M -N -f` may take to connect and authenticate.
pub const DEFAULT_START_TIMEOUT: Duration = Duration::from_secs(180);

/// How long an `ssh -O` command may take.
const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);

/// The master's log (its stderr, and `tunnel attach`'s), in the socket
/// directory.
pub const MASTER_LOG: &str = "master.log";

/// Why a master didn't start.
#[derive(Debug, thiserror::Error)]
pub enum MasterError {
    /// Spawning or file I/O.
    #[error("ssh master: {0}")]
    Io(#[from] io::Error),
    /// A path can't go into the config.
    #[error("ssh master config: {0}")]
    Config(#[from] QuoteError),
    /// `ssh` failed (host key mismatch, authentication, the stream).
    #[error("ssh master exited with {code:?}: {log}")]
    Exit {
        /// The exit code.
        code: Option<i32>,
        /// The end of the master's log.
        log: String,
    },
    /// `ssh` took longer than the start timeout.
    #[error("ssh master did not start in time")]
    Timeout,
    /// `ssh` reported success but no master answers on `ControlPath`.
    #[error("ssh master is not answering on its control socket")]
    NotRunning,
}

/// One attempt's master.
#[derive(Debug, Clone)]
pub struct MasterSpec {
    /// The attempt.
    pub attempt: AttemptName,
    /// Where the connector writes the master's config (`-F`), in the
    /// attempt's data directory.
    pub config_path: PathBuf,
    /// The attempt's private key.
    pub key_path: PathBuf,
    /// The attempt's `known_hosts`.
    pub known_hosts_path: PathBuf,
    /// The short socket directory.
    pub socket_dir: SocketDir,
    /// The connector program, for `ProxyCommand <connector> tunnel attach`:
    /// the running connector's own executable (`std::env::current_exe()` at
    /// master start), never a path from a record or the runtime.
    pub connector_program: PathBuf,
    /// The data directory `tunnel attach` finds the attempt in
    /// (`BATONLY_DATA_DIR` in the master's environment).
    pub data_dir: PathBuf,
    /// How long a start may take.
    pub start_timeout: Duration,
    user: String,
}

impl MasterSpec {
    /// A master for `attempt`.
    #[must_use]
    pub fn new(
        attempt: AttemptName,
        config_path: PathBuf,
        key_path: PathBuf,
        known_hosts_path: PathBuf,
        socket_dir: SocketDir,
        connector_program: PathBuf,
        data_dir: PathBuf,
    ) -> Self {
        Self {
            attempt,
            config_path,
            key_path,
            known_hosts_path,
            socket_dir,
            connector_program,
            data_dir,
            start_timeout: DEFAULT_START_TIMEOUT,
            user: SSH_USER.to_owned(),
        }
    }

    /// Tests only: log in as another user (an unprivileged test sshd can
    /// only authenticate the user it runs as). The SSH user is always
    /// `batonly` otherwise.
    #[cfg(feature = "test-util")]
    #[must_use]
    pub fn with_test_user(mut self, user: &str) -> Self {
        user.clone_into(&mut self.user);
        self
    }

    /// The master's `ControlPath`.
    #[must_use]
    pub fn control_path(&self) -> PathBuf {
        self.socket_dir.control_path()
    }

    /// Writes the master's config (atomically, `0600`).
    ///
    /// # Errors
    ///
    /// A path can't be quoted, or the file can't be written.
    pub fn write_config(&self) -> Result<(), MasterError> {
        let control = self.control_path();
        let text = MasterConfig {
            attempt: &self.attempt,
            user: &self.user,
            key_path: &self.key_path,
            known_hosts_path: &self.known_hosts_path,
            control_path: &control,
            connector_program: &self.connector_program,
        }
        .render()?;
        write_private_atomic(&self.config_path, text.as_bytes())?;
        Ok(())
    }

    fn ssh(&self) -> Command {
        let mut c = Command::new(SSH_PROGRAM);
        c.env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            // `ssh` runs ProxyCommand with $SHELL -c "exec …".
            .env("SHELL", "/bin/sh")
            .env("BATONLY_DATA_DIR", &self.data_dir)
            .arg("-F")
            .arg(&self.config_path)
            .stdin(Stdio::null())
            .kill_on_drop(true);
        if let Some(home) = std::env::var_os("HOME") {
            c.env("HOME", home);
        }
        c
    }

    async fn control(&self, cmd: &str) -> Option<std::process::Output> {
        let mut c = self.ssh();
        c.args(["-O", cmd, &self.attempt.host()])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        tokio::time::timeout(CONTROL_TIMEOUT, c.output())
            .await
            .ok()?
            .ok()
    }

    /// `ssh -F <config> -O check`: whether a master answers.
    pub async fn check(&self) -> bool {
        self.config_path.exists()
            && self
                .control("check")
                .await
                .is_some_and(|o| o.status.success())
    }

    /// The running master's process ID, from `-O check`.
    pub async fn pid(&self) -> Option<u32> {
        let out = self.control("check").await?;
        let text = String::from_utf8_lossy(&out.stderr);
        let rest = text.split("pid=").nth(1)?;
        rest.split(|c: char| !c.is_ascii_digit())
            .next()?
            .parse()
            .ok()
    }

    /// `ssh -F <config> -O exit`, from the connector (teardown, § 7.6).
    pub async fn stop(&self) {
        if self.config_path.exists() {
            let _ = self.control("exit").await;
        }
    }

    /// Starts the master for `token`: `ssh -F <config> -M -N -f rh-<attempt>`.
    /// Returns once `ssh` has authenticated, gone to the background, and
    /// answers `-O check`.
    ///
    /// # Errors
    ///
    /// See [`MasterError`].
    pub async fn start(&self, token: &MasterToken) -> Result<(), MasterError> {
        self.socket_dir.check()?;
        self.write_config()?;
        // The token goes to `tunnel attach` through a 0600 file in the 0700
        // socket directory, never on a command line.
        super::tunnel::write_token(&self.socket_dir, token)?;
        let result = self.spawn_master().await;
        let _ = std::fs::remove_file(self.socket_dir.path().join(super::tunnel::TOKEN_FILE));
        result
    }

    async fn spawn_master(&self) -> Result<(), MasterError> {
        // A master killed without cleanup leaves its socket behind, and a new
        // master would then run without multiplexing. Ask any old master to
        // exit, then remove the file (the directory is ours).
        let control = self.control_path();
        if std::fs::symlink_metadata(&control).is_ok() {
            self.stop().await;
            let _ = std::fs::remove_file(&control);
        }
        let log_path = self.socket_dir.path().join(MASTER_LOG);
        let log = open_log(&log_path)?;
        let mut c = self.ssh();
        c.args(["-M", "-N", "-f", &self.attempt.host()])
            .stdout(Stdio::null())
            .stderr(log);
        let mut child = c.spawn()?;
        let Ok(status) = tokio::time::timeout(self.start_timeout, child.wait()).await else {
            let _ = child.kill().await;
            return Err(MasterError::Timeout);
        };
        let status = status?;
        if !status.success() {
            return Err(MasterError::Exit {
                code: status.code(),
                log: log_tail(&log_path),
            });
        }
        if self.check().await {
            Ok(())
        } else {
            Err(MasterError::NotRunning)
        }
    }
}

fn open_log(path: &Path) -> io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

/// The last lines of the master's log, for [`MasterError::Exit`]. It is
/// `ssh`'s stderr, which carries text the server chose, and the error is
/// logged: the lines come back as one line that is safe there (audit
/// M3-08). Each line is made safe and cut on its own, so a long line
/// cannot push out the last one, which usually says what failed.
fn log_tail(path: &Path) -> String {
    let text = std::fs::read(path).unwrap_or_default();
    let text = String::from_utf8_lossy(&text);
    let lines: Vec<&str> = text.lines().rev().take(5).collect();
    lines
        .into_iter()
        .rev()
        .map(batonly_core::log::untrusted)
        .collect::<Vec<_>>()
        .join(" / ")
}

fn write_private_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no file name"))?;
    let tmp = path.with_file_name(format!(".{}.tmp", name.to_string_lossy()));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

/// Starting and stopping one attempt's master; [`MasterSpec`] is the real
/// one (a trait so the supervisor can be tested with a fake).
#[async_trait]
pub trait MasterProcess: Send + Sync {
    /// The attempt.
    fn attempt(&self) -> &AttemptName;
    /// Starts a master that presents `token`.
    async fn start(&self, token: &MasterToken) -> Result<(), MasterError>;
    /// Stops the master, if one runs.
    async fn stop(&self);
}

#[async_trait]
impl MasterProcess for MasterSpec {
    fn attempt(&self) -> &AttemptName {
        &self.attempt
    }
    async fn start(&self, token: &MasterToken) -> Result<(), MasterError> {
        MasterSpec::start(self, token).await
    }
    async fn stop(&self) {
        MasterSpec::stop(self).await;
    }
}

/// Persists the attempt's connection number (§ 3.1). The tunnel record
/// implements it; the supervisor calls it before every master, so a new
/// `conn` is durable before its master attaches.
#[async_trait]
pub trait ConnHook: Send + Sync {
    /// The next master is connection `conn`.
    ///
    /// # Errors
    ///
    /// Persisting failed; the supervisor stops without starting the master.
    async fn advance_conn(&self, attempt: &AttemptName, conn: u32) -> io::Result<()>;
}

/// Why the supervisor ended on its own.
#[derive(Debug, thiserror::Error)]
pub enum SupervisorError {
    /// More than five masters in a row failed within 30 s of their start:
    /// the caller ends the attempt `FAILED`, `sandbox_unavailable` and sends
    /// `tunnel.close` `error` (§ 7.5).
    #[error("the SSH master failed {quick_failures} times in a row: {last}")]
    GaveUp {
        /// The quick failures in a row.
        quick_failures: u32,
        /// The last failure.
        last: String,
    },
    /// The connection number couldn't be persisted.
    #[error("persisting the connection number: {0}")]
    Hook(io::Error),
    /// The attempt's stream reached `[mode3] max_stream_bytes` on
    /// connection `conn` (§ 7.7, audit M3-07): no master is started again.
    /// The caller ends the attempt `FAILED` and sends `tunnel.close`
    /// `error` with the detail `limit_exceeded`.
    #[error("the stream reached [mode3] max_stream_bytes on connection {conn}")]
    StreamLimit {
        /// The connection that reached it.
        conn: u32,
    },
}

/// A running supervisor.
#[derive(Debug)]
pub struct SupervisorHandle {
    stop: watch::Sender<bool>,
    running: watch::Receiver<Option<u32>>,
    task: tokio::task::JoinHandle<Result<(), SupervisorError>>,
}

impl SupervisorHandle {
    /// Tests only: a handle whose master is up on connection `conn` and
    /// whose supervisor never ends (it only waits).
    #[cfg(test)]
    pub(super) fn running_for_test(conn: u32) -> Self {
        let (stop, _) = watch::channel(false);
        let (_, running) = watch::channel(Some(conn));
        Self {
            stop,
            running,
            task: tokio::spawn(async {
                std::future::pending::<()>().await;
                Ok(())
            }),
        }
    }

    /// The connection whose master is up, if one is.
    #[must_use]
    pub fn running_conn(&self) -> Option<u32> {
        *self.running.borrow()
    }

    /// Waits until a master is up, for at most `timeout`; returns its `conn`.
    pub async fn wait_running(&self, timeout: Duration) -> Option<u32> {
        let mut rx = self.running.clone();
        tokio::time::timeout(timeout, async {
            loop {
                if let Some(c) = *rx.borrow_and_update() {
                    return Some(c);
                }
                if rx.changed().await.is_err() {
                    return None;
                }
            }
        })
        .await
        .ok()
        .flatten()
    }

    /// Waits until a master other than `conn` is up (after a restart).
    pub async fn wait_running_after(&self, conn: u32, timeout: Duration) -> Option<u32> {
        let mut rx = self.running.clone();
        tokio::time::timeout(timeout, async {
            loop {
                if let Some(c) = *rx.borrow_and_update()
                    && c != conn
                {
                    return Some(c);
                }
                if rx.changed().await.is_err() {
                    return None;
                }
            }
        })
        .await
        .ok()
        .flatten()
    }

    /// Whether the supervisor has ended on its own (it gave up).
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }

    /// Stops restarting, stops the master (`-O exit`) and ends the live
    /// connection. Returns how the supervisor ended.
    ///
    /// # Errors
    ///
    /// The supervisor had already ended with an error.
    pub async fn stop(self) -> Result<(), SupervisorError> {
        let _ = self.stop.send(true);
        match self.task.await {
            Ok(r) => r,
            Err(e) => Err(SupervisorError::Hook(io::Error::other(e))),
        }
    }

    /// Waits for the supervisor to end on its own.
    ///
    /// # Errors
    ///
    /// How it ended.
    pub async fn finished(self) -> Result<(), SupervisorError> {
        match self.task.await {
            Ok(r) => r,
            Err(e) => Err(SupervisorError::Hook(io::Error::other(e))),
        }
    }
}

/// Keeps one master running for an attempt (§ 7.5): starts it as
/// `first_conn`, and after every exit starts the next as `conn + 1` (never
/// skipping a number), persisting each `conn` first, with the bounded
/// backoff of [`RestartPolicy`]. Must run inside a Tokio runtime.
#[must_use]
pub fn supervise(
    spec: Arc<dyn MasterProcess>,
    server: Arc<AttachServer>,
    events: mpsc::UnboundedReceiver<AttachEvent>,
    hook: Arc<dyn ConnHook>,
    policy: RestartPolicy,
    first_conn: u32,
) -> SupervisorHandle {
    let (stop_tx, stop_rx) = watch::channel(false);
    let (run_tx, run_rx) = watch::channel(None);
    let task = tokio::spawn(run(Supervisor {
        spec,
        server,
        events,
        hook,
        policy,
        first_conn,
        stop: stop_rx,
        running: run_tx,
    }));
    SupervisorHandle {
        stop: stop_tx,
        running: run_rx,
        task,
    }
}

struct Supervisor {
    spec: Arc<dyn MasterProcess>,
    server: Arc<AttachServer>,
    events: mpsc::UnboundedReceiver<AttachEvent>,
    hook: Arc<dyn ConnHook>,
    policy: RestartPolicy,
    first_conn: u32,
    stop: watch::Receiver<bool>,
    running: watch::Sender<Option<u32>>,
}

async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|s| *s).await;
}

async fn run(mut s: Supervisor) -> Result<(), SupervisorError> {
    let result = run_inner(&mut s).await;
    let _ = s.running.send(None);
    s.server.revoke();
    s.spec.stop().await;
    s.server.drop_live();
    result
}

async fn run_inner(s: &mut Supervisor) -> Result<(), SupervisorError> {
    let mut state = RestartState::new(s.policy.clone());
    let mut conn = s.first_conn;
    let mut first = true;
    loop {
        if *s.stop.borrow() {
            return Ok(());
        }
        if !first {
            conn = conn.checked_add(1).ok_or_else(|| SupervisorError::GaveUp {
                quick_failures: state.quick_failures(),
                last: "connection numbers exhausted".into(),
            })?;
        }
        first = false;
        s.hook
            .advance_conn(s.spec.attempt(), conn)
            .await
            .map_err(SupervisorError::Hook)?;
        let token = MasterToken::generate();
        s.server.drop_live();
        s.server.expect(token.clone(), conn);
        let outcome = tokio::select! {
            r = s.spec.start(&token) => Some(r),
            () = stopped(&mut s.stop) => None,
        };
        // A master's life counts from its successful start; a start that
        // fails is always a quick failure, however long it took.
        let (lived, last) = match outcome {
            None => return Ok(()),
            Some(Ok(())) => {
                let up = tokio::time::Instant::now();
                let _ = s.running.send(Some(conn));
                let ended = tokio::select! {
                    e = wait_ended(&mut s.events, conn) => Some(e),
                    () = stopped(&mut s.stop) => None,
                };
                let _ = s.running.send(None);
                match ended {
                    None => return Ok(()),
                    Some(ConnEnd::LimitExceeded) => {
                        return Err(SupervisorError::StreamLimit { conn });
                    }
                    Some(ConnEnd::Ended) => {}
                }
                (up.elapsed(), "the master exited".to_owned())
            }
            Some(Err(e)) => {
                // The stream reached its limit while this master started
                // (its connection was closed under it): the attempt ends,
                // with no restart.
                if s.server.limit_exceeded() {
                    return Err(SupervisorError::StreamLimit { conn });
                }
                batonly_core::elog!("mode3: attempt {}: {e}", s.spec.attempt());
                (Duration::ZERO, e.to_string())
            }
        };
        s.server.revoke();
        match state.on_master_end(lived) {
            RestartDecision::GiveUp => {
                return Err(SupervisorError::GaveUp {
                    quick_failures: state.quick_failures(),
                    last,
                });
            }
            RestartDecision::RestartAfter(wait) => {
                tokio::select! {
                    () = tokio::time::sleep(wait) => {}
                    () = stopped(&mut s.stop) => return Ok(()),
                }
            }
        }
    }
}

/// How a master's connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnEnd {
    /// It ended: the next master may start.
    Ended,
    /// The stream reached its byte limit: no master starts again.
    LimitExceeded,
}

async fn wait_ended(events: &mut mpsc::UnboundedReceiver<AttachEvent>, conn: u32) -> ConnEnd {
    while let Some(e) = events.recv().await {
        if e == (AttachEvent::LimitExceeded { conn }) {
            return ConnEnd::LimitExceeded;
        }
        if e == (AttachEvent::Ended { conn }) {
            return ConnEnd::Ended;
        }
    }
    // The attach side is gone: nothing can reach the stream any more.
    ConnEnd::Ended
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;
    use crate::mode3::tunnel::{TunnelStream, TunnelTransport};

    struct NoStream;

    #[async_trait]
    impl TunnelTransport for NoStream {
        async fn connect(&self, _a: &AttemptName, _c: u32) -> io::Result<Box<dyn TunnelStream>> {
            Err(io::ErrorKind::ConnectionRefused.into())
        }
    }

    /// A master whose start takes `slow`, then fails (like a start timeout).
    struct SlowFailing {
        attempt: AttemptName,
        slow: Duration,
        starts: AtomicU32,
    }

    #[async_trait]
    impl MasterProcess for SlowFailing {
        fn attempt(&self) -> &AttemptName {
            &self.attempt
        }
        async fn start(&self, _t: &MasterToken) -> Result<(), MasterError> {
            self.starts.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(self.slow).await;
            Err(MasterError::Timeout)
        }
        async fn stop(&self) {}
    }

    #[derive(Default)]
    struct Conns(Mutex<Vec<u32>>);

    #[async_trait]
    impl ConnHook for Conns {
        async fn advance_conn(&self, _a: &AttemptName, conn: u32) -> io::Result<()> {
            self.0.lock().unwrap().push(conn);
            Ok(())
        }
    }

    fn server(dir: &SocketDir) -> (Arc<AttachServer>, mpsc::UnboundedReceiver<AttachEvent>) {
        let (s, e) = AttachServer::bind(
            &dir.attach_socket(),
            AttemptName::new("m1").unwrap(),
            Arc::new(NoStream),
        )
        .unwrap();
        (Arc::new(s), e)
    }

    #[tokio::test(start_paused = true)]
    async fn slow_failing_starts_are_quick_failures_and_give_up() {
        // Each start fails after 180 s, past the 30 s window: still quick.
        let dir = SocketDir::create().unwrap();
        let (srv, events) = server(&dir);
        let master = Arc::new(SlowFailing {
            attempt: AttemptName::new("m1").unwrap(),
            slow: Duration::from_secs(180),
            starts: AtomicU32::new(0),
        });
        let conns = Arc::new(Conns::default());
        let sup = supervise(
            master.clone(),
            srv,
            events,
            conns.clone(),
            RestartPolicy::default(),
            0,
        );
        match sup.finished().await {
            Err(SupervisorError::GaveUp { quick_failures, .. }) => assert_eq!(quick_failures, 6),
            other => panic!("{other:?}"),
        }
        assert_eq!(master.starts.load(Ordering::SeqCst), 6);
        assert_eq!(*conns.0.lock().unwrap(), [0, 1, 2, 3, 4, 5]);
        dir.remove().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn the_connection_number_never_wraps() {
        let dir = SocketDir::create().unwrap();
        let (srv, events) = server(&dir);
        let master = Arc::new(SlowFailing {
            attempt: AttemptName::new("m1").unwrap(),
            slow: Duration::ZERO,
            starts: AtomicU32::new(0),
        });
        let conns = Arc::new(Conns::default());
        let sup = supervise(
            master,
            srv,
            events,
            conns.clone(),
            RestartPolicy::default(),
            u32::MAX,
        );
        match sup.finished().await {
            Err(SupervisorError::GaveUp { last, .. }) => {
                assert!(last.contains("exhausted"), "{last}");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(*conns.0.lock().unwrap(), [u32::MAX]);
        dir.remove().unwrap();
    }

    /// An in-memory stream whose far end echoes.
    struct Echo;

    #[async_trait]
    impl TunnelTransport for Echo {
        async fn connect(&self, _a: &AttemptName, _c: u32) -> io::Result<Box<dyn TunnelStream>> {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let (near, mut far) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = far.read(&mut buf).await {
                    if n == 0 || far.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
            Ok(Box::new(near))
        }
    }

    /// A master that attaches like `tunnel attach` with its token, then
    /// sends `bytes` bytes and reads what comes back.
    struct Chatty {
        attempt: AttemptName,
        sock: PathBuf,
        bytes: usize,
        starts: AtomicU32,
        /// Send the bytes during the start, wait for the connection to
        /// close, and then fail the start.
        fail_start: bool,
    }

    #[async_trait]
    impl MasterProcess for Chatty {
        fn attempt(&self) -> &AttemptName {
            &self.attempt
        }
        async fn start(&self, token: &MasterToken) -> Result<(), MasterError> {
            use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};
            self.starts.fetch_add(1, Ordering::SeqCst);
            let s = tokio::net::UnixStream::connect(&self.sock).await?;
            let mut s = tokio::io::BufReader::new(s);
            s.get_mut()
                .write_all(
                    format!(
                        "{} {} {}\n",
                        crate::mode3::tunnel::ATTACH_HELLO,
                        self.attempt,
                        token.as_str()
                    )
                    .as_bytes(),
                )
                .await?;
            let mut line = String::new();
            s.read_line(&mut line).await?;
            if line != "ok\n" {
                return Err(MasterError::NotRunning);
            }
            let bytes = self.bytes;
            let talk = async move {
                let _ = s.get_mut().write_all(&vec![b'x'; bytes]).await;
                let mut sink = Vec::new();
                let _ = s.read_to_end(&mut sink).await;
            };
            if self.fail_start {
                talk.await;
                return Err(MasterError::NotRunning);
            }
            tokio::spawn(talk);
            Ok(())
        }
        async fn stop(&self) {}
    }

    /// Audit M3-07: once the attempt's stream reaches its byte limit the
    /// supervisor ends with [`SupervisorError::StreamLimit`] and starts no
    /// further master.
    #[tokio::test]
    async fn the_stream_limit_ends_the_supervisor_without_a_restart() {
        stream_limit_case(false).await;
    }

    /// The limit reached while a master starts (so the start fails) still
    /// ends the supervisor at once, not after the restart backoff.
    #[tokio::test]
    async fn the_stream_limit_during_a_start_ends_the_supervisor_too() {
        stream_limit_case(true).await;
    }

    async fn stream_limit_case(fail_start: bool) {
        let dir = SocketDir::create().unwrap();
        let attempt = AttemptName::new("m1").unwrap();
        let (srv, events) =
            AttachServer::bind_limited(&dir.attach_socket(), attempt.clone(), Arc::new(Echo), 100)
                .unwrap();
        let master = Arc::new(Chatty {
            attempt,
            sock: dir.attach_socket(),
            bytes: 500,
            starts: AtomicU32::new(0),
            fail_start,
        });
        let conns = Arc::new(Conns::default());
        let sup = supervise(
            master.clone(),
            Arc::new(srv),
            events,
            conns.clone(),
            RestartPolicy::default(),
            0,
        );
        let ended = tokio::time::timeout(Duration::from_secs(5), sup.finished())
            .await
            .expect("the supervisor did not end");
        match ended {
            Err(SupervisorError::StreamLimit { conn }) => assert_eq!(conn, 0),
            other => panic!("{other:?}"),
        }
        assert_eq!(master.starts.load(Ordering::SeqCst), 1);
        assert_eq!(*conns.0.lock().unwrap(), [0]);
        dir.remove().unwrap();
    }

    /// Audit M3-08: the tail keeps its last line, the one that usually
    /// says what failed, however long the lines before it are, and each
    /// line is made safe for the log on its own.
    #[test]
    fn the_log_tail_keeps_its_last_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("master.log");
        let long = "x".repeat(1000);
        let text = format!(
            "first\n{long}\n{long}\n{long}\n{long}\nPermission denied (publickey).\x1b[2J\n"
        );
        std::fs::write(&path, text).unwrap();
        let tail = log_tail(&path);
        assert!(
            tail.ends_with("\"Permission denied (publickey).\\u{1b}[2J\""),
            "{tail}"
        );
        assert!(!tail.contains("first"), "five lines at most: {tail}");
        assert_eq!(tail.matches(" / ").count(), 4, "{tail}");
        assert!(!tail.contains('\u{1b}') && !tail.contains('\n'), "{tail}");
        // Each long line is cut on its own.
        assert_eq!(tail.matches(" (+760 bytes)").count(), 4, "{tail}");
    }
}
