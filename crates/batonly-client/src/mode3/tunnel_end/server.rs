//! The "start one SSH server for one connection" step of the tunnel end,
//! behind a small trait so tests can serve connections with a fake.

use std::io;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;

use async_trait::async_trait;
use batonly_sandbox::msb::{MsbHome, MsbProvider};
use batonly_sandbox::{RunState, SandboxName, SandboxProvider, SandboxState};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::process::Child;

/// Why a connection was not served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The sandbox isn't running (`None`: it doesn't exist). A real SSH
    /// connection through `msb ssh serve` would boot a stopped sandbox, and a
    /// sandbox past its deadline must stay dead (mode3.md § 4.1).
    NotRunning(Option<SandboxState>),
    /// The sandbox's state could not be read.
    StateUnknown(String),
    /// The server process could not be started.
    Spawn(String),
    /// The sandbox was booted again since the connection's first check (a
    /// stop, then B's handshake through the server booting it).
    Rebooted,
    /// The tunnel end is frozen for copy-out (mode3.md § 8).
    Frozen,
    /// The backend refused (msb no longer a tested version, or the
    /// sandbox's egress doesn't go through A's proxy).
    NotAllowed(String),
    /// The sandbox's deadline has passed (mode3.md § 4.4).
    Deadline,
    /// This device no longer holds the own-device pair (mode3.md § 14.2).
    Withdrawn,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotRunning(None) => f.write_str("the sandbox doesn't exist"),
            Self::NotRunning(Some(s)) => write!(f, "the sandbox isn't running ({s:?})"),
            Self::StateUnknown(e) => write!(f, "the sandbox's state is unknown: {e}"),
            Self::Spawn(e) => write!(f, "the SSH server didn't start: {e}"),
            Self::Rebooted => f.write_str("the sandbox was booted again"),
            Self::Frozen => f.write_str("the tunnel is frozen for copy-out"),
            Self::NotAllowed(e) => write!(f, "the sandbox backend refused: {e}"),
            Self::Deadline => f.write_str("the sandbox's deadline has passed"),
            Self::Withdrawn => f.write_str("the own-device pair is no longer held"),
        }
    }
}

/// The identity of a sandbox's current boot, if the backend has one: it
/// changes whenever the sandbox stops or starts.
pub type Boot = Option<String>;

/// Serves connections for one sandbox: one server process per connection
/// (mode3.md § 4.1).
#[async_trait]
pub trait SshServer: Send + Sync {
    /// Whether a connection may be served now (the sandbox is running), and
    /// the identity of its current boot.
    ///
    /// # Errors
    ///
    /// Why not; [`Refusal::StateUnknown`] when the state can't be read.
    async fn check(&self) -> Result<Boot, Refusal>;

    /// Stops the sandbox (after its deadline, or when it was found booted
    /// again behind A's back).
    ///
    /// # Errors
    ///
    /// Why it couldn't.
    async fn stop_sandbox(&self) -> Result<(), String>;

    /// Starts one server process for one connection.
    ///
    /// # Errors
    ///
    /// It could not be started.
    fn spawn(&self) -> io::Result<ServerProcess>;
}

/// Controls a running server process.
#[async_trait]
pub trait ServerControl: Send {
    /// Waits for it to exit; `true` if it exited successfully. Cancel-safe.
    async fn wait(&mut self) -> io::Result<bool>;

    /// Ends it, and anything it left in its process group, and waits until
    /// it is gone (reaped), so no process is left. Also called after it
    /// exited by itself.
    async fn kill(&mut self);
}

/// One running server: its standard input and output, and its control.
pub struct ServerProcess {
    /// The server's input (the connection's bytes from B). Dropping it closes
    /// the server's standard input.
    pub input: Box<dyn AsyncWrite + Send + Unpin>,
    /// The server's output (bytes for B).
    pub output: Box<dyn AsyncRead + Send + Unpin>,
    /// Waiting and killing.
    pub control: Box<dyn ServerControl>,
}

impl std::fmt::Debug for ServerProcess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerProcess").finish_non_exhaustive()
    }
}

impl ServerProcess {
    /// A child process started with piped stdin and stdout. Make it
    /// `kill_on_drop`, so no path leaves it running.
    ///
    /// # Errors
    ///
    /// `InvalidInput` if its stdin or stdout isn't piped.
    pub fn from_child(child: Child) -> io::Result<Self> {
        Self::with_child(child, false)
    }

    /// As [`ServerProcess::from_child`], for a child started as the leader
    /// of its own process group (`process_group(0)`, Unix): killing it kills
    /// the whole group, so a wrapper that doesn't `exec`, or a helper still
    /// holding its output, goes too. Elsewhere the same as `from_child`.
    ///
    /// # Errors
    ///
    /// As [`ServerProcess::from_child`].
    pub fn from_group_leader(child: Child) -> io::Result<Self> {
        Self::with_child(child, true)
    }

    fn with_child(mut child: Child, group: bool) -> io::Result<Self> {
        let piped = || io::Error::new(io::ErrorKind::InvalidInput, "server stdio isn't piped");
        let input = child.stdin.take().ok_or_else(piped)?;
        let output = child.stdout.take().ok_or_else(piped)?;
        Ok(Self {
            input: Box::new(input),
            output: Box::new(output),
            control: Box::new(ChildControl {
                group: if group { child.id() } else { None },
                child,
            }),
        })
    }
}

struct ChildControl {
    child: Child,
    /// The process group the child leads, if it does: its ID, taken at the
    /// start, so the group can still be killed after the leader was reaped
    /// (a helper may outlive it). A group's ID isn't reused while any
    /// member lives.
    group: Option<u32>,
}

impl ChildControl {
    #[cfg_attr(not(unix), allow(clippy::unused_self))] // no groups elsewhere
    fn kill_group(&self) {
        #[cfg(unix)]
        // The shared guard (#726): never 0, 1, this process or its own group.
        if let Some(pid) = self
            .group
            .and_then(|id| batonly_core::signal_guard::signalable(id, true))
        {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
    }
}

impl Drop for ChildControl {
    fn drop(&mut self) {
        // `kill_on_drop` kills the child itself; this takes its group.
        self.kill_group();
    }
}

#[async_trait]
impl ServerControl for ChildControl {
    async fn wait(&mut self) -> io::Result<bool> {
        Ok(self.child.wait().await?.success())
    }

    async fn kill(&mut self) {
        self.kill_group();
        // `kill` sends SIGKILL (TerminateProcess on Windows) and reaps it. An
        // error means it had already exited; reap it anyway.
        if self.child.kill().await.is_err() {
            let _ = self.child.wait().await;
        }
        // Done with the group: never signal its ID again.
        self.group = None;
    }
}

/// Microsandbox's own host-side SSH server for one sandbox: `msb ssh serve
/// <sandbox> --stdio`, one process per connection (mode3.md § 4.1).
pub struct MsbSshServer {
    msb: PathBuf,
    home: MsbHome,
    name: SandboxName,
    provider: Arc<dyn SandboxProvider>,
}

impl std::fmt::Debug for MsbSshServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MsbSshServer")
            .field("msb", &self.msb)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl MsbSshServer {
    /// Serves sandbox `name` of the Microsandbox home `home`, with `msb`,
    /// once msb is a version whose server was checked to refuse forwarding
    /// ([`MsbProvider::start_without_egress`]). That provider has no egress
    /// proxy, so this serves only sandboxes **without** egress: it refuses
    /// every sandbox with egress. A's app uses
    /// [`MsbSshServer::for_provider`] with its own provider.
    ///
    /// # Errors
    ///
    /// As [`MsbProvider::start_without_egress`]: msb missing or not a
    /// tested version.
    pub async fn start(
        msb: PathBuf,
        home: MsbHome,
        name: SandboxName,
    ) -> Result<Self, batonly_sandbox::SandboxError> {
        let provider = Arc::new(MsbProvider::start_without_egress(msb, home).await?);
        Ok(Self::for_provider(provider, name))
    }

    /// Serves sandbox `name` with `provider`'s own, version-checked `msb`
    /// and home, reading the sandbox's state through it.
    #[must_use]
    pub fn for_provider(provider: Arc<MsbProvider>, name: SandboxName) -> Self {
        let msb = provider.checked_msb_path().to_path_buf();
        let home = provider.home().clone();
        Self::with_parts_unchecked(msb, home, name, provider)
    }

    /// From parts, for tests (a fake provider): nothing ties `msb` to a
    /// version check.
    #[doc(hidden)]
    #[must_use]
    pub fn with_parts_unchecked(
        msb: PathBuf,
        home: MsbHome,
        name: SandboxName,
        provider: Arc<dyn SandboxProvider>,
    ) -> Self {
        Self {
            msb,
            home,
            name,
            provider,
        }
    }
}

#[async_trait]
impl SshServer for MsbSshServer {
    async fn check(&self) -> Result<Boot, Refusal> {
        // msb's version and the sandbox's egress, again for each connection:
        // an msb upgraded while A's app runs is caught here.
        if let Err(e) = self.provider.ready(&self.name).await {
            return Err(match e {
                batonly_sandbox::SandboxError::Policy(_)
                | batonly_sandbox::SandboxError::Unavailable(_) => {
                    Refusal::NotAllowed(e.to_string())
                }
                other => Refusal::StateUnknown(other.to_string()),
            });
        }
        match self.provider.run_state(&self.name).await {
            Ok(Some(RunState {
                state: SandboxState::Running,
                boot,
            })) => Ok(boot),
            Ok(other) => Err(Refusal::NotRunning(other.map(|r| r.state))),
            Err(e) => Err(Refusal::StateUnknown(e.to_string())),
        }
    }

    async fn stop_sandbox(&self) -> Result<(), String> {
        self.provider
            .stop(&self.name)
            .await
            .map_err(|e| e.to_string())
    }

    fn spawn(&self) -> io::Result<ServerProcess> {
        let mut cmd = batonly_sandbox::ssh::serve_command(&self.msb, &self.home, &self.name);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        #[cfg(unix)]
        cmd.process_group(0);
        ServerProcess::from_group_leader(cmd.spawn()?)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::time::Duration;

    use batonly_sandbox::{
        ExecOutput, ExecRequest, Listing, ReadOutcome, SandboxError, SandboxSpec,
    };

    use super::*;

    /// Answers `run_state` from a script and records `stop`.
    #[derive(Default)]
    struct FakeProvider {
        states: Mutex<Vec<Result<Option<RunState>, SandboxError>>>,
        stops: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl SandboxProvider for FakeProvider {
        async fn pull(
            &self,
            _: &batonly_sandbox::ImageRef,
            _: batonly_sandbox::PullLimit,
        ) -> Result<batonly_sandbox::PullReport, SandboxError> {
            unimplemented!("the tunnel end never pulls")
        }
        async fn create(&self, _: &SandboxSpec) -> Result<(), SandboxError> {
            unimplemented!()
        }
        async fn exec(&self, _: &SandboxName, _: &ExecRequest) -> Result<ExecOutput, SandboxError> {
            unimplemented!()
        }
        async fn write_file(&self, _: &SandboxName, _: &str, _: &[u8]) -> Result<(), SandboxError> {
            unimplemented!()
        }
        async fn pause(&self, _: &SandboxName) -> Result<(), SandboxError> {
            unimplemented!()
        }
        async fn resume(&self, _: &SandboxName) -> Result<(), SandboxError> {
            unimplemented!()
        }
        async fn stop(&self, name: &SandboxName) -> Result<(), SandboxError> {
            self.stops.lock().unwrap().push(name.as_str().to_owned());
            Ok(())
        }
        async fn destroy(&self, _: &SandboxName) -> Result<(), SandboxError> {
            unimplemented!()
        }
        async fn state(&self, _: &SandboxName) -> Result<Option<SandboxState>, SandboxError> {
            unimplemented!("the tunnel end reads run_state")
        }
        async fn run_state(&self, _: &SandboxName) -> Result<Option<RunState>, SandboxError> {
            self.states.lock().unwrap().remove(0)
        }
        async fn stop_guest_processes(&self, _: &SandboxName) -> Result<(), SandboxError> {
            unimplemented!()
        }
        async fn list_outputs(&self, _: &SandboxName) -> Result<Listing, SandboxError> {
            unimplemented!()
        }
        async fn read_output(
            &self,
            _: &SandboxName,
            _: &str,
            _: &mut (dyn tokio::io::AsyncWrite + Unpin + Send),
            _: u64,
            _: Duration,
        ) -> Result<ReadOutcome, SandboxError> {
            unimplemented!()
        }
        async fn list_own(&self) -> Result<Vec<SandboxName>, SandboxError> {
            unimplemented!()
        }
    }

    #[tokio::test]
    async fn msb_server_checks_state_and_boot_and_stops_through_the_provider() {
        let provider = Arc::new(FakeProvider::default());
        provider.states.lock().unwrap().extend([
            Ok(Some(RunState {
                state: SandboxState::Running,
                boot: Some("b1".into()),
            })),
            Ok(Some(RunState {
                state: SandboxState::Stopped,
                boot: Some("b2".into()),
            })),
            Ok(None),
            Err(SandboxError::Timeout { op: "inspect" }),
        ]);
        let base = if cfg!(unix) {
            tempfile::Builder::new().prefix("bt").tempdir_in("/tmp")
        } else {
            tempfile::Builder::new().prefix("bt").tempdir()
        }
        .unwrap();
        let home = MsbHome::at(base.path().join("h")).unwrap();
        let name = SandboxName::parse("bt-0123abcd").unwrap();
        let server = MsbSshServer::with_parts_unchecked("msb".into(), home, name, provider.clone());
        assert_eq!(server.check().await, Ok(Some("b1".into())));
        assert_eq!(
            server.check().await,
            Err(Refusal::NotRunning(Some(SandboxState::Stopped)))
        );
        assert_eq!(server.check().await, Err(Refusal::NotRunning(None)));
        assert!(matches!(
            server.check().await,
            Err(Refusal::StateUnknown(_))
        ));
        server.stop_sandbox().await.unwrap();
        assert_eq!(*provider.stops.lock().unwrap(), ["bt-0123abcd"]);
    }
}
