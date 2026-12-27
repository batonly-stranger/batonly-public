//! The Microsandbox backend, driven through its `msb` command
//! (docs/protocol/mode3.md § 4.1; spike #4).
//!
//! Every call builds a fixed argument vector from validated values
//! ([`crate::spec`]) and runs `msb` directly, never through a shell. Facts this
//! module relies on, checked against msb 0.7.14 on macOS (2026-11-18):
//!
//! - `--net-default-egress deny` plus `--net-rule allow@<host>:tcp:443` and
//!   `--tls-intercept` reaches the allowed host only; other names don't even
//!   resolve. An allow rule *without* the explicit deny leaves everything
//!   open (spike #4), so [`create_args`] always emits both. Every allowed
//!   connection leaves through A's egress proxy (`--proxy`,
//!   [`crate::egress`]), which admits public addresses outside A's networks
//!   only.
//! - `--max-duration` stops the sandbox from the host side with no `msb`
//!   process running, so it is the spec's host-side deadline.
//! - `msb exec` and `msb copy` on a **stopped** sandbox boot it for that one
//!   call. A sandbox past its deadline must stay dead, so this backend checks
//!   the state first and refuses unless it is running.
//! - `msb pause` / `resume` freeze and unfreeze the VM.
//! - `MSB_HOME` must be short: the runtime's Unix sockets live under it, and
//!   a long path exceeds the 104-byte limit on macOS (found on the CI runner).
//!
//! On Windows (Windows 11 on x86-64), the same calls work, with these
//! differences. The Mode 3A Windows leg ran on msb 0.7.14 (26 and 27 Nov
//! 2026); the job-object and `msb copy` path facts below were checked on
//! 0.7.15 only (18 Nov):
//!
//! - Egress uses [`EgressProfile::Relaxed`] (`--net-strict=false`, spec
//!   § 4.3), and a sandbox with egress is refused on it: only an empty
//!   egress list runs on Windows (docs/dev/sandbox-windows.md).
//! - `msb create` starts the VM's process outside the caller's job object, so
//!   it fails with "Access is denied" when A runs inside a job that forbids
//!   breakaway (`cargo test` does), and the error then names that as a
//!   possible cause.
//! - Host paths in `msb copy` are absolute Windows paths (`C:\…`), which msb
//!   tells apart from `SANDBOX:/path`; the host file never takes a guest
//!   name Windows would treat specially (`CON`, `a:b`, `x.`).
//!
//! These facts, the egress ones and those of `msb ssh serve` ([`crate::ssh`])
//! hold for the versions in [`TESTED_MSB_VERSIONS`] only, so
//! [`MsbProvider::start`] refuses any other version.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use tokio::io::AsyncReadExt;

use crate::egress::EgressProxy;
use crate::pull::{LocalNets, Net, PullLimit, PullProxy, SystemNet};
use crate::ssh::DEFAULT_INSTANCE;
use crate::{
    ExecOutput, ExecRequest, ImageRef, OWNER_LABEL, PullReport, ReadOutcome, RunState,
    SandboxError, SandboxName, SandboxProvider, SandboxSpec, SandboxState,
};

/// How long a management call (`create`, `pause`, …) may take. `create`
/// prepares the image's root disk on its first use, so it gets more; it
/// never pulls (`--pull never`, [`crate::pull`]).
const OP_TIMEOUT: Duration = Duration::from_secs(60);
const CREATE_TIMEOUT: Duration = Duration::from_secs(600);
/// How long an image pull may take.
const PULL_TIMEOUT: Duration = Duration::from_mins(30);
/// How often the image cache is measured during a pull.
const DISK_POLL: Duration = Duration::from_millis(250);
/// The longest `MSB_HOME`: msb's longest socket path is the home plus 56
/// bytes, and macOS allows 103 (spec § 4.3). 40 leaves room.
const MAX_HOME_LEN: usize = 40;
/// The guest user B's agent runs as (spec § 4.3).
pub const GUEST_USER: &str = "batonly";
/// The work directory; inputs in `in/`, outputs in `out/`.
pub const WORKDIR: &str = "/home/batonly/work";
/// Creates the guest user and its directories, as root, from a fixed script
/// (no value from outside is interpolated). Its checks run the image's own
/// tools, so a hostile image can fake them; they catch honest mistakes (an
/// image that already has a `batonly` user), not B. The guest is B's either
/// way (spec § 4.2).
const SETUP_SCRIPT: &str = r#"set -eu
if id batonly >/dev/null 2>&1; then echo "image already has a batonly user" >&2; exit 3; fi
if command -v useradd >/dev/null 2>&1; then
  useradd --create-home --home-dir /home/batonly --shell /bin/sh --user-group batonly
else
  adduser -D -h /home/batonly -s /bin/sh batonly
fi
[ "$(id -u batonly)" != 0 ] || { echo "batonly user is root" >&2; exit 4; }
mkdir -p /home/batonly/work/in /home/batonly/work/out
chown -R batonly:batonly /home/batonly
chmod 700 /home/batonly
"#;
/// Ends every guest process except Microsandbox's own init and agent
/// before outputs are copied (spec § 8, amended): `kill -9 -1` run as root.
/// Checked on msb 0.7.14: only `init.krun` (pid 1, which hosts the agent)
/// survives, and `exec` keeps working.
const STOP_ALL_SCRIPT: &str = "kill -9 -1; kill -9 -1; exit 0";
/// Where outputs are (spec § 8).
const OUT_DIR: &str = "/home/batonly/work/out";

/// Turns `find … -print0` output into checked relative paths: entries
/// outside `OUT_DIR` or failing [`crate::valid_output_path`] are dropped, a
/// last entry cut off by the output cap is dropped, at most
/// [`crate::MAX_OUTPUTS`] are kept, sorted and without duplicates.
fn parse_listing(raw: &[u8]) -> crate::Listing {
    let complete = raw.is_empty() || raw.ends_with(&[0]);
    let mut parts: Vec<&[u8]> = raw.split(|b| *b == 0).collect();
    // The piece after the last NUL is empty when the listing is whole, or
    // a cut-off name when the output cap was reached.
    parts.pop();
    let mut dropped = usize::from(!complete);
    let prefix = format!("{OUT_DIR}/");
    let mut paths: Vec<String> = Vec::new();
    for p in parts {
        match std::str::from_utf8(p)
            .ok()
            .and_then(|p| p.strip_prefix(&prefix))
            .filter(|rel| crate::valid_output_path(rel))
        {
            Some(rel) => paths.push(rel.to_owned()),
            None => dropped += 1,
        }
    }
    paths.sort_unstable();
    paths.dedup();
    dropped += paths.len().saturating_sub(crate::MAX_OUTPUTS);
    paths.truncate(crate::MAX_OUTPUTS);
    crate::Listing { paths, dropped }
}

/// The most error output kept in a [`SandboxError::Backend`].
const DETAIL_MAX: usize = 2048;

/// Where Microsandbox keeps its state for A's app: a short directory owned by
/// this user with mode 0700.
#[derive(Clone, Debug)]
pub struct MsbHome(PathBuf);

impl MsbHome {
    /// Uses `path` as `MSB_HOME`, creating it with mode 0700 if missing.
    ///
    /// # Errors
    ///
    /// [`SandboxError::Invalid`] if the path isn't absolute or (on Unix) is
    /// longer than 40 bytes, the socket-path budget;
    /// [`SandboxError::Unavailable`] if it is a symbolic link, not a
    /// directory, not owned by this user, or open to other users; I/O errors
    /// otherwise.
    pub fn at(path: impl Into<PathBuf>) -> Result<Self, SandboxError> {
        let path = path.into();
        if !path.is_absolute() {
            return Err(SandboxError::Invalid("MSB_HOME must be absolute"));
        }
        // The Unix socket path limit; Windows has no such limit to budget for.
        if cfg!(unix) && path.as_os_str().len() > MAX_HOME_LEN {
            return Err(SandboxError::Invalid(
                "MSB_HOME must be at most 40 bytes (Unix socket paths)",
            ));
        }
        ensure_private_dir(&path, "MSB_HOME")?;
        Ok(Self(path))
    }

    /// The default for this user (spec § 4.3, amended): `~/.batonly/msb` on
    /// Unix, `%LOCALAPPDATA%\\batonly\\msb` on Windows. Not `/tmp`, which
    /// macOS clears at reboot (a kept sandbox would be lost) and where a
    /// predictable name lets another user block it. Creates `~/.batonly`
    /// with mode 0700 if missing.
    ///
    /// # Errors
    ///
    /// [`SandboxError::Unavailable`] if the home directory is unknown or the
    /// path would be longer than the socket budget (Mode 3 is then not
    /// offered, and the message says why); otherwise as [`MsbHome::at`].
    pub fn default_for_user() -> Result<Self, SandboxError> {
        let base = Self::default_base()?;
        let home = base.join("msb");
        if cfg!(unix) && home.as_os_str().len() > MAX_HOME_LEN {
            return Err(SandboxError::Unavailable(format!(
                "{} is longer than {MAX_HOME_LEN} bytes, too long for the sandbox runtime's sockets",
                home.display()
            )));
        }
        // A ~/.batonly that is a link, someone else's or open to others means
        // Mode 3 isn't offered; say which directory and why.
        ensure_private_dir(&base, "~/.batonly")?;
        Self::at(home).map_err(|e| match e {
            SandboxError::Invalid(why) => SandboxError::Unavailable(why.into()),
            other => other,
        })
    }

    /// Where [`MsbHome::default_for_user`] puts it, creating nothing (for a
    /// check that only reads). `None`: the home directory is unknown.
    #[must_use]
    pub fn default_path() -> Option<PathBuf> {
        Self::default_base().ok().map(|b| b.join("msb"))
    }

    fn default_base() -> Result<PathBuf, SandboxError> {
        #[cfg(unix)]
        let base = std::env::home_dir()
            .filter(|h| h.is_absolute())
            .ok_or_else(|| SandboxError::Unavailable("no home directory".into()))?
            .join(".batonly");
        #[cfg(not(unix))]
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .ok_or_else(|| SandboxError::Unavailable("LOCALAPPDATA is not set".into()))?
            .join("batonly");
        Ok(base)
    }

    /// The directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(unix)]
fn ensure_private_dir(path: &Path, what: &str) -> Result<(), SandboxError> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    match std::fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    // symlink_metadata: a link planted at a predictable /tmp path by another
    // user must not redirect A's sandboxes.
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.file_type().is_dir() {
        return Err(private_dir_error(
            what,
            "is not a directory (or is a symbolic link)",
        ));
    }
    if meta.uid() != rustix::process::geteuid().as_raw() {
        return Err(private_dir_error(what, "is owned by another user"));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(private_dir_error(
            what,
            "is open to other users (want 0700)",
        ));
    }
    Ok(())
}

/// A private directory that isn't private is a host setup problem: Mode 3
/// isn't offered, and the message names the directory and the reason.
fn private_dir_error(what: &str, why: &str) -> SandboxError {
    SandboxError::Unavailable(format!("{what} {why}"))
}

/// Windows: the folder is owner-only (#20 R2): this user owns it (or the
/// Administrators group, when this user is a member), and only
/// this user and SYSTEM may open it, with nothing inherited from its parent
/// ([`batonly_winpipe::acl`]). A missing folder is created so and an
/// existing one this user owns is made so; a link, junction or file there,
/// another account's folder and a drive without access lists (FAT, exFAT)
/// are refused.
#[cfg(not(unix))]
fn ensure_private_dir(path: &Path, what: &str) -> Result<(), SandboxError> {
    batonly_winpipe::acl::ensure_owner_only_dir(path).map_err(|e| match e.kind() {
        _ if batonly_winpipe::acl::is_owned_by_other(&e) => {
            private_dir_error(what, "is owned by another account")
        }
        std::io::ErrorKind::InvalidInput => {
            private_dir_error(what, "is not a directory (or is a link or junction)")
        }
        std::io::ErrorKind::PermissionDenied => private_dir_error(
            what,
            "can't be created or opened to make it private (this account may not be allowed to create it in its parent folder, or the folder's access list leaves this account out)",
        ),
        std::io::ErrorKind::Unsupported => private_dir_error(
            what,
            "is on a drive without access lists (FAT or exFAT), so it can't be made private",
        ),
        _ => SandboxError::from(e),
    })?;
    Ok(())
}

/// How egress is enforced (spike #4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EgressProfile {
    /// macOS and Linux: hostname rules with TLS interception.
    Strict,
    /// Windows: TLS interception fails for many hosts (upstream #1983), so
    /// hosts are matched by resolved IP (`--net-strict=false`).
    Relaxed,
}

impl EgressProfile {
    /// The profile for this platform.
    #[must_use]
    pub fn for_platform() -> Self {
        if cfg!(windows) {
            Self::Relaxed
        } else {
            Self::Strict
        }
    }
}

/// The msb versions A's app runs. Each one passed the contract tests in
/// `tests/msb_live.rs` (egress to non-public addresses refused, `msb ssh
/// serve` refusing every kind of forwarding) before it was added; a version
/// that fails them is not added, and Mode 3 stays on the older one or isn't
/// offered (spec § 4.1). CI's `MSB_VERSION` must be one of them.
/// The one exception: `0.7.15` is listed pending its first green Windows live
/// run (`sandbox (msb live, windows)`), which is the leg that runs those tests
/// on it. This line must not merge before that run is green; if the leg does
/// not go green, remove `0.7.15` from the list.
pub const TESTED_MSB_VERSIONS: &[&str] = &["0.7.14", "0.7.15"];

/// The version in `msb --version` output (`msb 0.7.14`), if it has that
/// exact form.
#[must_use]
pub fn parse_msb_version(out: &[u8]) -> Option<&str> {
    let v = std::str::from_utf8(out).ok()?.trim().strip_prefix("msb ")?;
    let parts: Vec<&str> = v.split('.').collect();
    let ok = parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 6 && p.bytes().all(|b| b.is_ascii_digit()));
    ok.then_some(v)
}

/// Where the egress proxy's port is kept, so it survives a restart of A's
/// app: a kept sandbox's `--proxy` can't change.
const EGRESS_PORT_FILE: &str = "egress-proxy-port";
/// Where each sandbox's egress credential is kept (one file per sandbox,
/// named after it, mode 0600), so the proxy knows kept sandboxes again
/// after a restart.
const EGRESS_DIR: &str = "egress";
/// The variable `msb create` reads the sandbox's egress credential from
/// (`--http-connect-password-env`); msb keeps only its name.
pub const EGRESS_TOKEN_ENV: &str = "BATONLY_EGRESS_TOKEN";

/// The `msb create` arguments for a spec. `egress_proxy` is the URL every
/// allowed connection goes through ([`crate::egress`]); a sandbox with
/// egress logs in to it as its own name with the credential in
/// [`EGRESS_TOKEN_ENV`]. A sandbox with no egress gets no proxy. Pure, so it
/// can be tested.
#[must_use]
pub fn create_args(
    spec: &SandboxSpec,
    profile: EgressProfile,
    egress_proxy: Option<&str>,
) -> Vec<String> {
    create_args_for(spec, profile, egress_proxy, None)
}

/// The label naming which A instance (data directory) owns a sandbox,
/// when several share one Microsandbox home.
#[must_use]
pub fn instance_label(instance: &str) -> String {
    format!("batonly.instance={instance}")
}

/// Whether `v` (an `msb inspect` document) carries `instance`'s label in
/// its `labels` field (at the top or under `config`): the string
/// `batonly.instance=<id>` in a list, or the entry `"batonly.instance":
/// "<id>"` in a map. Anything else, or no `labels` field, is no label.
fn json_has_label(v: &serde_json::Value, instance: &str) -> bool {
    use serde_json::Value;
    let labels = v.get("labels").or_else(|| v.get("config")?.get("labels"));
    match labels {
        Some(Value::Array(a)) => a
            .iter()
            .any(|x| x.as_str() == Some(instance_label(instance).as_str())),
        Some(Value::Object(m)) => {
            m.get("batonly.instance").and_then(Value::as_str) == Some(instance)
        }
        _ => false,
    }
}

/// [`create_args`] for the A instance `instance` (its label, so the orphan
/// sweep of another instance on the same home never sees it; `None` labels
/// it [`DEFAULT_INSTANCE`]).
#[must_use]
pub fn create_args_for(
    spec: &SandboxSpec,
    profile: EgressProfile,
    egress_proxy: Option<&str>,
    instance: Option<&str>,
) -> Vec<String> {
    let mut a: Vec<String> = vec![
        "create".into(),
        spec.image.as_str().into(),
        // Never a registry request from create: the image comes only from
        // an approved pull through A's policy ([`crate::pull`]).
        "--pull".into(),
        "never".into(),
        "--name".into(),
        spec.name.as_str().into(),
        "--cpus".into(),
        spec.resources.vcpus.to_string(),
        "--memory".into(),
        format!("{}M", spec.resources.memory_mib),
        "--label".into(),
        OWNER_LABEL.into(),
        "--max-duration".into(),
        format!("{}s", spec.max_lifetime.as_secs().max(1)),
        // Deny first: an allow rule without it leaves everything open.
        "--net-default-egress".into(),
        "deny".into(),
    ];
    for host in &spec.egress {
        a.push("--net-rule".into());
        a.push(format!("allow@{}:tcp:443", host.host()));
    }
    // Every sandbox names its instance (a provider without one is
    // [`DEFAULT_INSTANCE`]), so a provider never lists or acts on another's.
    a.extend([
        "--label".into(),
        instance_label(instance.unwrap_or(DEFAULT_INSTANCE)),
    ]);
    // The guest's disk (spec § 4.3): its root filesystem, where the work
    // directory lives, in whole GiB rounded down (checked on msb 0.7.14: a
    // `1G` root fills at about 923 MiB). Always given and always bounded:
    // never the backend's own default.
    a.extend(["--root-disk".into(), format!("{}G", spec.disk_gib())]);
    match profile {
        EgressProfile::Strict => a.push("--tls-intercept".into()),
        EgressProfile::Relaxed => a.push("--net-strict=false".into()),
    }
    if let Some(url) = egress_proxy.filter(|_| !spec.egress.is_empty()) {
        a.extend([
            "--proxy".into(),
            url.into(),
            "--http-connect-username".into(),
            spec.name.as_str().into(),
            "--http-connect-password-env".into(),
            EGRESS_TOKEN_ENV.into(),
        ]);
    }
    a.push("--quiet".into());
    a
}

/// The `msb pull` arguments: by digest, over HTTPS (never `--insecure`).
/// Pure, so it can be tested.
#[must_use]
pub fn pull_args(image: &ImageRef) -> Vec<String> {
    vec!["pull".into(), image.as_str().into(), "--quiet".into()]
}

/// The `msb exec` arguments. Pure, so it can be tested.
#[must_use]
pub fn exec_args(name: &SandboxName, req: &ExecRequest) -> Vec<String> {
    let mut a: Vec<String> = vec![
        "exec".into(),
        name.as_str().into(),
        // --stream passes output through as it is produced. Without it
        // msb buffers the guest's whole output in A's msb process and
        // delivers it only at exit, so no cap on A's side could bound
        // memory (#376 review: a 3 GB output grew msb to 2.9 GiB).
        "--stream".into(),
        // The guest command gets EOF on stdin from msb itself. Without this
        // flag msb 0.7.14 forwards its own stdin (/dev/null here), and when
        // that forwarding loses a race with a command that has already
        // exited, msb reports `execution stdin closed` and exits 1 in place
        // of the command's own code (seen on a loaded machine: `true` and
        // the stop script came back as exit 1).
        "--no-stdin".into(),
        "--timeout".into(),
        req.timeout.as_secs().max(1).to_string(),
    ];
    if let Some(user) = &req.user {
        a.push("--user".into());
        a.push(user.clone());
    }
    a.push("--".into());
    a.extend(req.argv.iter().cloned());
    a
}

#[derive(Deserialize)]
struct StatusRow {
    name: String,
    status: String,
}

/// The part of `msb inspect --format json` A reads.
#[derive(Deserialize)]
struct InspectRow {
    name: String,
    status: String,
    /// When the sandbox's state last changed: msb updates it on every stop
    /// and start (a boot through `msb ssh serve` included), but not on exec
    /// or SSH sessions (checked on msb 0.7.14), so while it runs it names
    /// the current boot.
    updated_at: String,
}

fn parse_state(s: &str) -> SandboxState {
    match s {
        "Running" => SandboxState::Running,
        "Paused" => SandboxState::Paused,
        "Stopped" | "Crashed" | "Exited" => SandboxState::Stopped,
        _ => SandboxState::Other,
    }
}

/// Runs `msb`. A trait so tests can stand in for the real binary.
#[async_trait]
pub trait MsbRunner: Send + Sync {
    /// Runs `msb` with `args`, feeding nothing on stdin, and returns the exit
    /// code with both streams (each cut at [`ExecOutput::MAX_BYTES`]).
    async fn run(
        &self,
        op: &'static str,
        args: &[String],
        timeout: Duration,
    ) -> Result<ExecOutput, SandboxError>;

    /// Runs `msb` with `args`, writing its standard output to `sink` up to
    /// `cap` bytes. Past `cap`, or at `timeout`, the process is killed.
    async fn run_to(
        &self,
        op: &'static str,
        args: &[String],
        timeout: Duration,
        sink: &mut (dyn tokio::io::AsyncWrite + Unpin + Send),
        cap: u64,
    ) -> Result<StreamOutcome, SandboxError>;

    /// As [`MsbRunner::run`], but with every proxy variable inherited from
    /// A's environment removed and `env` set: how a pull goes through
    /// [`crate::pull::PullProxy`]. When `stop` resolves first, the process
    /// is killed and reaped and the answer is `Ok(None)`; on a timeout it
    /// is killed and reaped too. `exited` is dropped once the process has
    /// exited, also when this future is dropped part-way (the process is
    /// then killed and reaped in the background). A runner that can't do
    /// this refuses, so no pull ever leaves without the policy.
    async fn run_env(
        &self,
        op: &'static str,
        args: &[String],
        env: &[(String, String)],
        timeout: Duration,
        stop: Stop<'_>,
        exited: ExitToken,
    ) -> Result<Option<ExecOutput>, SandboxError> {
        let _ = (op, args, env, timeout, stop, exited);
        Err(SandboxError::Unavailable(
            "this msb runner can't pull images".into(),
        ))
    }
}

/// A signal to stop a running `msb` ([`MsbRunner::run_env`]).
pub type Stop<'a> = std::pin::Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

/// Dropped once a `msb` run has exited ([`MsbRunner::run_env`]); nothing is
/// ever sent on it.
pub type ExitToken = tokio::sync::oneshot::Sender<()>;

/// A running `msb` that is killed and reaped whatever happens: when it is
/// dropped before [`Reaper::done`] (a caller dropped the future), it is
/// killed and reaped on the runtime in the background, and only then is its
/// exit token dropped.
struct Reaper {
    child: Option<tokio::process::Child>,
    exited: Option<ExitToken>,
}

impl Reaper {
    fn child(&mut self) -> &mut tokio::process::Child {
        self.child.as_mut().expect("present until done")
    }

    /// The process has exited and been reaped.
    fn done(&mut self) {
        self.child = None;
        self.exited = None;
    }
}

impl Drop for Reaper {
    fn drop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        let exited = self.exited.take();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let _ = child.kill().await;
                drop(exited);
            });
        } else {
            let _ = child.start_kill();
        }
    }
}

/// How a streamed `msb` run ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamOutcome {
    /// The exit code; `None` when A killed it (over `cap`) or a signal did.
    pub code: Option<i32>,
    /// Bytes written to the sink.
    pub written: u64,
    /// The output went past `cap` and was cut off.
    pub over_cap: bool,
    /// Standard error, at most [`ExecOutput::MAX_BYTES`].
    pub stderr: Vec<u8>,
}

/// The variables of A's environment that reach `msb`, besides `MSB_HOME`:
/// what it needs to find its helpers and its user's directories. Nothing
/// else does: not `SSH_AUTH_SOCK`, proxy settings, A's secrets, nor the many
/// `MSB_*` variables msb reads (`MSB_BACKEND` and `MSB_API_URL` pick a remote
/// backend; `MSB_LIBKRUNFW_PATH`, `MSB_AGENTD_PATH` and others change the VM).
#[cfg(unix)]
pub const PASSED_ENV: &[&str] = &["PATH", "HOME"];
/// The variables of A's environment that reach `msb`, besides `MSB_HOME`
/// (what a Windows program needs to start and find its user's folders).
/// The list may still change once msb is tested on real Windows
/// (feature/20-windows-profile).
#[cfg(not(unix))]
pub const PASSED_ENV: &[&str] = &[
    "PATH",
    "USERNAME",
    "HOMEDRIVE",
    "HOMEPATH",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "PATHEXT",
    "SystemRoot",
    "SystemDrive",
    "windir",
    "ComSpec",
    "USERPROFILE",
    "LOCALAPPDATA",
    "APPDATA",
    "ProgramData",
    "TEMP",
    "TMP",
];

/// A command for `msb` with a clean environment: only [`PASSED_ENV`] from
/// A's environment, and `MSB_HOME` set to `home`. Killed on drop.
#[must_use]
pub fn command(msb: &Path, home: &MsbHome) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(msb);
    cmd.env_clear();
    for k in PASSED_ENV {
        if let Some(v) = std::env::var_os(k) {
            cmd.env(k, v);
        }
    }
    cmd.env("MSB_HOME", home.path()).kill_on_drop(true);
    cmd
}

/// Runs the real `msb` binary with `MSB_HOME` set.
#[derive(Clone, Debug)]
pub struct MsbCommand {
    msb: PathBuf,
    home: MsbHome,
}

impl MsbCommand {
    /// Uses the `msb` at `msb` with `home` as `MSB_HOME`. Crate-private: the
    /// way in is [`MsbProvider::start`], which checks msb's version.
    #[must_use]
    pub(crate) fn new(msb: PathBuf, home: MsbHome) -> Self {
        Self { msb, home }
    }
}

#[async_trait]
impl MsbRunner for MsbCommand {
    async fn run(
        &self,
        op: &'static str,
        args: &[String],
        timeout: Duration,
    ) -> Result<ExecOutput, SandboxError> {
        let out = self.run_inner(op, args, None, timeout, None, None).await?;
        out.ok_or(SandboxError::Protocol {
            op,
            detail: "stopped without a stop signal".into(),
        })
    }

    async fn run_env(
        &self,
        op: &'static str,
        args: &[String],
        env: &[(String, String)],
        timeout: Duration,
        stop: Stop<'_>,
        exited: ExitToken,
    ) -> Result<Option<ExecOutput>, SandboxError> {
        self.run_inner(op, args, Some(env), timeout, Some(stop), Some(exited))
            .await
    }

    async fn run_to(
        &self,
        op: &'static str,
        args: &[String],
        timeout: Duration,
        sink: &mut (dyn tokio::io::AsyncWrite + Unpin + Send),
        cap: u64,
    ) -> Result<StreamOutcome, SandboxError> {
        use tokio::io::AsyncWriteExt;
        let mut child = self.spawn(args, None)?;
        let mut out = child.stdout.take().expect("piped");
        let mut err = child.stderr.take().expect("piped");
        // Its own task: if the output goes over `cap` the process is killed
        // first, and only then can standard error reach its end.
        let stderr_task = tokio::spawn(async move { read_capped(&mut err).await.map(|(b, _)| b) });
        let work = async {
            let copy = async {
                let mut buf = vec![0u8; 64 * 1024];
                let mut written = 0u64;
                loop {
                    let n = out.read(&mut buf).await?;
                    if n == 0 {
                        return Ok::<_, std::io::Error>((written, false));
                    }
                    let room = cap.saturating_sub(written);
                    let take = usize::try_from(room).unwrap_or(usize::MAX).min(n);
                    sink.write_all(&buf[..take]).await?;
                    written += take as u64;
                    if take < n {
                        return Ok((written, true));
                    }
                }
            };
            let (written, over_cap) = copy.await?;
            sink.flush().await?;
            let code = if over_cap {
                // Stop the guest command now rather than drain it.
                let _ = child.kill().await;
                None
            } else {
                child.wait().await?.code()
            };
            let stderr = stderr_task.await.map_err(|e| SandboxError::Protocol {
                op,
                detail: e.to_string(),
            })??;
            Ok::<_, SandboxError>(StreamOutcome {
                code,
                written,
                over_cap,
                stderr,
            })
        };
        match tokio::time::timeout(timeout, Box::pin(work)).await {
            Ok(r) => r,
            Err(_) => Err(SandboxError::Timeout { op }),
        }
    }
}

impl MsbCommand {
    async fn run_inner(
        &self,
        op: &'static str,
        args: &[String],
        env: Option<&[(String, String)]>,
        timeout: Duration,
        stop: Option<Stop<'_>>,
        exited: Option<ExitToken>,
    ) -> Result<Option<ExecOutput>, SandboxError> {
        type Captured = (Vec<u8>, bool);
        enum End {
            Read(std::io::Result<(Captured, Captured)>),
            TimedOut,
            Stopped,
        }
        let deadline = tokio::time::Instant::now() + timeout;
        let mut child = Reaper {
            child: Some(self.spawn(args, env)?),
            exited,
        };
        let mut out = child.child().stdout.take().expect("piped");
        let mut err = child.child().stderr.take().expect("piped");
        let end = {
            let read = async {
                let (o, e) = tokio::join!(read_capped(&mut out), read_capped(&mut err));
                Ok((o?, e?))
            };
            let stop = async {
                match stop {
                    Some(s) => s.await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                r = tokio::time::timeout_at(deadline, read) => r.map_or(End::TimedOut, End::Read),
                () = stop => End::Stopped,
            }
        };
        // Every way out but a normal exit kills the process and waits for
        // it, so nothing it writes outlives this call.
        let (o, e) = match end {
            End::Read(Ok(oe)) => oe,
            End::Read(Err(e)) => {
                let _ = child.child().kill().await;
                child.done();
                return Err(e.into());
            }
            End::TimedOut => {
                let _ = child.child().kill().await;
                child.done();
                return Err(SandboxError::Timeout { op });
            }
            End::Stopped => {
                let _ = child.child().kill().await;
                child.done();
                return Ok(None);
            }
        };
        // Past the cap on either stream, stop the command rather than let it
        // keep producing output nobody reads.
        let code = if o.1 || e.1 {
            let _ = child.child().kill().await;
            None
        } else if let Ok(status) = tokio::time::timeout_at(deadline, child.child().wait()).await {
            status?.code()
        } else {
            let _ = child.child().kill().await;
            child.done();
            return Err(SandboxError::Timeout { op });
        };
        child.done();
        Ok(Some(ExecOutput {
            code,
            stdout: o.0,
            stderr: e.0,
        }))
    }

    fn spawn(
        &self,
        args: &[String],
        env: Option<&[(String, String)]>,
    ) -> Result<tokio::process::Child, SandboxError> {
        // A clean environment (only PASSED_ENV and MSB_HOME): none of A's
        // proxy settings (NO_PROXY would bypass the policy proxy) or MSB_*
        // variables reach msb. A pull then adds only the policy proxy's.
        let mut cmd = command(&self.msb, &self.home);
        if let Some(env) = env {
            cmd.envs(env.iter().map(|(k, v)| (k, v)));
        }
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    SandboxError::Unavailable(format!("msb not found at {}", self.msb.display()))
                } else {
                    SandboxError::Io(e)
                }
            })
    }
}

/// Reads a stream to its end or to [`ExecOutput::MAX_BYTES`], whichever
/// comes first. Returns the bytes and whether the cap was reached (the
/// caller then kills the process instead of draining it).
async fn read_capped<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut kept = Vec::new();
    let mut buf = vec![0u8; 8192];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            return Ok((kept, false));
        }
        let room = ExecOutput::MAX_BYTES.saturating_sub(kept.len());
        kept.extend_from_slice(&buf[..n.min(room)]);
        if n > room {
            return Ok((kept, true));
        }
    }
}

/// Where A instances register on a home: `instances/<id>` holds the
/// instance's data directory, and `instances/<id>.lock` is locked while it
/// runs.
const INSTANCES_DIR: &str = "instances";

/// An A instance's registration on a home, held while it runs: its lock
/// tells other instances it is running.
#[derive(Debug)]
pub struct Registration {
    _lock: std::fs::File,
}

/// Registers A instance `instance` (data directory `data_dir`) on `home`
/// and marks it running until the result is dropped.
///
/// # Errors
///
/// [`SandboxError::Invalid`] for another shape of `instance`;
/// [`SandboxError::Busy`] when it already runs (another process on the
/// same data directory); I/O errors.
pub fn register_instance(
    home: &MsbHome,
    instance: &str,
    data_dir: &Path,
) -> Result<Registration, SandboxError> {
    if !crate::ssh::valid_instance(instance) {
        return Err(SandboxError::Invalid("instance must be [a-z0-9]{1,32}"));
    }
    let dir = home.path().join(INSTANCES_DIR);
    ensure_private_dir(&dir, "the instances directory")?;
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(format!("{instance}.lock")))?;
    match lock.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => {
            return Err(SandboxError::Busy(format!(
                "instance {instance} runs already"
            )));
        }
        Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
    }
    let mut tmp = tempfile::Builder::new().prefix(".reg.").tempfile_in(&dir)?;
    std::io::Write::write_all(&mut tmp, data_dir.to_string_lossy().as_bytes())?;
    tmp.persist(dir.join(instance))
        .map_err(|e| SandboxError::Io(e.error))?;
    // It runs again: whatever was noted of its data directory being away
    // no longer holds (N7).
    let _ = std::fs::remove_file(dir.join(format!("{instance}.gone")));
    Ok(Registration { _lock: lock })
}

/// The A instances registered on `home` other than `current`: each with
/// its data directory and whether it runs now.
///
/// # Errors
///
/// An I/O error reading the registry or a registration: an unreadable
/// registry is never taken for an empty one (a caller that forgets
/// instances must not act on a partial list).
pub fn other_instances(
    home: &MsbHome,
    current: &str,
) -> Result<Vec<(String, PathBuf, bool)>, SandboxError> {
    let dir = home.path().join(INSTANCES_DIR);
    let entries = match std::fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let mut out = Vec::new();
    for e in entries {
        let e = e?;
        let id = e.file_name().to_string_lossy().into_owned();
        if id == current || !crate::ssh::valid_instance(&id) || !e.file_type()?.is_file() {
            continue;
        }
        let data_dir = std::fs::read_to_string(e.path())?;
        let running = match std::fs::OpenOptions::new()
            .write(true)
            .open(dir.join(format!("{id}.lock")))
        {
            Ok(f) => matches!(f.try_lock(), Err(std::fs::TryLockError::WouldBlock)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e.into()),
        };
        out.push((id, PathBuf::from(data_dir), running));
    }
    Ok(out)
}

/// Drops the authorised keys of an instance that doesn't run, under its
/// instance lock: one that runs (or is being forgotten by another process)
/// is never touched, as in [`MsbProvider::forget_instance`].
///
/// # Errors
///
/// [`SandboxError::Busy`] when the instance runs; I/O errors, and those of
/// [`crate::ssh::forget_instance_keys`].
pub fn forget_idle_instance_keys(home: &MsbHome, instance: &str) -> Result<(), SandboxError> {
    if !crate::ssh::valid_instance(instance) {
        return Err(SandboxError::Invalid("not another instance"));
    }
    let dir = home.path().join(INSTANCES_DIR);
    ensure_private_dir(&dir, "the instances directory")?;
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(format!("{instance}.lock")))?;
    match lock.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => {
            return Err(SandboxError::Busy(format!("instance {instance} runs")));
        }
        Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
    }
    crate::ssh::forget_instance_keys(home, instance)
}

/// Microsandbox as a [`SandboxProvider`].
pub struct MsbProvider<R = MsbCommand> {
    runner: R,
    profile: EgressProfile,
    /// How the pull proxy reaches registries; tests stand in for it.
    net: std::sync::Arc<dyn Net>,
    /// A's networks for tests; `None` lists the interfaces at each pull.
    local: Option<LocalNets>,
    /// One pull or create at a time per `MSB_HOME` (shared by every
    /// provider on the same home in this process), so a pull's measurement
    /// and cleanup of the image cache see only its own writes. Not covered:
    /// `exec`, `copy` and the other calls, and the user's own `msb` runs;
    /// the risk is low, since those don't write the image cache. The value
    /// is the images a dropped pull may have left registered, removed by
    /// the next pull or create.
    cache_lock: CacheLock,
    /// [`BUSY_WAIT`]; tests shorten it.
    busy_wait: Duration,
    /// The proxy every sandbox's egress goes through. Without one, only
    /// sandboxes with no egress can be created.
    egress: Option<std::sync::Arc<EgressProxy>>,
    /// Made by [`MsbProvider::start`]: msb's version is checked again before
    /// each create and SSH connection, and kept sandboxes' egress is checked
    /// before use. Off for the test runners.
    checked: bool,
    /// [`EGRESS_DIR`] in the home, when there is a home.
    token_dir: Option<PathBuf>,
    /// Sandboxes whose egress went through [`MsbProvider::verify_egress`]
    /// (a sandbox's proxy can't change, nor this provider's).
    verified: std::sync::Mutex<std::collections::HashSet<String>>,
    /// The A instance this provider serves, when several share a home: its
    /// sandboxes carry [`instance_label`], and only they are listed.
    instance: Option<String>,
}

type CacheLock = std::sync::Arc<tokio::sync::Mutex<Vec<ImageRef>>>;

/// How long a pull or create waits for another one on the same home.
const BUSY_WAIT: Duration = Duration::from_secs(60);

/// The lock for one `MSB_HOME`, keyed by its canonical path (on macOS
/// `/tmp/x` and `/private/tmp/x` are one home).
fn home_lock(home: &Path) -> CacheLock {
    type Locks = std::collections::HashMap<PathBuf, CacheLock>;
    static LOCKS: std::sync::LazyLock<std::sync::Mutex<Locks>> =
        std::sync::LazyLock::new(std::sync::Mutex::default);
    let key = std::fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    LOCKS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .entry(key)
        .or_default()
        .clone()
}

impl MsbProvider<MsbCommand> {
    /// The real backend: `msb` at `msb`, state in `home`. Checks msb's
    /// version against [`TESTED_MSB_VERSIONS`] and starts the egress proxy
    /// ([`crate::egress`]), on the port it had before if that is free. One
    /// provider per home: the port file is the last started provider's.
    ///
    /// # Errors
    ///
    /// [`SandboxError::Unavailable`] if msb is missing or not a tested
    /// version (Mode 3 is then not offered, and the message says why); I/O
    /// errors starting the proxy.
    /// Kept sandboxes whose egress doesn't go through the proxy started
    /// here (its port was taken, or their credential is gone) are stopped
    /// ([`MsbProvider::verify_egress`]).
    pub async fn start(msb: PathBuf, home: MsbHome) -> Result<Self, SandboxError> {
        Self::start_for(msb, home, None).await
    }

    /// [`MsbProvider::start`] for the A instance `instance` (`[a-z0-9]`,
    /// 1–32), when several A instances (data directories) may share one
    /// home: its sandboxes carry [`instance_label`] and only they are listed
    /// (so swept, reconciled or verified), and its proxy port and egress
    /// credentials are kept apart from the others'.
    ///
    /// # Errors
    ///
    /// As [`MsbProvider::start`]; [`SandboxError::Invalid`] for another
    /// shape of `instance`.
    pub async fn start_for(
        msb: PathBuf,
        home: MsbHome,
        instance: Option<&str>,
    ) -> Result<Self, SandboxError> {
        if let Some(i) = instance
            && !crate::ssh::valid_instance(i)
        {
            return Err(SandboxError::Invalid("instance must be [a-z0-9]{1,32}"));
        }
        let (port_file, dir) = match instance {
            None => (
                home.path().join(EGRESS_PORT_FILE),
                home.path().join(EGRESS_DIR),
            ),
            Some(i) => (
                home.path().join(format!("{EGRESS_PORT_FILE}-{i}")),
                home.path().join(EGRESS_DIR).join(i),
            ),
        };
        let mut p = Self::start_without_egress(msb, home).await?;
        // A removal that stopped between its part and the merge is repaired.
        crate::ssh::repair_authorized_keys(&p.runner.home)?;
        p.instance = instance.map(str::to_owned);
        if instance.is_some() {
            ensure_private_dir(
                &p.runner.home.path().join(EGRESS_DIR),
                "the egress directory",
            )?;
        }
        ensure_private_dir(&dir, "the egress credentials directory")?;
        let port = std::fs::read_to_string(&port_file)
            .ok()
            .and_then(|s| s.trim().parse::<u16>().ok())
            .filter(|p| *p >= 1024);
        let proxy = EgressProxy::start(port).await?;
        if port != Some(proxy.port()) {
            std::fs::write(&port_file, proxy.port().to_string())?;
        }
        for e in std::fs::read_dir(&dir)?.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let token = std::fs::read_to_string(e.path()).unwrap_or_default();
            let token = token.trim();
            if SandboxName::parse(&name).is_ok()
                && token.len() == 48
                && token.bytes().all(|b| b.is_ascii_hexdigit())
            {
                proxy.register(&name, token.to_owned());
            }
        }
        p.token_dir = Some(dir);
        let p = p.with_egress_proxy(std::sync::Arc::new(proxy));
        p.reconcile_egress().await;
        Ok(p)
    }

    /// The `msb` this provider runs, whose version it checked: the one the
    /// host-side SSH server must run too.
    #[must_use]
    pub fn checked_msb_path(&self) -> &Path {
        &self.runner.msb
    }

    /// The Microsandbox home.
    #[must_use]
    pub fn home(&self) -> &MsbHome {
        &self.runner.home
    }

    /// Removes everything of A instance `instance` (another one, which no
    /// longer exists: its data directory is gone or has another instance
    /// now): its sandboxes, its authorised keys, its proxy port file, its
    /// egress credentials and its registration.
    ///
    /// # Errors
    ///
    /// Listing or removing its sandboxes failed (the rest is kept for a
    /// later try).
    pub async fn forget_instance(
        &self,
        instance: &str,
        expected_data_dir: &Path,
    ) -> Result<(), SandboxError> {
        if !crate::ssh::valid_instance(instance) || self.instance.as_deref() == Some(instance) {
            return Err(SandboxError::Invalid("not another instance"));
        }
        let home = self.runner.home.path();
        // The instance's lock, held to the end: an instance that runs (or is
        // being forgotten by another process) is never touched. The lock file
        // itself stays, so no second process can lock another file of the
        // same name.
        let dir = home.join(INSTANCES_DIR);
        ensure_private_dir(&dir, "the instances directory")?;
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join(format!("{instance}.lock")))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(SandboxError::Busy(format!("instance {instance} runs")));
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
        }
        // Still the registration the caller judged gone, read under the lock:
        // an instance that registered again (another data directory) is not
        // destroyed.
        let registered = match std::fs::read_to_string(dir.join(instance)) {
            Ok(t) => Some(t),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        if registered.is_some_and(|t| Path::new(&t) != expected_data_dir) {
            return Err(SandboxError::Busy(format!(
                "instance {instance} is registered for another data directory"
            )));
        }
        // Keys first: whatever fails below, no connection is let in for this
        // instance's sandboxes any more.
        crate::ssh::forget_instance_keys(&self.runner.home, instance)?;
        let args: Vec<String> = vec![
            "status".into(),
            "--all".into(),
            "--label".into(),
            OWNER_LABEL.into(),
            "--label".into(),
            instance_label(instance),
            "--format".into(),
            "json".into(),
        ];
        let out = self.ok("status", &args, OP_TIMEOUT).await?;
        let rows: Vec<StatusRow> =
            serde_json::from_slice(&out.stdout).map_err(|e| SandboxError::Protocol {
                op: "status",
                detail: e.to_string(),
            })?;
        let mut left = 0usize;
        for name in rows.iter().filter_map(|r| SandboxName::parse(&r.name).ok()) {
            // Whatever the status filter did, only a sandbox that itself
            // carries this instance's label is removed.
            if !matches!(self.has_instance_label(&name, instance).await, Ok(true)) {
                tracing::warn!(target: "batonly_sandbox::msb", code = "forget_skipped", "a sandbox could not be shown to carry the instance's label and was left alone");
                left += 1;
                continue;
            }
            let rm = [
                "remove".into(),
                "--force".into(),
                name.as_str().into(),
                "--quiet".into(),
            ];
            self.ok("remove", &rm, OP_TIMEOUT).await?;
        }
        if left > 0 {
            // Registration, credentials and port file stay: the instance is
            // not gone, and a later try finishes it.
            return Err(SandboxError::Incomplete {
                op: "forget_instance",
                left,
            });
        }
        let _ = std::fs::remove_file(home.join(format!("{EGRESS_PORT_FILE}-{instance}")));
        let _ = std::fs::remove_dir_all(home.join(EGRESS_DIR).join(instance));
        // The registration (the lock file stays).
        match std::fs::remove_file(dir.join(instance)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        drop(lock);
        Ok(())
    }

    /// Whether `msb inspect` shows `name` with `instance`'s label, as
    /// `batonly.instance=<id>` (a string in the `labels` list) or a `batonly.instance`
    /// entry (the `labels` map). A sandbox whose labels can't be seen has none.
    async fn has_instance_label(
        &self,
        name: &SandboxName,
        instance: &str,
    ) -> Result<bool, SandboxError> {
        let args = [
            "inspect".into(),
            name.as_str().into(),
            "--format".into(),
            "json".into(),
        ];
        let out = self.runner.run("inspect", &args, OP_TIMEOUT).await?;
        if out.code != Some(0) {
            // Gone already, or unreadable: not ours to remove.
            return Ok(false);
        }
        let v: serde_json::Value =
            serde_json::from_slice(&out.stdout).map_err(|e| SandboxError::Protocol {
                op: "inspect",
                detail: e.to_string(),
            })?;
        Ok(json_has_label(&v, instance))
    }

    /// The A instance this provider serves ([`MsbProvider::start_for`]).
    #[must_use]
    pub fn instance(&self) -> Option<&str> {
        self.instance.as_deref()
    }

    /// As [`MsbProvider::start`] without the egress proxy, for a component
    /// that only reads sandboxes' state (the host-side SSH server): msb's
    /// version is checked, and it can create only sandboxes with no egress.
    ///
    /// # Errors
    ///
    /// As [`MsbProvider::start`].
    pub async fn start_without_egress(msb: PathBuf, home: MsbHome) -> Result<Self, SandboxError> {
        let lock = home_lock(home.path());
        let mut p =
            Self::with_runner_unchecked(MsbCommand::new(msb, home), EgressProfile::for_platform());
        p.cache_lock = lock;
        p.check_version().await?;
        p.checked = true;
        Ok(p)
    }
}

impl<R: MsbRunner> MsbProvider<R> {
    /// A backend over any runner, for tests: msb's version is never
    /// checked, nor kept sandboxes' egress. A's app uses
    /// [`MsbProvider::start`].
    #[doc(hidden)]
    pub fn with_runner_unchecked(runner: R, profile: EgressProfile) -> Self {
        Self {
            runner,
            profile,
            net: std::sync::Arc::new(SystemNet),
            local: None,
            cache_lock: std::sync::Arc::default(),
            busy_wait: BUSY_WAIT,
            egress: None,
            checked: false,
            token_dir: None,
            verified: std::sync::Mutex::default(),
            instance: None,
        }
    }

    /// Serves the A instance `instance`, for tests.
    #[cfg(test)]
    pub(crate) fn with_instance(mut self, instance: &str) -> Self {
        self.instance = Some(instance.to_owned());
        self
    }

    /// Turns on the checks [`MsbProvider::start`] turns on, for tests.
    #[cfg(test)]
    pub(crate) fn with_checks(mut self, token_dir: Option<PathBuf>) -> Self {
        self.checked = true;
        self.token_dir = token_dir;
        self
    }

    /// Checks that sandbox `name`'s egress goes through this provider's
    /// proxy, with its credential on file. A kept sandbox created with a
    /// proxy that isn't the one running now (its port was taken when A's
    /// app restarted) would send its traffic to whatever listens there, so
    /// it is stopped and refused for good. A sandbox with no egress always
    /// passes. Does nothing for the test runners.
    ///
    /// # Errors
    ///
    /// [`SandboxError::Policy`] with the reason when it doesn't; errors
    /// reading its configuration.
    pub async fn verify_egress(&self, name: &SandboxName) -> Result<(), SandboxError> {
        if !self.checked
            || self
                .verified
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(name.as_str())
        {
            return Ok(());
        }
        let Some(cfg) = self.egress_config(name).await? else {
            // Gone: whatever comes next fails on its own.
            self.verified
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(name.as_str());
            return Ok(());
        };
        let problem = if cfg.rules == 0 {
            None
        } else {
            match (&self.egress, &cfg.proxy) {
                (None, _) => Some((
                    "has egress, and this provider has no egress proxy".to_owned(),
                    false,
                )),
                (Some(_), None) => Some((
                    "has egress that doesn't go through A's egress proxy".to_owned(),
                    true,
                )),
                (Some(ours), Some((addr, user))) => {
                    if *addr != ours.address() {
                        Some((
                            format!(
                                "was created with the egress proxy at {addr}, but A's egress proxy now listens on {}",
                                ours.address()
                            ),
                            true,
                        ))
                    } else if user.as_deref() != Some(name.as_str())
                        || !ours.is_registered(name.as_str())
                    {
                        Some(("has no egress credential on file".to_owned(), true))
                    } else {
                        None
                    }
                }
            }
        };
        match problem {
            None => {
                self.verified
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(name.as_str().to_owned());
                Ok(())
            }
            Some((why, stop)) => {
                let what = if !stop {
                    "not used".to_owned()
                } else if self.stop(name).await.is_ok() {
                    "stopped; it can't be used again".to_owned()
                } else {
                    // Stop failed or timed out: remove it instead.
                    match self.destroy(name).await {
                        Ok(()) => "stopping it failed, so it was removed".to_owned(),
                        Err(e) => {
                            tracing::error!(
                                target: "batonly_sandbox::egress",
                                "sandbox {name} {why}, and neither stopping nor removing it worked: {e}"
                            );
                            format!(
                                "neither stopping nor removing it worked ({e}); it may still be running: remove it by hand (msb remove --force {name})"
                            )
                        }
                    }
                };
                tracing::warn!(target: "batonly_sandbox::egress", "sandbox {name} {why}: {what}");
                Err(SandboxError::Policy(format!(
                    "sandbox {name} {why}: {what}"
                )))
            }
        }
    }

    /// The egress part of a sandbox's configuration, `None` if it doesn't
    /// exist.
    async fn egress_config(
        &self,
        name: &SandboxName,
    ) -> Result<Option<EgressConfig>, SandboxError> {
        let args = [
            "inspect".into(),
            name.as_str().into(),
            "--format".into(),
            "json".into(),
        ];
        let out = self.runner.run("inspect", &args, OP_TIMEOUT).await?;
        if out.code != Some(0) {
            let d = detail(&out);
            if d.eq_ignore_ascii_case(&format!("error: sandbox not found: {}", name.as_str())) {
                return Ok(None);
            }
            return Err(SandboxError::Backend {
                op: "inspect",
                detail: d,
            });
        }
        let v: serde_json::Value =
            serde_json::from_slice(&out.stdout).map_err(|e| SandboxError::Protocol {
                op: "inspect",
                detail: e.to_string(),
            })?;
        if v.get("name").and_then(serde_json::Value::as_str) != Some(name.as_str()) {
            return Err(SandboxError::Protocol {
                op: "inspect",
                detail: "inspect for another sandbox".into(),
            });
        }
        let net = &v["config"]["network"];
        // A configuration that doesn't say is refused, not read as "no
        // egress".
        let rules = net["policy"]["rules"]
            .as_array()
            .ok_or_else(|| SandboxError::Protocol {
                op: "inspect",
                detail: format!("sandbox {name}'s network policy isn't readable"),
            })?
            .len();
        let proxy = net["outbound_proxy"]["address"].as_str().map(|a| {
            (
                a.to_owned(),
                net["outbound_proxy"]["credentials"]["username"]
                    .as_str()
                    .map(str::to_owned),
            )
        });
        Ok(Some(EgressConfig { rules, proxy }))
    }

    /// Checks every sandbox of A's (at startup), stopping those whose
    /// egress doesn't go through this provider's proxy, and deletes the
    /// credentials of sandboxes msb no longer has.
    async fn reconcile_egress(&self) {
        let names = match self.list_own().await {
            Ok(n) => n,
            Err(e) => {
                tracing::warn!(target: "batonly_sandbox::egress", "can't list sandboxes to check their egress: {e}");
                return;
            }
        };
        if let Some(dir) = &self.token_dir {
            for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                let file = e.file_name().to_string_lossy().into_owned();
                if !names.iter().any(|n| n.as_str() == file) {
                    if let Some(p) = &self.egress {
                        p.unregister(&file);
                    }
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
        for name in names {
            let _ = self.verify_egress(&name).await;
        }
    }

    /// Forgets a removed sandbox's egress credential.
    fn forget_egress(&self, name: &SandboxName) {
        if let Some(p) = &self.egress {
            p.unregister(name.as_str());
        }
        if let Some(dir) = &self.token_dir {
            let _ = std::fs::remove_file(dir.join(name.as_str()));
        }
        self.verified
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(name.as_str());
    }

    /// Sends every sandbox's egress through `proxy`.
    #[must_use]
    pub fn with_egress_proxy(mut self, proxy: std::sync::Arc<EgressProxy>) -> Self {
        self.egress = Some(proxy);
        self
    }

    /// The egress proxy, if any.
    #[must_use]
    pub fn egress_proxy(&self) -> Option<&EgressProxy> {
        self.egress.as_deref()
    }

    /// Checks that msb is one of [`TESTED_MSB_VERSIONS`] and returns its
    /// version.
    ///
    /// # Errors
    ///
    /// [`SandboxError::Unavailable`] for any other version, or when msb
    /// can't be run or doesn't say.
    pub async fn check_version(&self) -> Result<String, SandboxError> {
        let out = self
            .runner
            .run("version", &["--version".into()], OP_TIMEOUT)
            .await?;
        let tested = TESTED_MSB_VERSIONS.join(", ");
        let v = (out.code == Some(0))
            .then(|| parse_msb_version(&out.stdout))
            .flatten()
            .ok_or_else(|| {
                SandboxError::Unavailable(format!(
                    "can't tell msb's version (Batonly runs {tested}): {}",
                    detail(&out)
                ))
            })?;
        if !TESTED_MSB_VERSIONS.contains(&v) {
            return Err(SandboxError::Unavailable(format!(
                "msb {v} is not a version Batonly has checked; it runs {tested}"
            )));
        }
        Ok(v.to_owned())
    }

    #[cfg(test)]
    pub(crate) fn with_net(mut self, net: std::sync::Arc<dyn Net>) -> Self {
        self.net = net;
        self.local = Some(LocalNets::default());
        self
    }

    #[cfg(test)]
    pub(crate) fn with_busy_wait(mut self, wait: Duration) -> Self {
        self.busy_wait = wait;
        self
    }

    /// msb's effective image cache directory, from `msb df` (a user or
    /// managed configuration can move it out of `MSB_HOME`). Fails unless
    /// every image-cache item msb reports sits in one absolute directory.
    async fn cache_dir(&self) -> Result<PathBuf, SandboxError> {
        #[derive(Deserialize)]
        struct Df {
            images: DfGroup,
        }
        #[derive(Deserialize)]
        struct DfGroup {
            items: Vec<DfItem>,
        }
        #[derive(Deserialize)]
        struct DfItem {
            name: String,
            path: PathBuf,
        }
        let args = ["df".into(), "--format".into(), "json".into()];
        let out = self.ok("df", &args, OP_TIMEOUT).await?;
        let df: Df = serde_json::from_slice(&out.stdout).map_err(|e| SandboxError::Protocol {
            op: "df",
            detail: e.to_string(),
        })?;
        let bad = |why: &str| SandboxError::Protocol {
            op: "df",
            detail: format!("can't tell where msb caches images: {why}"),
        };
        let mut dir: Option<&Path> = None;
        for item in &df.images.items {
            let parent = item
                .path
                .parent()
                .filter(|p| p.is_absolute())
                .ok_or_else(|| bad("an item has no absolute directory"))?;
            if dir.is_some_and(|d| d != parent) {
                return Err(bad("items in more than one directory"));
            }
            dir = Some(parent);
        }
        let has = |n: &str| df.images.items.iter().any(|i| i.name == n);
        match dir {
            Some(d) if has("layers") && has("tmp") => Ok(d.to_path_buf()),
            _ => Err(bad("no layers or tmp directory listed")),
        }
    }

    /// After a pull that didn't succeed (msb already gone): remove the
    /// image and every file and directory that appeared in the cache since
    /// `before`, such as partial downloads (`tmp/*.part`) and their locks,
    /// which `msb image remove` leaves behind. When nothing appeared, the
    /// pull added no image data, so an image msb lists now was there before
    /// (deduplicated) and is kept.
    async fn clean_up_pull(&self, image: &ImageRef, cache: &Path, before: &Snapshot) {
        let wrote = snapshot_of(cache)
            .await
            .map_or(true, |now| !now.entries.is_subset(&before.entries));
        if wrote {
            self.remove_image(image).await;
        }
        let (cache, before) = (cache.to_path_buf(), before.entries.clone());
        let left = tokio::task::spawn_blocking(move || remove_new(&cache, &before))
            .await
            .unwrap_or(1);
        if left > 0 {
            tracing::warn!("{left} entries of a failed image pull couldn't be removed");
        }
    }

    /// Best effort; usually "not found", since a stopped pull registers no
    /// image.
    async fn remove_image(&self, image: &ImageRef) {
        let args = [
            "image".into(),
            "remove".into(),
            image.as_str().into(),
            "--quiet".into(),
        ];
        let _ = self.runner.run("image remove", &args, OP_TIMEOUT).await;
    }

    /// Takes the home's lock, waiting at most [`BUSY_WAIT`], and first
    /// removes images a dropped pull may have left registered.
    async fn lock_home(
        &self,
        op: &'static str,
    ) -> Result<tokio::sync::OwnedMutexGuard<Vec<ImageRef>>, SandboxError> {
        let mut guard = tokio::time::timeout(
            self.busy_wait,
            std::sync::Arc::clone(&self.cache_lock).lock_owned(),
        )
        .await
        .map_err(|_| {
            SandboxError::Busy(format!(
                "{op}: another image pull or sandbox creation on this machine is still \
                         running after {} s; try again later",
                self.busy_wait.as_secs()
            ))
        })?;
        for image in std::mem::take(&mut *guard) {
            self.remove_image(&image).await;
        }
        Ok(guard)
    }

    async fn ok(
        &self,
        op: &'static str,
        args: &[String],
        timeout: Duration,
    ) -> Result<ExecOutput, SandboxError> {
        let out = self.runner.run(op, args, timeout).await?;
        if out.code == Some(0) {
            Ok(out)
        } else {
            Err(SandboxError::Backend {
                op,
                detail: detail(&out),
            })
        }
    }

    async fn setup_guest(&self, name: &SandboxName) -> Result<(), SandboxError> {
        let req = ExecRequest {
            argv: vec!["sh".into(), "-c".into(), SETUP_SCRIPT.into()],
            user: Some("root".into()),
            timeout: Duration::from_secs(60),
        };
        let out = self.exec(name, &req).await.map_err(|e| match e {
            SandboxError::Timeout { .. } => SandboxError::Timeout { op: "setup" },
            SandboxError::Backend { detail, .. } => SandboxError::Backend {
                op: "setup",
                detail,
            },
            other => other,
        })?;
        if out.code == Some(0) {
            Ok(())
        } else {
            Err(SandboxError::Backend {
                op: "setup",
                detail: detail(&out),
            })
        }
    }

    /// Refuses unless the sandbox is running: `msb exec` and `msb copy` would
    /// otherwise boot a stopped (expired) sandbox for the call. Its egress
    /// is checked too ([`MsbProvider::verify_egress`]).
    async fn require_running(
        &self,
        name: &SandboxName,
        op: &'static str,
    ) -> Result<(), SandboxError> {
        match self.state(name).await? {
            Some(SandboxState::Running) => self.verify_egress(name).await,
            other => Err(SandboxError::Backend {
                op,
                detail: format!("sandbox {name} is not running ({other:?})"),
            }),
        }
    }
}

/// What [`MsbProvider::verify_egress`] reads from `msb inspect`.
struct EgressConfig {
    /// How many network rules (allow rules: A's sandboxes have no others).
    rules: usize,
    /// The outbound proxy's address and user name.
    proxy: Option<(String, Option<String>)>,
}

/// Writes a sandbox's egress credential, mode 0600.
fn write_token(dir: &Path, name: &SandboxName, token: &str) -> std::io::Result<()> {
    let mut tmp = tempfile::Builder::new().prefix(".tok.").tempfile_in(dir)?;
    std::io::Write::write_all(&mut tmp, token.as_bytes())?;
    // tempfile creates the file with mode 0600 on Unix.
    tmp.persist(dir.join(name.as_str())).map_err(|e| e.error)?;
    Ok(())
}

/// The name of the host-side file `write_file` copies from. msb copies to
/// the guest path as given, whatever the host name, except when the guest
/// already has a directory there: then it copies *into* it, and a host file
/// with the target's own name keeps the name the one asked for. So the
/// target's name is used when it is a plain name on every host, and a fixed
/// one otherwise: on Windows a guest name may be a device (`CON`, `nul.txt`),
/// hold `:` (an NTFS stream) or `<>"|?*`, or end in a dot or space (which
/// Windows strips), none of which may reach a host path. Plain means ASCII
/// letters, digits, `.`, `_` and `-`, not starting or ending with a dot, and
/// at most 100 bytes, so `%TEMP%\bt-in-XXXXXX\<name>` stays under Windows's
/// 260-character `MAX_PATH`. Anything else (a space, Unicode, a leading dot,
/// a longer name) becomes `input` on the host, which changes nothing unless
/// the guest target is an existing directory.
fn host_file_name(guest_path: &str) -> &str {
    const RESERVED: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];
    let base = guest_path.rsplit('/').next().unwrap_or_default();
    let plain = !base.is_empty()
        && base.len() <= 100
        && base
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !base.starts_with('.')
        && !base.ends_with('.');
    // ASCII from here on, so byte slicing is safe.
    let stem = base.split('.').next().unwrap_or_default().as_bytes();
    let device = RESERVED
        .iter()
        .any(|r| stem.eq_ignore_ascii_case(r.as_bytes()))
        || (stem.len() == 4
            && (stem[..3].eq_ignore_ascii_case(b"COM") || stem[..3].eq_ignore_ascii_case(b"LPT"))
            && stem[3].is_ascii_digit());
    if plain && !device { base } else { "input" }
}

/// The host side of `msb copy`. msb tells a host path from `SANDBOX:/path`
/// by its form: an absolute host path is always local (checked on msb 0.7.14
/// on macOS with `/tmp/x/a:b`, and on 0.7.15 on Windows 11 with
/// `C:\Users\…`, `C:/Users/…` and `\\?\C:\…`), while a relative one with
/// a `:` is refused as ambiguous. So the path must be absolute and valid
/// UTF-8 (a lossy conversion could name another file).
fn host_copy_arg(host: &Path) -> Result<String, SandboxError> {
    if !host.is_absolute() {
        return Err(SandboxError::Invalid("temporary directory is not absolute"));
    }
    host.to_str()
        .map(str::to_owned)
        .ok_or(SandboxError::Invalid(
            "temporary directory path is not UTF-8",
        ))
}

/// On Windows, msb starts each VM's process outside the caller's job object.
/// If A's process is in a job that doesn't allow that (`cargo test` puts
/// tests in one; some launchers do too), `msb create` fails with only
/// "Access is denied" (checked on msb 0.7.15, Windows 11). The same text has
/// other causes, so the hint says "possibly".
fn explain_create_error(e: SandboxError) -> SandboxError {
    match e {
        SandboxError::Backend { op, detail }
            if cfg!(windows) && detail.contains("Access is denied. (os error 5)") =>
        {
            SandboxError::Backend {
                op,
                detail: format!(
                    "{detail} (possibly: msb could not start the VM outside this process's \
                     job object, which happens when A's app runs in a job that forbids \
                     breakaway, as under cargo test; a file permission, antivirus or a \
                     locked file can cause the same error)"
                ),
            }
        }
        other => other,
    }
}

fn detail(out: &ExecOutput) -> String {
    let src = if out.stderr.is_empty() {
        &out.stdout
    } else {
        &out.stderr
    };
    let s = String::from_utf8_lossy(&src[..src.len().min(DETAIL_MAX)]);
    s.trim().to_owned()
}

/// The entries of the image cache and the bytes its files take on disk
/// (allocated blocks on Unix), without following links.
#[derive(Clone, Debug, Default)]
struct Snapshot {
    entries: std::collections::HashSet<PathBuf>,
    bytes: u64,
}

/// Walks `dir`. Entries that vanish during the walk are skipped; any other
/// error fails it (the pull then fails closed).
fn snapshot(dir: &Path) -> std::io::Result<Snapshot> {
    let mut snap = Snapshot::default();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let entries = match std::fs::read_dir(&d) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        for entry in entries {
            let path = entry?.path();
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            if meta.is_dir() {
                stack.push(path.clone());
            } else {
                snap.bytes = snap.bytes.saturating_add(on_disk(&meta));
            }
            snap.entries.insert(path);
        }
    }
    Ok(snap)
}

#[cfg(unix)]
fn on_disk(meta: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.blocks().saturating_mul(512)
}

#[cfg(not(unix))]
fn on_disk(meta: &std::fs::Metadata) -> u64 {
    meta.len()
}

async fn snapshot_of(dir: &Path) -> Result<Snapshot, SandboxError> {
    let dir = dir.to_path_buf();
    tokio::task::spawn_blocking(move || snapshot(&dir))
        .await
        .map_err(|e| SandboxError::Io(std::io::Error::other(e)))?
        .map_err(SandboxError::Io)
}

/// Resolves when the cache has grown past `budget` over `base` (a policy
/// error) or can't be measured (an I/O error): either stops the pull.
async fn cache_over(dir: &Path, base: u64, budget: u64, limit: PullLimit) -> SandboxError {
    loop {
        tokio::time::sleep(DISK_POLL).await;
        match snapshot_of(dir).await {
            Ok(now) if now.bytes.saturating_sub(base) > budget => {
                return too_big("cache", now.bytes - base, limit);
            }
            Ok(_) => {}
            Err(e) => return e,
        }
    }
}

/// Removes every entry under `cache` that isn't in `before`, deepest first
/// so directories are empty when their turn comes. Returns how many stayed.
fn remove_new(cache: &Path, before: &std::collections::HashSet<PathBuf>) -> usize {
    let Ok(now) = snapshot(cache) else {
        return 1;
    };
    let mut new: Vec<&PathBuf> = now.entries.difference(before).collect();
    new.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
    new.into_iter()
        .filter(|p| {
            let gone = std::fs::symlink_metadata(p).map_or(true, |m| {
                if m.is_dir() {
                    std::fs::remove_dir(p).is_ok()
                } else {
                    std::fs::remove_file(p).is_ok()
                }
            });
            !gone
        })
        .count()
}

/// Holds the home's lock for a pull. While armed (the pull hasn't reached
/// its own cleanup), dropping it, as when the caller drops the pull's
/// future, cleans up in the background: it waits for msb to exit, removes
/// what appeared in the cache, and leaves the image for the next pull or
/// create to remove; only then is the lock released.
struct PullGuard {
    lock: Option<tokio::sync::OwnedMutexGuard<Vec<ImageRef>>>,
    armed: Option<Armed>,
}

struct Armed {
    image: ImageRef,
    cache: PathBuf,
    before: std::collections::HashSet<PathBuf>,
    exited: tokio::sync::oneshot::Receiver<()>,
}

impl Drop for PullGuard {
    fn drop(&mut self) {
        let (Some(mut lock), Some(a)) = (self.lock.take(), self.armed.take()) else {
            return;
        };
        let Armed {
            image,
            cache,
            before,
            exited,
        } = a;
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                // The runner drops its token once msb is reaped.
                let _ = tokio::time::timeout(OP_TIMEOUT, exited).await;
                let left = tokio::task::spawn_blocking(move || remove_new(&cache, &before))
                    .await
                    .unwrap_or(1);
                if left > 0 {
                    tracing::warn!("{left} entries of a dropped image pull couldn't be removed");
                }
                lock.push(image);
            });
        } else {
            remove_new(&cache, &before);
            lock.push(image);
        }
    }
}

/// After msb reported success: the cache must have grown, within its
/// budget, and bytes must have come through the proxy. The image wasn't
/// cached, so anything else means the checks didn't see the pull.
async fn judge_success(
    cache: &Path,
    before: &Snapshot,
    downloaded: u64,
    limit: PullLimit,
) -> Result<PullReport, SandboxError> {
    let growth = snapshot_of(cache).await?.bytes.saturating_sub(before.bytes);
    if growth > limit.disk_budget() {
        return Err(too_big("cache", growth, limit));
    }
    if growth == 0 || downloaded == 0 {
        return Err(SandboxError::Protocol {
            op: "pull",
            detail: format!(
                "msb reported success, but {downloaded} bytes came through the policy proxy \
                 and its cache grew by {growth}"
            ),
        });
    }
    Ok(PullReport {
        downloaded,
        cache_growth: growth,
    })
}

fn too_big(what: &str, bytes: u64, limit: PullLimit) -> SandboxError {
    SandboxError::Policy(format!(
        "image {what} reached {} MiB, over its limit of {} MiB",
        bytes >> 20,
        limit.bytes() >> 20
    ))
}

#[async_trait]
impl<R: MsbRunner> SandboxProvider for MsbProvider<R> {
    async fn pull(&self, image: &ImageRef, limit: PullLimit) -> Result<PullReport, SandboxError> {
        let lock = self.lock_home("pull").await?;
        // Already cached: no registry request at all.
        let inspect = [
            "image".into(),
            "inspect".into(),
            image.as_str().into(),
            "--format".into(),
            "json".into(),
        ];
        if self
            .runner
            .run("image inspect", &inspect, OP_TIMEOUT)
            .await?
            .code
            == Some(0)
        {
            return Ok(PullReport {
                downloaded: 0,
                cache_growth: 0,
            });
        }
        let cache = self.cache_dir().await?;
        let before = snapshot_of(&cache).await?;
        let (exit_token, exited) = tokio::sync::oneshot::channel();
        // From here on, a dropped future still cleans up.
        let mut guard = PullGuard {
            lock: Some(lock),
            armed: Some(Armed {
                image: image.clone(),
                cache: cache.clone(),
                before: before.entries.clone(),
                exited,
            }),
        };
        let local = match &self.local {
            Some(l) => l.clone(),
            None => LocalNets::from_system().map_err(|e| {
                SandboxError::Unavailable(format!("can't list this machine's networks: {e}"))
            })?,
        };
        let proxy = PullProxy::start_with(limit.network_budget(), self.net.clone(), local).await?;
        let env = proxy.env();
        let args = pull_args(image);
        let why: std::sync::Mutex<Option<SandboxError>> = std::sync::Mutex::new(None);
        // Stops msb when the download goes over its budget or the cache
        // grows past its own (or can't be measured).
        let stop: Stop<'_> = Box::pin(async {
            tokio::select! {
                () = proxy.over_budget() => {}
                e = cache_over(&cache, before.bytes, limit.disk_budget(), limit) => {
                    *why.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(e);
                }
            }
        });
        let ran = self
            .runner
            .run_env("pull", &args, &env, PULL_TIMEOUT, stop, exit_token)
            .await;
        let downloaded = proxy.received();
        let over = proxy.is_over_budget();
        let refused = proxy.refused();
        drop(proxy);
        let outcome = match ran {
            _ if over => Err(too_big("download", downloaded, limit)),
            Err(e) => Err(e),
            Ok(None) => Err(why
                .into_inner()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .unwrap_or(SandboxError::Protocol {
                    op: "pull",
                    detail: "stopped".into(),
                })),
            Ok(Some(out)) if out.code != Some(0) => Err(if refused.is_empty() {
                SandboxError::Backend {
                    op: "pull",
                    detail: detail(&out),
                }
            } else {
                SandboxError::Policy(format!(
                    "registry address not allowed: {}",
                    refused.join("; ")
                ))
            }),
            Ok(Some(_)) => judge_success(&cache, &before, downloaded, limit).await,
        };
        if outcome.is_err() {
            self.clean_up_pull(image, &cache, &before).await;
        }
        guard.armed = None;
        outcome
    }

    async fn create(&self, spec: &SandboxSpec) -> Result<(), SandboxError> {
        spec.check()?;
        let proxy = self.egress.as_ref().map(|p| p.url());
        if !spec.egress.is_empty() {
            if self.profile == EgressProfile::Relaxed {
                return Err(SandboxError::Unavailable(
                    "no sandbox egress on Windows: the relaxed profile matches by address, so only a sandbox with no egress runs here (docs/dev/sandbox-windows.md)".into(),
                ));
            }
            if proxy.is_none() {
                return Err(SandboxError::Unavailable(
                    "no egress proxy: a sandbox with egress can't be created".into(),
                ));
            }
        }
        if self.checked {
            // An msb upgraded while A's app runs is caught here.
            self.check_version().await?;
        }
        let _one = self.lock_home("create").await?;
        let token = match &self.egress {
            Some(p) if !spec.egress.is_empty() => {
                let t = crate::egress::new_token();
                if let Some(dir) = &self.token_dir {
                    write_token(dir, &spec.name, &t)?;
                }
                p.register(spec.name.as_str(), t.clone());
                Some(t)
            }
            _ => None,
        };
        let args = create_args_for(
            spec,
            self.profile,
            proxy.as_deref(),
            self.instance.as_deref(),
        );
        let created = match &token {
            None => self.ok("create", &args, CREATE_TIMEOUT).await.map(|_| ()),
            Some(t) => {
                let env = [(EGRESS_TOKEN_ENV.to_owned(), t.clone())];
                let (exit_token, _exited) = tokio::sync::oneshot::channel();
                match self
                    .runner
                    .run_env(
                        "create",
                        &args,
                        &env,
                        CREATE_TIMEOUT,
                        Box::pin(std::future::pending()),
                        exit_token,
                    )
                    .await
                {
                    Ok(Some(out)) if out.code == Some(0) => Ok(()),
                    Ok(Some(out)) => Err(SandboxError::Backend {
                        op: "create",
                        detail: detail(&out),
                    }),
                    Ok(None) => Err(SandboxError::Protocol {
                        op: "create",
                        detail: "stopped".into(),
                    }),
                    Err(e) => Err(e),
                }
            }
        };
        if let Err(e) = created {
            // A create that failed or timed out part-way may have left a
            // labelled sandbox; remove it so a retry starts clean.
            let _ = self.destroy(&spec.name).await;
            self.forget_egress(&spec.name);
            return Err(explain_create_error(e));
        }
        if let Err(e) = self.setup_guest(&spec.name).await {
            let _ = self.destroy(&spec.name).await;
            return Err(e);
        }
        Ok(())
    }

    async fn exec(
        &self,
        name: &SandboxName,
        req: &ExecRequest,
    ) -> Result<ExecOutput, SandboxError> {
        if req.argv.is_empty() {
            return Err(SandboxError::Invalid("exec needs a program"));
        }
        self.require_running(name, "exec").await?;
        let started = tokio::time::Instant::now();
        // The margin lets msb report the guest timeout itself first.
        let out = self
            .runner
            .run(
                "exec",
                &exec_args(name, req),
                req.timeout.saturating_add(Duration::from_secs(15)),
            )
            .await?;
        if out.code == Some(0) {
            return Ok(out);
        }
        // msb exits 1 both for the guest's `exit 1` and for its own failures
        // (its timeout, a sandbox that vanished), and its error text can't be
        // told apart from the guest's output. So: a run that lasted the whole
        // timeout is a timeout, and a sandbox no longer running is a backend
        // failure; anything else is the command's own result.
        if started.elapsed() >= req.timeout {
            return Err(SandboxError::Timeout { op: "exec" });
        }
        if self.state(name).await? != Some(SandboxState::Running) {
            return Err(SandboxError::Backend {
                op: "exec",
                detail: format!("sandbox {name} stopped during the command"),
            });
        }
        Ok(out)
    }

    async fn write_file(
        &self,
        name: &SandboxName,
        guest_path: &str,
        bytes: &[u8],
    ) -> Result<(), SandboxError> {
        if !guest_path.starts_with('/')
            || guest_path.contains('\0')
            || guest_path.ends_with('/')
            || guest_path.split('/').any(|c| c == ".." || c == ".")
        {
            return Err(SandboxError::Invalid(
                "guest path must be an absolute file path with no . or ..",
            ));
        }
        self.require_running(name, "copy").await?;
        // A private directory (0700 on Unix; the user's own %TEMP% on
        // Windows), removed when `dir` drops.
        let dir = tempfile::Builder::new().prefix("bt-in-").tempdir()?;
        let host = dir.path().join(host_file_name(guest_path));
        tokio::fs::write(&host, bytes).await?;
        let args = vec![
            "copy".into(),
            "--quiet".into(),
            host_copy_arg(&host)?,
            format!("{}:{guest_path}", name.as_str()),
        ];
        self.ok("copy", &args, OP_TIMEOUT).await?;
        Ok(())
    }

    async fn pause(&self, name: &SandboxName) -> Result<(), SandboxError> {
        self.ok(
            "pause",
            &["pause".into(), name.as_str().into(), "--quiet".into()],
            OP_TIMEOUT,
        )
        .await?;
        Ok(())
    }

    async fn resume(&self, name: &SandboxName) -> Result<(), SandboxError> {
        self.verify_egress(name).await?;
        self.ok(
            "resume",
            &["resume".into(), name.as_str().into(), "--quiet".into()],
            OP_TIMEOUT,
        )
        .await?;
        Ok(())
    }

    async fn stop(&self, name: &SandboxName) -> Result<(), SandboxError> {
        let args = [
            "stop".into(),
            name.as_str().into(),
            "--force".into(),
            "--quiet".into(),
        ];
        self.ok("stop", &args, OP_TIMEOUT).await?;
        Ok(())
    }

    async fn destroy(&self, name: &SandboxName) -> Result<(), SandboxError> {
        if self.state(name).await?.is_none() {
            self.forget_egress(name);
            return Ok(());
        }
        let args = [
            "remove".into(),
            "--force".into(),
            name.as_str().into(),
            "--quiet".into(),
        ];
        self.ok("remove", &args, OP_TIMEOUT).await?;
        self.forget_egress(name);
        Ok(())
    }

    async fn ready(&self, name: &SandboxName) -> Result<(), SandboxError> {
        if self.checked {
            self.check_version().await?;
        }
        self.verify_egress(name).await
    }

    async fn run_state(&self, name: &SandboxName) -> Result<Option<RunState>, SandboxError> {
        let args = [
            "inspect".into(),
            name.as_str().into(),
            "--format".into(),
            "json".into(),
        ];
        let out = self.runner.run("inspect", &args, OP_TIMEOUT).await?;
        if out.code != Some(0) {
            let d = detail(&out);
            if d.eq_ignore_ascii_case(&format!("error: sandbox not found: {}", name.as_str())) {
                return Ok(None);
            }
            return Err(SandboxError::Backend {
                op: "inspect",
                detail: d,
            });
        }
        let row: InspectRow =
            serde_json::from_slice(&out.stdout).map_err(|e| SandboxError::Protocol {
                op: "inspect",
                detail: e.to_string(),
            })?;
        if row.name != name.as_str() {
            return Err(SandboxError::Protocol {
                op: "inspect",
                detail: "inspect for another sandbox".into(),
            });
        }
        Ok(Some(RunState {
            state: parse_state(&row.status),
            boot: Some(row.updated_at),
        }))
    }

    async fn state(&self, name: &SandboxName) -> Result<Option<SandboxState>, SandboxError> {
        let args = [
            "status".into(),
            name.as_str().into(),
            "--format".into(),
            "json".into(),
        ];
        let out = self.runner.run("status", &args, OP_TIMEOUT).await?;
        if out.code != Some(0) {
            let d = detail(&out);
            // Only msb's exact message for this sandbox; any other error that
            // happens to say "not found" (a missing library, a missing db) is
            // a failure, or destroy() would report success without removing.
            // msb prints "Error:" or "error:" depending on the code path.
            if d.eq_ignore_ascii_case(&format!("error: sandbox not found: {}", name.as_str())) {
                return Ok(None);
            }
            return Err(SandboxError::Backend {
                op: "status",
                detail: d,
            });
        }
        let row: StatusRow =
            serde_json::from_slice(&out.stdout).map_err(|e| SandboxError::Protocol {
                op: "status",
                detail: e.to_string(),
            })?;
        if row.name != name.as_str() {
            return Err(SandboxError::Protocol {
                op: "status",
                detail: "status for another sandbox".into(),
            });
        }
        Ok(Some(parse_state(&row.status)))
    }

    async fn stop_guest_processes(&self, name: &SandboxName) -> Result<(), SandboxError> {
        let req = ExecRequest {
            argv: vec!["sh".into(), "-c".into(), STOP_ALL_SCRIPT.into()],
            user: Some("root".into()),
            timeout: Duration::from_secs(30),
        };
        // `kill` is a shell builtin and spares its own shell, so the script
        // exits 0 (checked on msb 0.7.14); 137 if something killed the shell
        // anyway. Anything else (no `sh`: 127; another failure) means
        // nothing may have been stopped.
        let out = self.exec(name, &req).await?;
        match out.code {
            Some(0 | 137) => Ok(()),
            _ => Err(SandboxError::Backend {
                op: "stop_guest_processes",
                detail: format!("exit {:?}: {}", out.code, detail(&out)),
            }),
        }
    }

    async fn list_outputs(&self, name: &SandboxName) -> Result<crate::Listing, SandboxError> {
        let req = ExecRequest {
            argv: ["find", OUT_DIR, "-maxdepth", "8", "-type", "f", "-print0"]
                .map(String::from)
                .to_vec(),
            user: Some("root".into()),
            timeout: Duration::from_secs(60),
        };
        let out = self.exec(name, &req).await?;
        // A listing over the output cap is killed (code None) with exactly
        // MAX_BYTES of it kept: use what arrived, the cut entry counted as
        // dropped.
        let cut = out.code.is_none() && out.stdout.len() == ExecOutput::MAX_BYTES;
        if out.code != Some(0) && !cut {
            return Err(SandboxError::Backend {
                op: "list_outputs",
                detail: detail(&out),
            });
        }
        Ok(parse_listing(&out.stdout))
    }

    async fn read_output(
        &self,
        name: &SandboxName,
        rel: &str,
        sink: &mut (dyn tokio::io::AsyncWrite + Unpin + Send),
        cap: u64,
        timeout: Duration,
    ) -> Result<ReadOutcome, SandboxError> {
        if !crate::valid_output_path(rel) {
            return Err(SandboxError::Invalid("not an output path"));
        }
        self.require_running(name, "read_output").await?;
        let req = ExecRequest {
            argv: vec!["cat".into(), "--".into(), format!("{OUT_DIR}/{rel}")],
            user: Some("root".into()),
            timeout,
        };
        let o = self
            .runner
            .run_to(
                "read_output",
                &exec_args(name, &req),
                timeout.saturating_add(Duration::from_secs(15)),
                sink,
                cap,
            )
            .await?;
        Ok(ReadOutcome {
            written: o.written,
            complete: o.code == Some(0) && !o.over_cap,
        })
    }

    async fn list_own(&self) -> Result<Vec<SandboxName>, SandboxError> {
        let mut args: Vec<String> = vec![
            "status".into(),
            "--all".into(),
            "--label".into(),
            OWNER_LABEL.into(),
        ];
        // Labels are AND-matched: only this instance's (msb 0.7.14 source,
        // `msb status --label`; `tests/msb_live.rs` asserts it). A
        // provider with no instance asks for [`DEFAULT_INSTANCE`], never
        // the owner label alone, so it never sees an instance's sandboxes.
        args.extend([
            "--label".into(),
            instance_label(self.instance.as_deref().unwrap_or(DEFAULT_INSTANCE)),
        ]);
        args.extend(["--format".into(), "json".into()]);
        let out = self.ok("status", &args, OP_TIMEOUT).await?;
        let rows: Vec<StatusRow> =
            serde_json::from_slice(&out.stdout).map_err(|e| SandboxError::Protocol {
                op: "status",
                detail: e.to_string(),
            })?;
        // Both the label and the prefix: a sandbox the user named bt-… by
        // hand without the label, or labelled by hand without the prefix, is
        // never swept.
        Ok(rows
            .into_iter()
            .filter_map(|r| SandboxName::parse(&r.name).ok())
            .collect())
    }
}

#[cfg(test)]
mod tests;
