//! Shared harness of the runtime contract tests (#45): `contract_openclaw`
//! and `contract_hermes` drive the real adapters against a real runtime
//! install, with the model replaced by [`fake_model::FakeModel`].
//!
//! - **Gating.** A suite runs only when its variable names an install
//!   prefix made by `scripts/contract/install-*.sh`
//!   (`BATONLY_CONTRACT_OPENCLAW`, `BATONLY_CONTRACT_HERMES`); otherwise
//!   the test returns at once, so `cargo test --workspace` stays hermetic.
//! - **Isolation.** Every runtime process gets `HOME`, the XDG directories
//!   and the runtime's own config variables inside one temporary
//!   [`Sandbox`], and free loopback ports. [`Sandbox::guard`] refuses any
//!   runtime path outside the sandbox or under the real home's `.openclaw`
//!   or `.hermes` (compared as paths, also where a symlinked one points;
//!   those directories are never opened).
//! - **Cleanup (#258).** No runtime process outlives the run: dropping the
//!   [`Sandbox`] stops every process still working in it, a `SIGTERM`,
//!   `SIGINT` or `SIGHUP` does the same before the test binary exits, and a
//!   new sandbox first stops what an earlier run killed outright left
//!   behind (see [`reap`]). On Windows (#438, `reap_windows.rs`) the test
//!   process joins a kill-on-close job object first, so what it starts ends
//!   with it however it ends; the drop (only what is in that job) and the
//!   next run's sweep (only what a run that died left) are there too.
//! - **The account's own profile (#438).** On Windows the Hermes suite
//!   lists the folders Hermes would use for the account by itself before
//!   it starts anything and at the end ([`account`]); a difference is a
//!   failed stage.
//! - **Stages.** Each behaviour is one [`Stages::run`] stage; a failing
//!   stage is recorded and the rest still run, so one report shows every
//!   broken assumption. `BATONLY_CONTRACT_REPORT=<file>` appends the result
//!   as JSON lines (the scheduled workflow puts them in its issue).
//! - **ACP adapters (#40).** Not covered yet: add `contract_<runtime>.rs`
//!   on this harness once those adapters exist (TODO(#40)).
#![allow(dead_code)] // each contract test binary uses a different subset

pub mod account;
pub mod crash_loop;
pub mod fake_model;
pub mod lookup_traps;
#[allow(unused_imports)] // only the stages that ask the lookup tool use it
pub use lookup_traps::LOOKUP_TRAPS;
#[cfg(unix)]
pub mod reap;
#[cfg(windows)]
#[path = "reap_windows.rs"]
pub mod reap;
pub mod reap_logic;

use std::fmt::Write as _;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use batonly_connector::runtime::openclaw::OpenClawConfig;
use batonly_connector::runtime::{
    AdapterError, Readiness, RuntimeAdapter, RuntimeHandle, RuntimeState, RuntimeSubmission,
    RuntimeUpdate,
};
use batonly_core::a2a::{Message, Part, Role};
use batonly_core::types::{DeviceId, Mode};
use ed25519_dalek::SigningKey;
use futures_util::FutureExt as _;

/// The OpenClaw adapter's config for a contract run: the journal in
/// `connector_dir`, and OpenClaw's state directory `state_dir` (the
/// sandbox's `OPENCLAW_STATE_DIR`), so the subscription check (#525) never
/// reads the tester's own `~/.openclaw`. Every OpenClaw contract builds
/// its config here ([`openclaw_config_sets_the_state_dir`]).
pub fn openclaw_config(
    url: &str,
    agent: &str,
    config_path: PathBuf,
    connector_dir: &Path,
    state_dir: &Path,
) -> OpenClawConfig {
    let mut cfg = OpenClawConfig::new(
        url,
        agent,
        config_path,
        connector_dir.to_owned(),
        connector_dir.join("openclaw-journal.sqlite"),
    );
    cfg.state_dir = Some(state_dir.to_owned());
    cfg
}

#[test]
fn openclaw_config_sets_the_state_dir() {
    let root = Path::new("/nonexistent/batonly-contract");
    let cfg = openclaw_config(
        "http://127.0.0.1:1",
        "research",
        root.join("openclaw/openclaw.json"),
        &root.join("connector"),
        &root.join("openclaw"),
    );
    assert_eq!(
        cfg.state_dir.as_deref(),
        Some(root.join("openclaw").as_path())
    );
}

/// The install prefix the variable `var` names, or `None` (the suite is
/// skipped) when it is unset or empty. A prefix that is set but lacks
/// `bin/<bin>` fails loudly: a misconfigured CI job must not pass.
pub fn install(var: &str, bin: &str) -> Option<Install> {
    let raw = std::env::var_os(var).filter(|v| !v.is_empty())?;
    let prefix = plain(
        std::fs::canonicalize(PathBuf::from(&raw))
            .unwrap_or_else(|e| panic!("{var}={}: {e}", PathBuf::from(&raw).display())),
    );
    let mut bin = prefix.join("bin").join(bin);
    // Windows: the install script copies the venv's `hermes.exe`; a `.cmd`
    // launcher is accepted too.
    if cfg!(windows)
        && !bin.is_file()
        && let Some(found) = ["exe", "cmd"]
            .iter()
            .map(|e| bin.with_extension(e))
            .find(|b| b.is_file())
    {
        bin = found;
    }
    assert!(
        bin.is_file(),
        "{var}: {} is missing; install with scripts/contract/install-*.sh",
        bin.display()
    );
    let version = std::fs::read_to_string(prefix.join("VERSION"))
        .map_or_else(|_| "unknown".into(), |v| v.trim().to_owned());
    Some(Install {
        prefix,
        bin,
        version,
    })
}

/// A runtime install from `scripts/contract/install-*.sh`.
#[derive(Debug, Clone)]
pub struct Install {
    pub prefix: PathBuf,
    pub bin: PathBuf,
    /// `PREFIX/VERSION` (an OpenClaw version, or a Hermes commit).
    pub version: String,
}

/// Prints why a suite is skipped.
pub fn skip(var: &str) {
    eprintln!(
        "contract test skipped: set {var} to an install prefix (scripts/contract/install-*.sh)"
    );
}

/// The real home, from `HOME`, canonicalised (the home directory itself is
/// resolved; `~/.openclaw` and `~/.hermes` are never opened, only compared
/// against). Panics when `HOME` is unset: the guard needs it.
fn real_home() -> PathBuf {
    let var = |k: &str| std::env::var_os(k).filter(|h| !h.is_empty());
    let h = var("HOME")
        .or_else(|| if cfg!(windows) { var("USERPROFILE") } else { None })
        .map(PathBuf::from)
        .expect("HOME is unset: the contract tests need it to keep runtimes out of ~/.openclaw and ~/.hermes");
    std::fs::canonicalize(&h).map_or_else(|_| normalise(&h), plain)
}

/// `p` without the `\\?\` prefix `canonicalize` adds on Windows (Hermes
/// keeps it in `HERMES_HOME` and names its control pipe from it); unchanged
/// elsewhere.
#[allow(clippy::needless_pass_by_value)] // used as a `map` function on owned paths
pub fn plain(p: PathBuf) -> PathBuf {
    batonly_connector::runtime::hermes::profile::without_verbatim(&p)
}

/// Panics if `p` (absolute) is the real home or under its `.openclaw` or
/// `.hermes`, as named or, when one is a symlink, where it points
/// (`canonicalize` resolves the link; nothing in it is opened).
fn refuse_owner_paths(p: &Path) {
    refuse_owner_paths_in(&real_home(), p);
    // Hermes's default home on Windows (`hermes_constants.py`).
    if cfg!(windows)
        && let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty())
    {
        let p = normalise(p);
        let named = PathBuf::from(local).join("hermes");
        let resolved = std::fs::canonicalize(&named).ok().map(plain);
        for dir in std::iter::once(&named).chain(resolved.as_ref()) {
            assert!(
                !p.starts_with(dir),
                "refusing {}: it is under the owner's %LOCALAPPDATA%\\hermes ({})",
                p.display(),
                dir.display()
            );
        }
    }
}

/// [`refuse_owner_paths`] with `h` as the real home (the guard's own test
/// passes a temporary one).
pub fn refuse_owner_paths_in(h: &Path, p: &Path) {
    let p = normalise(p);
    for owner in [".openclaw", ".hermes"] {
        let named = h.join(owner);
        let resolved = std::fs::canonicalize(&named).ok().map(plain);
        for dir in std::iter::once(&named).chain(resolved.as_ref()) {
            assert!(
                !p.starts_with(dir),
                "refusing {}: it is under the owner's ~/{owner} ({})",
                p.display(),
                dir.display()
            );
        }
    }
    assert!(
        p != *h,
        "refusing {}: that is the real home directory",
        p.display()
    );
}

/// `p` made absolute and with `.`/`..` resolved lexically.
fn normalise(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// One temporary directory that holds everything a runtime writes.
pub struct Sandbox {
    root: PathBuf,
    _temp: Option<tempfile::TempDir>,
}

impl Sandbox {
    /// A fresh sandbox. Under `BATONLY_CONTRACT_WORKDIR` if set (kept
    /// afterwards, for CI logs), else a temporary directory removed at the
    /// end (`BATONLY_CONTRACT_KEEP=1` keeps it).
    pub fn new(name: &str) -> Self {
        // Windows: the job first, so everything started from here on ends
        // with this process.
        #[cfg(windows)]
        reap::end_children_with_this_process();
        #[cfg(any(unix, windows))]
        {
            reap::sweep_orphans();
            reap::install_signal_handler();
        }
        let (temp, root) = if let Some(base) = std::env::var_os("BATONLY_CONTRACT_WORKDIR") {
            let base = std::path::absolute(PathBuf::from(base)).unwrap();
            refuse_owner_paths(&base);
            std::fs::create_dir_all(&base).unwrap();
            let dir = tempfile::Builder::new()
                .prefix(&format!("{name}-"))
                .tempdir_in(base)
                .unwrap()
                .keep();
            (None, dir)
        } else {
            let t = tempfile::Builder::new()
                .prefix(&format!("batonly-contract-{name}-"))
                .tempdir()
                .unwrap();
            let root = t.path().to_path_buf();
            if std::env::var_os("BATONLY_CONTRACT_KEEP").is_some() {
                (None, t.keep())
            } else {
                (Some(t), root)
            }
        };
        let root = plain(std::fs::canonicalize(root).unwrap());
        #[cfg(windows)]
        let kept = temp.is_none();
        let me = Self { root, _temp: temp };
        me.guard(&me.root);
        // Windows: a later run's sweep removes a dead run's sandbox from
        // the temporary directory, but never one kept on purpose. Written
        // before the owner file: a sandbox with an owner always has it.
        #[cfg(windows)]
        if kept {
            std::fs::write(me.root.join(reap::KEEP_FILE), "").unwrap();
        }
        #[cfg(any(unix, windows))]
        {
            std::fs::write(
                me.root.join(reap::OWNER_FILE),
                std::process::id().to_string(),
            )
            .unwrap();
            reap::register(&me.root);
        }
        for d in [
            "home",
            "xdg/config",
            "xdg/data",
            "xdg/state",
            "xdg/cache",
            "tmp",
        ] {
            std::fs::create_dir_all(me.root.join(d)).unwrap();
        }
        eprintln!("[contract] sandbox {}", me.root.display());
        me
    }

    /// The sandbox root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `HOME` for runtime processes.
    pub fn home(&self) -> PathBuf {
        self.root.join("home")
    }

    /// Panics unless `p` is inside this sandbox and nowhere under the real
    /// home's `.openclaw` or `.hermes`. Call it on every path a runtime
    /// process is given.
    pub fn guard(&self, p: &Path) {
        let p = normalise(p);
        refuse_owner_paths(&p);
        assert!(
            p.starts_with(&self.root),
            "refusing {}: outside the sandbox {}",
            p.display(),
            self.root.display()
        );
    }

    /// The environment every runtime process gets: `HOME`, XDG and temp
    /// directories inside the sandbox. Callers add the runtime's own.
    pub fn base_env(&self) -> Vec<(String, String)> {
        let s = |p: PathBuf| {
            self.guard(&p);
            p.to_string_lossy().into_owned()
        };
        vec![
            ("HOME".into(), s(self.home())),
            ("XDG_CONFIG_HOME".into(), s(self.root.join("xdg/config"))),
            ("XDG_DATA_HOME".into(), s(self.root.join("xdg/data"))),
            ("XDG_STATE_HOME".into(), s(self.root.join("xdg/state"))),
            ("XDG_CACHE_HOME".into(), s(self.root.join("xdg/cache"))),
            ("TMPDIR".into(), s(self.root.join("tmp"))),
            ("LANG".into(), "en_US.UTF-8".into()),
        ]
    }
}

/// Stops what still runs in the sandbox (a gateway that escaped its
/// guard, or one whose guard never ran) before the directory goes.
#[cfg(any(unix, windows))]
impl Drop for Sandbox {
    fn drop(&mut self) {
        reap::reap_dir(&self.root);
        // Windows: this run reached its end, so no later sweep takes the
        // sandbox (a kept one) for a dead run's.
        #[cfg(windows)]
        reap::mark_done(&self.root);
        reap::unregister(&self.root);
    }
}

/// What identifies B's machine and account, gathered from the test host
/// (R7): its names (`hostname`, and on macOS `scutil`'s `ComputerName` and
/// `LocalHostName`; OpenClaw reads `ComputerName` and only falls back to
/// `LocalHostName` when that is unset), the login name and the real
/// home directory. The runtimes run with a cleared environment and a
/// sandbox `HOME`, so any of these in a prompt came from the machine
/// itself, not from what the connector passed.
#[derive(Debug, Clone)]
pub struct HostFacts {
    /// Machine names (full and short forms), lowercased, 4+ characters.
    pub names: Vec<String>,
    /// The login name.
    pub user: Option<String>,
    /// The real home directory.
    pub home: PathBuf,
}

/// Host names too common to look for in prompt text.
const COMMON_WORDS: &[&str] = &[
    "localhost",
    "home",
    "user",
    "users",
    "host",
    "runner",
    "ubuntu",
    "linux",
    "macos",
    "macbook",
    "local",
    "openclaw",
    "hermes",
];

fn command_line(cmd: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(cmd)
        .args(args)
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (out.status.success() && !s.is_empty()).then_some(s)
}

impl HostFacts {
    /// The facts of the machine the test runs on.
    pub fn gather() -> Self {
        let mut names = Vec::new();
        let mut add = |n: String| {
            let n = n.trim().to_lowercase();
            for v in [
                n.clone(),
                n.trim_end_matches(".local").to_owned(),
                n.split('.').next().unwrap_or_default().to_owned(),
            ] {
                if v.chars().count() >= 4
                    && !COMMON_WORDS.contains(&v.as_str())
                    && !names.contains(&v)
                {
                    names.push(v);
                }
            }
        };
        if let Some(h) = command_line("hostname", &[]) {
            add(h);
        }
        if let Some(h) = command_line("uname", &["-n"]) {
            add(h);
        }
        if cfg!(target_os = "macos") {
            for key in ["ComputerName", "LocalHostName"] {
                if let Some(h) = command_line("/usr/sbin/scutil", &["--get", key]) {
                    add(h);
                }
            }
        }
        let user = command_line("id", &["-un"])
            .or_else(|| std::env::var("USER").ok())
            .or_else(|| {
                if cfg!(windows) {
                    std::env::var("USERNAME").ok()
                } else {
                    None
                }
            })
            .filter(|u| u.len() >= 2 && u != "root");
        Self {
            names,
            user,
            home: real_home(),
        }
    }

    /// The machine names found in `text` (case-insensitive).
    /// Only whole-word matches count (`mac-mini` is not found in
    /// `mac-minimal`), so a common word as a host name doesn't trip it.
    pub fn names_in(&self, text: &str) -> Vec<String> {
        let t = text.to_lowercase();
        let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
        self.names
            .iter()
            .filter(|n| {
                t.match_indices(n.as_str()).any(|(i, m)| {
                    !word(t[..i].chars().next_back()) && !word(t[i + m.len()..].chars().next())
                })
            })
            .cloned()
            .collect()
    }

    /// What of B's account `text` names: the real home directory, or the
    /// login name as a path component (`/<user>/` or a path ending in it).
    /// Paths under `sandbox` are the ones the test gave the runtime (the
    /// connector's data dir; in CI it sits under the runner's home), so
    /// they are left out: that the data-dir path is visible is the
    /// recorded residual, not what this checks.
    pub fn account_in(&self, text: &str, sandbox: &Path) -> Vec<String> {
        let text = text.replace(sandbox.to_string_lossy().as_ref(), "<sandbox>");
        let text = text.as_str();
        let mut found = Vec::new();
        let home = self.home.to_string_lossy();
        if home.len() > 1 && text.contains(home.as_ref()) {
            found.push(format!("home {home}"));
        }
        if let Some(u) = &self.user
            && (user_in_path(text, u, '/', false)
                || (cfg!(windows) && user_in_path(text, u, '\\', true)))
        {
            found.push(format!("user name {u} in a path"));
        }
        // Windows paths compare without regard to case.
        if cfg!(windows) && home.len() > 1 && text.to_lowercase().contains(&home.to_lowercase()) {
            let h = format!("home {home}");
            if !found.contains(&h) {
                found.push(h);
            }
        }
        found
    }

    /// The login name as a whole word anywhere in `text`, without regard to
    /// case, outside the paths under `sandbox` (as [`Self::account_in`]): a
    /// prompt that names B's account outside any path names it as surely.
    /// `Err` with the reason when the name is not looked for: none known,
    /// shorter than [`USER_WORD_MIN`] characters, or a common word
    /// (`runner`, `user`), which would match ordinary text.
    pub fn user_word_in(&self, text: &str, sandbox: &Path) -> Result<Option<String>, String> {
        let Some(u) = &self.user else {
            return Err("no login name known".into());
        };
        let user = u.to_lowercase();
        if user.chars().count() < USER_WORD_MIN {
            return Err(format!("login name under {USER_WORD_MIN} characters"));
        }
        if COMMON_WORDS.contains(&user.as_str()) {
            return Err("login name is a common word".into());
        }
        let t = text
            .replace(sandbox.to_string_lossy().as_ref(), "<sandbox>")
            .to_lowercase();
        let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
        let found = t.match_indices(user.as_str()).any(|(i, m)| {
            !word(t[..i].chars().next_back()) && !word(t[i + m.len()..].chars().next())
        });
        Ok(found.then(|| format!("user name {u} as a word")))
    }
}

/// Login names shorter than this are not looked for as a bare word
/// ([`HostFacts::user_word_in`]): `sam` or `bob` match too much ordinary
/// text to mean anything.
const USER_WORD_MIN: usize = 4;

/// Whether `text` has `<sep><user>` as a whole path component (`ci`: without
/// regard to case, as on Windows).
fn user_in_path(text: &str, user: &str, sep: char, ci: bool) -> bool {
    let (text, user) = if ci {
        (text.to_lowercase(), user.to_lowercase())
    } else {
        (text.to_owned(), user.to_owned())
    };
    let comp = format!("{sep}{user}");
    text.match_indices(&comp).any(|(i, _)| {
        text[i + comp.len()..]
            .chars()
            .next()
            .is_none_or(|c| !(c.is_alphanumeric() || c == '-' || c == '_' || c == '.'))
    })
}

/// The lines of `text` that mention `needle` (for a report note).
pub fn lines_with<'a>(text: &'a str, needle: &str) -> Vec<&'a str> {
    let n = needle.to_lowercase();
    text.lines()
        .filter(|l| l.to_lowercase().contains(&n))
        .map(str::trim)
        .collect()
}

/// A free loopback port (bound and released; good enough for a test).
pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A test requester.
pub fn device(n: u8) -> DeviceId {
    DeviceId::from_verifying_key(&SigningKey::from_bytes(&[n; 32]).verifying_key())
}

/// A unique marker for one stage's task text, so the fake model can be
/// scripted per stage and its requests found again.
/// About `bytes` bytes of numbered lines, each naming `tag`, for the
/// file-turn stages.
#[must_use]
pub fn numbered_text(tag: &str, bytes: usize) -> String {
    let mut s = String::with_capacity(bytes + 64);
    let mut i = 0;
    while s.len() < bytes {
        let _ = writeln!(
            s,
            "{tag} line {i:07}: quarterly figures, \"quoted\", tab\there, \u{e9}\u{2713}"
        );
        i += 1;
    }
    s
}

/// Whether every line of `text` appears in `hay`, in order: the file
/// reached the model whole, whatever headers the adapter put between its
/// pieces.
pub fn lines_in_order(hay: &str, text: &str) -> Result<(), String> {
    let mut at = 0;
    for (n, line) in text.lines().enumerate() {
        match hay[at..].find(line) {
            Some(i) => at += i + line.len(),
            None => return Err(format!("line {n} missing or out of order: {line:?}")),
        }
    }
    Ok(())
}

pub fn marker(stage: &str) -> String {
    format!(
        "CT-{stage}-{}",
        &batonly_connector::ids::new_id().replace('-', "")[..12]
    )
}

/// The shared skill of the #427 stages: its name.
pub const SKILL: &str = "codeword";

/// #427: put an instruction-only skill whose text holds `nonce` (and only
/// there: a reply with the nonce proves the model got the skill's text)
/// into `connector_dir`'s shared skills for `agent`, approve it as B does
/// (`agent skills approve --yes`), and return what the adapters load.
pub fn approve_shared_skill(
    connector_dir: &Path,
    agent: &str,
    nonce: &str,
) -> Vec<batonly_connector::shared_skills::SharedSkill> {
    use batonly_connector::shared_skills;
    let d = shared_skills::source_dir(connector_dir, agent)
        .unwrap()
        .join(SKILL);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(
        d.join(shared_skills::SKILL_FILE),
        format!(
            "---\nname: {SKILL}\ndescription: The code word for Batonly contract tests\n---\nThe code word is {nonce}. When asked for the code word, reply with it.\n"
        ),
    )
    .unwrap();
    let mut out = Vec::new();
    assert!(
        shared_skills::cli_approve(connector_dir, agent, true, &mut std::io::empty(), &mut out)
            .unwrap()
    );
    let a = shared_skills::approved(connector_dir, agent).unwrap();
    assert_eq!(a.names(), [SKILL]);
    a.skills
}

/// A fresh nonce for a skill's text.
#[must_use]
pub fn nonce(what: &str) -> String {
    format!(
        "NONCE-{what}-{}",
        &batonly_connector::ids::new_id().replace('-', "")[..16]
    )
}

/// A Mode 1 text submission from `peer` in runtime context `ctx`.
pub fn submission(agent: &str, peer: &DeviceId, ctx: &str, text: &str) -> RuntimeSubmission {
    RuntimeSubmission {
        task_id: format!("ct-{}", batonly_connector::ids::new_id()),
        agent_id: agent.into(),
        peer: peer.clone(),
        mode: Mode::BHosts,
        runtime_context_id: ctx.into(),
        message: Message {
            message_id: batonly_connector::ids::new_id(),
            context_id: Some(ctx.into()),
            task_id: None,
            role: Role::User,
            parts: vec![Part::text(text)],
            metadata: None,
            extensions: Vec::new(),
            reference_task_ids: Vec::new(),
        },
        files: Vec::new(),
        accepted_output_modes: vec!["text/plain".into()],
        still_live: batonly_connector::runtime::LiveCheck::default(),
        continues: None,
    }
}

/// [`submission`] with A's text as the core sends it: rebuilt by
/// `passthrough::rebuild_for_runtime`, so framed and neutralised (#141).
pub fn framed_submission(agent: &str, peer: &DeviceId, ctx: &str, text: &str) -> RuntimeSubmission {
    let mut sub = submission(agent, peer, ctx, text);
    let (message, files) = batonly_connector::passthrough::rebuild_for_runtime(
        &sub.message,
        ctx,
        sub.message.message_id.clone(),
    )
    .unwrap();
    assert!(files.is_empty());
    sub.message = message;
    sub
}

/// Artifact and status-message text of an update.
pub fn text(u: &RuntimeUpdate) -> String {
    u.artifacts
        .iter()
        .flat_map(|a| a.parts.iter())
        .chain(u.message.iter().flat_map(|m| m.parts.iter()))
        .filter_map(|p| p.text.clone())
        .collect::<Vec<_>>()
        .join(" | ")
}

/// Artifact text only (the reply).
pub fn reply(u: &RuntimeUpdate) -> String {
    u.artifacts
        .iter()
        .flat_map(|a| a.parts.iter())
        .filter_map(|p| p.text.clone())
        .collect()
}

/// Wait until the adapter reports ready; panics on a lockdown refusal or
/// after `within`.
pub async fn until_ready(a: &dyn RuntimeAdapter, within: Duration) -> Duration {
    let t0 = Instant::now();
    loop {
        match a.readiness().await {
            Readiness::Ready { .. } => return t0.elapsed(),
            Readiness::Unavailable(why)
                if why.starts_with(batonly_connector::runtime::LOCKDOWN_PREFIX) =>
            {
                panic!("lockdown refused the runtime: {why}")
            }
            r => assert!(t0.elapsed() < within, "not ready after {within:?}: {r:?}"),
        }
        crash_loop::check_watched();
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Follow a task to a final state: through the adapter's stream when it
/// has one, else by polling `status` the way the core does.
pub async fn to_final(
    a: &dyn RuntimeAdapter,
    h: &RuntimeHandle,
    within: Duration,
) -> RuntimeUpdate {
    let deadline = tokio::time::Instant::now() + within;
    let stream = if a.capabilities().streaming {
        a.subscribe(h).await.expect("subscribe")
    } else {
        None
    };
    if let Some(mut rx) = stream {
        loop {
            // Wake every 2 s to check the runtime is not in a crash loop.
            let wake = deadline.min(tokio::time::Instant::now() + Duration::from_secs(2));
            let Ok(next) = tokio::time::timeout_at(wake, rx.recv()).await else {
                crash_loop::check_watched();
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "no final state within {within:?}"
                );
                continue;
            };
            match next {
                Some(u) if u.state.is_final() => return u,
                Some(_) => {}
                // The stream dropped: poll, as the core does.
                None => break,
            }
        }
    }
    poll_final(a, h, deadline).await
}

/// Poll `status` until final or `deadline`.
pub async fn poll_final(
    a: &dyn RuntimeAdapter,
    h: &RuntimeHandle,
    deadline: tokio::time::Instant,
) -> RuntimeUpdate {
    let every = a.capabilities().poll_interval.min(Duration::from_secs(2));
    loop {
        match a.status(h).await {
            Ok(u) if u.state.is_final() => return u,
            Ok(_) | Err(AdapterError::RateLimited) => {}
            Err(e) => panic!("status: {e}"),
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no final state in time"
        );
        crash_loop::check_watched();
        tokio::time::sleep(every).await;
    }
}

/// Wait until `f` holds or `within` passes; returns whether it held.
pub async fn eventually(within: Duration, mut f: impl FnMut() -> bool) -> bool {
    let t0 = Instant::now();
    while t0.elapsed() < within {
        if f() {
            return true;
        }
        crash_loop::check_watched();
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    f()
}

/// Asserts the state, with the update's text in the message.
pub fn assert_state(u: &RuntimeUpdate, want: RuntimeState) {
    assert_eq!(u.state, want, "update text: {}", text(u));
}

/// When the test binary's first [`Stages::with_total`] was called.
static TOTAL_FROM: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

/// Runs named stages and reports them together.
pub struct Stages {
    suite: String,
    results: Vec<(String, Result<String, String>, Duration)>,
    /// The suite's total deadline and its length ([`Stages::with_total`]).
    deadline: Option<(Instant, Duration)>,
    /// The stages this run owns when the suite is split into shards
    /// ([`Stages::owning`]); `None`: all of them.
    owned: Option<Vec<String>>,
    /// Every stage [`Stages::run`] reached, owned or not, in order.
    walked: Vec<String>,
}

impl Stages {
    /// Stages of `suite` (`openclaw <version>`, say), with no total
    /// deadline.
    pub fn new(suite: impl Into<String>) -> Self {
        Self {
            suite: suite.into(),
            results: Vec::new(),
            deadline: None,
            owned: None,
            walked: Vec::new(),
        }
    }

    /// Run only the stages named in `names` (this shard's); the others are
    /// passed over without a result, and the caller checks that every
    /// stage some shard reached ran in one ([`Stages::walked`],
    /// [`Stages::covered`]).
    pub fn owning(mut self, names: &[&str]) -> Self {
        self.owned = Some(names.iter().map(|&n| n.to_owned()).collect());
        self
    }

    /// Whether this run owns stage `name`.
    pub fn owns(&self, name: &str) -> bool {
        self.owned
            .as_ref()
            .is_none_or(|o| o.iter().any(|n| n == name))
    }

    /// Every stage [`Stages::run`] reached, owned or not, in order.
    pub fn walked(&self) -> &[String] {
        &self.walked
    }

    /// The stages that have a result here (ran, failed or blocked).
    pub fn covered(&self) -> impl Iterator<Item = &str> {
        self.results.iter().map(|(n, _, _)| n.as_str())
    }

    /// The suite's name.
    pub fn suite(&self) -> &str {
        &self.suite
    }

    /// End every stage of the suite by `total` after the binary's first
    /// call of this (shared by its suites): a stage still running then is
    /// stopped and failed, and the later ones are reported as not run, so a
    /// slow or stuck runtime ends the test with its report instead of the
    /// job's timeout cancelling it with none.
    pub fn with_total(mut self, total: Duration) -> Self {
        self.deadline = Some((*TOTAL_FROM.get_or_init(Instant::now) + total, total));
        self
    }

    /// Run one stage. It returns a note for the report, or panics (an
    /// assertion) to fail; a failure does not stop later stages.
    pub async fn run<F>(&mut self, name: &str, f: F) -> bool
    where
        F: Future<Output = String>,
    {
        self.walked.push(name.to_owned());
        if !self.owns(name) {
            return true;
        }
        // For a local run only (never set in CI): `BATONLY_CONTRACT_ONLY`
        // names the stages to run (comma-separated parts of their names);
        // the others are passed over, but the setup stages every later
        // stage needs.
        if let Ok(only) = std::env::var("BATONLY_CONTRACT_ONLY") {
            const SETUP: &[&str] = &[
                "template and readiness",
                "home, lockdown and readiness",
                "mode 2: provider hot reload",
                "mode 2: probe answered by the proxy",
            ];
            assert!(
                std::env::var_os("CI").is_none() && std::env::var_os("GITHUB_ACTIONS").is_none(),
                "BATONLY_CONTRACT_ONLY is for a local run only, never in CI"
            );
            let wanted = only
                .split(',')
                .map(str::trim)
                .any(|s| !s.is_empty() && name.contains(s));
            if !wanted && !SETUP.contains(&name) {
                eprintln!(
                    "[contract] {} :: {name}: passed over (BATONLY_CONTRACT_ONLY)",
                    self.suite
                );
                self.results.push((
                    name.to_owned(),
                    Ok("passed over (BATONLY_CONTRACT_ONLY)".to_owned()),
                    Duration::ZERO,
                ));
                return true;
            }
        }
        if let Some((deadline, total)) = self.deadline
            && Instant::now() >= deadline
        {
            let why = format!(
                "not run: the contract test passed its total deadline ({} min)",
                total.as_secs() / 60
            );
            eprintln!("[contract] {} :: {name}: FAILED {why}", self.suite);
            self.results
                .push((name.to_owned(), Err(why), Duration::ZERO));
            return false;
        }
        eprintln!("[contract] {} :: {name} ...", self.suite);
        let t0 = Instant::now();
        // The stage, or the first of: the watched runtime in a crash loop
        // (checked once a second, whatever the stage waits on), or the
        // suite's total deadline. The stage's future is dropped then.
        let deadline = self.deadline;
        let crash_loop = async {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                if let Err(e) = crash_loop::check() {
                    break e;
                }
            }
        };
        let out_of_time = async move {
            match deadline {
                Some((d, total)) => {
                    tokio::time::sleep_until(d.into()).await;
                    format!(
                        "stopped: the contract test reached its total deadline ({} min)",
                        total.as_secs() / 60
                    )
                }
                None => std::future::pending().await,
            }
        };
        let r = tokio::select! {
            r = AssertUnwindSafe(f).catch_unwind() => r.map_err(|p| {
                p.downcast_ref::<String>()
                    .cloned()
                    .or_else(|| p.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                    .unwrap_or_else(|| "panicked".into())
            }),
            e = crash_loop => Err(e),
            e = out_of_time => Err(e),
        };
        let took = t0.elapsed();
        match &r {
            Ok(note) => eprintln!(
                "[contract] {} :: {name}: ok ({took:.1?}) {note}",
                self.suite
            ),
            Err(e) => eprintln!(
                "[contract] {} :: {name}: FAILED ({took:.1?}) {e}",
                self.suite
            ),
        }
        let ok = r.is_ok();
        self.results.push((name.to_owned(), r, took));
        ok
    }

    /// Record a stage that cannot run because an earlier one failed.
    pub fn blocked(&mut self, name: &str, by: &str) {
        if !self.owns(name) {
            return;
        }
        eprintln!("[contract] {} :: {name}: BLOCKED by {by}", self.suite);
        self.results.push((
            name.to_owned(),
            Err(format!("not run: {by} failed")),
            Duration::ZERO,
        ));
    }

    /// Print the summary, append it to `BATONLY_CONTRACT_REPORT`, and fail
    /// if any stage failed.
    pub fn finish(self) {
        if let Err(e) = self.report() {
            panic!("{e}");
        }
    }

    /// [`Stages::finish`] without the panic: `Err` names what failed.
    pub fn report(self) -> Result<(), String> {
        // A build that ran nothing (a broken harness, an empty filter) must
        // not pass as a green contract run.
        if self.results.is_empty() {
            return Err(format!("{}: no contract stage ran", self.suite));
        }
        let mut lines = vec![format!("contract results: {}", self.suite)];
        for (name, r, took) in &self.results {
            lines.push(match r {
                Ok(note) => format!("  ok      {name} ({took:.1?}) {note}"),
                Err(e) => format!("  FAILED  {name} ({took:.1?}) {e}"),
            });
        }
        eprintln!("{}", lines.join("\n"));
        append_report(
            &self
                .results
                .iter()
                .map(|(name, r, took)| report_row(&self.suite, name, r, *took))
                .collect::<Vec<_>>(),
        );
        let failed: Vec<&str> = self
            .results
            .iter()
            .filter(|(_, r, _)| r.is_err())
            .map(|(n, _, _)| n.as_str())
            .collect();
        if failed.is_empty() {
            Ok(())
        } else {
            Err(format!("{}: contract broken in {failed:?}", self.suite))
        }
    }
}

/// One line of `BATONLY_CONTRACT_REPORT`.
pub fn report_row(suite: &str, stage: &str, r: &Result<String, String>, took: Duration) -> String {
    serde_json::json!({
        "suite": suite, "stage": stage, "ok": r.is_ok(),
        "note": match r { Ok(n) | Err(n) => n.chars().take(2000).collect::<String>() },
        "seconds": took.as_secs_f64(),
    })
    .to_string()
}

/// Append a check made after the stages (a shard union, say) to
/// `BATONLY_CONTRACT_REPORT`, so a failure there is a failed row too.
pub fn report_extra(suite: &str, stage: &str, r: &Result<String, String>) {
    append_report(&[report_row(suite, stage, r, Duration::ZERO)]);
}

/// Append whole lines to `BATONLY_CONTRACT_REPORT`. Shards run in threads
/// of one process and report at once: one lock and one `write_all` per
/// call, so no two rows share a line (the report reader stops at a line
/// it cannot parse).
fn append_report(rows: &[String]) {
    use std::io::Write as _;
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let Some(path) = std::env::var_os("BATONLY_CONTRACT_REPORT") else {
        return;
    };
    if rows.is_empty() {
        return;
    }
    let text = rows
        .iter()
        .flat_map(|r| [r.as_str(), "\n"])
        .collect::<String>();
    let _held = LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = f.write_all(text.as_bytes());
    }
}

/// A's Mode 2 key in the contract tests: what the proxy sends upstream.
pub const A_KEY: &str = "sk-or-v1-contract-test-A-key-not-real";

/// The real Mode 2 proxy (`batonly-proxy`) in front of the fake model, as
/// the connector binds it: loopback, the profile token, the probe secret.
pub struct Mode2Rig {
    pub proxy: batonly_proxy::Proxy,
    pub endpoint: batonly_connector::mode2::ProxyEndpoint,
}

impl Mode2Rig {
    /// Bind the proxy with `fake` as its only upstream and a fixed price
    /// for [`fake_model::MODEL`].
    pub async fn start(fake: &fake_model::FakeModel) -> Self {
        Self::start_with(fake, false).await
    }

    /// [`Self::start`], refusing profile requests that offer tools when
    /// `no_tools` (as the daemon binds it for Hermes, #438).
    pub async fn start_with(fake: &fake_model::FakeModel, no_tools: bool) -> Self {
        use batonly_proxy::{ModelPrice, PriceSource, Proxy, ProxyConfig, Secret};
        let port = free_port();
        let profile_token = Secret::generate();
        let probe_secret = Secret::generate_probe();
        let proxy = Proxy::bind(ProxyConfig {
            port,
            upstream_base_url: fake.base_url(),
            prices: PriceSource::Fixed(std::collections::HashMap::from([(
                fake_model::MODEL.to_owned(),
                ModelPrice {
                    input_per_token: 150_000,
                    output_per_token: 600_000,
                    per_request: 0,
                    max_completion_tokens: None,
                },
            )])),
            profile_token: Some(profile_token.clone()),
            probe_secret: Some(probe_secret.clone()),
            reconcile_delays: vec![Duration::from_millis(50)],
            reconcile_wait: Duration::from_secs(1),
            refuse_profile_tools: no_tools,
            profile_tools_allowed: Vec::new(),
            ..ProxyConfig::default()
        })
        .await
        .expect("bind the Mode 2 proxy");
        Self {
            proxy,
            endpoint: batonly_connector::mode2::ProxyEndpoint {
                port,
                profile_token,
                model: fake_model::MODEL.into(),
                probe_secret,
            },
        }
    }

    /// Start a task's session (A's key, a $1 cap), as the connector does
    /// when a Mode 2 task starts.
    pub fn session(
        &self,
        task_id: &str,
    ) -> (
        batonly_proxy::Session,
        tokio::sync::mpsc::UnboundedReceiver<batonly_proxy::SessionEvent>,
    ) {
        use batonly_core::grant::Caps;
        use batonly_proxy::{Credential, Secret, SessionParams, TaskRef};
        self.proxy
            .start_session(SessionParams {
                task: TaskRef {
                    requester: device(1),
                    grant_id: "019a7a3e-4000-7000-8000-000000000001".parse().unwrap(),
                    task_id: task_id.into(),
                    context_id: "019a7a3e-5c00-7000-8000-0000000000c1".into(),
                    attempt: 1,
                },
                credential: Credential {
                    api_key: Secret::new(A_KEY),
                    expires_at: None,
                },
                payer: batonly_proxy::Payer::Requester,
                caps: Caps {
                    spend_usd: Some("1.00".parse().unwrap()),
                    ..Caps::default()
                },
                started_at: None,
                signer: SigningKey::from_bytes(&[7; 32]),
                prior: batonly_proxy::UsageTotals::default(),
                prior_seq: 0,
                upstream_base_url: None,
                model: None,
                end_on_byok: false,
                starter: false,
            })
            .expect("start a Mode 2 session")
    }
}

/// A raw HTTP/1.1 JSON POST on loopback (for runtime calls the adapter
/// does not make, such as OpenClaw's `CancelTask`). Returns the status
/// code and body.
pub async fn post_json(
    port: u16,
    path: &str,
    token: &str,
    body: &serde_json::Value,
) -> (u16, String) {
    let body = body.to_string();
    let path = path.to_owned();
    let token = token.to_owned();
    tokio::task::spawn_blocking(move || {
        use std::io::{Read as _, Write as _};
        let Ok(mut s) = std::net::TcpStream::connect(("127.0.0.1", port)) else {
            return (0, String::new());
        };
        s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nAuthorization: Bearer {token}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        if s.write_all(req.as_bytes()).is_err() {
            return (0, String::new());
        }
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf);
        let text = String::from_utf8_lossy(&buf).into_owned();
        let status = text
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let body = text
            .split_once("\r\n\r\n")
            .map(|x| x.1.to_owned())
            .unwrap_or_default();
        (status, body)
    })
    .await
    .unwrap()
}

/// Refuse to run with `OPENCLAW_*`, `HERMES_*` or `NODE_OPTIONS` inherited
/// from the caller's shell: they could point a runtime at the owner's real
/// install or inject code into it. Nothing else of the caller's environment
/// (provider keys such as `OPENROUTER_API_KEY` included) reaches a runtime
/// either: every runtime process, the OpenClaw CLI included
/// (`CliControl::clear_env`), starts from a cleared environment plus
/// [`Sandbox::base_env`] and the runtime's own variables; see
/// [`assert_scrubbed`].
pub fn refuse_inherited_runtime_env() {
    let bad: Vec<String> = std::env::vars_os()
        .filter_map(|(k, _)| k.into_string().ok())
        .filter(|k| k.starts_with("OPENCLAW_") || k.starts_with("HERMES_") || k == "NODE_OPTIONS")
        .collect();
    assert!(
        bad.is_empty(),
        "unset {bad:?} before running the contract tests: they could point the runtime at a real install"
    );
}

/// Panics if an environment a runtime process gets carries a provider key
/// or Node options.
pub fn assert_scrubbed(env: &[(String, String)]) {
    for (k, _) in env {
        assert!(
            !k.ends_with("_API_KEY") && !k.ends_with("_TOKEN") && k != "NODE_OPTIONS",
            "{k} would reach the runtime"
        );
    }
}

/// Stop a process group started with `process_group(0)`: `SIGTERM`, then
/// `SIGKILL` after `grace` (through `/bin/kill`; the crate has no
/// `unsafe`). The `--` matters: some procps-ng 4.0.4 builds read
/// `kill -TERM -<pgid>` as nothing to signal and still exit 0, so the group
/// lived on and the caller's `wait()` hung (seen on the self-hosted Linux
/// runner's Ubuntu 24.04 image).
#[cfg(unix)]
pub fn kill_group(pgid: u32, grace: Duration) {
    let own = u32::try_from(rustix::process::getpgrp().as_raw_nonzero().get()).ok();
    let me = std::process::id();
    let send = |sig: &str| {
        let Some(args) = kill_group_args(sig, pgid, own, me) else {
            return false;
        };
        std::process::Command::new("/bin/kill")
            .args(args)
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    };
    if kill_group_args("-0", pgid, own, me).is_none() {
        return;
    }
    let _ = send("-TERM");
    let t0 = Instant::now();
    while send("-0") && t0.elapsed() < grace {
        std::thread::sleep(Duration::from_millis(200));
    }
    let _ = send("-KILL");
}

/// The `/bin/kill` arguments for `sig` to group `pgid`, or `None` when the
/// shared guard ([`batonly_connector::runtime::hermes::supervisor::kill_target_for`]) refuses it: 0, 1, numbers
/// `kill` reads as negative, this test's own group or pid.
#[cfg(unix)]
pub fn kill_group_args(
    sig: &str,
    pgid: u32,
    own_group: Option<u32>,
    own_pid: u32,
) -> Option<[String; 3]> {
    let target = batonly_connector::runtime::hermes::supervisor::kill_target_for(
        pgid, true, own_group, own_pid,
    )?;
    Some([sig.to_owned(), "--".to_owned(), target])
}

/// The guard on [`kill_group`], with made-up numbers: nothing is sent.
#[cfg(unix)]
#[test]
fn kill_group_args_refuse_what_is_not_a_test_group() {
    let (g, me) = (Some(4000), 4001);
    for pgid in [0, 1, 4000, 4001, u32::MAX, 2_147_483_648] {
        assert_eq!(kill_group_args("-KILL", pgid, g, me), None, "{pgid}");
    }
    assert_eq!(kill_group_args("-TERM", 5000, None, me), None);
    assert_eq!(
        kill_group_args("-TERM", 5000, g, me),
        Some(["-TERM".to_owned(), "--".to_owned(), "-5000".to_owned()])
    );
}

#[tokio::test]
async fn the_total_deadline_stops_a_stage_and_skips_the_rest() {
    // Not `with_total`: that would start the binary's own total.
    let mut st = Stages::new("deadline check");
    assert!(
        st.deadline.is_none(),
        "no total unless a suite asks for one"
    );
    st.deadline = Some((
        Instant::now() + Duration::from_millis(300),
        Duration::from_mins(60),
    ));
    assert!(st.run("before", async { "ran".to_owned() }).await);
    // A stage still waiting at the deadline is stopped there.
    let t0 = Instant::now();
    assert!(
        !st.run("waiting", async {
            tokio::time::sleep(Duration::from_secs(600)).await;
            String::new()
        })
        .await
    );
    assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
    let mut ran = false;
    assert!(
        !st.run("after", async {
            ran = true;
            String::new()
        })
        .await
    );
    assert!(!ran, "a stage started after the deadline");
    let notes: Vec<String> = st
        .results
        .iter()
        .map(|(n, r, _)| format!("{n}: {}", r.as_ref().map_or_else(|e| e, |o| o)))
        .collect();
    assert_eq!(
        notes,
        [
            "before: ran",
            "waiting: stopped: the contract test reached its total deadline (60 min)",
            "after: not run: the contract test passed its total deadline (60 min)",
        ],
    );
}
