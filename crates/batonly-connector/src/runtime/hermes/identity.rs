//! Which Hermes gateway serves a home (#438 design doc, § 6.1): the
//! control channel's `identify` answer, the check that it is the
//! process the connector's supervisor started, and the refusal when it is
//! not.
//!
//! Hermes allows one gateway per home (a home lock, and on Windows a control
//! pipe created with "first instance" semantics), and only B's OS user can
//! reach the home's control channel. So a live process the supervisor
//! started, plus an `identify` answer naming that process and this home, ties
//! the gateway serving the home to the supervisor, without reading any other
//! process's memory. The supervisor binds the first such answer after a
//! spawn (Unix: the pid is in the process group it started; Windows: its
//! launcher still runs and no other gateway answered on the home when it
//! spawned) and from then on accepts only that pid and start time.
//!
//! Everything here is pure, so it is tested on every platform.

use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// One gateway process, as `identify` names it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GatewayIdentity {
    /// Its pid (on Windows the Python process, not the `hermes` launcher).
    pub pid: u32,
    /// Its start time as Hermes reports it (`gateway/status.py`
    /// `_get_process_start_time`: `/proc` ticks on Linux, `psutil`
    /// centiseconds elsewhere), as JSON text. Opaque: only compared with an
    /// earlier answer of the same host.
    pub start_time: String,
}

impl fmt::Display for GatewayIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "pid {} (started {})", self.pid, self.start_time)
    }
}

/// A parsed `identify` answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentifyAnswer {
    /// The process.
    pub identity: GatewayIdentity,
    /// `hermes_home`: the home it serves, resolved by Hermes.
    pub home: String,
    /// `state`: `ready`, `starting` or `draining`.
    pub state: String,
    /// The pid of the process that answered on the channel, when the
    /// platform tells (Unix socket peer credentials); `None` otherwise. An
    /// answer whose peer is not the process it names is not trusted.
    pub peer_pid: Option<u32>,
}

impl IdentifyAnswer {
    /// Parse an `identify` `result`.
    ///
    /// # Errors
    ///
    /// No positive `pid`, no `hermes_home`.
    pub fn parse(v: &Value) -> Result<Self, String> {
        let pid = v
            .get("pid")
            .and_then(Value::as_u64)
            .and_then(|p| u32::try_from(p).ok())
            .filter(|p| *p > 0)
            .ok_or_else(|| "the Hermes gateway named no process".to_owned())?;
        // A `null` start time (no `psutil`) is kept as `null`: the pid and
        // the platform's own check still have to match.
        let start_time = match v.get("start_time") {
            Some(Value::String(s)) => s.clone(),
            Some(n @ Value::Number(_)) => n.to_string(),
            _ => "null".to_owned(),
        };
        let home = v
            .get("hermes_home")
            .and_then(Value::as_str)
            .filter(|h| !h.is_empty() && h.len() <= 4096)
            .ok_or_else(|| "the Hermes gateway named no home".to_owned())?
            .to_owned();
        let state = v
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("")
            .chars()
            .take(32)
            .collect();
        Ok(Self {
            identity: GatewayIdentity { pid, start_time },
            home,
            state,
            peer_pid: None,
        })
    }

    /// `state` is `ready` (not `starting` or `draining`).
    #[must_use]
    pub fn ready(&self) -> bool {
        self.state == "ready"
    }
}

/// A Windows path as Hermes compares it (`os.path.normcase` of the resolved
/// path): the `\\?\` prefix Rust's `canonicalize` adds dropped (`\\?\UNC\`
/// back to `\\`; also with `/` separators), `/` as `\`, lower case.
///
/// Lower case per character, keeping a character whose lower case is more
/// than one character (Rust's full mapping, `İ` to `i̇`) as it is: Python's
/// `ntpath.normcase` (`LCMapStringEx` with `LCMAP_LOWERCASE` since 3.12,
/// `str.lower` before) maps one character to one. Residual: the few
/// characters where Windows's locale-invariant table and Unicode's simple
/// lower case differ, and a home given as a `\\.\` device path or an
/// 8.3 short name (the connector resolves the home first, so Hermes sees
/// the long name too).
#[must_use]
pub fn windows_path_key(p: &str) -> String {
    let p = p.replace('/', "\\");
    let p = if let Some(rest) = strip_prefix_ci(&p, r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = p.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        p
    };
    p.chars()
        .map(|c| {
            let mut l = c.to_lowercase();
            match (l.next(), l.next()) {
                (Some(one), None) => one,
                _ => c,
            }
        })
        .collect()
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &s[prefix.len()..])
}

/// Whether two resolved home paths are the same home: exactly on Unix,
/// as [`windows_path_key`] says on Windows.
#[must_use]
pub fn same_home(a: &str, b: &str, windows: bool) -> bool {
    let key = |p: &str| {
        if windows {
            windows_path_key(p)
        } else {
            p.to_owned()
        }
    };
    if key(a) == key(b) {
        return true;
    }
    // A gateway started with the neutral path (#395) may name its home by
    // the alias, a link to the real one: the same home if both resolve to
    // the same directory. Both must exist, so a path that does not resolve
    // never matches.
    // `a` is a string from the gateway's reply: only an absolute one is
    // resolved (a relative one would be read against this process's
    // directory).
    if !std::path::Path::new(a).is_absolute() || !std::path::Path::new(b).is_absolute() {
        return false;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ra), Ok(rb)) => key(&ra.to_string_lossy()) == key(&rb.to_string_lossy()),
        _ => false,
    }
}

/// The verdict on an `identify` answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The gateway the supervisor bound.
    Ours,
    /// Nothing is bound yet and this one may be: bind it.
    Bind,
    /// Another gateway serves the home.
    NotOurs,
    /// The answer names another home.
    OtherHome,
}

/// Judge `answer` from the control channel of `home`. `bound` is the gateway
/// the supervisor accepted since its last spawn; `may_bind` says whether the
/// answering process can be the one it started (Unix: in its process group;
/// Windows: its launcher still runs and nothing else answered on the home
/// when it spawned).
#[must_use]
pub fn judge(
    answer: &IdentifyAnswer,
    home: &str,
    windows: bool,
    bound: Option<&GatewayIdentity>,
    may_bind: bool,
) -> Verdict {
    // Another process answering in the name of this one.
    if answer.peer_pid.is_some_and(|p| p != answer.identity.pid) {
        return Verdict::NotOurs;
    }
    if !same_home(&answer.home, home, windows) {
        return Verdict::OtherHome;
    }
    match bound {
        Some(b) if *b == answer.identity => Verdict::Ours,
        None if may_bind => Verdict::Bind,
        Some(_) | None => Verdict::NotOurs,
    }
}

/// What the OS says about one process, for the Windows bind rule
/// ([`windows_bind_check`]); gathered with a safe process API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcFacts {
    /// Its pid.
    pub pid: u32,
    /// Its parent's pid, if the OS still knows it.
    pub parent: Option<u32>,
    /// When it started, seconds since the Unix epoch.
    pub start_secs: u64,
    /// Owned by the connector's own user.
    pub same_user: bool,
}

/// How far below the launcher the gateway may be: `hermes.exe` (or `cmd.exe`
/// for a `.cmd`), a venv's `python.exe` redirector, the interpreter.
pub const WINDOWS_MAX_DEPTH: usize = 4;
/// Clock slack between the supervisor's spawn time and the OS's process
/// start times, seconds.
pub const WINDOWS_START_SLACK_S: u64 = 2;

/// The Windows bind rule (#438): may the gateway that answered `reported`
/// be bound to the spawn of `launcher` (whose handle the supervisor holds)
/// at `spawned_secs` (Unix seconds)? `chain` is the OS's facts for the
/// reported pid and its ancestors, nearest first (`chain[0]` the reported
/// pid), as far as the OS knows them.
///
/// It must: report a start time (Hermes's centiseconds, never `null`) not
/// before the spawn; be that process (the OS's start time for its pid
/// within a second of the reported one); belong to the connector's user;
/// and descend from the launcher within [`WINDOWS_MAX_DEPTH`] links, each
/// started no earlier than its parent (a parent pid the OS reused for a
/// later process breaks the chain).
///
/// # Errors
///
/// Why not, for the log.
pub fn windows_bind_check(
    reported: &GatewayIdentity,
    launcher: &ProcFacts,
    chain: &[ProcFacts],
    spawned_secs: u64,
) -> Result<(), String> {
    let centis: u64 = reported
        .start_time
        .parse()
        .map_err(|_| format!("no usable start time ({})", reported.start_time))?;
    let reported_secs = centis / 100;
    let floor = spawned_secs.saturating_sub(WINDOWS_START_SLACK_S);
    if reported_secs < floor || launcher.start_secs < floor {
        return Err("started before the supervisor's spawn".into());
    }
    let me = chain
        .first()
        .filter(|p| p.pid == reported.pid)
        .ok_or_else(|| format!("pid {} is not running", reported.pid))?;
    if !started_as_reported(reported, me.start_secs) {
        return Err(format!("pid {} started at another time", reported.pid));
    }
    for (i, p) in chain.iter().enumerate().take(WINDOWS_MAX_DEPTH) {
        if !p.same_user {
            return Err(format!("pid {} belongs to another user", p.pid));
        }
        let Some(parent) = p.parent else {
            break;
        };
        if parent == launcher.pid {
            return if p.start_secs >= launcher.start_secs {
                Ok(())
            } else {
                Err(format!("pid {} predates the launcher", p.pid))
            };
        }
        match chain.get(i + 1) {
            Some(up) if up.pid == parent && p.start_secs >= up.start_secs => {}
            _ => break,
        }
    }
    Err(format!(
        "pid {} does not descend from the launcher (pid {})",
        reported.pid, launcher.pid
    ))
}

/// Whether the process the OS says started at `os_start_secs` (seconds
/// since the Unix epoch) is the gateway `reported` names: its reported
/// start time (Hermes's centiseconds on Windows, never `null`) is within a
/// second of the OS's. A pid alone does not name a process for good (the
/// OS gives it to a later one), so every Windows check that compares a pid
/// with the gateway's compares this too ([`windows_bind_check`],
/// [`super::port::PortWatch`]).
#[must_use]
pub fn started_as_reported(reported: &GatewayIdentity, os_start_secs: u64) -> bool {
    reported
        .start_time
        .parse::<u64>()
        .is_ok_and(|centis| os_start_secs.abs_diff(centis / 100) <= 1)
}

/// A code and the data its words need, for the app (the UI contract's
/// `{code, params}`); the English text is for the CLI and logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coded {
    /// A stable `snake_case` code.
    pub code: String,
    /// Named values (possibly none).
    pub params: Map<String, Value>,
}

impl Coded {
    /// `code` with no params.
    #[must_use]
    pub fn bare(code: &str) -> Self {
        Self {
            code: code.to_owned(),
            params: Map::new(),
        }
    }
}

/// Why the connector will not use the gateway serving its home.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayRefusal {
    /// Another gateway, which the connector did not start, serves the home
    /// (design § 8, G4).
    NotOurs {
        /// The home.
        home: String,
        /// The other gateway's pid.
        pid: u32,
    },
    /// The gateway answering on the home's control channel serves another
    /// home.
    OtherHome {
        /// The home.
        home: String,
        /// The home it names.
        served: String,
        /// Its pid.
        pid: u32,
    },
    /// The process answering on the gateway's A2A port did not show this
    /// start's listener name on its Agent Card: it is not this home's
    /// gateway (another process holds the port), or a gateway B runs that
    /// has not read the home's current `.env`.
    ListenerUnproven {
        /// The home.
        home: String,
        /// The A2A port.
        port: u16,
    },
    /// The gateway's A2A port is not the gateway's alone (Windows:
    /// [`super::port::PortWatch`], hermes-NEW-1): another process listens
    /// on it or accepted a connection to it, the gateway's own process
    /// holds more than one listener row on it (`pids` is
    /// [`SECOND_SOCKET`], #573), or a connection could not be shown to have
    /// reached the gateway.
    PortShared {
        /// The home.
        home: String,
        /// The A2A port.
        port: u16,
        /// The other processes' pids; none when a connection could not be
        /// shown to have reached the gateway; [`SECOND_SOCKET`] alone when
        /// the gateway's own process holds more than one listener row.
        pids: Vec<u32>,
        /// Those of `pids` that are gateways this connector started
        /// earlier and that have not stopped.
        earlier: Vec<u32>,
    },
    /// An OS TCP table cannot be read (Windows: [`super::port::PortWatch`],
    /// hermes-NEW-1): the connection table, so no connection to the
    /// gateway's A2A port can be checked, or the listener table, for longer
    /// than [`super::port::LISTENERS_UNREADABLE_AFTER`], so the port cannot
    /// be shown to be the gateway's alone (#573). `error` names the table
    /// for the listener one.
    PortUnreadable {
        /// The home.
        home: String,
        /// The A2A port.
        port: u16,
        /// The OS's error.
        error: String,
    },
    /// The verified gateway reports its A2A listener down (Hermes's runtime
    /// status for the `a2a` platform: not bound, or failed).
    ListenerDown {
        /// The home.
        home: String,
        /// Hermes's platform state (`fatal`, `retrying`, ...).
        state: String,
        /// Hermes's error code (`bind_failed`, ...), if any.
        error: Option<String>,
    },
}

impl GatewayRefusal {
    /// The refusal for a verdict that is one, else `None`.
    #[must_use]
    pub fn from_verdict(v: &Verdict, answer: &IdentifyAnswer, home: &str) -> Option<Self> {
        match v {
            Verdict::Ours | Verdict::Bind => None,
            Verdict::NotOurs => Some(Self::NotOurs {
                home: home.to_owned(),
                pid: answer.identity.pid,
            }),
            Verdict::OtherHome => Some(Self::OtherHome {
                home: home.to_owned(),
                served: answer.home.clone(),
                pid: answer.identity.pid,
            }),
        }
    }

    /// The code: `hermes_gateway_not_ours`, `hermes_gateway_other_home`,
    /// `hermes_listener_unproven`, `hermes_port_shared`,
    /// `hermes_port_unreadable` or `hermes_listener_down`.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotOurs { .. } => "hermes_gateway_not_ours",
            Self::OtherHome { .. } => "hermes_gateway_other_home",
            Self::ListenerUnproven { .. } => "hermes_listener_unproven",
            Self::PortShared { .. } => "hermes_port_shared",
            Self::PortUnreadable { .. } => "hermes_port_unreadable",
            Self::ListenerDown { .. } => "hermes_listener_down",
        }
    }

    /// `{code, params}`: `home` and `pid`, plus `served` for another home;
    /// `home` and `port` for an unproven listener; `home`, `port`, `pids`
    /// and `earlier_gateway_pids` for a shared port; `home`, `port` and
    /// `error` for an unreadable connection or listener table; `home`, `state` and
    /// `error` for a listener that is down.
    #[must_use]
    pub fn coded(&self) -> Coded {
        let mut params = Map::new();
        match self {
            Self::NotOurs { home, pid } => {
                params.insert("home".into(), Value::from(home.as_str()));
                params.insert("pid".into(), Value::from(*pid));
            }
            Self::OtherHome { home, served, pid } => {
                params.insert("home".into(), Value::from(home.as_str()));
                params.insert("served".into(), Value::from(served.as_str()));
                params.insert("pid".into(), Value::from(*pid));
            }
            Self::ListenerUnproven { home, port } => {
                params.insert("home".into(), Value::from(home.as_str()));
                params.insert("port".into(), Value::from(*port));
            }
            Self::PortShared {
                home,
                port,
                pids,
                earlier,
            } => {
                params.insert("home".into(), Value::from(home.as_str()));
                params.insert("port".into(), Value::from(*port));
                params.insert("pids".into(), Value::from(pids.clone()));
                params.insert("earlier_gateway_pids".into(), Value::from(earlier.clone()));
            }
            Self::PortUnreadable { home, port, error } => {
                params.insert("home".into(), Value::from(home.as_str()));
                params.insert("port".into(), Value::from(*port));
                params.insert("error".into(), Value::from(error.as_str()));
            }
            Self::ListenerDown { home, state, error } => {
                params.insert("home".into(), Value::from(home.as_str()));
                params.insert("state".into(), Value::from(state.as_str()));
                params.insert(
                    "error".into(),
                    error.as_deref().map_or(Value::Null, Value::from),
                );
            }
        }
        Coded {
            code: self.code().to_owned(),
            params,
        }
    }
}

impl fmt::Display for GatewayRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotOurs { home, pid } => write!(
                f,
                "another Hermes gateway (pid {pid}) is serving {home}; the connector did not start it and will not use it. Stop it (close its window, or \"hermes gateway stop\" with HERMES_HOME={home}) and the connector starts its own."
            ),
            Self::OtherHome { home, served, pid } => write!(
                f,
                "the Hermes gateway (pid {pid}) answering on the control channel of {home} serves {served}; the connector did not start it and will not use it. Stop it and the connector starts its own."
            ),
            Self::ListenerUnproven { home, port } => write!(
                f,
                "the process answering on 127.0.0.1:{port} did not show the listener name in {home}/.env, so it is not that home's Hermes gateway (or a gateway you run has not read the home's current .env); the connector sends it nothing. Stop whatever holds the port; restart a gateway you run yourself."
            ),
            Self::PortShared {
                home, port, pids, ..
            } if pids.is_empty() => write!(
                f,
                "a connection to the A2A port {port} could not be shown to have reached the Hermes gateway of {home}; the connector sends nothing to the port for {} s.",
                super::port::PORT_QUIET.as_secs()
            ),
            Self::PortShared {
                home, port, pids, ..
            } if is_second_socket(pids) => write!(
                f,
                "more than one socket listens on the A2A port {port} of the Hermes gateway of {home} under the gateway's pid. The port must be the gateway's alone: the connector sends nothing to it until that has been so for {} s. If it comes back, report it.",
                super::port::PORT_QUIET.as_secs()
            ),
            Self::PortShared {
                home,
                port,
                pids,
                earlier,
            } => write!(
                f,
                "{} listens on the A2A port {port} of the Hermes gateway of {home}, or accepted a connection to it. The port must be the gateway's alone: the connector sends nothing to it until it has been free of other processes for {} s. Stop that process.",
                port_sharers(pids, earlier),
                super::port::PORT_QUIET.as_secs()
            ),
            Self::PortUnreadable { home, port, error } => write!(
                f,
                "the connector cannot read this machine's TCP tables ({error}), so it cannot check who listens on, or connects to, the A2A port {port} of the Hermes gateway of {home}; it sends nothing to the port until it can."
            ),
            Self::ListenerDown { home, state, error } => write!(
                f,
                "the Hermes gateway of {home} reports its A2A listener {state}{}; the connector sends nothing to the port. If another process holds the port, stop it: the gateway binds again by itself.",
                error
                    .as_deref()
                    .map(|e| format!(" ({e})"))
                    .unwrap_or_default()
            ),
        }
    }
}

/// The verified gateway's A2A listener, from its runtime status (the
/// control channel's `status` verb, `gateway/status.py`): the `a2a`
/// platform entry (`a2a`, or `<profile>:a2a`) written by `pid`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListenerState {
    /// `state: connected`.
    Connected,
    /// No entry of this process yet, or it is still connecting.
    Starting,
    /// The answer carries no `platforms` at all: Hermes builds `status` from
    /// `gateway_state.json` on disk (`gateway/control_socket.py`
    /// `build_status_payload`), and a read that fails or meets the file
    /// half-written answers without it (`gateway/status.py`
    /// `_read_json_file`; on Windows the file's replacement can collide
    /// with a reader, `utils.py` `atomic_replace`). It says nothing about
    /// the listener either way.
    Unreported,
    /// Failed (`fatal`) or not bound (`bind_failed`).
    Down {
        /// Hermes's state.
        state: String,
        /// Hermes's error code.
        error: Option<String>,
    },
}

/// [`ListenerState`] from a `status` answer, for the gateway `id`: only the
/// entry it wrote (`writer_pid` and `writer_start_time` its own) counts; one
/// another process wrote (a gateway before this one, a reused pid) says
/// nothing.
#[must_use]
pub fn a2a_listener_state(status: &Value, id: &GatewayIdentity) -> ListenerState {
    let Some(platforms) = status.get("platforms").and_then(Value::as_object) else {
        return ListenerState::Unreported;
    };
    let entry = platforms
        .iter()
        .filter(|(k, _)| *k == "a2a" || k.ends_with(":a2a"))
        .map(|(_, v)| v)
        .find(|v| {
            v.get("writer_pid").and_then(Value::as_u64) == Some(u64::from(id.pid))
                && v.get("writer_start_time").is_some_and(|t| match t {
                    Value::String(s) => *s == id.start_time,
                    Value::Number(n) => n.to_string() == id.start_time,
                    _ => false,
                })
        });
    let Some(e) = entry else {
        return ListenerState::Starting;
    };
    let state = e.get("state").and_then(Value::as_str).unwrap_or("");
    let error = e
        .get("error_code")
        .and_then(Value::as_str)
        .map(|s| s.chars().take(64).collect::<String>());
    match state {
        "connected" => ListenerState::Connected,
        "fatal" => ListenerState::Down {
            state: "failed".to_owned(),
            error,
        },
        _ if error.as_deref() == Some("bind_failed") => ListenerState::Down {
            // A closed set for the app: connected, retrying, failed, unknown.
            state: if state == "retrying" {
                "retrying"
            } else {
                "unknown"
            }
            .to_owned(),
            error,
        },
        _ => ListenerState::Starting,
    }
}

/// What was seen on the gateway's port besides the gateway, in words
/// (hermes-NEW-1): the processes `pids`, of which `earlier` are gateways
/// this connector started before and that have not stopped. No pid at all
/// is no process: a connection that could not be shown to have reached the
/// gateway (callers word their sentence for that case themselves).
#[must_use]
pub fn port_sharers(pids: &[u32], earlier: &[u32]) -> String {
    let list = |p: &[u32]| p.iter().map(u32::to_string).collect::<Vec<_>>().join(", ");
    let ours: Vec<u32> = pids
        .iter()
        .copied()
        .filter(|p| earlier.contains(p))
        .collect();
    if pids.is_empty() {
        "a connection that could not be shown to have reached the gateway".to_owned()
    } else if ours.len() == pids.len() {
        format!(
            "an earlier Hermes gateway this connector started (pid {}), which has not stopped,",
            list(pids)
        )
    } else if ours.is_empty() {
        format!("another process (pid {})", list(pids))
    } else {
        format!(
            "another process (pid {}; pid {} is an earlier Hermes gateway this connector started, which has not stopped)",
            list(pids),
            list(&ours)
        )
    }
}

/// The pid [`port_holders`] reports when the gateway's own process holds
/// more than one listener row on the port (#573). A marker that is no pid:
/// Windows pids are multiples of 4, and pid 0 is a real value in
/// connection rows (an endpoint no process owns), so it would collide.
pub const SECOND_SOCKET: u32 = u32::MAX;

/// Whether `pids` is [`SECOND_SOCKET`] alone.
#[must_use]
pub fn is_second_socket(pids: &[u32]) -> bool {
    pids == [SECOND_SOCKET]
}

/// One listening TCP socket, as the OS's table shows it (on Windows,
/// `batonly_winpipe::tcp_listeners_v4` and `tcp_listeners_v6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortListener {
    /// The local address it is bound to.
    pub addr: std::net::IpAddr,
    /// The local port.
    pub port: u16,
    /// The process that owns it.
    pub pid: u32,
}

/// Who listens on the gateway's A2A port ([`port_holders`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortHolders {
    /// The gateway alone.
    Gateway,
    /// Nobody.
    Nobody,
    /// Other processes (sorted, each once), with or without the gateway;
    /// or [`SECOND_SOCKET`] alone when the gateway holds more than one row.
    Others(Vec<u32>),
}

/// hermes-NEW-1: who listens on `port`, judged for the verified gateway's
/// process `gateway`. On Windows the port must be the gateway's alone:
/// every listener on it, on any address, must be the gateway's, and there
/// must be one (Hermes binds once, on 127.0.0.1): a second row, even with the
/// gateway's own pid, is another socket on the port and is reported as
/// `Others` with [`SECOND_SOCKET`] (#573).
#[must_use]
pub fn port_holders(listeners: &[PortListener], port: u16, gateway: u32) -> PortHolders {
    let on_port = || listeners.iter().filter(|l| l.port == port);
    let mut others: Vec<u32> = on_port().map(|l| l.pid).filter(|p| *p != gateway).collect();
    others.sort_unstable();
    others.dedup();
    if !others.is_empty() {
        PortHolders::Others(others)
    } else if on_port().nth(1).is_some() {
        PortHolders::Others(vec![SECOND_SOCKET])
    } else if on_port().next().is_some() {
        PortHolders::Gateway
    } else {
        PortHolders::Nobody
    }
}

/// One TCP connection end, as the OS's table shows it (on Windows,
/// `batonly_winpipe::tcp_connections_v4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnRow {
    /// This end.
    pub local: std::net::SocketAddr,
    /// The other end.
    pub remote: std::net::SocketAddr,
    /// The process that owns this end.
    pub pid: u32,
}

/// hermes-NEW-1: the process that owns the far end of the connector's
/// connection from `ours` to `server`: the row whose own end is `server`
/// and whose other end is `ours`. `None` when the table has no such row.
#[must_use]
pub fn accepting_pid(
    rows: &[ConnRow],
    ours: std::net::SocketAddr,
    server: std::net::SocketAddr,
) -> Option<u32> {
    rows.iter()
        .find(|r| r.local == server && r.remote == ours)
        .map(|r| r.pid)
}

/// What a new connection to the gateway's port must pass before a byte is
/// written on it (hermes-NEW-1): given the connection's own end and the
/// port's, `Err` with why when the process that accepted it is not the
/// verified gateway. The adapter's HTTP client runs it on every connection.
pub type ConnCheck =
    Arc<dyn Fn(std::net::SocketAddr, std::net::SocketAddr) -> Result<(), String> + Send + Sync>;

/// The file in the Hermes home that records the last time another process
/// listened on the gateway's port ([`PortSighting`]), for `doctor`.
pub const PORT_SIGHTING_RECORD: &str = "port-shared.json";

/// The last time another process was seen listening on the gateway's A2A
/// port, or accepting a connection to it (hermes-NEW-1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortSighting {
    /// When, Unix seconds.
    pub at: u64,
    /// The port.
    pub port: u16,
    /// The other processes; none when the process that accepted a
    /// connection could not be read; [`SECOND_SOCKET`] alone for a second
    /// listener row under the gateway's pid.
    pub pids: Vec<u32>,
    /// Those of `pids` that are gateways this connector started earlier.
    #[serde(default)]
    pub earlier: Vec<u32>,
    /// Whether it accepted a connection to the port (the gateway was then
    /// restarted), rather than only listening there.
    #[serde(default)]
    pub accepted: bool,
}

impl PortSighting {
    /// Read the record in the home at `root`, if there is a readable one.
    #[must_use]
    pub fn read(root: &std::path::Path) -> Option<Self> {
        let text = std::fs::read_to_string(root.join(PORT_SIGHTING_RECORD)).ok()?;
        serde_json::from_str(&text).ok()
    }

    /// Write it in the home at `root` (owner-only on Unix).
    ///
    /// # Errors
    ///
    /// I/O.
    pub fn write(&self, root: &std::path::Path) -> std::io::Result<()> {
        let text = serde_json::to_string(self).map_err(std::io::Error::other)?;
        super::profile::write_private(&root.join(PORT_SIGHTING_RECORD), &text)
            .map_err(std::io::Error::other)
    }
}

/// What the adapter may do with the gateway now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum GateState {
    /// The supervisor's own gateway answers, ready.
    Verified,
    /// The supervisor's gateway runs but has not identified itself as
    /// ready yet (starting, restarting, draining): wait.
    Starting,
    /// No gateway of the supervisor's runs (not started yet, or between a
    /// crash and the next start).
    #[default]
    Down,
    /// A gateway the connector will not use serves the home.
    Refused(GatewayRefusal),
}

impl GateState {
    /// The `{code, params}` of a refusal, for the app.
    #[must_use]
    pub fn refusal(&self) -> Option<Coded> {
        match self {
            Self::Refused(r) => Some(r.coded()),
            _ => None,
        }
    }
}

/// What a gate says now: the state, and for `Verified` the gateway it
/// verified (the adapter keys what it proved about the port on it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateView {
    /// The state.
    pub state: GateState,
    /// The verified gateway, if the gate names one.
    pub identity: Option<GatewayIdentity>,
}

impl From<GateState> for GateView {
    fn from(state: GateState) -> Self {
        Self {
            state,
            identity: None,
        }
    }
}

/// How the adapter asks the supervisor before it sends anything to the
/// gateway. `Verified` only on a positive
/// verdict younger than [`GATE_FRESH`].
pub type Gate = Arc<dyn Fn() -> GateView + Send + Sync>;

/// How old a positive verdict may be for the adapter to send on it: a
/// little over one check interval, so a gateway that went away is not sent
/// to for long on an old verdict.
pub const GATE_FRESH: std::time::Duration = std::time::Duration::from_millis(2000);

/// The readiness reason for a refused gateway, before the refusal itself
/// (which names the home and the pid, for B).
pub const NOT_VERIFIED: &str = "B's Hermes gateway is not verified";
/// The warm-up detail while the supervisor's gateway has not identified
/// itself.
pub const NOT_IDENTIFIED: &str =
    "the Hermes gateway has not identified itself on its control channel yet";

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[allow(clippy::needless_pass_by_value)] // json! values read best inline
    fn answer(pid: u32, start: Value, home: &str, state: &str) -> IdentifyAnswer {
        IdentifyAnswer::parse(
            &json!({"pid": pid, "start_time": start, "hermes_home": home,
            "state": state, "kind": "hermes-gateway"}),
        )
        .unwrap()
    }

    #[test]
    fn identify_answers_parse() {
        let a = answer(42, json!(123_456), "/d/h", "ready");
        assert_eq!(a.identity.pid, 42);
        assert_eq!(a.identity.start_time, "123456");
        assert!(a.ready());
        assert_eq!(
            answer(1, json!(17.5), "/d/h", "draining")
                .identity
                .start_time,
            "17.5"
        );
        assert!(!answer(1, json!(1), "/d/h", "starting").ready());
        assert_eq!(
            answer(1, Value::Null, "/d/h", "ready").identity.start_time,
            "null"
        );
        for bad in [
            json!({"start_time": 1, "hermes_home": "/d/h"}),
            json!({"pid": 0, "hermes_home": "/d/h"}),
            json!({"pid": -1, "hermes_home": "/d/h"}),
            json!({"pid": 5_000_000_000_u64, "hermes_home": "/d/h"}),
            json!({"pid": 3}),
            json!({"pid": 3, "hermes_home": ""}),
        ] {
            assert!(IdentifyAnswer::parse(&bad).is_err(), "{bad}");
        }
    }

    fn facts(pid: u32, parent: Option<u32>, start_secs: u64) -> ProcFacts {
        ProcFacts {
            pid,
            parent,
            start_secs,
            same_user: true,
        }
    }

    /// #438: the Windows bind rule, on every platform.
    #[test]
    fn the_windows_bind_rule() {
        let spawned = 1_000_000;
        let launcher = facts(100, Some(1), spawned);
        let id = |pid: u32, start: &str| GatewayIdentity {
            pid,
            start_time: start.into(),
        };
        // hermes.exe -> venv python.exe -> python.exe (the gateway).
        let chain = [
            facts(300, Some(200), spawned + 1),
            facts(200, Some(100), spawned),
        ];
        let ok = id(300, "100000150");
        assert_eq!(windows_bind_check(&ok, &launcher, &chain, spawned), Ok(()));
        // A direct child.
        let direct = [facts(300, Some(100), spawned + 1)];
        assert!(windows_bind_check(&ok, &launcher, &direct, spawned).is_ok());
        // No start time, or not a number: refused (never pid-only).
        for bad in ["null", "", "1.5e3", "-4"] {
            assert!(
                windows_bind_check(&id(300, bad), &launcher, &chain, spawned).is_err(),
                "{bad}"
            );
        }
        // Started before the spawn (an older gateway).
        let old = id(300, "99990000");
        let old_chain = [facts(300, Some(100), spawned - 100)];
        assert!(windows_bind_check(&old, &launcher, &old_chain, spawned).is_err());
        // The pid now is another process (its OS start time differs).
        let moved = [facts(300, Some(100), spawned + 30)];
        assert!(windows_bind_check(&ok, &launcher, &moved, spawned).is_err());
        // Not running at all, or the chain names another pid first.
        assert!(windows_bind_check(&ok, &launcher, &[], spawned).is_err());
        assert!(
            windows_bind_check(
                &ok,
                &launcher,
                &[facts(301, Some(100), spawned + 1)],
                spawned
            )
            .is_err()
        );
        // Another user's process.
        let mut theirs = chain.clone();
        theirs[0].same_user = false;
        assert!(windows_bind_check(&ok, &launcher, &theirs, spawned).is_err());
        // Not below our launcher (B's own gateway started meanwhile).
        let elsewhere = [
            facts(300, Some(250), spawned + 1),
            facts(250, Some(4), spawned),
        ];
        assert!(windows_bind_check(&ok, &launcher, &elsewhere, spawned).is_err());
        // A reused parent pid: the "parent" started after its child.
        let reused = [
            facts(300, Some(200), spawned + 1),
            facts(200, Some(100), spawned + 5),
        ];
        assert!(windows_bind_check(&ok, &launcher, &reused, spawned).is_err());
        // Deeper than the launcher chain can be.
        let deep = [
            facts(300, Some(299), spawned + 1),
            facts(299, Some(298), spawned + 1),
            facts(298, Some(297), spawned + 1),
            facts(297, Some(296), spawned + 1),
            facts(296, Some(100), spawned + 1),
        ];
        assert!(windows_bind_check(&ok, &launcher, &deep, spawned).is_err());
    }

    #[test]
    fn the_a2a_listener_state_comes_from_this_process_entry() {
        let id = GatewayIdentity {
            pid: 7,
            start_time: "123".into(),
        };
        let st = |p: Value| a2a_listener_state(&json!({"platforms": p}), &id);
        assert_eq!(
            st(json!({"a2a": {"state": "connected", "writer_pid": 7, "writer_start_time": 123}})),
            ListenerState::Connected
        );
        assert_eq!(
            st(
                json!({"default:a2a": {"state": "connected", "writer_pid": 7, "writer_start_time": 123}})
            ),
            ListenerState::Connected
        );
        assert_eq!(
            st(
                json!({"a2a": {"state": "retrying", "error_code": "bind_failed", "writer_pid": 7, "writer_start_time": 123}})
            ),
            ListenerState::Down {
                state: "retrying".into(),
                error: Some("bind_failed".into())
            }
        );
        assert!(matches!(
            st(json!({"a2a": {"state": "fatal", "writer_pid": 7, "writer_start_time": 123}})),
            ListenerState::Down { .. }
        ));
        // Another process's entry, a connecting one, or none: not yet.
        assert_eq!(
            st(json!({"a2a": {"state": "fatal", "writer_pid": 6, "writer_start_time": 123}})),
            ListenerState::Starting
        );
        assert_eq!(
            st(json!({"a2a": {"state": "retrying", "writer_pid": 7, "writer_start_time": 123}})),
            ListenerState::Starting
        );
        assert_eq!(
            st(json!({"telegram": {"state": "fatal", "writer_pid": 7, "writer_start_time": 123}})),
            ListenerState::Starting
        );
        // No `platforms` at all (Hermes could not read its status file):
        // nothing said, which is not the same as an entry still connecting.
        assert_eq!(
            a2a_listener_state(&json!({}), &id),
            ListenerState::Unreported
        );
        assert_eq!(
            a2a_listener_state(
                &json!({"protocol": 1, "answering_pid": 7, "platforms": null}),
                &id
            ),
            ListenerState::Unreported
        );
        assert_eq!(st(json!({})), ListenerState::Starting);
        // The same pid, another start time (a reused pid), or none: not it.
        assert_eq!(
            st(json!({"a2a": {"state": "connected", "writer_pid": 7, "writer_start_time": 124}})),
            ListenerState::Starting
        );
        assert_eq!(
            st(json!({"a2a": {"state": "connected", "writer_pid": 7}})),
            ListenerState::Starting
        );
    }

    #[test]
    fn only_the_gateway_may_listen_on_its_port() {
        use std::net::IpAddr;
        let l = |a: [u8; 4], port, pid| PortListener {
            addr: IpAddr::from(a),
            port,
            pid,
        };
        let six = |port, pid| PortListener {
            addr: IpAddr::from(std::net::Ipv6Addr::UNSPECIFIED),
            port,
            pid,
        };
        let gw = 40;
        assert_eq!(port_holders(&[], 19900, gw), PortHolders::Nobody);
        assert_eq!(
            port_holders(&[l([127, 0, 0, 1], 19901, 7)], 19900, gw),
            PortHolders::Nobody
        );
        assert_eq!(
            port_holders(&[l([127, 0, 0, 1], 19900, gw)], 19900, gw),
            PortHolders::Gateway
        );
        // The gateway on two addresses, or twice on one, is not alone on
        // its port (#573): Hermes binds once.
        for rows in [
            vec![l([127, 0, 0, 1], 19900, gw), six(19900, gw)],
            vec![l([127, 0, 0, 1], 19900, gw), l([127, 0, 0, 1], 19900, gw)],
        ] {
            assert_eq!(
                port_holders(&rows, 19900, gw),
                PortHolders::Others(vec![SECOND_SOCKET])
            );
        }
        // Another process on the same address, on the wildcard address, on
        // IPv6, or alone: refused, with each pid once.
        for others in [
            vec![l([127, 0, 0, 1], 19900, 9)],
            vec![l([0, 0, 0, 0], 19900, 9)],
            vec![six(19900, 9)],
            vec![l([10, 0, 0, 2], 19900, 9)],
        ] {
            let mut all = vec![l([127, 0, 0, 1], 19900, gw)];
            all.extend(others.iter().copied());
            assert_eq!(port_holders(&all, 19900, gw), PortHolders::Others(vec![9]));
            assert_eq!(
                port_holders(&others, 19900, gw),
                PortHolders::Others(vec![9])
            );
        }
        assert_eq!(
            port_holders(
                &[
                    l([127, 0, 0, 1], 19900, 12),
                    l([127, 0, 0, 1], 19900, gw),
                    six(19900, 12),
                    l([0, 0, 0, 0], 19900, 3)
                ],
                19900,
                gw
            ),
            PortHolders::Others(vec![3, 12])
        );
    }

    #[test]
    fn the_process_that_accepted_a_connection_is_read_from_its_row() {
        use std::net::SocketAddr;
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let (ours, server) = (a("127.0.0.1:50000"), a("127.0.0.1:19900"));
        let rows = [
            // The connector's own end.
            ConnRow {
                local: ours,
                remote: server,
                pid: 1,
            },
            // Another connection to the port, from elsewhere.
            ConnRow {
                local: server,
                remote: a("127.0.0.1:50001"),
                pid: 40,
            },
            // The far end of the connector's.
            ConnRow {
                local: server,
                remote: ours,
                pid: 9,
            },
        ];
        assert_eq!(accepting_pid(&rows, ours, server), Some(9));
        assert_eq!(accepting_pid(&rows[..2], ours, server), None);
        assert_eq!(accepting_pid(&rows, a("127.0.0.1:50002"), server), None);
    }

    #[test]
    fn a_port_sighting_is_recorded_for_doctor() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(PortSighting::read(dir.path()), None);
        let s = PortSighting {
            at: 1_800_000_000,
            port: 19900,
            pids: vec![3, 12],
            earlier: vec![12],
            accepted: true,
        };
        s.write(dir.path()).unwrap();
        assert_eq!(PortSighting::read(dir.path()), Some(s));
        // A record without the later fields reads as a listener of no
        // earlier gateway.
        std::fs::write(
            dir.path().join(PORT_SIGHTING_RECORD),
            r#"{"at":5,"port":19900,"pids":[3]}"#,
        )
        .unwrap();
        assert_eq!(
            PortSighting::read(dir.path()),
            Some(PortSighting {
                at: 5,
                port: 19900,
                pids: vec![3],
                earlier: Vec::new(),
                accepted: false,
            })
        );
    }

    /// The OS's start time for a pid must be the reported one, within a
    /// second; a start time that is not a number matches nothing.
    #[test]
    fn a_pid_is_the_gateway_only_with_its_start_time() {
        let id = |start: &str| GatewayIdentity {
            pid: 40,
            start_time: start.into(),
        };
        // 1 800 000 000.50 s, in centiseconds.
        let at = id("180000000050");
        assert!(started_as_reported(&at, 1_800_000_000));
        assert!(started_as_reported(&at, 1_800_000_001));
        assert!(started_as_reported(&at, 1_799_999_999));
        assert!(!started_as_reported(&at, 1_800_000_002));
        assert!(!started_as_reported(&at, 1_799_999_998));
        assert!(!started_as_reported(&at, 0));
        assert!(!started_as_reported(&id("null"), 0));
        assert!(!started_as_reported(&id(""), 1_800_000_000));
        assert!(!started_as_reported(&id("1800000000.5"), 1_800_000_000));
    }

    #[test]
    fn those_on_the_port_are_named() {
        assert_eq!(port_sharers(&[3, 12], &[]), "another process (pid 3, 12)");
        assert_eq!(
            port_sharers(&[], &[]),
            "a connection that could not be shown to have reached the gateway"
        );
        let own = port_sharers(&[7], &[7]);
        assert!(
            own.starts_with("an earlier Hermes gateway this connector started (pid 7)"),
            "{own}"
        );
        let mixed = port_sharers(&[3, 7], &[7]);
        assert!(
            mixed.starts_with("another process (pid 3, 7; pid 7 is an earlier Hermes gateway"),
            "{mixed}"
        );
        assert!(is_second_socket(&[SECOND_SOCKET]) && !is_second_socket(&[SECOND_SOCKET, 3]));
        // Pid 0 is a real value in connection rows: never the marker.
        assert!(!is_second_socket(&[0]));
        // A pid only in `earlier` is not on the port: not named.
        assert_eq!(port_sharers(&[3], &[7]), "another process (pid 3)");
    }

    #[test]
    fn a_shared_port_is_a_coded_refusal() {
        let r = GatewayRefusal::PortShared {
            home: "/h".into(),
            port: 19900,
            pids: vec![3, 12],
            earlier: vec![12],
        };
        let c = r.coded();
        assert_eq!(c.code, "hermes_port_shared");
        assert_eq!(c.params["port"], 19900);
        assert_eq!(c.params["pids"], serde_json::json!([3, 12]));
        assert_eq!(c.params["earlier_gateway_pids"], serde_json::json!([12]));
        assert_eq!(c.params["home"], "/h");
        let text = r.to_string();
        assert!(
            text.contains("pid 3, 12") && text.contains("19900"),
            "{text}"
        );
        // No process named: a connection that could not be shown to have
        // reached the gateway, said as that.
        let unshown = GatewayRefusal::PortShared {
            home: "/h".into(),
            port: 19900,
            pids: Vec::new(),
            earlier: Vec::new(),
        };
        assert_eq!(unshown.coded().params["pids"], serde_json::json!([]));
        let text = unshown.to_string();
        assert!(
            text.starts_with("a connection to the A2A port 19900 could not be shown"),
            "{text}"
        );
        assert!(!text.contains("process"), "{text}");
    }

    #[test]
    fn an_unreadable_connection_table_is_a_coded_refusal() {
        let r = GatewayRefusal::PortUnreadable {
            home: "/h".into(),
            port: 19900,
            error: "access denied".into(),
        };
        let c = r.coded();
        assert_eq!(c.code, "hermes_port_unreadable");
        assert_eq!(c.params["home"], "/h");
        assert_eq!(c.params["port"], 19900);
        assert_eq!(c.params["error"], "access denied");
        let text = r.to_string();
        assert!(
            text.contains("access denied") && text.contains("19900"),
            "{text}"
        );
    }

    #[test]
    fn listener_refusals_carry_codes() {
        let r = GatewayRefusal::ListenerUnproven {
            home: "/d/h".into(),
            port: 19900,
        };
        let c = r.coded();
        assert_eq!(c.code, "hermes_listener_unproven");
        assert_eq!(c.params["port"], json!(19900));
        assert!(r.to_string().contains("127.0.0.1:19900"), "{r}");
        let r = GatewayRefusal::ListenerDown {
            home: "/d/h".into(),
            state: "retrying".into(),
            error: Some("bind_failed".into()),
        };
        assert_eq!(r.coded().code, "hermes_listener_down");
        assert_eq!(r.coded().params["error"], json!("bind_failed"));
        assert!(r.to_string().contains("(bind_failed)"), "{r}");
    }

    #[test]
    fn a_peer_that_is_not_the_named_process_is_not_ours() {
        let mut a = answer(10, json!(5), "/d/h", "ready");
        let ours = a.identity.clone();
        a.peer_pid = Some(10);
        assert_eq!(judge(&a, "/d/h", false, Some(&ours), false), Verdict::Ours);
        a.peer_pid = Some(11);
        assert_eq!(
            judge(&a, "/d/h", false, Some(&ours), true),
            Verdict::NotOurs
        );
        assert_eq!(judge(&a, "/d/h", false, None, true), Verdict::NotOurs);
    }

    #[test]
    fn windows_paths_compare_as_hermes_does() {
        assert_eq!(
            windows_path_key(r"\\?\C:\Users\B\Data/Connector"),
            r"c:\users\b\data\connector"
        );
        assert_eq!(windows_path_key(r"\\?\UNC\srv\share\x"), r"\\srv\share\x");
        assert_eq!(windows_path_key(r"\\?\unc\Srv\share"), r"\\srv\share");
        assert_eq!(windows_path_key("//?/C:/X"), r"c:\x");
        // One character to one, as Python's normcase maps it.
        assert_eq!(windows_path_key(r"C:\Ä\Σ"), r"c:\ä\σ");
        assert_eq!(windows_path_key("C:\\\u{130}"), "c:\\\u{130}");
        assert!(same_home(r"C:\Data\H", r"\\?\c:\data\h", true));
        assert!(!same_home(r"C:\Data\H", r"C:\Data\H2", true));
        // Unix: exact.
        assert!(same_home("/d/h", "/d/h", false));
        assert!(!same_home("/d/H", "/d/h", false));
    }

    /// A gateway that names its home by the neutral alias (a link to the
    /// real home) serves the same home; one that names another directory,
    /// or a path that does not resolve, does not (#395).
    #[cfg(unix)]
    #[test]
    fn a_home_named_by_its_alias_is_the_same_home() {
        let t = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(t.path()).unwrap();
        let (real, other, link) = (root.join("real"), root.join("other"), root.join("alias"));
        std::fs::create_dir(&real).unwrap();
        std::fs::create_dir(&other).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let s = |p: &std::path::Path| p.to_str().unwrap().to_owned();
        assert!(same_home(&s(&link), &s(&real), false));
        assert!(same_home(&s(&real), &s(&link), false));
        assert!(!same_home(&s(&other), &s(&real), false));
        assert!(!same_home(&s(&root.join("gone")), &s(&real), false));
        // A relative name from the gateway is never resolved: "." is this
        // process's directory, and must not be taken for it.
        let here = std::env::current_dir().unwrap();
        assert!(!same_home(".", &s(&here), false));
        assert!(same_home(&s(&here.join(".")), &s(&here), false));
    }

    #[test]
    fn the_verdict_table() {
        let home = "/d/h";
        let a = answer(10, json!(5), home, "ready");
        let ours = a.identity.clone();
        let other = GatewayIdentity {
            pid: 10,
            start_time: "6".into(),
        };
        // Nothing bound: bind only a process the supervisor can have started.
        assert_eq!(judge(&a, home, false, None, true), Verdict::Bind);
        assert_eq!(judge(&a, home, false, None, false), Verdict::NotOurs);
        // Bound: the same pid and start time only (a reused pid differs).
        assert_eq!(judge(&a, home, false, Some(&ours), false), Verdict::Ours);
        assert_eq!(judge(&a, home, false, Some(&other), true), Verdict::NotOurs);
        // Another home is never ours, bound or not.
        let elsewhere = answer(10, json!(5), "/d/other", "ready");
        assert_eq!(
            judge(&elsewhere, home, false, Some(&ours), true),
            Verdict::OtherHome
        );
        // Windows compares case-insensitively.
        let w = answer(10, json!(5), r"C:\D\H", "ready");
        assert_eq!(judge(&w, r"\\?\c:\d\h", true, None, true), Verdict::Bind);
        assert_eq!(judge(&w, r"c:\d\h2", true, None, true), Verdict::OtherHome);
    }

    #[test]
    fn refusals_carry_a_code_params_and_the_fix() {
        let home = "/d/h";
        let a = answer(77, json!(5), home, "ready");
        assert_eq!(GatewayRefusal::from_verdict(&Verdict::Ours, &a, home), None);
        assert_eq!(GatewayRefusal::from_verdict(&Verdict::Bind, &a, home), None);
        let r = GatewayRefusal::from_verdict(&Verdict::NotOurs, &a, home).unwrap();
        let c = r.coded();
        assert_eq!(c.code, "hermes_gateway_not_ours");
        assert_eq!(c.params["pid"], json!(77));
        assert_eq!(c.params["home"], json!(home));
        let text = r.to_string();
        assert!(
            text.contains("pid 77") && text.contains("HERMES_HOME=/d/h"),
            "{text}"
        );
        assert!(text.contains("did not start it"), "{text}");
        let b = answer(78, json!(5), "/d/other", "ready");
        let r = GatewayRefusal::from_verdict(&Verdict::OtherHome, &b, home).unwrap();
        let c = r.coded();
        assert_eq!(c.code, "hermes_gateway_other_home");
        assert_eq!(c.params["served"], json!("/d/other"));
        assert_eq!(
            serde_json::to_value(&c).unwrap()["params"]["pid"],
            json!(78)
        );
        assert!(r.to_string().contains("serves /d/other"));
    }
}
