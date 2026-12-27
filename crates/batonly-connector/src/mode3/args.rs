//! The wrapper's argument allowlist and the `ssh` command it runs (§ 7.3).
//!
//! The runtime's arguments are parsed the way OpenSSH's `ssh` parses them
//! (option clusters, attached values, options again after the host, `--`),
//! checked against an allowlist, and then **re-emitted** in one canonical
//! form behind the connector's own options. Nothing the runtime wrote reaches
//! `ssh` verbatim except the remote command, which follows `--` and the host,
//! so `ssh` can't read any of it as an option.
//!
//! The allowlist covers the real call shapes:
//! - OpenClaw 2026.11.3: `<cmd> -F <cfg> -T -o RequestTTY=no openclaw-sandbox
//!   <cmd>` and `<cmd> -F <cfg> -tt -o RequestTTY=force openclaw-sandbox <cmd>`;
//! - Hermes `b5f15a6d`: `ssh -o ControlPath=… -o ControlMaster=auto -o
//!   ControlPersist=300 -o BatchMode=yes -o StrictHostKeyChecking=accept-new
//!   -o ConnectTimeout=10 [-p <port>] [-i <key>] user@host <cmd>`, and its
//!   cleanup `ssh -o ControlPath=… -O exit user@host`;
//! - `scp` (through the shim's `-S`, always with `-O`, the legacy protocol:
//!   the sandbox's SSH server, Microsandbox's `msb ssh serve`, sends no exit
//!   status for SFTP, `mode3.md` § 7.3), which adds `-x`, `-l <user>` and
//!   `-oPermitLocalCommand=no -oClearAllForwardings=yes
//!   -oRemoteCommand=none -oRequestTTY=no -oControlMaster=no
//!   -oForwardAgent=no`, and passes the shim's `-o ControlPath=…`, `-i` and
//!   `-P` (as `-p`) on. The shim takes only the pinned Hermes's `scp` shapes
//!   (`super::wrapper::scp_operands`), so it never lets through an `scp`
//!   flag that would reach this parser as one it refuses, such as `-q`
//!   (#454 item 5, audit M3-13); the wrapper's tests run the system `scp`
//!   to check that.

use super::registry::LiveAttempt;
use super::sshconf::{self, OpenClawConfig, QuoteError};
use super::{AttemptName, Mode3Runtime, SSH_USER};

/// A runtime's `-O` command the wrapper answers itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlCommand {
    /// `-O exit`.
    Exit,
    /// `-O stop`.
    Stop,
}

/// A runtime `ssh` call that passed the allowlist.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Invocation {
    /// `-F`: OpenClaw's temp config.
    pub config_file: Option<String>,
    /// The host, without `user@`.
    pub host: String,
    /// The user from `-l` or `user@host`.
    pub user: Option<String>,
    /// `-i`.
    pub identity: Option<String>,
    /// `-p`.
    pub port: Option<u16>,
    /// `-T`.
    pub no_tty: bool,
    /// The number of `-t` (at most 2 are passed on).
    pub force_tty: u8,
    /// `-x`.
    pub no_x11: bool,
    /// `-s` (a subsystem). Always refused: the sandbox's SSH server sends no
    /// exit status for SFTP, so `scp` runs with `-O` and never asks for it.
    pub subsystem: bool,
    /// `-o` options passed on, canonical (`Keyword=value`).
    pub options: Vec<String>,
    /// `-O exit` / `-O stop`.
    pub control: Option<ControlCommand>,
    /// The remote command.
    pub command: Vec<String>,
}

/// Why the wrapper refused a call (it exits 255).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ArgError {
    /// A flag outside the allowlist (`-M`, `-S`, `-J`, `-W`, `-L`, `-R`, `-D`,
    /// `-w`, `-N`, `-f`, …).
    #[error("option -{0} is not allowed")]
    Flag(char),
    /// A flag that needs a value got none.
    #[error("option -{0} needs a value")]
    MissingValue(char),
    /// A flag given twice that may appear once.
    #[error("option -{0} given twice")]
    Repeated(char),
    /// An `-o` keyword outside the allowlist (`ProxyCommand`, `ProxyJump`,
    /// `LocalCommand`, `Match`, …).
    #[error("ssh option {0} is not allowed")]
    Keyword(String),
    /// An allowed `-o` keyword or flag with a value that isn't.
    #[error("value not allowed for {0}")]
    Value(String),
    /// `-O` other than `exit` or `stop`.
    #[error("ssh -O {0} is not allowed")]
    Control(String),
    /// No host.
    #[error("no host given")]
    NoHost,
}

/// The `-o` keywords the wrapper passes on, with their canonical spelling.
fn passed_keyword(kw: &str) -> Option<&'static str> {
    Some(match kw {
        "requesttty" => "RequestTTY",
        "batchmode" => "BatchMode",
        "connecttimeout" => "ConnectTimeout",
        "serveraliveinterval" => "ServerAliveInterval",
        "serveralivecountmax" => "ServerAliveCountMax",
        _ => return None,
    })
}

fn bool_value(v: &str) -> Option<bool> {
    match v {
        "yes" | "true" => Some(true),
        "no" | "false" => Some(false),
        _ => None,
    }
}

fn small_number(v: &str) -> bool {
    !v.is_empty() && v.len() <= 5 && v.bytes().all(|b| b.is_ascii_digit())
}

/// One `-o` argument: `None` to drop it (the connector's own option wins or
/// it doesn't apply to a session on the master), `Some` to pass it on.
fn option(arg: &str) -> Result<Option<String>, ArgError> {
    // ssh reads `-o` like an ssh_config line: the keyword ends at whitespace
    // or `=`, then whitespace and at most one `=`.
    let ws = |c: char| c == ' ' || c == '\t';
    let arg = arg.trim_matches(ws);
    let end = arg.find(|c: char| ws(c) || c == '=').unwrap_or(arg.len());
    let kw = arg[..end].to_ascii_lowercase();
    let mut rest = arg[end..].trim_start_matches(ws);
    if let Some(r) = rest.strip_prefix('=') {
        rest = r.trim_start_matches(ws);
    }
    let value = rest.to_ascii_lowercase();
    let bad = || ArgError::Value(arg[..end].to_owned());
    if kw.is_empty() {
        return Err(ArgError::Keyword(String::new()));
    }
    if let Some(name) = passed_keyword(&kw) {
        let ok = match kw.as_str() {
            "requesttty" => matches!(value.as_str(), "no" | "yes" | "force" | "auto"),
            "batchmode" => bool_value(&value).is_some(),
            _ => small_number(&value),
        };
        return if ok {
            Ok(Some(format!("{name}={value}")))
        } else {
            Err(bad())
        };
    }
    match kw.as_str() {
        // The wrapper sets these itself, first, so the runtime's value never
        // applies: ControlMaster=no, its own ControlPath, and
        // StrictHostKeyChecking=yes. ControlPersist applies only to a master.
        "controlpath" | "controlmaster" | "controlpersist" | "stricthostkeychecking"
            if !value.is_empty() =>
        {
            Ok(None)
        }
        // Safe values only; the wrapper sets the same itself.
        "forwardagent" | "forwardx11" | "permitlocalcommand" | "updatehostkeys"
            if bool_value(&value) == Some(false) =>
        {
            Ok(None)
        }
        "clearallforwardings" | "identitiesonly" if bool_value(&value) == Some(true) => Ok(None),
        "remotecommand" if value == "none" => Ok(None),
        // Hermes adds `SendEnv <name>` when a skill declares a passthrough
        // variable. Never forwarded (no B environment reaches the sandbox),
        // but dropped rather than failing the call.
        "sendenv" | "setenv" => Ok(None),
        "controlpath"
        | "controlmaster"
        | "controlpersist"
        | "stricthostkeychecking"
        | "forwardagent"
        | "forwardx11"
        | "permitlocalcommand"
        | "updatehostkeys"
        | "clearallforwardings"
        | "identitiesonly"
        | "remotecommand" => Err(bad()),
        _ => Err(ArgError::Keyword(arg[..end].to_owned())),
    }
}

/// Parses a runtime's `ssh` arguments (without `argv[0]`) against the
/// allowlist.
///
/// # Errors
///
/// See [`ArgError`].
pub fn parse(args: &[String]) -> Result<Invocation, ArgError> {
    let mut inv = Invocation::default();
    let mut host: Option<String> = None;
    let mut i = 0;
    loop {
        // One getopt pass: options until `--` or the first non-option.
        let mut terminated = false;
        while i < args.len() {
            let arg = &args[i];
            if arg == "--" {
                terminated = true;
                i += 1;
                break;
            }
            if !arg.starts_with('-') || arg == "-" {
                break;
            }
            let cluster: Vec<char> = arg[1..].chars().collect();
            let mut at = 0;
            while at < cluster.len() {
                let flag = cluster[at];
                at += 1;
                match flag {
                    'T' => inv.no_tty = true,
                    't' => inv.force_tty = inv.force_tty.saturating_add(1),
                    'x' => inv.no_x11 = true,
                    's' => inv.subsystem = true,
                    'F' | 'i' | 'l' | 'o' | 'O' | 'p' => {
                        let value: String = if at < cluster.len() {
                            let attached = cluster[at..].iter().collect();
                            at = cluster.len();
                            attached
                        } else {
                            i += 1;
                            args.get(i).cloned().ok_or(ArgError::MissingValue(flag))?
                        };
                        take_value(&mut inv, flag, value)?;
                    }
                    other => return Err(ArgError::Flag(other)),
                }
            }
            i += 1;
        }
        if host.is_some() {
            break;
        }
        host = Some(args.get(i).ok_or(ArgError::NoHost)?.clone());
        i += 1;
        // ssh parses options again after the host, unless `--` came first.
        if terminated || i >= args.len() {
            break;
        }
    }
    let host = host.ok_or(ArgError::NoHost)?;
    match host.rsplit_once('@') {
        Some((user, bare)) => {
            set_once(&mut inv.user, 'l', user.to_owned()).or_else(|e| {
                // `-l batonly batonly@host` is fine; anything else isn't.
                if inv.user.as_deref() == Some(user) {
                    Ok(())
                } else {
                    Err(e)
                }
            })?;
            bare.clone_into(&mut inv.host);
        }
        None => inv.host = host,
    }
    if inv.host.is_empty() {
        return Err(ArgError::NoHost);
    }
    inv.command = args[i..].to_vec();
    if inv.subsystem {
        return Err(ArgError::Value("-s".into()));
    }
    Ok(inv)
}

fn set_once<T>(slot: &mut Option<T>, flag: char, v: T) -> Result<(), ArgError> {
    if slot.is_some() {
        return Err(ArgError::Repeated(flag));
    }
    *slot = Some(v);
    Ok(())
}

fn take_value(inv: &mut Invocation, flag: char, value: String) -> Result<(), ArgError> {
    match flag {
        'F' => set_once(&mut inv.config_file, 'F', value),
        'i' => set_once(&mut inv.identity, 'i', value),
        'l' => set_once(&mut inv.user, 'l', value),
        'p' => {
            let port = value
                .parse::<u16>()
                .ok()
                .filter(|p| *p != 0 && small_number(&value))
                .ok_or_else(|| ArgError::Value("-p".into()))?;
            set_once(&mut inv.port, 'p', port)
        }
        'O' => {
            let cmd = match value.as_str() {
                "exit" => ControlCommand::Exit,
                "stop" => ControlCommand::Stop,
                _ => return Err(ArgError::Control(value)),
            };
            set_once(&mut inv.control, 'O', cmd)
        }
        'o' => {
            if let Some(o) = option(&value)? {
                inv.options.push(o);
            }
            Ok(())
        }
        _ => Err(ArgError::Flag(flag)),
    }
}

/// Why a parsed call doesn't belong to the attempt it names.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CallError {
    /// The host isn't `rh-<attempt>` (Hermes) or the `-F` file's alias
    /// (OpenClaw).
    #[error("the host is not a Mode 3 attempt")]
    Host,
    /// The call shape is the other runtime's.
    #[error("the call does not match the attempt's runtime")]
    Runtime,
    /// A user other than `batonly`.
    #[error("the SSH user must be {SSH_USER}")]
    User,
    /// An identity other than the attempt's key.
    #[error("the identity is not the attempt's key")]
    Identity,
    /// A `known_hosts` other than the attempt's.
    #[error("the known_hosts file is not the attempt's")]
    KnownHosts,
}

/// The attempt a call is for: OpenClaw's from its vetted `-F` file's
/// `HostName` (and the call's host must be that file's alias), Hermes's from
/// the host `rh-<attempt>`.
///
/// # Errors
///
/// [`CallError::Host`].
pub fn attempt_of(
    inv: &Invocation,
    openclaw: Option<&OpenClawConfig>,
) -> Result<AttemptName, CallError> {
    match openclaw {
        Some(cfg) if cfg.host_alias == inv.host => Ok(cfg.attempt.clone()),
        Some(_) => Err(CallError::Host),
        None => AttemptName::from_host(&inv.host).map_err(|_| CallError::Host),
    }
}

/// Checks a call against the live attempt it names.
///
/// # Errors
///
/// See [`CallError`].
pub fn check_call(
    inv: &Invocation,
    openclaw: Option<&OpenClawConfig>,
    live: &LiveAttempt,
) -> Result<(), CallError> {
    let expected = match (openclaw.is_some(), inv.config_file.is_some()) {
        (true, true) => Mode3Runtime::OpenClaw,
        (false, false) => Mode3Runtime::Hermes,
        _ => return Err(CallError::Runtime),
    };
    if live.runtime != expected {
        return Err(CallError::Runtime);
    }
    if attempt_of(inv, openclaw)? != live.attempt {
        return Err(CallError::Host);
    }
    if inv.user.as_deref().is_some_and(|u| u != SSH_USER) {
        return Err(CallError::User);
    }
    let key = live.key_path.to_str();
    let identities = inv
        .identity
        .iter()
        .chain(openclaw.and_then(|c| c.identity_file.as_ref()));
    for id in identities {
        if Some(id.as_str()) != key {
            return Err(CallError::Identity);
        }
    }
    if let Some(kh) = openclaw.and_then(|c| c.user_known_hosts_file.as_ref())
        && Some(kh.as_str()) != live.known_hosts_path.to_str()
    {
        return Err(CallError::KnownHosts);
    }
    Ok(())
}

/// The security options of the master's config (§ 7.3), as `-o` options for
/// a wrapper call.
///
/// # Errors
///
/// A path can't be quoted ([`QuoteError`]).
pub fn security_options(live: &LiveAttempt) -> Result<Vec<String>, QuoteError> {
    Ok(vec![
        format!("User={SSH_USER}"),
        format!("IdentityFile={}", sshconf::quote_path(&live.key_path)?),
        "IdentitiesOnly=yes".into(),
        "IdentityAgent=none".into(),
        format!(
            "UserKnownHostsFile={}",
            sshconf::quote_path(&live.known_hosts_path)?
        ),
        "GlobalKnownHostsFile=/dev/null".into(),
        "StrictHostKeyChecking=yes".into(),
        format!("HostKeyAlias={}", live.attempt.host()),
        "UpdateHostKeys=no".into(),
        "ForwardAgent=no".into(),
        "ForwardX11=no".into(),
        "ClearAllForwardings=yes".into(),
        "PermitLocalCommand=no".into(),
        "EscapeChar=none".into(),
        "BatchMode=yes".into(),
    ])
}

/// The full argument list (without the program) for `/usr/bin/ssh`:
///
/// `-F /dev/null -o ControlMaster=no -o ControlPath=<path> -o
/// ProxyCommand=/bin/sh -c '…; exit 1' -o KnownHostsCommand=none -o
/// PKCS11Provider=none <security -o options> <the runtime's allowed flags
/// and options, canonical> -- rh-<attempt> <command…>`
///
/// Always `-F /dev/null` and the host `rh-<attempt>`, for OpenClaw too:
/// its `-F` file is only vetted (to learn the attempt and refuse hostile
/// contents), never handed to `ssh`, so it can't change between the vetting
/// and `ssh` reading it. Without a live master `ssh` falls back to the
/// `ProxyCommand`, which is `/bin/sh` printing an error and failing
/// ([`super::tunnel::REFUSE_PROXY_COMMAND`]): no other program runs. `ssh`
/// takes the first value it sees for an option, so the connector's
/// options come before anything from the runtime.
///
/// # Errors
///
/// A path can't be quoted ([`QuoteError`]).
pub fn ssh_argv(inv: &Invocation, live: &LiveAttempt) -> Result<Vec<String>, QuoteError> {
    let mut opts = vec![
        "ControlMaster=no".to_owned(),
        format!("ControlPath={}", sshconf::quote_path(&live.control_path())?),
        format!("ProxyCommand={}", super::tunnel::REFUSE_PROXY_COMMAND),
        "KnownHostsCommand=none".to_owned(),
        "PKCS11Provider=none".to_owned(),
    ];
    opts.extend(security_options(live)?);
    let mut argv = vec!["-F".to_owned(), "/dev/null".to_owned()];
    for o in opts {
        argv.push("-o".into());
        argv.push(o);
    }
    if inv.no_tty {
        argv.push("-T".into());
    }
    for _ in 0..inv.force_tty.min(2) {
        argv.push("-t".into());
    }
    if inv.no_x11 {
        argv.push("-x".into());
    }
    if inv.subsystem {
        argv.push("-s".into());
    }
    if let Some(p) = inv.port {
        argv.push("-p".into());
        argv.push(p.to_string());
    }
    for o in &inv.options {
        argv.push("-o".into());
        argv.push(o.clone());
    }
    argv.push("--".into());
    argv.push(live.attempt.host());
    argv.extend(inv.command.iter().cloned());
    Ok(argv)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mode3::registry::tests::sample;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| (*x).to_owned()).collect()
    }

    fn hermes(extra_before_host: &[&str], cmd: &[&str]) -> Vec<String> {
        let mut a = v(&[
            "-o",
            "ControlPath=/var/folders/x/T/hermes-ssh/0123456789abcdef.sock",
            "-o",
            "ControlMaster=auto",
            "-o",
            "ControlPersist=300",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            "ConnectTimeout=10",
        ]);
        a.extend(v(extra_before_host));
        a.push("batonly@rh-abc".into());
        a.extend(v(cmd));
        a
    }

    #[test]
    fn openclaw_shapes() {
        let inv = parse(&v(&[
            "-F",
            "/tmp/oc/config",
            "-T",
            "-o",
            "RequestTTY=no",
            "openclaw-sandbox",
            "sh -c 'ls'",
        ]))
        .unwrap();
        assert_eq!(inv.config_file.as_deref(), Some("/tmp/oc/config"));
        assert!(inv.no_tty);
        assert_eq!(inv.options, ["RequestTTY=no"]);
        assert_eq!(inv.host, "openclaw-sandbox");
        assert_eq!(inv.command, ["sh -c 'ls'"]);
        let inv = parse(&v(&[
            "-F",
            "/tmp/oc/config",
            "-tt",
            "-o",
            "RequestTTY=force",
            "openclaw-sandbox",
            "top",
        ]))
        .unwrap();
        assert_eq!(inv.force_tty, 2);
        assert_eq!(inv.options, ["RequestTTY=force"]);
    }

    #[test]
    fn hermes_shapes() {
        let inv = parse(&hermes(
            &["-p", "2222", "-i", "/d/k"],
            &["bash", "-c", "echo hi"],
        ))
        .unwrap();
        assert_eq!(inv.host, "rh-abc");
        assert_eq!(inv.user.as_deref(), Some("batonly"));
        assert_eq!(inv.port, Some(2222));
        assert_eq!(inv.identity.as_deref(), Some("/d/k"));
        // Dropped: ControlPath, ControlMaster, ControlPersist, StrictHostKeyChecking.
        assert_eq!(inv.options, ["BatchMode=yes", "ConnectTimeout=10"]);
        assert_eq!(inv.command, ["bash", "-c", "echo hi"]);
        let inv = parse(&hermes(&[], &[])).unwrap();
        assert_eq!(inv.command, Vec::<String>::new());
        // Cleanup.
        let inv = parse(&v(&[
            "-o",
            "ControlPath=/x.sock",
            "-O",
            "exit",
            "batonly@rh-abc",
        ]))
        .unwrap();
        assert_eq!(inv.control, Some(ControlCommand::Exit));
        let inv = parse(&v(&["-Ostop", "rh-abc"])).unwrap();
        assert_eq!(inv.control, Some(ControlCommand::Stop));
    }

    #[test]
    fn send_env_and_set_env_are_dropped_not_forwarded() {
        let inv = parse(&hermes(
            &["-o", "SendEnv=GITHUB_TOKEN", "-oSetEnv=A=1"],
            &["true"],
        ))
        .unwrap();
        assert_eq!(inv.options, ["BatchMode=yes", "ConnectTimeout=10"]);
    }

    #[test]
    fn scp_shapes() {
        let up = v(&[
            "-x",
            "-oPermitLocalCommand=no",
            "-oClearAllForwardings=yes",
            "-oRemoteCommand=none",
            "-oRequestTTY=no",
            "-oControlMaster=no",
            "-o",
            "ControlPath=/x.sock",
            "-i",
            "/d/k",
            "-oForwardAgent=no",
            "-p",
            "2222",
            "-l",
            "batonly",
            "-s",
            "--",
            "rh-abc",
            "sftp",
        ]);
        // The sftp subsystem is refused: scp always runs with -O (§ 7.3).
        assert_eq!(parse(&up), Err(ArgError::Value("-s".into())));
        // Legacy scp protocol (-O).
        let inv = parse(&v(&[
            "-x",
            "-oForwardAgent=no",
            "-l",
            "batonly",
            "--",
            "rh-abc",
            "scp -t /home/x",
        ]))
        .unwrap();
        assert_eq!(inv.command, ["scp -t /home/x"]);
        // `scp -q` would add `-q`, which is not on this allowlist; the shim
        // refuses `-q` too (audit M3-13), so the two agree.
        assert_eq!(
            parse(&v(&[
                "-x",
                "-q",
                "-l",
                "batonly",
                "--",
                "rh-abc",
                "scp -t /x"
            ])),
            Err(ArgError::Flag('q'))
        );
    }

    #[test]
    fn options_after_the_host_are_parsed_like_ssh() {
        // ssh re-parses options after the host, so these are options, not command.
        assert_eq!(parse(&v(&["rh-abc", "-M", "x"])), Err(ArgError::Flag('M')));
        assert_eq!(
            parse(&v(&["rh-abc", "-o", "ProxyCommand=nc x", "true"])),
            Err(ArgError::Keyword("ProxyCommand".into()))
        );
        let inv = parse(&v(&["rh-abc", "-T", "echo", "-M"])).unwrap();
        assert!(inv.no_tty);
        assert_eq!(inv.command, ["echo", "-M"]);
        // After `--` before the host, everything after the host is command.
        let inv = parse(&v(&["--", "rh-abc", "-M", "x"])).unwrap();
        assert_eq!(inv.command, ["-M", "x"]);
        let inv = parse(&v(&["rh-abc", "--", "-M"])).unwrap();
        assert_eq!(inv.command, ["-M"]);
    }

    #[test]
    fn rejected_flags_and_options() {
        for f in [
            'M', 'S', 'J', 'W', 'L', 'R', 'D', 'w', 'N', 'f', 'A', 'X', 'Y', 'G', 'E', 'b', 'c',
            'm', 'B', 'I', 'P', 'Q', 'V', 'v', 'q', 'g', 'k', 'n', 'K', 'C', 'a', 'e', 'y', '4',
            '6', '1', '2',
        ] {
            let a = v(&[&format!("-{f}"), "x", "rh-abc", "true"]);
            assert_eq!(parse(&a), Err(ArgError::Flag(f)), "-{f}");
            // Inside a cluster too.
            let a = v(&[&format!("-T{f}"), "x", "rh-abc", "true"]);
            assert_eq!(parse(&a), Err(ArgError::Flag(f)), "-T{f}");
        }
        for o in [
            "ProxyCommand=nc x 22",
            "ProxyCommand nc x 22",
            "proxycommand=nc",
            "ProxyJump=evil",
            "LocalCommand=touch /tmp/x",
            "PermitLocalCommand=yes",
            "Match=exec true",
            "Match exec true",
            "IdentityFile=~/.ssh/id_ed25519",
            "IdentityAgent=/tmp/agent",
            "CertificateFile=/x",
            "KnownHostsCommand=/x",
            "PKCS11Provider=/x",
            "UserKnownHostsFile=/x",
            "User=root",
            "HostName=evil",
            "Include=/x",
            "ForwardAgent=yes",
            "ForwardX11=yes",
            "ClearAllForwardings=no",
            "RemoteCommand=sh",
            "LocalForward=1 x:2",
            "DynamicForward=1080",
            "Tunnel=yes",
            "ControlMaster",
            "RequestTTY=maybe",
            "BatchMode=perhaps",
            "ConnectTimeout=10s",
            "",
        ] {
            let a = v(&["-o", o, "rh-abc", "true"]);
            assert!(
                matches!(parse(&a), Err(ArgError::Keyword(_) | ArgError::Value(_))),
                "{o:?}: {:?}",
                parse(&a)
            );
            let a = v(&[&format!("-o{o}"), "rh-abc", "true"]);
            assert!(parse(&a).is_err(), "-o{o:?}");
        }
        assert_eq!(
            parse(&v(&["-O", "check", "rh-abc"])),
            Err(ArgError::Control("check".into()))
        );
        assert_eq!(
            parse(&v(&["-O", "forward", "rh-abc"])),
            Err(ArgError::Control("forward".into()))
        );
        assert_eq!(
            parse(&v(&["-O", "proxy", "rh-abc"])),
            Err(ArgError::Control("proxy".into()))
        );
        assert_eq!(
            parse(&v(&["-F", "/a", "-F", "/b", "x"])),
            Err(ArgError::Repeated('F'))
        );
        assert_eq!(
            parse(&v(&["-i", "/a", "-i", "/b", "rh-abc"])),
            Err(ArgError::Repeated('i'))
        );
        assert_eq!(
            parse(&v(&["-l", "root", "batonly@rh-abc"])),
            Err(ArgError::Repeated('l'))
        );
        assert!(parse(&v(&["-l", "batonly", "batonly@rh-abc"])).is_ok());
        assert_eq!(
            parse(&v(&["-p", "0", "rh-abc"])),
            Err(ArgError::Value("-p".into()))
        );
        assert_eq!(
            parse(&v(&["-p", "x", "rh-abc"])),
            Err(ArgError::Value("-p".into()))
        );
        assert_eq!(parse(&v(&["-p"])), Err(ArgError::MissingValue('p')));
        assert_eq!(parse(&v(&["-T"])), Err(ArgError::NoHost));
        assert_eq!(parse(&v(&[])), Err(ArgError::NoHost));
        assert_eq!(parse(&v(&["batonly@"])), Err(ArgError::NoHost));
        assert_eq!(
            parse(&v(&["-s", "rh-abc", "sh"])),
            Err(ArgError::Value("-s".into()))
        );
        assert_eq!(parse(&v(&["--long", "rh-abc"])), Err(ArgError::Flag('-')));
    }

    #[test]
    fn calls_must_match_the_live_attempt() {
        let mut live = sample("abc");
        live.key_path = "/d/k".into();
        let inv = parse(&hermes(&["-i", "/d/k"], &["true"])).unwrap();
        assert_eq!(attempt_of(&inv, None).unwrap().as_str(), "abc");
        check_call(&inv, None, &live).unwrap();
        // Another key, user or attempt.
        let other_key = parse(&hermes(&["-i", "/home/b/.ssh/id_ed25519"], &["true"])).unwrap();
        assert_eq!(
            check_call(&other_key, None, &live),
            Err(CallError::Identity)
        );
        let root = parse(&v(&["root@rh-abc", "true"])).unwrap();
        assert_eq!(check_call(&root, None, &live), Err(CallError::User));
        let other = parse(&v(&["rh-xyz", "true"])).unwrap();
        assert_eq!(check_call(&other, None, &live), Err(CallError::Host));
        let not_mode3 = parse(&v(&["github.com", "true"])).unwrap();
        assert_eq!(attempt_of(&not_mode3, None), Err(CallError::Host));
        // A Hermes-shaped call for an OpenClaw attempt, and the reverse.
        live.runtime = Mode3Runtime::OpenClaw;
        assert_eq!(check_call(&inv, None, &live), Err(CallError::Runtime));
        let oc_text = crate::mode3::sshconf::tests::openclaw_file("abc");
        let oc = sshconf::vet_openclaw_config(&oc_text).unwrap();
        let oc_inv = parse(&v(&[
            "-F",
            "/tmp/oc/config",
            "-T",
            "openclaw-sandbox",
            "true",
        ]))
        .unwrap();
        check_call(&oc_inv, Some(&oc), &live).unwrap();
        let wrong_alias = parse(&v(&["-F", "/tmp/oc/config", "rh-abc", "true"])).unwrap();
        assert_eq!(
            check_call(&wrong_alias, Some(&oc), &live),
            Err(CallError::Host)
        );
        let oc_key =
            sshconf::vet_openclaw_config(&format!("{oc_text}IdentityFile /home/b/.ssh/id_rsa\n"))
                .unwrap();
        assert_eq!(
            check_call(&oc_inv, Some(&oc_key), &live),
            Err(CallError::Identity)
        );
        let oc_kh = sshconf::vet_openclaw_config(&format!(
            "{oc_text}UserKnownHostsFile /home/b/.ssh/known_hosts\n"
        ))
        .unwrap();
        assert_eq!(
            check_call(&oc_inv, Some(&oc_kh), &live),
            Err(CallError::KnownHosts)
        );
        live.runtime = Mode3Runtime::Hermes;
        assert_eq!(
            check_call(&oc_inv, Some(&oc), &live),
            Err(CallError::Runtime)
        );
    }

    // Unix paths: on Windows `join` would put a `\` into the ControlPath.
    #[cfg(unix)]
    #[test]
    fn final_argv_puts_the_connectors_options_first() {
        let live = sample("abc");
        let inv = parse(&hermes(&["-p", "2222"], &["bash", "-c", "echo hi"])).unwrap();
        let argv = ssh_argv(&inv, &live).unwrap();
        assert_eq!(&argv[..2], ["-F", "/dev/null"]);
        let opts: Vec<&str> = argv
            .windows(2)
            .filter(|w| w[0] == "-o")
            .map(|w| w[1].as_str())
            .collect();
        assert_eq!(
            &opts[..5],
            [
                "ControlMaster=no",
                "ControlPath=\"/tmp/bt-abcdefgh/ctl\"",
                &format!(
                    "ProxyCommand={}",
                    crate::mode3::tunnel::REFUSE_PROXY_COMMAND
                ),
                "KnownHostsCommand=none",
                "PKCS11Provider=none",
            ]
        );
        assert!(opts.contains(&"IdentitiesOnly=yes"));
        assert!(opts.contains(&"IdentityAgent=none"));
        assert!(opts.contains(&"StrictHostKeyChecking=yes"));
        assert!(opts.contains(&"HostKeyAlias=rh-abc"));
        assert!(opts.contains(&"EscapeChar=none"));
        // The runtime's own options come last, and nothing of the runtime's
        // dropped ones survives.
        assert_eq!(
            &opts[opts.len() - 2..],
            ["BatchMode=yes", "ConnectTimeout=10"]
        );
        assert!(
            !argv
                .iter()
                .any(|a| a.contains("accept-new") || a.contains("hermes-ssh"))
        );
        let dd = argv.iter().position(|a| a == "--").unwrap();
        assert_eq!(&argv[dd..], ["--", "rh-abc", "bash", "-c", "echo hi"]);
        let oc = parse(&v(&[
            "-F",
            "/tmp/oc/config",
            "-tt",
            "-o",
            "RequestTTY=force",
            "openclaw-sandbox",
            "x",
        ]))
        .unwrap();
        // OpenClaw's file is never passed on, and the host is the attempt's.
        let argv = ssh_argv(&oc, &live).unwrap();
        assert_eq!(&argv[..2], ["-F", "/dev/null"]);
        assert!(!argv.iter().any(|a| a.contains("/tmp/oc/config")));
        assert_eq!(argv.iter().filter(|a| *a == "-t").count(), 2);
        assert!(argv.ends_with(&v(&["--", "rh-abc", "x"])));
    }
}
