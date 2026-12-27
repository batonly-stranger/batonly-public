//! `batonly starter`: B's controls for starter (free) tasks, the ones B
//! pays for out of the other person's allowance (starter-tasks.md § 9).
//!
//! ```text
//! batonly starter status [<peer>]
//! batonly starter reset <peer> [--agent <id>]
//! batonly starter budget <usd>          # "0" pauses
//! batonly starter reset-day
//! batonly starter pause
//! batonly starter resume
//! batonly starter key set [--file <path>]   # the key from standard input
//! batonly starter key status
//! ```
//!
//! `key set` and `key status` work on B's key file (12Q-B-02) and need no
//! running connector: the key is read from standard input (never an
//! argument or the environment), checked, and written to the file in one
//! step with mode 0600; neither prints the key.
//!
//! Each goes to the running connector through its command queue
//! ([`batonly_connector::daemon::starter_ctl`]); none is sent unless a
//! connector is running. A command can still wait in the queue (the
//! connector is busy or stops): `resume`, `budget`, `reset` and `reset-day`
//! then lapse after a minute and change nothing, so they are run again;
//! `pause` only lowers exposure, so it stays queued and is applied. The
//! result goes to standard output (JSON with `--json`); errors and notes go to standard error. Everything shown comes
//! from the connector's answer, cleaned of control characters, and none of
//! it is ever A's: the budget and the key's state are B's alone.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use batonly_connector::daemon::{self, CommandOutcome, starter_ctl};
use batonly_relay_client::device_dir::DataDir;
use clap::{Args, Subcommand};
use serde_json::{Value, json};

use crate::commands::{clean_line, clean_name, print_json};
use crate::connector::{WAIT_SECS, progress};
use crate::exit;

/// `batonly starter`.
#[derive(Debug, Args)]
pub struct StarterArgs {
    /// The device's keys, peers and connector files
    /// [default: `$BATONLY_DATA_DIR`, else ~/.config/batonly-provider
    /// (~/.config/batonly if a connector was set up there earlier)]
    #[arg(long, value_name = "DIR", global = true)]
    pub data_dir: Option<PathBuf>,

    /// How long to wait for the running connector, seconds.
    #[arg(long, value_name = "SECS", default_value_t = WAIT_SECS, global = true)]
    pub wait: u64,

    #[command(subcommand)]
    pub command: StarterCommand,
}

/// What to do.
#[derive(Debug, Subcommand)]
pub enum StarterCommand {
    /// Today's budget, whether free tasks are on, and each person's free
    /// tasks used.
    Status {
        /// Only this device: its name, device ID, or the start of its ID.
        // Device IDs are base64url and can start with '-'.
        #[arg(allow_hyphen_values = true)]
        peer: Option<String>,
    },
    /// Give a person their free tasks back: the used count goes to 0 (tasks
    /// running now keep theirs; today's budget is not touched), and their
    /// app is told.
    Reset {
        /// The device: its name, device ID, or the start of its ID.
        #[arg(allow_hyphen_values = true)]
        peer: String,
        /// Only this agent [default: every agent they have used free tasks
        /// on].
        #[arg(long, value_name = "ID")]
        agent: Option<String>,
    },
    /// Set the daily budget for free tasks, across everyone, in USD like
    /// 2.00; 0 pauses them. Applies from the next free task.
    Budget {
        /// USD, 0 to 1000.
        usd: String,
    },
    /// After a clock that was set forward and corrected: move the budget
    /// record back to today. What was spent and held is kept, so it never
    /// lowers spending.
    ResetDay,
    /// Stop free tasks starting, without changing the budget. Tasks already
    /// running finish.
    Pause,
    /// Start free tasks again, and clear a failed-key mark (check the key
    /// first: a key that is still refused marks itself again at the next
    /// free task).
    Resume,
    /// B's starter key file: `set` writes it, `status` checks it.
    Key {
        #[command(subcommand)]
        command: KeyCommand,
    },
}

/// What to do with the key file.
#[derive(Debug, Subcommand)]
pub enum KeyCommand {
    /// Write the starter key to the key file: the key is read from
    /// standard input (pipe it in; it is never an argument), checked (an
    /// OpenRouter key, `sk-or-...`), and the file is replaced in one step,
    /// owner-only. Then name the file under `[starter]` in connector.toml
    /// (`api_key_file`), and restart the connector.
    Set {
        /// The key file [default: `api_key_file` in connector.toml, else
        /// `starter-key` in the connector's folder of the data directory].
        #[arg(long, value_name = "PATH")]
        file: Option<PathBuf>,
    },
    /// Where the starter key comes from (the key file, or the variable) and
    /// whether it can be used. Never shows the key.
    Status,
}

fn fail(msg: &str) -> u8 {
    eprintln!("error: {}", clean_line(msg));
    exit::USAGE
}

/// The `[starter]` section of the data directory's connector.toml, if the
/// file loads and has one.
fn starter_config(dir: &Path) -> Option<daemon::config::StarterConfig> {
    daemon::ConnectorConfig::load(&daemon::config_path(dir))
        .ok()
        .and_then(|c| c.starter)
}

/// `batonly starter key set`: the key from standard input into the key file.
fn key_set(dir: &Path, file: Option<&Path>, json: bool) -> u8 {
    use std::io::{IsTerminal as _, Read as _};
    let cfg = starter_config(dir);
    let configured = cfg.as_ref().and_then(|s| s.api_key_file.clone());
    let path = file
        .map(Path::to_path_buf)
        .or_else(|| configured.clone())
        .unwrap_or_else(|| {
            daemon::connector_dir(dir).join(batonly_connector::starter_key::DEFAULT_FILE_NAME)
        });
    let path = match std::path::absolute(&path) {
        Ok(p) => p,
        Err(e) => return fail(&format!("{}: {e}", path.display())),
    };
    if std::io::stdin().is_terminal() {
        return fail(
            "the key is read from standard input, not typed here and not an argument: pipe it in, for example `pbpaste | batonly starter key set` or `batonly starter key set < keyfile`",
        );
    }
    let cap = batonly_connector::starter_key::MAX_FILE_BYTES as u64;
    // One allocation, never regrown: no smaller buffer holding key bytes is
    // freed unwiped.
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(
        batonly_connector::starter_key::MAX_FILE_BYTES + 1,
    ));
    if let Err(e) = std::io::stdin().take(cap + 1).read_to_end(&mut bytes) {
        return fail(&format!("could not read standard input: {}", e.kind()));
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return fail("what was piped in cannot be a key (not text)");
    };
    let key = text.trim_start_matches('\u{feff}').trim();
    if bytes.len() as u64 > cap {
        return fail("what was piped in is too long to be a key");
    }
    if let Err(p) = batonly_connector::starter_key::write(&path, key) {
        return fail(&format!(
            "the key file {}: {p}. Nothing was changed",
            path.display()
        ));
    }
    // Windows: nothing makes the file itself owner-only; it inherits its
    // folder's list, which is owner-only in the data directory (#668).
    #[cfg(windows)]
    eprintln!(
        "warning: on Windows this file is only as private as its folder. Keep it in Batonly's data directory, which Batonly limits to your account, or in another folder only you can read."
    );
    let named = configured.as_deref() == Some(path.as_path());
    if json {
        print_json(&json!({"ok": true, "file": path, "named_in_config": named}));
    } else {
        println!("Wrote the starter key to {} (owner-only).", path.display());
        if named {
            println!(
                "It is the file connector.toml names; restart the connector to use the new key."
            );
        } else {
            println!(
                "Next: add this under [starter] in connector.toml, then restart the connector:\n  api_key_file = {}",
                toml_path(&path)
            );
        }
    }
    exit::DONE
}

/// `path` as a TOML value: a literal string, or a basic string with escapes
/// when the path has a single quote or a control character.
fn toml_path(path: &Path) -> String {
    let t = path.to_string_lossy();
    if t.contains('\'') || t.chars().any(char::is_control) {
        let mut out = String::from("\"");
        for c in t.chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                c if c.is_control() => {
                    let _ = write!(out, "\\u{:04X}", u32::from(c));
                }
                c => out.push(c),
            }
        }
        out.push('"');
        out
    } else {
        format!("'{t}'")
    }
}

/// `batonly starter key status`: no connector needed, no key shown.
fn key_status(dir: &Path, json: bool) -> u8 {
    use batonly_connector::starter_key::{State, report};
    let Some(cfg) = starter_config(dir) else {
        if json {
            print_json(&json!({"ok": true, "configured": false}));
        } else {
            println!(
                "No starter key is set up: connector.toml has no [starter] (or does not load; `batonly connector doctor` says which). `batonly starter key set` writes a key file."
            );
        }
        return exit::NOT_DONE;
    };
    let Some(r) = report(&cfg, &|v| std::env::var(v).ok(), &|| {
        std::env::vars_os().collect()
    }) else {
        return fail("[starter] has no key source");
    };
    let usable = r.state == State::Usable;
    if json {
        use batonly_connector::daemon::config::StarterKeySource as S;
        let (kind, name) = match &r.source {
            S::File(p) => ("file", p.display().to_string()),
            S::Env(v) => ("env", v.clone()),
        };
        let problem = match r.state {
            State::Usable => None,
            State::EnvNotSet => Some("env_not_set"),
            State::Unusable(p) => Some(p.code()),
        };
        print_json(&json!({
            "ok": true, "configured": true, "source": kind, "name": name,
            "usable": usable, "problem": problem, "env_ignored": r.env_ignored,
            "leftover_env": r.leftover_env,
        }));
    } else {
        println!("Starter key: {}", clean_line(&r.describe()));
    }
    if usable { exit::DONE } else { exit::NOT_DONE }
}

/// The command for the connector's queue.
fn body(cmd: &StarterCommand, peer: Option<&batonly_core::types::DeviceId>) -> Value {
    match cmd {
        StarterCommand::Status { .. } => {
            let mut b = json!({"op": starter_ctl::OP_STATUS});
            if let Some(p) = peer {
                b["peer"] = json!(p);
            }
            b
        }
        StarterCommand::Reset { agent, .. } => {
            let mut b = json!({"op": starter_ctl::OP_RESET, "peer": peer});
            if let Some(a) = agent {
                b["agent_id"] = json!(a);
            }
            b
        }
        StarterCommand::Budget { usd } => {
            json!({"op": starter_ctl::OP_SET_BUDGET, "daily_budget_usd": usd})
        }
        StarterCommand::ResetDay => json!({"op": starter_ctl::OP_RESET_DAY}),
        StarterCommand::Pause => json!({"op": starter_ctl::OP_PAUSE}),
        StarterCommand::Resume => json!({"op": starter_ctl::OP_RESUME}),
        // Handled before anything is sent ([`run`]).
        StarterCommand::Key { .. } => json!({}),
    }
}

/// `batonly starter ...`.
#[must_use]
pub fn run(args: &StarterArgs, json: bool) -> u8 {
    let dir = match crate::data_dir::provider_dir_noticed(args.data_dir.clone()) {
        Ok(d) => d,
        Err(e) => return fail(&e),
    };
    if let StarterCommand::Key { command } = &args.command {
        return match command {
            KeyCommand::Set { file } => key_set(&dir, file.as_deref(), json),
            KeyCommand::Status => key_status(&dir, json),
        };
    }
    let data = DataDir::new(&dir);
    let peer = match &args.command {
        StarterCommand::Status { peer: Some(q) } | StarterCommand::Reset { peer: q, .. } => {
            match data.find_peer(q) {
                Ok(p) => Some(p.record.device_id),
                Err(e) => return fail(&e.to_string()),
            }
        }
        _ => None,
    };
    if !daemon::is_running(&dir) {
        return fail(
            "the connector is not running, and this needs it (it holds the free-task counts and the budget): start it (`batonly connector run`, or `batonly connector service install`), then run this again. Nothing was changed",
        );
    }
    let b = body(&args.command, peer.as_ref());
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return fail(&format!("could not start: {e}")),
    };
    let reply = match rt.block_on(crate::queue::submit_observed(
        &dir,
        &b,
        Duration::from_secs(args.wait),
        progress,
    )) {
        Ok(CommandOutcome::Done(v)) => v,
        Ok(CommandOutcome::Queued(st)) => {
            if starter_ctl::is_aged(b["op"].as_str().unwrap_or("")) {
                eprintln!(
                    "Queued, not done yet: the connector is busy. It lapses after a minute and changes nothing; run it again."
                );
            } else {
                eprintln!("{}", crate::connector::still_queued(st));
            }
            return exit::NOT_DONE;
        }
        Err(e) => return fail(&e.to_string()),
    };
    report(&dir, &args.command, &reply, json)
}

/// Print the connector's answer: the result on standard output, a refusal
/// on standard error (in JSON mode, the refusal's JSON on standard output,
/// as the other B-side commands do). The exit code.
fn report(dir: &Path, cmd: &StarterCommand, v: &Value, json: bool) -> u8 {
    if v["ok"] != true {
        if json {
            print_json(v);
            return exit::NOT_DONE;
        }
        let why = crate::commands::refusal_code(v)
            .map_or_else(String::new, |c| format!(" [{}]", clean_line(c)));
        // The connector's refusal is not a usage error: its own exit code.
        eprintln!(
            "error: {}{}",
            clean_line(v["error"].as_str().unwrap_or("the connector refused it")),
            why
        );
        return exit::NOT_DONE;
    }
    if json {
        print_json(v);
        return exit::DONE;
    }
    let text = match cmd {
        StarterCommand::Status { .. } => status_text(v, &|d| peer_name(dir, d)),
        StarterCommand::Reset { .. } => reset_text(v),
        StarterCommand::Budget { .. } => format!(
            "The daily budget for free tasks is now ${}{}.\n",
            clean_line(v["daily_budget_usd"].as_str().unwrap_or("?")),
            if v["paused"] == true {
                "; free tasks are paused"
            } else {
                ""
            }
        ),
        StarterCommand::ResetDay => format!(
            "The budget record is now for {} ({} later day(s) folded in; nothing spent or held was lost).\n",
            clean_line(v["day"].as_str().unwrap_or("?")),
            v["folded"].as_u64().unwrap_or(0)
        ),
        StarterCommand::Pause => "Free tasks are paused: none starts until `batonly starter resume`. Tasks already running finish.\n".to_owned(),
        StarterCommand::Resume => resume_text(v),
        StarterCommand::Key { .. } => String::new(),
    };
    print!("{text}");
    for l in notes(v) {
        eprintln!("{l}");
    }
    exit::DONE
}

/// What the connector says besides the result, for standard error: its
/// `warning` and `note`, a setting that was not saved, a reset that is in
/// no audit log.
fn notes(v: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for k in ["warning", "note"] {
        if let Some(w) = v[k].as_str() {
            out.push(format!("{k}: {}", clean_line(w)));
        }
    }
    if v["persisted"] == false {
        out.push(
            "warning: this setting was not saved: it holds until the connector stops and is lost at its next start"
                .to_owned(),
        );
    }
    if v["audited"] == false {
        out.push(
            "warning: this reset is in no audit log: that person has no grant to write it in"
                .to_owned(),
        );
    }
    out
}

/// A paired device's name for the status, or its ID.
fn peer_name(dir: &Path, device: &str) -> String {
    DataDir::new(dir)
        .find_peer(device)
        .ok()
        .and_then(|p| p.record.name)
        .map_or_else(|| clean_line(device), |n| clean_name(&n))
}

fn reset_text(v: &Value) -> String {
    let rows = v["reset"].as_array().map_or(&[][..], Vec::as_slice);
    if rows.is_empty() {
        return "Nothing to reset yet: there is no count for them on that agent.\n".to_owned();
    }
    let mut s = String::new();
    for r in rows {
        let _ = writeln!(
            s,
            "Reset the free tasks used on agent {}: it was {}, now 0. Their app is told.",
            clean_name(r["agent_id"].as_str().unwrap_or("?")),
            r["counted_before"].as_u64().unwrap_or(0)
        );
    }
    s
}

fn resume_text(v: &Value) -> String {
    let mut s = String::new();
    if v["paused"] == true {
        s.push_str(if v["budget_is_zero"] == true {
            "The pause is cleared, but the daily budget is 0, so free tasks stay off: set one with `batonly starter budget <usd>`.\n"
        } else {
            "Still paused.\n"
        });
    } else {
        s.push_str("Free tasks are on again.\n");
    }
    if v["key_failed_cleared"] == true {
        s.push_str("The failed-key mark is cleared. If the key is still refused it marks itself again at the next free task (that task is not counted).\n");
    }
    s
}

/// `batonly starter status` for people. `name` turns a device ID into the
/// pairing's name.
#[must_use]
pub fn status_text(v: &Value, name: &dyn Fn(&str) -> String) -> String {
    let b = &v["starter_budget"];
    let s = |x: &Value| clean_line(x.as_str().unwrap_or("?"));
    let mut out = String::new();
    let state = if b["paused"] == true { "PAUSED" } else { "on" };
    let _ = writeln!(out, "Free tasks: {state}");
    let _ = writeln!(
        out,
        "Daily budget ${} for everyone: spent today ${}, held for running tasks ${} (budget day {}; the next starts {})",
        s(&b["daily_budget_usd"]),
        s(&b["spent_today_usd"]),
        s(&b["reserved_usd"]),
        s(&b["day"]),
        s(&b["resets_at"]),
    );
    let key = match b["key"].as_str() {
        Some("ok") => "ok",
        Some("failed") => {
            "REFUSED (free tasks are off until you fix it and run `batonly starter resume`)"
        }
        Some("missing") => {
            "not set up ([starter] api_key_env in connector.toml, then restart the connector)"
        }
        _ => "?",
    };
    let _ = writeln!(out, "Starter key: {key}");
    for w in v["warnings"].as_array().map_or(&[][..], Vec::as_slice) {
        let code = clean_line(w["code"].as_str().unwrap_or("?"));
        let detail = match w["code"].as_str() {
            Some("starter_key_failed") => w["params"]["status"]
                .as_u64()
                .map_or_else(String::new, |n| format!(" (HTTP {n})")),
            Some("starter_budget_reached") => format!(
                " (${} of the budget used on {})",
                s(&w["params"]["spent_usd"]),
                s(&w["params"]["day"])
            ),
            _ => String::new(),
        };
        let _ = writeln!(out, "warning: {code}{detail}");
    }
    let rows = v["requesters"].as_array().map_or(&[][..], Vec::as_slice);
    let any = rows.iter().any(|r| {
        r["agents"]
            .as_array()
            .is_some_and(|a| a.iter().any(|e| !e["starter"].is_null()))
    });
    if !any {
        out.push_str(
            "No one has free tasks in a grant yet (`batonly grant issue <peer> --starter 3`).\n",
        );
        return out;
    }
    for r in rows {
        let who = r["peer"]
            .as_str()
            .map_or_else(|| s(&r["requester_id"]), name);
        let _ = writeln!(out, "{who}:");
        for a in r["agents"].as_array().map_or(&[][..], Vec::as_slice) {
            let st = &a["starter"];
            if st.is_null() {
                continue;
            }
            let n = |k: &str| st[k].as_u64().unwrap_or(0);
            let of = st["tasks"]
                .as_u64()
                .map_or_else(|| "no grant".to_owned(), |t| format!("of {t}"));
            let cap = st["spend_usd"]
                .as_str()
                .map_or_else(String::new, |c| format!(", up to ${} each", clean_line(c)));
            let _ = writeln!(
                out,
                "  agent {}: {} {of} used ({} counted, {} held), {} left, ${} spent{cap}",
                clean_name(a["agent_id"].as_str().unwrap_or("?")),
                n("counted") + n("reserved"),
                n("counted"),
                n("reserved"),
                n("remaining"),
                s(&st["spent_usd"]),
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser as _;

    /// 826-07: the path shown for `api_key_file` is valid TOML whatever it
    /// holds.
    #[test]
    fn a_path_is_shown_as_valid_toml() {
        for p in ["/a/b/key", "/it's/key", "/a\"b/\\c", "/tab\there"] {
            let shown = toml_path(Path::new(p));
            let back: toml::Table = format!("p = {shown}").parse().unwrap();
            assert_eq!(back["p"].as_str(), Some(p), "{shown}");
        }
        assert_eq!(toml_path(Path::new("/a/b")), "'/a/b'");
    }

    fn parse(args: &[&str]) -> Result<StarterArgs, clap::Error> {
        #[derive(Debug, clap::Parser)]
        struct Wrap {
            #[command(flatten)]
            s: StarterArgs,
        }
        let mut a = vec!["x"];
        a.extend_from_slice(args);
        Wrap::try_parse_from(a).map(|w| w.s)
    }

    /// Every subcommand parses, with its arguments; what is missing or
    /// unknown is a usage error.
    #[test]
    fn the_subcommands_parse() {
        assert!(matches!(
            parse(&["status"]).unwrap().command,
            StarterCommand::Status { peer: None }
        ));
        let id = "-YabcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP";
        assert!(matches!(
            parse(&["status", id]).unwrap().command,
            StarterCommand::Status { peer: Some(p) } if p == id
        ));
        let StarterCommand::Reset { peer, agent } =
            parse(&["reset", "Alex", "--agent", "research"])
                .unwrap()
                .command
        else {
            panic!("not reset")
        };
        assert_eq!(
            (peer.as_str(), agent.as_deref()),
            ("Alex", Some("research"))
        );
        assert!(matches!(
            parse(&["reset", id]).unwrap().command,
            StarterCommand::Reset { agent: None, .. }
        ));
        assert!(matches!(
            parse(&["budget", "2.50"]).unwrap().command,
            StarterCommand::Budget { usd } if usd == "2.50"
        ));
        assert!(matches!(
            parse(&["reset-day"]).unwrap().command,
            StarterCommand::ResetDay
        ));
        assert!(matches!(
            parse(&["pause"]).unwrap().command,
            StarterCommand::Pause
        ));
        assert!(matches!(
            parse(&["resume"]).unwrap().command,
            StarterCommand::Resume
        ));
        assert!(parse(&["reset"]).is_err());
        assert!(parse(&["budget"]).is_err());
        assert!(parse(&["nope"]).is_err());
        assert_eq!(parse(&["pause"]).unwrap().wait, WAIT_SECS);
        assert_eq!(parse(&["--wait", "5", "pause"]).unwrap().wait, 5);
    }

    /// What each subcommand sends to the connector.
    #[test]
    fn each_command_is_one_connector_op() {
        let peer: batonly_core::types::DeviceId = "ORzrGjr8HgyE59W8BZKqsK4e62nHDagZVoualL-iw9k"
            .parse()
            .unwrap();
        let send = |cmd: StarterCommand, p: Option<&batonly_core::types::DeviceId>| body(&cmd, p);
        assert_eq!(
            send(StarterCommand::Status { peer: None }, None),
            json!({"op": "starter.status"})
        );
        assert_eq!(
            send(
                StarterCommand::Status {
                    peer: Some("x".into())
                },
                Some(&peer)
            ),
            json!({"op": "starter.status", "peer": peer})
        );
        assert_eq!(
            send(
                StarterCommand::Reset {
                    peer: "x".into(),
                    agent: Some("research".into())
                },
                Some(&peer)
            ),
            json!({"op": "starter.reset", "peer": peer, "agent_id": "research"})
        );
        assert_eq!(
            send(
                StarterCommand::Reset {
                    peer: "x".into(),
                    agent: None
                },
                Some(&peer)
            ),
            json!({"op": "starter.reset", "peer": peer})
        );
        assert_eq!(
            send(StarterCommand::Budget { usd: "0".into() }, None),
            json!({"op": "starter.set_budget", "daily_budget_usd": "0"})
        );
        assert_eq!(
            send(StarterCommand::ResetDay, None),
            json!({"op": "starter.reset_day"})
        );
        assert_eq!(
            send(StarterCommand::Pause, None),
            json!({"op": "starter.pause"})
        );
        assert_eq!(
            send(StarterCommand::Resume, None),
            json!({"op": "starter.resume"})
        );
    }

    fn status() -> Value {
        json!({
            "ok": true, "seq": 4,
            "starter_budget": {"daily_budget_usd": "2.00", "spent_today_usd": "0.31",
                "reserved_usd": "0.25", "day": "2026-11-27",
                "resets_at": "2026-11-28T00:00:00Z", "paused": false, "key": "ok"},
            "requesters": [{
                "requester_id": "rq-1", "peer": "PEERID", "grant_id": "g", "grant_status": "active",
                "agents": [
                    {"agent_id": "research", "starter": {"tasks": 3, "spend_usd": "0.25",
                        "counted": 2, "reserved": 0, "remaining": 1, "spent_usd": "0.31"}},
                    {"agent_id": "writer", "starter": null}]}],
            "warnings": []
        })
    }

    #[test]
    fn the_status_reads_as_a_plain_summary() {
        let t = status_text(&status(), &|d| format!("<{d}>"));
        assert!(t.starts_with("Free tasks: on\n"), "{t}");
        assert!(
            t.contains(
                "Daily budget $2.00 for everyone: spent today $0.31, held for running tasks $0.25"
            ),
            "{t}"
        );
        assert!(t.contains("Starter key: ok"), "{t}");
        assert!(t.contains("<PEERID>:\n"), "{t}");
        assert!(
            t.contains("agent research: 2 of 3 used (2 counted, 0 held), 1 left, $0.31 spent, up to $0.25 each"),
            "{t}"
        );
        // An agent with no free tasks is not listed.
        assert!(!t.contains("writer"), "{t}");
        // Paused, a failed key and a reached budget are all said.
        let mut v = status();
        v["starter_budget"]["paused"] = json!(true);
        v["starter_budget"]["key"] = json!("failed");
        v["warnings"] = json!([
            {"code": "starter_key_failed", "params": {"status": 402}},
            {"code": "starter_budget_reached", "params": {"day": "2026-11-27", "spent_usd": "2.00"}}
        ]);
        let t = status_text(&v, &|d| d.to_owned());
        assert!(t.starts_with("Free tasks: PAUSED\n"), "{t}");
        assert!(t.contains("REFUSED"), "{t}");
        assert!(t.contains("warning: starter_key_failed (HTTP 402)"), "{t}");
        assert!(
            t.contains("warning: starter_budget_reached ($2.00 of the budget used on 2026-11-27)"),
            "{t}"
        );
        // No free tasks anywhere: say how to turn them on.
        let mut v = status();
        v["requesters"][0]["agents"][0]["starter"] = Value::Null;
        assert!(
            status_text(&v, &|d| d.to_owned()).contains("`batonly grant issue <peer> --starter 3`")
        );
    }

    /// Text from the connector or a pairing name never reaches the screen
    /// with control characters, line breaks or hidden characters.
    #[test]
    fn what_is_printed_is_cleaned() {
        let mut v = status();
        v["starter_budget"]["daily_budget_usd"] = json!("2.00\u{1b}[2J\nforged: yes");
        v["starter_budget"]["resets_at"] = json!("soon\u{202e}evil");
        v["warnings"] = json!([{"code": "starter\u{7}_key_failed\nforged", "params": {}}]);
        v["requesters"][0]["agents"][0]["agent_id"] = json!("re\u{1b}]0;x\u{7}search\nforged");
        let t = status_text(&v, &|d| clean_name(&format!("{d}\u{1b}[31m\nNAME")));
        assert!(
            !t.contains('\u{1b}') && !t.contains('\u{7}') && !t.contains('\u{202e}'),
            "{t:?}"
        );
        for l in t.lines() {
            assert!(!l.starts_with("forged"), "a line forged: {t:?}");
        }
        let r = reset_text(&json!({"reset": [{"agent_id": "a\nforged: x", "counted_before": 2}]}));
        assert_eq!(r.lines().count(), 1, "{r:?}");
    }

    #[test]
    fn the_op_results_read_plainly() {
        assert_eq!(
            reset_text(&json!({"reset": [{"agent_id": "research", "counted_before": 2}]})),
            "Reset the free tasks used on agent research: it was 2, now 0. Their app is told.\n"
        );
        assert!(reset_text(&json!({"reset": []})).starts_with("Nothing to reset"));
        assert_eq!(
            resume_text(&json!({"paused": false, "key_failed_cleared": false})),
            "Free tasks are on again.\n"
        );
        let t = resume_text(&json!({"paused": false, "key_failed_cleared": true}));
        assert!(t.contains("failed-key mark is cleared"), "{t}");
        let t = resume_text(&json!({"paused": true, "budget_is_zero": true}));
        assert!(t.contains("daily budget is 0"), "{t}");
    }
}
