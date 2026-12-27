//! `batonly invite`: invite links from a terminal (Phase 2D, C12, #1413),
//! so an owner on Linux, where the app has no sharing screen, can invite a
//! friend. Sam, 13 Dec: "Yes, add invite links to the terminal".
//!
//! A thin layer over the connector's shared code: `make` asks the running
//! connector for a link (`invite.make`, queued), then takes it once over
//! the control socket (`invite.link`), never from a stored result; `stop`
//! reads a pasted link from standard input (so it is never in the shell's
//! history or the process list) and sends the connector only a reference
//! to it, never the link; `stop --all` ends every link; `name` shows or
//! changes the name links carry. No command lists links.

use std::io::BufRead as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use batonly_connector::control_client::{self, Stream};
use batonly_connector::daemon::CommandOutcome;
use batonly_connector::invites;
use clap::{Args, Subcommand};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::exit;

/// `batonly invite`.
#[derive(Debug, Args)]
pub struct InviteArgs {
    /// The connector's data directory (default: this computer's).
    #[arg(long, global = true)]
    pub data_dir: Option<PathBuf>,
    /// How many seconds to wait for the connector.
    #[arg(long, global = true, default_value_t = 60)]
    pub wait: u64,
    #[command(subcommand)]
    pub command: InviteCommand,
}

/// What to do.
#[derive(Debug, Subcommand)]
pub enum InviteCommand {
    /// Make an invite link and print it. It lets in whoever opens it, with
    /// what you share, and works for 24 hours.
    Make,
    /// Stop one link: paste it when asked (it is read from standard input).
    /// With `--all`, stop every link this computer made.
    Stop {
        /// Stop every invite link this computer made.
        #[arg(long)]
        all: bool,
    },
    /// "Always check new people with six words": show it, or turn it on or
    /// off. With it on, invite links stop working, and a new person can get
    /// in only with the Batonly app, by comparing six words with you. Off
    /// asks first.
    SixWords {
        /// on or off; nothing to show it.
        state: Option<crate::invite_six_words::OnOff>,
        /// Turn it off without asking.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Show the name your invite links carry, or change it for new links.
    Name {
        /// The first name friends see for you on new links.
        name: Option<String>,
        /// Go back to your name as this computer holds it.
        #[arg(long, conflicts_with = "name")]
        computer: bool,
    },
}

/// The answer to a command, printed.
fn fail(msg: &str, json: bool) -> u8 {
    if json {
        println!("{}", json!({"ok": false, "error": msg}));
    } else {
        eprintln!("batonly invite: {msg}");
    }
    exit::USAGE
}

/// What the connector answered a refused command.
fn refused(v: &Value, json: bool) -> u8 {
    let msg = v
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or("the connector refused this");
    if json {
        println!(
            "{}",
            json!({"ok": false, "code": v.get("code"), "error": msg})
        );
    } else if v.get("code").and_then(Value::as_str)
        == Some(batonly_core::invite::code::SIX_WORDS_ON)
    {
        // Dee's two lines for the six-word check, as they are (C15).
        eprintln!("{msg}");
    } else {
        eprintln!("batonly invite: {msg}");
    }
    exit::NOT_DONE
}

/// `batonly invite`.
#[must_use]
pub fn run(args: InviteArgs, json: bool) -> u8 {
    let chosen = match crate::data_dir::provider_dir(args.data_dir) {
        Ok(c) => c,
        Err(e) => return fail(&e, json),
    };
    crate::data_dir::print_notice(&chosen);
    let dir = chosen.root;
    if !crate::data_dir::is_b_computer(&dir) {
        return fail(
            "no connector is set up in this data directory (`batonly connector init`); invite links are made by the connector that shares your agent",
            json,
        );
    }
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return fail(&format!("could not start: {e}"), json),
    };
    let wait = Duration::from_secs(args.wait);
    if let InviteCommand::SixWords { state, yes } = args.command {
        // C102: words of its own (Dee), no --json.
        if json {
            return fail(
                "`batonly invite six-words` has no --json output; run it without --json",
                json,
            );
        }
        return crate::invite_six_words::run(&dir, state, yes, Duration::from_secs(args.wait));
    }
    match args.command {
        InviteCommand::SixWords { .. } => unreachable!("answered above"),
        InviteCommand::Make => rt.block_on(make(&dir, wait, json)),
        InviteCommand::Stop { all: true } => rt.block_on(stop(
            &dir,
            &json!({"op": "invite.stop", "all": true}),
            wait,
            json,
        )),
        InviteCommand::Stop { all: false } => {
            let link = match read_link() {
                Ok(l) => l,
                Err(e) => return fail(&e, json),
            };
            let link_ref = match invites::link_ref(&link) {
                Ok(r) => r,
                Err(e) => return fail(e, json),
            };
            rt.block_on(stop(
                &dir,
                &json!({"op": "invite.stop", "link_ref": link_ref}),
                wait,
                json,
            ))
        }
        InviteCommand::Name { name, computer } => {
            let mut body = json!({"op": "invite.name"});
            if let Some(n) = name {
                body["name"] = json!(n);
            }
            if computer {
                body["computer"] = json!(true);
            }
            rt.block_on(name_cmd(&dir, &body, wait, json))
        }
    }
}

/// Queue `body` and wait for its result. `Err` is what to print.
async fn submit(dir: &Path, body: &Value, wait: Duration) -> Result<Value, String> {
    match crate::queue::submit(dir, body, wait).await {
        Ok(CommandOutcome::Done(v)) => Ok(v),
        Ok(CommandOutcome::Queued(st)) => Err(format!(
            "the connector has not answered: {}",
            crate::connector::still_queued(st)
        )),
        Err(e) => Err(e.to_string()),
    }
}

async fn make(dir: &Path, wait: Duration, json: bool) -> u8 {
    let v = match submit(dir, &json!({"op": "invite.make"}), wait).await {
        Ok(v) => v,
        Err(e) => return fail(&e, json),
    };
    if v.get("ok") != Some(&Value::Bool(true)) {
        return refused(&v, json);
    }
    let Some(id) = v.get("invite").and_then(Value::as_str) else {
        return fail("the connector's answer named no link", json);
    };
    let link = match take_link(dir, id).await {
        Ok(l) => l,
        Err(e) => return fail(&e, json),
    };
    let name = v.get("name").and_then(Value::as_str);
    let expires = v.get("expires_at").and_then(Value::as_str).unwrap_or("");
    if json {
        println!(
            "{}",
            json!({"ok": true, "link": link.as_str(), "expires_at": expires, "name": name})
        );
    } else {
        println!("{}", link.as_str());
        eprintln!();
        eprintln!(
            "Send this link to the friend you are inviting. It lets in whoever opens it, with what you share, and works for {} hours (until {expires}).",
            batonly_core::pairing::invite::LIFETIME_SECS / 3600
        );
        match name {
            Some(n) => eprintln!("Your friend sees you as {n}. `batonly invite name` changes it."),
            None => eprintln!(
                "This computer has no name for you, so your friend sees \"your friend\". `batonly invite name <first name>` sets one."
            ),
        }
        eprintln!("To stop this link: `batonly invite stop`, then paste it.");
    }
    exit::DONE
}

async fn stop(dir: &Path, body: &Value, wait: Duration, json: bool) -> u8 {
    let v = match submit(dir, body, wait).await {
        Ok(v) => v,
        Err(e) => return fail(&e, json),
    };
    if v.get("ok") != Some(&Value::Bool(true)) {
        return refused(&v, json);
    }
    let n = v.get("stopped").and_then(Value::as_u64).unwrap_or(0);
    if json {
        println!("{}", json!({"ok": true, "stopped": n}));
    } else if body.get("all").is_some() {
        println!(
            "Stopped {n} invite link(s). Nobody new can get in with them. People already in stay in."
        );
    } else if n == 0 {
        println!("That link was stopped already.");
    } else {
        println!("Stopped. Nobody new can get in with that link. Anyone it let in stays in.");
    }
    exit::DONE
}

async fn name_cmd(dir: &Path, body: &Value, wait: Duration, json: bool) -> u8 {
    let v = match submit(dir, body, wait).await {
        Ok(v) => v,
        Err(e) => return fail(&e, json),
    };
    if v.get("ok") != Some(&Value::Bool(true)) {
        return refused(&v, json);
    }
    let name = v.get("name").and_then(Value::as_str);
    if json {
        println!(
            "{}",
            json!({"ok": true, "name": name, "from": v.get("from")})
        );
    } else {
        match name {
            Some(n) => println!("New invite links show you as {n}."),
            None => println!(
                "This computer has no name for you, so new invite links carry none and your friend sees \"your friend\"."
            ),
        }
    }
    exit::DONE
}

/// The pasted link, from standard input (one line).
fn read_link() -> Result<Zeroizing<String>, String> {
    if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        eprintln!("Paste the invite link to stop, then press Enter:");
    }
    let mut line = Zeroizing::new(String::new());
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("could not read the link: {e}"))?;
    Ok(line)
}

/// How long the control socket may take for one step.
const SOCKET_WITHIN: Duration = Duration::from_secs(10);

/// The link of invite `id`, taken once over the connector's control
/// socket, from a server that runs as this user.
async fn take_link(dir: &Path, id: &str) -> Result<Zeroizing<String>, String> {
    let gone = "the link could not be taken from the connector, so it was not shown; run `batonly invite make` again";
    let user = control_client::current_user().map_err(|_| gone.to_owned())?;
    let env = |k: &str| std::env::var_os(k);
    let endpoint =
        control_client::expected_endpoint(dir, &user, &env).map_err(|_| gone.to_owned())?;
    control_client::check_endpoint(&endpoint, &user).map_err(|_| gone.to_owned())?;
    let mut s = Stream::connect(&endpoint, SOCKET_WITHIN)
        .await
        .map_err(|_| gone.to_owned())?;
    if s.server_user().ok() != Some(user) {
        return Err(gone.to_owned());
    }
    call(
        &mut s,
        "h",
        "hello",
        json!({"versions": control_client::API_VERSIONS, "client": "cli", "client_version": env!("CARGO_PKG_VERSION")}),
    )
    .await
    .ok_or_else(|| gone.to_owned())?;
    let r = call(
        &mut s,
        "l",
        "invite.link",
        json!({"invite": id, "terminal": true}),
    )
    .await
    .ok_or_else(|| gone.to_owned())?;
    let link = r
        .get("result")
        .and_then(|r| r.get("link"))
        .and_then(Value::as_str)
        .ok_or_else(|| gone.to_owned())?;
    Ok(Zeroizing::new(link.to_owned()))
}

/// One request and its answer; `None` for a refusal or no answer.
async fn call(s: &mut Stream, id: &str, op: &str, params: Value) -> Option<Value> {
    s.send(&json!({"id": id, "op": op, "params": params}))
        .await
        .ok()?;
    loop {
        let v = s.recv(Some(SOCKET_WITHIN)).await.ok()?;
        if v.contains_key("event") || v.get("id").and_then(Value::as_str) != Some(id) {
            if v.get("id").is_none() && v.get("ok") == Some(&Value::Bool(false)) {
                return None;
            }
            continue;
        }
        if v.contains_key("progress") {
            continue;
        }
        return (v.get("ok") == Some(&Value::Bool(true))).then_some(Value::Object(v));
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    #[derive(clap::Parser)]
    struct Cli {
        #[command(subcommand)]
        c: Top,
    }
    #[derive(clap::Subcommand)]
    enum Top {
        Invite(super::InviteArgs),
    }

    fn parse(args: &[&str]) -> super::InviteCommand {
        let mut v = vec!["batonly", "invite"];
        v.extend_from_slice(args);
        match Cli::try_parse_from(v).unwrap().c {
            Top::Invite(a) => a.command,
        }
    }

    /// The link is never an argument: `stop` takes none, so it never lands
    /// in the shell's history or the process list.
    #[test]
    fn stop_takes_no_link_argument() {
        assert!(matches!(
            parse(&["stop"]),
            super::InviteCommand::Stop { all: false }
        ));
        assert!(matches!(
            parse(&["stop", "--all"]),
            super::InviteCommand::Stop { all: true }
        ));
        let mut v = vec!["batonly", "invite", "stop", "https://batonly.ai/pair#abc"];
        assert!(Cli::try_parse_from(v.drain(..)).is_err());
    }

    #[test]
    fn name_takes_a_name_or_computer_not_both() {
        assert!(matches!(
            parse(&["name", "Sam"]),
            super::InviteCommand::Name {
                name: Some(_),
                computer: false
            }
        ));
        assert!(matches!(
            parse(&["name", "--computer"]),
            super::InviteCommand::Name {
                name: None,
                computer: true
            }
        ));
        assert!(Cli::try_parse_from(["batonly", "invite", "name", "Sam", "--computer"]).is_err());
    }

    /// No subcommand lists links (Sam, 13 Dec).
    #[test]
    fn no_command_lists_links() {
        for c in ["list", "ls", "show"] {
            assert!(
                Cli::try_parse_from(["batonly", "invite", c]).is_err(),
                "{c}"
            );
        }
    }
}
