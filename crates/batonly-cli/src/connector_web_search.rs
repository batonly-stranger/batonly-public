//! `batonly connector web-search [add [<file>] | remove]` (C102, #1822):
//! web search's key from a terminal, through the connector's own control
//! socket ops, the ones the app's "Add web search" and "Web search" screens
//! send (`websearch.state`, `websearch.key.set`, `websearch.key.remove`,
//! C63), so the app and the terminal always agree. Every word is Dee's (17
//! Dec 2026) or the app's own (`lib/webSearch.ts`), word for word.
//!
//! **Not in a released build** while web search is not released (Dee, F4):
//! the command exists only where `lookup::search::offered()` is true, that
//! is debug builds, until `RELEASED` is set (`web_search_is_not_released`
//! below fails then, so this gate is lifted with it).
//!
//! The key is read from a file only the owner can read, or typed without
//! being shown ([`crate::key_input`]); it goes only to the connector, over
//! its owner-only socket, as the app sends it. Adding and removing ask no
//! question, as in the app.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use batonly_connector::control_client::{self, Stream};
use clap::Subcommand;
use serde_json::{Map, Value, json};

use crate::exit;
use crate::key_input;
use crate::owner_line;

/// What to do with web search.
#[derive(Debug, Subcommand)]
pub enum WebSearchCommand {
    /// Let cards search the web with your Tavily key: from a file only you
    /// can read, or, with no file, typed at a prompt that doesn't show it.
    /// Never type the key on the command line.
    Add {
        /// A file that holds only the key.
        file: Option<PathBuf>,
        /// Anything typed after the file: refused, never repeated (a key
        /// typed here would otherwise be printed back).
        #[arg(hide = true, trailing_var_arg = true, allow_hyphen_values = true)]
        extra: Vec<OsString>,
    },
    /// Take your Tavily key out: cards then open pages only.
    Remove {
        /// Anything typed after it: refused, never repeated when it looks
        /// like a key.
        #[arg(hide = true, trailing_var_arg = true, allow_hyphen_values = true)]
        extra: Vec<OsString>,
    },
    /// Any other word: refused, never repeated when it looks like a key.
    #[command(external_subcommand)]
    Other(Vec<OsString>),
}

/// On (Dee; the app's `CHANGE_ON`).
pub(crate) const ON: &str =
    "Web search is on. A card can find pages by itself, through your Tavily account.";
/// Off (Dee).
pub(crate) const OFF: &str =
    "Web search is off. A card can open only pages it already has the address of.";
/// After a removal (Dee).
pub(crate) const REMOVED: &str =
    "Web search is off. Cards then open pages only. Your Tavily account stays as it is.";
/// The prompt for typing (Dee).
pub(crate) const PROMPT: &str =
    "Paste your Tavily key (it starts with tvly-). It isn't shown as you type:";
/// The app's line when the key could not be taken out.
pub(crate) const REMOVE_FAILED: &str =
    "Batonly couldn't take your Tavily key out, so web search is still on. Try again.";
/// The app's line when adding failed for another reason.
pub(crate) const ADD_FAILED: &str = "Batonly couldn't add web search just now. Try again.";

/// The app's line for an "Add web search" refused with `code`
/// (`addErrorText`); `params` of `web_search_not_kept`.
pub(crate) fn add_failed(code: &str, params: &Map<String, Value>) -> &'static str {
    match code {
        "web_search_bad_key" => {
            "That doesn't look like a Tavily key. A Tavily key starts with tvly-."
        }
        "web_search_key_refused" => {
            "Tavily doesn't accept this key. Copy it again from Tavily, all of it."
        }
        "web_search_unreachable" => {
            "Batonly couldn't reach Tavily to check the key. Check your connection and try again."
        }
        "web_search_not_kept" => {
            let flag = |k: &str| params.get(k) == Some(&Value::Bool(true));
            if cfg!(target_os = "macos") && flag("os_store") && flag("locked") {
                "Batonly couldn't save the key because your keychain is locked. Unlock it, then press \"Add web search\" again."
            } else if cfg!(windows) && flag("os_store") {
                "Windows wouldn't let Batonly save the key. Restart your computer, then paste the key again."
            } else {
                "Batonly couldn't save the key on this computer. Try again."
            }
        }
        _ => ADD_FAILED,
    }
}

/// The app's first line for web search's state (`WebSearchChange.svelte`):
/// a key Tavily no longer accepts, the month's searches used up until a
/// day, else on; no key, off (Dee).
pub(crate) fn state_line(v: &Map<String, Value>) -> String {
    if v.get("key") != Some(&Value::Bool(true)) {
        return OFF.to_owned();
    }
    if v.get("key_refused") == Some(&Value::Bool(true)) {
        return "Tavily no longer accepts your key. Remove web search, then add it again with a new key.".to_owned();
    }
    match v
        .get("used_up_until")
        .and_then(Value::as_str)
        .and_then(day_and_month)
    {
        Some(until) => {
            format!("Web search is used up until {until}. Cards open pages only until then.")
        }
        None => ON.to_owned(),
    }
}

/// "1 January" for `2027-01-01` (the app's `dayAndMonth`); `None` for
/// anything else.
fn day_and_month(date: &str) -> Option<String> {
    const MONTHS: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    let b = date.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let num = |s: &str| {
        s.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| s.parse::<usize>().ok())
            .flatten()
    };
    num(&date[..4])?;
    let month = MONTHS.get(num(&date[5..7])?.checked_sub(1)?)?;
    let day = num(&date[8..10])?;
    (1..=31).contains(&day).then(|| format!("{day} {month}"))
}

/// How long a step on the socket may take; adding waits for Tavily's check
/// (`lookup::search::SEARCH_WITHIN`) as the app does.
const READ_WITHIN: Duration = Duration::from_secs(10);
const ADD_WITHIN: Duration = Duration::from_secs(30);

/// The answer of one op on the connector's control socket: its `result`,
/// or the refusal's code and params.
async fn call(
    dir: &Path,
    op: &str,
    params: Value,
    within: Duration,
) -> Result<Map<String, Value>, (String, Map<String, Value>)> {
    let none = || ("no_connector".to_owned(), Map::new());
    let user = control_client::current_user().map_err(|_| none())?;
    let env = |k: &str| std::env::var_os(k);
    let endpoint = control_client::expected_endpoint(dir, &user, &env).map_err(|_| none())?;
    control_client::check_endpoint(&endpoint, &user).map_err(|_| none())?;
    let mut s = Stream::connect(&endpoint, READ_WITHIN)
        .await
        .map_err(|_| ("connector_not_running".to_owned(), Map::new()))?;
    // Only a server that runs as this user is told anything.
    if s.server_user().ok() != Some(user) {
        return Err(none());
    }
    one(
        &mut s,
        "h",
        "hello",
        json!({"versions": control_client::API_VERSIONS, "client": "cli", "client_version": env!("CARGO_PKG_VERSION")}),
        READ_WITHIN,
    )
    .await?;
    one(&mut s, "w", op, params, within).await
}

async fn one(
    s: &mut Stream,
    id: &str,
    op: &str,
    params: Value,
    within: Duration,
) -> Result<Map<String, Value>, (String, Map<String, Value>)> {
    let lost = || ("connect_failed".to_owned(), Map::new());
    s.send(&json!({"id": id, "op": op, "params": params}))
        .await
        .map_err(|_| lost())?;
    loop {
        let v = s.recv(Some(within)).await.map_err(|_| lost())?;
        if v.contains_key("event") || v.contains_key("progress") {
            continue;
        }
        let ours = v.get("id").and_then(Value::as_str) == Some(id);
        if !ours && v.get("id").is_some() {
            continue;
        }
        if v.get("ok") == Some(&Value::Bool(true)) && ours {
            return Ok(v
                .get("result")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default());
        }
        let code = v
            .get("code")
            .and_then(Value::as_str)
            .unwrap_or("refused")
            .to_owned();
        let params = v
            .get("params")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        return Err((code, params));
    }
}

/// `batonly connector web-search ...`.
pub(crate) fn run(dir: &Path, command: Option<&WebSearchCommand>) -> u8 {
    let Ok(rt) = owner_line::runtime() else {
        return owner_line::failed(ADD_FAILED, "runtime");
    };
    match command {
        None => match rt.block_on(call(dir, "websearch.state", json!({}), READ_WITHIN)) {
            Ok(v) => {
                println!("{}", state_line(&v));
                exit::DONE
            }
            Err((code, _)) => {
                // A read has no sentence of its own in the app.
                eprintln!("{}", owner_line::details(&code));
                exit::NOT_DONE
            }
        },
        Some(WebSearchCommand::Add { file, extra }) => {
            if let Err(line) =
                key_input::check_args(file.as_deref(), extra, key_input::Service::Tavily)
            {
                eprintln!("{line}");
                return exit::NOT_DONE;
            }
            if batonly_connector::terms::standing() != batonly_connector::terms::Standing::Agreed {
                return owner_line::failed(ADD_FAILED, "terms_not_accepted");
            }
            let key = match file {
                Some(f) => match key_input::from_file(f) {
                    Ok(k) => k,
                    Err(line) => {
                        eprintln!("{line}");
                        return exit::NOT_DONE;
                    }
                },
                None => match key_input::typed(PROMPT) {
                    Some(k) => k,
                    None => {
                        return owner_line::failed(
                            add_failed("web_search_bad_key", &Map::new()),
                            "web_search_bad_key",
                        );
                    }
                },
            };
            let params = json!({"key": key.as_str(), "confirmed": true});
            drop(key);
            match rt.block_on(call(dir, "websearch.key.set", params, ADD_WITHIN)) {
                Ok(_) => {
                    println!("{ON}");
                    if let Some(f) = file {
                        // The connector keeps its own copy, in its key store.
                        println!("{}", key_input::may_delete(f));
                    }
                    exit::DONE
                }
                Err((code, params)) => owner_line::failed(add_failed(&code, &params), &code),
            }
        }
        Some(WebSearchCommand::Remove { extra: words } | WebSearchCommand::Other(words))
            if !words.is_empty() =>
        {
            key_input::refuse_words(words, key_input::Service::Tavily)
        }
        Some(WebSearchCommand::Other(_)) => {
            key_input::refuse_words(&[], key_input::Service::Tavily)
        }
        Some(WebSearchCommand::Remove { .. }) => match rt.block_on(call(
            dir,
            "websearch.key.remove",
            json!({"confirmed": true}),
            READ_WITHIN,
        )) {
            Ok(_) => {
                println!("{REMOVED}");
                exit::DONE
            }
            Err((code, _)) => owner_line::failed(REMOVE_FAILED, &code),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The command is in debug builds only, because web search is not
    /// released. When it is, this fails: lift the `cfg(debug_assertions)`
    /// on the command with it.
    #[test]
    fn web_search_is_not_released() {
        const {
            assert!(
                !batonly_connector::lookup::search::RELEASED,
                "web search is released: `batonly connector web-search` is still debug builds only"
            );
        }
    }

    #[test]
    fn the_state_line_is_the_apps() {
        let m = |v: Value| v.as_object().unwrap().clone();
        assert_eq!(state_line(&m(json!({"key": false}))), OFF);
        assert_eq!(state_line(&m(json!({"key": true}))), ON);
        assert_eq!(
            state_line(&m(json!({"key": true, "used_up_until": "2027-01-01"}))),
            "Web search is used up until 1 January. Cards open pages only until then."
        );
        assert_eq!(
            state_line(&m(json!({"key": true, "used_up_until": "<b>"}))),
            ON
        );
        assert!(
            state_line(&m(json!({"key": true, "key_refused": true})))
                .starts_with("Tavily no longer accepts")
        );
    }

    #[test]
    fn each_refusal_has_the_apps_line() {
        let none = Map::new();
        assert_eq!(
            add_failed("web_search_key_refused", &none),
            "Tavily doesn't accept this key. Copy it again from Tavily, all of it."
        );
        assert_eq!(add_failed("no_connector", &none), ADD_FAILED);
        assert_eq!(
            add_failed("web_search_not_kept", &none),
            "Batonly couldn't save the key on this computer. Try again."
        );
    }
}
