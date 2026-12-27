//! `batonly connector key [add [<file>] | remove]` (C102, #1822): the AI
//! key for friends' cards from a terminal, through the very functions the
//! app's key box and Settings row use (`batonly_connector::friends_key`), so
//! the app and the terminal always agree. Every word is Dee's (17 Dec 2026)
//! or the app's own, word for word.
//!
//! - **No word** says whether a key is saved (the file is not read).
//! - **add** reads the key from a file only the owner can read, or asks for
//!   it with hidden typing ([`crate::key_input`]); never an argument. Then,
//!   as the app: the key's shape, the place, whether the setup can take it,
//!   OpenRouter's answer, the write; then sharing, if on, starts again on
//!   it. No question, as in the app (the rules line is shown first).
//! - **remove** asks Dee's question with y/N, or takes `--yes`, then
//!   removes the key file, and starts sharing again if it is on.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use batonly_connector::friends_key::{self as fk, Accepts, code};
use clap::Subcommand;
use zeroize::Zeroizing;

use crate::exit;
use crate::key_input;
use crate::owner_line;
use crate::service::Restart;

/// What to do with the AI key.
#[derive(Debug, Subcommand)]
pub enum KeyCommand {
    /// Save the AI key for friends' cards: from a file only you can read,
    /// or, with no file, typed at a prompt that doesn't show it. Never type
    /// the key on the command line.
    Add {
        /// A file that holds only the key.
        file: Option<PathBuf>,
        /// Anything typed after the file: refused, never repeated (a key
        /// typed here would otherwise be printed back).
        #[arg(hide = true, trailing_var_arg = true, allow_hyphen_values = true)]
        extra: Vec<OsString>,
    },
    /// Remove the AI key for friends' cards from this computer. Asks first.
    Remove {
        /// Do not ask.
        #[arg(long, short = 'y')]
        yes: bool,
        /// Anything typed after it: refused, never repeated when it looks
        /// like a key.
        #[arg(hide = true, trailing_var_arg = true, allow_hyphen_values = true)]
        extra: Vec<OsString>,
    },
    /// Any other word: refused, never repeated when it looks like a key.
    #[command(external_subcommand)]
    Other(Vec<OsString>),
}

/// The row's label and its two states (`lib/aiKey.ts`).
pub(crate) const SAVED: &str = "AI key for friends' cards: A key from OpenRouter is saved.";
/// See [`SAVED`].
pub(crate) const NONE: &str = "AI key for friends' cards: No key saved.";
/// The app's line before a save (`RULES_LINE`).
pub(crate) const RULES: &str = "You answer to OpenRouter for what your friends' cards ask.";
/// After a save (Dee).
pub(crate) const SAVED_NOW: &str = "Saved. Your friends' cards use this key from their next card.";
/// The prompt for typing (Dee).
pub(crate) const PROMPT: &str =
    "Paste your OpenRouter key (it starts with sk-or-). It isn't shown as you type:";
/// The question before a removal (Dee).
pub(crate) const REMOVE_QUESTION: &str =
    "Remove your AI key? The key stays valid on OpenRouter until you delete it there. [y/N]";
/// After a removal (Dee).
pub(crate) const REMOVED: &str = "Removed.";
/// After a removal, when someone has access (Dee, F2: the app's sentence
/// under the app's condition).
pub(crate) const FRIENDS_LINE: &str =
    "Your friends can't use your agent until you add a key again.";
/// The app's line for a key that could not be removed (`REMOVE_FAILED`).
pub(crate) const REMOVE_FAILED: &str =
    "Batonly couldn't remove the key from this computer. Try again.";
/// The app's lines while sharing could not start again (`KEPT_LINE`).
pub(crate) const KEPT_REMOVED: &str = "Batonly couldn't restart sharing, so the key you removed is still used for your friends' cards. Turn sharing off to stop that.";
/// See [`KEPT_REMOVED`].
pub(crate) const KEPT_CHANGED: &str = "Batonly couldn't restart sharing, so your old key is still used for your friends' cards. Turn sharing off, then on again.";

/// The app's line for a save that failed with `code` (`lib/aiKey.ts`
/// `saveErrorText`, form "save", and `lib/shareSetup.ts`; Dee's F1 for
/// Windows with OpenClaw).
pub(crate) fn save_failed(code: &str) -> &'static str {
    match code {
        code::AI_KEY_REFUSED | code::KEY_BAD_FORMAT => {
            "OpenRouter doesn't accept this key. Copy it again from OpenRouter, all of it."
        }
        code::AI_KEY_NO_COPIES => {
            "On Windows, a shared OpenClaw agent can't use an AI key for friends' cards. Batonly lends it to one friend at a time, on your own OpenClaw sign-in. Nothing was saved."
        }
        code::KEY_EMPTY => "Paste the key first.",
        code::NOT_SET_UP => {
            "Sharing isn't set up on this computer yet. Go back and set it up first."
        }
        code::NOT_HERMES => "This agent doesn't need a model key.",
        code::CONFIG_CHANGED => {
            "Batonly can't add the key: the sharing setup file was changed by hand or can't be read. Nothing was saved. Turn sharing off in Settings, under Sharing, then open \u{201c}My agent\u{201d} and choose \u{201c}Turn sharing on\u{201d}."
        }
        code::CONFIG_INVALID => {
            "Batonly can't add the key: the sharing setup file was changed by hand or can't be read. Nothing was saved. If it keeps happening, copy the details for whoever helps you."
        }
        code::OUTSIDE_PROFILE => {
            "Batonly can't add the key: its sharing folder is not inside your own user folder. Nothing was saved. If it keeps happening, copy the details for whoever helps you."
        }
        "terms_not_accepted" => "Accept the beta terms first, then try again.",
        _ => "Batonly couldn't save the key on this computer. Try again.",
    }
}

/// The place as the app's `share_setup::locate` gives it: the data folder,
/// whether it is set up, the user's home.
fn place(dir: &Path) -> (bool, Option<PathBuf>) {
    (
        // The app's discovery's own test of a set-up folder.
        batonly_relay_client::device_dir::has_connector_state(dir).unwrap_or(false),
        std::env::home_dir(),
    )
}

/// `batonly connector key ...`.
pub(crate) fn run(dir: &Path, command: Option<&KeyCommand>) -> u8 {
    match command {
        None => {
            let (set_up, _) = place(dir);
            println!(
                "{}",
                if set_up && fk::saved(dir) {
                    SAVED
                } else {
                    NONE
                }
            );
            exit::DONE
        }
        Some(KeyCommand::Add { file, extra }) => {
            if let Err(line) =
                key_input::check_args(file.as_deref(), extra, key_input::Service::OpenRouter)
            {
                eprintln!("{line}");
                return exit::NOT_DONE;
            }
            add(dir, file.as_deref())
        }
        Some(KeyCommand::Remove { yes, extra }) if extra.is_empty() => remove(dir, *yes),
        Some(KeyCommand::Remove { extra: words, .. } | KeyCommand::Other(words)) => {
            key_input::refuse_words(words, key_input::Service::OpenRouter)
        }
    }
}

/// The key, from the file or typed: `Err` is the exit code, its line
/// printed.
fn key_of(file: Option<&Path>) -> Result<Zeroizing<String>, u8> {
    match file {
        Some(f) => key_input::from_file(f).map_err(|line| {
            eprintln!("{line}");
            exit::NOT_DONE
        }),
        None => key_input::typed(PROMPT)
            .ok_or_else(|| owner_line::failed(save_failed(code::KEY_EMPTY), code::KEY_EMPTY)),
    }
}

fn add(dir: &Path, file: Option<&Path>) -> u8 {
    // The beta terms, as the app's key box checks them first.
    if batonly_connector::terms::standing() != batonly_connector::terms::Standing::Agreed {
        return owner_line::failed(save_failed("terms_not_accepted"), "terms_not_accepted");
    }
    let key = match key_of(file) {
        Ok(k) => k,
        Err(code) => return code,
    };
    let (set_up, home) = place(dir);
    // Everything the app checks before the key goes anywhere.
    let checked = fk::shaped(&key)
        .and_then(|k| fk::place_ok(dir, set_up, home.as_deref()).map(|()| k))
        .and_then(|k| fk::can_take_key(dir).map(|()| k));
    drop(key);
    let key = match checked {
        Ok(k) => k,
        Err(c) => return owner_line::failed(save_failed(c), c),
    };
    let had_key = fk::saved(dir);
    println!("{RULES}");
    let accepts = match owner_line::runtime() {
        Ok(rt) => rt.block_on(fk::openrouter_accepts(&key)),
        Err(_) => Accepts::Unknown,
    };
    if accepts == Accepts::No {
        return owner_line::failed(save_failed(code::AI_KEY_REFUSED), code::AI_KEY_REFUSED);
    }
    if let Err(c) = fk::write(dir, &key) {
        return owner_line::failed(save_failed(c), c);
    }
    drop(key);
    println!("{SAVED_NOW}");
    if crate::service::restart_if_on(dir) == Restart::Failed && had_key {
        println!("{KEPT_CHANGED}");
    }
    if let Some(f) = file {
        // Batonly keeps its own copy (the connector's model-key file).
        println!("{}", key_input::may_delete(f));
    }
    exit::DONE
}

/// Whether anyone is paired with this computer (the app's
/// `anyoneHasAccess`: its paired devices); not known counts as yes.
fn anyone_has_access(dir: &Path) -> bool {
    let (peers, warnings) = batonly_relay_client::device_dir::DataDir::new(dir).load_peers();
    !peers.is_empty() || !warnings.is_empty()
}

fn remove(dir: &Path, yes: bool) -> u8 {
    // The app offers "Remove key" only while a key is saved: with none,
    // the terminal says so and asks nothing.
    if !fk::saved(dir) {
        println!("{NONE}");
        return exit::DONE;
    }
    if !owner_line::asked(REMOVE_QUESTION, yes) {
        println!("{}", owner_line::NOTHING_CHANGED);
        return exit::NOT_DONE;
    }
    let (set_up, home) = place(dir);
    if let Err(c) = fk::place_ok(dir, set_up, home.as_deref()).and_then(|()| fk::remove(dir)) {
        return owner_line::failed(REMOVE_FAILED, c);
    }
    println!("{REMOVED}");
    if anyone_has_access(dir) {
        println!("{FRIENDS_LINE}");
    }
    if crate::service::restart_if_on(dir) == Restart::Failed {
        println!("{KEPT_REMOVED}");
    }
    exit::DONE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_code_has_the_apps_line() {
        assert_eq!(
            save_failed(code::AI_KEY_REFUSED),
            "OpenRouter doesn't accept this key. Copy it again from OpenRouter, all of it."
        );
        assert_eq!(
            save_failed(code::KEY_BAD_FORMAT),
            save_failed(code::AI_KEY_REFUSED)
        );
        assert!(
            save_failed(code::AI_KEY_NO_COPIES).starts_with("On Windows, a shared OpenClaw agent")
        );
        assert_eq!(
            save_failed("store_error"),
            "Batonly couldn't save the key on this computer. Try again."
        );
    }
}
