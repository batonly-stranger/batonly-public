//! `batonly pair name <device> '<name>'` (C102 item 4, #1822): the name the
//! owner types for a person, from a terminal, through the connector's own
//! op, the one the app's "Add name" sends (`peer.name`, C49), so the app and
//! the terminal always agree. It does only what the app does: it adds a
//! name where none was typed, at most 30 characters, and never changes or
//! clears one. Every word is Dee's (17 Dec 2026).

use std::path::Path;
use std::time::Duration;

use batonly_connector::owner_window::People;
use batonly_relay_client::device_dir::DataDir;
use serde_json::json;

use crate::exit;
use crate::owner_line::{self, Queued};

/// The longest name, in characters (the app's field, `NAME_MAX`).
pub(crate) const NAME_MAX: usize = 30;

/// Only spaces, or nothing.
pub(crate) const EMPTY: &str = "Type a name first.";
/// A hidden or direction character (or a control character).
pub(crate) const HIDDEN: &str = "This name has hidden characters. Type it again by hand.";
/// Over [`NAME_MAX`].
pub(crate) const TOO_LONG: &str = "A name can be at most 30 characters.";
/// No such device.
pub(crate) const NOBODY: &str =
    "Nobody with that device ID is let in on this computer. To see who is: batonly pair list";

/// Why `name` can't be saved, in the app's order: nothing drawn, a hidden
/// character (the connector's own rule, `pairing::name_ok` and
/// `text::is_hidden`), too long.
pub(crate) fn problem(name: &str) -> Option<&'static str> {
    let n = name.trim();
    if n.is_empty() {
        return Some(EMPTY);
    }
    if !batonly_core::pairing::name_ok(n) || n.chars().any(batonly_core::text::is_hidden) {
        return Some(HIDDEN);
    }
    if n.chars().count() > NAME_MAX {
        return Some(TOO_LONG);
    }
    None
}

/// Saved.
fn saved(name: &str) -> String {
    format!(
        "Saved. Batonly calls this person {} from now on.",
        crate::commands::clean_name(name)
    )
}

/// Already named.
fn named(name: &str) -> String {
    format!(
        "This person already has a name: {}.",
        crate::commands::clean_name(name)
    )
}

/// `batonly pair name <device> <name>` on the computer that shares.
pub(crate) fn run(dir: &Path, device: &str, name: &str, wait: Duration) -> u8 {
    let Ok(peer) = DataDir::new(dir).find_peer(device) else {
        eprintln!("{NOBODY}");
        return exit::NOT_DONE;
    };
    let id = peer.record.device_id;
    if let Some(line) = problem(name) {
        eprintln!("{line}");
        return exit::NOT_DONE;
    }
    if let Some(n) = People::read(dir).typed_names.get(&id) {
        eprintln!("{}", named(n));
        return exit::NOT_DONE;
    }
    let name = name.trim();
    let Ok(rt) = owner_line::runtime() else {
        eprintln!("{}", owner_line::details("runtime"));
        return exit::NOT_DONE;
    };
    let body = json!({"op": "peer.name", "peer": id, "name": name});
    match rt.block_on(owner_line::submit(dir, &body, wait)) {
        Queued::Done(_) => {
            println!("{}", saved(name));
            exit::DONE
        }
        Queued::Refused(code) => {
            match code.as_str() {
                "bad_request" => eprintln!("{HIDDEN}"),
                "no_peer_named" => eprintln!("{NOBODY}"),
                other => eprintln!("{}", owner_line::details(other)),
            }
            exit::NOT_DONE
        }
        // The terminal's existing lines for a connector it can't reach.
        Queued::Waiting(line) => {
            eprintln!("{line}");
            exit::STILL_RUNNING
        }
        Queued::Unsent(e) => {
            eprintln!("error: {}", crate::commands::clean_line(&e));
            exit::NOT_DONE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_apps_checks_in_the_apps_order() {
        assert_eq!(problem("   "), Some(EMPTY));
        assert_eq!(problem("Ma\u{200b}ya"), Some(HIDDEN));
        assert_eq!(problem("Maya\u{202e}"), Some(HIDDEN));
        assert_eq!(problem(&"m".repeat(31)), Some(TOO_LONG));
        assert_eq!(problem(&"m".repeat(30)), None);
        assert_eq!(problem(" Maya "), None);
        assert_eq!(problem("Zoë 🌷"), None);
    }

    #[test]
    fn a_name_is_shown_as_one_plain_line() {
        assert_eq!(
            saved("Maya"),
            "Saved. Batonly calls this person Maya from now on."
        );
        assert_eq!(named("Maya"), "This person already has a name: Maya.");
        assert!(!saved("a\u{1b}[31m").contains('\u{1b}'));
    }
}
