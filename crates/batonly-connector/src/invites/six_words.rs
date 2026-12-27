//! "Always check new people with six words" (Phase 2D, C15, #1416; N2,
//! N10). Off by default (Sam: "The six-word check: off unless you ask for
//! it"). While it is on, no invite link (`v: 3`) is made: a new person gets
//! in only through the six-word pairing (handshake 2, unchanged), after both
//! sides answer "Yes, the same".
//!
//! The switch is one owner-only file in the invites folder, written under
//! the folder's lock ([`super::InviteStore::set_six_words`]). It fails
//! closed: a file that is there and cannot be read counts as on, so a
//! damaged file never lets a link be made.

use std::path::Path;

use serde::{Deserialize, Serialize};

/// The switch's state when the owner never set it (Sam, 13 Dec: off unless
/// the owner asks). The one place it is set.
pub const DEFAULT: bool = false;

/// Whether this computer offers the six-word check to a friend who joined
/// in a browser (C40, #1441). Off: for the beta the check stays in the app
/// only, and no check is offered to friends in a browser (Sam, 15 Dec). The
/// one place it is set; the app reads it from `peers.list`
/// (`browser_check`), never from a copy of its own. (Tests turn it on for one
/// daemon with `DaemonOptions::browser_check_for_tests`, a field that only
/// test builds have.)
///
/// While it is off, `reverify.start` to a device an invite link let in is
/// refused [`CHECK_NOT_IN_BROWSER`], from the app and the terminal alike, a
/// request such a device sends is declined at once and never shown, and
/// `peers.list` marks no such device as checkable, so the app shows what
/// it showed before C40. Before it is turned on, two of Dee's sentences must
/// change with it (Dee, 16 Dec): the paused browser friend's "A six-word
/// check isn't possible in a browser yet, ..." (the app stops showing it
/// when this is on) and the line under "Always check new people with six
/// words" ("With this on, invite links stop working. ..."), and the
/// friend's page must answer a check (follow-up #1734).
pub const BROWSER_SIX_WORD_CHECK: bool = false;

/// `code` of a `reverify.start`, or a `reverify.respond` that accepts,
/// refused because the device joined in a browser and
/// [`BROWSER_SIX_WORD_CHECK`] is off (errors.md § B command
/// results and errors).
pub const CHECK_NOT_IN_BROWSER: &str = "check_not_in_browser";

/// The file that holds the switch, in the invites folder.
pub(super) const FILE: &str = "six-words.json";

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    on: bool,
}

/// Whether the six-word check is on in `dir` (the invites folder): the
/// saved answer, [`DEFAULT`] when none was saved, and on for a file that is
/// there and cannot be read (fail closed). The second value says why it
/// was taken as on, for the log.
pub(super) fn read(dir: &Path) -> (bool, Option<String>) {
    let text = match std::fs::read_to_string(dir.join(FILE)) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (DEFAULT, None),
        Err(e) => {
            return (
                true,
                Some(format!("the six-word switch could not be read: {e}")),
            );
        }
    };
    match serde_json::from_str::<Saved>(&text) {
        Ok(s) => (s.on, None),
        Err(_) => (
            true,
            Some("the six-word switch's file is damaged".to_owned()),
        ),
    }
}

/// The text of the switch's file.
pub(super) fn text(on: bool) -> String {
    serde_json::to_string(&Saved { on }).expect("a bool serialises")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn off_unless_set_and_on_when_damaged() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(read(d.path()), (false, None));
        const { assert!(!DEFAULT) };
        std::fs::write(d.path().join(FILE), text(true)).unwrap();
        assert_eq!(read(d.path()), (true, None));
        std::fs::write(d.path().join(FILE), text(false)).unwrap();
        assert_eq!(read(d.path()), (false, None));
        for bad in ["", "{", "{\"on\": 1}", "{\"on\": false, \"x\": 1}"] {
            std::fs::write(d.path().join(FILE), bad).unwrap();
            let (on, why) = read(d.path());
            assert!(on, "{bad:?} counts as on");
            assert!(why.is_some());
        }
    }

    /// The beta offers no check in a browser (Sam, 15 Dec). Turning it on is
    /// a decision with its own words (see [`BROWSER_SIX_WORD_CHECK`]), not
    /// an edit of this line.
    #[test]
    fn the_browser_check_is_off_in_this_build() {
        const { assert!(!BROWSER_SIX_WORD_CHECK) };
        assert_eq!(CHECK_NOT_IN_BROWSER, "check_not_in_browser");
    }
}
