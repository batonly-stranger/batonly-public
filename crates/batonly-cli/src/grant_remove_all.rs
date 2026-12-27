//! `batonly grant revoke --all` (C102, #1822): "Remove everyone's access"
//! as one step, through the connector's own op, the one the app's Settings
//! button sends (`sharing.remove_all`, C52): every invite link not opened
//! yet stops, then every friend is removed as "Remove" removes one; the
//! owner's own devices stay. The app asks first, so this asks Dee's question
//! with y/N, or takes `--yes`. Every word is Dee's (17 Dec 2026).

use std::path::Path;
use std::time::Duration;

use batonly_connector::daemon;
use serde_json::{Value, json};

use crate::exit;
use crate::owner_line::{self, Queued};

/// The question.
pub(crate) const QUESTION: &str = "Remove everyone's access? This ends every friend's access and every invite link not opened yet. [y/N]";
/// While it runs.
pub(crate) const BUSY: &str = "Removing\u{2026}";
/// C100's progress line, once, where friends have copies of the agent.
pub(crate) const COPIES: &str = "Removing your friends' copies of your agent and erasing their cards. This can take a few minutes.";
/// Done.
pub(crate) const DONE: &str = "Nobody has access now. To let someone in, make a new invite link.";
/// Nobody was removed.
pub(crate) const FAILED: &str = "Batonly couldn't remove anyone's access. Try again.";
/// Some were removed, some are still in.
pub(crate) const PARTLY: &str = "Not everyone was removed. Try again.";

/// Whether friends have copies of the agent here: an agent served with a
/// copy for each friend (`isolation = "per_requester"`, OpenClaw's copies,
/// C16 part 3), so each removal ends a copy too.
fn copies_here(dir: &Path) -> bool {
    daemon::ConnectorConfig::load(&daemon::config_path(dir))
        .is_ok_and(|c| !c.per_requester_agents().is_empty())
}

/// What the answer says: the line, and whether anyone is still in.
pub(crate) fn said(v: &Value) -> Option<(&'static str, bool)> {
    let removed = v.get("removed").and_then(Value::as_u64)?;
    let remaining = v.get("remaining").and_then(Value::as_array)?.len();
    Some(match (remaining, removed) {
        (0, _) => (DONE, false),
        (_, 0) => (FAILED, true),
        _ => (PARTLY, true),
    })
}

/// `batonly grant revoke --all [--yes]`.
pub(crate) fn run(dir: &Path, yes: bool, wait: Duration) -> u8 {
    if !owner_line::asked(QUESTION, yes) {
        println!("{}", owner_line::NOTHING_CHANGED);
        return exit::NOT_DONE;
    }
    let Ok(rt) = owner_line::runtime() else {
        return owner_line::failed(FAILED, "runtime");
    };
    eprintln!("{BUSY}");
    if copies_here(dir) {
        eprintln!("{COPIES}");
    }
    match rt.block_on(owner_line::submit(
        dir,
        &json!({"op": "sharing.remove_all"}),
        wait,
    )) {
        Queued::Done(v) => match said(&v) {
            Some((line, false)) => {
                println!("{line}");
                exit::DONE
            }
            Some((line, true)) => {
                eprintln!("{line}");
                // Who is still in: the terminal's own list (Dee).
                let _ = crate::pair::list_paired(dir);
                exit::NOT_DONE
            }
            None => owner_line::failed(FAILED, "bad_answer"),
        },
        Queued::Refused(code) => owner_line::failed(FAILED, &code),
        Queued::Waiting(line) => {
            eprintln!("{line}");
            exit::STILL_RUNNING
        }
        Queued::Unsent(e) => {
            eprintln!("error: {}", crate::commands::clean_line(&e));
            owner_line::failed(FAILED, "not_queued")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_answer_picks_the_apps_line() {
        let id = "x";
        assert_eq!(
            said(&json!({"removed": 2, "remaining": []})),
            Some((DONE, false))
        );
        assert_eq!(
            said(&json!({"removed": 0, "remaining": []})),
            Some((DONE, false))
        );
        assert_eq!(
            said(&json!({"removed": 0, "remaining": [id]})),
            Some((FAILED, true))
        );
        assert_eq!(
            said(&json!({"removed": 1, "remaining": [id]})),
            Some((PARTLY, true))
        );
        assert_eq!(said(&json!({"removed": 1})), None);
    }
}
