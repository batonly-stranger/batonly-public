//! What the owner switches of C102 (#1822) share in the terminal, in Dee's
//! words (17 Dec 2026): the y/N question asked where the app asks one before
//! widening or removing, the line after a "no", and the details line after a
//! failure's own sentence.
//!
//! - **The question** is asked only of a person at a terminal (standard
//!   input and standard error), after what was typed ahead is thrown away
//!   where that can be done; only a plain yes answers it (`y`, `yes`).
//!   `--yes` answers it beforehand. Without a terminal and without `--yes`
//!   nothing is asked and nothing is changed.
//! - **The details line** names a code only (`[a-z0-9_]`, else `unknown`),
//!   never a message, as the app's "Copy details" does.

use std::io::Write as _;
use std::path::Path;
use std::time::Duration;

use batonly_connector::daemon::CommandOutcome;
use serde_json::Value;

use crate::exit;
use crate::own_confirm::{discard_typed_ahead, own_confirmed, person_at_terminal, read_answer};

/// After a "no", Enter alone, or no terminal and no `--yes` (Dee, F6).
pub(crate) const NOTHING_CHANGED: &str = "Nothing was changed.";

/// Whether the owner said yes to `question` (which ends with `[y/N]`):
/// `yes` given, or a plain yes typed at a terminal.
pub(crate) fn asked(question: &str, yes: bool) -> bool {
    if yes {
        return true;
    }
    if !person_at_terminal() {
        return false;
    }
    let _ = discard_typed_ahead();
    eprint!("{question} ");
    let _ = std::io::stderr().flush();
    read_answer().is_some_and(|a| own_confirmed(&a, None))
}

/// `code` as the details line may show it: letters `a` to `z`, digits and
/// `_`, at most 64 of them; anything else is `unknown`.
#[must_use]
pub(crate) fn safe_code(code: &str) -> &str {
    if !code.is_empty()
        && code.len() <= 64
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        code
    } else {
        "unknown"
    }
}

/// The details line for whoever helps (Dee, F7: the app's own).
#[must_use]
pub(crate) fn details(code: &str) -> String {
    format!("Batonly stopped at: {}", safe_code(code))
}

/// Print a failure: its own sentence, then the details line. Exit 1.
pub(crate) fn failed(line: &str, code: &str) -> u8 {
    eprintln!("{line}");
    eprintln!("{}", details(code));
    exit::NOT_DONE
}

/// What came of a command put on the connector's queue.
pub(crate) enum Queued {
    /// The connector ran it: its answer, `ok` true.
    Done(Value),
    /// The connector refused it: its code.
    Refused(String),
    /// The wait ended before it ran (it may still run): the terminal's
    /// existing line for that state.
    Waiting(&'static str),
    /// It could not be queued: the terminal's existing line (the error).
    Unsent(String),
}

/// Queue `body` and wait up to `wait` for the connector's answer.
pub(crate) async fn submit(dir: &Path, body: &Value, wait: Duration) -> Queued {
    match crate::queue::submit(dir, body, wait).await {
        Ok(CommandOutcome::Done(v)) if v.get("ok") == Some(&Value::Bool(true)) => Queued::Done(v),
        Ok(CommandOutcome::Done(v)) => Queued::Refused(
            v.get("code")
                .and_then(Value::as_str)
                .unwrap_or("refused")
                .to_owned(),
        ),
        Ok(CommandOutcome::Queued(st)) => Queued::Waiting(crate::connector::still_queued(st)),
        Err(e) => Queued::Unsent(e.to_string()),
    }
}

/// A runtime for one queued command.
pub(crate) fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("could not start: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_details_line_names_a_code_only() {
        assert_eq!(
            details("six_words_failed"),
            "Batonly stopped at: six_words_failed"
        );
        for bad in ["", "Bad", "a b", "<b>", "x\u{1b}[31m", &"a".repeat(65)] {
            assert_eq!(details(bad), "Batonly stopped at: unknown", "{bad:?}");
        }
    }

    #[test]
    fn yes_answers_without_asking() {
        assert!(asked("Turn it off? [y/N]", true));
    }
}
