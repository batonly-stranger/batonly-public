//! The person-at-a-terminal parts of marking a device as your own, shared
//! by `batonly pair own` on A's computer ([`crate::pair`]) and `batonly
//! connector own` on B's ([`crate::pair_own`]): the terminal check, the
//! throwing away of typed-ahead input, the four-digit code and the answer
//! check. Each command keeps its own wording.
//!
//! Closed by default: no mark without standard input and standard error
//! both being terminals, and an answer typed after the question is shown.

use std::io::{self, BufRead as _, IsTerminal as _, Write as _};

/// Whether a person can answer here: standard input and standard error
/// are both terminals, so a script or a pipe can't answer. No option,
/// environment variable or setting changes this.
pub(crate) fn person_at_terminal() -> bool {
    io::stdin().is_terminal() && io::stderr().is_terminal()
}

/// Throw away what was typed before the question was on screen, so a
/// keystroke meant for something else can't answer it. Whether it could
/// be done: not where standard input isn't a terminal this can flush.
#[cfg(unix)]
pub(crate) fn discard_typed_ahead() -> bool {
    rustix::termios::tcflush(io::stdin(), rustix::termios::QueueSelector::IFlush).is_ok()
}

/// No way to flush the console's input here without `unsafe`: the caller
/// asks for a code it has only just shown instead.
#[cfg(not(unix))]
pub(crate) fn discard_typed_ahead() -> bool {
    false
}

/// A four-digit number shown with the question and typed back to
/// confirm: nobody can have typed it ahead, and a stray "y" or Enter
/// answers nothing. The same on every platform.
pub(crate) fn fresh_code() -> String {
    use std::hash::{BuildHasher as _, Hasher as _};
    let n = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish();
    format!("{}", 1000 + n % 9000)
}

/// Whether `answer` confirms: with a `code` to type, exactly that code;
/// without one, "y" or "yes".
pub(crate) fn own_confirmed(answer: &str, code: Option<&str>) -> bool {
    let answer = answer.trim();
    match code {
        Some(code) => answer == code,
        None => matches!(answer, "y" | "Y" | "yes" | "Yes"),
    }
}

/// The line typed after the question (already printed to standard error),
/// or `None` at the end of input or on a read error.
pub(crate) fn read_answer() -> Option<String> {
    let _ = io::stderr().flush();
    let mut line = String::new();
    match io::stdin().lock().read_line(&mut line) {
        Ok(n) if n > 0 => Some(line),
        _ => None,
    }
}

/// Said when the answer does not confirm.
pub(crate) const NOT_MARKED: &str = "Not marked. Nothing changed.";

#[cfg(test)]
mod tests {
    use super::*;

    /// Without a code, only a plain yes confirms; with one, only that code
    /// (a "y" is then not an answer).
    #[test]
    fn only_a_yes_or_the_code_shown_confirms() {
        for yes in ["y", "Y", "yes", "Yes", " y \n"] {
            assert!(own_confirmed(yes, None), "{yes:?}");
        }
        for no in ["", "\n", "n", "N", "no", "yy", "yep", "true", "1", "y y"] {
            assert!(!own_confirmed(no, None), "{no:?}");
        }
        let code = fresh_code();
        assert_eq!(code.len(), 4, "{code}");
        assert!(code.bytes().all(|b| b.is_ascii_digit()), "{code}");
        assert!(own_confirmed(&format!("{code}\n"), Some(&code)));
        assert!(own_confirmed(&format!("  {code} \r\n"), Some(&code)));
        for no in ["", "\n", "y", "Y", "yes", "Yes", "0000x", "1", "true"] {
            assert!(!own_confirmed(no, Some(&code)), "{no:?}");
        }
        assert!(!own_confirmed(&format!("{code}{code}"), Some(&code)));
    }
}
