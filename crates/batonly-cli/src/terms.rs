//! C79 (#1692): before sharing first turns on from the terminal, it asks
//! once for the Beta Terms, with their addresses and a plain yes or no.
//!
//! "yes" saves the same record as the app's terms screen
//! ([`batonly_connector::terms`]: one record for the app and the terminal);
//! "no" leaves sharing off and changes nothing; anything else, Enter alone
//! included, asks again. Where nobody can answer (standard input or
//! standard error is not a terminal: a service at sign-in, a script) no
//! question is shown and sharing does not start; the line written says how
//! to accept ([`batonly_connector::terms::NOT_AGREED`]).
//!
//! Every sentence here is Dee's (15 Dec 2026), word for word. The
//! changed-terms prompt leaves out her middle sentence ("Sharing stays as
//! it is until the change takes effect."): it is never true where it
//! would be shown. Before the change's day (C78, #1667,
//! `batonly_connector::terms::EFFECTIVE_FROM`) the version the owner
//! accepted still stands and nothing is asked; from that day the change
//! has taken effect and this asks.

use batonly_connector::terms::{
    self, BETA_TERMS_ADDRESS, NOT_AGREED, PRIVACY_ADDRESS, Standing, shown_date,
};

use crate::exit;
use crate::own_confirm::{discard_typed_ahead, person_at_terminal, read_answer};

/// The prompt's first line.
pub(crate) const HEADING: &str = "Before sharing turns on";
/// The first paragraph, when nothing was accepted on this computer.
pub(crate) const FIRST: &str = "Sharing your agent is under Batonly's Beta Terms and its Privacy notice. Please read them first:";
/// The question, the prompt's last line.
pub(crate) const QUESTION: &str =
    "Do you agree to the Beta Terms? Type yes or no, then press Enter:";
/// After "no".
pub(crate) const DECLINED: &str = "Sharing stays off, and nothing was changed. You can read the terms and run this again whenever you like.";
/// After anything else.
pub(crate) const AGAIN: &str = "Please type yes or no.";

/// The first paragraph when another version was accepted on `date`.
pub(crate) fn changed(date: &str) -> String {
    format!("The Beta Terms have changed since you agreed to them on {date}. Please read them:")
}

/// After "yes", with the date of the saved record.
pub(crate) fn agreed(date: &str) -> String {
    format!("You agreed to the Beta Terms on {date}.")
}

/// How the question ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// "yes", and the record was saved.
    Agreed,
    /// "no", or the input ended: nothing was changed.
    Declined,
    /// "yes", but the record couldn't be saved (the message).
    NotSaved(String),
}

/// What an answer is.
fn answer_of(line: &str) -> Option<bool> {
    let a = line.trim();
    if a.eq_ignore_ascii_case("yes") {
        Some(true)
    } else if a.eq_ignore_ascii_case("no") {
        Some(false)
    } else {
        None
    }
}

/// The question for `standing` (not [`Standing::Agreed`]), written to
/// `out`, answered from `read` (a line, or `None` at the end of the
/// input), and on "yes" `save`d (the record's time, seconds since 1970).
/// Dates are shown `offset_s` from UTC. `shown` is called once the whole
/// question is on screen, before the first answer is read.
pub(crate) fn ask(
    standing: Standing,
    offset_s: Option<i64>,
    out: &mut dyn std::io::Write,
    read: &mut dyn FnMut() -> Option<String>,
    shown: &mut dyn FnMut(),
    save: &mut dyn FnMut() -> Result<u64, String>,
) -> Outcome {
    let first = match standing {
        Standing::Changed { accepted_at } => changed(&shown_date(accepted_at, offset_s)),
        Standing::Agreed | Standing::Never => FIRST.to_owned(),
    };
    let _ = write!(
        out,
        "{HEADING}\n{first}\n{BETA_TERMS_ADDRESS}\n{PRIVACY_ADDRESS}\n{QUESTION} "
    );
    let _ = out.flush();
    shown();
    loop {
        let Some(line) = read() else {
            let _ = writeln!(out, "\n{DECLINED}");
            return Outcome::Declined;
        };
        match answer_of(&line) {
            Some(true) => {
                return match save() {
                    Ok(at) => {
                        let _ = writeln!(out, "{}", agreed(&shown_date(at, offset_s)));
                        Outcome::Agreed
                    }
                    Err(e) => Outcome::NotSaved(e),
                };
            }
            Some(false) => {
                let _ = writeln!(out, "{DECLINED}");
                return Outcome::Declined;
            }
            None => {
                let _ = write!(out, "{AGAIN}\n{QUESTION} ");
                let _ = out.flush();
            }
        }
    }
}

/// Before sharing turns on from the terminal: `Ok` when the Beta Terms
/// are accepted on this computer (`false`), or were just accepted at the
/// question (`true`).
/// Where nobody can answer: with `refuse_here`, [`NOT_AGREED`] is written
/// and sharing does not start; without it, `Ok`, and the connector's own
/// gate refuses with the same line once it has read its config
/// (`connector run`).
///
/// # Errors
///
/// The exit code, the reason already written to standard error.
pub(crate) fn before_sharing(refuse_here: bool) -> Result<bool, u8> {
    let standing = terms::standing();
    if standing == Standing::Agreed {
        return Ok(false);
    }
    if !person_at_terminal() {
        if refuse_here {
            eprintln!("{NOT_AGREED}");
            return Err(exit::NOT_DONE);
        }
        return Ok(false);
    }
    // Where the terminal writes the record: the app's data folder
    // (`places()` puts it first), so the app reads it too.
    let Some(dir) = terms::places().into_iter().next() else {
        eprintln!("{NOT_AGREED}");
        return Err(exit::NOT_DONE);
    };
    let mut stderr = std::io::stderr();
    let outcome = ask(
        standing,
        terms::local_offset_now(),
        &mut stderr,
        &mut read_answer,
        &mut || {
            discard_typed_ahead();
        },
        &mut || {
            let at = terms::now_s();
            terms::save_in(&dir, at).map(|()| at)
        },
    );
    match outcome {
        Outcome::Agreed => Ok(true),
        Outcome::Declined => Err(exit::NOT_DONE),
        Outcome::NotSaved(e) => {
            eprintln!("error: {}", crate::commands::clean_line(&e));
            Err(exit::NOT_DONE)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs the question on `answers`; what was written, the outcome and
    /// how many saves were made.
    fn run(standing: Standing, answers: &[&str]) -> (String, Outcome, u32) {
        let mut out = Vec::new();
        let mut left: std::collections::VecDeque<String> =
            answers.iter().map(|a| (*a).to_owned()).collect();
        let mut saves = 0;
        let outcome = ask(
            standing,
            Some(0),
            &mut out,
            &mut || left.pop_front(),
            &mut || {},
            &mut || {
                saves += 1;
                Ok(1_797_294_600)
            },
        );
        (String::from_utf8(out).unwrap(), outcome, saves)
    }

    const ASKED: &str = "Before sharing turns on\nSharing your agent is under Batonly's Beta Terms and its Privacy notice. Please read them first:\nhttps://batonly.ai/beta-terms\nhttps://batonly.ai/privacy\nDo you agree to the Beta Terms? Type yes or no, then press Enter: ";

    #[test]
    fn yes_saves_once_and_says_the_date() {
        for yes in ["yes\n", "YES\r\n", "  Yes  \n"] {
            let (out, outcome, saves) = run(Standing::Never, &[yes]);
            assert_eq!(outcome, Outcome::Agreed);
            assert_eq!(saves, 1);
            assert_eq!(
                out,
                format!("{ASKED}You agreed to the Beta Terms on 15 Dec 2026.\n")
            );
        }
    }

    #[test]
    fn no_changes_nothing() {
        let (out, outcome, saves) = run(Standing::Never, &["no\n"]);
        assert_eq!(outcome, Outcome::Declined);
        assert_eq!(saves, 0);
        assert_eq!(
            out,
            format!(
                "{ASKED}Sharing stays off, and nothing was changed. You can read the terms and run this again whenever you like.\n"
            )
        );
        // The input ending is no yes either.
        let (_, outcome, saves) = run(Standing::Never, &[]);
        assert_eq!((outcome, saves), (Outcome::Declined, 0));
    }

    /// Enter alone, "y" and the like are not a yes: the question's last
    /// line is asked again.
    #[test]
    fn anything_else_asks_again() {
        let (out, outcome, saves) = run(Standing::Never, &["\n", "y\n", "yes please\n", "no\n"]);
        assert_eq!(outcome, Outcome::Declined);
        assert_eq!(saves, 0);
        let again = "Please type yes or no.\nDo you agree to the Beta Terms? Type yes or no, then press Enter: ";
        assert_eq!(out.matches(again).count(), 3, "{out}");
        assert!(out.starts_with(ASKED), "{out}");
        for not_an_answer in ["", "y", "n", "yep", "ja", "1", "yes no", "true"] {
            assert_eq!(answer_of(not_an_answer), None, "{not_an_answer:?}");
        }
    }

    /// The terms changed since an earlier acceptance: Dee's other first
    /// paragraph, with its date, and without the sentence about a set day.
    #[test]
    fn changed_terms_say_when_they_were_agreed() {
        let (out, _, _) = run(
            Standing::Changed {
                accepted_at: 1_797_294_600,
            },
            &["no\n"],
        );
        assert!(
            out.starts_with(
                "Before sharing turns on\nThe Beta Terms have changed since you agreed to them on 15 Dec 2026. Please read them:\nhttps://batonly.ai/beta-terms\nhttps://batonly.ai/privacy\nDo you agree to the Beta Terms? Type yes or no, then press Enter: "
            ),
            "{out}"
        );
        assert!(!out.contains("until the change takes effect"), "{out}");
    }

    #[test]
    fn a_failed_save_is_not_agreed() {
        let mut out = Vec::new();
        let outcome = ask(
            Standing::Never,
            None,
            &mut out,
            &mut || Some("yes\n".to_owned()),
            &mut || {},
            &mut || Err("x couldn't be saved: no".to_owned()),
        );
        assert_eq!(
            outcome,
            Outcome::NotSaved("x couldn't be saved: no".to_owned())
        );
        assert!(!String::from_utf8(out).unwrap().contains("You agreed"));
    }

    /// The prompt never speaks of risk or of what the terms contain.
    #[test]
    fn the_words_say_nothing_of_risk() {
        for w in [
            HEADING,
            FIRST,
            QUESTION,
            DECLINED,
            AGAIN,
            &changed("d"),
            &agreed("d"),
            NOT_AGREED,
        ] {
            assert!(!w.to_lowercase().contains("risk"), "{w}");
        }
    }
}
