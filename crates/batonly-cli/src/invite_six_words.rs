//! `batonly invite six-words [on|off]` (C102, #1822): "Always check new
//! people with six words" from a terminal, through the connector's own ops,
//! the ones the app's switch sends (`invite.six_words`,
//! `invite.six_words_on`, `invite.six_words_off`, C15), so the app and the
//! terminal always agree. Every word is Dee's (17 Dec 2026).
//!
//! - **No word** shows the switch and the app's line under it.
//! - **on** narrows who gets in: no question.
//! - **off** widens it again: Dee's question first, with y/N or `--yes`
//!   (the op is sent only then; the queue adds the owner's yes,
//!   `confirmed`, to it as to every dialog op). The beta
//!   terms the app checks first are those a connector agreed to before it
//!   started (C79): a connector that runs has them.

use std::path::Path;
use std::time::Duration;

use clap::ValueEnum;
use serde_json::{Value, json};

use crate::exit;
use crate::owner_line::{self, Queued};

/// on or off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OnOff {
    /// On.
    On,
    /// Off.
    Off,
}

/// The app's line under the switch (`lib/sixWords.ts`).
pub(crate) const SHOW_LINE: &str = "With this on, invite links stop working. A new person can get in only with the Batonly app, by comparing six words with you.";
/// After on.
pub(crate) const ON_DONE: &str = "\u{201c}Always check new people with six words\u{201d} is on. Invite links stop working; a new person can get in only with the Batonly app, by comparing six words with you.";
/// The question before off.
pub(crate) const OFF_QUESTION: &str = "Turn off \u{201c}Always check new people with six words\u{201d}? People with an invite link get in again without the six words. [y/N]";
/// After off.
pub(crate) const OFF_DONE: &str = "\u{201c}Always check new people with six words\u{201d} is off.";
/// The app's failure sentences (`SIX_WORDS_NOT_TURNED_ON`, `_OFF`).
pub(crate) const ON_FAILED: &str =
    "Batonly couldn't turn this on, so new people still get in without the six words. Try again.";
/// See [`ON_FAILED`].
pub(crate) const OFF_FAILED: &str =
    "Batonly couldn't turn this off, so new people are still checked with six words. Try again.";

/// `batonly invite six-words [on|off] [--yes]`.
pub(crate) fn run(dir: &Path, state: Option<OnOff>, yes: bool, wait: Duration) -> u8 {
    let (op, failed) = match state {
        None => ("invite.six_words", None),
        Some(OnOff::On) => ("invite.six_words_on", Some(ON_FAILED)),
        Some(OnOff::Off) => {
            if !owner_line::asked(OFF_QUESTION, yes) {
                println!("{}", owner_line::NOTHING_CHANGED);
                return exit::NOT_DONE;
            }
            ("invite.six_words_off", Some(OFF_FAILED))
        }
    };
    let Ok(rt) = owner_line::runtime() else {
        if let Some(line) = failed {
            return owner_line::failed(line, "runtime");
        }
        eprintln!("{}", owner_line::details("runtime"));
        return exit::NOT_DONE;
    };
    let fail = |code: &str| {
        if let Some(line) = failed {
            return owner_line::failed(line, code);
        }
        // A read has no sentence of its own in the app: the details only.
        eprintln!("{}", owner_line::details(code));
        exit::NOT_DONE
    };
    match rt.block_on(owner_line::submit(dir, &json!({"op": op}), wait)) {
        Queued::Done(v) => {
            let Some(on) = v.get("on").and_then(Value::as_bool) else {
                return fail("bad_answer");
            };
            match state {
                None => {
                    println!(
                        "Always check new people with six words: {}",
                        if on { "on" } else { "off" }
                    );
                    println!("{SHOW_LINE}");
                }
                Some(OnOff::On) if on => println!("{ON_DONE}"),
                Some(OnOff::Off) if !on => println!("{OFF_DONE}"),
                Some(_) => return fail("bad_answer"),
            }
            exit::DONE
        }
        Queued::Refused(code) => fail(&code),
        Queued::Waiting(line) => {
            // The terminal's existing line: it runs when the connector can.
            eprintln!("{line}");
            exit::STILL_RUNNING
        }
        Queued::Unsent(e) => {
            eprintln!("batonly invite: {}", crate::commands::clean_line(&e));
            fail("not_queued")
        }
    }
}
