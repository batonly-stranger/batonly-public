//! C108 (#1869): "Turn sharing on" in the main window or the tray opens the
//! `sharing` window with Rust's question already up. The question is still
//! asked on every turn-on, before anything is made, checked or installed,
//! whatever the page did; only its text changes, and only for an owner who
//! never set sharing up (Dee, 16 Dec).

use std::sync::Mutex;

use super::*;

/// Runs the order with `facts`, answering `answer`, and gives back the
/// questions' texts and what ran.
fn run(
    facts: Facts,
    answer: Answer,
    checked: &Value,
) -> (Result<Value, DecideError>, Vec<String>, Vec<&'static str>) {
    let asked = Mutex::new(Vec::new());
    let ran = Mutex::new(Vec::new());
    let r = tauri::async_runtime::block_on(turn_on(
        facts,
        |q| {
            assert_eq!(q.title, "Turn sharing on?");
            assert_eq!(q.yes, "Turn on");
            asked.lock().unwrap().push(q.message);
            ran.lock().unwrap().push("ask");
            async move { answer }
        },
        || {
            ran.lock().unwrap().push("create");
            async { Ok(json!({})) }
        },
        || {
            ran.lock().unwrap().push("check");
            let c = checked.clone();
            async move { Ok(c) }
        },
        |c| {
            (!subscription_providers(c).is_empty() && c.get("own_done").is_none())
                .then(|| json!({"own": {"providers": subscription_providers(c)}}))
        },
        || {
            ran.lock().unwrap().push("install");
            async { Ok(()) }
        },
    ));
    (r, asked.into_inner().unwrap(), ran.into_inner().unwrap())
}

#[allow(clippy::fn_params_excessive_bools)] // the four facts the order reads
fn facts(set_up: bool, paired: bool, own_done: bool, long: bool) -> Facts {
    Facts {
        set_up,
        taken: Taken::No,
        paired,
        own_done,
        long,
    }
}

const PASS: fn() -> Value = || json!({"ok": true});

#[test]
fn dees_longer_text_is_the_short_line_and_the_background_line() {
    assert_eq!(
        ASKED_AT_ONCE_WORDS,
        "Your agent can take cards from the people you invite. Batonly keeps sharing while this window is closed and after you restart the computer."
    );
    assert_eq!(question(false, false, true).message, ASKED_AT_ONCE_WORDS);
    // The second question after the subscription warning keeps its own text.
    assert_eq!(question(false, true, true).message, LAST_STEP_WORDS);
    // Not at once: today's short texts.
    assert_eq!(question(false, false, false).message, BACK_ON_NOBODY_WORDS);
    assert_eq!(question(true, false, false).message, BACK_ON_WORDS);
}

/// Dee: the longer text only for an owner who never set sharing up; one
/// who set it up before (a setup, or anybody let in) keeps the short texts.
#[test]
fn the_longer_text_is_only_for_a_first_setup_asked_at_once() {
    assert!(long_text(true, false, false));
    assert!(
        !long_text(false, false, false),
        "the button's own press: short"
    );
    assert!(!long_text(true, true, false), "set up before");
    assert!(!long_text(true, false, true), "somebody let in before");
    assert!(!long_text(true, true, true));
}

/// Randy: the question is asked on every turn-on of a new setup, first,
/// whether or not it came at once; a no makes nothing.
#[test]
fn every_new_setup_asks_first_at_once_or_not() {
    for long in [false, true] {
        let (r, asked, ran) = run(facts(false, false, false, long), Answer::Yes, &PASS());
        assert_eq!(r.unwrap(), json!({"on": true}));
        assert_eq!(ran, ["ask", "create", "check", "install"], "long {long}");
        assert_eq!(asked.len(), 1);
        for answer in [Answer::No, Answer::TooFast, Answer::Busy] {
            let (r, _, ran) = run(facts(false, false, false, long), answer, &PASS());
            assert!(r.is_err(), "long {long}");
            assert_eq!(ran, ["ask"], "nothing made after a no (long {long})");
        }
    }
}

/// A set-up place checks before it asks (so a failed check shows and
/// "Check again" goes straight to the question), at once or not.
#[test]
fn a_set_up_place_checks_then_asks() {
    let (r, asked, ran) = run(
        facts(true, false, false, true),
        Answer::Yes,
        &json!({"ok": false, "checks": [{"code": "x", "status": "fail"}]}),
    );
    assert_eq!(r.unwrap()["on"], false);
    assert_eq!(
        ran,
        ["check"],
        "a failed check asks nothing and installs nothing"
    );
    assert_eq!(asked, Vec::<String>::new());
    let (r, asked, ran) = run(facts(true, false, false, true), Answer::Yes, &PASS());
    assert_eq!(r.unwrap(), json!({"on": true}));
    assert_eq!(ran, ["check", "ask", "install"]);
    assert_eq!(asked.len(), 1);
}

/// The subscription order stays: the warning (a stop, nothing installed),
/// then on its Continue a second, separate question, "This is the last
/// step.", before the install.
#[test]
fn the_subscription_warning_comes_first_then_a_second_question() {
    let sub = json!({"ok": true, "checks": [{"code": SUBSCRIPTION_CODE, "status": "warn", "params": {"provider": "openai_codex"}}]});
    let (r, asked, ran) = run(facts(true, false, false, true), Answer::Yes, &sub);
    assert_eq!(
        r.unwrap(),
        json!({"on": false, "own": {"providers": ["openai_codex"]}})
    );
    assert_eq!(ran, ["check"]);
    assert_eq!(
        asked,
        Vec::<String>::new(),
        "no question before the warning"
    );
    // Continue: Rust knows the providers were confirmed (own_done).
    let mut confirmed = sub;
    confirmed["own_done"] = json!(true);
    let (r, asked, ran) = run(facts(true, false, true, true), Answer::Yes, &confirmed);
    assert_eq!(r.unwrap(), json!({"on": true}));
    assert_eq!(ran, ["ask", "check", "install"]);
    assert_eq!(asked, [LAST_STEP_WORDS]);
}
