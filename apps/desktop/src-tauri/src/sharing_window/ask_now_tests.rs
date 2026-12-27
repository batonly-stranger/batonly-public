//! C108 (#1869, Randy's tightenings): the ask that makes "Share your agent"
//! press once by itself is minted and cleared in Rust only: set by a
//! `turn_on_ask` open of a NEW window, told to the page once, taken by the
//! next turn-on press once, cleared by any other open, and not minted
//! again within [`ASK_COOLDOWN`].

use std::time::{Duration, Instant};

use super::{ASK_COOLDOWN, AskNow, SHOWS, mint};

#[test]
fn turn_on_ask_is_on_the_closed_list_as_share_your_agent() {
    assert!(SHOWS.contains(&("turn_on_ask", "turn_on", "save")));
    // "What your agent offers" keeps the plain view: its button is pressed there.
    assert!(SHOWS.contains(&("turn_on", "turn_on", "save")));
}

#[test]
fn an_ask_open_sets_both_once() {
    let t = Instant::now();
    let mut a = AskNow::default();
    mint(&mut a, "turn_on_ask", t);
    assert!(a.page && a.at_once);
    assert_eq!(a.last, Some(t));
    // Taken once each: a reload or a second read asks nothing.
    assert!(std::mem::take(&mut a.page));
    assert!(!std::mem::take(&mut a.page));
    assert!(std::mem::take(&mut a.at_once));
    assert!(!std::mem::take(&mut a.at_once));
}

#[test]
fn any_other_open_clears_what_an_earlier_one_left() {
    let t = Instant::now();
    for other in ["turn_on", "offer", "key", "six_words", "ai_key_add"] {
        let mut a = AskNow::default();
        mint(&mut a, "turn_on_ask", t);
        // The window was closed before its press (or Cancel left it): the
        // next window, opened any other way, must not ask.
        mint(&mut a, other, t + Duration::from_secs(60));
        assert!(!a.page && !a.at_once, "{other}");
    }
}

#[test]
fn a_repeat_within_the_cooldown_asks_nothing() {
    let t = Instant::now();
    let mut a = AskNow::default();
    mint(&mut a, "turn_on_ask", t);
    mint(
        &mut a,
        "turn_on_ask",
        (t + ASK_COOLDOWN)
            .checked_sub(Duration::from_millis(1))
            .unwrap(),
    );
    assert!(!a.page && !a.at_once);
    assert_eq!(a.last, Some(t), "the cooldown runs from the last ask");
    mint(&mut a, "turn_on_ask", t + ASK_COOLDOWN);
    assert!(a.page && a.at_once);
}
