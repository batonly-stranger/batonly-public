//! C87 (#1772): the looks at a gateway that does not answer: only while it is down, one at a time, 10 s then 30 s.

use super::*;

fn t0() -> Instant {
    Instant::now()
}

/// Down past the first wait: the first look; not before; none while anything but "down".
#[test]
fn the_first_look_comes_one_wait_after_the_outage_was_seen_and_only_while_down() {
    let r = Recheck::default();
    let t = t0();
    assert!(!r.due(false, t), "not down: no look");
    assert!(!r.due(true, t), "seen now: the first look is one wait away");
    assert!(
        !r.due(true, t + Duration::from_secs(9)),
        "a short gap: no look"
    );
    assert!(
        r.due(true, t + Duration::from_secs(10)),
        "past the first wait"
    );
}

/// One look at a time: while one is in flight no other starts, however late the tick.
#[test]
fn only_one_look_at_a_time() {
    let r = Recheck::default();
    let t = t0();
    r.due(true, t);
    assert!(r.due(true, t + Duration::from_secs(10)));
    assert!(
        !r.due(true, t + Duration::from_secs(60)),
        "one is in flight"
    );
    r.finished();
    assert!(
        r.due(true, t + Duration::from_secs(60)),
        "it ended: the next may start"
    );
}

/// The wait is 10 s for the first two looks and 30 s after: a long outage is not hammered.
#[test]
fn the_wait_grows_from_10_to_30_seconds() {
    let r = Recheck::default();
    let mut now = t0();
    r.due(true, now);
    let mut starts = Vec::new();
    for _ in 0..60 {
        now += Duration::from_secs(1);
        if r.due(true, now) {
            starts.push(now);
            r.finished();
        }
    }
    let gaps: Vec<u64> = starts.windows(2).map(|w| (w[1] - w[0]).as_secs()).collect();
    assert_eq!(starts.len(), 3, "10 s, 20 s, 50 s: {starts:?}");
    assert_eq!(gaps, [10, 30]);
    assert_eq!(wait_after(0), FIRST_EVERY);
    assert_eq!(wait_after(QUICK_LOOKS), LATER_EVERY);
}

/// The gateway answers (not down any more): the outage ends and the next one starts from the short wait again.
#[test]
fn a_new_outage_starts_from_the_short_wait() {
    let r = Recheck::default();
    let t = t0();
    r.due(true, t);
    for i in 1..=4 {
        let at = t + Duration::from_secs(60 * i);
        assert!(r.due(true, at));
        r.finished();
    }
    assert!(!r.due(false, t + Duration::from_secs(300)));
    let again = t + Duration::from_secs(400);
    assert!(!r.due(true, again));
    assert!(r.due(true, again + FIRST_EVERY), "the short wait again");
}

/// No polling while the board says anything else, however many ticks pass.
#[test]
fn nothing_is_asked_while_the_gateway_is_not_down() {
    let r = Recheck::default();
    let t = t0();
    for i in 0..100 {
        assert!(!r.due(false, t + Duration::from_secs(i * 10)));
    }
}

/// The record is written when the outage is seen, renewed while it lasts, and removed when it ends.
#[test]
fn the_record_is_written_renewed_and_removed() {
    let r = Recheck::default();
    let t = t0();
    // The first tick with the gateway answering clears what an earlier connector left, once.
    assert_eq!(r.note(false, t), Note::Delete);
    assert_eq!(r.note(false, t), Note::Nothing);
    assert_eq!(r.note(true, t), Note::Write);
    assert_eq!(r.note(true, t + Duration::from_secs(5)), Note::Nothing);
    assert_eq!(
        r.note(true, t + Duration::from_secs(20)),
        Note::Write,
        "renewed"
    );
    assert_eq!(r.note(false, t + Duration::from_secs(21)), Note::Delete);
    assert_eq!(r.note(false, t + Duration::from_secs(22)), Note::Nothing);
}

fn at(ms: i64) -> i64 {
    1_800_000_000_000 + ms
}

/// What the app and the terminal read: nothing before the gateway has been silent for the shown-after wait, nothing
/// from a stale or damaged record, the copies flag otherwise.
#[test]
fn the_record_is_read_only_after_the_wait_and_while_fresh() {
    let rec = |since_ms: i64, at_ms: i64, copies: bool| {
        serde_json::json!({"since": at(since_ms), "at": at(at_ms), "copies": copies}).to_string()
    };
    // Down 24 s: a short gap, nothing to show yet.
    assert_eq!(down_in(Some(&rec(0, 24_000, true)), at(24_000)), None);
    // Down 25 s (the wait), fresh: shown, with and without copies.
    assert_eq!(down_in(Some(&rec(0, 25_000, true)), at(25_000)), Some(true));
    assert_eq!(
        down_in(Some(&rec(0, 25_000, false)), at(25_000)),
        Some(false)
    );
    // Renewed 90 s ago at most: still fresh; older: the connector is gone or stuck.
    assert_eq!(
        down_in(Some(&rec(0, 40_000, true)), at(130_000)),
        Some(true)
    );
    assert_eq!(down_in(Some(&rec(0, 40_000, true)), at(131_000)), None);
    // No record, a damaged one, one from the future.
    assert_eq!(down_in(None, at(0)), None);
    assert_eq!(down_in(Some("not json"), at(0)), None);
    assert_eq!(down_in(Some(&rec(0, 60_000, true)), at(30_000)), None);
    assert_eq!(SHOWN_AFTER, Duration::from_secs(25));
}

/// The terminal's words are the app's (Dee, 17 Dec): the same sentences as `checkWords.ts` and `gatewayLine.ts`.
#[test]
fn the_terminal_words_are_the_apps() {
    const CHECK_WORDS: &str = include_str!("../../../../apps/desktop/src/lib/checkWords.ts");
    const GATEWAY_LINE: &str = include_str!("../../../../apps/desktop/src/lib/gatewayLine.ts");
    assert!(
        CHECK_WORDS.contains(LINE_WITH_COPIES),
        "checkWords.ts has the with-copies line"
    );
    assert!(
        GATEWAY_LINE.contains(LINE_NO_COPIES),
        "gatewayLine.ts has the shortened line"
    );
    assert_eq!(gateway_line(true), LINE_WITH_COPIES);
    assert_eq!(gateway_line(false), LINE_NO_COPIES);
    // The retry's interval is the copies' own.
    assert!(LINE_WITH_COPIES.ends_with(&format!(
        "every {} minutes.",
        crate::daemon::COPIES_START_EVERY.as_secs() / 60
    )));
}

/// A look that panics or is cut short still ends: the next may start.
#[test]
fn a_look_that_ends_any_way_frees_the_next() {
    let r = Recheck::default();
    let t = t0();
    r.due(true, t);
    assert!(r.due(true, t + FIRST_EVERY));
    {
        let _end = r.guard();
        assert!(!r.due(true, t + Duration::from_secs(500)), "in flight");
    }
    assert!(
        r.due(true, t + Duration::from_secs(500)),
        "the guard ended it"
    );
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _end = r.guard();
        panic!("a look that panics");
    }));
    assert!(caught.is_err());
    assert!(
        r.due(true, t + Duration::from_secs(1000)),
        "a panic ended it too"
    );
}
