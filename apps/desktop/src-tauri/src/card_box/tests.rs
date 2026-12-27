//! The decision box's rules (C47 part B): what it holds and when a press
//! counts, what it shows of a card, and that only `decide` reaches it.

use super::*;
use batonly_connector::daemon::{PartFrom, Unseen, UnseenReason};
use std::time::Duration;

/// Opens the box for `a` and has it read the card at `t`.
fn open_at(b: &CardBox, a: &ApprovalView, t: Instant) -> u64 {
    let opening = b.hold(a).unwrap();
    assert_eq!(
        b.read(a, t),
        Some(false),
        "the first read of an opening is not a change"
    );
    opening
}

fn t_now() -> batonly_core::types::Timestamp {
    "2026-11-14T10:00:00Z".parse().unwrap()
}

fn item(id: &str) -> ApprovalView {
    crate::approvals::tests::view(id, None)
}

fn text(t: &str, hidden: usize) -> ApprovalPart {
    ApprovalPart::Text {
        from: PartFrom::Requester,
        text: t.into(),
        hidden,
        unusual: 0,
        collapsed: Vec::new(),
    }
}

fn file(name: &str, contents: FileContents, body: Option<&str>, hidden: usize) -> ApprovalPart {
    ApprovalPart::File {
        from: PartFrom::Requester,
        name: Some(name.into()),
        media_type: Some("text/plain".into()),
        total_bytes: Some(10),
        shown_bytes: 10,
        contents,
        text: body.map(Into::into),
        hidden,
        unusual: 0,
        collapsed: Vec::new(),
    }
}

#[test]
fn a_press_within_a_second_of_opening_is_ignored_and_decides_nothing() {
    let b = CardBox::default();
    let t0 = Instant::now();
    assert_eq!(b.press(t0), Err(NO_CARD), "no box, no press");
    let opening = open_at(&b, &item("t1"), t0);
    assert_eq!(b.press(t0), Err(TOO_FAST));
    assert_eq!(b.press(t0 + Duration::from_millis(999)), Err(TOO_FAST));
    // Ignored, not counted as Decline: the card is still held, as it was.
    assert_eq!(b.task().as_deref(), Some("t1"));
    let p = b.press(t0 + READ_MIN).expect("a press after a second");
    assert_eq!(p.task_id, "t1");
    assert_eq!(p.view, "0".repeat(64));
    assert_eq!(p.opening, opening);
}

#[test]
fn one_press_at_a_time_and_a_failed_one_can_be_pressed_again() {
    let b = CardBox::default();
    let t0 = Instant::now();
    let opening = open_at(&b, &item("t1"), t0);
    let later = t0 + Duration::from_secs(2);
    b.press(later).unwrap();
    assert_eq!(
        b.press(later),
        Err(NO_CARD),
        "a second press while one is on its way"
    );
    b.unpress(opening);
    assert!(b.press(later).is_ok());
}

#[test]
fn a_changed_card_starts_the_reading_time_again_and_is_what_is_sent() {
    let b = CardBox::default();
    let t0 = Instant::now();
    open_at(&b, &item("t1"), t0);
    let mut newer = item("t1");
    newer.request.view = "1".repeat(64);
    let t1 = t0 + Duration::from_secs(5);
    assert_eq!(
        b.read(&newer, t1),
        Some(true),
        "the box says the card changed"
    );
    assert_eq!(b.press(t1 + Duration::from_millis(500)), Err(TOO_FAST));
    assert_eq!(b.press(t1 + READ_MIN).unwrap().view, "1".repeat(64));
    // Another task's view never replaces the held one.
    let mut other = item("t2");
    other.request.view = "2".repeat(64);
    assert_eq!(b.read(&other, t1), None, "not the card the box holds");
    assert_eq!(b.task().as_deref(), Some("t1"));
}

#[test]
fn closing_the_box_decides_nothing_and_an_old_box_lets_go_of_nothing() {
    let b = CardBox::default();
    let t0 = Instant::now();
    let first = open_at(&b, &item("t1"), t0);
    let second = open_at(&b, &item("t2"), t0);
    // The first box's window closes after the second opened.
    b.release(first);
    assert_eq!(b.task().as_deref(), Some("t2"));
    b.release(second);
    assert_eq!(b.task(), None);
}

#[test]
fn the_card_is_plain_text_with_name_card_text_and_files() {
    let mut a = item("t1");
    a.requester_name = Some("Maya\u{202E}\nX".into());
    a.request.skill_id = Some("Trip plan".into());
    a.request.parts = vec![
        text("<b>Plan</b> my trip", 0),
        file("notes.txt", FileContents::Text, Some("day 1: <script>"), 0),
        file("photo.png", FileContents::Binary, None, 0),
    ];
    let c = card_of(&a, false, t_now());
    // The name loses its direction mark and line break; markup stays text.
    assert_eq!(c.name.as_deref(), Some("Maya X"));
    assert_eq!(c.card.as_deref(), Some("Trip plan"));
    assert_eq!(c.wrote, "<b>Plan</b> my trip");
    assert_eq!(
        c.files,
        vec![
            CardFile {
                name: "notes.txt".into(),
                text: Some("day 1: <script>".into()),
                hidden: false,
            },
            CardFile {
                name: "photo.png".into(),
                text: None,
                hidden: false,
            },
        ]
    );
    // The photo is not text: part of the card can't be shown.
    assert!(c.hidden);
    assert_eq!(title(c.name.as_deref()), "Maya X passed you a card");
    assert_eq!(title(None), "Your friend passed you a card");
    let mut nameless = item("t2");
    nameless.requester_name = Some("\u{200B} ".into());
    assert_eq!(card_of(&nameless, false, t_now()).name, None);
}

#[test]
fn the_hidden_text_sentence_shows_for_the_card_or_a_file_and_only_then() {
    let plain_card = item("t1");
    assert!(!card_of(&plain_card, false, t_now()).hidden);
    let mut in_text = item("t1");
    in_text.request.parts = vec![text("hi⟨U+200B⟩", 1)];
    assert!(card_of(&in_text, false, t_now()).hidden);
    // Hidden text only in a file's text: the box names the file, from the start, opened or not.
    let mut in_file = item("t1");
    in_file.request.parts = vec![
        text("hi", 0),
        file("notes.txt", FileContents::Text, Some("x"), 2),
    ];
    let c = card_of(&in_file, false, t_now());
    assert!(!c.hidden);
    assert_eq!(c.hidden_files, vec!["notes.txt".to_owned()]);
    assert!(c.files[0].hidden);
    let mut many = item("t1");
    many.request.many_unusual = true;
    assert!(card_of(&many, false, t_now()).hidden);
    let mut unseen = item("t1");
    unseen.request.parts = vec![file("p.png", FileContents::Binary, None, 0)];
    unseen.request.unseen = vec![Unseen {
        part: 0,
        reason: UnseenReason::Binary,
    }];
    assert!(card_of(&unseen, false, t_now()).hidden);
}

#[test]
fn pass_acknowledges_what_cannot_be_shown_only_when_the_sentence_says_so() {
    let t0 = Instant::now();
    let later = t0 + READ_MIN;
    let ack = |a: &ApprovalView| {
        let b = CardBox::default();
        open_at(&b, a, t0);
        b.press(later).unwrap().unseen_ack
    };
    assert!(!ack(&item("t1")));
    let mut hidden_only = item("t2");
    hidden_only.request.hidden = 3;
    assert!(!ack(&hidden_only), "nothing unseen to acknowledge");
    let mut unseen = item("t3");
    unseen.request.unseen = vec![Unseen {
        part: 0,
        reason: UnseenReason::Binary,
    }];
    assert!(card_of(&unseen, false, t_now()).hidden);
    assert!(ack(&unseen));
}

#[test]
fn the_time_left_is_worked_out_when_the_box_reads_the_card() {
    let at = |deadline: Option<&str>, now: &str| {
        let mut a = item("t1");
        a.request.deadline = deadline.map(|d| d.parse().unwrap());
        card_of(&a, false, now.parse().unwrap()).left_ms
    };
    // wait_started is 2026-11-14T09:00:00Z: a card that sat 20 hours of a day has 4 hours left.
    assert_eq!(
        at(Some("2026-11-15T09:00:00Z"), "2026-11-15T05:00:00Z"),
        Some(4 * 60 * 60 * 1000)
    );
    assert_eq!(
        at(Some("2026-11-15T09:00:00Z"), "2026-11-15T10:00:00Z"),
        Some(0),
        "never below 0"
    );
    assert_eq!(
        at(None, "2026-11-15T05:00:00Z"),
        None,
        "no wait: the card never goes back"
    );
}

#[test]
fn the_decision_commands_take_no_card_and_only_decide_may_call_them() {
    for command in ["decide_card", "decide_open_card", "decide_close"] {
        assert_eq!(windows::only_window(command), Some(Window::Decide));
    }
    assert_eq!(
        windows::only_window("card_box_open"),
        None,
        "main opens the box"
    );
    // No card argument: the page cannot name the card it decides.
    let src = include_str!("../card_box.rs");
    for command in ["decide_card", "decide_open_card", "decide_close"] {
        let sig = src
            .split(&format!("fn {command}<"))
            .nth(1)
            .and_then(|s| s.split(") ->").next())
            .unwrap();
        for bad in ["task_id", "task:", " view:", "card:"] {
            assert!(!sig.contains(bad), "{command} takes {bad}");
        }
    }
    // The approval's own command is gone: nothing else approves a card.
    assert!(!crate::app_commands::APP_COMMANDS.contains(&"approval_decide"));
}

#[test]
fn the_decide_page_shows_text_only() {
    let page = include_str!("../../../src/components/DecideBox.svelte");
    for bad in [
        "{@html",
        "innerHTML",
        "href=",
        "<a ",
        "<img",
        "<iframe",
        "srcdoc",
    ] {
        assert!(!page.contains(bad), "{bad}");
    }
}

#[test]
fn pass_needs_something_to_read_and_every_file_shown() {
    let ok = |parts: Vec<ApprovalPart>| {
        let mut a = item("t1");
        a.request.parts = parts;
        card_of(&a, false, t_now()).ready
    };
    assert!(ok(vec![text("hi", 0)]));
    assert!(!ok(vec![]), "nothing to read");
    assert!(!ok(vec![text("  \n ", 0)]), "only blanks");
    assert!(ok(vec![
        text("x", 0),
        file("a.txt", FileContents::Text, Some("y"), 0)
    ]));
    assert!(
        !ok(vec![
            text("x", 0),
            file("a.txt", FileContents::Text, None, 0)
        ]),
        "text file without its text"
    );
    assert!(!ok(vec![
        text("x", 0),
        file("a.txt", FileContents::TextTruncated, Some("y"), 0)
    ]));
    assert!(!ok(vec![
        text("x", 0),
        file("a.txt", FileContents::Loading, None, 0)
    ]));
    assert!(!ok(vec![
        text("x", 0),
        file("a.txt", FileContents::Unavailable, None, 0)
    ]));
    assert!(ok(vec![
        text("x", 0),
        file("a.bin", FileContents::Binary, None, 0)
    ]));
    let mut not_ready = item("t1");
    not_ready.request.parts = vec![text("hi", 0)];
    not_ready.request.ready = false;
    assert!(!card_of(&not_ready, false, t_now()).ready);
}

#[test]
fn a_file_that_is_not_text_is_acknowledged_even_when_the_list_leaves_it_out() {
    let b = CardBox::default();
    let t0 = Instant::now();
    let mut a = item("t1");
    a.request.parts = vec![text("x", 0), file("a.bin", FileContents::Binary, None, 0)];
    assert_eq!(a.request.unseen, [] as [Unseen; 0]);
    assert!(card_of(&a, false, t_now()).hidden);
    open_at(&b, &a, t0);
    assert!(b.press(t0 + READ_MIN).unwrap().unseen_ack);
}

#[test]
fn nothing_counts_until_the_box_has_read_the_card_it_holds() {
    let b = CardBox::default();
    let t0 = Instant::now();
    let a = item("t1");
    b.hold(&a).unwrap();
    // Opened, not read yet: however long it waits, a press is ignored.
    assert_eq!(b.press(t0 + Duration::from_secs(60)), Err(TOO_FAST));
    assert_eq!(b.read(&a, t0), Some(false));
    assert_eq!(b.press(t0 + Duration::from_millis(999)), Err(TOO_FAST));
    assert!(b.press(t0 + READ_MIN).is_ok());
}

#[test]
fn opened_for_another_card_the_box_counts_nothing_until_it_read_that_one() {
    // A hacked main opens the box for t2 while the owner reads t1: a press
    // on the old page decides nothing until the box has read t2.
    let b = CardBox::default();
    let t0 = Instant::now();
    open_at(&b, &item("t1"), t0);
    b.hold(&item("t2")).unwrap();
    assert_eq!(b.press(t0 + Duration::from_secs(10)), Err(TOO_FAST));
    let t1 = t0 + Duration::from_secs(10);
    b.read(&item("t2"), t1);
    assert_eq!(b.press(t1 + READ_MIN).unwrap().task_id, "t2");
}

#[test]
fn the_box_cannot_be_opened_for_another_card_while_a_press_is_on_its_way() {
    let b = CardBox::default();
    let t0 = Instant::now();
    let opening = open_at(&b, &item("t1"), t0);
    b.press(t0 + READ_MIN).unwrap();
    assert_eq!(b.hold(&item("t2")), Err(BUSY));
    b.unpress(opening);
    assert!(b.hold(&item("t2")).is_ok());
}

#[test]
fn a_card_that_changed_under_a_press_must_be_read_again() {
    let b = CardBox::default();
    let t0 = Instant::now();
    let opening = open_at(&b, &item("t1"), t0);
    b.press(t0 + READ_MIN).unwrap();
    b.unpress(opening);
    b.unread();
    assert_eq!(b.press(t0 + Duration::from_secs(30)), Err(TOO_FAST));
}

#[test]
fn a_decline_is_never_too_late_and_a_pass_that_ended_at_once_keeps_the_box() {
    assert!(
        !ended_at_once("TASK_STATE_REJECTED", false),
        "a decline rejects the task: that is its job"
    );
    assert!(!ended_at_once("TASK_STATE_CANCELED", false));
    assert!(ended_at_once("TASK_STATE_REJECTED", true));
    assert!(ended_at_once("TASK_STATE_FAILED", true));
    assert!(!ended_at_once("TASK_STATE_WORKING", true));
}

#[test]
fn the_agents_own_request_is_never_put_in_the_friends_mouth() {
    use batonly_connector::daemon::ContextMessage;
    let mut a = item("t1");
    a.request.kind = batonly_connector::daemon::ApprovalKind::AgentAction;
    a.request.context = vec![ContextMessage {
        from: PartFrom::Requester,
        message_id: "m0".into(),
        parts: vec![text("Tidy the shared folder", 0)],
    }];
    a.request.parts = vec![ApprovalPart::Text {
        from: PartFrom::Runtime,
        text: "Delete 14 files in /shared/old?".into(),
        hidden: 0,
        unusual: 0,
        collapsed: Vec::new(),
    }];
    a.request.extraction_flag = Some("reveal_instructions".into());
    let c = card_of(&a, false, t_now());
    assert_eq!(c.wrote, "", "nothing in this message is the friend's");
    assert_eq!(
        c.asks,
        vec![Said {
            from: PartFrom::Runtime,
            text: "Delete 14 files in /shared/old?".into()
        }]
    );
    assert_eq!(
        c.earlier,
        vec![Said {
            from: PartFrom::Requester,
            text: "Tidy the shared folder".into()
        }]
    );
    assert_eq!(c.extraction.as_deref(), Some("reveal_instructions"));
}

#[test]
fn the_files_the_box_cant_show_are_named_whole() {
    let long = format!("{}.pdf", "r".repeat(120));
    let mut a = item("t1");
    a.request.parts = vec![
        text("x", 0),
        file("notes.txt", FileContents::Text, Some("y"), 0),
        file("report.pdf", FileContents::Binary, None, 0),
        file(&long, FileContents::Unavailable, None, 0),
        file("big.txt", FileContents::TextTruncated, Some("start"), 0),
    ];
    let c = card_of(&a, false, t_now());
    assert_eq!(
        c.cant_show,
        vec!["report.pdf".to_owned(), long.clone(), "big.txt".to_owned()]
    );
    assert!(c.hidden, "a part the box can't show brings the sentence");
    assert_eq!(c.files[2].name, long, "a long name is not cut");
}

#[test]
fn a_read_for_a_card_the_box_no_longer_holds_shows_nothing() {
    let b = CardBox::default();
    let t0 = Instant::now();
    open_at(&b, &item("t1"), t0);
    // Opened for t2 while a read of t1 was on its way.
    b.hold(&item("t2")).unwrap();
    assert_eq!(b.read(&item("t1"), t0), None);
    assert_eq!(
        b.press(t0 + Duration::from_secs(5)),
        Err(TOO_FAST),
        "t2 not read yet"
    );
}

#[test]
fn hidden_text_in_a_files_name_counts_as_the_cards_own() {
    let mut a = item("t1");
    a.request.parts = vec![
        text("x", 0),
        file("notes\u{200B}.txt", FileContents::Text, Some("y"), 1),
    ];
    assert!(card_of(&a, false, t_now()).hidden);
}

#[test]
fn hidden_text_in_an_unopened_file_raises_the_sentence_and_follows_the_ack_rule() {
    // The only hidden text is in a text file's text.
    let mut a = item("t1");
    a.request.parts = vec![
        text("hi", 0),
        file("notes.txt", FileContents::Text, Some("x"), 1),
    ];
    assert!(has_hidden(&a));
    assert_eq!(
        card_of(&a, false, t_now()).hidden_files,
        vec!["notes.txt".to_owned()]
    );
    // Nothing unseen: Pass acknowledges nothing.
    let b = CardBox::default();
    let t0 = Instant::now();
    open_at(&b, &a, t0);
    assert!(!b.press(t0 + READ_MIN).unwrap().unseen_ack);
    // A binary file beside it: the sentence shows, and Pass acknowledges what can't be shown.
    let mut c = a.clone();
    c.request
        .parts
        .push(file("photo.png", FileContents::Binary, None, 0));
    let b = CardBox::default();
    open_at(&b, &c, t0);
    assert!(b.press(t0 + READ_MIN).unwrap().unseen_ack);
}

#[test]
fn after_a_change_under_a_press_the_next_read_reports_no_change_but_needs_a_new_second() {
    // What the page gets after `view_changed`: `unread` cleared the box's
    // reading, so the next read takes the new view but reports no change
    // (the box had read nothing since). The page must turn Pass off on
    // `view_changed` itself, and Rust ignores a press until a second after
    // that read, and then sends the new view.
    let b = CardBox::default();
    let t0 = Instant::now();
    let opening = open_at(&b, &item("t1"), t0);
    b.press(t0 + READ_MIN).unwrap();
    b.unpress(opening);
    b.unread();
    let mut newer = item("t1");
    newer.request.view = "9".repeat(64);
    let t1 = t0 + Duration::from_secs(10);
    assert_eq!(b.read(&newer, t1), Some(false));
    assert_eq!(b.press(t1 + Duration::from_millis(500)), Err(TOO_FAST));
    assert_eq!(b.press(t1 + READ_MIN).unwrap().view, "9".repeat(64));
}

#[test]
fn close_is_refused_while_a_press_is_on_its_way() {
    let b = CardBox::default();
    let t0 = Instant::now();
    let opening = open_at(&b, &item("t1"), t0);
    assert!(!b.deciding());
    b.press(t0 + READ_MIN).unwrap();
    assert!(b.deciding());
    b.unpress(opening);
    assert!(!b.deciding());
}

/// The box a card notice's click opens (C71) is the `decide` window,
/// opened by Rust through `windows::open`: its label check passes `decide`
/// and no other, and opening it again for another card keeps one window.
#[test]
fn the_box_opened_for_a_click_is_the_label_checked_decide_window() {
    let app = tauri::test::mock_app();
    app.manage(CardBox::default());
    let window = show(app.handle(), &item("t1")).unwrap();
    assert_eq!(window.label(), Window::Decide.label());
    let webview = window.as_ref().clone();
    for w in Window::ALL {
        assert_eq!(windows::require(&webview, w).is_ok(), w == Window::Decide);
    }
    assert_eq!(app.state::<CardBox>().task().as_deref(), Some("t1"));
    let again = show(app.handle(), &item("t2")).unwrap();
    assert_eq!(again.label(), Window::Decide.label());
    assert_eq!(app.webview_windows().len(), 1);
    assert_eq!(app.state::<CardBox>().task().as_deref(), Some("t2"));
}
