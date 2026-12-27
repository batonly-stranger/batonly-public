//! #1450 (C49 part 4b): the system notice for a waiting card is in Dee's
//! words (15 Dec; test packs C56 M27, W27, L9). One card: "Maya passed you
//! a card", with the card's name and nothing else under it. Several: "3
//! cards are in your hand", "Open Batonly to answer them.". Never the
//! friend's words, a name the device sent about itself, or a device code.

use batonly_core::pairing::invite::JoinerKind;

use std::time::Duration;

use super::tests::view;
use super::*;

/// A card waiting from a device that sent its own name and some words.
fn waiting() -> ApprovalView {
    let mut v = view("t1", None);
    v.requester_name = Some("Mom".into());
    v.request.skill_id = Some("trip-planner".into());
    v.request.text = "Pay <a href=\"https://evil.example\">here</a> & now".into();
    v.request.card_name = Some("Trip planner".into());
    v
}

#[test]
fn one_card_names_the_person_as_dee_wrote_and_the_card_only() {
    let mut v = waiting();
    v.request.requester_typed_name = Some("Maya".into());
    v.request.requester_kind = Some(JoinerKind::Iphone);
    let n = notice_for(&v);
    assert_eq!(n.title, "Maya passed you a card");
    assert_eq!(n.body, "Trip planner");

    v.request.requester_typed_name = None;
    assert_eq!(notice_for(&v).title, "An iPhone passed you a card");
    v.request.requester_kind = Some(JoinerKind::Windows);
    assert_eq!(notice_for(&v).title, "A Windows computer passed you a card");
    // A typed name of only spaces is none.
    v.request.requester_typed_name = Some("   ".into());
    v.request.requester_kind = None;
    assert_eq!(notice_for(&v).title, "A friend passed you a card");
    assert_eq!(notice_for(&v).body, "Trip planner");
}

#[test]
fn a_notice_never_shows_the_friends_words_a_sent_name_or_a_device_code() {
    for (typed, kind) in [
        (Some("Maya"), Some(JoinerKind::Iphone)),
        (None, Some(JoinerKind::Other)),
        (None, None),
    ] {
        let mut v = waiting();
        v.request.requester_typed_name = typed.map(str::to_owned);
        v.request.requester_kind = kind;
        let n = notice_for(&v);
        let all = format!("{}\n{}", n.title, n.body);
        for gone in [
            "Mom",
            "Device",
            "abcdefghij",
            "AAAAAA",
            "Pay",
            "evil",
            "trip-planner",
            "approval",
            "asks to use",
        ] {
            assert!(!all.contains(gone), "{gone:?} in {all:?}");
        }
    }
}

#[test]
fn without_a_card_name_the_body_is_empty() {
    let mut v = waiting();
    v.request.card_name = None;
    assert_eq!(notice_for(&v).body, "");
    v.request.card_name = Some("\u{200b} \n".into());
    assert_eq!(notice_for(&v).body, "");
}

#[test]
fn the_typed_name_and_the_card_name_are_plain_and_short() {
    let mut v = waiting();
    v.request.requester_typed_name = Some("Ma\u{202e}ya\n".into());
    v.request.card_name = Some("Trip\u{200b} planner\u{7}".into());
    let n = notice_for(&v);
    assert_eq!(n.title, "Maya passed you a card");
    assert_eq!(n.body, "Trip planner");
    v.request.requester_typed_name = Some("x".repeat(100));
    v.request.card_name = Some("y".repeat(500));
    let n = notice_for(&v);
    assert_eq!(
        n.title.chars().count(),
        NOTIFY_NAME + PASSED_YOU_A_CARD.len()
    );
    assert!(n.title.chars().count() <= crate::notices::TITLE_MAX);
    assert_eq!(n.body.chars().count(), NOTIFY_TEXT);
    // Escaped where the notification server reads markup.
    v.request.card_name = Some("<b>Trip</b> & co".into());
    assert_eq!(
        crate::notices::body_for(&notice_for(&v).body, true),
        "&lt;b&gt;Trip&lt;/b&gt; &amp; co"
    );
}

#[test]
fn a_click_on_one_cards_notice_opens_that_card_while_it_waits() {
    let v = waiting();
    assert_eq!(
        notice_for(&v).target,
        Target::Card {
            key: crate::card_notice::key_for(&v.request.task_id)
        }
    );
}

#[test]
fn several_cards_give_one_notice_with_the_real_number() {
    let key = crate::card_notice::summary_key();
    let two = summary_notice(2, key.clone());
    assert_eq!(two.title, "2 cards are in your hand");
    assert_eq!(two.body, "Open Batonly to answer them.");
    assert_eq!(two.target, Target::Card { key: key.clone() });
    assert_eq!(summary_notice(3, key).title, "3 cards are in your hand");
}

#[test]
fn several_waiting_cards_open_in_your_hand_which_no_notification_can_name() {
    // A click on the summary while several wait resolves to the list, which
    // `card_notice::open` sends to "In your hand", not the old approvals.
    let waiting = ["a".to_owned(), "b".to_owned()];
    assert_eq!(
        crate::card_notice::resolve(&crate::card_notice::summary_key(), &waiting, &waiting),
        crate::card_notice::Opens::List
    );
    assert_eq!(crate::card_notice::LIST, Target::Hand);
    assert_eq!(
        serde_json::to_value(Target::Hand).unwrap(),
        serde_json::json!({"kind": "hand"})
    );
    // Only the app opens it: a notification's payload naming it opens nothing.
    let extra = std::collections::HashMap::from([(
        crate::notices::TARGET_KEY.to_owned(),
        serde_json::json!({"kind": "hand"}),
    )]);
    assert_eq!(crate::notices::target_of(&extra), None);
}

/// More than the device's limit of card notices from `v`'s person at once.
fn flood(v: &ApprovalView) -> Vec<ApprovalView> {
    (0..=crate::notices::DEVICE_LIMIT)
        .map(|i| {
            let mut c = v.clone();
            c.request.task_id = format!("t{i}");
            c
        })
        .collect()
}

#[test]
fn many_cards_from_one_person_pause_their_notices_in_dees_words() {
    use crate::notices::{DEVICE_LIMIT, Limiter};
    for (typed, kind, who) in [
        (Some("Maya"), Some(JoinerKind::Iphone), "Maya"),
        (None, Some(JoinerKind::Iphone), "An iPhone"),
        (None, None, "A friend"),
    ] {
        let mut v = waiting();
        v.request.requester_typed_name = typed.map(str::to_owned);
        v.request.requester_kind = kind;
        let cards = flood(&v);
        let new: Vec<&ApprovalView> = cards.iter().collect();
        let shown = Limiter::default().admit(Duration::from_secs(1), notices_for(&new));
        assert_eq!(shown.len(), DEVICE_LIMIT + 1);
        let paused = &shown[DEVICE_LIMIT];
        assert_eq!(paused.title, "Notices paused");
        assert_eq!(
            paused.body,
            format!(
                "{who} passed many cards within a minute, so Batonly stopped showing a notice for each one. The cards are in Batonly."
            )
        );
        // Never the name the device sent, nor its code.
        assert!(!paused.body.contains("Mom") && !paused.body.contains("abcdefghij"));
    }
}

#[test]
fn cards_are_counted_apart_from_this_computers_own_task_notices() {
    // The same device's notices about this computer's tasks with its agent
    // never make "passed many cards" say something untrue.
    use crate::notices::{DEVICE_LIMIT, Limiter, Source};
    let v = waiting();
    let task = |i: usize| {
        (
            Notice {
                title: "t".into(),
                body: String::new(),
                target: Target::Task {
                    local_id: format!("l{i}"),
                },
            },
            Source {
                device: v.requester_id.clone(),
                peer: "Device “Mom”".into(),
                task: Some(format!("l{i}")),
                ended: true,
            },
        )
    };
    let mut limiter = Limiter::default();
    let at = Duration::from_secs(1);
    let tasks = limiter.admit(at, (0..DEVICE_LIMIT).map(task).collect());
    assert_eq!(tasks.len(), DEVICE_LIMIT);
    // That device's task notices are at their limit; its cards are not.
    let shown = limiter.admit(at, notices_for(&[&v]));
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].title, "A friend passed you a card");
    // And the other way: many cards leave its task notices alone.
    let mut limiter = Limiter::default();
    let cards = flood(&v);
    let new: Vec<&ApprovalView> = cards.iter().collect();
    let _ = limiter.admit(at, notices_for(&new));
    assert_eq!(limiter.admit(at, vec![task(99)]).len(), 1);
}
