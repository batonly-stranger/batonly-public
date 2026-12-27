//! C80 (#1743) group 2, part 1: no letter stands for the paired computer in the status labels and the task lines, and
//! no sentence shows a name the other device sent about itself (Dee's rule, 17 Dec): "the other computer".

use batonly_client::model::{
    DisplayStatus as S, PAID_BY_PEER_FALLBACK, THE_OTHER_COMPUTER, peer_computer, peer_words,
    peer_words_of,
};

#[test]
fn the_helpers_never_show_the_name_the_other_device_sent() {
    for name in ["Sam's MacBook", "", " ", "\u{200B}", "B"] {
        assert_eq!(peer_words(name), "the other computer", "{name:?}");
        assert_eq!(peer_words_of(name), "the other computer's", "{name:?}");
        assert_eq!(peer_computer(name), "the other computer", "{name:?}");
    }
    assert_eq!(PAID_BY_PEER_FALLBACK, THE_OTHER_COMPUTER);
}

#[test]
fn the_four_labels_that_named_b_say_the_other_computer() {
    let want = [
        (S::WaitingForB, "Waiting for the other computer"),
        (S::QueuedAtB, "Queued at the other computer"),
        (
            S::WaitingForApproval,
            "Waiting for the other computer to approve",
        ),
        (S::DeclinedByB, "Declined by the other computer"),
    ];
    for (status, text) in want {
        assert_eq!(status.label(), text);
        assert_eq!(
            status.label_for("Sam's MacBook"),
            text,
            "a sent name is not shown"
        );
    }
}

#[test]
fn no_status_label_has_a_lone_b_or_a() {
    use S::*;
    for s in [
        Sending,
        WaitingForB,
        Delivered,
        NotDelivered,
        QueuedAtB,
        WaitingForApproval,
        Working,
        NeedsAnswer,
        Done,
        Failed,
        Interrupted,
        StoppedAtLimit,
        Canceled,
        DeclinedByB,
        NotAccepted,
    ] {
        let words: Vec<&str> = s
            .label()
            .split(|c: char| !c.is_alphanumeric() && c != '\'')
            .collect();
        assert!(
            !words
                .iter()
                .any(|w| matches!(*w, "A" | "B" | "A's" | "B's")),
            "{}",
            s.label()
        );
    }
}
