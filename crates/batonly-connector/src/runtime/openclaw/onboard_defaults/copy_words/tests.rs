//! #1605: every sentence about the copy is tested word for word (Dee's).

use super::*;

#[test]
fn each_sentence_is_dees_with_its_cause_and_the_copy_id() {
    assert_eq!(
        not_restored("boom", "17-ab"),
        "boom; OpenClaw's settings could not be put back as they were (the copy 17-ab, taken first, holds them)"
    );
    assert_eq!(
        copy_failed(&"disk is full"),
        "the copy couldn't be made, so nothing was changed: disk is full"
    );
    assert_eq!(
        not_ours(),
        "not a copy taken before removing OpenClaw's setup settings"
    );
}

#[test]
fn no_sentence_says_backup() {
    for s in [
        not_restored("x", "1"),
        copy_failed(&"x"),
        not_ours().to_owned(),
    ] {
        assert!(!s.to_lowercase().contains("backup"), "{s}");
    }
}
