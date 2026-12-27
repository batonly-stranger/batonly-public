// C53 (#1454): the line a failed press writes to app.log names a code and
// nothing else.

use super::{line, plain_code};

#[test]
fn a_plain_code_is_written_as_it_is() {
    assert_eq!(
        line("id_failed"),
        "batonly: use a friend's agent: pass failed: id_failed"
    );
    assert_eq!(plain_code("send_failed"), "send_failed");
    assert_eq!(plain_code("not_joined"), "not_joined");
    assert_eq!(plain_code("a1_b2"), "a1_b2");
}

#[test]
fn anything_else_is_other() {
    for code in [
        "",
        "Plan a trip to Rome",
        "/Users/sam/key",
        "sk-or-v1-0123",
        "bad code",
        "line\nbreak",
        "UPPER",
        "naïve",
        &"a".repeat(65),
    ] {
        assert_eq!(plain_code(code), "other", "{code:?}");
        assert_eq!(
            line(code),
            "batonly: use a friend's agent: pass failed: other"
        );
    }
    assert_eq!(plain_code(&"a".repeat(64)), "a".repeat(64));
}
