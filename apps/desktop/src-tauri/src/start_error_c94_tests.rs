//! C94 (#1802): the connector's refusal to start friends' copies on a key that is not an OpenRouter key reaches the
//! screen as a code, and the log's text does not.

use super::*;

const NOW: i64 = 1_797_100_300_000;

fn at(offset_s: i64, rest: &str) -> String {
    let ts = Timestamp::from_unix_millis(NOW + offset_s * 1000);
    format!("{ts} {rest}")
}

#[test]
fn a_key_that_is_not_openrouters_is_found() {
    let lines = vec![at(
        -5,
        &format!(
            "error: {} ({})",
            batonly_connector::daemon::config::COPIES_NEED_OPENROUTER,
            batonly_connector::daemon::config::COPIES_NEED_OPENROUTER_CODE
        ),
    )];
    let (e, _) = newest_error(&lines, NOW).unwrap();
    assert_eq!(e.code, "copies_need_openrouter");
    // Only the code goes to the screen: no log text, no name, no settings.
    assert_eq!(
        serde_json::to_value(&e).unwrap(),
        serde_json::json!({"code": "copies_need_openrouter"})
    );
}

#[test]
fn another_error_is_not_taken_for_it() {
    let (e, _) = newest_error(&[at(-5, "error: something else")], NOW).unwrap();
    assert_eq!(e.code, "other");
}
