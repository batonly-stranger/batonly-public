//! C101: which `a2a.event` payloads the log calls a result (a final status or an artifact).

use super::event_is_final;
use serde_json::json;

fn status(state: &str) -> serde_json::Value {
    json!({"body": {"event": {"statusUpdate": {"taskId": "t", "status": {"state": state}}}}})
}

#[test]
fn a_final_status_or_an_artifact_is_a_result() {
    for s in [
        "TASK_STATE_COMPLETED",
        "completed",
        "failed",
        "canceled",
        "rejected",
    ] {
        assert!(event_is_final(&status(s)), "{s}");
    }
    assert!(event_is_final(
        &json!({"body": {"event": {"artifactUpdate": {"taskId": "t"}}}})
    ));
}

#[test]
fn a_status_still_going_is_not() {
    for s in [
        "TASK_STATE_WORKING",
        "working",
        "submitted",
        "input-required",
    ] {
        assert!(!event_is_final(&status(s)), "{s}");
    }
    assert!(!event_is_final(&json!({})));
}

/// The text of the card never decides it.
#[test]
fn the_content_does_not_matter() {
    let working = json!({"body": {"event": {"statusUpdate": {"status": {"state": "working",
        "message": {"parts": [{"text": "completed failed"}]}}}}}});
    assert!(!event_is_final(&working));
}
