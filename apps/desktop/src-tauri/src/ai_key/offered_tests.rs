//! C16 part 3: the Settings row is shown for OpenClaw, but not on Windows,
//! where its copies are not available yet (`per_requester_windows_acl`).

use serde_json::{Value, json};

use super::offered;

#[test]
fn ai_key_row_is_offered_for_openclaw_except_on_windows() {
    assert_eq!(offered(json!("openclaw"), false), json!("openclaw"));
    assert_eq!(offered(json!("openclaw"), true), Value::Null);
    for windows in [false, true] {
        assert_eq!(offered(json!("hermes"), windows), json!("hermes"));
        assert_eq!(offered(Value::Null, windows), Value::Null);
    }
}
