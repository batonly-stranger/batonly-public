//! "Remove everyone's access" (Phase 2D, C52, #1453): Settings, Sharing.
//! One call of the connector's `sharing.remove_all`
//! (`batonly_connector::daemon::remove_all`): every invite link stops,
//! then every friend is removed as "Remove" removes one; the owner's own
//! devices stay. It only lowers exposure, so no system question comes
//! first (N10 § 2.3); the app grants it to the main window only
//! (`capabilities/main.json`), and the window asks Dee's
//! "Remove everyone's access?" itself.
//!
//! The answer is `{removed, remaining}`: how many were removed, and the
//! device IDs still in (the window then says "Not everyone was removed."
//! with those people still listed). Nothing a friend wrote is passed on.
//! Errors are `{code, params}` (`DecideError`), the connector's codes.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{Map, Value, json};
use tauri::State;

use crate::approvals::{Approvals, DecideError};

/// The connector's op.
const OP: &str = "sharing.remove_all";
/// The feature group `hello` must list for it (every queued op).
const QUEUE: &str = "queue";
/// Each removal seals a message and ends the friend's cards.
const WITHIN: Duration = Duration::from_secs(120);

/// `{removed, remaining}` of the connector's answer, and nothing else:
/// a count and device IDs (checked as such), never a friend's text.
fn answer_of(v: &Map<String, Value>) -> Result<Value, DecideError> {
    let removed = v
        .get("removed")
        .and_then(Value::as_u64)
        .ok_or_else(|| DecideError::code("bad_answer"))?;
    let remaining = v
        .get("remaining")
        .and_then(Value::as_array)
        .ok_or_else(|| DecideError::code("bad_answer"))?
        .iter()
        .map(|id| {
            id.as_str()
                .filter(|s| s.parse::<batonly_core::types::DeviceId>().is_ok())
                .map(str::to_owned)
                .ok_or_else(|| DecideError::code("bad_answer"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({"removed": removed, "remaining": remaining}))
}

/// "Remove everyone" pressed in the window's own question. Never retried:
/// it may have been queued.
#[tauri::command]
pub async fn sharing_remove_all(state: State<'_, Arc<Approvals>>) -> Result<Value, DecideError> {
    let client = state
        .control()
        .ok_or_else(|| DecideError::code("no_connector"))?;
    let (v, _) = client
        .call(OP, Map::new(), Some(QUEUE), WITHIN, false)
        .await
        .map_err(|e| e.error())?;
    answer_of(&v)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(v: &Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn the_answer_is_the_count_and_the_device_ids_only() {
        let id = batonly_core::types::b64u_encode([7_u8; 32]);
        let v = map(
            &json!({"ok": true, "removed": 2, "links_stopped": 3, "remaining": [id], "name": "x"}),
        );
        assert_eq!(
            answer_of(&v).unwrap(),
            json!({"removed": 2, "remaining": [id]})
        );
        let none = map(&json!({"ok": true, "removed": 0, "remaining": []}));
        assert_eq!(
            answer_of(&none).unwrap(),
            json!({"removed": 0, "remaining": []})
        );
    }

    #[test]
    fn an_answer_with_anything_but_device_ids_is_refused() {
        for bad in [
            json!({"removed": 1}),
            json!({"remaining": []}),
            json!({"removed": -1, "remaining": []}),
            json!({"removed": 1, "remaining": ["<b>Maya</b>"]}),
            json!({"removed": 1, "remaining": [batonly_core::types::b64u_encode([7_u8; 32]), 3]}),
        ] {
            assert_eq!(answer_of(&map(&bad)).unwrap_err().code, "bad_answer");
        }
    }
}
