//! Whether a card can be waiting in the owner's hand (C46, #1447), for the
//! main window's line when the approvals list cannot be read (Dee): "Batonly
//! can't show the cards waiting for your answer right now." The line is
//! left out only when both facts are known: "Ask me before each task" reads
//! off and the count of waiting cards reads zero. Any fact that cannot be
//! read is `null`, never off and never zero.
//!
//! Both come from the connector's `skill.list` for the shared agent (C19,
//! C23): `ask_each_task` (`null` until the owner chose, which the switch
//! screen shows as off) and `cards_waiting`, every task of that agent
//! waiting for the owner, whichever grant let it in (a grant made by hand
//! in the CLI with `ask` included), `null` when the task store can't be
//! read. Only these two values reach the window: no friend's text, no
//! path, no key.
//!
//! `skill.list` is not a pure read: the connector checks the switched-on
//! skills' sources first (it can withdraw one whose source changed, which
//! only narrows) and takes the skills' lock, and it is a slow row that can
//! be refused under load. The window asks only while the approvals list
//! cannot be read. Any refusal leaves both `null`, so the line shows.

use std::sync::Arc;

use serde_json::{Map, Value, json};
use tauri::State;

use crate::approvals::Approvals;
use crate::billing::IpcError;

/// `{askEachTask, cardsWaiting}` from `skill.list`'s answer, `None` when it
/// could not be read: each `null` unless read.
pub(crate) fn hand_of(list: Option<&Map<String, Value>>) -> Value {
    let ask = list.and_then(|l| match l.get("ask_each_task") {
        Some(Value::Bool(b)) => Some(*b),
        // Not chosen yet: off, as the switch screen shows it (`offer.rs`).
        Some(Value::Null) => Some(false),
        // Missing (an older connector) or anything else: not read.
        _ => None,
    });
    let waiting = list
        .and_then(|l| l.get("cards_waiting"))
        .and_then(Value::as_u64);
    json!({ "askEachTask": ask, "cardsWaiting": waiting })
}

/// The two facts, read now. Never fails: what cannot be read is `null`.
///
/// # Errors
///
/// None; the `Result` is Tauri's.
#[tauri::command]
pub async fn owner_hand(state: State<'_, Arc<Approvals>>) -> Result<Value, IpcError> {
    let list = match crate::offer::setup().await {
        Ok(setup) => crate::offer::call(
            &state,
            "skill.list",
            crate::offer::agent_params(&setup.agent),
            "queue",
        )
        .await
        .ok(),
        Err(_) => None,
    };
    Ok(hand_of(list.as_ref()))
}

#[cfg(test)]
mod tests {
    use super::hand_of;
    use serde_json::{Map, Value, json};

    fn list(v: Value) -> Map<String, Value> {
        let Value::Object(m) = v else {
            panic!("an object")
        };
        m
    }

    #[test]
    fn only_what_was_read_is_off_or_zero() {
        // Not read: both unknown, never off and never zero.
        assert_eq!(
            hand_of(None),
            json!({"askEachTask": null, "cardsWaiting": null})
        );
        assert_eq!(
            hand_of(Some(&list(
                json!({"ask_each_task": false, "cards_waiting": 0})
            ))),
            json!({"askEachTask": false, "cardsWaiting": 0})
        );
        assert_eq!(
            hand_of(Some(&list(
                json!({"ask_each_task": true, "cards_waiting": 2})
            ))),
            json!({"askEachTask": true, "cardsWaiting": 2})
        );
        // Not chosen yet: off, as the switch screen shows it.
        assert_eq!(
            hand_of(Some(&list(
                json!({"ask_each_task": null, "cards_waiting": 0})
            ))),
            json!({"askEachTask": false, "cardsWaiting": 0})
        );
        // The store could not be read: the count is unknown.
        assert_eq!(
            hand_of(Some(&list(
                json!({"ask_each_task": false, "cards_waiting": null})
            ))),
            json!({"askEachTask": false, "cardsWaiting": null})
        );
        // Missing, or anything else: not read.
        assert_eq!(
            hand_of(Some(&list(json!({})))),
            json!({"askEachTask": null, "cardsWaiting": null})
        );
        assert_eq!(
            hand_of(Some(&list(
                json!({"ask_each_task": "no", "cards_waiting": -1})
            ))),
            json!({"askEachTask": null, "cardsWaiting": null})
        );
    }
}
