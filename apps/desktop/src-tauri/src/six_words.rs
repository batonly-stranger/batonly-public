//! "Always check new people with six words" (Phase 2D, C15, #1416; N2,
//! N10 § 2.3): the switch, as the app reads and sets it on the connector
//! (`invite.six_words`, `invite.six_words_on`, `invite.six_words_off`,
//! ui-contract § 5.5).
//!
//! * **On narrows** who gets in, so it is one press from any window and
//!   asks nothing: [`six_words_on`] (`main`) and [`sharing_six_words_set`]
//!   (`sharing`).
//! * **Off widens** it again, so only the `sharing` window may do it
//!   ([`sharing_six_words_set`], in `windows::WINDOW_ONLY`, with its own
//!   label check), with one press and no question: the app adds
//!   `confirmed: true` from that command only (N10 § 2.2, point 8). In
//!   `main` the switch, pressed while on, asks Rust to open `sharing` at the
//!   switch (`sharing_open("six_words")`) and changes nothing itself.
//! * **Reads** answer `{on}` and nothing else: the switch is the app's own
//!   fact, never a friend's text.
//!
//! Errors are `{code, params}` (`DecideError`), the connector's codes
//! passed on.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{Map, Value, json};
use tauri::{AppHandle, Runtime, State, Webview};

use crate::approvals::{Approvals, DecideError};
use crate::windows::{self, Window};

/// The feature group `hello` must list for the switch's ops.
const INVITES: &str = "invites";
/// A read or a small file write on the connector.
const SHORT: Duration = Duration::from_secs(10);

/// The connector's ops (`daemon::invites_ctl`).
const OP_READ: &str = "invite.six_words";
const OP_ON: &str = "invite.six_words_on";
const OP_OFF: &str = "invite.six_words_off";

/// The op for turning the switch `on` or off, and its body: off carries the
/// owner's yes, which only [`sharing_six_words_set`] gives.
fn op_for(on: bool) -> (&'static str, Map<String, Value>) {
    let mut params = Map::new();
    if on {
        (OP_ON, params)
    } else {
        params.insert("confirmed".to_owned(), json!(true));
        (OP_OFF, params)
    }
}

/// `{on}` of an answer, and nothing else of it.
fn on_of(v: &Map<String, Value>) -> Result<Value, DecideError> {
    v.get("on")
        .and_then(Value::as_bool)
        .map(|on| json!({"on": on}))
        .ok_or_else(|| DecideError::code("bad_answer"))
}

async fn call(
    state: &Approvals,
    op: &'static str,
    params: Map<String, Value>,
) -> Result<Value, DecideError> {
    let client = state
        .control()
        .ok_or_else(|| DecideError::code("no_connector"))?;
    // A queued op is never retried: it may have been queued.
    let (v, _) = client
        .call(op, params, Some(INVITES), SHORT, op == OP_READ)
        .await
        .map_err(|e| e.error())?;
    on_of(&v)
}

/// Whether the six-word check is on: `{on}`. Any window may read it.
#[tauri::command]
pub async fn six_words_state(state: State<'_, Arc<Approvals>>) -> Result<Value, DecideError> {
    call(&state, OP_READ, Map::new()).await
}

/// Turn the six-word check on: it narrows, so one press and no question,
/// from `main`. Answers `{on}`.
#[tauri::command]
pub async fn six_words_on(state: State<'_, Arc<Approvals>>) -> Result<Value, DecideError> {
    let (op, params) = op_for(true);
    call(&state, op, params).await
}

/// The switch's state, in the `sharing` window: `{on}`. `sharing` only.
///
/// # Errors
///
/// `wrong_window`, or the connector's code.
#[tauri::command]
pub async fn sharing_six_words<R: Runtime>(
    webview: Webview<R>,
    state: State<'_, Arc<Approvals>>,
) -> Result<Value, DecideError> {
    windows::require(&webview, Window::Sharing)?;
    call(&state, OP_READ, Map::new()).await
}

/// Turn the six-word check on or off from the `sharing` window, with one
/// press and no question (N10 § 2.3). `sharing` only; off is behind the
/// beta-terms gate, as everything that lets someone in. Answers `{on}`.
///
/// # Errors
///
/// `wrong_window`, `terms_not_accepted`, or the connector's code.
#[tauri::command]
pub async fn sharing_six_words_set<R: Runtime>(
    app: AppHandle<R>,
    webview: Webview<R>,
    state: State<'_, Arc<Approvals>>,
    on: bool,
) -> Result<Value, DecideError> {
    windows::require(&webview, Window::Sharing)?;
    if !on {
        crate::terms::require(&app).map_err(|_| DecideError::code("terms_not_accepted"))?;
    }
    let (op, params) = op_for(on);
    call(&state, op, params).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_off_carries_the_yes() {
        let (op, p) = op_for(true);
        assert_eq!(op, "invite.six_words_on");
        assert!(p.is_empty(), "{p:?}");
        let (op, p) = op_for(false);
        assert_eq!(op, "invite.six_words_off");
        assert_eq!(p.get("confirmed"), Some(&json!(true)));
    }

    #[test]
    fn the_page_is_given_on_and_nothing_else() {
        let mut v = Map::new();
        v.insert("ok".into(), json!(true));
        v.insert("on".into(), json!(true));
        v.insert("stopped".into(), json!(3));
        assert_eq!(on_of(&v).unwrap(), json!({"on": true}));
        assert_eq!(on_of(&Map::new()).unwrap_err().code, "bad_answer");
    }
}
