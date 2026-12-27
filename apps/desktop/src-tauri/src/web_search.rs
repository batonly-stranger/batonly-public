//! Web search's screens (C63, #1464): "Add web search" and "Web search",
//! in the `sharing` window only (N10 § 2.3: adding the search key and
//! taking it out ask no question there, and only there).
//!
//! - **The key** comes through the window once, goes to the connector's
//!   control socket (`websearch.key.set`), which checks it with Tavily and
//!   keeps it in its own key store. The command's own copy is wiped; the
//!   copies made on the way (the IPC argument, the op's params, the socket
//!   line) are dropped, not wiped. It reaches no log, event, file or
//!   answer, and the window is never given it back.
//! - **Not released** until the legal read of Tavily's terms is done:
//!   while `batonly_connector::lookup::search::offered()` is false (every
//!   released build, until `RELEASED` is set), every command here is
//!   refused `web_search_not_offered` and the screens are not shown.
//! - **Tavily's pages** open in the system browser from fixed addresses
//!   here; the window names none.

use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Map, Value, json};
use tauri::{AppHandle, Manager as _, Runtime, State, Webview};
use zeroize::Zeroizing;

use crate::approvals::Approvals;
use crate::billing::IpcError;
use crate::windows::{self, Window};

/// Where the owner gets a free key ("Get a free key from Tavily").
pub const TAVILY_SIGN_UP_PAGE: &str = "https://app.tavily.com/";

/// Tavily's terms ("Tavily's rules").
pub const TAVILY_TERMS_PAGE: &str = "https://tavily.com/terms";

/// The connector feature the ops need.
const FEATURE: &str = "web_search";

/// How long a read waits.
const READ_WITHIN: Duration = Duration::from_secs(10);

/// How long adding a key waits: the connector checks it with Tavily
/// (`batonly_connector::lookup::search::SEARCH_WITHIN`) first.
const ADD_WITHIN: Duration = Duration::from_secs(30);

/// What `web_search_add` takes: the key's value and nothing else.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddArgs {
    pub key: String,
}

/// Refused unless this build offers web search.
fn offered() -> Result<(), IpcError> {
    if batonly_connector::lookup::search::offered() {
        Ok(())
    } else {
        Err(IpcError::new("web_search_not_offered"))
    }
}

/// The connector's refusal codes this module passes on, as the window's
/// words need them; any other is `command_failed`.
const CODES: &[&str] = &[
    "web_search_not_offered",
    "web_search_bad_key",
    "web_search_key_refused",
    "web_search_unreachable",
    "web_search_not_kept",
    "no_connector",
    "connector_not_running",
    "starting",
    "connect_failed",
    "unknown_command",
];

/// `code` as one of [`CODES`], with `params` kept only for
/// `web_search_not_kept` (`os_store`, `locked`: booleans).
fn ipc_of(code: &str, params: &Map<String, Value>) -> IpcError {
    let Some(code) = CODES.iter().find(|c| **c == code) else {
        return IpcError::new("command_failed");
    };
    let mut e = IpcError::new(code);
    if *code == "web_search_not_kept" {
        for k in ["os_store", "locked"] {
            e = e.with(k, params.get(k).and_then(Value::as_bool).unwrap_or(false));
        }
    }
    e
}

async fn call(
    state: &Approvals,
    op: &str,
    params: Map<String, Value>,
    within: Duration,
) -> Result<Map<String, Value>, IpcError> {
    let client = state
        .control()
        .ok_or_else(|| IpcError::new("no_connector"))?;
    client
        .call(op, params, Some(FEATURE), within, false)
        .await
        .map(|(v, _)| v)
        .map_err(|e| {
            let e = e.error();
            ipc_of(&e.code, &e.params)
        })
}

/// What the window is told of web search: `{key, usedUpUntil, keyRefused}`
/// (`usedUpUntil` a `YYYY-MM-DD` or null). Never the key.
fn view(v: &Map<String, Value>) -> Value {
    let date = v
        .get("used_up_until")
        .and_then(Value::as_str)
        .filter(|d| d.len() == 10 && d.bytes().all(|b| b.is_ascii_digit() || b == b'-'));
    json!({
        "key": v.get("key") == Some(&Value::Bool(true)),
        "usedUpUntil": date,
        "keyRefused": v.get("key_refused") == Some(&Value::Bool(true)),
    })
}

/// Web search now: whether a key is kept, until when the month's searches
/// are used up, whether Tavily no longer accepts the key. `sharing` only.
///
/// # Errors
///
/// `wrong_window`, `web_search_not_offered`, the connector's codes.
#[tauri::command]
pub async fn web_search_state<R: Runtime>(
    webview: Webview<R>,
    state: State<'_, Arc<Approvals>>,
) -> Result<Value, IpcError> {
    windows::require(&webview, Window::Sharing)?;
    offered()?;
    let v = call(&state, "websearch.state", Map::new(), READ_WITHIN).await?;
    Ok(view(&v))
}

/// "Add web search": one press in the `sharing` window, no question (N10
/// § 2.3). The connector checks the key with Tavily and keeps it.
///
/// # Errors
///
/// `wrong_window`, `terms_not_accepted`, `web_search_not_offered`,
/// `web_search_bad_key`, `web_search_key_refused`,
/// `web_search_unreachable`, `web_search_not_kept {os_store, locked}`, the
/// connector's codes.
// Tauri commands receive owned arguments by design.
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub async fn web_search_add<R: Runtime>(
    webview: Webview<R>,
    app: AppHandle<R>,
    state: State<'_, Arc<Approvals>>,
    args: AddArgs,
) -> Result<Value, IpcError> {
    windows::require(&webview, Window::Sharing)?;
    // Wiped when this returns (the copy in the IPC message and the web
    // view's own are not ours to wipe: threat model R17).
    let key = Zeroizing::new(args.key);
    crate::terms::require(&app)?;
    offered()?;
    let mut params = Map::new();
    params.insert("key".to_owned(), Value::String(key.trim().to_owned()));
    params.insert("confirmed".to_owned(), Value::Bool(true));
    let answer = call(&state, "websearch.key.set", params, ADD_WITHIN).await;
    answer.map(|_| json!({"key": true}))
}

/// "Remove web search": takes the key out, one press, no question.
/// `sharing` only (N10 § 2.3: not counted as narrowing).
///
/// # Errors
///
/// `wrong_window`, `web_search_not_offered`, `web_search_not_kept`, the
/// connector's codes.
#[tauri::command]
pub async fn web_search_remove<R: Runtime>(
    webview: Webview<R>,
    state: State<'_, Arc<Approvals>>,
) -> Result<Value, IpcError> {
    windows::require(&webview, Window::Sharing)?;
    offered()?;
    let mut params = Map::new();
    params.insert("confirmed".to_owned(), Value::Bool(true));
    call(&state, "websearch.key.remove", params, READ_WITHIN).await?;
    Ok(json!({"key": false}))
}

/// Which of Tavily's pages to open.
#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum TavilyPage {
    /// "Get a free key from Tavily".
    SignUp,
    /// "Tavily's rules".
    Terms,
}

impl TavilyPage {
    /// Its fixed address.
    #[must_use]
    pub fn url(self) -> &'static str {
        match self {
            Self::SignUp => TAVILY_SIGN_UP_PAGE,
            Self::Terms => TAVILY_TERMS_PAGE,
        }
    }
}

/// Open one of Tavily's pages in the system browser. `sharing` only.
///
/// # Errors
///
/// `wrong_window`, `web_search_not_offered`, `open_failed {url}`.
// Tauri commands receive owned arguments by design.
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub async fn web_search_open_page<R: Runtime>(
    webview: Webview<R>,
    app: AppHandle<R>,
    page: TavilyPage,
) -> Result<(), IpcError> {
    windows::require(&webview, Window::Sharing)?;
    offered()?;
    let url = page.url();
    let failed = || IpcError::new("open_failed").with("url", url);
    // The opener as the app manages it (none in the window tests' mock).
    let opener = app
        .try_state::<tauri_plugin_opener::Opener<R>>()
        .ok_or_else(failed)?;
    opener.open_url(url, None::<&str>).map_err(|_| failed())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_codes_the_window_words_pass() {
        let mut p = Map::new();
        p.insert("os_store".into(), json!(true));
        p.insert("locked".into(), json!(true));
        p.insert("path".into(), json!("/secret/place"));
        let e = serde_json::to_value(ipc_of("web_search_not_kept", &p)).unwrap();
        assert_eq!(e["code"], "web_search_not_kept");
        assert_eq!(e["params"], json!({"os_store": true, "locked": true}));
        let e = serde_json::to_value(ipc_of("store_error", &p)).unwrap();
        assert_eq!(e["code"], "command_failed");
        assert_eq!(e["params"], json!({}));
    }

    #[test]
    fn the_window_is_told_no_key() {
        let mut v = Map::new();
        v.insert("key".into(), json!(true));
        v.insert("used_up_until".into(), json!("2027-01-01"));
        v.insert("key_refused".into(), json!(false));
        v.insert("offered".into(), json!(true));
        assert_eq!(
            view(&v),
            json!({"key": true, "usedUpUntil": "2027-01-01", "keyRefused": false})
        );
        v.insert("used_up_until".into(), json!("<b>"));
        assert!(view(&v)["usedUpUntil"].is_null());
    }

    #[test]
    fn tavilys_pages_are_fixed() {
        assert_eq!(TavilyPage::SignUp.url(), "https://app.tavily.com/");
        assert_eq!(TavilyPage::Terms.url(), "https://tavily.com/terms");
        assert!(serde_json::from_value::<TavilyPage>(json!("https://evil.example")).is_err());
    }
}
