//! The owner's notices about friends' cards (C16 part 4, #1417), in the
//! main window: "Check again" when Batonly couldn't check what AI models
//! cost (`friends_route_unset`), and the OpenRouter page a key notice's
//! button opens (`friends_key_failed`). The notices themselves come from
//! the connector's status warnings (`connector_status`); "Add a new key"
//! opens the key box's Change form (`sharing_open`).
//!
//! Both commands are `main`'s alone: each checks the caller's label first,
//! and `main.json` alone grants them. Neither takes anything from the page
//! but the name of a page on a closed list.

use tauri::{Manager as _, Runtime, Webview};
use tauri_plugin_opener::OpenerExt as _;

use crate::billing::IpcError;
use crate::windows::{self, Window};

/// The pages a key notice's button opens, and nothing else: "Add credit",
/// "Raise the limit" and "Open OpenRouter" (Bob, 15 Dec).
pub(crate) const PAGES: &[(&str, &str)] = &[
    ("credits", crate::billing::SETTINGS_PAGE),
    ("keys", crate::sharing_window::OPENROUTER_KEYS_PAGE),
    ("openrouter", "https://openrouter.ai"),
];

/// Open one of [`PAGES`] in the system browser. `main` only.
///
/// # Errors
///
/// `wrong_window`, `unknown_page`, or `open_failed` (with `url`).
// Tauri commands receive owned arguments by design.
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub fn friends_open_page<R: Runtime>(webview: Webview<R>, page: String) -> Result<(), IpcError> {
    windows::require(&webview, Window::Main)?;
    let Some((_, url)) = PAGES.iter().find(|(p, _)| *p == page) else {
        return Err(IpcError::new("unknown_page"));
    };
    webview
        .app_handle()
        .opener()
        .open_url(*url, None::<&str>)
        .map_err(|_| IpcError::new("open_failed").with("url", *url))
}

/// "Check again" (`friends.check`): the connector reads OpenRouter's lists
/// again now. `main` only, behind the terms gate. The answer is
/// `{route_set}`; the notice itself goes with the next
/// `connector-status-updated`.
///
/// # Errors
///
/// `wrong_window`, `terms_not_accepted`, `no_connector`, the connector's
/// refusals (`friends_check_busy`, `friends_check_too_soon
/// {retry_after_s}`, `friends_not_served`), or why it could not be asked.
// Tauri commands receive owned arguments by design.
#[allow(clippy::needless_pass_by_value)]
#[cfg(any(unix, windows))]
#[tauri::command]
pub async fn friends_check_again(
    webview: Webview,
    state: tauri::State<'_, std::sync::Arc<crate::approvals::Approvals>>,
) -> Result<serde_json::Value, crate::approvals::DecideError> {
    windows::require(&webview, Window::Main)?;
    crate::terms::require(webview.app_handle())
        .map_err(|_| crate::approvals::DecideError::code("terms_not_accepted"))?;
    match state.control() {
        Some(c) => c.friends_check().await,
        None => Err(crate::approvals::DecideError::code("no_connector")),
    }
}

/// "Check again": no control socket or pipe on this platform.
#[cfg(not(any(unix, windows)))]
#[tauri::command]
pub async fn friends_check_again() -> Result<serde_json::Value, crate::approvals::DecideError> {
    Err(crate::approvals::DecideError::code(
        "control_path_unavailable",
    ))
}

#[cfg(test)]
mod tests;
