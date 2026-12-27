//! C44 (#1445, Dee's rule of 15 Dec): the `sharing` window opens by itself
//! on "What should your agent offer?" only the first time Batonly finds a
//! working agent while nobody has access. The flag is kept in the app's
//! settings ([`crate::settings::Settings::sharing_opened_once`]), so a
//! second start, or an owner who closed the window, gets no window by
//! itself; the press on "What your agent offers" opens it any time
//! (`sharing_open`). An owner who only uses a friend's agent has no working
//! agent here, so `main` never asks.
//!
//! The page says whether anybody has access (`connector_peers`): a hacked
//! `main` could get the window opened, which `sharing_open` already lets it
//! do; nothing here widens (N10).

use tauri::{AppHandle, Manager, Runtime, Webview};

use crate::billing::IpcError;
use crate::settings::Store;
use crate::windows::{self, Window};

/// Whether the window opens by itself now: only while the flag is unset and
/// `nobody` has access. The first time passes either way, so it is set in
/// both cases and saved (off the UI thread). A save that fails leaves it set
/// for this run; the next start may then open the window once more.
pub(crate) fn first(store: &Store, nobody: bool) -> bool {
    let mut was = true;
    store.change(|s| {
        was = s.sharing_opened_once;
        s.sharing_opened_once = true;
    });
    if !was && let Err(e) = store.persist() {
        batonly_core::elog!("batonly: the first-open mark was not saved: {e}");
    }
    !was && nobody
}

/// The window [`first`] said to open could not be opened: the first time
/// is not used up, so the next find tries again.
pub(crate) fn not_opened(store: &Store) {
    store.change(|s| s.sharing_opened_once = false);
    if let Err(e) = store.persist() {
        batonly_core::elog!("batonly: the first-open mark was not taken back: {e}");
    }
}

/// `main` found a working agent (sharing runs): opens `sharing` on the
/// offer screen if this is the first time and `nobody` has access. Answers
/// whether it opened. `main` only.
///
/// # Errors
///
/// `wrong_window`, `internal`, and `sharing_open`'s `unknown_view` or
/// `window_failed`.
#[tauri::command]
pub async fn sharing_open_first<R: Runtime>(
    webview: Webview<R>,
    app: AppHandle<R>,
    nobody: bool,
) -> Result<bool, IpcError> {
    windows::require(&webview, Window::Main)?;
    let handle = app.clone();
    let open = tauri::async_runtime::spawn_blocking(move || {
        first(
            &handle.state::<crate::background::Background>().settings,
            nobody,
        )
    })
    .await
    .map_err(|_| IpcError::internal())?;
    if !open {
        return Ok(false);
    }
    if let Err(e) = crate::sharing_window::open_view(&app, "offer").await {
        let _ = tauri::async_runtime::spawn_blocking(move || {
            not_opened(&app.state::<crate::background::Background>().settings);
        })
        .await;
        return Err(e);
    }
    Ok(true)
}

#[cfg(test)]
mod tests;
