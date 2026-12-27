//! The installer's way to close the app (C109, #1943): a named event the app
//! waits on, so the MSI's `stop` step can ask it to stop sharing and end,
//! instead of failing with Windows Installer's error 1722 while sharing is
//! on.
//!
//! Windows only: the MSI and its custom actions are Windows-only, so on
//! another platform this does nothing. The event is created in [`wait`], a
//! thread of its own waits on it for the app's whole life, and when the
//! installer signals it the app stops the connector through its own
//! unelevated update-stop path (which writes the note the installer's
//! `start` step reads, so sharing comes back) and then ends. No new words
//! reach the owner: the app just closes, as the app's own update closes it.

use tauri::AppHandle;

/// The named event the app waits on. The connector's installer step signals
/// the same name (`crates/batonly-connector/src/service/windows.rs`
/// `APP_STOP_EVENT`).
#[cfg_attr(not(windows), allow(dead_code))]
pub const INSTALL_STOP_EVENT: &str = "Local\\ai.batonly.desktop.stop";

/// Hold the event and wait on it for the app's life (Windows). When it is
/// signaled, stop sharing and end the app. A failure to make the event is
/// logged and the app runs without the sign, as the running sign (#1316)
/// does.
#[cfg(windows)]
pub(crate) fn wait<R: tauri::Runtime>(app: &AppHandle<R>) {
    let Ok(event) = batonly_winpipe::NamedEvent::hold(INSTALL_STOP_EVENT) else {
        batonly_core::elog!("batonly: the close-for-install event was not made");
        return;
    };
    let handle = app.clone();
    let _ = std::thread::Builder::new()
        .name("batonly-install-stop".into())
        .spawn(move || {
            if !event.wait() {
                return;
            }
            batonly_core::elog!("batonly: asked to close for an install; stopping sharing");
            // Stop sharing first, through the same path the app's own update
            // uses; only then end, so the installer's `stop` finds nothing
            // running. If the connector cannot be stopped, the app still ends
            // and the installer's `stop` refuses as it does today.
            let host = crate::connector_service::Host::system();
            tauri::async_runtime::block_on(async move {
                let _ = crate::connector_service::stop_if_running(&host).await;
                handle.exit(0);
            });
        });
}

#[cfg(not(windows))]
pub(crate) fn wait<R: tauri::Runtime>(_app: &AppHandle<R>) {}
