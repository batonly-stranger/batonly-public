//! After "Take sharing off this computer" the small `sharing` window is closed, whatever it shows.

use super::*;

/// A successful removal finds the open window and closes it. The mock runtime
/// removes a destroyed window only when an event loop runs, so that `destroy`
/// is called is pinned by the next test.
#[test]
fn an_open_sharing_window_is_closed_after_a_removal() {
    let app = tauri::test::mock_app();
    let h = app.handle().clone();
    windows::open(&h, Window::Sharing, TITLE, SIZE).unwrap();
    assert!(close_after_sharing_removed(&h, &Ok::<(), ()>(())));
}

/// A failed removal leaves the window as it is.
#[test]
fn a_failed_removal_leaves_the_window() {
    let app = tauri::test::mock_app();
    let h = app.handle().clone();
    windows::open(&h, Window::Sharing, TITLE, SIZE).unwrap();
    assert!(!close_after_sharing_removed(&h, &Err::<(), _>("failed")));
    assert!(h.get_webview_window(Window::Sharing.label()).is_some());
}

/// With no window open nothing happens.
#[test]
fn no_window_means_nothing_to_close() {
    let app = tauri::test::mock_app();
    assert!(!close_after_sharing_removed(
        app.handle(),
        &Ok::<(), ()>(())
    ));
}

/// `connector_remove` hands its answer to the helper before it republishes.
#[test]
fn connector_remove_calls_the_helper() {
    let source = include_str!("connector_service.rs");
    let rest = &source[source.find("pub async fn connector_remove(").unwrap()..];
    let body = &rest[..rest.find("\n}\n").unwrap()];
    let close = body.find("close_after_sharing_removed(&app, &r)").unwrap();
    assert!(close > body.find("remove(&Host::system())").unwrap());
}

/// The helper calls `destroy` on the window it found, after the `Err` check.
#[test]
fn the_helper_destroys_the_window_only_after_the_ok_check() {
    let source = include_str!("sharing_window.rs");
    let rest = &source[source
        .find("pub(crate) fn close_after_sharing_removed")
        .unwrap()..];
    let body = &rest[..rest.find("\n}\n").unwrap()];
    let gate = body.find("removed.is_err()").unwrap();
    assert!(body.find("w.destroy()").unwrap() > gate);
}
