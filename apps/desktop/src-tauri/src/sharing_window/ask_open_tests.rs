//! C108 (#1869) on #1842's async open: the one-time ask is minted only for a
//! window `open_view` builds, is still there when its page first asks what to
//! show (the page's "ready"), and is gone when the window is not built in
//! time, never says it is ready, or was open already (only brought to the
//! front). Each test's mock app keeps its own ask.

use std::time::Duration;

use tauri::Manager as _;

use super::{Window, ask_now, open_view_within, page_spoke, take_at_once, take_page_ask};

/// Opens `what` on `h`, with the page speaking once the window is there.
fn open_and_speak(
    h: &tauri::AppHandle<tauri::test::MockRuntime>,
    what: &'static str,
) -> Result<(), crate::billing::IpcError> {
    let page = h.clone();
    let h = h.clone();
    tauri::async_runtime::block_on(async move {
        let speak = async move {
            while page.get_webview_window(Window::Sharing.label()).is_none() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            page_spoke(&page);
        };
        let (r, ()) = tokio::join!(
            open_view_within(&h, what, Duration::from_secs(10), Duration::from_secs(10)),
            speak
        );
        r
    })
}

#[test]
fn a_built_and_ready_window_carries_the_ask_once() {
    let _opens = crate::sharing_window::test_opens();
    let app = tauri::test::mock_app();
    let h = app.handle().clone();
    open_and_speak(&h, "turn_on_ask").unwrap();
    let a = ask_now(&h);
    assert!(a.page && a.at_once, "minted for the window this open built");
    // The page's half once (sharing_view), the press's half once (sharing_turn_on).
    assert!(take_page_ask(&h));
    assert!(!take_page_ask(&h));
    assert!(take_at_once(&h));
    assert!(!take_at_once(&h));
}

#[test]
fn a_window_already_open_is_only_brought_to_the_front_and_asks_nothing() {
    let _opens = crate::sharing_window::test_opens();
    let app = tauri::test::mock_app();
    let h = app.handle().clone();
    open_and_speak(&h, "turn_on").unwrap();
    assert!(!ask_now(&h).page);
    // A "Turn sharing on" press while it is open: to the front, no ask.
    let r = tauri::async_runtime::block_on(open_view_within(
        &h,
        "turn_on_ask",
        Duration::from_secs(10),
        Duration::from_millis(1),
    ));
    assert_eq!(r, Ok(()));
    let a = ask_now(&h);
    assert!(!a.page && !a.at_once);
}

#[test]
fn a_window_whose_page_never_speaks_leaves_no_ask() {
    let _opens = crate::sharing_window::test_opens();
    let app = tauri::test::mock_app();
    let h = app.handle().clone();
    let r = tauri::async_runtime::block_on(open_view_within(
        &h,
        "turn_on_ask",
        Duration::from_secs(10),
        Duration::from_millis(100),
    ));
    assert_eq!(r, Err(crate::billing::IpcError::new("window_failed")));
    let a = ask_now(&h);
    assert!(
        !a.page && !a.at_once,
        "a blank window hands nothing to the next one"
    );
}

/// C108 (Randy): an open that finds the window open marks it as brought to
/// the front, once, and mints no ask; a window this open builds is not.
#[test]
fn a_window_only_brought_to_the_front_is_marked_once_and_asks_nothing() {
    let _opens = super::test_opens();
    let app = tauri::test::mock_app();
    let h = app.handle().clone();
    open_and_speak(&h, "turn_on").unwrap();
    assert!(!super::take_fronted(&h), "a new window is not 'fronted'");
    let r = tauri::async_runtime::block_on(open_view_within(
        &h,
        "turn_on_ask",
        Duration::from_secs(10),
        Duration::from_millis(1),
    ));
    assert_eq!(r, Ok(()));
    let a = ask_now(&h);
    assert!(a.fronted && !a.page && !a.at_once);
    assert!(super::take_fronted(&h));
    assert!(!super::take_fronted(&h), "taken once");
}
