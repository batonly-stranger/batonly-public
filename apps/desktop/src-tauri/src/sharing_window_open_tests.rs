//! #1842: a failed open of the `sharing` window is written to app.log with its reason, and the page still gets its code.
//! (The log file itself is the whole process's one sink, so the test reads the line `sharing_open` writes, not the file.)

use super::*;

/// The line names the step, the code and the reason, one line.
#[test]
fn a_failed_open_writes_one_line_with_the_step_the_code_and_the_reason() {
    let line = open_failed_line(Some("turn_on"), "window_failed", "webview2 could not start");
    assert_eq!(
        line,
        "batonly: the sharing window could not be opened (turn_on): window_failed: webview2 could not start"
    );
    assert!(!line.contains('\n'));
}

/// A name that is not on the list is never written as the page sent it.
#[test]
fn an_unknown_step_is_not_written_as_sent() {
    let line = open_failed_line(None, "unknown_view", "not on the list");
    assert!(line.contains("(?)"), "{line}");
}

/// The page still gets the code it got before (the words on screen come from it).
#[test]
fn the_page_still_gets_its_code() {
    let app = tauri::test::mock_app();
    let err = tauri::async_runtime::block_on(sharing_open(
        app.handle().clone(),
        "no such step".to_owned(),
    ))
    .unwrap_err();
    assert_eq!(err, IpcError::new("unknown_view"));
}
