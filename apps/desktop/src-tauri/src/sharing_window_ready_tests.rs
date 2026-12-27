//! #1842 (Tess, Windows 11: a white `sharing` window that never painted): the window is opened from an async
//! command, never on the main thread in a synchronous one (Tauri 2: that deadlocks on Windows), and a window whose
//! page does not say it is ready in time is closed and answered `window_failed`, so the main window shows its box.

use super::*;

/// Compiles only while `sharing_open` is async: a synchronous command answers a `Result`, not a future.
#[test]
fn sharing_open_is_an_async_command() {
    fn a_future<F: std::future::Future>(f: F) -> F {
        f
    }
    let app = tauri::test::mock_app();
    // Made and dropped, never run.
    drop(a_future(sharing_open(
        app.handle().clone(),
        "key".to_owned(),
    )));
    drop(a_future(open_view(app.handle(), "key")));
}

/// What opens a window: a synchronous `#[tauri::command]` may call none of these (Tauri 2,
/// `WebviewWindowBuilder::new`, "Known issues": a synchronous command that builds a window deadlocks on Windows).
const OPENS_A_WINDOW: &[&str] = &[
    "windows::open(",
    "open_view(",
    "open_window(",
    "open_now(",
    "open_for(",
    "main_window(",
    "sharing_open(",
    "card_box_open(",
    "WebviewWindowBuilder",
    "WindowBuilder",
    "WebviewBuilder",
];

/// The app's Rust sources outside the tests, by name.
fn sources() -> Vec<(String, String)> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut out = Vec::new();
    let mut stack = vec![dir];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == "rs") && !name.ends_with("tests.rs") {
                let s = std::fs::read_to_string(&p).unwrap();
                let end = s.find("#[cfg(test)]\nmod tests").unwrap_or(s.len());
                out.push((p.display().to_string(), s[..end].to_owned()));
            }
        }
    }
    out
}

/// Every synchronous command's body, `(file, fn line, body)`: from its `fn` line to the first line that is `}`.
fn sync_commands() -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for (name, src) in sources() {
        for chunk in src.split("#[tauri::command]").skip(1) {
            let Some(fn_at) = chunk.find("fn ") else {
                continue;
            };
            let line_start = chunk[..fn_at].rfind('\n').map_or(0, |i| i + 1);
            let line_end = chunk[fn_at..].find('\n').map_or(chunk.len(), |i| fn_at + i);
            let line = chunk[line_start..line_end].trim().to_owned();
            if line.contains("async fn") {
                continue;
            }
            let body_end = chunk[fn_at..]
                .find("\n}")
                .map_or(chunk.len(), |i| fn_at + i);
            out.push((name.clone(), line, chunk[fn_at..body_end].to_owned()));
        }
    }
    out
}

/// No synchronous command builds or opens a window; the ones that do are async (`sharing_open`, `sharing_open_first`,
/// `card_box_open`).
#[test]
fn no_synchronous_command_opens_a_window() {
    let commands = sync_commands();
    assert!(
        commands
            .iter()
            .any(|(_, line, _)| line.contains("fn sharing_close")),
        "the reading finds the synchronous commands"
    );
    for (file, line, body) in &commands {
        for opens in OPENS_A_WINDOW {
            assert!(
                !body.contains(opens),
                "{file}: `{line}` is synchronous and calls {opens}"
            );
        }
    }
}

/// A window whose page never asks what to show is answered `window_failed` (the main window's box). That it is also
/// closed is left to a run of the app: the mock runtime removes a destroyed window only when an event loop runs.
#[test]
fn a_window_whose_page_never_speaks_is_a_failed_open() {
    let _opens = crate::sharing_window::test_opens();
    let app = tauri::test::mock_app();
    let h = app.handle().clone();
    let r = tauri::async_runtime::block_on(open_view_within(
        &h,
        "turn_on",
        Duration::from_secs(10),
        Duration::from_millis(100),
    ));
    assert_eq!(r, Err(IpcError::new("window_failed")));
}

/// A page that asks what to show in time: the open passes, and a second press only brings the window to the front
/// (it does not wait for a page again).
#[test]
fn a_page_that_speaks_in_time_opens_and_a_second_press_does_not_wait() {
    let _opens = crate::sharing_window::test_opens();
    let app = tauri::test::mock_app();
    let h = app.handle().clone();
    let page = h.clone();
    let r = tauri::async_runtime::block_on(async move {
        let speak = async move {
            while page.get_webview_window(Window::Sharing.label()).is_none() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            page_spoke(&page);
        };
        let (r, ()) = tokio::join!(
            open_view_within(
                &h,
                "turn_on",
                Duration::from_secs(10),
                Duration::from_secs(10)
            ),
            speak
        );
        r.and(
            open_view_within(
                &h,
                "turn_on",
                Duration::from_secs(10),
                Duration::from_millis(1),
            )
            .await,
        )
    });
    assert_eq!(r, Ok(()));
}

/// The step lines name the window and the step, on one line.
#[test]
fn a_step_line_names_the_window_and_the_step() {
    assert_eq!(
        windows::step_line("sharing", "page loaded"),
        "batonly: window sharing: page loaded"
    );
}
