//! C44 part 3a: the `sharing` window opens by itself only the first time,
//! and there is only ever one.

use serde_json::{Value, json};
use tauri::Manager as _;

use super::first;
use crate::settings::Store;
use crate::windows::Window;

#[test]
fn the_window_opens_by_itself_only_the_first_time() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path());
    assert!(
        first(&store, true),
        "the first working agent, nobody let in"
    );
    // The owner closed it; the same run finds the agent again.
    assert!(!first(&store, true));
    // A second start reads the mark back.
    assert!(!first(&Store::open(dir.path()), true));
    assert!(Store::open(dir.path()).get().sharing_opened_once);
}

#[test]
fn a_window_that_could_not_open_does_not_use_up_the_first_time() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path());
    assert!(first(&store, true));
    super::not_opened(&store);
    assert!(!Store::open(dir.path()).get().sharing_opened_once);
    assert!(first(&Store::open(dir.path()), true), "tried again");
}

#[test]
fn someone_already_let_in_uses_up_the_first_time() {
    let dir = tempfile::tempdir().unwrap();
    assert!(!first(&Store::open(dir.path()), false));
    // Everyone was later removed: still no window by itself.
    assert!(!first(&Store::open(dir.path()), true));
}

#[test]
fn a_run_that_never_asks_keeps_the_first_time() {
    // An owner who only uses a friend's agent has no working agent here, so
    // `main` never asks, and nothing is marked or written.
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path());
    assert!(!store.get().sharing_opened_once);
    assert!(!dir.path().join(crate::settings::FILE).exists());
}

#[test]
fn a_second_press_brings_the_one_window_to_the_front() {
    let _opens = crate::sharing_window::test_opens();
    let app = tauri::test::mock_app();
    let h = app.handle().clone();
    crate::sharing_window::open_now(&h, "key").unwrap();
    crate::sharing_window::open_now(&h, "key").unwrap();
    let open: Vec<String> = app.webview_windows().into_keys().collect();
    assert_eq!(open, [Window::Sharing.label().to_owned()]);
}

/// `main` only: Tauri refuses `sharing` and `decide` (capability files);
/// the command's own label check stands behind that.
#[test]
fn only_main_may_ask() {
    use tauri::test::{INVOKE_KEY, MockRuntime, get_ipc_response, mock_builder};
    use tauri::webview::InvokeRequest;

    let context: tauri::Context<MockRuntime> = tauri::generate_context!(test = true);
    let app = mock_builder()
        .invoke_handler(tauri::generate_handler![super::sharing_open_first])
        .build(context)
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    app.manage(crate::background::Background::new(Store::open(dir.path())));
    for window in [Window::Sharing, Window::Decide] {
        let w =
            tauri::WebviewWindowBuilder::new(&app, window.label(), tauri::WebviewUrl::default())
                .build()
                .unwrap();
        let got: Value = get_ipc_response(
            &w,
            InvokeRequest {
                cmd: "sharing_open_first".into(),
                callback: tauri::ipc::CallbackFn(0),
                error: tauri::ipc::CallbackFn(1),
                url: if cfg!(windows) {
                    "http://tauri.localhost"
                } else {
                    "tauri://localhost"
                }
                .parse()
                .unwrap(),
                body: tauri::ipc::InvokeBody::Json(json!({ "nobody": true })),
                headers: tauri::http::HeaderMap::default(),
                invoke_key: INVOKE_KEY.into(),
            },
        )
        .expect_err("only main may ask");
        // Tauri refuses it by the capability files before the label check.
        let refusal = got.as_str().unwrap_or_default();
        assert!(
            refusal.starts_with("sharing_open_first not allowed on window"),
            "{}: {got}",
            window.label()
        );
    }
    assert!(
        !Store::open(dir.path()).get().sharing_opened_once,
        "a refused call marks nothing"
    );
}

/// From `main`: the window opened and the first time is used up, or it
/// could not open (before "offer" is in `sharing_window::SHOWS`, C44 part 1)
/// and the first time is kept. Never used up with no window.
#[test]
fn the_first_time_is_used_up_only_with_a_window_open() {
    use tauri::test::{INVOKE_KEY, MockRuntime, get_ipc_response, mock_builder};
    use tauri::webview::InvokeRequest;

    let _opens = crate::sharing_window::test_opens();

    let context: tauri::Context<MockRuntime> = tauri::generate_context!(test = true);
    let app = mock_builder()
        .invoke_handler(tauri::generate_handler![super::sharing_open_first])
        .build(context)
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    app.manage(crate::background::Background::new(Store::open(dir.path())));
    let main =
        tauri::WebviewWindowBuilder::new(&app, Window::Main.label(), tauri::WebviewUrl::default())
            .build()
            .unwrap();
    // The sharing page says it is ready (#1842), as a real one does when it opens.
    let page = app.handle().clone();
    let speaks = std::thread::spawn(move || {
        for _ in 0..500 {
            if page.get_webview_window(Window::Sharing.label()).is_some() {
                crate::sharing_window::page_spoke(&page);
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    });
    let got = get_ipc_response(
        &main,
        InvokeRequest {
            cmd: "sharing_open_first".into(),
            callback: tauri::ipc::CallbackFn(0),
            error: tauri::ipc::CallbackFn(1),
            url: if cfg!(windows) {
                "http://tauri.localhost"
            } else {
                "tauri://localhost"
            }
            .parse()
            .unwrap(),
            body: tauri::ipc::InvokeBody::Json(json!({ "nobody": true })),
            headers: tauri::http::HeaderMap::default(),
            invoke_key: INVOKE_KEY.into(),
        },
    );
    speaks.join().unwrap();
    let marked = Store::open(dir.path()).get().sharing_opened_once;
    let window = app.get_webview_window(Window::Sharing.label()).is_some();
    match got {
        Ok(body) => {
            assert!(body.deserialize::<bool>().unwrap());
            assert!(marked && window);
        }
        Err(e) => {
            assert_eq!(e["code"], "unknown_view", "{e}");
            assert!(!marked && !window);
        }
    }
}
