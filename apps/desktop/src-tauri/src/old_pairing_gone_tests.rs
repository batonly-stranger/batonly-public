//! C60 (#1461): the six old pairing commands are gone, and none of them can
//! be called from any window. No screen called them since C44 part 2; a link
//! is made in the `sharing` window now (`offer_invite_copy`). What stays of
//! `sharer_pair.rs` (the start clean-up, the own-link check and the
//! withdrawal on close, update and exit) is still wired.

use crate::app_commands::APP_COMMANDS;
use crate::windows::Window;
use serde_json::Value;
use tauri::test::{INVOKE_KEY, MockRuntime, get_ipc_response, mock_builder};
use tauri::webview::InvokeRequest;
use tauri::{WebviewUrl, WebviewWindowBuilder};

/// The six commands C60 removed.
const GONE: [&str; 6] = [
    "sharer_grant",
    "sharer_grant_choices",
    "sharer_pair_cancel",
    "sharer_pair_decide",
    "sharer_pair_invite",
    "sharer_pair_state",
];

fn src_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

/// Every file under `dir` whose name ends with one of `ends`, with its text.
fn files(dir: &std::path::Path, ends: &[&str]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            if p.is_dir() {
                stack.push(p);
            } else if ends.iter().any(|x| name.ends_with(x)) {
                out.push((
                    p.display().to_string(),
                    std::fs::read_to_string(&p).unwrap(),
                ));
            }
        }
    }
    out
}

/// The production part of a Rust file: everything above its tests.
fn production(src: &str) -> &str {
    src.find("#[cfg(test)]\nmod tests")
        .map_or(src, |i| &src[..i])
}

/// A mock app with the real capability files and app manifest, whose
/// commands all answer "ran": what is refused is refused by Tauri's check.
fn app_with_real_capabilities() -> tauri::App<MockRuntime> {
    let context: tauri::Context<MockRuntime> = tauri::generate_context!(test = true);
    mock_builder()
        .invoke_handler(|invoke| {
            invoke.resolver.resolve("ran");
            true
        })
        .build(context)
        .unwrap()
}

fn call(view: &tauri::WebviewWindow<MockRuntime>, cmd: &str) -> Result<String, Value> {
    get_ipc_response(
        view,
        InvokeRequest {
            cmd: cmd.into(),
            callback: tauri::ipc::CallbackFn(0),
            error: tauri::ipc::CallbackFn(1),
            url: if cfg!(windows) {
                "http://tauri.localhost"
            } else {
                "tauri://localhost"
            }
            .parse()
            .unwrap(),
            body: tauri::ipc::InvokeBody::default(),
            headers: tauri::http::HeaderMap::default(),
            invoke_key: INVOKE_KEY.into(),
        },
    )
    .map(|b| b.deserialize::<String>().unwrap())
}

/// Tauri itself refuses each of the six in every window, with the real
/// capability files, while the start clean-up that stays still reaches
/// `main` (so the refusal is the permission, not a broken mock).
#[test]
fn tauri_refuses_the_six_in_every_window() {
    let app = app_with_real_capabilities();
    for w in Window::ALL {
        let view = WebviewWindowBuilder::new(&app, w.label(), WebviewUrl::default())
            .build()
            .unwrap();
        for name in GONE {
            let got = call(&view, name);
            assert!(
                matches!(&got, Err(Value::String(e)) if e.contains("not allowed")),
                "{name} from {}: {got:?}",
                w.label()
            );
        }
        let kept = call(&view, "sharer_pair_clear_left_over");
        assert_eq!(kept.is_ok(), w == Window::Main, "{}: {kept:?}", w.label());
    }
}

/// None of the six is registered, listed, granted or defined any more.
#[test]
fn the_six_are_not_registered_listed_granted_or_defined() {
    let lib = include_str!("lib.rs");
    let handler = lib
        .split("invoke_handler(tauri::generate_handler![")
        .nth(1)
        .and_then(|s| s.split("])").next())
        .expect("generate_handler! in lib.rs");
    let caps = files(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("capabilities"),
        &[".json"],
    );
    // main, sharing and decide at least.
    assert!(caps.len() >= 3, "{} capability files", caps.len());
    let rust = files(&src_dir(), &[".rs"]);
    for name in GONE {
        assert!(!APP_COMMANDS.contains(&name), "{name} in app_commands.rs");
        assert!(
            !handler.contains(&format!("::{name},")),
            "{name} in generate_handler!"
        );
        let permission = format!("\"allow-{}\"", name.replace('_', "-"));
        for (path, text) in &caps {
            assert!(!text.contains(&permission), "{name} granted in {path}");
        }
        let defined = format!("fn {name}(");
        for (path, text) in &rust {
            assert!(!text.contains(&defined), "{name} defined in {path}");
        }
    }
    // The one command of the file that stays.
    assert!(APP_COMMANDS.contains(&"sharer_pair_clear_left_over"));
}

/// Nothing in the app opens a pairing as the sharer or decides one from the
/// old screen any more: `pair.invite` and `pair.decide` are sent by no
/// production code, and the invitation record is built nowhere outside the
/// tests.
#[test]
fn nothing_opens_or_decides_an_invitation_as_the_sharer() {
    for (path, text) in files(&src_dir(), &[".rs"]) {
        if path.ends_with("tests.rs") {
            continue;
        }
        let p = production(&text);
        for op in ["\"pair.invite\"", "\"pair.decide\""] {
            assert!(!p.contains(op), "{op} sent in {path}");
        }
        assert!(!p.contains("Some(Own {"), "the record is built in {path}");
    }
}

/// The front end names none of the six, outside its tests.
#[test]
fn the_front_end_calls_none_of_the_six() {
    let front = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("src");
    let all = files(&front, &[".ts", ".svelte"]);
    assert!(all.iter().any(|(p, _)| p.ends_with("api.ts")));
    for (path, text) in all {
        if path.contains(".test.") {
            continue;
        }
        for name in GONE {
            assert!(!text.contains(&format!("\"{name}\"")), "{name} in {path}");
        }
        for wrapper in [
            "sharerGrant(",
            "sharerGrantChoices",
            "sharerPairCancel",
            "sharerPairDecide",
            "sharerPairInvite",
            "sharerPairState",
            "SharerGrantChoice",
        ] {
            assert!(!text.contains(wrapper), "{wrapper} in {path}");
        }
    }
}

/// What C60 keeps of `sharer_pair.rs` is still called: the start clean-up,
/// the own-link check (the `batonly://` handler and the join screen) and the
/// withdrawal on close, update install and exit.
#[test]
fn what_stays_is_still_wired() {
    let lib = include_str!("lib.rs");
    assert!(lib.contains("sharer_pair::end_left_over_at_start();"));
    assert!(lib.contains("sharer_pair::sharer_pair_clear_left_over,"));
    assert!(lib.contains("sharer_pair::is_own_link(link)"));
    assert!(lib.contains("sharer_pair::withdraw_on_exit(app)"));
    assert!(include_str!("deep_link.rs").contains("crate::sharer_pair::is_own_link(&link)"));
    assert!(include_str!("background.rs").contains("crate::sharer_pair::withdraw_on_close(app)"));
    assert!(
        include_str!("updates.rs")
            .contains("crate::sharer_pair::withdraw_before_update(app, install)")
    );
}
