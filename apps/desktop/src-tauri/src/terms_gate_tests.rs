//! The beta-terms gate on the commands that widen what friends get, driven
//! without the terms accepted (Randy's finding: deleting
//! `crate::terms::require` from `sharing_six_words_set` or `web_search_add`
//! kept every test green).
//!
//! Each test calls the command as the `sharing` window does, in a mock app
//! whose settings hold no acceptance, and asserts the refusal the code gives
//! (`terms_not_accepted`). It then records the acceptance and asserts the
//! command is no longer refused by the gate (what it answers then is the
//! command's own: there is no connector in a mock app), so a command that
//! refuses for some other reason cannot pass for the gate.
//!
//! The commands that widen by a dialog op and are refused because a start
//! before the terms makes no control client are in `lib.rs`
//! (`before_the_terms_the_widening_commands_have_no_connector`); this file
//! adds `connector_unpair` to them.
//!
//! Two commands send `confirmed: true` and hold no terms gate of their own:
//! - `decide_open_card` (`task.approve`, a Dialog op): reachable only through
//!   an open decision box, which needs the control client (none before the
//!   terms); tested below as refused `no_card`.
//! - `web_search_remove` (`websearch.key.remove`, not in `CONFIRM_POLICY`):
//!   it only takes a key out, which narrows, so it is ungated on purpose
//!   (N10 § 2.3, the comment on the command).

use std::sync::Arc;

use tauri::test::{MockRuntime, mock_app};
use tauri::{App, Manager, WebviewUrl, WebviewWindow, WebviewWindowBuilder};

use crate::approvals::Approvals;

/// A mock app with the approvals state a start before the terms makes (no
/// control client) and a `sharing` window, as the page calls from.
fn app_with_sharing() -> (App<MockRuntime>, WebviewWindow<MockRuntime>) {
    let app = mock_app();
    crate::manage_approvals(&app, true);
    let window = WebviewWindowBuilder::new(&app, "sharing", WebviewUrl::App("index.html".into()))
        .build()
        .expect("a sharing window");
    (app, window)
}

/// Records the acceptance of the current terms in a mock app's settings.
fn accept_terms(app: &App<MockRuntime>) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    app.handle().manage(crate::background::Background::new(
        crate::settings::Store::open(dir.path()),
    ));
    let bg = app.state::<crate::background::Background>();
    let mut recorded = Ok(());
    bg.settings
        .change(|st| recorded = crate::terms::record(st, crate::terms::VERSION));
    recorded.unwrap();
    dir
}

fn ipc_code(e: crate::billing::IpcError) -> String {
    serde_json::to_value(e).unwrap()["code"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// Turning the six-word check off lets whoever holds a link in without the
/// words: refused until the terms are accepted. Turning it on only narrows,
/// so it is not gated (and, with no connector here, ends at `no_connector`).
#[test]
fn six_words_off_refuses_before_the_terms_and_on_is_not_gated() {
    let (app, window) = app_with_sharing();
    let off = || {
        tauri::async_runtime::block_on(crate::six_words::sharing_six_words_set(
            app.handle().clone(),
            window.as_ref().clone(),
            app.state::<Arc<Approvals>>(),
            false,
        ))
        .expect_err("refused")
        .code
    };
    let on = || {
        tauri::async_runtime::block_on(crate::six_words::sharing_six_words_set(
            app.handle().clone(),
            window.as_ref().clone(),
            app.state::<Arc<Approvals>>(),
            true,
        ))
        .expect_err("no connector in a mock app")
        .code
    };
    assert_eq!(off(), "terms_not_accepted");
    assert_eq!(on(), "no_connector", "turning it on is not behind the gate");
    let _dir = accept_terms(&app);
    assert_eq!(off(), "no_connector", "past the gate, no connector here");
}

/// Adding a web-search key starts the connector's calls to Tavily with the
/// owner's key: refused until the terms are accepted, before the key is
/// looked at.
#[test]
fn web_search_add_refuses_before_the_terms() {
    let (app, window) = app_with_sharing();
    let add = || {
        let args = serde_json::from_value(serde_json::json!({"key": "tvly-not-a-real-key"}))
            .expect("the arguments");
        let r = tauri::async_runtime::block_on(crate::web_search::web_search_add(
            window.as_ref().clone(),
            app.handle().clone(),
            app.state::<Arc<Approvals>>(),
            args,
        ));
        ipc_code(r.expect_err("refused"))
    };
    assert_eq!(add(), "terms_not_accepted");
    let _dir = accept_terms(&app);
    assert_ne!(add(), "terms_not_accepted", "still refused by the gate");
}

/// `connector_unpair` (`peer.remove`, a Dialog op) takes `AppHandle` (the
/// real runtime), so a mock app cannot call it: its source is read instead.
/// Its first act is the control client, which a start before the terms does
/// not make (`lib.rs`'s test of that), and the dialog comes after it.
#[test]
fn connector_unpair_takes_the_client_before_it_asks() {
    let source = include_str!("sharer.rs");
    let rest = &source[source.find("pub async fn connector_unpair(").unwrap()..];
    let body = &rest[..rest.find("\n}\n").unwrap()];
    let client = body.find("client(&state)?").expect("the client");
    let ask = body.find("confirm::ask").expect("the dialog");
    assert!(client < ask);
}

/// `decide_open_card` (`task.approve` with `confirmed: true`, a Dialog op)
/// holds no `terms::require` of its own. Before the terms nothing can open
/// the decision box (`card_box_open` needs the control client, which a start
/// before the terms does not make), so a "Pass to my agent" yes finds no
/// card: refused `no_card`, and nothing is sent.
#[test]
fn decide_open_card_finds_no_card_before_the_terms() {
    let (app, _sharing) = app_with_sharing();
    app.manage(crate::card_box::CardBox::default());
    let decide = WebviewWindowBuilder::new(&app, "decide", WebviewUrl::App("index.html".into()))
        .build()
        .expect("a decide window");
    for yes in [true, false] {
        let e = tauri::async_runtime::block_on(crate::card_box::decide_open_card(
            decide.as_ref().clone(),
            app.state::<Arc<Approvals>>(),
            app.state::<crate::card_box::CardBox>(),
            yes,
        ))
        .expect_err("no card is open");
        assert_eq!(e.code, "no_card");
    }
}
