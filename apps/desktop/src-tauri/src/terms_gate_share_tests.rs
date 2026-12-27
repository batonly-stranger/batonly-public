//! (File name ends in `tests.rs`, so `windows/tests.rs`'s scans of the app's
//! sources skip it, as they skip every test file: this file makes a mock
//! `sharing` window, which those scans allow only in `windows.rs`, and its
//! test names must not start with a scanned command's name.)
//!
//! The beta-terms gate on the commands that create or start sharing, and on
//! the commands the `Unavailable` backend refuses before the terms (the gaps
//! `terms_gate_tests.rs`, #1659, listed).
//!
//! **No `terms::require` guards `unpair_peer`, `confirm_peer`, `pair_decide`,
//! `reverify_decide` or `relay_erase`.** They are protected only because setup
//! installs the `Unavailable` backend before the terms are accepted, and that
//! backend refuses what they end in. Of them only `unpair_peer` and
//! `confirm_peer` are called by the tests below; `pair_decide`,
//! `reverify_decide` and `relay_erase` take the real runtime's `AppHandle`, so
//! the tests call the backend methods (and `erase_with_dialog`) they end in,
//! not the commands. The "revert" for these five is `Unavailable` allowing
//! the call, or setup not installing it: there is no gate to delete.
//!
//! Three kinds of check, each named in its doc comment:
//! - **behaviour**, for a command generic over the runtime (`share_key_save`):
//!   called in a mock app with no acceptance, it refuses `terms_not_accepted`;
//!   with the acceptance recorded it does not;
//! - **the `Unavailable` backend**: what a start before the terms installs
//!   ([`crate::Unavailable`]) refuses each command that ends in an unpair,
//!   a re-check, a pairing answer, a re-verification answer or the relay
//!   erase, and gives them nothing to ask a dialog about;
//! - **source**, for the commands that take the real runtime's `AppHandle`
//!   (a mock app cannot call them): each starts with the gate, before any
//!   other statement, so no work, dialog or file is reached first.

use std::sync::{Arc, Mutex};

use batonly_client::backend::AppBackend;
use tauri::test::{MockRuntime, mock_app};
use tauri::{App, Manager, WebviewUrl, WebviewWindowBuilder};

use crate::AppState;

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

fn unavailable() -> Arc<dyn AppBackend> {
    Arc::new(crate::Unavailable(
        "Accept the beta terms to use Batonly.".to_owned(),
        None,
    ))
}

/// Behaviour. `share_key_save` writes the model key into the shared setup:
/// refused until the terms are accepted, before the key is looked at.
///
/// After the acceptance the key is `"two words"`, which fails the format check
/// (`share_key_bad_format`) before the key check and before any file is written, so the test cannot
/// change a developer's connector key or config whatever is installed on the
/// machine. (`locate()` only reads: the environment, the home folder, the
/// service unit.) The format check is asserted to refuse this key, and the
/// answer is asserted not to be a save.
#[test]
fn terms_gate_key_save_refuses_before_the_terms() {
    use batonly_connector::starter_key::{Problem, check_model_key};
    // The key the second call sends can never get to a write.
    assert_eq!(check_model_key("two words"), Err(Problem::BadFormat));
    // Proof that no path is touched: the save logic itself, given a set-up
    // connector folder (a tempdir) inside a home (the same tempdir), refuses
    // the key and leaves the folder empty.
    let place_dir = tempfile::tempdir().unwrap();
    let place = crate::share_setup::Place {
        dir: place_dir.path().to_path_buf(),
        set_up: true,
        home: Some(place_dir.path().to_path_buf()),
    };
    // The key check (OpenRouter's, over the network) must not be reached.
    let asked = std::sync::atomic::AtomicBool::new(false);
    let refused = tauri::async_runtime::block_on(crate::share_setup::key_save(
        place,
        zeroize::Zeroizing::new("two words".to_owned()),
        |_key| {
            asked.store(true, std::sync::atomic::Ordering::SeqCst);
            async { crate::share_setup::Accepts::Unknown }
        },
    ));
    assert!(
        !asked.load(std::sync::atomic::Ordering::SeqCst),
        "a bad key was sent to be checked"
    );
    assert_eq!(
        serde_json::to_value(refused.unwrap_err()).unwrap()["code"],
        "share_key_bad_format"
    );
    assert_eq!(
        std::fs::read_dir(place_dir.path()).unwrap().count(),
        0,
        "a bad key wrote a file"
    );
    let app = mock_app();
    let window = WebviewWindowBuilder::new(&app, "sharing", WebviewUrl::App("index.html".into()))
        .build()
        .expect("a sharing window");
    let save = |key: &str| {
        let args =
            serde_json::from_value(serde_json::json!({ "key": key })).expect("the arguments");
        tauri::async_runtime::block_on(crate::share_setup::share_key_save(
            window.as_ref().clone(),
            app.handle().clone(),
            args,
        ))
    };
    let code = |r: Result<serde_json::Value, crate::billing::IpcError>| {
        serde_json::to_value(r.expect_err("refused")).unwrap()["code"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(code(save("sk-not-a-real-key")), "terms_not_accepted");
    let _dir = accept_terms(&app);
    // Past the gate: what the answer is depends on the machine (`no_connector`
    // with none set up here, `share_key_bad_format` with one), never a save.
    let after = save("two words");
    assert_ne!(
        serde_json::to_value(after.as_ref().expect_err("a bad key is never saved")).unwrap()["code"],
        "terms_not_accepted",
        "still refused by the gate"
    );
}

/// The `Unavailable` backend, called through the two commands a mock app can
/// reach (`unpair_peer`, `confirm_peer`): each refuses, and the refused
/// `unpair_peer` leaves the device's kept draft in place. These two commands
/// hold no `terms::require`; only the backend protects them.
#[test]
fn before_the_terms_unpair_and_recheck_are_refused_by_the_backend() {
    let app = mock_app();
    let dir = tempfile::tempdir().unwrap();
    app.manage(AppState {
        backend: unavailable(),
        backend_kind: "relay",
        results: crate::Results {
            dir: None,
            unsaved: None,
            note: None,
        },
        picked: Mutex::new(crate::attach::Picked::default()),
    });
    let kept = Arc::new(crate::kept::Kept::open(dir.path()));
    let draft = format!("{}dev-b/agent", crate::kept::DRAFT_PREFIX);
    kept.set(&draft, Some("{}".to_owned()), 1).unwrap();
    app.manage(Arc::clone(&kept));
    let unpair = tauri::async_runtime::block_on(crate::unpair_peer(
        app.state::<AppState>(),
        app.state::<Arc<crate::kept::Kept>>(),
        "dev-b".to_owned(),
    ));
    assert_eq!(
        unpair.unwrap_err(),
        "Unpairing isn't available in this mode."
    );
    assert!(
        kept.values().contains_key(&draft),
        "a refused unpair took the draft"
    );
    let recheck = tauri::async_runtime::block_on(crate::confirm_peer(
        app.state::<AppState>(),
        "dev-b".to_owned(),
    ));
    assert_eq!(
        recheck.unwrap_err(),
        "Re-checking a safety code isn't available in this mode."
    );
}

/// The `Unavailable` backend, for the commands that take the real runtime's
/// `AppHandle` (`pair_decide`, `reverify_decide`) or go through a dialog
/// helper (`relay_erase`): what each ends in is refused, and the state that
/// builds their question is empty, so no dialog can open first.
#[test]
fn before_the_terms_the_backend_refuses_the_answers_and_the_erase() {
    let backend = unavailable();
    assert!(backend.pairing().is_none(), "no pairing to ask about");
    assert_eq!(backend.reverifications().unwrap(), []);
    assert!(backend.pair_decide(1, "dev-b", true).is_err());
    assert!(backend.reverify_decide("dev-b", "s", true).is_err());
    // The relay erase: refused at the look, so nothing is asked.
    let asked = Mutex::new(0_u32);
    let r = tauri::async_runtime::block_on(crate::relay_erase::erase_with_dialog(
        &backend,
        "plan".to_owned(),
        |_| {},
        |_q| {
            *asked.lock().unwrap() += 1;
            async { crate::confirm::Answer::Yes }
        },
    ));
    assert!(r.is_err());
    assert_eq!(*asked.lock().unwrap(), 0, "a dialog opened");
}

/// Source. Setup installs that backend, and nothing else, when the terms are
/// not accepted: the branch has one backend, built from `Unavailable` exactly
/// as written below, handed to the one `AppState` it makes, and no other
/// `Arc::new`, `relay_on`, `mock_on` or second `backend` before the return, so
/// a real backend built after it, under any helper's name, changes the text and
/// fails here. This is the only protection `unpair_peer`, `confirm_peer`,
/// `pair_decide`, `reverify_decide` and `relay_erase` have.
#[test]
fn setup_installs_the_unavailable_backend_before_the_terms() {
    let source = include_str!("lib.rs");
    let code = source.split("\nmod tests {").next().unwrap();
    let branch = code
        .split("if !terms::are_accepted(&handle) {")
        .nth(1)
        .and_then(|s| s.split("return Ok(());").next())
        .expect("setup's branch for unaccepted terms");
    let squashed: String = branch.split_whitespace().collect();
    let expected: String = r#"
        let backend: Arc<dyn AppBackend> = Arc::new(Unavailable(
            "Accept the beta terms to use Batonly.".to_owned(),
            None,
        ));
        app.manage(AppState {
            backend,
            backend_kind,
            results,
            picked: Mutex::new(attach::Picked::default()),
        });
        // The approvals state the commands need, with nothing watching.
        start_approvals(app, true);
    "#
    .split_whitespace()
    .collect();
    assert_eq!(squashed, expected, "setup's unaccepted branch changed");
    // Not the whole of it, but each way a real backend is made, by name.
    for real in ["relay_on(", "mock_on(", "connect(", "relay_backend"] {
        assert!(!branch.contains(real), "{real}");
    }
}

/// Source. Each command that creates or starts sharing and takes the real
/// runtime's `AppHandle` starts with the gate. (`share_openclaw_put_back` and
/// `share_openclaw_put_back_failed` give back what the owner had, with
/// sharing off, and are not gated: `share_setup.rs`'s own test.)
#[test]
fn the_share_commands_start_with_the_gate() {
    let files = [
        ("share_hermes.rs", include_str!("share_hermes.rs")),
        ("share_openclaw.rs", include_str!("share_openclaw.rs")),
        ("share_setup.rs", include_str!("share_setup.rs")),
    ];
    let first_statement = |name: &str| -> String {
        let (file, source) = files
            .iter()
            .find(|(_, s)| s.contains(&format!("pub async fn {name}(")))
            .unwrap_or_else(|| panic!("{name}"));
        let production = source.split("\n#[cfg(test)]\nmod tests").next().unwrap();
        let rest = &production[production.find(&format!("pub async fn {name}(")).unwrap()..];
        let body = &rest[rest.find(") -> ").unwrap()..];
        let body = &body[body.find("{\n").unwrap() + 2..];
        body.lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with("//"))
            .unwrap_or_else(|| panic!("{file}: {name}"))
            .to_owned()
    };
    for name in [
        "share_hermes_choose",
        "share_hermes_set",
        "share_hermes_saved",
        "share_openclaw_saved",
        "share_detect",
        "share_check",
        "share_openclaw_remove_defaults",
        "share_openclaw_restore_settings",
    ] {
        assert_eq!(
            first_statement(name),
            "crate::terms::require(&app)?;",
            "{name}"
        );
    }
}
