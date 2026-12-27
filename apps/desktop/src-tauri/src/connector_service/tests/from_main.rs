//! C44 part 3b: the main window can no longer install sharing. Its "Turn
//! on" (`connector_keep_sharing`) still switches on or starts a service
//! that is there; one that would be written is refused before anything is
//! asked or run, and only the sharing window's "Turn sharing on"
//! (`turn_on::sharing_turn_on`) installs, after its one question.

use super::*;

/// No service yet: refused with `turn_on_in_sharing_window`, nothing
/// asked, nothing written, nothing run, even with a program to install
/// and a yes ready.
#[test]
fn connector_service_main_cannot_install() {
    let rt = rt();
    let w = World::new();
    w.program();
    let fake = Fake::failing(&[GUI_T, USER_T]);
    let asked = Arc::new(Mutex::new(Vec::new()));
    let e = rt
        .block_on(keep_sharing_from_main(
            &w.host(&fake, false),
            true,
            dialog(Answer::Yes, &asked),
        ))
        .unwrap_err();
    assert_eq!(e.code, TURN_ON_IN_SHARING_WINDOW);
    assert!(asked.lock().unwrap().is_empty(), "nothing asked");
    assert!(!w.unit().exists(), "no unit written");
    assert!(!fake.ran("launchctl bootstrap") && !fake.ran("launchctl enable"));
}

/// A service that is there and switched off: main's "Turn on" still asks
/// and switches it on, as before.
#[test]
fn connector_service_main_still_turns_an_installed_service_on() {
    let rt = rt();
    let w = World::new();
    w.install_unit();
    let off = "disabled services = {\n\t\"ai.batonly.connector\" => disabled\n}\n";
    let fake = Fake::failing(&[GUI_T, USER_T]).output("launchctl print-disabled gui/501", off);
    let asked = Arc::new(Mutex::new(Vec::new()));
    let r = rt
        .block_on(keep_sharing_from_main(
            &w.host(&fake, false),
            true,
            dialog(Answer::Yes, &asked),
        ))
        .unwrap();
    assert_eq!(r["action"], "enabled");
    assert_eq!(asked.lock().unwrap().len(), 1);
}

/// Off from main is as ever: no service is no error.
#[test]
fn connector_service_main_off_is_unchanged() {
    let rt = rt();
    let w = World::new();
    let fake = Fake::failing(&[GUI_T, USER_T]);
    let asked = Arc::new(Mutex::new(Vec::new()));
    let r = rt
        .block_on(keep_sharing_from_main(
            &w.host(&fake, false),
            false,
            dialog(Answer::Yes, &asked),
        ))
        .unwrap();
    assert_eq!(r["action"], "already_stopped");
}

/// The command main calls goes through the refusing form, and no command
/// left in this file installs with a question of its own.
#[test]
fn connector_service_main_commands_never_install() {
    let source = include_str!("../../connector_service.rs");
    let body = |name: &str| {
        let rest = &source[source.find(&format!("pub async fn {name}(")).unwrap()..];
        &rest[..rest.find("\n}\n").unwrap()]
    };
    assert!(body("connector_keep_sharing").contains("keep_sharing_from_main("));
    assert!(!source.contains("pub async fn connector_install("));
    for name in ["connector_start", "connector_restart"] {
        assert!(!body(name).contains("install("), "{name}");
    }
}
