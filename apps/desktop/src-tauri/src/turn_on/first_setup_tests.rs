//! Item 895 (Tess, finding 5): on a computer with no setup yet, the first
//! "Turn sharing on" made the setup and then gave the check the place read
//! before it, which said "not set up": the check refused
//! (`share_not_set_up`) without running the doctor, and the page said "It
//! can't tell why". The check step now reads the place again after a
//! create.

use std::path::PathBuf;

use super::*;

fn place(set_up: bool) -> Place {
    Place {
        dir: PathBuf::from("/x/connector"),
        set_up,
        home: None,
    }
}

#[test]
fn after_a_create_the_check_gets_the_place_read_again() {
    let p = place_for_check(place(false), || Ok(place(true))).unwrap();
    assert!(p.set_up);
}

#[test]
fn a_place_set_up_before_the_press_is_used_as_it_is() {
    let p = place_for_check(place(true), || panic!("not read again")).unwrap();
    assert!(p.set_up);
}

#[test]
fn a_failed_read_after_the_create_is_said() {
    assert!(place_for_check(place(false), || Err(IpcError::new("not_found"))).is_err());
}

/// The first turn-on, in the order the command runs it: the check step
/// gets its place from `place_for_check`, never the place read before the
/// create (the bug's line), and the create still gets the place read
/// before the press.
#[test]
fn the_command_checks_the_place_read_after_the_create() {
    let src = include_str!("../turn_on.rs");
    let body = &src[src.find("pub async fn sharing_turn_on<").unwrap()..];
    let body = &body[..body.find("\n}\n").unwrap()];
    assert!(!body.contains("share_setup::check(for_check)"));
    let read_again = body
        .find("place_for_check(for_check, share_setup::locate)")
        .unwrap();
    let check = body.find("share_setup::check(place)").unwrap();
    let create = body.find("share_setup::create(for_create").unwrap();
    assert!(create < read_again && read_again < check);
}
