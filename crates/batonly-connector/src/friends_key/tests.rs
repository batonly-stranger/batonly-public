//! The AI key's shared rules (C102): what the app and the terminal both
//! refuse, by the same codes.

use super::*;

fn openclaw(dir: &Path) {
    let oc = dir.join("openclaw.json");
    std::fs::write(&oc, "{}\n").unwrap();
    let c = daemon::config_path(dir);
    std::fs::create_dir_all(c.parent().unwrap()).unwrap();
    std::fs::write(
        &c,
        format!(
            "[runtime]\nkind = \"openclaw\"\ngateway_url = \"http://127.0.0.1:1\"\nconfig_path = {oc:?}\n[[agents]]\nid = \"main\"\n"
        ),
    )
    .unwrap();
}

#[test]
fn only_an_openrouter_key_has_the_shape() {
    assert_eq!(shaped(" \n").unwrap_err(), code::KEY_EMPTY);
    assert_eq!(
        shaped("sk-or- two words").unwrap_err(),
        code::KEY_BAD_FORMAT
    );
    assert_eq!(shaped("sk-ant-abc").unwrap_err(), code::AI_KEY_REFUSED);
    assert_eq!(shaped("  sk-or-v1-abc\n").unwrap().as_str(), "sk-or-v1-abc");
}

#[test]
fn openrouters_answer_is_read_from_its_status() {
    assert_eq!(accepts_of(200), Accepts::Yes);
    assert_eq!(accepts_of(401), Accepts::No);
    assert_eq!(accepts_of(403), Accepts::No);
    for s in [302, 404, 429, 500] {
        assert_eq!(accepts_of(s), Accepts::Unknown, "{s}");
    }
}

#[test]
fn the_place_must_be_set_up_inside_the_profile() {
    let home = tempfile::tempdir().unwrap();
    let inside = home.path().join(".config").join("batonly");
    assert_eq!(
        place_ok(&inside, false, Some(home.path())),
        Err(code::NOT_SET_UP)
    );
    assert_eq!(place_ok(&inside, true, None), Err(code::OUTSIDE_PROFILE));
    let out = tempfile::tempdir().unwrap();
    assert_eq!(
        place_ok(out.path(), true, Some(home.path())),
        Err(code::OUTSIDE_PROFILE)
    );
    assert_eq!(place_ok(&inside, true, Some(home.path())), Ok(()));
}

#[test]
fn openclaw_on_windows_takes_no_key_and_elsewhere_does() {
    let d = tempfile::tempdir().unwrap();
    openclaw(d.path());
    assert_eq!(can_take_key_on(d.path(), true), Err(code::AI_KEY_NO_COPIES));
    assert_eq!(can_take_key_on(d.path(), false), Ok(()));
    let none = tempfile::tempdir().unwrap();
    assert_eq!(
        can_take_key_on(none.path(), false),
        Err(code::CONFIG_INVALID)
    );
}

#[test]
fn removing_no_key_is_fine_and_removing_one_takes_the_file() {
    let d = tempfile::tempdir().unwrap();
    assert!(!saved(d.path()));
    assert_eq!(remove(d.path()), Ok(()));
    let f = daemon::connector_dir(d.path()).join(KEY_FILE);
    std::fs::create_dir_all(f.parent().unwrap()).unwrap();
    std::fs::write(&f, "sk-or-x\n").unwrap();
    assert!(saved(d.path()));
    assert_eq!(remove(d.path()), Ok(()));
    assert!(!saved(d.path()));
}
