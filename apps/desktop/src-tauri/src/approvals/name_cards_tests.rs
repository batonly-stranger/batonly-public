//! C46 (#1447), Randy's review of #1656 (1): the store path's names. With
//! the control socket down, the app reads the waiting cards from the task
//! store, and [`super::name_cards`] names them: the card as the data
//! directory's `connector.toml` lists the skill, and the person by C49's
//! record only. A skill it does not list, and a device with no record, stay
//! unnamed.

use batonly_core::pairing::invite::JoinerKind;

use super::tests::view;
use super::*;

fn data_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let cdir = dir.path().join("connector");
    std::fs::create_dir_all(&cdir).unwrap();
    std::fs::write(
        cdir.join("connector.toml"),
        "[runtime]\nkind = \"fake\"\n[[agents]]\nid = \"a\"\nskills = [{ id = \"tone\", name = \"Calm tone\" }, { id = \"plain\" }]\n",
    )
    .unwrap();
    dir
}

fn waiting(skill: Option<&str>, requester: &str) -> PendingApproval {
    let mut p = view("t1", None).request;
    p.skill_id = skill.map(str::to_owned);
    p.requester = requester.parse().unwrap();
    p
}

#[test]
fn the_store_path_names_the_card_and_the_person_from_the_owners_computer() {
    let dir = data_dir();
    let (maya, other) = ("A".repeat(43), format!("{}A", "B".repeat(42)));
    let wire = batonly_connector::daemon::wire::WireStore::open(
        &dir.path().join("connector").join("wire.sqlite"),
    )
    .unwrap();
    wire.set_meta(
        &format!("person/{maya}"),
        r#"{"kind":"iphone","name":"Maya"}"#,
    )
    .unwrap();
    drop(wire);
    let mut pending = vec![
        waiting(Some("tone"), &maya),
        waiting(Some("plain"), &other),
        waiting(Some("not listed"), &maya),
        waiting(None, &other),
    ];
    name_cards(dir.path(), &mut pending);
    let named: Vec<_> = pending
        .iter()
        .map(|p| {
            (
                p.card_name.as_deref(),
                p.requester_kind,
                p.requester_typed_name.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        named,
        [
            (Some("Calm tone"), Some(JoinerKind::Iphone), Some("Maya")),
            // A skill with no name is listed by its ID; no record, no person.
            (Some("plain"), None, None),
            // A skill the agent does not list has no name.
            (None, Some(JoinerKind::Iphone), Some("Maya")),
            (None, None, None),
        ]
    );
}

#[test]
fn without_a_config_or_a_record_nothing_is_named() {
    let dir = tempfile::tempdir().unwrap();
    let mut pending = vec![waiting(Some("tone"), &"A".repeat(43))];
    name_cards(dir.path(), &mut pending);
    assert_eq!(
        (
            &pending[0].card_name,
            pending[0].requester_kind,
            &pending[0].requester_typed_name
        ),
        (&None, None, &None)
    );
}
