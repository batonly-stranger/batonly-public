//! C46 (#1447): the card's name and the person, as the owner's window
//! reads them from the control socket's lists.

use batonly_core::crypto::DeviceKey;
use batonly_core::pairing::invite::JoinerKind;
use batonly_core::types::DeviceId;
use serde_json::{Map, Value, json};

use super::{CardNames, People, fill_activity, fill_item};
use crate::daemon::AgentSpec;

fn dev(n: u8) -> DeviceId {
    DeviceKey::from_seed(&[n; 32]).device_id()
}

fn agents() -> Vec<AgentSpec> {
    serde_json::from_value(json!([
        {"id": "writer", "skills": [
            {"id": "tone", "name": "Calm tone"},
            {"id": "summarise"},
        ]},
        {"id": "empty"},
    ]))
    .unwrap()
}

fn item(agent: &str, skill: Option<&str>, requester: &DeviceId) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("agent_id".into(), json!(agent));
    if let Some(s) = skill {
        m.insert("skill_id".into(), json!(s));
    }
    m.insert("requester".into(), json!(requester));
    m
}

#[test]
fn a_card_is_named_as_the_agent_card_lists_it_never_by_its_code() {
    let names = CardNames::of_agents(&agents());
    // The name the card shows, not the skill ID (on 1dd48ea2: "tone").
    assert_eq!(names.name("writer", Some("tone")), Some("Calm tone"));
    // A skill with no name is listed by its ID, as the card lists it.
    assert_eq!(names.name("writer", Some("summarise")), Some("summarise"));
    // Whatever else a friend's task names is never a card's name.
    assert_eq!(names.name("writer", Some("Calm tone")), None);
    assert_eq!(names.name("writer", Some("other")), None);
    assert_eq!(names.name("writer", None), None);
    assert_eq!(names.name("empty", Some("tone")), None);
    assert_eq!(names.name("nobody", Some("tone")), None);
}

#[test]
#[allow(clippy::many_single_char_names)] // one item per case
fn an_item_gets_the_card_name_the_kind_and_the_typed_name() {
    let names = CardNames::of_agents(&agents());
    let (maya, phone, other) = (dev(1), dev(2), dev(3));
    let people = People {
        kinds: [
            (phone.clone(), JoinerKind::Iphone),
            (maya.clone(), JoinerKind::Mac),
        ]
        .into(),
        typed_names: [(maya.clone(), "Maya".to_owned())].into(),
    };
    let mut a = item("writer", Some("tone"), &phone);
    fill_item(&mut a, &names, &people);
    assert_eq!(a["card_name"], "Calm tone");
    assert_eq!(a["requester_kind"], "iphone");
    assert!(!a.contains_key("requester_typed_name"));
    let mut b = item("writer", Some("summarise"), &maya);
    fill_item(&mut b, &names, &people);
    assert_eq!(b["card_name"], "summarise");
    assert_eq!(b["requester_typed_name"], "Maya");
    assert_eq!(b["requester_kind"], "mac");
    // Nothing known: nothing added, and no device code stands in.
    let mut c = item("writer", Some("other"), &other);
    fill_item(&mut c, &names, &people);
    assert_eq!(c, item("writer", Some("other"), &other));
    // A member already there is kept.
    let mut d = item("writer", Some("tone"), &phone);
    d.insert("card_name".into(), json!("As stored"));
    fill_item(&mut d, &names, &people);
    assert_eq!(d["card_name"], "As stored");
    // A requester that is not a device ID names nobody.
    let mut e = item("writer", Some("tone"), &phone);
    e.insert("requester".into(), json!("not a device"));
    fill_item(&mut e, &names, &people);
    assert!(!e.contains_key("requester_kind"));
}

#[test]
fn every_activity_list_is_filled() {
    let names = CardNames::of_agents(&agents());
    let phone = dev(2);
    let people = People {
        kinds: [(phone.clone(), JoinerKind::AndroidPhone)].into(),
        typed_names: std::collections::BTreeMap::default(),
    };
    let one = Value::Object(item("writer", Some("tone"), &phone));
    let mut m = Map::new();
    for list in ["running", "waiting", "recent"] {
        m.insert(list.into(), json!([one.clone()]));
    }
    m.insert("connector_running".into(), json!(true));
    fill_activity(&mut m, &names, &people);
    for list in ["running", "waiting", "recent"] {
        assert_eq!(m[list][0]["card_name"], "Calm tone", "{list}");
        assert_eq!(m[list][0]["requester_kind"], "android_phone", "{list}");
    }
}

#[test]
fn people_are_read_from_the_record_the_owners_computer_keeps() {
    let tmp = tempfile::tempdir().unwrap();
    // No wire store: nobody.
    assert_eq!(People::read(tmp.path()), People::default());
    let cdir = crate::daemon::connector_dir(tmp.path());
    std::fs::create_dir_all(&cdir).unwrap();
    let wire = crate::daemon::wire::WireStore::open(&cdir.join("wire.sqlite")).unwrap();
    let person = crate::daemon::owner_notices::PERSON;
    wire.set_meta(
        &format!("{person}{}", dev(1)),
        r#"{"kind":"iphone","name":"Maya"}"#,
    )
    .unwrap();
    wire.set_meta(&format!("{person}{}", dev(2)), r#"{"kind":"linux"}"#)
        .unwrap();
    // A blank typed name is no name.
    wire.set_meta(&format!("{person}{}", dev(3)), r#"{"name":"  "}"#)
        .unwrap();
    wire.set_meta(&format!("{person}not-a-device"), r#"{"kind":"mac"}"#)
        .unwrap();
    let people = People::read(tmp.path());
    assert_eq!(people.kinds.get(&dev(1)), Some(&JoinerKind::Iphone));
    assert_eq!(people.kinds.get(&dev(2)), Some(&JoinerKind::Linux));
    assert_eq!(people.kinds.len(), 2);
    assert_eq!(
        people.typed_names.get(&dev(1)).map(String::as_str),
        Some("Maya")
    );
    assert_eq!(people.typed_names.len(), 1);
}

#[test]
fn names_from_the_config_follow_the_card_and_the_owners_switches() {
    let tmp = tempfile::tempdir().unwrap();
    // No config: no names.
    assert_eq!(CardNames::from_config(tmp.path()), CardNames::default());
    let cfg = crate::daemon::config_path(tmp.path());
    std::fs::create_dir_all(cfg.parent().unwrap()).unwrap();
    std::fs::write(
        &cfg,
        "[runtime]\nkind = \"fake\"\n[[agents]]\nid = \"writer\"\nskills = [{ id = \"tone\", name = \"Calm tone\" }]\n",
    )
    .unwrap();
    let names = CardNames::from_config(tmp.path());
    assert_eq!(names.name("writer", Some("tone")), Some("Calm tone"));
    assert_eq!(names.name("writer", Some("other")), None);
}

/// Randy's review of #1656 (nit): `name = ""` in `connector.toml` gives no
/// card name, never an empty one.
#[test]
fn a_blank_name_is_no_card_name() {
    let agents: Vec<AgentSpec> = serde_json::from_value(json!([
        {"id": "writer", "skills": [{"id": "tone", "name": ""}, {"id": "calm", "name": "  "}]},
    ]))
    .unwrap();
    let names = CardNames::of_agents(&agents);
    assert_eq!(names.name("writer", Some("tone")), None);
    assert_eq!(names.name("writer", Some("calm")), None);
}
