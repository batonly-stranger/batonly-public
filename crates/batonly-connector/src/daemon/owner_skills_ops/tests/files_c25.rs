//! C25 (#1426, N22): `card.files_on` and `card.files_off`, "Friends can
//! add a file" on one card.

use super::*;

/// On sets the switch of that one card and no other; off clears it; the
/// answer and `skill.list` show the card as it is now.
#[test]
fn card_files_on_and_off_switch_one_card() {
    let o = Owner::new();
    for s in ["tone", "pdf"] {
        assert_eq!(o.run("skill.switch_on", Some(s), None)["ok"], true);
    }
    assert_eq!(o.tone_card().unwrap()["files"], false);

    let v = o.run("card.files_on", Some("tone"), None);
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["skill"], "tone");
    assert_eq!(v["card"]["files"], true, "{v}");
    assert_eq!(o.tone_card().unwrap()["files"], true);
    let rec = owner_skills::load(&o.cdir, "research").unwrap().unwrap();
    assert!(rec.cards["tone"].files);
    // The other card keeps its own switch.
    assert!(!rec.cards.get("pdf").is_some_and(|c| c.files));
    // The sentence is untouched.
    assert_eq!(o.tone_card().unwrap()["drafted"], true);

    let v = o.run("card.files_off", Some("tone"), None);
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["card"]["files"], false, "{v}");
    assert_eq!(o.tone_card().unwrap()["files"], false);
}

/// A skill not switched on, a bad or missing name, and an agent not
/// offered as cards are refused; the switch never makes the record that
/// turns cards on.
#[test]
fn card_files_is_refused_for_a_skill_not_switched_on() {
    let o = Owner::new();
    assert_eq!(o.run("skill.switch_on", Some("tone"), None)["ok"], true);
    for op in ["card.files_on", "card.files_off"] {
        for skill in [Some("pdf"), Some("../x"), None] {
            let v = o.run(op, skill, None);
            assert_eq!(v["code"], "bad_request", "{op} {skill:?}: {v}");
            assert_eq!(v["params"]["member"], "skill", "{v}");
        }
    }
    let rec = owner_skills::load(&o.cdir, "research").unwrap().unwrap();
    assert!(!rec.cards.contains_key("pdf"));

    let path = o.cdir.join("owner-switches").join("research.json");
    std::fs::remove_file(&path).unwrap();
    let v = o.run("card.files_on", Some("tone"), None);
    assert_eq!(v["params"]["member"], "skill", "{v}");
    assert!(!path.exists());
}

/// C45: `card.files_on` with `start` ("on to start", sent by the app after
/// a skill is switched on) turns a card's file on only while its switch was
/// never set: an owner who switched it off keeps it off when the skill is
/// switched off and on again.
#[test]
fn card_files_start_never_overrides_the_owners_choice() {
    let o = Owner::new();
    let start = |o: &Owner| {
        let call = Call {
            labels: &BTreeMap::new(),
            skill: Some("tone"),
            sentence: None,
            start: true,
        };
        owner_skill_blocking(&o.cdir, &o.setup, "research", "card.files_on", &call)
    };
    assert_eq!(o.run("skill.switch_on", Some("tone"), None)["ok"], true);
    // Never set: on to start.
    let v = start(&o);
    assert_eq!(v["card"]["files"], true, "{v}");
    // The owner switches it off; off and on again, the start leaves it off.
    assert_eq!(o.run("card.files_off", Some("tone"), None)["ok"], true);
    assert_eq!(o.run("skill.switch_off", Some("tone"), None)["ok"], true);
    assert_eq!(o.run("skill.switch_on", Some("tone"), None)["ok"], true);
    let v = start(&o);
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["card"]["files"], false, "{v}");
    assert_eq!(o.tone_card().unwrap()["files"], false);
    // A sentence set before the file switch does not count as setting it.
    let o = Owner::new();
    assert_eq!(o.run("skill.switch_on", Some("tone"), None)["ok"], true);
    let mine = json!([{"text": "Make "}, {"gap": "which text"}]);
    assert_eq!(
        o.run("card.sentence_set", Some("tone"), Some(&mine))["ok"],
        true
    );
    assert_eq!(start(&o)["card"]["files"], true);
    // Refused like `card.files_on` for a skill not switched on.
    assert_eq!(o.run("skill.switch_off", Some("tone"), None)["ok"], true);
    assert_eq!(start(&o)["params"]["member"], "skill");
}

/// C45 (Randy, PR 1699): a record written before C45 has no `files_set`;
/// its card counts as set, so the start never turns an owner's off back
/// on (and an on stays on). A card new since C45 that has only a sentence
/// is stored with `files_set: false` and still starts on.
#[test]
fn a_record_from_before_c45_keeps_the_owners_file_switch() {
    for files in [false, true] {
        let o = Owner::new();
        assert_eq!(o.run("skill.switch_on", Some("tone"), None)["ok"], true);
        // The record as C25 wrote it: the card holds only `files`.
        let path = o.cdir.join("owner-switches").join("research.json");
        let mut rec: Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        rec["cards"] = json!({"tone": {"files": files}});
        std::fs::write(&path, serde_json::to_vec(&rec).unwrap()).unwrap();
        let loaded = owner_skills::load(&o.cdir, "research").unwrap().unwrap();
        assert!(loaded.cards["tone"].files_set, "files {files}");

        assert_eq!(o.run("skill.switch_off", Some("tone"), None)["ok"], true);
        assert_eq!(o.run("skill.switch_on", Some("tone"), None)["ok"], true);
        let call = Call {
            labels: &BTreeMap::new(),
            skill: Some("tone"),
            sentence: None,
            start: true,
        };
        let v = owner_skill_blocking(&o.cdir, &o.setup, "research", "card.files_on", &call);
        assert_eq!(v["card"]["files"], files, "{v}");
        assert_eq!(o.tone_card().unwrap()["files"], files);
    }

    // New since C45: a sentence only, stored as not set.
    let o = Owner::new();
    assert_eq!(o.run("skill.switch_on", Some("tone"), None)["ok"], true);
    let mine = json!([{"text": "Make "}, {"gap": "which text"}]);
    assert_eq!(
        o.run("card.sentence_set", Some("tone"), Some(&mine))["ok"],
        true
    );
    let text =
        std::fs::read_to_string(o.cdir.join("owner-switches").join("research.json")).unwrap();
    let rec: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(rec["cards"]["tone"]["files_set"], false, "{text}");
    // Once set, it is no longer written: absent means set.
    assert_eq!(o.run("card.files_off", Some("tone"), None)["ok"], true);
    let text =
        std::fs::read_to_string(o.cdir.join("owner-switches").join("research.json")).unwrap();
    let rec: Value = serde_json::from_str(&text).unwrap();
    assert!(rec["cards"]["tone"].get("files_set").is_none(), "{text}");
}

/// C102 (#1822): `batonly connector skills files` changes the same setting
/// the app's ops change, and each reads what the other set.
#[test]
fn the_terminal_command_and_the_app_op_share_one_switch() {
    let o = Owner::new();
    assert_eq!(o.run("skill.switch_on", Some("tone"), None)["ok"], true);
    let list = |o: &Owner| {
        let mut out = Vec::new();
        owner_skills::cli::list(&o.cdir, &o.setup.roots, "research", &mut out).unwrap();
        String::from_utf8(out).unwrap()
    };
    // The command shows the switch on a skill that is on: off to start.
    assert!(list(&o).contains("on   tone"), "{}", list(&o));
    assert!(
        list(&o).contains("     Friends can add a file: off"),
        "{}",
        list(&o)
    );

    // The command turns it on; the app's list reads it.
    let mut out = Vec::new();
    owner_skills::cli::set_files(&o.cdir, "research", "tone", true, &mut out).unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "\u{201c}Friends can add a file\u{201d} is on for tone. It applies from each friend's next card.\n"
    );
    assert_eq!(o.tone_card().unwrap()["files"], true);
    assert!(
        list(&o).contains("Friends can add a file: on"),
        "{}",
        list(&o)
    );
    // The other card keeps its own switch.
    let rec = owner_skills::load(&o.cdir, "research").unwrap().unwrap();
    assert!(!rec.cards.get("pdf").is_some_and(|c| c.files));

    // The app turns it off; the command reads that.
    assert_eq!(o.run("card.files_off", Some("tone"), None)["ok"], true);
    assert!(
        list(&o).contains("Friends can add a file: off"),
        "{}",
        list(&o)
    );
    // The app turns it on; the command reads that, and turns it off again.
    assert_eq!(o.run("card.files_on", Some("tone"), None)["ok"], true);
    assert!(
        list(&o).contains("Friends can add a file: on"),
        "{}",
        list(&o)
    );
    let mut out = Vec::new();
    owner_skills::cli::set_files(&o.cdir, "research", "tone", false, &mut out).unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "\u{201c}Friends can add a file\u{201d} is off for tone. It applies from each friend's next card. A card that is already waiting with a file on it is refused when it starts.\n"
    );
    assert_eq!(o.tone_card().unwrap()["files"], false);
}

/// The terminal's switch is refused where the app's is: a skill not
/// switched on, a bad name, an agent not offered as cards. Nothing is
/// written.
#[test]
fn the_terminal_command_is_refused_where_the_app_op_is() {
    let o = Owner::new();
    let files = |o: &Owner, agent: &str, skill: &str| {
        owner_skills::cli::set_files(&o.cdir, agent, skill, true, &mut Vec::new())
    };
    // No record yet: cards are not on.
    let e = files(&o, "research", "tone").unwrap_err();
    assert!(
        e.contains("is not switched on for research, so there is nothing to add a file to."),
        "{e}"
    );
    assert!(
        e.contains("batonly connector skills on research tone"),
        "{e}"
    );
    assert_eq!(o.run("skill.switch_on", Some("tone"), None)["ok"], true);
    // `pdf` is not on; `../x` is not a name.
    assert!(
        files(&o, "research", "pdf")
            .unwrap_err()
            .contains("not switched on")
    );
    assert_eq!(
        files(&o, "research", "../x").unwrap_err(),
        "\u{201c}../x\u{201d} is not one of this agent's skills. To see them: batonly connector skills list research"
    );
    // A name with a terminal escape or a right-to-left mark is shown escaped; an agent ID that is not plain is refused.
    let e = files(&o, "research", "x\u{1b}]0;t\u{7}\u{202e}y").unwrap_err();
    assert!(
        !e.contains('\u{1b}') && !e.contains('\u{202e}') && !e.contains('\u{7}'),
        "{e:?}"
    );
    assert!(files(&o, "re\u{1b}[2Jsearch", "tone").is_err());
    let e = files(&o, "re\u{1b}[2Jsearch", "../x").unwrap_err();
    assert!(!e.contains('\u{1b}'), "{e:?}");
    let rec = owner_skills::load(&o.cdir, "research").unwrap().unwrap();
    assert!(!rec.cards.contains_key("pdf"));
    // Another agent has no record.
    assert!(files(&o, "other", "tone").is_err());
}
