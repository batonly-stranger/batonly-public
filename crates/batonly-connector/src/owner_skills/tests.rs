use super::*;

const TONE: &str =
    "---\nname: tone\ndescription: Write in a calm tone\n---\nAlways answer calmly.\n";

fn put(root: &Path, rel: &str, text: &str) -> PathBuf {
    let d = root.join(rel);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join(SKILL_FILE), text).unwrap();
    d
}

struct T {
    tmp: tempfile::TempDir,
    cdir: PathBuf,
    personal: PathBuf,
    managed: PathBuf,
    roots: Vec<Root>,
}

fn setup() -> T {
    let t = tempfile::tempdir().unwrap();
    let cdir = t.path().join("connector");
    std::fs::create_dir_all(&cdir).unwrap();
    let personal = t.path().join("home/.agents/skills");
    let managed = t.path().join("state/skills");
    std::fs::create_dir_all(&personal).unwrap();
    std::fs::create_dir_all(&managed).unwrap();
    let roots = vec![
        Root {
            kind: RootKind::OpenclawPersonal,
            dir: personal.clone(),
        },
        Root {
            kind: RootKind::OpenclawManaged,
            dir: managed.clone(),
        },
    ];
    T {
        tmp: t,
        cdir,
        personal,
        managed,
        roots,
    }
}

fn on_names(cdir: &Path) -> Vec<String> {
    shared_skills::approved(cdir, "research").unwrap().names()
}

#[test]
fn roots_come_from_the_programs_own_places_without_settings() {
    let env = |k: &str| match k {
        "HOME" => Some("/h".into()),
        _ => None,
    };
    let oc = RuntimeConfig::Openclaw {
        gateway_url: "http://127.0.0.1:1".into(),
        openclaw_bin: None,
        node_bin: None,
        config_path: None,
        state_dir: Some("/s".into()),
        allow_unreviewed_runtime_version: false,
        model: None,
    };
    let r = roots_from(&oc, &env, false);
    assert_eq!(
        r,
        [
            Root {
                kind: RootKind::OpenclawPersonal,
                dir: "/h/.agents/skills".into()
            },
            Root {
                kind: RootKind::OpenclawManaged,
                dir: "/s/skills".into()
            },
        ]
    );
    let env = |k: &str| match k {
        "HERMES_HOME" => Some("/hh".into()),
        _ => None,
    };
    let hermes: RuntimeConfig = toml::from_str("kind = \"hermes\"").unwrap();
    assert_eq!(
        roots_from(&hermes, &env, false),
        [Root {
            kind: RootKind::Hermes,
            dir: "/hh/skills".into()
        }]
    );
    assert_eq!(
        roots_from(&RuntimeConfig::Fake { reply: None }, &env, false),
        Vec::<Root>::new()
    );
}

/// Each skill is marked offerable, needing tools, or refused; names out of
/// the alphabet and dot folders are not listed; the first root wins.
#[test]
fn listing_marks_what_can_be_offered() {
    let t = setup();
    put(&t.personal, "tone", TONE);
    put(
        &t.managed,
        "tone",
        "---\nname: tone\ndescription: other\n---\nx\n",
    );
    let pdf = put(
        &t.managed,
        "pdf",
        "---\nname: pdf\ndescription: Make PDFs\n---\nRun it\n",
    );
    std::fs::write(pdf.join("make.py"), "print(1)").unwrap();
    put(
        &t.managed,
        "meta",
        "---\nname: meta\ndescription: d\nmetadata: {}\n---\nx\n",
    );
    put(&t.managed, "Bad Name", TONE);
    put(&t.managed, ".hidden", TONE);
    let f = list_sources(&t.roots);
    let got: Vec<(&str, Offer, RootKind)> = f
        .iter()
        .map(|f| (f.name.as_str(), f.offer, f.root))
        .collect();
    assert_eq!(
        got,
        [
            ("meta", Offer::Refused, RootKind::OpenclawManaged),
            ("pdf", Offer::NeedsTools, RootKind::OpenclawManaged),
            ("tone", Offer::Offerable, RootKind::OpenclawPersonal),
        ]
    );
}

#[test]
fn hermes_categories_are_one_level_down() {
    let t = tempfile::tempdir().unwrap();
    put(t.path(), "writing/tone", TONE);
    put(
        t.path(),
        "plain",
        "---\nname: plain\ndescription: d\n---\nx\n",
    );
    put(t.path(), "a/b/deep", TONE);
    let roots = [Root {
        kind: RootKind::Hermes,
        dir: t.path().to_path_buf(),
    }];
    let names: Vec<String> = list_sources(&roots).into_iter().map(|f| f.name).collect();
    assert_eq!(names, ["plain", "tone"]);
}

/// No link is followed: a linked root, category or skill folder is not
/// read.
#[cfg(unix)]
#[test]
fn links_are_not_followed() {
    let t = setup();
    let elsewhere = t.tmp.path().join("elsewhere");
    put(&elsewhere, "tone", TONE);
    std::os::unix::fs::symlink(elsewhere.join("tone"), t.personal.join("tone")).unwrap();
    assert!(list_sources(&t.roots).is_empty());
    let linked_root = t.tmp.path().join("linked");
    std::os::unix::fs::symlink(&elsewhere, &linked_root).unwrap();
    let roots = [Root {
        kind: RootKind::Hermes,
        dir: linked_root,
    }];
    assert!(list_sources(&roots).is_empty());
}

/// Switching on copies, approves and pins; nothing is written in the
/// owner's folder (made read-only); off withdraws and removes the copy.
#[cfg(unix)]
#[test]
fn switch_on_copies_and_pins_and_never_writes_the_programs_folder() {
    use std::os::unix::fs::PermissionsExt as _;
    let t = setup();
    let d = put(&t.personal, "tone", TONE);
    for p in [&d, &t.personal] {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o500)).unwrap();
    }
    // Every skill starts off.
    let rows = rows(&t.cdir, &t.roots, "research").unwrap();
    assert_eq!(rows.len(), 1);
    assert!(!rows[0].on && !rows[0].changed);
    assert_eq!(rows[0].description.as_deref(), Some("Write in a calm tone"));

    let s = switch_on(&t.cdir, &t.roots, "research", "tone", None).unwrap();
    assert_eq!(s.sha256, shared_skills::content_hash(TONE.as_bytes()));
    assert_eq!(on_names(&t.cdir), ["tone"]);
    let copy = shared_skills::source_dir(&t.cdir, "research")
        .unwrap()
        .join("tone/SKILL.md");
    assert_eq!(std::fs::read_to_string(&copy).unwrap(), TONE);
    let rec = load(&t.cdir, "research").unwrap().unwrap();
    assert_eq!(rec.sources[0].root, RootKind::OpenclawPersonal);
    let mode = std::fs::metadata(t.cdir.join(SWITCHES_DIR).join("research.json"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(rows_on(&t, "tone"));

    assert!(switch_off(&t.cdir, "research", "tone").unwrap());
    assert_eq!(on_names(&t.cdir), Vec::<String>::new());
    assert!(!copy.exists());
    assert!(!rows_on(&t, "tone"));
    // The owner's file is untouched.
    assert_eq!(std::fs::read_to_string(d.join(SKILL_FILE)).unwrap(), TONE);
    for p in [&d, &t.personal] {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}

#[cfg(unix)]
fn rows_on(t: &T, name: &str) -> bool {
    rows(&t.cdir, &t.roots, "research")
        .unwrap()
        .iter()
        .any(|r| r.name == name && r.on)
}

#[test]
fn a_changed_source_is_withdrawn_and_keeps_its_row() {
    let t = setup();
    let d = put(&t.personal, "tone", TONE);
    switch_on(&t.cdir, &t.roots, "research", "tone", None).unwrap();
    std::fs::write(d.join(SKILL_FILE), TONE.replace("calmly", "loudly")).unwrap();
    assert_eq!(check_sources(&t.cdir, "research").unwrap(), ["tone"]);
    assert_eq!(on_names(&t.cdir), Vec::<String>::new());
    let r = rows(&t.cdir, &t.roots, "research").unwrap();
    assert!(!r[0].on && r[0].changed, "{r:?}");
    // Batonly's copy is gone; the record says changed until switched on again.
    switch_on(&t.cdir, &t.roots, "research", "tone", None).unwrap();
    let r = rows(&t.cdir, &t.roots, "research").unwrap();
    assert!(r[0].on && !r[0].changed, "{r:?}");
    // A source that went away is withdrawn too, and its row stays.
    std::fs::remove_dir_all(&d).unwrap();
    let r = rows(&t.cdir, &t.roots, "research").unwrap();
    assert_eq!(r.len(), 1);
    assert!(!r[0].on && r[0].changed, "{r:?}");
    // Switching it off clears the mark.
    switch_off(&t.cdir, "research", "tone").unwrap();
    assert_eq!(
        rows(&t.cdir, &t.roots, "research").unwrap(),
        Vec::<Row>::new()
    );
}

#[test]
fn refusals_change_nothing() {
    let t = setup();
    let pdf = put(
        &t.personal,
        "pdf",
        "---\nname: pdf\ndescription: d\n---\nx\n",
    );
    std::fs::write(pdf.join("x.py"), "").unwrap();
    put(&t.personal, "tone", TONE);
    let e = switch_on(&t.cdir, &t.roots, "research", "pdf", None).unwrap_err();
    assert_eq!(e.code, "skill_not_offerable");
    let e = switch_on(&t.cdir, &t.roots, "research", "nope", None).unwrap_err();
    assert_eq!(e.code, "skill_not_found");
    let e = switch_on(&t.cdir, &t.roots, "research", "tone", Some("sha256:00")).unwrap_err();
    assert_eq!(e.code, "skill_changed");
    assert!(load(&t.cdir, "research").unwrap().is_none());
    assert!(
        shared_skills::load_approval(&t.cdir, "research")
            .unwrap()
            .is_none()
    );
}

/// A skill put in Batonly's folder by hand (the terminal's `approve`) keeps
/// its file when switched off.
#[test]
fn a_hand_placed_skill_keeps_its_file() {
    let t = setup();
    let d = put(
        &shared_skills::source_dir(&t.cdir, "research").unwrap(),
        "tone",
        TONE,
    );
    let mut out = Vec::new();
    shared_skills::cli_approve(&t.cdir, "research", true, &mut std::io::empty(), &mut out).unwrap();
    assert_eq!(on_names(&t.cdir), ["tone"]);
    switch_off(&t.cdir, "research", "tone").unwrap();
    assert_eq!(on_names(&t.cdir), Vec::<String>::new());
    assert!(d.join(SKILL_FILE).exists());
    // Switching on a skill of the same name from the owner's folders does
    // not overwrite the hand-placed one.
    shared_skills::cli_approve(
        &t.cdir,
        "research",
        true,
        &mut std::io::empty(),
        &mut Vec::new(),
    )
    .unwrap();
    put(&t.personal, "tone", &TONE.replace("calmly", "loudly"));
    let e = switch_on(&t.cdir, &t.roots, "research", "tone", None).unwrap_err();
    assert_eq!(e.code, "skill_not_offerable");
    assert_eq!(std::fs::read_to_string(d.join(SKILL_FILE)).unwrap(), TONE);
}

#[test]
fn the_view_follows_the_switches() {
    let t = setup();
    put(&t.personal, "tone", TONE);
    assert_eq!(view(&t.cdir, "research").unwrap(), OwnerView::default());
    switch_on(&t.cdir, &t.roots, "research", "tone", None).unwrap();
    set_something_else(&t.cdir, "research", true).unwrap();
    set_ask_each_task(&t.cdir, "research", false).unwrap();
    let v = view(&t.cdir, "research").unwrap();
    assert!(v.on.contains("tone"));
    assert_eq!(v.something_else, Some(true));
    assert_eq!(v.ask_each_task, Some(false));
    switch_off(&t.cdir, "research", "tone").unwrap();
    assert!(view(&t.cdir, "research").unwrap().on.is_empty());
    // A record of another agent is refused (fail closed).
    std::fs::write(
        t.cdir.join(SWITCHES_DIR).join("research.json"),
        serde_json::to_string(&OwnerSwitches::new("other")).unwrap(),
    )
    .unwrap();
    assert!(view(&t.cdir, "research").is_err());
}

/// A skill switched on from a terminal whose `OPENCLAW_HOME` the service
/// does not have stays on: its source is looked for in the folder it was
/// switched on from, not in the service's own folders (Randy, PR 1584).
#[test]
fn the_source_is_checked_where_it_was_switched_on() {
    let t = setup();
    let oc = RuntimeConfig::Openclaw {
        gateway_url: "http://127.0.0.1:1".into(),
        openclaw_bin: None,
        node_bin: None,
        config_path: None,
        state_dir: Some(t.tmp.path().join("state")),
        allow_unreviewed_runtime_version: false,
        model: None,
    };
    let home = t.tmp.path().join("home");
    let other = t.tmp.path().join("other-home");
    let shell_env = |k: &str| match k {
        "HOME" => Some(home.clone().into_os_string()),
        "OPENCLAW_HOME" => Some(other.clone().into_os_string()),
        _ => None,
    };
    let service_env = |k: &str| match k {
        "HOME" => Some(home.clone().into_os_string()),
        _ => None,
    };
    let shell = roots_from(&oc, &shell_env, false);
    let service = roots_from(&oc, &service_env, false);
    assert_ne!(shell, service);
    let d = put(&other.join(".agents/skills"), "tone", TONE);
    // Another skill there, off: the service can't switch it on, so it is
    // not listed.
    put(
        &other.join(".agents/skills"),
        "spare",
        "---\nname: spare\ndescription: d\n---\nx\n",
    );
    switch_on(&t.cdir, &shell, "research", "tone", None).unwrap();
    let rec = load(&t.cdir, "research").unwrap().unwrap();
    assert_eq!(rec.sources[0].root_dir, other.join(".agents/skills"));
    // The service's checks keep it, and its row shows it on, unchanged.
    assert_eq!(
        check_sources(&t.cdir, "research").unwrap(),
        Vec::<String>::new()
    );
    let r = rows(&t.cdir, &service, "research").unwrap();
    assert_eq!(r.len(), 1, "{r:?}");
    assert!(r[0].on && !r[0].changed, "{r:?}");
    assert_eq!(r[0].description.as_deref(), Some("Write in a calm tone"));
    assert_eq!(on_names(&t.cdir), ["tone"]);
    // A real change there is still seen.
    std::fs::write(d.join(SKILL_FILE), TONE.replace("calmly", "loudly")).unwrap();
    assert_eq!(check_sources(&t.cdir, "research").unwrap(), ["tone"]);
}

/// The terminal's list says why a skill can't be offered, in the check's
/// own words.
#[test]
fn the_terminal_list_says_why_a_skill_is_refused() {
    let t = setup();
    put(
        &t.personal,
        "empty",
        "---\nname: empty\ndescription: d\n---\n",
    );
    let pdf = put(
        &t.personal,
        "pdf",
        "---\nname: pdf\ndescription: Make PDFs\n---\nRun it\n",
    );
    std::fs::write(pdf.join("make.py"), "print(1)").unwrap();
    let mut out = Vec::new();
    cli::list(&t.cdir, &t.roots, "research", &mut out).unwrap();
    let out = String::from_utf8(out).unwrap();
    let why = match shared_skills::read_skill_as(&t.personal.join("empty"), "empty") {
        Err(e) => e.why(),
        Ok(_) => panic!("offerable"),
    };
    assert!(
        out.contains(&format!("off  empty  Can't be offered. Batonly lends only a skill that is one short file of plain instructions. This one isn't. Why: {why}.")),
        "{out}"
    );
    assert!(
        out.contains("off  pdf  Needs tools on your computer. Can't be offered yet. Why: "),
        "{out}"
    );
    // Switching on (the app's path too) does not carry the reason, which
    // may name a path.
    let e = switch_on(&t.cdir, &t.roots, "research", "empty", None).unwrap_err();
    assert_eq!(e.code, "skill_not_offerable");
    assert!(!e.message.contains(&why), "{}", e.message);
}

/// C18: a card's sentence and file switch are kept in the owner's record;
/// a bad sentence is refused, and the agent is offered as cards once the
/// record exists.
#[test]
fn card_settings_are_kept_in_the_owners_record() {
    let t = setup();
    assert_eq!(view(&t.cdir, "shared").unwrap().cards, None);
    let s: Sentence =
        serde_json::from_value(serde_json::json!([{"text": "Plan "}, {"gap": "what"}])).unwrap();
    set_card_sentence(&t.cdir, "shared", "trip", Some(s.clone())).unwrap();
    set_card_files(&t.cdir, "shared", "trip", true).unwrap();
    let cards = view(&t.cdir, "shared").unwrap().cards.unwrap();
    assert_eq!(cards["trip"].sentence.as_ref(), Some(&s));
    assert!(cards["trip"].files);
    let bad: Sentence =
        serde_json::from_value(serde_json::json!([{"text": "Plan\n"}, {"gap": "what"}])).unwrap();
    assert!(set_card_sentence(&t.cdir, "shared", "trip", Some(bad)).is_err());
    assert!(set_card_files(&t.cdir, "shared", "../x", true).is_err());
    set_card_sentence(&t.cdir, "shared", "trip", None).unwrap();
    let cards = view(&t.cdir, "shared").unwrap().cards.unwrap();
    assert_eq!(cards["trip"].sentence, None);
}
