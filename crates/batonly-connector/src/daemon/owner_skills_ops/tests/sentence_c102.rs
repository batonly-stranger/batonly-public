//! C102 (#1822): `batonly connector skills sentence` and the app's
//! `card.sentence_set` change one sentence; each reads what the other set,
//! and `skills list` shows it under the skill's name.

use super::*;

fn list(o: &Owner) -> String {
    let mut out = Vec::new();
    owner_skills::cli::list(&o.cdir, &o.setup.roots, "research", &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

fn sentence(o: &Owner, typed: &str) -> Result<String, owner_skills::cli::NotSaved> {
    let mut out = Vec::new();
    owner_skills::cli::set_sentence(&o.cdir, "research", "tone", typed, &mut out)
        .map(|()| String::from_utf8(out).unwrap())
}

#[test]
fn the_terminal_command_and_the_app_op_share_one_sentence() {
    let o = Owner::new();
    // Not switched on: nothing written, the app's "wasn't saved" line.
    let e = sentence(&o, "Plan a trip to [where]").unwrap_err();
    assert_eq!(e.line, owner_skills::cli::SENTENCE_NOT_SAVED);
    assert_eq!(e.code, Some("skill_not_found"));
    assert_eq!(o.run("skill.switch_on", Some("tone"), None)["ok"], true);

    // The drafted sentence shows under the name, gaps in brackets.
    let drafted = crate::cards::owner_sentence::shown(&crate::cards::Sentence::draft(
        &crate::cards::readable_name("tone"),
        "tone",
    ));
    assert!(
        list(&o).contains("on   tone  ")
            && list(&o).contains(&format!("     Sentence: \u{201c}{drafted}\u{201d}\n")),
        "{}",
        list(&o)
    );

    // The command saves it; the app's card reads it.
    assert_eq!(
        sentence(&o, "Plan a trip to [where]").unwrap(),
        "Saved. Friends see: \u{201c}Plan a trip to [where]\u{201d}\n"
    );
    let card = o.tone_card().unwrap();
    assert_eq!(card["drafted"], false, "{card}");
    assert_eq!(
        card["sentence"],
        json!([{"text": "Plan a trip to "}, {"gap": "where"}])
    );
    assert!(
        list(&o).contains("     Sentence: \u{201c}Plan a trip to [where]\u{201d}\n"),
        "{}",
        list(&o)
    );

    // The app sets one; the command's list reads it.
    let mine = json!([{"text": "Check "}, {"gap": "which contract"}, {"text": " for me"}]);
    assert_eq!(
        o.run("card.sentence_set", Some("tone"), Some(&mine))["ok"],
        true
    );
    assert!(
        list(&o).contains("     Sentence: \u{201c}Check [which contract] for me\u{201d}\n"),
        "{}",
        list(&o)
    );
}

#[test]
fn a_sentence_the_app_refuses_is_refused_with_the_apps_line_and_nothing_written() {
    let o = Owner::new();
    assert_eq!(o.run("skill.switch_on", Some("tone"), None)["ok"], true);
    for (typed, line) in [
        (
            "No gap",
            "Batonly can't use the sentence as typed. Keep it short, and give every gap a few words.",
        ),
        (
            "Plan [ ]",
            "Every gap needs a few words that say what goes there, such as \"what you need\".",
        ),
        (
            "Plan [where",
            "Batonly can't use the sentence as typed. Keep it short, and give every gap a few words.",
        ),
        (
            "Plan\u{202e} [x]",
            "Something in this sentence can't be used. Delete it and type it again by hand.",
        ),
    ] {
        let e = sentence(&o, typed).unwrap_err();
        assert_eq!(e.line, line, "{typed:?}");
        assert_eq!(e.code, None, "the cause is the whole answer");
    }
    assert_eq!(o.tone_card().unwrap()["drafted"], true);
}

#[test]
fn the_lists_words_are_the_apps() {
    let o = Owner::new();
    let l = list(&o);
    assert!(
        l.contains("Something else: on (not set yet; a friend let in with six words before this version keeps their own setting)\n"),
        "{l}"
    );
    assert!(
        l.contains("Ask me before each task: off (not set yet; a friend let in with six words before this version keeps their own setting)\n"),
        "{l}"
    );
    assert_eq!(o.run("sharing.something_else_off", None, None)["ok"], true);
    assert!(list(&o).contains("Something else: off\n"), "{}", list(&o));
}
