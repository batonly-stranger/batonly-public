//! The owner's sentence (C102): the terminal's brackets and the one check
//! the app and the terminal share.

use super::*;

fn gap(h: &str) -> SentencePart {
    SentencePart::Gap(GapPart {
        gap: h.into(),
        word: None,
    })
}

fn text(t: &str) -> SentencePart {
    SentencePart::Text(TextPart { text: t.into() })
}

#[test]
fn brackets_are_gaps_and_the_rest_is_kept_as_typed() {
    let p = parse("Plan a trip to [where]").unwrap();
    assert_eq!(p, vec![text("Plan a trip to "), gap("where"), text("")]);
    let s = to_save(p).unwrap();
    assert_eq!(s.0, vec![text("Plan a trip to "), gap("where")]);
    assert_eq!(shown(&s), "Plan a trip to [where]");
    let s = to_save(parse("[what] for [whom], please").unwrap()).unwrap();
    assert_eq!(shown(&s), "[what] for [whom], please");
}

#[test]
fn a_bracket_out_of_place_is_refused() {
    for typed in ["a [b", "a ]b[", "a [b [c]]", "a b]"] {
        assert_eq!(parse(typed), Err(REFUSED), "{typed}");
    }
}

#[test]
fn each_cause_has_its_own_code() {
    let check = |t: &str| to_save(parse(t).unwrap()).map(|_| ());
    assert_eq!(check("Plan [  ]"), Err(GAP_EMPTY));
    assert_eq!(check("Plan\u{200b} [x]"), Err(HIDDEN));
    assert_eq!(
        check(&format!("{} [x]", "a".repeat(CARD_FIXED_CHARS + 1))),
        Err(TOO_LONG)
    );
    assert_eq!(
        check(&format!("Plan [{}]", "h".repeat(CARD_HINT_CHARS + 1))),
        Err(HINT_TOO_LONG)
    );
    assert_eq!(check("No gap at all"), Err(REFUSED));
    assert_eq!(check("Plan a trip to [where]"), Ok(()));
}

#[test]
fn a_gaps_first_word_shows_before_its_brackets() {
    let s = Sentence(vec![
        text("Plan "),
        SentencePart::Gap(GapPart {
            gap: "where".into(),
            word: Some("to".into()),
        }),
    ]);
    assert_eq!(shown(&s), "Plan to [where]");
}
