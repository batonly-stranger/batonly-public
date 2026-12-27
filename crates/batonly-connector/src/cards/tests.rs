//! The card vector ([card.vector.json](../../../../docs/protocol/examples/card.vector.json))
//! and the cards of agent-card-extension.cards.valid.json, checked against
//! the connector's own functions.

use std::collections::BTreeMap;

use batonly_core::a2a::{CardPass, Message, Part, Role};
use serde_json::Value;

use super::*;

const VECTOR: &str = include_str!("../../../../docs/protocol/examples/card.vector.json");
const CARDS: &str =
    include_str!("../../../../docs/protocol/examples/agent-card-extension.cards.valid.json");

fn vector() -> Value {
    serde_json::from_str(VECTOR).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap()
}

/// What a refusal is called in the vector.
fn name_of(r: &Refusal) -> String {
    match r {
        Refusal::InvalidParams { .. } => "invalid_params".into(),
        Refusal::Reject { reason, .. } => reason.as_str().into(),
    }
}

#[test]
fn the_limits_are_the_vectors() {
    let l = &vector()["limits"];
    assert_eq!(l["card_gap_chars"], CARD_GAP_CHARS);
    assert_eq!(l["card_chars"], CARD_CHARS);
    assert_eq!(l["card_change_note_chars"], CARD_CHANGE_NOTE_CHARS);
    assert_eq!(l["something_else_chars"], SOMETHING_ELSE_CHARS);
    assert_eq!(l["card_answer_chars"], CARD_ANSWER_CHARS);
    assert_eq!(l["card_gaps_max"], CARD_GAPS_MAX);
}

#[test]
fn first_passes_build_the_words_or_are_refused_as_the_vector_says() {
    let v = vector();
    let cases = v["first_pass"].as_array().unwrap();
    assert!(cases.len() >= 40);
    for c in cases {
        let name = s(&c["name"]);
        let sentence: Sentence = serde_json::from_value(c["sentence"].clone()).unwrap();
        let gaps: Vec<String> = serde_json::from_value(c["gaps"].clone()).unwrap();
        let note = c.get("note").map(s);
        let got = build_words(&sentence, &gaps, note, true);
        match (c.get("built"), c.get("refused")) {
            (Some(b), None) => assert_eq!(got.as_deref(), Ok(s(b)), "{name}"),
            (None, Some(r)) => {
                assert_eq!(got.map_err(|e| name_of(&e)), Err(s(r).to_owned()), "{name}");
            }
            _ => panic!("{name}: a case is built or refused"),
        }
    }
}

#[test]
fn free_text_is_checked_as_the_vector_says() {
    let v = vector();
    for c in v["free_text"].as_array().unwrap() {
        let name = s(&c["name"]);
        let kind = match s(&c["kind"]) {
            "change_note" => FreeText::ChangeNote,
            "something_else" => FreeText::SomethingElse,
            "answer" => FreeText::Answer,
            k => panic!("{name}: kind {k}"),
        };
        let got = check_free_text(kind, s(&c["text"])).map_err(|e| name_of(&e));
        if c["ok"] == true {
            assert_eq!(got, Ok(()), "{name}");
        } else {
            assert_eq!(got, Err(s(&c["refused"]).to_owned()), "{name}");
        }
    }
}

#[test]
fn the_sentence_record_is_kept_per_grant_and_card_as_the_vector_says() {
    let v = vector();
    for c in v["sentence_revision"].as_array().unwrap() {
        let name = s(&c["name"]);
        let mut records: BTreeMap<String, SentenceRecord> = BTreeMap::new();
        let mut current = String::new();
        for u in c["updates"].as_array().unwrap() {
            let grant = s(&u["grant"]).to_owned();
            let fp = u["sentence"].to_string();
            let rev = u["card_revision"].as_u64().unwrap();
            let next = SentenceRecord::after_sent(records.get(&grant), rev, &fp);
            records.insert(grant, next);
            current = fp;
        }
        let pass = &c["pass"];
        let fresh = SentenceRecord::fresh(
            records.get(s(&pass["grant"])),
            &current,
            pass["card_revision"].as_u64().unwrap(),
        );
        let want = s(&c["result"]);
        assert_eq!(if fresh { "accepted" } else { "card_gaps" }, want, "{name}");
    }
}

/// The cards of the valid Agent Card example.
fn example_cards() -> BTreeMap<String, Card> {
    let v: Value = serde_json::from_str(CARDS).unwrap();
    v["skills"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, e)| {
            (
                k.clone(),
                serde_json::from_value(e["card"].clone()).unwrap(),
            )
        })
        .collect()
}

fn message(texts: &[&str], files: usize, refs: Vec<String>) -> Message {
    let mut parts: Vec<Part> = texts.iter().map(|t| Part::text(*t)).collect();
    for i in 0..files {
        parts.push(Part {
            url: Some(format!("batonly-blob:{i}")),
            ..Part::default()
        });
    }
    Message {
        message_id: "m".into(),
        context_id: Some("c".into()),
        task_id: None,
        role: Role::User,
        parts,
        metadata: None,
        extensions: Vec::new(),
        reference_task_ids: refs,
    }
}

#[test]
fn rules_2_3_and_8_are_the_vectors() {
    let v = vector();
    let cards = example_cards();
    for c in v["admission"].as_array().unwrap() {
        let name = s(&c["name"]);
        let skill = c.get("skill_id").map(s);
        let card: Option<CardPass> = c
            .get("card")
            .map(|x| serde_json::from_value(x.clone()).unwrap());
        let files = usize::try_from(c.get("files").and_then(Value::as_u64).unwrap_or(0)).unwrap();
        let change_of = card.as_ref().and_then(|p| p.change_of.clone());
        let msg = match (&card, skill) {
            (Some(p), _) if p.change_of.is_some() => message(
                &["Shorter please."],
                files,
                change_of.iter().cloned().collect(),
            ),
            (Some(_), _) => message(&[], files, Vec::new()),
            (None, _) => message(&["Hello"], files, Vec::new()),
        };
        let change = change_of
            .as_ref()
            .and_then(|id| match c["cards"].get(id.as_str()).map(s) {
                Some("kept") => Some(ChangeOf::Kept),
                Some("open") => Some(ChangeOf::Open),
                Some("no_longer_kept") | None => None,
                Some(o) => panic!("{name}: {o}"),
            });
        let got = classify(skill, card.as_ref(), &msg)
            .and_then(|(kind, n)| check(&kind, n, &cards, change, true));
        let got = match got {
            Ok(_) => "admitted".to_owned(),
            Err(e) => name_of(&e),
        };
        assert_eq!(got, s(&c["result"]), "{name}");
    }
}

#[test]
fn a_pass_typed_against_an_older_sentence_is_refused_with_the_card_sent() {
    let cards = example_cards();
    let pass = CardPass {
        gaps: Some(vec!["a weekend in Porto".into()]),
        card_revision: Some(2),
        change_of: None,
    };
    let msg = message(&[], 0, Vec::new());
    let (kind, n) = classify(Some("trip-planner"), Some(&pass), &msg).unwrap();
    assert_eq!(
        check(&kind, n, &cards, None, false),
        Err(Refusal::Reject {
            reason: TaskReason::CardGaps,
            detail: STALE_DETAIL,
            send_cards: true,
        })
    );
    // A gap count that does not match sends it too; an empty gap does not.
    let pass = CardPass {
        gaps: Some(vec!["a".into(), "b".into()]),
        ..pass
    };
    let (kind, n) = classify(Some("trip-planner"), Some(&pass), &msg).unwrap();
    assert!(matches!(
        check(&kind, n, &cards, None, true),
        Err(Refusal::Reject {
            send_cards: true,
            ..
        })
    ));
    let pass = CardPass {
        gaps: Some(vec![" ".into()]),
        ..pass
    };
    let (kind, n) = classify(Some("trip-planner"), Some(&pass), &msg).unwrap();
    assert!(matches!(
        check(&kind, n, &cards, None, true),
        Err(Refusal::Reject {
            reason: TaskReason::CardGaps,
            send_cards: false,
            ..
        })
    ));
}

#[test]
fn malformed_card_tasks_are_invalid_params() {
    let first = CardPass {
        gaps: Some(vec!["x".into()]),
        card_revision: Some(1),
        change_of: None,
    };
    let change = CardPass {
        gaps: None,
        card_revision: None,
        change_of: Some("t1".into()),
    };
    let bad = |skill, card: Option<&CardPass>, msg: &Message| {
        matches!(
            classify(skill, card, msg),
            Err(Refusal::InvalidParams { .. })
        )
    };
    // Both shapes at once, or neither.
    let both = CardPass {
        change_of: Some("t1".into()),
        ..first.clone()
    };
    assert!(bad(
        Some("s"),
        Some(&both),
        &message(&["n"], 0, vec!["t1".into()])
    ));
    let none = CardPass {
        gaps: None,
        card_revision: None,
        change_of: None,
    };
    assert!(bad(Some("s"), Some(&none), &message(&[], 0, Vec::new())));
    let zero = CardPass {
        card_revision: Some(0),
        ..first.clone()
    };
    assert!(bad(Some("s"), Some(&zero), &message(&[], 0, Vec::new())));
    // A card with no skill, other than a change.
    assert!(bad(None, Some(&first), &message(&[], 0, Vec::new())));
    assert!(!bad(
        None,
        Some(&change),
        &message(&["n"], 0, vec!["t1".into()])
    ));
    // Two notes; a data part; a reference on a first pass.
    assert!(bad(
        Some("s"),
        Some(&first),
        &message(&["a", "b"], 0, Vec::new())
    ));
    let mut with_data = message(&[], 0, Vec::new());
    with_data.parts.push(Part {
        data: Some(serde_json::json!({"a": 1})),
        ..Part::default()
    });
    assert!(bad(Some("s"), Some(&first), &with_data));
    assert!(bad(
        Some("s"),
        Some(&first),
        &message(&[], 0, vec!["t1".into()])
    ));
    // A change: exactly one note, referenceTaskIds equal to change_of.
    assert!(bad(
        Some("s"),
        Some(&change),
        &message(&[], 0, vec!["t1".into()])
    ));
    assert!(bad(
        Some("s"),
        Some(&change),
        &message(&["n"], 0, Vec::new())
    ));
    assert!(bad(
        Some("s"),
        Some(&change),
        &message(&["n"], 0, vec!["t2".into()])
    ));
    // "Something else": exactly one text part.
    assert!(bad(None, None, &message(&[], 1, Vec::new())));
    assert!(bad(None, None, &message(&["a", "b"], 0, Vec::new())));
    // A closed `card`: a member for finished text does not parse.
    assert!(
        serde_json::from_value::<CardPass>(
            serde_json::json!({"gaps": ["x"], "card_revision": 1, "text": "finished"})
        )
        .is_err()
    );
}

/// N20 (Dee, 16 Dec 2026): one form for every card, "<Name>: [what you
/// need]", from the card's name only; a name the rule refuses gives way
/// to the ID.
#[test]
fn the_rule_drafts_one_form_from_the_name() {
    let d = Sentence::draft("Trip planner", "trip-planner");
    assert_eq!(
        serde_json::to_value(&d).unwrap(),
        serde_json::json!([{"text": "Trip planner: "}, {"gap": "what you need"}])
    );
    assert_eq!(d.check(), Ok(()));
    assert_eq!(
        build_words(&d, &["a weekend".into()], None, true).unwrap(),
        "Trip planner: a weekend"
    );
    // A name the sentence can't hold (over card_fixed_chars): the ID.
    let huge = "n".repeat(CARD_FIXED_CHARS);
    let d = Sentence::draft(&huge, "trip-planner");
    assert_eq!(
        serde_json::to_value(&d).unwrap()[0]["text"],
        "trip-planner: "
    );
    // A name that breaks the rule for fixed words: the ID.
    let d = Sentence::draft("Trip\u{202E}planner", "trip-planner");
    assert_eq!(
        serde_json::to_value(&d).unwrap()[0]["text"],
        "trip-planner: "
    );
}

/// Dee's rule for the name a person reads (16 Dec 2026), on her examples
/// and on Tess's real skills.
#[test]
fn a_skill_id_reads_as_a_name() {
    for (id, name) in [
        ("loan-calculator", "Loan calculator"),
        ("report-writer", "Report writer"),
        ("trip-planner", "Trip planner"),
        ("pdf-v2", "Pdf v2"),
        ("GitHub-helper", "GitHub helper"),
        ("report.writer", "Report writer"),
        ("tax_2026-helper", "Tax 2026 helper"),
        ("v1.2-notes", "V1.2 notes"),
        // Runs of marks are one space; marks at the ends go.
        ("-loan--calculator_", "Loan calculator"),
        ("a.-b", "A b"),
        // A dot beside one digit only is a space.
        ("v1.x", "V1 x"),
        ("x.2", "X 2"),
        // Digits first: nothing to capitalise.
        ("2026-taxes", "2026 taxes"),
        ("tone", "Tone"),
        // Only marks: the name as it is.
        ("-._", "-._"),
    ] {
        assert_eq!(readable_name(id), name, "{id}");
    }
}

/// Tess's real skills (16 Dec 2026): descriptions of 213 and 218
/// characters, over the 200 the old rule allowed, which then gave
/// "loan-calculator: what you need". The card now reads its readable
/// name, and no word of the description reaches the sentence.
#[test]
fn a_long_description_drafts_the_same_card() {
    let loan = "Works out a monthly loan payment, total interest and total cost from an amount, a yearly rate and a number of years. If one of the three numbers is missing, asks the friend for it first. Shows the numbers it used.";
    assert_eq!(loan.chars().count(), 213);
    let skill = crate::daemon::SkillSpec {
        id: "loan-calculator".into(),
        name: Some(readable_name("loan-calculator")),
        description: Some(loan.into()),
        tags: Vec::new(),
    };
    let (d, drafted) = sentence_of(None, &skill.id, &skill.label());
    assert!(drafted);
    assert_eq!(
        serde_json::to_value(&d).unwrap(),
        serde_json::json!([{"text": "Loan calculator: "}, {"gap": "what you need"}])
    );
    let json = serde_json::to_string(&d).unwrap();
    assert!(!json.contains("monthly"), "{json}");
}

/// N20: the sentence is the owner's when they set one, kept as they
/// wrote it; the draft otherwise; and an owner's sentence that no longer
/// passes the check gives way to the draft, never to no card.
#[test]
fn the_owners_sentence_wins_over_the_draft() {
    let label = Label {
        name: "tone".into(),
    };
    let (d, drafted) = sentence_of(None, "tone", &label);
    assert!(drafted);
    assert_eq!(d, Sentence::draft("tone", "tone"));
    let mine: Sentence = serde_json::from_value(serde_json::json!([
        {"text": "Make "}, {"gap": "which text", "word": "my letter"}, {"text": " calmer"}
    ]))
    .unwrap();
    let set = CardSetting {
        sentence: Some(mine.clone()),
        files: true,
        ..Default::default()
    };
    assert_eq!(
        sentence_of(Some(&set), "tone", &label),
        (mine.clone(), false)
    );
    let cards = cards_of(&[("tone".to_owned(), set)].into(), [("tone", &label)]);
    assert_eq!(cards["tone"].sentence, mine);
    assert!(cards["tone"].files);
    let bad = CardSetting {
        sentence: Some(Sentence(vec![SentencePart::Text(TextPart {
            text: "x".into(),
        })])),
        files: false,
        ..Default::default()
    };
    assert_eq!(sentence_of(Some(&bad), "tone", &label), (d, true));
}

#[test]
fn every_example_sentence_is_kept() {
    for (k, c) in example_cards() {
        assert_eq!(c.sentence.check(), Ok(()), "{k}");
    }
    let v = vector();
    for c in v["first_pass"].as_array().unwrap() {
        let sentence: Sentence = serde_json::from_value(c["sentence"].clone()).unwrap();
        // The long-sentence cases are over card_fixed_chars on purpose.
        if sentence.0.iter().all(|p| match p {
            SentencePart::Text(t) => t.text.chars().count() <= CARD_FIXED_CHARS,
            SentencePart::Gap(_) => true,
        }) && sentence
            .0
            .iter()
            .filter_map(|p| match p {
                SentencePart::Text(t) => Some(t.text.chars().count()),
                SentencePart::Gap(_) => None,
            })
            .sum::<usize>()
            <= CARD_FIXED_CHARS
        {
            assert_eq!(sentence.check(), Ok(()), "{}", s(&c["name"]));
        }
    }
}

#[test]
fn a_sentence_the_owner_writes_keeps_the_rule_for_a_gap() {
    let t = |text: &str| SentencePart::Text(TextPart { text: text.into() });
    let g = |gap: &str| {
        SentencePart::Gap(GapPart {
            gap: gap.into(),
            word: None,
        })
    };
    assert!(Sentence(vec![t("Do "), g("what")]).check().is_ok());
    // No gap, five gaps, ten parts, an empty text part.
    assert!(Sentence(vec![t("Do it.")]).check().is_err());
    assert!(
        Sentence(vec![g("a"), g("b"), g("c"), g("d"), g("e")])
            .check()
            .is_err()
    );
    assert!(Sentence(vec![t("Do ")]).check().is_err());
    assert!(Sentence(vec![t(""), g("a")]).check().is_err());
    // A line feed or a hidden character in the fixed words or a hint.
    assert!(Sentence(vec![t("Do\n\nthis: "), g("a")]).check().is_err());
    assert!(Sentence(vec![t("Do "), g("wh\u{200B}at")]).check().is_err());
    // Fixed words over 500 characters in all, a hint over 60.
    let long = "x".repeat(251);
    assert!(Sentence(vec![t(&long), g("a"), t(&long)]).check().is_err());
    assert!(
        Sentence(vec![t("Do "), g(&"h".repeat(61))])
            .check()
            .is_err()
    );
    // Unknown members are refused.
    assert!(
        serde_json::from_value::<Sentence>(serde_json::json!([{"gap": "a", "hint": "b"}])).is_err()
    );
    assert!(
        serde_json::from_value::<Sentence>(serde_json::json!([{"text": "a", "gap": "b"}])).is_err()
    );
}

#[test]
fn the_card_rule_leaves_is_hidden_unchanged() {
    // The allowance is the card rule's only.
    assert!(batonly_core::text::is_hidden('\u{200D}'));
    assert!(batonly_core::text::is_hidden('\u{FE0F}'));
    assert!(text_ok("\u{2764}\u{FE0F}\u{200D}\u{1F525}", false));
}
