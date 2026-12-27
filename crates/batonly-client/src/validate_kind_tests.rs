// C53 (#1454): each check that refuses a send in plain text has a fixed
// name (`SendProblem::kind`), which the app logs; the text A sees is
// unchanged.

use super::tests::{agent, c, req};
use crate::backend::BackendError;
use crate::validate::{check_send_coded, send_problem};

fn kind_and_text(
    r: &crate::model::SendTaskRequest,
    a: &crate::model::AgentSummary,
) -> (&'static str, String) {
    let p = send_problem(a, &c(), r).unwrap_err();
    let shown = match check_send_coded(a, &c(), r).unwrap_err() {
        BackendError::Invalid(t) => t,
        e => panic!("not text: {e:?}"),
    };
    assert_eq!(p.to_string(), shown, "the text A sees is the same");
    (p.kind(), shown)
}

#[test]
fn an_empty_prompt_is_empty_prompt() {
    let mut r = req(1, None);
    r.prompt = "  ".into();
    assert_eq!(
        kind_and_text(&r, &agent()),
        (
            "empty_prompt",
            "write what you want the agent to do".to_owned()
        )
    );
}

#[test]
fn a_skill_the_agent_does_not_list_is_skill_not_offered() {
    let mut r = req(1, None);
    r.skill_id = Some("loan".into());
    let (kind, text) = kind_and_text(&r, &agent());
    assert_eq!(kind, "skill_not_offered");
    assert!(text.contains("doesn't offer the skill \"loan\""));
}

#[test]
fn a_mode_the_agent_does_not_allow_is_mode_not_allowed() {
    let mut a = agent();
    a.modes = vec![2];
    a.starter = None;
    assert_eq!(kind_and_text(&req(1, None), &a).0, "mode_not_allowed");
}

#[test]
fn an_unverified_pair_is_unverified() {
    let mut a = agent();
    a.unverified = true;
    assert_eq!(kind_and_text(&req(1, None), &a).0, "unverified");
}

#[test]
fn a_send_that_passes_has_no_problem() {
    assert!(send_problem(&agent(), &c(), &req(1, None)).is_ok());
}

/// A card from "Use a friend's agent", the gaps filled and no note: the
/// text is empty, as the friend's page sends it; the check lets it go, as
/// the requester and B's connector do (C53, #1454; Tess, Mac, 17 Dec).
#[test]
fn a_cards_first_pass_with_no_note_passes() {
    let mut r = req(1, None);
    r.prompt = String::new();
    r.card = Some(batonly_core::a2a::CardPass {
        gaps: Some(vec!["a loan of 10,000 over 5 years".into()]),
        card_revision: Some(1),
        change_of: None,
    });
    assert!(send_problem(&agent(), &c(), &r).is_ok());
    assert!(check_send_coded(&agent(), &c(), &r).is_ok());
    // With a note, too.
    r.prompt = "monthly payments please".into();
    assert!(send_problem(&agent(), &c(), &r).is_ok());
}

/// Only a first pass: a change of a card (no gaps) still needs its words.
#[test]
fn a_change_with_no_words_is_still_empty_prompt() {
    let mut r = req(1, None);
    r.prompt = " ".into();
    r.card = Some(batonly_core::a2a::CardPass {
        gaps: None,
        card_revision: None,
        change_of: Some("task-1".into()),
    });
    assert_eq!(kind_and_text(&r, &agent()).0, "empty_prompt");
}
