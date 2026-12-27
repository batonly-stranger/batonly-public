use std::collections::{BTreeMap, BTreeSet};

use batonly_core::grant::{Grant, GrantStatus, SkillPolicy};
use batonly_core::types::Timestamp;
use serde_json::Value;

use crate::owner_skills::OwnerView;

use super::switched_revision;

fn at(s: i64) -> Timestamp {
    Timestamp::from_unix_seconds(1_800_000_000 + s)
}

/// A grant at admission's shape: two skills `auto`, unnamed ones refused,
/// plain questions `auto`.
fn admitted() -> Grant {
    let v: Value = serde_json::from_str(include_str!(
        "../../../../../docs/protocol/examples/grant.valid.json"
    ))
    .unwrap();
    let mut g = Grant::from_value(&v).unwrap();
    g.status = GrantStatus::Active;
    g.issued_at = at(0);
    g.expires_at = Some(at(90 * 86_400));
    let a = &mut g.agents[0];
    a.skills = [
        ("summarise".to_owned(), SkillPolicy::Auto),
        ("web-research".to_owned(), SkillPolicy::Auto),
    ]
    .into();
    a.default_skill_policy = SkillPolicy::Never;
    a.plain_chat = Some(SkillPolicy::Auto);
    g
}

fn view(on: &[&str], something_else: Option<bool>) -> BTreeMap<String, OwnerView> {
    [(
        "research".to_owned(),
        OwnerView {
            on: on.iter().map(|s| (*s).to_owned()).collect::<BTreeSet<_>>(),
            something_else,
            ask_each_task: None,
            cards: None,
        },
    )]
    .into()
}

/// A skill switched off leaves the grant as its next revision, issued now;
/// everything else (the end, the caps, plain questions) is kept.
#[test]
fn a_skill_switched_off_leaves_the_grant() {
    let g = admitted();
    let r = switched_revision(&g, &view(&["summarise"], Some(true)), at(60)).unwrap();
    assert_eq!(r.revision, g.revision + 1);
    assert_eq!(r.issued_at, at(60));
    assert_eq!(
        r.agents[0].skills,
        [("summarise".to_owned(), SkillPolicy::Auto)].into()
    );
    assert_eq!(r.agents[0].plain_chat, Some(SkillPolicy::Auto));
    let mut back = r.clone();
    back.revision = g.revision;
    back.issued_at = g.issued_at;
    back.agents.clone_from(&g.agents);
    assert_eq!(
        back, g,
        "only the skills, the revision and when it was issued change"
    );
}

/// "Something else" off: plain questions `never`, the skills kept; and a
/// grant already `never` there is not issued again.
#[test]
fn something_else_off_makes_plain_questions_never() {
    let g = admitted();
    let on = ["summarise", "web-research"];
    let r = switched_revision(&g, &view(&on, Some(false)), at(60)).unwrap();
    assert_eq!(r.agents[0].plain_chat, Some(SkillPolicy::Never));
    assert_eq!(r.agents[0].skills, g.agents[0].skills);
    assert_eq!(
        switched_revision(&r, &view(&on, Some(false)), at(120)),
        None
    );
}

/// Switch-on never widens a live grant (Sam, 16 Dec 2026): a skill switched
/// on that the grant does not list, or "Something else" on for a grant that
/// has it `never`, adds nothing; and nothing changed is no revision.
#[test]
fn switching_on_never_widens() {
    let g = admitted();
    let all = ["summarise", "web-research", "tone"];
    assert_eq!(switched_revision(&g, &view(&all, Some(true)), at(60)), None);
    assert_eq!(switched_revision(&g, &view(&all, None), at(60)), None);
    let mut closed = g.clone();
    closed.agents[0].plain_chat = Some(SkillPolicy::Never);
    closed.agents[0].skills.clear();
    assert_eq!(
        switched_revision(&closed, &view(&all, Some(true)), at(60)),
        None
    );
}

/// An agent whose switches can't be read is left as it is; a grant not in
/// force or past its end, or one whose unnamed skills are not refused (not the admission's
/// shape), is never re-issued.
#[test]
fn what_is_left_alone() {
    let g = admitted();
    assert_eq!(switched_revision(&g, &BTreeMap::new(), at(60)), None);
    let mut revoked = g.clone();
    revoked.status = GrantStatus::Revoked;
    assert_eq!(
        switched_revision(&revoked, &view(&[], Some(false)), at(60)),
        None
    );
    // Past its end: the access has ended, nothing is sent again.
    assert_eq!(
        switched_revision(&g, &view(&[], Some(false)), at(91 * 86_400)),
        None
    );
    let mut open = g;
    open.agents[0].default_skill_policy = SkillPolicy::Ask;
    assert_eq!(
        switched_revision(&open, &view(&[], Some(false)), at(60)),
        None
    );
}
