//! C28 (#1429): limits that hold. A friend's card runs at most
//! `ADMISSION_WALL_CLOCK_S` (the friend's slip says "60 minutes"), whatever
//! its grant allows and also when the grant sets no wall clock; and there is
//! no daily limit on cards (Sam).

mod common;

use std::collections::BTreeMap;

use batonly_connector::daemon::pair_invite::ADMISSION_WALL_CLOCK_S;
use batonly_connector::owner_skills::OwnerView;
use batonly_connector::policy::{
    AdmissionContext, AgentOffer, Decision, Mode3Context, OverCeiling, TaskRequest, admit,
    apply_wall_clock_ceiling, card_wall_clock_ceiling,
};
use batonly_connector::starter::StarterContext;
use batonly_core::grant::{Caps, Grant};
use batonly_core::types::{Mode, Timestamp};
use common::{grant, now, offer, request};

fn ctx(offer: &AgentOffer, now: Timestamp) -> AdmissionContext<'_> {
    AdmissionContext {
        now,
        open_tasks: 0,
        offer,
        own_device: false,
        mode3: Mode3Context::default(),
        starter: StarterContext::default(),
    }
}

/// The test grant, Mode 1 only, with `wall` as its only wall-clock cap
/// (the agent's own is taken out).
fn grant_with(wall: Option<u64>) -> Grant {
    let mut g = grant();
    g.caps.wall_clock_s = wall;
    let a = &mut g.agents[0];
    a.caps = None;
    a.modes = vec![Mode::BHosts];
    a.default_mode = Mode::BHosts;
    g
}

/// A Mode 1 request asking `wall` (or no caps at all).
fn mode1(wall: Option<u64>) -> TaskRequest {
    let mut r = request();
    r.mode = Mode::BHosts;
    r.caps = wall.map(|w| Caps {
        spend_usd: None,
        wall_clock_s: Some(w),
        turns: None,
    });
    r.credential = None;
    r
}

/// The agent offered as cards (the owner's record exists), or not.
fn offer_as(cards: bool) -> AgentOffer {
    let mut o = offer();
    if cards {
        o.owner = Some(Ok(OwnerView {
            on: ["summarise".to_owned()].into_iter().collect(),
            cards: Some(BTreeMap::new()),
            ..OwnerView::default()
        }));
    }
    o
}

/// The wall clock a task gets: admission, then the connector's ceiling
/// (`ceiling`, as the orchestrator applies it).
fn wall_of(g: &Grant, r: &TaskRequest, o: &AgentOffer, ceiling: Option<u64>) -> Option<u64> {
    let mut d = admit(Some(g), r, &ctx(o, now())).decision;
    apply_wall_clock_ceiling(
        &mut d,
        Some(g),
        &r.agent_id,
        card_wall_clock_ceiling(o, ceiling),
        OverCeiling::Refuse,
    );
    match d {
        Decision::Admit { effective_caps } | Decision::NeedsApproval { effective_caps, .. } => {
            effective_caps.wall_clock_s
        }
        Decision::Reject { reason, detail } => panic!("{reason:?} {detail}"),
    }
}

const FOUR_HOURS: u64 = 14_400;

#[test]
fn a_card_under_a_longer_grant_is_held_to_the_hour() {
    let g = grant_with(Some(FOUR_HOURS));
    assert_eq!(
        wall_of(&g, &mode1(None), &offer_as(true), Some(FOUR_HOURS)),
        Some(ADMISSION_WALL_CLOCK_S)
    );
    // A card asking for more, within the grant, is held, not refused.
    assert_eq!(
        wall_of(&g, &mode1(Some(7200)), &offer_as(true), Some(FOUR_HOURS)),
        Some(ADMISSION_WALL_CLOCK_S)
    );
    // A task to an agent not offered as cards keeps its grant's.
    assert_eq!(
        wall_of(&g, &mode1(None), &offer_as(false), Some(FOUR_HOURS)),
        Some(FOUR_HOURS)
    );
}

#[test]
fn a_card_under_a_grant_with_no_wall_clock_gets_the_hour_not_the_ceiling() {
    let g = grant_with(None);
    assert_eq!(
        wall_of(&g, &mode1(None), &offer_as(true), Some(FOUR_HOURS)),
        Some(ADMISSION_WALL_CLOCK_S)
    );
    // No ceiling configured: still the hour.
    assert_eq!(
        wall_of(&g, &mode1(None), &offer_as(true), None),
        Some(ADMISSION_WALL_CLOCK_S)
    );
    // Not a card: the connector's ceiling, as before.
    assert_eq!(
        wall_of(&g, &mode1(None), &offer_as(false), Some(FOUR_HOURS)),
        Some(FOUR_HOURS)
    );
}

#[test]
fn a_shorter_limit_is_kept() {
    // The grant's own.
    let g = grant_with(Some(1800));
    assert_eq!(
        wall_of(&g, &mode1(None), &offer_as(true), Some(FOUR_HOURS)),
        Some(1800)
    );
    // The connector's ceiling, when the owner set it lower.
    let g = grant_with(None);
    assert_eq!(
        wall_of(&g, &mode1(None), &offer_as(true), Some(600)),
        Some(600)
    );
    assert_eq!(
        card_wall_clock_ceiling(&offer_as(true), Some(600)),
        Some(600)
    );
    assert_eq!(card_wall_clock_ceiling(&offer_as(false), None), None);
}

/// Sam: no daily limit on cards. Cards one after another, more than a day's
/// worth inside one day and on into the next, are each admitted.
#[test]
fn there_is_no_daily_limit_on_cards() {
    let g = grant_with(Some(ADMISSION_WALL_CLOCK_S));
    let o = offer_as(true);
    let start = now();
    for i in 0..500_i64 {
        // Every 5 minutes: 500 cards over about 42 hours.
        let at = start.plus_seconds(i * 300);
        let d = admit(Some(&g), &mode1(None), &ctx(&o, at)).decision;
        assert!(
            !matches!(d, Decision::Reject { .. }),
            "card {i} at {at}: {d:?}"
        );
    }
}
