//! C16 part 2: friends' cards on the owner's key are held to at most
//! `ADMISSION_SPEND_USD` per card (Sam, 15 Dec: US$0.50 per card). A grant
//! with no spend limit gets that one, a lower one keeps its own, a higher one
//! is held to it, so a friend paired with six words before invites existed is
//! not refused wholesale for a missing limit.

mod common;

use batonly_connector::daemon::ADMISSION_SPEND_USD;
use batonly_connector::policy::{
    AdmissionContext, AgentOffer, Decision, Mode1Caps, Mode3Context, TaskRequest, admit,
};
use batonly_connector::starter::StarterContext;
use batonly_core::grant::{Caps, Grant};
use batonly_core::types::{Mode, Usd};
use common::{grant, now, offer, request};

fn ctx(offer: &AgentOffer) -> AdmissionContext<'_> {
    AdmissionContext {
        now: now(),
        open_tasks: 0,
        offer,
        own_device: false,
        mode3: Mode3Context::default(),
        starter: StarterContext::default(),
    }
}

/// The test grant, Mode 1 only, with `spend` as its spend limit.
fn grant_with(spend: Option<&str>) -> Grant {
    let mut g = grant();
    g.caps.spend_usd = spend.map(|s| s.parse().unwrap());
    let a = &mut g.agents[0];
    a.modes = vec![Mode::BHosts];
    a.default_mode = Mode::BHosts;
    g
}

/// A Mode 1 request that asks for no caps of its own.
fn mode1() -> TaskRequest {
    let mut r = request();
    r.mode = Mode::BHosts;
    r.caps = None;
    r.credential = None;
    r
}

fn offer_with(friends: bool) -> AgentOffer {
    let mut o = offer();
    o.mode1_caps = Mode1Caps {
        spend: true,
        turns: true,
        friends,
    };
    o
}

fn spend_of(g: &Grant, r: &TaskRequest, o: &AgentOffer) -> Option<Usd> {
    match admit(Some(g), r, &ctx(o)).decision {
        Decision::Admit { effective_caps } | Decision::NeedsApproval { effective_caps, .. } => {
            effective_caps.spend_usd
        }
        Decision::Reject { reason, detail } => panic!("{reason:?} {detail}"),
    }
}

fn limit() -> Usd {
    ADMISSION_SPEND_USD.parse().unwrap()
}

#[test]
fn a_grant_with_no_spend_limit_gets_the_card_limit() {
    let g = grant_with(None);
    assert_eq!(spend_of(&g, &mode1(), &offer_with(true)), Some(limit()));
    // Not in friends mode: nothing is added.
    assert_eq!(spend_of(&g, &mode1(), &offer_with(false)), None);
}

#[test]
fn a_grant_with_a_lower_limit_keeps_its_own() {
    let lower: Usd = "0.10".parse().unwrap();
    assert!(lower < limit());
    let g = grant_with(Some(&lower.to_string()));
    assert_eq!(spend_of(&g, &mode1(), &offer_with(true)), Some(lower));
}

#[test]
fn a_grant_with_a_higher_limit_is_held_to_the_card_limit() {
    let higher: Usd = "2.00".parse().unwrap();
    assert!(higher > limit());
    let g = grant_with(Some(&higher.to_string()));
    assert_eq!(spend_of(&g, &mode1(), &offer_with(true)), Some(limit()));
    // A card that asks for more than the card limit, within the grant, is
    // held to it, not refused.
    let mut r = mode1();
    r.caps = Some(Caps {
        spend_usd: Some(higher.clone()),
        wall_clock_s: None,
        turns: None,
    });
    assert_eq!(spend_of(&g, &r, &offer_with(true)), Some(limit()));
    // Not in friends mode the grant's own stands.
    assert_eq!(spend_of(&g, &mode1(), &offer_with(false)), Some(higher));
}
