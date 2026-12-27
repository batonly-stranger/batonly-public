//! The orchestrator's ceiling step for a card (C28, Randy on 1689): it
//! takes the offer admission read, and a card whose grant sets no
//! wall-clock cap gets an hour, not the connector's ceiling.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use batonly_core::grant::Caps;
use batonly_core::types::DeviceId;

use crate::clock::{Clock, ManualClock};
use crate::daemon::pair_invite::ADMISSION_WALL_CLOCK_S;
use crate::orchestrator::Orchestrator;
use crate::owner_skills::OwnerView;
use crate::policy::{AgentOffer, Decision, OverCeiling};
use crate::runtime::fake::{FakeAdapter, openclaw_like};
use crate::store::TaskStore;

const FOUR_HOURS: u64 = 14_400;

/// An orchestrator whose connector ceiling is `ceiling` and which has no
/// offers of its own: the step can only learn of cards from its argument.
fn orch(dir: &std::path::Path, ceiling: Option<u64>) -> Orchestrator {
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(
        batonly_core::types::Timestamp::from_unix_seconds(1_800_000_000),
    ));
    Orchestrator::new(crate::orchestrator::Deps {
        store: TaskStore::open(&dir.join("tasks.sqlite")).unwrap(),
        adapter: Arc::new(FakeAdapter::new(openclaw_like(), Arc::clone(&clock))),
        outbox: Arc::new(crate::outbox::MemoryOutbox::new()),
        blobs: Arc::new(crate::blob::MemoryBlobStore::new()),
        proxy: Arc::new(crate::orchestrator::NoProxy),
        hook: Arc::new(crate::orchestrator::AskRequester),
        clock,
        offers: HashMap::new(),
        config: crate::orchestrator::Config {
            default_wall_clock_s: ceiling,
            ..crate::orchestrator::Config::default()
        },
        unverified: Arc::new(|_: &DeviceId| false),
    })
}

fn offer_as(cards: bool) -> AgentOffer {
    let mut o = AgentOffer::default();
    if cards {
        o.owner = Some(Ok(OwnerView {
            cards: Some(BTreeMap::new()),
            ..OwnerView::default()
        }));
    }
    o
}

/// What the step leaves of an admitted task asking no wall clock, under a
/// grant with none (`None`: no grant), as `over` says.
fn wall_after(o: &Orchestrator, offer: &AgentOffer, over: OverCeiling) -> Option<u64> {
    let mut d = Decision::Admit {
        effective_caps: Caps::default(),
    };
    o.apply_wall_clock_ceiling(&mut d, None, "research", offer, over);
    match d {
        Decision::Admit { effective_caps } => effective_caps.wall_clock_s,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_card_with_no_wall_clock_in_its_grant_gets_the_hour() {
    let d = tempfile::tempdir().unwrap();
    let o = orch(d.path(), Some(FOUR_HOURS));
    for over in [OverCeiling::Refuse, OverCeiling::Clamp] {
        assert_eq!(
            wall_after(&o, &offer_as(true), over),
            Some(ADMISSION_WALL_CLOCK_S),
            "{over:?}"
        );
        // Not a card: the connector's ceiling, as before.
        assert_eq!(wall_after(&o, &offer_as(false), over), Some(FOUR_HOURS));
    }
    // No ceiling configured: a card still gets the hour, anything else none.
    let o = orch(d.path(), None);
    assert_eq!(
        wall_after(&o, &offer_as(true), OverCeiling::Refuse),
        Some(ADMISSION_WALL_CLOCK_S)
    );
    assert_eq!(wall_after(&o, &offer_as(false), OverCeiling::Refuse), None);
}

/// The step reads no owner record of its own: with the orchestrator's own
/// offers empty, only the offer passed in makes the task a card.
#[test]
fn the_step_takes_the_offer_it_is_given() {
    let d = tempfile::tempdir().unwrap();
    let o = orch(d.path(), Some(FOUR_HOURS));
    assert!(o.offer_now("research").cards().is_none());
    assert_eq!(
        wall_after(&o, &offer_as(true), OverCeiling::Refuse),
        Some(ADMISSION_WALL_CLOCK_S)
    );
}
