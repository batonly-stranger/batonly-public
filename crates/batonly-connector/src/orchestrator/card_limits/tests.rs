//! The codes a card ends with at its limits (C28).

use std::collections::HashMap;
use std::sync::Arc;

use batonly_core::a2a::TaskState;
use batonly_core::protocol::TaskReason;
use batonly_core::types::DeviceId;
use batonly_proxy::friends_key::FriendsKeyCause;
use serde_json::json;

use super::{LIMIT_COST, LIMIT_TIME};
use crate::clock::{Clock, ManualClock};
use crate::orchestrator::Orchestrator;
use crate::orchestrator::friends_key::FRIENDS_KEY_FAILED;
use crate::runtime::fake::{FakeAdapter, openclaw_like};
use crate::store::TaskStore;

fn orch(dir: &std::path::Path) -> Orchestrator {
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
        config: crate::orchestrator::Config::default(),
        unverified: Arc::new(|_: &DeviceId| false),
    })
}

/// Stores a working task, a card when `card` is set.
fn open(o: &Orchestrator, id: &str, card: bool) {
    let mut t = crate::store::tests::record(id, &format!("m-{id}"), TaskState::Working);
    if card {
        t.card_id = Some(id.to_owned());
        t.version = Some(1);
    }
    o.inner.store.insert_task(&t, &[]).unwrap();
}

async fn fail_at(
    o: &Orchestrator,
    id: &str,
    reason: TaskReason,
) -> serde_json::Map<String, serde_json::Value> {
    o.fail(id, reason, false, json!({}))
        .await
        .unwrap()
        .unwrap()
        .meta
}

/// A card that runs out of its time ends with `limit_time`, and one at its
/// spend limit with `limit_cost`, beside the task's own reason.
#[tokio::test]
async fn a_card_at_its_limits_ends_with_the_slips_codes() {
    let d = tempfile::tempdir().unwrap();
    let o = orch(d.path());
    open(&o, "time", true);
    open(&o, "cost", true);
    let m = fail_at(&o, "time", TaskReason::CapWallClock).await;
    assert_eq!(m["code"], LIMIT_TIME, "{m:?}");
    assert_eq!(m["reason"], "cap_wall_clock");
    let m = fail_at(&o, "cost", TaskReason::CapSpend).await;
    assert_eq!(m["code"], LIMIT_COST, "{m:?}");
    assert_eq!(m["reason"], "cap_spend");
}

/// A task that is not a card, and a card ending for another reason, get
/// no limit code.
#[tokio::test]
async fn only_a_card_at_a_limit_gets_a_limit_code() {
    let d = tempfile::tempdir().unwrap();
    let o = orch(d.path());
    open(&o, "task", false);
    open(&o, "turns", true);
    open(&o, "error", true);
    let m = fail_at(&o, "task", TaskReason::CapWallClock).await;
    assert!(m.get("code").is_none(), "{m:?}");
    let m = fail_at(&o, "turns", TaskReason::CapTurns).await;
    assert!(m.get("code").is_none(), "{m:?}");
    let m = fail_at(&o, "error", TaskReason::RuntimeError).await;
    assert!(m.get("code").is_none(), "{m:?}");
}

/// The owner's key failing on the card is its cause, even at the spend
/// limit; a code the end names itself is kept.
#[tokio::test]
async fn a_code_already_given_is_kept() {
    let d = tempfile::tempdir().unwrap();
    let o = orch(d.path());
    open(&o, "key", true);
    open(&o, "own", true);
    o.note_friends_key_failed("key", FriendsKeyCause::NoCredit, 402);
    let m = fail_at(&o, "key", TaskReason::CapSpend).await;
    assert_eq!(m["code"], FRIENDS_KEY_FAILED, "{m:?}");
    let m = o
        .fail(
            "own",
            TaskReason::CapWallClock,
            false,
            json!({"code": "friends_route_unset"}),
        )
        .await
        .unwrap()
        .unwrap()
        .meta;
    assert_eq!(m["code"], "friends_route_unset", "{m:?}");
}

/// errors.md § A friend's card at its limits lists exactly these codes.
#[test]
fn the_documented_codes_are_the_ones_sent() {
    let doc = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/protocol/errors.md"),
    )
    .unwrap();
    let start = doc
        .find("\n## A friend's card at its limits (C28)\n")
        .expect("the section");
    let rest = &doc[start + 1..];
    let section = &rest[..rest[3..].find("\n## ").map_or(rest.len(), |i| i + 3)];
    let mut documented: Vec<&str> = section
        .lines()
        .filter_map(|l| l.strip_prefix("| `"))
        .filter_map(|l| l.split('`').next())
        .collect();
    documented.sort_unstable();
    let mut sent = vec![LIMIT_COST, LIMIT_TIME];
    sent.sort_unstable();
    assert_eq!(documented, sent);
}
