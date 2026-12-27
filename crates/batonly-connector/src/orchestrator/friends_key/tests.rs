//! The owner's key state on friends' cards (C16 part 4).

use std::collections::HashMap;
use std::sync::Arc;

use batonly_core::types::DeviceId;
use batonly_proxy::friends_key::FriendsKeyCause;

use super::*;
use crate::clock::{Clock, ManualClock};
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

/// Stores each card as open (working), so its refusal may mark it.
fn open_cards(o: &Orchestrator, ids: impl IntoIterator<Item = String>) {
    for id in ids {
        let t = crate::store::tests::record(
            &id,
            &format!("m-{id}"),
            batonly_core::a2a::TaskState::Working,
        );
        o.inner.store.insert_task(&t, &[]).unwrap();
    }
}

/// Each card the key failed on is marked once, until its end takes it or
/// the key answers on that card; the marks are bounded and a full set
/// drops none.
#[test]
fn a_card_is_marked_until_its_end_or_its_next_answer() {
    let d = tempfile::tempdir().unwrap();
    let o = orch(d.path());
    open_cards(&o, (0..=MAX_MARKED).map(|i| format!("t{i}")));
    assert!(!o.take_friends_key_task("t1"));
    o.note_friends_key_failed("t1", FriendsKeyCause::Limit, 403);
    o.note_friends_key_failed("t2", FriendsKeyCause::Limit, 403);
    // The key answering on another card leaves this card's mark: its turn
    // still failed.
    o.note_friends_served("t2");
    assert!(o.take_friends_key_task("t1"));
    assert!(!o.take_friends_key_task("t1"), "taken once");
    // The key answered on t2 after its refusal: its turn went on, so a
    // later end for another cause is not the key's.
    assert!(!o.take_friends_key_task("t2"));
    for i in 0..=MAX_MARKED {
        o.note_friends_key_failed(&format!("t{i}"), FriendsKeyCause::Unnamed, 402);
    }
    let kept: Vec<usize> = (0..=MAX_MARKED)
        .filter(|i| o.take_friends_key_task(&format!("t{i}")))
        .collect();
    assert_eq!(kept, (0..MAX_MARKED).collect::<Vec<_>>(), "the first stay");
}

/// A card the key failed on ends `FAILED` with the code the friend's slip
/// reads; another card's end carries none, and a code already given stays.
#[tokio::test]
async fn a_card_the_key_failed_on_ends_with_its_code() {
    use batonly_core::a2a::TaskState;
    use batonly_core::protocol::TaskReason;
    let d = tempfile::tempdir().unwrap();
    let o = orch(d.path());
    for id in ["t1", "t2", "t3"] {
        let t = crate::store::tests::record(id, &format!("m-{id}"), TaskState::Working);
        o.inner.store.insert_task(&t, &[]).unwrap();
    }
    o.note_friends_key_failed("t1", FriendsKeyCause::NoCredit, 402);
    o.note_friends_key_failed("t3", FriendsKeyCause::Revoked, 401);
    let detail = serde_json::json!({"detail": "x"});
    let r1 = o
        .fail("t1", TaskReason::RuntimeError, true, detail.clone())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r1.meta["code"], FRIENDS_KEY_FAILED, "{:?}", r1.meta);
    let r2 = o
        .fail("t2", TaskReason::RuntimeError, true, detail)
        .await
        .unwrap()
        .unwrap();
    assert!(r2.meta.get("code").is_none(), "{:?}", r2.meta);
    let r3 = o
        .fail(
            "t3",
            TaskReason::RuntimeError,
            false,
            serde_json::json!({"code": "friends_route_unset"}),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r3.meta["code"], "friends_route_unset");
}

/// Every end of a card takes its mark, not only `FAILED` (Randy, 1658):
/// a marked card that completes, is canceled or is rejected leaves no mark
/// behind, so the bound never fills with ended cards, and only a `FAILED`
/// end carries the code.
#[tokio::test]
async fn every_end_takes_the_mark() {
    use batonly_core::a2a::TaskState;
    let d = tempfile::tempdir().unwrap();
    let o = orch(d.path());
    for (id, end) in [
        ("c1", TaskState::Completed),
        ("c2", TaskState::Canceled),
        ("c3", TaskState::Rejected),
    ] {
        let t = crate::store::tests::record(id, &format!("m-{id}"), TaskState::Working);
        o.inner.store.insert_task(&t, &[]).unwrap();
        o.note_friends_key_failed(id, FriendsKeyCause::NoCredit, 402);
        o.inner
            .store
            .update_task(id, |r| {
                Some(o.apply(
                    r,
                    crate::orchestrator::Transition::new(end, serde_json::json!({}), None),
                ))
            })
            .unwrap();
        let r = o.inner.store.task(id).unwrap().unwrap();
        assert_eq!(r.state, end);
        assert!(r.meta.get("code").is_none(), "{end:?}: {:?}", r.meta);
        assert!(!o.take_friends_key_task(id), "{end:?}: the mark is gone");
    }
}

/// Randy (1658): the refusal's event loses the race to the card's end: the
/// card is already ended when it arrives, so no mark is left behind (it
/// would never be taken), and a card the store does not hold is not marked.
#[tokio::test]
async fn a_refusal_after_the_cards_end_leaves_no_mark() {
    use batonly_core::a2a::TaskState;
    use batonly_core::protocol::TaskReason;
    let d = tempfile::tempdir().unwrap();
    let o = orch(d.path());
    let t = crate::store::tests::record("late", "m-late", TaskState::Working);
    o.inner.store.insert_task(&t, &[]).unwrap();
    o.fail(
        "late",
        TaskReason::RuntimeError,
        true,
        serde_json::json!({}),
    )
    .await
    .unwrap()
    .unwrap();
    o.note_friends_key_failed("late", FriendsKeyCause::NoCredit, 402);
    assert!(
        !o.take_friends_key_task("late"),
        "an ended card keeps no mark"
    );
    o.note_friends_key_failed("unknown", FriendsKeyCause::NoCredit, 402);
    assert!(!o.take_friends_key_task("unknown"));
    // An open card is still marked.
    let t = crate::store::tests::record("open", "m-open", TaskState::Working);
    o.inner.store.insert_task(&t, &[]).unwrap();
    o.note_friends_key_failed("open", FriendsKeyCause::NoCredit, 402);
    assert!(o.take_friends_key_task("open"));
}

/// B's log names what OpenRouter said of the key, the limit included,
/// with no key value (Tess, 16 Dec: no line named the limit).
#[test]
fn the_log_names_each_cause() {
    use batonly_proxy::friends_key::FriendsKeyCause as C;
    assert_eq!(
        super::cause_said(C::Limit),
        "the key reached its spending limit"
    );
    for c in [C::Limit, C::NoCredit, C::Revoked, C::Unnamed] {
        assert_ne!(super::cause_said(c), "");
    }
}
