//! C16 (#1417): an unpair the tick finishes after the device was paired
//! again (Randy on #1670). An own device is not a friend, so nothing it
//! wrote is erased: the re-paired branch read the own-device mark from the
//! new, unmarked pin. A friend's words on the old pair's grants are erased,
//! also on the grant revoked only then (its new revision is issued after
//! the new pin).

use super::*;

/// What [`unpair_finished_after_a_re_pair`] left: B running, and A's
/// cards on the old pair's two grants. The relay and the data folders are
/// kept for as long as B runs.
struct AfterRePair {
    daemon: Daemon,
    cards: [String; 2],
    _relay: Relay,
    _dirs: (common::Scratch, common::Scratch),
}

/// A has a card on a grant revoked before (issued before the re-pair) and
/// one on its live grant; `own`: A is marked B's own device. B's user
/// unpairs A, and B stops right after the record (the grant still live);
/// A pairs again while B is stopped (a new pin, not marked). At the
/// restart the tick finishes the old unpairing on the old grant: it is
/// revoked.
async fn unpair_finished_after_a_re_pair(name: &str, own: bool) -> AfterRePair {
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch(&format!("{name}-b")), scratch(&format!("{name}-a")));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    let mut a = A::open(&a_dir).await;
    let mut cards = Vec::new();
    let mut live = None;
    for _ in 0..2 {
        if live.is_some() {
            h.revoke_grant(&a_id, "test setup").await.unwrap();
        }
        let g = h.issue_tied(&a_id, &auto_spec()).await.unwrap();
        a.until("the grant", |r| {
            r.grant(&b)
                .unwrap()
                .is_some_and(|x| x.grant_id == g.grant_id)
        })
        .await;
        let local = a.send(&b).unwrap();
        a.until_state(&local, TaskState::Completed).await;
        let store = h.orchestrator().store();
        cards.push(
            store
                .tasks_in_states(&batonly_core::a2a::TaskState::ALL)
                .unwrap()
                .into_iter()
                .find(|t| t.grant_id == g.grant_id)
                .unwrap()
                .task_id,
        );
        live = Some(g);
    }
    let live = live.unwrap();
    if own {
        mark_own(&h, &b_dir, &a_id).await;
    }
    // Only the record of the unpairing, then a stop.
    assert!(h.record_unpairing(&a_id).unwrap());
    drop(h);
    daemon.shutdown().await;
    drop(a);
    // Paired again while B was stopped: a new pin, not marked.
    let guard = DataDir::new(&b_dir).pairing_guard().unwrap();
    pair(&relay, &b_dir, &a_dir).await;
    drop(guard);
    assert!(
        !DataDir::new(&b_dir)
            .load_peer(&a_id)
            .unwrap()
            .unwrap()
            .record
            .own_device
    );

    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    let row = format!("unpairing/{a_id}");
    until_b("the old unpairing finished", || {
        h.wire().meta(&row).unwrap().is_none()
    })
    .await;
    assert_eq!(
        h.orchestrator()
            .store()
            .grant(&live.grant_id)
            .unwrap()
            .unwrap()
            .status,
        GrantStatus::Revoked,
        "the old pair's grant is revoked"
    );
    // Settled: the erase would have run before the row went.
    until_b("a tick ran", || h.passes() > 1).await;
    assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some());
    drop(h);
    AfterRePair {
        daemon,
        cards: cards.try_into().unwrap(),
        _relay: relay,
        _dirs: (b_dir, a_dir),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_own_devices_cards_stay_when_its_unpair_finishes_after_a_re_pair() {
    common::watchdog();
    let r = Box::pin(unpair_finished_after_a_re_pair("own-repair", true)).await;
    let h = r.daemon.handle();
    let orch = h.orchestrator();
    for card in &r.cards {
        assert!(
            orch.store().task(card).unwrap().is_some(),
            "the own device's card {card} is kept"
        );
    }
    drop(h);
    r.daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_friends_cards_go_when_its_unpair_finishes_after_a_re_pair() {
    common::watchdog();
    let r = Box::pin(unpair_finished_after_a_re_pair("friend-repair", false)).await;
    let h = r.daemon.handle();
    let orch = h.orchestrator();
    for card in &r.cards {
        assert!(
            orch.store().task(card).unwrap().is_none(),
            "the friend's card {card} on the old pair's grant is erased"
        );
    }
    drop(h);
    r.daemon.shutdown().await;
}
