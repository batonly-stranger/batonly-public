//! C17 (#1418), found by Tess on Windows: B's device identity changes (its
//! key store lost it, after a Windows password reset; the connector made a
//! new one), and B's user then removes a friend whose grant the old
//! identity issued. End to end over the in-process relay: the grant is
//! dropped on B once, by the first passes after the start, and no
//! revocation is retried; the removed friend
//! still cannot reach B's agent (no pin, no grant, its envelopes refused);
//! B seals one `pair.remove` for it, which nothing seals again.

use super::*;

/// How long B runs after the removal is done (its ticks every 100 ms), for
/// a repeat to show.
const AFTER: Duration = Duration::from_secs(5);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_an_identity_change_a_removed_friend_stays_out_and_nothing_repeats() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("c17-old-id-b"), scratch("c17-old-id-a"));
    let (b_old, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let grant = daemon
        .handle()
        .issue_tied(&a_id, &auto_spec())
        .await
        .unwrap();
    assert_eq!(grant.provider, b_old);
    daemon.shutdown().await;

    // The identity is lost; the next start makes a new one.
    std::fs::remove_dir_all(b_dir.join("keys")).unwrap();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    let b_new = key_of(&b_dir).device_id();
    assert_ne!(b_new, b_old, "a new identity");
    // The first passes after the start end the old identity's grant (the
    // friend is still paired): it can't be revoked with a signature.
    until_b("the old grant ended", || {
        h.orchestrator()
            .store()
            .grant(&grant.grant_id)
            .unwrap()
            .is_none()
    })
    .await;
    assert!(!granted(&h, &a_id));

    // B's user removes the friend.
    let pinned = DataDir::new(&b_dir).load_peer(&a_id).unwrap();
    let removal = run_command(
        &b_dir,
        batonly_connector::daemon::unpair_command(&a_id, pinned.as_ref()),
    )
    .await;
    assert_eq!(removal["outcome"], "unpaired", "{removal}");
    // The `pair.remove` waits behind the hold an earlier refusal set for
    // that recipient (the start's `identity.update`, refused too) until
    // the relay loop's next pass after it (about 25 s on a Mac), is
    // refused (the friend never allowed the new identity) and given up;
    // its row then goes.
    let deadline = tokio::time::Instant::now() + 4 * T;
    while !h.wire().meta_prefixed("unpairing/").unwrap().is_empty() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the pair.remove was never pushed: {}",
            wire_state(&h, &[&a_id])
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Then B runs on, for a repeat to show.
    tokio::time::sleep(AFTER).await;

    // Dropped once: no grant, no revocation retry queued.
    assert!(h.grant_for(&a_id).unwrap().is_none());
    assert!(
        h.orchestrator()
            .store()
            .grant(&grant.grant_id)
            .unwrap()
            .is_none()
    );
    assert!(
        h.wire().meta_prefixed("revoke_retry/").unwrap().is_empty(),
        "{}",
        wire_state(&h, &[&a_id])
    );
    // One `pair.remove`, never sealed again.
    let sealed = h
        .wire()
        .sent_kinds(&a_id)
        .unwrap()
        .into_iter()
        .filter(|k| k == "pair.remove")
        .count();
    assert!(sealed <= 1, "{sealed} pair.remove envelopes sealed");
    assert!(
        h.wire().meta_prefixed("unpairing/").unwrap().is_empty(),
        "{}",
        wire_state(&h, &[&a_id])
    );

    // The removed friend can't reach B's agent: no pin, its runtime token
    // dropped, and a task it seals to B's new identity is refused.
    assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_none());
    assert!(fake.dropped_peers().contains(&a_id));
    let a_key = key_of(&a_dir);
    let task = to_b(
        &b_dir,
        &a_key,
        1,
        "task.send",
        json!({"grant_id": grant.grant_id, "grant_revision": grant.revision}),
        Timestamp::now(),
    );
    let out = deliver(&h, &task).await;
    assert!(
        matches!(out, ReceiveOutcome::Dropped(_)),
        "a removed friend's envelope: {out:?}"
    );
    assert!(no_tasks(&h));
    drop(h);
    daemon.shutdown().await;
}
