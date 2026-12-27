//! C92 (#1791): the friend's page learns of its removal within seconds, also
//! when the friend's copy takes minutes to purge. The owner seals and sends
//! the `pair.remove` (what ends the friend's page) BEFORE the copy purge,
//! after the `grant.revoke`; the purge, the erase and the forgetting of the
//! pin come after, as before.

use super::*;
use batonly_connector::instances::runtime::{FakeInstanceRuntime, FakeOp, Fault};
use tokio::sync::Notify;

/// B removes A, whose copy's purge is held (the fake's stand-in for the
/// minutes a real purge takes): A has the `pair.remove` and forgets B while
/// the purge still waits; once the purge goes on, the copy is gone and the
/// removal is finished as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_friend_is_told_of_its_removal_before_its_copy_is_purged() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("c92-b"), scratch("c92-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let rt = FakeInstanceRuntime::new();
    let daemon = start_b_with_copies_on(&b_dir, &fake, 0, rt.clone(), 0).await;
    let h = daemon.handle();
    let grant = h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    assert_eq!(copies_listed(&h).await.len(), 1);
    let mut a = A::open(&a_dir).await;
    a.until("the grant", |r| r.grant(&b).unwrap().is_some())
        .await;

    // The copy's purge waits until the test lets it go.
    let (reached, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    rt.fault(
        FakeOp::Purge,
        1,
        Fault::Block {
            reached: reached.clone(),
            release: release.clone(),
        },
    );
    let pinned = DataDir::new(&b_dir).load_peer(&a_id).unwrap();
    let body = batonly_connector::daemon::unpair_command(&a_id, pinned.as_ref());
    let dir = b_dir.to_path_buf();
    let removal = tokio::spawn(async move { run_command(&dir, body).await });
    tokio::time::timeout(T, reached.notified())
        .await
        .expect("the copy's purge was reached");

    // The purge waits, and A already knows it is removed.
    a.until("B forgotten before the purge", |r| !r.knows(&b))
        .await;
    assert!(!removal.is_finished(), "the removal waits for the purge");
    assert_eq!(rt.calls(FakeOp::Purge), 1);
    assert_eq!(
        copies_listed(&h).await.len(),
        1,
        "the copy is not purged yet"
    );
    let kinds = h.wire().sent_kinds(&a_id).unwrap();
    let at = kinds.iter().position(|k| k == "pair.remove");
    assert!(at.is_some(), "the pair.remove is sealed: {kinds:?}");
    // The revoke is sealed first, then the remove.
    assert!(
        kinds[..at.unwrap()].iter().any(|k| k == "grant.revoke"),
        "{kinds:?}"
    );
    let revoked = h.grant_for(&a_id).unwrap().unwrap();
    assert_eq!(revoked.status, GrantStatus::Revoked);
    assert_eq!(revoked.grant_id, grant.grant_id);

    // The purge goes on: the removal finishes, the copy and the pin are
    // gone, the pair.remove was not sealed a second time.
    release.notify_one();
    let v = tokio::time::timeout(T, removal)
        .await
        .expect("the removal finished")
        .unwrap();
    assert_eq!(v["outcome"], "unpaired", "{v}");
    assert_eq!(copies_listed(&h).await, Vec::<Value>::new());
    assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_none());
    let after = h.wire().sent_kinds(&a_id).unwrap();
    assert_eq!(
        after.iter().filter(|k| *k == "pair.remove").count(),
        1,
        "{after:?}"
    );
    daemon.shutdown().await;
}
