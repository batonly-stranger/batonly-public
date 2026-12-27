//! C100 (#1818): `batonly invite make` straight after a removal. The link is
//! made within a few seconds (as at other times), and nothing of the removed
//! friend is reused for it: the friend's pin and grant stay gone, and the new
//! link is a new one.

use super::*;

/// How long a link may take straight after a removal. Tess saw 28 to 37
/// seconds; on the in-process relay it is a fraction of one.
const FEW_SECONDS: Duration = Duration::from_secs(5);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invite_link_made_straight_after_a_removal_is_not_held_up() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("c100-b"), scratch("c100-a"));
    let (_b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    // The relay is named to the connector (as `connector.toml` does), so a
    // link can be made when the last friend is gone and no pair names it.
    let mut o = DaemonOptions::new(b_dir.to_path_buf(), agents(), Arc::new(fake.clone()));
    o.relay_url = Some(relay.url());
    o.tick = Duration::from_millis(100);
    o.orchestrator.ready_poll = Duration::from_millis(10);
    let daemon = Daemon::start(o).unwrap();
    assert!(daemon.wait_ready(T).await, "daemon reconciled");
    until_connected_or_unpaired(&daemon, &b_dir).await;
    let h = daemon.handle();
    let grant = h.issue_tied(&a_id, &auto_spec()).await.unwrap();

    // A link made before the removal, for comparison.
    let first = run_command(&b_dir, json!({"op": "invite.make"})).await;
    assert_eq!(first["ok"], true, "{first}");

    // Remove the friend, and ask for a link at once, not waiting for the
    // removal's clean-up (the tick, the pair.remove push) to finish.
    let pinned = DataDir::new(&b_dir).load_peer(&a_id).unwrap();
    let removal = run_command(
        &b_dir,
        batonly_connector::daemon::unpair_command(&a_id, pinned.as_ref()),
    )
    .await;
    assert_eq!(removal["outcome"], "unpaired", "{removal}");
    let started = std::time::Instant::now();
    let made = run_command(&b_dir, json!({"op": "invite.make"})).await;
    let took = started.elapsed();
    assert_eq!(made["ok"], true, "{made}");
    assert!(took < FEW_SECONDS, "the link took {took:?} after a removal");

    // A new link, not the earlier one.
    assert_ne!(made["invite"], first["invite"], "{made}");
    // Nothing of the removed friend came back: no pin, a grant that stays
    // revoked.
    assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_none());
    let revoked = h.grant_for(&a_id).unwrap().unwrap();
    assert_eq!(revoked.status, GrantStatus::Revoked);
    assert_eq!(revoked.grant_id, grant.grant_id);
    daemon.shutdown().await;
}
