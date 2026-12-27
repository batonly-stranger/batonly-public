//! C100 (#1818, Steerer's question): is the second peer patch of a removal
//! redundant? A removal (the copy's end) does `remove_token` (the peer
//! patched away) and, once drained, `purge`, whose `drop_peer` reads the
//! config first. The test counts the patches of the whole sequence.

use super::*;

/// `remove_token`, `abort_sessions`, `purge`: two `config patch` calls in all, one
/// for the peer token and one for the entry, binding and provider. The
/// purge does not patch the peer away again: it is gone from what it reads
/// (`drop_peer` patches only a peer the config still names). So the second
/// peer patch is not a patch: nothing to remove.
#[cfg(unix)]
#[tokio::test]
async fn a_removal_patches_the_config_twice_and_the_peer_only_once() {
    let r = RtRig::new();
    let s = r.spec(C1, Payer::Requester, CarriedSkills::default());
    let rec = r.rt.create(&s).await.unwrap();
    r.rt.add_token(&rec, &RuntimeToken::mint()).await.unwrap();
    let start = *r.gw.patches.lock().unwrap();
    let patches = || *r.gw.patches.lock().unwrap() - start;

    r.rt.remove_token(&RuntimeRecord::bare(id(C1)))
        .await
        .unwrap();
    assert_eq!(
        patches(),
        1,
        "the peer token is patched away at the suspend"
    );
    assert!(r.config()["channels"]["a2a"]["peers"].get(C1).is_none());

    r.rt.abort_sessions(&RuntimeRecord::bare(id(C1)))
        .await
        .unwrap();
    assert_eq!(patches(), 1, "aborting sessions writes no config");

    r.rt.purge(&RuntimeRecord::bare(id(C1))).await.unwrap();
    assert_eq!(
        patches(),
        2,
        "the purge writes once (entry, binding, provider), not the peer again"
    );
    assert!(copy_gone(&r.config(), &id(C1)));
}
