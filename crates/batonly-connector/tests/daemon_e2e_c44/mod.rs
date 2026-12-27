//! C44 (#1445), part 3b: "Always check new people with six words" stops
//! invite links only. A module of `daemon_e2e` for its harness (the relay,
//! the friend, the control socket); its own file so that the shared one
//! only names it.

use super::*;
use batonly_core::a2a::TaskState;
use batonly_core::pairing::invite::JoinerKind;

/// Dee's line under the switch says "With this on, invite links stop
/// working". A friend already let in on a link stays in when the owner
/// turns it on (`invite.six_words_on`, `Withdrawal::LinkOnly`). The friend
/// is still listed, not paused, keeps the same grant, and its cards still
/// pass. A link nobody used yet stops: its relay token is closed (C82), so
/// the relay refuses a new person's push on it. A new person on the
/// friend's own link (stopped, but someone got in on it) is told it was
/// taken back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_six_word_check_leaves_a_friend_already_in_working() {
    watchdog();
    let relay = Relay::start().await;
    let b_dir = scratch("c44-six-words-friend-b");
    let daemon = start_sharer(&b_dir, &relay, None).await;
    let h = daemon.handle();
    let mut s = Socket::open(&b_dir).await;

    // A friend let in on a link, whose card passes.
    let (id, link) = invite_link(&mut s).await;
    let mut phone = Friend::new(&relay).await;
    phone.ask(&link, JoinerKind::Iphone).await;
    phone
        .until("its accept", &link.device_id, has("invite.accept"))
        .await;
    until_b("admitted", || {
        invite_store(&b_dir).get(&id).unwrap().holder_admitted
    })
    .await;
    let dev = phone.device();
    let before = h.grant_for(&dev).unwrap().unwrap();
    let card = || {
        let mut t = unverified_task_request();
        t["task"]["grant_id"] = json!(before.grant_id);
        t["task"]["grant_revision"] = json!(before.revision);
        Value::Object(t)
    };
    let done = || {
        h.orchestrator()
            .store()
            .list_tasks(&dev, None, Some(TaskState::Completed), 10)
            .unwrap()
            .len()
    };
    phone.push(&link, "a2a.request", card()).await.unwrap();
    until_b("the first card done", || done() == 1).await;

    // A second link, not used yet.
    let (unused_id, unused) = invite_link(&mut s).await;

    // The owner turns the check on: no question, and the links stop.
    let on = s.ok("invite.six_words_on", json!({})).await;
    assert_eq!(on["on"], true, "{on}");
    assert!(on["stopped"].as_u64().unwrap() >= 1, "{on}");

    // The friend already in is still listed and not paused.
    let listed = s.ok("peers.list", json!({})).await;
    let row = listed["peers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["peer"] == json!(dev))
        .cloned()
        .expect("the friend is still listed");
    assert!(row.get("paused").is_none(), "{row}");
    assert_eq!(row["joined_by_link"], true, "{row}");
    // Its grant is the same one, still active, with the same terms. A card
    // re-issues a link friend's grant with only its expiry moved (C13,
    // #1674: `daemon/grant_reissue.rs`), so the revision, issue time, end
    // and signature may differ; nothing else may.
    let after = h.grant_for(&dev).unwrap().unwrap();
    assert_eq!(after.status, GrantStatus::Active);
    assert_eq!(after.grant_id, before.grant_id);
    assert!(after.revision >= before.revision);
    let terms = |g: &batonly_core::grant::Grant| {
        let mut g = g.clone();
        g.revision = 0;
        g.issued_at = before.issued_at;
        g.expires_at = None;
        g.signatures.clear();
        serde_json::to_value(&g).unwrap()
    };
    assert_eq!(terms(&after), terms(&before));
    // And its next card still passes.
    phone.push(&link, "a2a.request", card()).await.unwrap();
    until_b("the second card done", || done() == 2).await;

    // The unused link was stopped before anyone got in: its relay token is
    // closed (C82), and the relay refuses a push on it ("This link no
    // longer works" on the friend's side).
    until_b("the unused link's token closed", || {
        relay_closed(&b_dir, &unused_id)
    })
    .await;
    assert!(push_on_invite_token(&relay, &unused).await.is_err());
    assert!(
        !relay_closed(&b_dir, &id),
        "a link someone got in on keeps its token"
    );

    // A new person on the friend's own link is told it was taken back.
    let mut laptop = Friend::new(&relay).await;
    laptop.ask(&link, JoinerKind::Mac).await;
    laptop
        .until(
            "the decline",
            &link.device_id,
            has(batonly_core::pairing::invite::kind::DECLINE),
        )
        .await;
    let decline = laptop
        .last(batonly_core::pairing::invite::kind::DECLINE)
        .unwrap();
    assert_eq!(decline["reason"], "link_withdrawn", "{decline:?}");
    assert!(
        DataDir::new(&*b_dir)
            .load_peer(&laptop.device())
            .unwrap()
            .is_none()
    );
    daemon.shutdown().await;
}
