//! C53 (#1454): a Batonly app joins an owner's agent on an invite link,
//! the friend's side of handshake 3 in the app's own requester
//! (`batonly_client::requester::invite_join`), against the owner's real
//! connector over a real relay. The owner's side is C13's; this checks the
//! two halves meet: the request the app pushes is admitted, the accept
//! pins the owner on the app's side as let in by a link, the grant at
//! admission and the card list follow, and a pass under that pin runs and
//! comes back. The link is then spent, as for a browser.

use batonly_client::requester::{InviteJoinState, this_computer_kind};

use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_app_joins_on_an_invite_link_and_a_pass_comes_back() {
    watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("c53-app-b"), scratch("c53-app-a"));
    let fake = FakeAdapter::new(caps(), Arc::new(batonly_connector::clock::SystemClock));
    fake.script(Behaviour::complete_text("Your trip plan."));
    let daemon = start_sharer_with(&b_dir, &relay, None, fake).await;
    let mut s = Socket::open(&b_dir).await;
    let (id, link) = invite_link(&mut s).await;
    let owner = link.device_id.clone();

    // Pasted into the app: an attempt, nothing sent yet; the app connects
    // for it with nothing paired.
    let mut req = Requester::open(&a_dir).unwrap();
    let a_id = req.device_id();
    let v = req.invite_join(&link.to_link()).unwrap();
    assert_eq!(v.state, InviteJoinState::Waiting, "{v:?}");
    assert_eq!(req.any_relay().as_deref(), Some(link.relay.as_str()));
    drop(req);
    let mut a = A::open(&a_dir).await;
    a.until("joined", |r| {
        r.invite_joins()
            .unwrap()
            .first()
            .is_some_and(|v| v.state == InviteJoinState::Joined)
    })
    .await;
    a.until("the grant and the card list", |r| {
        r.grant(&owner).unwrap().is_some() && !r.cards(&owner).unwrap().is_empty()
    })
    .await;

    // The app's pin: let in by a link, never as checked with six words.
    let pin = DataDir::new(&*a_dir).load_peer(&owner).unwrap().unwrap();
    assert!(pin.record.joined_by_link);
    assert!(!pin.record.safety_code_verified);
    // The owner's side: the link is held by this computer, of its own kind.
    let rec = invite_store(&b_dir).get(&id).unwrap();
    assert_eq!(rec.state, batonly_connector::invites::State::Held);
    assert_eq!(rec.holder, Some(a_id.clone()));
    assert_eq!(rec.holder_kind, Some(this_computer_kind()));
    let owner_pin = DataDir::new(&*b_dir).load_peer(&a_id).unwrap().unwrap();
    assert!(owner_pin.record.joined_by_link);

    // A pass under the grant at admission ("Something else": plain chat)
    // runs and comes back.
    let local = send(&mut a, &owner, "Plan a weekend in Lisbon.");
    a.until("COMPLETED", |r| {
        r.store()
            .task(&local)
            .unwrap()
            .is_some_and(|t| t.state == Some(TaskState::Completed))
    })
    .await;
    let view = a.req.store().task(&local).unwrap().unwrap();
    assert_eq!(view.artifacts[0].text.as_deref(), Some("Your trip plan."));
    // A card passed: the link is spent on the owner's side, and the app no
    // longer keeps its secret.
    until_b("the link spent", || {
        invite_store(&b_dir).get(&id).unwrap().state == batonly_connector::invites::State::Spent
    })
    .await;
    assert!(a.req.invite_joins().unwrap().is_empty());
    daemon.shutdown().await;
}
