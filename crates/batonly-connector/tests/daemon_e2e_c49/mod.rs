//! C49 (#1450), part 1: the owner's notices, kept by the connector and
//! built from its own state, and the name the owner typed for a person.
//! A module of `daemon_e2e` for its harness (the relay, the friend, the
//! control socket); its own file so that the shared one only names it.

use super::*;
use batonly_connector::invites::State;
use batonly_core::pairing::invite::JoinerKind;

/// C40: no six-word check with a friend in a browser while it is not
/// offered (the beta), and what the switch holds back.
mod browser;
/// Part 2: the six-word record.
mod check;
/// Part 3: a name the owner types changes only the name shown.
mod name;
/// Part 4a: the app reads the owner's six-word check and answers it.
mod view;

/// `notices.list`'s notices.
async fn notices(s: &mut Socket) -> Vec<Value> {
    s.ok("notices.list", json!({})).await["notices"]
        .as_array()
        .unwrap()
        .clone()
}

/// `peers.list`'s row for `dev`.
async fn peer_row(s: &mut Socket, dev: &DeviceId) -> Option<Value> {
    s.ok("peers.list", json!({})).await["peers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["peer"] == json!(dev))
        .cloned()
}

/// `notices.list` until `done` holds of it.
async fn notices_until(
    s: &mut Socket,
    what: &str,
    mut done: impl FnMut(&[Value]) -> bool,
) -> Vec<Value> {
    let deadline = tokio::time::Instant::now() + T;
    loop {
        let n = notices(s).await;
        if done(&n) {
            return n;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "waiting for {what}: {n:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A friend on a new link of `s`'s connector, let in as `kind`.
async fn let_in(
    s: &mut Socket,
    relay: &Relay,
    b_dir: &Path,
    kind: JoinerKind,
) -> (String, batonly_core::pairing::invite::InviteLink, Friend) {
    let (id, link) = invite_link(s).await;
    let mut f = Friend::new(relay).await;
    f.ask(&link, kind).await;
    f.until("its accept", &link.device_id, has("invite.accept"))
        .await;
    until_b("admitted", || {
        invite_store(b_dir).get(&id).unwrap().holder_admitted
    })
    .await;
    (id, link, f)
}

/// C89 (#1777): a link shown in a terminal (`batonly invite make`, `invite.link` with `terminal`) was not copied:
/// no time of copying is kept, so the joined notice has no `copied_at` and the app does not say "the link you copied
/// at 22:58". A link the app copies keeps its time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_shown_in_a_terminal_was_not_copied() {
    watchdog();
    let relay = Relay::start().await;
    let b_dir = scratch("c89-terminal-link-b");
    let daemon = start_sharer(&b_dir, &relay, None).await;
    let mut s = Socket::open(&b_dir).await;
    let made = s.ok("invite.make", json!({"confirmed": true})).await;
    let id = made["invite"].as_str().unwrap().to_owned();
    let got = s
        .ok("invite.link", json!({"invite": id, "terminal": true}))
        .await;
    let link = batonly_core::pairing::invite::InviteLink::parse_link(got["link"].as_str().unwrap())
        .unwrap();
    let mut f = Friend::new(&relay).await;
    f.ask(&link, JoinerKind::Iphone).await;
    f.until("its accept", &link.device_id, has("invite.accept"))
        .await;
    until_b("admitted", || {
        invite_store(&b_dir).get(&id).unwrap().holder_admitted
    })
    .await;
    let rec = invite_store(&b_dir).get(&id).unwrap();
    assert!(rec.handed_out, "the link was handed out");
    assert!(
        rec.handed_out_at.is_none(),
        "a terminal link keeps no copy time"
    );
    let n = notices_until(&mut s, "the joined notice", |n| n.len() == 1).await;
    assert_eq!(n[0]["what"], "joined", "{n:?}");
    assert!(n[0].get("copied_at").is_none(), "{n:?}");
    daemon.shutdown().await;
}

/// The joined notice names the device by its kind, with when its link was
/// copied; a swap replaces it with one notice for the link; the name the
/// owner types is the one shown (and an unsafe one is refused); a used
/// link's notice names its holder; "Remove" takes the joined notice away
/// with its cause, and the used-link notice stays, without the device, until
/// the owner closes it. Every change raises `notices.changed`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_owner_notices_follow_their_cause() {
    watchdog();
    let relay = Relay::start().await;
    let b_dir = scratch("c49-notices-b");
    let daemon = start_sharer(&b_dir, &relay, None).await;
    let mut ev = Socket::open(&b_dir).await;
    ev.ok("events.subscribe", json!({})).await;
    let mut s = Socket::open(&b_dir).await;
    assert!(notices(&mut s).await.is_empty());

    let (id, link, phone) = let_in(&mut s, &relay, &b_dir, JoinerKind::Iphone).await;
    let copied = invite_store(&b_dir).get(&id).unwrap().handed_out_at;
    assert!(copied.is_some());
    let n = notices_until(&mut s, "the joined notice", |n| n.len() == 1).await;
    assert_eq!(n[0]["what"], "joined", "{n:?}");
    assert_eq!(n[0]["kind"], "iphone", "{n:?}");
    assert_eq!(n[0]["peer"], json!(phone.device()), "{n:?}");
    assert_eq!(n[0]["invite"], json!(id), "{n:?}");
    assert_eq!(n[0]["copied_at"], json!(copied), "{n:?}");
    assert!(n[0].get("name").is_none(), "{n:?}");
    let joined_id = n[0]["notice"].clone();
    let row = peer_row(&mut s, &phone.device()).await.unwrap();
    assert_eq!(row["kind"], "iphone", "{row}");
    assert!(row.get("typed_name").is_none(), "{row}");
    assert!(!events_of(&mut ev, "notices.changed").await.is_empty());

    // A second device takes the link before any card: the link's one
    // notice now names it, and the device pushed out is gone.
    let mut tablet = Friend::new(&relay).await;
    tablet.ask(&link, JoinerKind::Ipad).await;
    tablet
        .until("its accept", &link.device_id, has("invite.accept"))
        .await;
    let n = notices_until(&mut s, "the swap's notice", |n| {
        n.len() == 1 && n[0]["what"] == "replaced"
    })
    .await;
    assert_eq!(n[0]["peer"], json!(tablet.device()), "{n:?}");
    assert_eq!(n[0]["kind"], "ipad", "{n:?}");
    assert_eq!(n[0]["out_passed"], 0, "{n:?}");
    // Closing the joined notice the owner saw before the swap does not
    // close the swap's.
    let out = s.ok("notice.close", json!({"notice": joined_id})).await;
    assert_eq!(out["closed"], false, "{out}");
    assert_eq!(notices(&mut s).await.len(), 1);
    assert!(peer_row(&mut s, &phone.device()).await.is_none());

    // The owner's typed name: never a question (C49 part 3), so a `yes`
    // is not taken; refused when it hides characters; shown once saved;
    // taken away by an empty one.
    let dev = tablet.device();
    let v = s
        .call(
            "peer.name",
            json!({"peer": dev, "name": "Maya", "confirmed": true}),
        )
        .await;
    assert_eq!(v["ok"], false, "{v}");
    let v = s
        .call("peer.name", json!({"peer": dev, "name": "Ma\u{202E}ya"}))
        .await;
    assert_eq!(v["ok"], false, "{v}");
    let v = s
        .call("peer.name", json!({"peer": dev, "name": "Ma\u{200B}ya"}))
        .await;
    assert_eq!(v["ok"], false, "{v}");
    s.ok("peer.name", json!({"peer": dev, "name": "  Maya "}))
        .await;
    assert_eq!(notices(&mut s).await[0]["name"], "Maya");
    assert_eq!(peer_row(&mut s, &dev).await.unwrap()["typed_name"], "Maya");
    s.ok("peer.name", json!({"peer": dev, "name": ""})).await;
    assert!(notices(&mut s).await[0].get("name").is_none());
    s.ok("peer.name", json!({"peer": dev, "name": "Maya"}))
        .await;
    // A device that is not paired gets no name.
    let v = s
        .call("peer.name", json!({"peer": phone.device(), "name": "Ben"}))
        .await;
    assert_eq!(v["ok"], false, "{v}");

    // The link is spent; a third device tries it: one notice for that,
    // naming the holder.
    invite_store(&b_dir)
        .update(&id, |r| {
            r.state = State::Spent;
            Ok(())
        })
        .unwrap();
    let mut laptop = Friend::new(&relay).await;
    laptop.ask(&link, JoinerKind::Mac).await;
    laptop
        .until("the decline", &link.device_id, has("invite.decline"))
        .await;
    let n = notices_until(&mut s, "the used-link notice", |n| n.len() == 2).await;
    let used = n.iter().find(|x| x["what"] == "link_used").unwrap();
    assert_eq!(used["peer"], json!(dev), "{n:?}");
    assert_eq!(used["kind"], "ipad", "{n:?}");
    assert_eq!(used["name"], "Maya", "{n:?}");
    assert!(
        !json!(n).to_string().contains(laptop.device().as_str()),
        "{n:?}"
    );

    // "Remove": the joined notice goes with its cause; the used-link notice
    // stays, naming nobody, for "Copy a new link".
    let pin = peer_row(&mut s, &dev).await.unwrap()["pin"].clone();
    s.ok(
        "peer.remove",
        json!({"peer": dev, "pin": pin, "confirmed": true}),
    )
    .await;
    let n = notices_until(&mut s, "the joined notice gone", |n| n.len() == 1).await;
    assert_eq!(n[0]["what"], "link_used", "{n:?}");
    assert!(n[0].get("peer").is_none(), "{n:?}");
    assert!(n[0].get("kind").is_none(), "{n:?}");
    assert!(n[0].get("name").is_none(), "{n:?}");

    // Closed by the owner.
    let id = n[0]["notice"].clone();
    let out = s.ok("notice.close", json!({"notice": id})).await;
    assert_eq!(out["closed"], true, "{out}");
    assert!(notices(&mut s).await.is_empty());
    let out = s.ok("notice.close", json!({"notice": id})).await;
    assert_eq!(out["closed"], false, "{out}");
    daemon.shutdown().await;
}

/// A friend who leaves ("Forget this browser": its own `pair.remove`)
/// raises one notice that stays until the owner closes it, with the name
/// the owner typed and its kind, and says a card was stopped only when the
/// leaving itself stopped one. Its joined notice goes with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_friend_who_leaves_raises_one_quiet_notice() {
    watchdog();
    let relay = Relay::start().await;
    let b_dir = scratch("c49-left-b");
    let fake = FakeAdapter::new(caps(), Arc::new(batonly_connector::clock::SystemClock));
    fake.script(Behaviour::Block);
    let daemon = start_sharer_with(&b_dir, &relay, None, fake).await;
    let h = daemon.handle();
    let mut s = Socket::open(&b_dir).await;
    let dd = DataDir::new(&*b_dir);

    // Maya's phone, with a card running when she leaves.
    let (_, link, mut phone) = let_in(&mut s, &relay, &b_dir, JoinerKind::Iphone).await;
    let dev = phone.device();
    s.ok("peer.name", json!({"peer": dev, "name": "Maya"}))
        .await;
    let grant = h.grant_for(&dev).unwrap().unwrap();
    let mut card = unverified_task_request();
    card["task"]["grant_id"] = json!(grant.grant_id);
    card["task"]["grant_revision"] = json!(grant.revision);
    phone
        .push(&link, "a2a.request", Value::Object(card))
        .await
        .unwrap();
    until_b("the card running", || {
        h.orchestrator().store().open_tasks().unwrap().len() == 1
    })
    .await;
    phone.push(&link, "pair.remove", json!({})).await.unwrap();
    until_b("unpinned", || dd.load_peer(&dev).unwrap().is_none()).await;
    let n = notices_until(&mut s, "the left notice", |n| {
        n.len() == 1 && n[0]["what"] == "left"
    })
    .await;
    assert_eq!(n[0]["name"], "Maya", "{n:?}");
    assert_eq!(n[0]["kind"], "iphone", "{n:?}");
    assert_eq!(n[0]["stopped"], true, "{n:?}");
    assert!(h.orchestrator().store().open_tasks().unwrap().is_empty());

    // A Mac with no name and no card: no "stopped".
    let (_, link2, mut mac) = let_in(&mut s, &relay, &b_dir, JoinerKind::Mac).await;
    let mac_dev = mac.device();
    mac.push(&link2, "pair.remove", json!({})).await.unwrap();
    until_b("unpinned", || dd.load_peer(&mac_dev).unwrap().is_none()).await;
    let n = notices_until(&mut s, "two left notices", |n| {
        n.len() == 2 && n.iter().all(|x| x["what"] == "left")
    })
    .await;
    let mac_row = n.iter().find(|x| x["kind"] == "mac").unwrap();
    assert!(mac_row.get("name").is_none(), "{n:?}");
    assert_eq!(mac_row["stopped"], false, "{n:?}");
    // What was kept of each person went with its pin.
    assert!(peer_row(&mut s, &mac_dev).await.is_none());
    let left = n.iter().find(|x| x["kind"] == "iphone").unwrap()["notice"].clone();
    s.ok("notice.close", json!({"notice": left})).await;
    assert_eq!(notices(&mut s).await.len(), 1);
    daemon.shutdown().await;
}

/// Randy's review of #1651 (1): a device let in on a link that moves to a
/// new key does not take its notice away with the old key. The joined
/// notice, its kind and the name the owner typed follow the device to the
/// new key, whose pin is not trusted until a check.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_change_carries_the_notice_and_the_name() {
    use batonly_core::crypto::{DeviceKey, EncKeyStatement, EncryptionSecret};
    use batonly_core::pairing::Rotation;
    watchdog();
    let relay = Relay::start().await;
    let b_dir = scratch("c49-rotate-b");
    let daemon = start_sharer(&b_dir, &relay, None).await;
    let mut s = Socket::open(&b_dir).await;
    let dd = DataDir::new(&*b_dir);
    let (_, link, mut phone) = let_in(&mut s, &relay, &b_dir, JoinerKind::Iphone).await;
    let old = phone.device();
    s.ok("peer.name", json!({"peer": old, "name": "Maya"}))
        .await;
    notices_until(&mut s, "the joined notice", |n| n.len() == 1).await;

    let new_key = DeviceKey::generate().unwrap();
    let new = new_key.device_id();
    let enc = EncryptionSecret::generate().unwrap();
    let st = EncKeyStatement::sign(&new_key, &enc.public_key(), Timestamp::now());
    let rotate = Rotation::sign(&phone.id.device, &new_key, &st, Timestamp::now()).unwrap();
    phone
        .push(&link, "identity.update", json!({ "rotate": rotate }))
        .await
        .unwrap();
    until_b("the old key forgotten", || {
        dd.load_peer(&old).unwrap().is_none()
    })
    .await;
    let pin = dd.load_peer(&new).unwrap().unwrap();
    assert!(!pin.record.may_be_served(), "{:?}", pin.record);
    // The joined notice, moved; part 2 adds the new key's pause beside it.
    let n = notices_until(&mut s, "the notice on the new key", |n| {
        n.iter()
            .any(|n| n["what"] == "joined" && n["peer"] == json!(new))
    })
    .await;
    let n: Vec<_> = n.into_iter().filter(|n| n["what"] == "joined").collect();
    assert_eq!(n.len(), 1, "{n:?}");
    assert_eq!(n[0]["kind"], "iphone", "{n:?}");
    assert_eq!(n[0]["name"], "Maya", "{n:?}");
    let row = peer_row(&mut s, &new).await.unwrap();
    assert_eq!(row["typed_name"], "Maya", "{row}");
    assert_eq!(row["kind"], "iphone", "{row}");
    daemon.shutdown().await;
}

/// Randy's review of #1651 (2): the joined notice is kept before the
/// admission is marked finished, so a stop between the two leaves the
/// notice and an unfinished admission; the next try finishes it and raises
/// no second notice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_between_the_notice_and_the_mark_keeps_one_notice() {
    watchdog();
    let relay = Relay::start().await;
    let b_dir = scratch("c49-stop-mark-b");
    let daemon = start_sharer(&b_dir, &relay, None).await;
    let mut s = Socket::open(&b_dir).await;
    let (id, link, mut phone) = let_in(&mut s, &relay, &b_dir, JoinerKind::Iphone).await;
    notices_until(&mut s, "the joined notice", |n| n.len() == 1).await;
    drop(s);
    daemon.shutdown().await;

    // As if the process had stopped after the notice and before the mark.
    invite_store(&b_dir)
        .update(&id, |r| {
            r.holder_admitted = false;
            Ok(())
        })
        .unwrap();
    let daemon = start_sharer(&b_dir, &relay, None).await;
    let mut s = Socket::open(&b_dir).await;
    let n = notices(&mut s).await;
    assert_eq!(n.len(), 1, "{n:?}");
    assert_eq!(n[0]["peer"], json!(phone.device()), "{n:?}");
    // The device asks again: the admission is finished, once.
    phone.ask(&link, JoinerKind::Iphone).await;
    until_b("admitted", || {
        invite_store(&b_dir).get(&id).unwrap().holder_admitted
    })
    .await;
    let n = notices(&mut s).await;
    assert_eq!(n.len(), 1, "{n:?}");
    assert_eq!(n[0]["what"], "joined", "{n:?}");
    assert_eq!(n[0]["kind"], "iphone", "{n:?}");
    daemon.shutdown().await;
}

/// Randy's re-review of #1651 (should-fix 1): a key move this computer can't
/// take on (here the new key's pin can't be read) puts the device out with
/// neither key trusted: one `key_changed` notice, which keeps the kind and
/// the typed name after the person's record and the old pin are gone, and
/// replaces nothing (the joined notice goes with the old pin).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_move_not_taken_on_leaves_one_notice_with_the_name() {
    use batonly_core::crypto::{DeviceKey, EncKeyStatement, EncryptionSecret};
    use batonly_core::pairing::Rotation;
    watchdog();
    let relay = Relay::start().await;
    let b_dir = scratch("c49-rotate-out-b");
    let daemon = start_sharer(&b_dir, &relay, None).await;
    let mut s = Socket::open(&b_dir).await;
    let dd = DataDir::new(&*b_dir);
    let (_, link, mut phone) = let_in(&mut s, &relay, &b_dir, JoinerKind::Iphone).await;
    let old = phone.device();
    s.ok("peer.name", json!({"peer": old, "name": "Maya"}))
        .await;
    notices_until(&mut s, "the joined notice", |n| n.len() == 1).await;

    let new_key = DeviceKey::generate().unwrap();
    let new = new_key.device_id();
    // The new key's pin can't be read: the move is not taken on.
    std::fs::write(b_dir.join("peers").join(format!("{new}.json")), b"not json").unwrap();
    let enc = EncryptionSecret::generate().unwrap();
    let st = EncKeyStatement::sign(&new_key, &enc.public_key(), Timestamp::now());
    let rotate = Rotation::sign(&phone.id.device, &new_key, &st, Timestamp::now()).unwrap();
    phone
        .push(&link, "identity.update", json!({ "rotate": rotate }))
        .await
        .unwrap();
    until_b("the old key forgotten", || {
        dd.load_peer(&old).unwrap().is_none()
    })
    .await;
    // Only the key_changed notice: the joined one goes with the old pin,
    // which `retire_peer` forgets after the pin is removed.
    let n = notices_until(&mut s, "only the key_changed notice", |n| {
        n.len() == 1 && n[0]["what"] == "key_changed"
    })
    .await;
    assert_eq!(n.len(), 1, "{n:?}");
    assert_eq!(n[0]["what"], "key_changed", "{n:?}");
    assert_eq!(n[0]["peer"], json!(old), "{n:?}");
    assert_eq!(n[0]["kind"], "iphone", "{n:?}");
    assert_eq!(n[0]["name"], "Maya", "{n:?}");
    assert!(peer_row(&mut s, &old).await.is_none());
    assert!(peer_row(&mut s, &new).await.is_none());
    // The pin that can't be read is left as it was.
    assert_eq!(
        std::fs::read(b_dir.join("peers").join(format!("{new}.json"))).unwrap(),
        b"not json"
    );
    daemon.shutdown().await;
}
