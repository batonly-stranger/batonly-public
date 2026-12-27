//! C17 (#1418): where a copy cannot be made, the agent serves one friend at
//! a time, and says so. A module of `daemon_e2e` for its harness (the relay,
//! the friends, the control socket); its own file so that the shared one
//! only names it.
//!
//! - A device refused because the agent is lent to someone else gets
//!   `invite.decline {agent_busy}`; its link is not used up; the owner gets
//!   one `lent` notice for that link, naming the kind of device only.
//! - Once the agent serves several friends (a key saved, sharing started
//!   again with copies), the notice says whether the link still lets that
//!   person in (`can_join`) or ran out (`link_ran_out`); opening the same
//!   link again lets that person in, and the link's `joined` notice takes
//!   the `lent` notice's place.

use super::*;
use batonly_connector::invites::State;
use batonly_core::pairing::invite::JoinerKind;

/// `notices.list`'s notices.
async fn notices(s: &mut Socket) -> Vec<Value> {
    s.ok("notices.list", json!({})).await["notices"]
        .as_array()
        .unwrap()
        .clone()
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

/// The notice about invite link `id`, if any.
fn about<'a>(n: &'a [Value], id: &str) -> Option<&'a Value> {
    n.iter().find(|x| x["invite"] == json!(id))
}

/// A sharer serving one friend at a time (`multiple_requesters` off, no
/// copies), or several (`several`).
async fn start(b_dir: &Path, relay: &Relay, several: bool) -> Daemon {
    let fake = FakeAdapter::new(caps(), Arc::new(batonly_connector::clock::SystemClock));
    let mut o = DaemonOptions::new(b_dir.to_path_buf(), agents(), Arc::new(fake));
    o.tick = Duration::from_millis(100);
    o.orchestrator.ready_poll = Duration::from_millis(10);
    o.control_socket = true;
    o.relay_url = Some(relay.url());
    o.sharing.multiple_requesters = several;
    let daemon = Daemon::start(o).unwrap();
    assert!(daemon.wait_ready(T).await, "daemon reconciled");
    assert!(daemon.wait_connected(T).await, "daemon connected");
    daemon
}

/// The first friend in on a link of its own; a second device asks on
/// another link and is refused `agent_busy`. Returns the second link.
async fn lent_out(
    s: &mut Socket,
    relay: &Relay,
    b_dir: &Path,
    kind: JoinerKind,
) -> (String, batonly_core::pairing::invite::InviteLink, Friend) {
    let (id, link) = invite_link(s).await;
    let mut f = Friend::new(relay).await;
    f.ask(&link, kind).await;
    f.until("its decline", &link.device_id, has("invite.decline"))
        .await;
    assert_eq!(
        f.last("invite.decline").unwrap()["reason"],
        "agent_busy",
        "{:?}",
        f.kinds()
    );
    // Not used up: nobody holds it, and it still works.
    let r = invite_store(b_dir).get(&id).unwrap();
    assert_eq!(r.state, State::Open);
    assert!(r.holder.is_none());
    (id, link, f)
}

/// The first friend, let in on a new link.
async fn first_friend(s: &mut Socket, relay: &Relay, b_dir: &Path) -> (String, DeviceId) {
    let (id, link) = invite_link(s).await;
    let mut f = Friend::new(relay).await;
    f.ask(&link, JoinerKind::Mac).await;
    f.until("its accept", &link.device_id, has("invite.accept"))
        .await;
    until_b("admitted", || {
        invite_store(b_dir).get(&id).unwrap().holder_admitted
    })
    .await;
    (id, f.device())
}

/// A device refused because the agent is lent: one `lent` notice per link,
/// with the kind of device that asked and why, never the device; the link
/// is not used up, so the same device may ask again; asking again while
/// still lent adds no notice, nor brings back one the owner closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_refused_while_lent_gets_one_notice_and_keeps_its_link() {
    watchdog();
    let relay = Relay::start().await;
    let b_dir = scratch("c17-lent-b");
    let daemon = start(&b_dir, &relay, false).await;
    let mut s = Socket::open(&b_dir).await;
    let (first, laptop) = first_friend(&mut s, &relay, &b_dir).await;
    s.ok("peer.name", json!({"peer": laptop, "name": "Maya"}))
        .await;

    let (id, link, mut phone) = lent_out(&mut s, &relay, &b_dir, JoinerKind::Iphone).await;
    let n = notices_until(&mut s, "the lent notice", |n| about(n, &id).is_some()).await;
    let lent = about(&n, &id).unwrap();
    assert_eq!(lent["what"], "lent", "{n:?}");
    assert_eq!(lent["kind"], "iphone", "{n:?}");
    assert_eq!(
        lent["because"],
        if cfg!(windows) { "windows" } else { "key" },
        "{n:?}"
    );
    assert!(
        lent.get("peer").is_none(),
        "the device refused is not named: {n:?}"
    );
    assert!(lent.get("lifted").is_none(), "{n:?}");
    // Who the agent is lent to: that person, as the owner named them.
    assert_eq!(lent["lent_to"], json!(laptop), "{n:?}");
    assert_eq!(lent["lent_to_kind"], "mac", "{n:?}");
    assert_eq!(lent["lent_to_name"], "Maya", "{n:?}");
    // The first friend's notice is untouched.
    assert_eq!(about(&n, &first).unwrap()["what"], "joined", "{n:?}");

    // The same device asks again on the same link: refused again, the link
    // still not used up, and still one notice for it.
    phone.got.clear();
    phone.ask(&link, JoinerKind::Iphone).await;
    phone
        .until("its second decline", &link.device_id, has("invite.decline"))
        .await;
    assert_eq!(
        phone.last("invite.decline").unwrap()["reason"],
        "agent_busy"
    );
    assert_eq!(invite_store(&b_dir).get(&id).unwrap().state, State::Open);
    let n = notices(&mut s).await;
    assert_eq!(
        n.iter().filter(|x| x["invite"] == json!(id)).count(),
        1,
        "{n:?}"
    );

    // The owner closes it; the next ask does not bring it back.
    let closed = s
        .ok(
            "notice.close",
            json!({"notice": about(&n, &id).unwrap()["notice"]}),
        )
        .await;
    assert_eq!(closed["closed"], true, "{closed}");
    phone.got.clear();
    phone.ask(&link, JoinerKind::Iphone).await;
    phone
        .until("its third decline", &link.device_id, has("invite.decline"))
        .await;
    assert!(about(&notices(&mut s).await, &id).is_none());
    daemon.shutdown().await;
}

/// The acceptance line of C17: a link refused only because the agent serves
/// one friend at a time is not used up; once the agent serves several (a key
/// saved, sharing started again with copies), the notice says that person
/// can join, and opening the same link again lets them in. A link whose
/// lifetime ran out meanwhile says so instead. Not on Windows, where the
/// agent serves one friend at a time in this phase (#1565).
#[cfg(not(windows))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_refused_while_lent_lets_that_person_in_once_the_agent_serves_several() {
    watchdog();
    let relay = Relay::start().await;
    let b_dir = scratch("c17-lifted-b");
    let daemon = start(&b_dir, &relay, false).await;
    let mut s = Socket::open(&b_dir).await;
    let _ = first_friend(&mut s, &relay, &b_dir).await;
    let (open_id, open_link, mut phone) =
        lent_out(&mut s, &relay, &b_dir, JoinerKind::Iphone).await;
    let (gone_id, _, _) = lent_out(&mut s, &relay, &b_dir, JoinerKind::AndroidPhone).await;
    notices_until(&mut s, "both lent notices", |n| {
        about(n, &open_id).is_some() && about(n, &gone_id).is_some()
    })
    .await;
    drop(s);
    daemon.shutdown().await;

    // While sharing is off, one link's lifetime runs out.
    invite_store(&b_dir)
        .update(&gone_id, |r| {
            r.expires_at = Timestamp::from_unix_millis(Timestamp::now().unix_millis() - 1_000);
            Ok(())
        })
        .unwrap();

    // Sharing starts again serving several friends.
    let daemon = start(&b_dir, &relay, true).await;
    let mut s = Socket::open(&b_dir).await;
    let n = notices_until(&mut s, "the lifted notices", |n| {
        about(n, &open_id).is_some_and(|x| x["lifted"] == "can_join")
            && about(n, &gone_id).is_some_and(|x| x["lifted"] == "link_ran_out")
    })
    .await;
    assert_eq!(about(&n, &open_id).unwrap()["what"], "lent", "{n:?}");
    assert_eq!(
        about(&n, &gone_id).unwrap()["kind"],
        "android_phone",
        "{n:?}"
    );

    // The person opens the same link again: let in, and the link's joined
    // notice takes the lent notice's place.
    phone.got.clear();
    phone.ask(&open_link, JoinerKind::Iphone).await;
    phone
        .until("its accept", &open_link.device_id, has("invite.accept"))
        .await;
    let n = notices_until(&mut s, "the joined notice", |n| {
        about(n, &open_id).is_some_and(|x| x["what"] == "joined")
    })
    .await;
    assert_eq!(about(&n, &open_id).unwrap()["peer"], json!(phone.device()));
    assert_eq!(
        n.iter().filter(|x| x["invite"] == json!(open_id)).count(),
        1,
        "{n:?}"
    );
    // The link that ran out keeps its notice until the owner closes it.
    assert_eq!(about(&n, &gone_id).unwrap()["lifted"], "link_ran_out");
    daemon.shutdown().await;
}

/// Too little free disk for a friend's copy: that friend is not let in and
/// waits (no answer; the admission is tried again a minute later, at most
/// ten times), and the owner gets one `disk_low` notice for the link,
/// naming the kind of device only. Unix only: free disk is not measured on
/// Windows, where copies are not made in this phase (#1565).
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn too_little_disk_for_a_copy_keeps_the_friend_waiting_with_one_notice() {
    use batonly_connector::daemon::copies::fake_namespace;
    use batonly_connector::daemon::{CopiesSetup, FakeCopyRouter, connector_dir};
    use batonly_connector::instances::runtime::FakeInstanceRuntime;
    watchdog();
    let relay = Relay::start().await;
    let b_dir = scratch("c17-disk-b");
    let fake = FakeAdapter::new(caps(), Arc::new(batonly_connector::clock::SystemClock));
    let mut o = DaemonOptions::new(b_dir.to_path_buf(), agents(), Arc::new(fake.clone()));
    o.tick = Duration::from_millis(100);
    o.orchestrator.ready_poll = Duration::from_millis(10);
    o.control_socket = true;
    o.relay_url = Some(relay.url());
    let cdir = connector_dir(&b_dir);
    std::fs::create_dir_all(&cdir).unwrap();
    let mut setup = CopiesSetup::new(
        ["research".to_owned()],
        Arc::new(FakeInstanceRuntime::new()),
        Arc::new(FakeCopyRouter::new(Arc::new(fake))),
        fake_namespace(&cdir).unwrap(),
    );
    // More free disk than any volume has.
    setup.settings.min_free_disk_mb = u64::MAX;
    o.copies = Some(setup);
    let daemon = Daemon::start(o).unwrap();
    assert!(daemon.wait_ready(T).await, "daemon reconciled");
    assert!(daemon.wait_connected(T).await, "daemon connected");
    let mut s = Socket::open(&b_dir).await;

    let (id, link) = invite_link(&mut s).await;
    let mut phone = Friend::new(&relay).await;
    phone.ask(&link, JoinerKind::Iphone).await;
    let n = notices_until(&mut s, "the disk_low notice", |n| about(n, &id).is_some()).await;
    let low = about(&n, &id).unwrap();
    assert_eq!(low["what"], "disk_low", "{n:?}");
    assert_eq!(low["kind"], "iphone", "{n:?}");
    assert!(low.get("peer").is_none(), "{n:?}");
    assert_eq!(n.len(), 1, "{n:?}");
    // How much more space, and where this runs (Unix here: no drive).
    assert!(low["need_mb"].as_u64().is_some_and(|mb| mb > 0), "{n:?}");
    assert_eq!(
        low["os"],
        if cfg!(target_os = "macos") {
            "mac"
        } else {
            "other"
        },
        "{n:?}"
    );
    assert!(low.get("drive").is_none(), "{n:?}");
    // "Check again" tries the waiting request at once; still no space, so
    // still waiting, and no second notice.
    let again = s
        .ok("notice.check_again", json!({"notice": low["notice"]}))
        .await;
    assert_eq!(again["checked"], true, "{again}");
    let other = s
        .ok("notice.check_again", json!({"notice": "no.such.1"}))
        .await;
    assert_eq!(other["checked"], false, "{other}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(notices(&mut s).await.len(), 1);
    // The friend is not let in, and is not refused either: it waits.
    let r = invite_store(&b_dir).get(&id).unwrap();
    assert!(!r.holder_admitted, "{r:?}");
    assert!(
        phone.last("invite.accept").is_none() && phone.last("invite.decline").is_none(),
        "{:?}",
        phone.kinds()
    );
    daemon.shutdown().await;
}

/// Without a key, and on Windows the only way: the owner removes the person
/// the agent is lent to. The `lent` notice then says the person refused can
/// join, and opening the same link again lets them in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removing_the_first_friend_lets_the_refused_one_in_on_the_same_link() {
    watchdog();
    let relay = Relay::start().await;
    let b_dir = scratch("c17-removed-b");
    let daemon = start(&b_dir, &relay, false).await;
    let mut s = Socket::open(&b_dir).await;
    let (_, laptop) = first_friend(&mut s, &relay, &b_dir).await;
    let (id, link, mut phone) = lent_out(&mut s, &relay, &b_dir, JoinerKind::Iphone).await;
    notices_until(&mut s, "the lent notice", |n| about(n, &id).is_some()).await;

    let pin = s.ok("peers.list", json!({})).await["peers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["peer"] == json!(laptop))
        .unwrap()["pin"]
        .clone();
    s.ok(
        "peer.remove",
        json!({"peer": laptop, "pin": pin, "confirmed": true}),
    )
    .await;
    let n = notices_until(&mut s, "can join", |n| {
        about(n, &id).is_some_and(|x| x["lifted"] == "can_join")
    })
    .await;
    // The person it was lent to is gone: not named any more.
    assert!(about(&n, &id).unwrap().get("lent_to").is_none(), "{n:?}");

    phone.got.clear();
    phone.ask(&link, JoinerKind::Iphone).await;
    phone
        .until("its accept", &link.device_id, has("invite.accept"))
        .await;
    notices_until(&mut s, "the joined notice", |n| {
        about(n, &id).is_some_and(|x| x["what"] == "joined")
    })
    .await;
    daemon.shutdown().await;
}
