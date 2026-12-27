//! C40 (#1441): the six-word check with a friend who joined in a browser
//! (an invite link let the device in). For the beta it is not offered
//! (Sam, 15 Dec): `six_words::BROWSER_SIX_WORD_CHECK` is off, so the
//! owner's computer starts no check with such a device and takes up none of
//! its requests, and `peers.list` marks none as checkable. A test daemon
//! turns it on (`DaemonOptions::browser_check_for_tests`) to show what the
//! switch holds back: a check that starts and reaches the browser, never
//! with a device whose admission is not finished.

use super::super::*;
use batonly_core::pairing::invite::JoinerKind;

/// B sharing with several friends, its control socket on, the browser
/// check offered or not.
async fn start_b(b_dir: &Path, relay: &Relay, browser_check: bool) -> Daemon {
    let fake = FakeAdapter::new(caps(), Arc::new(batonly_connector::clock::SystemClock));
    let mut o = DaemonOptions::new(b_dir.to_path_buf(), agents(), Arc::new(fake));
    o.tick = Duration::from_millis(100);
    o.orchestrator.ready_poll = Duration::from_millis(10);
    o.control_socket = true;
    o.relay_url = Some(relay.url());
    o.sharing.multiple_requesters = true;
    o.browser_check_for_tests = browser_check;
    let daemon = Daemon::start(o).unwrap();
    assert!(daemon.wait_ready(T).await, "daemon reconciled");
    assert!(daemon.wait_connected(T).await, "daemon connected");
    daemon
}

/// A friend let in on an invite link, its admission finished: the link's
/// ID, the link and the friend.
async fn browser_friend(
    s: &mut Socket,
    relay: &Relay,
    b_dir: &Path,
) -> (String, batonly_core::pairing::invite::InviteLink, Friend) {
    let (id, link) = invite_link(s).await;
    let mut f = Friend::new(relay).await;
    f.ask(&link, JoinerKind::Iphone).await;
    f.until("its accept", &link.device_id, has("invite.accept"))
        .await;
    until_b("admitted", || {
        invite_store(b_dir).get(&id).unwrap().holder_admitted
    })
    .await;
    (id, link, f)
}

async fn row_of(s: &mut Socket, dev: &DeviceId) -> Value {
    s.ok("peers.list", json!({})).await["peers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["peer"] == json!(dev))
        .cloned()
        .unwrap()
}

/// A `pair.verify.request` from `f` to the owner, as a browser that starts
/// a check would send it (the page never does; a changed one could).
async fn request_from(
    f: &mut Friend,
    link: &batonly_core::pairing::invite::InviteLink,
    b_dir: &Path,
) -> String {
    use batonly_core::pairing::reverify::{Outbound, Reverifier};
    let owner_kid = DataDir::new(b_dir)
        .identity(Timestamp::now())
        .unwrap()
        .0
        .enc_keys
        .current_statement()
        .kid
        .clone();
    let now = Timestamp::now();
    let session = batonly_core::envelope::new_envelope_id(now).unwrap();
    let mut r = Reverifier::new(
        f.device(),
        f.id.enc_keys.current_statement().kid.clone(),
        link.device_id.clone(),
        owner_kid,
    );
    let step = r.start(session.clone(), now).unwrap();
    let Some(Outbound::Request(req)) = step.send.first() else {
        panic!("{step:?}")
    };
    f.push(link, "pair.verify.request", Value::Object(req.to_body()))
        .await
        .unwrap();
    session.to_string()
}

/// The beta: a check with a friend in a browser is refused before anything
/// is sent, from the app and the terminal alike (the same command), with
/// its own code; `peers.list` marks nobody as checkable; and a request a
/// browser sends is never taken up (a decline still goes).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_beta_offers_no_check_to_a_friend_in_a_browser() {
    watchdog();
    let relay = Relay::start().await;
    let b_dir = scratch("c40-off-b");
    let daemon = start_b(&b_dir, &relay, false).await;
    let h = daemon.handle();
    let mut s = Socket::open(&b_dir).await;
    let (_, link, mut f) = browser_friend(&mut s, &relay, &b_dir).await;
    let dev = f.device();

    let row = row_of(&mut s, &dev).await;
    assert_eq!(row["joined_by_link"], true, "{row}");
    assert!(row.get("browser_check").is_none(), "{row}");

    let refused = queued_answer(&b_dir, json!({"op": "reverify.start", "peer": dev})).await;
    assert_eq!(refused["ok"], false, "{refused}");
    assert_eq!(refused["code"], "check_not_in_browser", "{refused}");
    assert_eq!(refused["reason"], "check_not_in_browser", "{refused}");
    assert_eq!(
        refused["error"], "A six-word check isn't possible in a browser yet.",
        "{refused}"
    );
    assert!(h.reverify_view(&dev).is_none(), "no check was started");
    // A request from the browser is declined at once and never shown: no
    // prompt, so nobody is offered an "Accept" that could only be refused.
    let session = request_from(&mut f, &link, &b_dir).await;
    f.until("the decline", &link.device_id, has("pair.verify.result"))
        .await;
    let result = f.last("pair.verify.result").unwrap().clone();
    assert_eq!(result["result"], "declined", "{result:?}");
    assert_eq!(result["session"], json!(session), "{result:?}");
    assert!(
        h.reverify_view(&dev)
            .is_none_or(|v| !matches!(v.stage, batonly_connector::daemon::reverify::Stage::Prompt)),
        "no prompt"
    );
    // An "Accept" sent anyway (no app sends one) is refused the same way.
    let accept = queued_answer(
        &b_dir,
        json!({"op": "reverify.respond", "peer": dev, "session": session, "accept": true}),
    )
    .await;
    assert_eq!(accept["ok"], false, "{accept}");
    assert_eq!(accept["code"], "check_not_in_browser", "{accept}");
    // The decline is the only re-check message the browser got: the
    // refused start sent it nothing, and no nonce went.
    assert_eq!(
        f.kinds()
            .into_iter()
            .filter(|k| k.starts_with("pair.verify."))
            .collect::<Vec<_>>(),
        ["pair.verify.result"]
    );
    assert!(!b_record(&b_dir, &dev).safety_code_verified);
    drop(h);
    daemon.shutdown().await;
}

/// With the check offered (never in the beta): `peers.list` marks the
/// browser friend as checkable, and the owner's check starts and reaches
/// the browser. A friend whose admission is not finished is never checked:
/// a match would mark its pin checked, and the clean-up of unfinished
/// admissions takes only pins that are not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_the_check_on_it_reaches_the_browser_but_never_an_unfinished_admission() {
    watchdog();
    let relay = Relay::start().await;
    let b_dir = scratch("c40-on-b");
    let daemon = start_b(&b_dir, &relay, true).await;
    let h = daemon.handle();
    let mut s = Socket::open(&b_dir).await;
    let (id, link, mut f) = browser_friend(&mut s, &relay, &b_dir).await;
    let dev = f.device();

    let row = row_of(&mut s, &dev).await;
    assert_eq!(row["joined_by_link"], true, "{row}");
    assert_eq!(row["browser_check"], true, "{row}");

    let started = queued_answer(&b_dir, json!({"op": "reverify.start", "peer": dev})).await;
    assert_eq!(started["ok"], true, "{started}");
    let session = started["view"]["session"].as_str().unwrap().to_owned();
    f.until("the request", &link.device_id, has("pair.verify.request"))
        .await;
    assert_eq!(
        f.last("pair.verify.request").unwrap()["session"],
        json!(session)
    );
    let cancelled = queued_answer(
        &b_dir,
        json!({"op": "reverify.cancel", "peer": dev, "session": session}),
    )
    .await;
    assert_eq!(cancelled["ok"], true, "{cancelled}");
    drop(h);
    daemon.shutdown().await;

    // As if the process had stopped after the pin and the grant, before
    // the accept, while the link still lives (so the clean-up keeps it).
    invite_store(&b_dir)
        .update(&id, |r| {
            r.holder_admitted = false;
            Ok(())
        })
        .unwrap();
    let wire = batonly_connector::daemon::wire::WireStore::open(
        &batonly_connector::daemon::connector_dir(&b_dir).join("wire.sqlite"),
    )
    .unwrap();
    wire.delete_meta(&format!("invite_admitted/{dev}")).unwrap();
    drop(wire);
    let daemon = start_b(&b_dir, &relay, true).await;
    let h = daemon.handle();
    assert!(
        h.wire()
            .meta(&format!("invite_admitted/{dev}"))
            .unwrap()
            .is_none()
    );
    let before = f.kinds().len();
    let refused = queued_answer(&b_dir, json!({"op": "reverify.start", "peer": dev})).await;
    assert_eq!(refused["ok"], false, "{refused}");
    assert_eq!(refused["code"], "command_failed", "{refused}");
    assert!(
        refused["error"]
            .as_str()
            .unwrap()
            .contains("admission by its invite link has not finished"),
        "{refused}"
    );
    assert!(
        h.reverify_view(&dev).is_none_or(|v| v.session == session),
        "no new check"
    );
    assert_eq!(
        f.kinds()[before..]
            .iter()
            .filter(|k| **k == "pair.verify.request")
            .count(),
        0
    );
    assert!(!b_record(&b_dir, &dev).safety_code_verified);
    drop(h);
    daemon.shutdown().await;
}
