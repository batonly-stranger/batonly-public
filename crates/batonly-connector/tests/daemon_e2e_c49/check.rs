//! C49 (#1450), part 2: why a person is paused after a six-word check, the
//! pause itself, and what lifts it (`daemon/check_record.rs`). One test per
//! end state that the e2e harness can reach; the rest of the table
//! (`bad_commitment`, and every end that pauses nobody) is the unit test
//! `each_end_pauses_or_not_as_the_table_says`.

use super::super::*;
use batonly_connector::daemon::reverify::Stage;

/// `check/<peer>`'s `said`, if a pause is kept.
fn said(h: &batonly_connector::daemon::DaemonHandle, peer: &DeviceId) -> Option<String> {
    let v = h.wire().meta(&format!("check/{peer}")).unwrap()?;
    let v: Value = serde_json::from_str(&v).unwrap();
    Some(v["said"].as_str().unwrap().to_owned())
}

/// The `paused` notices kept for `peer`: their `said`.
fn paused_notices(h: &batonly_connector::daemon::DaemonHandle, peer: &DeviceId) -> Vec<String> {
    h.wire()
        .meta_prefixed("owner_notice/")
        .unwrap()
        .into_iter()
        .filter_map(|(_, v)| {
            let n: Value = serde_json::from_str(&v).ok()?;
            (n["what"] == "paused" && n["peer"] == json!(peer))
                .then(|| n["said"].as_str().unwrap().to_owned())
        })
        .collect()
}

/// A re-verification that A starts and B's user accepts: B answers
/// `b_matched`, then A answers `a_matched`.
async fn round(
    a: &mut A,
    h: &batonly_connector::daemon::DaemonHandle,
    b: &DeviceId,
    a_id: &DeviceId,
    b_matched: bool,
    a_matched: bool,
) {
    a.req.reverify_start(b).unwrap();
    let prompt = a_until_b_view(a, h, a_id, "the request", |v| v.stage == Stage::Prompt).await;
    let session: Uuid7 = prompt.session.parse().unwrap();
    h.reverify_respond(a_id, &session, true).unwrap();
    let shown = a_until_b_view(a, h, a_id, "the words", |v| {
        v.session == session.as_str() && matches!(v.stage, Stage::Compare { .. })
    })
    .await;
    let Stage::Compare { words, .. } = shown.stage else {
        unreachable!()
    };
    let _ = h
        .reverify_decide(a_id, &session, b_matched, &words)
        .await
        .unwrap();
    a.until("A shows the words", |r| a_words_in(r, b)).await;
    {
        let s = a.req.reverify_view(b).unwrap().session;
        a.req.reverify_decide(b, &s, a_matched).unwrap();
    }
    a.until("the result sent", |_| true).await;
}

/// The owner's own "No, different" pauses the person with no notice (the
/// row is the answer); a check that matches lifts it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_owners_no_pauses_without_a_notice_and_a_match_lifts_it() {
    watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("c49-owner-no-b"), scratch("c49-owner-no-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = FakeAdapter::new(caps(), Arc::new(batonly_connector::clock::SystemClock));
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    let mut a = A::open(&a_dir).await;

    round(&mut a, &h, &b, &a_id, false, true).await;
    assert!(!b_record(&b_dir, &a_id).safety_code_verified);
    assert_eq!(said(&h, &a_id).as_deref(), Some("owner"));
    assert!(paused_notices(&h, &a_id).is_empty());

    round(&mut a, &h, &b, &a_id, true, true).await;
    until_b("the pause lifted", || said(&h, &a_id).is_none()).await;
    assert!(b_record(&b_dir, &a_id).safety_code_verified);
    daemon.shutdown().await;
}

/// The other side's "No, different" alone pauses the person on the owner's
/// side as well: the pin is flagged, its open tasks end, and one notice
/// says who said so. A match takes the pause and the notice away.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_friends_no_pauses_ends_tasks_and_raises_one_notice() {
    watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("c49-friend-no-b"), scratch("c49-friend-no-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = FakeAdapter::new(caps(), Arc::new(batonly_connector::clock::SystemClock));
    fake.script(Behaviour::Block);
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let mut a = A::open(&a_dir).await;
    a.until("the grant", |r| r.grant(&b).unwrap().is_some())
        .await;
    let _ = send(&mut a, &b, "Hold on.");
    a.until("the task running", |_| {
        h.orchestrator().store().open_tasks().unwrap().len() == 1
    })
    .await;

    round(&mut a, &h, &b, &a_id, true, false).await;
    a.until("the friend's no kept", |_| said(&h, &a_id).is_some())
        .await;
    assert_eq!(said(&h, &a_id).as_deref(), Some("friend"));
    assert!(!b_record(&b_dir, &a_id).safety_code_verified);
    until_b("its open task ended", || {
        h.orchestrator().store().open_tasks().unwrap().is_empty()
    })
    .await;
    assert_eq!(paused_notices(&h, &a_id), ["friend"]);

    round(&mut a, &h, &b, &a_id, true, true).await;
    until_b("the pause lifted", || said(&h, &a_id).is_none()).await;
    assert!(paused_notices(&h, &a_id).is_empty());
    assert!(b_record(&b_dir, &a_id).safety_code_verified);
    daemon.shutdown().await;
}

/// A check that ends before this side showed its part (here the owner
/// cancels before the other side answered) pauses nobody: the record, an
/// earlier check's date included, stays as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unfinished_check_pauses_nobody() {
    watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("c49-unfinished-b"), scratch("c49-unfinished-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = FakeAdapter::new(caps(), Arc::new(batonly_connector::clock::SystemClock));
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    let mut a = A::open(&a_dir).await;
    let before = b_record(&b_dir, &a_id);

    let started = queued_answer(&b_dir, json!({"op": "reverify.start", "peer": a_id})).await;
    let session = started["view"]["session"].as_str().unwrap().to_owned();
    a.until("A shows the request", |r| r.reverify_view(&b).is_some())
        .await;
    let v = queued_answer(
        &b_dir,
        json!({"op": "reverify.cancel", "peer": a_id, "session": session}),
    )
    .await;
    assert_eq!(v["ok"], true, "{v}");
    a.until("A's prompt withdrawn", |r| r.reverify_view(&b).is_none())
        .await;
    let after = b_record(&b_dir, &a_id);
    assert_eq!(after.safety_code_verified, before.safety_code_verified);
    assert_eq!(after.verified_at(), before.verified_at());
    assert!(said(&h, &a_id).is_none());
    assert!(paused_notices(&h, &a_id).is_empty());
    daemon.shutdown().await;
}

/// A check cut off after this side showed its part (its nonce went out and
/// no reveal came back; here the connector stopped in between) pauses the
/// person, as its own state (`cut_off`, not `failed`), with one notice: the
/// guard against grinding the words.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_check_cut_off_after_our_part_pauses() {
    watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("c49-cut-off-b"), scratch("c49-cut-off-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = FakeAdapter::new(caps(), Arc::new(batonly_connector::clock::SystemClock));
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    let mut a = A::open(&a_dir).await;
    a.req.reverify_start(&b).unwrap();
    let prompt = a_until_b_view(&mut a, &h, &a_id, "the request", |v| {
        v.stage == Stage::Prompt
    })
    .await;
    let session: Uuid7 = prompt.session.parse().unwrap();
    // B's user accepts: its nonce goes out. A never answers it.
    h.reverify_respond(&a_id, &session, true).unwrap();
    until_b("the nonce marked out", || {
        h.wire()
            .meta(&format!("reverify_nonce/{a_id}"))
            .unwrap()
            .is_some()
    })
    .await;
    drop(h);
    daemon.shutdown().await;

    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    until_b("the pause kept", || said(&h, &a_id).is_some()).await;
    assert_eq!(said(&h, &a_id).as_deref(), Some("cut_off"));
    assert!(!b_record(&b_dir, &a_id).safety_code_verified);
    assert_eq!(paused_notices(&h, &a_id), ["cut_off"]);
    daemon.shutdown().await;
}

/// No check took place: a device that moved to a new key this computer took
/// on is paused (`changed`) until a six-word check passes, a friend let in
/// by a link and never checked as well, with one notice (Dee, 15 Dec).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_move_taken_on_pauses_a_friend_never_checked() {
    use batonly_core::crypto::{DeviceKey, EncKeyStatement, EncryptionSecret};
    use batonly_core::pairing::Rotation;
    use batonly_core::pairing::invite::JoinerKind;
    watchdog();
    let relay = Relay::start().await;
    let b_dir = scratch("c49-moved-b");
    let daemon = start_sharer(&b_dir, &relay, None).await;
    let mut s = Socket::open(&b_dir).await;
    let dd = DataDir::new(&*b_dir);
    let (_, link, mut phone) = super::let_in(&mut s, &relay, &b_dir, JoinerKind::Iphone).await;
    let old = phone.device();
    let row = super::peer_row(&mut s, &old).await.unwrap();
    assert_eq!(row["safety_code_verified"], false, "{row}");
    assert_eq!(row["joined_by_link"], true, "{row}");
    assert!(row.get("paused").is_none(), "{row}");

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
    assert!(!dd.load_peer(&new).unwrap().unwrap().record.may_be_served());
    let n = super::notices_until(&mut s, "the paused notice", |n| {
        n.iter().any(|n| n["what"] == "paused")
    })
    .await;
    let paused: Vec<_> = n.iter().filter(|n| n["what"] == "paused").collect();
    assert_eq!(paused.len(), 1, "{n:?}");
    assert_eq!(paused[0]["said"], "changed", "{n:?}");
    assert_eq!(paused[0]["peer"], json!(new), "{n:?}");
    assert_eq!(paused[0]["kind"], "iphone", "{n:?}");
    let row = super::peer_row(&mut s, &new).await.unwrap();
    assert_eq!(row["paused"]["said"], "changed", "{row}");
    assert!(row.get("checked_at").is_none(), "{row}");
    daemon.shutdown().await;
}

/// The friend says no while this side still shows the words; then the
/// owner answers `owner_matched` in the same check.
async fn friend_first(
    a: &mut A,
    h: &batonly_connector::daemon::DaemonHandle,
    b: &DeviceId,
    a_id: &DeviceId,
    owner_matched: bool,
) {
    a.req.reverify_start(b).unwrap();
    let prompt = a_until_b_view(a, h, a_id, "the request", |v| v.stage == Stage::Prompt).await;
    let session: Uuid7 = prompt.session.parse().unwrap();
    h.reverify_respond(a_id, &session, true).unwrap();
    let shown = a_until_b_view(a, h, a_id, "the words", |v| {
        v.session == session.as_str() && matches!(v.stage, Stage::Compare { .. })
    })
    .await;
    let Stage::Compare { words, .. } = shown.stage else {
        unreachable!()
    };
    a.until("A shows the words", |r| a_words_in(r, b)).await;
    {
        let s = a.req.reverify_view(b).unwrap().session;
        a.req.reverify_decide(b, &s, false).unwrap();
    }
    a.until("the friend's no kept", |_| said(h, a_id).is_some())
        .await;
    assert_eq!(said(h, a_id).as_deref(), Some("friend"));
    let _ = h
        .reverify_decide(a_id, &session, owner_matched, &words)
        .await
        .unwrap();
}

/// Steerer's ruling on Randy's review of #1665: a "no" from either side
/// ends that check as failed. The friend's no came first and the owner then
/// pressed Match in the same check: still paused, with the friend's notice
/// (the other order is `the_friends_no_pauses_ends_tasks_and_raises_one_notice`).
/// Only a new check where both match lifts it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_owners_match_after_the_friends_no_keeps_the_pause() {
    watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (
        scratch("c49-no-then-match-b"),
        scratch("c49-no-then-match-a"),
    );
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = FakeAdapter::new(caps(), Arc::new(batonly_connector::clock::SystemClock));
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    let mut a = A::open(&a_dir).await;

    friend_first(&mut a, &h, &b, &a_id, true).await;
    assert_eq!(said(&h, &a_id).as_deref(), Some("friend"));
    assert!(!b_record(&b_dir, &a_id).safety_code_verified);
    assert_eq!(paused_notices(&h, &a_id), ["friend"]);

    round(&mut a, &h, &b, &a_id, true, true).await;
    until_b("the pause lifted", || said(&h, &a_id).is_none()).await;
    assert!(paused_notices(&h, &a_id).is_empty());
    assert!(b_record(&b_dir, &a_id).safety_code_verified);
    daemon.shutdown().await;
}

/// Both said no, the friend first: the owner's own "no" is kept, and the
/// friend's notice from the same check goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn when_both_said_no_the_friends_notice_goes() {
    watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("c49-both-no-b"), scratch("c49-both-no-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = FakeAdapter::new(caps(), Arc::new(batonly_connector::clock::SystemClock));
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    let mut a = A::open(&a_dir).await;

    friend_first(&mut a, &h, &b, &a_id, false).await;
    assert_eq!(said(&h, &a_id).as_deref(), Some("owner"));
    assert!(paused_notices(&h, &a_id).is_empty());
    assert!(!b_record(&b_dir, &a_id).safety_code_verified);
    daemon.shutdown().await;
}

/// A key move of the owner's own device is paused (`changed`) with no
/// notice: the owner moved it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_move_of_the_owners_own_device_raises_no_notice() {
    use batonly_core::crypto::DeviceKey;
    use batonly_core::pairing::Rotation;
    watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir, new_dir) = (
        scratch("c49-own-move-b"),
        scratch("c49-own-move-a"),
        scratch("c49-own-move-new"),
    );
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = FakeAdapter::new(caps(), Arc::new(batonly_connector::clock::SystemClock));
    let daemon = start_b_sharing(&b_dir, &fake, true).await;
    let h = daemon.handle();
    assert_eq!(
        h.set_own_device(&a_id, &shown(&b_dir, &a_id)).await,
        Ok(false)
    );

    let (new_ident, _) = DataDir::new(&new_dir).identity(Timestamp::now()).unwrap();
    let new_key = DeviceKey::from_seed(&new_ident.device.seed());
    let new_id = new_key.device_id();
    let (a_key, b_enc) = a_keys(&a_dir, &b);
    let r = Rotation::sign(
        &a_key,
        &new_key,
        new_ident.enc_keys.current_statement(),
        Timestamp::now(),
    )
    .unwrap();
    let env = seal_to(
        &a_key,
        &b,
        &b_enc,
        10_000,
        "identity.update",
        json!({ "rotate": r }),
    );
    assert_eq!(h.receive_envelope(&env), ReceiveOutcome::Accepted);
    until_b("the new key paused", || said(&h, &new_id).is_some()).await;
    assert_eq!(said(&h, &new_id).as_deref(), Some("changed"));
    assert!(paused_notices(&h, &new_id).is_empty());
    daemon.shutdown().await;
}
