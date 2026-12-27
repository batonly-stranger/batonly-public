//! C13 (#1414; Sam, 14 Dec 2026, Question S3): a friend let in by an
//! invite link keeps access until they have passed no card for 90 days.
//! On a set clock: a card with one day left (the friend's day 89) moves the
//! end to 90 days after the card by an expiry-only re-issue, which the
//! friend's device gets; with no card for those 90 days access ends, and
//! the end of access erases the friend's words (C16) while the pin stays.
//! Every card counts (`friend_reissue_below` equals `friend_idle_end`): a
//! card on day 0 or day 29 moves the end to 90 days after it too. A card on
//! a grant whose end the owner set moves nothing.
//!
//! The relay refuses envelopes more than 15 minutes from its clock, so B's
//! clock stays near the real one while cards and grants travel. The
//! friend's day 89 (or 29) is set up without moving it: a grant ending in a
//! day (or 61), with the record an earlier extension leaves
//! (`access_end/<grant>`), so the end is one the rule set. Only the end of
//! access, which sends nothing, runs 90 days later.

use batonly_connector::clock::{Clock as _, ManualClock};

use batonly_core::friends::IDLE_END_SECS;

use super::*;

const DAY: i64 = 86_400;

/// The owner's connector B and friend A.
struct Setup {
    /// Kept up for the test.
    _relay: Relay,
    bb: B,
    b_dir: common::Scratch,
    a_dir: common::Scratch,
    b_id: DeviceId,
    a_id: DeviceId,
}

/// B with a copy runtime on `clock`, friend A paired and let in by a link,
/// and A's grant issued as the grant at admission's 90 days, or, with
/// `owner_end`, to end that many seconds from now (an end the owner set).
async fn link_friend(tag: &str, clock: &ManualClock, owner_end: Option<i64>) -> Setup {
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch(&format!("{tag}-b")), scratch(&format!("{tag}-a")));
    let (b_id, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let rt = FakeInstanceRuntime::new();
    let router = Arc::new(FakeCopyRouter::new(Arc::new(fake.clone())));
    let mut opts = options(&b_dir, &fake);
    opts.clock = Arc::new(clock.clone());
    let cdir = connector_dir(&b_dir);
    std::fs::create_dir_all(&cdir).unwrap();
    opts.copies = Some(CopiesSetup::new(
        ["research".to_owned()],
        Arc::new(rt.clone()),
        router.clone(),
        fake_namespace(&cdir).unwrap(),
    ));
    let daemon = Daemon::start(opts).unwrap();
    assert!(daemon.wait_ready(T).await && daemon.wait_connected(T).await);
    let bb = B {
        daemon,
        fake,
        rt,
        router,
    };
    let h = bb.h();
    let dir = DataDir::new(&b_dir);
    let mut s = dir.load_peer(&a_id).unwrap().unwrap();
    s.record.joined_by_link = true;
    dir.save_peer(&s).unwrap();
    h.reload_peers();
    let spec = GrantSpec {
        expires_in_days: Some(IDLE_END_SECS.unsigned_abs() / 86_400),
        expires_at: owner_end.map(|s| clock.now().plus_seconds(s)),
        ..auto_spec()
    };
    h.issue_tied(&a_id, &spec).await.unwrap();
    Setup {
        _relay: relay,
        bb,
        b_dir,
        a_dir,
        b_id,
        a_id,
    }
}

/// Wait for two more finished expiry passes.
async fn settled(h: &batonly_connector::daemon::DaemonHandle) {
    let want = h.expiry_runs() + 2;
    until_b("two expiry passes", || h.expiry_runs() >= want).await;
}

fn end_of(h: &batonly_connector::daemon::DaemonHandle, peer: &DeviceId) -> Option<Timestamp> {
    h.grant_for(peer).unwrap().and_then(|g| g.expires_at)
}

/// A card on the friend's day 89 keeps the access to day 179 (90 days after
/// the card), by a revision that changes only the expiry and reaches the
/// friend; with no card after it, access ends then and the friend's words
/// are erased, the pin kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_card_on_day_89_keeps_access_to_day_179_then_it_ends() {
    common::watchdog();
    let clock = ManualClock::new(Timestamp::now());
    let Setup {
        _relay,
        bb,
        b_dir,
        a_dir,
        b_id,
        a_id,
    } = link_friend("reissue-89", &clock, Some(DAY)).await;
    let h = bb.h();
    let before = h.grant_for(&a_id).unwrap().unwrap();
    // The friend's day 89: the end an earlier extension set, a day away.
    h.wire()
        .set_meta(
            &format!("access_end/{}", before.grant_id),
            &before.expires_at.unwrap().unix_millis().to_string(),
        )
        .unwrap();
    let mut a = A::open(&a_dir).await;
    a.until("A's card", |r| !r.cards(&b_id).unwrap().is_empty())
        .await;
    let local = a.send(&b_id, "Summarise the week", None);
    a.until_state(&local, TaskState::Completed).await;
    let orch = h.orchestrator();
    let store = orch.store();
    let card_at = store
        .tasks_in_states(&batonly_core::a2a::TaskState::ALL)
        .unwrap()
        .into_iter()
        .find(|t| t.requester == a_id)
        .unwrap()
        .created_at;
    let new_end = card_at.plus_seconds(IDLE_END_SECS);
    until_b("the end moved to 90 days after the card", || {
        end_of(&h, &a_id) == Some(new_end)
    })
    .await;
    // Only the expiry changed (with the revision and when it was issued).
    let after = h.grant_for(&a_id).unwrap().unwrap();
    assert_eq!(after.grant_id, before.grant_id);
    assert_eq!(after.revision, before.revision + 1);
    let mut back = after.clone();
    back.revision = before.revision;
    back.issued_at = before.issued_at;
    back.expires_at = before.expires_at;
    back.signatures.clone_from(&before.signatures);
    assert_eq!(back, before);
    // The friend's device has the new end.
    a.until("A has the new end", |r| {
        r.grant(&b_id)
            .unwrap()
            .is_some_and(|g| g.expires_at == Some(new_end))
    })
    .await;

    // 90 days with no card: still in force just before the end ...
    clock.advance(IDLE_END_SECS - 120);
    settled(&h).await;
    assert_eq!(end_of(&h, &a_id), Some(new_end));
    assert!(!store.grant_erased_since(&after.grant_id, 0).unwrap());
    // ... and ended after it: the end of access erases A's words.
    clock.advance(240);
    until_b("A's words erased at the end of access", || {
        store
            .grant_erased_since(&after.grant_id, new_end.unix_millis())
            .unwrap()
    })
    .await;
    until_b("A's card gone", || {
        store
            .tasks_in_states(&batonly_core::a2a::TaskState::ALL)
            .unwrap()
            .iter()
            .all(|t| t.requester != a_id)
    })
    .await;
    settled(&h).await;
    assert_eq!(
        end_of(&h, &a_id),
        Some(new_end),
        "no re-issue without a card"
    );
    assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some());
    bb.daemon.shutdown().await;
}

/// A sends one card on a grant set up by [`link_friend`] with `owner_end`
/// (and, with `record`, the record an earlier extension leaves): with
/// `moves`, the end moves to 90 days after the card by the next revision;
/// otherwise nothing changes.
async fn one_card(tag: &str, owner_end: Option<i64>, record: bool, moves: bool) {
    common::watchdog();
    let clock = ManualClock::new(Timestamp::now());
    let Setup {
        _relay,
        bb,
        a_dir,
        b_id,
        a_id,
        // Kept: its drop deletes B's data folder.
        b_dir: _b_dir,
    } = link_friend(tag, &clock, owner_end).await;
    let h = bb.h();
    let before = h.grant_for(&a_id).unwrap().unwrap();
    if record {
        h.wire()
            .set_meta(
                &format!("access_end/{}", before.grant_id),
                &before.expires_at.unwrap().unix_millis().to_string(),
            )
            .unwrap();
    }
    let mut a = A::open(&a_dir).await;
    a.until("A's card", |r| !r.cards(&b_id).unwrap().is_empty())
        .await;
    // A minute later than the issue (B's clock does not move by itself).
    clock.advance(60);
    let local = a.send(&b_id, "Summarise the week", None);
    a.until_state(&local, TaskState::Completed).await;
    if moves {
        let orch = h.orchestrator();
        let card_at = orch
            .store()
            .tasks_in_states(&batonly_core::a2a::TaskState::ALL)
            .unwrap()
            .into_iter()
            .find(|t| t.requester == a_id)
            .unwrap()
            .created_at;
        let new_end = card_at.plus_seconds(IDLE_END_SECS);
        until_b("the end moved to 90 days after the card", || {
            end_of(&h, &a_id) == Some(new_end)
        })
        .await;
        let after = h.grant_for(&a_id).unwrap().unwrap();
        assert_eq!(after.revision, before.revision + 1);
    } else {
        settled(&h).await;
        settled(&h).await;
        let after = h.grant_for(&a_id).unwrap().unwrap();
        assert_eq!(after.revision, before.revision);
        assert_eq!(after.expires_at, before.expires_at);
    }
    bb.daemon.shutdown().await;
}

/// A card on day 0 of the grant at admission moves the end to 90 days
/// after it: every card counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_card_on_day_0_moves_the_end_to_90_days_after_it() {
    Box::pin(one_card("reissue-0", None, false, true)).await;
}

/// A card on the friend's day 29 (61 days left) keeps the access to day
/// 119.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_card_on_day_29_keeps_access_to_day_119() {
    Box::pin(one_card("reissue-29", Some(61 * DAY), true, true)).await;
}

/// A grant whose end the owner set (one day here) keeps it: a card in its
/// last day moves nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_end_the_owner_set_is_kept() {
    Box::pin(one_card("reissue-owner", Some(DAY), false, false)).await;
}
