//! A computer's record goes 12 months after it last connected (C77,
//! #1666): the relay removes a device of the apps that has not signed in
//! for `APP_SILENT_DAYS`, with its mailbox, allowlist and files, as
//! `device.purge` does; never one that signed in within that time, never
//! one that is online, and browser devices keep their own 14- and 180-day
//! rules. A returning computer signs in with the same key, the relay makes
//! its record again, and its friends work again once each side has
//! connected.

mod common;

use std::sync::Arc;

use batonly_relay::app_cleanup::APP_SILENT_DAYS;
use batonly_relay::config::Config;
use batonly_relay::mailbox::{Mailbox, SqliteMailbox};
use batonly_relay_client::client::{Client, Options, auth_frame};
use batonly_relay_client::clock::ManualClock;
use batonly_relay_client::frames::{self, ErrorCode, Mode, SUBPROTOCOL};
use common::{Relay, id_of, key, test_config};
use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;

const DAY: i64 = 86_400_000;
const SILENT: i64 = APP_SILENT_DAYS * DAY;
const PAGE: &str = "https://pair.example";

/// The relay on the SQLite mailbox, the production backend.
async fn relay_with(config: Config) -> Relay {
    Relay::with(config, Arc::new(SqliteMailbox::open_in_memory().unwrap())).await
}

fn exists(relay: &Relay, k: &SigningKey) -> bool {
    relay.mailbox.device_exists(&id_of(k)).unwrap()
}

/// Move the relay's clock by `ms` and run one sweep.
async fn at(relay: &Relay, ms: i64) {
    relay.clock.advance_ms(ms);
    relay.running.sweep().await.unwrap();
}

/// Close `c` and wait until the relay has let `k` go: it leaves the online
/// list before its connection-log row is closed.
async fn leave(relay: &Relay, k: &SigningKey, c: Client) {
    c.close().await;
    let id = id_of(k);
    common::until("the relay lets the device go", || {
        relay
            .mailbox
            .connection_logs(&id)
            .unwrap()
            .iter()
            .all(|(_, _, end)| end.is_some())
    })
    .await;
}

/// Sign in as `k`, then leave.
async fn visit(relay: &Relay, k: &SigningKey) {
    let c = relay.connect(k, Mode::Pull).await;
    leave(relay, k, c).await;
}

fn code(e: &batonly_relay_client::client::ClientError) -> Option<ErrorCode> {
    e.code()
}

/// What still waits for a computer at 12 months is what was sent in its
/// last days (an envelope lives at most `limits.max_ttl`, and its own files
/// at most `limits.blob_max_ttl`, both far below 12 months): it goes with
/// the record, without an `expired` notice to the sender.
#[tokio::test]
async fn a_silent_computer_goes_after_12_months_with_its_mailbox() {
    let relay = relay_with(test_config()).await;
    let (owner, friend) = (key("owner"), key("friend"));
    let mut b = relay.connect(&owner, Mode::Pull).await;
    let mut a = relay.connect(&friend, Mode::Pull).await;
    a.peers_allow(&id_of(&owner)).await.unwrap();
    b.peers_allow(&id_of(&friend)).await.unwrap();
    leave(&relay, &friend, a).await;
    // Two days before the 12 months, a message for the friend arrives.
    at(&relay, SILENT - 2 * DAY).await;
    let env = common::envelope_with(
        &owner,
        &id_of(&friend),
        &common::uuid7(),
        relay.now(),
        7 * 24 * 3600,
        272,
    );
    b.push(&env, None).await.unwrap();
    assert_eq!(
        relay.mailbox.count(&id_of(&friend), relay.now()).unwrap(),
        1
    );

    at(&relay, 2 * DAY - 1).await;
    assert!(exists(&relay, &friend), "just before 12 months");
    at(&relay, 1).await;
    assert!(!exists(&relay, &friend), "at 12 months");
    // The owner is online: kept, though it signed in as long ago.
    assert!(exists(&relay, &owner), "online");
    // The friend's mailbox went with it (no notice for the owner either),
    // and the friend is off the owner's allowlist.
    assert_eq!(relay.mailbox.totals().unwrap().items, 0);
    assert_eq!(b.peers_list().await.unwrap(), Vec::<String>::new());
}

#[tokio::test]
async fn a_computer_that_connected_within_12_months_keeps_its_record() {
    let relay = relay_with(test_config()).await;
    let k = key("computer");
    visit(&relay, &k).await;
    at(&relay, 300 * DAY).await;
    // It connects on day 300: the 12 months count from there.
    visit(&relay, &k).await;
    at(&relay, SILENT - 1).await;
    assert!(
        exists(&relay, &k),
        "just before 12 months after its last sign-in"
    );
    at(&relay, 1).await;
    assert!(!exists(&relay, &k), "12 months after its last sign-in");
}

/// A computer connected for more than 12 months is connected now: the
/// sweep that finds it silent records now as its last sign-in, so it is
/// not removed when it drops, and its 12 months count from that sweep.
#[tokio::test]
async fn a_computer_that_is_online_counts_as_connected_now() {
    let relay = relay_with(test_config()).await;
    let k = key("always on");
    let c = relay.connect(&k, Mode::Pull).await;
    at(&relay, SILENT + DAY).await;
    assert!(exists(&relay, &k), "online");
    leave(&relay, &k, c).await;
    relay.running.sweep().await.unwrap();
    assert!(exists(&relay, &k), "a drop after a long connection");
    at(&relay, SILENT - 1).await;
    assert!(
        exists(&relay, &k),
        "just before 12 months after the sweep that saw it online"
    );
    at(&relay, 1).await;
    assert!(
        !exists(&relay, &k),
        "12 months after it was last seen connected"
    );
}

#[tokio::test]
async fn a_restart_does_not_start_the_12_months_over() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("relay.db");
    let clock = ManualClock::at_system_time();
    let start = |clock: ManualClock| {
        let mb: Arc<dyn Mailbox> = Arc::new(SqliteMailbox::open(&path).unwrap());
        Relay::with_clock(test_config(), mb, clock)
    };
    let k = key("computer");
    let relay = start(clock.clone()).await;
    visit(&relay, &k).await;
    relay.running.shutdown().await.unwrap();
    clock.advance_ms(SILENT - DAY);
    let relay = start(clock.clone()).await;
    at(&relay, DAY - 1).await;
    assert!(
        exists(&relay, &k),
        "just before 12 months, across the restart"
    );
    at(&relay, 1).await;
    assert!(!exists(&relay, &k), "at 12 months, across the restart");
    relay.running.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_record_with_no_sign_in_on_record_counts_from_the_first_sweep() {
    // A row from before sign-ins were recorded (or one an older relay
    // inserted) has `signed_in_at` 0: it is not removed at once.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("relay.db");
    let k = key("old row");
    {
        let mb = SqliteMailbox::open(&path).unwrap();
        mb.register_device(&id_of(&k), 1_000).unwrap();
    }
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE devices SET signed_in_at = 0 WHERE id = ?1",
            [id_of(&k).as_str()],
        )
        .unwrap();
    let mb: Arc<dyn Mailbox> = Arc::new(SqliteMailbox::open(&path).unwrap());
    let relay = Relay::with(test_config(), mb).await;
    at(&relay, 0).await;
    at(&relay, SILENT - 1).await;
    assert!(exists(&relay, &k), "counted from the first sweep");
    at(&relay, 1).await;
    assert!(!exists(&relay, &k));
}

#[tokio::test]
async fn the_memory_backend_keeps_the_same_rule() {
    let relay = Relay::start().await;
    let k = key("computer");
    visit(&relay, &k).await;
    at(&relay, SILENT - 1).await;
    assert!(exists(&relay, &k));
    at(&relay, 1).await;
    assert!(!exists(&relay, &k));
}

// ---------- browser devices keep their own rules ----------

/// A browser page signed in as `k`, then gone.
async fn page_visit(relay: &Relay, k: &SigningKey) {
    let mut req = relay.url().into_client_request().unwrap();
    let h = req.headers_mut();
    h.insert(
        "Sec-WebSocket-Protocol",
        HeaderValue::from_static(SUBPROTOCOL),
    );
    h.insert("Origin", HeaderValue::from_static(PAGE));
    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let hello: frames::Hello = match ws.next().await.unwrap().unwrap() {
        Message::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("expected hello, got {other:?}"),
    };
    let opts = Options {
        mode: Mode::Pull,
        ts: Some(relay.now()),
        ..Options::default()
    };
    let auth = auth_frame(k, &hello.nonce, "127.0.0.1", &opts);
    ws.send(Message::Text(
        frames::to_text("auth", Some("a"), auth).into(),
    ))
    .await
    .unwrap();
    loop {
        match ws.next().await.unwrap().unwrap() {
            Message::Text(t) => {
                let ok: Value = serde_json::from_str(&t).unwrap();
                assert_eq!(ok["op"], "ok", "{ok}");
                break;
            }
            Message::Ping(_) | Message::Pong(_) => {}
            other => panic!("expected a text frame, got {other:?}"),
        }
    }
    ws.close(None).await.unwrap();
    while let Some(Ok(_)) = ws.next().await {}
    let id = id_of(k);
    common::until("the relay lets the page go", || {
        relay
            .mailbox
            .connection_logs(&id)
            .unwrap()
            .iter()
            .all(|(_, _, end)| end.is_some())
    })
    .await;
}

#[tokio::test]
async fn browser_devices_keep_their_14_and_180_day_rules() {
    let mut cfg = test_config();
    cfg.browser.origins = vec![PAGE.to_owned()];
    let relay = relay_with(cfg).await;
    let (owner, page, computer) = (key("owner"), key("page"), key("computer"));
    let mut b = relay.connect(&owner, Mode::Pull).await;
    b.peers_allow(&id_of(&page)).await.unwrap();
    page_visit(&relay, &page).await;
    visit(&relay, &computer).await;
    // Let in, the page goes at 180 days of silence, long before 12 months;
    // the computer that went quiet at the same time stays.
    at(&relay, 180 * DAY).await;
    assert!(!exists(&relay, &page), "the browser rule");
    assert!(exists(&relay, &computer), "not the browser rule");
    // A page nobody lets in still goes at 14 days.
    let stray = key("stray page");
    page_visit(&relay, &stray).await;
    at(&relay, 14 * DAY).await;
    assert!(!exists(&relay, &stray));
    at(&relay, SILENT - 194 * DAY).await;
    assert!(!exists(&relay, &computer), "the 12-month rule");
    assert!(exists(&relay, &owner), "online");
}

// ---------- a returning computer ----------

/// The owner's computer (B) is away for 12 months while its friend (A)
/// stays. B comes back with the same key (it lives in B's key store, not
/// on the relay), and the relay makes its record again. What each side
/// does on each connection is `resend_missing_allows` (the connector:
/// `crates/batonly-connector/src/daemon/peers.rs`, once per connection;
/// the friend's app: `crates/batonly-client/src/requester/peers.rs`, at
/// each connection): read `peers.list` and `peers.allow` every verified
/// paired device it lacks. Done by hand here; the connector's own run of
/// it is `the_connector_allows_a_paired_device_again_when_the_relay_lost_it`
/// (`crates/batonly-connector/tests/daemon_e2e.rs`).
///
/// How long B's sends to A are refused: from B's return until A's side
/// next connects, and only when A's side has not connected since B was
/// removed (this test: A stays connected the whole year). B's connection
/// puts A back on B's allowlist at once, so A can send to B right away;
/// but the removal took B off A's allowlist, and A puts it back only on a
/// connection of its own. When A connected at any time after the removal,
/// nothing is refused (the next test).
///
/// What happens to those messages: the relay answers `relay.not_allowed`
/// and stores nothing. The sender holds each envelope and pushes it again
/// with a growing wait (5 s doubling to 5 minutes), sealed again with a
/// fresh time under the same ID before it leaves the relay's 15-minute
/// clock window. The connector keeps trying it until A takes it or its
/// lifetime ends (`daemon/refusals.rs`); the desktop app and the CLI drop
/// what waits for A once A has refused for an hour or 500 wait
/// (`requester/outbox.rs`). Here the refused message is pushed again after
/// A's next connection and is taken.
#[tokio::test]
async fn a_returning_computer_signs_in_with_the_same_key_and_its_friends_work_after_their_next_connection()
 {
    let relay = relay_with(test_config()).await;
    let (owner, friend) = (key("owner B"), key("friend A"));
    let (b_id, a_id) = (id_of(&owner), id_of(&friend));
    let mut b = relay.connect(&owner, Mode::Pull).await;
    let mut a = relay.connect(&friend, Mode::Pull).await;
    a.peers_allow(&b_id).await.unwrap();
    b.peers_allow(&a_id).await.unwrap();
    leave(&relay, &owner, b).await;

    // Twelve months without B; A stays connected all along.
    at(&relay, SILENT).await;
    assert!(!exists(&relay, &owner));
    assert_eq!(a.peers_list().await.unwrap(), Vec::<String>::new());

    // B comes back: same key, so the same device ID, a new empty record.
    let mut b = relay.connect(&owner, Mode::Pull).await;
    assert!(exists(&relay, &owner));
    assert_eq!(relay.mailbox.count(&b_id, relay.now()).unwrap(), 0);
    // Before B's own resend, A's push to B is refused: B's allowlist is empty.
    let early = common::envelope(&relay, &friend, &b_id);
    let e = a.push(&early, None).await.unwrap_err();
    assert_eq!(code(&e), Some(ErrorCode::NotAllowed), "{e}");
    // B's connection: B puts A back on its allowlist (resend_missing_allows).
    assert_eq!(b.peers_list().await.unwrap(), Vec::<String>::new());
    b.peers_allow(&a_id).await.unwrap();
    // A's sends to B are taken again at once (the refused one, pushed again).
    a.push(&early, None).await.unwrap();

    // B's sends to A stay refused until A's next connection. The sender
    // keeps the envelope; one older than the relay's 15-minute clock window
    // is sealed again under the same ID (the connector's `Reseal`).
    let msg = common::uuid7();
    let to_a =
        |relay: &Relay| common::envelope_with(&owner, &a_id, &msg, relay.now(), 7 * 24 * 3600, 272);
    let e = b.push(&to_a(&relay), None).await.unwrap_err();
    assert_eq!(code(&e), Some(ErrorCode::NotAllowed), "{e}");
    assert_eq!(
        relay.mailbox.count(&a_id, relay.now()).unwrap(),
        0,
        "nothing stored"
    );
    at(&relay, DAY).await;
    let e = b.push(&to_a(&relay), None).await.unwrap_err();
    assert_eq!(code(&e), Some(ErrorCode::NotAllowed), "still, a day later");

    // A connects again: its side puts B back (resend_missing_allows).
    leave(&relay, &friend, a).await;
    let mut a = relay.connect(&friend, Mode::Pull).await;
    let listed = a.peers_list().await.unwrap();
    assert!(!listed.contains(&b_id.to_string()));
    a.peers_allow(&b_id).await.unwrap();
    // B's kept message, pushed again, is taken now. (A's mailbox also
    // holds the `expired` notice of its own one-hour envelope to B, which
    // B never fetched.)
    let before = relay.mailbox.count(&a_id, relay.now()).unwrap();
    b.push(&to_a(&relay), None).await.unwrap();
    assert_eq!(relay.mailbox.count(&a_id, relay.now()).unwrap(), before + 1);
}

/// A friend (A) that connects at any time after the owner's computer (B)
/// was removed puts B back on its allowlist then (`peers.allow` takes a
/// device the relay has no record of), so when B returns nothing it sends
/// to A is refused.
#[tokio::test]
async fn a_friend_that_connected_after_the_removal_refuses_nothing() {
    let relay = relay_with(test_config()).await;
    let (owner, friend) = (key("owner B"), key("friend A"));
    let (b_id, a_id) = (id_of(&owner), id_of(&friend));
    let mut b = relay.connect(&owner, Mode::Pull).await;
    let mut a = relay.connect(&friend, Mode::Pull).await;
    a.peers_allow(&b_id).await.unwrap();
    b.peers_allow(&a_id).await.unwrap();
    leave(&relay, &owner, b).await;
    leave(&relay, &friend, a).await;
    // A last connected on day 100; B went quiet on day 0.
    at(&relay, 100 * DAY).await;
    visit(&relay, &friend).await;
    at(&relay, SILENT - 100 * DAY).await;
    assert!(!exists(&relay, &owner));
    assert!(exists(&relay, &friend));
    // A connects after B's removal: its side puts B back.
    let mut a = relay.connect(&friend, Mode::Pull).await;
    assert_eq!(a.peers_list().await.unwrap(), Vec::<String>::new());
    a.peers_allow(&b_id).await.unwrap();
    assert!(
        !exists(&relay, &owner),
        "an allowlist entry makes no record"
    );
    // B returns a month later and puts A back on its own allowlist.
    at(&relay, 30 * DAY).await;
    let mut b = relay.connect(&owner, Mode::Pull).await;
    b.peers_allow(&a_id).await.unwrap();
    b.push(&common::envelope(&relay, &owner, &a_id), None)
        .await
        .unwrap();
    a.push(&common::envelope(&relay, &friend, &b_id), None)
        .await
        .unwrap();
}
