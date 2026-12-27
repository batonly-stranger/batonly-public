//! The SQLite mailbox survives a relay restart: queued envelopes, notices,
//! allowlists, pairing tokens and the de-dup set.

#![allow(
    clippy::assert_is_empty,
    clippy::match_wildcard_for_single_variants,
    clippy::match_same_arms
)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use batonly_core::types::b64u_encode;
use batonly_relay::mailbox::{Mailbox, SqliteMailbox};
use batonly_relay_client::client::Event;
use batonly_relay_client::clock::Clock;
use batonly_relay_client::frames::Mode;
use common::{Relay, envelope, envelope_with, id_of, key, test_config, uuid7};

async fn start(path: &std::path::Path, clock: batonly_relay_client::clock::ManualClock) -> Relay {
    let mb: Arc<dyn Mailbox> = Arc::new(SqliteMailbox::open(path).unwrap());
    step("start", Relay::with_clock(test_config(), mb, clock)).await
}

/// How long one step (a request, a restart) may take. Each takes
/// milliseconds; one that takes this long is stuck (#223: the test once
/// hung for more than 10 minutes under load).
const STEP: Duration = Duration::from_secs(30);

/// `f`, failing with `what` if it takes longer than [`STEP`].
async fn step<T>(what: &str, f: impl Future<Output = T>) -> T {
    tokio::time::timeout(STEP, f)
        .await
        .unwrap_or_else(|_| panic!("{what}: no answer in {STEP:?}"))
}

/// Stop the relay as a restart does: shut it down and close its database,
/// so the next one opens the file alone.
async fn stop(relay: Relay) {
    let Relay {
        running, mailbox, ..
    } = relay;
    step("shutdown", running.shutdown()).await.unwrap();
    drop(mailbox);
}

/// Aborts the test binary (this test is its only one) with a message if
/// the test runs longer than `limit`: a step's timeout cannot fire if the
/// runtime's only thread is itself stuck.
struct Watchdog(#[allow(dead_code)] std::sync::mpsc::Sender<()>);

fn watchdog(limit: Duration) -> Watchdog {
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        if rx.recv_timeout(limit) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
            eprintln!("durability: the test is still running after {limit:?}; aborting");
            std::process::abort();
        }
    });
    Watchdog(tx)
}

#[tokio::test]
async fn restart_keeps_mailbox_allowlist_tokens_and_dedup() {
    let _watchdog = watchdog(4 * STEP);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("relay.db");
    let clock = batonly_relay_client::clock::ManualClock::at_system_time();
    let (ka, kb, kc) = (key("A"), key("B"), key("C"));
    let token = b64u_encode([3u8; 32]);

    let relay = start(&path, clock.clone()).await;
    let mut b = step("connect B", relay.connect(&kb, Mode::Pull)).await;
    step("peers.allow", b.peers_allow(&id_of(&ka)))
        .await
        .unwrap();
    step(
        "pair.open",
        b.pair_open(&token, clock.now_ms() + 600_000, 5),
    )
    .await
    .unwrap();
    step("close B", b.close()).await;
    let mut a = step("connect A", relay.connect(&ka, Mode::Push)).await;
    let kept = envelope(&relay, &ka, &id_of(&kb));
    step("push kept", a.push(&kept, None)).await.unwrap();
    let short = envelope_with(&ka, &id_of(&kb), &uuid7(), clock.now_ms(), 60, 272);
    step("push short", a.push(&short, None)).await.unwrap();
    step("close A", a.close()).await;
    stop(relay).await;

    // Restart on the same file.
    let relay = start(&path, clock.clone()).await;
    let mut a = step("reconnect A", relay.connect(&ka, Mode::Pull)).await;
    assert!(
        step("push kept again", a.push(&kept, None))
            .await
            .unwrap()
            .duplicate,
        "de-dup set survived"
    );
    let (mut b, queued) = step("reconnect B", relay.connect_queued(&kb, Mode::Push)).await;
    assert_eq!(queued, 2);
    let got: Vec<_> = [
        step("first delivery", b.next_event()).await.unwrap(),
        step("second delivery", b.next_event()).await.unwrap(),
    ]
    .into_iter()
    .map(|e| match e {
        Event::Deliver(d) => d.env.unwrap(),
        other => panic!("{other:?}"),
    })
    .collect();
    assert_eq!(got, vec![kept.clone(), short.clone()]);
    assert_eq!(
        step("peers.list", b.peers_list()).await.unwrap(),
        vec![id_of(&ka).as_str().to_owned()]
    );
    let mut c = step("connect C", relay.connect(&kc, Mode::Push)).await;
    let pairing_push = envelope(&relay, &kc, &id_of(&kb));
    step("push with the token", c.push(&pairing_push, Some(&token)))
        .await
        .unwrap();
    step("close B", b.close()).await;
    step("close C", c.close()).await;

    // Expire the short envelope while the relay is down for a while: the
    // notice is stored durably and survives another restart.
    clock.advance_ms(61_000);
    step("sweep", relay.running.sweep()).await.unwrap();
    step("close A", a.close()).await;
    stop(relay).await;

    let relay = start(&path, clock.clone()).await;
    let (mut a, queued) = step("reconnect A", relay.connect_queued(&ka, Mode::Pull)).await;
    assert_eq!(queued, 1);
    let (items, _) = step("fetch A", a.fetch(0, 10)).await.unwrap();
    let notice = items[0].notice.as_ref().unwrap();
    assert_eq!(notice.id, short["h"]["id"].as_str().unwrap());
    let (mut b, queued) = step("reconnect B", relay.connect_queued(&kb, Mode::Pull)).await;
    assert_eq!(queued, 2, "kept envelope and C's pairing push");
    let (items, _) = step("fetch B", b.fetch(0, 10)).await.unwrap();
    // The relay answers an ack once it is stored.
    step(
        "ack B",
        b.ack(&items.iter().map(|i| i.cursor).collect::<Vec<_>>()),
    )
    .await
    .unwrap();
    stop(relay).await;

    let relay = start(&path, clock).await;
    let (_b, queued) = step("reconnect B", relay.connect_queued(&kb, Mode::Pull)).await;
    assert_eq!(queued, 0, "acks are durable");
}
