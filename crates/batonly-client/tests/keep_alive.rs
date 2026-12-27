//! Long work over an open relay connection (Mode 2 key housekeeping, the
//! wait for a task's keys before a resubmission) keeps the connection
//! from being closed as idle, against an in-process relay with a short
//! idle limit.

#![allow(clippy::missing_panics_doc)]

use std::sync::Arc;
use std::time::Duration;

use batonly_client::requester::{Requester, keep_alive};
use batonly_relay::config::Config;
use batonly_relay::mailbox::MemoryMailbox;
use batonly_relay_client::clock::SystemClock;

/// A relay that closes a connection silent for 1 s.
async fn start_relay() -> batonly_relay::Running {
    let mut config = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        relay_id: "127.0.0.1".to_owned(),
        ..Config::default()
    };
    config.timeouts.idle_ms = 1000;
    batonly_relay::start(
        config,
        Arc::new(MemoryMailbox::new()),
        Arc::new(SystemClock),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn work_longer_than_the_idle_limit_keeps_the_connection() {
    let relay = start_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let r = Requester::open(dir.path()).unwrap();

    // Kept alive: the connection still answers after three idle limits.
    let mut c = r.connect(&relay.ws_url()).await.unwrap();
    let ((), lost) = keep_alive(
        &mut c,
        Duration::from_millis(300),
        tokio::time::sleep(Duration::from_secs(3)),
    )
    .await;
    assert!(lost.is_none(), "{lost:?}");
    assert!(c.peers_list().await.is_ok());

    // Not kept alive: the relay closed it.
    let mut c = r.connect(&relay.ws_url()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(c.peers_list().await.is_err());
}
