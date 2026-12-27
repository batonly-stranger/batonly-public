//! The bookkeeping rows of requests B never answered go only once the
//! deliveries waiting at the relay were taken, against an in-process
//! relay: reconciliation, which runs before them when a session starts,
//! removes none.

#![allow(clippy::missing_panics_doc)]

use std::sync::Arc;
use std::time::Duration;

use batonly_client::requester::Requester;
use batonly_core::envelope::new_envelope_id;
use batonly_core::types::Timestamp;
use batonly_relay::config::Config;
use batonly_relay::mailbox::MemoryMailbox;
use batonly_relay_client::clock::SystemClock;

const DAY_S: i64 = 24 * 60 * 60;

/// The row of a `GetTask` made `age_s` ago (its ID says when) and never
/// answered. Returns its key.
fn request_row(r: &Requester, age_s: i64) -> String {
    let made = Timestamp::from_unix_seconds(Timestamp::now().unix_millis() / 1000 - age_s);
    let key = format!("requester/rpc/{}", new_envelope_id(made).unwrap().as_str());
    r.store()
        .set_meta(
            &key,
            &serde_json::json!({"local_id": "l", "method": "GetTask"}).to_string(),
        )
        .unwrap();
    key
}

#[tokio::test]
async fn old_request_rows_go_after_the_deliveries_not_at_reconciliation() {
    let relay = batonly_relay::start(
        Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            relay_id: "127.0.0.1".to_owned(),
            ..Config::default()
        },
        Arc::new(MemoryMailbox::new()),
        Arc::new(SystemClock),
    )
    .await
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut r = Requester::open(dir.path()).unwrap();
    // One whose answer can still arrive (asked more than a day ago), and
    // one whose answer can't any more.
    let waiting = request_row(&r, DAY_S + 3600);
    let over = request_row(&r, 10 * DAY_S);
    let has = |r: &Requester, key: &str| r.store().meta(key).unwrap().is_some();

    // As a session starts: reconciliation first. Nothing goes.
    r.reconcile().unwrap();
    assert!(has(&r, &waiting) && has(&r, &over));

    // The deliveries are taken until the connection is idle: only then
    // does the row go whose answer can no longer come.
    let mut c = r.connect(&relay.ws_url()).await.unwrap();
    r.sync(&mut c, Duration::from_millis(300), |_| false, |_| {})
        .await
        .unwrap();
    assert!(has(&r, &waiting), "its answer can still arrive");
    assert!(!has(&r, &over));
}
