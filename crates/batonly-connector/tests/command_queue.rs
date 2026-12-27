//! How the CLI's view of a queued command reads the connector's marks
//! (#161, PR #202 review): marks left by a run that died read as
//! "starting", never as "running it now", and a connector that stops right
//! after the command was queued ends the wait at once.

#![allow(clippy::missing_panics_doc)]

use std::time::{Duration, Instant};

use batonly_connector::daemon::wire::WireStore;
use batonly_connector::daemon::{CommandOutcome, CommandState, connector_dir, submit_command};
use batonly_core::types::Timestamp;
use batonly_relay_client::device_dir::{DataDir, lock_file};
use serde_json::json;

mod common;

fn scratch(name: &str) -> common::Scratch {
    common::Scratch::new("batonly-cq", name)
}

/// A connector died mid-command, leaving both marks. The next one holds
/// the lock while it sets up its runtime (up to minutes) before its command
/// loop runs: the CLI hears "starting".
#[tokio::test]
async fn marks_left_by_a_run_that_died_read_as_starting() {
    let dir = scratch("stale");
    let dd = DataDir::new(&dir);
    dd.ensure_root().unwrap();
    std::fs::create_dir_all(connector_dir(&dir)).unwrap();
    {
        let w = WireStore::open(&connector_dir(&dir).join("wire.sqlite")).unwrap();
        // The crashed run was running command 1, its loop last alive a
        // minute ago.
        w.set_meta("daemon/command_running", "1").unwrap();
        let old = Timestamp::now().unix_millis() - 60_000;
        w.set_meta("daemon/commands_alive", &old.to_string())
            .unwrap();
    }
    let _lock = lock_file(&dd.daemon_lock_path()).unwrap().unwrap();
    // Command 1 again (the queue was empty), then command 2.
    for _ in 0..2 {
        let out = submit_command(&dir, &json!({"op": "grant.list"}), Duration::ZERO)
            .await
            .unwrap();
        assert_eq!(out, CommandOutcome::Queued(CommandState::Starting));
    }
}

/// The connector stops before the first state check (2 s in): the wait
/// ends then, not after the whole `--wait`.
#[tokio::test]
async fn a_connector_that_stops_at_once_ends_the_wait() {
    let dir = scratch("stop-early");
    let dd = DataDir::new(&dir);
    dd.ensure_root().unwrap();
    let lock = lock_file(&dd.daemon_lock_path()).unwrap().unwrap();
    let t = tokio::spawn({
        let dir = dir.clone();
        async move {
            let s = Instant::now();
            let o = submit_command(&dir, &json!({"op": "grant.list"}), Duration::from_secs(30))
                .await
                .unwrap();
            (o, s.elapsed())
        }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(lock);
    let (o, el) = t.await.unwrap();
    assert_eq!(o, CommandOutcome::Queued(CommandState::NotRunning));
    assert!(el < Duration::from_secs(10), "waited {el:?}");
}
