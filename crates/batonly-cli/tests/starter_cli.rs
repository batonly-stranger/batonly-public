//! `batonly starter ...` against a running connector in this process, and
//! the grant flags that turn free tasks on: what goes to standard output
//! and what to standard error, the exit codes, and that a refusal says its
//! code. B's data directory has the connector set up (fake runtime, agent
//! `research`) and Ann paired.

use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use batonly_core::types::DeviceId;
use serde_json::Value;

fn batonly(dir: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_batonly"))
        .env("BATONLY_KEY_STORE", "file")
        .env("BATONLY_DATA_DIR", dir)
        .env_remove("BATONLY_OPENROUTER_MGMT_KEY_FILE")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        without_progress(&String::from_utf8_lossy(&out.stderr)),
    )
}

/// Standard error without the progress notices the CLI prints while it waits
/// for the connector ("... Waiting..."): whether one appears depends on how
/// fast the connector answers (a slow runner shows it), so no test may depend
/// on it being absent or present.
fn without_progress(err: &str) -> String {
    let mut kept = String::new();
    for l in err.lines().filter(|l| !l.ends_with("Waiting...")) {
        kept.push_str(l);
        kept.push('\n');
    }
    kept
}

/// B's data dir with the connector set up (fake runtime, agent `research`,
/// `[mode2]` and `[starter]` named but the key not set) and Ann paired.
fn b_with_ann() -> (tempfile::TempDir, DeviceId) {
    use batonly_core::crypto::{DeviceKey, EncKeyStatement, EncryptionSecret};
    use batonly_core::pairing::{PeerRecord, Role, SafetyCode};
    use batonly_core::types::Timestamp;
    let b = tempfile::tempdir().unwrap();
    let init = Command::new(env!("CARGO_BIN_EXE_batonly"))
        .env("BATONLY_KEY_STORE", "file")
        .args(["connector", "--data-dir"])
        .arg(b.path())
        .args(["init", "--runtime", "fake", "--agent", "research"])
        .output()
        .unwrap();
    assert!(init.status.success());
    let key = DeviceKey::from_seed(&[9; 32]);
    let at = Timestamp::from_unix_seconds(1_800_000_009);
    let ann = batonly_relay_client::device_dir::StoredPeer {
        record: PeerRecord {
            device_id: key.device_id(),
            name: Some("Ann".to_owned()),
            enc_key: EncKeyStatement::sign(
                &key,
                &EncryptionSecret::from_bytes([5; 32]).public_key(),
                at,
            ),
            relay: "wss://relay.example/v1/ws".into(),
            versions: vec![1],
            features: Vec::new(),
            paired_at: at,
            safety_code: SafetyCode::from_hash(&[0; 64]),
            safety_code_verified: true,
            safety_code_version: 2,
            safety_code_verified_at: None,
            role: Role::Inviter,
            own_device: false,
            joined_by_link: false,
        },
        last_seq_sent: 0,
        last_seq_received: 0,
        seen: Vec::new(),
        peer_paired_at_ms: None,
    };
    batonly_relay_client::device_dir::DataDir::new(b.path())
        .save_peer(&ann)
        .unwrap();
    (b, ann.record.device_id)
}

async fn start_connector(dir: &Path) -> batonly_connector::daemon::Daemon {
    use batonly_connector::daemon::{AgentSpec, Daemon, DaemonOptions};
    use batonly_connector::runtime::fake::{FakeAdapter, openclaw_like};
    let fake = FakeAdapter::new(
        openclaw_like(),
        Arc::new(batonly_connector::clock::SystemClock),
    );
    let agents = vec![AgentSpec {
        id: "research".into(),
        name: None,
        description: None,
        skills: Vec::new(),
        mode3: None,
    }];
    let mut o = DaemonOptions::new(dir.to_path_buf(), agents, Arc::new(fake));
    o.tick = Duration::from_millis(100);
    let d = Daemon::start(o).unwrap();
    assert!(
        d.wait_ready(Duration::from_secs(60)).await,
        "connector ready"
    );
    d
}

/// Without a running connector nothing is queued, and standard output is
/// empty: the error is on standard error, exit 2.
#[test]
fn no_connector_no_command() {
    let (b, _) = b_with_ann();
    for args in [
        &["starter", "status"][..],
        &["starter", "pause"],
        &["starter", "budget", "1"],
        &["starter", "reset", "Ann"],
    ] {
        let (code, out, err) = batonly(b.path(), args);
        assert_eq!(code, Some(2), "{args:?}: {err}");
        assert_eq!(out, "", "{args:?}");
        assert!(
            err.contains("error: the connector is not running"),
            "{args:?}: {err}"
        );
        assert!(err.contains("Nothing was changed"), "{err}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_starter_commands_talk_to_the_running_connector() {
    let (b, _ann) = b_with_ann();
    let daemon = start_connector(b.path()).await;
    let dir = b.path().to_owned();
    let (dir2, h) = (dir.clone(), daemon.handle());
    tokio::task::spawn_blocking(move || {
        let dir = dir2;
        let run = |args: &[&str]| batonly(&dir, args);
        // Status: the summary is on standard output, nothing on standard
        // error; the key is not set up on this connector.
        let (code, out, err) = run(&["starter", "status"]);
        assert_eq!(code, Some(0), "{out}{err}");
        assert!(out.starts_with("Free tasks: on\n"), "{out}");
        assert!(
            out.contains("Daily budget $2.00 for everyone: spent today $0.00"),
            "{out}"
        );
        assert!(out.contains("Starter key: not set up"), "{out}");
        assert!(out.contains("No one has free tasks"), "{out}");
        // --json: the connector's answer, one document, on standard output.
        let (code, out, err) = run(&["--json", "starter", "status"]);
        assert_eq!(code, Some(0), "{err}");
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["starter_budget"]["key"], "missing");
        assert_eq!(v["starter_budget"]["daily_budget_usd"], "2.00");

        // Pause and resume change the status.
        let (code, out, err) = run(&["starter", "pause"]);
        assert_eq!(code, Some(0), "{err}");
        assert!(out.contains("Free tasks are paused"), "{out}");
        assert!(
            run(&["starter", "status"])
                .1
                .starts_with("Free tasks: PAUSED\n")
        );
        let (code, out, _) = run(&["starter", "resume"]);
        assert_eq!(code, Some(0));
        assert!(out.contains("Free tasks are on again."), "{out}");

        // Budget: set, "0" pauses, a bad amount is refused with its code on
        // standard error and nothing on standard output.
        let (code, out, _) = run(&["starter", "budget", "1.50"]);
        assert_eq!(code, Some(0));
        assert_eq!(out, "The daily budget for free tasks is now $1.50.\n");
        let (code, out, _) = run(&["starter", "budget", "0"]);
        assert_eq!(code, Some(0));
        assert!(out.contains("free tasks are paused"), "{out}");
        for bad in ["abc", "1001", "1e2"] {
            let (code, out, err) = run(&["starter", "budget", bad]);
            // The connector's refusal is exit 1; a usage error is 2.
            assert_eq!(code, Some(1), "{bad}");
            assert_eq!(out, "", "{bad}");
            // The connector may print a background warning first (the wire
            // store write-ahead log), so look for the line, not the start.
            assert!(
                err.lines()
                    .any(|l| l.starts_with("error: ") && l.contains("[starter_bad_budget]")),
                "{err}"
            );
        }
        // A minus sign is a usage error of its own (it reads as a flag).
        let (code, out, _) = run(&["starter", "budget", "-1"]);
        assert_eq!((code, out.as_str()), (Some(2), ""));
        let (code, out, err) = run(&["--json", "starter", "budget", "abc"]);
        assert_eq!(code, Some(1), "{err}");
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            (v["ok"].clone(), v["reason"].clone()),
            (false.into(), "starter_bad_budget".into())
        );

        // The day record.
        let (code, out, _) = run(&["starter", "reset-day"]);
        assert_eq!(code, Some(0));
        assert!(out.contains("0 later day(s) folded in"), "{out}");

        // Reset: an unknown name is refused before the connector is asked;
        // Ann has no record here yet.
        let (code, out, err) = run(&["starter", "reset", "Nobody"]);
        assert_eq!((code, out.as_str()), (Some(2), ""), "{err}");
        assert!(err.lines().any(|l| l.starts_with("error: ")), "{err}");
        let (code, out, err) = run(&["starter", "reset", "Ann"]);
        assert_eq!((code, out.as_str()), (Some(1), ""), "{err}");
        assert!(err.contains("[starter_unknown_requester]"), "{err}");
        let (code, _, err) = run(&["starter", "reset", "Ann", "--agent", "nope"]);
        assert_eq!(code, Some(1), "{err}");
        assert!(
            err.contains("[starter_unknown_agent]") || err.contains("[starter_unknown_requester]"),
            "{err}"
        );
    })
    .await
    .unwrap();
    // The connector ended up with what the commands set.
    let s = h.starter_command(&serde_json::json!({"op": "starter.status"}));
    assert_eq!(s["starter_budget"]["daily_budget_usd"], "0");
    assert_eq!(s["starter_budget"]["paused"], true);
    daemon.shutdown().await;
}

/// `grant issue --starter` on a connector with no starter key set up is
/// refused with the code and the words, on standard error; `--no-starter`
/// and `--starter 0` issue a grant without free tasks. (The connector here
/// has no `[mode2]`, so it serves mode 1 only: the mode 2 grant itself is
/// refused first, and the free-task flags still parse.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grant_issue_with_the_free_task_flags() {
    let (b, _ann) = b_with_ann();
    let daemon = start_connector(b.path()).await;
    let dir = b.path().to_owned();
    tokio::task::spawn_blocking(move || {
        // The flags are in the help.
        let (code, out, _) = batonly(&dir, &["grant", "issue", "--help"]);
        assert_eq!(code, Some(0));
        for f in ["--starter <N>", "--starter-spend <USD>", "--no-starter"] {
            assert!(out.contains(f), "{f} in help: {out}");
        }
        // Free tasks on a mode 1 grant: refused, with its code, before
        // anything is queued.
        let (code, out, err) = batonly(&dir, &["grant", "issue", "Ann", "--yes", "--starter", "3"]);
        assert_ne!(code, Some(0), "{out}{err}");
        assert_eq!(out, "", "{err}");
        assert!(err.contains("starter_needs_a_paid"), "{err}");
        // Conflicting flags are a usage error.
        let (code, _, err) = batonly(
            &dir,
            &["grant", "issue", "Ann", "--no-starter", "--starter", "3"],
        );
        assert_eq!(code, Some(2), "{err}");
        assert!(err.contains("cannot be used with"), "{err}");
        // No free tasks asked: a plain grant is issued.
        let (code, out, err) = batonly(&dir, &["grant", "issue", "Ann", "--no-starter"]);
        assert_eq!(code, Some(0), "{out}{err}");
    })
    .await
    .unwrap();
    daemon.shutdown().await;
}
