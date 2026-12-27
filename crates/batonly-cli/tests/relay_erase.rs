//! `batonly relay erase` through the binary, against an in-process relay
//! (#561): the confirmation can't be skipped, an unreachable relay or a held
//! pairing lock changes nothing, and an erase tells the paired device,
//! forgets it here and prints what stays true.

#![allow(clippy::similar_names, clippy::too_many_lines)]

use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use batonly_core::crypto::DeviceKey;
use batonly_core::pairing::{Confirmation, PairingPayload};
use batonly_core::types::{DeviceId, Timestamp};
use batonly_relay::config::Config;
use batonly_relay::mailbox::MemoryMailbox;
use batonly_relay_client::client::{Client, Options};
use batonly_relay_client::clock::SystemClock;
use batonly_relay_client::device_dir::{DataDir, StoredPeer};
use batonly_relay_client::pairing::{self, Decision, Device, Inviter, Paired, PairingUi};
use serde_json::Value;

fn run(dir: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_batonly"))
        .env("BATONLY_KEY_STORE", "file")
        .env("BATONLY_DATA_DIR", dir)
        .env("BATONLY_KEY_STORE", "file")
        .env("BATONLY_RESULTS_DIR", dir.join("results"))
        .env_remove("BATONLY_OPENROUTER_MGMT_KEY_FILE")
        .env_remove("BATONLY_OPENROUTER_URL")
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

async fn start_relay() -> batonly_relay::Running {
    let config = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        relay_id: "127.0.0.1".to_owned(),
        ..Config::default()
    };
    batonly_relay::start(
        config,
        Arc::new(MemoryMailbox::new()),
        Arc::new(SystemClock),
    )
    .await
    .unwrap()
}

/// Matches at once and saves the pair to the data directory.
struct SaveUi(DataDir);

impl PairingUi for SaveUi {
    fn confirm(&self, _c: Confirmation) -> impl Future<Output = Decision> + Send {
        std::future::ready(Decision::Match)
    }

    fn persist(&self, paired: &Paired) -> Result<(), String> {
        self.0
            .save_peer(&StoredPeer::from_paired(paired))
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

/// Pair B (inviter) and A (joiner). Returns (B's, A's) device IDs.
async fn pair(url: &str, b_dir: &Path, a_dir: &Path) -> (DeviceId, DeviceId) {
    let (b_dd, a_dd) = (DataDir::new(b_dir), DataDir::new(a_dir));
    let (b_id, _) = b_dd.identity(Timestamp::now()).unwrap();
    let (a_id, _) = a_dd.identity(Timestamp::now()).unwrap();
    let opts = pairing::Options::default();
    let connect = |k: &DeviceKey| {
        let k = DeviceKey::from_seed(&k.seed());
        async move {
            Client::connect(url, k.signing_key(), &Options::default())
                .await
                .unwrap()
                .0
        }
    };
    let (mut bc, mut ac) = (connect(&b_id.device).await, connect(&a_id.device).await);
    let b_dev = Device {
        identity: &b_id,
        name: Some("Sam's MacBook"),
        features: &[],
    };
    let a_dev = Device {
        identity: &a_id,
        name: Some("Alex's laptop"),
        features: &[],
    };
    let inviter = Inviter::open(&mut bc, b_dev, url, &opts).await.unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    let (b_ui, a_ui) = (SaveUi(b_dd), SaveUi(a_dd));
    let (bp, ap) = tokio::join!(
        inviter.run(&mut bc, b_dev, &b_ui, &opts),
        pairing::join(payload, &mut ac, a_dev, &a_ui, &opts),
    );
    bp.unwrap();
    ap.unwrap();
    bc.close().await;
    ac.close().await;
    (b_id.device.device_id(), a_id.device.device_id())
}

fn json(out: &str) -> Value {
    serde_json::from_str(out).unwrap_or_else(|e| panic!("{e}: {out}"))
}

fn run_with_env(dir: &Path, args: &[&str], env: &[(&str, &str)]) -> (Option<i32>, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_batonly"))
        .env("BATONLY_KEY_STORE", "file")
        .env("BATONLY_DATA_DIR", dir)
        .env("BATONLY_RESULTS_DIR", dir.join("results"))
        .env_remove("BATONLY_OPENROUTER_MGMT_KEY_FILE")
        .env_remove("BATONLY_OPENROUTER_URL")
        .envs(env.iter().copied())
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// No terminal and no `--yes`: refused before anything is contacted, and
/// no environment variable changes that.
#[tokio::test(flavor = "multi_thread")]
async fn without_a_terminal_it_refuses_unless_yes_is_given() {
    let relay = start_relay().await;
    let url = relay.ws_url();
    let (b_dir, a_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (b, _a) = Box::pin(pair(&url, b_dir.path(), a_dir.path())).await;
    let ap = a_dir.path().to_owned();
    let (plain, with_env) = tokio::task::spawn_blocking(move || {
        (
            run(&ap, &["--json", "relay", "erase"]),
            run_with_env(
                &ap,
                &["--json", "relay", "erase"],
                &[
                    ("BATONLY_YES", "1"),
                    ("BATONLY_ASSUME_YES", "1"),
                    ("BATONLY_RELAY_ERASE_YES", "1"),
                    ("YES", "1"),
                    ("CI", "1"),
                ],
            ),
        )
    })
    .await
    .unwrap();
    for (code, out, err) in [plain, with_env] {
        assert_eq!(code, Some(2), "{out} / {err}");
        assert_eq!(json(&out)["code"], "not_confirmed");
    }
    assert!(DataDir::new(a_dir.path()).load_peer(&b).unwrap().is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn yes_erases_tells_the_peer_and_says_what_stays_true() {
    let relay = start_relay().await;
    let url = relay.ws_url();
    let (b_dir, a_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (b, a) = Box::pin(pair(&url, b_dir.path(), a_dir.path())).await;
    let ap = a_dir.path().to_owned();
    let relay_url = url.clone();
    let (first, again) = tokio::task::spawn_blocking(move || {
        (
            // The JSON form erases; the text form then runs on the
            // already erased device (nothing left to forget).
            run(&ap, &["--json", "relay", "erase", "--yes"]),
            // No pair names a relay any more: it must be named.
            run_with_env(
                &ap,
                &["relay", "erase", "--yes", "--relay", &relay_url],
                &[],
            ),
        )
    })
    .await
    .unwrap();
    let (code, out, err) = first;
    assert_eq!(code, Some(0), "{err}");
    let v = json(&out);
    assert_eq!(v["code"], "erased");
    assert_eq!(v["pairs_removed"], 1);
    assert_eq!(v["tasks_ended"], 0);
    assert_eq!(v["peers_told"], 1);
    assert_eq!(v["keys_pending"], false);
    assert_eq!(v["relays_erased"].as_array().unwrap().len(), 1);
    let notes = v["notes"].to_string();
    assert!(notes.contains("within 7 days"), "{notes}");
    assert!(notes.contains("half an hour"), "{notes}");
    assert!(notes.contains("keep what they already received"), "{notes}");
    assert!(DataDir::new(a_dir.path()).load_peer(&b).unwrap().is_none());
    // Run again: nothing is left to forget, and the relay accepts it.
    let (code, out, err) = again;
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("0 paired devices forgotten"), "{out}");
    assert!(out.contains("ages out within 7 days"), "{out}");
    assert!(out.contains("about half an hour"), "{out}");
    assert!(out.contains("keep what they already received"), "{out}");
    // B was told.
    let mut breq = batonly_client::requester::Requester::open(b_dir.path()).unwrap();
    let mut bc = breq.connect(&url).await.unwrap();
    breq.sync(
        &mut bc,
        std::time::Duration::from_secs(2),
        |_| false,
        |_| {},
    )
    .await
    .unwrap();
    bc.close().await;
    drop(breq);
    assert!(DataDir::new(b_dir.path()).load_peer(&a).unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unreachable_relay_fails_and_changes_nothing() {
    let relay = start_relay().await;
    let url = relay.ws_url();
    let (b_dir, a_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (b, _a) = Box::pin(pair(&url, b_dir.path(), a_dir.path())).await;
    let dd = DataDir::new(a_dir.path());
    let mut pin = dd.load_peer(&b).unwrap().unwrap();
    pin.record.relay = "ws://127.0.0.1:1/v1/ws".into();
    dd.save_peer(&pin).unwrap();
    let ap = a_dir.path().to_owned();
    let (code, out, err) =
        tokio::task::spawn_blocking(move || run(&ap, &["--json", "relay", "erase", "--yes"]))
            .await
            .unwrap();
    assert_eq!(code, Some(1), "{out} / {err}");
    assert_eq!(json(&out)["code"], "relay_unreachable");
    assert!(dd.load_peer(&b).unwrap().is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_held_pairing_lock_is_busy() {
    let relay = start_relay().await;
    let url = relay.ws_url();
    let (b_dir, a_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (b, _a) = Box::pin(pair(&url, b_dir.path(), a_dir.path())).await;
    let held = DataDir::new(a_dir.path()).pairing_guard().unwrap();
    let ap = a_dir.path().to_owned();
    let (code, out, err) =
        tokio::task::spawn_blocking(move || run(&ap, &["--json", "relay", "erase", "--yes"]))
            .await
            .unwrap();
    assert_eq!(code, Some(1), "{out} / {err}");
    assert_eq!(json(&out)["code"], "busy");
    drop(held);
    assert!(DataDir::new(a_dir.path()).load_peer(&b).unwrap().is_some());
}

/// No pair names a relay and none is named: `--yes` is refused (nothing is
/// purged on a relay picked from the environment or the default).
#[tokio::test(flavor = "multi_thread")]
async fn without_a_pair_or_a_named_relay_yes_is_refused() {
    let relay = start_relay().await;
    let url = relay.ws_url();
    let a_dir = tempfile::tempdir().unwrap();
    let ap = a_dir.path().to_owned();
    let (code, out, err) = tokio::task::spawn_blocking(move || {
        run_with_env(
            &ap,
            &["--json", "relay", "erase", "--yes"],
            &[("BATONLY_RELAY", &url)],
        )
    })
    .await
    .unwrap();
    assert_eq!(code, Some(4), "{out} / {err}");
    assert_eq!(json(&out)["code"], "relay_unknown");
}

/// A malformed `--relay` is a usage error (exit 2, before anything is
/// opened or contacted), not `relay_unreachable`.
#[tokio::test(flavor = "multi_thread")]
async fn a_malformed_relay_is_a_usage_error() {
    let a_dir = tempfile::tempdir().unwrap();
    let ap = a_dir.path().to_owned();
    let (code, out, err) = tokio::task::spawn_blocking(move || {
        run(
            &ap,
            &["--json", "relay", "erase", "--yes", "--relay", "not a url"],
        )
    })
    .await
    .unwrap();
    assert_eq!(code, Some(2), "{out} / {err}");
    let v = json(&out);
    assert_eq!(v["code"], "error");
    assert!(v["message"].as_str().unwrap().contains("--relay"), "{out}");
}

/// Another command holds the requester lock: `busy`, exit 1 (not an
/// `error` with the usage exit).
#[tokio::test(flavor = "multi_thread")]
async fn a_held_requester_lock_is_busy() {
    let relay = start_relay().await;
    let url = relay.ws_url();
    let (b_dir, a_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (b, _a) = Box::pin(pair(&url, b_dir.path(), a_dir.path())).await;
    let held = batonly_client::requester::Requester::open(a_dir.path()).unwrap();
    let ap = a_dir.path().to_owned();
    let (code, out, err) =
        tokio::task::spawn_blocking(move || run(&ap, &["--json", "relay", "erase", "--yes"]))
            .await
            .unwrap();
    assert_eq!(code, Some(1), "{out} / {err}");
    assert_eq!(json(&out)["code"], "busy");
    drop(held);
    assert!(DataDir::new(a_dir.path()).load_peer(&b).unwrap().is_some());
}

/// B's computer is told by its connector's stores, not by a config file
/// (which `connector run --config` may keep anywhere).
#[tokio::test(flavor = "multi_thread")]
async fn a_connector_data_directory_is_refused_without_its_config_file() {
    let a_dir = tempfile::tempdir().unwrap();
    let cdir = batonly_connector::daemon::connector_dir(a_dir.path());
    std::fs::create_dir_all(&cdir).unwrap();
    std::fs::write(cdir.join("tasks.sqlite"), b"").unwrap();
    assert!(!batonly_connector::daemon::config_path(a_dir.path()).exists());
    let ap = a_dir.path().to_owned();
    let (code, out, err) =
        tokio::task::spawn_blocking(move || run(&ap, &["--json", "relay", "erase", "--yes"]))
            .await
            .unwrap();
    assert_eq!(code, Some(5), "{out} / {err}");
    let v = json(&out);
    assert_eq!(v["code"], "error");
    let m = v["message"].as_str().unwrap();
    assert!(
        m.starts_with(
            "this computer shares an agent; for the sharing side use `batonly connector relay erase`"
        ),
        "{m}"
    );
    // No letter for a person (K4), and the side that uses a friend's agent is named in Dee's words.
    assert!(
        !m.contains("B's computer") && !m.contains("A's account"),
        "{m}"
    );
    // Here the folder is the sending side's own root too, so no hint follows (the unit test holds the full line).
    assert!(m.ends_with("relay erase`"), "{m}");
}
