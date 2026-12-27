//! A's `batonly pair remove` and `batonly pair confirm` through the binary,
//! against an in-process relay: unpairing tells the other device (which
//! forgets this one), and a rotated key is trusted only after `pair
//! confirm` re-verified it: fresh safety words that match on both screens.

#![allow(clippy::similar_names, clippy::too_many_lines)]
#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

#[cfg(unix)]
mod tty;

use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use batonly_client::requester::Requester;
use batonly_core::crypto::{DeviceIdentity, DeviceKey};
use batonly_core::envelope::{
    OpenContext, Payload, ReceiverState, SealParams, new_envelope_id, no_provisional, seal_payload,
};
use batonly_core::pairing::reverify::{Notice, PresentedLog, Reverifier};
use batonly_core::pairing::{Confirmation, PairingPayload, Rotation, kind};
use batonly_core::types::{DeviceId, Timestamp};
use batonly_relay::config::Config;
use batonly_relay::mailbox::MemoryMailbox;
use batonly_relay_client::client::{Client, Options};
use batonly_relay_client::clock::SystemClock;
use batonly_relay_client::device_dir::{DataDir, StoredPeer};
use batonly_relay_client::pairing::{self, Decision, Device, Inviter, Paired, PairingUi};
use serde_json::{Value, json};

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

fn device_key(dir: &Path) -> DeviceKey {
    let (id, _) = DataDir::new(dir).identity(Timestamp::now()).unwrap();
    DeviceKey::from_seed(&id.device.seed())
}

#[tokio::test(flavor = "multi_thread")]
async fn pair_remove_tells_the_other_device_and_forgets_it() {
    let relay = start_relay().await;
    let url = relay.ws_url();
    let (b_dir, a_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (b, a) = Box::pin(pair(&url, b_dir.path(), a_dir.path())).await;

    let ap = a_dir.path().to_owned();
    let bs = b.to_string();
    let (code, out, err) =
        tokio::task::spawn_blocking(move || run(&ap, &["--json", "pair", "remove", &bs]))
            .await
            .unwrap();
    assert_eq!(code, Some(0), "{err}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["outcome"], "unpaired");
    assert_eq!(v["told"], true, "{err}");
    assert!(DataDir::new(a_dir.path()).load_peer(&b).unwrap().is_none());

    // A took B off its relay allowlist.
    let mut ac = Client::connect(
        &url,
        device_key(a_dir.path()).signing_key(),
        &Options::default(),
    )
    .await
    .unwrap()
    .0;
    assert!(!ac.peers_list().await.unwrap().contains(&b.to_string()));
    ac.close().await;

    // B gets the pair.remove, verified against A's pin, and forgets A.
    let mut breq = Requester::open(b_dir.path()).unwrap();
    let mut bc = breq.connect(&url).await.unwrap();
    breq.sync(&mut bc, Duration::from_secs(2), |_| false, |_| {})
        .await
        .unwrap();
    bc.close().await;
    drop(breq);
    assert!(DataDir::new(b_dir.path()).load_peer(&a).unwrap().is_none());

    let (bp, ap) = (b_dir.path().to_owned(), a_dir.path().to_owned());
    let bs = b.to_string();
    let as_ = a.to_string();
    let (b_list, a_list, again) = tokio::task::spawn_blocking(move || {
        (
            run(&bp, &["pair", "list"]),
            run(&ap, &["pair", "list"]),
            run(&ap, &["--json", "pair", "remove", &bs]),
        )
    })
    .await
    .unwrap();
    assert!(
        b_list.1.contains("unpaired this device"),
        "B is told: {}",
        b_list.1
    );
    assert!(b_list.1.contains(&as_), "{}", b_list.1);
    assert!(a_list.1.contains("No paired devices."), "{}", a_list.1);
    // Again: nothing more.
    let v: Value = serde_json::from_str(&again.1).unwrap();
    assert_eq!(v["outcome"], "not_paired");
}

/// A pairing record that is there but can't be read is never "not
/// paired": `pair remove` fails (exit code 2) and leaves it as it is.
#[test]
fn pair_remove_of_a_record_that_cant_be_read_fails() {
    let dir = tempfile::tempdir().unwrap();
    let dd = DataDir::new(dir.path());
    let _ = dd.identity(Timestamp::now()).unwrap();
    let b = DeviceKey::from_seed(&[5; 32]).device_id().to_string();
    let path = dd.peers_dir().unwrap().join(format!("{b}.json"));
    std::fs::write(&path, b"not a pin").unwrap();
    for args in [
        &["pair", "remove", b.as_str()][..],
        &["--json", "pair", "remove", b.as_str()][..],
    ] {
        let (code, out, err) = run(dir.path(), args);
        assert_eq!(code, Some(2), "{out} / {err}");
        assert!(err.contains("can't be read"), "{err}");
        assert!(
            !out.contains("not paired") && !out.contains("not_paired"),
            "{out}"
        );
    }
    assert_eq!(std::fs::read(&path).unwrap(), b"not a pin");
}

/// B's data dir with the connector set up (fake runtime) and "Ann"
/// paired and verified, on a relay nothing answers on: B's dir and Ann's
/// ID.
fn b_with_ann() -> (tempfile::TempDir, DeviceId) {
    let dir = tempfile::tempdir().unwrap();
    let (code, _, err) = run(
        dir.path(),
        &[
            "connector",
            "init",
            "--runtime",
            "fake",
            "--agent",
            "research",
        ],
    );
    assert_eq!(code, Some(0), "{err}");
    let other = DeviceIdentity::generate(Timestamp::now()).unwrap();
    let key = DeviceKey::from_seed(&other.device.seed());
    let record = batonly_core::pairing::PeerRecord {
        device_id: key.device_id(),
        name: Some("Ann".into()),
        enc_key: other.enc_keys.current_statement().clone(),
        relay: "ws://127.0.0.1:1/v1/ws".into(),
        versions: vec![1],
        features: Vec::new(),
        paired_at: Timestamp::now(),
        safety_code: batonly_core::pairing::SafetyCode::from_hash(&[0; 64]),
        safety_code_verified: true,
        safety_code_version: 2,
        safety_code_verified_at: None,
        role: batonly_core::pairing::Role::Inviter,
        own_device: false,
        joined_by_link: false,
    };
    DataDir::new(dir.path())
        .save_peer(&StoredPeer {
            record,
            last_seq_sent: 0,
            last_seq_received: 0,
            seen: Vec::new(),
            peer_paired_at_ms: None,
        })
        .unwrap();
    (dir, key.device_id())
}

/// On B's computer `pair remove` needs the running connector (it revokes
/// the grant and tells the device): stopped, it changes nothing and
/// queues nothing, and says how to go on and how to pause instead.
#[test]
fn pair_remove_on_bs_computer_needs_the_running_connector() {
    let (dir, ann) = b_with_ann();
    for args in [
        &["pair", "remove", "Ann", "--yes"][..],
        &["pair", "remove", ann.as_str()][..],
    ] {
        let (code, out, err) = run(dir.path(), args);
        assert_eq!(code, Some(1), "{out} / {err}");
        assert!(err.contains("the connector is not running"), "{err}");
        assert!(err.contains("batonly connector run"), "{err}");
        assert!(
            err.contains(&format!("batonly grant revoke {ann}")),
            "{err}"
        );
    }
    assert!(DataDir::new(dir.path()).load_peer(&ann).unwrap().is_some());
    // A full device ID whose peer file can't be read: a read error, not
    // "paired again" or "not paired", and nothing is asked of the
    // connector.
    let other = DeviceIdentity::generate(Timestamp::now()).unwrap();
    let id = DeviceKey::from_seed(&other.device.seed()).device_id();
    let peers = DataDir::new(dir.path()).peers_dir().unwrap();
    std::fs::write(peers.join(format!("{id}.json")), "not a pin").unwrap();
    let (code, out, err) = run(dir.path(), &["pair", "remove", id.as_str(), "--yes"]);
    assert_eq!(code, Some(1), "{out} / {err}");
    assert!(err.contains("can't be read"), "{err}");
    assert!(err.contains("nothing was changed"), "{err}");
    let wire = batonly_connector::daemon::connector_dir(dir.path()).join("wire.sqlite");
    if wire.exists() {
        let w = batonly_connector::daemon::wire::WireStore::open(&wire).unwrap();
        assert_eq!(w.pending_commands().unwrap().len(), 0);
    }
}

/// A connector on `dir`, in this process, with the fake runtime.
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

/// On B's computer with the connector running, `pair remove` asks first:
/// from a pipe without `--yes` it is refused, and at a terminal only a
/// yes unpairs (the question says what unpairing does and that `grant
/// revoke` pauses instead). With `--yes` the device is unpaired: its pin
/// and the connector's grant of it are gone, and its `pair.remove` waits
/// for the relay (nothing answers here). A second run says it is not
/// paired.
#[tokio::test(flavor = "multi_thread")]
async fn pair_remove_on_bs_computer_asks_then_unpairs() {
    let (b, ann) = b_with_ann();
    let daemon = start_connector(b.path()).await;
    let h = daemon.handle();
    let (dir, id) = (b.path().to_owned(), ann.clone());
    tokio::task::spawn_blocking(move || {
        let (code, out, err) = run(&dir, &["pair", "remove", "Ann"]);
        assert_eq!(code, Some(1), "{out} / {err}");
        assert!(err.contains("add --yes"), "{err}");
        assert!(DataDir::new(&dir).load_peer(&id).unwrap().is_some());

        #[cfg(unix)]
        {
            let limit = Duration::from_secs(90);
            let mut c = Command::new(env!("CARGO_BIN_EXE_batonly"));
            c.env("BATONLY_KEY_STORE", "file")
                .env("BATONLY_DATA_DIR", &dir)
                .args(["pair", "remove", "Ann"]);
            let mut t = tty::spawn(c);
            assert!(t.wait_for("[y/N]", limit), "{}", t.screen());
            t.send(b"n\n");
            let (ok, _, screen) = t.wait(limit);
            assert!(!ok, "{screen}");
            for part in [
                "Unpair Ann",
                "Its grant is revoked and its open tasks end.",
                "To work with it again, you pair again.",
                &format!("batonly grant revoke {id}"),
                "Not unpaired.",
            ] {
                assert!(screen.contains(part), "missing {part:?} in:\n{screen}");
            }
            assert!(DataDir::new(&dir).load_peer(&id).unwrap().is_some());
        }

        let (code, out, err) = run(&dir, &["pair", "remove", "Ann", "--yes"]);
        assert_eq!(code, Some(0), "{out} / {err}");
        assert!(out.contains("Unpaired Ann."), "{out}");
        assert!(out.contains("It had no grant to revoke"), "{out}");
        assert!(out.contains("It isn't told yet"), "{out}");
        assert!(out.contains("pair again"), "{out}");
        assert!(DataDir::new(&dir).load_peer(&id).unwrap().is_none());
        let (_, list, _) = run(&dir, &["pair", "list"]);
        assert!(list.contains("No paired devices."), "{list}");

        let (code, out, err) = run(&dir, &["--json", "pair", "remove", id.as_str(), "-y"]);
        assert_eq!(code, Some(0), "{out} / {err}");
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["outcome"], "not_paired", "{v}");
        assert!(err.contains("Asking the connector to unpair"), "{err}");
    })
    .await
    .unwrap();
    assert!(
        h.wire()
            .sent_kinds(&ann)
            .unwrap()
            .contains(&"pair.remove".to_owned())
    );
    assert!(h.grant_for(&ann).unwrap().is_none());
    daemon.shutdown().await;
}

/// `grant revoke` with a full device ID that no readable peer file
/// matches (the file is damaged) still goes to the connector, which holds
/// the grant; here it is not running, so the command is queued. A name or
/// the start of an ID is refused, and the error names the file that could
/// not be read (#521 review).
#[test]
fn grant_revoke_takes_a_full_id_whose_pin_cant_be_read() {
    let dir = tempfile::tempdir().unwrap();
    let other = DeviceIdentity::generate(Timestamp::now()).unwrap();
    let id = DeviceKey::from_seed(&other.device.seed()).device_id();
    let peers = DataDir::new(dir.path()).peers_dir().unwrap();
    std::fs::write(peers.join(format!("{id}.json")), "not a pin").unwrap();
    let (code, out, err) = run(dir.path(), &["grant", "revoke", id.as_str(), "--wait", "1"]);
    assert_eq!(code, Some(1), "{out} / {err}");
    assert!(err.contains("could not"), "{err}");
    assert!(
        err.contains(&format!(
            "Asking the connector to revoke the grant of {id} anyway"
        )),
        "{err}"
    );
    assert!(err.contains("The connector is not running"), "{err}");
    let wire = batonly_connector::daemon::wire::WireStore::open(
        &batonly_connector::daemon::connector_dir(dir.path()).join("wire.sqlite"),
    )
    .unwrap();
    let queued = wire.pending_commands().unwrap();
    assert_eq!(queued.len(), 1, "{queued:?}");
    assert_eq!(queued[0].body["op"], "grant.revoke");
    assert_eq!(queued[0].body["peer"], id.as_str());
    drop(wire);
    // Not by the start of its ID: that needs a readable pin.
    let (code, _, err) = run(
        dir.path(),
        &["grant", "revoke", &id.as_str()[..8], "--wait", "1"],
    );
    assert_eq!(code, Some(2), "{err}");
    assert!(err.contains("these could not"), "{err}");
    assert!(err.contains(&format!("{id}.json")), "{err}");
    // Nor is a grant issued to it.
    let (code, _, err) = run(dir.path(), &["grant", "issue", id.as_str(), "--wait", "1"]);
    assert_eq!(code, Some(2), "{err}");
}

/// On B's computer, `pair confirm` of a rotated key is a re-verification
/// through the running connector, answered at a terminal: from a pipe it is
/// refused and nothing is trusted, and `pair list` shows no stored words as a new
/// code. A flagged pair (no rotation) is not a key to confirm.
#[test]
fn pair_confirm_on_bs_computer_needs_the_running_connector() {
    let dir = tempfile::tempdir().unwrap();
    let (code, _, err) = run(
        dir.path(),
        &[
            "connector",
            "init",
            "--runtime",
            "fake",
            "--agent",
            "research",
        ],
    );
    assert_eq!(code, Some(0), "{err}");
    // A device whose key rotated: pinned unverified.
    let other = DeviceIdentity::generate(Timestamp::now()).unwrap();
    let key = DeviceKey::from_seed(&other.device.seed());
    let record = batonly_core::pairing::PeerRecord {
        device_id: key.device_id(),
        name: Some("Ay".into()),
        enc_key: other.enc_keys.current_statement().clone(),
        relay: "ws://127.0.0.1:1/v1/ws".into(),
        versions: vec![1],
        features: Vec::new(),
        paired_at: Timestamp::now(),
        safety_code: batonly_core::pairing::SafetyCode::from_hash(&[0; 64]),
        safety_code_verified: false,
        safety_code_version: 2,
        safety_code_verified_at: None,
        role: batonly_core::pairing::Role::Inviter,
        own_device: false,
        joined_by_link: false,
    };
    let words = record.safety_code.to_string();
    DataDir::new(dir.path())
        .save_peer(&StoredPeer {
            record,
            last_seq_sent: 0,
            last_seq_received: 0,
            seen: Vec::new(),
            peer_paired_at_ms: None,
        })
        .unwrap();
    let id = key.device_id().to_string();
    // Flagged, not rotated: nothing to confirm.
    let (code, out, err) = run(dir.path(), &["pair", "confirm", &id, "--wait", "1"]);
    assert_ne!(code, Some(0), "{out} / {err}");
    assert!(
        err.contains("not waiting for a safety code re-check"),
        "{err}"
    );
    let (_, list, _) = run(dir.path(), &["pair", "list"]);
    assert!(list.contains("UNVERIFIED"), "{list}");
    assert!(list.contains("pair verify"), "{list}");
    assert!(
        list.contains(&format!("batonly pair remove {id}")),
        "{list}"
    );
    // Rotated (the connector's record of it): it needs the connector.
    let wire = batonly_connector::daemon::wire::WireStore::open(
        &batonly_connector::daemon::connector_dir(dir.path()).join("wire.sqlite"),
    )
    .unwrap();
    wire.set_meta(
        &format!("rotation/{id}"),
        r#"{"old":"x","at":"2026-11-19T00:00:00Z","grant":null}"#,
    )
    .unwrap();
    drop(wire);
    let (code, out, err) = run(dir.path(), &["pair", "confirm", &id, "--wait", "1"]);
    assert_ne!(code, Some(0), "{out} / {err}");
    assert!(err.contains("person at a terminal"), "{err}");
    let (_, list, _) = run(dir.path(), &["pair", "list"]);
    assert!(list.contains("safety code changed"), "{list}");
    assert!(list.contains("pair confirm"), "{list}");
    // They don't match: B unpairs the new key.
    assert!(
        list.contains(&format!("batonly pair remove {id}")),
        "{list}"
    );
    assert!(
        !list.contains(&words),
        "stored words shown as a new code: {list}"
    );
    assert!(
        !DataDir::new(dir.path())
            .load_peer(&key.device_id())
            .unwrap()
            .unwrap()
            .record
            .safety_code_verified
    );
}

/// B rotates its device key: after `batonly task sync`, A shows "safety
/// code changed", refuses to send to the new key (which is on A's relay
/// allowlist, for the re-check), and `pair confirm` re-verifies with it:
/// the new key's user (played here with the core state machine) accepts,
/// both see the same fresh words, and A trusts the key.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn pair_confirm_trusts_a_rotated_key_on_a() {
    let relay = start_relay().await;
    let url = relay.ws_url();
    let (b_dir, a_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (b, a) = Box::pin(pair(&url, b_dir.path(), a_dir.path())).await;

    // B's rotation, signed in the envelope by B's old key.
    let b_key = device_key(b_dir.path());
    let new_ident = DeviceIdentity::generate(Timestamp::now()).unwrap();
    let new_key = DeviceKey::from_seed(&new_ident.device.seed());
    let new = new_key.device_id();
    let st = new_ident.enc_keys.current_statement().clone();
    let rotate = Rotation::sign(&b_key, &new_key, &st, Timestamp::now()).unwrap();
    let a_enc = DataDir::new(b_dir.path())
        .load_peer(&a)
        .unwrap()
        .unwrap()
        .record
        .enc_pk();
    let now = Timestamp::now();
    let Value::Object(body) = json!({ "rotate": rotate }) else {
        unreachable!()
    };
    let env = seal_payload(
        &SealParams {
            sender: &b_key,
            to: &a,
            recipient_enc_pk: &a_enc,
            id: new_envelope_id(now).unwrap(),
            ts: u64::try_from(now.unix_millis()).unwrap(),
            ttl: 3600,
        },
        &Payload::new(10_000, "identity.update", body),
    )
    .unwrap()
    .to_value();
    let mut bc = Client::connect(&url, b_key.signing_key(), &Options::default())
        .await
        .unwrap()
        .0;
    bc.push(&env, None).await.unwrap();
    bc.close().await;

    let ap = a_dir.path().to_owned();
    let ns = new.to_string();
    let (sync, list, send) = tokio::task::spawn_blocking(move || {
        (
            run(&ap, &["task", "sync"]),
            run(&ap, &["pair", "list"]),
            run(&ap, &["task", "send", &ns, "hello", "--no-wait"]),
        )
    })
    .await
    .unwrap();
    assert_eq!(sync.0, Some(0), "{}", sync.2);
    assert!(sync.2.contains("safety code changed"), "{}", sync.2);
    assert!(
        list.1.contains("WARNING: safety code changed"),
        "{}",
        list.1
    );
    assert!(
        list.1.contains(&format!("batonly pair confirm {new}")),
        "{}",
        list.1
    );
    assert!(
        !list.1.contains(b.as_str()),
        "the old key is forgotten: {}",
        list.1
    );
    assert_eq!(send.0, Some(2));
    assert!(send.2.contains("safety code changed"), "{}", send.2);

    // `pair confirm` asks the new key; its user answers there.
    let ap = a_dir.path().to_owned();
    let ns = new.to_string();
    // Piped, it refuses: comparing words needs a person at a terminal.
    let (ap2, ns2) = (ap.clone(), ns.clone());
    let piped = tokio::task::spawn_blocking(move || run(&ap2, &["pair", "confirm", &ns2]))
        .await
        .unwrap();
    assert_eq!(piped.0, Some(2), "{} / {}", piped.1, piped.2);
    assert!(
        piped
            .2
            .contains("comparing safety words needs a person at a terminal"),
        "{}",
        piped.2
    );
    let confirm = std::thread::spawn(move || {
        let mut c = Command::new(env!("CARGO_BIN_EXE_batonly"));
        c.env("BATONLY_DATA_DIR", &ap)
            .env("BATONLY_KEY_STORE", "file")
            .env("BATONLY_RESULTS_DIR", ap.join("results"))
            .args(["pair", "confirm", &ns]);
        let mut t = tty::spawn(c);
        // The words match on the other screen.
        t.send(b"y\n");
        let (ok, out, screen) = t.wait(Duration::from_secs(120));
        (if ok { Some(0) } else { None }, out, screen)
    });
    let mut nc = Client::connect(&url, new_key.signing_key(), &Options::default())
        .await
        .unwrap()
        .0;
    nc.peers_allow(&a).await.unwrap();
    let a_pin = DataDir::new(b_dir.path())
        .load_peer(&a)
        .unwrap()
        .unwrap()
        .record;
    let mut p = Reverifier::new(
        new.clone(),
        st.kid.clone(),
        a.clone(),
        a_pin.enc_key.kid.clone(),
    );
    let mut log = PresentedLog::default();
    let mut state = ReceiverState::default();
    let mut seq = 0;
    let mut words = None;
    while words.is_none() {
        let ev = tokio::time::timeout(Duration::from_secs(120), nc.next_event())
            .await
            .expect("A's message within the backstop")
            .unwrap();
        let batonly_relay_client::client::Event::Deliver(item) = ev else {
            continue;
        };
        nc.ack(&[item.cursor]).await.unwrap();
        let from = a.clone();
        let paired = move |d: &DeviceId| *d == from;
        let Ok(o) = batonly_core::envelope::open(
            &serde_json::to_vec(item.env.as_ref().unwrap()).unwrap(),
            &OpenContext {
                me: &new,
                keys: &new_ident.enc_keys,
                is_paired: &paired,
                provisional: &no_provisional,
                state: &state,
                now: Timestamp::now(),
            },
        ) else {
            continue;
        };
        state.commit(&o, Timestamp::now()).unwrap();
        let Ok(step) = p.handle(&o.payload.kind, &o.payload.body, Timestamp::now(), &mut log)
        else {
            continue;
        };
        let mut out = step.send.clone();
        for n in &step.notices {
            match n {
                Notice::Prompt { session } => {
                    // The new key's user is with A's: accept.
                    out.extend(p.accept_prompt(session, Timestamp::now()).unwrap().send);
                }
                Notice::Words { session, code, .. } => {
                    words = Some(code.to_string());
                    out.extend(p.decide(session, true, Timestamp::now()).unwrap().send);
                }
                _ => {}
            }
        }
        for o in out {
            seq += 1;
            let now = Timestamp::now();
            let env = seal_payload(
                &SealParams {
                    sender: &new_key,
                    to: &a,
                    recipient_enc_pk: &a_pin.enc_pk(),
                    id: new_envelope_id(now).unwrap(),
                    ts: u64::try_from(now.unix_millis()).unwrap(),
                    ttl: 900,
                },
                &Payload::new(seq, o.kind(), o.to_body()),
            )
            .unwrap();
            nc.push(&env.to_value(), None).await.unwrap();
            if o.kind() == kind::VERIFY_NONCE {
                p.nonce_pushed(o.session(), Timestamp::now());
            }
        }
    }
    nc.close().await;
    let confirm = tokio::task::spawn_blocking(move || confirm.join().unwrap())
        .await
        .unwrap();
    assert_eq!(confirm.0, Some(0), "{} / {}", confirm.1, confirm.2);
    let words = words.unwrap();
    assert!(
        confirm.2.contains(&format!("Six words: {words}")),
        "{}",
        confirm.2
    );
    assert!(
        confirm
            .1
            .contains("is checked. You said the six words were the same."),
        "{}",
        confirm.1
    );
    let ap = a_dir.path().to_owned();
    let after = tokio::task::spawn_blocking(move || run(&ap, &["pair", "list"]))
        .await
        .unwrap();
    assert!(!after.1.contains("WARNING"), "{}", after.1);

    let mut ac = Client::connect(
        &url,
        device_key(a_dir.path()).signing_key(),
        &Options::default(),
    )
    .await
    .unwrap()
    .0;
    let listed = ac.peers_list().await.unwrap();
    assert!(listed.contains(&new.to_string()), "{listed:?}");
    assert!(!listed.contains(&b.to_string()), "{listed:?}");
    ac.close().await;
}

/// `batonly connector relay erase` on B's computer (#561): it needs the
/// running connector (stopped, it changes nothing and queues nothing),
/// and without a terminal it is refused unless `--yes` is given, before
/// the connector is asked anything. No environment variable skips that.
#[test]
fn connector_relay_erase_needs_the_connector_and_a_yes() {
    let (dir, ann) = b_with_ann();
    let (code, out, err) = run(dir.path(), &["connector", "relay", "erase", "--yes"]);
    assert_eq!(code, Some(1), "{out} / {err}");
    assert!(err.contains("the connector is not running"), "{err}");
    assert!(err.contains("Nothing was changed"), "{err}");
    // No terminal, no --yes: not confirmed (checked once the connector
    // runs; a stopped connector is reported first, so run one).
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let d = start_connector(dir.path()).await;
        let dp = dir.path().to_owned();
        let (code, out, err) = tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_batonly"));
            cmd.env("BATONLY_KEY_STORE", "file")
                .env("BATONLY_DATA_DIR", &dp)
                .env("BATONLY_ERASE_YES", "1")
                .env("BATONLY_YES", "1")
                .args(["--json", "connector", "relay", "erase"])
                .stdin(std::process::Stdio::null());
            let o = cmd.output().unwrap();
            (
                o.status.code(),
                String::from_utf8_lossy(&o.stdout).into_owned(),
                String::from_utf8_lossy(&o.stderr).into_owned(),
            )
        })
        .await
        .unwrap();
        assert_eq!(code, Some(2), "{out} / {err}");
        assert!(out.contains("not_confirmed"), "{out}");
        // The refusal came from the missing terminal, not from a prompt
        // that read nothing.
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["no_terminal"], true, "{out}");
        d.shutdown().await;
    });
    assert!(DataDir::new(dir.path()).load_peer(&ann).unwrap().is_some());
}
