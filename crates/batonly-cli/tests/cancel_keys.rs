//! Audit M2-04 through the binary: `batonly task cancel` switches the
//! task's Mode 2 keys off at once, with `--no-wait` and on the wait path,
//! although B never answers (no connector runs for it).

#![allow(clippy::similar_names, clippy::many_single_char_names)]

use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use batonly_client::credentials::OpenRouterProvider;
use batonly_client::credentials::mock::{MGMT_KEY, MockOpenRouter};
use batonly_client::model::Caps;
use batonly_client::requester::{Received, Requester, SendTask};
use batonly_core::crypto::{DeviceKey, EncKeyStatement, EncryptionSecret};
use batonly_core::envelope::{Payload, SealParams, new_envelope_id, seal_payload};
use batonly_core::jws::{self, DocumentType};
use batonly_core::pairing::{PeerRecord, Role, SafetyCode};
use batonly_core::types::Timestamp;
use batonly_proxy::Secret;
use batonly_relay::config::Config;
use batonly_relay::mailbox::MemoryMailbox;
use batonly_relay_client::clock::SystemClock;
use batonly_relay_client::device_dir::{DataDir, StoredPeer};
use serde_json::json;

fn cli(dir: &Path, key_file: &Path, url: &str, args: &[&str]) -> (Option<i32>, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_batonly"))
        .env("BATONLY_KEY_STORE", "file")
        .env("BATONLY_DATA_DIR", dir)
        .env("BATONLY_RESULTS_DIR", dir.join("results"))
        .env("BATONLY_OPENROUTER_MGMT_KEY_FILE", key_file)
        .env("BATONLY_OPENROUTER_URL", url)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > Duration::from_secs(90) {
            let _ = child.kill();
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let out = child.wait_with_output().unwrap();
    (
        out.status.code(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

fn disabled(mock: &MockOpenRouter) -> usize {
    mock.state
        .all()
        .iter()
        .filter(|k| k.disabled || k.deleted)
        .count()
}

#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::too_many_lines)] // one linear session
async fn a_cli_cancel_switches_the_tasks_keys_off_without_b_answering() {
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
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let now = Timestamp::now();
    let dd = DataDir::new(dir.path());
    let (me, _) = dd.identity(now).unwrap();
    let a_enc_pk = me.enc_keys.current().secret.public_key();
    let b = DeviceKey::generate().unwrap();
    let b_secret = EncryptionSecret::generate().unwrap();
    let b_id = b.device_id();
    dd.save_peer(&StoredPeer {
        record: PeerRecord {
            device_id: b_id.clone(),
            name: Some("Sam".into()),
            enc_key: EncKeyStatement::sign(&b, &b_secret.public_key(), now),
            relay: relay.ws_url(),
            versions: vec![1],
            features: Vec::new(),
            paired_at: now,
            safety_code: SafetyCode::from_hash(&[0; 64]),
            safety_code_verified: true,
            safety_code_version: 2,
            safety_code_verified_at: None,
            role: Role::Joiner,
            own_device: false,
            joined_by_link: false,
        },
        last_seq_sent: 0,
        last_seq_received: 0,
        seen: Vec::new(),
        peer_paired_at_ms: None,
    })
    .unwrap();
    drop(me);

    // A holds B's grant (Mode 2 allowed) and seven Mode 2 tasks with a key
    // each, minted at the mock provider.
    let mut a = Requester::open(dir.path()).unwrap();
    a.set_credential_provider(Arc::new(
        OpenRouterProvider::new(&mock.base_url, Secret::new(MGMT_KEY)).unwrap(),
    ));
    let mut g = json!({
        "v": 1,
        "grant_id": "019a7a3e-4000-7000-8000-000000000001",
        "revision": 1,
        "status": "active",
        "provider": b_id.as_str(),
        "requester": a.device_id().as_str(),
        "issued_at": "2026-11-12T14:05:00Z",
        "expires_at": null,
        "agents": [{
            "agent_id": "research",
            "skills": {"summarise": "auto"},
            "default_skill_policy": "never",
            "modes": [1, 2],
            "default_mode": 1,
        }],
        "caps": {"spend_usd": "50"},
        "concurrent_tasks": 12,
        "timeouts": {"approval_s": 86400, "input_s": 86400},
        "restart": {},
        "mode2": {"providers": ["openrouter"], "formats": ["openai-chat-completions"]},
        "signatures": [],
    });
    let sig = jws::sign(&g, b.signing_key(), DocumentType::Grant).unwrap();
    g["signatures"] = json!([sig]);
    let serde_json::Value::Object(body) = json!({ "grant": g }) else {
        unreachable!()
    };
    let env = seal_payload(
        &SealParams {
            sender: &b,
            to: &a.device_id(),
            recipient_enc_pk: &a_enc_pk,
            id: new_envelope_id(now).unwrap(),
            ts: u64::try_from(now.unix_millis()).unwrap(),
            ttl: 3600,
        },
        &Payload::new(1, "grant.issue", body),
    )
    .unwrap()
    .to_value();
    assert!(matches!(
        a.receive(&env).unwrap(),
        Received::Accepted { .. }
    ));
    let mut locals = Vec::new();
    for _ in 0..9 {
        let req = SendTask {
            text: "Summarise this".into(),
            agent_id: Some("research".into()),
            mode: Some(2),
            caps: Caps {
                spend_usd: Some("1".parse().unwrap()),
                ..Caps::default()
            },
            ..SendTask::default()
        };
        locals.push(a.send_task_minting(&b_id, &req).await.unwrap().local_id);
    }
    // Task 5 waits for an answer, and its key is finished but still live at
    // the provider: an answer to it is not a cancel.
    let mut five = a.store().task(&locals[5]).unwrap().unwrap();
    five.task_id = Some("b-task-5".into());
    five.state = Some(batonly_client::model::TaskState::InputRequired);
    five.touch();
    a.store().put_task(&five).unwrap();
    let mut row = a
        .ledger()
        .unwrap()
        .into_iter()
        .find(|e| e.local_id == locals[5])
        .unwrap();
    row.state = "released".into();
    a.store()
        .set_meta(
            &format!("requester/ledger/{}", row.credential_id),
            &serde_json::to_string(&row).unwrap(),
        )
        .unwrap();
    // Tasks 7 and 8: an attempt and its sibling-to-be (a child of it). The
    // cancelled attempt's own key is already off; the other attempt's is
    // live.
    let mut eight = a.store().task(&locals[8]).unwrap().unwrap();
    eight.resubmit_of = Some(locals[7].clone());
    eight.touch();
    a.store().put_task(&eight).unwrap();
    let mut row = a
        .ledger()
        .unwrap()
        .into_iter()
        .find(|e| e.local_id == locals[7])
        .unwrap();
    row.disabled_ms = Some(1);
    a.store()
        .set_meta(
            &format!("requester/ledger/{}", row.credential_id),
            &serde_json::to_string(&row).unwrap(),
        )
        .unwrap();
    drop(a);
    assert_eq!(mock.state.all().len(), 9);
    assert_eq!(disabled(&mock), 0);

    let key_file = dir.path().join("mgmt-key");
    std::fs::write(&key_file, format!("{MGMT_KEY}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    // An answer is not a cancel: the finished key of the task that waits for
    // it stays live (OpenRouter out of reach), and the command still exits 0.
    let (d, k) = (dir.path().to_owned(), dir.path().join("mgmt-key"));
    let t = locals[5].clone();
    let out = tokio::task::spawn_blocking(move || {
        cli(
            &d,
            &k,
            "http://127.0.0.1:1/api/v1",
            &["task", "answer", &t, "yes", "--no-wait"],
        )
    })
    .await
    .unwrap();
    assert_eq!(out.0, Some(0), "{}", out.1);
    assert!(!out.1.contains("switched off"), "{}", out.1);
    assert_eq!(disabled(&mock), 0, "{}", out.1);

    let (dpath, url) = (dir.path().to_owned(), mock.base_url.clone());
    let one = locals[0].clone();
    let two = locals[1].clone();
    let (k, u, d) = (key_file.clone(), url.clone(), dpath.clone());
    // `--no-wait`: the key is off when the command returns.
    let out = tokio::task::spawn_blocking(move || {
        cli(&d, &k, &u, &["task", "cancel", &one, "--no-wait"])
    })
    .await
    .unwrap();
    assert_eq!(out.0, Some(0), "{}", out.1);
    // That pass also switched off the finished key of task 5.
    assert_eq!(disabled(&mock), 2, "{}", out.1);
    // The wait path, B never answering: the command gives up after its
    // wait, and the second key is off too.
    let out = tokio::task::spawn_blocking(move || {
        cli(&dpath, &key_file, &url, &["task", "cancel", &two])
    })
    .await
    .unwrap();
    // B never answered: the task is not over, so the exit is not 0.
    assert_eq!(out.0, Some(1), "{}", out.1);
    assert_eq!(disabled(&mock), 3, "{}", out.1);
    // OpenRouter out of reach: the key stays live, and `--no-wait` says
    // so by its exit code (2) instead of 0.
    let three = locals[2].clone();
    let dead = "http://127.0.0.1:1/api/v1".to_owned();
    let (d, k) = (dir.path().to_owned(), dir.path().join("mgmt-key"));
    let out = tokio::task::spawn_blocking(move || {
        cli(&d, &k, &dead, &["task", "cancel", &three, "--no-wait"])
    })
    .await
    .unwrap();
    assert_eq!(out.0, Some(2), "{}", out.1);
    assert!(out.1.contains("could not be switched off"), "{}", out.1);
    assert_eq!(disabled(&mock), 3, "{}", out.1);

    // The address is refused: nothing is sent to it, the cancel is queued,
    // the key stays live and the text says why.
    let (d, k) = (dir.path().to_owned(), dir.path().join("mgmt-key"));
    let t = locals[3].clone();
    let out = tokio::task::spawn_blocking(move || {
        cli(
            &d,
            &k,
            "https://example.test/api/v1",
            &["task", "cancel", &t, "--no-wait"],
        )
    })
    .await
    .unwrap();
    assert_eq!(out.0, Some(2), "{}", out.1);
    assert!(
        out.1.contains("address for OpenRouter was refused"),
        "{}",
        out.1
    );
    assert_eq!(disabled(&mock), 3, "{}", out.1);

    // No management key is stored.
    let (d, k, u) = (
        dir.path().to_owned(),
        dir.path().join("no-such-key"),
        mock.base_url.clone(),
    );
    let t = locals[4].clone();
    let out =
        tokio::task::spawn_blocking(move || cli(&d, &k, &u, &["task", "cancel", &t, "--no-wait"]))
            .await
            .unwrap();
    assert_eq!(out.0, Some(2), "{}", out.1);
    assert!(
        out.1.contains("no usable OpenRouter management key"),
        "{}",
        out.1
    );
    assert_eq!(disabled(&mock), 3, "{}", out.1);

    // The check covers every attempt of the task: the cancelled attempt's
    // key is off, another attempt's is live and OpenRouter is out of reach.
    let (d, k) = (dir.path().to_owned(), dir.path().join("mgmt-key"));
    let t = locals[7].clone();
    let out = tokio::task::spawn_blocking(move || {
        cli(
            &d,
            &k,
            "http://127.0.0.1:1/api/v1",
            &["task", "cancel", &t, "--no-wait"],
        )
    })
    .await
    .unwrap();
    assert_eq!(out.0, Some(2), "{}", out.1);
    assert!(out.1.contains("could not be switched off"), "{}", out.1);

    // The relay is out of reach: nothing is queued, and the text says the
    // key stays live.
    relay.shutdown().await.unwrap();
    let (d, k, u) = (
        dir.path().to_owned(),
        dir.path().join("mgmt-key"),
        mock.base_url.clone(),
    );
    let t = locals[6].clone();
    let out =
        tokio::task::spawn_blocking(move || cli(&d, &k, &u, &["task", "cancel", &t, "--no-wait"]))
            .await
            .unwrap();
    assert_eq!(out.0, Some(2), "{}", out.1);
    assert!(out.1.contains("nothing was queued"), "{}", out.1);
    assert_eq!(disabled(&mock), 3, "{}", out.1);
}
