//! The desktop app's key housekeeping (`relay_backend.rs`) against a mock
//! OpenRouter: a finished task's key is disabled even while the app can't
//! connect to a relay (OpenRouter doesn't need it).

#![allow(clippy::missing_panics_doc)]

use std::time::Duration;

use batonly_client::credentials::mock::{MGMT_KEY, MockOpenRouter};
use batonly_client::model::TaskView;
use batonly_client::relay_backend::{ModelKeys, RelayBackend};
use batonly_client::requester::{LedgerEntry, Requester};

fn now_ms() -> u64 {
    u64::try_from(batonly_core::types::Timestamp::now().unix_millis()).unwrap()
}

/// A Mode 2 task that has ended, and its key, still live: a ledger row,
/// and the key at the mock. Returns the key's handle.
fn finished_live_key(r: &Requester, mock: &MockOpenRouter) -> String {
    let mut t: TaskView = serde_json::from_value(serde_json::json!({
        "local_id": "ended-1",
        "task_id": "task-of-ended-1",
        "context_id": "ctx",
        "agent_key": "peer/agent",
        "agent_name": "agent",
        "peer_name": "peer",
        "skill_id": null,
        "mode": 2,
        "caps": {},
        "title": "t",
        "prompt": "p",
        "attachments": [],
        "delivery": "acked",
        "state": "TASK_STATE_COMPLETED",
        "reason": null,
        "waiting_on": null,
        "status_message": null,
        "resubmittable": null,
        "artifacts": [],
        "usage": null,
        "timeline": [],
        "results_dir": null,
        "created_at": "2026-11-16T00:00:00Z",
        "updated_at": "2026-11-16T00:00:00Z",
        "version": 1,
        "status": "delivered",
        "status_label": ""
    }))
    .unwrap();
    t.refresh_status();
    r.store().put_task(&t).unwrap();
    let id = "019a7a3e-5c00-7000-8000-0000000f7001";
    let name = format!("{}{id}", r.key_prefix());
    let h = mock.state.insert(&name);
    let e = LedgerEntry {
        credential_id: id.into(),
        name,
        handle: Some(h.clone()),
        local_id: "ended-1".into(),
        peer: "nobody".into(),
        deadline_ms: now_ms() + 86_400_000,
        state: "released".into(),
        created_ms: now_ms(),
        superseded_ms: None,
        usage_usd: None,
        read_usd: None,
        usage_read_ms: None,
        usage_rose_ms: None,
        usage_gap_ms: None,
        pending: false,
        unsent: false,
        disabled_ms: None,
        disable_failed_ms: None,
        // Minted by the management key these tests use.
        minted_by: Some(own_fingerprint()),
        limit_usd: None,
        over_ceiling: false,
        provide_env: None,
        withheld_ms: None,
        reask_ms: None,
        provide_taken_ms: None,
        unused_missing_ms: None,
        lowered_ms: None,
        auto_attempt_ms: None,
        ceiling_limit_usd: None,
        lower_failed_ms: None,
        extra: serde_json::Map::new(),
    };
    r.store()
        .set_meta(
            &format!("requester/ledger/{id}"),
            &serde_json::to_string(&e).unwrap(),
        )
        .unwrap();
    h
}

/// No paired device, so no relay to connect to: the app still disables
/// the finished key, at start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_app_disables_a_finished_key_without_a_relay() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let h = {
        let r = Requester::open(dir.path()).unwrap();
        finished_live_key(&r, &mock)
    };
    let key_file = dir.path().join("openrouter-mgmt-test");
    std::fs::write(&key_file, format!("{MGMT_KEY}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let backend = RelayBackend::start_with_keys(
        dir.path(),
        None,
        ModelKeys {
            file: key_file,
            api_base: mock.base_url.clone(),
        },
    )
    .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let k = mock.state.all().into_iter().find(|k| k.hash == h).unwrap();
        if k.disabled {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the key is still live: {k:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tokio::task::spawn_blocking(move || drop(backend))
        .await
        .unwrap();
}

/// The fingerprint of the mock's management key: rows written by hand
/// here stand for keys that key minted.
fn own_fingerprint() -> String {
    use batonly_client::credentials::CredentialProvider as _;
    batonly_client::credentials::OpenRouterProvider::new(
        "https://openrouter.ai/api/v1",
        batonly_proxy::Secret::new(MGMT_KEY),
    )
    .unwrap()
    .fingerprint()
    .unwrap()
}

/// Audit M2-08: with no management key the app's housekeeping drops the
/// key requests for tasks A does not hold (nothing can answer them).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_app_without_a_management_key_drops_requests_for_unheld_tasks() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let peer = batonly_core::crypto::DeviceKey::generate()
        .unwrap()
        .device_id();
    let row = format!("requester/credreq/{peer}/unknown-task");
    {
        let r = Requester::open(dir.path()).unwrap();
        r.store()
            .set_meta(
                &row,
                &serde_json::json!({"peer": peer, "task_id": "unknown-task", "reason": "missing"})
                    .to_string(),
            )
            .unwrap();
    }
    let backend = RelayBackend::start_with_keys(
        dir.path(),
        None,
        ModelKeys {
            file: dir.path().join("no-such-key-file"),
            api_base: mock.base_url.clone(),
        },
    )
    .unwrap();
    // Housekeeping runs at start. The app is closed before the store is
    // looked at (it holds it); until the row is gone, start again.
    let (probe, row_key) = (dir.path().to_owned(), row.clone());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let mut backend = Some(backend);
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let b = backend.take().unwrap();
        tokio::task::spawn_blocking(move || drop(b)).await.unwrap();
        let gone = Requester::open(&probe)
            .unwrap()
            .store()
            .meta(&row_key)
            .unwrap()
            .is_none();
        if gone {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the row is still there"
        );
        backend = Some(
            RelayBackend::start_with_keys(
                &probe,
                None,
                ModelKeys {
                    file: probe.join("no-such-key-file"),
                    api_base: mock.base_url.clone(),
                },
            )
            .unwrap(),
        );
    }
}

/// #417: while a management key save is under way the housekeeping mints
/// and disables nothing (a renewal would mint with the old key); once the
/// save is over it goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_housekeeping_stands_back_while_a_management_key_is_saved() {
    use batonly_client::backend::AppBackend as _;
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let h = {
        let r = Requester::open(dir.path()).unwrap();
        finished_live_key(&r, &mock)
    };
    let key_file = dir.path().join("openrouter-mgmt-test");
    let backend = RelayBackend::start_with_keys(
        dir.path(),
        None,
        ModelKeys {
            file: key_file.clone(),
            api_base: mock.base_url.clone(),
        },
    )
    .unwrap();
    // The save begins; the key lands in the file; the worker is told.
    let hold = backend.hold_model_key_mints();
    std::fs::write(&key_file, format!("{MGMT_KEY}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    backend.model_key_changed();
    tokio::time::sleep(Duration::from_secs(5)).await;
    let k = mock.state.all().into_iter().find(|k| k.hash == h).unwrap();
    assert!(!k.disabled, "the pass ran during the save: {k:?}");
    drop(hold);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let k = mock.state.all().into_iter().find(|k| k.hash == h).unwrap();
        if k.disabled {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the pass never went on after the save: {k:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tokio::task::spawn_blocking(move || drop(backend))
        .await
        .unwrap();
}
