//! A's Mode 2 key ledger against a mock OpenRouter (no network, no real
//! keys): the crash windows between minting, recording and sending, the
//! management key file's permissions, and housekeeping against an
//! OpenRouter that can't be reached (local listeners that refuse, never
//! accept, or accept and never answer).

#![allow(clippy::missing_panics_doc)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use batonly_client::credentials::mock::{MGMT_KEY, MockOpenRouter};
use batonly_client::credentials::{
    CredentialError, CredentialProvider, KeyInfo, MintRequest, MintedKey, OpenRouterProvider,
};
use batonly_client::model::TaskView;
use batonly_client::requester::{LedgerEntry, Requester};
use batonly_core::grant::{Mode2Format, Mode2Provider};
use batonly_core::types::Usd;
use batonly_proxy::Secret;

fn now_ms() -> u64 {
    u64::try_from(batonly_core::types::Timestamp::now().unix_millis()).unwrap()
}

fn row(r: &Requester, e: &LedgerEntry) {
    r.store()
        .set_meta(
            &format!("requester/ledger/{}", e.credential_id),
            &serde_json::to_string(e).unwrap(),
        )
        .unwrap();
}

fn entry(r: &Requester, id: &str, handle: Option<String>, state: &str, age_ms: u64) -> LedgerEntry {
    LedgerEntry {
        credential_id: id.into(),
        name: format!("{}{id}", r.key_prefix()),
        handle,
        local_id: format!("never-sent-{id}"),
        peer: "nobody".into(),
        deadline_ms: now_ms() + 86_400_000,
        state: state.into(),
        created_ms: now_ms() - age_ms,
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
    }
}

/// #142 (F5): A stopped between minting a key for B's request and queueing
/// its `credential.provide`. The key never reached B: the next pass
/// releases and deletes it, so the request can be answered again.
#[tokio::test]
async fn a_key_minted_for_a_request_but_never_sent_is_released() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = Requester::open(dir.path()).unwrap();
    r.set_credential_provider(Arc::new(
        OpenRouterProvider::new(&mock.base_url, Secret::new(MGMT_KEY)).unwrap(),
    ));
    let id = "019a7a3e-5c00-7000-8000-00000000d004";
    let h = mock.state.insert(&format!("{}{id}", r.key_prefix()));
    let mut e = entry(&r, id, Some(h.clone()), "live", 0);
    e.pending = true;
    row(&r, &e);
    r.service_credentials().await.unwrap();
    assert!(mock.state.live().iter().all(|k| k.hash != h));
    let e = r
        .ledger()
        .unwrap()
        .into_iter()
        .find(|e| e.credential_id == id)
        .unwrap();
    assert_eq!(e.state, "deleted");
    assert!(!e.pending);
}

#[tokio::test]
async fn minted_but_unsent_keys_are_deleted_after_a_while() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = Requester::open(dir.path()).unwrap();
    r.set_credential_provider(Arc::new(
        OpenRouterProvider::new(&mock.base_url, Secret::new(MGMT_KEY)).unwrap(),
    ));
    let old = 10 * 60 * 1000;
    // Crash between the mint and recording its handle: a `minting` row and
    // the key at the provider, found by name.
    let a = "019a7a3e-5c00-7000-8000-00000000a001";
    let ha = mock.state.insert(&format!("{}{a}", r.key_prefix()));
    row(&r, &entry(&r, a, None, "minting", old));
    // Crash between recording and sending: a `live` row, no task.
    let b = "019a7a3e-5c00-7000-8000-00000000b002";
    let hb = mock.state.insert(&format!("{}{b}", r.key_prefix()));
    row(&r, &entry(&r, b, Some(hb.clone()), "live", old));
    // A send in progress right now: kept.
    let c = "019a7a3e-5c00-7000-8000-00000000c003";
    let hc = mock.state.insert(&format!("{}{c}", r.key_prefix()));
    row(&r, &entry(&r, c, Some(hc.clone()), "live", 0));

    let report = r.service_credentials().await.unwrap();
    assert!(report.swept);
    let live: Vec<String> = mock.state.live().into_iter().map(|k| k.hash).collect();
    assert!(!live.contains(&ha), "mint -> ledger window");
    assert!(!live.contains(&hb), "ledger -> send window");
    assert!(live.contains(&hc), "a fresh send is left alone");
    let states: Vec<(String, String)> = r
        .ledger()
        .unwrap()
        .into_iter()
        .map(|e| (e.credential_id, e.state))
        .collect();
    assert!(states.contains(&(a.into(), "deleted".into())), "{states:?}");
    assert!(states.contains(&(b.into(), "deleted".into())), "{states:?}");
    assert!(states.contains(&(c.into(), "live".into())), "{states:?}");
}

#[cfg(unix)]
#[test]
fn a_management_key_file_others_can_read_is_refused() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("openrouter-mgmt");
    std::fs::write(&path, "sk-or-v1-not-a-real-key\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let e = OpenRouterProvider::from_key_file("http://127.0.0.1:9/api/v1", &path).unwrap_err();
    assert!(e.to_string().contains("chmod 600"), "{e}");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(OpenRouterProvider::from_key_file("http://127.0.0.1:9/api/v1", &path).is_ok());
}

/// A local OpenRouter that accepts connections and never answers. Returns
/// its base URL and how many connections it accepted.
fn silent_openrouter() -> (String, Arc<AtomicUsize>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for s in listener.incoming().flatten() {
            count.fetch_add(1, Ordering::SeqCst);
            held.push(s);
        }
    });
    (format!("http://127.0.0.1:{port}/api/v1"), accepted)
}

fn provider_at(base: &str) -> Arc<OpenRouterProvider> {
    Arc::new(OpenRouterProvider::new(base, Secret::new(MGMT_KEY)).unwrap())
}

/// Three finished keys, already disabled, waiting to be deleted: a row
/// each, and the key at the mock.
fn three_disabled_keys(r: &Requester, mock: &MockOpenRouter) -> Vec<(String, String)> {
    [
        "019a7a3e-5c00-7000-8000-0000000e0001",
        "019a7a3e-5c00-7000-8000-0000000e0002",
        "019a7a3e-5c00-7000-8000-0000000e0003",
    ]
    .iter()
    .map(|id| {
        let h = mock
            .state
            .insert_with(&format!("{}{id}", r.key_prefix()), None, true);
        let mut e = entry(r, id, Some(h.clone()), "released", 0);
        e.disabled_ms = Some(now_ms() - 1000);
        row(r, &e);
        ((*id).to_owned(), h)
    })
    .collect()
}

/// Every key is still there, disabled, and its row says so.
fn still_disabled(r: &Requester, mock: &MockOpenRouter, keys: &[(String, String)]) {
    let ledger = r.ledger().unwrap();
    for (id, h) in keys {
        let e = ledger.iter().find(|e| &e.credential_id == id).unwrap();
        assert_eq!(e.state, "released", "{e:?}");
        assert!(e.disabled_ms.is_some(), "{e:?}");
        let k = mock
            .state
            .live()
            .into_iter()
            .find(|k| &k.hash == h)
            .unwrap();
        assert!(k.disabled && !k.deleted);
    }
}

/// An OpenRouter that takes the connection and never answers (a proxy that
/// lets nothing through): the pass stops at the first call, within the
/// call limit, reports it, and leaves the keys disabled. An unanswered
/// call is not a failed connection: the next pass tries again, once. With
/// OpenRouter back, a pass deletes them.
#[tokio::test]
async fn a_silent_openrouter_stops_the_pass_at_the_first_call() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = Requester::open(dir.path()).unwrap();
    r.set_key_limits(
        Duration::from_secs(5),
        Duration::from_secs(1),
        Duration::from_secs(60),
    );
    let keys = three_disabled_keys(&r, &mock);
    let (base, accepted) = silent_openrouter();
    r.set_credential_provider(provider_at(&base));

    let t = Instant::now();
    let report = r.service_credentials().await.unwrap();
    assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "one call, not one per key"
    );
    assert_eq!(report.deleted, 0);
    assert!(!report.swept);
    assert!(
        report.errors.iter().any(|e| e.contains("did not answer")),
        "{:?}",
        report.errors
    );
    still_disabled(&r, &mock, &keys);

    // Unanswered is not unreachable: the next pass tries again, one call.
    let t = Instant::now();
    let report = r.service_credentials().await.unwrap();
    assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
    assert_eq!(report.deleted, 0);
    still_disabled(&r, &mock, &keys);

    // OpenRouter is back: a normal pass deletes them.
    r.set_credential_provider(provider_at(&mock.base_url));
    let report = r.service_credentials().await.unwrap();
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert_eq!(report.deleted, 3);
    assert!(report.swept);
    let live: Vec<String> = mock.state.live().into_iter().map(|k| k.hash).collect();
    let ledger = r.ledger().unwrap();
    for (id, h) in &keys {
        assert!(!live.contains(h));
        let e = ledger.iter().find(|e| &e.credential_id == id).unwrap();
        assert_eq!(e.state, "deleted");
    }
}

/// A connection that fails (refused, or never completed within the
/// connect timeout): the pass fails at that first call, and the next
/// passes wait. `settle_keys` with every key already disabled gives up at
/// once too.
#[tokio::test]
async fn a_failed_connection_fails_the_pass_at_the_first_call() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = Requester::open(dir.path()).unwrap();
    let keys = three_disabled_keys(&r, &mock);
    // Bound but not listening, so the port stays ours for the whole test:
    // Linux refuses the connection at once, Windows after its SYN retries
    // (about 2 s), macOS lets it time out. All within the bound below.
    let closed = tokio::net::TcpSocket::new_v4().unwrap();
    closed.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let port = closed.local_addr().unwrap().port();
    r.set_credential_provider(provider_at(&format!("http://127.0.0.1:{port}/api/v1")));
    let t = Instant::now();
    let report = r.service_credentials().await.unwrap();
    let most = batonly_client::credentials::CONNECT_TIMEOUT + Duration::from_secs(2);
    assert!(t.elapsed() < most, "{:?}", t.elapsed());
    assert_eq!(report.errors.len(), 1, "{:?}", report.errors);
    assert!(
        report.errors[0].contains("unreachable"),
        "{:?}",
        report.errors
    );
    still_disabled(&r, &mock, &keys);

    // The next pass waits rather than trying again.
    let report = r.service_credentials().await.unwrap();
    assert!(report.errors.is_empty(), "{:?}", report.errors);

    // Every key is disabled: the wait after a task gives up at once.
    let local = r
        .ledger()
        .unwrap()
        .into_iter()
        .find(|e| e.credential_id == keys[0].0)
        .unwrap()
        .local_id;
    let t = Instant::now();
    assert!(
        !r.settle_keys(&local, Duration::from_secs(70))
            .await
            .unwrap()
    );
    assert!(
        t.elapsed() < Duration::from_millis(500),
        "{:?}",
        t.elapsed()
    );
    still_disabled(&r, &mock, &keys);
    drop(closed);
}

/// Calls slow but within their own limit: the pass ends at its budget,
/// and the next pass tries again (out of time is not unreachable).
#[tokio::test]
async fn a_pass_ends_at_its_budget() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = Requester::open(dir.path()).unwrap();
    r.set_key_limits(
        Duration::from_millis(1500),
        Duration::from_secs(30),
        Duration::from_secs(60),
    );
    let keys = three_disabled_keys(&r, &mock);
    let (base, accepted) = silent_openrouter();
    r.set_credential_provider(provider_at(&base));
    let t = Instant::now();
    let report = r.service_credentials().await.unwrap();
    assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    assert!(
        report.errors.iter().any(|e| e.contains("ran out of time")),
        "{:?}",
        report.errors
    );
    still_disabled(&r, &mock, &keys);
    // Not skipped: it tries again.
    let report = r.service_credentials().await.unwrap();
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
    assert_eq!(report.deleted, 0);
    still_disabled(&r, &mock, &keys);
}

/// The wait after a Mode 2 task (`settle_keys`) gives up at the first call
/// that goes unanswered, not after the whole wait: here an OpenRouter
/// whose listener never accepts.
#[tokio::test]
async fn settling_keys_gives_up_on_a_dead_network() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = Requester::open(dir.path()).unwrap();
    r.set_key_limits(
        Duration::from_secs(20),
        Duration::from_secs(1),
        Duration::from_secs(60),
    );
    let keys = three_disabled_keys(&r, &mock);
    // Bound, never accepting: connects complete into its backlog and
    // nothing ever answers.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    r.set_credential_provider(provider_at(&format!("http://127.0.0.1:{port}/api/v1")));
    let local = r
        .ledger()
        .unwrap()
        .into_iter()
        .find(|e| e.credential_id == keys[0].0)
        .unwrap()
        .local_id;
    let t = Instant::now();
    let settled = r
        .settle_keys(&local, Duration::from_secs(70))
        .await
        .unwrap();
    assert!(!settled);
    assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    still_disabled(&r, &mock, &keys);
    drop(listener);
}

/// The mock OpenRouter behind switches: refuse every connection, hold a
/// disable before sending it, fail it with a 5xx, hold a disable or delete
/// after the mock carried it out (a call the server completed but whose
/// answer never came back), or hold the spend read or delete of one key.
struct Flaky {
    inner: OpenRouterProvider,
    unreachable: AtomicBool,
    stall_before_disable: AtomicBool,
    fail_disable: AtomicBool,
    stall_after_disable: AtomicBool,
    stall_after_revoke: AtomicBool,
    stall_usage_of: Mutex<Option<String>>,
    stall_revoke_of: Mutex<Option<String>>,
    drop_disable_of: Mutex<Option<String>>,
    stall_disable_of: Mutex<Option<String>>,
    calls: AtomicUsize,
    disables: AtomicUsize,
}

impl Flaky {
    fn new(mock: &MockOpenRouter) -> Arc<Self> {
        Arc::new(Self {
            inner: OpenRouterProvider::new(&mock.base_url, Secret::new(MGMT_KEY)).unwrap(),
            unreachable: AtomicBool::new(false),
            stall_before_disable: AtomicBool::new(false),
            fail_disable: AtomicBool::new(false),
            stall_after_disable: AtomicBool::new(false),
            stall_after_revoke: AtomicBool::new(false),
            stall_usage_of: Mutex::new(None),
            stall_revoke_of: Mutex::new(None),
            drop_disable_of: Mutex::new(None),
            stall_disable_of: Mutex::new(None),
            disables: AtomicUsize::new(0),
            calls: AtomicUsize::new(0),
        })
    }

    fn gate(&self) -> Result<(), CredentialError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.unreachable.load(Ordering::SeqCst) {
            return Err(CredentialError::Unreachable(
                "OpenRouter unreachable: refused (test)".into(),
            ));
        }
        Ok(())
    }
}

async fn stall_if(flag: &AtomicBool) {
    if flag.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}

async fn stall_for(which: &Mutex<Option<String>>, h: &str) {
    let hit = which.lock().unwrap().as_deref() == Some(h);
    if hit {
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}

#[async_trait::async_trait]
impl CredentialProvider for Flaky {
    fn provider(&self) -> Mode2Provider {
        self.inner.provider()
    }
    fn format(&self) -> Mode2Format {
        self.inner.format()
    }
    fn base_url(&self) -> String {
        self.inner.base_url()
    }
    async fn mint(&self, r: &MintRequest) -> Result<MintedKey, CredentialError> {
        self.gate()?;
        self.inner.mint(r).await
    }
    async fn revoke(&self, h: &str) -> Result<(), CredentialError> {
        self.gate()?;
        stall_for(&self.stall_revoke_of, h).await;
        let r = self.inner.revoke(h).await;
        stall_if(&self.stall_after_revoke).await;
        r
    }
    async fn disable(&self, h: &str) -> Result<bool, CredentialError> {
        self.disables.fetch_add(1, Ordering::SeqCst);
        self.gate()?;
        stall_if(&self.stall_before_disable).await;
        stall_for(&self.stall_disable_of, h).await;
        if self.drop_disable_of.lock().unwrap().as_deref() == Some(h) {
            return Err(CredentialError::Dropped(
                "OpenRouter dropped the connection: connection reset (test)".into(),
            ));
        }
        if self.fail_disable.load(Ordering::SeqCst) {
            return Err(CredentialError::Provider(
                "OpenRouter disable key: HTTP 502 (test)".into(),
            ));
        }
        let r = self.inner.disable(h).await;
        stall_if(&self.stall_after_disable).await;
        r
    }
    async fn usage(&self, h: &str) -> Result<Option<Usd>, CredentialError> {
        self.gate()?;
        stall_for(&self.stall_usage_of, h).await;
        self.inner.usage(h).await
    }
    async fn list(&self, p: &str) -> Result<Vec<KeyInfo>, CredentialError> {
        self.gate()?;
        self.inner.list(p).await
    }
}

/// A Mode 2 task that has ended, stored so its keys are disabled before
/// they are deleted.
fn ended_task(r: &Requester, local_id: &str) {
    task_in(r, local_id, "TASK_STATE_COMPLETED");
}

/// A Mode 2 task in `state`, stored.
fn task_in(r: &Requester, local_id: &str, state: &str) {
    let mut t: TaskView = serde_json::from_value(serde_json::json!({
        "local_id": local_id,
        "task_id": format!("task-of-{local_id}"),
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
        "state": state,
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
}

/// One finished key of the ended task `local_id`, still live (not
/// disabled yet). Returns its ledger ID and handle.
fn live_key(r: &Requester, mock: &MockOpenRouter, local_id: &str) -> (String, String) {
    live_key_as(r, mock, local_id, "019a7a3e-5c00-7000-8000-0000000f0001")
}

/// [`live_key`] with ledger ID `id`.
fn live_key_as(r: &Requester, mock: &MockOpenRouter, local_id: &str, id: &str) -> (String, String) {
    ended_task(r, local_id);
    let h = mock
        .state
        .insert_with(&format!("{}{id}", r.key_prefix()), None, false);
    let mut e = entry(r, id, Some(h.clone()), "released", 0);
    e.local_id = local_id.into();
    row(r, &e);
    (id.into(), h)
}

fn ledger_row(r: &Requester, id: &str) -> LedgerEntry {
    r.ledger()
        .unwrap()
        .into_iter()
        .find(|e| e.credential_id == id)
        .unwrap()
}

fn mock_key(mock: &MockOpenRouter, h: &str) -> batonly_client::credentials::mock::MockKey {
    mock.state.all().into_iter().find(|k| k.hash == h).unwrap()
}

/// The wait after a task never leaves a finished task's key live because
/// OpenRouter was briefly out of reach, even when housekeeping was
/// already waiting for it: it keeps trying until the key is disabled (and
/// here deleted, its spend booked). A call that gets through ends the
/// wait for later passes.
#[tokio::test]
async fn settling_keys_disables_a_live_key_once_openrouter_is_back() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = Requester::open(dir.path()).unwrap();
    // The outage is the switch below, not a slow call: calls get the
    // usual limit. A short one could cut the spend read or delete after
    // the disable on a loaded machine (a Windows run failed here): the
    // wait then gives up with the key disabled but not deleted.
    r.set_key_limits(
        Duration::from_secs(20),
        batonly_client::requester::KEY_CALL_LIMIT,
        Duration::from_secs(60),
    );
    r.set_usage_settle(Duration::from_millis(500));
    r.set_usage_settle_min(Duration::ZERO);
    let (id, h) = live_key(&r, &mock, "ended-1");
    let flaky = Flaky::new(&mock);
    flaky.unreachable.store(true, Ordering::SeqCst);
    r.set_credential_provider(flaky.clone());

    // A failed connection: the next pass would try only the disable, and
    // that waits a while (it just got no answer).
    let report = r.service_credentials().await.unwrap();
    assert!(
        report.errors.iter().any(|e| e.contains("unreachable")),
        "{:?}",
        report.errors
    );
    let calls = flaky.calls.load(Ordering::SeqCst);
    assert_eq!(calls, 1);
    r.service_credentials().await.unwrap();
    assert_eq!(flaky.calls.load(Ordering::SeqCst), calls, "waits");
    assert!(!r.task_keys_disabled("ended-1").unwrap());

    // OpenRouter comes back two seconds into the wait.
    let back = flaky.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(2)).await;
        back.unreachable.store(false, Ordering::SeqCst);
    });
    let started = Instant::now();
    assert!(
        r.settle_keys("ended-1", Duration::from_secs(20))
            .await
            .unwrap()
    );
    assert!(
        started.elapsed() >= Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    let key = mock_key(&mock, &h);
    assert!(key.disabled && key.deleted, "{key:?}");
    let row = ledger_row(&r, &id);
    assert_eq!(row.state, "deleted");
    assert!(row.disabled_ms.is_some());

    // Calls got through: the next pass doesn't wait.
    let calls = flaky.calls.load(Ordering::SeqCst);
    r.service_credentials().await.unwrap();
    assert!(flaky.calls.load(Ordering::SeqCst) > calls);
}

/// A disable OpenRouter doesn't answer, for all of its own limit: the key
/// is not taken as disabled, and an outage doesn't count as a failed
/// disable (so the first 5xx after it doesn't delete the key undisabled,
/// before its spend is booked). The next pass tries it again, not
/// waiting. A disable that keeps failing with an answer still has the key
/// deleted once the settle time is up.
#[tokio::test]
async fn an_unanswered_disable_leaves_the_key_to_a_later_pass() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = Requester::open(dir.path()).unwrap();
    // Retried on the very next pass (no wait after no answer).
    r.set_key_disable_backoff(Duration::ZERO);
    r.set_key_limits(
        Duration::from_secs(5),
        Duration::from_secs(1),
        Duration::from_secs(60),
    );
    r.set_key_disable_limit(Duration::from_secs(1));
    r.set_usage_settle(Duration::from_millis(500));
    let (id, h) = live_key(&r, &mock, "ended-2");
    let flaky = Flaky::new(&mock);
    flaky.stall_before_disable.store(true, Ordering::SeqCst);
    r.set_credential_provider(flaky.clone());

    let report = r.service_credentials().await.unwrap();
    assert!(
        report.errors.iter().any(|e| e.contains("did not answer")),
        "{:?}",
        report.errors
    );
    let e = ledger_row(&r, &id);
    assert!(
        e.disabled_ms.is_none() && e.disable_failed_ms.is_none(),
        "{e:?}"
    );
    assert!(!mock_key(&mock, &h).disabled);
    assert!(!r.task_keys_disabled("ended-2").unwrap());
    // Unanswered is not unreachable: the next pass tries again.
    let calls = flaky.calls.load(Ordering::SeqCst);
    r.service_credentials().await.unwrap();
    assert_eq!(flaky.calls.load(Ordering::SeqCst), calls + 1, "the disable");

    // Past the settle time, OpenRouter answers with a 5xx: the clock
    // starts now, the key is not deleted yet.
    tokio::time::sleep(Duration::from_millis(700)).await;
    flaky.stall_before_disable.store(false, Ordering::SeqCst);
    flaky.fail_disable.store(true, Ordering::SeqCst);
    r.set_credential_provider(flaky.clone());
    r.service_credentials().await.unwrap();
    let e = ledger_row(&r, &id);
    assert!(
        e.disabled_ms.is_none() && e.disable_failed_ms.is_some(),
        "{e:?}"
    );
    assert_eq!(e.state, "released");
    assert!(!mock_key(&mock, &h).deleted);

    // Still failing past the settle time: deleted without being disabled.
    tokio::time::sleep(Duration::from_millis(700)).await;
    r.service_credentials().await.unwrap();
    assert_eq!(ledger_row(&r, &id).state, "deleted");
    assert!(mock_key(&mock, &h).deleted);
}

/// A disable that succeeds clears an earlier failure.
#[tokio::test]
async fn a_disable_that_succeeds_clears_the_failure() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = Requester::open(dir.path()).unwrap();
    let (id, h) = live_key(&r, &mock, "ended-6");
    let flaky = Flaky::new(&mock);
    flaky.fail_disable.store(true, Ordering::SeqCst);
    r.set_credential_provider(flaky.clone());
    r.service_credentials().await.unwrap();
    assert!(ledger_row(&r, &id).disable_failed_ms.is_some());
    flaky.fail_disable.store(false, Ordering::SeqCst);
    r.service_credentials().await.unwrap();
    let e = ledger_row(&r, &id);
    assert!(
        e.disabled_ms.is_some() && e.disable_failed_ms.is_none(),
        "{e:?}"
    );
    assert!(mock_key(&mock, &h).disabled);
}

/// Calls OpenRouter carried out but whose answer was cut off: the ledger
/// never runs ahead of OpenRouter, and the next passes converge.
#[tokio::test]
async fn calls_completed_but_cut_off_converge() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = Requester::open(dir.path()).unwrap();
    // Retried on the very next pass (no wait after no answer).
    r.set_key_disable_backoff(Duration::ZERO);
    r.set_key_limits(
        Duration::from_secs(5),
        Duration::from_secs(1),
        Duration::from_secs(60),
    );
    r.set_key_disable_limit(Duration::from_secs(1));
    r.set_usage_settle(Duration::ZERO);
    r.set_usage_settle_min(Duration::ZERO);
    let (id, h) = live_key(&r, &mock, "ended-3");
    let flaky = Flaky::new(&mock);
    r.set_credential_provider(flaky.clone());

    // Disabled at OpenRouter, the answer lost: not taken as disabled.
    flaky.stall_after_disable.store(true, Ordering::SeqCst);
    r.service_credentials().await.unwrap();
    assert!(mock_key(&mock, &h).disabled);
    assert!(ledger_row(&r, &id).disabled_ms.is_none());

    // Read again: disabled. Then deleted at OpenRouter, the answer lost:
    // not taken as deleted.
    flaky.stall_after_disable.store(false, Ordering::SeqCst);
    flaky.stall_after_revoke.store(true, Ordering::SeqCst);
    r.service_credentials().await.unwrap();
    let e = ledger_row(&r, &id);
    assert!(e.disabled_ms.is_some(), "{e:?}");
    assert_eq!(e.state, "released");
    assert!(mock_key(&mock, &h).deleted);

    // Gone at OpenRouter: the row says so.
    flaky.stall_after_revoke.store(false, Ordering::SeqCst);
    let report = r.service_credentials().await.unwrap();
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert_eq!(ledger_row(&r, &id).state, "deleted");
}

/// Each call slower than the call limit, and than the whole pass (an
/// OpenRouter answering in 10 to 30 s): the disable still gets done. A
/// slow OpenRouter must not leave a finished task's key live.
struct Slowed {
    inner: OpenRouterProvider,
    delay: Duration,
}

#[async_trait::async_trait]
impl CredentialProvider for Slowed {
    fn provider(&self) -> Mode2Provider {
        self.inner.provider()
    }
    fn format(&self) -> Mode2Format {
        self.inner.format()
    }
    fn base_url(&self) -> String {
        self.inner.base_url()
    }
    async fn mint(&self, r: &MintRequest) -> Result<MintedKey, CredentialError> {
        tokio::time::sleep(self.delay).await;
        self.inner.mint(r).await
    }
    async fn revoke(&self, h: &str) -> Result<(), CredentialError> {
        tokio::time::sleep(self.delay).await;
        self.inner.revoke(h).await
    }
    async fn disable(&self, h: &str) -> Result<bool, CredentialError> {
        tokio::time::sleep(self.delay).await;
        self.inner.disable(h).await
    }
    async fn usage(&self, h: &str) -> Result<Option<Usd>, CredentialError> {
        tokio::time::sleep(self.delay).await;
        self.inner.usage(h).await
    }
    async fn list(&self, p: &str) -> Result<Vec<KeyInfo>, CredentialError> {
        tokio::time::sleep(self.delay).await;
        self.inner.list(p).await
    }
}

fn slowed(mock: &MockOpenRouter, delay: Duration) -> Arc<Slowed> {
    Arc::new(Slowed {
        inner: OpenRouterProvider::new(&mock.base_url, Secret::new(MGMT_KEY)).unwrap(),
        delay,
    })
}

/// The wait after a task, against a slow OpenRouter: the task's key is
/// disabled though every call takes longer than the call limit.
#[tokio::test]
async fn a_slow_openrouter_still_has_the_key_disabled_by_settle_keys() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = Requester::open(dir.path()).unwrap();
    r.set_key_limits(
        Duration::from_secs(20),
        Duration::from_secs(1),
        Duration::from_secs(60),
    );
    let (id, h) = live_key(&r, &mock, "ended-slow-1");
    r.set_credential_provider(slowed(&mock, Duration::from_millis(1500)));
    let t = Instant::now();
    // Not deleted (its spend read is cut at the call limit), but disabled.
    let settled = r
        .settle_keys("ended-slow-1", Duration::from_secs(8))
        .await
        .unwrap();
    assert!(!settled);
    assert!(t.elapsed() < Duration::from_secs(8), "{:?}", t.elapsed());
    assert!(mock_key(&mock, &h).disabled);
    assert!(ledger_row(&r, &id).disabled_ms.is_some());
    assert!(r.task_keys_disabled("ended-slow-1").unwrap());
}

/// A pass against a slow OpenRouter: the disable outlives both the call
/// limit and the pass budget.
#[tokio::test]
async fn a_slow_openrouter_still_has_the_key_disabled_by_a_pass() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = Requester::open(dir.path()).unwrap();
    r.set_key_limits(
        Duration::from_millis(500),
        Duration::from_millis(500),
        Duration::from_secs(60),
    );
    let (id, h) = live_key(&r, &mock, "ended-slow-2");
    r.set_credential_provider(slowed(&mock, Duration::from_millis(1200)));
    r.service_credentials().await.unwrap();
    assert!(mock_key(&mock, &h).disabled);
    assert!(ledger_row(&r, &id).disabled_ms.is_some());
}

/// Pin a device in `dir` as a verified pair, as pairing leaves it (before
/// the requester opens): keys are minted only for such a device. Returns
/// its device ID.
fn pinned_peer(dir: &std::path::Path) -> String {
    use batonly_core::crypto::{DeviceKey, EncKeyStatement, EncryptionSecret};
    use batonly_core::pairing::{PeerRecord, Role, SafetyCode};
    use batonly_core::types::Timestamp;
    use batonly_relay_client::device_dir::{DataDir, StoredPeer};
    let now = Timestamp::now();
    let dd = DataDir::new(dir);
    let _ = dd.identity(now).unwrap();
    let b = DeviceKey::generate().unwrap();
    let enc = EncryptionSecret::generate().unwrap();
    dd.save_peer(&StoredPeer {
        record: PeerRecord {
            device_id: b.device_id(),
            name: None,
            enc_key: EncKeyStatement::sign(&b, &enc.public_key(), now),
            relay: "ws://127.0.0.1:1/v1/ws".into(),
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
    b.device_id().as_str().to_owned()
}

/// A pending `credential.request` whose spend read OpenRouter never
/// answers stops the pass, but only after the finished key of another
/// task is disabled: disables come first.
#[tokio::test]
async fn a_stalled_spend_read_does_not_keep_a_finished_key_live() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let peer = pinned_peer(dir.path());
    let peer = peer.as_str();
    let mut r = Requester::open(dir.path()).unwrap();
    r.set_key_limits(
        Duration::from_secs(10),
        Duration::from_secs(1),
        Duration::from_secs(60),
    );
    // The peer's grant shares the task's agent in Mode 2 (a renewal is
    // answered only under one).
    let mut grant: serde_json::Value = serde_json::from_str(include_str!(
        "../../../docs/protocol/examples/grant.valid.json"
    ))
    .unwrap();
    grant["expires_at"] = serde_json::json!("2099-01-01T00:00:00Z");
    grant["agents"][0]["agent_id"] = serde_json::json!("agent");
    r.store()
        .set_meta(&format!("requester/grant/{peer}"), &grant.to_string())
        .unwrap();
    // A running task of the peer, its key live, and B asking for a new one.
    let mut running: TaskView = serde_json::from_value(serde_json::json!({
        "local_id": "running-1",
        "task_id": "task-of-running-1",
        "context_id": "ctx",
        "agent_key": format!("{peer}/agent"),
        "agent_name": "agent",
        "peer_name": "peer",
        "skill_id": null,
        "mode": 2,
        "caps": {},
        "title": "t",
        "prompt": "p",
        "attachments": [],
        "delivery": "acked",
        "state": "TASK_STATE_WORKING",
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
    // Sent just now: its wall clock runs (renewals stop once it ends).
    running.created_at = batonly_client::clock::rfc3339(
        u64::try_from(batonly_core::types::Timestamp::now().unix_millis()).unwrap(),
    );
    running.refresh_status();
    r.store().put_task(&running).unwrap();
    let rid = "019a7a3e-5c00-7000-8000-0000000a0001";
    let rh = mock.state.insert(&format!("{}{rid}", r.key_prefix()));
    let mut e = entry(&r, rid, Some(rh.clone()), "live", 0);
    e.local_id = "running-1".into();
    e.peer = peer.into();
    row(&r, &e);
    r.store()
        .set_meta(
            &format!("requester/credreq/{peer}/task-of-running-1"),
            &serde_json::json!({
                "peer": peer,
                "task_id": "task-of-running-1",
                "credential_id": rid,
                "reason": "missing",
            })
            .to_string(),
        )
        .unwrap();
    // An ended task's key, still live.
    let (id, h) = live_key_as(&r, &mock, "ended-4", "019a7a3e-5c00-7000-8000-0000000f0004");
    let flaky = Flaky::new(&mock);
    *flaky.stall_usage_of.lock().unwrap() = Some(rh.clone());
    r.set_credential_provider(flaky.clone());

    let t = Instant::now();
    let report = r.service_credentials().await.unwrap();
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    assert!(
        report.errors.iter().any(|e| e.contains("did not answer")),
        "{:?}",
        report.errors
    );
    assert_eq!(report.renewed, 0);
    assert!(mock_key(&mock, &h).disabled);
    assert!(ledger_row(&r, &id).disabled_ms.is_some());
    // The key B called missing is switched off before anything is sized
    // for its renewal; that needs no spend read either.
    assert!(mock_key(&mock, &rh).disabled, "the key B reported missing");
}

/// The wait after a task does this task's keys first: an older task's
/// key whose spend read OpenRouter never answers doesn't keep this one
/// live, nor from being deleted.
#[tokio::test]
async fn settling_keys_does_this_tasks_keys_first() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = Requester::open(dir.path()).unwrap();
    r.set_key_limits(
        Duration::from_secs(10),
        Duration::from_secs(1),
        Duration::from_secs(60),
    );
    r.set_usage_settle(Duration::ZERO);
    r.set_usage_settle_min(Duration::ZERO);
    // An older task's key, disabled already, first in the ledger.
    let (old, oh) = live_key_as(
        &r,
        &mock,
        "ended-old",
        "019a7a3e-5c00-7000-8000-0000000b0001",
    );
    let mut e = ledger_row(&r, &old);
    e.disabled_ms = Some(now_ms() - 1000);
    row(&r, &e);
    // This task's key, live.
    let (id, h) = live_key_as(
        &r,
        &mock,
        "ended-new",
        "019a7a3e-5c00-7000-8000-0000000c0001",
    );
    let flaky = Flaky::new(&mock);
    *flaky.stall_usage_of.lock().unwrap() = Some(oh.clone());
    r.set_credential_provider(flaky.clone());

    let t = Instant::now();
    assert!(
        r.settle_keys("ended-new", Duration::from_secs(20))
            .await
            .unwrap()
    );
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    let key = mock_key(&mock, &h);
    assert!(key.disabled && key.deleted, "{key:?}");
    assert_eq!(ledger_row(&r, &id).state, "deleted");
    assert!(
        !mock_key(&mock, &oh).deleted,
        "the older key, left for later"
    );
}

/// A sweep cut short at a key whose delete OpenRouter never answers goes
/// on after it on the next pass, and is done once it went round every
/// other key.
#[tokio::test]
async fn a_sweep_cut_short_goes_on_from_where_it_stopped() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = Requester::open(dir.path()).unwrap();
    r.set_key_limits(
        Duration::from_secs(10),
        Duration::from_secs(1),
        Duration::from_secs(60),
    );
    // Three orphans (no ledger row, old by their names), by name order.
    let h: Vec<String> = [
        "019a7a3e-5c00-7000-8000-0000000d0001",
        "019a7a3e-5c00-7000-8000-0000000d0002",
        "019a7a3e-5c00-7000-8000-0000000d0003",
    ]
    .iter()
    .map(|id| mock.state.insert(&format!("{}{id}", r.key_prefix())))
    .collect();
    let flaky = Flaky::new(&mock);
    *flaky.stall_revoke_of.lock().unwrap() = Some(h[1].clone());
    r.set_credential_provider(flaky.clone());

    // Cut at the second: the first is gone, the third not reached.
    let report = r.service_credentials().await.unwrap();
    assert!(!report.swept);
    assert!(mock_key(&mock, &h[0]).deleted);
    assert!(!mock_key(&mock, &h[2]).deleted);

    // Next pass: the third first, then the second again, cut there; every
    // other key was seen, so the sweep is done.
    let report = r.service_credentials().await.unwrap();
    assert!(report.swept, "{:?}", report.errors);
    assert!(mock_key(&mock, &h[2]).deleted);
    assert!(!mock_key(&mock, &h[1]).deleted);

    // Not due again: no listing.
    let calls = flaky.calls.load(Ordering::SeqCst);
    let report = r.service_credentials().await.unwrap();
    assert!(!report.swept);
    assert_eq!(flaky.calls.load(Ordering::SeqCst), calls);
}

/// A disable whose connection is reset at once (a stale pooled connection
/// after sleep): it doesn't stop the other disables of the pass, and
/// doesn't make the next passes wait.
#[tokio::test]
async fn a_reset_disable_does_not_stop_the_others_or_the_next_pass() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = Requester::open(dir.path()).unwrap();
    r.set_key_disable_backoff(Duration::ZERO);
    r.set_key_limits(
        Duration::from_secs(10),
        Duration::from_secs(1),
        Duration::from_secs(60),
    );
    let (reset, rh) = live_key_as(
        &r,
        &mock,
        "ended-r1",
        "019a7a3e-5c00-7000-8000-0000000e1001",
    );
    let (other, oh) = live_key_as(
        &r,
        &mock,
        "ended-r2",
        "019a7a3e-5c00-7000-8000-0000000e1002",
    );
    let flaky = Flaky::new(&mock);
    *flaky.drop_disable_of.lock().unwrap() = Some(rh.clone());
    r.set_credential_provider(flaky.clone());

    r.service_credentials().await.unwrap();
    assert!(mock_key(&mock, &oh).disabled);
    assert!(ledger_row(&r, &other).disabled_ms.is_some());
    // OpenRouter answers other calls: the failing disable is counted.
    let e = ledger_row(&r, &reset);
    assert!(
        e.disabled_ms.is_none() && e.disable_failed_ms.is_some(),
        "{e:?}"
    );
    // Not skipped: the next pass tries the reset key's disable again (and
    // the rest), and with a fresh connection it gets done.
    let calls = flaky.calls.load(Ordering::SeqCst);
    *flaky.drop_disable_of.lock().unwrap() = None;
    r.service_credentials().await.unwrap();
    assert!(flaky.calls.load(Ordering::SeqCst) > calls);
    assert!(mock_key(&mock, &rh).disabled);
    assert!(ledger_row(&r, &reset).disabled_ms.is_some());
}

/// A key that finishes while housekeeping waits for an unreachable
/// OpenRouter is still disabled by the next pass, once OpenRouter answers:
/// the wait never applies to disables. Nothing else is tried meanwhile.
#[tokio::test]
async fn a_key_finishing_while_housekeeping_waits_is_still_disabled() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = Requester::open(dir.path()).unwrap();
    r.set_key_limits(
        Duration::from_secs(10),
        Duration::from_secs(1),
        Duration::from_secs(60),
    );
    r.set_usage_settle(Duration::ZERO);
    r.set_usage_settle_min(Duration::ZERO);
    let flaky = Flaky::new(&mock);
    flaky.unreachable.store(true, Ordering::SeqCst);
    r.set_credential_provider(flaky.clone());
    // The startup sweep can't connect: housekeeping waits.
    let report = r.service_credentials().await.unwrap();
    assert!(
        report.errors.iter().any(|e| e.contains("unreachable")),
        "{:?}",
        report.errors
    );

    // Meanwhile a task ends, and OpenRouter is back.
    let (id, h) = live_key(&r, &mock, "ended-w1");
    flaky.unreachable.store(false, Ordering::SeqCst);
    let calls = flaky.calls.load(Ordering::SeqCst);
    let report = r.service_credentials().await.unwrap();
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert!(mock_key(&mock, &h).disabled);
    assert!(ledger_row(&r, &id).disabled_ms.is_some());
    // Only the disable: no sweep, no delete while it waited.
    assert_eq!(flaky.calls.load(Ordering::SeqCst), calls + 1);
    assert!(!report.swept);
    assert!(!mock_key(&mock, &h).deleted);

    // The disable got an answer: the wait is over, and the next pass
    // deletes the key and sweeps.
    let report = r.service_credentials().await.unwrap();
    assert!(report.swept, "{:?}", report.errors);
    assert!(mock_key(&mock, &h).deleted);
}

/// The wait after a task never runs past its time, a disable OpenRouter
/// never answers included: the CLI's wait stays the wait it says.
#[tokio::test]
async fn settling_keys_never_runs_past_its_time() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = Requester::open(dir.path()).unwrap();
    let (_, h) = live_key(&r, &mock, "ended-t1");
    let flaky = Flaky::new(&mock);
    flaky.stall_before_disable.store(true, Ordering::SeqCst);
    r.set_credential_provider(flaky.clone());
    let t = Instant::now();
    let settled = r
        .settle_keys("ended-t1", Duration::from_secs(2))
        .await
        .unwrap();
    assert!(!settled);
    assert!(
        t.elapsed() < Duration::from_millis(2500),
        "{:?}",
        t.elapsed()
    );
    assert!(!mock_key(&mock, &h).disabled);
    assert!(!r.task_keys_disabled("ended-t1").unwrap());
}

/// Sweeps cut short at different keys, one after another, are done once
/// together they went round every key.
#[tokio::test]
async fn sweeps_cut_short_at_different_keys_are_done_once_round() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = Requester::open(dir.path()).unwrap();
    r.set_key_limits(
        Duration::from_secs(10),
        Duration::from_secs(1),
        Duration::from_secs(60),
    );
    let h: Vec<String> = [
        "019a7a3e-5c00-7000-8000-0000000d1001",
        "019a7a3e-5c00-7000-8000-0000000d1002",
        "019a7a3e-5c00-7000-8000-0000000d1003",
        "019a7a3e-5c00-7000-8000-0000000d1004",
    ]
    .iter()
    .map(|id| mock.state.insert(&format!("{}{id}", r.key_prefix())))
    .collect();
    let flaky = Flaky::new(&mock);
    r.set_credential_provider(flaky.clone());
    let stall = |i: usize| *flaky.stall_revoke_of.lock().unwrap() = Some(h[i].clone());

    // Cut at the second, then the fourth, then the second again: every
    // other key is gone, so the third sweep is done.
    stall(1);
    assert!(!r.service_credentials().await.unwrap().swept);
    stall(3);
    assert!(!r.service_credentials().await.unwrap().swept);
    assert!(mock_key(&mock, &h[2]).deleted);
    stall(1);
    assert!(r.service_credentials().await.unwrap().swept);
    assert!(mock_key(&mock, &h[0]).deleted);
}

/// A disable OpenRouter doesn't answer is tried again after a while, not
/// on every pass, so the rest of the housekeeping isn't held up by it;
/// another key that finishes meanwhile is disabled at once.
#[tokio::test]
async fn an_unanswered_disable_waits_before_it_is_tried_again() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = Requester::open(dir.path()).unwrap();
    r.set_key_limits(
        Duration::from_secs(10),
        Duration::from_secs(1),
        Duration::from_secs(60),
    );
    r.set_key_disable_limit(Duration::from_millis(500));
    r.set_key_disable_backoff(Duration::from_secs(2));
    let (_, h1) = live_key_as(
        &r,
        &mock,
        "ended-b1",
        "019a7a3e-5c00-7000-8000-0000000e2001",
    );
    let flaky = Flaky::new(&mock);
    flaky.stall_before_disable.store(true, Ordering::SeqCst);
    r.set_credential_provider(flaky.clone());

    r.service_credentials().await.unwrap();
    assert_eq!(flaky.disables.load(Ordering::SeqCst), 1);
    // At once again: the disable waits, the rest goes on (the sweep).
    flaky.stall_before_disable.store(false, Ordering::SeqCst);
    let report = r.service_credentials().await.unwrap();
    assert!(report.swept, "{:?}", report.errors);
    assert_eq!(flaky.disables.load(Ordering::SeqCst), 1, "waits");
    assert!(!mock_key(&mock, &h1).disabled);
    // A key that finishes meanwhile: disabled at once.
    let (_, h2) = live_key_as(
        &r,
        &mock,
        "ended-b2",
        "019a7a3e-5c00-7000-8000-0000000e2002",
    );
    r.service_credentials().await.unwrap();
    assert!(mock_key(&mock, &h2).disabled);
    assert!(!mock_key(&mock, &h1).disabled);
    // After the wait, tried again.
    tokio::time::sleep(Duration::from_millis(2200)).await;
    r.service_credentials().await.unwrap();
    assert!(mock_key(&mock, &h1).disabled);
}

/// A disable whose connection keeps being reset while OpenRouter answers
/// reads: it counts as failing, and past the settle time the key is
/// deleted without being disabled, so it isn't left live for good.
#[tokio::test]
async fn a_disable_reset_every_time_falls_back_to_a_delete() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = Requester::open(dir.path()).unwrap();
    r.set_key_disable_backoff(Duration::ZERO);
    // Long enough that the first pass can't reach it on a loaded machine;
    // the second pass runs with it shortened instead of sleeping it out.
    r.set_usage_settle(Duration::from_secs(60));
    let (id, h) = live_key(&r, &mock, "ended-d1");
    let flaky = Flaky::new(&mock);
    *flaky.drop_disable_of.lock().unwrap() = Some(h.clone());
    r.set_credential_provider(flaky.clone());

    r.service_credentials().await.unwrap();
    let e = ledger_row(&r, &id);
    assert!(e.disable_failed_ms.is_some(), "{e:?}");
    assert!(!mock_key(&mock, &h).deleted);
    // Past the settle time: the next pass deletes it.
    r.set_usage_settle(Duration::ZERO);
    r.service_credentials().await.unwrap();
    assert!(mock_key(&mock, &h).deleted);
    assert_eq!(ledger_row(&r, &id).state, "deleted");
}

/// A key whose disable couldn't connect is tried again as soon as
/// OpenRouter answers any call, not after its whole wait; and once it is
/// disabled, nothing waits for it any more.
#[tokio::test]
async fn an_unreachable_disable_is_retried_once_openrouter_answers() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = Requester::open(dir.path()).unwrap();
    r.set_key_disable_backoff(Duration::from_secs(60));
    let (_, h1) = live_key_as(
        &r,
        &mock,
        "ended-u1",
        "019a7a3e-5c00-7000-8000-0000000e3001",
    );
    let flaky = Flaky::new(&mock);
    flaky.unreachable.store(true, Ordering::SeqCst);
    r.set_credential_provider(flaky.clone());
    r.service_credentials().await.unwrap();
    assert!(r.next_disable_retry(tokio::time::Instant::now()).is_some());

    // Back; a new key finishes, and its disable gets an answer.
    flaky.unreachable.store(false, Ordering::SeqCst);
    let (_, h2) = live_key_as(
        &r,
        &mock,
        "ended-u2",
        "019a7a3e-5c00-7000-8000-0000000e3002",
    );
    r.service_credentials().await.unwrap();
    assert!(mock_key(&mock, &h2).disabled);
    // The first one no longer waits its minute.
    r.service_credentials().await.unwrap();
    assert!(mock_key(&mock, &h1).disabled);
    assert!(
        r.next_disable_retry(tokio::time::Instant::now()).is_none(),
        "nothing left waiting"
    );
}

/// A newly finished key is tried before keys whose disable got no answer:
/// one that hangs again doesn't stop the pass before the new one.
#[tokio::test]
async fn a_new_key_is_disabled_before_a_hung_one_is_tried_again() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = Requester::open(dir.path()).unwrap();
    r.set_key_limits(
        Duration::from_secs(10),
        Duration::from_secs(1),
        Duration::from_secs(60),
    );
    r.set_key_disable_limit(Duration::from_millis(500));
    // Due again at once.
    r.set_key_disable_backoff(Duration::ZERO);
    // First in ledger order.
    let (_, hung) = live_key_as(
        &r,
        &mock,
        "ended-h1",
        "019a7a3e-5c00-7000-8000-0000000e4001",
    );
    let flaky = Flaky::new(&mock);
    *flaky.stall_disable_of.lock().unwrap() = Some(hung.clone());
    r.set_credential_provider(flaky.clone());
    r.service_credentials().await.unwrap();
    assert!(!mock_key(&mock, &hung).disabled);

    let (_, new) = live_key_as(
        &r,
        &mock,
        "ended-h2",
        "019a7a3e-5c00-7000-8000-0000000e4002",
    );
    r.service_credentials().await.unwrap();
    assert!(mock_key(&mock, &new).disabled, "the new key first");
    assert!(!mock_key(&mock, &hung).disabled);
}

/// A requester over the mock, keys deleted `settle` after their disable
/// at the latest (B's figure aside), with no booking lag. A figure counts
/// as settled at its first read after the disable: the wait for it to
/// stand has its own tests (`mode2_own_caps`).
fn settling_requester(dir: &std::path::Path, mock: &MockOpenRouter, settle: Duration) -> Requester {
    let mut r = Requester::open(dir).unwrap();
    r.set_credential_provider(Arc::new(
        OpenRouterProvider::new(&mock.base_url, Secret::new(MGMT_KEY)).unwrap(),
    ));
    r.set_usage_settle(settle);
    r.set_usage_settle_min(Duration::ZERO);
    r.set_renewal_settle(Duration::ZERO, Duration::ZERO, Duration::from_secs(3600));
    r
}

/// [`live_key`] for a task whose final usage record from B says it cost
/// `cost` (`source`: `provider_reported` or `computed`), with that much
/// spent on the key at OpenRouter but not booked yet.
fn spent_key(
    r: &Requester,
    mock: &MockOpenRouter,
    local_id: &str,
    cost: &str,
    source: &str,
) -> (String, String) {
    let (id, h) = live_key(r, mock, local_id);
    final_record(r, local_id, cost, source, 1);
    mock.state
        .keys
        .lock()
        .unwrap()
        .get_mut(&h)
        .unwrap()
        .unbooked = cost.parse().unwrap();
    (id, h)
}

/// #308: OpenRouter books a key's spend later than the settle time. A key
/// whose task has B's provider-reported final record is kept, disabled,
/// until the booked figure reaches it, then deleted with the full figure
/// noted; not deleted at the settle time with nothing booked (which noted
/// $0, written as 0.000000000001).
#[tokio::test]
async fn a_key_is_kept_past_the_settle_time_until_its_reported_spend_is_booked() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = settling_requester(dir.path(), &mock, Duration::from_millis(200));
    let (id, h) = spent_key(&r, &mock, "ended-308", "0.0001941", "provider_reported");

    r.service_credentials().await.unwrap();
    let e = ledger_row(&r, &id);
    assert!(e.disabled_ms.is_some(), "{e:?}");
    // Nothing booked yet reads as nothing, not as a picodollar.
    assert_eq!(e.usage_usd.as_deref(), Some("0"));

    // Past the settle time, still nothing booked: kept.
    tokio::time::sleep(Duration::from_millis(300)).await;
    r.service_credentials().await.unwrap();
    let e = ledger_row(&r, &id);
    assert_ne!(e.state, "deleted", "{e:?}");
    assert!(!mock_key(&mock, &h).deleted);

    // Booked: deleted, the full figure noted.
    mock.state.book();
    r.service_credentials().await.unwrap();
    let e = ledger_row(&r, &id);
    assert_eq!(e.state, "deleted", "{e:?}");
    assert_eq!(e.usage_usd.as_deref(), Some("0.0001941"));
    assert!(mock_key(&mock, &h).deleted);
}

/// #308: the wait for a provider-reported figure is bounded: a key whose
/// spend is never booked in full is deleted once the longest wait is up,
/// with what was booked. A computed figure (an estimate, often above what
/// was billed) is not waited for past the settle time.
#[tokio::test]
async fn a_key_whose_spend_is_never_booked_is_deleted_in_the_end() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = settling_requester(dir.path(), &mock, Duration::from_millis(200));
    // Kept while the longest wait hasn't run out (an hour: no machine is
    // that slow), then deleted once it has (zero). No upper bound on how
    // long any step takes.
    r.set_usage_settle_max(Duration::from_secs(3600));
    let (id, h) = spent_key(&r, &mock, "ended-308b", "0.0001941", "provider_reported");
    r.service_credentials().await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    r.service_credentials().await.unwrap();
    assert_ne!(ledger_row(&r, &id).state, "deleted");
    r.set_usage_settle_max(Duration::ZERO);
    r.service_credentials().await.unwrap();
    let e = ledger_row(&r, &id);
    assert_eq!(e.state, "deleted", "{e:?}");
    assert_eq!(e.usage_usd.as_deref(), Some("0"));
    assert!(mock_key(&mock, &h).deleted);

    let dir = tempfile::tempdir().unwrap();
    let mut r = settling_requester(dir.path(), &mock, Duration::from_millis(200));
    let (id, h) = spent_key(&r, &mock, "ended-308c", "0.01", "computed");
    r.service_credentials().await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    r.service_credentials().await.unwrap();
    assert_eq!(ledger_row(&r, &id).state, "deleted");
    assert!(mock_key(&mock, &h).deleted);
}

/// #308: OpenRouter's key reads are eventually consistent (spike 6: a
/// later read can show less than an earlier one). A key's noted figure
/// never goes down, so a stale read after the booked one can't undo it.
#[tokio::test]
async fn a_stale_read_never_lowers_the_noted_spend() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = settling_requester(dir.path(), &mock, Duration::from_millis(400));
    // Not deleted on the booked figure alone (the booking lag).
    r.set_usage_settle_min(Duration::from_secs(3600));
    let (id, h) = spent_key(&r, &mock, "ended-308d", "0.0001941", "provider_reported");
    mock.state.book();
    r.service_credentials().await.unwrap();
    assert_eq!(ledger_row(&r, &id).usage_usd.as_deref(), Some("0.0001941"));
    *mock.state.stale_reads.lock().unwrap() = true;
    tokio::time::sleep(Duration::from_millis(500)).await;
    r.service_credentials().await.unwrap();
    let e = ledger_row(&r, &id);
    assert_eq!(e.state, "deleted", "{e:?}");
    assert_eq!(e.usage_usd.as_deref(), Some("0.0001941"));
    assert!(mock_key(&mock, &h).deleted);
}

/// B's final usage record for task `local_id`: `cost` over `turns` calls.
fn final_record(r: &Requester, local_id: &str, cost: &str, source: &str, turns: u64) {
    let mut t = r.store().task(local_id).unwrap().unwrap();
    t.state = Some(batonly_client::model::TaskState::Completed);
    t.usage = Some(
        serde_json::from_value(serde_json::json!({
            "seq": 1, "is_final": true, "wall_clock_s": 5, "turns": turns,
            "cost_usd": cost, "cost_source": source
        }))
        .unwrap(),
    );
    t.version += 1;
    t.refresh_status();
    assert!(r.store().put_task(&t).unwrap());
}

/// B's proxy rounds each call's cost up to the picodollar before adding
/// them up, and OpenRouter books the exact sum: a few picodollars short
/// still counts as booked, so the key isn't kept for the longest wait.
#[tokio::test]
async fn a_figure_short_by_b_s_rounding_counts_as_booked() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = settling_requester(dir.path(), &mock, Duration::from_millis(200));
    r.set_usage_settle_max(Duration::from_secs(3600));
    let (id, h) = live_key(&r, &mock, "ended-308e");
    final_record(&r, "ended-308e", "0.000093000002", "provider_reported", 2);
    mock.state.keys.lock().unwrap().get_mut(&h).unwrap().usage = 0.000_093;
    r.service_credentials().await.unwrap();
    let e = ledger_row(&r, &id);
    assert_eq!(e.state, "deleted", "{e:?}");
    assert_eq!(e.usage_usd.as_deref(), Some("0.000093"));
    assert!(mock_key(&mock, &h).deleted);
}

/// Under BYOK OpenRouter books its fee as `usage` and the provider's
/// charge as `byok_usage`; B's proxy counts both. Their sum reaches B's
/// figure, so the key goes at once, both noted.
#[tokio::test]
async fn byok_spend_counts_toward_the_booked_figure() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = settling_requester(dir.path(), &mock, Duration::from_millis(200));
    r.set_usage_settle_max(Duration::from_secs(3600));
    let (id, h) = live_key(&r, &mock, "ended-308f");
    final_record(&r, "ended-308f", "0.0001941", "provider_reported", 1);
    {
        let mut keys = mock.state.keys.lock().unwrap();
        let k = keys.get_mut(&h).unwrap();
        k.usage = 0.00001;
        k.byok_usage = 0.000_184_1;
    }
    r.service_credentials().await.unwrap();
    let e = ledger_row(&r, &id);
    assert_eq!(e.state, "deleted", "{e:?}");
    assert_eq!(e.usage_usd.as_deref(), Some("0.0001941"));
}

/// A key replaced by a renewal while its task runs has no final record to
/// be checked against: it is kept past the settle time, so once the task
/// ends B's total is checked against every key's booked figure, and both
/// go then.
#[tokio::test]
async fn a_replaced_key_is_kept_for_its_task_s_final_record() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = settling_requester(dir.path(), &mock, Duration::from_millis(200));
    r.set_usage_settle_max(Duration::from_secs(3600));
    task_in(&r, "running-308", "TASK_STATE_WORKING");
    let old_id = "019a7a3e-5c00-7000-8000-0000000f3081";
    let old_h = mock
        .state
        .insert_with(&format!("{}{old_id}", r.key_prefix()), None, false);
    let mut e = entry(&r, old_id, Some(old_h.clone()), "released", 0);
    e.local_id = "running-308".into();
    row(&r, &e);
    mock.state
        .keys
        .lock()
        .unwrap()
        .get_mut(&old_h)
        .unwrap()
        .unbooked = 0.0001;

    r.service_credentials().await.unwrap();
    assert!(ledger_row(&r, old_id).disabled_ms.is_some());
    tokio::time::sleep(Duration::from_millis(300)).await;
    r.service_credentials().await.unwrap();
    assert_ne!(
        ledger_row(&r, old_id).state,
        "deleted",
        "kept while the task runs"
    );

    // The task ends on its second key; B's total covers both.
    let new_id = "019a7a3e-5c00-7000-8000-0000000f3082";
    let new_h = mock
        .state
        .insert_with(&format!("{}{new_id}", r.key_prefix()), None, false);
    let mut e = entry(&r, new_id, Some(new_h.clone()), "released", 0);
    e.local_id = "running-308".into();
    row(&r, &e);
    mock.state
        .keys
        .lock()
        .unwrap()
        .get_mut(&new_h)
        .unwrap()
        .unbooked = 0.0002;
    final_record(&r, "running-308", "0.0003", "provider_reported", 2);
    r.service_credentials().await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    r.service_credentials().await.unwrap();
    assert_ne!(ledger_row(&r, new_id).state, "deleted", "not booked yet");
    assert_ne!(ledger_row(&r, old_id).state, "deleted", "not booked yet");
    mock.state.book();
    // Each key reads its own figure in turn: a second pass for the first.
    r.service_credentials().await.unwrap();
    r.service_credentials().await.unwrap();
    for (id, h, fig) in [(old_id, &old_h, "0.0001"), (new_id, &new_h, "0.0002")] {
        let e = ledger_row(&r, id);
        assert_eq!(e.state, "deleted", "{e:?}");
        assert_eq!(e.usage_usd.as_deref(), Some(fig));
        assert!(mock_key(&mock, h).deleted);
    }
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

fn mint_request(id: &str) -> MintRequest {
    MintRequest {
        name: format!("batonly-test-{id}"),
        limit_usd: "0.5".parse().unwrap(),
        expires_at: batonly_core::types::Timestamp::now().plus_seconds(3600),
    }
}

/// Every key A mints, first or a renewal, asks OpenRouter to count BYOK
/// spend (the account's own provider keys) against its limit; the mock
/// refuses a mint that doesn't ask.
#[tokio::test]
async fn every_minted_key_counts_byok_spend_in_its_limit() {
    let mock = MockOpenRouter::start().await;
    let p = provider_at(&mock.base_url);
    let first = p.mint(&mint_request("first")).await.unwrap();
    let renewed = p.renew(&mint_request("renewed")).await.unwrap();
    for h in [&first.handle, &renewed.handle] {
        let k = mock_key(&mock, h);
        assert!(k.include_byok_in_limit, "{}", k.name);
        assert!(!k.deleted);
    }
}

/// A key OpenRouter says doesn't count BYOK spend in its limit is deleted
/// at once and never handed out.
#[tokio::test]
async fn a_key_that_ignores_byok_spend_is_deleted_not_used() {
    let mock = MockOpenRouter::start().await;
    *mock.state.byok_flag_answer.lock().unwrap() = Some(false);
    let p = provider_at(&mock.base_url);
    let e = p.mint(&mint_request("ignored")).await.unwrap_err();
    assert!(e.to_string().contains("BYOK"), "{e}");
    let all = mock.state.all();
    assert_eq!(all.len(), 1);
    assert!(all[0].deleted, "the key was left live");
    assert!(mock.state.live().is_empty());
}
