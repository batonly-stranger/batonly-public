//! "Test key" (`credentials::management_key::check_key`) against a mock
//! OpenRouter: no network, no real keys.

#![allow(clippy::missing_panics_doc)]

use std::sync::Arc;

use batonly_client::credentials::management_key::{
    FileKeyStore, KeyCheckError, ManagementKey, ManagementKeyStore, check_key, sees_keys,
};
use batonly_client::credentials::mock::{MGMT_KEY, MockOpenRouter, OTHER_MGMT_KEY};
use batonly_client::credentials::{CredentialProvider, OpenRouterProvider};
use batonly_client::requester::{LedgerEntry, Requester};
use serde_json::json;

fn key(text: &str) -> ManagementKey {
    ManagementKey::parse(text).unwrap()
}

#[tokio::test]
async fn a_working_management_key_passes_and_nothing_is_minted() {
    let mock = MockOpenRouter::start().await;
    let ok = check_key(&mock.base_url, &key(MGMT_KEY)).await.unwrap();
    // The mock's management key has no limit of its own.
    assert_eq!((ok.limit_usd, ok.limit_remaining_usd), (None, None));
    assert!(mock.state.all().is_empty(), "the check only reads");

    // The key as the app stores it.
    let dir = tempfile::tempdir().unwrap();
    let store = FileKeyStore::new(dir.path().join("openrouter-mgmt"));
    store.set(&key(MGMT_KEY)).unwrap();
    let stored = store.get().unwrap().unwrap();
    assert!(check_key(&mock.base_url, &stored).await.is_ok());
}

/// What firmly limits what the account can be charged comes with the
/// check: the workspace budget from the key's own record, the balance from
/// a second read. Neither changes anything at OpenRouter.
#[tokio::test]
async fn the_check_reads_the_workspace_budget_and_the_balance() {
    use batonly_client::credentials::management_key::{AutoTopup, WorkspaceBudget};
    let mock = MockOpenRouter::start().await;
    // Nothing on offer: no budgets list, no credits page. Not an error.
    let ok = check_key(&mock.base_url, &key(MGMT_KEY)).await.unwrap();
    assert_eq!(ok.workspace_budget, WorkspaceBudget::NotAvailable);
    assert_eq!(ok.balance_usd, None);
    assert_eq!(ok.auto_topup, AutoTopup::Unknown);
    assert_eq!(*mock.state.credits_asked.lock().unwrap(), 1);

    // Budgets listed, none for the workspace; $20.50 of credit left.
    *mock.state.budgets.lock().unwrap() = Some(json!([]));
    *mock.state.credits.lock().unwrap() = Some((25.0, 4.5));
    let ok = check_key(&mock.base_url, &key(MGMT_KEY)).await.unwrap();
    assert_eq!(ok.workspace_budget, WorkspaceBudget::None);
    assert_eq!(ok.balance_usd.unwrap().to_string(), "20.5");

    // A daily workspace budget of $2.
    *mock.state.budgets.lock().unwrap() = Some(json!([
        {"scope": "workspace", "limit_usd": 2, "reset_interval": "daily"},
    ]));
    let ok = check_key(&mock.base_url, &key(MGMT_KEY)).await.unwrap();
    assert_eq!(
        ok.workspace_budget,
        WorkspaceBudget::Set {
            limit_usd: Some("2".parse().unwrap()),
            reset: Some("daily".into()),
        }
    );
    assert_eq!(
        serde_json::to_value(&ok).unwrap(),
        json!({
            "limit_usd": null,
            "limit_remaining_usd": null,
            "expires_at": null,
            "kind_unknown": false,
            "workspace_budget": {"state": "set", "limit_usd": "2", "reset": "daily"},
            "balance_usd": "20.5",
            "auto_topup": "unknown",
        })
    );
    assert!(mock.state.all().is_empty(), "the check only reads");
}

/// A key that doesn't pass is not asked about further, and credit figures
/// that are slow to come leave the balance unknown without failing the
/// check.
#[tokio::test]
async fn the_balance_is_read_only_for_a_key_that_works_and_never_fails_the_check() {
    let mock = MockOpenRouter::start().await;
    *mock.state.credits.lock().unwrap() = Some((25.0, 4.5));
    let e = check_key(&mock.base_url, &key("sk-or-v1-nobody-knows-this-one"))
        .await
        .unwrap_err();
    assert_eq!(e, KeyCheckError::Invalid);
    assert_eq!(*mock.state.credits_asked.lock().unwrap(), 0);

    *mock.state.credits_delay.lock().unwrap() = std::time::Duration::from_secs(30);
    let t = std::time::Instant::now();
    let ok = check_key(&mock.base_url, &key(MGMT_KEY)).await.unwrap();
    assert_eq!(ok.balance_usd, None);
    assert!(
        t.elapsed() < std::time::Duration::from_secs(15),
        "{:?}",
        t.elapsed()
    );
}

#[tokio::test]
async fn a_limit_and_what_is_left_of_it_are_reported() {
    let mock = MockOpenRouter::start().await;
    *mock.state.key_answer.lock().unwrap() = Some((
        200,
        json!({"data": {"is_management_key": true, "limit": 20, "limit_remaining": 7.25}}),
    ));
    let ok = check_key(&mock.base_url, &key(MGMT_KEY)).await.unwrap();
    assert_eq!(ok.limit_usd.unwrap().to_string(), "20");
    assert_eq!(ok.limit_remaining_usd.unwrap().to_string(), "7.25");
}

#[tokio::test]
async fn failures_map_to_codes_that_never_hold_the_key() {
    let mock = MockOpenRouter::start().await;
    let unknown = "sk-or-v1-test-unknown-key-0000";

    // A key OpenRouter doesn't know.
    let e = check_key(&mock.base_url, &key(unknown)).await.unwrap_err();
    assert_eq!(e, KeyCheckError::Invalid);
    assert!(!format!("{e:?} {e}").contains("unknown"));

    // An ordinary API key (here: one the mock minted) works, but can't mint.
    let hash = mock.state.insert("batonly-test-child");
    let child = mock
        .state
        .all()
        .into_iter()
        .find(|k| k.hash == hash)
        .unwrap()
        .key;
    let e = check_key(&mock.base_url, &key(&child)).await.unwrap_err();
    assert_eq!(e, KeyCheckError::NotManagementKey);

    for (status, body, want) in [
        (
            429,
            json!({"error": {"message": "Rate limit exceeded"}}),
            KeyCheckError::RateLimited,
        ),
        (
            401,
            json!({"error": {"message": "API key expired."}}),
            KeyCheckError::Expired,
        ),
        (503, json!(null), KeyCheckError::Provider { status: 503 }),
        (
            402,
            json!({"error": {"message": "Insufficient credits"}}),
            KeyCheckError::OutOfCredit,
        ),
        (
            403,
            json!({"error": {"message": "Key disabled"}}),
            KeyCheckError::Forbidden,
        ),
    ] {
        *mock.state.key_answer.lock().unwrap() = Some((status, body));
        assert_eq!(
            check_key(&mock.base_url, &key(MGMT_KEY)).await.unwrap_err(),
            want
        );
    }
}

#[tokio::test]
async fn an_openrouter_that_cant_be_reached_is_a_network_problem() {
    // A local port nothing listens on.
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let e = check_key(&format!("http://127.0.0.1:{port}/api/v1"), &key(MGMT_KEY))
        .await
        .unwrap_err();
    assert_eq!(e, KeyCheckError::Network);
    assert_eq!(e.code(), "network");
}

/// Plain `http` to another computer: refused before anything is sent.
/// The address is one that would accept the connection if it were made (a
/// local listener, named by a host that isn't "this computer" to the
/// check), and it sees none.
#[tokio::test]
async fn the_key_is_never_sent_over_plain_http_to_another_computer() {
    let listener = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    for base in [
        format!("http://0.0.0.0:{port}/api/v1"),
        "http://openrouter.example/api/v1".to_owned(),
        "ftp://openrouter.ai/api/v1".to_owned(),
        "openrouter.ai/api/v1".to_owned(),
    ] {
        let e = check_key(&base, &key(MGMT_KEY)).await.unwrap_err();
        assert_eq!(e, KeyCheckError::NotSent, "{base}");
        assert_eq!(e.code(), "not_sent");
        let e = sees_keys(&base, &key(MGMT_KEY), &["abc".to_owned()])
            .await
            .unwrap_err();
        assert_eq!(e, KeyCheckError::NotSent, "{base}");
    }
    assert!(
        matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "nothing connected"
    );
}

/// An answer that doesn't say what kind of key it is: accepted, and noted.
#[tokio::test]
async fn a_key_of_unknown_kind_is_accepted_with_a_note() {
    let mock = MockOpenRouter::start().await;
    *mock.state.key_answer.lock().unwrap() = Some((200, json!({"data": {"limit": null}})));
    let ok = check_key(&mock.base_url, &key(MGMT_KEY)).await.unwrap();
    assert!(ok.kind_unknown);
    *mock.state.key_answer.lock().unwrap() = None;
    assert!(
        !check_key(&mock.base_url, &key(MGMT_KEY))
            .await
            .unwrap()
            .kind_unknown
    );
}

/// Before a new management key replaces the old one: can it see the keys
/// of the tasks that are running?
#[tokio::test]
async fn a_key_of_another_account_does_not_see_the_running_keys() {
    use batonly_client::credentials::management_key::RunningKeys;
    let mock = MockOpenRouter::start().await;
    let live = vec![
        mock.state.insert("batonly-test-1"),
        mock.state.insert("batonly-test-2"),
    ];
    let seen = |seen, unseen, unchecked| RunningKeys {
        seen,
        unseen,
        unchecked,
    };
    assert_eq!(
        sees_keys(&mock.base_url, &key(MGMT_KEY), &live)
            .await
            .unwrap(),
        seen(2, 0, 0)
    );
    // OpenRouter accepts the other account's key, as a management key...
    assert!(
        check_key(&mock.base_url, &key(OTHER_MGMT_KEY))
            .await
            .is_ok()
    );
    // ...but it manages none of these.
    assert_eq!(
        sees_keys(&mock.base_url, &key(OTHER_MGMT_KEY), &live)
            .await
            .unwrap(),
        seen(0, 2, 0)
    );
    // No running keys: nothing to see, nothing asked.
    assert_eq!(
        sees_keys(&mock.base_url, &key(OTHER_MGMT_KEY), &[])
            .await
            .unwrap(),
        seen(0, 0, 0)
    );
    // Only read: nothing was disabled or deleted.
    assert!(mock.state.live().iter().all(|k| !k.disabled));
    assert_eq!(mock.state.live().len(), 2);

    // Review R3-m2: every key is asked about, not only until one is seen.
    // A key that sees some of them (the newest is another account's, or
    // was deleted on openrouter.ai) is told how many it can't.
    let mut some_gone = vec!["0000000000deleted".to_owned()];
    some_gone.extend(live.clone());
    assert_eq!(
        sees_keys(&mock.base_url, &key(MGMT_KEY), &some_gone)
            .await
            .unwrap(),
        seen(2, 1, 0)
    );
    // A busy user's 25 keys are all asked about (several at a time).
    let many: Vec<String> = (0..25).map(|n| format!("nokey{n}")).collect();
    assert_eq!(
        sees_keys(&mock.base_url, &key(MGMT_KEY), &many)
            .await
            .unwrap(),
        seen(0, 25, 0)
    );
    // Beyond the bound, the rest are reported, never assumed.
    let lots: Vec<String> = (0..203).map(|n| format!("nokey{n}")).collect();
    assert_eq!(
        sees_keys(&mock.base_url, &key(MGMT_KEY), &lots)
            .await
            .unwrap(),
        seen(0, 200, 3)
    );
}

/// Review R2-m4: an HTTP answer to the running-keys check is an answer
/// about the key, not a check that couldn't be made. Only the network, a
/// 429 and a 5xx are inconclusive.
#[tokio::test]
async fn an_answer_to_the_running_keys_check_is_not_inconclusive() {
    let mock = MockOpenRouter::start().await;
    let live = vec![mock.state.insert("batonly-test-1")];
    for (status, want, inconclusive) in [
        (403, KeyCheckError::Forbidden, false),
        (401, KeyCheckError::Invalid, false),
        (402, KeyCheckError::OutOfCredit, false),
        (400, KeyCheckError::Provider { status: 400 }, false),
        (429, KeyCheckError::RateLimited, true),
        (503, KeyCheckError::Provider { status: 503 }, true),
    ] {
        *mock.state.read_answer.lock().unwrap() =
            Some((status, json!({"error": {"message": "no"}})));
        let e = sees_keys(&mock.base_url, &key(MGMT_KEY), &live)
            .await
            .unwrap_err();
        assert_eq!(e, want, "HTTP {status}");
        assert_eq!(e.inconclusive(), inconclusive, "HTTP {status}");
    }
    // A handle that could never be one isn't put into a URL.
    *mock.state.read_answer.lock().unwrap() = None;
    let e = sees_keys(&mock.base_url, &key(MGMT_KEY), &["../key".to_owned()])
        .await
        .unwrap_err();
    assert_eq!(e, KeyCheckError::NotSent);
}

fn now_ms() -> u64 {
    u64::try_from(batonly_core::types::Timestamp::now().unix_millis()).unwrap()
}

/// A finished task's key, live at the mock, in the ledger as minted by
/// `minted_by`. Returns (ledger ID, handle).
fn finished_key(r: &Requester, mock: &MockOpenRouter, n: u8, minted_by: &str) -> (String, String) {
    let id = format!("019a7a3e-5c00-7000-8000-0000000a00{n:02}");
    let name = format!("{}{id}", r.key_prefix());
    let handle = mock.state.insert(&name);
    let e = LedgerEntry {
        credential_id: id.clone(),
        name,
        handle: Some(handle.clone()),
        local_id: format!("never-sent-{id}"),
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
        minted_by: Some(minted_by.to_owned()),
        limit_usd: Some("0.5".into()),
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
    (id, handle)
}

fn row(r: &Requester, id: &str) -> LedgerEntry {
    r.ledger()
        .unwrap()
        .into_iter()
        .find(|e| e.credential_id == id)
        .unwrap()
}

/// M1 of the review: A changes the management key to one of another
/// account while a task's key is live. To the new key that key is "not
/// found", which for a delete or disable means "already gone". It must
/// not be recorded as disabled or deleted: it is live, and can spend, in
/// the old account. With the old key back, it is switched off as usual.
#[tokio::test]
async fn a_404_after_the_management_key_changed_is_not_recorded_as_gone() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = Requester::open(dir.path()).unwrap();
    let provider =
        |k: &str| Arc::new(OpenRouterProvider::new(&mock.base_url, key(k).to_secret()).unwrap());
    let first = provider(MGMT_KEY);
    let (id, handle) = finished_key(&r, &mock, 1, &first.fingerprint().unwrap());
    assert_eq!(
        Requester::live_key_handles(r.store()).unwrap(),
        std::slice::from_ref(&handle)
    );

    // The management key is now another account's.
    r.set_credential_provider(provider(OTHER_MGMT_KEY));
    for _ in 0..3 {
        r.service_credentials().await.unwrap();
    }
    let at_mock = |h: &str| mock.state.all().into_iter().find(|k| k.hash == h).unwrap();
    assert!(
        !at_mock(&handle).disabled,
        "still live in the first account"
    );
    assert!(!at_mock(&handle).deleted);
    let e = row(&r, &id);
    assert_eq!(e.state, "released", "not recorded as deleted: {e:?}");
    assert_eq!(e.disabled_ms, None, "not recorded as disabled: {e:?}");
    assert_eq!(
        Requester::live_key_handles(r.store()).unwrap(),
        std::slice::from_ref(&handle)
    );

    // The first account's key again: the finished key (of a task that was
    // never sent, so it has nothing to settle) is deleted there, for real.
    r.set_credential_provider(first);
    r.service_credentials().await.unwrap();
    assert!(at_mock(&handle).deleted);
    assert_eq!(row(&r, &id).state, "deleted");
    assert_eq!(
        Requester::live_key_handles(r.store()).unwrap(),
        Vec::<String>::new()
    );
}

/// The same key file rewritten with the same account's new key (the key
/// was only rotated): the running keys are its own, handled as before.
#[tokio::test]
async fn a_rotated_key_of_the_same_account_still_manages_the_running_keys() {
    let mock = MockOpenRouter::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = Requester::open(dir.path()).unwrap();
    // Minted by a key with another fingerprint, which this one can see.
    let (id, handle) = finished_key(&r, &mock, 2, "0123456789abcdef");
    r.set_credential_provider(Arc::new(
        OpenRouterProvider::new(&mock.base_url, key(MGMT_KEY).to_secret()).unwrap(),
    ));
    r.service_credentials().await.unwrap();
    assert!(
        mock.state
            .all()
            .into_iter()
            .any(|k| k.hash == handle && k.deleted)
    );
    assert_eq!(row(&r, &id).state, "deleted");
}
