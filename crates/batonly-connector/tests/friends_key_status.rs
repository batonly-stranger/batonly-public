//! C16 part 4 (Randy, 1658): the daemon's wiring of the owner's key state,
//! end to end against the OpenRouter stand-in. A friend's card refused on
//! the owner's key shows in the status warnings (`status_warnings`, as
//! `daemon::status` reads them, through `FriendsCheck::key_failed`), and a
//! later answer on a friend's card takes the warning away.

use std::sync::Arc;

use batonly_client::credentials::mock::MockOpenRouter;
use batonly_connector::daemon::config::HermesModel;
use batonly_connector::daemon::friends_check::{FriendsCheck, status_warnings, warnings};
use batonly_connector::mode2::{
    Mode1Metering, bind_mode1_with_tools, mode1_prices, mode1_upstream,
};
use batonly_connector::orchestrator::friends_key::FRIENDS_KEY_FAILED;
use batonly_core::friends::{FIRST_MODEL, SECOND_MODEL};
use serde_json::{Value, json};

#[allow(clippy::unnecessary_wraps)] // the reader's shape
fn us() -> Option<String> {
    Some("US".into())
}

/// A friend's call through the proxy: its status.
async fn chat(base: &str, token: &str) -> u16 {
    use http_body_util::BodyExt as _;
    let client: hyper_util::client::legacy::Client<_, http_body_util::Full<bytes::Bytes>> =
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build_http();
    let body = json!({"model": FIRST_MODEL.id, "messages": [{"role": "user", "content": "hi"}]});
    let req = hyper::Request::post(format!("{base}/chat/completions"))
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(http_body_util::Full::new(bytes::Bytes::from(
            body.to_string(),
        )))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    let status = resp.status().as_u16();
    let _ = resp.into_body().collect().await.unwrap();
    status
}

fn friends_card(task_id: &str) -> batonly_proxy::SessionParams {
    use batonly_core::grant::Caps;
    use batonly_core::types::DeviceId;
    use batonly_proxy::{Credential, Secret, SessionParams, TaskRef};
    use ed25519_dalek::SigningKey;
    SessionParams {
        task: TaskRef {
            requester: DeviceId::from_verifying_key(
                &SigningKey::from_bytes(&[9; 32]).verifying_key(),
            ),
            grant_id: "019a7a3e-4000-7000-8000-000000000001".parse().unwrap(),
            task_id: task_id.into(),
            context_id: "019a7a3e-5c00-7000-8000-0000000000c1".into(),
            attempt: 1,
        },
        // Ignored for the owner's key (`Payer::Provider`).
        credential: Credential {
            api_key: Secret::new("unused"),
            expires_at: None,
        },
        payer: batonly_proxy::Payer::Provider,
        caps: Caps {
            spend_usd: Some("0.50".parse().unwrap()),
            ..Caps::default()
        },
        started_at: None,
        signer: SigningKey::from_bytes(&[7; 32]),
        prior: batonly_proxy::UsageTotals::default(),
        prior_seq: 0,
        upstream_base_url: None,
        model: None,
        end_on_byok: false,
        starter: false,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_key_shows_in_the_status_warnings_until_it_answers() {
    let mock = MockOpenRouter::start().await;
    *mock.state.more_models.lock().unwrap() =
        vec![FIRST_MODEL.id.to_owned(), SECOND_MODEL.id.to_owned()];
    let hash = mock.state.insert("owner-key");
    let key = mock.state.keys.lock().unwrap()[&hash].key.clone();
    let dir = tempfile::tempdir().unwrap();
    let key_file = dir.path().join("model-key");
    batonly_connector::starter_key::write_model_key(&key_file, &key).unwrap();
    let model = HermesModel {
        provider: "openrouter".into(),
        model: FIRST_MODEL.id.to_owned(),
        base_url: Some(mock.base_url.clone()),
        api_key_env: None,
        api_key_file: Some(key_file),
        friends: true,
    };
    let (upstream, key) = mode1_upstream(&model).unwrap();
    let (proxy, endpoint) = bind_mode1_with_tools(
        &model.model,
        upstream,
        key,
        Some(Mode1Metering {
            prices: mode1_prices(&model),
            connector_dir: dir.path().to_owned(),
            friends: true,
        }),
        Vec::new(),
    )
    .await
    .unwrap();
    let proxy = Arc::new(proxy);
    let check = Arc::new(FriendsCheck::new(Arc::clone(&proxy), us, true));
    let c = Arc::clone(&check);
    let got = tokio::task::spawn_blocking(move || c.check_again_blocking())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got["route_set"], true, "{got}");
    assert_eq!(status_warnings(Some(&check)), Vec::<Value>::new());

    let (session, _events) = proxy.start_session(friends_card("tsk_friend")).unwrap();
    let base = proxy.base_url();
    let token = endpoint.profile_token.expose();

    // The owner's key is disabled at OpenRouter: the friend's call is
    // refused, and the owner is warned with the cause.
    mock.state
        .keys
        .lock()
        .unwrap()
        .get_mut(&hash)
        .unwrap()
        .disabled = true;
    assert_eq!(chat(&base, token).await, 401);
    assert_eq!(
        status_warnings(Some(&check)),
        vec![json!({"code": FRIENDS_KEY_FAILED,
            "params": {"cause": "revoked", "status": 401}})]
    );

    // The key answers again: the warning goes.
    mock.state
        .keys
        .lock()
        .unwrap()
        .get_mut(&hash)
        .unwrap()
        .disabled = false;
    assert_eq!(chat(&base, token).await, 200);
    assert_eq!(status_warnings(Some(&check)), Vec::<Value>::new());

    // Not stopped: its final record would wait on the stand-in's cost
    // lookups, which say nothing here.
    drop(session);
}

/// OpenRouter's answer to a call on a key whose limit is spent, in the
/// shape Tess's run got it (16 Dec, `chat/completions`, Claude Haiku 5.5):
/// HTTP 403, `error` with `code`, `message` and `metadata`, the metadata
/// fields `limit_source` (`"openrouter_key_limit"`), `limit_usd`,
/// `manage_url`, `remedy_hint`, `resets_at`, `scope` (`"key_limit"`) and
/// `spend_usd`. No key, no key hash; the amounts and texts are placeholders.
fn key_limit_403() -> Value {
    json!({"error": {
        "code": 403,
        "message": "Key limit exceeded (total limit). Manage it using https://openrouter.ai/workspaces/default/keys/<hash>",
        "metadata": {
            "limit_source": "openrouter_key_limit",
            "limit_usd": 0.01,
            "manage_url": "https://openrouter.ai/workspaces/default/keys/<hash>",
            "remedy_hint": "<hint>",
            "resets_at": null,
            "scope": "key_limit",
            "spend_usd": 0.01
        }
    }})
}

/// The owner's Mode 1 proxy as `bind_mode1_proxy` makes it for `model`,
/// over the stand-in, with the owner's key `key`.
async fn owner_proxy(
    mock: &MockOpenRouter,
    dir: &std::path::Path,
    key: &str,
    provider: &str,
    friends: bool,
) -> (
    Arc<batonly_proxy::Proxy>,
    batonly_connector::mode2::ProxyEndpoint,
) {
    let key_file = dir.join("model-key");
    batonly_connector::starter_key::write_model_key(&key_file, key).unwrap();
    let model = HermesModel {
        provider: provider.into(),
        model: FIRST_MODEL.id.to_owned(),
        base_url: Some(mock.base_url.clone()),
        api_key_env: None,
        api_key_file: Some(key_file),
        friends,
    };
    let (upstream, key) = mode1_upstream(&model).unwrap();
    let (proxy, endpoint) = bind_mode1_with_tools(
        &model.model,
        upstream,
        key,
        Some(Mode1Metering {
            prices: mode1_prices(&model),
            connector_dir: dir.to_owned(),
            friends,
        }),
        Vec::new(),
    )
    .await
    .unwrap();
    // As `bind_mode1_proxy` says it.
    proxy.set_owner_key_openrouter(model.provider == "openrouter");
    (Arc::new(proxy), endpoint)
}

/// Tess, 16 Dec: an OpenRouter key set up by hand, without `friends = true`,
/// reached its limit. The friend's card got the generic slip and the owner
/// no notice, because only a proxy with the friends' route read the key's
/// refusals. Now every friend's card on an OpenRouter key does: the card
/// is marked for the friend's slip, and the owner's warning names the
/// limit, until the key answers again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_at_its_limit_warns_the_owner_without_the_friends_route() {
    let mock = MockOpenRouter::start().await;
    *mock.state.more_models.lock().unwrap() =
        vec![FIRST_MODEL.id.to_owned(), SECOND_MODEL.id.to_owned()];
    let hash = mock.state.insert("owner-key");
    let key = mock.state.keys.lock().unwrap()[&hash].key.clone();
    let dir = tempfile::tempdir().unwrap();
    let (proxy, endpoint) = owner_proxy(&mock, dir.path(), &key, "openrouter", false).await;
    let (session, mut events) = proxy.start_session(friends_card("tsk_hand_set")).unwrap();
    let base = proxy.base_url();
    let token = endpoint.profile_token.expose();

    *mock.state.chat_refusal.lock().unwrap() = Some((403, key_limit_403()));
    assert_eq!(chat(&base, token).await, 403);
    assert_eq!(
        warnings(None, proxy.friends_key_failed()),
        vec![json!({"code": FRIENDS_KEY_FAILED,
            "params": {"cause": "limit", "status": 403}})]
    );
    // The card's own mark, for the friend's slip.
    let marked = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while let Some(e) = events.recv().await {
            if let batonly_proxy::SessionEvent::FriendsKeyFailed(cause, status) = e {
                return Some((cause.code(), status));
            }
        }
        None
    })
    .await
    .unwrap();
    assert_eq!(marked, Some(("limit", 403)));

    // The limit raised: the next call is answered and the warning goes.
    *mock.state.chat_refusal.lock().unwrap() = None;
    assert_eq!(chat(&base, token).await, 200);
    assert_eq!(
        warnings(None, proxy.friends_key_failed()),
        Vec::<Value>::new()
    );
    drop(session);
}

/// The same refusal from an endpoint that is not OpenRouter's is that
/// endpoint's own: no key cause is read from it, and the turn just fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_endpoints_refusal_is_not_the_owners_key_notice() {
    let mock = MockOpenRouter::start().await;
    let hash = mock.state.insert("owner-key");
    let key = mock.state.keys.lock().unwrap()[&hash].key.clone();
    let dir = tempfile::tempdir().unwrap();
    let (proxy, endpoint) = owner_proxy(&mock, dir.path(), &key, "custom", false).await;
    // A `custom` endpoint has no list price, so its cards carry no spend cap.
    let mut card = friends_card("tsk_custom");
    card.caps.spend_usd = None;
    let (session, _events) = proxy.start_session(card).unwrap();
    *mock.state.chat_refusal.lock().unwrap() = Some((403, key_limit_403()));
    assert_eq!(
        chat(&proxy.base_url(), endpoint.profile_token.expose()).await,
        403
    );
    assert_eq!(proxy.friends_key_failed(), None);
    drop(session);
}

/// A key already at its limit when the friends' route is checked (the
/// start, the hourly refresh, "Check again"): the owner's warning names the
/// limit at once, not only once a friend's card fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_start_check_warns_of_a_key_at_its_limit() {
    let mock = MockOpenRouter::start().await;
    *mock.state.more_models.lock().unwrap() =
        vec![FIRST_MODEL.id.to_owned(), SECOND_MODEL.id.to_owned()];
    let hash = mock.state.insert("owner-key");
    let key = mock.state.keys.lock().unwrap()[&hash].key.clone();
    let dir = tempfile::tempdir().unwrap();
    let (proxy, _endpoint) = owner_proxy(&mock, dir.path(), &key, "openrouter", true).await;
    *mock.state.chat_refusal.lock().unwrap() = Some((403, key_limit_403()));
    let check = Arc::new(FriendsCheck::new(Arc::clone(&proxy), us, true));
    let c = Arc::clone(&check);
    tokio::task::spawn_blocking(move || c.check_again_blocking())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        status_warnings(Some(&check)),
        vec![json!({"code": FRIENDS_KEY_FAILED,
            "params": {"cause": "limit", "status": 403}})]
    );
}
