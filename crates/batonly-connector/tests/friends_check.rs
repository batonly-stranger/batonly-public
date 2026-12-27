//! C16 part 4: "Check again" (`friends.check`) against the OpenRouter
//! stand-in. With no route set the owner is warned; a check reads the lists
//! again and sets one, and the warning goes; a second check within the
//! minimum interval is refused and reads nothing.

use std::sync::Arc;

use batonly_client::credentials::mock::MockOpenRouter;
use batonly_connector::daemon::config::HermesModel;
use batonly_connector::daemon::friends_check::{
    CHECK_EVERY_AT_MOST, CHECK_TOO_SOON, FriendsCheck, ROUTE_UNSET_WARNING, warnings,
};
use batonly_connector::mode2::{
    Mode1Metering, bind_mode1_with_tools, mode1_prices, mode1_upstream,
};
use batonly_core::friends::{FIRST_MODEL, SECOND_MODEL};

#[allow(clippy::unnecessary_wraps)] // the reader's shape
fn us() -> Option<String> {
    Some("US".into())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn check_again_sets_the_route_and_the_warning_goes() {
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
    let proxy = bind_mode1_with_tools(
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
    .unwrap()
    .0;
    let proxy = Arc::new(proxy);
    let check = Arc::new(FriendsCheck::new(Arc::clone(&proxy), us, true));
    // No start check ran: no route, and the owner is warned.
    assert!(check.route_unset());
    let w = warnings(Some(&check), None);
    assert_eq!(w.len(), 1);
    assert_eq!(w[0]["code"], ROUTE_UNSET_WARNING);

    // "Check again", from a thread outside the runtime as the control
    // socket calls it.
    let c = Arc::clone(&check);
    let got = tokio::task::spawn_blocking(move || c.check_again_blocking())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got["route_set"], true, "{got}");
    assert_eq!(
        warnings(Some(&check), None),
        Vec::<serde_json::Value>::new()
    );

    // Again at once: refused, with the wait, and nothing is read.
    let asked = mock.state.chat_models.lock().unwrap().len();
    let c = Arc::clone(&check);
    let (code, params) = tokio::task::spawn_blocking(move || c.check_again_blocking())
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(code, CHECK_TOO_SOON);
    let wait = params["retry_after_s"].as_u64().unwrap();
    assert!(
        wait >= 1 && wait <= CHECK_EVERY_AT_MOST.as_secs(),
        "{params}"
    );
    assert_eq!(mock.state.chat_models.lock().unwrap().len(), asked);
    drop(check);
    if let Ok(p) = Arc::try_unwrap(proxy) {
        p.shutdown().await;
    }
}
