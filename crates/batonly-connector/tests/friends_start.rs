//! C16 part 1: the connector's wiring of friends' cards on the owner's key,
//! against the OpenRouter stand-in. The owner's region, read from this
//! computer (here a fake reader in its place), decides Batonly's models
//! (`friends_models`, `batonly_core::friends::models_for`); the start check
//! tries the first and the next only where OpenRouter refuses the one
//! before; the route holds one model; the caps the connector enforces say
//! friends; the hourly refresh runs on the region read again.

use std::sync::Arc;

use batonly_client::credentials::mock::MockOpenRouter;
use batonly_connector::daemon::config::HermesModel;
use batonly_connector::mode2::{
    Mode1Metering, bind_mode1_with_tools, friends_models, mode1_caps_at_start, mode1_prices,
    mode1_upstream, plan_friends_at_start, spawn_friends_refresh,
};
use batonly_connector::policy::Mode1Caps;
use batonly_core::friends::{FIRST_MODEL, SECOND_MODEL};
use batonly_proxy::Proxy;

/// A reader of this computer's region (`owner_region::owner_region_from_os`).
type Reader = fn() -> Option<String>;

/// Fake readers of this computer's region, in place of
/// `owner_region::owner_region_from_os`.
#[allow(clippy::unnecessary_wraps)] // the reader's shape
fn us() -> Option<String> {
    Some("US".into())
}
#[allow(clippy::unnecessary_wraps)] // the reader's shape
fn tw() -> Option<String> {
    Some("TW".into())
}
#[allow(clippy::unnecessary_wraps)] // the reader's shape
fn cn() -> Option<String> {
    Some("CN".into())
}
#[allow(clippy::unnecessary_wraps)] // the reader's shape
fn hk() -> Option<String> {
    Some("HK".into())
}
#[allow(clippy::unnecessary_wraps)] // the reader's shape
fn mo() -> Option<String> {
    Some("MO".into())
}
#[allow(clippy::unnecessary_wraps)] // the reader's shape
fn ru() -> Option<String> {
    Some("RU".into())
}
fn unreadable() -> Option<String> {
    None
}

const BOTH_READERS: [(&str, Reader); 3] = [("US", us), ("TW", tw), ("unreadable", unreadable)];
const SECOND_READERS: [(&str, Reader); 4] = [("CN", cn), ("HK", hk), ("MO", mo), ("RU", ru)];

struct Owner {
    mock: MockOpenRouter,
    _dir: tempfile::TempDir,
    model: HermesModel,
    cdir: std::path::PathBuf,
}

/// An owner with a key at the stand-in, which lists both of Batonly's
/// models; `refused` are refused for this owner.
async fn owner(refused: &[&str]) -> Owner {
    let mock = MockOpenRouter::start().await;
    *mock.state.more_models.lock().unwrap() =
        vec![FIRST_MODEL.id.to_owned(), SECOND_MODEL.id.to_owned()];
    *mock.state.refused_models.lock().unwrap() = refused.iter().map(|m| (*m).to_owned()).collect();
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
    let cdir = dir.path().to_owned();
    Owner {
        mock,
        _dir: dir,
        model,
        cdir,
    }
}

async fn bind(o: &Owner) -> Proxy {
    let (upstream, key) = mode1_upstream(&o.model).unwrap();
    bind_mode1_with_tools(
        &o.model.model,
        upstream,
        key,
        Some(Mode1Metering {
            prices: mode1_prices(&o.model),
            connector_dir: o.cdir.clone(),
            friends: true,
        }),
        Vec::new(),
    )
    .await
    .unwrap()
    .0
}

/// The start check for an owner whose computer `region` reads: the model
/// chosen and the models the stand-in was asked for, in order.
async fn start(region: Reader, refused: &[&str]) -> (Option<String>, Vec<String>) {
    let o = owner(refused).await;
    let proxy = bind(&o).await;
    let chosen = plan_friends_at_start(&proxy, &friends_models(region().as_deref()), true).await;
    if let Some(m) = &chosen {
        let route = proxy.friends_route().unwrap();
        assert_eq!(&route.models, &vec![m.clone()], "one model in the route");
    } else {
        assert!(proxy.friends_route().is_none());
    }
    let asked = o.mock.state.chat_models.lock().unwrap().clone();
    proxy.shutdown().await;
    (chosen, asked)
}

#[test]
fn the_region_read_decides_the_models() {
    for (name, read) in BOTH_READERS {
        assert_eq!(
            friends_models(read().as_deref()),
            vec![FIRST_MODEL.id, SECOND_MODEL.id],
            "{name}"
        );
    }
    for (name, read) in SECOND_READERS {
        assert_eq!(
            friends_models(read().as_deref()),
            vec![SECOND_MODEL.id],
            "{name}"
        );
    }
}

#[tokio::test]
async fn an_owner_where_both_are_offered_gets_the_first_alone() {
    for (name, read) in BOTH_READERS {
        let (chosen, asked) = start(read, &[]).await;
        assert_eq!(chosen.as_deref(), Some(FIRST_MODEL.id), "{name}");
        // The second is never tried, so it never answers a card.
        assert_eq!(asked, vec![FIRST_MODEL.id.to_owned()], "{name}");
    }
}

#[tokio::test]
async fn an_owner_in_the_four_regions_gets_only_the_second() {
    for (name, read) in SECOND_READERS {
        // Even where OpenRouter would serve the first, it is never tried.
        let (chosen, asked) = start(read, &[]).await;
        assert_eq!(chosen.as_deref(), Some(SECOND_MODEL.id), "{name}");
        assert_eq!(asked, vec![SECOND_MODEL.id.to_owned()], "{name}");
    }
}

#[tokio::test]
async fn the_second_is_tried_only_where_the_first_is_refused() {
    let (chosen, asked) = start(unreadable, &[FIRST_MODEL.id]).await;
    assert_eq!(chosen.as_deref(), Some(SECOND_MODEL.id));
    assert_eq!(
        asked,
        vec![FIRST_MODEL.id.to_owned(), SECOND_MODEL.id.to_owned()]
    );
    // In the four regions, the second refused leaves nothing: no card.
    let (chosen, asked) = start(cn, &[SECOND_MODEL.id]).await;
    assert_eq!(chosen, None);
    assert_eq!(asked, vec![SECOND_MODEL.id.to_owned()]);
}

#[tokio::test]
async fn the_caps_say_friends_and_the_refresh_runs() {
    let o = owner(&[]).await;
    let proxy = Arc::new(bind(&o).await);
    assert_eq!(
        mode1_caps_at_start(&proxy, &o.model).await,
        Mode1Caps {
            spend: true,
            turns: true,
            friends: true,
        }
    );
    assert!(
        plan_friends_at_start(&proxy, &friends_models(us().as_deref()), true)
            .await
            .is_some()
    );
    let refresh = spawn_friends_refresh(Arc::clone(&proxy), cn, true);
    tokio::task::yield_now().await;
    assert!(!refresh.is_finished(), "the refresh keeps running");
    refresh.abort();
    let _ = refresh.await;
    let Ok(p) = Arc::try_unwrap(proxy) else {
        panic!("the refresh still holds the proxy")
    };
    p.shutdown().await;
}
