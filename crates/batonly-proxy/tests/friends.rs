//! Friends' cards on the owner's key (C16 part 1): a metered Mode 1 proxy
//! with `Passthrough::friends` starts a card only with a spend limit and
//! the route its start check set, sends every call to endpoints that keep
//! nothing on Batonly's models, drops a model OpenRouter refuses at start,
//! and ends a card whose call went to the owner's own provider key.

mod common;

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::time::Duration;

use batonly_core::grant::Caps;
use batonly_proxy::friends::FriendsRouteError;
use batonly_proxy::{
    EndCause, ModelPrice, Passthrough, Payer, PriceSource, Proxy, ProxyConfig, ProxyError, Reason,
    Secret, SessionEvent, SessionParams,
};
use common::*;
use hyper::StatusCode;
use serde_json::{Value, json};

const SLOW: Duration = Duration::from_secs(3600);
const TOKEN: &str = "btyp_profile-token-for-the-friends-test";
const OWNER_KEY: &str = "sk-or-v1-owner-key-for-the-friends-test";
const FIRST: &str = "test/first";
const SECOND: &str = "test/second";
const MODELS: [&str; 2] = [FIRST, SECOND];

fn prices() -> PriceSource {
    let p = ModelPrice {
        input_per_token: IN_PICO,
        output_per_token: OUT_PICO,
        per_request: 0,
        max_completion_tokens: None,
    };
    PriceSource::Fixed(HashMap::from([
        (FIRST.to_owned(), p),
        (SECOND.to_owned(), p),
    ]))
}

/// Each model has one strict endpoint of its own; the first also has one
/// that keeps text for abuse checks, which is never named.
fn zdr() -> (u16, Value) {
    let e = |model: &str, tag: &str, safety: bool| {
        json!({"model_id": model, "tag": tag, "status": 0, "safety_retention": safety,
            "pricing": {"prompt": "0.00000015", "completion": "0.0000006"},
            "supported_parameters": ["tools", "tool_choice"]})
    };
    (
        200,
        json!({"data": [e(FIRST, "strict-a", false), e(FIRST, "keeps-text", true),
            e(SECOND, "strict-b/fast", false)]}),
    )
}

fn behaviour() -> Behaviour {
    Behaviour {
        tokens: 5,
        zdr_list: zdr(),
        ..Behaviour::default()
    }
}

async fn friends_proxy(fake: &Fake, prices: PriceSource) -> Proxy {
    Proxy::bind(ProxyConfig {
        profile_token: Some(Secret::new(TOKEN)),
        refuse_profile_tools: false,
        prices,
        passthrough: Some(Passthrough {
            key: Some(Secret::new(OWNER_KEY)),
            metered: true,
            friends: true,
            ..Passthrough::default()
        }),
        ..test_config(fake, SLOW)
    })
    .await
    .unwrap()
}

fn card(caps: Caps) -> SessionParams {
    SessionParams {
        payer: Payer::Provider,
        ..params(caps)
    }
}

fn region_refusal() -> String {
    json!({"error": {"code": 403, "message": "This model is not available in your region."}})
        .to_string()
}

#[tokio::test]
async fn no_card_starts_without_a_route_or_a_spend_limit() {
    let fake = fake_upstream(behaviour()).await;
    let proxy = friends_proxy(&fake, prices()).await;
    // No start check yet.
    assert!(matches!(
        proxy.start_session(card(spend("0.50"))),
        Err(ProxyError::FriendsRouteUnset)
    ));
    proxy.plan_friends(&MODELS, true).await.unwrap();
    // "Each with a limit on what it can cost you": none, no card.
    assert!(matches!(
        proxy.start_session(card(Caps::default())),
        Err(ProxyError::CapsMissing)
    ));
    let (s, _) = proxy.start_session(card(spend("0.50"))).unwrap();
    s.stop(None).await;
    proxy.shutdown().await;
}

/// The first model passes: it alone is tried and kept, and every call names
/// it with no fallback list and only its strict endpoints, whatever the
/// agent sent; the owner's key goes upstream.
#[tokio::test]
async fn every_call_goes_only_to_endpoints_that_keep_nothing() {
    let fake = fake_upstream(behaviour()).await;
    let proxy = friends_proxy(&fake, prices()).await;
    let plan = proxy.plan_friends(&MODELS, true).await.unwrap();
    assert!(plan.refused.is_empty() && plan.key_failed.is_none());
    assert_eq!(plan.route.models, vec![FIRST.to_owned()]);
    assert_eq!(plan.route.endpoints, vec!["strict-a"]);
    // The start check: one small call, for the first model only.
    let start: Vec<Value> = fake.state.bodies.lock().unwrap().clone();
    assert_eq!(start.len(), 1);
    for b in &start {
        assert_eq!(b["model"], json!(FIRST));
        assert_eq!(
            b["max_tokens"],
            json!(batonly_proxy::friends::START_CALL_MAX_TOKENS)
        );
        assert_eq!(b["provider"]["zdr"], json!(true));
        assert_eq!(b["provider"]["data_collection"], json!("deny"));
        assert_eq!(b["provider"]["only"], json!(["strict-a", "strict-b/fast"]));
    }

    let (session, _events) = proxy.start_session(card(spend("0.50"))).unwrap();
    let mut body = chat_body(false);
    body["model"] = json!("x/a-model-the-agent-chose");
    body["provider"] = json!({"order": ["keeps-text"], "ignore": ["strict-a"], "zdr": false,
        "data_collection": "allow", "allow_fallbacks": false, "sort": "price"});
    let (s, b) = call(&client(), &proxy.base_url(), Some(TOKEN), &body).await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    let sent = fake.state.last_body();
    assert_eq!(sent["model"], json!(FIRST));
    assert!(sent.get("models").is_none(), "no fallback list: {sent}");
    let p = sent["provider"].as_object().unwrap();
    assert_eq!(p["zdr"], json!(true));
    assert_eq!(p["data_collection"], json!("deny"));
    assert_eq!(p["only"], json!(["strict-a"]));
    assert_eq!(p["allow_fallbacks"], json!(true));
    for gone in ["order", "ignore", "sort"] {
        assert!(!p.contains_key(gone), "{gone}");
    }
    assert!(p["max_price"]["prompt"].as_f64().unwrap() >= 0.15);
    assert!(
        fake.state
            .auth
            .lock()
            .unwrap()
            .iter()
            .all(|a| a == &format!("Bearer {OWNER_KEY}")),
        "the owner's key upstream, never the profile token"
    );
    session.stop(None).await;
    proxy.shutdown().await;
}

/// Where OpenRouter refuses the first model for this owner (their region),
/// the start check drops it and friends' cards run on the second alone,
/// with no fallback list and only the second's endpoints.
#[tokio::test]
async fn a_model_refused_at_start_is_dropped() {
    let fake = fake_upstream(Behaviour {
        refuse_models: vec![(FIRST.to_owned(), 403, region_refusal())],
        ..behaviour()
    })
    .await;
    let proxy = friends_proxy(&fake, prices()).await;
    let plan = proxy.plan_friends(&MODELS, true).await.unwrap();
    assert_eq!(plan.refused, vec![FIRST.to_owned()]);
    assert_eq!(plan.route.models, vec![SECOND.to_owned()]);
    assert_eq!(plan.route.endpoints, vec!["strict-b/fast"]);
    let (session, _events) = proxy.start_session(card(spend("0.50"))).unwrap();
    let (s, _) = call(&client(), &proxy.base_url(), Some(TOKEN), &chat_body(false)).await;
    assert_eq!(s, StatusCode::OK);
    let sent = fake.state.last_body();
    assert_eq!(sent["model"], json!(SECOND));
    assert!(sent.get("models").is_none(), "{sent}");
    assert_eq!(sent["provider"]["only"], json!(["strict-b/fast"]));
    session.stop(None).await;
    proxy.shutdown().await;
}

/// A start call refused for the owner's key (here removed) is not the
/// model's fault: nothing is dropped and the next model is not tried.
#[tokio::test]
async fn a_key_failure_at_start_drops_no_model() {
    let fake = fake_upstream(Behaviour {
        refuse_models: vec![(
            FIRST.to_owned(),
            401,
            json!({"error": {"code": 401}}).to_string(),
        )],
        ..behaviour()
    })
    .await;
    let proxy = friends_proxy(&fake, prices()).await;
    let plan = proxy.plan_friends(&MODELS, true).await.unwrap();
    assert_eq!(plan.key_failed, Some(Reason::KeyRevoked));
    assert_eq!(plan.refused, Vec::<String>::new());
    assert_eq!(plan.route.models, vec![FIRST.to_owned()]);
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 1);
    proxy.shutdown().await;
}

/// Every model refused, or the price list unreadable: no route, and no
/// card starts.
#[tokio::test]
async fn no_model_left_means_no_card() {
    let fake = fake_upstream(Behaviour {
        refuse_models: MODELS
            .iter()
            .map(|m| {
                (
                    (*m).to_owned(),
                    404,
                    json!({"error": {"code": 404}}).to_string(),
                )
            })
            .collect(),
        ..behaviour()
    })
    .await;
    let proxy = friends_proxy(&fake, prices()).await;
    let e = proxy.plan_friends(&MODELS, true).await.unwrap_err();
    assert!(matches!(e, FriendsRouteError::AllRefused { .. }), "{e}");
    assert!(proxy.friends_route().is_none());
    assert!(matches!(
        proxy.start_session(card(spend("0.50"))),
        Err(ProxyError::FriendsRouteUnset)
    ));
    proxy.shutdown().await;

    let fake = fake_upstream(Behaviour {
        models_down: true,
        ..behaviour()
    })
    .await;
    let proxy = friends_proxy(&fake, PriceSource::OpenRouter).await;
    let e = proxy.plan_friends(&MODELS, true).await.unwrap_err();
    assert_eq!(e.code(), "friends_route_unknown");
    assert_eq!(
        fake.state.requests.load(Ordering::SeqCst),
        0,
        "no test call without prices"
    );
    assert!(matches!(
        proxy.start_session(card(spend("0.50"))),
        Err(ProxyError::FriendsRouteUnset)
    ));
    proxy.shutdown().await;
}

/// A call that went to the owner's own provider key at OpenRouter (BYOK)
/// left OpenRouter's zero-retention routing: the card ends (#524's rule,
/// which Mode 1 otherwise does not apply).
#[tokio::test]
async fn a_byok_call_ends_the_card() {
    let fake = fake_upstream(Behaviour {
        byok: Byok::WithUpstream,
        ..behaviour()
    })
    .await;
    let proxy = friends_proxy(&fake, prices()).await;
    proxy.plan_friends(&MODELS, true).await.unwrap();
    let (session, mut events) = proxy.start_session(card(spend("0.50"))).unwrap();
    let _ = call(&client(), &proxy.base_url(), Some(TOKEN), &chat_body(false)).await;
    let mut ended = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !ended && tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_secs(1), events.recv()).await {
            Ok(Some(SessionEvent::Ended(EndCause::ByokSeen))) => ended = true,
            Ok(Some(_)) | Err(_) => {}
            Ok(None) => break,
        }
    }
    assert!(ended, "the card ends on BYOK");
    session.stop(None).await;
    proxy.shutdown().await;
}

/// The readiness probe of a friends' proxy reaches the owner's key only
/// with the route: the first model and the same routing; with no route it
/// sends nothing.
#[tokio::test]
async fn the_probe_goes_with_the_route() {
    let fake = fake_upstream(behaviour()).await;
    let probe_secret = Secret::generate_probe();
    let proxy = Proxy::bind(ProxyConfig {
        profile_token: Some(Secret::new(TOKEN)),
        probe_secret: Some(probe_secret.clone()),
        prices: prices(),
        passthrough: Some(Passthrough {
            key: Some(Secret::new(OWNER_KEY)),
            metered: true,
            friends: true,
            probe_model: Some(FIRST.to_owned()),
            ..Passthrough::default()
        }),
        ..test_config(&fake, SLOW)
    })
    .await
    .unwrap();
    let probe = json!({"model": "x/any", "messages": [{"role": "user", "content": format!(
        "Batonly connector readiness check {}. Reply with the single word: ready",
        probe_secret.expose()
    )}]});
    let (s, b) = call(&client(), &proxy.base_url(), Some(TOKEN), &probe).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(error_code(&b), batonly_proxy::friends::FRIENDS_ROUTE_UNSET);
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 0);
    proxy.plan_friends(&MODELS, true).await.unwrap();
    let before = fake.state.requests.load(Ordering::SeqCst);
    let (s, b) = call(&client(), &proxy.base_url(), Some(TOKEN), &probe).await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), before + 1);
    let sent = fake.state.last_body();
    assert_eq!(sent["model"], json!(FIRST));
    assert_eq!(sent["provider"]["zdr"], json!(true));
    assert_eq!(sent["provider"]["only"], json!(["strict-a"]));
    assert!(sent.get("models").is_none(), "{sent}");
    proxy.shutdown().await;
}

/// A running connector reads the lists again: an endpoint that now keeps
/// text leaves the route; while the lists can't be read the route is kept;
/// the route's model never changes at a refresh while it has an endpoint
/// left, and a model with none clears the route. Only the next refresh,
/// with no route, runs the whole start check (and its test calls) again,
/// which may choose the next model: the model changes only there.
#[tokio::test]
async fn a_refresh_drops_an_endpoint_that_now_keeps_text() {
    let mut b = behaviour();
    // A second strict endpoint of the first model.
    b.zdr_list.1["data"].as_array_mut().unwrap().push(json!({
        "model_id": FIRST, "tag": "strict-c", "status": 0, "safety_retention": false,
        "pricing": {"prompt": "0.00000015", "completion": "0.0000006"},
        "supported_parameters": ["tools", "tool_choice"]}));
    let zdr_start = b.zdr_list.clone();
    let fake = fake_upstream(b).await;
    let proxy = friends_proxy(&fake, prices()).await;
    let plan = proxy.plan_friends(&MODELS, true).await.unwrap();
    assert_eq!(plan.route.endpoints, vec!["strict-a", "strict-c"]);
    let calls = fake.state.requests.load(Ordering::SeqCst);
    fake.state
        .set(|b| b.zdr_list.1["data"][3]["safety_retention"] = json!(true));
    let route = proxy.refresh_friends(&MODELS, true).await.unwrap();
    assert_eq!(route.models, vec![FIRST.to_owned()]);
    assert_eq!(route.endpoints, vec!["strict-a"]);
    assert_eq!(proxy.friends_route().unwrap(), route);
    fake.state.set(|b| b.zdr_list = (503, json!({})));
    let e = proxy.refresh_friends(&MODELS, true).await.unwrap_err();
    assert_eq!(e.code(), "friends_route_unknown");
    assert_eq!(proxy.friends_route().unwrap(), route, "kept meanwhile");
    fake.state.set(|b| {
        b.zdr_list = zdr_start.clone();
        b.zdr_list.1["data"][0]["safety_retention"] = json!(true);
        b.zdr_list.1["data"][3]["safety_retention"] = json!(true);
    });
    let e = proxy.refresh_friends(&MODELS, true).await.unwrap_err();
    assert_eq!(e.code(), "friends_model_without_zero_retention");
    assert!(proxy.friends_route().is_none());
    assert_eq!(
        fake.state.requests.load(Ordering::SeqCst),
        calls,
        "no test call while a route was set"
    );
    // With no route, the next refresh is a whole start check: the first
    // model has no strict endpoint now, so the second is tried and kept.
    let route = proxy.refresh_friends(&MODELS, true).await.unwrap();
    assert_eq!(route.models, vec![SECOND.to_owned()]);
    assert_eq!(route.endpoints, vec!["strict-b/fast"]);
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), calls + 1);
    proxy.shutdown().await;
}

/// The card's spend limit holds on the owner's key: calls are clamped and
/// metered, and the proxy refuses with 403 `cap_spend` before the owner is
/// billed past it.
#[tokio::test]
async fn a_card_stops_at_its_spend_limit() {
    let fake = fake_upstream(Behaviour {
        tokens: 4000,
        ..behaviour()
    })
    .await;
    let proxy = friends_proxy(&fake, prices()).await;
    proxy.plan_friends(&MODELS, true).await.unwrap();
    let billed_before = fake.state.billed();
    let (session, mut events) = proxy.start_session(card(spend("0.01"))).unwrap();
    let mut ok = 0;
    let code = loop {
        let (s, b) = call(&client(), &proxy.base_url(), Some(TOKEN), &chat_body(false)).await;
        if s == StatusCode::OK {
            ok += 1;
            assert!(ok < 100, "never refused");
            continue;
        }
        assert_eq!(s, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&b));
        break error_code(&b);
    };
    assert_eq!(code, "cap_spend");
    let cap = 10_000_000_000;
    let billed = fake.state.billed() - billed_before;
    assert!(billed <= cap, "billed {billed} > cap {cap}");
    assert!(session.totals().cost_pico >= billed, "meter under-counts");
    assert!(fake.state.last_body()["max_tokens"].as_u64().unwrap() < 4000);
    let mut hit = false;
    while let Ok(Some(e)) = tokio::time::timeout(Duration::from_millis(200), events.recv()).await {
        if matches!(e, SessionEvent::CapHit(Reason::CapSpend)) {
            hit = true;
        }
    }
    assert!(hit, "the cap hit is reported");
    session.stop(None).await;
    proxy.shutdown().await;
}

/// A response that reports no cost is metered at the route's list price
/// (the price `max_price` caps the endpoint at), never at nothing.
#[tokio::test]
async fn a_call_with_no_reported_cost_is_metered_at_the_route_price() {
    let fake = fake_upstream(Behaviour {
        report_cost: false,
        ..behaviour()
    })
    .await;
    // The route's price, twice what the fake bills, so the meter's source
    // shows.
    let p = ModelPrice {
        input_per_token: IN_PICO * 2,
        output_per_token: OUT_PICO * 2,
        per_request: 0,
        max_completion_tokens: None,
    };
    let proxy = friends_proxy(
        &fake,
        PriceSource::Fixed(HashMap::from([
            (FIRST.to_owned(), p),
            (SECOND.to_owned(), p),
        ])),
    )
    .await;
    let plan = proxy.plan_friends(&MODELS, true).await.unwrap();
    assert_eq!(plan.route.price, p);
    let (session, _events) = proxy.start_session(card(spend("0.50"))).unwrap();
    let billed_before = fake.state.billed();
    let (s, _) = call(&client(), &proxy.base_url(), Some(TOKEN), &chat_body(false)).await;
    assert_eq!(s, StatusCode::OK);
    let billed = fake.state.billed() - billed_before;
    assert!(billed > 0);
    assert_eq!(session.totals().cost_pico, billed * 2);
    session.stop(None).await;
    proxy.shutdown().await;
}

/// The owner's region changed (the connector reads it again at each
/// refresh): a route whose model the region's models no longer name is
/// planned again from them, with a test call.
#[tokio::test]
async fn a_refresh_for_another_region_plans_again() {
    let fake = fake_upstream(behaviour()).await;
    let proxy = friends_proxy(&fake, prices()).await;
    let plan = proxy.plan_friends(&MODELS, true).await.unwrap();
    assert_eq!(plan.route.models, vec![FIRST.to_owned()]);
    let calls = fake.state.requests.load(Ordering::SeqCst);
    let route = proxy.refresh_friends(&[SECOND], true).await.unwrap();
    assert_eq!(route.models, vec![SECOND.to_owned()]);
    assert_eq!(proxy.friends_route().unwrap(), route);
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), calls + 1);
    proxy.shutdown().await;
}

/// A fallback list the agent sends is refused before anything goes
/// upstream: no other model answers a friend's call.
#[tokio::test]
async fn a_fallback_list_from_the_agent_is_refused() {
    let fake = fake_upstream(behaviour()).await;
    let proxy = friends_proxy(&fake, prices()).await;
    proxy.plan_friends(&MODELS, true).await.unwrap();
    let (session, _events) = proxy.start_session(card(spend("0.50"))).unwrap();
    let before = fake.state.requests.load(Ordering::SeqCst);
    let mut body = chat_body(false);
    body["models"] = json!([SECOND, "x/another"]);
    let (s, b) = call(&client(), &proxy.base_url(), Some(TOKEN), &body).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(error_code(&b), "unsupported_parameter");
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), before);
    session.stop(None).await;
    proxy.shutdown().await;
}

/// While the lists can't be read the route is kept, but only for its
/// maximum age (24 hours; shortened here): past it no friend's card starts.
#[tokio::test]
async fn a_route_past_its_age_starts_no_card() {
    let fake = fake_upstream(behaviour()).await;
    let proxy = Proxy::bind(ProxyConfig {
        profile_token: Some(Secret::new(TOKEN)),
        prices: prices(),
        friends_route_max_age: Duration::from_millis(300),
        passthrough: Some(Passthrough {
            key: Some(Secret::new(OWNER_KEY)),
            metered: true,
            friends: true,
            ..Passthrough::default()
        }),
        ..test_config(&fake, SLOW)
    })
    .await
    .unwrap();
    proxy.plan_friends(&MODELS, true).await.unwrap();
    let (s, _) = proxy.start_session(card(spend("0.50"))).unwrap();
    s.stop(None).await;
    fake.state.set(|b| b.zdr_list = (503, json!({})));
    let e = proxy.refresh_friends(&MODELS, true).await.unwrap_err();
    assert_eq!(e.code(), "friends_route_unknown");
    assert!(proxy.friends_route().is_some(), "kept while young");
    tokio::time::sleep(Duration::from_millis(400)).await;
    let e = proxy.refresh_friends(&MODELS, true).await.unwrap_err();
    assert_eq!(e.code(), "friends_route_unknown");
    assert!(proxy.friends_route().is_none(), "too old");
    assert!(matches!(
        proxy.start_session(card(spend("0.50"))),
        Err(ProxyError::FriendsRouteUnset)
    ));
    proxy.shutdown().await;
}

/// A model that never answers its test call is not pinned: the next one
/// is tried and kept when served; when none is served, the route is on the
/// first that was not refused, unconfirmed, and the next refresh runs the
/// whole start check again.
#[tokio::test]
async fn a_model_that_never_answers_is_never_pinned() {
    let busy = || json!({"error": {"code": 503}}).to_string();
    let fake = fake_upstream(Behaviour {
        refuse_models: vec![(FIRST.to_owned(), 503, busy())],
        ..behaviour()
    })
    .await;
    let proxy = friends_proxy(&fake, prices()).await;
    let plan = proxy.plan_friends(&MODELS, true).await.unwrap();
    assert_eq!(plan.route.models, vec![SECOND.to_owned()]);
    assert!(plan.confirmed);
    let tries = batonly_proxy::friends::START_CALL_TRIES as usize;
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), tries + 1);
    proxy.shutdown().await;

    let fake = fake_upstream(Behaviour {
        refuse_models: vec![
            (FIRST.to_owned(), 503, busy()),
            (SECOND.to_owned(), 403, region_refusal()),
        ],
        ..behaviour()
    })
    .await;
    let proxy = friends_proxy(&fake, prices()).await;
    let plan = proxy.plan_friends(&MODELS, true).await.unwrap();
    assert_eq!(plan.route.models, vec![FIRST.to_owned()]);
    assert!(!plan.confirmed);
    assert_eq!(plan.refused, vec![SECOND.to_owned()]);
    let calls = fake.state.requests.load(Ordering::SeqCst);
    // The first now answers: the refresh checks again and confirms it.
    fake.state
        .set(|b| b.refuse_models.retain(|(m, _, _)| m != FIRST));
    let route = proxy.refresh_friends(&MODELS, true).await.unwrap();
    assert_eq!(route.models, vec![FIRST.to_owned()]);
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), calls + 1);
    // Confirmed now: the next refresh sends no test call.
    proxy.refresh_friends(&MODELS, true).await.unwrap();
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), calls + 1);
    proxy.shutdown().await;
}

/// OpenRouter's long-prompt tier (`pricing.overrides`) prices the model
/// higher than its base price. A friends' proxy reserves and clamps at the
/// highest tier, so a card billed at that tier still stops within its
/// limit, with `cap_spend`. (The stand-in bills at `IN_PICO` and
/// `OUT_PICO`, the tier here; the base is a fifth of it.)
#[tokio::test]
async fn the_spend_limit_holds_at_the_highest_price_tier() {
    let usd = |pico: u128| format!("0.{pico:012}").trim_end_matches('0').to_owned();
    let model = |id: &str| {
        json!({"id": id, "pricing": {
            "prompt": usd(IN_PICO / 5), "completion": usd(OUT_PICO / 5),
            "overrides": [{"min_prompt_tokens": 100_000,
                "prompt": usd(IN_PICO), "completion": usd(OUT_PICO)}]}})
    };
    let fake = fake_upstream(Behaviour {
        tokens: 4000,
        models_body: Some(json!({"data": [model(FIRST), model(SECOND)]})),
        ..behaviour()
    })
    .await;
    let proxy = friends_proxy(&fake, PriceSource::OpenRouter).await;
    let plan = proxy.plan_friends(&MODELS, true).await.unwrap();
    assert_eq!(plan.route.price.input_per_token, IN_PICO);
    assert_eq!(plan.route.price.output_per_token, OUT_PICO);
    let billed_before = fake.state.billed();
    let (session, _events) = proxy.start_session(card(spend("0.01"))).unwrap();
    let mut ok = 0;
    let code = loop {
        let (s, b) = call(&client(), &proxy.base_url(), Some(TOKEN), &chat_body(false)).await;
        if s == StatusCode::OK {
            ok += 1;
            assert!(ok < 100, "never refused");
            continue;
        }
        assert_eq!(s, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&b));
        break error_code(&b);
    };
    assert_eq!(code, "cap_spend");
    let cap = 10_000_000_000;
    let billed = fake.state.billed() - billed_before;
    assert!(billed <= cap, "billed {billed} > cap {cap}");
    // At the base price the clamp would have let 5 times as many tokens
    // through; at the tier, each call was clamped before the limit.
    assert!(ok >= 4, "{ok} answers");
    session.stop(None).await;
    proxy.shutdown().await;
}

#[path = "friends/key.rs"]
mod key;
