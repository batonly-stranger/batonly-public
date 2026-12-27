//! The friends' route (C16 part 1): which models and endpoints a friend's
//! call may use, and how it is sent.

use http::StatusCode;
use serde_json::{Map, Value, json};

use super::*;
use crate::price::parse_openrouter_models;

/// OpenRouter's zero-retention list for the two models, as read on 15 Dec
/// 2026 (`GET /api/v1/endpoints/zdr`, public, no key; trimmed to their
/// entries and the fields the check reads).
const ZDR_2026_12_15: &str = include_str!("zdr-2026-12-15.json");
/// OpenRouter's model list for the two models, the same day
/// (`GET /api/v1/models`).
const MODELS_2026_12_15: &str = include_str!("models-2026-12-15.json");

fn snapshot() -> (ZeroRetentionList, Vec<(String, Option<ModelPrice>)>) {
    let list = ZeroRetentionList::parse(ZDR_2026_12_15.as_bytes()).unwrap();
    let prices = parse_openrouter_models(&serde_json::from_str(MODELS_2026_12_15).unwrap());
    let models = FRIENDS_MODELS
        .iter()
        .map(|m| ((*m).to_owned(), prices.get(*m).copied()))
        .collect();
    (list, models)
}

fn endpoint(model: &str, tag: &str, prompt: &str, completion: &str, safety: &Value) -> Value {
    json!({"model_id": model, "tag": tag, "status": 0, "safety_retention": safety,
        "pricing": {"prompt": prompt, "completion": completion},
        "supported_parameters": ["tools", "tool_choice", "max_tokens"]})
}

fn list(entries: &[Value]) -> ZeroRetentionList {
    ZeroRetentionList::parse(json!({ "data": entries }).to_string().as_bytes()).unwrap()
}

const A: &str = "a/first";
const B: &str = "b/second";

fn priced(models: &[&str]) -> Vec<(String, Option<ModelPrice>)> {
    models
        .iter()
        .map(|m| ((*m).to_owned(), Some(ModelPrice::per_million(1, 2))))
        .collect()
}

/// Both models have a price on OpenRouter's list, so a card's spend limit
/// holds whichever answers (C16: "A test shows that both models have a
/// price on OpenRouter's list"), and both have endpoints that keep
/// nothing, with tool calling, as read on 15 Dec 2026. The live list is
/// checked again by `tests/live_openrouter.rs` before a release.
#[test]
fn both_models_have_a_price_and_an_endpoint_that_keeps_nothing() {
    let (list, models) = snapshot();
    for (m, p) in &models {
        let p = p.unwrap_or_else(|| panic!("{m} has no price on OpenRouter's list"));
        assert!(p.input_per_token > 0 && p.output_per_token > 0, "{m}");
    }
    let route = plan(&list, &models, true).unwrap();
    assert_eq!(route.models, FRIENDS_MODELS.map(str::to_owned).to_vec());
    // The named endpoints of 15 Dec. Google Vertex serves the first model
    // with zero retention but the second with Safety Retention, under the
    // same name; `only` holds for every candidate model, so it
    // is not named, and the first model goes to Amazon Bedrock alone.
    assert!(route.endpoints.contains(&"amazon-bedrock".to_owned()));
    assert!(
        !route
            .endpoints
            .iter()
            .any(|e| e.starts_with("google-vertex"))
    );
    assert!(route.endpoints.contains(&"wafer/us".to_owned()));
    // None of them is DeepSeek's own (it keeps prompts).
    assert!(!route.endpoints.iter().any(|e| e.starts_with("deepseek")));
    // Every named endpoint is a strict one of the list, under the ceiling.
    for e in &route.endpoints {
        assert!(
            list.data.iter().any(|x| x.tag.as_deref() == Some(e)
                && x.safety_retention == Some(false)
                && x.usable(route.price, crate::CancelRouting::Prefer)),
            "{e}"
        );
    }
    // The ceiling is the dearer of the two on each part.
    let [first, second] = [&models[0].1.unwrap(), &models[1].1.unwrap()];
    assert_eq!(
        route.price.input_per_token,
        first.input_per_token.max(second.input_per_token)
    );
    assert_eq!(
        route.price.output_per_token,
        first.output_per_token.max(second.output_per_token)
    );
}

#[test]
fn an_endpoint_name_that_keeps_text_for_any_model_is_never_named() {
    let l = list(&[
        endpoint(A, "shared", "0.000001", "0.000002", &json!(false)),
        endpoint(A, "own-a", "0.000001", "0.000002", &json!(false)),
        endpoint(B, "shared", "0.000001", "0.000002", &json!(true)),
        endpoint(B, "own-b/fast", "0.000001", "0.000002", &json!(false)),
        // A Safety Retention endpoint under a name another one is under.
        endpoint(B, "own-a/eu", "0.000001", "0.000002", &json!(true)),
        // No readable answer counts as keeping text.
        endpoint(B, "unsure", "0.000001", "0.000002", &Value::Null),
        endpoint(A, "unsure", "0.000001", "0.000002", &json!(false)),
        endpoint(A, "a-only", "0.000001", "0.000002", &json!(false)),
    ]);
    let route = plan(&l, &priced(&[A, B]), true).unwrap();
    assert_eq!(route.models, vec![A.to_owned(), B.to_owned()]);
    assert_eq!(
        route.endpoints,
        vec!["a-only".to_owned(), "own-b/fast".to_owned()]
    );
    // ... which leaves A with no named endpoint of its own: planned again
    // without B, A keeps its own names, B's loose ones no longer count.
    let l = list(&[
        endpoint(A, "shared", "0.000001", "0.000002", &json!(false)),
        endpoint(B, "shared", "0.000001", "0.000002", &json!(true)),
        endpoint(B, "own-b", "0.000001", "0.000002", &json!(false)),
    ]);
    let route = plan(&l, &priced(&[A, B]), true).unwrap();
    assert_eq!(route.models, vec![B.to_owned()]);
    assert_eq!(route.endpoints, vec!["own-b".to_owned()]);
}

#[test]
fn a_model_without_a_price_or_a_strict_endpoint_is_not_used() {
    let l = list(&[
        endpoint(A, "a1", "0.000001", "0.000002", &json!(false)),
        endpoint(B, "b1", "0.000001", "0.000002", &json!(true)),
    ]);
    // B has only a Safety Retention endpoint.
    let route = plan(&l, &priced(&[A, B]), true).unwrap();
    assert_eq!(route.models, vec![A.to_owned()]);
    // A has no price on the list.
    let unpriced = vec![(A.to_owned(), None), (B.to_owned(), None)];
    assert!(matches!(
        plan(&l, &unpriced, true),
        Err(FriendsRouteError::NoModel { .. })
    ));
    // Dearer than the ceiling, down, or without tools when tools are sent.
    let l = list(&[
        endpoint(A, "dear", "0.000005", "0.000002", &json!(false)),
        json!({"model_id": A, "tag": "down", "status": -2, "safety_retention": false}),
        json!({"model_id": A, "tag": "no-tools", "status": 0, "safety_retention": false,
            "supported_parameters": ["max_tokens"]}),
    ]);
    let err = plan(&l, &priced(&[A]), true).unwrap_err();
    assert_eq!(err.code(), "friends_model_without_zero_retention");
    // A Hermes copy sends no tools: an endpoint without them serves it.
    let route = plan(&l, &priced(&[A]), false).unwrap();
    assert_eq!(route.endpoints, vec!["no-tools".to_owned()]);
}

#[test]
fn every_call_is_sent_with_the_route_whatever_the_agent_asked() {
    let route = FriendsRoute {
        models: vec![A.to_owned(), B.to_owned()],
        endpoints: vec!["e1".to_owned(), "e2/x".to_owned()],
        price: ModelPrice::per_million(1, 2),
    };
    let mut req: Map<String, Value> = serde_json::from_value(json!({
        "model": "x/what-the-agent-named",
        "messages": [],
        "provider": {"order": ["deepseek"], "ignore": ["e1"], "zdr": false,
            "data_collection": "allow", "only": ["deepseek"], "allow_fallbacks": false,
            "sort": "price", "require_parameters": true,
            "max_price": {"prompt": 1000}}
    }))
    .unwrap();
    route_friends(&mut req, &route);
    assert_eq!(req["model"], json!(A));
    // No fallback list, ever: no other model answers a friend's call.
    assert!(!req.contains_key("models"));
    let p = req["provider"].as_object().unwrap();
    assert_eq!(p["zdr"], json!(true));
    assert_eq!(p["data_collection"], json!("deny"));
    assert_eq!(p["only"], json!(["e1", "e2/x"]));
    assert_eq!(p["allow_fallbacks"], json!(true));
    assert_eq!(p["require_parameters"], json!(true));
    // The ceiling, US$ per million tokens, never the agent's.
    let prompt = p["max_price"]["prompt"].as_f64().unwrap();
    assert!((1.0..1.01).contains(&prompt), "{prompt}");
    let completion = p["max_price"]["completion"].as_f64().unwrap();
    assert!((2.0..2.01).contains(&completion), "{completion}");
    for gone in ["order", "ignore", "sort"] {
        assert!(!p.contains_key(gone), "{gone}");
    }
    // No fallback list, even one the agent sent.
    let one = FriendsRoute {
        models: vec![B.to_owned()],
        ..route
    };
    req.insert("models".into(), json!(["x/y"]));
    route_friends(&mut req, &one);
    assert_eq!(req["model"], json!(B));
    assert!(!req.contains_key("models"));
}

#[test]
fn the_start_call_is_small_and_carries_the_route() {
    let route = FriendsRoute {
        models: vec![A.to_owned()],
        endpoints: vec!["e1".to_owned()],
        price: ModelPrice::per_million(1, 2),
    };
    let b = start_call_body(A, &route);
    assert_eq!(b["model"], json!(A));
    assert_eq!(b["max_tokens"], json!(START_CALL_MAX_TOKENS));
    assert_eq!(b["provider"]["zdr"], json!(true));
    assert_eq!(b["provider"]["data_collection"], json!("deny"));
    assert_eq!(b["provider"]["only"], json!(["e1"]));
    assert_eq!(b["messages"][0]["content"], json!(START_CALL_PROMPT));
}

#[test]
fn the_start_call_is_read_by_the_owner_key_sorter() {
    let of = |s: u16, b: Value| {
        StartCall::of(StatusCode::from_u16(s).unwrap(), b.to_string().as_bytes())
    };
    assert_eq!(of(200, json!({})), StartCall::Served);
    // The owner's key: removed, no credit, its limit. Not the model's.
    assert_eq!(
        of(401, json!({})),
        StartCall::KeyFailed(crate::Reason::KeyRevoked)
    );
    assert_eq!(
        of(402, json!({})),
        StartCall::KeyFailed(crate::Reason::UpstreamBudget)
    );
    assert_eq!(
        of(
            403,
            json!({"error": {"metadata": {"limit_source": "openrouter_key_limit"}}})
        ),
        StartCall::KeyFailed(crate::Reason::KeyLimit)
    );
    // The model refused for itself (the owner's region, no endpoint).
    assert_eq!(
        of(
            403,
            json!({"error": {"message": "This model is not available in your region."}})
        ),
        StartCall::Refused(403)
    );
    assert_eq!(
        of(
            404,
            json!({"error": {"message": "No allowed providers are available for the selected model."}})
        ),
        StartCall::Refused(404)
    );
    assert_eq!(of(400, json!({})), StartCall::Refused(400));
    // A provider's own 401 is not the owner's key.
    assert_eq!(
        of(401, json!({"error": {"metadata": {"provider_name": "X"}}})),
        StartCall::Refused(401)
    );
    // Nothing learnt.
    for s in [408, 429, 500, 502, 503] {
        assert_eq!(of(s, json!({})), StartCall::Unknown, "{s}");
    }
}

#[test]
fn the_ceiling_is_the_dearest_on_each_part() {
    let a = ModelPrice {
        input_per_token: 5,
        output_per_token: 1,
        per_request: 0,
        max_completion_tokens: Some(100),
    };
    let b = ModelPrice {
        input_per_token: 2,
        output_per_token: 9,
        per_request: 3,
        max_completion_tokens: Some(50),
    };
    let c = ceiling(&[a, b]);
    assert_eq!(
        (
            c.input_per_token,
            c.output_per_token,
            c.per_request,
            c.max_completion_tokens
        ),
        (5, 9, 3, Some(50))
    );
}

#[test]
fn a_model_with_an_entry_that_cannot_be_placed_is_not_used() {
    // A may-keep entry with no name: no `only` could leave it out.
    let l = list(&[
        endpoint(A, "a1", "0.000001", "0.000002", &json!(false)),
        json!({"model_id": A, "status": 0, "safety_retention": true}),
        endpoint(B, "b1", "0.000001", "0.000002", &json!(false)),
    ]);
    let route = plan(&l, &priced(&[A, B]), true).unwrap();
    assert_eq!(route.models, vec![B.to_owned()]);
    // An entry that could not be read at all.
    let l = list(&[
        endpoint(A, "a1", "0.000001", "0.000002", &json!(false)),
        json!({"model_id": A, "tag": "x", "status": "not a number", "safety_retention": false}),
    ]);
    assert!(l.unreadable_models.contains(A));
    assert!(plan(&l, &priced(&[A]), true).is_err());
}

#[test]
fn covers_reads_names_by_segment() {
    assert!(covers("google-vertex", "google-vertex/global"));
    assert!(covers("x", "x"));
    assert!(!covers("google", "google-vertex"));
    assert!(!covers("x/y", "x"));
    assert!(covers("Google-Vertex", "google-vertex/global"));
}

/// errors.md § Friends' cards on the owner's key lists exactly
/// [`ALL_CODES`], and each error's code is among them.
#[test]
fn the_documented_codes_are_the_ones_used() {
    const DOC: &str = include_str!("../../../../docs/protocol/errors.md");
    let section = DOC
        .split("\n## Friends' cards on the owner's key (B only, C16)\n")
        .nth(1)
        .expect("errors.md has the section");
    let section = section.split("\n## ").next().unwrap_or(section);
    let mut documented: Vec<&str> = section
        .lines()
        .filter_map(|l| l.strip_prefix("| `"))
        .filter_map(|l| l.split_once("` |").map(|(c, _)| c))
        .collect();
    documented.sort_unstable();
    let mut codes = ALL_CODES.to_vec();
    codes.sort_unstable();
    assert_eq!(documented, codes);
    for e in [
        FriendsRouteError::NoModel {
            models: vec![],
            tools: true,
        },
        FriendsRouteError::AllRefused { models: vec![] },
        FriendsRouteError::Unknown { why: String::new() },
    ] {
        assert!(ALL_CODES.contains(&e.code()), "{}", e.code());
    }
}

#[test]
fn a_route_older_than_its_max_age_starts_no_card() {
    let at = std::time::Instant::now();
    assert!(route_fresh(at, at, ROUTE_MAX_AGE));
    let edge = at + ROUTE_MAX_AGE;
    assert!(route_fresh(
        at,
        at + ROUTE_MAX_AGE.saturating_sub(std::time::Duration::from_secs(1)),
        ROUTE_MAX_AGE
    ));
    assert!(!route_fresh(at, edge, ROUTE_MAX_AGE), "24 hours: refused");
    assert!(!route_fresh(
        at,
        edge + std::time::Duration::from_secs(3600),
        ROUTE_MAX_AGE
    ));
    assert_eq!(ROUTE_MAX_AGE, std::time::Duration::from_hours(24));
}
