//! Starter sessions (12q, starter-tasks.md § 4.4): on a Mode 2 proxy, B's
//! starter key pays for a task under the copy's Mode 2 routing and a spend
//! cap, reported as Mode 1 (`payer: "provider"`).

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

use batonly_core::grant::Caps;
use batonly_proxy::{
    Passthrough, Payer, ProbeLimits, Proxy, ProxyConfig, ProxyError, Reason, Secret, SessionEvent,
    SessionParams,
};
use common::*;
use hyper::StatusCode;
use serde_json::json;
use tokio::sync::mpsc::UnboundedReceiver;

const SLOW: Duration = Duration::from_secs(3600);
const STARTER_KEY: &str = "sk-or-v1-b-starter-key-0123456789";
const TOKEN: &str = "btyp_profile-token-for-the-starter-test";

fn drain(events: &mut UnboundedReceiver<SessionEvent>) -> Vec<SessionEvent> {
    let mut out = Vec::new();
    while let Ok(e) = events.try_recv() {
        out.push(e);
    }
    out
}

fn key_failures(events: &[SessionEvent]) -> Vec<Reason> {
    events
        .iter()
        .filter_map(|e| match e {
            SessionEvent::StarterKeyFailed(r, _) => Some(*r),
            _ => None,
        })
        .collect()
}

async fn starter_proxy(fake: &Fake) -> Proxy {
    Proxy::bind(ProxyConfig {
        profile_token: Some(Secret::new(TOKEN)),
        starter_key: Some(Secret::new(STARTER_KEY)),
        ..test_config(fake, SLOW)
    })
    .await
    .unwrap()
}

/// A starter task's session: B pays, a spend cap, the caller's key unused.
fn starter(caps: Caps) -> SessionParams {
    SessionParams {
        payer: Payer::Provider,
        starter: true,
        ..params(caps)
    }
}

/// The starter key goes upstream (never the profile token, never the
/// params' key), under Mode 2's forced routing; the spend cap ends the task;
/// the final record is Mode 1's with B as payer.
#[tokio::test]
async fn a_starter_session_spends_bs_starter_key_under_mode2_routing() {
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = starter_proxy(&fake).await;
    let (session, mut events) = proxy.start_session(starter(spend("0.01"))).unwrap();
    let client = client();
    let base = proxy.base_url();
    let mut body = chat_body(false);
    body["provider"] =
        json!({"order": ["X"], "zdr": false, "data_collection": "allow", "quantizations": ["fp8"]});
    let mut ok = 0;
    let code = loop {
        let (s, b) = call(&client, &base, Some(TOKEN), &body).await;
        if s == StatusCode::OK {
            ok += 1;
            assert!(ok < 100, "never refused");
            continue;
        }
        assert_eq!(s, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&b));
        break error_code(&b);
    };
    assert_eq!(code, "cap_spend");
    assert!(
        fake.state
            .auth
            .lock()
            .unwrap()
            .iter()
            .all(|a| a == &format!("Bearer {STARTER_KEY}")),
        "the starter key upstream, nothing else"
    );
    let sent = fake.state.last_body();
    let provider = sent["provider"].as_object().unwrap();
    assert_eq!(provider["zdr"], true, "{provider:?}");
    assert_eq!(provider["data_collection"], "deny");
    assert_eq!(provider["quantizations"], json!(["fp8"]));
    assert!(provider.contains_key("max_price"), "{provider:?}");
    assert!(provider.contains_key("order"), "the cancelling providers");
    assert_ne!(
        provider["order"],
        json!(["X"]),
        "the agent's order is the proxy's"
    );
    assert_eq!(sent["usage"], json!({"include": true}));

    let ev = drain(&mut events);
    let fin = ev
        .iter()
        .filter_map(|e| match e {
            SessionEvent::Usage(r) if r.is_final => Some(r.clone()),
            _ => None,
        })
        .next_back();
    let Some(fin) = fin else {
        session.stop(None).await;
        panic!("no final record: {ev:?}");
    };
    assert_eq!(fin.document["mode"], 1);
    assert_eq!(fin.document["payer"], "provider");
    assert_eq!(fin.document["cap_hit"], "cap_spend");
    assert!(fin.document["model"].get("by_model").is_none());
    assert_eq!(key_failures(&ev).len(), 0);
    session.stop(None).await;
    proxy.shutdown().await;
}

/// The starter key is sent only inside a starter session: with none, the
/// profile token gets 403 `task_ended` and nothing goes upstream; a Mode 2
/// session on the same proxy uses A's key.
#[tokio::test]
async fn the_starter_key_is_not_sent_outside_a_starter_session() {
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = starter_proxy(&fake).await;
    let client = client();
    let base = proxy.base_url();
    let (s, b) = call(&client, &base, Some(TOKEN), &chat_body(false)).await;
    assert_eq!(
        (s, error_code(&b).as_str()),
        (StatusCode::FORBIDDEN, "task_ended")
    );
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 0);

    let (session, _ev) = proxy.start_session(params(spend("1"))).unwrap();
    let (s, _) = call(&client, &base, Some(TOKEN), &chat_body(false)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        fake.state.auth.lock().unwrap().as_slice(),
        [format!("Bearer {KEY}")],
        "A's key for a Mode 2 session"
    );
    session.stop(None).await;
    proxy.shutdown().await;
}

/// The session kind is refused unless the proxy is set up for it.
#[tokio::test]
async fn a_starter_session_needs_a_starter_key_a_spend_cap_and_b_as_payer() {
    let fake = fake_upstream(Behaviour::default()).await;

    // No starter key.
    let plain = proxy_for(&fake, SLOW).await;
    assert!(matches!(
        plain.start_session(starter(spend("1"))),
        Err(ProxyError::StarterUnavailable)
    ));
    plain.shutdown().await;

    let proxy = starter_proxy(&fake).await;
    // A spend cap is required.
    assert!(matches!(
        proxy.start_session(starter(Caps::default())),
        Err(ProxyError::CapsMissing)
    ));
    // B must pay, and the caller names no upstream of its own.
    let a_pays = SessionParams {
        payer: Payer::Requester,
        ..starter(spend("1"))
    };
    assert!(matches!(
        proxy.start_session(a_pays),
        Err(ProxyError::StarterUnavailable)
    ));
    let own_upstream = SessionParams {
        upstream_base_url: Some("http://127.0.0.1:9".to_owned()),
        ..starter(spend("1"))
    };
    assert!(matches!(
        proxy.start_session(own_upstream),
        Err(ProxyError::StarterUnavailable)
    ));
    // Nothing was started by the refusals: one starter session runs, then
    // the next waits (one session at a time).
    let (first, _ev) = proxy.start_session(starter(spend("1"))).unwrap();
    assert!(matches!(
        proxy.start_session(starter(spend("1"))),
        Err(ProxyError::Busy)
    ));
    first.stop(None).await;
    proxy.shutdown().await;
}

/// A starter key and a Mode 1 pass-through proxy don't mix, and an empty
/// key would send calls with no `Authorization`.
#[tokio::test]
async fn a_starter_key_is_refused_on_a_passthrough_proxy_or_empty() {
    let fake = fake_upstream(Behaviour::default()).await;
    let on_passthrough = Proxy::bind(ProxyConfig {
        starter_key: Some(Secret::new(STARTER_KEY)),
        passthrough: Some(Passthrough {
            key: Some(Secret::new("sk-b")),
            metered: true,
            probe: ProbeLimits::default(),
            probe_store: None,
            probe_model: None,
            friends: false,
        }),
        ..test_config(&fake, SLOW)
    })
    .await;
    assert!(matches!(on_passthrough, Err(ProxyError::BadKey)));
    let empty = Proxy::bind(ProxyConfig {
        starter_key: Some(Secret::new("")),
        ..test_config(&fake, SLOW)
    })
    .await;
    assert!(matches!(empty, Err(ProxyError::BadKey)));
}

/// B's key refused upstream (401, 402, 403 naming its limit or a budget) is
/// reported once and reaches the agent as it came; the session goes on. Any
/// other error is the turn's own.
#[tokio::test]
async fn a_refused_starter_key_is_reported_once_and_passes_through() {
    for (status, body) in [
        (
            401,
            json!({"error": {"message": "No auth credentials found"}}),
        ),
        (402, json!({"error": {"message": "Insufficient credits"}})),
        (
            403,
            json!({"error": {"message": "x", "metadata": {"scope": "key_limit"}}}),
        ),
        (
            403,
            json!({"error": {"message": "x", "metadata": {"limit_source": "workspace_budget"}}}),
        ),
        (
            403,
            json!({"error": {"message": "Key limit exceeded",
                "metadata": {"limit_source": "openrouter_key_limit"}}}),
        ),
    ] {
        let fake = fake_upstream(Behaviour {
            error: Some((status, body.to_string())),
            ..Behaviour::default()
        })
        .await;
        let proxy = starter_proxy(&fake).await;
        let (session, mut events) = proxy.start_session(starter(spend("1"))).unwrap();
        let client = client();
        for _ in 0..2 {
            let (s, _) = call(&client, &proxy.base_url(), Some(TOKEN), &chat_body(false)).await;
            assert_eq!(s.as_u16(), status, "passed through as it came");
        }
        let ev = drain(&mut events);
        assert_eq!(key_failures(&ev).len(), 1, "{status}: once, {ev:?}");
        assert!(
            ev.iter().any(|e| matches!(e,
                SessionEvent::StarterKeyFailed(_, s) if *s == status)),
            "{status}: the event carries the status as a number"
        );
        assert!(
            !format!("{ev:?}").contains(STARTER_KEY),
            "{status}: no key in the events"
        );
        assert!(
            !ev.iter().any(|e| matches!(e, SessionEvent::CapHit(_))),
            "{status}: the session goes on"
        );
        session.stop(None).await;
        proxy.shutdown().await;
    }

    // A 400 or a moderation 403 is not the key's.
    for (status, body) in [
        (400, json!({"error": {"message": "bad request"}})),
        // A downstream provider's own 401/402 is not B's key (provider_name).
        (
            401,
            json!({"error": {"message": "x", "metadata": {"provider_name": "P"}}}),
        ),
        (
            402,
            json!({"error": {"message": "x", "metadata": {"provider_name": "P"}}}),
        ),
        (403, json!({"error": {"message": "flagged by moderation"}})),
        // Free text naming a budget or workspace is not the key's (G-c).
        (
            403,
            json!({"error": {"message": "Workspace budget exceeded"}}),
        ),
        (
            403,
            json!({"error": {"message": "budget", "metadata": {"flagged_input": "workspace budget"}}}),
        ),
        (429, json!({"error": {"message": "slow down"}})),
        (500, json!({"error": {"message": "oops"}})),
    ] {
        let fake = fake_upstream(Behaviour {
            error: Some((status, body.to_string())),
            ..Behaviour::default()
        })
        .await;
        let proxy = starter_proxy(&fake).await;
        let (session, mut events) = proxy.start_session(starter(spend("1"))).unwrap();
        let (s, _) = call(&client(), &proxy.base_url(), Some(TOKEN), &chat_body(false)).await;
        assert_eq!(s.as_u16(), status);
        assert!(key_failures(&drain(&mut events)).is_empty(), "{status}");
        session.stop(None).await;
        proxy.shutdown().await;
    }
}

/// A body over the 1 MiB error bound is dropped: a 403 cannot be read, so it
/// does not mark; a 401 or 402 marks on the status alone.
#[tokio::test]
async fn an_oversized_error_body_marks_on_status_only() {
    let big = "x".repeat(1024 * 1024 + 1024);
    for (status, marks) in [(401, true), (402, true), (403, false)] {
        let body = json!({"error": {"message": big,
            "metadata": {"limit_source": "openrouter_key_limit"}}});
        let fake = fake_upstream(Behaviour {
            error: Some((status, body.to_string())),
            ..Behaviour::default()
        })
        .await;
        let proxy = starter_proxy(&fake).await;
        let (session, mut events) = proxy.start_session(starter(spend("1"))).unwrap();
        let _ = call(&client(), &proxy.base_url(), Some(TOKEN), &chat_body(false)).await;
        let n = key_failures(&drain(&mut events)).len();
        assert_eq!(n, usize::from(marks), "{status}");
        session.stop(None).await;
        proxy.shutdown().await;
    }
}
