//! Mode 1 caps (#284): a metered Mode 1 proxy runs each task in a session
//! on B's own key, counted and capped as Mode 2 counts and caps A's; with
//! no session the profile token gets nothing upstream but the readiness
//! probe, at a bounded rate.

mod common;

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::time::Duration;

use batonly_core::grant::Caps;
use batonly_core::jws::{self, DocumentType};
use batonly_core::types::DeviceId;
use batonly_proxy::{
    PROBE_REPLY, Passthrough, Payer, PriceSource, ProbeLimits, Proxy, ProxyConfig, ProxyError,
    Reason, Secret, SessionEvent, SessionParams, UsageRecord,
};
use common::*;
use hyper::StatusCode;
use serde_json::{Value, json};
use tokio::sync::mpsc::UnboundedReceiver;

const SLOW: Duration = Duration::from_secs(3600);
const TOKEN: &str = "btyp_profile-token-for-the-mode1-test";
const B_KEY: &str = "sk-b-own-key";

fn drain(events: &mut UnboundedReceiver<SessionEvent>) -> Vec<SessionEvent> {
    let mut out = Vec::new();
    while let Ok(e) = events.try_recv() {
        out.push(e);
    }
    out
}

fn cap_hits(events: &[SessionEvent]) -> Vec<Reason> {
    events
        .iter()
        .filter_map(|e| match e {
            SessionEvent::CapHit(r) => Some(*r),
            _ => None,
        })
        .collect()
}

fn records(events: &[SessionEvent]) -> Vec<UsageRecord> {
    events
        .iter()
        .filter_map(|e| match e {
            SessionEvent::Usage(r) => Some(r.clone()),
            _ => None,
        })
        .collect()
}

/// A metered Mode 1 proxy on the fake, with B's key, the profile token and
/// a probe secret; `probe` limits and `prices` as given.
async fn mode1_proxy(
    fake: &Fake,
    prices: PriceSource,
    probe: ProbeLimits,
    key: Option<&str>,
) -> (Proxy, Secret) {
    let probe_secret = Secret::generate_probe();
    let proxy = Proxy::bind(ProxyConfig {
        profile_token: Some(Secret::new(TOKEN)),
        probe_secret: Some(probe_secret.clone()),
        refuse_profile_tools: true,
        profile_tools_allowed: Vec::new(),
        prices,
        passthrough: Some(Passthrough {
            key: key.map(Secret::new),
            metered: true,
            probe,
            probe_store: None,
            probe_model: None,
            friends: false,
        }),
        ..test_config(fake, SLOW)
    })
    .await
    .unwrap();
    (proxy, probe_secret)
}

/// A Mode 1 task's session: B pays; whatever key the params name is not
/// used.
fn mode1(caps: Caps) -> SessionParams {
    SessionParams {
        payer: Payer::Provider,
        ..params(caps)
    }
}

fn probe_body(secret: &str) -> Value {
    json!({"model": MODEL, "messages": [
        {"role": "system", "content": "You are a shared agent."},
        {"role": "user", "content": format!(
            "Batonly connector readiness check {secret}. Reply with the single word: ready"
        )},
    ]})
}

/// The spend cap stops a Mode 1 task on B's key as it stops a Mode 2 task
/// on A's: requests are clamped and metered from the reported cost, the
/// proxy refuses with 403 `cap_spend` and reports the cap hit, and the
/// final record is Mode 1's (`mode: 1`, `payer: "provider"`) with the real
/// spend. B's key goes upstream, never the profile token, and B's own
/// routing is left alone (no forced zero retention, provider order or
/// `max_price`); usage reporting is asked for.
#[tokio::test]
async fn a_mode1_task_stops_at_its_spend_cap_on_bs_key() {
    let fake = fake_upstream(Behaviour::default()).await;
    let (proxy, _) = mode1_proxy(&fake, price_table(), ProbeLimits::default(), Some(B_KEY)).await;
    let (session, mut events) = proxy.start_session(mode1(spend("0.01"))).unwrap();
    let client = client();
    let base = proxy.base_url();
    let mut body = chat_body(false);
    body["provider"] = json!({"order": ["SomeProvider"], "allow_fallbacks": false});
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
    assert!(ok >= 5, "4 full answers and a clamped one, got {ok}");
    let cap = 10_000_000_000;
    let billed = fake.state.billed();
    let metered = session.totals().cost_pico;
    assert!(billed <= cap, "billed {billed} > cap {cap}");
    assert!(
        metered >= billed,
        "meter under-counts: {metered} < {billed}"
    );
    let sent = fake.state.last_body();
    assert!(sent["max_tokens"].as_u64().unwrap() < 4000, "{sent}");
    assert_eq!(sent["usage"], json!({"include": true}));
    // B's own routing is kept; the spend cap adds only `max_price` at the
    // list price the clamp used (#284 review F6): no zero retention, no
    // provider order of the proxy's.
    let provider = sent["provider"].as_object().unwrap();
    assert_eq!(provider["order"], json!(["SomeProvider"]));
    assert_eq!(provider["allow_fallbacks"], false);
    assert!(provider["max_price"]["completion"].as_f64().unwrap() >= 0.6);
    assert!(provider["max_price"]["prompt"].as_f64().unwrap() >= 0.15);
    assert_eq!(provider.len(), 3, "{provider:?}");
    assert!(
        fake.state
            .auth
            .lock()
            .unwrap()
            .iter()
            .all(|a| a == &format!("Bearer {B_KEY}")),
        "B's key upstream, never the profile token or the params' key"
    );

    let ev = drain(&mut events);
    assert_eq!(cap_hits(&ev), vec![Reason::CapSpend]);
    let fin = records(&ev).pop().unwrap();
    assert!(fin.is_final);
    assert_eq!(fin.document["mode"], 1);
    assert_eq!(fin.document["payer"], "provider");
    assert_eq!(fin.document["cap_hit"], "cap_spend");
    assert_eq!(fin.document["model"]["cost_source"], "provider_reported");
    assert_eq!(
        fin.document["model"]["cost_usd"],
        batonly_proxy::money::format_pico(metered)
    );
    assert!(
        fin.document["model"].get("by_model").is_none(),
        "which model B uses is B's own"
    );
    let kid = DeviceId::from_verifying_key(&signer().verifying_key());
    jws::verify(&fin.document, &kid, DocumentType::UsageRecord).expect("record verifies");
    // After the trip, the same reason; then, with the session gone, the
    // profile token still gets it (no task to charge, nothing upstream).
    let n = fake.state.requests.load(Ordering::SeqCst);
    let (s, b) = call(&client, &base, Some(TOKEN), &chat_body(false)).await;
    assert_eq!(
        (s, error_code(&b).as_str()),
        (StatusCode::FORBIDDEN, "cap_spend")
    );
    session.stop(None).await;
    let (s, b) = call(&client, &base, Some(TOKEN), &chat_body(false)).await;
    assert_eq!(
        (s, error_code(&b).as_str()),
        (StatusCode::FORBIDDEN, "cap_spend")
    );
    assert_eq!(
        fake.state.requests.load(Ordering::SeqCst),
        n,
        "nothing upstream"
    );
    proxy.shutdown().await;
}

/// The turn cap counts B's model requests per task; a task with no spend
/// cap is not clamped (the agent's request goes as sent, but for usage
/// reporting) and its record still carries the real spend.
#[tokio::test]
async fn a_mode1_task_stops_at_its_turn_cap_without_a_spend_cap() {
    let fake = fake_upstream(Behaviour {
        tokens: 3,
        ..Behaviour::default()
    })
    .await;
    let (proxy, _) = mode1_proxy(&fake, price_table(), ProbeLimits::default(), Some(B_KEY)).await;
    let caps = Caps {
        turns: Some(2),
        ..Caps::default()
    };
    let (session, mut events) = proxy.start_session(mode1(caps)).unwrap();
    let client = client();
    let base = proxy.base_url();
    for stream in [false, true] {
        let (s, _) = call(&client, &base, Some(TOKEN), &chat_body(stream)).await;
        assert_eq!(s, StatusCode::OK);
        let sent = fake.state.last_body();
        assert!(sent.get("max_tokens").is_none(), "not clamped: {sent}");
        assert!(sent.get("provider").is_none(), "no routing added: {sent}");
    }
    let (s, b) = call(&client, &base, Some(TOKEN), &chat_body(false)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&b), "cap_turns");
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 2);
    let ev = drain(&mut events);
    assert_eq!(cap_hits(&ev), vec![Reason::CapTurns]);
    let fin = records(&ev).pop().unwrap();
    assert_eq!(fin.document["turns"], 2);
    assert_eq!(fin.document["payer"], "provider");
    assert_eq!(fin.document["model"]["cost_source"], "provider_reported");
    assert_eq!(
        fin.document["model"]["cost_usd"],
        batonly_proxy::money::format_pico(fake.state.billed()),
        "the real spend"
    );
    assert!(fin.document["caps"].get("spend_usd").is_none());
    session.stop(None).await;
    proxy.shutdown().await;
}

/// B's model on an endpoint with no price list and no key (a local
/// OpenAI-compatible server): a task without a spend cap is served, its
/// request goes as sent (no OpenRouter `usage` field, no `Authorization`),
/// tokens are counted, and a cost no response reports is `unknown`. A task
/// with a spend cap can't be capped there: its calls are refused (the
/// connector never gives one such a cap).
#[tokio::test]
async fn without_a_price_only_uncapped_spend_is_served_and_its_cost_is_unknown() {
    let fake = fake_upstream(Behaviour {
        tokens: 5,
        report_cost: false,
        ..Behaviour::default()
    })
    .await;
    let (proxy, _) = mode1_proxy(
        &fake,
        PriceSource::Fixed(HashMap::new()),
        ProbeLimits::default(),
        None,
    )
    .await;
    let client = client();
    let base = proxy.base_url();
    let (session, mut events) = proxy.start_session(mode1(Caps::default())).unwrap();
    let (s, b) = call(&client, &base, Some(TOKEN), &chat_body(false)).await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    let sent = fake.state.last_body();
    assert!(sent.get("usage").is_none(), "{sent}");
    assert_eq!(fake.state.auth.lock().unwrap().last().unwrap(), "");
    let fin = session.stop(None).await;
    assert_eq!(fin.document["model"]["cost_source"], "unknown");
    assert_eq!(fin.document["model"]["output_tokens"], 5);
    assert_eq!(fin.document["turns"], 1);
    drop(drain(&mut events));

    let (session, _events) = proxy.start_session(mode1(spend("1"))).unwrap();
    let (s, b) = call(&client, &base, Some(TOKEN), &chat_body(false)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(error_code(&b), "model_price_unknown");
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 1);
    session.stop(None).await;
    proxy.shutdown().await;
}

/// B's key is not A's: an upstream 401 or 402 on it is no key reason. It
/// reaches the agent as it came (the turn fails), and the task goes on.
#[tokio::test]
async fn bs_key_errors_pass_through_and_end_nothing() {
    let fake = fake_upstream(Behaviour {
        error: Some((
            401,
            json!({"error": {"message": "User not found.", "code": 401}}).to_string(),
        )),
        ..Behaviour::default()
    })
    .await;
    let (proxy, _) = mode1_proxy(&fake, price_table(), ProbeLimits::default(), Some(B_KEY)).await;
    let (session, mut events) = proxy.start_session(mode1(spend("1"))).unwrap();
    let client = client();
    let (s, _) = call(&client, &proxy.base_url(), Some(TOKEN), &chat_body(false)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(session.cap_hit().is_none());
    fake.state.set(|b| b.error = None);
    let (s, _) = call(&client, &proxy.base_url(), Some(TOKEN), &chat_body(false)).await;
    assert_eq!(s, StatusCode::OK);
    let fin = session.stop(None).await;
    assert!(fin.document["cap_hit"].is_null());
    assert_eq!(cap_hits(&drain(&mut events)), Vec::new());
    proxy.shutdown().await;
}

/// With no task's session the profile token reaches nothing upstream (a
/// turn that outlived its task, `runtime_may_continue`, spends nothing),
/// and only Mode 1 sessions run here: a Mode 2 one is refused, and a Mode 1
/// one is refused on a Mode 2 proxy.
#[tokio::test]
async fn no_session_no_spend_and_sessions_match_the_proxy() {
    let fake = fake_upstream(Behaviour::default()).await;
    let (proxy, _) = mode1_proxy(&fake, price_table(), ProbeLimits::default(), Some(B_KEY)).await;
    let client = client();
    let (s, b) = call(&client, &proxy.base_url(), Some(TOKEN), &chat_body(false)).await;
    assert_eq!(
        (s, error_code(&b).as_str()),
        (StatusCode::FORBIDDEN, "task_ended")
    );
    let (s, _) = call(&client, &proxy.base_url(), Some("other"), &chat_body(false)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 0);
    assert!(matches!(
        proxy.start_session(params(spend("1"))),
        Err(ProxyError::Passthrough)
    ));
    let (first, _ev) = proxy.start_session(mode1(Caps::default())).unwrap();
    assert!(matches!(
        proxy.start_session(mode1(Caps::default())),
        Err(ProxyError::Busy)
    ));
    first.stop(None).await;
    let mut own_url = mode1(Caps::default());
    own_url.upstream_base_url = Some(fake.base_url());
    assert!(matches!(
        proxy.start_session(own_url),
        Err(ProxyError::NotMode1)
    ));
    proxy.shutdown().await;

    let mode2 = proxy_for(&fake, SLOW).await;
    assert!(matches!(
        mode2.start_session(mode1(spend("1"))),
        Err(ProxyError::NotMode1)
    ));
    mode2.shutdown().await;
}

/// The readiness probe on B's key, bounded (#284): the first goes to the
/// model (the probe secret taken out), and once answered later probes are
/// answered here, with or without a session, charged to no task.
#[tokio::test]
async fn an_answered_mode1_probe_vouches_for_the_model() {
    let fake = fake_upstream(Behaviour {
        tokens: 2,
        ..Behaviour::default()
    })
    .await;
    let (proxy, secret) =
        mode1_proxy(&fake, price_table(), ProbeLimits::default(), Some(B_KEY)).await;
    let client = client();
    let base = proxy.base_url();
    let probe = probe_body(secret.expose());
    let upstream = || fake.state.requests.load(Ordering::SeqCst);

    let (s, _) = call(&client, &base, Some(TOKEN), &probe).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(upstream(), 1, "the first probe reaches the model");
    let sent = fake.state.last_body().to_string();
    assert!(
        !sent.contains(secret.expose()),
        "the secret stays here: {sent}"
    );
    assert!(sent.contains("[readiness check]"), "{sent}");
    assert_eq!(
        fake.state.auth.lock().unwrap()[0],
        format!("Bearer {B_KEY}")
    );

    // Proven: answered here, also while a task's session runs (not
    // charged to it).
    let (session, _ev) = proxy.start_session(mode1(spend("1"))).unwrap();
    for stream in [false, true, false] {
        let mut p = probe.clone();
        p["stream"] = json!(stream);
        let (s, b) = call(&client, &base, Some(TOKEN), &p).await;
        assert_eq!(s, StatusCode::OK);
        assert!(String::from_utf8_lossy(&b).contains(PROBE_REPLY));
    }
    assert_eq!(upstream(), 1);
    assert_eq!(session.totals().turns, 0, "no probe is the task's");
    assert_eq!(proxy.probes_answered(), 3);
    session.stop(None).await;
    proxy.shutdown().await;
}

/// A probe the model fails backs off: until then probes are refused here
/// (403 `probe_deferred`) and nothing reaches the model; the backoff
/// doubles; and a probe the model answers ends it.
#[tokio::test]
async fn a_failed_mode1_probe_backs_off() {
    let fake = fake_upstream(Behaviour {
        tokens: 2,
        error: Some((503, "{}".into())),
        ..Behaviour::default()
    })
    .await;
    let limits = ProbeLimits {
        proven_for: SLOW,
        retry_min: Duration::from_secs(2),
        retry_max: SLOW,
        ..ProbeLimits::default()
    };
    let (proxy, secret) = mode1_proxy(&fake, price_table(), limits, Some(B_KEY)).await;
    let client = client();
    let base = proxy.base_url();
    let probe = probe_body(secret.expose());
    let upstream = || fake.state.requests.load(Ordering::SeqCst);
    let deferred = |(s, b): (StatusCode, bytes::Bytes)| {
        s == StatusCode::FORBIDDEN && error_code(&b) == "probe_deferred"
    };

    let (s, _) = call(&client, &base, Some(TOKEN), &probe).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(upstream(), 1);
    for _ in 0..3 {
        assert!(deferred(call(&client, &base, Some(TOKEN), &probe).await));
    }
    assert_eq!(upstream(), 1, "held back: nothing upstream");
    // After the 2 s backoff, one more try; it fails again: 4 s now.
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let (s, _) = call(&client, &base, Some(TOKEN), &probe).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(upstream(), 2);
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert!(deferred(call(&client, &base, Some(TOKEN), &probe).await));
    assert_eq!(upstream(), 2, "the backoff doubled");
    // The model answers the next one: proven, answered here from then on.
    fake.state.set(|b| b.error = None);
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let (s, _) = call(&client, &base, Some(TOKEN), &probe).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(upstream(), 3);
    let (s, _) = call(&client, &base, Some(TOKEN), &probe).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(upstream(), 3);
    proxy.shutdown().await;
}

/// The probe of a shared agent allowed no tools is refused like any of its
/// requests when it offers tools, before it can reach the model.
#[tokio::test]
async fn a_mode1_probe_that_offers_tools_is_refused() {
    let fake = fake_upstream(Behaviour::default()).await;
    let (proxy, secret) =
        mode1_proxy(&fake, price_table(), ProbeLimits::default(), Some(B_KEY)).await;
    let mut probe = probe_body(secret.expose());
    probe["tools"] = json!([{"type": "function", "function": {"name": "terminal"}}]);
    let (s, b) = call(&client(), &proxy.base_url(), Some(TOKEN), &probe).await;
    assert_eq!(
        (s, error_code(&b).as_str()),
        (StatusCode::FORBIDDEN, "shared_agent_tools")
    );
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 0);
    proxy.shutdown().await;
}

#[derive(Debug, Default)]
struct MemStore(std::sync::Mutex<batonly_proxy::ProbeState>);

impl batonly_proxy::ProbeStore for MemStore {
    fn load(&self) -> batonly_proxy::ProbeState {
        *self.0.lock().unwrap()
    }
    fn save(&self, state: &batonly_proxy::ProbeState) {
        *self.0.lock().unwrap() = *state;
    }
}

/// #284 review M1: two proxies built one after the other from the same
/// store (a connector crash loop) send B's model one probe between them
/// inside the window: answered, it vouches for the model across the
/// restart; failed, the next proxy holds the probe back.
#[tokio::test]
async fn the_probe_budget_is_kept_across_proxies() {
    for fails in [false, true] {
        let fake = fake_upstream(Behaviour {
            tokens: 2,
            error: fails.then(|| (503, "{}".to_owned())),
            ..Behaviour::default()
        })
        .await;
        let store = std::sync::Arc::new(MemStore::default());
        let mut statuses = Vec::new();
        for _ in 0..2 {
            let secret = Secret::generate_probe();
            let proxy = Proxy::bind(ProxyConfig {
                profile_token: Some(Secret::new(TOKEN)),
                probe_secret: Some(secret.clone()),
                refuse_profile_tools: true,
                profile_tools_allowed: Vec::new(),
                passthrough: Some(Passthrough {
                    key: Some(Secret::new(B_KEY)),
                    probe_store: Some(store.clone()),
                    ..Passthrough::default()
                }),
                ..test_config(&fake, SLOW)
            })
            .await
            .unwrap();
            let (s, _) = call(
                &client(),
                &proxy.base_url(),
                Some(TOKEN),
                &probe_body(secret.expose()),
            )
            .await;
            statuses.push(s);
            proxy.shutdown().await;
        }
        assert_eq!(
            fake.state.requests.load(Ordering::SeqCst),
            1,
            "fails {fails}"
        );
        let want = if fails {
            [StatusCode::SERVICE_UNAVAILABLE, StatusCode::FORBIDDEN]
        } else {
            [StatusCode::OK, StatusCode::OK]
        };
        assert_eq!(statuses, want);
    }
}

/// #284 review F4, F5: the probe asks the model for little, and an answer
/// without text (here an error object with HTTP 200) does not vouch for
/// the model: the next probe is held back.
#[tokio::test]
async fn a_probe_is_capped_and_a_2xx_error_does_not_vouch() {
    let fake = fake_upstream(Behaviour {
        error: Some((200, json!({"error": {"message": "overloaded"}}).to_string())),
        ..Behaviour::default()
    })
    .await;
    let (proxy, secret) =
        mode1_proxy(&fake, price_table(), ProbeLimits::default(), Some(B_KEY)).await;
    let mut probe = probe_body(secret.expose());
    probe["max_tokens"] = json!(100_000);
    let (s, _) = call(&client(), &proxy.base_url(), Some(TOKEN), &probe).await;
    assert_eq!(s, StatusCode::OK, "passed on as it came");
    assert!(fake.state.last_body()["max_tokens"].as_u64().unwrap() <= 256);
    let (s, b) = call(&client(), &proxy.base_url(), Some(TOKEN), &probe).await;
    assert_eq!(
        (s, error_code(&b).as_str()),
        (StatusCode::FORBIDDEN, "probe_deferred")
    );
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 1);
    proxy.shutdown().await;
}
