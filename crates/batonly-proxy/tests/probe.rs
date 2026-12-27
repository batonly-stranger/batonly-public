//! The connector's readiness probe: answered by the proxy itself, never
//! upstream, charged to nobody.

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

use batonly_proxy::{PROBE_REPLY, Proxy, ProxyConfig, Secret, UsageTotals};
use common::*;
use hyper::StatusCode;
use serde_json::{Value, json};

const SLOW: Duration = Duration::from_secs(3600);
const TOKEN: &str = "btyp_profile-token-for-the-probe-test";

fn probe_body(secret: &str, stream: bool) -> Value {
    json!({"model": MODEL, "stream": stream, "messages": [
        {"role": "system", "content": "You are a shared agent."},
        {"role": "user", "content": format!(
            "Batonly connector readiness check {secret}. Reply with the single word: ready"
        )},
    ]})
}

async fn probe_proxy(fake: &Fake) -> (Proxy, Secret) {
    let probe = Secret::generate_probe();
    let proxy = Proxy::bind(ProxyConfig {
        profile_token: Some(Secret::new(TOKEN)),
        probe_secret: Some(probe.clone()),
        ..test_config(fake, SLOW)
    })
    .await
    .unwrap();
    (proxy, probe)
}

/// The probe (profile token + probe secret) is answered locally, streamed
/// or not, with zero usage: nothing goes upstream, with or without a
/// session, and the session's meter does not move.
#[tokio::test]
async fn the_probe_is_answered_locally_and_charged_to_nobody() {
    let fake = fake_upstream(Behaviour::default()).await;
    let (proxy, probe) = probe_proxy(&fake).await;
    let client = client();
    let base = proxy.base_url();
    // Let the proxy be idle for a while, so a reset would show.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let (s, b) = call(
        &client,
        &base,
        Some(TOKEN),
        &probe_body(probe.expose(), false),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v["choices"][0]["message"]["content"], PROBE_REPLY);
    assert_eq!(v["choices"][0]["finish_reason"], "stop");
    assert_eq!(v["usage"]["cost"], 0);

    let (s, b) = call(
        &client,
        &base,
        Some(TOKEN),
        &probe_body(probe.expose(), true),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let text = String::from_utf8(b.to_vec()).unwrap();
    assert!(text.contains("\"content\":\"ready\""), "{text}");
    assert!(text.trim_end().ends_with("data: [DONE]"), "{text}");

    // A probe is not a leftover turn: the O22 quiet period keeps running.
    assert!(proxy.idle_for().unwrap() >= Duration::from_millis(200));
    // A non-probe profile-token request, by contrast, resets it.
    let (s, b) = call(&client, &base, Some(TOKEN), &chat_body(false)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&b), "task_ended");
    assert!(proxy.idle_for().unwrap() < Duration::from_millis(200));

    // During a session (a gateway restarted mid-task probes again): still
    // local, and not charged to the task.
    let (session, _ev) = proxy.start_session(params(spend("1"))).unwrap();
    let (s, _) = call(
        &client,
        &base,
        Some(TOKEN),
        &probe_body(probe.expose(), false),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(session.totals(), UsageTotals::default());
    session.stop(None).await;

    assert_eq!(
        fake.state.requests.load(Ordering::SeqCst),
        0,
        "nothing upstream"
    );
    assert_eq!(fake.state.billed(), 0);
    assert_eq!(proxy.probes_answered(), 3);
}

/// Without the exact secret in a `user` message, or under any token but the
/// profile token, a request gets the usual answers.
#[tokio::test]
async fn the_probe_needs_the_profile_token_and_the_exact_secret() {
    let fake = fake_upstream(Behaviour::default()).await;
    let (proxy, probe) = probe_proxy(&fake).await;
    let client = client();
    let base = proxy.base_url();

    // Profile token, no session: a wrong secret or none is `task_ended`.
    let wrong = Secret::generate_probe();
    for body in [probe_body(wrong.expose(), false), chat_body(false)] {
        let (s, b) = call(&client, &base, Some(TOKEN), &body).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert_eq!(error_code(&b), "task_ended");
    }
    // The secret in a system message is not the probe.
    let sys = json!({"model": MODEL, "messages": [{"role": "system", "content": probe.expose()}]});
    let (s, b) = call(&client, &base, Some(TOKEN), &sys).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&b), "task_ended");
    // Another token, or none, with the secret: 401.
    for t in [Some("btyp_someone-else"), None] {
        let (s, _) = call(&client, &base, t, &probe_body(probe.expose(), false)).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    // The per-task secret with the probe text is a normal, charged call.
    let (session, _ev) = proxy.start_session(params(spend("1"))).unwrap();
    let (s, _) = call(
        &client,
        &base,
        Some(session.secret().expose()),
        &probe_body(probe.expose(), false),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 1);
    assert_ne!(session.totals(), UsageTotals::default());
    session.stop(None).await;
    assert_eq!(proxy.probes_answered(), 0);
}

/// Without `probe_secret` the profile token behaves as before.
#[tokio::test]
async fn without_a_probe_secret_nothing_is_a_probe() {
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = Proxy::bind(ProxyConfig {
        profile_token: Some(Secret::new(TOKEN)),
        ..test_config(&fake, SLOW)
    })
    .await
    .unwrap();
    let body = probe_body("batonly-probe-00", false);
    let (s, b) = call(&client(), &proxy.base_url(), Some(TOKEN), &body).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&b), "task_ended");
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 0);
}

/// With no session, a profile-token body over 1 MiB is not read on: it
/// gets 403 `task_ended` (not 413), even with the probe secret in it, and
/// counts as idle activity. With a session the full limit applies.
#[tokio::test]
async fn idle_profile_token_bodies_are_small() {
    let fake = fake_upstream(Behaviour::default()).await;
    let (proxy, probe) = probe_proxy(&fake).await;
    let client = client();
    let base = proxy.base_url();
    let padding = "x".repeat(1024 * 1024 + 1024); // just over the 1 MiB idle limit
    let mut big = probe_body(probe.expose(), false);
    big["messages"][0]["content"] = json!(padding);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (s, b) = call(&client, &base, Some(TOKEN), &big).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&b), "task_ended");
    assert!(
        proxy.idle_for().unwrap() < Duration::from_millis(200),
        "counted as idle activity"
    );
    assert_eq!(proxy.probes_answered(), 0);
    // During a session the same body is a normal (charged) call.
    let (session, _ev) = proxy.start_session(params(spend("1"))).unwrap();
    let mut big_task = chat_body(false);
    big_task["messages"][0]["content"] = json!(padding);
    let (s, _) = call(&client, &base, Some(TOKEN), &big_task).await;
    assert_eq!(s, StatusCode::OK);
    session.stop(None).await;
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 1);
}

/// #438: with `refuse_profile_tools`, a profile-token request that offers
/// the model tools (`tools` or `functions`, any non-empty shape) is refused
/// 403 `shared_agent_tools` and never goes upstream; one without tools (or
/// with an empty list) is served; without the switch tools pass as before.
#[tokio::test]
async fn a_shared_agent_offered_tools_is_refused() {
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = Proxy::bind(ProxyConfig {
        profile_token: Some(Secret::new(TOKEN)),
        refuse_profile_tools: true,
        profile_tools_allowed: Vec::new(),
        ..test_config(&fake, SLOW)
    })
    .await
    .unwrap();
    let client = client();
    let base = proxy.base_url();
    let (session, _ev) = proxy.start_session(params(spend("1"))).unwrap();
    let with = |k: &str, v: Value| {
        let mut b = chat_body(false);
        b[k] = v;
        b
    };
    let tool = json!([{"type": "function", "function": {"name": "terminal", "parameters": {}}}]);
    for body in [
        with("tools", tool.clone()),
        with("functions", json!([{"name": "terminal", "parameters": {}}])),
        with("tools", json!({"terminal": {}})),
        with("plugins", json!([{"id": "web"}])),
        with("web_search_options", json!({"search_context_size": "low"})),
        with("model", json!(format!("{MODEL}:online"))),
        with("model", json!(format!("{MODEL}:ONLINE"))),
        // #524 refuses a server tool for every caller (400); the shared
        // agent's refusal comes first.
        with("tools", json!([{"type": "openrouter:web_search"}])),
        // HM-01: a preset can carry tools of its own; 403 in both modes.
        with("preset", json!("p")),
        with("model", json!("@preset/mine")),
        with("model", json!(format!("{MODEL}@preset/mine"))),
    ] {
        let (s, b) = call(&client, &base, Some(TOKEN), &body).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(error_code(&b), "shared_agent_tools");
    }
    // Case variants and non-ASCII look-alikes of a checked field (a decoder
    // folding Unicode case reads `toolſ` as `tools`): 400, as in Mode 1.
    for body in [
        with("Functions", json!([{"name": "terminal", "parameters": {}}])),
        with("Tools", tool.clone()),
        with("toolſ", tool.clone()),
        with("max_to\u{212a}ens", json!(1_000_000)),
    ] {
        let (s, b) = call(&client, &base, Some(TOKEN), &body).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(error_code(&b), "unsupported_parameter");
    }
    assert_eq!(
        fake.state.requests.load(Ordering::SeqCst),
        0,
        "nothing upstream"
    );
    for body in [with("tools", json!([])), with("plugins", json!([]))] {
        let (s, _) = call(&client, &base, Some(TOKEN), &body).await;
        assert_eq!(s, StatusCode::OK, "{body}");
    }
    let (s, _) = call(&client, &base, Some(TOKEN), &chat_body(false)).await;
    assert_eq!(s, StatusCode::OK);
    session.stop(None).await;

    // Without the switch (OpenClaw's shared agents may have tools).
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = Proxy::bind(ProxyConfig {
        profile_token: Some(Secret::new(TOKEN)),
        ..test_config(&fake, SLOW)
    })
    .await
    .unwrap();
    let (session, _ev) = proxy.start_session(params(spend("1"))).unwrap();
    let (s, _) = call(
        &client,
        &proxy.base_url(),
        Some(TOKEN),
        &with("tools", tool),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    // ... and #524's refusals stay 400 there.
    for body in [
        with("tools", json!([{"type": "openrouter:web_search"}])),
        with("model", json!(format!("{MODEL}:ONLINE"))),
        with("preset", json!("p")),
    ] {
        let (s, b) = call(&client, &proxy.base_url(), Some(TOKEN), &body).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(error_code(&b), "unsupported_parameter");
    }
    session.stop(None).await;
}

/// #438: unmetered Mode 1 pass-through (the runtime contract test's; the
/// connector meters, #284, `tests/mode1.rs`): the profile token's requests
/// go upstream as they are, with B's key and no session, cap or meter;
/// streamed or not; a request that offers tools is refused and never
/// forwarded; any other token is refused as before.
#[tokio::test]
async fn mode1_passes_through_with_bs_key_and_refuses_tools() {
    use batonly_proxy::Passthrough;
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = Proxy::bind(ProxyConfig {
        profile_token: Some(Secret::new(TOKEN)),
        refuse_profile_tools: true,
        profile_tools_allowed: Vec::new(),
        passthrough: Some(Passthrough {
            key: Some(Secret::new("sk-b-own-key")),
            metered: false,
            ..Passthrough::default()
        }),
        ..test_config(&fake, SLOW)
    })
    .await
    .unwrap();
    let client = client();
    let base = proxy.base_url();
    // No session runs: forwarded all the same.
    let (s, b) = call(&client, &base, Some(TOKEN), &chat_body(false)).await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    let (s, b) = call(&client, &base, Some(TOKEN), &chat_body(true)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(String::from_utf8_lossy(&b).contains("data:"));
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 2);
    assert!(
        fake.state
            .auth
            .lock()
            .unwrap()
            .iter()
            .all(|a| a == "Bearer sk-b-own-key"),
        "B's key upstream, never the profile token"
    );
    // Tools: refused here.
    let mut tools = chat_body(false);
    tools["tools"] = json!([{"type": "function", "function": {"name": "terminal"}}]);
    let (s, b) = call(&client, &base, Some(TOKEN), &tools).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&b), "shared_agent_tools");
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 2, "forwarded");
    // A fallback list: refused, not forwarded.
    let mut models = chat_body(false);
    models["models"] = json!(["openai/gpt-4o:online"]);
    let (s, b) = call(&client, &base, Some(TOKEN), &models).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(error_code(&b), "unsupported_parameter");
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 2, "forwarded");
    // Another token: refused.
    let (s, _) = call(&client, &base, Some("not-the-token"), &chat_body(false)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 2);
    proxy.shutdown().await;
}

/// HM-01: Mode 1 forwards the map it checked, not the bytes that came:
/// `tools` given twice (the parser keeps the last, an empty list) reaches
/// upstream once, empty, so a first-wins upstream never sees the tool. Case
/// variants and non-ASCII look-alikes of a checked field are refused 400
/// after the 403 tools refusal, as in Mode 2; a preset is a 403; and an
/// unmetered pass-through proxy starts no session, Mode 1's or Mode 2's.
#[tokio::test]
async fn mode1_forwards_what_it_checked_and_refuses_lookalikes() {
    use batonly_proxy::{Passthrough, ProxyError};
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = Proxy::bind(ProxyConfig {
        profile_token: Some(Secret::new(TOKEN)),
        refuse_profile_tools: true,
        profile_tools_allowed: Vec::new(),
        passthrough: Some(Passthrough {
            key: Some(Secret::new("sk-b-own-key")),
            metered: false,
            ..Passthrough::default()
        }),
        ..test_config(&fake, SLOW)
    })
    .await
    .unwrap();
    let client = client();
    let base = proxy.base_url();
    let tool = json!([{"type": "function", "function": {"name": "terminal", "parameters": {}}}]);

    let dup = format!(
        r#"{{"model":"{MODEL}","messages":[{{"role":"user","content":"hi"}}],"tools":{tool},"tools":[]}}"#
    );
    let (s, b) = call_raw(&client, &base, Some(TOKEN), &dup).await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    let raw = fake
        .state
        .raw_bodies
        .lock()
        .unwrap()
        .last()
        .cloned()
        .unwrap();
    let raw = String::from_utf8(raw.to_vec()).unwrap();
    assert_eq!(raw.matches("\"tools\"").count(), 1, "{raw}");
    assert!(
        !raw.contains("terminal"),
        "the checked map went upstream: {raw}"
    );
    assert_eq!(fake.state.last_body()["tools"], json!([]));
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 1);

    let with = |k: &str, v: Value| {
        let mut b = chat_body(false);
        b[k] = v;
        b
    };
    for body in [
        with("preset", json!("p")),
        with("model", json!("@preset/mine")),
        with("model", json!(format!("{MODEL}@preset/mine"))),
        with("model", json!("@mine")),
    ] {
        let (s, b) = call(&client, &base, Some(TOKEN), &body).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(error_code(&b), "shared_agent_tools");
    }
    // 403 before 400: tools offered beside a look-alike.
    let mut both = with("tools", tool.clone());
    both["Tools"] = json!([]);
    let (s, b) = call(&client, &base, Some(TOKEN), &both).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&b), "shared_agent_tools");
    for body in [
        with("Tools", tool.clone()),
        with("Functions", json!([{"name": "terminal", "parameters": {}}])),
        with("toolſ", tool.clone()),
        with("max_to\u{212a}ens", json!(1_000_000)),
    ] {
        let (s, b) = call(&client, &base, Some(TOKEN), &body).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(error_code(&b), "unsupported_parameter");
    }
    assert_eq!(
        fake.state.requests.load(Ordering::SeqCst),
        1,
        "nothing refused went upstream"
    );

    assert!(matches!(
        proxy.start_session(params(spend("1"))),
        Err(ProxyError::Passthrough)
    ));
    let mut mode1 = params(spend("1"));
    mode1.payer = batonly_proxy::Payer::Provider;
    assert!(matches!(
        proxy.start_session(mode1),
        Err(ProxyError::Passthrough)
    ));
    proxy.shutdown().await;
}

/// #438: Mode 1's pass-through accepts the endpoints B's own model used
/// before it existed, plain http to a LAN host included; Mode 2 keeps its
/// rule (https, or http on loopback only).
#[tokio::test]
async fn mode1_accepts_the_endpoints_mode1_accepted_before() {
    use batonly_proxy::Passthrough;
    for (url, passthrough, ok) in [
        ("http://192.168.1.20:8080/v1", true, true),
        ("http://gpu-box.lan:11434/v1", true, true),
        ("https://models.example/v1", true, true),
        ("ftp://192.168.1.20/v1", true, false),
        ("not a url", true, false),
        ("http://192.168.1.20:8080/v1", false, false),
        ("http://127.0.0.1:8080/v1", false, true),
    ] {
        let r = Proxy::bind(ProxyConfig {
            port: 0,
            upstream_base_url: url.to_owned(),
            profile_token: Some(Secret::new(TOKEN)),
            passthrough: passthrough.then(Passthrough::default),
            ..ProxyConfig::default()
        })
        .await;
        assert_eq!(r.is_ok(), ok, "{url} (pass-through {passthrough})");
        if let Ok(p) = r {
            p.shutdown().await;
        }
    }
}

/// M2-06: requests with the profile token move `idle_for` (the O22 quiet
/// period), never `free_for`, which counts from the last session's end, so
/// a caller can bound how long they postpone the next session.
#[tokio::test]
async fn profile_token_requests_do_not_move_free_for() {
    let fake = fake_upstream(Behaviour::default()).await;
    let (proxy, _probe) = probe_proxy(&fake).await;
    let client = client();
    let base = proxy.base_url();
    let (session, _ev) = proxy.start_session(params(spend("1"))).unwrap();
    assert!(proxy.free_for().is_none());
    session.stop(None).await;
    drop(session);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (s, b) = call(&client, &base, Some(TOKEN), &chat_body(false)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&b), "task_ended");
    assert!(proxy.idle_for().unwrap() < Duration::from_millis(200));
    assert!(proxy.free_for().unwrap() >= Duration::from_millis(200));
}
