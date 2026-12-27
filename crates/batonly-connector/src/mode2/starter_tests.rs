//! Starter sessions on the real Mode 2 proxy (12q, G-a, G-c): the session
//! runs only through `start_starter`, on B's starter key, behind the same
//! handover gate as every other start; a key failure and an upstream
//! failure reach the connector as typed facts only.
//!
//! The key in these tests is a distinctive fake. Nothing here calls a real
//! provider: the upstream is a local stand-in.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use batonly_client::credentials::mock::MODEL;
use batonly_core::a2a::TaskState;
use batonly_core::grant::Caps;
use batonly_core::types::{Mode, Timestamp};
use batonly_proxy::Proxy;
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use tokio::sync::mpsc;

use super::*;
use crate::orchestrator::{ProxyEvent, ProxyStart};
use crate::store::StarterTask;

pub(super) const TOKEN: &str = "btyp_test-profile-token-0123456789abcdef";
/// B's starter key in these tests: distinctive, so a leak is found by
/// searching for it.
const FAKE_KEY: &str = "sk-or-v1-FAKESTARTERKEY-9f3a1c7e5b2d4a60-DISTINCTIVE";

/// A model upstream that answers every chat call with `(status, body)` and
/// records the `Authorization` header it got.
pub(super) struct Up {
    pub(super) url: String,
    pub(super) auth: Arc<Mutex<Vec<String>>>,
}

pub(super) async fn upstream(status: u16, body: Value) -> Up {
    let auth = Arc::new(Mutex::new(Vec::new()));
    let reply = Arc::new(Mutex::new((status, body)));
    let (a, r) = (auth.clone(), reply.clone());
    let app = axum::Router::new().route(
        "/chat/completions",
        axum::routing::post(move |headers: axum::http::HeaderMap| {
            let (a, r) = (a.clone(), r.clone());
            async move {
                a.lock().unwrap().push(
                    headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_owned(),
                );
                let (s, b) = r.lock().unwrap().clone();
                (axum::http::StatusCode::from_u16(s).unwrap(), axum::Json(b))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Up { url, auth }
}

pub(super) fn ok_body() -> Value {
    json!({"id": "gen-1", "object": "chat.completion", "model": MODEL,
           "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
           "usage": {"prompt_tokens": 5, "completion_tokens": 1, "total_tokens": 6, "cost": 0.000_01}})
}

/// A [`ProxyMode2`] in front of `up`. With `starter` it holds the fake
/// starter key and says so in its settings. `quiet` is the handover wait.
pub(super) async fn proxy(
    up: &Up,
    starter: bool,
    quiet: Duration,
) -> (Arc<ProxyMode2>, mpsc::UnboundedReceiver<TaskEvent>) {
    let price = batonly_proxy::ModelPrice {
        input_per_token: 1_000,
        output_per_token: 1_000,
        per_request: 0,
        max_completion_tokens: None,
    };
    let p = Proxy::bind(batonly_proxy::ProxyConfig {
        upstream_base_url: up.url.clone(),
        prices: batonly_proxy::PriceSource::Fixed(HashMap::from([(MODEL.to_owned(), price)])),
        profile_token: Some(Secret::new(TOKEN)),
        starter_key: starter.then(|| Secret::new(FAKE_KEY)),
        reconcile_delays: vec![Duration::from_millis(1)],
        ..batonly_proxy::ProxyConfig::default()
    })
    .await
    .unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    let m = Arc::new(ProxyMode2::new(
        p,
        SigningKey::from_bytes(&[7u8; 32]),
        Mode2Settings {
            allowed_base_urls: vec![(Mode2Provider::OpenRouter, up.url.clone())],
            handover_quiet: quiet,
            starter,
            ..Mode2Settings::default()
        },
        tx,
    ));
    (m, rx)
}

pub(super) fn starter_task(id: &str) -> TaskRecord {
    let mut t = crate::store::tests::record(id, &format!("m-{id}"), TaskState::Submitted);
    t.mode = Mode::BHosts;
    t.caps.spend_usd = Some("0.25".parse().unwrap());
    t.starter = Some(Box::new(StarterTask {
        used: 1,
        of: 3,
        cap_usd: "0.25".parse().unwrap(),
        daily_budget_usd: "2.00".parse().unwrap(),
        requester_id: "rq-0000000000000000".to_owned(),
        day: "2026-12-01".to_owned(),
        key_failed: false,
        end_reason: None,
        fault: None,
        live_final_seq: None,
    }));
    t
}

pub(super) fn mode2_task(id: &str) -> TaskRecord {
    let mut t = crate::store::tests::record(id, &format!("m-{id}"), TaskState::Submitted);
    t.mode = Mode::APaysTokens;
    t.caps.spend_usd = Some("0.50".parse().unwrap());
    t
}

/// A's key for a Mode 2 task, naming the stand-in upstream.
pub(super) fn a_key(base: &str) -> Credential {
    Credential {
        credential_id: "019a7a3e-5c00-7000-8000-0000000000e1".parse().unwrap(),
        provider: Mode2Provider::OpenRouter,
        format: Mode2Format::OpenAiChatCompletions,
        base_url: base.to_owned(),
        api_key: "sk-or-v1-a-side-key-1".to_owned(),
        limit_usd: "0.50".parse().unwrap(),
        expires_at: Timestamp::now().plus_seconds(3600),
    }
}

/// One model call of B's agent with the profile token; its status.
async fn call(m: &ProxyMode2) -> u16 {
    let client: hyper_util::client::legacy::Client<_, http_body_util::Full<bytes::Bytes>> =
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build_http();
    let body = json!({"model": MODEL, "max_tokens": 100,
                      "messages": [{"role": "user", "content": "title?"}]});
    let req = hyper::Request::post(format!("{}/chat/completions", m.base_url()))
        .header("authorization", format!("Bearer {TOKEN}"))
        .header("content-type", "application/json")
        .body(http_body_util::Full::new(bytes::Bytes::from(
            body.to_string(),
        )))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    let status = resp.status().as_u16();
    let _ = resp.into_body().collect().await;
    status
}

pub(super) fn now() -> Timestamp {
    Timestamp::now()
}

/// G-a: a starter session starts only through `start_starter`, on B's
/// starter key, B paying, with the starter caps; `start` and `resume`
/// refuse the record, whatever their defaults are.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_starter_session_starts_only_through_start_starter_on_the_starter_key() {
    let up = upstream(200, ok_body()).await;
    let (m, _rx) = proxy(&up, true, Duration::ZERO).await;
    let t = starter_task("tsk_s");
    assert!(matches!(m.start(&t, now()).await, ProxyStart::Refused(_)));
    assert!(matches!(m.resume(&t, now()).await, ProxyStart::Refused(_)));
    assert!(!m.session_running("tsk_s"));
    assert_eq!(m.start_starter(&t, now()).await, ProxyStart::Created);
    assert_eq!(m.start_starter(&t, now()).await, ProxyStart::AlreadyRunning);
    assert_eq!(call(&m).await, 200);
    // The upstream was called with B's starter key, and with nothing else.
    assert_eq!(*up.auth.lock().unwrap(), [format!("Bearer {FAKE_KEY}")]);
    let rec = m.stop_with_record("tsk_s").await.expect("a final record");
    assert_eq!(rec["payer"], "provider");
    assert_eq!(rec["caps"]["spend_usd"], "0.25");
    // The signed record, which goes to A, holds nothing of the key.
    assert!(!rec.to_string().contains(FAKE_KEY));
    assert!(!format!("{m:?}").contains(FAKE_KEY));
}

/// Without a bound key, and for a record that is not a starter task, a
/// starter start is refused; a record with `starter` is never a Mode 2
/// task.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_starter_start_needs_the_bound_key_and_a_starter_record() {
    let up = upstream(200, ok_body()).await;
    let (no_key, _rx) = proxy(&up, false, Duration::ZERO).await;
    let t = starter_task("tsk_s");
    let r = no_key.start_starter(&t, now()).await;
    assert!(
        matches!(&r, ProxyStart::Refused(w) if w.contains("no starter key")),
        "{r:?}"
    );
    let (m, _rx) = proxy(&up, true, Duration::ZERO).await;
    let mut plain = starter_task("tsk_p");
    plain.starter = None;
    assert!(matches!(
        m.start_starter(&plain, now()).await,
        ProxyStart::Refused(_)
    ));
    let mut mode2 = starter_task("tsk_m");
    mode2.mode = Mode::APaysTokens;
    assert!(matches!(
        m.start_starter(&mode2, now()).await,
        ProxyStart::Refused(_)
    ));
    assert!(!m.session_running("tsk_p") && !m.session_running("tsk_m"));
}

/// G-a (f): a starter session on a pass-through (Mode 1) proxy is refused,
/// with the key flag set or not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_starter_session_on_a_passthrough_proxy_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let m = crate::daemon::config::HermesModel {
        provider: "custom".into(),
        model: "test/model".into(),
        base_url: Some("http://127.0.0.1:9/v1".into()),
        api_key_env: None,
        api_key_file: None,
        friends: false,
    };
    for starter in [false, true] {
        let (p, _) = crate::mode2::bind_mode1(
            &m.model,
            "http://127.0.0.1:9/v1".into(),
            None,
            Some(crate::mode2::Mode1Metering {
                prices: crate::mode2::mode1_prices(&m),
                connector_dir: dir.path().to_owned(),
                friends: false,
            }),
        )
        .await
        .unwrap();
        let (tx, _rx) = mpsc::unbounded_channel();
        let pm = ProxyMode2::new(
            p,
            SigningKey::from_bytes(&[7u8; 32]),
            Mode2Settings {
                handover_quiet: Duration::ZERO,
                starter,
                ..Mode2Settings::default()
            },
            tx,
        );
        let r = pm.start_starter(&starter_task("tsk_s"), now()).await;
        assert!(matches!(r, ProxyStart::Refused(_)), "{starter}: {r:?}");
        assert!(!pm.session_running("tsk_s"));
    }
}

/// G-a (a): a starter task waits while another metered session runs on the
/// same profile, and the other waits for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_starter_session_waits_for_a_running_mode_2_session_and_the_reverse() {
    let up = upstream(200, ok_body()).await;
    let (m, _rx) = proxy(&up, true, Duration::ZERO).await;
    let mode2 = mode2_task("tsk_m");
    assert!(
        m.register("tsk_m", &a_key(&up.url), &Caps::default())
            .await
            .is_none()
    );
    assert_eq!(m.start(&mode2, now()).await, ProxyStart::Created);
    let s = starter_task("tsk_s");
    assert_eq!(m.start_starter(&s, now()).await, ProxyStart::Busy);
    let _ = m.stop_with_record("tsk_m").await;
    assert_eq!(m.start_starter(&s, now()).await, ProxyStart::Created);
    // The reverse: a Mode 2 task waits for the starter session.
    let other = mode2_task("tsk_n");
    assert!(
        m.register("tsk_n", &a_key(&up.url), &Caps::default())
            .await
            .is_none()
    );
    assert_eq!(m.start(&other, now()).await, ProxyStart::Busy);
    // And a second starter task.
    assert_eq!(
        m.start_starter(&starter_task("tsk_t"), now()).await,
        ProxyStart::Busy
    );
}

/// G-a (b): a starter session does not start inside the quiet window after
/// a session ended (the same gate as every other start): a stray turn of
/// the ended task is refused instead of charged to B's key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_starter_session_waits_out_the_quiet_window_after_a_session_ended() {
    let up = upstream(200, ok_body()).await;
    // The proxy keeps its own monotonic clock, so the windows are wide: the
    // stop and the next start both fall inside one window, however slow the
    // machine is.
    let quiet = Duration::from_secs(4);
    let (m, _rx) = proxy(&up, true, quiet).await;
    tokio::time::sleep(quiet + Duration::from_millis(200)).await;
    let first = starter_task("tsk_a");
    assert_eq!(m.start_starter(&first, now()).await, ProxyStart::Created);
    let _ = m.stop_with_record("tsk_a").await;
    let next = starter_task("tsk_b");
    assert_eq!(m.start_starter(&next, now()).await, ProxyStart::Busy);
    tokio::time::sleep(quiet + Duration::from_millis(200)).await;
    assert_eq!(m.start_starter(&next, now()).await, ProxyStart::Created);
}

/// G-a (h): after a restart there is no session to resume: `resume`
/// refuses a starter record, so a task found running is stopped and ends
/// `interrupted` (orchestrator tests), never reattached to a session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_starter_record_is_never_resumed() {
    let up = upstream(200, ok_body()).await;
    let (m, _rx) = proxy(&up, true, Duration::ZERO).await;
    let mut t = starter_task("tsk_s");
    t.state = TaskState::Working;
    assert!(matches!(m.resume(&t, now()).await, ProxyStart::Refused(_)));
    assert!(!m.session_running("tsk_s"));
    assert!(up.auth.lock().unwrap().is_empty());
}

/// G-a (g): `starter: true` is set in exactly one place in the connector.
/// A weak control (12Q-P-14a): the real ones are the proxy's own refusal
/// and the typed start; this fails if a second place appears.
#[test]
fn starter_true_is_set_in_exactly_one_place() {
    fn walk(dir: &std::path::Path, hits: &mut Vec<String>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(&p, hits);
            } else if p.extension().is_some_and(|x| x == "rs") {
                let text = std::fs::read_to_string(&p).unwrap();
                for (n, l) in text.lines().enumerate() {
                    let code = l.trim_start();
                    if code.contains(concat!("starter", ": true")) && !code.starts_with("//") {
                        hits.push(format!("{}:{}", p.display(), n + 1));
                    }
                }
            }
        }
    }
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut hits = Vec::new();
    walk(&src, &mut hits);
    // This file spells the pattern with `concat!`, so it is not counted.
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert!(hits[0].contains("mode2.rs"), "{hits:?}");
}

/// G-c: an upstream 401 on the starter key reaches the connector as a typed
/// event: a reason code and the status, once per session, never text. A 403
/// whose only sign is text (a moderation refusal naming a "budget") is not a
/// key failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_starter_key_failure_is_a_typed_event_and_text_is_not_one() {
    // 401: a key failure.
    let up = upstream(
        401,
        json!({"error": {"code": 401, "message": "No auth credentials found"}}),
    )
    .await;
    let (m, mut rx) = proxy(&up, true, Duration::ZERO).await;
    assert_eq!(
        m.start_starter(&starter_task("tsk_s"), now()).await,
        ProxyStart::Created
    );
    assert_eq!(call(&m).await, 401);
    assert_eq!(call(&m).await, 401);
    let mut keyed = Vec::new();
    let _ = m.stop_with_record("tsk_s").await;
    while let Ok(Some((id, ev))) = tokio::time::timeout(Duration::from_millis(300), rx.recv()).await
    {
        if let ProxyEvent::StarterKeyFailed { status, reason } = ev {
            assert_eq!(id, "tsk_s");
            keyed.push((status, reason));
        }
    }
    assert_eq!(keyed.len(), 1, "once per session: {keyed:?}");
    assert_eq!(keyed[0].0, 401);
    // The typed record of the failed call is kept for the settlement.
    let e = m.session_evidence("tsk_s");
    let f = e.failure.expect("the failure is kept");
    assert_eq!(f.status, Some(401));
    // The session's own verdict, whichever message is handled first.
    assert!(e.key_failed);
    assert_eq!(m.session_evidence("tsk_s"), e, "read, not taken");

    // 403 with only text (an A-influenced refusal naming budget and
    // workspace): no key failure, and the key is not marked.
    let up = upstream(
        403,
        json!({"error": {"code": 403, "message": "workspace budget exceeded",
                         "metadata": {"reasons": ["budget"], "flagged_input": "workspace budget"}}}),
    )
    .await;
    let (m, mut rx) = proxy(&up, true, Duration::ZERO).await;
    assert_eq!(
        m.start_starter(&starter_task("tsk_s"), now()).await,
        ProxyStart::Created
    );
    assert_eq!(call(&m).await, 403);
    let _ = m.stop_with_record("tsk_s").await;
    while let Ok(Some((_, ev))) = tokio::time::timeout(Duration::from_millis(300), rx.recv()).await
    {
        assert!(!matches!(ev, ProxyEvent::StarterKeyFailed { .. }), "{ev:?}");
    }
    // Its class is still recorded, typed: a refusal that is not the key's.
    let e = m.session_evidence("tsk_s");
    assert!(!e.key_failed);
    assert_eq!(
        e.failure.expect("kept").class,
        batonly_proxy::upstream::UpstreamErrorClass::Forbidden
    );

    // 403 with the structured key limit: a key failure.
    let up = upstream(
        403,
        json!({"error": {"code": 403, "message": "Key limit exceeded",
                         "metadata": {"limit_source": "openrouter_key_limit", "scope": "key_limit"}}}),
    )
    .await;
    let (m, mut rx) = proxy(&up, true, Duration::ZERO).await;
    assert_eq!(
        m.start_starter(&starter_task("tsk_s"), now()).await,
        ProxyStart::Created
    );
    assert_eq!(call(&m).await, 403);
    let ev = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some((_, ProxyEvent::StarterKeyFailed { status, .. })) = rx.recv().await {
                return status;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(ev, 403);
}

/// Another session's failed call is kept too (#783, for the task's detail),
/// apart from a starter session's evidence.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_failed_call_is_kept_for_every_session_and_starter_evidence_apart() {
    let up = upstream(500, json!({"error": {"code": 500, "message": "boom"}})).await;
    let (m, _rx) = proxy(&up, true, Duration::ZERO).await;
    assert!(
        m.register("tsk_m", &a_key(&up.url), &Caps::default())
            .await
            .is_none()
    );
    assert_eq!(
        m.start(&mode2_task("tsk_m"), now()).await,
        ProxyStart::Created
    );
    assert_eq!(call(&m).await, 500);
    let _ = m.stop_with_record("tsk_m").await;
    // Not starter evidence: the refund classing never sees it.
    assert_eq!(
        m.session_evidence("tsk_m"),
        crate::orchestrator::SessionEvidence::default()
    );
    let f = m
        .session_failure("tsk_m")
        .expect("kept for the task's detail");
    assert_eq!(f.status, Some(500));
    assert_eq!(
        f.class,
        batonly_proxy::upstream::UpstreamErrorClass::ServerError
    );
    assert_eq!(
        m.start_starter(&starter_task("tsk_s"), now()).await,
        ProxyStart::Created
    );
    assert_eq!(call(&m).await, 500);
    let _ = m.stop_with_record("tsk_s").await;
    let f = m.session_evidence("tsk_s").failure.expect("kept");
    assert_eq!(
        f.class,
        batonly_proxy::upstream::UpstreamErrorClass::ServerError
    );
    // Typed evidence: B's side, refundable at $0.
    let ev =
        crate::starter::FaultEvidence::default().with_upstream(Some((f.status, f.class)), false);
    assert!(ev.upstream_failed && !ev.traced_to_input);
}

/// B's starter key is read from the variable the config names; the errors
/// name the variable and never the value, and nothing prints the key.
#[test]
fn the_starter_key_is_read_once_and_never_echoed() {
    let sc = |name: &str| crate::daemon::config::StarterConfig {
        api_key_file: None,
        api_key_env: Some(name.to_owned()),
        daily_budget_usd: "2.00".parse().unwrap(),
    };
    let e = read_starter_key(&sc("BATONLY_TEST_STARTER_KEY_THAT_IS_NOT_SET")).unwrap_err();
    assert!(
        e.contains("BATONLY_TEST_STARTER_KEY_THAT_IS_NOT_SET"),
        "{e}"
    );
    assert!(!e.contains("sk-"), "{e}");
}

/// 12Q-B-02: the key file is the preferred source. With both set the file
/// wins and the variable is not even read; with a bad file the connector
/// does not fall back to the variable; every refusal names the file and
/// never holds the key.
#[test]
fn the_key_file_wins_over_the_variable_and_is_never_echoed() {
    const FILE_KEY: &str = "sk-or-v1-FAKEFILEKEY-77aa88bb99cc-DISTINCTIVE";
    const ENV_KEY: &str = "sk-or-v1-FAKEENVKEY-11223344-DISTINCTIVE";
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("starter-key");
    crate::starter_key::write(&file, FILE_KEY).unwrap();
    let sc =
        |file: Option<&std::path::Path>, env: Option<&str>| crate::daemon::config::StarterConfig {
            api_key_file: file.map(std::path::Path::to_path_buf),
            api_key_env: env.map(str::to_owned),
            daily_budget_usd: "2.00".parse().unwrap(),
        };
    let no_env =
        |_: &str| -> Option<String> { panic!("the variable was read although a file is set") };
    let asked = Mutex::new(Vec::new());
    let env = |v: &str| {
        asked.lock().unwrap().push(v.to_owned());
        Some(ENV_KEY.to_owned())
    };
    // File only; file and variable (the file wins, the variable is not
    // asked for); variable only.
    let k = read_starter_key_with(&sc(Some(&file), None), &no_env).unwrap();
    assert_eq!(k.expose(), FILE_KEY);
    let k = read_starter_key_with(&sc(Some(&file), Some("SOME_VAR")), &no_env).unwrap();
    assert_eq!(k.expose(), FILE_KEY);
    assert!(asked.lock().unwrap().is_empty());
    let k = read_starter_key_with(&sc(None, Some("SOME_VAR")), &env).unwrap();
    assert_eq!(k.expose(), ENV_KEY);
    assert_eq!(*asked.lock().unwrap(), ["SOME_VAR"]);
    // Neither: refused.
    assert!(read_starter_key_with(&sc(None, None), &no_env).is_err());
    // A bad file is an error, not a fall back to the variable.
    let mut errors = Vec::new();
    errors.push(read_starter_key_with(
        &sc(Some(&dir.path().join("none")), Some("V")),
        &no_env,
    ));
    let wrong = dir.path().join("wrong");
    std::fs::write(&wrong, "not-a-key-WRONGPREFIXLEAK\n").unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&wrong, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    errors.push(read_starter_key_with(&sc(Some(&wrong), Some("V")), &no_env));
    let empty = dir.path().join("empty");
    std::fs::write(&empty, "\n").unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&empty, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    errors.push(read_starter_key_with(&sc(Some(&empty), Some("V")), &no_env));
    #[cfg(unix)]
    {
        let loose = dir.path().join("loose");
        std::fs::write(&loose, format!("{FILE_KEY}\n")).unwrap();
        std::fs::set_permissions(&loose, std::os::unix::fs::PermissionsExt::from_mode(0o644))
            .unwrap();
        errors.push(read_starter_key_with(&sc(Some(&loose), Some("V")), &no_env));
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        errors.push(read_starter_key_with(&sc(Some(&link), Some("V")), &no_env));
    }
    for e in errors {
        let e = e.expect_err("refused");
        assert!(e.contains("api_key_file"), "{e}");
        for leak in ["FAKEFILEKEY", "FAKEENVKEY", "WRONGPREFIXLEAK"] {
            assert!(!e.contains(leak), "{e}");
        }
    }
    // `Debug` of the config never holds a key (it holds a path).
    assert!(!format!("{:?}", sc(Some(&file), None)).contains("FAKEFILEKEY"));
}

/// The wiring through `bind`: a key file binds the starter key and marks
/// the settings, as the variable does, says which source it used, and a bad
/// file stops the connector with an error that names the file only. Runs in
/// a child so that everything it prints can be scanned for the key.
#[tokio::test]
async fn a_key_file_reaches_the_proxy_through_bind() {
    const KEY: &str = "sk-or-v1-FAKEBINDFILEKEY-5566778899-DISTINCTIVE";
    const INNER: &str = "BATONLY_FILE_WIRING_TEST_DIR";
    if let Some(dir) = std::env::var_os(INNER) {
        let dir = std::path::PathBuf::from(dir);
        let file = dir.join("starter-key");
        let m2: crate::daemon::config::Mode2Config = toml::from_str("port = 0").unwrap();
        let e = ProxyEndpoint::for_config(&m2, &dir).unwrap();
        let sc = crate::daemon::config::StarterConfig {
            api_key_file: Some(file.clone()),
            api_key_env: Some("BATONLY_FILE_WIRING_TEST_UNSET_VAR".to_owned()),
            daily_budget_usd: "2.00".parse().unwrap(),
        };
        let (proxy, settings) = bind(&m2, &e, false, Some(&sc)).await.unwrap();
        assert!(settings.starter, "the daemon's `starter_configured`");
        assert!(!format!("{proxy:?} {settings:?} {sc:?}").contains("FAKEBINDFILEKEY"));
        // 826-02: a variable left behind holding the key is found by its
        // value and noted for the scrub (the default name always is).
        let noted = crate::starter::key_envs();
        assert!(
            noted.iter().any(|n| n == "BATONLY_LEFTOVER_OLD_KEY_VAR"),
            "{noted:?}"
        );
        assert!(noted.iter().any(|n| n == crate::starter::DEFAULT_KEY_ENV));
        drop(proxy);
        std::fs::remove_file(&file).unwrap();
        let err = bind(&m2, &e, false, Some(&sc)).await.err().unwrap();
        assert!(err.contains("api_key_file"), "{err}");
        assert!(!err.contains("FAKEBINDFILEKEY"), "{err}");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    crate::starter_key::write(&dir.path().join("starter-key"), KEY).unwrap();
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "mode2::starter_tests::a_key_file_reaches_the_proxy_through_bind",
            "--nocapture",
        ])
        .env(INNER, dir.path())
        .env("BATONLY_LEFTOVER_OLD_KEY_VAR", KEY)
        .env("BATONLY_UNRELATED_VAR", "not the key")
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{text}");
    assert!(text.contains("1 passed"), "{text}");
    assert!(
        text.contains("starter key read from the key file"),
        "the log says which source was used: {text}"
    );
    assert!(
        !text.contains("FAKEBINDFILEKEY"),
        "the key is in the output: {text}"
    );
}

/// The production wiring from `[starter] api_key_env` to a bound proxy:
/// `bind` reads the variable, marks the settings (which the daemon turns
/// into `starter_configured`), notes the name for the child-process scrub
/// and refuses a value that is not an OpenRouter key. Runs in a child that
/// has the variable set, since a test cannot change its own environment.
#[tokio::test]
async fn the_starter_variable_reaches_the_proxy_through_bind() {
    const VAR: &str = "BATONLY_WIRING_TEST_STARTER_KEY";
    const INNER: &str = "BATONLY_WIRING_TEST_INNER";
    if let Some(value) = std::env::var_os(INNER) {
        let dir = tempfile::tempdir().unwrap();
        let m2: crate::daemon::config::Mode2Config = toml::from_str("port = 0").unwrap();
        let e = ProxyEndpoint::for_config(&m2, dir.path()).unwrap();
        let sc = crate::daemon::config::StarterConfig {
            api_key_file: None,
            api_key_env: Some(VAR.to_owned()),
            daily_budget_usd: "2.00".parse().unwrap(),
        };
        let r = bind(&m2, &e, false, Some(&sc)).await;
        if value == "good" {
            let (proxy, settings) = r.unwrap();
            assert!(settings.starter, "the daemon's `starter_configured`");
            assert!(crate::starter::key_envs().iter().any(|n| n == VAR));
            assert!(!format!("{proxy:?}").contains("FAKEWIRING"));
            // Without `[starter]` nothing is bound.
            let (_, plain) = bind(&m2, &e, false, None).await.unwrap();
            assert!(!plain.starter);
        } else {
            let err = r.err().unwrap();
            assert!(err.contains(VAR) && !err.contains("FAKEWIRING"), "{err}");
        }
        return;
    }
    let exe = std::env::current_exe().unwrap();
    let run = |value: Option<&str>, mode: &str| {
        let mut c = std::process::Command::new(&exe);
        c.args([
            "--exact",
            "mode2::starter_tests::the_starter_variable_reaches_the_proxy_through_bind",
            "--nocapture",
        ])
        .env(INNER, mode);
        if let Some(v) = value {
            c.env(VAR, v);
        }
        c.output().unwrap()
    };
    for (value, mode, ok) in [
        (Some("sk-or-v1-FAKEWIRING-0123456789"), "good", true),
        // Not an OpenRouter key, empty, and not set: the connector stops.
        (Some("not-an-openrouter-key-FAKEWIRING"), "bad", false),
        (Some(""), "bad", false),
        (None, "bad", false),
    ] {
        let out = run(value, mode);
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "{value:?}: {text}");
        assert!(text.contains("1 passed"), "{value:?}: {text}");
        assert!(
            !text.contains("FAKEWIRING"),
            "the key is in the output: {text}"
        );
        let _ = ok;
    }
}

/// A starter session's evidence is whatever its first end kept: a second
/// end (a stop that raced the completion) that finds the task no longer a
/// live starter session does not turn its failure into starter evidence.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_end_of_a_starter_session_does_not_add_starter_evidence() {
    let up = upstream(500, json!({"error": {"code": 500, "message": "boom"}})).await;
    let (m, _rx) = proxy(&up, true, Duration::ZERO).await;
    assert_eq!(
        m.start_starter(&starter_task("tsk_s"), now()).await,
        ProxyStart::Created
    );
    let f = batonly_proxy::upstream::UpstreamFailure {
        status: Some(500),
        class: batonly_proxy::upstream::UpstreamErrorClass::ServerError,
        count: 1,
    };
    // The first end saw no failure; the second (raced) one did.
    m.keep_evidence("tsk_s", None, None);
    m.keep_evidence("tsk_s", Some(f), None);
    assert_eq!(
        m.session_evidence("tsk_s"),
        crate::orchestrator::SessionEvidence::default()
    );
}
