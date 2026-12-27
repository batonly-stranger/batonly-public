//! Per-requester copies on the real model proxy (12c PR 6a2, B1a): a copy's
//! task runs its session on its copy's profile, never the shared one, and
//! every hold is per profile: only tasks of the same copy hold each other,
//! while the shared agent's tasks keep exactly today's rule.
//!
//! The upstream is a local stand-in; the keys are distinctive fakes.

use std::sync::Arc;
use std::time::Duration;

use batonly_core::a2a::TaskState;
use batonly_core::types::Mode;
use batonly_proxy::profile::{IdleRefusal, ProfileSpec};
use batonly_proxy::{Payer, ProfileId, Proxy};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt as _;
use serde_json::json;
use tokio::sync::mpsc;

use super::starter_tests::{
    TOKEN, Up, a_key, mode2_task, now, ok_body, proxy, starter_task, upstream,
};
use super::*;
use crate::instances::InstanceId;
use crate::orchestrator::ProxyStart;

/// Two copies' profiles on a proxy, and a resolver that sends a task to its
/// copy by its runtime context (`ctx-a`, `ctx-b`; `ctx-none` is a copy's
/// task with no profile; anything else is a shared agent's).
struct Rig {
    m: Arc<ProxyMode2>,
    _rx: mpsc::UnboundedReceiver<TaskEvent>,
    token_a: String,
    token_b: String,
}

fn add_copy(proxy: &Proxy, token: &str, payer: Payer) -> ProfileId {
    let id = ProfileId::new(InstanceId::mint().as_str()).unwrap();
    proxy
        .add_profile(
            id.clone(),
            ProfileSpec {
                token: Secret::new(token),
                payer,
                refuse_tools: false,
                allowed_tools: Vec::new(),
                probe_secret: None,
                idle_refusal: IdleRefusal::default(),
            },
        )
        .unwrap();
    id
}

fn resolver(a: ProfileId, b: ProfileId) -> CopyProfiles {
    Arc::new(move |t: &TaskRecord| match t.runtime.context_id.as_str() {
        "ctx-a" => CopyProfile::Copy(a.clone()),
        "ctx-b" => CopyProfile::Copy(b.clone()),
        "ctx-none" => CopyProfile::Refused("the task's context is in no copy".to_owned()),
        _ => CopyProfile::Shared,
    })
}

async fn rig(up: &Up) -> Rig {
    let (m, rx) = proxy(up, true, Duration::ZERO).await;
    let (token_a, token_b) = (
        "btyp_copy-a-token-0123456789abcdef".to_owned(),
        "btyp_copy-b-token-0123456789abcdef".to_owned(),
    );
    let a = add_copy(m.proxy(), &token_a, Payer::Requester);
    let b = add_copy(m.proxy(), &token_b, Payer::Requester);
    // The router's `turn_started` enables a copy's profile, and nothing else
    // does (B1A-05): here both are on, as with a turn open in each.
    m.proxy().set_profile_enabled(&a, true).unwrap();
    m.proxy().set_profile_enabled(&b, true).unwrap();
    m.set_copy_profiles(resolver(a, b));
    Rig {
        m,
        _rx: rx,
        token_a,
        token_b,
    }
}

/// `t` in the runtime context `ctx`.
fn in_ctx(mut t: TaskRecord, ctx: &str) -> TaskRecord {
    t.runtime.context_id = ctx.to_owned();
    t
}

/// One model call with `token`; its status.
async fn call_with(m: &ProxyMode2, token: &str) -> u16 {
    let client: hyper_util::client::legacy::Client<_, http_body_util::Full<bytes::Bytes>> =
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build_http();
    let body = json!({"model": batonly_client::credentials::mock::MODEL, "max_tokens": 100,
                      "messages": [{"role": "user", "content": "title?"}]});
    let req = hyper::Request::post(format!("{}/chat/completions", m.base_url()))
        .header("authorization", format!("Bearer {token}"))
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

/// Copy A's running session does not hold copy B's start, and does hold
/// copy A's next one; a shared agent's tasks keep holding each other, and a
/// copy's session never makes the shared profile busy (or the reverse).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_copys_session_holds_only_that_copy() {
    let up = upstream(200, ok_body()).await;
    let r = rig(&up).await;
    let m = &r.m;
    let (a1, a2) = (
        in_ctx(starter_task("a1"), "ctx-a"),
        in_ctx(starter_task("a2"), "ctx-a"),
    );
    let b1 = in_ctx(starter_task("b1"), "ctx-b");
    let (s1, s2) = (starter_task("s1"), starter_task("s2"));
    assert_eq!(m.start_starter(&a1, now()).await, ProxyStart::Created);
    // B's copy starts at once, beside A's running session.
    assert_eq!(m.start_starter(&b1, now()).await, ProxyStart::Created);
    // A's own next one waits for A's.
    assert_eq!(m.start_starter(&a2, now()).await, ProxyStart::Busy);
    // The shared profile is free of both copies; its own tasks hold each
    // other as ever.
    assert_eq!(m.start_starter(&s1, now()).await, ProxyStart::Created);
    assert_eq!(m.start_starter(&s2, now()).await, ProxyStart::Busy);
    // Each token reaches its own session, nothing else's.
    assert_eq!(call_with(m, &r.token_a).await, 200);
    assert_eq!(call_with(m, &r.token_b).await, 200);
    assert!(m.stop_with_record("a1").await.is_some());
    assert_ne!(
        call_with(m, &r.token_a).await,
        200,
        "copy A's token is refused once its session ended, while B's session runs"
    );
    assert_eq!(call_with(m, &r.token_b).await, 200);
    assert_eq!(m.start_starter(&a2, now()).await, ProxyStart::Created);
    // The shared agent still holds exactly as before.
    assert_eq!(m.start_starter(&s2, now()).await, ProxyStart::Busy);
    assert!(m.stop_with_record("s1").await.is_some());
    assert_eq!(m.start_starter(&s2, now()).await, ProxyStart::Created);
}

/// A copy's task whose profile can't be found never runs on the shared
/// profile: refused, with nothing started.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unresolved_copy_task_is_refused_never_run_on_the_shared_profile() {
    let up = upstream(200, ok_body()).await;
    let r = rig(&up).await;
    let t = in_ctx(starter_task("n1"), "ctx-none");
    let got = r.m.start_starter(&t, now()).await;
    assert!(
        matches!(&got, ProxyStart::Refused(w) if w.contains("no copy")),
        "{got:?}"
    );
    assert!(!r.m.session_running("n1"));
    // Mode 2 too: the key is there, the profile is not.
    let mut m2 = in_ctx(mode2_task("n2"), "ctx-none");
    m2.runtime.context_id = "ctx-none".to_owned();
    r.m.register("n2", &a_key(&up.url), &m2.caps).await;
    assert!(matches!(
        r.m.start(&m2, now()).await,
        ProxyStart::Refused(_)
    ));
    assert!(!r.m.session_running("n2"));
    // The shared profile was never touched: its own task starts.
    assert_eq!(
        r.m.start_starter(&starter_task("s1"), now()).await,
        ProxyStart::Created
    );
}

/// Two copies in Mode 2 at once with different keys: each call goes
/// upstream with its own session's key, and a copy's token is refused while
/// only the other's session runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_copies_in_mode_2_use_their_own_keys_at_once() {
    let up = upstream(200, ok_body()).await;
    let r = rig(&up).await;
    let m = &r.m;
    let (ta, tb) = (
        in_ctx(mode2_task("ma"), "ctx-a"),
        in_ctx(mode2_task("mb"), "ctx-b"),
    );
    let (ka, mut kb) = (a_key(&up.url), a_key(&up.url));
    kb.api_key = "sk-or-v1-b-side-key-2".to_owned();
    m.register("ma", &ka, &ta.caps).await;
    m.register("mb", &kb, &tb.caps).await;
    assert_eq!(m.start(&ta, now()).await, ProxyStart::Created);
    // Only A's session runs: B's token gets nothing.
    assert_ne!(call_with(m, &r.token_b).await, 200);
    assert_eq!(m.start(&tb, now()).await, ProxyStart::Created);
    assert_eq!(call_with(m, &r.token_a).await, 200);
    assert_eq!(call_with(m, &r.token_b).await, 200);
    let seen: Vec<String> = up.auth.lock().unwrap().clone();
    assert_eq!(
        seen,
        [
            format!("Bearer {}", ka.api_key),
            format!("Bearer {}", kb.api_key)
        ],
        "each call carried its own copy's key"
    );
    // Not the shared profile's token.
    assert_ne!(call_with(m, TOKEN).await, 200);
}

/// Mode 1 through the metered pass-through proxy: a copy's session is on
/// its copy's profile (start, and a restart's resume), held only by that
/// copy's own sessions.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mode_1_sessions_run_on_the_copys_profile_and_resume_there() {
    let dir = tempfile::tempdir().unwrap();
    let hm = crate::daemon::config::HermesModel {
        provider: "custom".into(),
        model: "test/model".into(),
        base_url: Some("http://127.0.0.1:9/v1".into()),
        api_key_env: None,
        api_key_file: None,
        friends: false,
    };
    let (bound, _) = bind_mode1(
        &hm.model,
        "http://127.0.0.1:9/v1".into(),
        None,
        Some(Mode1Metering {
            prices: mode1_prices(&hm),
            connector_dir: dir.path().to_owned(),
            friends: false,
        }),
    )
    .await
    .unwrap();
    let a = add_copy(
        &bound,
        "btyp_copy-a-token-0123456789abcdef",
        Payer::Provider,
    );
    let b = add_copy(
        &bound,
        "btyp_copy-b-token-0123456789abcdef",
        Payer::Provider,
    );
    let (tx, _rx) = mpsc::unbounded_channel();
    let m = ProxyMode2::new(
        bound,
        SigningKey::from_bytes(&[7u8; 32]),
        Mode2Settings {
            handover_quiet: Duration::ZERO,
            ..Mode2Settings::default()
        },
        tx,
    );
    m.set_copy_profiles(resolver(a, b));
    let task = |id: &str, ctx: &str| {
        let mut rec = in_ctx(
            crate::store::tests::record(id, &format!("m-{id}"), TaskState::Submitted),
            ctx,
        );
        rec.mode = Mode::BHosts;
        rec
    };
    assert_eq!(
        m.start(&task("a1", "ctx-a"), now()).await,
        ProxyStart::Created
    );
    assert_eq!(
        m.start(&task("b1", "ctx-b"), now()).await,
        ProxyStart::Created
    );
    assert_eq!(m.start(&task("a2", "ctx-a"), now()).await, ProxyStart::Busy);
    // A restart's resume of a copy's task is on its copy's profile too.
    assert!(m.stop_with_record("a1").await.is_some());
    assert_eq!(
        m.resume(&task("a2", "ctx-a"), now()).await,
        ProxyStart::Created
    );
    assert_eq!(m.start(&task("a3", "ctx-a"), now()).await, ProxyStart::Busy);
    // The shared profile is free of all three.
    assert_eq!(
        m.start(&task("s1", "shared"), now()).await,
        ProxyStart::Created
    );
    assert_eq!(
        m.start(&task("s2", "shared"), now()).await,
        ProxyStart::Busy
    );
}

/// With no resolver set (every connector without copies) every task is on
/// the shared profile, as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_copies_every_task_is_on_the_shared_profile() {
    let up = upstream(200, ok_body()).await;
    let (m, _rx) = proxy(&up, true, Duration::ZERO).await;
    assert_eq!(
        m.start_starter(&in_ctx(starter_task("s1"), "ctx-a"), now())
            .await,
        ProxyStart::Created
    );
    assert_eq!(
        m.start_starter(&in_ctx(starter_task("s2"), "ctx-b"), now())
            .await,
        ProxyStart::Busy
    );
    assert_eq!(call_with(&m, TOKEN).await, 200);
}

/// B1A-05 (decided in 12c PR 6a2 B1b): a session start does not enable a
/// copy's profile; the router's `turn_started` does, and nothing else. A
/// turn the router never started leaves the token refused although the
/// session runs (fail closed).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_start_does_not_enable_a_copys_profile() {
    let up = upstream(200, ok_body()).await;
    let (m, _rx) = proxy(&up, true, Duration::ZERO).await;
    let token = "btyp_copy-a-token-0123456789abcdef";
    let a = add_copy(m.proxy(), token, Payer::Requester);
    let b = add_copy(
        m.proxy(),
        "btyp_copy-b-token-0123456789abcdef",
        Payer::Requester,
    );
    m.set_copy_profiles(resolver(a.clone(), b));
    let t = in_ctx(starter_task("a1"), "ctx-a");
    assert_eq!(m.start_starter(&t, now()).await, ProxyStart::Created);
    assert_ne!(call_with(&m, token).await, 200, "no turn_started: refused");
    // What the router's `turn_started` does.
    m.proxy().set_profile_enabled(&a, true).unwrap();
    assert_eq!(call_with(&m, token).await, 200);
}
