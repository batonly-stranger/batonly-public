//! The proxy's profile map (instances.md § 5.3, #425 PR 3): one loopback
//! listener, a session slot per profile token. Each token spends only on
//! its own profile's session, only while the profile is enabled; O22 holds
//! per profile.

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

use batonly_core::grant::Caps;
use batonly_proxy::{
    PROBE_REPLY, Passthrough, Payer, ProbeLimits, ProfileId, ProfileSpec, Proxy, ProxyConfig,
    ProxyError, Secret, SessionEvent, SessionParams, UsageRecord,
};
use common::*;
use hyper::StatusCode;
use serde_json::{Value, json};
use tokio::sync::mpsc::UnboundedReceiver;

const SLOW: Duration = Duration::from_secs(3600);
const LEGACY: &str = "btyp_legacy-profile-token-0001";
const T1: &str = "btyp_instance-one-token-000001";
const T2: &str = "btyp_instance-two-token-000002";
const B_KEY: &str = "sk-b-own-key";

fn id(s: &str) -> ProfileId {
    ProfileId::new(s).unwrap()
}

fn p1() -> ProfileId {
    id("rh-req-0123456789ab")
}

fn p2() -> ProfileId {
    id("rh-req-ba9876543210")
}

fn spec(token: &str, payer: Payer, refuse_tools: bool) -> ProfileSpec {
    ProfileSpec {
        token: Secret::new(token),
        payer,
        refuse_tools,
        allowed_tools: Vec::new(),
        probe_secret: None,
        idle_refusal: batonly_proxy::IdleRefusal::default(),
    }
}

/// A Mode 2 proxy with the legacy profile token and two more profiles,
/// both enabled.
async fn mode2_proxy(fake: &Fake) -> Proxy {
    let proxy = Proxy::bind(ProxyConfig {
        profile_token: Some(Secret::new(LEGACY)),
        ..test_config(fake, SLOW)
    })
    .await
    .unwrap();
    proxy
        .add_profile(p1(), spec(T1, Payer::Requester, false))
        .unwrap();
    proxy
        .add_profile(p2(), spec(T2, Payer::Requester, false))
        .unwrap();
    proxy.set_profile_enabled(&p1(), true).unwrap();
    proxy.set_profile_enabled(&p2(), true).unwrap();
    proxy
}

fn task(name: &str, caps: Caps) -> SessionParams {
    let mut p = params(caps);
    p.task.task_id = name.into();
    p
}

fn finals(events: &mut UnboundedReceiver<SessionEvent>) -> Vec<UsageRecord> {
    let mut out = Vec::new();
    while let Ok(e) = events.try_recv() {
        if let SessionEvent::Usage(r) = e
            && r.is_final
        {
            out.push(r);
        }
    }
    out
}

fn upstream(fake: &Fake) -> usize {
    fake.state.requests.load(Ordering::SeqCst)
}

/// Two profiles run a session each at once: each token's calls are
/// charged to its own profile's session and appear only in its record;
/// neither is busy because of the other; a second session on the same
/// profile is.
#[tokio::test]
async fn each_profile_token_is_charged_to_its_own_session() {
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = mode2_proxy(&fake).await;
    let (s1, mut e1) = proxy
        .start_session_for(&p1(), task("tsk_one", spend("1")))
        .unwrap();
    let (s2, mut e2) = proxy
        .start_session_for(&p2(), task("tsk_two", spend("1")))
        .unwrap();
    assert!(matches!(
        proxy.start_session_for(&p1(), task("tsk_three", spend("1"))),
        Err(ProxyError::Busy)
    ));
    // The legacy profile is free too.
    assert_eq!(proxy.idle_for().map(|_| ()), Some(()));
    assert!(proxy.profile_idle_for(&p1()).is_none());

    let client = client();
    let base = proxy.base_url();
    for _ in 0..2 {
        let (s, _) = call(&client, &base, Some(T1), &chat_body(false)).await;
        assert_eq!(s, StatusCode::OK);
    }
    let (s, _) = call(&client, &base, Some(T2), &chat_body(false)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(s1.totals().requests, 2);
    assert_eq!(s2.totals().requests, 1);

    let r1 = s1.stop(None).await;
    let r2 = s2.stop(None).await;
    assert_eq!(r1.totals.requests, 2);
    assert_eq!(r2.totals.requests, 1);
    assert_eq!(r1.document["task_id"], "tsk_one");
    assert_eq!(r2.document["task_id"], "tsk_two");
    assert_eq!(finals(&mut e1).len(), 1);
    assert_eq!(finals(&mut e2).len(), 1);
    assert_eq!(upstream(&fake), 3);
    // Free again: a new session on the same profile starts.
    let (s3, _e3) = proxy
        .start_session_for(&p1(), task("tsk_four", spend("1")))
        .unwrap();
    s3.stop(None).await;
}

/// Profile 1's token can't spend on profile 2's session: with profile 1
/// idle and profile 2 running, it gets 403 `task_ended`, and nothing goes
/// upstream. So does the legacy token, and an unknown one gets 401.
#[tokio::test]
async fn one_profiles_token_cannot_spend_on_anothers_session() {
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = mode2_proxy(&fake).await;
    let (s2, _e2) = proxy
        .start_session_for(&p2(), task("tsk_two", spend("1")))
        .unwrap();
    let client = client();
    let base = proxy.base_url();
    for t in [T1, LEGACY] {
        let (s, b) = call(&client, &base, Some(t), &chat_body(false)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{t}");
        assert_eq!(error_code(&b), "task_ended");
    }
    let (s, _) = call(
        &client,
        &base,
        Some("btyp_nobody-has-this-token-0"),
        &chat_body(false),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(upstream(&fake), 0);
    assert_eq!(s2.totals().requests, 0);
    // Profile 1 counted the refusal as idle activity; profile 2 runs.
    assert!(proxy.profile_idle_for(&p1()).unwrap() < Duration::from_secs(5));
    assert!(proxy.profile_idle_for(&p2()).is_none());
    s2.stop(None).await;
}

/// A disabled profile's token gets 403 `task_ended` and nothing goes
/// upstream, even while its session runs; the session's own secret still
/// works. Enabled again, the token is served. A new profile starts
/// disabled.
#[tokio::test]
async fn a_disabled_profile_token_spends_nothing() {
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = Proxy::bind(test_config(&fake, SLOW)).await.unwrap();
    proxy
        .add_profile(p1(), spec(T1, Payer::Requester, false))
        .unwrap();
    let (s1, _e1) = proxy
        .start_session_for(&p1(), task("tsk_one", spend("1")))
        .unwrap();
    let client = client();
    let base = proxy.base_url();

    // Added disabled.
    let (s, b) = call(&client, &base, Some(T1), &chat_body(false)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&b), "task_ended");
    assert_eq!(upstream(&fake), 0);

    proxy.set_profile_enabled(&p1(), true).unwrap();
    let (s, _) = call(&client, &base, Some(T1), &chat_body(false)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(upstream(&fake), 1);

    proxy.set_profile_enabled(&p1(), false).unwrap();
    let (s, b) = call(&client, &base, Some(T1), &chat_body(false)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&b), "task_ended");
    assert_eq!(upstream(&fake), 1);
    // The per-task secret is the session's own, not the profile's.
    let (s, _) = call(
        &client,
        &base,
        Some(s1.secret().expose()),
        &chat_body(false),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(upstream(&fake), 2);

    proxy.set_profile_enabled(&p1(), true).unwrap();
    let (s, _) = call(&client, &base, Some(T1), &chat_body(false)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(s1.stop(None).await.totals.requests, 3);
    assert!(matches!(
        proxy.set_profile_enabled(&id("gone"), true),
        Err(ProxyError::UnknownProfile(_))
    ));
}

/// A removed profile's token gets 401 and nothing goes upstream; its
/// running session was ended with a final record, which a later stop
/// returns again.
#[tokio::test]
async fn a_removed_profile_ends_its_session_and_its_token_is_unknown() {
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = mode2_proxy(&fake).await;
    let (s1, mut e1) = proxy
        .start_session_for(&p1(), task("tsk_one", spend("1")))
        .unwrap();
    let client = client();
    let base = proxy.base_url();
    let (s, _) = call(&client, &base, Some(T1), &chat_body(false)).await;
    assert_eq!(s, StatusCode::OK);

    let record = proxy.remove_profile(&p1()).await.unwrap().unwrap();
    assert!(record.is_final);
    assert_eq!(record.totals.requests, 1);
    assert_eq!(finals(&mut e1).len(), 1);

    let (s, _) = call(&client, &base, Some(T1), &chat_body(false)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // The ended session's secret gets `task_ended`, as after any end.
    let (s, b) = call(
        &client,
        &base,
        Some(s1.secret().expose()),
        &chat_body(false),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&b), "task_ended");
    assert_eq!(upstream(&fake), 1);

    assert_eq!(s1.stop(None).await.seq, record.seq);
    assert!(finals(&mut e1).len() <= 1);
    assert!(matches!(
        proxy.start_session_for(&p1(), task("tsk_x", spend("1"))),
        Err(ProxyError::UnknownProfile(_))
    ));
    assert!(matches!(
        proxy.remove_profile(&p1()).await,
        Err(ProxyError::UnknownProfile(_))
    ));
    // Profile 2 is untouched, and an idle profile removes without a record.
    assert!(proxy.remove_profile(&p2()).await.unwrap().is_none());
    // The ID and token can be registered again.
    proxy
        .add_profile(p1(), spec(T1, Payer::Requester, false))
        .unwrap();
}

/// A detached removal (a guard's `Drop`): the token gets 401 as soon as
/// it returns, a running session is ended with its final record sent, its
/// secret gets `task_ended`, and the drain finishes on its own.
#[tokio::test]
async fn a_detached_removal_ends_the_token_at_once() {
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = mode2_proxy(&fake).await;
    let (s1, mut e1) = proxy
        .start_session_for(&p1(), task("tsk_one", spend("1")))
        .unwrap();
    let client = client();
    let base = proxy.base_url();
    let (s, _) = call(&client, &base, Some(T1), &chat_body(false)).await;
    assert_eq!(s, StatusCode::OK);

    proxy.remover().remove_detached(&p1());
    // No wait: the token is unknown from here on.
    let (s, _) = call(&client, &base, Some(T1), &chat_body(false)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, b) = call(
        &client,
        &base,
        Some(s1.secret().expose()),
        &chat_body(false),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&b), "task_ended");
    assert_eq!(upstream(&fake), 1);
    // The drain ends on its own: the session's final record comes, and
    // the ID and token are free again.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while proxy
        .add_profile(p1(), spec(T1, Payer::Requester, false))
        .is_err()
    {
        assert!(
            std::time::Instant::now() < deadline,
            "the drain did not end"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(finals(&mut e1).len(), 1);
    // A profile that is not there, or the legacy one, is left alone.
    proxy.remover().remove_detached(&id("nobody"));
    proxy
        .remover()
        .remove_detached(&ProfileId::default_profile());
    let (s, _) = call(&client, &base, Some(T2), &chat_body(false)).await;
    assert_ne!(s, StatusCode::UNAUTHORIZED);
}

/// The tools refusal is per profile: a profile with `refuse_tools` gets
/// 403 `shared_agent_tools` before anything goes upstream; one without is
/// served.
#[tokio::test]
async fn the_tools_refusal_is_per_profile() {
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = Proxy::bind(test_config(&fake, SLOW)).await.unwrap();
    proxy
        .add_profile(p1(), spec(T1, Payer::Requester, true))
        .unwrap();
    proxy
        .add_profile(p2(), spec(T2, Payer::Requester, false))
        .unwrap();
    proxy.set_profile_enabled(&p1(), true).unwrap();
    proxy.set_profile_enabled(&p2(), true).unwrap();
    let (s1, _e1) = proxy
        .start_session_for(&p1(), task("tsk_one", spend("1")))
        .unwrap();
    let (s2, _e2) = proxy
        .start_session_for(&p2(), task("tsk_two", spend("1")))
        .unwrap();
    let mut body = chat_body(false);
    body["tools"] = json!([{"type": "function", "function": {"name": "f", "parameters": {}}}]);
    let client = client();
    let base = proxy.base_url();

    let (s, b) = call(&client, &base, Some(T1), &body).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&b), "shared_agent_tools");
    assert_eq!(upstream(&fake), 0);

    let (s, _) = call(&client, &base, Some(T2), &body).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(upstream(&fake), 1);
    s1.stop(None).await;
    s2.stop(None).await;
}

/// `add_profile` refuses a taken ID or token, a short token, and a payer
/// the proxy doesn't serve.
#[tokio::test]
async fn add_profile_refuses_duplicates_and_the_wrong_payer() {
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = mode2_proxy(&fake).await;
    assert!(matches!(
        proxy.add_profile(
            p1(),
            spec("btyp_a-fresh-token-0000003", Payer::Requester, false)
        ),
        Err(ProxyError::DuplicateProfile(_))
    ));
    assert!(matches!(
        proxy.add_profile(
            ProfileId::default_profile(),
            spec("btyp_a-fresh-token-0000003", Payer::Requester, false)
        ),
        Err(ProxyError::DefaultProfile)
    ));
    assert!(matches!(
        proxy.remove_profile(&ProfileId::default_profile()).await,
        Err(ProxyError::DefaultProfile)
    ));
    for taken in [T2, LEGACY] {
        assert!(matches!(
            proxy.add_profile(id("p3"), spec(taken, Payer::Requester, false)),
            Err(ProxyError::DuplicateToken)
        ));
    }
    for bad in ["short", "", "btyp_has a\nnewline-0000000"] {
        assert!(matches!(
            proxy.add_profile(id("p3"), spec(bad, Payer::Requester, false)),
            Err(ProxyError::BadProfileToken)
        ));
    }
    assert!(matches!(
        proxy.add_profile(
            id("p3"),
            spec("btyp_a-fresh-token-0000003", Payer::Provider, false)
        ),
        Err(ProxyError::NotMode1)
    ));
    proxy
        .add_profile(
            id("p3"),
            spec("btyp_a-fresh-token-0000003", Payer::Requester, false),
        )
        .unwrap();

    // A Mode 1 proxy takes B-paid profiles only; an unmetered one none.
    for metered in [true, false] {
        let m1 = Proxy::bind(ProxyConfig {
            passthrough: Some(Passthrough {
                key: Some(Secret::new(B_KEY)),
                metered,
                ..Passthrough::default()
            }),
            ..test_config(&fake, SLOW)
        })
        .await
        .unwrap();
        assert!(matches!(
            m1.add_profile(p1(), spec(T1, Payer::Requester, false)),
            Err(ProxyError::Passthrough)
        ));
        let provider = m1.add_profile(p1(), spec(T1, Payer::Provider, false));
        if metered {
            provider.unwrap();
        } else {
            assert!(matches!(provider, Err(ProxyError::Passthrough)));
        }
    }
}

fn with_probe(token: &str, payer: Payer, probe: &Secret) -> ProfileSpec {
    ProfileSpec {
        probe_secret: Some(probe.clone()),
        ..spec(token, payer, false)
    }
}

/// The readiness probe with a non-default profile's token and its own
/// probe secret, idle and disabled, is answered here: nothing upstream,
/// no session charged.
#[tokio::test]
async fn a_profiles_own_probe_is_answered_locally() {
    let fake = fake_upstream(Behaviour::default()).await;
    let probe = Secret::generate_probe();
    let proxy = Proxy::bind(ProxyConfig {
        profile_token: Some(Secret::new(LEGACY)),
        probe_secret: Some(Secret::generate_probe()),
        ..test_config(&fake, SLOW)
    })
    .await
    .unwrap();
    proxy
        .add_profile(p1(), with_probe(T1, Payer::Requester, &probe))
        .unwrap();
    let body = json!({"model": MODEL, "messages": [{"role": "user", "content": format!(
        "Batonly connector readiness check {}. Reply with the single word: ready",
        probe.expose()
    )}]});
    let client = client();
    let base = proxy.base_url();
    let (s, b) = call(&client, &base, Some(T1), &body).await;
    assert_eq!(s, StatusCode::OK);
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v["choices"][0]["message"]["content"], PROBE_REPLY);

    // And while another profile's session runs, still charged to nobody.
    let (s2, _e2) = proxy.start_session(task("tsk_legacy", spend("1"))).unwrap();
    let (s, _) = call(&client, &base, Some(T1), &body).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(proxy.probes_answered(), 2);
    assert_eq!(upstream(&fake), 0);
    assert_eq!(s2.stop(None).await.totals.requests, 0);
    // A token that is no profile's gets 401 even with the probe secret.
    let (s, _) = call(&client, &base, Some("btyp_nobody-has-this-token-0"), &body).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

/// 12c PR 3b: a profile's probe is recognised only with that profile's
/// own probe secret. Another profile's secret, and the legacy
/// (connector-wide) secret on a non-default profile, are no probe: with
/// no session, 403 `task_ended`; nothing answered, nothing upstream. The
/// legacy profile keeps the configured secret, and only it.
#[tokio::test]
async fn a_probe_needs_its_own_profiles_secret() {
    const T3: &str = "btyp_instance-three-token-0003";
    let fake = fake_upstream(Behaviour::default()).await;
    let legacy_probe = Secret::generate_probe();
    let (probe1, probe2) = (Secret::generate_probe(), Secret::generate_probe());
    let proxy = Proxy::bind(ProxyConfig {
        profile_token: Some(Secret::new(LEGACY)),
        probe_secret: Some(legacy_probe.clone()),
        ..test_config(&fake, SLOW)
    })
    .await
    .unwrap();
    proxy
        .add_profile(p1(), with_probe(T1, Payer::Requester, &probe1))
        .unwrap();
    proxy
        .add_profile(p2(), with_probe(T2, Payer::Requester, &probe2))
        .unwrap();
    // Without a probe secret of its own, a profile has no probe.
    proxy
        .add_profile(id("rh-req-000000000003"), spec(T3, Payer::Requester, false))
        .unwrap();
    proxy.set_profile_enabled(&p1(), true).unwrap();
    let client = client();
    let base = proxy.base_url();
    for (token, secret) in [
        (T1, &legacy_probe),
        (T1, &probe2),
        (T2, &probe1),
        (LEGACY, &probe1),
        (T3, &legacy_probe),
        (T3, &probe1),
    ] {
        let (s, b) = call(&client, &base, Some(token), &probe_with(secret, MODEL)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{token}");
        assert_eq!(error_code(&b), "task_ended", "{token}");
    }
    assert_eq!(proxy.probes_answered(), 0);
    for (token, secret) in [(T1, &probe1), (T2, &probe2), (LEGACY, &legacy_probe)] {
        let (s, _) = call(&client, &base, Some(token), &probe_with(secret, MODEL)).await;
        assert_eq!(s, StatusCode::OK, "{token}");
    }
    assert_eq!(proxy.probes_answered(), 3);
    assert_eq!(upstream(&fake), 0);
}

/// A profile's probe secret must have the probe prefix and be no other
/// profile's (the legacy one's included); neither the error nor the spec's
/// `Debug` shows it.
#[tokio::test]
async fn add_profile_refuses_a_bad_or_shared_probe_secret() {
    let fake = fake_upstream(Behaviour::default()).await;
    let legacy_probe = Secret::generate_probe();
    let probe1 = Secret::generate_probe();
    let proxy = Proxy::bind(ProxyConfig {
        profile_token: Some(Secret::new(LEGACY)),
        probe_secret: Some(legacy_probe.clone()),
        ..test_config(&fake, SLOW)
    })
    .await
    .unwrap();
    proxy
        .add_profile(p1(), with_probe(T1, Payer::Requester, &probe1))
        .unwrap();
    for taken in [&legacy_probe, &probe1] {
        let e = proxy
            .add_profile(p2(), with_probe(T2, Payer::Requester, taken))
            .unwrap_err();
        assert!(matches!(e, ProxyError::DuplicateToken), "{e}");
        assert!(!format!("{e} {e:?}").contains(taken.expose()));
    }
    // Only the full generated shape: the prefix and exactly 32 lowercase
    // hex digits (a short one would be guessable).
    let hex32 = "0123456789abcdef0123456789abcdef";
    for bad in [
        "not-a-probe-secret-0000000000".to_owned(),
        "batonly-probe-".to_owned(),
        "batonly-probe-0123abcd".to_owned(),
        format!("batonly-probe-{}", &hex32[..31]),
        format!("batonly-probe-{hex32}0"),
        format!("batonly-probe-{}", hex32.to_uppercase()),
        format!("batonly-probe-{}g", &hex32[..31]),
    ] {
        let s = Secret::new(bad.clone());
        assert!(
            matches!(
                proxy.add_profile(p2(), with_probe(T2, Payer::Requester, &s)),
                Err(ProxyError::BadProbeSecret)
            ),
            "{bad}"
        );
    }
    let spec = with_probe(T2, Payer::Requester, &Secret::generate_probe());
    assert!(!format!("{spec:?}").contains("batonly-probe-"));
    proxy.add_profile(p2(), spec).unwrap();
}

/// The legacy profile behaves as before beside other profiles: the
/// legacy token is charged to `start_session`'s session; O22 holds for it
/// alone (`Busy` on a second legacy session, not because of another
/// profile's); `idle_for` follows it.
#[tokio::test]
async fn the_legacy_profile_is_unchanged_beside_others() {
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = mode2_proxy(&fake).await;
    let (s1, _e1) = proxy
        .start_session_for(&p1(), task("tsk_one", spend("1")))
        .unwrap();
    assert!(proxy.idle_for().is_some());
    let (legacy, _el) = proxy.start_session(task("tsk_legacy", spend("1"))).unwrap();
    assert!(proxy.idle_for().is_none());
    assert!(matches!(
        proxy.start_session(task("tsk_again", spend("1"))),
        Err(ProxyError::Busy)
    ));
    let client = client();
    let base = proxy.base_url();
    let (s, _) = call(&client, &base, Some(LEGACY), &chat_body(false)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(legacy.totals().requests, 1);
    assert_eq!(s1.totals().requests, 0);
    legacy.stop(None).await;
    let (s, b) = call(&client, &base, Some(LEGACY), &chat_body(false)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&b), "task_ended");
    assert!(proxy.idle_for().is_some());
    s1.stop(None).await;
    assert_eq!(upstream(&fake), 1);
}

/// One payer per proxy: a B-paid profile's calls go upstream with B's key
/// and B's own routing (no forced zero retention); an A-paid profile's
/// with A's per-task key and `zdr` / `data_collection: deny`. Neither
/// proxy ever sends the other's key.
#[tokio::test]
async fn each_payers_profiles_use_only_that_payers_key() {
    let fake1 = fake_upstream(Behaviour::default()).await;
    let m1 = Proxy::bind(ProxyConfig {
        passthrough: Some(Passthrough {
            key: Some(Secret::new(B_KEY)),
            ..Passthrough::default()
        }),
        ..test_config(&fake1, SLOW)
    })
    .await
    .unwrap();
    m1.add_profile(p1(), spec(T1, Payer::Provider, true))
        .unwrap();
    m1.set_profile_enabled(&p1(), true).unwrap();
    let mode1 = SessionParams {
        payer: Payer::Provider,
        ..task("tsk_b", Caps::default())
    };
    let (sb, _eb) = m1.start_session_for(&p1(), mode1).unwrap();

    let fake2 = fake_upstream(Behaviour::default()).await;
    let m2 = Proxy::bind(test_config(&fake2, SLOW)).await.unwrap();
    m2.add_profile(p2(), spec(T2, Payer::Requester, false))
        .unwrap();
    m2.set_profile_enabled(&p2(), true).unwrap();
    let (sa, _ea) = m2
        .start_session_for(&p2(), task("tsk_a", spend("1")))
        .unwrap();

    let client = client();
    let (s, _) = call(&client, &m1.base_url(), Some(T1), &chat_body(false)).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(&client, &m2.base_url(), Some(T2), &chat_body(false)).await;
    assert_eq!(s, StatusCode::OK);
    // Each token works only on its own proxy: the proxy's payer is its own
    // config, never the request's. 401, not 403 `task_ended`: the token is
    // unknown to that proxy (errors.md § Mode 2 proxy: 401 is for an
    // unknown or dropped token), and nothing goes upstream (the auth lists
    // below hold one call each).
    let (s, _) = call(&client, &m1.base_url(), Some(T2), &chat_body(false)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = call(&client, &m2.base_url(), Some(T1), &chat_body(false)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(upstream(&fake1), 1);
    assert_eq!(upstream(&fake2), 1);

    assert_eq!(
        *fake1.state.auth.lock().unwrap(),
        vec![format!("Bearer {B_KEY}")]
    );
    assert_eq!(
        *fake2.state.auth.lock().unwrap(),
        vec![format!("Bearer {KEY}")]
    );
    let b_body = fake1.state.last_body();
    assert!(b_body["provider"].get("zdr").is_none(), "{b_body}");
    let a_body = fake2.state.last_body();
    assert_eq!(a_body["provider"]["zdr"], true);
    assert_eq!(a_body["provider"]["data_collection"], "deny");
    assert_eq!(sb.stop(None).await.totals.requests, 1);
    assert_eq!(sa.stop(None).await.totals.requests, 1);
}

/// A metered Mode 1 proxy with B's key, the legacy probe secret and B's
/// configured model, and profile 1 (B-paid, disabled) with its own probe
/// secret: returned, then the legacy one.
async fn mode1_proxy_with_probes(
    fake: &Fake,
    probe_limits: ProbeLimits,
) -> (Proxy, Secret, Secret) {
    let legacy_probe = Secret::generate_probe();
    let probe = Secret::generate_probe();
    let proxy = Proxy::bind(ProxyConfig {
        profile_token: Some(Secret::new(LEGACY)),
        probe_secret: Some(legacy_probe.clone()),
        passthrough: Some(Passthrough {
            key: Some(Secret::new(B_KEY)),
            probe_model: Some(MODEL.to_owned()),
            probe: probe_limits,
            ..Passthrough::default()
        }),
        ..test_config(fake, SLOW)
    })
    .await
    .unwrap();
    proxy
        .add_profile(p1(), with_probe(T1, Payer::Provider, &probe))
        .unwrap();
    (proxy, probe, legacy_probe)
}

/// [`mode1_proxy_with_probes`], with profile 1's probe secret.
async fn mode1_proxy_with_probe(fake: &Fake, probe_limits: ProbeLimits) -> (Proxy, Secret) {
    let (proxy, probe, _) = mode1_proxy_with_probes(fake, probe_limits).await;
    (proxy, probe)
}

/// Mode 1: the legacy (connector-wide) probe secret with an enabled
/// profile's token is no probe: it never reaches B's key or the budget
/// (403 `task_ended`, nothing upstream), and the profile's own probe
/// still does, with its secret taken out.
#[tokio::test]
async fn mode1_the_legacy_probe_secret_is_no_probe_for_a_profile() {
    let fake = fake_upstream(Behaviour::default()).await;
    let (proxy, probe, legacy_probe) = mode1_proxy_with_probes(&fake, ProbeLimits::default()).await;
    proxy.set_profile_enabled(&p1(), true).unwrap();
    let client = client();
    let base = proxy.base_url();
    let (s, b) = call(&client, &base, Some(T1), &probe_with(&legacy_probe, MODEL)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&b), "task_ended");
    assert_eq!(upstream(&fake), 0);
    let (s, _) = call(&client, &base, Some(T1), &probe_with(&probe, MODEL)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(upstream(&fake), 1);
    assert!(!fake.state.last_body().to_string().contains(probe.expose()));
}

/// Mode 1: a probe over 1 MiB is refused (413) even while the profile's
/// session runs (when up to 32 MiB is read): nothing reaches B's model,
/// the session is charged nothing, and the budget is untouched (the next
/// probe, just under the cap, still goes up).
#[tokio::test]
async fn mode1_a_probe_over_64_kib_is_refused_even_in_a_session() {
    let fake = fake_upstream(Behaviour::default()).await;
    let (proxy, probe) = mode1_proxy_with_probe(&fake, ProbeLimits::default()).await;
    proxy.set_profile_enabled(&p1(), true).unwrap();
    let mode1 = SessionParams {
        payer: Payer::Provider,
        ..task("tsk_b", Caps::default())
    };
    let (session, _e) = proxy.start_session_for(&p1(), mode1).unwrap();
    let padded = |n: usize| {
        let mut b = probe_with(&probe, MODEL);
        b["messages"]
            .as_array_mut()
            .unwrap()
            .insert(0, json!({"role": "system", "content": "x".repeat(n)}));
        b
    };
    let client = client();
    let base = proxy.base_url();
    let (s, _) = call(&client, &base, Some(T1), &padded(64 * 1024)).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(upstream(&fake), 0);
    assert_eq!(session.totals().requests, 0);
    let (s, _) = call(&client, &base, Some(T1), &padded(60 * 1024)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(upstream(&fake), 1);
    assert_eq!(session.stop(None).await.totals.requests, 0);
}

fn probe_with(secret: &Secret, model: &str) -> Value {
    json!({"model": model, "messages": [{"role": "user", "content": format!(
        "Batonly connector readiness check {}. Reply with the single word: ready",
        secret.expose()
    )}]})
}

/// Mode 1: a disabled profile's probe is answered here and never reaches
/// B's key, budget or not. Enabled, the probe goes to B's model (the
/// budget allows one), asking for B's configured model whatever model the
/// request named.
#[tokio::test]
async fn a_disabled_mode1_profiles_probe_never_reaches_bs_key() {
    let fake = fake_upstream(Behaviour::default()).await;
    let (proxy, probe) = mode1_proxy_with_probe(&fake, ProbeLimits::default()).await;
    let client = client();
    let base = proxy.base_url();
    let (s, b) = call(&client, &base, Some(T1), &probe_with(&probe, "evil/model")).await;
    assert_eq!(s, StatusCode::OK);
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v["choices"][0]["message"]["content"], PROBE_REPLY);
    assert_eq!(upstream(&fake), 0);
    assert_eq!(proxy.probes_answered(), 1);

    proxy.set_profile_enabled(&p1(), true).unwrap();
    let (s, _) = call(&client, &base, Some(T1), &probe_with(&probe, "evil/model")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(upstream(&fake), 1);
    assert_eq!(fake.state.last_body()["model"], MODEL);
    assert_eq!(
        *fake.state.auth.lock().unwrap(),
        vec![format!("Bearer {B_KEY}")]
    );
}

/// A profile-token request that queued behind the session's in-flight
/// call before the profile was disabled is refused when its turn comes:
/// 403 `task_ended`, nothing upstream. The call already upstream finishes.
#[tokio::test]
async fn a_request_queued_before_disable_spends_nothing() {
    let fake = fake_upstream(Behaviour {
        delay: Duration::from_millis(1500),
        tokens: 5,
        ..Behaviour::default()
    })
    .await;
    let proxy = mode2_proxy(&fake).await;
    let (s1, _e1) = proxy
        .start_session_for(&p1(), task("tsk_one", spend("1")))
        .unwrap();
    let base = proxy.base_url();
    let first = {
        let base = base.clone();
        tokio::spawn(async move { call(&client(), &base, Some(T1), &chat_body(false)).await })
    };
    assert!(eventually(|| fake.state.in_flight.load(Ordering::SeqCst) == 1).await);
    // Later calls answer at once (the fake reads its behaviour per call).
    fake.state.set(|b| b.delay = Duration::ZERO);
    let queued = {
        let base = base.clone();
        tokio::spawn(async move { call(&client(), &base, Some(T1), &chat_body(true)).await })
    };
    // It has found the token (enabled, with the session) and goes on to
    // queue on the in-flight lock: only the check there can refuse it.
    assert!(eventually(|| proxy.profile_calls(&p1()) == Some(2)).await);
    proxy.set_profile_enabled(&p1(), false).unwrap();

    let (s, _) = first.await.unwrap();
    assert_eq!(s, StatusCode::OK);
    let (s, b) = queued.await.unwrap();
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&b), "task_ended");
    assert_eq!(upstream(&fake), 1);
    assert_eq!(s1.stop(None).await.totals.requests, 1);
}

/// `remove_profile` keeps the session's secret as ended before it waits
/// for the session's end (here held by a cut-off stream's cost lookup):
/// a call with it meanwhile gets 403 `task_ended`, never 401.
#[tokio::test]
async fn a_removed_sessions_secret_is_ended_before_its_end_settles() {
    let fake = fake_upstream(Behaviour {
        delay: Duration::from_millis(20),
        report_usage: false,
        ..Behaviour::default()
    })
    .await;
    let proxy = std::sync::Arc::new(mode2_proxy(&fake).await);
    let (s1, _e1) = proxy
        .start_session_for(&p1(), task("tsk_one", spend("1")))
        .unwrap();
    let secret = s1.secret().expose().to_owned();
    let base = proxy.base_url();
    fake.state.hold_generations();
    let stream = {
        let base = base.clone();
        tokio::spawn(async move { call(&client(), &base, Some(T1), &chat_body(true)).await })
    };
    assert!(eventually(|| fake.state.in_flight.load(Ordering::SeqCst) == 1).await);
    // Let the proxy read some of the stream (its generation ID).
    tokio::time::sleep(Duration::from_millis(200)).await;
    let removing = {
        let proxy = proxy.clone();
        tokio::spawn(async move { proxy.remove_profile(&p1()).await })
    };
    // The cut-off stream's cost lookup holds the end.
    assert!(eventually(|| fake.state.generation_attempts.load(Ordering::SeqCst) >= 1).await);
    assert!(!removing.is_finished());
    let (s, b) = call(&client(), &base, Some(&secret), &chat_body(false)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&b), "task_ended");
    fake.state.release_generations();
    let record = removing.await.unwrap().unwrap().unwrap();
    assert!(record.is_final);
    let _ = stream.await;
    assert_eq!(upstream(&fake), 1);
}

/// A token can't be a running session's secret, an ended one, the probe
/// secret, start with the probe prefix, or carry whitespace.
#[tokio::test]
async fn add_profile_refuses_a_token_in_use_or_malformed() {
    let fake = fake_upstream(Behaviour::default()).await;
    // A probe secret without the probe prefix, so equality is what refuses
    // it (a prefixed token is refused for its prefix).
    let probe = Secret::new("custom-probe-secret-00000000");
    let proxy = Proxy::bind(ProxyConfig {
        probe_secret: Some(probe.clone()),
        ..test_config(&fake, SLOW)
    })
    .await
    .unwrap();
    let (running, _e) = proxy.start_session(task("tsk_a", spend("1"))).unwrap();
    proxy
        .add_profile(p1(), spec(T1, Payer::Requester, false))
        .unwrap();
    let (ended, _e2) = proxy
        .start_session_for(&p1(), task("tsk_b", spend("1")))
        .unwrap();
    ended.stop(None).await;
    for taken in [
        running.secret().expose(),
        ended.secret().expose(),
        probe.expose(),
    ] {
        assert!(
            matches!(
                proxy.add_profile(p2(), spec(taken, Payer::Requester, false)),
                Err(ProxyError::DuplicateToken)
            ),
            "a token in use"
        );
    }
    for bad in [
        "batonly-probe-not-the-secret-0000",
        " btyp_leading-space-000000000",
        "btyp_trailing-space-00000000 ",
        "btyp_inner space-000000000000",
        "btyp_tab\t-0000000000000000000",
    ] {
        assert!(
            matches!(
                proxy.add_profile(p2(), spec(bad, Payer::Requester, false)),
                Err(ProxyError::BadProfileToken)
            ),
            "{bad:?}"
        );
    }
    running.stop(None).await;
}

/// Ended secrets are kept per profile: the first of 16 ended sessions on
/// one profile still gets 403 `task_ended`, not 401.
#[tokio::test]
async fn ended_secrets_are_kept_per_profile() {
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = mode2_proxy(&fake).await;
    let mut first = None;
    for i in 0..16 {
        let (s, _e) = proxy
            .start_session_for(&p1(), task(&format!("tsk_{i}"), spend("1")))
            .unwrap();
        first.get_or_insert_with(|| s.secret().expose().to_owned());
        s.stop(None).await;
    }
    let (s, b) = call(
        &client(),
        &proxy.base_url(),
        first.as_deref(),
        &chat_body(false),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&b), "task_ended");
}

/// One busy profile can't push out another's ended secrets (#679 review,
/// nit 5): after profile 1 ends 60 sessions, profile 2's one ended
/// session's secret still gets 403 `task_ended`, not 401. Profile 1 keeps
/// its own last 16: its first secret is gone (401).
#[tokio::test]
async fn a_busy_profile_keeps_only_its_own_ended_secrets() {
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = mode2_proxy(&fake).await;
    let (other, _e) = proxy
        .start_session_for(&p2(), task("tsk_other", spend("1")))
        .unwrap();
    let other_secret = other.secret().expose().to_owned();
    other.stop(None).await;
    let mut first = None;
    let mut last = String::new();
    for i in 0..60 {
        let (s, _e) = proxy
            .start_session_for(&p1(), task(&format!("tsk_{i}"), spend("1")))
            .unwrap();
        first.get_or_insert_with(|| s.secret().expose().to_owned());
        s.secret().expose().clone_into(&mut last);
        s.stop(None).await;
    }
    let client = client();
    let base = proxy.base_url();
    for kept in [&other_secret, &last] {
        let (s, b) = call(&client, &base, Some(kept), &chat_body(false)).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert_eq!(error_code(&b), "task_ended");
    }
    let (s, _) = call(&client, &base, first.as_deref(), &chat_body(false)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(upstream(&fake), 0);
}

/// Condition (c) of the #679 review: disabling a profile only flips its
/// flag. It leaves `profile_free_for` (the M2-06 handover hold) alone,
/// and a disabled token's refusals still count as idle activity
/// (`profile_idle_for` restarts), so a turn that outlived its task keeps
/// holding the next session off.
#[tokio::test]
async fn a_disable_leaves_free_for_alone_and_refusals_move_idle_for() {
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = mode2_proxy(&fake).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let free = proxy.profile_free_for(&p1()).unwrap();
    proxy.set_profile_enabled(&p1(), false).unwrap();
    assert!(proxy.profile_free_for(&p1()).unwrap() >= free);
    assert!(proxy.profile_idle_for(&p1()).unwrap() >= Duration::from_millis(300));
    let (s, b) = call(&client(), &proxy.base_url(), Some(T1), &chat_body(false)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&b), "task_ended");
    assert!(proxy.profile_idle_for(&p1()).unwrap() < Duration::from_millis(300));
    assert!(proxy.profile_free_for(&p1()).unwrap() >= free);
    // Enabling again leaves both alone too.
    proxy.set_profile_enabled(&p1(), true).unwrap();
    assert!(proxy.profile_free_for(&p1()).unwrap() >= free);
    assert!(proxy.profile_idle_for(&p1()).unwrap() < Duration::from_millis(300));
    assert_eq!(upstream(&fake), 0);
}

/// Removed and added again, a profile starts disabled with an empty slot;
/// the old session's stop and drop leave the new profile's session alone.
#[tokio::test]
async fn a_readded_profile_is_fresh_and_the_old_session_leaves_it_alone() {
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = mode2_proxy(&fake).await;
    let (old, _e) = proxy
        .start_session_for(&p1(), task("tsk_old", spend("1")))
        .unwrap();
    proxy.remove_profile(&p1()).await.unwrap();
    proxy
        .add_profile(p1(), spec(T1, Payer::Requester, false))
        .unwrap();
    assert!(proxy.profile_idle_for(&p1()).is_some());
    let client = client();
    let base = proxy.base_url();
    let (s, b) = call(&client, &base, Some(T1), &chat_body(false)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "starts disabled");
    assert_eq!(error_code(&b), "task_ended");

    let (new, _e2) = proxy
        .start_session_for(&p1(), task("tsk_new", spend("1")))
        .unwrap();
    proxy.set_profile_enabled(&p1(), true).unwrap();
    old.stop(None).await;
    drop(old);
    assert!(proxy.profile_idle_for(&p1()).is_none());
    let (s, _) = call(&client, &base, Some(T1), &chat_body(false)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(new.stop(None).await.totals.requests, 1);
}

/// Unmetered Mode 1: the legacy profile disabled gets 403 `task_ended`
/// and nothing upstream; enabled again, it is forwarded.
#[tokio::test]
async fn an_unmetered_disabled_profile_forwards_nothing() {
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = Proxy::bind(ProxyConfig {
        profile_token: Some(Secret::new(LEGACY)),
        passthrough: Some(Passthrough {
            key: Some(Secret::new(B_KEY)),
            metered: false,
            ..Passthrough::default()
        }),
        ..test_config(&fake, SLOW)
    })
    .await
    .unwrap();
    let client = client();
    let base = proxy.base_url();
    proxy
        .set_profile_enabled(&ProfileId::default_profile(), false)
        .unwrap();
    let (s, b) = call(&client, &base, Some(LEGACY), &chat_body(false)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&b), "task_ended");
    assert_eq!(upstream(&fake), 0);
    proxy
        .set_profile_enabled(&ProfileId::default_profile(), true)
        .unwrap();
    let (s, _) = call(&client, &base, Some(LEGACY), &chat_body(false)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(upstream(&fake), 1);
}

/// A payer switch (instances.md § 5.5): the copy's token is removed from
/// B's Mode 1 proxy and only then added to the Mode 2 proxy. Removal
/// returns only once no call with the token is in flight there, here a
/// readiness probe (no session) still waiting on B's model; after it, the
/// Mode 1 proxy refuses the token and the Mode 2 proxy serves it.
#[tokio::test]
async fn remove_profile_returns_only_after_the_tokens_calls_finish() {
    let fake1 = fake_upstream(Behaviour {
        delay: Duration::from_millis(800),
        tokens: 5,
        ..Behaviour::default()
    })
    .await;
    let (m1, probe) = mode1_proxy_with_probe(&fake1, ProbeLimits::default()).await;
    let m1 = std::sync::Arc::new(m1);
    m1.set_profile_enabled(&p1(), true).unwrap();
    let base1 = m1.base_url();
    let probing = {
        let base = base1.clone();
        let body = probe_with(&probe, MODEL);
        tokio::spawn(async move { call(&client(), &base, Some(T1), &body).await })
    };
    assert!(eventually(|| fake1.state.in_flight.load(Ordering::SeqCst) == 1).await);
    let removing = {
        let m1 = m1.clone();
        tokio::spawn(async move { m1.remove_profile(&p1()).await })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !removing.is_finished(),
        "a call with the token is still upstream"
    );
    let (s, _) = probing.await.unwrap();
    assert_eq!(s, StatusCode::OK);
    assert!(removing.await.unwrap().unwrap().is_none());

    let fake2 = fake_upstream(Behaviour::default()).await;
    let m2 = Proxy::bind(test_config(&fake2, SLOW)).await.unwrap();
    m2.add_profile(p1(), spec(T1, Payer::Requester, false))
        .unwrap();
    m2.set_profile_enabled(&p1(), true).unwrap();
    let (sa, _ea) = m2
        .start_session_for(&p1(), task("tsk_after", spend("1")))
        .unwrap();
    let (s, _) = call(&client(), &m2.base_url(), Some(T1), &chat_body(false)).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(&client(), &base1, Some(T1), &chat_body(false)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(upstream(&fake1), 1);
    assert_eq!(sa.stop(None).await.totals.requests, 1);
}

/// A request whose body arrives in two parts: the headers and the first
/// half now ([`SlowBody::start`]), the rest when the test says
/// ([`SlowBody::finish`]).
struct SlowBody {
    stream: tokio::net::TcpStream,
    rest: Vec<u8>,
}

impl SlowBody {
    async fn start(addr: std::net::SocketAddr, token: &str, body: &Value) -> Self {
        use tokio::io::AsyncWriteExt as _;
        let body = body.to_string().into_bytes();
        let half = body.len() / 2;
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let head = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\n\
             Authorization: Bearer {token}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(&body[..half]).await.unwrap();
        Self {
            stream,
            rest: body[half..].to_vec(),
        }
    }

    /// Send the rest; the answer's status and body.
    async fn finish(mut self) -> (u16, String) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        self.stream.write_all(&self.rest).await.unwrap();
        let mut out = Vec::new();
        self.stream.read_to_end(&mut out).await.unwrap();
        let text = String::from_utf8_lossy(&out).into_owned();
        let status = text[9..12].parse().unwrap();
        let body = text
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_owned())
            .unwrap_or_default();
        (status, body)
    }
}

/// Mode 1: a probe whose token was enabled when it arrived, but whose
/// body arrives after a disable, is answered here: nothing reaches B's key.
#[tokio::test]
async fn a_probe_whose_body_arrives_after_disable_stays_local() {
    let fake = fake_upstream(Behaviour::default()).await;
    let (proxy, probe) = mode1_proxy_with_probe(&fake, ProbeLimits::default()).await;
    proxy.set_profile_enabled(&p1(), true).unwrap();
    let slow = SlowBody::start(proxy.local_addr(), T1, &probe_with(&probe, MODEL)).await;
    assert!(eventually(|| proxy.profile_calls(&p1()) == Some(1)).await);
    proxy.set_profile_enabled(&p1(), false).unwrap();
    let (status, body) = slow.finish().await;
    assert_eq!(status, 200);
    assert!(body.contains(PROBE_REPLY), "{body}");
    assert_eq!(upstream(&fake), 0);
}

/// Unmetered Mode 1: a request whose body arrives after a disable is
/// refused (403 `task_ended`), nothing forwarded.
#[tokio::test]
async fn an_unmetered_request_whose_body_arrives_after_disable_forwards_nothing() {
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = Proxy::bind(ProxyConfig {
        profile_token: Some(Secret::new(LEGACY)),
        passthrough: Some(Passthrough {
            key: Some(Secret::new(B_KEY)),
            metered: false,
            ..Passthrough::default()
        }),
        ..test_config(&fake, SLOW)
    })
    .await
    .unwrap();
    let default = ProfileId::default_profile();
    let slow = SlowBody::start(proxy.local_addr(), LEGACY, &chat_body(false)).await;
    assert!(eventually(|| proxy.profile_calls(&default) == Some(1)).await);
    proxy.set_profile_enabled(&default, false).unwrap();
    let (status, body) = slow.finish().await;
    assert_eq!(status, 403);
    assert!(body.contains("task_ended"), "{body}");
    assert_eq!(upstream(&fake), 0);
}

/// A probe to a stalled B endpoint is cut off at the probe's timeout
/// (504 `upstream_timeout`), so `remove_profile` returns within its bound.
#[tokio::test]
async fn a_stalled_probe_is_cut_off_and_remove_profile_returns() {
    let fake = fake_upstream(Behaviour {
        delay: SLOW,
        ..Behaviour::default()
    })
    .await;
    let limits = ProbeLimits {
        upstream_timeout: Duration::from_millis(300),
        ..ProbeLimits::default()
    };
    let (proxy, probe) = mode1_proxy_with_probe(&fake, limits).await;
    proxy.set_profile_enabled(&p1(), true).unwrap();
    let base = proxy.base_url();
    let probing = {
        let body = probe_with(&probe, MODEL);
        tokio::spawn(async move { call(&client(), &base, Some(T1), &body).await })
    };
    assert!(eventually(|| fake.state.in_flight.load(Ordering::SeqCst) == 1).await);
    let removed = tokio::time::timeout(Duration::from_secs(5), proxy.remove_profile(&p1()))
        .await
        .expect("remove_profile returns within the probe's timeout");
    assert!(removed.unwrap().is_none());
    let (s, b) = probing.await.unwrap();
    assert_eq!(s, StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(error_code(&b), "upstream_timeout");
}

/// A removal whose future is dropped keeps the profile's ID and token
/// taken while a call with the token is in flight; a retry waits for that
/// call; then both are free again.
#[tokio::test]
async fn a_dropped_removal_keeps_the_id_and_token_until_drained() {
    let fake = fake_upstream(Behaviour {
        delay: Duration::from_millis(1000),
        tokens: 5,
        ..Behaviour::default()
    })
    .await;
    let (proxy, probe) = mode1_proxy_with_probe(&fake, ProbeLimits::default()).await;
    let proxy = std::sync::Arc::new(proxy);
    proxy.set_profile_enabled(&p1(), true).unwrap();
    let base = proxy.base_url();
    let probing = {
        let body = probe_with(&probe, MODEL);
        tokio::spawn(async move { call(&client(), &base, Some(T1), &body).await })
    };
    assert!(eventually(|| fake.state.in_flight.load(Ordering::SeqCst) == 1).await);
    let removing = {
        let proxy = proxy.clone();
        tokio::spawn(async move { proxy.remove_profile(&p1()).await })
    };
    assert!(eventually(|| proxy.profile_calls(&p1()).is_none()).await);
    removing.abort();
    let _ = removing.await;
    assert!(matches!(
        proxy.add_profile(
            p1(),
            spec("btyp_another-token-000000000", Payer::Provider, false)
        ),
        Err(ProxyError::DuplicateProfile(_))
    ));
    assert!(matches!(
        proxy.add_profile(p2(), spec(T1, Payer::Provider, false)),
        Err(ProxyError::DuplicateToken)
    ));
    assert!(proxy.remove_profile(&p1()).await.unwrap().is_none());
    assert!(probing.is_finished() || probing.await.unwrap().0 == StatusCode::OK);
    proxy
        .add_profile(p1(), spec(T1, Payer::Provider, false))
        .unwrap();
}

/// Every probe answer but a well-formed 2xx counts as a failed probe, a
/// 400 or 404 included (with the model pinned, most likely B's own setup):
/// the shared budget backs off, and the next probe within `retry_min` is
/// refused here (403 `probe_deferred`) without reaching B's key.
#[tokio::test]
async fn a_400_or_404_probe_answer_counts_as_failed() {
    for status in [400u16, 404] {
        let fake = fake_upstream(Behaviour {
            error: Some((status, r#"{"error":{"message":"no"}}"#.to_owned())),
            ..Behaviour::default()
        })
        .await;
        let limits = ProbeLimits {
            retry_min: SLOW,
            ..ProbeLimits::default()
        };
        let (proxy, probe) = mode1_proxy_with_probe(&fake, limits).await;
        proxy.set_profile_enabled(&p1(), true).unwrap();
        let client = client();
        let base = proxy.base_url();
        let (s, _) = call(&client, &base, Some(T1), &probe_with(&probe, MODEL)).await;
        assert_eq!(s.as_u16(), status);
        let (s, b) = call(&client, &base, Some(T1), &probe_with(&probe, MODEL)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{status}");
        assert_eq!(error_code(&b), "probe_deferred");
        assert_eq!(upstream(&fake), 1, "{status}");
    }
}

/// A Mode 1 proxy refuses a zero probe timeout at bind.
#[tokio::test]
async fn a_zero_probe_timeout_is_refused_at_bind() {
    let fake = fake_upstream(Behaviour::default()).await;
    let bound = Proxy::bind(ProxyConfig {
        passthrough: Some(Passthrough {
            probe: ProbeLimits {
                upstream_timeout: Duration::ZERO,
                ..ProbeLimits::default()
            },
            ..Passthrough::default()
        }),
        ..test_config(&fake, SLOW)
    })
    .await;
    assert!(matches!(bound, Err(ProxyError::BadProbeTimeout)));
}

/// A `remove_profile` dropped mid-drain: the drain goes on by itself and
/// sends the session's final record; a retry while it runs waits for the
/// same drain and returns that record; when it returns, the ID and token
/// are free (no other call needed).
#[tokio::test]
async fn a_dropped_removal_still_drains_and_a_retry_gets_the_final_record() {
    let fake = fake_upstream(Behaviour {
        delay: Duration::from_millis(20),
        report_usage: false,
        ..Behaviour::default()
    })
    .await;
    let proxy = std::sync::Arc::new(mode2_proxy(&fake).await);
    let (_s1, mut events) = proxy
        .start_session_for(&p1(), task("tsk_one", spend("1")))
        .unwrap();
    let base = proxy.base_url();
    // The cut-off stream's cost lookup is held, so the drain stays open.
    fake.state.hold_generations();
    let stream =
        tokio::spawn(async move { call(&client(), &base, Some(T1), &chat_body(true)).await });
    assert!(eventually(|| fake.state.in_flight.load(Ordering::SeqCst) == 1).await);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let first = {
        let proxy = proxy.clone();
        tokio::spawn(async move { proxy.remove_profile(&p1()).await })
    };
    assert!(eventually(|| proxy.profile_calls(&p1()).is_none()).await);
    first.abort();
    let _ = first.await;
    assert!(matches!(
        proxy.add_profile(
            p1(),
            spec("btyp_another-token-000000000", Payer::Requester, false)
        ),
        Err(ProxyError::DuplicateProfile(_))
    ));
    assert!(matches!(
        proxy.add_profile(id("p3"), spec(T1, Payer::Requester, false)),
        Err(ProxyError::DuplicateToken)
    ));
    let retry = {
        let proxy = proxy.clone();
        tokio::spawn(async move { proxy.remove_profile(&p1()).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!retry.is_finished(), "the drain is still held");
    fake.state.release_generations();
    let record = retry
        .await
        .unwrap()
        .unwrap()
        .expect("the session's final record");
    assert!(record.is_final);
    assert_eq!(record.document["task_id"], "tsk_one");
    assert_eq!(finals(&mut events).len(), 1);
    proxy
        .add_profile(p1(), spec(T1, Payer::Requester, false))
        .unwrap();
    let _ = stream.await;
}

/// `remove_profile` waits for a session call in flight with the token:
/// when it returns, that call was aborted and charged in the final record.
#[tokio::test]
async fn remove_profile_waits_for_an_in_flight_session_call() {
    let fake = fake_upstream(Behaviour {
        delay: Duration::from_millis(800),
        tokens: 5,
        ..Behaviour::default()
    })
    .await;
    let proxy = mode2_proxy(&fake).await;
    let (_s1, _e1) = proxy
        .start_session_for(&p1(), task("tsk_one", spend("1")))
        .unwrap();
    let base = proxy.base_url();
    let calling =
        tokio::spawn(async move { call(&client(), &base, Some(T1), &chat_body(false)).await });
    assert!(eventually(|| fake.state.in_flight.load(Ordering::SeqCst) == 1).await);
    let record = proxy.remove_profile(&p1()).await.unwrap().unwrap();
    assert!(record.is_final);
    assert_eq!(record.totals.requests, 1);
    let (s, _) = tokio::time::timeout(Duration::from_secs(2), calling)
        .await
        .expect("the call ended with the removal")
        .unwrap();
    assert_eq!(s, StatusCode::FORBIDDEN);
}

/// A drain that can't finish (here the runtime the proxy was bound on
/// shuts down under it) is no clean drain: `remove_profile` answers
/// `DrainFailed`, not `Ok`, and the draining entry is removed all the same,
/// so the ID and token are free.
#[test]
fn a_drain_cut_off_by_its_runtime_is_reported_and_cleared() {
    let multi = || {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
    };
    let (proxy_rt, test_rt) = (multi(), multi());
    let fake = test_rt.block_on(fake_upstream(Behaviour {
        delay: SLOW,
        ..Behaviour::default()
    }));
    let (proxy, probe) = proxy_rt.block_on(mode1_proxy_with_probe(&fake, ProbeLimits::default()));
    let proxy = std::sync::Arc::new(proxy);
    proxy.set_profile_enabled(&p1(), true).unwrap();
    let base = proxy.base_url();
    let body = probe_with(&probe, MODEL);
    test_rt.spawn(async move { call(&client(), &base, Some(T1), &body).await });
    test_rt.block_on(async {
        assert!(eventually(|| fake.state.in_flight.load(Ordering::SeqCst) == 1).await);
    });
    // The removal is called from the test's runtime; its drain runs on
    // the proxy's.
    let removing = {
        let proxy = proxy.clone();
        test_rt.spawn(async move { proxy.remove_profile(&p1()).await })
    };
    test_rt.block_on(async {
        assert!(eventually(|| proxy.profile_calls(&p1()).is_none()).await);
    });
    proxy_rt.shutdown_background();
    let result = test_rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), removing)
            .await
            .expect("the removal returns")
            .unwrap()
    });
    assert!(
        matches!(result, Err(ProxyError::DrainFailed(_))),
        "{result:?}"
    );
    proxy
        .add_profile(p1(), spec(T1, Payer::Provider, false))
        .unwrap();
}

/// A probe the proxy refuses itself (a fallback `models` list) takes no
/// turn of the shared budget: nothing is sent, nothing backs off, and the
/// next probe still reaches B's model. (The request checks refuse it
/// before it counts as a probe; the forwarder's own checks run again
/// before the budget is taken, should those ever differ.)
#[tokio::test]
async fn a_probe_refused_here_takes_no_turn_of_the_budget() {
    let fake = fake_upstream(Behaviour::default()).await;
    let limits = ProbeLimits {
        retry_min: SLOW,
        ..ProbeLimits::default()
    };
    let (proxy, probe) = mode1_proxy_with_probe(&fake, limits).await;
    proxy.set_profile_enabled(&p1(), true).unwrap();
    let client = client();
    let base = proxy.base_url();
    let mut refused = probe_with(&probe, MODEL);
    refused["models"] = json!(["other/model"]);
    let (s, _) = call(&client, &base, Some(T1), &refused).await;
    assert!(s.is_client_error(), "{s}");
    assert_eq!(upstream(&fake), 0);
    let (s, _) = call(&client, &base, Some(T1), &probe_with(&probe, MODEL)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(upstream(&fake), 1);
}

/// M2-06's `free_for` is per profile: a profile's own session sets it to
/// `None` and its end restarts it; another profile's session leaves it
/// alone; the legacy `free_for` follows the legacy profile only.
#[tokio::test]
async fn free_for_is_kept_per_profile() {
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = mode2_proxy(&fake).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    // A request with profile 1's token (no session: refused) doesn't move
    // its clock.
    let before = proxy.profile_free_for(&p1()).unwrap();
    let (s, _) = call(&client(), &proxy.base_url(), Some(T1), &chat_body(false)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(proxy.profile_free_for(&p1()).unwrap() >= before);
    let (s2, _e2) = proxy
        .start_session_for(&p2(), task("tsk_two", spend("1")))
        .unwrap();
    assert!(proxy.profile_free_for(&p2()).is_none());
    assert!(proxy.profile_free_for(&p1()).unwrap() >= Duration::from_millis(300));
    assert!(proxy.free_for().unwrap() >= Duration::from_millis(300));
    s2.stop(None).await;
    assert!(proxy.profile_free_for(&p2()).unwrap() < Duration::from_millis(300));
    assert!(proxy.profile_free_for(&p1()).unwrap() >= Duration::from_millis(300));
    assert!(proxy.profile_free_for(&id("nobody")).is_none());
}

/// A profile disabled while its request waits for the configured model's
/// price (M2-06's `session_price`, a slow price-list fetch) sends nothing
/// upstream: the price is fetched before the turn is taken, and the
/// profile is checked again after.
#[tokio::test]
async fn a_disable_during_a_slow_price_fetch_sends_nothing_upstream() {
    let fake = fake_upstream(Behaviour {
        // Every list fetch takes 700 ms. The request's own price lookup
        // then fails (the list is down); the disable lands inside the
        // second fetch, the session model's.
        models_down_first: 1,
        models_delay: Duration::from_millis(700),
        ..Behaviour::default()
    })
    .await;
    let proxy = Proxy::bind(ProxyConfig {
        prices: batonly_proxy::PriceSource::OpenRouter,
        price_fetch_timeout: Duration::from_secs(5),
        passthrough: Some(Passthrough {
            key: Some(Secret::new(B_KEY)),
            ..Passthrough::default()
        }),
        ..test_config(&fake, SLOW)
    })
    .await
    .unwrap();
    proxy
        .add_profile(p1(), spec(T1, Payer::Provider, false))
        .unwrap();
    proxy.set_profile_enabled(&p1(), true).unwrap();
    // Mode 1 without a spend cap: a model with no price is served.
    let params = SessionParams {
        payer: Payer::Provider,
        model: Some("b/configured".to_owned()),
        ..task("tsk_b", Caps::default())
    };
    let (s1, _e1) = proxy.start_session_for(&p1(), params).unwrap();
    let base = proxy.base_url();
    let calling =
        tokio::spawn(async move { call(&client(), &base, Some(T1), &chat_body(false)).await });
    assert!(eventually(|| fake.state.model_fetches.load(Ordering::SeqCst) == 2).await);
    proxy.set_profile_enabled(&p1(), false).unwrap();
    let (s, b) = calling.await.unwrap();
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&b), "task_ended");
    assert_eq!(upstream(&fake), 0);
    assert_eq!(s1.stop(None).await.totals.requests, 0);
}

/// In a session, a request with this profile's token that carries another
/// profile's probe secret is no probe: it goes upstream and is charged to
/// the session like any call (batonly2's review of #697).
#[tokio::test]
async fn another_profiles_probe_secret_in_a_session_is_charged_normally() {
    let fake = fake_upstream(Behaviour::default()).await;
    let (probe1, probe2) = (Secret::generate_probe(), Secret::generate_probe());
    let proxy = Proxy::bind(test_config(&fake, SLOW)).await.unwrap();
    proxy
        .add_profile(p1(), with_probe(T1, Payer::Requester, &probe1))
        .unwrap();
    proxy
        .add_profile(p2(), with_probe(T2, Payer::Requester, &probe2))
        .unwrap();
    proxy.set_profile_enabled(&p1(), true).unwrap();
    let (session, _e) = proxy
        .start_session_for(&p1(), task("tsk_other_probe", spend("1")))
        .unwrap();
    let (s, b) = call(
        &client(),
        &proxy.base_url(),
        Some(T1),
        &probe_with(&probe2, MODEL),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b:?}");
    assert_eq!(upstream(&fake), 1, "it went upstream");
    assert_eq!(
        session.stop(None).await.totals.requests,
        1,
        "and was charged"
    );
}

/// A copy's probe cap (64 KiB; the legacy profile keeps 1 MiB) holds on a
/// Mode 2 proxy too, in a session: a bigger probe gets 413 and nothing
/// goes upstream or is charged.
#[tokio::test]
async fn mode2_a_probe_over_64_kib_is_refused_even_in_a_session() {
    let fake = fake_upstream(Behaviour::default()).await;
    let probe = Secret::generate_probe();
    let proxy = Proxy::bind(test_config(&fake, SLOW)).await.unwrap();
    proxy
        .add_profile(p1(), with_probe(T1, Payer::Requester, &probe))
        .unwrap();
    proxy.set_profile_enabled(&p1(), true).unwrap();
    let (session, _e) = proxy
        .start_session_for(&p1(), task("tsk_m2_big", spend("1")))
        .unwrap();
    let padded = |n: usize| {
        let mut b = probe_with(&probe, MODEL);
        b["messages"]
            .as_array_mut()
            .unwrap()
            .insert(0, json!({"role": "system", "content": "x".repeat(n)}));
        b
    };
    let client = client();
    let base = proxy.base_url();
    let (s, _) = call(&client, &base, Some(T1), &padded(64 * 1024)).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    let (s, b) = call(&client, &base, Some(T1), &padded(60 * 1024)).await;
    assert_eq!(s, StatusCode::OK, "{b:?}");
    assert_eq!(upstream(&fake), 0, "Mode 2 answers its probes itself");
    assert_eq!(session.stop(None).await.totals.requests, 0);
}

/// A profile added with `IdleRefusal::BadRequest` (an OpenClaw copy) gets
/// 400 where another gets 403, with the same `task_ended` body, when it
/// may not spend: OpenClaw holds 401, 403 and 402 against a provider's
/// key as a cooldown.
#[tokio::test]
async fn an_openclaw_copys_idle_refusal_is_400() {
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = Proxy::bind(test_config(&fake, SLOW)).await.unwrap();
    proxy
        .add_profile(p1(), spec(T1, Payer::Requester, false))
        .unwrap();
    proxy
        .add_profile(
            p2(),
            ProfileSpec {
                idle_refusal: batonly_proxy::IdleRefusal::BadRequest,
                ..spec(T2, Payer::Requester, false)
            },
        )
        .unwrap();
    let client = client();
    let base = proxy.base_url();
    // Disabled, then enabled with no session: refused either way.
    for enabled in [false, true] {
        proxy.set_profile_enabled(&p1(), enabled).unwrap();
        proxy.set_profile_enabled(&p2(), enabled).unwrap();
        for (token, want) in [(T1, StatusCode::FORBIDDEN), (T2, StatusCode::BAD_REQUEST)] {
            let (s, b) = call(&client, &base, Some(token), &chat_body(false)).await;
            assert_eq!(s, want, "{token} enabled={enabled}");
            assert_eq!(error_code(&b), "task_ended");
        }
    }
    assert_eq!(upstream(&fake), 0);
}

/// A profile removed and added again (a create re-run, an adopt, a payer
/// switch) keeps its own backoff, and the shared streak stays: removal is
/// no way to probe B's model again sooner.
#[tokio::test]
async fn a_readded_profile_keeps_its_probe_backoff() {
    let fake = fake_upstream(Behaviour {
        error: Some((500, r#"{"error":{"message":"down"}}"#.to_owned())),
        ..Behaviour::default()
    })
    .await;
    let limits = ProbeLimits {
        retry_min: SLOW,
        ..ProbeLimits::default()
    };
    let (proxy, probe) = mode1_proxy_with_probe(&fake, limits).await;
    proxy.set_profile_enabled(&p1(), true).unwrap();
    let client = client();
    let base = proxy.base_url();
    let (s, _) = call(&client, &base, Some(T1), &probe_with(&probe, MODEL)).await;
    assert_eq!(s.as_u16(), 500);
    assert_eq!(upstream(&fake), 1);
    proxy.remove_profile(&p1()).await.unwrap();
    proxy
        .add_profile(p1(), with_probe(T2, Payer::Provider, &probe))
        .unwrap();
    proxy.set_profile_enabled(&p1(), true).unwrap();
    let (s, b) = call(&client, &base, Some(T2), &probe_with(&probe, MODEL)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{b:?}");
    assert_eq!(error_code(&b), "probe_deferred");
    assert_eq!(upstream(&fake), 1, "nothing more reached B's model");
}

/// An OpenClaw copy's profile gets its in-session refusals (a cap reason)
/// and the late answers after them with 400 too, the same body and code.
#[tokio::test]
async fn an_openclaw_copys_cap_refusal_is_400() {
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = Proxy::bind(test_config(&fake, SLOW)).await.unwrap();
    proxy
        .add_profile(
            p1(),
            ProfileSpec {
                idle_refusal: batonly_proxy::IdleRefusal::BadRequest,
                ..spec(T1, Payer::Requester, false)
            },
        )
        .unwrap();
    proxy.set_profile_enabled(&p1(), true).unwrap();
    let caps = Caps {
        turns: Some(1),
        ..spend("1")
    };
    let (session, _e) = proxy
        .start_session_for(&p1(), task("tsk_turns", caps))
        .unwrap();
    let client = client();
    let base = proxy.base_url();
    let (s, _) = call(&client, &base, Some(T1), &chat_body(false)).await;
    assert_eq!(s, StatusCode::OK);
    let (s, b) = call(&client, &base, Some(T1), &chat_body(false)).await;
    assert_eq!(
        (s, error_code(&b).as_str()),
        (StatusCode::BAD_REQUEST, "cap_turns")
    );
    drop(session);
}
