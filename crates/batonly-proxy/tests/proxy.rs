//! Cap enforcement, kill switch, error mapping and secret checks against an
//! in-process fake upstream.

mod common;

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use batonly_core::grant::Caps;
use batonly_core::jws::{self, DocumentType};
use batonly_core::types::DeviceId;
use batonly_proxy::{
    ADDED_BYTES, ByokSource, CANCELLING_PROVIDERS, CancelRouting, Credential, EndCause,
    PriceSource, PrivacyEvent, PrivacyStage, Proxy, ProxyConfig, ProxyError, Reason, Secret,
    SessionEvent, UsageRecord, ZeroRetentionError, ZeroRetentionSource, money::PICO_PER_USD,
};
use common::*;
use http_body_util::BodyExt as _;
use hyper::StatusCode;
use serde_json::{Value, json};
use tokio::sync::mpsc::UnboundedReceiver;

const SLOW: Duration = Duration::from_secs(3600);

/// How long a test waits for something that must return without taking a
/// slow path. Each slow path is made to take far longer than this (a stream
/// of 100 000 tokens at 5 ms each, a grace of [`SLOW`], a `/models` that
/// never answers), so taking it fails here, loudly, while a loaded runner
/// that is merely slow still passes. This replaces wall-clock upper bounds.
const BACKSTOP: Duration = Duration::from_secs(120);

async fn backstop<T>(what: &str, f: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(BACKSTOP, f)
        .await
        .unwrap_or_else(|_| panic!("{what} still waiting after {BACKSTOP:?}: it took a slow path"))
}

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

fn verify(record: &UsageRecord) {
    let kid = DeviceId::from_verifying_key(&signer().verifying_key());
    jws::verify(&record.document, &kid, DocumentType::UsageRecord).expect("record verifies");
}

/// Run requests one after another until the proxy refuses; return the
/// refusal code and how many were answered 200.
async fn run_sequential(stream: bool, cap: &str, b: Behaviour) -> (Fake, u128, String, usize) {
    let fake = fake_upstream(b).await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, mut events) = proxy.start_session(params(spend(cap))).unwrap();
    let client = client();
    let mut ok = 0;
    let code = loop {
        let (status, body) = call(
            &client,
            &proxy.base_url(),
            Some(session.secret().expose()),
            &chat_body(stream),
        )
        .await;
        if status == StatusCode::OK {
            ok += 1;
            assert!(ok < 100, "never refused");
            continue;
        }
        assert_eq!(status, StatusCode::FORBIDDEN, "{body:?}");
        break error_code(&body);
    };
    let totals = session.totals();
    let ev = drain(&mut events);
    assert_eq!(cap_hits(&ev), vec![Reason::CapSpend]);
    let recs = records(&ev);
    let last = recs.last().unwrap();
    assert!(last.is_final);
    assert_eq!(last.cap_hit, Some(Reason::CapSpend));
    assert_eq!(last.document["cap_hit"], "cap_spend");
    verify(last);
    // After the trip, every request is refused with the same reason.
    let (status, body) = call(
        &client,
        &proxy.base_url(),
        Some(session.secret().expose()),
        &chat_body(stream),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&body), "cap_spend");
    (fake, totals.cost_pico, code, ok)
}

#[tokio::test]
async fn sequential_non_streaming_stays_within_cap() {
    let cap = 10_000_000_000; // $0.01; each full answer costs $0.0024
    let (fake, metered, code, ok) = run_sequential(false, "0.01", Behaviour::default()).await;
    assert_eq!(code, "cap_spend");
    assert!(ok >= 5, "4 full answers and a clamped one, got {ok}");
    let billed = fake.state.billed();
    assert!(billed <= cap, "billed {billed} > cap {cap}");
    assert!(metered <= cap, "metered {metered} > cap");
    assert!(
        metered >= billed,
        "meter under-counts: {metered} < {billed}"
    );
    // The last admitted request was clamped below the 4000 it wanted.
    let last_max = fake.state.last_body()["max_tokens"].as_u64().unwrap();
    assert!(last_max < 4000, "{last_max}");
}

#[tokio::test]
async fn sequential_streaming_stays_within_cap() {
    let cap = 10_000_000_000;
    let (fake, metered, code, ok) = run_sequential(true, "0.01", Behaviour::default()).await;
    assert_eq!(code, "cap_spend");
    assert!(ok >= 5);
    let billed = fake.state.billed();
    assert!(billed <= cap, "billed {billed} > cap");
    assert!(metered <= cap && metered >= billed);
    let body = fake.state.last_body();
    assert_eq!(body["stream_options"]["include_usage"], true);
    assert_eq!(body["usage"]["include"], true);
}

#[tokio::test]
async fn parallel_requests_queue_and_never_overspend() {
    let cap = 5_000_000_000; // $0.005
    let fake = fake_upstream(Behaviour {
        delay: Duration::from_micros(200),
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, _events) = proxy.start_session(params(spend("0.005"))).unwrap();
    let base = proxy.base_url();
    let secret = session.secret().expose().to_owned();
    let mut tasks = Vec::new();
    for i in 0..8 {
        let (base, secret) = (base.clone(), secret.clone());
        tasks.push(tokio::spawn(async move {
            let client = client();
            let resp = send(&client, &base, Some(&secret), &chat_body(i % 2 == 0)).await;
            let status = resp.status();
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            (status, body)
        }));
    }
    let mut ok = 0;
    for t in tasks {
        let (status, body) = t.await.unwrap();
        match status {
            StatusCode::OK => ok += 1,
            StatusCode::FORBIDDEN => assert_eq!(error_code(&body), "cap_spend"),
            other => panic!("unexpected {other}"),
        }
    }
    assert!(ok >= 2, "{ok}");
    assert_eq!(fake.state.max_in_flight.load(Ordering::SeqCst), 1);
    let billed = fake.state.billed();
    assert!(billed <= cap, "billed {billed} > cap {cap}");
    assert!(session.totals().cost_pico <= cap);
}

#[tokio::test]
async fn upstream_ignoring_max_tokens_overspends_by_at_most_one_request() {
    let cap = 5_000_000_000;
    let (fake, _metered, code, _ok) = run_sequential(
        true,
        "0.005",
        Behaviour {
            ignore_max_tokens: true,
            ..Behaviour::default()
        },
    )
    .await;
    assert_eq!(code, "cap_spend");
    let billed = fake.state.billed();
    let one = *fake.state.max_single.lock().unwrap();
    assert!(billed > cap, "this upstream does overspend");
    assert!(
        billed <= cap + one,
        "billed {billed} > cap + one request {one}"
    );
}

#[tokio::test]
async fn clamps_max_tokens_to_the_budget_and_forces_usage() {
    let fake = fake_upstream(Behaviour {
        tokens: 5,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, _ev) = proxy.start_session(params(spend("0.001"))).unwrap();
    let client = client();
    let mut body = chat_body(false);
    body["max_tokens"] = json!(100_000);
    body["max_completion_tokens"] = json!(90_000);
    body["usage"] = json!({"include": false});
    let len = body.to_string().len() as u128;
    let (status, _) = call(
        &client,
        &proxy.base_url(),
        Some(session.secret().expose()),
        &body,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let sent = fake.state.last_body();
    let est_input = (len + ADDED_BYTES as u128).div_ceil(3) * IN_PICO;
    // The overbilling margin: ×1.1 of the output must fit (#226).
    let allowed = (1_000_000_000 - est_input) * 10 / 11 / OUT_PICO;
    assert_eq!(u128::from(sent["max_tokens"].as_u64().unwrap()), allowed);
    assert_eq!(
        u128::from(sent["max_completion_tokens"].as_u64().unwrap()),
        allowed
    );
    assert_eq!(sent["usage"]["include"], true);
    assert!(sent.get("stream_options").is_none());
    // A request asking for less keeps its own limit.
    let mut small = chat_body(false);
    small["max_tokens"] = json!(10);
    call(
        &client,
        &proxy.base_url(),
        Some(session.secret().expose()),
        &small,
    )
    .await;
    assert_eq!(fake.state.last_body()["max_tokens"], 10);
}

#[tokio::test]
async fn stream_without_usage_is_charged_its_maximum() {
    // Without usage and with no generation record to reconcile against,
    // the provisional charge (the request's maximum) stands.
    let fake = fake_upstream(Behaviour {
        tokens: 10,
        report_usage: false,
        generation_404s: usize::MAX,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, _ev) = proxy.start_session(params(spend("0.01"))).unwrap();
    let mut body = chat_body(true);
    body["max_tokens"] = json!(1000);
    let len = body.to_string().len() as u128;
    let (status, _) = call(
        &client(),
        &proxy.base_url(),
        Some(session.secret().expose()),
        &body,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let t = session.totals();
    // The reservation: input estimate plus 1000 tokens with the ×1.1
    // overbilling margin.
    assert_eq!(
        t.cost_pico,
        (len + ADDED_BYTES as u128).div_ceil(3) * IN_PICO + 1100 * OUT_PICO
    );
    assert!(t.any_computed);
    let rec = session.stop(None).await;
    assert_eq!(rec.document["model"]["cost_source"], "computed");
    assert_eq!(rec.totals.cost_pico, t.cost_pico);
}

#[tokio::test]
async fn stream_without_usage_is_reconciled_down_to_its_true_cost() {
    // Live #39: a stream that ended without usage stayed charged its full
    // reservation (about 5x the true cost) because reconciliation only
    // ever added. The generation record now replaces the provisional
    // charge, and the final record waits for it.
    let fake = fake_upstream(Behaviour {
        tokens: 10,
        report_usage: false,
        generation_404s: 1,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, mut events) = proxy.start_session(params(spend("0.01"))).unwrap();
    let client = client();
    let secret = session.secret().expose().to_owned();
    let mut body = chat_body(true);
    body["max_tokens"] = json!(1000);
    let len = body.to_string().len() as u128;
    let (status, _) = call(&client, &proxy.base_url(), Some(&secret), &body).await;
    assert_eq!(status, StatusCode::OK);
    let provisional = (len + ADDED_BYTES as u128).div_ceil(3) * IN_PICO + 1100 * OUT_PICO;
    let billed = fake.state.billed();
    assert!(billed * 4 < provisional, "the test needs a big gap");
    // The next request waits for reconciliation, so the clamp sees the true
    // cost.
    fake.state.set(|b| b.report_usage = true);
    let (status, _) = call(&client, &proxy.base_url(), Some(&secret), &chat_body(true)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(fake.state.generation_calls.lock().unwrap()["gen-1"] >= 2);
    assert_eq!(session.totals().cost_pico, fake.state.billed());
    let rec = session.stop(None).await;
    assert_eq!(rec.totals.cost_pico, fake.state.billed());
    assert_eq!(
        rec.document["model"]["cost_usd"],
        rec.document["model"]["by_model"][0]["cost_usd"]
    );
    assert_eq!(rec.document["model"]["requests"], 2);
    // The reconciled stream's tokens come from the generation record.
    assert_eq!(rec.document["model"]["output_tokens"], 20);
    assert_eq!(rec.document["model"]["cost_source"], "computed");
    assert!(rec.document["cap_hit"].is_null());
    let finals: Vec<_> = records(&drain(&mut events))
        .into_iter()
        .filter(|r| r.is_final)
        .collect();
    assert_eq!(finals.len(), 1);
    assert_eq!(finals[0].document, rec.document);
}

#[tokio::test]
async fn final_record_waits_for_reconciliation_after_a_stream_without_usage() {
    // The task ends right after a stream without usage: stop() waits for
    // the generation record, so the final record has the true cost.
    let fake = fake_upstream(Behaviour {
        tokens: 10,
        report_usage: false,
        generation_404s: 2,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, _ev) = proxy.start_session(params(spend("0.01"))).unwrap();
    let (status, _) = call(
        &client(),
        &proxy.base_url(),
        Some(session.secret().expose()),
        &chat_body(true),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let rec = session.complete().await;
    assert_eq!(rec.totals.cost_pico, fake.state.billed());
    assert!(fake.state.generation_calls.lock().unwrap()["gen-1"] >= 3);
}

#[tokio::test]
async fn streams_ask_for_usage_and_are_metered_from_it() {
    // The agent did not ask for usage; the proxy asks for it upstream and
    // meters the stream from `usage.cost`, with no reconciliation.
    let fake = fake_upstream(Behaviour {
        tokens: 25,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, _ev) = proxy.start_session(params(spend("0.01"))).unwrap();
    let mut body = chat_body(true);
    body["stream_options"] = json!({"include_usage": false});
    body["usage"] = json!({"include": false});
    let (status, text) = call(
        &client(),
        &proxy.base_url(),
        Some(session.secret().expose()),
        &body,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let sent = fake.state.last_body();
    assert_eq!(sent["stream_options"]["include_usage"], true);
    assert_eq!(sent["usage"]["include"], true);
    assert!(String::from_utf8_lossy(&text).contains("\"usage\""));
    let rec = session.stop(None).await;
    assert_eq!(rec.totals.cost_pico, fake.state.billed());
    assert_eq!(rec.document["model"]["cost_source"], "provider_reported");
    assert_eq!(rec.document["model"]["output_tokens"], 25);
    assert!(fake.state.generation_calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn complete_lets_a_call_in_flight_finish_and_meters_it() {
    // Live #39: Hermes reported its task done while its title-generation
    // call was still in flight. stop() aborted that call and charged its
    // reservation, which the clamp had sized to nearly the whole budget.
    // complete() lets it finish and charges what it cost.
    let fake = fake_upstream(Behaviour {
        tokens: 20,
        delay: Duration::from_millis(400),
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, mut ev) = proxy.start_session(params(spend("0.01"))).unwrap();
    let client = client();
    let secret = session.secret().expose().to_owned();
    let base = proxy.base_url();
    let in_flight = {
        let (client, base, secret) = (client.clone(), base.clone(), secret.clone());
        tokio::spawn(async move { call(&client, &base, Some(&secret), &chat_body(false)).await })
    };
    assert!(eventually(|| fake.state.in_flight.load(Ordering::SeqCst) == 1).await);
    let session = std::sync::Arc::new(session);
    let completing = {
        let s = session.clone();
        tokio::spawn(async move { s.complete().await })
    };
    // New calls are refused at once, while the one in flight runs on.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (s, b) = call(&client, &base, Some(&secret), &chat_body(false)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&b), "task_ended");
    // That refusal is not a cap hit, even near the cap.
    assert_eq!(cap_hits(&drain(&mut ev)), Vec::<Reason>::new());
    let (s, _) = in_flight.await.unwrap();
    assert_eq!(s, StatusCode::OK);
    let rec = completing.await.unwrap();
    assert_eq!(fake.state.dropped.load(Ordering::SeqCst), 0);
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 1);
    assert_eq!(rec.totals.cost_pico, fake.state.billed());
    assert_eq!(rec.document["model"]["cost_source"], "provider_reported");
    assert!(rec.document["cap_hit"].is_null());
}

#[tokio::test]
async fn complete_aborts_a_call_that_outlives_the_grace() {
    // A stream still running when the grace runs out is aborted and
    // reconciled to what upstream billed.
    let fake = fake_upstream(Behaviour {
        tokens: 100_000,
        delay: Duration::from_millis(5),
        ..Behaviour::default()
    })
    .await;
    let proxy = Proxy::bind(ProxyConfig {
        completion_grace: Duration::from_millis(200),
        ..test_config(&fake, SLOW)
    })
    .await
    .unwrap();
    let (session, _ev) = proxy.start_session(params(spend("1"))).unwrap();
    let resp = send(
        &client(),
        &proxy.base_url(),
        Some(session.secret().expose()),
        &chat_body(true),
    )
    .await;
    let mut body = resp.into_body();
    body.frame().await.unwrap().unwrap();
    let reading = tokio::spawn(async move {
        body.collect()
            .await
            .map(http_body_util::Collected::to_bytes)
    });
    let t0 = Instant::now();
    // The stream needs at least 500 s (100 000 tokens, 5 ms each), so
    // complete() returning within the backstop means it aborted at the
    // grace rather than waiting for the stream; `finished` == 0 shows the
    // stream never ran to its end. The lower bound shows the grace was
    // given.
    let rec = backstop("complete()", session.complete()).await;
    assert!(t0.elapsed() >= Duration::from_millis(200));
    assert_eq!(fake.state.finished.load(Ordering::SeqCst), 0);
    assert!(eventually(|| fake.state.dropped.load(Ordering::SeqCst) == 1).await);
    let _ = tokio::time::timeout(Duration::from_secs(2), reading)
        .await
        .unwrap();
    let billed = fake.state.billed();
    assert!(rec.totals.cost_pico > 0);
    assert!(
        rec.totals.cost_pico <= billed,
        "{} > {billed}",
        rec.totals.cost_pico
    );
    assert!(rec.totals.cost_pico + 2 * OUT_PICO >= billed);
    assert!(
        fake.state
            .generation_calls
            .lock()
            .unwrap()
            .contains_key("gen-1")
    );
}

#[tokio::test]
async fn reconciliation_raises_a_charge_below_the_bill() {
    // A provider that billed more than the stream showed: the generation
    // record wins upward too.
    let fake = fake_upstream(Behaviour {
        tokens: 10,
        report_usage: false,
        generation_extra_pico: PICO_PER_USD / 100,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, _ev) = proxy.start_session(params(spend("1"))).unwrap();
    let mut body = chat_body(true);
    body["max_tokens"] = json!(100);
    let (status, _) = call(
        &client(),
        &proxy.base_url(),
        Some(session.secret().expose()),
        &body,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let rec = session.stop(None).await;
    let provisional = 110 * OUT_PICO + PICO_PER_USD / 1000;
    assert!(rec.totals.cost_pico > provisional);
    assert_eq!(
        rec.totals.cost_pico,
        fake.state.billed() + PICO_PER_USD / 100
    );
}

/// A long stream in flight, and a proxy whose completion grace is `grace`.
async fn stream_in_flight(
    b: Behaviour,
    caps: Caps,
    grace: Duration,
) -> (
    Fake,
    Proxy,
    batonly_proxy::Session,
    UnboundedReceiver<SessionEvent>,
    tokio::task::JoinHandle<()>,
) {
    let fake = fake_upstream(b).await;
    let proxy = Proxy::bind(ProxyConfig {
        completion_grace: grace,
        ..test_config(&fake, SLOW)
    })
    .await
    .unwrap();
    let (session, events) = proxy.start_session(params(caps)).unwrap();
    let resp = send(
        &client(),
        &proxy.base_url(),
        Some(session.secret().expose()),
        &chat_body(true),
    )
    .await;
    let mut body = resp.into_body();
    body.frame().await.unwrap().unwrap();
    let reading = tokio::spawn(async move {
        let _ = body.collect().await;
    });
    (fake, proxy, session, events, reading)
}

fn long_stream() -> Behaviour {
    Behaviour {
        tokens: 100_000,
        delay: Duration::from_millis(5),
        ..Behaviour::default()
    }
}

#[tokio::test]
async fn wall_clock_during_the_grace_aborts_but_the_task_still_completed() {
    // The agent finished first; the wall clock firing during the grace
    // aborts the call in flight but is not a cap hit.
    // A grace of SLOW (an hour) and a stream of at least 500 s: complete()
    // can only return within the backstop if the wall clock aborted the
    // call, not by the grace running out or the stream ending (`finished`
    // stays 0).
    //
    // complete() must come first. The test runtime has one thread, so the
    // wall-clock timer can only run while this test awaits: if the session
    // has not ended when complete() is called, complete() marks it ending
    // (its first, synchronous step) before the timer can. On a runner so
    // loaded that setting up the call outlasted the wall clock, the run
    // proves nothing; it is set aside and retried with a longer one.
    let mut wall_clock_s = 1;
    let (fake, _proxy, session, mut events, reading) = loop {
        let caps = Caps {
            wall_clock_s: Some(wall_clock_s),
            ..spend("1")
        };
        let (fake, proxy, session, events, reading) =
            stream_in_flight(long_stream(), caps, SLOW).await;
        if session.cap_hit().is_none() {
            break (fake, proxy, session, events, reading);
        }
        assert!(
            wall_clock_s < 32,
            "setting up the call outlasted a {wall_clock_s} s wall clock"
        );
        wall_clock_s *= 2;
    };
    let rec = backstop("complete()", session.complete()).await;
    assert_eq!(fake.state.finished.load(Ordering::SeqCst), 0);
    assert!(rec.document["cap_hit"].is_null());
    assert!(eventually(|| fake.state.dropped.load(Ordering::SeqCst) == 1).await);
    let _ = tokio::time::timeout(Duration::from_secs(2), reading)
        .await
        .unwrap();
    assert_eq!(cap_hits(&drain(&mut events)), Vec::<Reason>::new());
    assert!(rec.totals.cost_pico > 0 && rec.totals.cost_pico <= fake.state.billed());
}

#[tokio::test]
async fn stop_during_the_grace_aborts_and_both_get_the_final_record() {
    // A cancel while complete() waits: the call in flight is aborted at
    // once, charged, and both callers get the same final record.
    // A grace of SLOW (an hour) and a stream of at least 500 s: stop()
    // returning within the backstop means it aborted the call at once
    // rather than waiting out the grace or the stream.
    let (fake, _proxy, session, _events, reading) =
        stream_in_flight(long_stream(), spend("1"), SLOW).await;
    let session = std::sync::Arc::new(session);
    let completing = {
        let s = session.clone();
        tokio::spawn(async move { s.complete().await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!completing.is_finished(), "complete() waits for the call");
    let stopped = backstop("stop()", session.stop(None)).await;
    let completed = backstop("complete()", completing).await.unwrap();
    assert_eq!(fake.state.finished.load(Ordering::SeqCst), 0);
    assert_eq!(stopped.document, completed.document);
    assert!(stopped.is_final);
    assert_eq!(stopped.document["turns"], 1);
    assert!(stopped.totals.cost_pico > 0);
    // Charged what upstream billed, not the provisional maximum: the
    // reconciliation landed (the old 2 s bound also ruled out the bounded
    // reconcile wait expiring).
    assert!(stopped.totals.cost_pico <= fake.state.billed());
    assert!(eventually(|| fake.state.dropped.load(Ordering::SeqCst) == 1).await);
    let _ = tokio::time::timeout(Duration::from_secs(2), reading)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_key_error_on_the_call_in_flight_during_the_grace_is_not_a_cap_hit() {
    let fake = fake_upstream(Behaviour {
        delay: Duration::from_millis(300),
        error: Some((
            401,
            json!({"error": {"message": "User not found.", "code": 401}}).to_string(),
        )),
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, mut events) = proxy.start_session(params(spend("1"))).unwrap();
    let (client, base) = (client(), proxy.base_url());
    let secret = session.secret().expose().to_owned();
    let in_flight =
        tokio::spawn(async move { call(&client, &base, Some(&secret), &chat_body(false)).await });
    assert!(eventually(|| fake.state.requests.load(Ordering::SeqCst) == 1).await);
    let rec = session.complete().await;
    let (s, _) = in_flight.await.unwrap();
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(rec.document["cap_hit"].is_null());
    assert_eq!(cap_hits(&drain(&mut events)), Vec::<Reason>::new());
    assert_eq!(rec.totals.cost_pico, 0);
}

#[tokio::test]
async fn a_refusal_for_the_spend_cap_is_a_cap_hit_even_when_the_agent_completes() {
    // Nearly all of the budget is spent: the next call's reservation is
    // over what is left, so the proxy refuses it with cap_spend, reports
    // the cap hit, and complete() returns a final record carrying it.
    let fake = fake_upstream(Behaviour {
        tokens: 1_000_000,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, mut events) = proxy.start_session(params(spend("0.001"))).unwrap();
    let client = client();
    let secret = session.secret().expose().to_owned();
    // Each call is clamped to what is left (less the ×1.1 margin) and
    // spends nearly all of it; within a few calls the next one cannot even
    // cover its input.
    let mut ok = 0;
    let b = loop {
        let (s, b) = call(&client, &proxy.base_url(), Some(&secret), &chat_body(false)).await;
        if s == StatusCode::FORBIDDEN {
            break b;
        }
        assert_eq!(s, StatusCode::OK);
        ok += 1;
        assert!(ok <= 3, "the budget should run out within 3 calls");
    };
    assert_eq!(error_code(&b), "cap_spend");
    let ev = drain(&mut events);
    assert_eq!(cap_hits(&ev), vec![Reason::CapSpend]);
    let rec = session.complete().await;
    assert_eq!(rec.document["cap_hit"], "cap_spend");
    assert!(rec.totals.cost_pico <= PICO_PER_USD / 1000);
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), ok);
}

#[tokio::test]
async fn missing_cost_is_computed_from_tokens() {
    let fake = fake_upstream(Behaviour {
        tokens: 10,
        report_cost: false,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, _ev) = proxy.start_session(params(spend("0.01"))).unwrap();
    let (status, _) = call(
        &client(),
        &proxy.base_url(),
        Some(session.secret().expose()),
        &chat_body(false),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let t = session.totals();
    assert_eq!(t.cost_pico, fake.state.billed());
    assert!(t.any_computed);
}

#[tokio::test]
async fn turn_cap_refuses_the_next_request() {
    let fake = fake_upstream(Behaviour {
        tokens: 3,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let caps = Caps {
        turns: Some(2),
        ..spend("1")
    };
    let (session, mut events) = proxy.start_session(params(caps)).unwrap();
    let client = client();
    let secret = session.secret().expose().to_owned();
    for _ in 0..2 {
        let (s, _) = call(&client, &proxy.base_url(), Some(&secret), &chat_body(true)).await;
        assert_eq!(s, StatusCode::OK);
    }
    let (s, body) = call(&client, &proxy.base_url(), Some(&secret), &chat_body(true)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        v,
        json!({"error": {"message": "Batonly: task turn cap of 2 reached", "type": "batonly_cap", "code": "cap_turns", "param": null}})
    );
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 2);
    let ev = drain(&mut events);
    assert_eq!(cap_hits(&ev), vec![Reason::CapTurns]);
    let fin = records(&ev).pop().unwrap();
    assert_eq!(fin.document["turns"], 2);
    assert_eq!(fin.document["cap_hit"], "cap_turns");
    // stop() after a trip returns the same final record.
    let again = session.stop(None).await;
    assert_eq!(again.document, fin.document);
}

#[tokio::test]
async fn kill_switch_aborts_a_running_stream() {
    let fake = fake_upstream(Behaviour {
        tokens: 100_000,
        delay: Duration::from_millis(5),
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, mut events) = proxy.start_session(params(spend("1"))).unwrap();
    let client = client();
    let resp = send(
        &client,
        &proxy.base_url(),
        Some(session.secret().expose()),
        &chat_body(true),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let first = body.frame().await.unwrap().unwrap();
    assert!(first.is_data());

    // The stream needs at least 500 s: stop() returning within the
    // backstop, with the stream never finished, means it aborted it rather
    // than waiting. (That the bounded reconcile wait did not expire is shown
    // below: the charge is reconciled to what upstream billed.)
    let rec = backstop("stop()", session.stop(None)).await;
    assert_eq!(fake.state.finished.load(Ordering::SeqCst), 0);
    // The proxy closed the connection before stop() returned; the fake
    // notices on its next write (every 5 ms).
    let billed_at_stop = fake.state.billed();
    assert!(
        eventually(|| fake.state.dropped.load(Ordering::SeqCst) == 1).await,
        "upstream stream not closed"
    );
    assert_eq!(fake.state.in_flight.load(Ordering::SeqCst), 0);
    // Upstream wrote at most a token or two after stop().
    assert!(fake.state.billed() <= billed_at_stop + 2 * OUT_PICO);
    assert!(rec.is_final);
    assert_eq!(rec.cap_hit, None);
    verify(&rec);
    // The aborted stream had no usage: it is charged provisionally, then
    // reconciled (before the final record) to what upstream billed.
    assert!(rec.totals.any_computed);
    assert!(rec.totals.cost_pico > 0);
    assert!(rec.totals.cost_pico <= billed_at_stop);
    assert!(
        fake.state
            .generation_calls
            .lock()
            .unwrap()
            .contains_key("gen-1")
    );
    // The agent's stream ends.
    let remainder = tokio::time::timeout(Duration::from_secs(30), body.collect()).await;
    assert!(remainder.is_ok(), "agent stream did not end");
    // The final record went out on the event stream too, once.
    let finals: Vec<_> = records(&drain(&mut events))
        .into_iter()
        .filter(|r| r.is_final)
        .collect();
    assert_eq!(finals.len(), 1);
    // The secret no longer works: the task has ended.
    let (s, b) = call(
        &client,
        &proxy.base_url(),
        Some(session.secret().expose()),
        &chat_body(true),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&b), "task_ended");
}

/// Audit M2-09: a `usage` in a chunk of a stream that is then cut off is a
/// running figure, not the call's cost. The call is charged what it could
/// have cost and reconciled to what upstream billed, as a stream without
/// usage is.
#[tokio::test]
async fn an_aborted_stream_with_a_running_usage_is_reconciled_to_its_bill() {
    let fake = fake_upstream(Behaviour {
        tokens: 100_000,
        delay: Duration::from_millis(5),
        running_usage: true,
        // The provider goes on generating, and billing, after the cut.
        bill_after_drop: 3000,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, _events) = proxy.start_session(params(spend("1"))).unwrap();
    let resp = send(
        &client(),
        &proxy.base_url(),
        Some(session.secret().expose()),
        &chat_body(true),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    // The chunk the agent has read carries a usage.
    let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert!(
        String::from_utf8_lossy(&first).contains("\"usage\""),
        "the test needs a usage before the cut"
    );
    // The generation record is held back until upstream has seen the cut
    // and billed what it went on to write, so the figure read is the bill.
    fake.state.hold_generations();
    let stop = tokio::spawn(async move { session.stop(None).await });
    assert!(
        eventually(|| fake.state.dropped.load(Ordering::SeqCst) == 1).await,
        "upstream stream not closed"
    );
    assert_eq!(fake.state.finished.load(Ordering::SeqCst), 0);
    let billed = fake.state.billed();
    assert!(billed >= 3000 * OUT_PICO);
    fake.state.release_generations();
    let rec = backstop("stop()", stop).await.unwrap();
    // Not the running figure (a few tokens): the bill, from the
    // generation record, tokens after the cut included.
    assert!(
        fake.state
            .generation_calls
            .lock()
            .unwrap()
            .contains_key("gen-1"),
        "the true cost was never asked for"
    );
    assert_eq!(rec.totals.cost_pico, billed);
    assert!(rec.totals.any_computed);
    let _ = tokio::time::timeout(Duration::from_secs(30), body.collect()).await;
}

/// A stream that ran to its `[DONE]` is metered from its last `usage`,
/// running figures before it or not, also when the agent hangs up right
/// after reading it.
#[tokio::test]
async fn a_finished_stream_with_running_usage_is_metered_from_its_last_usage() {
    let fake = fake_upstream(Behaviour {
        tokens: 20,
        running_usage: true,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, _events) = proxy.start_session(params(spend("1"))).unwrap();
    let (status, text) = call(
        &client(),
        &proxy.base_url(),
        Some(session.secret().expose()),
        &chat_body(true),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(String::from_utf8_lossy(&text).contains("[DONE]"));
    let t = session.totals();
    assert_eq!(t.cost_pico, fake.state.billed());
    assert!(!t.any_computed, "metered from the reported cost");
    assert!(fake.state.generation_calls.lock().unwrap().is_empty());
    let rec = session.stop(None).await;
    assert_eq!(rec.totals.cost_pico, fake.state.billed());
    assert_eq!(rec.document["model"]["output_tokens"], 20);
}

/// Audit M2-09: a stream whose body ends without `data: [DONE]` is not
/// known to be whole, so even its last `usage` is a running figure: the
/// call is charged provisionally and reconciled to its bill.
#[tokio::test]
async fn a_stream_that_ends_without_done_is_reconciled_to_its_bill() {
    let fake = fake_upstream(Behaviour {
        tokens: 20,
        running_usage: true,
        omit_done: true,
        // The bill is above every usage the stream showed.
        generation_extra_pico: 7 * OUT_PICO,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, _events) = proxy.start_session(params(spend("1"))).unwrap();
    let (status, text) = call(
        &client(),
        &proxy.base_url(),
        Some(session.secret().expose()),
        &chat_body(true),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let text = String::from_utf8_lossy(&text);
    assert!(
        text.contains("\"usage\"") && !text.contains("[DONE]"),
        "{text}"
    );
    let rec = session.stop(None).await;
    assert!(
        fake.state
            .generation_calls
            .lock()
            .unwrap()
            .contains_key("gen-1"),
        "the true cost was never asked for"
    );
    assert_eq!(
        rec.totals.cost_pico,
        fake.state.billed() + 7 * OUT_PICO,
        "the bill, not the last usage"
    );
    assert!(rec.totals.any_computed);
}

/// Audit M2-09: a stream whose body ends right after `data: [DONE]`, with
/// no newline, reached its end: it is metered from its last `usage`, and
/// no reconciliation is needed.
#[tokio::test]
async fn a_stream_ending_in_done_without_a_newline_is_metered_from_its_usage() {
    let fake = fake_upstream(Behaviour {
        tokens: 20,
        running_usage: true,
        done_unterminated: true,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, _events) = proxy.start_session(params(spend("1"))).unwrap();
    let (status, text) = call(
        &client(),
        &proxy.base_url(),
        Some(session.secret().expose()),
        &chat_body(true),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(String::from_utf8_lossy(&text).ends_with("data: [DONE]"));
    let t = session.totals();
    assert_eq!(t.cost_pico, fake.state.billed());
    assert!(!t.any_computed, "metered from the reported cost");
    assert!(fake.state.generation_calls.lock().unwrap().is_empty());
    let rec = session.stop(None).await;
    assert_eq!(rec.totals.cost_pico, fake.state.billed());
}

#[tokio::test]
async fn wall_clock_cap_aborts_a_running_stream() {
    let fake = fake_upstream(Behaviour {
        tokens: 100_000,
        delay: Duration::from_millis(5),
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let caps = Caps {
        wall_clock_s: Some(1),
        ..spend("1")
    };
    let (session, mut events) = proxy.start_session(params(caps)).unwrap();
    let client = client();
    let resp = send(
        &client,
        &proxy.base_url(),
        Some(session.secret().expose()),
        &chat_body(true),
    )
    .await;
    let text = tokio::time::timeout(Duration::from_secs(30), resp.into_body().collect())
        .await
        .expect("stream ended")
        .unwrap()
        .to_bytes();
    let text = String::from_utf8_lossy(&text);
    assert!(text.contains("\"code\":\"cap_wall_clock\""), "error event");
    match events.recv().await.unwrap() {
        SessionEvent::CapHit(r) => assert_eq!(r, Reason::CapWallClock),
        other => panic!("cap hit first: {other:?}"),
    }
    match events.recv().await.unwrap() {
        SessionEvent::Usage(r) => {
            assert!(r.is_final);
            assert_eq!(r.document["cap_hit"], "cap_wall_clock");
        }
        other => panic!("final record second: {other:?}"),
    }
    assert!(eventually(|| fake.state.dropped.load(Ordering::SeqCst) == 1).await);
    let (s, body) = call(
        &client,
        &proxy.base_url(),
        Some(session.secret().expose()),
        &chat_body(true),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&body), "cap_wall_clock");
}

#[tokio::test]
async fn agent_disconnect_closes_upstream_and_ends_the_task() {
    // The model ignores max_tokens and keeps billing after the drop; the
    // proxy charges a provisional bound, ends the task, and reconciles the
    // true cost (after a 404, as OpenRouter answers right after the end)
    // before the final record.
    let fake = fake_upstream(Behaviour {
        tokens: 100_000,
        delay: Duration::from_millis(2),
        ignore_max_tokens: true,
        bill_after_drop: 20_000,
        generation_404s: 1,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, mut events) = proxy.start_session(params(spend("1"))).unwrap();
    let client = client();
    let secret = session.secret().expose().to_owned();
    let mut big = chat_body(true);
    big["max_tokens"] = json!(1000);
    let resp = send(&client, &proxy.base_url(), Some(&secret), &big).await;
    let mut body = resp.into_body();
    body.frame().await.unwrap().unwrap();
    drop(body);
    assert!(eventually(|| fake.state.dropped.load(Ordering::SeqCst) == 1).await);
    let ended = tokio::time::timeout(Duration::from_secs(30), events.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ended,
        SessionEvent::Ended(EndCause::AgentDisconnected)
    ));
    // Requests are refused while and after the task ends.
    let (s, b) = call(&client, &proxy.base_url(), Some(&secret), &chat_body(true)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&b), "task_ended");
    let fin = session.stop(None).await;
    let billed = fake.state.billed();
    assert!(
        fin.totals.cost_pico >= billed,
        "final {} < billed {billed}",
        fin.totals.cost_pico
    );
    assert!(
        fake.state.generation_calls.lock().unwrap()["gen-1"] >= 2,
        "retried after a 404"
    );
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn overrunning_stream_is_cut_off_and_reconciled_before_the_next_request() {
    // Thinking that isn't counted against max_tokens, or a model ignoring
    // it: the proxy cuts the stream off at ~6 bytes per allowed token, and
    // the next request waits for the true cost.
    let fake = fake_upstream(Behaviour {
        tokens: 1_000_000,
        ignore_max_tokens: true,
        bill_after_drop: 5000,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, _ev) = proxy.start_session(params(spend("1"))).unwrap();
    let client = client();
    let secret = session.secret().expose().to_owned();
    let mut body = chat_body(true);
    body["max_tokens"] = json!(100);
    // The count of chunks below proves the cut-off; this bound only
    // catches a stream that is never cut, with room for a loaded runner.
    let (s, text) = tokio::time::timeout(
        Duration::from_secs(120),
        call(&client, &proxy.base_url(), Some(&secret), &body),
    )
    .await
    .expect("cut off");
    assert_eq!(s, StatusCode::OK);
    let text = String::from_utf8_lossy(&text);
    assert!(text.contains("output_overrun"));
    let received = text.matches("\"content\":\"x\"").count();
    assert!(
        (600..2000).contains(&received),
        "cut off near 6 bytes per token: {received}"
    );
    assert!(eventually(|| fake.state.dropped.load(Ordering::SeqCst) == 1).await);
    // The next request is admitted after reconciliation, so the clamp sees
    // the true cost of the cut-off stream.
    fake.state.set(|b| {
        b.tokens = 3;
        b.ignore_max_tokens = false;
    });
    let (s, _) = call(&client, &proxy.base_url(), Some(&secret), &chat_body(true)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(session.totals().cost_pico >= fake.state.billed());
}

#[tokio::test]
async fn injects_max_price_and_owns_provider_routing() {
    let fake = fake_upstream(Behaviour {
        tokens: 3,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, _ev) = proxy.start_session(params(spend("1"))).unwrap();
    let mut body = chat_body(false);
    body["provider"] = json!({
        "order": ["pricey"], "sort": "throughput", "ignore": ["cheap"], "only": ["pricey"],
        "max_price": {"prompt": 1000, "completion": 1000},
        "data_collection": "deny", "zdr": true
    });
    call(
        &client(),
        &proxy.base_url(),
        Some(session.secret().expose()),
        &body,
    )
    .await;
    let mut provider = fake.state.last_body()["provider"].clone();
    let max_price = provider
        .as_object_mut()
        .unwrap()
        .remove("max_price")
        .unwrap();
    // The agent's routing (`order`, `sort`, `ignore`, `only`) is replaced
    // by the proxy's: cancelling providers first, with fallbacks (#226).
    assert_eq!(
        provider,
        json!({
            "data_collection": "deny", "zdr": true,
            "order": CANCELLING_PROVIDERS, "allow_fallbacks": true,
        })
    );
    // The serialized ceilings sit just above the list price ($0.15 / $0.60
    // per M), so float rounding can't exclude the provider at that price.
    let check = |v: &Value, exact: f64| {
        let got = v.as_f64().unwrap();
        assert!(got > exact && got < exact * 1.000_01, "{got} vs {exact}");
    };
    check(&max_price["prompt"], 0.15);
    check(&max_price["completion"], 0.6);
    assert_eq!(max_price["request"], 0.0);
    // Also without an agent `provider` object.
    call(
        &client(),
        &proxy.base_url(),
        Some(session.secret().expose()),
        &chat_body(true),
    )
    .await;
    check(
        &fake.state.last_body()["provider"]["max_price"]["completion"],
        0.6,
    );
}

#[tokio::test]
async fn usage_records_continue_from_prior_seq_after_a_restart() {
    let fake = fake_upstream(Behaviour {
        tokens: 3,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, Duration::from_millis(50)).await;
    let mut p = params(spend("1"));
    p.prior_seq = 7;
    p.prior = batonly_proxy::UsageTotals {
        turns: 4,
        requests: 4,
        cost_pico: 1_000_000,
        ..batonly_proxy::UsageTotals::default()
    };
    let (session, mut events) = proxy.start_session(p).unwrap();
    let (s, _) = call(
        &client(),
        &proxy.base_url(),
        Some(session.secret().expose()),
        &chat_body(false),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let interim = match tokio::time::timeout(Duration::from_secs(30), events.recv())
        .await
        .unwrap()
        .unwrap()
    {
        SessionEvent::Usage(r) => r,
        other => panic!("{other:?}"),
    };
    assert_eq!(interim.seq, 8);
    assert_eq!(interim.document["seq"], 8);
    let fin = session.stop(None).await;
    // On a slow machine a later interim record (the reconciled cost) can go
    // out before stop(); what must hold is that numbering continues from the
    // prior seq without gaps or repeats, and the final record comes last.
    let mut seqs = vec![interim.seq];
    while let Ok(ev) = events.try_recv() {
        if let SessionEvent::Usage(r) = ev {
            assert_eq!(r.document["seq"], r.seq);
            seqs.push(r.seq);
        }
    }
    if seqs.last() != Some(&fin.seq) {
        seqs.push(fin.seq);
    }
    let want: Vec<u64> = (8..=fin.seq).collect();
    assert_eq!(
        seqs, want,
        "usage records must be numbered 8.. without gaps"
    );
    assert!(fin.seq >= 9);
    assert_eq!(fin.document["seq"], fin.seq);
    assert_eq!(fin.document["turns"], 5);
    assert!(fin.totals.cost_pico > 1_000_000);
    verify(&fin);
}

#[tokio::test]
async fn reasoning_controls_are_clamped() {
    let fake = fake_upstream(Behaviour {
        tokens: 3,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, _ev) = proxy.start_session(params(spend("1"))).unwrap();
    let mut body = chat_body(false);
    body["max_tokens"] = json!(500);
    body["reasoning"] = json!({"max_tokens": 100_000, "effort": "maximum", "exclude": true});
    body["reasoning_effort"] = json!("xhigh");
    call(
        &client(),
        &proxy.base_url(),
        Some(session.secret().expose()),
        &body,
    )
    .await;
    let sent = fake.state.last_body();
    assert_eq!(
        sent["reasoning"],
        json!({"max_tokens": 499, "exclude": true})
    );
    assert!(sent.get("reasoning_effort").is_none());
    assert_eq!(sent["max_tokens"], 500);
}

#[tokio::test]
async fn byok_is_metered_from_the_upstream_inference_cost() {
    let fake = fake_upstream(Behaviour {
        tokens: 50,
        byok: Byok::WithUpstream,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, _ev) = proxy.start_session(params(spend("1"))).unwrap();
    for stream in [false, true] {
        let (s, _) = call(
            &client(),
            &proxy.base_url(),
            Some(session.secret().expose()),
            &chat_body(stream),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
    }
    let t = session.totals();
    // The provider's charge plus OpenRouter's fee, per request.
    let billed = fake.state.billed();
    assert!(
        t.cost_pico >= billed + 2 * BYOK_FEE_PICO,
        "{} vs {billed}",
        t.cost_pico
    );
    assert!(t.cost_pico <= billed + 2 * BYOK_FEE_PICO + 4);
    assert!(!t.any_computed);
}

#[tokio::test]
async fn byok_without_upstream_cost_ends_the_task() {
    let fake = fake_upstream(Behaviour {
        tokens: 50,
        byok: Byok::Missing,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, mut events) = proxy.start_session(params(spend("1"))).unwrap();
    let mut body = chat_body(true);
    body["max_tokens"] = json!(1000);
    let len = body.to_string().len() as u128;
    let secret = session.secret().expose().to_owned();
    let (s, _) = call(&client(), &proxy.base_url(), Some(&secret), &body).await;
    assert_eq!(s, StatusCode::OK);
    // Charged the reservation (with the ×1.1 margin), not OpenRouter's fee.
    let reserved = (len + ADDED_BYTES as u128).div_ceil(3) * IN_PICO + 1100 * OUT_PICO;
    assert_eq!(session.totals().cost_pico, reserved);
    assert_eq!(ended(&mut events).await.0, EndCause::ByokCostMissing);
    let (s, b) = call(&client(), &proxy.base_url(), Some(&secret), &body).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&b), "task_ended");
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn hanging_price_fetch_fails_closed_fast() {
    let fake = fake_upstream(Behaviour {
        tokens: 3,
        models_hang: true,
        ..Behaviour::default()
    })
    .await;
    let proxy = Proxy::bind(ProxyConfig {
        prices: PriceSource::OpenRouter,
        ..test_config(&fake, SLOW)
    })
    .await
    .unwrap();
    let (session, _ev) = proxy.start_session(params(spend("1"))).unwrap();
    let secret = session.secret().expose().to_owned();
    // `/models` never answers, so the proxy can only answer by giving up on
    // it at its price fetch timeout: an answer within the backstop, after
    // the one fetch was made, shows it does not wait on the hang.
    let (s, b) = backstop(
        "the first call",
        call(
            &client(),
            &proxy.base_url(),
            Some(&secret),
            &chat_body(false),
        ),
    )
    .await;
    assert_eq!(fake.state.model_fetches.load(Ordering::SeqCst), 1);
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(error_code(&b), "model_price_unknown");
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 0);
    // Once /models answers, prices load and requests go through.
    fake.state.set(|b| b.models_hang = false);
    let (s, _) = call(
        &client(),
        &proxy.base_url(),
        Some(&secret),
        &chat_body(false),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    call(
        &client(),
        &proxy.base_url(),
        Some(&secret),
        &chat_body(false),
    )
    .await;
    assert_eq!(fake.state.model_fetches.load(Ordering::SeqCst), 2, "cached");
}

/// A session closed because of a cap keeps answering with that cap's code,
/// for its secret and for the profile token, until the next session starts;
/// a plain stop answers `task_ended`.
#[tokio::test]
async fn after_a_cap_closes_the_session_refusals_keep_its_code() {
    let fake = fake_upstream(Behaviour::default()).await;
    let token = "btyp_profile-token-for-this-test";
    let proxy = Proxy::bind(ProxyConfig {
        profile_token: Some(Secret::new(token)),
        ..test_config(&fake, SLOW)
    })
    .await
    .unwrap();
    let (session, _ev) = proxy.start_session(params(spend("0.001"))).unwrap();
    let secret = session.secret().expose().to_owned();
    let client = client();
    // Spend until refused (the profile token is charged to the session).
    let mut refused = None;
    for _ in 0..20 {
        let (s, b) = call(&client, &proxy.base_url(), Some(token), &chat_body(false)).await;
        if s != StatusCode::OK {
            refused = Some(error_code(&b));
            break;
        }
    }
    assert_eq!(refused.as_deref(), Some("cap_spend"));
    session.stop(None).await;
    for t in [secret.as_str(), token] {
        let (s, b) = call(&client, &proxy.base_url(), Some(t), &chat_body(false)).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert_eq!(error_code(&b), "cap_spend", "{b:?}");
    }
    assert!(proxy.idle_for().is_some());
    // A new session that is stopped without a reason: task_ended.
    let (s2, _ev2) = proxy.start_session(params(spend("1"))).unwrap();
    assert!(proxy.idle_for().is_none());
    s2.stop(None).await;
    let (s, b) = call(&client, &proxy.base_url(), Some(token), &chat_body(false)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&b), "task_ended");
}

#[tokio::test]
async fn requests_after_stop_get_task_ended() {
    let fake = fake_upstream(Behaviour {
        tokens: 3,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, _ev) = proxy.start_session(params(spend("1"))).unwrap();
    let secret = session.secret().expose().to_owned();
    session.stop(None).await;
    let (s, b) = call(
        &client(),
        &proxy.base_url(),
        Some(&secret),
        &chat_body(false),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&b), "task_ended");
    // A secret that never existed still gets 401.
    let (s, _) = call(
        &client(),
        &proxy.base_url(),
        Some("btyp_x"),
        &chat_body(false),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // The old secret stays refused with 403 while the next task runs.
    drop(session);
    let (next, _ev) = proxy.start_session(params(spend("1"))).unwrap();
    let (s, _) = call(
        &client(),
        &proxy.base_url(),
        Some(&secret),
        &chat_body(false),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(
        &client(),
        &proxy.base_url(),
        Some(next.secret().expose()),
        &chat_body(false),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
}

async fn upstream_error_case(status: u16, body: Value) -> (StatusCode, Value, Vec<Reason>) {
    let fake = fake_upstream(Behaviour {
        error: Some((status, body.to_string())),
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, mut events) = proxy.start_session(params(spend("1"))).unwrap();
    let (s, b) = call(
        &client(),
        &proxy.base_url(),
        Some(session.secret().expose()),
        &chat_body(true),
    )
    .await;
    let v = serde_json::from_slice(&b).unwrap_or(Value::Null);
    (s, v, cap_hits(&drain(&mut events)))
}

#[tokio::test]
async fn maps_upstream_errors_to_spec_reasons() {
    let cases = [
        (
            401,
            json!({"error": {"message": "API key expired.", "code": 401}}),
            "key_revoked",
            Reason::KeyRevoked,
        ),
        (
            401,
            json!({"error": {"message": "User not found.", "code": 401}}),
            "key_revoked",
            Reason::KeyRevoked,
        ),
        (
            402,
            json!({"error": {"message": "Insufficient credits", "code": 402}}),
            "upstream_budget",
            Reason::UpstreamBudget,
        ),
        (
            403,
            json!({"error": {"code": 403, "message": "Key limit exceeded", "metadata": {"limit_source": "openrouter_key_limit"}}}),
            "key_limit",
            Reason::KeyLimit,
        ),
    ];
    for (status, body, code, reason) in cases {
        let (s, v, hits) = upstream_error_case(status, body).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{code}");
        assert_eq!(v["error"]["code"], code);
        assert_eq!(v["error"]["type"], "batonly_cap");
        assert!(v["error"]["param"].is_null());
        assert_eq!(hits, vec![reason]);
    }
    // Transient errors and request-specific 403s pass through unchanged and
    // do not end the task.
    for status in [429u16, 500, 503] {
        let body = json!({"error": {"message": "busy", "code": status}});
        let (s, v, hits) = upstream_error_case(status, body.clone()).await;
        assert_eq!(s.as_u16(), status);
        assert_eq!(v, body);
        assert_eq!(hits, vec![]);
    }
    // A provider's own 402 (provider_name) is not the key's: passed through,
    // ends nothing. A 401 without it still ends; a 403 with only the scope
    // `key_limit` ends `key_limit` (#790).
    let provider =
        json!({"error": {"message": "x", "code": 402, "metadata": {"provider_name": "SomeBYOK"}}});
    let (s, v, hits) = upstream_error_case(402, provider.clone()).await;
    assert_eq!(s.as_u16(), 402);
    assert_eq!(v, provider);
    assert_eq!(hits, vec![]);
    let (s, _, hits) = upstream_error_case(401, json!({"error": {"message": "x"}})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(hits, vec![Reason::KeyRevoked]);
    let (s, _, hits) = upstream_error_case(
        403,
        json!({"error": {"message": "x", "code": 403, "metadata": {"scope": "key_limit"}}}),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(hits, vec![Reason::KeyLimit]);
    // A 403 whose message only says budget or workspace is not an end (#790).
    let texty = json!({"error": {"message": "Workspace budget exceeded", "code": 403}});
    let (s, v, hits) = upstream_error_case(403, texty.clone()).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(v, texty);
    assert_eq!(hits, vec![]);
    let moderation =
        json!({"error": {"message": "flagged", "code": 403, "metadata": {"reasons": ["x"]}}});
    let (s, v, hits) = upstream_error_case(403, moderation.clone()).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(v, moderation);
    assert_eq!(hits, vec![]);
}

#[tokio::test]
async fn requires_the_per_task_secret() {
    let fake = fake_upstream(Behaviour {
        tokens: 3,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, _ev) = proxy.start_session(params(spend("1"))).unwrap();
    let client = client();
    let base = proxy.base_url();
    for bad in [None, Some("wrong"), Some(KEY), Some("")] {
        let (s, body) = call(&client, &base, bad, &chat_body(false)).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{bad:?}");
        assert_eq!(error_code(&body), "proxy_unauthorized");
    }
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 0);
    let (s, _) = call(
        &client,
        &base,
        Some(session.secret().expose()),
        &chat_body(false),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    // Upstream sees A's key, never the per-task secret.
    let auth = fake.state.auth.lock().unwrap().clone();
    assert_eq!(auth, vec![format!("Bearer {KEY}")]);
}

#[tokio::test]
async fn expired_key_is_refused_and_renewal_switches_keys() {
    let fake = fake_upstream(Behaviour {
        tokens: 3,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let mut p = params(spend("1"));
    p.credential.expires_at = Some(now_plus(3600));
    let (session, mut events) = proxy.start_session(p).unwrap();
    let client = client();
    let secret = session.secret().expose().to_owned();
    session.renew_credential(Credential {
        api_key: Secret::new("sk-or-v1-renewed"),
        expires_at: Some(now_plus(3600)),
    });
    let (s, _) = call(&client, &proxy.base_url(), Some(&secret), &chat_body(false)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        fake.state.auth.lock().unwrap().last().unwrap(),
        "Bearer sk-or-v1-renewed"
    );
    session.renew_credential(Credential {
        api_key: Secret::new("sk-or-v1-old"),
        expires_at: Some(now_plus(-1)),
    });
    let (s, body) = call(&client, &proxy.base_url(), Some(&secret), &chat_body(false)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&body), "key_expired");
    assert_eq!(cap_hits(&drain(&mut events)), vec![Reason::KeyExpired]);
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_renewed_key_stays_in_use_until_the_call_before_it_is_costed() {
    // #195: a call admitted with the old key keeps it in use through its
    // exchange and its reconciliation, so the connector holds back the old
    // key's release until then. Calls with the new key don't count.
    let fake = fake_upstream(Behaviour {
        tokens: 5,
        delay: Duration::from_millis(100),
        report_usage: false,
        generation_404s: 3,
        ..Behaviour::default()
    })
    .await;
    // No reconciliation lands before the test has seen the key in use.
    fake.state.hold_generations();
    let proxy = Proxy::bind(ProxyConfig {
        reconcile_delays: vec![Duration::from_millis(50); 6],
        ..test_config(&fake, SLOW)
    })
    .await
    .unwrap();
    let (session, _ev) = proxy.start_session(params(spend("1"))).unwrap();
    let secret = session.secret().expose().to_owned();
    let base = proxy.base_url();
    assert!(!session.earlier_key_in_use(), "nothing renewed yet");
    let call_old = {
        let (base, secret) = (base.clone(), secret.clone());
        tokio::spawn(async move { call(&client(), &base, Some(&secret), &chat_body(true)).await })
    };
    assert!(eventually(|| fake.state.in_flight.load(Ordering::SeqCst) == 1).await);
    session.renew_credential(Credential {
        api_key: Secret::new("sk-or-v1-renewed"),
        expires_at: None,
    });
    assert!(
        session.earlier_key_in_use(),
        "the call in flight uses the old key"
    );
    let (s, _) = call_old.await.unwrap();
    assert_eq!(s, StatusCode::OK);
    // The stream reported no usage: its true cost is fetched with the old
    // key, which stays in use until then.
    assert!(session.earlier_key_in_use(), "still being reconciled");
    fake.state.release_generations();
    assert!(eventually(|| !session.earlier_key_in_use()).await);
    assert!(fake.state.generation_calls.lock().unwrap()["gen-1"] >= 4);
    // A call with the new key is not a use of an earlier one.
    let call_new = {
        let (base, secret) = (base.clone(), secret.clone());
        tokio::spawn(async move { call(&client(), &base, Some(&secret), &chat_body(true)).await })
    };
    assert!(eventually(|| fake.state.in_flight.load(Ordering::SeqCst) == 1).await);
    assert!(!session.earlier_key_in_use());
    // The same key provided again is no renewal: the call is still on the
    // current key.
    session.renew_credential(Credential {
        api_key: Secret::new("sk-or-v1-renewed"),
        expires_at: None,
    });
    assert!(!session.earlier_key_in_use(), "a repeat is not a new key");
    assert_eq!(call_new.await.unwrap().0, StatusCode::OK);
    assert_eq!(
        fake.state.auth.lock().unwrap().clone(),
        vec![
            format!("Bearer {KEY}"),
            "Bearer sk-or-v1-renewed".to_owned()
        ]
    );
    session.stop(None).await;
}

#[tokio::test]
async fn one_session_at_a_time_and_spend_cap_required() {
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = proxy_for(&fake, SLOW).await;
    assert!(matches!(
        proxy.start_session(params(Caps::default())),
        Err(ProxyError::CapsMissing)
    ));
    let (first, _ev) = proxy.start_session(params(spend("1"))).unwrap();
    assert!(matches!(
        proxy.start_session(params(spend("1"))),
        Err(ProxyError::Busy)
    ));
    first.stop(None).await;
    let (second, _ev) = proxy.start_session(params(spend("1"))).unwrap();
    assert_ne!(first.secret(), second.secret());
    drop(second);
    assert!(proxy.start_session(params(spend("1"))).is_ok());
}

#[tokio::test]
async fn refuses_unknown_models_and_fallback_lists_without_calling_upstream() {
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, _ev) = proxy.start_session(params(spend("1"))).unwrap();
    let client = client();
    let secret = session.secret().expose().to_owned();
    let cases = [
        (
            json!({"model": "other/model", "messages": []}),
            "model_price_unknown",
        ),
        (
            json!({"model": MODEL, "models": ["x/y"], "messages": []}),
            "unsupported_parameter",
        ),
        (
            json!({"model": MODEL, "max_tokens": -5, "messages": []}),
            "invalid_request",
        ),
        (json!({"messages": []}), "invalid_request"),
        (json!([1, 2]), "invalid_request"),
        (
            json!({"model": MODEL, "modalities": ["text", "image"], "messages": []}),
            "unsupported_parameter",
        ),
        (
            json!({"model": MODEL, "prediction": {"type": "content", "content": "x"}, "messages": []}),
            "unsupported_parameter",
        ),
    ];
    for (body, code) in cases {
        let (s, b) = call(&client, &proxy.base_url(), Some(&secret), &body).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(error_code(&b), code);
    }
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 0);
    assert_eq!(session.totals().turns, 0);
}

#[tokio::test]
async fn interim_and_final_records_are_signed_and_cumulative() {
    let fake = fake_upstream(Behaviour {
        tokens: 50,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, Duration::from_millis(100)).await;
    let (session, mut events) = proxy
        .start_session(params(Caps {
            turns: Some(10),
            wall_clock_s: Some(600),
            ..spend("0.5")
        }))
        .unwrap();
    let client = client();
    let secret = session.secret().expose().to_owned();
    // No spending yet: no interim record.
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(drain(&mut events).is_empty());
    call(&client, &proxy.base_url(), Some(&secret), &chat_body(true)).await;
    let interim = match tokio::time::timeout(Duration::from_secs(30), events.recv())
        .await
        .unwrap()
        .unwrap()
    {
        SessionEvent::Usage(r) => r,
        other => panic!("{other:?}"),
    };
    assert!(!interim.is_final);
    assert_eq!(interim.seq, 1);
    verify(&interim);
    // The first interim record can be emitted before the streamed request's
    // final charge lands (seen on a loaded CI runner), which correctly yields
    // one more interim record. Wait until the totals settle, then require that
    // nothing new is spent means no further records.
    let mut last_seq = interim.seq;
    let mut settled = session.totals();
    let mut stable = false;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        for e in drain(&mut events) {
            match e {
                SessionEvent::Usage(r) => {
                    assert!(!r.is_final);
                    assert!(r.seq > last_seq);
                    verify(&r);
                    last_seq = r.seq;
                }
                other => panic!("{other:?}"),
            }
        }
        let now = session.totals();
        if now == settled {
            stable = true;
            break;
        }
        settled = now;
    }
    assert!(stable, "usage totals never settled");
    // Totals are stable: no further interim records.
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(drain(&mut events).is_empty());
    call(&client, &proxy.base_url(), Some(&secret), &chat_body(false)).await;
    let fin = session.stop(None).await;
    assert!(fin.seq > last_seq);
    verify(&fin);
    let d = &fin.document;
    let cost: u128 = fake.state.billed();
    assert_eq!(d["v"], 1);
    assert_eq!(d["mode"], 2);
    assert_eq!(d["payer"], "requester");
    assert_eq!(d["final"], true);
    assert_eq!(d["turns"], 2);
    assert_eq!(d["model"]["requests"], 2);
    assert_eq!(d["model"]["cost_source"], "provider_reported");
    assert_eq!(
        d["caps"],
        json!({"spend_usd": "0.5", "wall_clock_s": 600, "turns": 10})
    );
    assert!(d["cap_hit"].is_null());
    assert_eq!(d["task_id"], "tsk_test");
    assert_eq!(d["by_model"], Value::Null);
    assert_eq!(d["model"]["by_model"][0]["model"], MODEL);
    let cost_usd: batonly_core::types::Usd =
        d["model"]["cost_usd"].as_str().unwrap().parse().unwrap();
    // usage.cost is a float, rounded up to the picodollar: within 1 pico per request.
    assert!(cost_usd.picodollars() >= cost && cost_usd.picodollars() <= cost + 2);
    assert!(cost_usd.picodollars() < PICO_PER_USD);
    // A tampered record no longer verifies.
    let mut bad = d.clone();
    bad["model"]["cost_usd"] = json!("0");
    let kid = DeviceId::from_verifying_key(&signer().verifying_key());
    assert!(jws::verify(&bad, &kid, DocumentType::UsageRecord).is_err());
}

#[tokio::test]
async fn unsupported_endpoints_get_openai_shaped_404() {
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = proxy_for(&fake, SLOW).await;
    let req = hyper::Request::post(format!("{}/responses", proxy.base_url()))
        .body(http_body_util::Full::new(bytes::Bytes::from_static(b"{}")))
        .unwrap();
    let resp = client().request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(error_code(&b), "unsupported_endpoint");
    assert!(proxy.local_addr().ip().is_loopback());
}

#[tokio::test]
async fn overbilling_within_the_margin_never_takes_the_meter_past_the_cap() {
    // Spike #6 (#226): Amazon Bedrock billed 757 completion tokens against
    // max_tokens 700. A stream that ends without usage is charged its
    // reservation until reconciled; with the ×1.1 margin that covers such
    // a bill, and the clamp keeps the reservation within the cap.
    let fake = fake_upstream(Behaviour {
        tokens: 1_000_000,
        report_usage: false,
        overbill_percent: 8,
        ..Behaviour::default()
    })
    .await;
    // No reconciliation lands before the test has read the provisional
    // charge.
    fake.state.hold_generations();
    let proxy = Proxy::bind(ProxyConfig {
        // Several attempts, each cut at the 10 s lookup timeout, and a
        // wait longer than all of them: stop() returns as soon as the bill
        // lands, so a loaded runner can't end on the provisional charge.
        reconcile_delays: vec![Duration::from_millis(50); 5],
        reconcile_wait: Duration::from_secs(60),
        ..test_config(&fake, SLOW)
    })
    .await
    .unwrap();
    let cap = PICO_PER_USD / 1000;
    let (session, _ev) = proxy.start_session(params(spend("0.001"))).unwrap();
    let (s, _) = call(
        &client(),
        &proxy.base_url(),
        Some(session.secret().expose()),
        &chat_body(true),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let sent_max = u128::from(fake.state.last_body()["max_tokens"].as_u64().unwrap());
    let billed = fake.state.billed();
    assert!(
        billed > sent_max * OUT_PICO * 107 / 100,
        "the provider billed past max_tokens"
    );
    // Before reconciliation (held): the provisional charge covers the bill
    // and is within the cap. Strictly above it, which also proves the bill
    // hasn't landed yet (x1.1 margin vs 8% overbilling).
    let provisional = session.totals().cost_pico;
    assert!(
        provisional > billed,
        "provisional {provisional} <= billed {billed}"
    );
    assert!(provisional <= cap, "provisional {provisional} > cap {cap}");
    fake.state.release_generations();
    // Reconciled down to the true bill, still within the cap.
    let rec = session.stop(None).await;
    assert_eq!(rec.totals.cost_pico, billed);
    assert!(billed <= cap);
    assert!(rec.document["cap_hit"].is_null());
}

#[tokio::test]
async fn a_bill_above_the_provisional_charge_is_reconciled_and_ends_at_the_cap() {
    // A provider overbilling past the margin (×1.25 of max_tokens): the
    // reconciled cost replaces the lower provisional charge, the next call
    // waits for it and is refused, and the overshoot is only what that one
    // request was billed past its bound.
    let fake = fake_upstream(Behaviour {
        tokens: 1_000_000,
        report_usage: false,
        overbill_percent: 25,
        ..Behaviour::default()
    })
    .await;
    // No reconciliation lands before the test has read the provisional
    // charge.
    fake.state.hold_generations();
    // Several quick attempts: each `GET /generation` is cut at the proxy's
    // 10 s fetch timeout, and on a stalled runner one can fail; with only
    // two the true cost was lost and the provisional charge stood. A run
    // that is not stalled reconciles on the first attempt.
    let proxy = Proxy::bind(ProxyConfig {
        reconcile_delays: vec![Duration::from_millis(50); 5],
        ..test_config(&fake, SLOW)
    })
    .await
    .unwrap();
    let cap = PICO_PER_USD / 1000;
    let (session, mut events) = proxy.start_session(params(spend("0.001"))).unwrap();
    let client = client();
    let secret = session.secret().expose().to_owned();
    let (s, _) = call(&client, &proxy.base_url(), Some(&secret), &chat_body(true)).await;
    assert_eq!(s, StatusCode::OK);
    let sent_max = u128::from(fake.state.last_body()["max_tokens"].as_u64().unwrap());
    assert!(
        session.totals().cost_pico <= cap,
        "the provisional charge fits"
    );
    fake.state.release_generations();
    // Admission waits for the reconcile chain; a backstop turns a stuck
    // chain into a failure rather than a hang.
    let (s, b) = backstop(
        "the call after reconciliation",
        call(&client, &proxy.base_url(), Some(&secret), &chat_body(true)),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&b), "cap_spend");
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 1);
    assert_eq!(cap_hits(&drain(&mut events)), vec![Reason::CapSpend]);
    let rec = session.stop(None).await;
    let billed = fake.state.billed();
    assert_eq!(
        rec.totals.cost_pico,
        billed,
        "not reconciled to the bill; generation lookups received {}, answered {:?}",
        fake.state.generation_attempts.load(Ordering::SeqCst),
        fake.state.generation_calls.lock().unwrap()
    );
    assert!(billed > cap, "this provider does overspend");
    // At most the overbilling past the ×1.1 margin: 15% of the output.
    assert!(
        billed - cap <= sent_max * OUT_PICO * 15 / 100,
        "overshoot {} > 15% of {sent_max} tokens",
        billed - cap
    );
    assert_eq!(rec.document["cap_hit"], "cap_spend");
}

#[tokio::test]
async fn require_routing_sends_only_cancelling_providers_and_explains_a_404() {
    let fake = fake_upstream(Behaviour {
        tokens: 3,
        ..Behaviour::default()
    })
    .await;
    let proxy = Proxy::bind(ProxyConfig {
        cancel_routing: CancelRouting::Require,
        ..test_config(&fake, SLOW)
    })
    .await
    .unwrap();
    let (session, mut events) = proxy.start_session(params(spend("1"))).unwrap();
    let client = client();
    let secret = session.secret().expose().to_owned();
    // The agent tries to steer to providers that keep billing after an
    // abort, and to turn fallbacks off: all of it is replaced.
    let mut body = chat_body(false);
    body["provider"] = json!({
        "order": ["amazon-bedrock"], "only": ["google-ai-studio"], "ignore": ["openai"],
        "allow_fallbacks": false, "sort": "price", "quantizations": ["fp8"],
    });
    let (s, _) = call(&client, &proxy.base_url(), Some(&secret), &body).await;
    assert_eq!(s, StatusCode::OK);
    let mut provider = fake.state.last_body()["provider"].clone();
    assert!(
        provider
            .as_object_mut()
            .unwrap()
            .remove("max_price")
            .is_some()
    );
    assert_eq!(
        provider,
        json!({"quantizations": ["fp8"], "zdr": true, "data_collection": "deny",
            "only": CANCELLING_PROVIDERS, "allow_fallbacks": true})
    );
    // No cancelling provider serves the model: OpenRouter answers 404, and
    // the agent gets a clear, non-retryable error, not a task reason.
    fake.state.set(|b| {
        b.error = Some((
            404,
            json!({"error": {"message": "No allowed providers are available for the selected model.", "code": 404}})
                .to_string(),
        ));
    });
    let (s, b) = call(&client, &proxy.base_url(), Some(&secret), &chat_body(true)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(error_code(&b), "no_cancelling_provider");
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("cancel_routing"),
        "{v}"
    );
    assert_eq!(cap_hits(&drain(&mut events)), Vec::<Reason>::new());
    assert!(session.cap_hit().is_none());
    // Any other 404 passes through unchanged, under `require` too.
    let other = json!({"error": {"message": "No endpoints found for test/model.", "code": 404}});
    fake.state.set(|b| b.error = Some((404, other.to_string())));
    let (s, b) = call(&client, &proxy.base_url(), Some(&secret), &chat_body(false)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(serde_json::from_slice::<Value>(&b).unwrap(), other);
    // Refused calls cost nothing but use a turn, as other upstream errors do.
    assert_eq!(session.totals().cost_pico, fake.state.billed());
    assert_eq!(session.totals().turns, 3);
    // The task goes on.
    fake.state.set(|b| b.error = None);
    let (s, _) = call(&client, &proxy.base_url(), Some(&secret), &chat_body(false)).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn prefer_routing_passes_an_upstream_404_through() {
    let body = json!({"error": {"message": "No endpoints found.", "code": 404}});
    let (s, v, hits) = upstream_error_case(404, body.clone()).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(v, body);
    assert_eq!(hits, Vec::<Reason>::new());
}

/// #524: every asker-paid call asks for zero data retention and no data
/// collection, whatever the agent sent: an agent can't weaken either.
#[tokio::test]
async fn zero_retention_and_no_data_collection_are_forced_on_every_call() {
    let fake = fake_upstream(Behaviour {
        tokens: 3,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, _ev) = proxy.start_session(params(spend("1"))).unwrap();
    let client = client();
    let secret = session.secret().expose().to_owned();
    let weakened = [
        json!({"zdr": false, "data_collection": "allow", "quantizations": ["fp8"]}),
        json!({"zdr": null, "data_collection": null}),
        json!({"zdr": "no", "data_collection": {"x": 1}}),
        json!("not an object"),
        json!(null),
    ];
    for (i, provider) in weakened.iter().enumerate() {
        for stream in [false, true] {
            let mut body = chat_body(stream);
            body["provider"] = provider.clone();
            let (s, _) = call(&client, &proxy.base_url(), Some(&secret), &body).await;
            assert_eq!(s, StatusCode::OK, "{i}");
            let sent = fake.state.last_body()["provider"].clone();
            assert_eq!(sent["zdr"], json!(true), "{i} {stream}: {sent}");
            assert_eq!(
                sent["data_collection"],
                json!("deny"),
                "{i} {stream}: {sent}"
            );
        }
    }
    // The agent's other narrowing options are still kept.
    let first = fake.state.bodies.lock().unwrap()[0].clone();
    assert_eq!(first["provider"]["quantizations"], json!(["fp8"]));
    // Without any `provider` object too.
    let (s, _) = call(&client, &proxy.base_url(), Some(&secret), &chat_body(false)).await;
    assert_eq!(s, StatusCode::OK);
    let sent = fake.state.last_body()["provider"].clone();
    assert_eq!(
        (&sent["zdr"], &sent["data_collection"]),
        (&json!(true), &json!("deny"))
    );
    // Every request upstream carried both.
    for b in fake.state.bodies.lock().unwrap().iter() {
        assert_eq!(b["provider"]["zdr"], true, "{b}");
        assert_eq!(b["provider"]["data_collection"], "deny", "{b}");
    }
}

fn privacy(events: &[SessionEvent]) -> Vec<PrivacyEvent> {
    events
        .iter()
        .filter_map(|e| match e {
            SessionEvent::Privacy(p) => Some(p.clone()),
            _ => None,
        })
        .collect()
}

fn ends(events: &[SessionEvent]) -> Vec<EndCause> {
    events
        .iter()
        .filter_map(|e| match e {
            SessionEvent::Ended(c) => Some(*c),
            _ => None,
        })
        .collect()
}

/// The per-model summary sent with the final record.
fn byok_seen(calls: u64, source: ByokSource, task_ended: bool) -> PrivacyEvent {
    PrivacyEvent::ByokSeen {
        model: MODEL.into(),
        providers: vec!["OpenAI".into()],
        calls,
        source,
        task_ended,
        stage: PrivacyStage::Summary,
    }
}

/// The event sent at once for a model's first BYOK call.
fn byok_first(source: ByokSource, task_ended: bool) -> PrivacyEvent {
    PrivacyEvent::ByokSeen {
        model: MODEL.into(),
        providers: vec!["OpenAI".into()],
        calls: 1,
        source,
        task_ended,
        stage: PrivacyStage::First,
    }
}

fn byok_unknown(calls: u64, task_ended: bool, stage: PrivacyStage) -> PrivacyEvent {
    PrivacyEvent::ByokUnknown {
        model: MODEL.into(),
        calls,
        task_ended,
        stage,
    }
}

/// Events until the final usage record (included).
async fn until_final(events: &mut UnboundedReceiver<SessionEvent>) -> Vec<SessionEvent> {
    let mut seen = Vec::new();
    loop {
        let e = backstop("the final record", events.recv()).await.unwrap();
        let last = matches!(&e, SessionEvent::Usage(r) if r.document["final"] == true);
        seen.push(e);
        if last {
            return seen;
        }
    }
}

/// Wait for the session's end cause.
async fn ended(events: &mut UnboundedReceiver<SessionEvent>) -> (EndCause, Vec<SessionEvent>) {
    let mut seen = Vec::new();
    loop {
        let e = backstop("the end", events.recv()).await.unwrap();
        if let SessionEvent::Ended(c) = e {
            return (c, seen);
        }
        seen.push(e);
    }
}

/// #524: the first BYOK response per model is reported at once; all of
/// them are counted per model and summed up, with the count and the
/// provider, just before the final record; without `end_on_byok` the task
/// goes on and nothing extra is looked up.
#[tokio::test]
async fn byok_responses_are_reported_once_per_model_with_their_count() {
    let fake = fake_upstream(Behaviour {
        tokens: 3,
        byok: Byok::WithUpstream,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, mut events) = proxy.start_session(params(spend("1"))).unwrap();
    let secret = session.secret().expose().to_owned();
    for stream in [false, true, false] {
        let (s, _) = call(
            &client(),
            &proxy.base_url(),
            Some(&secret),
            &chat_body(stream),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
    }
    // The first one is reported at once, the others only in the summary.
    assert_eq!(
        privacy(&drain(&mut events)),
        vec![byok_first(ByokSource::Response, false)]
    );
    let rec = session.stop(None).await;
    assert!(rec.document["cap_hit"].is_null());
    let all = drain(&mut events);
    assert_eq!(
        privacy(&all),
        vec![byok_seen(3, ByokSource::Response, false)]
    );
    // The privacy event comes before the final record.
    assert!(matches!(all.last(), Some(SessionEvent::Usage(r)) if r.document["final"] == true));
    assert_eq!(ends(&all), vec![]);
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 3);
    assert_eq!(fake.state.generation_attempts.load(Ordering::SeqCst), 0);
}

/// #524: a session started with `end_on_byok` (a task whose text must not
/// reach A's provider account) ends at the first BYOK response; later
/// calls never go upstream, and the event says the task was ended.
#[tokio::test]
async fn a_byok_response_ends_a_session_started_with_end_on_byok() {
    for stream in [false, true] {
        let fake = fake_upstream(Behaviour {
            tokens: 3,
            byok: Byok::WithUpstream,
            ..Behaviour::default()
        })
        .await;
        let proxy = proxy_for(&fake, SLOW).await;
        let mut p = params(spend("1"));
        p.end_on_byok = true;
        let (session, mut events) = proxy.start_session(p).unwrap();
        let secret = session.secret().expose().to_owned();
        let (s, _) = call(
            &client(),
            &proxy.base_url(),
            Some(&secret),
            &chat_body(stream),
        )
        .await;
        assert_eq!(
            s,
            StatusCode::OK,
            "the answer already paid for is delivered"
        );
        // Reported at once, before the session's end.
        let (cause, before) = ended(&mut events).await;
        assert_eq!(cause, EndCause::ByokSeen, "{stream}");
        assert_eq!(
            privacy(&before),
            vec![byok_first(ByokSource::Response, true)],
            "{stream}"
        );
        let (s, b) = call(
            &client(),
            &proxy.base_url(),
            Some(&secret),
            &chat_body(stream),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert_eq!(error_code(&b), "task_ended");
        assert_eq!(fake.state.requests.load(Ordering::SeqCst), 1);
        // Not a cap or key reason: the final record has none.
        assert!(session.stop(None).await.document["cap_hit"].is_null());
        assert_eq!(
            privacy(&drain(&mut events)),
            vec![byok_seen(1, ByokSource::Response, true)],
            "{stream}"
        );
        // The response already said BYOK: no lookup was needed.
        assert_eq!(fake.state.generation_attempts.load(Ordering::SeqCst), 0);
    }
}

/// #524 with audit M2-09: a running `usage` that says `is_byok: true`, in a
/// stream that ends without `data: [DONE]`, is metered only as a running
/// figure but is still a BYOK sighting in the response: reported at once
/// (and ending an `end_on_byok` session), with no second report from the
/// generation record the call is reconciled from.
#[tokio::test]
async fn a_running_byok_usage_in_a_stream_cut_short_is_a_byok_sighting() {
    for end_on_byok in [false, true] {
        let fake = fake_upstream(Behaviour {
            tokens: 20,
            byok: Byok::WithUpstream,
            running_usage: true,
            omit_done: true,
            ..Behaviour::default()
        })
        .await;
        let proxy = proxy_for(&fake, SLOW).await;
        let mut p = params(spend("1"));
        p.end_on_byok = end_on_byok;
        let (session, mut events) = proxy.start_session(p).unwrap();
        let (s, _) = call(
            &client(),
            &proxy.base_url(),
            Some(session.secret().expose()),
            &chat_body(true),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        if end_on_byok {
            let (cause, before) = ended(&mut events).await;
            assert_eq!(cause, EndCause::ByokSeen);
            assert_eq!(
                privacy(&before),
                vec![byok_first(ByokSource::Response, true)]
            );
        } else {
            assert_eq!(
                privacy(&drain(&mut events)),
                vec![byok_first(ByokSource::Response, false)]
            );
        }
        let rec = session.stop(None).await;
        let all = drain(&mut events);
        assert_eq!(
            privacy(&all),
            vec![byok_seen(1, ByokSource::Response, end_on_byok)],
            "{end_on_byok}"
        );
        assert!(!ends(&all).contains(&EndCause::ByokCostMissing));
        // Not final: the call was reconciled to its generation record.
        assert!(
            fake.state
                .generation_calls
                .lock()
                .unwrap()
                .contains_key("gen-1"),
            "{end_on_byok}"
        );
        assert!(rec.totals.any_computed, "{end_on_byok}");
    }
}

/// #524 with audit M2-09 (usage.md step 8): a running `usage` that says
/// `is_byok: true` with OpenRouter's fee but not the provider's charge, in
/// a stream that ends without `data: [DONE]`, still ends the task
/// `byok_cost_missing`, with the BYOK sighting (source `response`)
/// reported before the end.
#[tokio::test]
async fn a_running_byok_usage_without_the_providers_charge_in_a_stream_cut_short_ends_the_task() {
    let fake = fake_upstream(Behaviour {
        tokens: 20,
        byok: Byok::Missing,
        running_usage: true,
        omit_done: true,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, mut events) = proxy.start_session(params(spend("1"))).unwrap();
    let secret = session.secret().expose().to_owned();
    let (s, _) = call(
        &client(),
        &proxy.base_url(),
        Some(&secret),
        &chat_body(true),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (cause, before) = ended(&mut events).await;
    assert_eq!(cause, EndCause::ByokCostMissing);
    assert_eq!(
        privacy(&before),
        vec![byok_first(ByokSource::Response, false)]
    );
    let (s, b) = call(
        &client(),
        &proxy.base_url(),
        Some(&secret),
        &chat_body(true),
    )
    .await;
    assert_eq!(
        (s, error_code(&b).as_str()),
        (StatusCode::FORBIDDEN, "task_ended")
    );
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 1);
}

/// #524: a stream that reaches `data: [DONE]` with a final usage that says
/// `is_byok: false`, but whose error event named a BYOK attempt, reports
/// the sighting as the error's (source `error`), not the response's.
#[tokio::test]
async fn a_byok_attempt_named_only_in_a_streamed_error_event_is_the_errors() {
    let fake = fake_upstream(Behaviour {
        tokens: 3,
        stream_error: Some(json!({"code": 502, "message": "Provider returned error",
            "metadata": {"provider_name": "OpenAI", "is_byok": true}})),
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, mut events) = proxy.start_session(params(spend("1"))).unwrap();
    let (s, _) = call(
        &client(),
        &proxy.base_url(),
        Some(session.secret().expose()),
        &chat_body(true),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        privacy(&drain(&mut events)),
        vec![byok_first(ByokSource::Error, false)]
    );
    let rec = session.stop(None).await;
    let all = drain(&mut events);
    assert_eq!(privacy(&all), vec![byok_seen(1, ByokSource::Error, false)]);
    assert_eq!(ends(&all), vec![]);
    // The usage was final: metered from it, not reconciled.
    assert!(!rec.totals.any_computed);
}

/// #524: a stream cut off without usage is reconciled from its generation
/// record; `is_byok: true` there is reported (and ends an `end_on_byok`
/// session), even when the record's cost can't be read.
#[tokio::test]
async fn a_byok_generation_record_is_reported_on_reconciliation() {
    for (byok, end_on_byok) in [
        (Byok::WithUpstream, false),
        (Byok::WithUpstream, true),
        (Byok::Missing, true),
    ] {
        let fake = fake_upstream(Behaviour {
            tokens: 10,
            report_usage: false,
            byok,
            ..Behaviour::default()
        })
        .await;
        let proxy = proxy_for(&fake, SLOW).await;
        let mut p = params(spend("0.01"));
        p.end_on_byok = end_on_byok;
        let (session, mut events) = proxy.start_session(p).unwrap();
        let secret = session.secret().expose().to_owned();
        let (s, _) = call(
            &client(),
            &proxy.base_url(),
            Some(&secret),
            &chat_body(true),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let mut all = Vec::new();
        if end_on_byok {
            let (cause, before) = ended(&mut events).await;
            assert_eq!(cause, EndCause::ByokSeen);
            all = before;
        }
        let rec = backstop("the final record", session.stop(None)).await;
        assert!(rec.document["cap_hit"].is_null());
        assert!(fake.state.generation_attempts.load(Ordering::SeqCst) >= 1);
        all.extend(drain(&mut events));
        assert_eq!(
            privacy(&all),
            vec![
                byok_first(ByokSource::Generation, end_on_byok),
                byok_seen(1, ByokSource::Generation, end_on_byok)
            ],
            "{byok:?} {end_on_byok}"
        );
        if byok == Byok::WithUpstream {
            // Reconciled to the provider's charge plus OpenRouter's fee
            // (each rounded up to the picodollar from the fake's floats).
            let want = fake.state.billed() + BYOK_FEE_PICO;
            let got = rec.totals.cost_pico;
            assert!(got >= want && got <= want + 4, "{got} vs {want}");
        }
    }
}

/// #524: a session that ends on BYOK looks up every call's generation
/// record, even when the response reported usage with `is_byok: false`,
/// and so sees a BYOK attempt that failed before a shared endpoint
/// answered (`provider_responses[].is_byok`). Other sessions look nothing
/// up for it.
#[tokio::test]
async fn end_on_byok_sessions_see_a_failed_byok_attempt_in_the_generation_record() {
    for stream in [false, true] {
        for end_on_byok in [false, true] {
            let fake = fake_upstream(Behaviour {
                tokens: 3,
                byok_attempt: true,
                ..Behaviour::default()
            })
            .await;
            let proxy = proxy_for(&fake, SLOW).await;
            let mut p = params(spend("1"));
            p.end_on_byok = end_on_byok;
            let (session, mut events) = proxy.start_session(p).unwrap();
            let secret = session.secret().expose().to_owned();
            let (s, _) = call(
                &client(),
                &proxy.base_url(),
                Some(&secret),
                &chat_body(stream),
            )
            .await;
            assert_eq!(s, StatusCode::OK);
            let mut all = Vec::new();
            if end_on_byok {
                let (cause, before) = ended(&mut events).await;
                assert_eq!(cause, EndCause::ByokSeen);
                all = before;
            }
            let rec = backstop("the final record", session.stop(None)).await;
            assert!(rec.document["cap_hit"].is_null());
            all.extend(drain(&mut events));
            if end_on_byok {
                assert_eq!(
                    privacy(&all),
                    vec![
                        byok_first(ByokSource::Generation, true),
                        byok_seen(1, ByokSource::Generation, true)
                    ],
                    "{stream}"
                );
            } else {
                assert_eq!(privacy(&all), vec![], "{stream}");
                assert_eq!(fake.state.generation_attempts.load(Ordering::SeqCst), 0);
            }
        }
    }
}

/// #524: in a session that ends on BYOK, a call whose generation record
/// never comes (every lookup after the reconcile delays fails) ends the
/// session, failing closed, and is reported as unknown. A record that
/// shows no BYOK lets the task go on.
#[tokio::test]
async fn end_on_byok_ends_when_a_calls_byok_status_cannot_be_learned() {
    for stream in [false, true] {
        let fake = fake_upstream(Behaviour {
            tokens: 3,
            generation_404s: usize::MAX,
            ..Behaviour::default()
        })
        .await;
        let proxy = proxy_for(&fake, SLOW).await;
        let mut p = params(spend("1"));
        p.end_on_byok = true;
        let (session, mut events) = proxy.start_session(p).unwrap();
        let secret = session.secret().expose().to_owned();
        let (s, _) = call(
            &client(),
            &proxy.base_url(),
            Some(&secret),
            &chat_body(stream),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let (cause, before) = ended(&mut events).await;
        assert_eq!(cause, EndCause::ByokUnknown);
        assert_eq!(
            privacy(&before),
            vec![byok_unknown(1, true, PrivacyStage::First)],
            "{stream}"
        );
        // Every delay was tried first.
        assert_eq!(fake.state.generation_attempts.load(Ordering::SeqCst), 4);
        assert!(session.stop(None).await.document["cap_hit"].is_null());
        assert_eq!(
            privacy(&drain(&mut events)),
            vec![byok_unknown(1, true, PrivacyStage::Summary)],
            "{stream}"
        );
    }
    // The record says no BYOK: the task goes on, and its final record
    // waited for the lookup.
    let fake = fake_upstream(Behaviour {
        tokens: 3,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let mut p = params(spend("1"));
    p.end_on_byok = true;
    let (session, mut events) = proxy.start_session(p).unwrap();
    let secret = session.secret().expose().to_owned();
    for stream in [false, true] {
        let (s, _) = call(
            &client(),
            &proxy.base_url(),
            Some(&secret),
            &chat_body(stream),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
    }
    backstop("the final record", session.complete()).await;
    assert_eq!(fake.state.generation_attempts.load(Ordering::SeqCst), 2);
    let all = drain(&mut events);
    assert_eq!(privacy(&all), vec![]);
    assert_eq!(ends(&all), vec![]);
}

/// A call upstream refuses reaches the agent as it came and counts as a
/// request with no tokens and no cost; the session remembers its status
/// and class (and nothing of the body) for the operator's log.
#[tokio::test]
async fn a_refused_upstream_call_leaves_its_status_and_class() {
    let body = json!({"error": {"code": 404,
        "message": "No endpoints found that support tool use. SECRET-BODY-TEXT"}});
    let fake = fake_upstream(Behaviour {
        error: Some((404, body.to_string())),
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, _events) = proxy.start_session(params(spend("1"))).unwrap();
    assert_eq!(session.last_upstream_failure(), None);
    let secret = session.secret().expose().to_owned();
    for n in 1..=2u64 {
        let (s, b) = call(
            &client(),
            &proxy.base_url(),
            Some(&secret),
            &chat_body(false),
        )
        .await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        assert_eq!(serde_json::from_slice::<Value>(&b).unwrap(), body);
        let f = session.last_upstream_failure().unwrap();
        assert_eq!(f.status, Some(404));
        assert_eq!(
            f.class,
            batonly_proxy::upstream::UpstreamErrorClass::NoEndpointForTools
        );
        assert_eq!(f.count, n);
        assert_eq!(f.to_string(), "HTTP 404 (no_endpoint_for_tools)");
        assert!(!format!("{f:?}").contains("SECRET-BODY-TEXT"));
    }
    // Handed out once for a log line, until another call fails.
    assert_eq!(session.take_upstream_failure().map(|f| f.count), Some(2));
    assert_eq!(session.take_upstream_failure(), None);
    assert_eq!(session.last_upstream_failure().map(|f| f.count), Some(2));
    let totals = session.totals();
    assert_eq!(totals.requests, 2);
    assert_eq!((totals.input_tokens, totals.output_tokens), (0, 0));
    assert_eq!(totals.cost_pico, 0);
    assert_eq!(session.cap_hit(), None);
}

/// #524: an upstream error that names a BYOK attempt in its metadata is
/// noted; an error that reports a cost is charged it.
#[tokio::test]
async fn an_upstream_error_naming_byok_or_a_cost_is_noted() {
    let body = json!({"error": {"code": 502, "message": "Provider returned error",
        "metadata": {"provider_name": "OpenAI", "is_byok": true, "raw": "boom"}}});
    let fake = fake_upstream(Behaviour {
        error: Some((502, body.to_string())),
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, mut events) = proxy.start_session(params(spend("1"))).unwrap();
    let secret = session.secret().expose().to_owned();
    let (s, b) = call(
        &client(),
        &proxy.base_url(),
        Some(&secret),
        &chat_body(false),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_GATEWAY);
    assert_eq!(serde_json::from_slice::<Value>(&b).unwrap(), body);
    // An error with a cost of its own (and a failed BYOK attempt among
    // its provider responses).
    let costly = json!({"error": {"code": 429, "message": "rate limited", "metadata": {
            "provider_responses": [{"provider_name": "OpenAI", "status": 429, "is_byok": true}]}},
        "usage": {"prompt_tokens": 3, "completion_tokens": 0, "cost": 0.00001}});
    fake.state
        .set(|b| b.error = Some((429, costly.to_string())));
    let (s, _) = call(
        &client(),
        &proxy.base_url(),
        Some(&secret),
        &chat_body(false),
    )
    .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    // A plain error: nothing.
    fake.state
        .set(|b| b.error = Some((500, json!({"error": {"message": "x"}}).to_string())));
    let (s, _) = call(
        &client(),
        &proxy.base_url(),
        Some(&secret),
        &chat_body(true),
    )
    .await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    let rec = session.stop(None).await;
    assert_eq!(rec.totals.cost_pico, 10_000_000);
    assert_eq!(
        privacy(&drain(&mut events)),
        vec![
            byok_first(ByokSource::Error, false),
            byok_seen(2, ByokSource::Error, false)
        ]
    );
}

/// #524: an upstream error whose `usage` says BYOK is noted like any BYOK
/// call, with a cost or without one. One that reports OpenRouter's fee
/// but not the provider's charge is charged the call's maximum and, as for
/// a response, ends the session: `byok_cost_missing`, or in a session that
/// ends on BYOK, `byok_seen` (noted first).
#[tokio::test]
async fn a_byok_error_without_the_providers_charge_is_handled_like_a_byok_response() {
    let error = |usage: Value| {
        json!({"error": {"code": 429, "message": "rate limited"}, "usage": usage}).to_string()
    };
    // Without a cost: noted, not charged, the task goes on.
    let fake = fake_upstream(Behaviour {
        error: Some((429, error(json!({"is_byok": true})))),
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, mut events) = proxy.start_session(params(spend("1"))).unwrap();
    let secret = session.secret().expose().to_owned();
    let (s, _) = call(
        &client(),
        &proxy.base_url(),
        Some(&secret),
        &chat_body(false),
    )
    .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    let all = drain(&mut events);
    assert_eq!(ends(&all), vec![]);
    assert_eq!(
        privacy(&all),
        vec![PrivacyEvent::ByokSeen {
            model: MODEL.into(),
            providers: vec![],
            calls: 1,
            source: ByokSource::Error,
            task_ended: false,
            stage: PrivacyStage::First,
        }]
    );
    assert_eq!(session.totals().cost_pico, 0);
    drop(session);
    // OpenRouter's fee without the provider's charge.
    for (end_on_byok, cause) in [
        (false, EndCause::ByokCostMissing),
        (true, EndCause::ByokSeen),
    ] {
        let fake = fake_upstream(Behaviour {
            error: Some((
                429,
                error(json!({"prompt_tokens": 3, "completion_tokens": 0, "cost": 0.00001, "is_byok": true})),
            )),
            ..Behaviour::default()
        })
        .await;
        let proxy = proxy_for(&fake, SLOW).await;
        let mut p = params(spend("1"));
        p.end_on_byok = end_on_byok;
        let (session, mut events) = proxy.start_session(p).unwrap();
        let secret = session.secret().expose().to_owned();
        let (s, _) = call(
            &client(),
            &proxy.base_url(),
            Some(&secret),
            &chat_body(false),
        )
        .await;
        assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
        let (got, before) = ended(&mut events).await;
        assert_eq!(got, cause, "{end_on_byok}");
        assert_eq!(
            privacy(&before),
            vec![PrivacyEvent::ByokSeen {
                model: MODEL.into(),
                providers: vec![],
                calls: 1,
                source: ByokSource::Error,
                task_ended: end_on_byok,
                stage: PrivacyStage::First,
            }],
            "{end_on_byok}"
        );
        let t = session.totals();
        assert!(t.any_computed, "{end_on_byok}");
        assert!(
            t.cost_pico > 10_000_000,
            "the maximum, not the fee: {}",
            t.cost_pico
        );
        let (s, b) = call(
            &client(),
            &proxy.base_url(),
            Some(&secret),
            &chat_body(false),
        )
        .await;
        assert_eq!(
            (s, error_code(&b).as_str()),
            (StatusCode::FORBIDDEN, "task_ended")
        );
        assert_eq!(fake.state.requests.load(Ordering::SeqCst), 1);
    }
}

/// #524: an upstream error whose `usage` says BYOK with a cost of zero
/// spent nothing: noted as BYOK, not charged the call's maximum, and the
/// task goes on (no `byok_cost_missing`).
#[tokio::test]
async fn a_zero_cost_byok_error_is_noted_not_charged() {
    let body = json!({"error": {"code": 429, "message": "rate limited"},
        "usage": {"prompt_tokens": 3, "completion_tokens": 0, "cost": 0, "is_byok": true}});
    let fake = fake_upstream(Behaviour {
        error: Some((429, body.to_string())),
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, mut events) = proxy.start_session(params(spend("1"))).unwrap();
    let secret = session.secret().expose().to_owned();
    for _ in 0..2 {
        let (s, _) = call(
            &client(),
            &proxy.base_url(),
            Some(&secret),
            &chat_body(false),
        )
        .await;
        assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    }
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 2);
    let t = session.totals();
    assert_eq!(t.cost_pico, 0);
    assert!(!t.any_computed);
    let all = drain(&mut events);
    assert_eq!(ends(&all), vec![]);
    assert_eq!(
        privacy(&all),
        vec![PrivacyEvent::ByokSeen {
            model: MODEL.into(),
            providers: vec![],
            calls: 1,
            source: ByokSource::Error,
            task_ended: false,
            stage: PrivacyStage::First,
        }]
    );
}

/// #524: the first BYOK call is reported at once, so a session dropped
/// without a final record (the connector crashed or lost it) has already
/// handed the evidence on.
#[tokio::test]
async fn the_first_byok_call_is_reported_before_any_final_record() {
    let fake = fake_upstream(Behaviour {
        tokens: 3,
        byok: Byok::WithUpstream,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, mut events) = proxy.start_session(params(spend("1"))).unwrap();
    let secret = session.secret().expose().to_owned();
    let (s, _) = call(
        &client(),
        &proxy.base_url(),
        Some(&secret),
        &chat_body(false),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    drop(session);
    let all = drain(&mut events);
    assert_eq!(privacy(&all), vec![byok_first(ByokSource::Response, false)]);
    assert!(records(&all).iter().all(|r| r.document["final"] != true));
}

/// #524: a cap or key reason tripped while a BYOK lookup still runs: the
/// final record waits for it (bounded), so its summary has the lookup's
/// result rather than "unknown".
#[tokio::test]
async fn a_cap_trip_waits_for_pending_byok_lookups() {
    let fake = fake_upstream(Behaviour {
        tokens: 3,
        byok_attempt: true,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let mut p = params(spend("1"));
    p.end_on_byok = true;
    let (session, mut events) = proxy.start_session(p).unwrap();
    let secret = session.secret().expose().to_owned();
    fake.state.hold_generations();
    let (s, _) = call(
        &client(),
        &proxy.base_url(),
        Some(&secret),
        &chat_body(false),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    // A's budget runs out on the next call: the kill switch.
    fake.state.set(|b| {
        b.error = Some((
            402,
            json!({"error": {"message": "insufficient credits"}}).to_string(),
        ));
    });
    let (s, _) = call(
        &client(),
        &proxy.base_url(),
        Some(&secret),
        &chat_body(false),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "the kill switch's refusal");
    // Tripped, but the final record waits for the held lookup.
    let early = drain(&mut events);
    assert_eq!(cap_hits(&early), vec![Reason::UpstreamBudget]);
    assert!(records(&early).iter().all(|r| r.document["final"] != true));
    assert_eq!(privacy(&early), vec![]);
    fake.state.release_generations();
    let rest = until_final(&mut events).await;
    assert_eq!(
        privacy(&rest),
        vec![
            byok_first(ByokSource::Generation, false),
            byok_seen(1, ByokSource::Generation, false)
        ]
    );
    let rec = backstop("stop", session.stop(None)).await;
    assert_eq!(rec.document["cap_hit"], "upstream_budget");
    assert!(drain(&mut events).is_empty());
}

/// #524: a lookup that outlasts the final record's wait is counted as
/// unknown in the summary, and its result follows as a late event.
#[tokio::test]
async fn a_byok_lookup_finishing_after_the_final_record_is_reported_late() {
    let fake = fake_upstream(Behaviour {
        tokens: 3,
        byok_attempt: true,
        ..Behaviour::default()
    })
    .await;
    let proxy = Proxy::bind(ProxyConfig {
        reconcile_wait: Duration::from_millis(50),
        ..test_config(&fake, SLOW)
    })
    .await
    .unwrap();
    let mut p = params(spend("1"));
    p.end_on_byok = true;
    let (session, mut events) = proxy.start_session(p).unwrap();
    let secret = session.secret().expose().to_owned();
    fake.state.hold_generations();
    let (s, _) = call(
        &client(),
        &proxy.base_url(),
        Some(&secret),
        &chat_body(false),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let rec = backstop("stop", session.stop(None)).await;
    assert_eq!(rec.document["final"], true);
    assert_eq!(
        privacy(&drain(&mut events)),
        vec![byok_unknown(1, false, PrivacyStage::Summary)]
    );
    fake.state.release_generations();
    let late = backstop("the late event", events.recv()).await.unwrap();
    let SessionEvent::Privacy(late) = late else {
        panic!("{late:?}");
    };
    assert_eq!(
        late,
        PrivacyEvent::ByokSeen {
            model: MODEL.into(),
            providers: vec!["OpenAI".into()],
            calls: 1,
            source: ByokSource::Generation,
            task_ended: false,
            stage: PrivacyStage::Late,
        }
    );
}

/// #524 (N3): once a session that ends on BYOK has ended for it, lookups
/// still waiting are cancelled, so the final record does not wait out
/// their delays; they count as unknown in the summary, with no event or
/// end of their own.
#[tokio::test]
async fn ending_for_byok_cancels_pending_lookups() {
    let fake = fake_upstream(Behaviour {
        tokens: 3,
        ..Behaviour::default()
    })
    .await;
    // A wait that a lookup left running would never get through.
    let proxy = Proxy::bind(ProxyConfig {
        reconcile_wait: SLOW,
        ..test_config(&fake, SLOW)
    })
    .await
    .unwrap();
    let mut p = params(spend("1"));
    p.end_on_byok = true;
    let (session, mut events) = proxy.start_session(p).unwrap();
    let secret = session.secret().expose().to_owned();
    fake.state.hold_generations();
    // The first call's lookup waits; the second answers with BYOK.
    let (s, _) = call(
        &client(),
        &proxy.base_url(),
        Some(&secret),
        &chat_body(false),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    fake.state.set(|b| b.byok = Byok::WithUpstream);
    let (s, _) = call(
        &client(),
        &proxy.base_url(),
        Some(&secret),
        &chat_body(false),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (cause, before) = ended(&mut events).await;
    assert_eq!(cause, EndCause::ByokSeen);
    assert_eq!(
        privacy(&before),
        vec![byok_first(ByokSource::Response, true)]
    );
    // Generations are still held: only the cancellation lets this end.
    let rec = backstop("stop", session.stop(None)).await;
    assert!(rec.document["cap_hit"].is_null());
    let all = drain(&mut events);
    assert_eq!(
        privacy(&all),
        vec![
            byok_seen(1, ByokSource::Response, true),
            byok_unknown(1, false, PrivacyStage::Summary)
        ]
    );
    assert_eq!(ends(&all), vec![]);
    fake.state.release_generations();
}

/// #524: OpenRouter's zero-retention routing does not cover plugins,
/// server tools or presets, so requests that ask for them are refused
/// before anything goes upstream; function tools (what OpenClaw and Hermes
/// send) and empty or null fields still pass. A field named like one the
/// proxy guards but in another case is refused too.
#[tokio::test]
async fn plugins_server_tools_and_presets_are_refused() {
    let fake = fake_upstream(Behaviour {
        tokens: 3,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, _ev) = proxy.start_session(params(spend("1"))).unwrap();
    let secret = session.secret().expose().to_owned();
    let with = |k: &str, v: Value| {
        let mut b = chat_body(false);
        b[k] = v;
        b
    };
    let function = json!({"type": "function", "function": {"name": "read_file",
        "description": "Read a file", "parameters": {"type": "object", "properties": {}}}});
    for body in [
        with("plugins", json!([{"id": "web"}])),
        with("plugins", json!({"id": "web"})),
        with("web_search_options", json!({})),
        with("preset", json!("@preset/mine")),
        with("model", json!(format!("{MODEL}@preset/mine"))),
        with("model", json!("@preset/mine")),
        with("model", json!(format!("{MODEL}:online"))),
        with(
            "tools",
            json!([function.clone(), {"type": "openrouter:web_search"}]),
        ),
        with("tools", json!([{"type": "openrouter:datetime"}])),
        with(
            "tools",
            json!([{"type": "custom", "custom": {"name": "x"}}]),
        ),
        with("tools", json!([{"function": {"name": "untyped"}}])),
        with("Provider", json!({"zdr": false})),
        with("PLUGINS", json!([{"id": "web"}])),
        with("Tools", json!([{"type": "openrouter:web_search"}])),
    ] {
        let (s, b) = call(&client(), &proxy.base_url(), Some(&secret), &body).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(error_code(&b), "unsupported_parameter", "{body}");
    }
    let (s, b) = call(
        &client(),
        &proxy.base_url(),
        Some(&secret),
        &with("tools", json!("x")),
    )
    .await;
    assert_eq!(
        (s, error_code(&b).as_str()),
        (StatusCode::BAD_REQUEST, "invalid_request")
    );
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 0);
    for body in [
        with("tools", json!([function.clone()])),
        with("tools", json!([])),
        with("tools", Value::Null),
        with("plugins", json!([])),
        with("plugins", Value::Null),
        with("web_search_options", Value::Null),
        with("preset", Value::Null),
        with("tool_choice", json!("auto")),
    ] {
        let (s, b) = call(&client(), &proxy.base_url(), Some(&secret), &body).await;
        assert_eq!(s, StatusCode::OK, "{body}: {}", String::from_utf8_lossy(&b));
    }
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 8);
}

/// #524: a body with the `provider` key twice reaches upstream with one
/// `provider`, the proxy's, with zero retention forced on.
#[tokio::test]
async fn a_duplicate_provider_key_cannot_weaken_the_privacy_routing() {
    let fake = fake_upstream(Behaviour {
        tokens: 3,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let (session, _ev) = proxy.start_session(params(spend("1"))).unwrap();
    let secret = session.secret().expose().to_owned();
    for raw in [
        format!(
            r#"{{"model":"{MODEL}","messages":[{{"role":"user","content":"hi"}}],"provider":{{"zdr":true}},"provider":{{"zdr":false,"data_collection":"allow"}}}}"#
        ),
        format!(
            r#"{{"model":"{MODEL}","provider":{{"zdr":false,"zdr":false}},"messages":[{{"role":"user","content":"hi"}}],"provider":{{"data_collection":"allow","data_collection":"allow"}}}}"#
        ),
    ] {
        let req = hyper::Request::post(format!("{}/chat/completions", proxy.base_url()))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {secret}"))
            .body(http_body_util::Full::new(bytes::Bytes::from(raw.clone())))
            .unwrap();
        let resp = client().request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{raw}");
        let sent = fake.state.last_body();
        assert_eq!(sent["provider"]["zdr"], json!(true), "{raw}");
        assert_eq!(sent["provider"]["data_collection"], json!("deny"), "{raw}");
    }
}

/// #524: a model the model list does not have (no list price) is refused
/// as not listed, with advice to pick a listed model, not as "OpenRouter
/// unreachable"; the zero-retention list is not even fetched.
#[tokio::test]
async fn a_model_not_in_the_model_list_is_refused_as_not_listed() {
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = proxy_for(&fake, SLOW).await;
    let e = proxy
        .check_zero_retention("unpriced/model", true)
        .await
        .unwrap_err();
    assert_eq!(
        e,
        ZeroRetentionError::ModelNotListed {
            model: "unpriced/model".into()
        }
    );
    assert_eq!(e.code(), "mode2_model_not_listed");
    assert_eq!(e.params(), json!({"model": "unpriced/model"}));
    assert!(e.to_string().contains("a model OpenRouter lists"), "{e}");
    assert!(!e.to_string().contains("reached"), "{e}");
    assert!(fake.state.zdr_fetches.lock().unwrap().is_empty());
}

/// #524: the model check reads OpenRouter's public zero-retention list
/// (no key sent): a listed model at its price passes, an unlisted one is
/// refused with a code, and a list that can't be had is `unknown`.
#[tokio::test]
async fn the_zero_retention_check_reads_the_public_list() {
    let fake = fake_upstream(Behaviour::default()).await;
    // A loaded runner's loopback is never this slow.
    let roomy = |base: String| ProxyConfig {
        upstream_base_url: base,
        price_fetch_timeout: Duration::from_secs(30),
        prices: PriceSource::Fixed(
            [MODEL, "other/model"]
                .into_iter()
                .map(|m| {
                    (
                        m.to_owned(),
                        batonly_proxy::ModelPrice {
                            input_per_token: IN_PICO,
                            output_per_token: OUT_PICO,
                            per_request: 0,
                            max_completion_tokens: None,
                        },
                    )
                })
                .collect(),
        ),
        ..test_config(&fake, SLOW)
    };
    let proxy = Proxy::bind(roomy(fake.base_url())).await.unwrap();
    assert_eq!(proxy.check_zero_retention(MODEL, true).await, Ok(()));
    let e = proxy
        .check_zero_retention("other/model", true)
        .await
        .unwrap_err();
    assert_eq!(
        e,
        ZeroRetentionError::NoEndpoint {
            model: "other/model".into(),
            cancelling_only: false,
        }
    );
    assert_eq!(e.code(), "mode2_model_without_zero_retention");
    assert_eq!(
        e.params(),
        json!({"model": "other/model", "cancelling_only": false})
    );
    // Only dearer, Safety Retention or down endpoints: refused too.
    for entry in [
        json!({"model_id": MODEL, "tag": "azure", "safety_retention": false, "pricing": {"prompt": "0.000000165", "completion": "0.00000066"}}),
        json!({"model_id": MODEL, "tag": "google-vertex/global", "safety_retention": true}),
        json!({"model_id": MODEL, "tag": "azure", "status": -2, "safety_retention": false}),
    ] {
        fake.state
            .set(|b| b.zdr_list = (200, json!({ "data": [entry.clone()] })));
        assert!(
            matches!(
                proxy.check_zero_retention(MODEL, true).await,
                Err(ZeroRetentionError::NoEndpoint { .. })
            ),
            "{entry}"
        );
    }
    for (status, body) in [
        (500, json!({"error": "down"})),
        (200, json!({"unexpected": true})),
        (200, json!({"data": []})),
        // No `safety_retention` field anywhere (renamed?): unknown, not a
        // pass that might count Safety Retention endpoints.
        (200, json!({"data": [{"model_id": MODEL, "tag": "azure"}]})),
    ] {
        fake.state.set(|b| b.zdr_list = (status, body.clone()));
        let e = proxy.check_zero_retention(MODEL, true).await.unwrap_err();
        assert!(matches!(e, ZeroRetentionError::Unknown { .. }), "{body}");
        assert_eq!(e.code(), "mode2_zero_retention_unknown");
    }
    // Larger than 8 MiB: unknown, not read to the end.
    fake.state.set(|b| {
        b.zdr_list = (
            200,
            json!({"data": [{"model_id": MODEL, "pad": "x".repeat(9 << 20)}]}),
        );
    });
    let e = proxy.check_zero_retention(MODEL, true).await.unwrap_err();
    assert!(e.to_string().contains("larger than 8 MiB"), "{e}");
    // Public: no key ever goes with it.
    let fetches = fake.state.zdr_fetches.lock().unwrap().clone();
    assert_eq!(fetches.len(), 10);
    assert!(fetches.iter().all(String::is_empty), "{fetches:?}");
    proxy.shutdown().await;

    // An unreachable upstream is `unknown` too.
    let gone = Proxy::bind(roomy("http://127.0.0.1:9/v1".into()))
        .await
        .unwrap();
    assert!(matches!(
        gone.check_zero_retention(MODEL, true).await,
        Err(ZeroRetentionError::Unknown { .. })
    ));

    // A fixed set answers without any fetch.
    let fixed = Proxy::bind(ProxyConfig {
        zero_retention: ZeroRetentionSource::Fixed([MODEL.to_owned()].into()),
        ..test_config(&fake, SLOW)
    })
    .await
    .unwrap();
    assert_eq!(fixed.check_zero_retention(MODEL, true).await, Ok(()));
    assert!(matches!(
        fixed.check_zero_retention("other/model", true).await,
        Err(ZeroRetentionError::NoEndpoint { .. })
    ));
    assert_eq!(fake.state.zdr_fetches.lock().unwrap().len(), 10);
}

/// #524: a list that does not answer in time, or model prices that can't
/// be fetched, are `unknown`; nothing waits past the fetch timeout.
#[tokio::test]
async fn a_slow_list_or_missing_model_prices_are_unknown() {
    let fake = fake_upstream(Behaviour {
        zdr_hang: true,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let e = backstop("the check", proxy.check_zero_retention(MODEL, true))
        .await
        .unwrap_err();
    assert!(e.to_string().contains("did not answer in time"), "{e}");
    // `/models` unavailable: no list price, so unknown before the list is
    // asked for.
    fake.state.set(|b| {
        b.zdr_hang = false;
        b.models_down = true;
    });
    let live_prices = Proxy::bind(ProxyConfig {
        prices: PriceSource::OpenRouter,
        ..test_config(&fake, SLOW)
    })
    .await
    .unwrap();
    let before = fake.state.zdr_fetches.lock().unwrap().len();
    let e = live_prices
        .check_zero_retention(MODEL, true)
        .await
        .unwrap_err();
    assert!(matches!(e, ZeroRetentionError::Unknown { .. }), "{e}");
    assert!(
        e.to_string().contains("model list could not be fetched"),
        "{e}"
    );
    assert_eq!(fake.state.zdr_fetches.lock().unwrap().len(), before);
    // Back up: it passes.
    fake.state.set(|b| b.models_down = false);
    assert_eq!(live_prices.check_zero_retention(MODEL, true).await, Ok(()));
}

/// #524: when the model's only entry in the list can't be read (and
/// another entry can), it might be usable: unknown, not a definitive
/// "no endpoint".
#[tokio::test]
async fn an_unreadable_entry_for_the_model_is_unknown_not_none() {
    let fake = fake_upstream(Behaviour {
        zdr_list: (
            200,
            json!({"data": [
                {"model_id": MODEL, "tag": "azure", "status": "up", "safety_retention": false},
                {"model_id": "zz/other", "tag": "azure", "safety_retention": false},
            ]}),
        ),
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let e = proxy.check_zero_retention(MODEL, true).await.unwrap_err();
    assert!(matches!(e, ZeroRetentionError::Unknown { .. }), "{e}");
    assert!(e.to_string().contains("could not be read"), "{e}");
    // Readable, with the field: it passes.
    fake.state.set(|b| {
        b.zdr_list = (
            200,
            json!({"data": [{"model_id": MODEL, "tag": "azure", "safety_retention": false}]}),
        );
    });
    assert_eq!(proxy.check_zero_retention(MODEL, true).await, Ok(()));
}

/// #757: a model whose zero-retention endpoints take no tools is refused
/// with its own reason; one with a tool-capable endpoint passes; one with
/// no zero-retention endpoint keeps the old refusal.
#[tokio::test]
async fn the_check_needs_a_zero_retention_endpoint_with_tools() {
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = proxy_for(&fake, SLOW).await;
    let entry = |params: Value| {
        json!({"model_id": MODEL, "tag": "azure", "safety_retention": false,
               "supported_parameters": params})
    };
    fake.state.set(|b| {
        b.zdr_list = (
            200,
            json!({"data": [entry(json!(["temperature", "tools", "tool_choice"]))]}),
        );
    });
    assert_eq!(proxy.check_zero_retention(MODEL, true).await, Ok(()));
    fake.state.set(|b| {
        b.zdr_list = (
            200,
            json!({"data": [entry(json!(["temperature", "seed"]))]}),
        );
    });
    let e = proxy.check_zero_retention(MODEL, true).await.unwrap_err();
    assert_eq!(
        e,
        ZeroRetentionError::NoToolEndpoint {
            model: MODEL.into(),
            cancelling_only: false,
        }
    );
    assert_eq!(e.code(), "mode2_model_without_zero_retention");
    assert!(e.to_string().contains("tool calling"), "{e}");
    fake.state.set(|b| {
        b.zdr_list = (
            200,
            json!({"data": [{"model_id": "zz/other", "safety_retention": false}]}),
        );
    });
    assert!(matches!(
        proxy.check_zero_retention(MODEL, true).await,
        Err(ZeroRetentionError::NoEndpoint { .. })
    ));
}

/// #757: tool support is asked for only with `tools_needed`; an unreadable
/// entry for the model that could hold the tools makes it unknown, not a
/// refusal for want of them.
#[tokio::test]
async fn tool_support_is_asked_for_only_when_tools_are_needed() {
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = proxy_for(&fake, SLOW).await;
    fake.state.set(|b| {
        b.zdr_list = (
            200,
            json!({"data": [{"model_id": MODEL, "tag": "azure", "safety_retention": false,
                             "supported_parameters": ["seed"]}]}),
        );
    });
    assert_eq!(proxy.check_zero_retention(MODEL, false).await, Ok(()));
    assert!(matches!(
        proxy.check_zero_retention(MODEL, true).await,
        Err(ZeroRetentionError::NoToolEndpoint { .. })
    ));
    fake.state.set(|b| {
        b.zdr_list = (
            200,
            json!({"data": [
                {"model_id": MODEL, "tag": "azure", "safety_retention": false,
                 "supported_parameters": ["seed"]},
                {"model_id": MODEL, "tag": "x", "status": "up", "safety_retention": false},
            ]}),
        );
    });
    let e = proxy.check_zero_retention(MODEL, true).await.unwrap_err();
    assert!(matches!(e, ZeroRetentionError::Unknown { .. }), "{e}");
    assert_eq!(proxy.check_zero_retention(MODEL, false).await, Ok(()));
}

/// #524: a `/models` answer with no priced model (`{}`, an empty `data`,
/// entries that can't be read) is no price table: the model reads as
/// unknown, not as not listed (which would refuse every revision and keep
/// the connector from starting), and the answer is not cached.
#[tokio::test]
async fn a_model_list_with_no_priced_model_is_unknown_and_not_kept() {
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = Proxy::bind(ProxyConfig {
        prices: PriceSource::OpenRouter,
        ..test_config(&fake, SLOW)
    })
    .await
    .unwrap();
    for body in [
        json!({}),
        json!({"data": []}),
        json!({"data": "x"}),
        json!({"data": [{"id": MODEL}, {"id": "other/model", "pricing": {"prompt": "-1", "completion": "-1"}}]}),
    ] {
        fake.state.set(|b| b.models_body = Some(body.clone()));
        let before = fake.state.model_fetches.load(Ordering::SeqCst);
        let e = proxy.check_zero_retention(MODEL, true).await.unwrap_err();
        assert!(
            matches!(e, ZeroRetentionError::Unknown { .. }),
            "{body}: {e}"
        );
        assert!(
            e.to_string().contains("model list could not be fetched"),
            "{body}: {e}"
        );
        // Not cached: the next check asks again.
        let _ = proxy.check_zero_retention(MODEL, true).await;
        assert_eq!(
            fake.state.model_fetches.load(Ordering::SeqCst),
            before + 2,
            "{body}"
        );
    }
    // A real list again: it passes, and is kept.
    fake.state.set(|b| b.models_body = None);
    assert_eq!(proxy.check_zero_retention(MODEL, true).await, Ok(()));
    let fetched = fake.state.model_fetches.load(Ordering::SeqCst);
    // A list that does not list the model is still `not listed`.
    assert_eq!(
        proxy.check_zero_retention("other/model", true).await,
        Err(ZeroRetentionError::ModelNotListed {
            model: "other/model".into()
        })
    );
    assert_eq!(fake.state.model_fetches.load(Ordering::SeqCst), fetched);
}

/// #524: under `cancel_routing = "require"` only cancelling providers'
/// endpoints count; the refusal says so.
#[tokio::test]
async fn require_routing_counts_only_cancelling_providers_zero_retention_endpoints() {
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = Proxy::bind(ProxyConfig {
        cancel_routing: CancelRouting::Require,
        ..test_config(&fake, SLOW)
    })
    .await
    .unwrap();
    assert_eq!(
        proxy.check_zero_retention(MODEL, true).await,
        Ok(()),
        "azure cancels"
    );
    fake.state.set(|b| {
        b.zdr_list = (
            200,
            json!({"data": [{"model_id": MODEL, "tag": "amazon-bedrock/us", "provider_name": "Amazon Bedrock", "safety_retention": false}]}),
        );
    });
    let e = proxy.check_zero_retention(MODEL, true).await.unwrap_err();
    assert_eq!(
        e,
        ZeroRetentionError::NoEndpoint {
            model: MODEL.into(),
            cancelling_only: true
        }
    );
    assert!(e.to_string().contains("cancel_routing"), "{e}");
    // The same list passes under `prefer`.
    let prefer = proxy_for(&fake, SLOW).await;
    assert_eq!(prefer.check_zero_retention(MODEL, true).await, Ok(()));
}

/// #524: a list fetched once is used for `zero_retention_ttl`; a failed
/// fetch is not kept.
#[tokio::test]
async fn the_zero_retention_list_is_kept_for_a_while() {
    let fake = fake_upstream(Behaviour {
        zdr_list: (503, json!({})),
        ..Behaviour::default()
    })
    .await;
    let proxy = Proxy::bind(ProxyConfig {
        zero_retention_ttl: Duration::from_secs(600),
        ..test_config(&fake, SLOW)
    })
    .await
    .unwrap();
    let fetches = || fake.state.zdr_fetches.lock().unwrap().len();
    assert!(proxy.check_zero_retention(MODEL, true).await.is_err());
    assert!(proxy.check_zero_retention(MODEL, true).await.is_err());
    assert_eq!(fetches(), 2, "failures are not kept");
    fake.state
        .set(|b| b.zdr_list = Behaviour::default().zdr_list);
    assert_eq!(proxy.check_zero_retention(MODEL, true).await, Ok(()));
    // The list goes away: the kept one still answers.
    fake.state.set(|b| b.zdr_list = (503, json!({})));
    assert_eq!(proxy.check_zero_retention(MODEL, true).await, Ok(()));
    assert_eq!(fetches(), 3);
}

/// #524: `task_ended` is true only when the BYOK call itself ended the
/// session: a session already stopped when the generation record shows
/// BYOK reports it with `task_ended: false`.
#[tokio::test]
async fn task_ended_is_set_only_when_byok_ended_the_session() {
    let fake = fake_upstream(Behaviour {
        tokens: 3,
        byok_attempt: true,
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, SLOW).await;
    let mut p = params(spend("1"));
    p.end_on_byok = true;
    let (session, mut events) = proxy.start_session(p).unwrap();
    let secret = session.secret().expose().to_owned();
    fake.state.hold_generations();
    let (s, _) = call(
        &client(),
        &proxy.base_url(),
        Some(&secret),
        &chat_body(false),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    // Stopped while the lookup waits; the record then shows the attempt.
    let stop = tokio::spawn(async move { session.stop(None).await });
    // The session is ending once a call is refused (one admitted before
    // that is counted too).
    for _ in 0..100 {
        let (s, b) = call(
            &client(),
            &proxy.base_url(),
            Some(&secret),
            &chat_body(false),
        )
        .await;
        if s == StatusCode::FORBIDDEN {
            assert_eq!(error_code(&b), "task_ended");
            break;
        }
        assert_eq!(s, StatusCode::OK);
    }
    let calls = u64::try_from(fake.state.requests.load(Ordering::SeqCst)).unwrap();
    fake.state.release_generations();
    backstop("the final record", stop).await.unwrap();
    let all = drain(&mut events);
    assert_eq!(ends(&all), vec![]);
    assert_eq!(
        privacy(&all),
        vec![
            byok_first(ByokSource::Generation, false),
            byok_seen(calls, ByokSource::Generation, false)
        ]
    );
}

/// M2-06: a request that does not fit in what is left of the spend cap is
/// refused 413 `request_over_cap` and the session goes on; a turn that
/// ends with no call charged since ends `cap_spend` (also when the agent
/// reports it done), one with a call charged since does not. Only when
/// not even the smallest call at the configured model's price fits does
/// admission end the session, and never at a price the request chose.
#[tokio::test]
async fn a_request_over_the_cap_is_refused_and_ends_the_turn_on_the_cap() {
    let fake = fake_upstream(Behaviour::default()).await;
    let proxy = proxy_for(&fake, SLOW).await;
    let client = client();
    let base = proxy.base_url();
    let huge = {
        let mut b = chat_body(false);
        b["n"] = json!(1_000_000_000_u64);
        b
    };
    let start = |task: &str, cap: &str, model: Option<&str>| {
        let mut p = params(spend(cap));
        p.task.task_id = task.into();
        p.model = model.map(str::to_owned);
        proxy.start_session(p).unwrap()
    };

    // A refusal (n > 1 here), then the turn ends: on the cap.
    let (session, mut events) = start("tsk_a", "0.50", Some(MODEL));
    let secret = session.secret().expose().to_owned();
    let (status, body) = call(&client, &base, Some(&secret), &huge).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body:?}");
    assert_eq!(error_code(&body), "request_over_cap");
    assert_eq!(session.cap_hit(), None, "the session goes on");
    assert_eq!(fake.state.requests.load(Ordering::SeqCst), 0);
    let rec = session.complete().await;
    assert_eq!(rec.document["cap_hit"], "cap_spend");
    verify(&rec);
    assert_eq!(cap_hits(&drain(&mut events)), Vec::<Reason>::new());
    drop(session);

    // A refusal, then a call charged: the turn completes.
    let (session, _events) = start("tsk_b", "0.50", Some(MODEL));
    let secret = session.secret().expose().to_owned();
    let (status, _) = call(&client, &base, Some(&secret), &huge).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let (status, _) = call(&client, &base, Some(&secret), &chat_body(false)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!session.refused_over_cap());
    let rec = session.complete().await;
    assert_eq!(rec.document["cap_hit"], Value::Null);
    drop(session);

    // Not even the smallest call fits at the configured model's price:
    // admission ends the session, as before.
    let (session, mut events) = start("tsk_c", "0.00001", Some(MODEL));
    let secret = session.secret().expose().to_owned();
    let (status, body) = call(&client, &base, Some(&secret), &chat_body(false)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body:?}");
    assert_eq!(error_code(&body), "cap_spend");
    assert_eq!(cap_hits(&drain(&mut events)), vec![Reason::CapSpend]);
    drop(session);

    // No configured model: no end at admission (no price of the request's
    // choosing decides it), and the turn still ends on the cap.
    let (session, mut events) = start("tsk_d", "0.00001", None);
    let secret = session.secret().expose().to_owned();
    let (status, _) = call(&client, &base, Some(&secret), &chat_body(false)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(cap_hits(&drain(&mut events)), Vec::<Reason>::new());
    let rec = session.complete().await;
    assert_eq!(rec.document["cap_hit"], "cap_spend");
}
