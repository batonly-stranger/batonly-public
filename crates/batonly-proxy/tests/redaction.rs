//! A's key and the per-task secret never appear in tracing output, at any
//! level, from this crate or its HTTP stack. Its own test binary, because it
//! installs a global subscriber.

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use http_body_util::BodyExt as _;
use serde_json::json;

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_and_secret_never_reach_logs() {
    let capture = Capture::default();
    let writer = capture.clone();
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .init();

    let fake = fake_upstream(Behaviour {
        tokens: 20,
        delay: Duration::from_millis(1),
        ..Behaviour::default()
    })
    .await;
    let proxy = proxy_for(&fake, Duration::from_millis(50)).await;
    let p = params(spend("0.0005"));
    assert!(!format!("{p:?}").contains(KEY), "Debug of SessionParams");
    let (session, _events) = proxy.start_session(p).unwrap();
    let secret = session.secret().expose().to_owned();
    assert!(!format!("{session:?} {:?}", session.secret()).contains(&secret));
    let client = client();
    let base = proxy.base_url();

    // Streaming, non-streaming, a wrong secret, a stream cut off by stop,
    // then an upstream key error and the spend cap.
    call(&client, &base, Some(&secret), &chat_body(true)).await;
    call(&client, &base, Some(&secret), &chat_body(false)).await;
    call(&client, &base, Some("wrong-secret"), &chat_body(false)).await;
    let mut big = chat_body(true);
    big["max_tokens"] = json!(100_000);
    call(&client, &base, Some(&secret), &big).await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    fake.state.set(|b| {
        b.error = Some((
            401,
            r#"{"error":{"message":"User not found.","code":401}}"#.into(),
        ));
    });
    call(&client, &base, Some(&secret), &chat_body(true)).await;
    session.stop(None).await;

    let (session, _events) = proxy.start_session(params(spend("0.0005"))).unwrap();
    let secret2 = session.secret().expose().to_owned();
    fake.state.set(|b| {
        b.error = None;
        b.tokens = 100_000;
        b.delay = Duration::from_millis(2);
    });
    let resp = send(&client, &base, Some(&secret2), &chat_body(true)).await;
    let mut body = resp.into_body();
    body.frame().await.unwrap().unwrap();
    session.stop(None).await;
    drop(body);
    proxy.shutdown().await;

    let logs = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(
        logs.contains("admitted upstream request"),
        "tracing was captured"
    );
    assert!(logs.contains("upstream refused the key"));
    for needle in [
        KEY,
        "0123456789abcdef-TEST-KEY",
        &secret,
        &secret2,
        &secret[5..],
    ] {
        assert!(!logs.contains(needle), "{needle:?} leaked into logs");
    }
}
