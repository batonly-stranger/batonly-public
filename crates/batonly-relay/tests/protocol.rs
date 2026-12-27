//! Protocol tests against an in-process relay ([relay.md](../../../docs/protocol/relay.md)).

#![allow(
    clippy::assert_is_empty,
    clippy::match_wildcard_for_single_variants,
    clippy::match_same_arms
)]

mod common;

use std::time::Duration;

use batonly_core::crypto::{DeviceKey, EncKeyRing};
use batonly_core::envelope::{
    ErrorCode as EnvelopeError, OpenContext, Opened, ReceiverState, Rejected, SealParams,
    new_envelope_id, no_provisional, open, seal,
};
use batonly_core::types::{DeviceId, Timestamp, b64u_encode};
use batonly_relay::mailbox::ACKED_DEDUP_KEEP_MS;
use batonly_relay_client::client::{self, Client, ClientError, Event, Options};
use batonly_relay_client::frames::{ErrorCode, Mode, ReceiptState, close};
use common::{Relay, envelope, envelope_with, id_of, key, test_config, until, uuid7};
use serde_json::{Value, json};

const T: Duration = Duration::from_secs(5);

async fn next(c: &mut Client) -> Event {
    tokio::time::timeout(T, c.next_event())
        .await
        .expect("an event arrives")
        .expect("event")
}

async fn no_event(c: &mut Client) {
    assert!(
        tokio::time::timeout(Duration::from_millis(200), c.next_event())
            .await
            .is_err(),
        "no event expected"
    );
}

fn code(r: Result<impl std::fmt::Debug, ClientError>) -> ErrorCode {
    match r {
        Err(e) => e
            .code()
            .unwrap_or_else(|| panic!("not a relay error: {e:?}")),
        Ok(v) => panic!("expected an error, got {v:?}"),
    }
}

fn deliver(e: Event) -> client::Delivered {
    match e {
        Event::Deliver(d) => d,
        other => panic!("expected deliver, got {other:?}"),
    }
}

fn h_id(env: &Value) -> String {
    env["h"]["id"].as_str().unwrap().to_owned()
}

/// A and B paired both ways.
async fn paired(relay: &Relay, mode_b: Mode) -> (Client, Client) {
    let (ka, kb) = (key("A"), key("B"));
    let mut a = relay.connect(&ka, Mode::Push).await;
    let mut b = relay.connect(&kb, mode_b).await;
    a.peers_allow(&id_of(&kb)).await.unwrap();
    b.peers_allow(&id_of(&ka)).await.unwrap();
    (a, b)
}

// ---------- auth ----------

#[tokio::test]
async fn hello_advertises_limits_and_auth_succeeds() {
    let relay = Relay::start().await;
    let (_raw, hello) = client::connect_raw(&relay.url()).await.unwrap();
    assert_eq!(hello.v, 1);
    assert_eq!(hello.versions, vec![1]);
    assert_eq!(hello.relay_id, "127.0.0.1");
    assert_eq!(
        batonly_core::types::b64u_decode(&hello.nonce)
            .unwrap()
            .len(),
        32
    );
    assert_eq!(hello.limits.max_frame, 393_216);
    assert_eq!(hello.limits.max_ttl, 1_209_600);
    assert_eq!(hello.limits.push_per_min, 60);
    assert_eq!(hello.limits.mailbox_items, 5000);
    let (c, ok) = Client::connect(&relay.url(), &key("A"), &relay.opts(Mode::Push))
        .await
        .unwrap();
    assert_eq!(ok.queued, 0);
    assert!(!ok.session.is_empty());
    assert_eq!(c.device(), &id_of(&key("A")));
}

async fn auth_raw(relay: &Relay, mutate: impl FnOnce(&mut Value, &str)) -> (Value, Option<u16>) {
    let (mut raw, hello) = client::connect_raw(&relay.url()).await.unwrap();
    let auth = client::auth_frame(
        &key("A"),
        &hello.nonce,
        "127.0.0.1",
        &relay.opts(Mode::Push),
    );
    let mut v = serde_json::to_value(&auth).unwrap();
    v["op"] = json!("auth");
    v["rid"] = json!("1");
    mutate(&mut v, &hello.nonce);
    raw.send_text(v.to_string()).await.unwrap();
    let answer = raw.recv_json().await.unwrap();
    (answer, raw.closed().await)
}

#[tokio::test]
async fn auth_failures_close_4001() {
    let relay = Relay::start().await;
    // Signature by another key.
    let (ans, code) = auth_raw(&relay, |v, nonce| {
        let other = client::auth_frame(
            &key("B"),
            nonce,
            "127.0.0.1",
            &Options {
                ts: v["ts"].as_i64(),
                ..Options::default()
            },
        );
        v["sig"] = json!(other.sig);
    })
    .await;
    assert_eq!(ans["code"], "relay.auth_failed");
    assert_eq!(ans["rid"], "1");
    assert_eq!(code, Some(close::AUTH_FAILED));

    // Signed for another relay (replay across relays).
    let (ans, code) = auth_raw(&relay, |v, nonce| {
        let other = client::auth_frame(
            &key("A"),
            nonce,
            "relay.elsewhere",
            &Options {
                ts: v["ts"].as_i64(),
                ..Options::default()
            },
        );
        v["sig"] = json!(other.sig);
    })
    .await;
    assert_eq!(ans["code"], "relay.auth_failed");
    assert_eq!(code, Some(close::AUTH_FAILED));

    // Signed over a different nonce.
    let (ans, _) = auth_raw(&relay, |v, _| {
        let other = client::auth_frame(
            &key("A"),
            &b64u_encode([7u8; 32]),
            "127.0.0.1",
            &Options {
                ts: v["ts"].as_i64(),
                ..Options::default()
            },
        );
        v["sig"] = json!(other.sig);
    })
    .await;
    assert_eq!(ans["code"], "relay.auth_failed");

    // Clock more than 5 minutes off (re-signed, so only ts is wrong).
    let ts = relay.now() - 5 * 60 * 1000 - 1;
    let (ans, _) = auth_raw(&relay, |v, nonce| {
        let a = client::auth_frame(
            &key("A"),
            nonce,
            "127.0.0.1",
            &Options {
                ts: Some(ts),
                ..Options::default()
            },
        );
        v["ts"] = json!(ts);
        v["sig"] = json!(a.sig);
    })
    .await;
    assert_eq!(ans["code"], "relay.auth_failed");

    // No common version.
    let (ans, code) = auth_raw(&relay, |v, _| v["versions"] = json!([2])).await;
    assert_eq!(ans["code"], "relay.unsupported_version");
    assert_eq!(code, Some(close::NO_COMMON_VERSION));

    // Client::connect surfaces the error.
    let opts = Options {
        relay_id: Some("relay.elsewhere".into()),
        ..relay.opts(Mode::Push)
    };
    let r = Client::connect(&relay.url(), &key("A"), &opts).await;
    assert_eq!(code_of_connect(r), ErrorCode::AuthFailed);
}

fn code_of_connect<T: std::fmt::Debug>(r: Result<T, ClientError>) -> ErrorCode {
    code(r)
}

#[tokio::test]
async fn requests_before_auth_are_unauthenticated_and_auth_times_out() {
    let mut cfg = test_config();
    cfg.timeouts.auth_ms = 300;
    let relay = Relay::with_config(cfg).await;
    let (mut raw, _) = client::connect_raw(&relay.url()).await.unwrap();
    raw.send_text(r#"{"op":"peers.list","rid":"x"}"#.into())
        .await
        .unwrap();
    let ans = raw.recv_json().await.unwrap();
    assert_eq!(ans["op"], "err");
    assert_eq!(ans["code"], "relay.unauthenticated");
    assert_eq!(raw.closed().await, Some(close::AUTH_FAILED));
}

#[tokio::test]
async fn subprotocol_is_required() {
    let relay = Relay::start().await;
    let r = tokio_tungstenite::connect_async(relay.url()).await;
    assert!(r.is_err(), "upgrade without batonly.relay.v1 must fail");
}

#[tokio::test]
async fn malformed_frames() {
    let relay = Relay::start().await;
    // Not JSON: close 4000.
    let (mut raw, _) = client::connect_raw(&relay.url()).await.unwrap();
    raw.send_text("not json".into()).await.unwrap();
    assert_eq!(raw.closed().await, Some(close::MALFORMED));
    // Binary: close 4000.
    let (mut raw, _) = client::connect_raw(&relay.url()).await.unwrap();
    raw.send_binary(vec![1, 2, 3]).await.unwrap();
    assert_eq!(raw.closed().await, Some(close::MALFORMED));
    // Unknown op and missing fields after auth: bad_request, connection stays.
    let mut c = relay.connect(&key("A"), Mode::Push).await;
    assert_eq!(
        code(c.request("teleport", &json!({})).await),
        ErrorCode::BadRequest
    );
    assert_eq!(
        code(c.request("ack", &json!({})).await),
        ErrorCode::BadRequest
    );
    assert_eq!(
        code(c.request("blob.put", &json!({"size": 1})).await),
        ErrorCode::BadRequest
    );
    assert_eq!(
        code(c.request("auth", &json!({})).await),
        ErrorCode::BadRequest
    );
    c.peers_list().await.unwrap();
}

#[tokio::test]
async fn health_endpoint() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let relay = Relay::start().await;
    let mut s = tokio::net::TcpStream::connect(relay.running.local_addr())
        .await
        .unwrap();
    s.write_all(b"GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    assert!(out.ends_with(r#"{"status":"ok"}"#), "{out}");
}

// ---------- push, fetch, ack, receipts ----------

#[tokio::test]
async fn push_fetch_ack_with_receipts() {
    let relay = Relay::start().await;
    let (mut a, mut b) = paired(&relay, Mode::Pull).await;
    let env = envelope(&relay, &key("A"), &id_of(&key("B")));
    let ok = a.push(&env, None).await.unwrap();
    assert_eq!(ok.id, h_id(&env));
    assert!(!ok.duplicate);
    assert_eq!(ok.expires_at, env["h"]["ts"].as_i64().unwrap() + 3_600_000);

    let (items, more) = b.fetch(0, 10).await.unwrap();
    assert!(!more);
    assert_eq!(items.len(), 1);
    assert_eq!(
        items[0].env.as_ref(),
        Some(&env),
        "envelope forwarded unchanged"
    );
    let Event::Receipt { id, to, state } = next(&mut a).await else {
        panic!()
    };
    assert_eq!(
        (id.as_str(), to.as_str(), state),
        (
            ok.id.as_str(),
            id_of(&key("B")).as_str(),
            ReceiptState::Delivered
        )
    );

    // Unacked items come back on the next fetch.
    let (again, _) = b.fetch(0, 10).await.unwrap();
    assert_eq!(again.len(), 1);
    b.ack(&[items[0].cursor, 424_242]).await.unwrap();
    let Event::Receipt { state, .. } = next(&mut a).await else {
        panic!()
    };
    assert_eq!(state, ReceiptState::Acked);
    assert!(b.fetch(0, 10).await.unwrap().0.is_empty());
    // Acking again is not an error.
    b.ack(&[items[0].cursor]).await.unwrap();
}

#[tokio::test]
async fn fetch_paginates_and_validates_limit() {
    let relay = Relay::start().await;
    let (mut a, mut b) = paired(&relay, Mode::Pull).await;
    for _ in 0..3 {
        a.push(&envelope(&relay, &key("A"), &id_of(&key("B"))), None)
            .await
            .unwrap();
    }
    let (first, more) = b.fetch(0, 2).await.unwrap();
    assert_eq!(first.len(), 2);
    assert!(more);
    let (rest, more) = b.fetch(first[1].cursor, 2).await.unwrap();
    assert_eq!(rest.len(), 1);
    assert!(!more);
    assert!(first[0].cursor < first[1].cursor && first[1].cursor < rest[0].cursor);
    assert_eq!(code(b.fetch(0, 0).await), ErrorCode::BadRequest);
    assert_eq!(code(b.fetch(0, 101).await), ErrorCode::BadRequest);
}

#[tokio::test]
async fn push_mode_delivers_live_and_respects_window() {
    let relay = Relay::start().await;
    let (ka, kb) = (key("A"), key("B"));
    let mut a = relay.connect(&ka, Mode::Push).await;
    let opts = Options {
        window: 2,
        ..relay.opts(Mode::Push)
    };
    let (mut b, _) = Client::connect(&relay.url(), &kb, &opts).await.unwrap();
    b.peers_allow(&id_of(&ka)).await.unwrap();
    let envs: Vec<Value> = (0..3).map(|_| envelope(&relay, &ka, &id_of(&kb))).collect();
    for e in &envs {
        a.push(e, None).await.unwrap();
    }
    let d1 = deliver(next(&mut b).await);
    let d2 = deliver(next(&mut b).await);
    assert_eq!(d1.env.as_ref(), Some(&envs[0]));
    assert_eq!(d2.env.as_ref(), Some(&envs[1]));
    no_event(&mut b).await; // window of 2 is full
    b.ack(&[d1.cursor]).await.unwrap();
    let d3 = deliver(next(&mut b).await);
    assert_eq!(d3.env.as_ref(), Some(&envs[2]));
}

#[tokio::test]
async fn offline_delivery_on_reconnect() {
    let relay = Relay::start().await;
    let (ka, kb) = (key("A"), key("B"));
    let b = relay.connect(&kb, Mode::Push).await;
    let mut b = b;
    b.peers_allow(&id_of(&ka)).await.unwrap();
    b.close().await;

    let mut a = relay.connect(&ka, Mode::Push).await;
    let envs: Vec<Value> = (0..3).map(|_| envelope(&relay, &ka, &id_of(&kb))).collect();
    for e in &envs {
        a.push(e, None).await.unwrap();
    }
    no_event(&mut a).await; // B offline: no receipts

    let (mut b, queued) = relay.connect_queued(&kb, Mode::Push).await;
    assert_eq!(queued, 3);
    for e in &envs {
        assert_eq!(
            deliver(next(&mut b).await).env.as_ref(),
            Some(e),
            "in arrival order"
        );
    }
    // A was online when B came back: delivered receipts.
    for _ in 0..3 {
        assert!(matches!(
            next(&mut a).await,
            Event::Receipt {
                state: ReceiptState::Delivered,
                ..
            }
        ));
    }
}

#[tokio::test]
async fn unacked_items_are_redelivered_after_reconnect() {
    let relay = Relay::start().await;
    let (mut a, mut b) = paired(&relay, Mode::Push).await;
    let env = envelope(&relay, &key("A"), &id_of(&key("B")));
    a.push(&env, None).await.unwrap();
    let d = deliver(next(&mut b).await);
    b.close().await;
    let mut b = relay.connect(&key("B"), Mode::Push).await;
    let again = deliver(next(&mut b).await);
    assert_eq!(again.cursor, d.cursor);
    b.ack(&[again.cursor]).await.unwrap();
    b.close().await;
    let (_b, queued) = relay.connect_queued(&key("B"), Mode::Push).await;
    assert_eq!(queued, 0);
}

#[tokio::test]
async fn duplicate_push_is_deduplicated() {
    let relay = Relay::start().await;
    let (mut a, mut b) = paired(&relay, Mode::Pull).await;
    let env = envelope(&relay, &key("A"), &id_of(&key("B")));
    let first = a.push(&env, None).await.unwrap();
    let second = a.push(&env, None).await.unwrap();
    assert!(second.duplicate);
    assert_eq!(second.expires_at, first.expires_at);
    let (items, _) = b.fetch(0, 10).await.unwrap();
    assert_eq!(items.len(), 1);
    // Still a duplicate after the recipient acked it.
    b.ack(&[items[0].cursor]).await.unwrap();
    assert!(a.push(&env, None).await.unwrap().duplicate);
    assert!(b.fetch(0, 10).await.unwrap().0.is_empty());
}

/// B's side of envelope.md § Receiving for one delivered envelope: steps 1
/// to 10, against what B has committed so far.
fn open_as(
    me: &DeviceKey,
    keys: &EncKeyRing,
    peer: &DeviceId,
    state: &ReceiverState,
    env: &Value,
    now: i64,
) -> Result<Opened, Rejected> {
    open(
        &serde_json::to_vec(env).unwrap(),
        &OpenContext {
            me: &me.device_id(),
            keys,
            is_paired: &|d| d == peer,
            provisional: &no_provisional,
            state,
            now: Timestamp::from_unix_millis(now),
        },
    )
}

#[tokio::test]
async fn a_repush_after_the_ack_is_a_duplicate_for_an_hour_then_the_recipient_drops_it() {
    // pairing-NEW-3: the relay keeps an acked envelope's de-dup entry an
    // hour, not the rest of its lifetime. A same-ID copy (sealed again with
    // a fresh ts and the rest of the first lifetime) is `duplicate` within
    // that hour; later it is stored again, and the recipient, whose seen
    // set keeps (from, id) until the first lifetime ends, drops it at
    // step 7. The envelopes are really sealed and B opens them as a
    // device does.
    let relay = Relay::start().await;
    let started = Timestamp::from_unix_millis(relay.now());
    let (ka, kb) = (
        DeviceKey::from_seed(&[0xa1; 32]),
        DeviceKey::from_seed(&[0xb2; 32]),
    );
    let (a_id, b_id) = (ka.device_id(), kb.device_id());
    let b_keys = EncKeyRing::generate(&kb, started).unwrap();
    let b_enc_pk = b_keys.current().secret.public_key();
    let mut a = relay.connect(ka.signing_key(), Mode::Push).await;
    let mut b = relay.connect(kb.signing_key(), Mode::Pull).await;
    b.peers_allow(&a_id).await.unwrap();

    let id = new_envelope_id(started).unwrap();
    let ttl = 14 * 24 * 3600;
    let ends = relay.now() + ttl * 1000;
    let payload = json!({"v": 1, "seq": 1, "type": "a2a.event", "body": {"x": 1}});
    let payload = serde_json::to_vec(&payload).unwrap();
    // The payload sealed at `at` under the same ID, ending when the first
    // copy does.
    let sealed_at = |at: i64| {
        let params = SealParams {
            sender: &ka,
            to: &b_id,
            recipient_enc_pk: &b_enc_pk,
            id: id.clone(),
            ts: u64::try_from(at).unwrap(),
            ttl: u64::try_from((ends - at) / 1000).unwrap(),
        };
        seal(&params, &payload).unwrap().to_value()
    };
    let original = sealed_at(relay.now());
    let first = a.push(&original, None).await.unwrap();
    assert!(!first.duplicate);

    // B opens it, commits it (step 11), then acks.
    let mut state = ReceiverState::default();
    let (items, _) = b.fetch(0, 10).await.unwrap();
    assert_eq!(items.len(), 1);
    let delivered = items[0].env.as_ref().unwrap();
    let opened = open_as(&kb, &b_keys, &a_id, &state, delivered, relay.now()).unwrap();
    assert_eq!(opened.header.id, id);
    assert_eq!(opened.payload.kind, "a2a.event");
    state.commit(&opened, started).unwrap();
    b.ack(&[items[0].cursor]).await.unwrap();
    // The sender's own retry (the same bytes, its `ok` lost): `duplicate`.
    assert!(a.push(&original, None).await.unwrap().duplicate);

    // Within the hour after the ack: `duplicate`, nothing stored. The same
    // bytes are refused by the push clock rule by now, before de-dup.
    relay.clock.advance_ms(ACKED_DEDUP_KEEP_MS - 1_000);
    relay.running.sweep().await.unwrap();
    assert_eq!(
        code(a.push(&original, None).await),
        ErrorCode::ClockSkew,
        "h.ts is an hour old"
    );
    let again = a.push(&sealed_at(relay.now()), None).await.unwrap();
    assert!(again.duplicate);
    assert_eq!(again.expires_at, first.expires_at);
    assert!(b.fetch(0, 10).await.unwrap().0.is_empty());

    // After it: stored and delivered once more, and B drops it as a replay.
    relay.clock.advance_ms(1_000);
    relay.running.sweep().await.unwrap();
    let late = a.push(&sealed_at(relay.now()), None).await.unwrap();
    assert!(!late.duplicate);
    assert!(late.expires_at <= first.expires_at);
    let (items, _) = b.fetch(0, 10).await.unwrap();
    assert_eq!(items.len(), 1);
    let delivered = items[0].env.as_ref().unwrap();
    let rejected = open_as(&kb, &b_keys, &a_id, &state, delivered, relay.now()).unwrap_err();
    assert_eq!(rejected.code, EnvelopeError::Replay);
    assert!(rejected.authenticated, "A's own copy, refused as a repeat");
    let h = rejected.header.expect("the header parsed");
    assert_eq!(h.id, id);
    assert!(h.expires_at_ms() <= ends, "never outlives the first copy");
    b.ack(&[items[0].cursor]).await.unwrap();
    // And that copy's own entry answers a further repeat.
    assert!(
        a.push(&sealed_at(relay.now()), None)
            .await
            .unwrap()
            .duplicate
    );
    assert!(b.fetch(0, 10).await.unwrap().0.is_empty());
}

// ---------- TTL ----------

#[tokio::test]
async fn ttl_expiry_leaves_a_durable_notice() {
    let relay = Relay::start().await;
    let (ka, kb) = (key("A"), key("B"));
    let (mut a, mut b) = paired(&relay, Mode::Pull).await;
    let env = envelope_with(&ka, &id_of(&kb), &uuid7(), relay.now(), 60, 272);
    let ok = a.push(&env, None).await.unwrap();
    assert_eq!(ok.expires_at, relay.now() + 60_000);
    a.close().await; // the sender is offline when the envelope expires

    relay.clock.advance_ms(59_000);
    relay.running.sweep().await.unwrap();
    // fetch reads the relay clock directly, so this is still there.
    assert_eq!(b.fetch(0, 10).await.unwrap().0.len(), 1);
    relay.clock.advance_ms(1_000);
    relay.running.sweep().await.unwrap();
    assert!(
        b.fetch(0, 10).await.unwrap().0.is_empty(),
        "expired envelope is gone"
    );

    let (mut a, queued) = relay.connect_queued(&ka, Mode::Push).await;
    assert_eq!(queued, 1);
    let d = deliver(next(&mut a).await);
    assert!(d.env.is_none());
    let n = d.notice.unwrap();
    assert_eq!(n.kind, "expired");
    assert_eq!(n.id, h_id(&env));
    assert_eq!(n.to, id_of(&kb).as_str());
    assert_eq!(n.expired_at, ok.expires_at);
    a.ack(&[d.cursor]).await.unwrap();
    a.close().await;
    assert_eq!(relay.connect_queued(&ka, Mode::Push).await.1, 0);
}

#[tokio::test]
async fn online_sender_gets_notice_pushed() {
    let relay = Relay::start().await;
    let (ka, kb) = (key("A"), key("B"));
    let (mut a, _b) = paired(&relay, Mode::Pull).await;
    let env = envelope_with(&ka, &id_of(&kb), &uuid7(), relay.now(), 60, 272);
    a.push(&env, None).await.unwrap();
    relay.clock.advance_ms(60_000);
    relay.running.sweep().await.unwrap();
    let d = deliver(next(&mut a).await);
    assert_eq!(d.notice.unwrap().id, h_id(&env));
}

#[tokio::test]
async fn relay_clamps_ttl_to_its_maximum() {
    let relay = Relay::start().await;
    let (ka, kb) = (key("A"), key("B"));
    let (mut a, _b) = paired(&relay, Mode::Pull).await;
    let env = envelope_with(&ka, &id_of(&kb), &uuid7(), relay.now(), 2_592_000, 272);
    let ok = a.push(&env, None).await.unwrap();
    assert_eq!(ok.expires_at, relay.now() + 1_209_600_000);
}

// ---------- push rules ----------

#[tokio::test]
async fn unpaired_push_is_not_allowed_and_unknown_recipient_looks_the_same() {
    let relay = Relay::start().await;
    let (ka, kb) = (key("A"), key("B"));
    let mut a = relay.connect(&ka, Mode::Push).await;
    let _b = relay.connect(&kb, Mode::Push).await; // B exists but has not allowed A
    let e1 = a
        .push(&envelope(&relay, &ka, &id_of(&kb)), None)
        .await
        .unwrap_err();
    let e2 = a
        .push(&envelope(&relay, &ka, &id_of(&key("nobody"))), None)
        .await
        .unwrap_err();
    let (
        ClientError::Relay {
            code: c1,
            message: m1,
            ..
        },
        ClientError::Relay {
            code: c2,
            message: m2,
            ..
        },
    ) = (e1, e2)
    else {
        panic!("relay errors expected")
    };
    assert_eq!(c1, ErrorCode::NotAllowed);
    assert_eq!((c1, m1), (c2, m2), "indistinguishable");
    // A allowing B does not let A push to B.
    a.peers_allow(&id_of(&kb)).await.unwrap();
    assert_eq!(
        code(a.push(&envelope(&relay, &ka, &id_of(&kb)), None).await),
        ErrorCode::NotAllowed
    );
}

#[tokio::test]
async fn header_and_signature_rules() {
    let relay = Relay::start().await;
    let (ka, kb) = (key("A"), key("B"));
    let (mut a, _b) = paired(&relay, Mode::Pull).await;
    let to = id_of(&kb);

    // h.from is someone else (signed by them): forbidden.
    let env = envelope(&relay, &kb, &id_of(&ka));
    assert_eq!(code(a.push(&env, None).await), ErrorCode::Forbidden);

    // Signature broken.
    let mut env = envelope(&relay, &ka, &to);
    env["h"]["ttl"] = json!(7200);
    assert_eq!(code(a.push(&env, None).await), ErrorCode::BadSignature);

    // Unsupported version (shape is otherwise fine).
    let mut env = envelope(&relay, &ka, &to);
    env["h"]["v"] = json!(2);
    assert_eq!(
        code(a.push(&env, None).await),
        ErrorCode::UnsupportedVersion
    );

    // Closed header.
    let mut env = envelope(&relay, &ka, &to);
    env["h"]["task_id"] = json!("tsk_1");
    assert_eq!(code(a.push(&env, None).await), ErrorCode::BadRequest);

    // Clock skew beyond 15 minutes.
    let env = envelope_with(
        &ka,
        &to,
        &uuid7(),
        relay.now() - 15 * 60 * 1000 - 1,
        3600,
        272,
    );
    assert_eq!(code(a.push(&env, None).await), ErrorCode::ClockSkew);
    let env = envelope_with(
        &ka,
        &to,
        &uuid7(),
        relay.now() + 15 * 60 * 1000 - 1,
        3600,
        272,
    );
    a.push(&env, None).await.unwrap();

    // Ciphertext too large, and a whole frame too large.
    let env = envelope_with(&ka, &to, &uuid7(), relay.now(), 3600, 262_145);
    assert_eq!(code(a.push(&env, None).await), ErrorCode::TooLarge);
    let env = envelope_with(&ka, &to, &uuid7(), relay.now(), 3600, 262_144);
    a.push(&env, None).await.unwrap();
    let big = json!({"pad": "x".repeat(393_300)});
    assert_eq!(
        code(a.request("peers.list", &big).await),
        ErrorCode::TooLarge
    );

    // Malformed pair_token.
    let env = envelope(&relay, &ka, &to);
    assert_eq!(
        code(a.push(&env, Some("short")).await),
        ErrorCode::BadRequest
    );
}

// ---------- limits ----------

#[tokio::test]
async fn push_rate_limit() {
    let mut cfg = test_config();
    cfg.limits.push_burst = 3;
    cfg.limits.push_per_min = 60;
    let relay = Relay::with_config(cfg).await;
    let (ka, kb) = (key("A"), key("B"));
    let (mut a, _b) = paired(&relay, Mode::Pull).await;
    for _ in 0..3 {
        a.push(&envelope(&relay, &ka, &id_of(&kb)), None)
            .await
            .unwrap();
    }
    let err = a
        .push(&envelope(&relay, &ka, &id_of(&kb)), None)
        .await
        .unwrap_err();
    let ClientError::Relay {
        code,
        retry_after_ms,
        ..
    } = err
    else {
        panic!()
    };
    assert_eq!(code, ErrorCode::RateLimited);
    assert_eq!(retry_after_ms, Some(1000));
    relay.clock.advance_ms(1000);
    a.push(&envelope(&relay, &ka, &id_of(&kb)), None)
        .await
        .unwrap();
}

#[tokio::test]
async fn push_bytes_rate_limit() {
    let mut cfg = test_config();
    cfg.limits.push_bytes_per_hour = 3000;
    let relay = Relay::with_config(cfg).await;
    let (ka, kb) = (key("A"), key("B"));
    let (mut a, _b) = paired(&relay, Mode::Pull).await;
    a.push(
        &envelope_with(&ka, &id_of(&kb), &uuid7(), relay.now(), 3600, 1024),
        None,
    )
    .await
    .unwrap();
    let err = a
        .push(
            &envelope_with(&ka, &id_of(&kb), &uuid7(), relay.now(), 3600, 1024),
            None,
        )
        .await
        .unwrap_err();
    let ClientError::Relay {
        code,
        retry_after_ms,
        ..
    } = err
    else {
        panic!()
    };
    assert_eq!(code, ErrorCode::RateLimited);
    assert!(retry_after_ms.unwrap() > 0);
}

#[tokio::test]
async fn repeated_rate_limit_violations_close_4008() {
    let mut cfg = test_config();
    cfg.limits.push_burst = 1;
    cfg.limits.push_per_min = 1;
    let relay = Relay::with_config(cfg).await;
    let (ka, kb) = (key("A"), key("B"));
    let (mut a, _b) = paired(&relay, Mode::Pull).await;
    let mut closed = None;
    let mut reset = false;
    for _ in 0..40 {
        match a.push(&envelope(&relay, &ka, &id_of(&kb)), None).await {
            Ok(_) => {}
            Err(ClientError::Relay {
                code: ErrorCode::RateLimited,
                ..
            }) => {}
            Err(ClientError::Closed(c)) => {
                closed = c;
                break;
            }
            // Windows: the relay closes with the client's next push still
            // unread, and the stack answers that with a reset (10054) that
            // can reach the client before the close frame does. The relay
            // did close the connection; only the code is lost (seen once,
            // protocol.rs in a Windows leg).
            Err(ClientError::Ws(tungstenite::Error::Io(e)))
                if cfg!(windows) && e.kind() == std::io::ErrorKind::ConnectionReset =>
            {
                reset = true;
                break;
            }
            Err(e) => panic!("{e:?}"),
        }
    }
    assert!(
        closed == Some(close::RATE_LIMITED) || reset,
        "closed with {closed:?}"
    );
}

#[tokio::test]
async fn mailbox_quota_and_per_sender_share() {
    let mut cfg = test_config();
    cfg.limits.mailbox_items = 4;
    cfg.limits.mailbox_items_per_sender = 2;
    let relay = Relay::with_config(cfg).await;
    let (ka, kb, kc) = (key("A"), key("B"), key("C"));
    let (mut a, mut b) = paired(&relay, Mode::Pull).await;
    let mut c = relay.connect(&kc, Mode::Push).await;
    b.peers_allow(&id_of(&kc)).await.unwrap();

    a.push(&envelope(&relay, &ka, &id_of(&kb)), None)
        .await
        .unwrap();
    a.push(&envelope(&relay, &ka, &id_of(&kb)), None)
        .await
        .unwrap();
    let err = a
        .push(&envelope(&relay, &ka, &id_of(&kb)), None)
        .await
        .unwrap_err();
    let ClientError::Relay {
        code,
        retry_after_ms,
        ..
    } = err
    else {
        panic!()
    };
    assert_eq!(code, ErrorCode::MailboxFull);
    assert!(retry_after_ms.is_some());
    // A cannot fill B's whole mailbox: C still gets in.
    c.push(&envelope(&relay, &kc, &id_of(&kb)), None)
        .await
        .unwrap();
    c.push(&envelope(&relay, &kc, &id_of(&kb)), None)
        .await
        .unwrap();
    // Now the whole mailbox is full.
    b.peers_allow(&id_of(&key("D"))).await.unwrap();
    let mut d = relay.connect(&key("D"), Mode::Push).await;
    assert_eq!(
        code_of(
            d.push(&envelope(&relay, &key("D"), &id_of(&kb)), None)
                .await
        ),
        ErrorCode::MailboxFull
    );
    // Acking makes room.
    let (items, _) = b.fetch(0, 10).await.unwrap();
    b.ack(&[items[0].cursor]).await.unwrap();
    a.push(&envelope(&relay, &ka, &id_of(&kb)), None)
        .await
        .unwrap();
}

fn code_of<T: std::fmt::Debug>(r: Result<T, ClientError>) -> ErrorCode {
    code(r)
}

#[tokio::test]
async fn mailbox_byte_quota() {
    let mut cfg = test_config();
    cfg.limits.mailbox_bytes = 3000;
    cfg.limits.mailbox_bytes_per_sender = 3000;
    let relay = Relay::with_config(cfg).await;
    let (ka, kb) = (key("A"), key("B"));
    let (mut a, _b) = paired(&relay, Mode::Pull).await;
    a.push(
        &envelope_with(&ka, &id_of(&kb), &uuid7(), relay.now(), 3600, 1024),
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        code(
            a.push(
                &envelope_with(&ka, &id_of(&kb), &uuid7(), relay.now(), 3600, 1024),
                None
            )
            .await
        ),
        ErrorCode::MailboxFull
    );
}

#[tokio::test]
async fn new_devices_per_ip_limit() {
    let mut cfg = test_config();
    cfg.limits.new_devices_per_ip_per_hour = 2;
    let relay = Relay::with_config(cfg).await;
    relay.connect(&key("n1"), Mode::Push).await;
    relay.connect(&key("n2"), Mode::Push).await;
    let r = Client::connect(&relay.url(), &key("n3"), &relay.opts(Mode::Push)).await;
    assert_eq!(code(r), ErrorCode::RateLimited);
    // Known devices are not limited.
    relay.connect(&key("n1"), Mode::Push).await;
}

#[tokio::test]
async fn peer_limit_and_list() {
    let mut cfg = test_config();
    cfg.limits.peers = 2;
    let relay = Relay::with_config(cfg).await;
    let mut a = relay.connect(&key("A"), Mode::Push).await;
    a.peers_allow(&id_of(&key("B"))).await.unwrap();
    a.peers_allow(&id_of(&key("C"))).await.unwrap();
    a.peers_allow(&id_of(&key("C"))).await.unwrap();
    assert_eq!(
        code(a.peers_allow(&id_of(&key("D"))).await),
        ErrorCode::BadRequest
    );
    let mut want = vec![
        id_of(&key("B")).as_str().to_owned(),
        id_of(&key("C")).as_str().to_owned(),
    ];
    want.sort();
    assert_eq!(a.peers_list().await.unwrap(), want);
    a.peers_remove(&id_of(&key("B"))).await.unwrap();
    a.peers_remove(&id_of(&key("B"))).await.unwrap();
    assert_eq!(a.peers_list().await.unwrap().len(), 1);
    assert_eq!(
        code(
            a.request("peers.allow", &json!({"device_id": "nope"}))
                .await
        ),
        ErrorCode::BadRequest
    );
}

// ---------- pairing tokens ----------

#[tokio::test]
async fn pairing_token_lets_a_stranger_push_a_few_times() {
    let relay = Relay::start().await;
    let (ka, kb) = (key("A"), key("B"));
    let mut a = relay.connect(&ka, Mode::Push).await; // joiner
    let mut b = relay.connect(&kb, Mode::Pull).await; // inviter
    let token = b64u_encode([9u8; 32]);
    let other = b64u_encode([8u8; 32]);
    b.pair_open(&token, relay.now() + 15 * 60 * 1000, 2)
        .await
        .unwrap();

    assert_eq!(
        code(
            a.push(&envelope(&relay, &ka, &id_of(&kb)), Some(&other))
                .await
        ),
        ErrorCode::NotAllowed
    );
    let first = envelope(&relay, &ka, &id_of(&kb));
    a.push(&first, Some(&token)).await.unwrap();
    // A retry is a duplicate, and spends no use.
    assert!(a.push(&first, Some(&token)).await.unwrap().duplicate);
    a.push(&envelope(&relay, &ka, &id_of(&kb)), Some(&token))
        .await
        .unwrap();
    assert_eq!(
        code(
            a.push(&envelope(&relay, &ka, &id_of(&kb)), Some(&token))
                .await
        ),
        ErrorCode::NotAllowed,
        "used up"
    );
    assert_eq!(b.fetch(0, 10).await.unwrap().0.len(), 2);
    // No receipts to a sender that is only on a pairing token.
    no_event(&mut a).await;

    // Expiry and close.
    let t2 = b64u_encode([10u8; 32]);
    b.pair_open(&t2, relay.now() + 60_000, 5).await.unwrap();
    b.pair_close(&t2).await.unwrap();
    b.pair_close(&t2).await.unwrap();
    assert_eq!(
        code(a.push(&envelope(&relay, &ka, &id_of(&kb)), Some(&t2)).await),
        ErrorCode::NotAllowed
    );
    let t3 = b64u_encode([11u8; 32]);
    b.pair_open(&t3, relay.now() + 60_000, 5).await.unwrap();
    relay.clock.advance_ms(60_000);
    assert_eq!(
        code(a.push(&envelope(&relay, &ka, &id_of(&kb)), Some(&t3)).await),
        ErrorCode::NotAllowed,
        "expired"
    );
}

#[tokio::test]
async fn pair_open_validation_and_rate_limit() {
    let mut cfg = test_config();
    cfg.limits.pair_open_per_hour = 2;
    let relay = Relay::with_config(cfg).await;
    let mut b = relay.connect(&key("B"), Mode::Push).await;
    let t = b64u_encode([1u8; 32]);
    let soon = relay.now() + 60_000;
    assert_eq!(
        code(b.pair_open(&t, relay.now() + 15 * 60 * 1000 + 1, 5).await),
        ErrorCode::BadRequest
    );
    assert_eq!(
        code(b.pair_open(&t, relay.now(), 5).await),
        ErrorCode::BadRequest
    );
    assert_eq!(code(b.pair_open(&t, soon, 0).await), ErrorCode::BadRequest);
    assert_eq!(code(b.pair_open(&t, soon, 6).await), ErrorCode::BadRequest);
    assert_eq!(
        code(b.pair_open("abc", soon, 5).await),
        ErrorCode::BadRequest
    );
    b.pair_open(&t, soon, 5).await.unwrap();
    b.pair_open(&t, soon, 5).await.unwrap();
    assert_eq!(code(b.pair_open(&t, soon, 5).await), ErrorCode::RateLimited);
}

// ---------- invite tokens (Phase 2D, C7) ----------

/// Invite-token limits as the relay checks them (relay.md § pair.open and
/// pair.close; the numbers are invite.md § Values, from
/// `batonly_core::pairing::invite`).
mod invite_limits {
    use batonly_core::pairing::invite;
    pub const AHEAD_MS: i64 = (invite::LIFETIME_SECS + invite::CLOCK_SLACK_SECS) * 1000;
    pub const USES: u32 = invite::TOKEN_USES;
    pub const PER_DEVICE: u32 = invite::TOKENS_PER_DEVICE;
}

/// A relay whose `pair.open` rate limit is out of the way.
async fn invite_relay() -> Relay {
    let mut cfg = test_config();
    cfg.limits.pair_open_per_hour = 1000;
    Relay::with_config(cfg).await
}

/// `pair.open` with any `kind` and limits, as a raw frame.
async fn pair_open_raw(c: &mut Client, body: &Value) -> Result<Value, ClientError> {
    c.request("pair.open", body).await
}

#[tokio::test]
async fn an_invite_token_lives_up_to_a_day_and_ten_uses() {
    let relay = invite_relay().await;
    let mut b = relay.connect(&key("B"), Mode::Push).await;
    let t = |n: u8| b64u_encode([n; 32]);
    let now = relay.now();
    // The limits of its kind: 24 hours and 5 minutes ahead, 1 to 10 uses.
    b.pair_open_invite(&t(1), now + invite_limits::AHEAD_MS, invite_limits::USES)
        .await
        .unwrap();
    b.pair_open_invite(&t(2), now + 1, 1).await.unwrap();
    assert_eq!(
        code(
            b.pair_open_invite(&t(3), now + invite_limits::AHEAD_MS + 1, 10)
                .await
        ),
        ErrorCode::BadRequest,
        "longer than a day and the slack"
    );
    assert_eq!(
        code(b.pair_open_invite(&t(3), now, 10).await),
        ErrorCode::BadRequest,
        "already expired"
    );
    assert_eq!(
        code(b.pair_open_invite(&t(3), now + 60_000, 0).await),
        ErrorCode::BadRequest
    );
    assert_eq!(
        code(
            b.pair_open_invite(&t(3), now + 60_000, invite_limits::USES + 1)
                .await
        ),
        ErrorCode::BadRequest
    );
    // A frame with no kind, as every client before Phase 2D sends, keeps
    // exactly the six-word limits; so does an explicit "pair".
    assert_eq!(
        code(b.pair_open(&t(3), now + 15 * 60 * 1000 + 1, 5).await),
        ErrorCode::BadRequest
    );
    assert_eq!(
        code(b.pair_open(&t(3), now + 60_000, 6).await),
        ErrorCode::BadRequest
    );
    b.pair_open(&t(3), now + 15 * 60 * 1000, 5).await.unwrap();
    let pair = |exp: i64, uses: u32| json!({"kind": "pair", "token": t(4), "expires_at": exp, "max_uses": uses});
    assert_eq!(
        code(pair_open_raw(&mut b, &pair(now + 15 * 60 * 1000 + 1, 5)).await),
        ErrorCode::BadRequest
    );
    assert_eq!(
        code(pair_open_raw(&mut b, &pair(now + 60_000, 6)).await),
        ErrorCode::BadRequest
    );
    pair_open_raw(&mut b, &pair(now + 60_000, 5)).await.unwrap();
    // Any other kind is refused.
    for kind in [json!("Invite"), json!(""), json!(1), json!(null)] {
        let body = json!({"kind": kind, "token": t(5), "expires_at": now + 60_000, "max_uses": 1});
        let r = pair_open_raw(&mut b, &body).await;
        if kind.is_null() {
            // `null` is an absent kind: a six-word token.
            r.unwrap();
        } else {
            assert_eq!(code(r), ErrorCode::BadRequest, "{kind}");
        }
    }
}

#[tokio::test]
async fn a_device_holds_at_most_twenty_live_invite_tokens() {
    let relay = invite_relay().await;
    let (kb, kc) = (key("B"), key("C"));
    let mut b = relay.connect(&kb, Mode::Push).await;
    let tok = |n: u32| {
        let mut k = [7u8; 32];
        k[..4].copy_from_slice(&n.to_be_bytes());
        b64u_encode(k)
    };
    let exp = relay.now() + invite_limits::AHEAD_MS;
    for n in 0..invite_limits::PER_DEVICE {
        b.pair_open_invite(&tok(n), exp, 10).await.unwrap();
    }
    let extra = tok(invite_limits::PER_DEVICE);
    assert_eq!(
        code(b.pair_open_invite(&extra, exp, 10).await),
        ErrorCode::QuotaExceeded
    );
    // Re-opening a token it holds is not one more, and a refusal ends
    // nothing: the connection goes on.
    b.pair_open_invite(&tok(0), exp, 10).await.unwrap();
    // Six-word tokens have no such limit, and another device has its own.
    b.pair_open(&tok(100), relay.now() + 60_000, 5)
        .await
        .unwrap();
    let mut c = relay.connect(&kc, Mode::Push).await;
    c.pair_open_invite(&extra, exp, 10).await.unwrap();
    // The token refused was not opened.
    assert_eq!(
        code(
            c.push(&envelope(&relay, &kc, &id_of(&kb)), Some(&extra))
                .await
        ),
        ErrorCode::NotAllowed
    );
    // Closing one makes room.
    b.pair_close(&tok(3)).await.unwrap();
    b.pair_open_invite(&extra, exp, 10).await.unwrap();
    assert_eq!(
        code(b.pair_open_invite(&tok(200), exp, 10).await),
        ErrorCode::QuotaExceeded
    );
    // So does expiry.
    relay.clock.advance_ms(invite_limits::AHEAD_MS);
    b.pair_open_invite(&tok(200), relay.now() + 60_000, 10)
        .await
        .unwrap();
}

/// The token stays open until it expires: after the first device is let in
/// (the owner allows it), its pushes spend no use; another device can
/// still push on it, one use each, until the ten uses are gone; and at
/// expiry it is gone.
#[tokio::test]
async fn an_invite_token_stays_open_until_it_expires() {
    let relay = invite_relay().await;
    let (kb, kj, kk) = (key("B"), key("J"), key("K"));
    let mut b = relay.connect(&kb, Mode::Pull).await; // owner
    let mut j = relay.connect(&kj, Mode::Push).await; // friend
    let mut k = relay.connect(&kk, Mode::Push).await; // someone else with the link
    let token = b64u_encode([42u8; 32]);
    let exp = relay.now() + invite_limits::AHEAD_MS;
    b.pair_open_invite(&token, exp, invite_limits::USES)
        .await
        .unwrap();
    // The request: one use.
    j.push(&envelope(&relay, &kj, &id_of(&kb)), Some(&token))
        .await
        .unwrap();
    // Admission: the owner allows the friend. Its pushes now use none.
    b.peers_allow(&id_of(&kj)).await.unwrap();
    for _ in 0..12 {
        j.push(&envelope(&relay, &kj, &id_of(&kb)), Some(&token))
            .await
            .unwrap();
    }
    // Hours later another device pushes on the same token: still open,
    // nine uses left.
    relay.clock.advance_ms(12 * 3_600_000);
    for _ in 0..invite_limits::USES - 1 {
        k.push(&envelope(&relay, &kk, &id_of(&kb)), Some(&token))
            .await
            .unwrap();
    }
    assert_eq!(
        code(
            k.push(&envelope(&relay, &kk, &id_of(&kb)), Some(&token))
                .await
        ),
        ErrorCode::NotAllowed,
        "ten uses"
    );
    // A second token, unused: gone at its expiry.
    let t2 = b64u_encode([43u8; 32]);
    b.pair_open_invite(&t2, relay.now() + 3_600_000, invite_limits::USES)
        .await
        .unwrap();
    relay.clock.advance_ms(3_600_000);
    assert_eq!(
        code(k.push(&envelope(&relay, &kk, &id_of(&kb)), Some(&t2)).await),
        ErrorCode::NotAllowed,
        "expired"
    );
}

// ---------- connections ----------

#[tokio::test]
async fn newer_connection_replaces_older_with_4009() {
    let relay = Relay::start().await;
    let mut first = relay.connect(&key("A"), Mode::Push).await;
    let _second = relay.connect(&key("A"), Mode::Push).await;
    assert_eq!(
        tokio::time::timeout(T, first.closed()).await.unwrap(),
        Some(close::REPLACED)
    );
}

#[tokio::test]
async fn purge_deletes_everything_and_closes() {
    let relay = Relay::start().await;
    let (ka, kb) = (key("A"), key("B"));
    let (mut a, b) = paired(&relay, Mode::Pull).await;
    a.push(&envelope(&relay, &ka, &id_of(&kb)), None)
        .await
        .unwrap();
    b.purge().await.unwrap();
    assert!(!relay.mailbox.device_exists(&id_of(&kb)).unwrap());
    assert_eq!(
        code(a.push(&envelope(&relay, &ka, &id_of(&kb)), None).await),
        ErrorCode::NotAllowed
    );
    let (mut b, queued) = relay.connect_queued(&kb, Mode::Pull).await;
    assert_eq!(queued, 0);
    assert!(b.peers_list().await.unwrap().is_empty());
}

#[tokio::test]
async fn purge_closes_with_1000() {
    let relay = Relay::start().await;
    let (mut raw, hello) = client::connect_raw(&relay.url()).await.unwrap();
    let auth = client::auth_frame(
        &key("A"),
        &hello.nonce,
        "127.0.0.1",
        &relay.opts(Mode::Push),
    );
    let mut v = serde_json::to_value(&auth).unwrap();
    v["op"] = json!("auth");
    v["rid"] = json!("1");
    raw.send_text(v.to_string()).await.unwrap();
    assert_eq!(raw.recv_json().await.unwrap()["op"], "ok");
    raw.send_text(r#"{"op":"device.purge","rid":"2"}"#.into())
        .await
        .unwrap();
    assert_eq!(raw.recv_json().await.unwrap()["op"], "ok");
    assert_eq!(raw.closed().await, Some(close::NORMAL));
}

#[tokio::test]
async fn idle_connections_are_closed() {
    let mut cfg = test_config();
    cfg.timeouts.idle_ms = 300;
    let relay = Relay::with_config(cfg).await;
    let mut a = relay.connect(&key("A"), Mode::Push).await;
    assert_eq!(
        tokio::time::timeout(T, a.closed()).await.unwrap(),
        Some(close::NORMAL)
    );
}

#[tokio::test]
async fn connection_log_is_kept_and_pruned_after_seven_days() {
    let relay = Relay::start().await;
    let a = relay.connect(&key("A"), Mode::Push).await;
    a.close().await;
    let logs_of = || relay.mailbox.connection_logs(&id_of(&key("A"))).unwrap();
    until("the disconnect is logged", || {
        logs_of().first().is_some_and(|l| l.2.is_some())
    })
    .await;
    let logs = logs_of();
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].0, "127.0.0.1");
    assert!(logs[0].2.is_some(), "disconnect time recorded");
    relay.clock.advance_ms(7 * 86_400_000 + 1);
    relay.running.sweep().await.unwrap();
    assert!(
        relay
            .mailbox
            .connection_logs(&id_of(&key("A")))
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn disconnect_time_is_written_before_the_close_frame() {
    // #319 L-a: no sleep; once the client sees the relay's close, the log
    // row already has its disconnect time.
    let mut cfg = test_config();
    cfg.timeouts.idle_ms = 300;
    let relay = Relay::with_config(cfg).await;
    let mut a = relay.connect(&key("A"), Mode::Push).await;
    assert_eq!(
        tokio::time::timeout(T, a.closed()).await.unwrap(),
        Some(close::NORMAL)
    );
    let logs = relay.mailbox.connection_logs(&id_of(&key("A"))).unwrap();
    assert!(logs[0].2.is_some(), "disconnect time recorded");
}

#[tokio::test]
async fn graceful_shutdown_closes_with_1012() {
    let relay = Relay::start().await;
    let mut a = relay.connect(&key("A"), Mode::Push).await;
    let closer = tokio::spawn(async move { a.closed().await });
    tokio::time::timeout(T, relay.running.shutdown())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(closer.await.unwrap(), Some(close::RESTARTING));
}
