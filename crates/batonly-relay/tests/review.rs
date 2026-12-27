//! Regression tests for the findings of the PR #94 review (H1, M1 to M6, L1
//! to L5) and the test gaps it listed.

#![allow(
    clippy::assert_is_empty,
    clippy::match_wildcard_for_single_variants,
    clippy::match_same_arms
)]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use batonly_core::types::{DeviceId, b64u_encode};
use batonly_relay::mailbox::{
    ACKED_DEDUP_KEEP_MS, Mailbox, MemoryMailbox, NewEnvelope, Quota, SqliteMailbox, StoreOutcome,
};
use batonly_relay_client::client::{self, Client, ClientError, Event, Options};
use batonly_relay_client::clock::ManualClock;
use batonly_relay_client::frames::{ErrorCode, Mode, close};
use common::{Relay, envelope, envelope_with, id_of, key, test_config, uuid7};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const T: Duration = Duration::from_secs(5);

fn code<T: std::fmt::Debug>(r: Result<T, ClientError>) -> ErrorCode {
    match r {
        Err(e) => e
            .code()
            .unwrap_or_else(|| panic!("not a relay error: {e:?}")),
        Ok(v) => panic!("expected an error, got {v:?}"),
    }
}

async fn paired(relay: &Relay, mode_b: Mode) -> (Client, Client) {
    let (ka, kb) = (key("A"), key("B"));
    let mut a = relay.connect(&ka, Mode::Push).await;
    let mut b = relay.connect(&kb, mode_b).await;
    a.peers_allow(&id_of(&kb)).await.unwrap();
    b.peers_allow(&id_of(&ka)).await.unwrap();
    (a, b)
}

// ---------- H1: quota check cost ----------

/// B's mailbox filled to ~100 MiB by A, and a baseline mailbox (C) that
/// holds one small envelope from A. Both refuse the next push.
struct FullMailboxes {
    _dir: tempfile::TempDir,
    mb: SqliteMailbox,
    a: DeviceId,
    b: DeviceId,
    c: DeviceId,
    raw: String,
}

const NOW: i64 = 1_794_492_150_000;

fn quota_100_mib() -> Quota {
    Quota {
        items: 5000,
        bytes: 100 * 1024 * 1024,
        sender_items: 5000,
        sender_bytes: 100 * 1024 * 1024,
        dedup_per_sender: 50_000,
    }
}

/// C's quota: full after one item, so a push there is refused on the same
/// path as one to B, over a mailbox a thousand times smaller.
fn quota_one_item() -> Quota {
    Quota {
        items: 1,
        sender_items: 1,
        ..quota_100_mib()
    }
}

impl FullMailboxes {
    fn fill() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mb = SqliteMailbox::open(&dir.path().join("load.db")).unwrap();
        let (a, b, c) = (id_of(&key("A")), id_of(&key("B")), id_of(&key("C")));
        for d in [&a, &b, &c] {
            mb.register_device(d, NOW).unwrap();
        }
        mb.allow_peer(&b, &a, 10).unwrap();
        mb.allow_peer(&c, &a, 10).unwrap();
        let this = Self {
            _dir: dir,
            mb,
            a,
            b,
            c,
            raw: "x".repeat(380_000),
        };
        let mut stored = 0u64;
        loop {
            match this.store(&this.b, &this.raw, &quota_100_mib()) {
                StoreOutcome::Stored { .. } => stored += 1,
                StoreOutcome::MailboxFull => break,
                other => panic!("{other:?}"),
            }
        }
        assert!(
            stored * 380_000 > 99 * 1024 * 1024,
            "mailbox filled to ~100 MiB"
        );
        let o = this.store(&this.c, "small", &quota_one_item());
        assert!(matches!(o, StoreOutcome::Stored { .. }), "{o:?}");
        this
    }

    fn store(&self, to: &DeviceId, raw: &str, quota: &Quota) -> StoreOutcome {
        let id = uuid7();
        self.mb
            .store(
                &NewEnvelope {
                    to,
                    from: &self.a,
                    id: &id,
                    raw,
                    expires_at: NOW + 3_600_000,
                    dedup_until: NOW + 3_600_000,
                },
                None,
                quota,
                NOW,
            )
            .unwrap()
    }

    /// One refused push of 380 KB into `to`'s full mailbox; how long it took.
    fn refused(&self, to: &DeviceId, quota: &Quota) -> Duration {
        let t = Instant::now();
        let o = self.store(to, &self.raw, quota);
        let took = t.elapsed();
        assert_eq!(o, StoreOutcome::MailboxFull);
        took
    }

    fn refused_full(&self) -> Duration {
        self.refused(&self.b, &quota_100_mib())
    }

    fn refused_baseline(&self) -> Duration {
        self.refused(&self.c, &quota_one_item())
    }
}

/// H1: the quota check must not cost in proportion to what the mailbox
/// holds. A wall-clock bound flakes on a shared or loaded machine, so this
/// compares with a baseline taken in the same run: refused pushes into the
/// ~100 MiB mailbox and into a one-item mailbox, interleaved so that load
/// slows both alike, medians compared. Reading the mailbox to check its
/// size (300-480 ms per push in the review, before the counters) is
/// hundreds of times the baseline; with the counters the two are equal.
/// The absolute bound is `perf_push_to_a_full_100_mib_mailbox_under_50_ms`.
#[test]
fn push_to_a_full_100_mib_mailbox_stays_fast() {
    let m = FullMailboxes::fill();
    // Warm both paths (statement cache, pages).
    m.refused_full();
    m.refused_baseline();
    let (mut full, mut base) = (Vec::new(), Vec::new());
    for _ in 0..31 {
        full.push(m.refused_full());
        base.push(m.refused_baseline());
    }
    full.sort_unstable();
    base.sort_unstable();
    let (full, base) = (full[full.len() / 2], base[base.len() / 2]);
    assert!(
        full <= base * 10 + Duration::from_millis(5),
        "a refused push into the full 100 MiB mailbox took {full:?} (median), \
         into a one-item mailbox {base:?}: the quota check grows with the mailbox"
    );
}

/// The absolute bound of the H1 fix, for a quiet machine:
/// `cargo test -p batonly-relay --test review -- --ignored`.
#[test]
#[ignore = "wall-clock bound; flaky on shared runners (the relative check runs in CI)"]
fn perf_push_to_a_full_100_mib_mailbox_under_50_ms() {
    let m = FullMailboxes::fill();
    let slowest = (0..20).map(|_| m.refused_full()).max().unwrap();
    // The review measured 300-480 ms per query before the counters.
    assert!(
        slowest < Duration::from_millis(50),
        "slowest refused push took {slowest:?}"
    );
}

// ---------- M1, M2: read sizes and rates ----------

#[tokio::test]
async fn fetch_answers_fit_in_one_frame_beyond_1_mib() {
    let relay = Relay::start().await;
    let (ka, kb) = (key("A"), key("B"));
    let (mut a, mut b) = paired(&relay, Mode::Pull).await;
    // Six envelopes of ~270 KB: 1.6 MB in all, more than the client's 1 MiB
    // message limit and four times max_frame.
    for _ in 0..6 {
        a.push(
            &envelope_with(&ka, &id_of(&kb), &uuid7(), relay.now(), 3600, 200_000),
            None,
        )
        .await
        .unwrap();
    }
    let (mut after, mut got) = (0, 0);
    loop {
        let (items, more) = b.fetch(after, 100).await.unwrap();
        assert_eq!(items.len(), 1, "two of these do not fit in max_frame");
        got += 1;
        after = items[0].cursor;
        if !more {
            break;
        }
    }
    assert_eq!(got, 6);
}

#[tokio::test]
async fn push_mode_delivers_large_envelopes_with_a_large_window() {
    let relay = Relay::start().await;
    let (ka, kb) = (key("A"), key("B"));
    let mut a = relay.connect(&ka, Mode::Push).await;
    let opts = Options {
        window: 128,
        ..relay.opts(Mode::Push)
    };
    let (mut b, _) = Client::connect(&relay.url(), &kb, &opts).await.unwrap();
    b.peers_allow(&id_of(&ka)).await.unwrap();
    for _ in 0..6 {
        a.push(
            &envelope_with(&ka, &id_of(&kb), &uuid7(), relay.now(), 3600, 200_000),
            None,
        )
        .await
        .unwrap();
    }
    for _ in 0..6 {
        let e = tokio::time::timeout(T, b.next_event())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(e, Event::Deliver(_)));
    }
}

#[tokio::test]
async fn fetch_is_rate_limited() {
    let mut cfg = test_config();
    cfg.limits.fetch_per_min = 1; // burst 2
    let relay = Relay::with_config(cfg).await;
    let mut b = relay.connect(&key("B"), Mode::Pull).await;
    b.fetch(0, 10).await.unwrap();
    b.fetch(0, 10).await.unwrap();
    let e = b.fetch(0, 10).await.unwrap_err();
    let ClientError::Relay {
        code,
        retry_after_ms,
        ..
    } = e
    else {
        panic!()
    };
    assert_eq!(code, ErrorCode::RateLimited);
    assert_eq!(retry_after_ms, Some(60_000));
}

// ---------- M3: refused pushes cost the sender ----------

#[tokio::test]
async fn bad_signature_flood_is_charged_and_closed() {
    let mut cfg = test_config();
    cfg.limits.push_burst = 2;
    let relay = Relay::with_config(cfg).await;
    let (ka, kb) = (key("A"), key("B"));
    let (mut a, _b) = paired(&relay, Mode::Pull).await;
    let bad = || {
        let mut e = envelope(&relay, &ka, &id_of(&kb));
        e["h"]["ttl"] = json!(7200);
        e
    };
    assert_eq!(code(a.push(&bad(), None).await), ErrorCode::BadSignature);
    assert_eq!(code(a.push(&bad(), None).await), ErrorCode::BadSignature);
    // The two bad pushes used the burst: a good one now waits.
    assert_eq!(
        code(a.push(&envelope(&relay, &ka, &id_of(&kb)), None).await),
        ErrorCode::RateLimited
    );

    // A flood of refused pushes closes the connection with 4008.
    let relay = Relay::start().await;
    let (mut a, _b) = paired(&relay, Mode::Pull).await;
    let mut closed = None;
    for _ in 0..40 {
        let mut e = envelope(&relay, &ka, &id_of(&kb));
        e["h"]["ttl"] = json!(7200);
        match a.push(&e, None).await {
            Err(ClientError::Relay { .. }) => {}
            Err(ClientError::Closed(c)) => {
                closed = c;
                break;
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(closed, Some(close::RATE_LIMITED));
}

// ---------- M4: slow clients before the upgrade ----------

#[tokio::test]
async fn slowloris_before_upgrade_is_cut_off() {
    let mut cfg = test_config();
    cfg.timeouts.header_ms = 300;
    let relay = Relay::with_config(cfg).await;
    let mut s = tokio::net::TcpStream::connect(relay.running.local_addr())
        .await
        .unwrap();
    s.write_all(b"GET /v1/ws HTTP/1.1\r\nHost: x\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let r = tokio::time::timeout(T, s.read_to_end(&mut buf)).await;
    assert!(r.is_ok(), "the relay closed the half-sent request");

    // A kept-alive /health connection is closed while it waits for more.
    let mut s = tokio::net::TcpStream::connect(relay.running.local_addr())
        .await
        .unwrap();
    s.write_all(b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let r = tokio::time::timeout(T, s.read_to_end(&mut buf)).await;
    assert!(r.is_ok(), "the idle keep-alive connection was closed");
    assert!(String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 200"));
}

// ---------- M6: Sybil growth ----------

#[tokio::test]
async fn push_to_self_and_self_allow_are_refused() {
    let relay = Relay::start().await;
    let ka = key("A");
    let mut a = relay.connect(&ka, Mode::Push).await;
    assert_eq!(
        code(a.peers_allow(&id_of(&ka)).await),
        ErrorCode::BadRequest
    );
    assert_eq!(
        code(a.push(&envelope(&relay, &ka, &id_of(&ka)), None).await),
        ErrorCode::BadRequest
    );
}

#[tokio::test]
async fn reconnects_are_rate_limited_per_device() {
    let mut cfg = test_config();
    cfg.limits.auth_per_hour = 2;
    let relay = Relay::with_config(cfg).await;
    relay.connect(&key("A"), Mode::Push).await.close().await;
    relay.connect(&key("A"), Mode::Push).await.close().await;
    let r = Client::connect(&relay.url(), &key("A"), &relay.opts(Mode::Push)).await;
    assert_eq!(code(r), ErrorCode::RateLimited);
    // Another device is not affected.
    relay.connect(&key("B"), Mode::Push).await;
}

#[test]
fn new_device_limit_groups_ipv6_by_slash_64() {
    use batonly_relay::server::ip_key;
    let a: std::net::IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
    let b: std::net::IpAddr = "2001:db8:1:2:bbbb::9".parse().unwrap();
    let c: std::net::IpAddr = "2001:db8:1:3::1".parse().unwrap();
    assert_eq!(ip_key(a), ip_key(b));
    assert_ne!(ip_key(a), ip_key(c));
    let v4: std::net::IpAddr = "192.0.2.7".parse().unwrap();
    assert_eq!(ip_key(v4), v4);
    let mapped: std::net::IpAddr = "::ffff:192.0.2.7".parse().unwrap();
    assert_eq!(ip_key(mapped), v4);
}

#[tokio::test]
async fn dedup_entries_per_sender_are_capped() {
    let mut cfg = test_config();
    cfg.limits.dedup_per_sender = 2;
    let relay = Relay::with_config(cfg).await;
    let (ka, kb) = (key("A"), key("B"));
    let (mut a, mut b) = paired(&relay, Mode::Pull).await;
    a.push(&envelope(&relay, &ka, &id_of(&kb)), None)
        .await
        .unwrap();
    a.push(&envelope(&relay, &ka, &id_of(&kb)), None)
        .await
        .unwrap();
    let (items, _) = b.fetch(0, 10).await.unwrap();
    b.ack(&items.iter().map(|i| i.cursor).collect::<Vec<_>>())
        .await
        .unwrap();
    assert_eq!(
        code(a.push(&envelope(&relay, &ka, &id_of(&kb)), None).await),
        ErrorCode::RateLimited
    );
}

#[tokio::test]
async fn entries_of_acked_envelopes_end_within_the_hour() {
    // pairing-NEW-3: A pushes to H once a minute for three hours, with
    // envelopes of a 14-day lifetime, and H acks each at once. Acked
    // entries leave the de-dup set an hour after the ack, so A holds at
    // most an hour's pushes: all 180 are stored under a budget of 70, and
    // so is one to C at the end.
    let mut cfg = test_config();
    cfg.limits.dedup_per_sender = 70;
    let relay = Relay::with_config(cfg).await;
    let (ka, kh, kc) = (key("A"), key("H"), key("C"));
    let mut a = relay.connect(&ka, Mode::Push).await;
    let mut h = relay.connect(&kh, Mode::Pull).await;
    let mut c = relay.connect(&kc, Mode::Pull).await;
    h.peers_allow(&id_of(&ka)).await.unwrap();
    c.peers_allow(&id_of(&ka)).await.unwrap();
    let ttl = 14 * 24 * 3600;
    for i in 0..180 {
        relay.clock.advance_ms(60_000);
        relay.running.sweep().await.unwrap();
        let env = envelope_with(&ka, &id_of(&kh), &uuid7(), relay.now(), ttl, 272);
        if let Err(e) = a.push(&env, None).await {
            panic!("push {i} to H: {e:?}");
        }
        let (items, _) = h.fetch(0, 10).await.unwrap();
        assert_eq!(items.len(), 1);
        h.ack(&[items[0].cursor]).await.unwrap();
    }
    let env = envelope_with(&ka, &id_of(&kc), &uuid7(), relay.now(), ttl, 272);
    assert!(!a.push(&env, None).await.unwrap().duplicate);
    assert_eq!(c.fetch(0, 10).await.unwrap().0.len(), 1);
}

#[tokio::test]
async fn a_full_mailbox_share_refuses_pushes_to_that_recipient_only() {
    // pairing-NEW-3: entries of envelopes waiting for H are bounded by A's
    // share of H's mailbox; past it A gets mailbox_full for H only.
    let mut cfg = test_config();
    cfg.limits.mailbox_items_per_sender = 5;
    cfg.limits.dedup_per_sender = 6;
    let relay = Relay::with_config(cfg).await;
    let (ka, kh, kc) = (key("A"), key("H"), key("C"));
    let mut a = relay.connect(&ka, Mode::Push).await;
    let mut h = relay.connect(&kh, Mode::Pull).await;
    let mut c = relay.connect(&kc, Mode::Pull).await;
    h.peers_allow(&id_of(&ka)).await.unwrap();
    c.peers_allow(&id_of(&ka)).await.unwrap();
    let ttl = 14 * 24 * 3600;
    for _ in 0..5 {
        let env = envelope_with(&ka, &id_of(&kh), &uuid7(), relay.now(), ttl, 272);
        a.push(&env, None).await.unwrap();
    }
    let env = envelope_with(&ka, &id_of(&kh), &uuid7(), relay.now(), ttl, 272);
    assert_eq!(code(a.push(&env, None).await), ErrorCode::MailboxFull);
    let env = envelope_with(&ka, &id_of(&kc), &uuid7(), relay.now(), ttl, 272);
    assert!(!a.push(&env, None).await.unwrap().duplicate);
    assert_eq!(c.fetch(0, 10).await.unwrap().0.len(), 1);
    drop(h);
}

#[tokio::test]
async fn entries_of_purged_envelopes_end_within_the_hour() {
    // pairing-NEW-3: every half hour A fills its share of H's mailbox, and
    // H purges its mailbox and allows A again. The entries of purged
    // envelopes leave the de-dup set an hour after the purge, as those of
    // acked ones do: every push is stored, and so is one to C at the end.
    let mut cfg = test_config();
    cfg.limits.mailbox_items_per_sender = 5;
    cfg.limits.dedup_per_sender = 12;
    let relay = Relay::with_config(cfg).await;
    let (ka, kh, kc) = (key("A"), key("H"), key("C"));
    let mut a = relay.connect(&ka, Mode::Push).await;
    let mut c = relay.connect(&kc, Mode::Pull).await;
    c.peers_allow(&id_of(&ka)).await.unwrap();
    let ttl = 14 * 24 * 3600;
    for round in 0..8 {
        let mut h = relay.connect(&kh, Mode::Pull).await;
        h.peers_allow(&id_of(&ka)).await.unwrap();
        for i in 0..5 {
            let env = envelope_with(&ka, &id_of(&kh), &uuid7(), relay.now(), ttl, 272);
            if let Err(e) = a.push(&env, None).await {
                panic!("round {round}, push {i} to H: {e:?}");
            }
        }
        h.purge().await.unwrap();
        relay.clock.advance_ms(30 * 60_000);
        relay.running.sweep().await.unwrap();
    }
    let env = envelope_with(&ka, &id_of(&kc), &uuid7(), relay.now(), ttl, 272);
    assert!(!a.push(&env, None).await.unwrap().duplicate);
    assert_eq!(c.fetch(0, 10).await.unwrap().0.len(), 1);
}

#[tokio::test]
async fn entries_of_expired_envelopes_end_within_the_hour_after_expiry() {
    // pairing-NEW-3, on both backends: with max_ttl 60 s, the relay
    // expires an envelope of a 14-day lifetime unacked after a minute.
    // Within the push clock window the same bytes are still `duplicate`;
    // past it rule 5 refuses them before de-dup. A copy with the same ID
    // and a fresh `ts` is `duplicate` until an hour after the expiry, and
    // stored after that.
    for sqlite in [false, true] {
        let mb: Arc<dyn Mailbox> = if sqlite {
            Arc::new(SqliteMailbox::open_in_memory().unwrap())
        } else {
            Arc::new(MemoryMailbox::new())
        };
        let mut cfg = test_config();
        cfg.limits.max_ttl = 60;
        let relay = Relay::with(cfg, mb).await;
        let (ka, kb) = (key("A"), key("B"));
        let mut a = relay.connect(&ka, Mode::Pull).await;
        let mut b = relay.connect(&kb, Mode::Pull).await;
        b.peers_allow(&id_of(&ka)).await.unwrap();
        let id = uuid7();
        let ttl = 14 * 24 * 3600;
        let original = envelope_with(&ka, &id_of(&kb), &id, relay.now(), ttl, 272);
        let first = a.push(&original, None).await.unwrap();
        assert!(!first.duplicate);

        relay.clock.advance_ms(61_000);
        relay.running.sweep().await.unwrap();
        assert!(b.fetch(0, 10).await.unwrap().0.is_empty(), "expired");
        // Ten minutes after the push: within the clock window.
        relay.clock.advance_ms(10 * 60_000 - 61_000);
        relay.running.sweep().await.unwrap();
        let again = a.push(&original, None).await.unwrap();
        assert!(again.duplicate, "sqlite: {sqlite}");
        assert_eq!(again.expires_at, first.expires_at);
        // Past the window, the same bytes are refused by rule 5.
        relay.clock.advance_ms(6 * 60_000);
        assert_eq!(code(a.push(&original, None).await), ErrorCode::ClockSkew);

        let resealed = |at: i64| envelope_with(&ka, &id_of(&kb), &id, at, ttl, 272);
        let end = first.expires_at + ACKED_DEDUP_KEEP_MS;
        relay.clock.advance_ms(end - 1_000 - relay.now());
        relay.running.sweep().await.unwrap();
        assert!(
            a.push(&resealed(relay.now()), None)
                .await
                .unwrap()
                .duplicate,
            "sqlite: {sqlite}"
        );
        relay.clock.advance_ms(1_000);
        relay.running.sweep().await.unwrap();
        assert!(
            !a.push(&resealed(relay.now()), None)
                .await
                .unwrap()
                .duplicate,
            "sqlite: {sqlite}"
        );
    }
}

#[tokio::test]
async fn at_start_the_relay_shortens_entries_an_older_relay_left_at_full_length() {
    // pairing-NEW-3: a relay from before it kept an acked envelope's entry
    // for the whole lifetime. This one, starting on that database, keeps
    // such an entry one more hour from the start at most.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("relay.db");
    let open = || -> Arc<dyn Mailbox> { Arc::new(SqliteMailbox::open(&path).unwrap()) };
    let clock = ManualClock::at_system_time();
    let (ka, kb) = (key("A"), key("B"));
    let id = uuid7();
    let ttl = 14 * 24 * 3600;

    let relay = Relay::with_clock(test_config(), open(), clock.clone()).await;
    let ends = relay.now() + ttl * 1000;
    let (mut a, mut b) = paired(&relay, Mode::Pull).await;
    let first = envelope_with(&ka, &id_of(&kb), &id, relay.now(), ttl, 272);
    a.push(&first, None).await.unwrap();
    let (items, _) = b.fetch(0, 10).await.unwrap();
    b.ack(&[items[0].cursor]).await.unwrap();
    a.close().await;
    b.close().await;
    let Relay {
        running, mailbox, ..
    } = relay;
    running.shutdown().await.unwrap();
    drop(mailbox);
    // What the older relay left: the entry at its full length.
    {
        let db = rusqlite::Connection::open(&path).unwrap();
        let n = db
            .execute("UPDATE dedup SET keep_until = expires_at", [])
            .unwrap();
        assert_eq!(n, 1);
    }

    // The relay starts again two hours later.
    clock.advance_ms(2 * ACKED_DEDUP_KEEP_MS);
    let relay = Relay::with_clock(test_config(), open(), clock).await;
    let mut a = relay.connect(&ka, Mode::Push).await;
    let resealed = |at: i64| envelope_with(&ka, &id_of(&kb), &id, at, (ends - at) / 1000, 272);
    // Still a duplicate within the hour after the start...
    relay.clock.advance_ms(ACKED_DEDUP_KEEP_MS - 1_000);
    relay.running.sweep().await.unwrap();
    assert!(
        a.push(&resealed(relay.now()), None)
            .await
            .unwrap()
            .duplicate
    );
    // ...and no longer after it, 13 days before the lifetime ends.
    relay.clock.advance_ms(1_000);
    relay.running.sweep().await.unwrap();
    assert!(
        !a.push(&resealed(relay.now()), None)
            .await
            .unwrap()
            .duplicate
    );
}

// ---------- the listed test gaps ----------

#[tokio::test]
async fn two_concurrent_first_auths_of_one_new_device() {
    let relay = Relay::start().await;
    let k = key("N");
    let (url, opts) = (relay.url(), relay.opts(Mode::Push));
    let (r1, r2) = tokio::join!(
        Client::connect(&url, &k, &opts),
        Client::connect(&url, &k, &opts),
    );
    let (mut c1, mut c2) = (r1.unwrap().0, r2.unwrap().0);
    assert!(relay.mailbox.device_exists(&id_of(&k)).unwrap());
    // Exactly one of them is replaced with 4009.
    let closed = tokio::select! {
        c = c1.closed() => c,
        c = c2.closed() => c,
    };
    assert_eq!(closed, Some(close::REPLACED));
}

#[tokio::test]
async fn hostile_auth_timestamps_fail_cleanly() {
    let relay = Relay::start().await;
    for ts in [i64::MIN, i64::MAX, 0] {
        let (mut raw, hello) = client::connect_raw(&relay.url()).await.unwrap();
        let opts = Options {
            ts: Some(ts),
            ..Options::default()
        };
        let auth = client::auth_frame(&key("A"), &hello.nonce, "127.0.0.1", &opts);
        let mut v = serde_json::to_value(&auth).unwrap();
        v["op"] = json!("auth");
        v["rid"] = json!("1");
        raw.send_text(v.to_string()).await.unwrap();
        assert_eq!(raw.recv_json().await.unwrap()["code"], "relay.auth_failed");
        assert_eq!(raw.closed().await, Some(close::AUTH_FAILED));
    }
    // The relay is still up.
    relay.connect(&key("A"), Mode::Push).await;
}

#[tokio::test]
async fn a_token_opened_by_b_does_not_open_c() {
    let relay = Relay::start().await;
    let (ka, kb, kc) = (key("A"), key("B"), key("C"));
    let mut a = relay.connect(&ka, Mode::Push).await;
    let mut b = relay.connect(&kb, Mode::Pull).await;
    let _c = relay.connect(&kc, Mode::Pull).await;
    let token = b64u_encode([5u8; 32]);
    b.pair_open(&token, relay.now() + 60_000, 5).await.unwrap();
    assert_eq!(
        code(
            a.push(&envelope(&relay, &ka, &id_of(&kc)), Some(&token))
                .await
        ),
        ErrorCode::NotAllowed
    );
    a.push(&envelope(&relay, &ka, &id_of(&kb)), Some(&token))
        .await
        .unwrap();
}

#[tokio::test]
async fn purge_keeps_rate_limits() {
    let mut cfg = test_config();
    cfg.limits.push_burst = 2;
    let relay = Relay::with_config(cfg).await;
    let (ka, kb) = (key("A"), key("B"));
    let (mut a, _b) = paired(&relay, Mode::Pull).await;
    a.push(&envelope(&relay, &ka, &id_of(&kb)), None)
        .await
        .unwrap();
    a.push(&envelope(&relay, &ka, &id_of(&kb)), None)
        .await
        .unwrap();
    a.purge().await.unwrap();
    let mut a = relay.connect(&ka, Mode::Push).await;
    assert_eq!(
        code(a.push(&envelope(&relay, &ka, &id_of(&kb)), None).await),
        ErrorCode::RateLimited
    );
}

#[tokio::test]
async fn acks_only_delete_from_the_acking_mailbox() {
    let relay = Relay::start().await;
    let (ka, kb) = (key("A"), key("B"));
    let (mut a, mut b) = paired(&relay, Mode::Pull).await;
    a.push(&envelope(&relay, &ka, &id_of(&kb)), None)
        .await
        .unwrap();
    let (items, _) = b.fetch(0, 10).await.unwrap();
    let mut c = relay.connect(&key("C"), Mode::Pull).await;
    c.ack(&[items[0].cursor]).await.unwrap();
    assert_eq!(b.fetch(0, 10).await.unwrap().0.len(), 1);
}

#[tokio::test]
async fn already_expired_envelope_is_refused() {
    let relay = Relay::start().await;
    let (ka, kb) = (key("A"), key("B"));
    let (mut a, _b) = paired(&relay, Mode::Pull).await;
    // ts 10 minutes ago (inside the 15-minute skew), ttl 60 s: dead on arrival.
    let env = envelope_with(&ka, &id_of(&kb), &uuid7(), relay.now() - 600_000, 60, 272);
    assert_eq!(code(a.push(&env, None).await), ErrorCode::BadRequest);
}

#[tokio::test]
async fn health_answers_from_the_sweeper_flag() {
    // Review L6: /health reads only a flag the sweeper sets (server.rs), so it
    // never queues behind the mailbox lock. This checks it still answers.
    let relay = Relay::with(
        test_config(),
        Arc::new(SqliteMailbox::open_in_memory().unwrap()),
    )
    .await;
    let mut s = tokio::net::TcpStream::connect(relay.running.local_addr())
        .await
        .unwrap();
    s.write_all(b"GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = String::new();
    tokio::time::timeout(T, s.read_to_string(&mut out))
        .await
        .unwrap()
        .unwrap();
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
}

// ---------- second review round ----------

#[tokio::test]
async fn smallest_max_frame_works_and_smaller_is_refused() {
    // N1: max_frame below the fetch headroom used to underflow.
    let mut cfg = test_config();
    cfg.limits.max_frame = 8_000;
    assert!(cfg.validate().is_err());
    cfg.limits.max_frame = batonly_relay::config::MIN_MAX_FRAME;
    cfg.validate().unwrap();
    let relay = Relay::with_config(cfg).await;
    let (ka, kb) = (key("A"), key("B"));
    let (mut a, mut b) = paired(&relay, Mode::Pull).await;
    a.push(&envelope(&relay, &ka, &id_of(&kb)), None)
        .await
        .unwrap();
    // An envelope that would not fit in one deliver frame is refused.
    let big = envelope_with(&ka, &id_of(&kb), &uuid7(), relay.now(), 3600, 14_000);
    assert_eq!(code(a.push(&big, None).await), ErrorCode::TooLarge);
    let (items, more) = b.fetch(0, 100).await.unwrap();
    assert_eq!(items.len(), 1);
    assert!(!more);
    b.ack(&[items[0].cursor]).await.unwrap();
}

#[tokio::test]
async fn ack_is_rate_limited_and_dedupes_cursors() {
    // M2 remainder.
    let mut cfg = test_config();
    cfg.limits.ack_per_min = 1; // burst 2
    let relay = Relay::with_config(cfg).await;
    let (ka, kb) = (key("A"), key("B"));
    let (mut a, mut b) = paired(&relay, Mode::Pull).await;
    a.push(&envelope(&relay, &ka, &id_of(&kb)), None)
        .await
        .unwrap();
    let (items, _) = b.fetch(0, 10).await.unwrap();
    let c = items[0].cursor;
    b.ack(&[c, c, c, 0, 99_999]).await.unwrap();
    b.ack(&[c]).await.unwrap();
    let e = b.ack(&[c]).await.unwrap_err();
    let ClientError::Relay {
        code,
        retry_after_ms,
        ..
    } = e
    else {
        panic!()
    };
    assert_eq!(code, ErrorCode::RateLimited);
    assert_eq!(retry_after_ms, Some(60_000));
}

#[tokio::test]
async fn recipient_caused_errors_do_not_close_the_sender() {
    // N2: not_allowed and mailbox_full depend on the recipient.
    let mut cfg = test_config();
    cfg.limits.mailbox_items = 1;
    cfg.limits.mailbox_items_per_sender = 1;
    let relay = Relay::with_config(cfg).await;
    let (ka, kb) = (key("A"), key("B"));
    let mut a = relay.connect(&ka, Mode::Push).await;
    let mut b = relay.connect(&kb, Mode::Pull).await;
    for _ in 0..40 {
        assert_eq!(
            code(a.push(&envelope(&relay, &ka, &id_of(&kb)), None).await),
            ErrorCode::NotAllowed
        );
    }
    b.peers_allow(&id_of(&ka)).await.unwrap();
    a.push(&envelope(&relay, &ka, &id_of(&kb)), None)
        .await
        .unwrap();
    for _ in 0..40 {
        assert_eq!(
            code(a.push(&envelope(&relay, &ka, &id_of(&kb)), None).await),
            ErrorCode::MailboxFull
        );
    }
    a.peers_list().await.unwrap(); // still connected
}

#[tokio::test]
async fn refused_new_devices_leave_no_rate_state() {
    // N4: the per-IP check runs before a per-device auth entry is made.
    let mut cfg = test_config();
    cfg.limits.new_devices_per_ip_per_hour = 1;
    let relay = Relay::with_config(cfg).await;
    relay.connect(&key("n1"), Mode::Push).await;
    for label in ["n2", "n3", "n4"] {
        let r = Client::connect(&relay.url(), &key(label), &relay.opts(Mode::Push)).await;
        assert_eq!(code(r), ErrorCode::RateLimited);
    }
    assert_eq!(relay.running.rate_entries(), 1);
}
