//! A storage error never leaves queued items waiting (#242): the push pump
//! retries with backoff on the same connection, and a pull `fetch` answers
//! `relay.internal` instead of claiming there is nothing more. A stored
//! envelope that is not JSON is stepped past, not read again and again.
//! A failed de-dup pass at start is logged and the relay starts anyway.

#![allow(clippy::match_wildcard_for_single_variants)]

mod common;

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use batonly_core::types::DeviceId;
use batonly_relay::mailbox::{
    Acked, AllowOutcome, Body, Expired, Item, Mailbox, MailboxError, MailboxTotals, MemoryMailbox,
    NewEnvelope, OldDedupPass, OpenOutcome, Quota, Result, StoreOutcome, TokenOpen,
};
use batonly_relay_client::client::{Client, ClientError, Event};
use batonly_relay_client::frames::{ErrorCode, Mode, ReceiptState};
use common::{Relay, envelope, id_of, key, test_config};
use serde_json::Value;

const T: Duration = Duration::from_secs(5);

/// A [`MemoryMailbox`] whose next `fetch` or `count_after` calls fail on
/// demand, and whose `fetch` can return chosen envelopes as stored bodies
/// that are not JSON.
#[derive(Default)]
struct Faulty {
    inner: MemoryMailbox,
    fetch_failures: AtomicU32,
    count_after_failures: AtomicU32,
    /// Envelope IDs whose bodies `fetch` returns as "not json".
    corrupt: Mutex<HashSet<String>>,
    /// `fetch` calls so far.
    fetches: AtomicU32,
    /// Whether `shorten_old_dedup_entries` fails.
    fail_dedup_pass: AtomicBool,
    /// `shorten_old_dedup_entries` calls so far.
    dedup_passes: AtomicU32,
    /// `device_exists` calls so far.
    exists_calls: AtomicU32,
    /// How long `log_disconnect` blocks, ms (a stuck storage lock).
    disconnect_delay_ms: AtomicU32,
}

fn take_failure(n: &AtomicU32) -> Result<()> {
    let mut left = n.load(Ordering::SeqCst);
    while left > 0 {
        match n.compare_exchange(left, left - 1, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return Err(MailboxError("injected failure".to_owned())),
            Err(now) => left = now,
        }
    }
    Ok(())
}

impl Mailbox for Faulty {
    fn register_device(&self, device: &DeviceId, now: i64) -> Result<bool> {
        self.inner.register_device(device, now)
    }
    fn device_exists(&self, device: &DeviceId) -> Result<bool> {
        self.exists_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.device_exists(device)
    }
    fn purge_device(&self, device: &DeviceId, now: i64) -> Result<()> {
        self.inner.purge_device(device, now)
    }
    fn allow_peer(&self, device: &DeviceId, peer: &DeviceId, max: u32) -> Result<AllowOutcome> {
        self.inner.allow_peer(device, peer, max)
    }
    fn remove_peer(&self, device: &DeviceId, peer: &DeviceId) -> Result<()> {
        self.inner.remove_peer(device, peer)
    }
    fn peers(&self, device: &DeviceId) -> Result<Vec<DeviceId>> {
        self.inner.peers(device)
    }
    fn is_peer(&self, device: &DeviceId, peer: &DeviceId) -> Result<bool> {
        self.inner.is_peer(device, peer)
    }
    fn open_pair_token(
        &self,
        device: &DeviceId,
        token: &str,
        open: &TokenOpen,
    ) -> Result<OpenOutcome> {
        self.inner.open_pair_token(device, token, open)
    }
    fn close_pair_token(&self, device: &DeviceId, token: &str) -> Result<()> {
        self.inner.close_pair_token(device, token)
    }
    fn store(
        &self,
        env: &NewEnvelope<'_>,
        pair_token: Option<&str>,
        quota: &Quota,
        now: i64,
    ) -> Result<StoreOutcome> {
        self.inner.store(env, pair_token, quota, now)
    }
    fn fetch(
        &self,
        device: &DeviceId,
        after: u64,
        limit: u32,
        max_bytes: usize,
        now: i64,
    ) -> Result<Vec<Item>> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        take_failure(&self.fetch_failures)?;
        let mut items = self.inner.fetch(device, after, limit, max_bytes, now)?;
        let corrupt = self.corrupt.lock().unwrap();
        for it in &mut items {
            if it
                .origin
                .as_ref()
                .is_some_and(|(_, id)| corrupt.contains(id))
            {
                it.body = Body::Envelope("not json".to_owned());
            }
        }
        Ok(items)
    }
    fn count_after(&self, device: &DeviceId, after: u64, now: i64) -> Result<u64> {
        take_failure(&self.count_after_failures)?;
        self.inner.count_after(device, after, now)
    }
    fn count(&self, device: &DeviceId, now: i64) -> Result<u64> {
        self.inner.count(device, now)
    }
    fn ack(&self, device: &DeviceId, cursors: &[u64], now: i64) -> Result<Vec<Acked>> {
        self.inner.ack(device, cursors, now)
    }
    fn expire(&self, now: i64, notice_ttl_ms: i64) -> Result<Vec<Expired>> {
        self.inner.expire(now, notice_ttl_ms)
    }
    fn log_connect(&self, device: &DeviceId, ip: &str, at: i64) -> Result<i64> {
        self.inner.log_connect(device, ip, at)
    }
    fn log_disconnect(&self, log_id: i64, at: i64) -> Result<()> {
        let ms = self.disconnect_delay_ms.load(Ordering::SeqCst);
        if ms > 0 {
            std::thread::sleep(Duration::from_millis(u64::from(ms)));
        }
        self.inner.log_disconnect(log_id, at)
    }
    fn prune_connection_logs(&self, before: i64) -> Result<u64> {
        self.inner.prune_connection_logs(before)
    }
    fn connection_logs(&self, device: &DeviceId) -> Result<Vec<(String, i64, Option<i64>)>> {
        self.inner.connection_logs(device)
    }
    fn totals(&self) -> Result<MailboxTotals> {
        self.inner.totals()
    }
    fn shorten_old_dedup_entries(&self, now: i64) -> Result<OldDedupPass> {
        self.dedup_passes.fetch_add(1, Ordering::SeqCst);
        if self.fail_dedup_pass.load(Ordering::SeqCst) {
            return Err(MailboxError("injected failure".to_owned()));
        }
        self.inner.shorten_old_dedup_entries(now)
    }
}

async fn start() -> (Relay, Arc<Faulty>) {
    let faulty = Arc::new(Faulty::default());
    let relay = Relay::with(test_config(), Arc::clone(&faulty) as Arc<dyn Mailbox>).await;
    (relay, faulty)
}

async fn next(c: &mut Client) -> std::result::Result<Event, ClientError> {
    tokio::time::timeout(T, c.next_event())
        .await
        .expect("an event or a close arrives")
}

#[tokio::test]
async fn push_pump_retries_a_failed_fetch_on_the_same_connection() {
    let (relay, faulty) = start().await;
    let (ka, kb) = (key("A"), key("B"));
    // A pulls, so only B's pump reads the mailbox.
    let mut a = relay.connect(&ka, Mode::Pull).await;
    let mut b = relay.connect(&kb, Mode::Push).await;
    // Answered after B's first pump round, so that round is done.
    b.peers_allow(&id_of(&ka)).await.unwrap();

    // Two failures: the pump retries after 1 s, then after 2 s.
    faulty.fetch_failures.store(2, Ordering::SeqCst);
    let started = Instant::now();
    let env = envelope(&relay, &ka, &id_of(&kb));
    a.push(&env, None).await.unwrap();

    // The push wakes B's pump, whose fetch fails. Nothing else wakes it,
    // yet the item arrives on the same connection, with no close.
    match next(&mut b).await {
        Ok(Event::Deliver(d)) => assert_eq!(d.env.as_ref(), Some(&env)),
        other => panic!("expected deliver, got {other:?}"),
    }
    assert_eq!(faulty.fetch_failures.load(Ordering::SeqCst), 0);
    assert!(
        started.elapsed() >= Duration::from_secs(3),
        "retried with backoff: {:?}",
        started.elapsed()
    );

    // A success resets the backoff: the next failure waits 1 s again.
    faulty.fetch_failures.store(1, Ordering::SeqCst);
    let started = Instant::now();
    let env2 = envelope(&relay, &ka, &id_of(&kb));
    a.push(&env2, None).await.unwrap();
    match next(&mut b).await {
        Ok(Event::Deliver(d)) => assert_eq!(d.env.as_ref(), Some(&env2)),
        other => panic!("expected deliver, got {other:?}"),
    }
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn pull_fetch_answers_internal_when_counting_the_rest_fails() {
    let (relay, faulty) = start().await;
    let (ka, kb) = (key("A"), key("B"));
    let mut a = relay.connect(&ka, Mode::Pull).await;
    let mut b = relay.connect(&kb, Mode::Pull).await;
    b.peers_allow(&id_of(&ka)).await.unwrap();
    let env = envelope(&relay, &ka, &id_of(&kb));
    a.push(&env, None).await.unwrap();

    // Not `more: false`, which would tell B to stop fetching.
    faulty.count_after_failures.store(1, Ordering::SeqCst);
    match b.fetch(0, 10).await {
        Err(e) => assert_eq!(e.code(), Some(ErrorCode::Internal), "{e:?}"),
        Ok(r) => panic!("expected relay.internal, got {r:?}"),
    }

    // The same connection works once storage does.
    let (items, more) = b.fetch(0, 10).await.unwrap();
    assert!(!more);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].env.as_ref(), Some(&env));

    // A fetch error itself also answers relay.internal.
    faulty.fetch_failures.store(1, Ordering::SeqCst);
    match b.fetch(0, 10).await {
        Err(e) => assert_eq!(e.code(), Some(ErrorCode::Internal), "{e:?}"),
        Ok(r) => panic!("expected relay.internal, got {r:?}"),
    }
}

fn h_id(env: &Value) -> String {
    env["h"]["id"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn a_stored_envelope_that_is_not_json_is_stepped_past() {
    let (relay, faulty) = start().await;
    let (ka, kb) = (key("A"), key("B"));
    let mut a = relay.connect(&ka, Mode::Pull).await;
    let mut b = relay.connect(&kb, Mode::Pull).await;
    b.peers_allow(&id_of(&ka)).await.unwrap();
    b.close().await;
    // Bad, good, bad: the last one used to make the pump read it again
    // and again, and every bad one got a "delivered" receipt.
    let envs: Vec<Value> = (0..3).map(|_| envelope(&relay, &ka, &id_of(&kb))).collect();
    for e in &envs {
        a.push(e, None).await.unwrap();
    }
    {
        let mut corrupt = faulty.corrupt.lock().unwrap();
        corrupt.insert(h_id(&envs[0]));
        corrupt.insert(h_id(&envs[2]));
    }

    let mut b = relay.connect(&kb, Mode::Push).await;
    match next(&mut b).await {
        Ok(Event::Deliver(d)) => assert_eq!(d.env.as_ref(), Some(&envs[1])),
        other => panic!("expected the good envelope, got {other:?}"),
    }
    // A hears "delivered" for the good one only.
    match next(&mut a).await {
        Ok(Event::Receipt { id, state, .. }) => {
            assert_eq!(id, h_id(&envs[1]));
            assert_eq!(state, ReceiptState::Delivered);
        }
        other => panic!("expected a receipt, got {other:?}"),
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(300), a.next_event())
            .await
            .is_err(),
        "no receipt for the bad ones"
    );
    // The pump stopped reading: no fetch while nothing changes.
    let fetches = faulty.fetches.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        faulty.fetches.load(Ordering::SeqCst),
        fetches,
        "fetching again and again"
    );
    assert!(fetches <= 4, "{fetches} fetches");
    assert!(
        tokio::time::timeout(Duration::from_millis(100), b.next_event())
            .await
            .is_err(),
        "nothing else delivered"
    );
}

/// Log output captured for one test thread.
#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Logs {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn a_failed_dedup_pass_at_start_is_logged_and_the_relay_starts() {
    // pairing-NEW-3: the pass at start is best effort.
    let logs = Logs::default();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer({
            let logs = logs.clone();
            move || logs.clone()
        })
        .finish();
    // The test runtime runs the relay's start on this thread.
    let _guard = tracing::subscriber::set_default(subscriber);
    let faulty = Arc::new(Faulty::default());
    faulty.fail_dedup_pass.store(true, Ordering::SeqCst);
    let relay = Relay::with(test_config(), Arc::clone(&faulty) as Arc<dyn Mailbox>).await;
    assert_eq!(faulty.dedup_passes.load(Ordering::SeqCst), 1);
    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(
        text.contains("WARN") && text.contains("de-dup pass at start failed after"),
        "{text}"
    );

    // The relay serves as usual.
    let (ka, kb) = (key("A"), key("B"));
    let mut a = relay.connect(&ka, Mode::Pull).await;
    let mut b = relay.connect(&kb, Mode::Pull).await;
    b.peers_allow(&id_of(&ka)).await.unwrap();
    let env = envelope(&relay, &ka, &id_of(&kb));
    a.push(&env, None).await.unwrap();
    let (items, _) = b.fetch(0, 10).await.unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].env.as_ref(), Some(&env));
}

#[tokio::test]
async fn a_device_over_its_auth_budget_causes_no_lookup() {
    // #319 L-b: the per-device auth bucket is checked before `device_exists`.
    let faulty = Arc::new(Faulty::default());
    let mut cfg = test_config();
    cfg.limits.auth_per_hour = 2;
    let relay = Relay::with(cfg, Arc::clone(&faulty) as Arc<dyn Mailbox>).await;
    let k = key("budget");
    relay.connect(&k, Mode::Push).await.close().await;
    relay.connect(&k, Mode::Push).await.close().await;
    let before = faulty.exists_calls.load(Ordering::SeqCst);
    assert_eq!(before, 2, "one lookup per admitted connection");
    let r = Client::connect(&relay.url(), &k, &relay.opts(Mode::Push)).await;
    assert_eq!(r.err().and_then(|e| e.code()), Some(ErrorCode::RateLimited));
    assert_eq!(faulty.exists_calls.load(Ordering::SeqCst), before);
}

#[tokio::test]
async fn a_stuck_disconnect_write_does_not_delay_the_close_frame() {
    // #319 L-a: the disconnect-time write is bounded; the close goes out.
    let faulty = Arc::new(Faulty::default());
    faulty.disconnect_delay_ms.store(5_000, Ordering::SeqCst);
    let mut cfg = test_config();
    cfg.timeouts.idle_ms = 300;
    let relay = Relay::with(cfg, Arc::clone(&faulty) as Arc<dyn Mailbox>).await;
    let mut a = relay.connect(&key("stuck"), Mode::Push).await;
    let t = Instant::now();
    let closed = tokio::time::timeout(T, a.closed()).await.unwrap();
    assert_eq!(closed, Some(batonly_relay_client::frames::close::NORMAL));
    assert!(
        t.elapsed() < Duration::from_millis(3_500),
        "close not held for the 5 s stuck write: {:?}",
        t.elapsed()
    );
}
