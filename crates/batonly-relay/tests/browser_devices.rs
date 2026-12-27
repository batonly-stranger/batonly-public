//! Short-lived browser devices do not pile up (N12 of the Phase 2D note,
//! C11, #1412): the relay removes a browser device that nobody has let in
//! for 14 days, or that has not signed in for 180 days, with its files;
//! never an app's device and never one that is online; and the times
//! survive a restart.

mod common;

use std::sync::Arc;

use batonly_core::types::DeviceId;
use batonly_relay::config::{BlobBackend, Config};
use batonly_relay::mailbox::{
    Acked, AllowOutcome, Expired, Item, Mailbox, MailboxTotals, MemoryMailbox, NewEnvelope,
    OpenOutcome, Quota, Result as MbResult, SqliteMailbox, StoreOutcome, TokenOpen,
};
use batonly_relay_client::client::{Options, auth_frame};
use batonly_relay_client::clock::ManualClock;
use batonly_relay_client::frames::{self, Mode, SUBPROTOCOL};
use common::{Relay, id_of, key, test_config};
use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>;

const PAGE: &str = "https://pair.example";
const DAY: i64 = 86_400_000;
const UNALLOWED: i64 = 14 * DAY;
const SILENT: i64 = 180 * DAY;

fn browser_config() -> Config {
    let mut c = test_config();
    c.browser.origins = vec![PAGE.to_owned()];
    c
}

/// The next text frame, answering pings as a browser does on its own.
async fn next_text(ws: &mut Ws) -> Value {
    loop {
        match ws.next().await.unwrap().unwrap() {
            Message::Text(t) => return serde_json::from_str(&t).unwrap(),
            Message::Ping(_) | Message::Pong(_) => {}
            other => panic!("expected a text frame, got {other:?}"),
        }
    }
}

/// A browser page signed in as `k`: the socket after a successful `auth`.
async fn browser(relay: &Relay, k: &SigningKey) -> Ws {
    let mut req = relay.url().into_client_request().unwrap();
    let h = req.headers_mut();
    h.insert(
        "Sec-WebSocket-Protocol",
        HeaderValue::from_static(SUBPROTOCOL),
    );
    h.insert("Origin", HeaderValue::from_static(PAGE));
    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let hello: frames::Hello = match ws.next().await.unwrap().unwrap() {
        Message::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("expected hello, got {other:?}"),
    };
    let opts = Options {
        mode: Mode::Pull,
        ts: Some(relay.now()),
        ..Options::default()
    };
    let auth = auth_frame(k, &hello.nonce, "127.0.0.1", &opts);
    ws.send(Message::Text(
        frames::to_text("auth", Some("a"), auth).into(),
    ))
    .await
    .unwrap();
    let ok = next_text(&mut ws).await;
    assert_eq!(ok["op"], "ok", "{ok}");
    ws
}

/// Send `op` with `body` and return the answer.
async fn call(ws: &mut Ws, op: &str, body: Value) -> Value {
    ws.send(Message::Text(frames::to_text(op, Some("r"), body).into()))
        .await
        .unwrap();
    next_text(ws).await
}

/// Close the page of `k` and wait until the relay has let it go: it leaves
/// the online list before its connection-log row is closed.
async fn leave(relay: &Relay, k: &SigningKey, mut ws: Ws) {
    ws.close(None).await.unwrap();
    while let Some(Ok(_)) = ws.next().await {}
    let id = id_of(k);
    common::until("the relay lets the page go", || {
        relay
            .mailbox
            .connection_logs(&id)
            .unwrap()
            .iter()
            .all(|(_, _, end)| end.is_some())
    })
    .await;
}

fn exists(relay: &Relay, k: &SigningKey) -> bool {
    relay.mailbox.device_exists(&id_of(k)).unwrap()
}

/// Move the relay's clock by `ms` and run one sweep.
async fn at(relay: &Relay, ms: i64) {
    relay.clock.advance_ms(ms);
    relay.running.sweep().await.unwrap();
}

#[tokio::test]
async fn a_browser_nobody_lets_in_goes_after_14_days_and_comes_back_new() {
    let relay = Relay::with_config(browser_config()).await;
    let (owner, page) = (key("owner"), key("page"));
    let mut app = relay.connect(&owner, Mode::Pull).await;
    let ws = browser(&relay, &page).await;
    leave(&relay, &page, ws).await;
    at(&relay, UNALLOWED - 1).await;
    assert!(exists(&relay, &page), "just before 14 days");
    at(&relay, 1).await;
    assert!(!exists(&relay, &page), "at 14 days");
    assert!(exists(&relay, &owner));
    // The same key signs in again: a new, empty device. No owner here
    // allows it again (an owner's connector would, for a verified paired
    // peer: the removal does not end access).
    let mut ws = browser(&relay, &page).await;
    assert!(exists(&relay, &page));
    let push = call(
        &mut ws,
        "push",
        json!({ "env": common::envelope(&relay, &page, &id_of(&owner)) }),
    )
    .await;
    assert_eq!(push["code"], "relay.not_allowed", "{push}");
    app.peers_list().await.unwrap();
}

#[tokio::test]
async fn an_app_device_is_never_removed() {
    let relay = Relay::with_config(browser_config()).await;
    let k = key("app");
    drop(relay.connect(&k, Mode::Pull).await);
    at(&relay, SILENT + UNALLOWED).await;
    assert!(exists(&relay, &k));
}

#[tokio::test]
async fn a_browser_that_is_online_is_skipped() {
    let relay = Relay::with_config(browser_config()).await;
    let page = key("open page");
    let ws = browser(&relay, &page).await;
    at(&relay, UNALLOWED + DAY).await;
    assert!(exists(&relay, &page), "online");
    leave(&relay, &page, ws).await;
    relay.running.sweep().await.unwrap();
    assert!(!exists(&relay, &page), "after it left");
}

#[tokio::test]
async fn a_browser_let_in_stays_until_180_days_without_signing_in() {
    let relay = Relay::with_config(browser_config()).await;
    let (owner, page) = (key("owner"), key("page"));
    let mut app = relay.connect(&owner, Mode::Pull).await;
    app.peers_allow(&id_of(&page)).await.unwrap();
    let ws = browser(&relay, &page).await;
    leave(&relay, &page, ws).await;
    at(&relay, 30 * DAY).await;
    assert!(exists(&relay, &page), "let in");
    // It signs in on day 30: the 180 days count from there.
    let ws = browser(&relay, &page).await;
    leave(&relay, &page, ws).await;
    at(&relay, SILENT - 1).await;
    assert!(exists(&relay, &page), "just before 180 days");
    at(&relay, 1).await;
    assert!(!exists(&relay, &page), "at 180 days");
    // It is off the owner's allowlist too.
    assert_eq!(app.peers_list().await.unwrap(), Vec::<String>::new());
}

#[tokio::test]
async fn its_files_go_with_it() {
    let mut cfg = browser_config();
    cfg.blobs.backend = BlobBackend::Memory;
    let relay = Relay::with_config(cfg).await;
    let (owner, page) = (key("owner"), key("page"));
    drop(relay.connect(&owner, Mode::Pull).await);
    let ws = browser(&relay, &page).await;
    leave(&relay, &page, ws).await;
    // On day 13 it signs in and leaves a file for its owner.
    at(&relay, 13 * DAY).await;
    let mut ws = browser(&relay, &page).await;
    let allow = call(
        &mut ws,
        "peers.allow",
        json!({ "device_id": id_of(&owner).as_str() }),
    )
    .await;
    assert_eq!(allow["op"], "ok", "{allow}");
    let put = call(
        &mut ws,
        "blob.put",
        json!({
            "size": 40,
            "readers": [id_of(&owner).as_str()],
            "expires_at": relay.now() + 3 * DAY,
        }),
    )
    .await;
    assert_eq!(put["op"], "ok", "{put}");
    leave(&relay, &page, ws).await;
    let usage = || async {
        relay
            .running
            .blob_usage(&id_of(&page))
            .await
            .unwrap()
            .unwrap()
    };
    assert_eq!(usage().await.0, 1);
    at(&relay, DAY).await;
    assert!(!exists(&relay, &page));
    // Doomed: the blob sweep deletes it once no upload can still arrive
    // (upload URL lifetime plus grace, then the second delete).
    at(&relay, 900_000 + 960_000).await;
    at(&relay, 960_000).await;
    assert_eq!(usage().await, (0, 0));
}

// ---------- a restart ----------

async fn start_on(path: &std::path::Path, clock: ManualClock) -> Relay {
    let mb: Arc<dyn Mailbox> = Arc::new(SqliteMailbox::open(path).unwrap());
    Relay::with_clock(browser_config(), mb, clock).await
}

async fn stop(relay: Relay) {
    let Relay {
        running, mailbox, ..
    } = relay;
    running.shutdown().await.unwrap();
    drop(mailbox);
}

#[tokio::test]
async fn a_restart_does_not_start_the_times_over() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("relay.db");
    let clock = ManualClock::at_system_time();
    let (owner, gone, kept) = (key("owner"), key("never let in"), key("let in"));
    let relay = start_on(&path, clock.clone()).await;
    let mut app = relay.connect(&owner, Mode::Pull).await;
    app.peers_allow(&id_of(&kept)).await.unwrap();
    for k in [&gone, &kept] {
        let ws = browser(&relay, k).await;
        leave(&relay, k, ws).await;
    }
    drop(app);
    stop(relay).await;
    // Restarted on day 13: nothing counts again from the restart.
    clock.advance_ms(13 * DAY);
    let relay = start_on(&path, clock.clone()).await;
    at(&relay, DAY - 1).await;
    assert!(exists(&relay, &gone), "just before 14 days");
    at(&relay, 1).await;
    assert!(!exists(&relay, &gone), "at 14 days, across the restart");
    assert!(exists(&relay, &kept));
    stop(relay).await;
    // Another restart, late: the one let in goes at 180 days of silence.
    clock.advance_ms(SILENT - UNALLOWED - 1);
    let relay = start_on(&path, clock.clone()).await;
    relay.running.sweep().await.unwrap();
    assert!(exists(&relay, &kept), "just before 180 days");
    at(&relay, 1).await;
    assert!(!exists(&relay, &kept), "at 180 days, across restarts");
    assert!(exists(&relay, &owner));
    stop(relay).await;
}

#[tokio::test]
async fn the_memory_backend_keeps_the_same_rules() {
    // The server's sweep with the test backend: as with SQLite.
    let relay = Relay::with(browser_config(), Arc::new(MemoryMailbox::new())).await;
    let page = key("page");
    let ws = browser(&relay, &page).await;
    leave(&relay, &page, ws).await;
    at(&relay, UNALLOWED).await;
    assert!(!exists(&relay, &page));
}

// ---------- removed while signing in ----------

/// A [`MemoryMailbox`] that removes a chosen device just before it records
/// its sign-in: as if the cleanup ran between the `auth`'s lookup and its
/// sign-in.
#[derive(Default)]
struct RemovedMidAuth {
    inner: MemoryMailbox,
    victim: std::sync::Mutex<Option<DeviceId>>,
}

impl Mailbox for RemovedMidAuth {
    fn register_device(&self, device: &DeviceId, now: i64) -> MbResult<bool> {
        self.inner.register_device(device, now)
    }
    fn register_browser_device(&self, device: &DeviceId, now: i64) -> MbResult<bool> {
        self.inner.register_browser_device(device, now)
    }
    fn sign_in(&self, device: &DeviceId, now: i64) -> MbResult<bool> {
        if self.victim.lock().unwrap().take().as_ref() == Some(device) {
            self.inner.purge_device(device, now)?;
        }
        self.inner.sign_in(device, now)
    }
    fn device_exists(&self, device: &DeviceId) -> MbResult<bool> {
        self.inner.device_exists(device)
    }
    fn purge_device(&self, device: &DeviceId, now: i64) -> MbResult<()> {
        self.inner.purge_device(device, now)
    }
    fn allow_peer(&self, device: &DeviceId, peer: &DeviceId, max: u32) -> MbResult<AllowOutcome> {
        self.inner.allow_peer(device, peer, max)
    }
    fn remove_peer(&self, device: &DeviceId, peer: &DeviceId) -> MbResult<()> {
        self.inner.remove_peer(device, peer)
    }
    fn peers(&self, device: &DeviceId) -> MbResult<Vec<DeviceId>> {
        self.inner.peers(device)
    }
    fn is_peer(&self, device: &DeviceId, peer: &DeviceId) -> MbResult<bool> {
        self.inner.is_peer(device, peer)
    }
    fn open_pair_token(
        &self,
        device: &DeviceId,
        token: &str,
        open: &TokenOpen,
    ) -> MbResult<OpenOutcome> {
        self.inner.open_pair_token(device, token, open)
    }
    fn close_pair_token(&self, device: &DeviceId, token: &str) -> MbResult<()> {
        self.inner.close_pair_token(device, token)
    }
    fn store(
        &self,
        env: &NewEnvelope<'_>,
        pair_token: Option<&str>,
        quota: &Quota,
        now: i64,
    ) -> MbResult<StoreOutcome> {
        self.inner.store(env, pair_token, quota, now)
    }
    fn fetch(
        &self,
        device: &DeviceId,
        after: u64,
        limit: u32,
        max_bytes: usize,
        now: i64,
    ) -> MbResult<Vec<Item>> {
        self.inner.fetch(device, after, limit, max_bytes, now)
    }
    fn count_after(&self, device: &DeviceId, after: u64, now: i64) -> MbResult<u64> {
        self.inner.count_after(device, after, now)
    }
    fn count(&self, device: &DeviceId, now: i64) -> MbResult<u64> {
        self.inner.count(device, now)
    }
    fn ack(&self, device: &DeviceId, cursors: &[u64], now: i64) -> MbResult<Vec<Acked>> {
        self.inner.ack(device, cursors, now)
    }
    fn expire(&self, now: i64, notice_ttl_ms: i64) -> MbResult<Vec<Expired>> {
        self.inner.expire(now, notice_ttl_ms)
    }
    fn log_connect(&self, device: &DeviceId, ip: &str, at: i64) -> MbResult<i64> {
        self.inner.log_connect(device, ip, at)
    }
    fn log_disconnect(&self, log_id: i64, at: i64) -> MbResult<()> {
        self.inner.log_disconnect(log_id, at)
    }
    fn prune_connection_logs(&self, before: i64) -> MbResult<u64> {
        self.inner.prune_connection_logs(before)
    }
    fn connection_logs(&self, device: &DeviceId) -> MbResult<Vec<(String, i64, Option<i64>)>> {
        self.inner.connection_logs(device)
    }
    fn totals(&self) -> MbResult<MailboxTotals> {
        self.inner.totals()
    }
}

#[tokio::test]
async fn a_device_removed_while_it_signs_in_is_not_let_on() {
    let mb = Arc::new(RemovedMidAuth::default());
    let relay = Relay::with(browser_config(), Arc::clone(&mb) as Arc<dyn Mailbox>).await;
    let page = key("page");
    let ws = browser(&relay, &page).await;
    leave(&relay, &page, ws).await;
    *mb.victim.lock().unwrap() = Some(id_of(&page));
    // The next sign-in finds it, then it is removed before the sign-in is
    // recorded: the relay answers that it was removed and closes.
    let mut req = relay.url().into_client_request().unwrap();
    req.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        HeaderValue::from_static(SUBPROTOCOL),
    );
    req.headers_mut()
        .insert("Origin", HeaderValue::from_static(PAGE));
    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let hello: frames::Hello = match ws.next().await.unwrap().unwrap() {
        Message::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("expected hello, got {other:?}"),
    };
    let opts = Options {
        mode: Mode::Pull,
        ts: Some(relay.now()),
        ..Options::default()
    };
    let auth = auth_frame(&page, &hello.nonce, "127.0.0.1", &opts);
    ws.send(Message::Text(
        frames::to_text("auth", Some("a"), auth).into(),
    ))
    .await
    .unwrap();
    let answer = next_text(&mut ws).await;
    assert_eq!(answer["op"], "err", "{answer}");
    assert_eq!(answer["code"], "relay.unavailable", "{answer}");
    loop {
        match ws.next().await {
            Some(Ok(Message::Close(Some(f)))) => {
                assert_eq!(u16::from(f.code), frames::close::NORMAL);
                break;
            }
            None | Some(Err(_)) => break,
            Some(Ok(_)) => {}
        }
    }
    assert!(!exists(&relay, &page), "not brought back by the sign-in");
    // Signing in again makes it a new device.
    let _ws = browser(&relay, &page).await;
    assert!(exists(&relay, &page));
}
