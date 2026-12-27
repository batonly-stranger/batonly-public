//! B's wire outbox against a real in-process relay (pairing-NEW-1): the
//! relay's answer about one row acts on that row or its device. The relay
//! and the connector read one manual clock, moved forward by the tests (the
//! relay takes an envelope whose `ts` is within 15 minutes of its clock).

#![allow(
    clippy::missing_panics_doc,
    clippy::too_many_lines,
    clippy::similar_names
)]
// Tests open the connector's SQLite files directly; product code goes
// through `sqlite_open` (the crate's `clippy.toml`, #1337).
#![allow(clippy::disallowed_methods)]

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use batonly_connector::daemon::{
    AgentSpec, Daemon, DaemonOptions, GrantSpec, ReceiveOutcome, SkillSpec,
};
use batonly_connector::runtime::fake::{FakeAdapter, openclaw_like};
use batonly_connector::runtime::{AdapterCapabilities, CancelSupport};
use batonly_core::envelope::{
    OpenContext, Opened, Payload, ReceiverState, SealParams, new_envelope_id, no_provisional,
    seal_payload,
};
use batonly_core::pairing::{Confirmation, PairingPayload};
use batonly_core::types::{DeviceId, Timestamp};
use batonly_relay::mailbox::{
    AllowOutcome, Item, Mailbox, MailboxError, MailboxTotals, MemoryMailbox, NewEnvelope,
    OpenOutcome, Quota, StoreOutcome, TokenOpen,
};
use batonly_relay_client::client::{Client, Event, Options as ClientOptions};
use batonly_relay_client::clock::{Clock as _, ManualClock};
use batonly_relay_client::device_dir::{DataDir, StoredPeer};
use batonly_relay_client::pairing::{self, Decision, Device, Inviter, Paired, PairingUi};
use serde_json::{Map, Value, json};

const T: Duration = Duration::from_secs(60);
/// The limit for what waits for B's next try for a device it holds back:
/// up to 5 minutes away (the longest wait between tries), whenever the
/// device takes envelopes again, plus room for a loaded machine.
const BACKOFF: Duration = Duration::from_mins(8);
const MIN: i64 = 60 * 1000;

/// The connector's clock: the relay's manual clock, plus an offset (a
/// computer whose clock is off).
#[derive(Clone)]
struct Shifted(ManualClock, Arc<AtomicI64>);

impl batonly_connector::clock::Clock for Shifted {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_millis(self.0.now_ms() + self.1.load(Ordering::SeqCst))
    }
}

mod common;

fn scratch(name: &str) -> common::Scratch {
    common::Scratch::new("batonly-wire-outbox", name)
}

struct SaveUi {
    dir: DataDir,
}

impl PairingUi for SaveUi {
    fn confirm(&self, _c: Confirmation) -> impl Future<Output = Decision> + Send {
        std::future::ready(Decision::Match)
    }

    fn persist(&self, paired: &Paired) -> Result<(), String> {
        self.dir
            .save_peer(&StoredPeer::from_paired(paired))
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

async fn pair(url: &str, b_dir: &Path, a_dir: &Path, a_name: &str) -> (DeviceId, DeviceId) {
    let (b_dd, a_dd) = (DataDir::new(b_dir), DataDir::new(a_dir));
    let (b_id, _) = b_dd.identity(Timestamp::now()).unwrap();
    let (a_id, _) = a_dd.identity(Timestamp::now()).unwrap();
    let opts = pairing::Options::default();
    let mut bc = Client::connect(url, b_id.device.signing_key(), &ClientOptions::default())
        .await
        .unwrap()
        .0;
    let mut ac = Client::connect(url, a_id.device.signing_key(), &ClientOptions::default())
        .await
        .unwrap()
        .0;
    let (b_dev, a_dev) = (
        Device {
            identity: &b_id,
            name: Some("B"),
            features: &[],
        },
        Device {
            identity: &a_id,
            name: Some(a_name),
            features: &[],
        },
    );
    let inviter = Inviter::open(&mut bc, b_dev, url, &opts).await.unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    let (b_ui, a_ui) = (SaveUi { dir: b_dd }, SaveUi { dir: a_dd });
    let (bp, ap) = tokio::join!(
        inviter.run(&mut bc, b_dev, &b_ui, &opts),
        pairing::join(payload, &mut ac, a_dev, &a_ui, &opts),
    );
    bp.unwrap();
    ap.unwrap();
    bc.close().await;
    ac.close().await;
    (b_id.device.device_id(), a_id.device.device_id())
}

fn agents() -> Vec<AgentSpec> {
    vec![AgentSpec {
        id: "research".into(),
        name: Some("Research assistant".into()),
        description: Some("Summarises things.".into()),
        skills: vec![SkillSpec {
            id: "summarise".into(),
            name: Some("Summarise".into()),
            description: Some("Summarise a text".into()),
            tags: vec![],
        }],
        mode3: None,
    }]
}

fn caps() -> AdapterCapabilities {
    AdapterCapabilities {
        cancel: CancelSupport::Stops,
        poll_interval: Duration::from_millis(5),
        ..openclaw_like()
    }
}

/// One relay and its clock, B, and two devices paired with it: Robin and
/// Alex.
struct Setup {
    relay: batonly_relay::Running,
    clock: ManualClock,
    offset: Arc<AtomicI64>,
    url: String,
    b: DeviceId,
    b_dir: common::Scratch,
    robin: DeviceId,
    robin_dir: common::Scratch,
    alex: DeviceId,
    alex_dir: common::Scratch,
    fake: FakeAdapter,
}

async fn setup(name: &str) -> Setup {
    setup_with(name, Arc::new(MemoryMailbox::new()), |_| {}).await
}

/// [`setup`] with this mailbox behind the relay and these relay limits.
async fn setup_with(
    name: &str,
    mailbox: Arc<dyn Mailbox>,
    tweak: impl FnOnce(&mut batonly_relay::config::Config),
) -> Setup {
    let clock = ManualClock::at_system_time();
    let mut c = batonly_relay::config::Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        relay_id: "127.0.0.1".to_owned(),
        ..batonly_relay::config::Config::default()
    };
    c.timeouts.sweep_ms = 3_600_000;
    c.timeouts.shutdown_grace_ms = 2_000;
    tweak(&mut c);
    let relay = batonly_relay::start(c, mailbox, Arc::new(clock.clone()))
        .await
        .unwrap();
    let url = relay.ws_url();
    let (b_dir, robin_dir, alex_dir) = (
        scratch(&format!("{name}-b")),
        scratch(&format!("{name}-robin")),
        scratch(&format!("{name}-alex")),
    );
    let (b, robin) = pair(&url, &b_dir, &robin_dir, "Robin").await;
    let (_, alex) = pair(&url, &b_dir, &alex_dir, "Alex").await;
    Setup {
        relay,
        clock,
        offset: Arc::new(AtomicI64::new(0)),
        url,
        b,
        b_dir,
        robin,
        robin_dir,
        alex,
        alex_dir,
        fake: FakeAdapter::new(caps(), Arc::new(batonly_connector::clock::SystemClock)),
    }
}

impl Setup {
    async fn start_b(&self) -> Daemon {
        let d = self.start_b_off_relay().await;
        assert!(d.wait_connected(T).await, "daemon connected");
        d
    }

    /// [`Self::start_b`], without waiting for the relay (held off it by a
    /// pairing guard, say).
    async fn start_b_off_relay(&self) -> Daemon {
        let mut o = DaemonOptions::new(self.b_dir.clone(), agents(), Arc::new(self.fake.clone()));
        o.tick = Duration::from_millis(100);
        o.orchestrator.ready_poll = Duration::from_millis(10);
        o.clock = Arc::new(Shifted(self.clock.clone(), Arc::clone(&self.offset)));
        // Frequent passes over the outbox.
        o.relay_timing.ping = Duration::from_millis(500);
        // The relay checks the auth timestamp against its own clock: B signs
        // this, plus how far its (manual) clock moved since, at each
        // connection.
        o.client.ts = Some(self.clock.now_ms());
        let d = Daemon::start(o).unwrap();
        assert!(d.wait_ready(T).await, "daemon reconciled");
        d
    }

    /// A bare relay connection for a paired device, counting what it gets.
    async fn connect(&self, dir: &Path) -> Client {
        let (ident, _) = DataDir::new(dir).identity(Timestamp::now()).unwrap();
        let mut c = Client::connect(
            &self.url,
            ident.device.signing_key(),
            &ClientOptions {
                ts: Some(self.clock.now_ms()),
                ..ClientOptions::default()
            },
        )
        .await
        .unwrap()
        .0;
        let _ = deliveries(&mut c, Duration::from_millis(300)).await;
        c
    }

    /// Robin removes B from its relay allowlist: the relay answers B's
    /// pushes to Robin with `relay.not_allowed`.
    async fn robin_refuses(&self, rc: &mut Client) {
        rc.peers_remove(&self.b).await.unwrap();
    }

    /// One `kind` envelope for B from the paired device whose data
    /// directory is `dir` (its `n`th since pairing).
    fn sealed_for_b(&self, dir: &Path, n: u64, kind: &str, body: Map<String, Value>) -> Value {
        let dd = DataDir::new(dir);
        let (ident, _) = dd.identity(Timestamp::now()).unwrap();
        let peer = dd.load_peer(&self.b).unwrap().unwrap();
        let now = Timestamp::from_unix_millis(self.clock.now_ms());
        seal_payload(
            &SealParams {
                sender: &ident.device,
                to: &self.b,
                recipient_enc_pk: &peer.record.enc_pk(),
                id: new_envelope_id(now).unwrap(),
                ts: u64::try_from(now.unix_millis()).unwrap(),
                ttl: 3600,
            },
            &Payload::new(peer.last_seq_sent + n, kind, body),
        )
        .unwrap()
        .to_value()
    }

    /// Robin sends B one `kind` envelope (its `n`th since pairing).
    async fn robin_sends(&self, rc: &mut Client, n: u64, kind: &str, body: Map<String, Value>) {
        let env = self.sealed_for_b(&self.robin_dir, n, kind, body);
        rc.push(&env, None).await.unwrap();
    }

    /// B receives one `kind` envelope from the device in `dir` (its `n`th
    /// since pairing), as the relay would deliver it. It is committed when
    /// this returns; [`acted_on_everything`] waits until it is finished.
    fn hands_b(&self, d: &Daemon, dir: &Path, n: u64, kind: &str, body: Map<String, Value>) {
        let env = self.sealed_for_b(dir, n, kind, body);
        // A store fault that may pass (a loaded Windows runner's "database or
        // disk is full") leaves the envelope unstored and unacked, and the
        // relay delivers it again: so does this, as often as it takes. Any
        // other outcome is final.
        let end = std::time::Instant::now() + T;
        loop {
            match d.handle().receive_envelope(&env) {
                ReceiveOutcome::StoreFailed if std::time::Instant::now() < end => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                outcome => {
                    assert_eq!(outcome, ReceiveOutcome::Accepted, "{kind} {n}");
                    return;
                }
            }
        }
    }

    /// Robin removes B from its relay allowlist and sends B a request
    /// naming a grant B never issued. Returns once B's answer (a
    /// rejection) waits in the outbox and the relay has refused a push to
    /// Robin.
    async fn robin_refuses_and_asks(&self, d: &Daemon, rc: &mut Client) {
        self.robin_refuses(rc).await;
        let now = Timestamp::from_unix_millis(self.clock.now_ms());
        self.robin_sends(rc, 1, "a2a.request", request_naming_no_grant(now))
            .await;
        until("B's answer to Robin waits", || {
            waiting_for(d, &self.robin) > 0
        })
        .await;
        refused_once(d, &self.robin).await;
    }
}

/// The envelopes delivered to `c` within `wait` (each acked).
async fn delivered(c: &mut Client, wait: Duration) -> Vec<Value> {
    let end = tokio::time::Instant::now() + wait;
    let mut out = Vec::new();
    loop {
        match tokio::time::timeout_at(end, c.next_event()).await {
            Ok(Ok(Event::Deliver(d))) => {
                if let Some(env) = d.env {
                    out.push(env);
                }
                c.ack(&[d.cursor]).await.unwrap();
            }
            Ok(Ok(_)) => {}
            Ok(Err(e)) => panic!("the relay connection failed: {e}"),
            Err(_) => return out,
        }
    }
}

/// How many envelopes were delivered to `c` within `wait`.
async fn deliveries(c: &mut Client, wait: Duration) -> usize {
    delivered(c, wait).await.len()
}

/// The envelopes delivered to `c` until at least one came, for at most `T`.
async fn some_delivery(c: &mut Client, what: &str) -> Vec<Value> {
    some_delivery_within(c, what, T).await
}

/// [`some_delivery`], for at most `limit`.
async fn some_delivery_within(c: &mut Client, what: &str, limit: Duration) -> Vec<Value> {
    let end = tokio::time::Instant::now() + limit;
    loop {
        let mut got = delivered(c, Duration::from_millis(500)).await;
        if !got.is_empty() {
            got.extend(delivered(c, Duration::from_millis(300)).await);
            return got;
        }
        assert!(
            tokio::time::Instant::now() < end,
            "{what}: nothing was delivered"
        );
    }
}

/// Open `env`, sent by `from`, as the device whose data directory is
/// `dir`, at `now`.
fn open_at(dir: &Path, from: &DeviceId, env: &Value, now: Timestamp) -> Opened {
    let (me, _) = DataDir::new(dir).identity(Timestamp::now()).unwrap();
    let id = me.device.device_id();
    let paired = |d: &DeviceId| d == from;
    batonly_core::envelope::open(
        &serde_json::to_vec(env).unwrap(),
        &OpenContext {
            me: &id,
            keys: &me.enc_keys,
            is_paired: &paired,
            provisional: &no_provisional,
            state: &ReceiverState::default(),
            now,
        },
    )
    .unwrap()
}

async fn until(what: &str, cond: impl FnMut() -> bool) {
    until_within(what, T, cond).await;
}

async fn until_within(what: &str, limit: Duration, mut cond: impl FnMut() -> bool) {
    let end = tokio::time::Instant::now() + limit;
    while !cond() {
        assert!(tokio::time::Instant::now() < end, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Waits until the relay has refused a push to `peer` (B is woken when it
/// seals, so the push follows at once; under load, a moment later).
async fn refused_once(d: &Daemon, peer: &DeviceId) {
    until("the relay refused a push", || {
        d.handle().refused_pushes(peer) >= 1
    })
    .await;
}

/// Waits until B has finished every envelope it received (acted on it or
/// set it aside; B takes each peer's rows one at a time in each lane,
/// and a loaded machine gets more time for a burst of them) and its queue of answers
/// is empty, for every recipient. A row that queues its answer is
/// finished once the answer is queued, not sealed: a flush that finds
/// another in progress leaves the answer to that one's next pass (#289),
/// which on a loaded runner can come after the row is done. So the queue
/// is read after the inbox. What B seals while a row runs, such as a
/// `peer.pong`, is sealed (or dropped by its rules) before the row is
/// finished.
async fn acted_on_everything(d: &Daemon) {
    let what = "B finished what it received and handed on every answer it queued";
    until_within(what, 4 * T, || {
        let h = d.handle();
        h.wire().pending_inbox().unwrap().is_empty()
            && h.orchestrator()
                .store()
                .pending_outbound()
                .unwrap()
                .is_empty()
    })
    .await;
}

/// How many envelopes of type `kind` B has sealed for `peer`.
fn sealed_kind(d: &Daemon, peer: &DeviceId, kind: &str) -> usize {
    d.handle()
        .wire()
        .sent_kinds(peer)
        .unwrap()
        .iter()
        .filter(|k| *k == kind)
        .count()
}

fn waiting_for(d: &Daemon, peer: &DeviceId) -> usize {
    d.handle()
        .wire()
        .pending_outbox()
        .unwrap()
        .iter()
        .filter(|r| r.peer == peer.as_str())
        .count()
}

/// The `h.ts` of each envelope waiting for `peer`.
fn waiting_ts(d: &Daemon, peer: &DeviceId) -> Vec<i64> {
    d.handle()
        .wire()
        .pending_outbox()
        .unwrap()
        .iter()
        .filter(|r| r.peer == peer.as_str())
        .map(|r| r.envelope["h"]["ts"].as_i64().unwrap())
        .collect()
}

fn request_naming_no_grant(now: Timestamp) -> Map<String, Value> {
    let id = || new_envelope_id(now).unwrap().as_str().to_owned();
    let Value::Object(m) = json!({
        "a2a_version": "1.0",
        "extensions": ["https://batonly.ai/ext/task/v1"],
        "rpc": {"jsonrpc": "2.0", "id": id(), "method": "SendMessage",
                "params": {"message": {"messageId": id(), "contextId": id(), "role": "ROLE_USER",
                                       "parts": [{"text": "hello"}]}}},
        "task": {"grant_id": id(), "grant_revision": 1, "agent_id": "research", "mode": 1}
    }) else {
        unreachable!()
    };
    m
}

/// A row waiting for one device, once older than the relay's clock window,
/// is sealed again under its first envelope ID and `seq`; the other
/// devices' rows go meanwhile, also across a restart; the row goes once its
/// device takes envelopes again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_row_does_not_hold_back_later_rows_for_other_devices() {
    let s = setup("held").await;
    let daemon = s.start_b().await;
    let mut ac = s.connect(&s.alex_dir).await;
    let mut rc = s.connect(&s.robin_dir).await;
    daemon
        .handle()
        .issue_grant(
            &s.alex,
            &GrantSpec {
                expect_new: true,
                ..GrantSpec::default()
            },
        )
        .await
        .unwrap();
    some_delivery(&mut ac, "the grant").await;

    s.robin_refuses_and_asks(&daemon, &mut rc).await;
    let sealed_at = waiting_ts(&daemon, &s.robin)[0];
    let first = daemon.handle().wire().pending_outbox().unwrap();
    let first = first.iter().find(|r| r.peer == s.robin.as_str()).unwrap();
    let (first_id, first_seq) = (first.envelope["h"]["id"].clone(), first.seq);
    // An answer to a device with no grant lives an hour.
    assert!(first.envelope["h"]["ttl"].as_u64().unwrap() <= 3600);

    // The row and its payload are kept across a restart.
    daemon.shutdown().await;
    let daemon = s.start_b().await;
    assert_eq!(waiting_for(&daemon, &s.robin), 1);

    // Past the relay's 15 minutes. B revokes Alex's grant; the revocation
    // reaches Alex.
    s.clock.advance_ms(16 * MIN);
    daemon.handle().revoke_grant(&s.alex, "test").await.unwrap();
    some_delivery(&mut ac, "the revocation").await;
    until("nothing waits for Alex", || {
        waiting_for(&daemon, &s.alex) == 0
    })
    .await;
    assert!(daemon.handle().send_raw(&s.alex, "card.list", Map::new()));
    some_delivery(&mut ac, "a later envelope").await;

    // Robin's row still waits, sealed again with a fresh `ts`.
    until_within("Robin's row is sealed again", BACKOFF, || {
        waiting_ts(&daemon, &s.robin)
            .first()
            .is_some_and(|ts| *ts >= sealed_at + 16 * MIN)
    })
    .await;

    // Robin allows B again: the answer goes, sealed again under its first
    // envelope ID and `seq`, and opens.
    rc.peers_allow(&s.b).await.unwrap();
    let got = some_delivery_within(&mut rc, "B's answer to Robin", BACKOFF).await;
    assert_eq!(got.len(), 1);
    assert_eq!(got[0]["h"]["id"], first_id);
    assert!(got[0]["h"]["ts"].as_i64().unwrap() >= sealed_at + 16 * MIN);
    let opened = open_at(
        &s.robin_dir,
        &s.b,
        &got[0],
        Timestamp::from_unix_millis(s.clock.now_ms()),
    );
    assert_eq!(opened.payload.kind, "a2a.response");
    assert_eq!(opened.payload.seq, first_seq);
    until("nothing waits for Robin", || {
        waiting_for(&daemon, &s.robin) == 0
    })
    .await;
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// A row the relay refuses for this computer's clock is kept, and goes once
/// the clock is right.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_row_refused_for_this_computers_clock_waits_for_the_clock() {
    let s = setup("clock").await;
    let daemon = s.start_b().await;
    let mut ac = s.connect(&s.alex_dir).await;

    s.offset.store(20 * MIN, Ordering::SeqCst);
    assert!(daemon.handle().send_raw(&s.alex, "card.list", Map::new()));
    assert_eq!(deliveries(&mut ac, Duration::from_secs(3)).await, 0);
    assert!(waiting_for(&daemon, &s.alex) >= 1, "kept, not dropped");

    s.offset.store(0, Ordering::SeqCst);
    some_delivery(&mut ac, "the envelope sealed with the wrong clock").await;
    until("nothing waits for Alex", || {
        waiting_for(&daemon, &s.alex) == 0
    })
    .await;
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// A device that has refused B's envelopes for an hour gets nothing new
/// sealed; a row whose lifetime ended while it waited is dropped; the
/// other devices are not affected; once the device takes an envelope
/// again, B seals for it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_refusing_for_an_hour_gets_nothing_new_until_it_is_back() {
    let s = setup("hour").await;
    let daemon = s.start_b().await;
    let mut ac = s.connect(&s.alex_dir).await;
    let mut rc = s.connect(&s.robin_dir).await;

    s.robin_refuses(&mut rc).await;
    // A card list lives a day; a ping an hour.
    assert!(daemon.handle().send_raw(&s.robin, "card.list", Map::new()));
    refused_once(&daemon, &s.robin).await;
    assert!(daemon.handle().send_raw(&s.robin, "peer.ping", Map::new()));
    assert_eq!(waiting_for(&daemon, &s.robin), 2);

    s.clock.advance_ms(61 * MIN);
    until("the ping, past its lifetime, is dropped", || {
        waiting_for(&daemon, &s.robin) == 1
    })
    .await;
    assert!(
        !daemon.handle().send_raw(&s.robin, "card.list", Map::new()),
        "nothing new is sealed for it"
    );
    assert_eq!(waiting_for(&daemon, &s.robin), 1);

    assert!(daemon.handle().send_raw(&s.alex, "card.list", Map::new()));
    some_delivery(&mut ac, "Alex's envelope").await;

    // Once Robin takes an envelope again, B seals for it again.
    rc.peers_allow(&s.b).await.unwrap();
    until_within("nothing waits for Robin", BACKOFF, || {
        waiting_for(&daemon, &s.robin) == 0
    })
    .await;
    some_delivery(&mut rc, "what waited for Robin").await;
    assert!(
        daemon.handle().send_raw(&s.robin, "card.list", Map::new()),
        "sealing for it starts again"
    );
    some_delivery(&mut rc, "a new envelope for Robin").await;
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// A grant and cards dropped while their device refused B's envelopes go
/// to it once it takes an envelope again; what was not lost (B's key
/// statement) is not sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dropped_grant_goes_to_the_device_once_it_is_back() {
    let s = setup("resend").await;
    let daemon = s.start_b().await;
    let mut rc = s.connect(&s.robin_dir).await;

    s.robin_refuses(&mut rc).await;
    assert!(daemon.handle().send_raw(&s.robin, "card.list", Map::new()));
    refused_once(&daemon, &s.robin).await;
    s.clock.advance_ms(61 * MIN);
    // Dropped: Robin has refused for over an hour.
    daemon
        .handle()
        .issue_grant(
            &s.robin,
            &GrantSpec {
                expect_new: true,
                ..GrantSpec::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        waiting_for(&daemon, &s.robin),
        1,
        "only the card list waits"
    );

    rc.peers_allow(&s.b).await.unwrap();
    let mut kinds = Vec::new();
    let end = tokio::time::Instant::now() + BACKOFF;
    while !["grant.issue", "card.update"]
        .iter()
        .all(|k| kinds.iter().any(|x: &String| x == k))
    {
        assert!(
            tokio::time::Instant::now() < end,
            "not everything came: {kinds:?}"
        );
        for env in delivered(&mut rc, Duration::from_millis(500)).await {
            let o = open_at(
                &s.robin_dir,
                &s.b,
                &env,
                Timestamp::from_unix_millis(s.clock.now_ms()),
            );
            kinds.push(o.payload.kind);
        }
    }
    for env in delivered(&mut rc, Duration::from_secs(2)).await {
        kinds.push(
            open_at(
                &s.robin_dir,
                &s.b,
                &env,
                Timestamp::from_unix_millis(s.clock.now_ms()),
            )
            .payload
            .kind,
        );
    }
    assert!(
        !kinds.iter().any(|k| k == "identity.update"),
        "not lost, not sent: {kinds:?}"
    );
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// Cards for a change of the own-device mark, dropped while their device
/// has refused B's envelopes for over an hour, are not tried again on
/// every tick (each try takes a card revision and logs a drop): they go
/// once the device takes envelopes again, built with the mark as it
/// stands then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cards_for_a_mark_change_dropped_while_refused_go_once_the_device_is_back() {
    let s = setup("own-resend").await;
    let daemon = s.start_b().await;
    let h = daemon.handle();
    let mut rc = s.connect(&s.robin_dir).await;
    let grant = h
        .issue_grant(
            &s.robin,
            &GrantSpec {
                expect_new: true,
                ..GrantSpec::default()
            },
        )
        .await
        .unwrap();
    let record = DataDir::new(&s.b_dir)
        .load_peer(&s.robin)
        .unwrap()
        .unwrap()
        .record;
    let shown = batonly_connector::daemon::own_device::Shown::of(&record);
    assert_eq!(h.set_own_device(&s.robin, &shown).await, Ok(false));
    // What the last cards sent to Robin said about the mark.
    let said = format!("own_device_card/{}", s.robin);
    until("the cards say it is an own device", || {
        h.wire().meta(&said).unwrap().is_some()
    })
    .await;
    let _ = delivered(&mut rc, Duration::from_secs(1)).await;

    s.robin_refuses(&mut rc).await;
    assert!(h.send_raw(&s.robin, "card.list", Map::new()));
    refused_once(&daemon, &s.robin).await;
    s.clock.advance_ms(61 * MIN);
    let cards = sealed_kind(&daemon, &s.robin, "card.update");
    let revision = format!("card/{}/research", grant.grant_id);
    let _ = h.clear_own_device(&s.robin).await;
    assert_eq!(
        sealed_kind(&daemon, &s.robin, "card.update"),
        cards,
        "dropped"
    );
    assert!(
        h.wire().meta(&said).unwrap().is_some(),
        "cards without the mark are still owed"
    );
    let tried = h.wire().meta(&revision).unwrap();
    let ticks = h.passes();
    until("a few ticks", || h.passes() >= ticks + 5).await;
    assert_eq!(
        h.wire().meta(&revision).unwrap(),
        tried,
        "not tried again on every tick"
    );

    // Back: the cards go, saying what holds now.
    rc.peers_allow(&s.b).await.unwrap();
    let end = tokio::time::Instant::now() + BACKOFF;
    loop {
        let got = delivered(&mut rc, Duration::from_millis(500)).await;
        if got.iter().any(|env| {
            open_at(
                &s.robin_dir,
                &s.b,
                env,
                Timestamp::from_unix_millis(s.clock.now_ms()),
            )
            .payload
            .kind
                == "card.update"
        }) {
            break;
        }
        assert!(tokio::time::Instant::now() < end, "no cards came");
    }
    until("the cards said it is not an own device", || {
        h.wire().meta(&said).unwrap().is_none()
    })
    .await;
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// A row that waited a few minutes and is refused for its clock (this
/// computer's clock 10 minutes behind the relay's) is sealed again and
/// pushed once more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_row_minutes_old_refused_for_its_clock_is_sealed_again_and_goes() {
    let s = setup("aged").await;
    s.offset.store(-10 * MIN, Ordering::SeqCst);
    let daemon = s.start_b().await;
    let mut rc = s.connect(&s.robin_dir).await;
    s.robin_refuses(&mut rc).await;
    assert!(daemon.handle().send_raw(&s.robin, "card.list", Map::new()));
    refused_once(&daemon, &s.robin).await;
    let first = waiting_ts(&daemon, &s.robin)[0];
    // Six minutes old by B's clock, 16 by the relay's.
    s.clock.advance_ms(6 * MIN);
    rc.peers_allow(&s.b).await.unwrap();
    let got = some_delivery_within(&mut rc, "the card list", BACKOFF).await;
    let ts = got[0]["h"]["ts"].as_i64().unwrap();
    assert!(
        ts >= first + 6 * MIN - 1000,
        "sealed again: {ts} vs {first}"
    );
    until("nothing waits for Robin", || {
        waiting_for(&daemon, &s.robin) == 0
    })
    .await;
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// A row from before payloads were kept, too old to push, and a row that
/// does not parse are dropped in the pass; the rows after them go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rows_that_cant_go_are_dropped_and_the_rest_go() {
    let s = setup("bad").await;
    let daemon = s.start_b().await;
    let mut ac = s.connect(&s.alex_dir).await;
    daemon.shutdown().await;
    {
        let path = s.b_dir.join("connector").join("wire.sqlite");
        let w = batonly_connector::daemon::wire::WireStore::open(&path).unwrap();
        let old = Timestamp::from_unix_millis(s.clock.now_ms() - 20 * MIN);
        for id in [new_envelope_id(old).unwrap(), new_envelope_id(old).unwrap()] {
            w.seal_once(id.as_str(), &s.alex, "a2a.event", old, |_| {
                Ok(json!({"h": {"id": id.as_str(), "ts": old.unix_millis(), "ttl": 3600}}))
            })
            .unwrap();
        }
        drop(w);
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute(
            "UPDATE outbox SET envelope = 'not json' WHERE rowid = (SELECT MAX(rowid) FROM outbox)",
            [],
        )
        .unwrap();
    }
    let daemon = s.start_b().await;
    assert!(daemon.handle().send_raw(&s.alex, "card.list", Map::new()));
    let got = some_delivery(&mut ac, "the card list").await;
    assert_eq!(got.len(), 1);
    until("nothing waits for Alex", || {
        waiting_for(&daemon, &s.alex) == 0
    })
    .await;
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// A row whose first push the relay stored, though B never learned it (the
/// answer lost with the connection), and that is then sealed again for its
/// age, comes back as a duplicate: the row is done, and the recipient gets
/// the envelope once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_repush_of_a_row_the_relay_already_stored_is_a_duplicate_and_is_cleared() {
    let s = setup("dup").await;
    let daemon = s.start_b().await;
    let mut rc = s.connect(&s.robin_dir).await;
    s.robin_refuses_and_asks(&daemon, &mut rc).await;
    let row = daemon
        .handle()
        .wire()
        .pending_outbox()
        .unwrap()
        .into_iter()
        .find(|r| r.peer == s.robin.as_str())
        .unwrap();
    daemon.shutdown().await;

    // While B is stopped, its first copy reaches the relay: pushed as B,
    // the answer never recorded in B's outbox.
    rc.peers_allow(&s.b).await.unwrap();
    let mut bc = s.connect(&s.b_dir).await;
    let ok = bc.push(&row.envelope, None).await.unwrap();
    assert!(!ok.duplicate);
    bc.close().await;
    let got = some_delivery(&mut rc, "the first copy").await;
    assert_eq!(got.len(), 1);
    assert_eq!(got[0]["h"]["id"], row.envelope["h"]["id"]);

    // Past the relay's clock window, B starts again: the row is sealed
    // again under the same ID, the relay answers `duplicate: true`, and the
    // row is done.
    s.clock.advance_ms(16 * MIN);
    let daemon = s.start_b().await;
    until("the row is done", || waiting_for(&daemon, &s.robin) == 0).await;
    // Done by being sealed again and pushed, not by being dropped: the row
    // holds the second copy, under the same ID.
    let kept = daemon.handle().wire().sent_envelopes(&s.robin).unwrap();
    let (_, env) = kept
        .iter()
        .find(|(_, e)| e["h"]["id"] == row.envelope["h"]["id"])
        .unwrap();
    assert!(
        env["h"]["ts"].as_i64().unwrap() >= row.envelope["h"]["ts"].as_i64().unwrap() + 16 * MIN
    );
    assert_eq!(
        deliveries(&mut rc, Duration::from_secs(3)).await,
        0,
        "delivered once"
    );
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// A memory mailbox that fails to store envelopes for chosen devices, as a
/// relay whose storage has trouble with them (`relay.internal`).
#[derive(Default)]
struct Faulty {
    inner: MemoryMailbox,
    failing: std::sync::Mutex<std::collections::HashSet<DeviceId>>,
}

impl Faulty {
    fn fail(&self, d: &DeviceId) {
        self.failing.lock().unwrap().insert(d.clone());
    }

    fn heal(&self) {
        self.failing.lock().unwrap().clear();
    }
}

type MbResult<T> = Result<T, MailboxError>;

impl Mailbox for Faulty {
    fn register_device(&self, device: &DeviceId, now: i64) -> MbResult<bool> {
        self.inner.register_device(device, now)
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
        if self.failing.lock().unwrap().contains(env.to) {
            return Err(MailboxError("a test fault".into()));
        }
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
    fn ack(
        &self,
        device: &DeviceId,
        cursors: &[u64],
        now: i64,
    ) -> MbResult<Vec<batonly_relay::mailbox::Acked>> {
        self.inner.ack(device, cursors, now)
    }
    fn expire(
        &self,
        now: i64,
        notice_ttl_ms: i64,
    ) -> MbResult<Vec<batonly_relay::mailbox::Expired>> {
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

/// Relay faults answered for three devices: the fourth device gets its
/// envelope, the three devices' envelopes are kept, and they go once the
/// relay heals.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_faults_hold_back_only_their_devices() {
    let faulty = Arc::new(Faulty::default());
    let s = setup_with("faults", faulty.clone(), |_| {}).await;
    let (x1_dir, x2_dir) = (scratch("faults-x1"), scratch("faults-x2"));
    let (_, x1) = pair(&s.url, &s.b_dir, &x1_dir, "X1").await;
    let (_, x2) = pair(&s.url, &s.b_dir, &x2_dir, "X2").await;
    let daemon = s.start_b().await;
    let mut ac = s.connect(&s.alex_dir).await;
    let bad = [s.robin.clone(), x1, x2];
    for d in &bad {
        faulty.fail(d);
        assert!(daemon.handle().send_raw(d, "card.list", Map::new()));
    }
    assert!(daemon.handle().send_raw(&s.alex, "card.list", Map::new()));
    some_delivery(&mut ac, "Alex's envelope, past three relay faults").await;
    until("each faulty device was tried", || {
        bad.iter().all(|d| daemon.handle().refused_pushes(d) >= 1)
    })
    .await;
    for d in &bad {
        assert_eq!(waiting_for(&daemon, d), 1, "kept, not dropped");
    }
    faulty.heal();
    until_within("the faulty devices' envelopes went", BACKOFF, || {
        bad.iter().all(|d| waiting_for(&daemon, d) == 0)
    })
    .await;
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// The device's own push rate limit pauses every push for the time the
/// relay asks; nothing is dropped, and everything goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_device_rate_limit_pauses_pushes_and_loses_nothing() {
    let s = setup_with("rate", Arc::new(MemoryMailbox::new()), |c| {
        c.limits.push_per_min = 120;
        c.limits.push_burst = 10;
    })
    .await;
    let daemon = s.start_b().await;
    let mut ac = s.connect(&s.alex_dir).await;
    // The relay's bucket refills by its (manual) clock: after pairing.
    s.clock.advance_ms(10_000);
    for _ in 0..30 {
        assert!(daemon.handle().send_raw(&s.alex, "card.list", Map::new()));
    }
    let mut got = 0;
    let end = tokio::time::Instant::now() + T;
    while got < 30 {
        assert!(tokio::time::Instant::now() < end, "only {got} of 30 came");
        got += deliveries(&mut ac, Duration::from_millis(500)).await;
        // Half a second of the relay's time per round: one push more.
        s.clock.advance_ms(500);
    }
    assert_eq!(got, 30);
    assert_eq!(waiting_for(&daemon, &s.alex), 0);
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// A refusing device gets no more than the row cap waiting, and an answer
/// to a request it sends then is capped too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusing_device_gets_no_more_than_the_row_cap() {
    let s = setup("cap").await;
    let daemon = s.start_b().await;
    let mut rc = s.connect(&s.robin_dir).await;
    s.robin_refuses(&mut rc).await;
    assert!(daemon.handle().send_raw(&s.robin, "card.list", Map::new()));
    refused_once(&daemon, &s.robin).await;
    let mut n = 1;
    while daemon.handle().send_raw(&s.robin, "card.list", Map::new()) {
        n += 1;
        assert!(n <= 600, "no cap");
    }
    assert_eq!(n, 500);
    assert_eq!(waiting_for(&daemon, &s.robin), 500);
    s.hands_b(&daemon, &s.robin_dir, 1, "peer.ping", Map::new());
    acted_on_everything(&daemon).await;
    assert_eq!(waiting_for(&daemon, &s.robin), 500, "the answer is capped");
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// While a device refuses B's envelopes, the envelopes it sends B leave
/// its refusals in place: each brings its next try forward at most once
/// per 30 s, and past the hour nothing new is sealed for it but what
/// answers an envelope received after the latest refusal. Once it takes an
/// envelope, the state dropped meanwhile goes to it, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn envelopes_from_a_refusing_device_leave_its_refusals_in_place() {
    let s = setup("keeps").await;
    let daemon = s.start_b().await;
    let mut rc = s.connect(&s.robin_dir).await;
    s.robin_refuses(&mut rc).await;
    assert!(daemon.handle().send_raw(&s.robin, "card.list", Map::new()));
    refused_once(&daemon, &s.robin).await;
    s.clock.advance_ms(61 * MIN);
    // Dropped (Robin has refused for over an hour), and noted.
    daemon
        .handle()
        .issue_grant(
            &s.robin,
            &GrantSpec {
                expect_new: true,
                ..GrantSpec::default()
            },
        )
        .await
        .unwrap();
    let before = daemon.handle().refused_pushes(&s.robin);
    let started = std::time::Instant::now();
    // The first envelope brings Robin's next try forward: a refusal at
    // this moment of the (stopped) clock.
    s.hands_b(&daemon, &s.robin_dir, 1, "peer.ping", Map::new());
    acted_on_everything(&daemon).await;
    until("the early try was made", || {
        daemon.handle().refused_pushes(&s.robin) > before
    })
    .await;
    // Its answer may have been sealed before that refusal; nothing that
    // answers an envelope received since is.
    let waiting = waiting_for(&daemon, &s.robin);
    assert!(waiting <= 2, "{waiting} waiting");
    for n in 2..=30 {
        s.hands_b(&daemon, &s.robin_dir, n, "peer.ping", Map::new());
    }
    acted_on_everything(&daemon).await;
    assert_eq!(
        waiting_for(&daemon, &s.robin),
        waiting,
        "no answer to an envelope received since the latest refusal is sealed"
    );
    assert!(
        !daemon.handle().send_raw(&s.robin, "card.list", Map::new()),
        "nothing new is sealed for it"
    );
    // One early try per 30 s, and the tries of its own wait (5 s, then
    // twice as long each time): far fewer than one per envelope, the
    // bound growing with the time the envelopes took.
    let refused = daemon.handle().refused_pushes(&s.robin) - before;
    let allowed = 3 + started.elapsed().as_secs() / 5;
    assert!(
        refused <= allowed,
        "{refused} refused pushes for 30 envelopes"
    );

    rc.peers_allow(&s.b).await.unwrap();
    let now = || Timestamp::from_unix_millis(s.clock.now_ms());
    let mut kinds: Vec<String> = Vec::new();
    let end = tokio::time::Instant::now() + BACKOFF;
    while !kinds.iter().any(|k| k == "grant.issue") {
        assert!(
            tokio::time::Instant::now() < end,
            "the grant never came: {kinds:?}"
        );
        for env in delivered(&mut rc, Duration::from_millis(500)).await {
            kinds.push(open_at(&s.robin_dir, &s.b, &env, now()).payload.kind);
        }
    }
    // It goes on taking envelopes; the lost state is not sent again.
    for n in 31..=35 {
        s.hands_b(&daemon, &s.robin_dir, n, "peer.ping", Map::new());
    }
    acted_on_everything(&daemon).await;
    until("everything for Robin went", || {
        waiting_for(&daemon, &s.robin) == 0
    })
    .await;
    let end = tokio::time::Instant::now() + T;
    while !kinds.iter().any(|k| k == "peer.pong") {
        assert!(tokio::time::Instant::now() < end, "no pong came: {kinds:?}");
        for env in delivered(&mut rc, Duration::from_millis(500)).await {
            kinds.push(open_at(&s.robin_dir, &s.b, &env, now()).payload.kind);
        }
    }
    for env in delivered(&mut rc, Duration::from_millis(500)).await {
        kinds.push(open_at(&s.robin_dir, &s.b, &env, now()).payload.kind);
    }
    let count = |k: &str| kinds.iter().filter(|x| *x == k).count();
    assert_eq!(count("grant.issue"), 1, "{kinds:?}");
    assert_eq!(count("identity.update"), 0, "not lost, not sent: {kinds:?}");
    assert!(count("peer.pong") >= 1, "{kinds:?}");
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// 25 envelopes sealed to a key B doesn't have draw one key statement,
/// and errors only within the device's budget (10 in all for a device
/// with no grant; the clock stands still, so nothing is refilled).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_key_envelopes_draw_a_bounded_number_of_key_statements() {
    let s = setup("stale").await;
    let daemon = s.start_b().await;
    let dd = DataDir::new(&s.robin_dir);
    let (ident, _) = dd.identity(Timestamp::now()).unwrap();
    let peer = dd.load_peer(&s.b).unwrap().unwrap();
    let wrong = batonly_core::crypto::EncryptionSecret::generate()
        .unwrap()
        .public_key();
    for n in 1..=25 {
        let now = Timestamp::from_unix_millis(s.clock.now_ms());
        let env = seal_payload(
            &SealParams {
                sender: &ident.device,
                to: &s.b,
                recipient_enc_pk: &wrong,
                id: new_envelope_id(now).unwrap(),
                ts: u64::try_from(now.unix_millis()).unwrap(),
                ttl: 3600,
            },
            &Payload::new(peer.last_seq_sent + n, "peer.ping", Map::new()),
        )
        .unwrap()
        .to_value();
        // Refused, and answered, before this returns.
        assert_eq!(
            daemon.handle().receive_envelope(&env),
            ReceiveOutcome::Dropped(batonly_core::envelope::ErrorCode::StaleKey)
        );
    }
    let k = daemon.handle().wire().sent_kinds(&s.robin).unwrap();
    assert_eq!(
        sealed_kind(&daemon, &s.robin, "identity.update"),
        1,
        "{k:?}"
    );
    assert_eq!(sealed_kind(&daemon, &s.robin, "envelope.error"), 9, "{k:?}");
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// A grant whose agents run any task without asking, with room for
/// `concurrent_tasks` at once.
fn open_grant(concurrent_tasks: u64) -> GrantSpec {
    GrantSpec {
        expect_new: true,
        default_skill_policy: batonly_core::grant::SkillPolicy::Auto,
        concurrent_tasks,
        ..GrantSpec::default()
    }
}

/// A `SendMessage` for a new Mode 1 task under `grant`.
fn task_request(now: Timestamp, grant: &batonly_core::grant::Grant) -> Map<String, Value> {
    let mut m = request_naming_no_grant(now);
    m["task"]["grant_id"] = json!(grant.grant_id);
    m["task"]["grant_revision"] = json!(grant.revision);
    m
}

/// Another JSON-RPC request, with no task sidecar.
fn rpc_request(now: Timestamp, method: &str, params: &Value) -> Map<String, Value> {
    let Value::Object(m) = json!({
        "a2a_version": "1.0",
        "extensions": ["https://batonly.ai/ext/task/v1"],
        "rpc": {"jsonrpc": "2.0", "id": new_envelope_id(now).unwrap().as_str(),
                "method": method, "params": params},
    }) else {
        unreachable!()
    };
    m
}

/// The `a2a.response` envelopes B sealed for the device in `dir`, opened:
/// each one's `ttl` and JSON-RPC answer.
fn answers(s: &Setup, d: &Daemon, peer: &DeviceId, dir: &Path) -> Vec<(u64, Value)> {
    let now = Timestamp::from_unix_millis(s.clock.now_ms());
    d.handle()
        .wire()
        .sent_envelopes(peer)
        .unwrap()
        .into_iter()
        .filter(|(kind, _)| kind == "a2a.response")
        .map(|(_, env)| {
            let o = open_at(dir, &s.b, &env, now);
            (
                env["h"]["ttl"].as_u64().unwrap(),
                o.payload.body["rpc"].clone(),
            )
        })
        .collect()
}

/// The answer that tells a device with a live grant its task's ID keeps
/// the default lifetime (7 days: the device may be away for days, and it
/// learns the ID from nothing else); an error answer lives an hour, and so
/// does any answer to a device with no live grant.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_task_answer_for_a_device_with_a_grant_keeps_the_default_lifetime() {
    const WEEK_S: u64 = 7 * 24 * 3600;
    let s = setup("lifetime").await;
    let daemon = s.start_b().await;
    let grant = daemon
        .handle()
        .issue_grant(&s.alex, &open_grant(2))
        .await
        .unwrap();
    let now = Timestamp::from_unix_millis(s.clock.now_ms());
    s.hands_b(
        &daemon,
        &s.alex_dir,
        1,
        "a2a.request",
        task_request(now, &grant),
    );
    s.hands_b(
        &daemon,
        &s.alex_dir,
        2,
        "a2a.request",
        rpc_request(now, "GetTask", &json!({"id": "no-such-task"})),
    );
    s.hands_b(
        &daemon,
        &s.robin_dir,
        1,
        "a2a.request",
        request_naming_no_grant(now),
    );
    acted_on_everything(&daemon).await;

    // The `GetTask` takes the fast lane and the `SendMessage` the slow one,
    // so the two answers are not sealed in the order of the requests.
    let mut alex = answers(&s, &daemon, &s.alex, &s.alex_dir);
    assert_eq!(alex.len(), 2, "{alex:?}");
    alex.sort_by_key(|(_, rpc)| rpc["error"].is_object());
    let (ttl, rpc) = &alex[0];
    assert!(rpc["result"]["task"]["id"].is_string(), "{rpc}");
    assert_eq!(*ttl, WEEK_S, "the answer that carries the task's ID");
    let (ttl, rpc) = &alex[1];
    assert!(rpc["error"].is_object(), "{rpc}");
    assert_eq!(*ttl, 3600, "an error answer");

    let robin = answers(&s, &daemon, &s.robin, &s.robin_dir);
    assert_eq!(robin.len(), 1, "{robin:?}");
    let (ttl, rpc) = &robin[0];
    assert!(rpc["result"]["task"]["id"].is_string(), "{rpc}");
    assert_eq!(*ttl, 3600, "an answer to a device with no grant");
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// A burst of requests over a device's budget (120 for a device with a
/// live grant; the clock stands still, so nothing is refilled): B acts on
/// the first 120 and on no more. Every task it created is in an answer,
/// and every task the runtime was given is one of those. A `SendMessage`
/// or `CancelTask` over the budget gets a small `-32603` answer echoing
/// its ID, up to 30 of them; a `GetTask` over the budget, and any request
/// past those 30, gets nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_over_the_budget_get_small_error_answers_then_none() {
    use batonly_core::a2a::TaskState as S;
    // Requests arrive this many at a time (see below).
    const BATCH: usize = 10;
    let s = setup("burst").await;
    let daemon = s.start_b().await;
    let grant = daemon
        .handle()
        .issue_grant(&s.alex, &open_grant(64))
        .await
        .unwrap();
    let now = Timestamp::from_unix_millis(s.clock.now_ms());
    let cancel = || rpc_request(now, "CancelTask", &json!({"id": "no-such-task"}));
    let get = || rpc_request(now, "GetTask", &json!({"id": "no-such-task"}));
    let send = || task_request(now, &grant);
    // Within the budget: 100 cancels, 20 new tasks. Over it: 10 new tasks
    // and 20 cancels answered, 5 GetTask and 5 new tasks not.
    let mut plan: Vec<(Map<String, Value>, &str)> = Vec::new();
    plan.extend((0..100).map(|_| (cancel(), "acted")));
    plan.extend((0..20).map(|_| (send(), "acted")));
    plan.extend((0..10).map(|_| (send(), "busy")));
    plan.extend((0..5).map(|_| (get(), "silent")));
    plan.extend((0..20).map(|_| (cancel(), "busy")));
    plan.extend((0..5).map(|_| (send(), "silent")));
    let id_of = |body: &Map<String, Value>| body["rpc"]["id"].as_str().unwrap().to_owned();
    let busy_ids: std::collections::HashSet<String> = plan
        .iter()
        .filter(|(_, what)| *what == "busy")
        .map(|(b, _)| id_of(b))
        .collect();
    let silent_ids: std::collections::HashSet<String> = plan
        .iter()
        .filter(|(_, what)| *what == "silent")
        .map(|(b, _)| id_of(b))
        .collect();
    // The requests arrive in order, a few at a time, each batch acted on
    // before the next arrives. A peer's slow lane holds at most 16 waiting
    // `SendMessage` rows; one that does not fit is refused at once with the
    // small busy answer, in budget or not (that is the lane's contract, and
    // it spends a busy answer). A runner that falls behind the test would
    // fill the lane with the 35 `SendMessage` rows of this burst, and the
    // counts below would then depend on timing. Batches of 10 keep the lane
    // from filling whatever the speed, and the budget is still drawn in the
    // order the requests were sent.
    //
    // Whether a request is acted on is decided in the order it arrived, but
    // the busy answers (30 at most) are taken when the item runs, and a
    // `CancelTask` (fast lane) and a `SendMessage` (slow lane) run side by
    // side. So a batch holds one lane's requests only: whenever the next
    // request takes the other lane, the ones before it are acted on first
    // (else a `SendMessage` that is to get nothing could take the 30th busy
    // answer ahead of a `CancelTask` that is to get it).
    let is_slow = |body: &Map<String, Value>| body["rpc"]["method"] == json!("SendMessage");
    let mut last: Option<bool> = None;
    for (n, (body, _)) in plan.into_iter().enumerate() {
        let slow = is_slow(&body);
        if (n > 0 && n % BATCH == 0) || last.is_some_and(|l| l != slow) {
            acted_on_everything(&daemon).await;
        }
        last = Some(slow);
        s.hands_b(
            &daemon,
            &s.alex_dir,
            u64::try_from(n).unwrap() + 1,
            "a2a.request",
            body,
        );
    }
    acted_on_everything(&daemon).await;

    let all = answers(&s, &daemon, &s.alex, &s.alex_dir);
    assert_eq!(all.len(), 150, "{} answers", all.len());
    let answered: std::collections::HashSet<String> = all
        .iter()
        .filter_map(|(_, rpc)| rpc["result"]["task"]["id"].as_str().map(str::to_owned))
        .collect();
    let busy: Vec<&(u64, Value)> = all
        .iter()
        .filter(|(_, rpc)| rpc["error"]["code"] == json!(batonly_core::a2a::codes::INTERNAL_ERROR))
        .collect();
    assert_eq!(busy.len(), 30);
    for (ttl, rpc) in &busy {
        assert_eq!(*ttl, 3600, "{rpc}");
        assert!(
            busy_ids.contains(rpc["id"].as_str().unwrap()),
            "a busy answer to {rpc}"
        );
    }
    for (_, rpc) in &all {
        assert!(
            !silent_ids.contains(rpc["id"].as_str().unwrap_or_default()),
            "answered: {rpc}"
        );
    }
    let tasks: Vec<String> = daemon
        .handle()
        .orchestrator()
        .store()
        .tasks_in_states(&[
            S::Submitted,
            S::Working,
            S::InputRequired,
            S::AuthRequired,
            S::Completed,
            S::Failed,
            S::Canceled,
            S::Rejected,
        ])
        .unwrap()
        .into_iter()
        .filter(|t| t.requester == s.alex)
        .map(|t| t.task_id)
        .collect();
    assert_eq!(tasks.len(), 20, "requests over the budget create no task");
    assert_eq!(answered.len(), 20);
    for t in &tasks {
        assert!(answered.contains(t), "task {t} was never answered");
    }
    let ran = s.fake.submissions();
    assert!(!ran.is_empty(), "the tasks were admitted and run");
    for sub in &ran {
        assert!(
            answered.contains(&sub.task_id),
            "task {} ran with no answer",
            sub.task_id
        );
    }
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// A Mode 2 `SendMessage` naming a grant B never issued, with a key.
fn mode2_request_naming_no_grant(now: Timestamp) -> Map<String, Value> {
    let mut m = request_naming_no_grant(now);
    m["task"]["mode"] = json!(2);
    m["task"]["caps"] = json!({"spend_usd": "0.50", "wall_clock_s": 1800});
    m["task"]["credential"] = json!({
        "credential_id": new_envelope_id(now).unwrap().as_str(),
        "provider": "openrouter", "format": "openai-chat-completions",
        "base_url": "https://openrouter.ai/api/v1", "api_key": "sk-or-v1-TEST-KEY",
        "limit_usd": "0.50",
        "expires_at": Timestamp::from_unix_millis(now.unix_millis() + 24 * 60 * MIN),
    });
    m
}

/// Mode 2 requests refused at admission, from a device with no grant: the
/// key release each one draws comes out of the device's budget like the
/// request itself (10 in all; the clock stands still, so nothing is
/// refilled). Every request acted on is answered, and its key released;
/// three more get the small error answer, the rest nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_refused_at_admission_draw_key_releases_within_the_budget() {
    let s = setup("release").await;
    let daemon = s.start_b().await;
    let now = Timestamp::from_unix_millis(s.clock.now_ms());
    // One request at a time: B has finished a request and handed on its
    // answers (`acted_on_everything`: the row is done and the queue of
    // answers is empty) before the next draws on the budget. Handed all
    // at once, on a loaded host a later request's small answer can draw
    // before an earlier request's release, and that release is dropped for
    // the budget (a loss the product allows: A's own sweep deletes the
    // key), so the counts below would not be exact.
    for n in 1..=8 {
        s.hands_b(
            &daemon,
            &s.robin_dir,
            n,
            "a2a.request",
            mode2_request_naming_no_grant(now),
        );
        acted_on_everything(&daemon).await;
    }
    let k = daemon.handle().wire().sent_kinds(&s.robin).unwrap();
    // Two of the budget per request: five requests are acted on; the
    // other three get the small error answer (3 for a device with no
    // grant).
    assert_eq!(sealed_kind(&daemon, &s.robin, "a2a.response"), 8, "{k:?}");
    assert_eq!(
        sealed_kind(&daemon, &s.robin, "credential.release"),
        5,
        "{k:?}"
    );
    assert_eq!(k.len(), 13, "{k:?}");
    // More of them draw nothing more.
    for n in 9..=16 {
        s.hands_b(
            &daemon,
            &s.robin_dir,
            n,
            "a2a.request",
            mode2_request_naming_no_grant(now),
        );
    }
    acted_on_everything(&daemon).await;
    let k = daemon.handle().wire().sent_kinds(&s.robin).unwrap();
    assert_eq!(k.len(), 13, "{k:?}");
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// Re-verification requests B refuses (they name keys B does not hold),
/// from a device with no grant: the results they draw come out of the
/// device's budget (10).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_reverification_requests_draw_results_within_the_budget() {
    let s = setup("verify").await;
    let daemon = s.start_b().await;
    let (ident, _) = DataDir::new(&s.robin_dir)
        .identity(Timestamp::now())
        .unwrap();
    let own = ident.enc_keys.current_statement().kid.clone();
    let now = Timestamp::from_unix_millis(s.clock.now_ms());
    for n in 1..=25 {
        let Value::Object(body) = json!({
            "session": new_envelope_id(now).unwrap().as_str(),
            "initiator_kid": own.as_str(),
            // Not B's key: refused.
            "responder_kid": own.as_str(),
            "commit": "A".repeat(43),
        }) else {
            unreachable!()
        };
        s.hands_b(&daemon, &s.robin_dir, n, "pair.verify.request", body);
    }
    acted_on_everything(&daemon).await;
    let k = daemon.handle().wire().sent_kinds(&s.robin).unwrap();
    assert_eq!(
        sealed_kind(&daemon, &s.robin, "pair.verify.result"),
        10,
        "{k:?}"
    );
    assert_eq!(k.len(), 10, "{k:?}");
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// State dropped for a device that refused B's envelopes goes again from
/// the tick once nothing is held back for it, though the device took no
/// envelope in between (nothing was left for it to take).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lost_state_goes_again_once_nothing_is_held_back() {
    let s = setup("tick").await;
    let daemon = s.start_b().await;
    let mut rc = s.connect(&s.robin_dir).await;
    s.robin_refuses(&mut rc).await;
    // A card list lives a day.
    assert!(daemon.handle().send_raw(&s.robin, "card.list", Map::new()));
    refused_once(&daemon, &s.robin).await;
    s.clock.advance_ms(61 * MIN);
    // Dropped (Robin has refused for over an hour), and noted.
    daemon
        .handle()
        .issue_grant(
            &s.robin,
            &GrantSpec {
                expect_new: true,
                ..GrantSpec::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(sealed_kind(&daemon, &s.robin, "grant.issue"), 0);
    // The card list's lifetime ends: nothing waits for Robin any more, so
    // there is nothing it could take.
    s.clock.advance_ms(24 * 60 * MIN);
    until("the grant is sealed again", || {
        sealed_kind(&daemon, &s.robin, "grant.issue") == 1
    })
    .await;
    // Robin allows B again: the grant reaches it.
    rc.peers_allow(&s.b).await.unwrap();
    let mut kinds: Vec<String> = Vec::new();
    let end = tokio::time::Instant::now() + T;
    while !kinds.iter().any(|k| k == "grant.issue") {
        assert!(
            tokio::time::Instant::now() < end,
            "the grant never came: {kinds:?}"
        );
        for env in delivered(&mut rc, Duration::from_millis(500)).await {
            let now = Timestamp::from_unix_millis(s.clock.now_ms());
            kinds.push(open_at(&s.robin_dir, &s.b, &env, now).payload.kind);
        }
    }
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// A row from before payloads were kept can't be sealed again. Between 10
/// and 15 minutes old, the relay may still take it as it was sealed: it is
/// pushed that way, not dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_row_with_no_kept_payload_goes_as_it_was_sealed_while_the_relay_takes_it() {
    let s = setup("as-sealed").await;
    let daemon = s.start_b().await;
    let mut ac = s.connect(&s.alex_dir).await;
    daemon.shutdown().await;
    let old = Timestamp::from_unix_millis(s.clock.now_ms() - 12 * MIN);
    let id = new_envelope_id(old).unwrap();
    {
        let dd = DataDir::new(&s.b_dir);
        let (b_ident, _) = dd.identity(Timestamp::now()).unwrap();
        let alex = dd.load_peer(&s.alex).unwrap().unwrap();
        let path = s.b_dir.join("connector").join("wire.sqlite");
        let w = batonly_connector::daemon::wire::WireStore::open(&path).unwrap();
        // Sealed, with no payload kept, as an earlier build did.
        w.seal_once(id.as_str(), &s.alex, "card.list", old, |seq| {
            seal_payload(
                &SealParams {
                    sender: &b_ident.device,
                    to: &s.alex,
                    recipient_enc_pk: &alex.record.enc_pk(),
                    id: id.clone(),
                    ts: u64::try_from(old.unix_millis()).unwrap(),
                    ttl: 3600,
                },
                &Payload::new(seq, "card.list", Map::new()),
            )
            .map(|e| e.to_value())
            .map_err(|e| e.to_string())
        })
        .unwrap();
    }
    let daemon = s.start_b().await;
    let got = some_delivery(&mut ac, "the row from the earlier build").await;
    assert_eq!(got.len(), 1);
    assert_eq!(got[0]["h"]["id"], json!(id.as_str()));
    assert_eq!(got[0]["h"]["ts"].as_i64().unwrap(), old.unix_millis());
    until("nothing waits for Alex", || {
        waiting_for(&daemon, &s.alex) == 0
    })
    .await;
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// A device whose grant expired holds no live grant: an answer that
/// carries a task's ID lives an hour, not the default.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_task_answer_for_a_device_whose_grant_expired_lives_an_hour() {
    let s = setup("expired").await;
    let daemon = s.start_b().await;
    let now = Timestamp::from_unix_millis(s.clock.now_ms());
    let grant = daemon
        .handle()
        .issue_grant(
            &s.alex,
            &GrantSpec {
                expires_at: Some(Timestamp::from_unix_millis(now.unix_millis() + 120 * MIN)),
                ..open_grant(2)
            },
        )
        .await
        .unwrap();
    s.hands_b(
        &daemon,
        &s.alex_dir,
        1,
        "a2a.request",
        task_request(now, &grant),
    );
    acted_on_everything(&daemon).await;
    let first = answers(&s, &daemon, &s.alex, &s.alex_dir);
    assert_eq!(first.len(), 1, "{first:?}");
    let task = first[0].1["result"]["task"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(first[0].0, 7 * 24 * 3600, "the grant is live");

    s.clock.advance_ms(180 * MIN);
    let now = Timestamp::from_unix_millis(s.clock.now_ms());
    s.hands_b(
        &daemon,
        &s.alex_dir,
        2,
        "a2a.request",
        rpc_request(now, "GetTask", &json!({"id": task})),
    );
    acted_on_everything(&daemon).await;
    let all = answers(&s, &daemon, &s.alex, &s.alex_dir);
    assert_eq!(all.len(), 2, "{all:?}");
    let (ttl, rpc) = &all[1];
    assert_eq!(rpc["result"]["id"], json!(task), "{rpc}");
    assert_eq!(*ttl, 3600, "the grant expired");
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// A `credential.provide` takes from the device's budget when it is
/// dispatched, whatever it holds (10 for a device with no grant; the clock
/// stands still): after one ping and nine of them, a ping draws no answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_from_a_device_is_counted_before_it_is_acted_on() {
    let s = setup("provide").await;
    let daemon = s.start_b().await;
    s.hands_b(&daemon, &s.robin_dir, 1, "peer.ping", Map::new());
    for n in 2..=10 {
        let Value::Object(body) = json!({"task_id": "no-such-task"}) else {
            unreachable!()
        };
        s.hands_b(&daemon, &s.robin_dir, n, "credential.provide", body);
    }
    s.hands_b(&daemon, &s.robin_dir, 11, "peer.ping", Map::new());
    acted_on_everything(&daemon).await;
    let k = daemon.handle().wire().sent_kinds(&s.robin).unwrap();
    assert_eq!(sealed_kind(&daemon, &s.robin, "peer.pong"), 1, "{k:?}");
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// The re-verification results B's user did not ask for, from a timer (a
/// session that timed out) and from a restart (a session the restart
/// ended), come out of the device's budget (10 for a device with no
/// grant; the clock stands still between them): nine pings after each
/// draw nine answers, the tenth none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reverification_results_of_a_timer_or_a_restart_are_counted() {
    let s = setup("verify-timer").await;
    let daemon = s.start_b().await;
    daemon.handle().reverify_start(&s.robin).unwrap();
    // B's own request: not counted.
    assert_eq!(sealed_kind(&daemon, &s.robin, "pair.verify.request"), 1);
    s.clock.advance_ms(16 * MIN);
    until("the session timed out", || {
        sealed_kind(&daemon, &s.robin, "pair.verify.result") == 1
    })
    .await;
    for n in 1..=10 {
        s.hands_b(&daemon, &s.robin_dir, n, "peer.ping", Map::new());
    }
    acted_on_everything(&daemon).await;
    assert_eq!(sealed_kind(&daemon, &s.robin, "peer.pong"), 9);

    // A session the restart ends: its result is counted against a fresh
    // budget.
    daemon.handle().reverify_start(&s.robin).unwrap();
    daemon.shutdown().await;
    let daemon = s.start_b().await;
    until("the restart ended the session", || {
        sealed_kind(&daemon, &s.robin, "pair.verify.result") == 2
    })
    .await;
    for n in 11..=20 {
        s.hands_b(&daemon, &s.robin_dir, n, "peer.ping", Map::new());
    }
    acted_on_everything(&daemon).await;
    assert_eq!(sealed_kind(&daemon, &s.robin, "peer.pong"), 18);
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// The note of what was dropped for a device, written by hand in a form B
/// never writes itself (a space after the colon), so a test can tell it
/// from one B wrote.
const HAND_NOTE: &str = r#"{"kinds": ["grant.issue"]}"#;
/// The same note as B writes it.
const B_NOTE: &str = r#"{"kinds":["grant.issue"]}"#;

fn note_key(peer: &DeviceId) -> String {
    format!("resend/{peer}")
}

/// Run `sql` on one of B's stores while B runs.
fn on_store(s: &Setup, file: &str, sql: &str) {
    let c = rusqlite::Connection::open(s.b_dir.join("connector").join(file)).unwrap();
    c.busy_timeout(Duration::from_secs(30)).unwrap();
    c.execute_batch(sql).unwrap();
}

/// What was dropped for a device stays noted while its grant can't be read
/// (the store fails), however many ticks run; once the grant reads again,
/// it goes from the tick.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lost_state_stays_noted_while_the_grant_cant_be_read() {
    let s = setup("note-unread").await;
    let daemon = s.start_b().await;
    daemon
        .handle()
        .issue_grant(
            &s.robin,
            &GrantSpec {
                expect_new: true,
                ..GrantSpec::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(sealed_kind(&daemon, &s.robin, "grant.issue"), 1);
    on_store(
        &s,
        "tasks.sqlite",
        "ALTER TABLE grants RENAME TO grants_away",
    );
    let handle = daemon.handle();
    let wire = handle.wire();
    wire.set_meta(&note_key(&s.robin), HAND_NOTE).unwrap();
    let ticks = daemon.handle().passes();
    until("ticks ran", || daemon.handle().passes() >= ticks + 5).await;
    assert_eq!(
        wire.meta(&note_key(&s.robin)).unwrap().as_deref(),
        Some(HAND_NOTE),
        "kept while the grant can't be read"
    );
    on_store(
        &s,
        "tasks.sqlite",
        "ALTER TABLE grants_away RENAME TO grants",
    );
    until("the grant goes again", || {
        sealed_kind(&daemon, &s.robin, "grant.issue") == 2
    })
    .await;
    // The note goes when the resend has tried everything, a step after the
    // grant was sealed.
    until("the note goes", || {
        wire.meta(&note_key(&s.robin)).unwrap().is_none()
    })
    .await;
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// What was dropped for a device and could not be sealed again for now (a
/// store fault) is noted again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lost_state_not_sealed_for_now_is_noted_again() {
    let s = setup("note-again").await;
    let daemon = s.start_b().await;
    daemon
        .handle()
        .issue_grant(
            &s.robin,
            &GrantSpec {
                expect_new: true,
                ..GrantSpec::default()
            },
        )
        .await
        .unwrap();
    on_store(
        &s,
        "wire.sqlite",
        "ALTER TABLE outbox RENAME TO outbox_away",
    );
    let handle = daemon.handle();
    let wire = handle.wire();
    wire.set_meta(&note_key(&s.robin), HAND_NOTE).unwrap();
    // The note is never absent while it is sent again: it stays until
    // everything was tried, then becomes what is noted again.
    until("the tick sent it again and noted it again", || {
        let note = wire.meta(&note_key(&s.robin)).unwrap();
        assert!(note.is_some(), "the note stays while it is sent again");
        note.as_deref() == Some(B_NOTE)
    })
    .await;
    let ticks = handle.passes();
    until("ticks ran", || handle.passes() >= ticks + 3).await;
    assert_eq!(
        wire.meta(&note_key(&s.robin)).unwrap().as_deref(),
        Some(B_NOTE),
        "noted again"
    );
    on_store(
        &s,
        "wire.sqlite",
        "ALTER TABLE outbox_away RENAME TO outbox",
    );
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// What was dropped for a device is forgotten with the device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lost_state_goes_with_a_forgotten_device() {
    let s = setup("note-forget").await;
    let daemon = s.start_b().await;
    let mut rc = s.connect(&s.robin_dir).await;
    // While Robin refuses, the tick leaves its note alone.
    s.robin_refuses(&mut rc).await;
    assert!(daemon.handle().send_raw(&s.robin, "card.list", Map::new()));
    refused_once(&daemon, &s.robin).await;
    let handle = daemon.handle();
    let wire = handle.wire();
    wire.set_meta(&note_key(&s.robin), HAND_NOTE).unwrap();
    // Sealed after the pairing by Robin's clock (B ignores an older one).
    s.clock.advance_ms(MIN);
    s.hands_b(&daemon, &s.robin_dir, 1, "pair.remove", Map::new());
    acted_on_everything(&daemon).await;
    assert_eq!(wire.meta(&note_key(&s.robin)).unwrap(), None);
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// A `card.list` whose cards were dropped for the budget does not count as
/// answered: the next one, with a token, is answered at once (a device
/// with a live grant has 120; the clock stands still until the test moves
/// it).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_card_list_dropped_for_the_budget_leaves_the_next_one_due() {
    let s = setup("card-list").await;
    let daemon = s.start_b().await;
    daemon
        .handle()
        .issue_grant(&s.alex, &open_grant(2))
        .await
        .unwrap();
    for n in 1..=120 {
        s.hands_b(&daemon, &s.alex_dir, n, "peer.ping", Map::new());
    }
    s.hands_b(&daemon, &s.alex_dir, 121, "card.list", Map::new());
    acted_on_everything(&daemon).await;
    assert_eq!(sealed_kind(&daemon, &s.alex, "peer.pong"), 120);
    let cards = sealed_kind(&daemon, &s.alex, "card.update");
    // One token more.
    s.clock.advance_ms(2_000);
    s.hands_b(&daemon, &s.alex_dir, 122, "card.list", Map::new());
    acted_on_everything(&daemon).await;
    assert_eq!(sealed_kind(&daemon, &s.alex, "card.update"), cards + 1);
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// #572 (a #587 follow-up): a `card.list` that fails (here: no grant)
/// takes the 10 s slot as one answered does, so the next one within 10 s
/// is ignored, even once a grant exists.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_card_list_that_fails_takes_the_slot_too() {
    let s = setup("card-list-fails").await;
    let daemon = s.start_b().await;
    let start = std::time::Instant::now();
    s.hands_b(&daemon, &s.alex_dir, 1, "card.list", Map::new());
    acted_on_everything(&daemon).await;
    assert_eq!(sealed_kind(&daemon, &s.alex, "card.update"), 0, "no grant");
    daemon
        .handle()
        .issue_grant(&s.alex, &open_grant(2))
        .await
        .unwrap();
    let cards = sealed_kind(&daemon, &s.alex, "card.update");
    s.hands_b(&daemon, &s.alex_dir, 2, "card.list", Map::new());
    acted_on_everything(&daemon).await;
    // Only meaningful while the slot (10 s, by the real clock) lasts.
    if start.elapsed() < Duration::from_secs(9) {
        assert_eq!(
            sealed_kind(&daemon, &s.alex, "card.update"),
            cards,
            "the second card.list is too soon"
        );
    } else {
        eprintln!(
            "a_card_list_that_fails_takes_the_slot_too: skipped the check, {:?} passed (the slot is 10 s)",
            start.elapsed()
        );
    }
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// #572 (R12M-10): an `a2a.request` that does not parse is answered with
/// a JSON-RPC error that echoes its `id` only when that is short.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_malformed_request_echoes_only_a_short_id() {
    let s = setup("malformed-id").await;
    let daemon = s.start_b().await;
    let body = |id: Value| {
        let Value::Object(m) = json!({"rpc": {"jsonrpc": "2.0", "id": id, "method": 7}}) else {
            unreachable!()
        };
        m
    };
    s.hands_b(&daemon, &s.alex_dir, 1, "a2a.request", body(json!("m-1")));
    s.hands_b(
        &daemon,
        &s.alex_dir,
        2,
        "a2a.request",
        body(json!("x".repeat(300))),
    );
    acted_on_everything(&daemon).await;
    let got: Vec<Value> = answers(&s, &daemon, &s.alex, &s.alex_dir)
        .into_iter()
        .map(|(_, rpc)| rpc)
        .collect();
    assert_eq!(got.len(), 2, "{got:?}");
    assert!(
        got.iter().all(|r| r["error"]["code"] == json!(-32600)),
        "{got:?}"
    );
    assert_eq!(got[0]["id"], json!("m-1"));
    assert_eq!(got[1]["id"], Value::Null, "a long id is not echoed");
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// #572 (R12M-01/02): after `relay.rate_limited`, what a heavy drawer drew
/// waits past the pause, while the other device's envelopes and B's own
/// envelopes to the heavy drawer go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_the_rate_limit_a_heavy_drawers_drawn_rows_wait_and_the_rest_goes() {
    let s = setup_with("drawer-hold", Arc::new(MemoryMailbox::new()), |c| {
        c.limits.push_per_min = 120;
        c.limits.push_burst = 10;
    })
    .await;
    let daemon = s.start_b().await;
    let mut ac = s.connect(&s.alex_dir).await;
    let mut rc = s.connect(&s.robin_dir).await;
    s.clock.advance_ms(10_000);
    // A grant, so Alex can draw 70 pongs (more than half a granted burst).
    daemon
        .handle()
        .issue_grant(&s.alex, &open_grant(2))
        .await
        .unwrap();
    let _ = some_delivery(&mut ac, "the grant").await;
    s.clock.advance_ms(10_000);
    for n in 1..=70 {
        s.hands_b(&daemon, &s.alex_dir, n, "peer.ping", Map::new());
    }
    acted_on_everything(&daemon).await;
    // The relay's burst goes, then it rate-limits B; once every pong is
    // sealed, a rate limit holds what Alex drew.
    until("what Alex drew is held", || {
        daemon.handle().drawn_held(&s.alex)
    })
    .await;
    let _ = delivered(&mut ac, Duration::from_millis(300)).await;
    let alex_waiting = waiting_for(&daemon, &s.alex);
    assert!(alex_waiting > 0);
    // Robin's envelopes, and one of B's own to Alex, after the pause.
    for _ in 0..3 {
        assert!(daemon.handle().send_raw(&s.robin, "peer.ping", Map::new()));
    }
    assert!(daemon.handle().send_raw(&s.alex, "peer.ping", Map::new()));
    s.clock.advance_ms(3_000);
    let mut robin = 0;
    let mut alex = 0;
    let end = tokio::time::Instant::now() + T;
    while robin < 3 {
        assert!(
            tokio::time::Instant::now() < end,
            "only {robin} of 3 came to Robin"
        );
        robin += deliveries(&mut rc, Duration::from_millis(300)).await;
        alex += deliveries(&mut ac, Duration::from_millis(100)).await;
    }
    alex += deliveries(&mut ac, Duration::from_millis(300)).await;
    // What waits is read first and the hold last: a hold still on at the
    // end was on throughout.
    let still_waiting = waiting_for(&daemon, &s.alex);
    if daemon.handle().drawn_held(&s.alex) {
        assert_eq!(alex, 1, "only B's own envelope went to Alex");
        assert_eq!(still_waiting, alex_waiting, "its pongs still wait");
    } else {
        eprintln!(
            "after_the_rate_limit_a_heavy_drawers_drawn_rows_wait_and_the_rest_goes: the hold ended before the check; skipped it"
        );
    }
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// Where B's own `pair.remove` for `peer` stands.
fn delivery(s: &Setup, peer: &DeviceId, envelope: &str) -> batonly_connector::daemon::Delivery {
    batonly_connector::daemon::unpair_progress(&s.b_dir, peer, envelope)
        .unwrap()
        .delivery
}

/// B's user unpairs Robin while B is off the relay (a pairing guard holds
/// it off). The `pair.remove` waits; 16 minutes later, with Robin's pin
/// long forgotten, it is sealed again to the pin it unpaired and goes, and
/// Robin opens it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bs_own_pair_remove_is_sealed_again_to_the_forgotten_pin() {
    use batonly_connector::daemon::Delivery;
    let s = setup("unpair-reseal").await;
    let guard = DataDir::new(&s.b_dir).pairing_guard().unwrap();
    let daemon = s.start_b_off_relay().await;
    let mut rc = s.connect(&s.robin_dir).await;
    let u = daemon.handle().unpair(&s.robin).await.unwrap();
    assert!(u.queued, "{u:?}");
    let envelope = u.envelope.unwrap();
    assert!(
        DataDir::new(&s.b_dir)
            .load_peer(&s.robin)
            .unwrap()
            .is_none()
    );
    let first = waiting_ts(&daemon, &s.robin)[0];
    assert_eq!(delivery(&s, &s.robin, &envelope), Delivery::Waiting);

    s.clock.advance_ms(16 * MIN);
    drop(guard);
    let got = some_delivery_within(&mut rc, "the pair.remove", BACKOFF).await;
    assert_eq!(got.len(), 1);
    assert_eq!(got[0]["h"]["id"], envelope.as_str());
    assert!(got[0]["h"]["ts"].as_i64().unwrap() >= first + 16 * MIN);
    let opened = open_at(
        &s.robin_dir,
        &s.b,
        &got[0],
        Timestamp::from_unix_millis(s.clock.now_ms()),
    );
    assert_eq!(opened.payload.kind, "pair.remove");
    until("the relay took it", || {
        delivery(&s, &s.robin, &envelope) == Delivery::Taken
    })
    .await;
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// B's user unpairs Robin while B is off the relay, and the two pair
/// again before B is back on it: the old pair's `pair.remove` is dropped
/// just before it would be pushed (it would undo the new pair), and the
/// new pin stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bs_own_pair_remove_is_dropped_once_the_device_is_paired_again() {
    use batonly_connector::daemon::Delivery;
    let s = setup("unpair-again").await;
    let guard = DataDir::new(&s.b_dir).pairing_guard().unwrap();
    let daemon = s.start_b_off_relay().await;
    let mut rc = s.connect(&s.robin_dir).await;
    let mut old = DataDir::new(&s.b_dir).load_peer(&s.robin).unwrap().unwrap();
    let u = daemon.handle().unpair(&s.robin).await.unwrap();
    let envelope = u.envelope.unwrap();
    assert_eq!(waiting_for(&daemon, &s.robin), 1);

    // A new pin of Robin, as pairing again writes it.
    old.record.paired_at = old.record.paired_at.plus_seconds(5);
    old.peer_paired_at_ms = old.peer_paired_at_ms.map(|t| t + 5000);
    DataDir::new(&s.b_dir).save_peer(&old).unwrap();
    drop(guard);
    until("the pair.remove given up", || {
        delivery(&s, &s.robin, &envelope) == Delivery::GivenUp
    })
    .await;
    assert_eq!(waiting_for(&daemon, &s.robin), 0);
    let got = delivered(&mut rc, Duration::from_secs(2)).await;
    assert!(
        got.iter().all(|e| e["h"]["id"] != envelope.as_str()),
        "{got:?}"
    );
    let kept = DataDir::new(&s.b_dir).load_peer(&s.robin).unwrap().unwrap();
    assert_eq!(kept.record.paired_at, old.record.paired_at);
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}

/// B's user unpairs Robin, which had already taken B off its allowlist
/// (it unpaired B too): the relay refuses the `pair.remove` with
/// `relay.not_allowed`, and it is given up at once with the unpairing's
/// record (the forgotten device's keys and name), not held for 7 days.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bs_own_pair_remove_refused_by_the_device_is_given_up() {
    use batonly_connector::daemon::Delivery;
    let s = setup("unpair-refused").await;
    let daemon = s.start_b().await;
    let mut rc = s.connect(&s.robin_dir).await;
    s.robin_refuses(&mut rc).await;
    let u = daemon.handle().unpair(&s.robin).await.unwrap();
    let envelope = u.envelope.unwrap();
    until("the pair.remove given up", || {
        delivery(&s, &s.robin, &envelope) == Delivery::GivenUp
    })
    .await;
    assert_eq!(waiting_for(&daemon, &s.robin), 0);
    // Gone with it (or, when the push beat the command's own last write
    // of the record, at the next tick).
    until("the unpairing's record gone", || {
        daemon
            .handle()
            .wire()
            .meta(&format!("unpairing/{}", s.robin))
            .unwrap()
            .is_none()
    })
    .await;
    daemon.shutdown().await;
    let _ = s.relay.shutdown().await;
}
