//! A's side of unpairing and device key rotation (#15) end to end on one
//! machine: an in-process relay, pairing, B's connector daemon with the
//! fake runtime, and A's [`Requester`]. A unpairs and B revokes; B unpairs
//! A; B rotates its device key and A pins the new key unverified, refuses
//! to send to it, and once a re-verification with the new key matches,
//! trusts it and runs a task on it. Forged removals and rotations change
//! nothing.

#![allow(
    clippy::missing_panics_doc,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::assert_is_empty
)]
// Tests open the connector's SQLite files directly; product code goes
// through `sqlite_open` (the crate's `clippy.toml`, #1337).
#![allow(clippy::disallowed_methods)]

#[path = "unpair_e2e/card_timing_lines.rs"]
mod card_timing_lines;
mod common;
#[path = "unpair_e2e/invite_after_removal.rs"]
mod invite_after_removal;
#[path = "unpair_e2e/old_identity_c17.rs"]
mod old_identity_c17;
#[path = "unpair_e2e/own_device_not_erased.rs"]
mod own_device_not_erased;
#[path = "unpair_e2e/remove_order_c92.rs"]
mod remove_order_c92;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use batonly_client::model::ReverifyStage;
use batonly_client::model::{PeerStatus, TaskState, reason};
use batonly_client::requester::{
    Received, Requester, SendTask, UnpairOutcome, peer_views, pending_rotations,
    unconfirmed_unpairings,
};
use batonly_client::store::Store;
use batonly_connector::daemon::{
    AgentSpec, Daemon, DaemonOptions, GrantSpec, ReceiveOutcome, SkillSpec,
};
use batonly_connector::runtime::fake::{Behaviour, FakeAdapter, openclaw_like};
use batonly_connector::runtime::{AdapterCapabilities, CancelSupport};
use batonly_core::crypto::DeviceIdentity;
use batonly_core::crypto::DeviceKey;
use batonly_core::envelope::{
    ErrorCode, OpenContext, Opened, Payload, ReceiverState, SealParams, new_envelope_id,
    no_provisional, seal_payload,
};
use batonly_core::grant::GrantStatus;
use batonly_core::pairing::reverify::{Notice, PresentedLog, Reverifier};
use batonly_core::pairing::{Confirmation, PairingPayload, Rotation};
use batonly_core::types::{DeviceId, Timestamp};
use batonly_relay::mailbox::MemoryMailbox;
use batonly_relay_client::client::{Client, Options as ClientOptions};
use batonly_relay_client::device_dir::{DataDir, StoredPeer};
use batonly_relay_client::pairing::{self, Decision, Device, Inviter, Paired, PairingUi};
use common::IssueTied as _;
use serde_json::{Value, json};

/// How long a wait may take (Windows runners are slower).
const T: Duration = Duration::from_secs(if cfg!(windows) { 90 } else { 30 });

struct Relay {
    running: batonly_relay::Running,
}

impl Relay {
    async fn start() -> Self {
        let mut c = batonly_relay::config::Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            relay_id: "127.0.0.1".to_owned(),
            ..batonly_relay::config::Config::default()
        };
        c.timeouts.sweep_ms = 3_600_000;
        c.timeouts.shutdown_grace_ms = 2_000;
        let running = batonly_relay::start(
            c,
            Arc::new(MemoryMailbox::new()),
            Arc::new(batonly_relay_client::clock::SystemClock),
        )
        .await
        .unwrap();
        Self { running }
    }

    fn url(&self) -> String {
        self.running.ws_url()
    }

    /// A relay whose control ops (`peers.*`, `device.purge`) are limited
    /// to `per_min` a minute.
    async fn start_limited(per_min: u32) -> Self {
        let mut c = batonly_relay::config::Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            relay_id: "127.0.0.1".to_owned(),
            ..batonly_relay::config::Config::default()
        };
        c.limits.control_ops_per_min = per_min;
        c.timeouts.sweep_ms = 3_600_000;
        c.timeouts.shutdown_grace_ms = 2_000;
        let running = batonly_relay::start(
            c,
            Arc::new(MemoryMailbox::new()),
            Arc::new(batonly_relay_client::clock::SystemClock),
        )
        .await
        .unwrap();
        Self { running }
    }
}

fn scratch(name: &str) -> common::Scratch {
    common::Scratch::new("batonly-unpair", name)
}

/// Matches at once and saves the pair to the data directory.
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

/// Pair B (inviter) and A (joiner) over the relay. Returns (B's, A's)
/// device IDs.
async fn pair(relay: &Relay, b_dir: &Path, a_dir: &Path) -> (DeviceId, DeviceId) {
    pair_with_a_behind(relay, b_dir, a_dir, 0).await
}

/// [`pair`], with A's clock `lag_s` seconds behind B's.
async fn pair_with_a_behind(
    relay: &Relay,
    b_dir: &Path,
    a_dir: &Path,
    lag_s: i64,
) -> (DeviceId, DeviceId) {
    let (b_dd, a_dd) = (DataDir::new(b_dir), DataDir::new(a_dir));
    let (b_id, _) = b_dd.identity(Timestamp::now()).unwrap();
    let (a_id, _) = a_dd.identity(Timestamp::now()).unwrap();
    let opts = pairing::Options::default();
    let a_opts = pairing::Options {
        now: Arc::new(move || Timestamp::now().plus_seconds(-lag_s)),
        ..pairing::Options::default()
    };
    let url = relay.url();
    let mut bc = Client::connect(&url, b_id.device.signing_key(), &ClientOptions::default())
        .await
        .unwrap()
        .0;
    let mut ac = Client::connect(&url, a_id.device.signing_key(), &ClientOptions::default())
        .await
        .unwrap()
        .0;
    let (b_dev, a_dev) = (
        Device {
            identity: &b_id,
            name: Some("Sam's MacBook"),
            features: &[],
        },
        Device {
            identity: &a_id,
            name: Some("Alex's laptop"),
            features: &[],
        },
    );
    let inviter = Inviter::open(&mut bc, b_dev, &url, &opts).await.unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    let (b_ui, a_ui) = (SaveUi { dir: b_dd }, SaveUi { dir: a_dd });
    let (bp, ap) = tokio::join!(
        inviter.run(&mut bc, b_dev, &b_ui, &opts),
        pairing::join(payload, &mut ac, a_dev, &a_ui, &a_opts),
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

async fn start_b(b_dir: &Path, fake: &FakeAdapter) -> Daemon {
    start_b_sharing(b_dir, fake, false).await
}

/// [`start_b`], with `[sharing] multiple_requesters` set to `multiple`
/// (#283: without it, only one requester device holds a live grant).
async fn start_b_sharing(b_dir: &Path, fake: &FakeAdapter, multiple: bool) -> Daemon {
    start_b_ticking(b_dir, fake, multiple, Duration::from_millis(100)).await
}

/// [`start_b_sharing`], with the daemon's timers run every `tick`.
async fn start_b_ticking(
    b_dir: &Path,
    fake: &FakeAdapter,
    multiple: bool,
    tick: Duration,
) -> Daemon {
    let mut o = DaemonOptions::new(b_dir.to_path_buf(), agents(), Arc::new(fake.clone()));
    o.sharing.multiple_requesters = multiple;
    o.tick = tick;
    o.orchestrator.ready_poll = Duration::from_millis(10);
    let d = Daemon::start(o).unwrap();
    assert!(d.wait_ready(T).await, "daemon reconciled");
    // Both first passes (the ticker's and the safety task's) before a test
    // writes state by hand that a pass would act on.
    let h = d.handle();
    until_b("the first passes", || h.passes() >= 1).await;
    drop(h);
    until_connected_or_unpaired(&d, b_dir).await;
    d
}

/// Wait until the daemon holds its relay connection, or has no pair left to
/// dial. A start finishes an interrupted unpairing before it serves
/// anything, and forgetting the only pair leaves the connector nobody to
/// dial: it waits for a pairing, not for the relay (`relay::run`). Whether
/// the relay task reads the pair before or after that is a race, so the
/// state to wait for is "connected, or no pair on disk", not "connected".
async fn until_connected_or_unpaired(d: &Daemon, b_dir: &Path) {
    let deadline = tokio::time::Instant::now() + T;
    loop {
        if DataDir::new(b_dir).load_peers().0.is_empty()
            || d.wait_connected(Duration::from_millis(1)).await
        {
            return;
        }
        assert!(tokio::time::Instant::now() < deadline, "daemon connected");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn fake() -> FakeAdapter {
    FakeAdapter::new(
        AdapterCapabilities {
            cancel: CancelSupport::Stops,
            poll_interval: Duration::from_millis(5),
            ..openclaw_like()
        },
        Arc::new(batonly_connector::clock::SystemClock),
    )
}

/// A's side, connected.
struct A {
    req: Requester,
    client: Client,
}

impl A {
    async fn open(a_dir: &Path) -> Self {
        let req = Requester::open(a_dir).unwrap();
        let url = req.any_relay().unwrap();
        let client = req.connect(&url).await.unwrap();
        Self { req, client }
    }

    /// Sync until `cond` holds, or panic after the timeout.
    async fn until(&mut self, what: &str, mut cond: impl FnMut(&Requester) -> bool) {
        let deadline = tokio::time::Instant::now() + T;
        loop {
            if cond(&self.req) {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for {what}"
            );
            self.req
                .sync(
                    &mut self.client,
                    Duration::from_millis(200),
                    // Not past the deadline, however busy the relay.
                    |_: &Store| tokio::time::Instant::now() >= deadline,
                    |_| {},
                )
                .await
                .unwrap();
        }
    }

    fn send(&mut self, to: &DeviceId) -> Result<String, String> {
        self.req
            .send_task(
                to,
                &SendTask {
                    text: "Take your time".into(),
                    ..SendTask::default()
                },
            )
            .map(|t| t.local_id)
            .map_err(|e| e.to_string())
    }

    fn task(&self, local: &str) -> batonly_client::model::TaskView {
        self.req.store().task(local).unwrap().unwrap()
    }

    async fn until_state(&mut self, local: &str, state: TaskState) {
        let l = local.to_owned();
        self.until(&format!("{state:?}"), |r| {
            r.store()
                .task(&l)
                .unwrap()
                .is_some_and(|t| t.state == Some(state))
        })
        .await;
    }
}

/// The device key in `dir`.
/// A requester-end note the tick leaves alone for a minute (its next try is
/// in the future, within the retry cap): a note with no wait is resolved by
/// the tick at once when its device has nothing to end, so a test that needs
/// a waiting note when a rotation arrives would race the tick.
fn owed_note_not_due() -> String {
    let now = Timestamp::now().unix_millis();
    json!({ "at": now, "tries": 1, "next_try": now + 60_000 }).to_string()
}

/// What a failed assertion shows: the owed-end notes, the unpairing and
/// rotation rows, and whether `devices` still map to a requester.
fn wire_state(h: &batonly_connector::daemon::DaemonHandle, devices: &[&DeviceId]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for prefix in [
        "end_owed/",
        "unpairing/",
        "rotation/",
        "rotated/",
        "forgetting/",
    ] {
        let keys: Vec<String> = h
            .wire()
            .meta_prefixed(prefix)
            .map(|rows| rows.into_iter().map(|(k, _)| k).collect())
            .unwrap_or_default();
        let _ = write!(out, "{prefix}* = {keys:?}; ");
    }
    for d in devices {
        let r = h.orchestrator().store().requester_for_device(d);
        let _ = write!(out, "requester of {d} = {r:?}; ");
    }
    out
}

fn key_of(dir: &Path) -> DeviceKey {
    let (id, _) = DataDir::new(dir).identity(Timestamp::now()).unwrap();
    DeviceKey::from_seed(&id.device.seed())
}

/// Open `env` as `me`, from the paired device `from`.
fn open_as(me: &DeviceIdentity, from: &DeviceId, env: &Value) -> Option<Opened> {
    let id = me.device.device_id();
    let paired = |d: &DeviceId| d == from;
    batonly_core::envelope::open(
        &serde_json::to_vec(env).ok()?,
        &OpenContext {
            me: &id,
            keys: &me.enc_keys,
            is_paired: &paired,
            provisional: &no_provisional,
            state: &ReceiverState::default(),
            now: Timestamp::now(),
        },
    )
    .ok()
}

/// An envelope of `kind`/`body` from `sender` to A.
fn to_a(a_dir: &Path, sender: &DeviceKey, seq: u64, kind: &str, body: Value) -> Value {
    let (a, _) = DataDir::new(a_dir).identity(Timestamp::now()).unwrap();
    let now = Timestamp::now();
    let Value::Object(body) = body else {
        panic!("body is an object")
    };
    seal_payload(
        &SealParams {
            sender,
            to: &a.device.device_id(),
            recipient_enc_pk: &a.enc_keys.current().secret.public_key(),
            id: new_envelope_id(now).unwrap(),
            ts: u64::try_from(now.unix_millis()).unwrap(),
            ttl: 3600,
        },
        &Payload::new(seq, kind, body),
    )
    .unwrap()
    .to_value()
}

/// An envelope of `kind`/`body` from `sender` to B, sealed at `at` (the
/// sender's clock).
fn to_b(
    b_dir: &Path,
    sender: &DeviceKey,
    seq: u64,
    kind: &str,
    body: Value,
    at: Timestamp,
) -> Value {
    let (b, _) = DataDir::new(b_dir).identity(Timestamp::now()).unwrap();
    let Value::Object(body) = body else {
        panic!("body is an object")
    };
    seal_payload(
        &SealParams {
            sender,
            to: &b.device.device_id(),
            recipient_enc_pk: &b.enc_keys.current().secret.public_key(),
            id: new_envelope_id(at).unwrap(),
            ts: u64::try_from(at.unix_millis()).unwrap(),
            ttl: 3600,
        },
        &Payload::new(seq, kind, body),
    )
    .unwrap()
    .to_value()
}

/// Whether B's connector holds an active grant for `peer`.
fn granted(h: &batonly_connector::daemon::DaemonHandle, peer: &DeviceId) -> bool {
    h.grant_for(peer)
        .unwrap()
        .is_some_and(|g| g.status == GrantStatus::Active)
}

/// Hand B's connector `env` and wait until it has acted on it. A receive
/// the pairing changed under (the ticker re-read the peer files between its
/// open and its commit, #597) is refused as `StoreFailed`, not acked; the
/// relay delivers it again, and so does this, until it is taken or
/// dropped. Slow hosts (Windows CI) widen that window.
async fn deliver(h: &batonly_connector::daemon::DaemonHandle, env: &Value) -> ReceiveOutcome {
    let deadline = tokio::time::Instant::now() + T;
    let mut out = h.receive_envelope(env);
    while out == ReceiveOutcome::StoreFailed {
        assert!(
            tokio::time::Instant::now() < deadline,
            "still refused at commit after redelivering"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        out = h.receive_envelope(env);
    }
    until_b("acted on", || h.wire().pending_inbox().unwrap().is_empty()).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    out
}

/// A unpairs B for real and the `pair.remove` is left in A's outbox, as
/// if A went offline before it was pushed. Returns it.
fn unpair_unsent(a: &mut A, b: &DeviceId) -> Value {
    assert_eq!(a.req.unpair(b).unwrap(), UnpairOutcome::Unpaired);
    let out = a.req.store().outbox_pending().unwrap();
    let remove = out
        .iter()
        .find(|e| e.peer == b.as_str())
        .expect("the pair.remove is queued");
    serde_json::from_slice(&remove.bytes).unwrap()
}

/// B's connector keeps no task at all (an unpair erased A's).
fn no_tasks(h: &batonly_connector::daemon::DaemonHandle) -> bool {
    h.orchestrator()
        .store()
        .tasks_in_states(&batonly_core::a2a::TaskState::ALL)
        .unwrap()
        .is_empty()
}

async fn until_b(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + T;
    while !cond() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn canceled_reasons(h: &batonly_connector::daemon::DaemonHandle) -> Vec<String> {
    h.orchestrator()
        .store()
        .tasks_in_states(&[batonly_core::a2a::TaskState::Canceled])
        .unwrap()
        .iter()
        .filter_map(|t| {
            t.meta
                .get("reason")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect()
}

/// A unpairs B: A's task ends `peer_unpaired` at once and B's pin goes;
/// the `pair.remove` reaches B's connector, which revokes A's grant
/// (its running task `CANCELED` with `peer_unpaired`) and forgets A; A
/// takes B off its relay allowlist. Unpairing again changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_unpairs_and_bs_connector_revokes() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("a-unpairs-b"), scratch("a-unpairs-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    fake.script(Behaviour::Block);
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    let grant = h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let mut a = A::open(&a_dir).await;
    a.until("the grant", |r| r.grant(&b).unwrap().is_some())
        .await;
    let local = a.send(&b).unwrap();
    a.until_state(&local, TaskState::Working).await;

    assert_eq!(a.req.unpair(&b).unwrap(), UnpairOutcome::Unpaired);
    let t = a.task(&local);
    assert_eq!(t.state, Some(TaskState::Canceled));
    assert_eq!(t.reason.as_deref(), Some(reason::PEER_UNPAIRED));
    assert!(DataDir::new(&a_dir).load_peer(&b).unwrap().is_none());
    assert!(a.req.grant(&b).unwrap().is_none(), "B's grant is forgotten");
    assert!(a.send(&b).unwrap_err().contains("not paired"));
    a.req.flush(&mut a.client).await.unwrap();
    assert!(a.req.store().outbox_pending().unwrap().is_empty());
    assert!(
        !a.client
            .peers_list()
            .await
            .unwrap()
            .contains(&b.to_string())
    );

    until_b("A's grant revoked", || {
        h.grant_for(&a_id)
            .unwrap()
            .is_some_and(|g| g.status == GrantStatus::Revoked)
    })
    .await;
    // Ended `CANCELED` with `peer_unpaired`, then erased with the rest of
    // A's words (C16, #1417).
    until_b("the task canceled and erased", || no_tasks(&h)).await;
    until_b("the revocation audited", || {
        audited_revocations(&h, &b_dir, &grant.grant_id)
            == [batonly_connector::revocation::PEER_UNPAIRED]
    })
    .await;
    until_b("A forgotten", || {
        DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_none()
    })
    .await;

    assert_eq!(a.req.unpair(&b).unwrap(), UnpairOutcome::AlreadyUnpaired);
    assert!(a.req.store().outbox_pending().unwrap().is_empty());
    daemon.shutdown().await;
}

/// A `pair.remove` from A sealed before the current pairing (it waited in
/// a mailbox or an outbox while the two paired again) is ignored by B's
/// connector: the grant stays and A stays pinned. One sealed since unpairs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bs_connector_ignores_a_pair_remove_from_before_the_pairing() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("stale-b"), scratch("stale-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let a_key = key_of(&a_dir);
    let b_enc = DataDir::new(&a_dir)
        .load_peer(&b)
        .unwrap()
        .unwrap()
        .record
        .enc_pk();
    let seal_at = |seq: u64, at: Timestamp| {
        seal_payload(
            &SealParams {
                sender: &a_key,
                to: &b,
                recipient_enc_pk: &b_enc,
                id: new_envelope_id(at).unwrap(),
                ts: u64::try_from(at.unix_millis()).unwrap(),
                ttl: 3600,
            },
            &Payload::new(seq, "pair.remove", serde_json::Map::new()),
        )
        .unwrap()
        .to_value()
    };
    let revoked = || {
        h.grant_for(&a_id)
            .unwrap()
            .is_some_and(|g| g.status == GrantStatus::Revoked)
    };

    let stale = seal_at(10_000, Timestamp::now().plus_seconds(-600));
    assert_eq!(h.receive_envelope(&stale), ReceiveOutcome::Accepted);
    until_b("acted on", || h.wire().pending_inbox().unwrap().is_empty()).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!revoked());
    assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some());

    let fresh = seal_at(10_001, Timestamp::now());
    assert_eq!(h.receive_envelope(&fresh), ReceiveOutcome::Accepted);
    until_b("A's grant revoked", revoked).await;
    daemon.shutdown().await;
}

/// A unpairs for real while B's connector is offline, so its `pair.remove`
/// is still on its way; the two pair again while B's connector runs (its
/// pin of A in memory is the old pair's, the peer file the new one's).
/// The old `pair.remove` then arrives and is ignored; one A seals since
/// unpairs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_pair_remove_after_pairing_again_while_b_runs_is_ignored() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("repair-live-b"), scratch("repair-live-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let mut a = A::open(&a_dir).await;
    a.until("the grant", |r| r.grant(&b).unwrap().is_some())
        .await;
    let stale = unpair_unsent(&mut a, &b);
    drop(a);

    // Pair again; `batonly pair` keeps the connector off the relay.
    let guard = DataDir::new(&b_dir).pairing_guard().unwrap();
    pair(&relay, &b_dir, &a_dir).await;
    drop(guard);
    let pin = DataDir::new(&b_dir).load_peer(&a_id).unwrap().unwrap();
    assert!(
        u64::try_from(stale["h"]["ts"].as_i64().unwrap()).unwrap() < pin.peer_paired_at_ms.unwrap()
    );

    assert_eq!(deliver(&h, &stale).await, ReceiveOutcome::Accepted);
    assert!(granted(&h, &a_id), "the stale pair.remove is ignored");
    assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some());

    let fresh = to_b(
        &b_dir,
        &key_of(&a_dir),
        10_000,
        "pair.remove",
        json!({}),
        Timestamp::now(),
    );
    assert_eq!(deliver(&h, &fresh).await, ReceiveOutcome::Accepted);
    until_b("A's grant revoked", || !granted(&h, &a_id)).await;
    until_b("A forgotten", || {
        DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_none()
    })
    .await;
    daemon.shutdown().await;
}

/// A unpairs and B's connector acts on it; they pair again. The
/// `pair.remove` already acted on, delivered again, changes nothing; A's
/// next real unpairing, through the relay, unpairs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replayed_pair_remove_after_pairing_again_is_ignored() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("replay-b"), scratch("replay-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let mut a = A::open(&a_dir).await;
    a.until("the grant", |r| r.grant(&b).unwrap().is_some())
        .await;
    let first = unpair_unsent(&mut a, &b);
    a.req.flush(&mut a.client).await.unwrap();
    until_b("A forgotten", || {
        DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_none()
    })
    .await;
    assert!(!granted(&h, &a_id));
    a.client.close().await;
    drop(a.req);

    let guard = DataDir::new(&b_dir).pairing_guard().unwrap();
    pair(&relay, &b_dir, &a_dir).await;
    drop(guard);
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();

    // Dropped as a replay or ignored as older than the pair: either way
    // the new pair stands.
    let _ = deliver(&h, &first).await;
    assert!(granted(&h, &a_id), "the old pair.remove is ignored");
    assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some());

    let mut a = A::open(&a_dir).await;
    // A's unpair dropped its copy of the old grant: any grant now is the
    // new one (#1347).
    a.until("the new grant", |r| r.grant(&b).unwrap().is_some())
        .await;
    assert_eq!(a.req.unpair(&b).unwrap(), UnpairOutcome::Unpaired);
    a.req.flush(&mut a.client).await.unwrap();
    until_b("A's grant revoked", || !granted(&h, &a_id)).await;
    until_b("A forgotten", || {
        DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_none()
    })
    .await;
    daemon.shutdown().await;
}

/// A unpairs and B's connector acts on it after `batonly pair` has taken it
/// off the relay, so taking A off B's relay allowlist is still queued when
/// the two pair again. That queued removal is the old pair's: it must not
/// undo the allowlist entry the new pairing made, or the relay refuses
/// everything A sends B from then on, A's next `pair.remove` included.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pairing_again_before_the_allowlist_removal_is_made_keeps_a_allowed() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("requeue-b"), scratch("requeue-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let mut a = A::open(&a_dir).await;
    a.until("the grant", |r| r.grant(&b).unwrap().is_some())
        .await;
    let first = unpair_unsent(&mut a, &b);
    a.client.close().await;
    drop(a.req);

    // `batonly pair` starts: the connector loses its connection to the
    // pairing session's, and only then acts on A's `pair.remove`.
    let guard = DataDir::new(&b_dir).pairing_guard().unwrap();
    let (b_ident, _) = DataDir::new(&b_dir).identity(Timestamp::now()).unwrap();
    let pairing_conn = Client::connect(
        &relay.url(),
        b_ident.device.signing_key(),
        &ClientOptions::default(),
    )
    .await
    .unwrap()
    .0;
    assert!(
        daemon.wait_disconnected(T).await,
        "the connector is off the relay"
    );
    assert_eq!(deliver(&h, &first).await, ReceiveOutcome::Accepted);
    until_b("A forgotten", || {
        DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_none()
    })
    .await;
    until_b("the allowlist removal queued", || {
        h.wire()
            .meta(&format!("relay_remove/{a_id}"))
            .unwrap()
            .is_some()
    })
    .await;
    assert!(!granted(&h, &a_id));
    pairing_conn.close().await;

    pair(&relay, &b_dir, &a_dir).await;
    drop(guard);
    assert!(daemon.wait_connected(T).await, "the connector is back");
    until_b("the old removal dropped", || {
        h.wire()
            .meta(&format!("relay_remove/{a_id}"))
            .unwrap()
            .is_none()
    })
    .await;
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();

    let mut a = A::open(&a_dir).await;
    // A's unpair dropped its copy of the old grant: any grant now is the
    // new one (#1347).
    a.until("the new grant", |r| r.grant(&b).unwrap().is_some())
        .await;
    assert_eq!(a.req.unpair(&b).unwrap(), UnpairOutcome::Unpaired);
    // Refused by the relay, A would take it that B had unpaired too and
    // drop it, leaving a note: B would keep A's grant.
    a.req.flush(&mut a.client).await.unwrap();
    assert!(a.req.store().outbox_pending().unwrap().is_empty());
    assert_eq!(
        unconfirmed_unpairings(a.req.store()).unwrap(),
        [],
        "the relay took A's pair.remove"
    );
    until_b("A's grant revoked", || !granted(&h, &a_id)).await;
    until_b("A forgotten again", || {
        DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_none()
    })
    .await;
    daemon.shutdown().await;
}

/// Makes a folder writable again however the test ends, so a failure
/// leaves nothing undeletable behind.
#[cfg(unix)]
struct Writable(PathBuf);

#[cfg(unix)]
impl Drop for Writable {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
    }
}

/// B's connector can't delete A's pin (its peers folder is read-only), so
/// the same pin is still on disk when the relay allowlist removal is made.
/// That is the pair being unpaired, not a new one: A still comes off B's
/// relay allowlist.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pin_b_could_not_delete_still_comes_off_the_relay_allowlist() {
    use std::os::unix::fs::PermissionsExt as _;
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir, a2_dir) = (
        scratch("stuck-pin-b"),
        scratch("stuck-pin-a"),
        scratch("stuck-pin-a2"),
    );
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    // A second paired device, so the connector has a relay to reconnect
    // to: the pin it could not delete stays forgotten, and is no relay.
    let _ = pair(&relay, &b_dir, &a2_dir).await;
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let b_dd = DataDir::new(&b_dir);
    let pin = b_dd.load_peer(&a_id).unwrap().unwrap();
    let peers = b_dd.peers_dir().unwrap();
    let writable = Writable(peers.clone());
    std::fs::set_permissions(&peers, std::fs::Permissions::from_mode(0o500)).unwrap();
    if std::fs::write(peers.join("probe"), b"").is_ok() {
        // Permissions don't bind this user (root): nothing to test.
        let _ = std::fs::remove_file(peers.join("probe"));
        drop(writable);
        daemon.shutdown().await;
        return;
    }

    // Off the relay while it acts on the `pair.remove`, so the removal is
    // still queued when the pin's deletion has failed.
    let guard = b_dd.pairing_guard().unwrap();
    let (b_ident, _) = b_dd.identity(Timestamp::now()).unwrap();
    let url = relay.url();
    let kicker = Client::connect(
        &url,
        b_ident.device.signing_key(),
        &ClientOptions::default(),
    )
    .await
    .unwrap()
    .0;
    assert!(
        daemon.wait_disconnected(T).await,
        "the connector is off the relay"
    );
    let remove = to_b(
        &b_dir,
        &key_of(&a_dir),
        10_000,
        "pair.remove",
        json!({}),
        Timestamp::now(),
    );
    assert_eq!(deliver(&h, &remove).await, ReceiveOutcome::Accepted);
    until_b("A's grant revoked", || !granted(&h, &a_id)).await;
    until_b("the allowlist removal queued", || {
        h.wire()
            .meta(&format!("relay_remove/{a_id}"))
            .unwrap()
            .is_some()
    })
    .await;
    let left = b_dd
        .load_peer(&a_id)
        .unwrap()
        .expect("the pin could not go");
    assert_eq!(left.record.paired_at, pin.record.paired_at);
    kicker.close().await;
    drop(guard);
    assert!(daemon.wait_connected(T).await, "the connector is back");
    until_b("the removal made", || {
        h.wire()
            .meta(&format!("relay_remove/{a_id}"))
            .unwrap()
            .is_none()
    })
    .await;
    daemon.shutdown().await;
    drop(writable);

    let mut bc = Client::connect(
        &url,
        b_ident.device.signing_key(),
        &ClientOptions::default(),
    )
    .await
    .unwrap()
    .0;
    assert!(
        !bc.peers_list().await.unwrap().contains(&a_id.to_string()),
        "A is off B's relay allowlist"
    );
    bc.close().await;
}

/// B has already taken A off its relay allowlist when A unpairs it, so the
/// relay refuses A's `pair.remove`. A doesn't retry it, but keeps a note
/// that B may not have received it, in the device list until A dismisses
/// it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_pair_remove_leaves_a_note() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("refused-b"), scratch("refused-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let (b_ident, _) = DataDir::new(&b_dir).identity(Timestamp::now()).unwrap();
    let mut bc = Client::connect(
        &relay.url(),
        b_ident.device.signing_key(),
        &ClientOptions::default(),
    )
    .await
    .unwrap()
    .0;
    bc.peers_remove(&a_id).await.unwrap();
    bc.close().await;

    let mut a = A::open(&a_dir).await;
    assert_eq!(a.req.unpair(&b).unwrap(), UnpairOutcome::Unpaired);
    a.req.flush(&mut a.client).await.unwrap();
    assert!(
        a.req.store().outbox_pending().unwrap().is_empty(),
        "not retried"
    );
    let notes = unconfirmed_unpairings(a.req.store()).unwrap();
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert_eq!(notes[0].peer, b);
    assert_eq!(notes[0].name.as_deref(), Some("Sam's MacBook"));
    assert!(
        notes[0]
            .message()
            .starts_with("The relay refused the unpairing for Sam's MacBook, which usually means"),
        "{}",
        notes[0].message()
    );
    let views = peer_views(&a_dir, a.req.store()).unwrap();
    assert!(
        views
            .iter()
            .any(|v| v.device_id == b.as_str() && v.status == PeerStatus::UnpairUnconfirmed),
        "{views:?}"
    );

    a.req.dismiss_unpaired(&b).unwrap();
    assert_eq!(unconfirmed_unpairings(a.req.store()).unwrap(), []);
    assert!(peer_views(&a_dir, a.req.store()).unwrap().is_empty());
}

/// With A's clock 3 minutes behind B's, a `pair.remove` A seals a minute
/// after pairing (by its clock; two minutes before B's pin by B's) still
/// unpairs; one A sealed before pairing is ignored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pair_remove_from_a_behind_bs_clock_unpairs() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("behind-b"), scratch("behind-a"));
    let (_, a_id) = pair_with_a_behind(&relay, &b_dir, &a_dir, 180).await;
    let pin = DataDir::new(&b_dir).load_peer(&a_id).unwrap().unwrap();
    let a_paired = i64::try_from(pin.peer_paired_at_ms.unwrap()).unwrap();
    assert!(a_paired < pin.record.paired_at.unix_millis() - 170_000);
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let a_key = key_of(&a_dir);
    let a_now = || Timestamp::now().plus_seconds(-180);

    let stale = to_b(
        &b_dir,
        &a_key,
        10_000,
        "pair.remove",
        json!({}),
        a_now().plus_seconds(-60),
    );
    assert_eq!(deliver(&h, &stale).await, ReceiveOutcome::Accepted);
    assert!(granted(&h, &a_id), "sealed before pairing: ignored");

    let real = to_b(
        &b_dir,
        &a_key,
        10_001,
        "pair.remove",
        json!({}),
        a_now().plus_seconds(60),
    );
    assert!(real["h"]["ts"].as_i64().unwrap() < pin.record.paired_at.unix_millis());
    assert_eq!(deliver(&h, &real).await, ReceiveOutcome::Accepted);
    until_b("A's grant revoked", || !granted(&h, &a_id)).await;
    until_b("A forgotten", || {
        DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_none()
    })
    .await;
    daemon.shutdown().await;
}

/// A pin from before the peer's pairing time was kept falls back to B's
/// `paired_at` less the envelope skew: a `pair.remove` sealed 2 minutes
/// before it (a clock behind) unpairs, one 10 minutes before is ignored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_pin_without_the_peers_pairing_time_allows_the_skew() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("legacy-b"), scratch("legacy-a"));
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let dd = DataDir::new(&b_dir);
    let mut pin = dd.load_peer(&a_id).unwrap().unwrap();
    pin.peer_paired_at_ms = None;
    dd.save_peer(&pin).unwrap();
    let paired_at = pin.record.paired_at;
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let a_key = key_of(&a_dir);

    let stale = to_b(
        &b_dir,
        &a_key,
        10_000,
        "pair.remove",
        json!({}),
        paired_at.plus_seconds(-600),
    );
    assert_eq!(deliver(&h, &stale).await, ReceiveOutcome::Accepted);
    assert!(granted(&h, &a_id), "older than the skew: ignored");

    let behind = to_b(
        &b_dir,
        &a_key,
        10_001,
        "pair.remove",
        json!({}),
        paired_at.plus_seconds(-120),
    );
    assert_eq!(deliver(&h, &behind).await, ReceiveOutcome::Accepted);
    until_b("A's grant revoked", || !granted(&h, &a_id)).await;
    daemon.shutdown().await;
}

/// A rotates its device key (crafted with `Rotation::sign`). The new key's
/// pin keeps the rotation's `at` as its pairing time by A's clock, so once
/// B confirms it, a `pair.remove` the new key sealed before the rotation
/// is ignored and one since unpairs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotated_pin_uses_the_rotations_time() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir, new_dir) = (
        scratch("rot-time-b"),
        scratch("rot-time-a"),
        scratch("rot-time-new"),
    );
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let (new_ident, _) = DataDir::new(&new_dir).identity(Timestamp::now()).unwrap();
    let new_key = DeviceKey::from_seed(&new_ident.device.seed());
    let new = new_key.device_id();
    let at = Timestamp::now();
    let a_key = key_of(&a_dir);
    let r = Rotation::sign(&a_key, &new_key, new_ident.enc_keys.current_statement(), at).unwrap();
    let env = to_b(
        &b_dir,
        &a_key,
        10_000,
        "identity.update",
        json!({ "rotate": r }),
        at,
    );
    assert_eq!(deliver(&h, &env).await, ReceiveOutcome::Accepted);
    until_b("the old key forgotten", || !granted(&h, &a_id)).await;
    let pin = DataDir::new(&b_dir).load_peer(&new).unwrap().unwrap();
    assert!(!pin.record.safety_code_verified);
    assert_eq!(
        pin.peer_paired_at_ms,
        Some(u64::try_from(at.unix_millis()).unwrap())
    );
    common::reverify_rotated(&h, &b_dir, new_ident, &relay.url(), 0)
        .await
        .unwrap()
        .expect("the grant is re-issued");
    assert!(granted(&h, &new));

    let stale = to_b(
        &b_dir,
        &new_key,
        10_000,
        "pair.remove",
        json!({}),
        at.plus_seconds(-60),
    );
    assert_eq!(deliver(&h, &stale).await, ReceiveOutcome::Accepted);
    assert!(granted(&h, &new), "sealed before the rotation: ignored");
    let fresh = to_b(
        &b_dir,
        &new_key,
        10_001,
        "pair.remove",
        json!({}),
        Timestamp::now(),
    );
    assert_eq!(deliver(&h, &fresh).await, ReceiveOutcome::Accepted);
    until_b("the new key's grant revoked", || !granted(&h, &new)).await;
    daemon.shutdown().await;
}

/// A rotates to a key already paired with B (both signatures valid): B's
/// connector still forgets the old key, revoking its grant, and leaves the
/// new key's pin and grant alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_to_a_key_already_paired_retires_the_old_key() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir, a2_dir) = (
        scratch("rot-paired-b"),
        scratch("rot-paired-a"),
        scratch("rot-paired-a2"),
    );
    let (_, old) = pair(&relay, &b_dir, &a_dir).await;
    let (_, new) = pair(&relay, &b_dir, &a2_dir).await;
    let fake = fake();
    // Both keys hold a grant: two requester devices, so B opted in (#283).
    let daemon = start_b_sharing(&b_dir, &fake, true).await;
    let h = daemon.handle();
    h.issue_tied(&old, &auto_spec()).await.unwrap();
    h.issue_tied(&new, &auto_spec()).await.unwrap();
    let (new_ident, _) = DataDir::new(&a2_dir).identity(Timestamp::now()).unwrap();
    let at = Timestamp::now();
    let old_key = key_of(&a_dir);
    let r = Rotation::sign(
        &old_key,
        &key_of(&a2_dir),
        new_ident.enc_keys.current_statement(),
        at,
    )
    .unwrap();
    let env = to_b(
        &b_dir,
        &old_key,
        10_000,
        "identity.update",
        json!({ "rotate": r }),
        at,
    );
    assert_eq!(deliver(&h, &env).await, ReceiveOutcome::Accepted);
    until_b("the old key's grant revoked", || !granted(&h, &old)).await;
    until_b("the old key forgotten", || {
        DataDir::new(&b_dir).load_peer(&old).unwrap().is_none()
    })
    .await;
    assert_eq!(
        h.grant_for(&old).unwrap().unwrap().status,
        GrantStatus::Revoked
    );
    assert!(granted(&h, &new), "the new key's grant stays");
    let pin = DataDir::new(&b_dir).load_peer(&new).unwrap().unwrap();
    assert!(pin.record.safety_code_verified);
    daemon.shutdown().await;
}

/// B joins A's invitation (the other way round from [`pair`]): B's pin of
/// A keeps the `ts` of A's `pair.accept`, by A's clock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn when_b_joins_its_pin_keeps_the_ts_of_as_accept() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-joins-b"), scratch("b-joins-a"));
    let (b_dd, a_dd) = (DataDir::new(&b_dir), DataDir::new(&a_dir));
    let (b_id, _) = b_dd.identity(Timestamp::now()).unwrap();
    let (a_id, _) = a_dd.identity(Timestamp::now()).unwrap();
    // A's clock stands still, two minutes behind: every envelope A seals
    // in this pairing, its `pair.accept` included, carries this `ts`.
    let a_time = Timestamp::now().plus_seconds(-120);
    let a_opts = pairing::Options {
        now: Arc::new(move || a_time),
        ..pairing::Options::default()
    };
    let b_opts = pairing::Options::default();
    let url = relay.url();
    let mut ac = Client::connect(&url, a_id.device.signing_key(), &ClientOptions::default())
        .await
        .unwrap()
        .0;
    let mut bc = Client::connect(&url, b_id.device.signing_key(), &ClientOptions::default())
        .await
        .unwrap()
        .0;
    let (a_dev, b_dev) = (
        Device {
            identity: &a_id,
            name: Some("Alex's laptop"),
            features: &[],
        },
        Device {
            identity: &b_id,
            name: Some("Sam's MacBook"),
            features: &[],
        },
    );
    let inviter = Inviter::open(&mut ac, a_dev, &url, &a_opts).await.unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    let (a_ui, b_ui) = (SaveUi { dir: a_dd }, SaveUi { dir: b_dd });
    let (ap, bp) = tokio::join!(
        inviter.run(&mut ac, a_dev, &a_ui, &a_opts),
        pairing::join(payload, &mut bc, b_dev, &b_ui, &b_opts),
    );
    ap.unwrap();
    let bp = bp.unwrap();
    ac.close().await;
    bc.close().await;

    let a = a_id.device.device_id();
    let accept_ts = u64::try_from(a_time.unix_millis()).unwrap();
    assert_eq!(bp.peer_paired_at_ms, accept_ts);
    let pin = DataDir::new(&b_dir).load_peer(&a).unwrap().unwrap();
    assert_eq!(pin.record.role, batonly_core::pairing::Role::Joiner);
    assert_eq!(pin.peer_paired_at_ms, Some(accept_ts));
    assert!(pin.record.paired_at.unix_millis() > a_time.unix_millis() + 100_000);
}

/// The two pair again (`batonly pair`, another process) while B's
/// connector is still revoking the old pair's grant for A's `pair.remove`:
/// the new pin stays, and A is not taken off the relay allowlist.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pin_written_while_the_old_pair_is_revoked_is_kept() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("race-b"), scratch("race-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    fake.script(Behaviour::Block);
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let mut a = A::open(&a_dir).await;
    a.until("the grant", |r| r.grant(&b).unwrap().is_some())
        .await;
    let local = a.send(&b).unwrap();
    a.until_state(&local, TaskState::Working).await;
    // The revocation waits on the runtime's cancel meanwhile.
    fake.set_cancel_delay(Duration::from_secs(3));

    let remove = to_b(
        &b_dir,
        &key_of(&a_dir),
        10_000,
        "pair.remove",
        json!({}),
        Timestamp::now(),
    );
    assert_eq!(h.receive_envelope(&remove), ReceiveOutcome::Accepted);
    until_b("the cancel under way", || {
        fake.peak_cancels_in_flight() >= 1
    })
    .await;
    let dd = DataDir::new(&b_dir);
    let mut pin = dd.load_peer(&a_id).unwrap().unwrap();
    let now = Timestamp::now();
    pin.record.paired_at = now;
    pin.peer_paired_at_ms = Some(u64::try_from(now.unix_millis()).unwrap());
    dd.save_peer(&pin).unwrap();

    until_b("the old grant revoked", || !granted(&h, &a_id)).await;
    until_b("acted on", || h.wire().pending_inbox().unwrap().is_empty()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let kept = dd.load_peer(&a_id).unwrap().expect("the new pin is kept");
    assert_eq!(kept.peer_paired_at_ms, pin.peer_paired_at_ms);
    assert_eq!(
        h.wire().meta(&format!("relay_remove/{a_id}")).unwrap(),
        None,
        "A stays on the relay allowlist"
    );
    // The new pair is usable: B can grant it.
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    assert!(granted(&h, &a_id));
    daemon.shutdown().await;
}

/// B unpairs A (B's `pair.remove`, through the relay): what A received
/// before stays, A's open task ends `peer_unpaired`, B is forgotten and
/// off A's allowlist, and A notes that B unpaired it. A forged one, from a
/// stranger or relabelled as B's, changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b_unpairs_a_and_a_keeps_what_arrived() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-unpairs-b"), scratch("b-unpairs-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    fake.script(Behaviour::complete_text("Five bullet points."));
    fake.script(Behaviour::Block);
    let daemon = start_b(&b_dir, &fake).await;
    daemon
        .handle()
        .issue_tied(&a_id, &auto_spec())
        .await
        .unwrap();
    let mut a = A::open(&a_dir).await;
    a.until("the grant", |r| r.grant(&b).unwrap().is_some())
        .await;
    let done = a.send(&b).unwrap();
    a.until_state(&done, TaskState::Completed).await;
    let open = a.send(&b).unwrap();
    a.until_state(&open, TaskState::Working).await;
    daemon.shutdown().await;

    // Forged: from a stranger, and relabelled as B's.
    let stranger = DeviceKey::generate().unwrap();
    let forged = to_a(&a_dir, &stranger, 1, "pair.remove", json!({}));
    assert_eq!(
        a.req.receive(&forged).unwrap(),
        Received::Dropped(ErrorCode::UnknownSender)
    );
    let mut relabelled = forged.clone();
    relabelled["h"]["from"] = json!(b);
    assert!(matches!(
        a.req.receive(&relabelled).unwrap(),
        Received::Dropped(_)
    ));
    assert!(a.req.knows(&b));
    assert_eq!(a.task(&open).state, Some(TaskState::Working));

    // B's own, through the relay.
    let b_key = key_of(&b_dir);
    let remove = to_a(&a_dir, &b_key, 10_000, "pair.remove", json!({}));
    let mut bc = Client::connect(&relay.url(), b_key.signing_key(), &ClientOptions::default())
        .await
        .unwrap()
        .0;
    bc.push(&remove, None).await.unwrap();
    bc.close().await;
    a.until("B forgotten", |r| !r.knows(&b)).await;
    assert!(DataDir::new(&a_dir).load_peer(&b).unwrap().is_none());
    let t = a.task(&open);
    assert_eq!(t.state, Some(TaskState::Canceled));
    assert_eq!(t.reason.as_deref(), Some(reason::PEER_UNPAIRED));
    let kept = a.task(&done);
    assert_eq!(kept.state, Some(TaskState::Completed));
    assert_eq!(
        kept.artifacts[0].text.as_deref(),
        Some("Five bullet points.")
    );
    let notes = batonly_client::requester::unpaired_notices(a.req.store()).unwrap();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0].peer, b);
    assert!(
        !a.client
            .peers_list()
            .await
            .unwrap()
            .contains(&b.to_string())
    );
}

/// B rotates its device key (crafted with `Rotation::sign`: B's connector
/// does not rotate its own key yet). Forged and invalid rotations are
/// ignored. A valid one ends A's task to the old key with
/// `peer_key_rotated`, forgets the old key and pins the new one unverified
/// (keeping the words last compared) and allowlisted: A refuses to send to
/// it. A's re-check is a re-verification with the new key; once its fresh
/// words match, the new key (a connector on a copy of B's pin of A) is
/// trusted and a task runs on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b_rotates_and_a_sends_to_the_new_key_only_after_confirming() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir, new_dir) = (
        scratch("rotate-b"),
        scratch("rotate-a"),
        scratch("rotate-new-b"),
    );
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake_old = fake();
    fake_old.script(Behaviour::Block);
    let daemon = start_b(&b_dir, &fake_old).await;
    daemon
        .handle()
        .issue_tied(&a_id, &auto_spec())
        .await
        .unwrap();
    let mut a = A::open(&a_dir).await;
    a.until("the grant", |r| r.grant(&b).unwrap().is_some())
        .await;
    let old_task = a.send(&b).unwrap();
    a.until_state(&old_task, TaskState::Working).await;
    daemon.shutdown().await;

    // The new device key, with B's pin of A copied over.
    let (new_ident, _) = DataDir::new(&new_dir).identity(Timestamp::now()).unwrap();
    let new_key = DeviceKey::from_seed(&new_ident.device.seed());
    let new = new_key.device_id();
    let st = new_ident.enc_keys.current_statement().clone();
    DataDir::new(&new_dir)
        .save_peer(&DataDir::new(&b_dir).load_peer(&a_id).unwrap().unwrap())
        .unwrap();
    let b_key = key_of(&b_dir);
    let old_code = DataDir::new(&a_dir)
        .load_peer(&b)
        .unwrap()
        .unwrap()
        .record
        .safety_code;
    let at = Timestamp::now();
    let rotate = |sender: &DeviceKey, seq: u64, r: Value| {
        to_a(
            &a_dir,
            sender,
            seq,
            "identity.update",
            json!({ "rotate": r }),
        )
    };

    // Ignored: from a stranger; B's with a bad sig_new; B's dated an hour
    // ahead; B's rotating someone else's key.
    let stranger = DeviceKey::generate().unwrap();
    let theirs = Rotation::sign(&stranger, &new_key, &st, at).unwrap();
    assert_eq!(
        a.req
            .receive(&rotate(&stranger, 1, theirs.clone()))
            .unwrap(),
        Received::Dropped(ErrorCode::UnknownSender)
    );
    let mut bad = Rotation::sign(&b_key, &new_key, &st, at).unwrap();
    bad["sig_new"] = bad["sig_old"].clone();
    let ahead = Rotation::sign(&b_key, &new_key, &st, at.plus_seconds(3600)).unwrap();
    for (seq, r) in [(10_000, bad), (10_001, ahead), (10_002, theirs)] {
        assert!(matches!(
            a.req.receive(&rotate(&b_key, seq, r)).unwrap(),
            Received::Accepted { .. }
        ));
    }
    assert!(a.req.knows(&b));
    assert!(pending_rotations(a.req.store()).unwrap().is_empty());
    assert_eq!(a.task(&old_task).state, Some(TaskState::Working));

    // B's valid rotation, through the relay.
    let good = Rotation::sign(&b_key, &new_key, &st, at).unwrap();
    let mut bc = Client::connect(&relay.url(), b_key.signing_key(), &ClientOptions::default())
        .await
        .unwrap()
        .0;
    bc.push(&rotate(&b_key, 10_003, good), None).await.unwrap();
    bc.close().await;
    a.until("the old key forgotten", |r| !r.knows(&b)).await;
    let t = a.task(&old_task);
    assert_eq!(t.state, Some(TaskState::Canceled));
    assert_eq!(t.reason.as_deref(), Some(reason::PEER_KEY_ROTATED));
    let pinned = DataDir::new(&a_dir).load_peer(&new).unwrap().unwrap();
    assert!(!pinned.record.safety_code_verified);
    // Nothing is computed from the new key: the words last compared stay.
    assert_eq!(pinned.record.safety_code, old_code);
    assert!(a.send(&new).unwrap_err().contains("safety code changed"));
    assert!(a.send(&b).unwrap_err().contains("safety code changed"));
    // Off A's allowlist: the old key; on it: the new one, so the re-check
    // can run.
    a.req.flush(&mut a.client).await.unwrap();
    let listed = a.client.peers_list().await.unwrap();
    assert!(!listed.contains(&b.to_string()), "{listed:?}");
    assert!(listed.contains(&new.to_string()), "{listed:?}");
    // What the new key sends meanwhile is taken (and shown as unverified).
    let ping = to_a(&a_dir, &new_key, 1, "peer.ping", json!({}));
    assert!(matches!(
        a.req.receive(&ping).unwrap(),
        Received::Accepted { .. }
    ));

    // The new key's connector (it allowlisted A, as pairing would have)
    // issues A a grant; it waits at B until A allowlists the new key.
    let mut nc = Client::connect(
        &relay.url(),
        new_key.signing_key(),
        &ClientOptions::default(),
    )
    .await
    .unwrap()
    .0;
    nc.peers_allow(&a_id).await.unwrap();
    nc.close().await;
    let fake_new = fake();
    fake_new.script(Behaviour::complete_text("From the new key."));
    let daemon = start_b(&new_dir, &fake_new).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    for _ in 0..3 {
        a.req
            .sync(&mut a.client, Duration::from_millis(200), |_| false, |_| {})
            .await
            .unwrap();
    }
    assert!(
        a.send(&new).unwrap_err().contains("safety code changed"),
        "nothing is sent before the re-check"
    );

    // A re-checks: a re-verification with the new key. B's connector does
    // not answer re-verifications yet, so the new key's user is played here
    // with the core state machine: it reads A's request from A's outbox,
    // accepts, and its nonce goes to A.
    let view = a.req.confirm_peer(&new).unwrap();
    assert_eq!(view.stage, ReverifyStage::WaitingForPeer);
    let request = a
        .req
        .store()
        .outbox_pending()
        .unwrap()
        .into_iter()
        .filter(|e| e.peer == new.as_str())
        .find_map(|e| {
            let env: Value = serde_json::from_slice(&e.bytes).ok()?;
            let opened = open_as(&new_ident, &a_id, &env)?;
            (opened.payload.kind == "pair.verify.request").then_some(opened)
        })
        .expect("the request is queued for the new key");
    let a_kid = DataDir::new(&new_dir)
        .load_peer(&a_id)
        .unwrap()
        .unwrap()
        .record
        .enc_key
        .kid;
    let mut new_side = Reverifier::new(
        new.clone(),
        new_ident.enc_keys.current_statement().kid.clone(),
        a_id.clone(),
        a_kid,
    );
    let step = new_side
        .handle(
            "pair.verify.request",
            &request.payload.body,
            Timestamp::now(),
            &mut PresentedLog::default(),
        )
        .unwrap();
    assert!(matches!(step.notices[..], [Notice::Prompt { .. }]));
    let session = new_side.pending_prompt().unwrap().clone();
    let nonce = new_side.accept_prompt(&session, Timestamp::now()).unwrap();
    let env = to_a(
        &a_dir,
        &new_key,
        50,
        nonce.send[0].kind(),
        Value::Object(nonce.send[0].to_body()),
    );
    assert!(matches!(
        a.req.receive(&env).unwrap(),
        Received::Accepted { .. }
    ));
    a.until("the words", |r| {
        matches!(
            r.reverify_view(&new).map(|v| v.stage),
            Some(ReverifyStage::Compare { .. })
        )
    })
    .await;
    let done = {
        let shown = a.req.reverify_view(&new).unwrap().session;
        a.req.reverify_decide(&new, &shown, true)
    }
    .unwrap();
    assert!(
        matches!(&done.stage, ReverifyStage::Done { outcome, .. } if outcome == "match"),
        "{done:?}"
    );
    let rec = DataDir::new(&a_dir)
        .load_peer(&new)
        .unwrap()
        .unwrap()
        .record;
    assert!(rec.safety_code_verified);
    assert_eq!(rec.safety_code_version, 2);
    a.until("the new key's grant and card", |r| {
        r.grant(&new).unwrap().is_some() && !r.cards(&new).unwrap().is_empty()
    })
    .await;
    assert!(
        a.client
            .peers_list()
            .await
            .unwrap()
            .contains(&new.to_string())
    );
    let local = a.send(&new).unwrap();
    a.until_state(&local, TaskState::Completed).await;
    assert_eq!(
        a.task(&local).artifacts[0].text.as_deref(),
        Some("From the new key.")
    );
    assert_eq!(fake_new.submissions().len(), 1);
    assert_eq!(fake_new.submissions()[0].peer, a_id);
    daemon.shutdown().await;
}

/// One requester per shared agent (#283) and key rotation: the re-issue to
/// the rotated key is the same requester, but if another requester was
/// granted the agent while the rotation waited for B's re-check, `pair
/// confirm` is refused and the re-check stays pending; once that grant is
/// revoked, confirming again re-issues.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_confirm_counts_as_the_same_requester_but_not_beside_another() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir, c_dir, new_dir) = (
        scratch("rot-one-b"),
        scratch("rot-one-a"),
        scratch("rot-one-c"),
        scratch("rot-one-new"),
    );
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let (_, c_id) = pair(&relay, &b_dir, &c_dir).await;
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    let a_grant = h.issue_tied(&a_id, &auto_spec()).await.unwrap().grant_id;
    assert!(h.issue_tied(&c_id, &auto_spec()).await.is_err());

    let (new_ident, _) = DataDir::new(&new_dir).identity(Timestamp::now()).unwrap();
    let new_key = DeviceKey::from_seed(&new_ident.device.seed());
    let new = new_key.device_id();
    let at = Timestamp::now();
    let a_key = key_of(&a_dir);
    let r = Rotation::sign(&a_key, &new_key, new_ident.enc_keys.current_statement(), at).unwrap();
    let env = to_b(
        &b_dir,
        &a_key,
        10_000,
        "identity.update",
        json!({ "rotate": r }),
        at,
    );
    assert_eq!(deliver(&h, &env).await, ReceiveOutcome::Accepted);
    until_b("the old key's grant revoked", || !granted(&h, &a_id)).await;

    // The old key's grant is revoked, so the agent is free: C is granted.
    let c_grant = h.issue_tied(&c_id, &auto_spec()).await.unwrap().grant_id;
    let e = common::reverify_rotated(&h, &b_dir, new_ident, &relay.url(), 0)
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("one shared agent serves one requester"), "{e}");
    assert!(!granted(&h, &new));
    // Re-verified, but the rotation still waits for its grant.
    assert!(h.wire().meta(&format!("rotation/{new}")).unwrap().is_some());

    // A tick that found its try due while the confirm ran (the pin just
    // verified, nothing tried yet) gets the grant lock only after the
    // confirm failed: it makes no try then, so it does not write the
    // rotation record the confirm took back, nor repeat the re-issue.
    assert!(!h.retry_rotation(&new).await.unwrap());

    // The failed confirm took its rotation record back.
    assert!(
        h.wire()
            .meta(&format!("rotated/{a_grant}"))
            .unwrap()
            .is_none()
    );

    // C's grant revoked: the re-check goes through and re-issues.
    h.revoke_grant(&c_id, "done").await.unwrap();
    // `batonly pair confirm` again: the pin is re-verified already, so the
    // grant is re-issued without another comparison.
    let reissued = h
        .finish_rotation(&new)
        .await
        .unwrap()
        .expect("the grant is re-issued");
    assert!(granted(&h, &new));
    // The tick retries the re-issue too. Had it finished the rotation
    // first, a caller that saw the rotation waiting still answers with the
    // grant re-issued; one that saw none waiting answers with none.
    assert_eq!(
        h.finish_decided_rotation(&new, true).await.unwrap(),
        Some(reissued)
    );
    assert_eq!(h.finish_decided_rotation(&new, false).await.unwrap(), None);
    // The old key's revocation finished long ago: its rotation record is
    // dropped by the tick, as is a stale one (a later grant of the old key
    // must never be taken for the new key's).
    h.wire()
        .set_meta(&format!("rotated/{c_grant}"), new.as_str())
        .unwrap();
    until_b("the rotation records dropped", || {
        h.wire().meta_prefixed("rotated/").unwrap().is_empty()
    })
    .await;
    // A grant revoked since is not the answer either.
    h.revoke_grant(&new, "done").await.unwrap();
    assert_eq!(h.finish_decided_rotation(&new, true).await.unwrap(), None);
    daemon.shutdown().await;
}

/// A key rotation waits for the pin it wrote. Unpairing the rotated key
/// before B's re-check forgets the rotation with the pin; when the two pair
/// that key again (verified in person), the pair starts without a grant:
/// the old key's is not re-issued to it. Nor is it by a rotation record
/// that outlived its pin (left by an earlier build, or its pin deleted by
/// hand): the tick drops the record, and `pair confirm` says to issue a
/// grant.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_paired_again_after_its_rotation_gets_no_grant_from_before() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir, new_dir) = (
        scratch("rot-again-b"),
        scratch("rot-again-a"),
        scratch("rot-again-new"),
    );
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let (new_ident, _) = DataDir::new(&new_dir).identity(Timestamp::now()).unwrap();
    let new_key = DeviceKey::from_seed(&new_ident.device.seed());
    let new = new_key.device_id();
    let at = Timestamp::now();
    let a_key = key_of(&a_dir);
    let r = Rotation::sign(&a_key, &new_key, new_ident.enc_keys.current_statement(), at).unwrap();
    let env = to_b(
        &b_dir,
        &a_key,
        10_000,
        "identity.update",
        json!({ "rotate": r }),
        at,
    );
    assert_eq!(deliver(&h, &env).await, ReceiveOutcome::Accepted);
    until_b("the old key's grant revoked", || !granted(&h, &a_id)).await;
    let rotation = format!("rotation/{new}");
    let waiting = h
        .wire()
        .meta(&rotation)
        .unwrap()
        .expect("the rotation waits for B's re-check");

    // The new key unpairs before B re-checked it: the rotation goes with
    // its pin.
    let remove = to_b(
        &b_dir,
        &new_key,
        10_000,
        "pair.remove",
        json!({}),
        Timestamp::now(),
    );
    assert_eq!(deliver(&h, &remove).await, ReceiveOutcome::Accepted);
    until_b("the new key forgotten", || {
        DataDir::new(&b_dir).load_peer(&new).unwrap().is_none()
    })
    .await;
    assert!(h.wire().meta(&rotation).unwrap().is_none());

    // The two pair again in person: a verified pin, and no grant.
    let guard = DataDir::new(&b_dir).pairing_guard().unwrap();
    pair(&relay, &b_dir, &new_dir).await;
    drop(guard);
    let pin = DataDir::new(&b_dir).load_peer(&new).unwrap().unwrap();
    assert!(pin.record.safety_code_verified);
    let ticks = h.passes();
    until_b("the tick saw the new pair", || h.passes() >= ticks + 3).await;
    assert!(!granted(&h, &new), "a new pair starts without a grant");

    // A rotation record that outlived its pin, with the pin's stamp and as
    // an earlier build wrote it (without): the tick drops it and re-issues
    // nothing.
    let mut unstamped: Value = serde_json::from_str(&waiting).unwrap();
    assert!(unstamped.as_object_mut().unwrap().remove("pin").is_some());
    for record in [waiting.clone(), unstamped.to_string()] {
        h.wire().set_meta(&rotation, &record).unwrap();
        until_b("the stale rotation dropped", || {
            h.wire().meta(&rotation).unwrap().is_none()
        })
        .await;
        assert!(!granted(&h, &new), "{record}");
    }
    assert!(!fake.provisioned_peers().contains(&new));
    daemon.shutdown().await;

    // `batonly pair confirm` on such a record (the tick an hour away) drops
    // it too, and says what to do.
    let daemon = start_b_ticking(&b_dir, &fake, false, Duration::from_secs(3600)).await;
    let h = daemon.handle();
    until_b("the first tick", || h.passes() >= 1).await;
    h.wire().set_meta(&rotation, &waiting).unwrap();
    let e = h.confirm_peer(&new).unwrap_err().to_string();
    assert!(e.contains("paired again"), "{e}");
    assert!(e.contains("batonly grant issue"), "{e}");
    assert!(h.wire().meta(&rotation).unwrap().is_none());
    h.wire().set_meta(&rotation, &waiting).unwrap();
    let e = h.finish_rotation(&new).await.unwrap_err().to_string();
    assert!(e.contains("batonly grant issue"), "{e}");
    assert!(h.wire().meta(&rotation).unwrap().is_none());
    assert!(!granted(&h, &new));
    assert!(!fake.provisioned_peers().contains(&new));
    // B's user issues one.
    h.issue_tied(&new, &auto_spec()).await.unwrap();
    assert!(granted(&h, &new));
    daemon.shutdown().await;
}

/// A unpairs while B's pin of A holds an encryption key nothing can be
/// sealed to (as an earlier build may have stored it; picked up by a
/// reload of the peer files): B's connector still opens the `pair.remove`
/// (sealed to B's own key), revokes A's grant (its running task
/// `CANCELED` with `peer_unpaired`, audited) and forgets A, sealing
/// nothing to it: no `grant.revoke`, no task event.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pair_remove_forgets_a_device_whose_key_cant_be_used_without_sending_it_anything() {
    use batonly_core::crypto::EncKeyStatement;
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (
        scratch("keyinvalid-unpair-b"),
        scratch("keyinvalid-unpair-a"),
    );
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    fake.script(Behaviour::Block);
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    let grant = h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let mut a = A::open(&a_dir).await;
    a.until("the grant", |r| r.grant(&b).unwrap().is_some())
        .await;
    let local = a.send(&b).unwrap();
    a.until_state(&local, TaskState::Working).await;

    let b_dd = DataDir::new(&b_dir);
    let mut pin = b_dd.load_peer(&a_id).unwrap().unwrap();
    pin.record.enc_key = EncKeyStatement::sign(&key_of(&a_dir), &[0u8; 32], Timestamp::now());
    b_dd.save_peer(&pin).unwrap();
    h.reload_peers();
    assert!(h.key_invalid(&a_id));
    let sealed_before = h.wire().sent_kinds(&a_id).unwrap();

    assert_eq!(a.req.unpair(&b).unwrap(), UnpairOutcome::Unpaired);
    a.req.flush(&mut a.client).await.unwrap();
    until_b("A's grant revoked", || {
        h.grant_for(&a_id)
            .unwrap()
            .is_some_and(|g| g.status == GrantStatus::Revoked)
    })
    .await;
    // Ended `CANCELED` with `peer_unpaired`, then erased with the rest of
    // A's words (C16, #1417).
    until_b("the task canceled and erased", || no_tasks(&h)).await;
    until_b("the revocation audited", || {
        audited_revocations(&h, &b_dir, &grant.grant_id)
            == [batonly_connector::revocation::PEER_UNPAIRED]
    })
    .await;
    until_b("A forgotten", || {
        DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_none()
    })
    .await;
    assert!(!h.key_invalid(&a_id), "no longer paired");
    assert!(fake.dropped_peers().contains(&a_id), "A's token dropped");
    assert!(
        h.orchestrator()
            .store()
            .pending_outbound()
            .unwrap()
            .is_empty()
    );
    assert_eq!(h.wire().sent_kinds(&a_id).unwrap(), sealed_before);
    daemon.shutdown().await;
}

/// The default grant with the agent's one skill `auto`: a listed skill B
/// does not name is `ask` (#391), and these tests run tasks without B's
/// approval.
fn auto_spec() -> GrantSpec {
    GrantSpec {
        skills: [(
            "summarise".to_owned(),
            batonly_core::grant::SkillPolicy::Auto,
        )]
        .into(),
        ..GrantSpec::default()
    }
}
/// Whether B's connector has `peer` loaded as a verified pair: admission
/// counts a device with no pin loaded as unverified (#521 review).
fn loaded_verified(h: &batonly_connector::daemon::DaemonHandle, peer: &DeviceId) -> bool {
    !h.orchestrator().peer_unverified(peer)
}

/// A rotation to a key whose pin on B can't be read (here: a damaged
/// file, not loaded by the daemon) pins nothing: the file is not written
/// over, nothing waits for a re-check, the new key is no peer. The old key
/// is still the one suspected of compromise: it is forgotten at once, its
/// grant revoked, as on any rotation (#521 review).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_to_a_key_whose_pin_cant_be_read_retires_the_old_key() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir, new_dir) = (
        scratch("rot-unread-b"),
        scratch("rot-unread-a"),
        scratch("rot-unread-new"),
    );
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let (new_ident, _) = DataDir::new(&new_dir).identity(Timestamp::now()).unwrap();
    let new_key = DeviceKey::from_seed(&new_ident.device.seed());
    let new = new_key.device_id();
    let b_dd = DataDir::new(&b_dir);
    let pin_path = b_dd.peers_dir().unwrap().join(format!("{new}.json"));
    std::fs::write(&pin_path, b"not a pin").unwrap();
    assert!(b_dd.load_peer(&new).is_err(), "unreadable, not absent");

    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &GrantSpec::default()).await.unwrap();
    let a_key = key_of(&a_dir);
    let at = Timestamp::now();
    let r = Rotation::sign(&a_key, &new_key, new_ident.enc_keys.current_statement(), at).unwrap();
    let env = to_b(
        &b_dir,
        &a_key,
        10_000,
        "identity.update",
        json!({ "rotate": r }),
        at,
    );
    assert_eq!(deliver(&h, &env).await, ReceiveOutcome::Accepted);
    assert_eq!(
        std::fs::read(&pin_path).unwrap(),
        b"not a pin",
        "the unreadable pin is not written over"
    );
    assert!(
        h.wire().meta(&format!("rotation/{new}")).unwrap().is_none(),
        "nothing waits for a re-check"
    );
    assert!(
        h.wire()
            .meta(&format!("relay_allow/{new}"))
            .unwrap()
            .is_none(),
        "the new key is not allowlisted"
    );
    assert!(h.confirm_peer(&new).is_err());
    assert!(!loaded_verified(&h, &new));
    // The old key: forgotten at once, as on any rotation.
    until_b("the old key forgotten", || !granted(&h, &a_id)).await;
    until_b("the old pin deleted", || {
        b_dd.load_peer(&a_id).unwrap().is_none()
    })
    .await;
    assert!(!loaded_verified(&h, &a_id));
    assert!(
        h.wire()
            .meta(&format!("rotated_at/{a_id}"))
            .unwrap()
            .is_none()
    );
    assert!(fake.dropped_peers().contains(&a_id), "its token dropped");
    daemon.shutdown().await;
}

/// Unix: the same with a real, verified pin of the new key that the
/// connector can't open (mode 000), so it was never loaded: the rotation
/// must not replace it with an unverified one, and the old key is
/// forgotten (#521 review).
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_never_replaces_a_pin_it_cant_open() {
    use std::os::unix::fs::PermissionsExt as _;
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir, a2_dir) = (
        scratch("rot-000-b"),
        scratch("rot-000-a"),
        scratch("rot-000-a2"),
    );
    let (_, old) = pair(&relay, &b_dir, &a_dir).await;
    let (_, new) = pair(&relay, &b_dir, &a2_dir).await;
    let b_dd = DataDir::new(&b_dir);
    let pin_path = b_dd.peers_dir().unwrap().join(format!("{new}.json"));
    let before = std::fs::read(&pin_path).unwrap();
    let readable = Writable(pin_path.clone());
    std::fs::set_permissions(&pin_path, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(&pin_path).is_ok() {
        // Permissions don't bind this user (root): nothing to test.
        return;
    }
    assert!(b_dd.load_peer(&new).is_err());

    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&old, &GrantSpec::default()).await.unwrap();
    assert!(!loaded_verified(&h, &new), "never loaded");
    let (new_ident, _) = DataDir::new(&a2_dir).identity(Timestamp::now()).unwrap();
    let old_key = key_of(&a_dir);
    let at = Timestamp::now();
    let r = Rotation::sign(
        &old_key,
        &key_of(&a2_dir),
        new_ident.enc_keys.current_statement(),
        at,
    )
    .unwrap();
    let env = to_b(
        &b_dir,
        &old_key,
        10_000,
        "identity.update",
        json!({ "rotate": r }),
        at,
    );
    assert_eq!(deliver(&h, &env).await, ReceiveOutcome::Accepted);
    assert!(h.wire().meta(&format!("rotation/{new}")).unwrap().is_none());
    until_b("the old key forgotten", || !granted(&h, &old)).await;
    until_b("the old pin deleted", || {
        b_dd.load_peer(&old).unwrap().is_none()
    })
    .await;
    daemon.shutdown().await;
    std::fs::set_permissions(&pin_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    drop(readable);
    assert_eq!(
        std::fs::read(&pin_path).unwrap(),
        before,
        "the pin is untouched"
    );
    assert!(
        b_dd.load_peer(&new)
            .unwrap()
            .unwrap()
            .record
            .safety_code_verified
    );
}

/// The `relay_remove/` row of `id`, parsed.
fn removal_row(h: &batonly_connector::daemon::DaemonHandle, id: &DeviceId) -> Option<Value> {
    h.wire()
        .meta(&format!("relay_remove/{id}"))
        .unwrap()
        .map(|v| serde_json::from_str(&v).unwrap())
}

/// Wake B's relay loop `n` times (each pass looks at the queued allowlist
/// changes) by pushing a `peer.ping` to `to`.
async fn wake_relay_loop(h: &batonly_connector::daemon::DaemonHandle, to: &DeviceId, n: usize) {
    for _ in 0..n {
        assert!(h.send_raw(to, "peer.ping", serde_json::Map::new()));
        until_b("pushed", || h.wire().pending_outbox().unwrap().is_empty()).await;
    }
}

/// Whether `id` is on B's relay allowlist.
async fn on_bs_allowlist(relay: &Relay, b_dir: &Path, id: &DeviceId) -> bool {
    let (b_ident, _) = DataDir::new(b_dir).identity(Timestamp::now()).unwrap();
    let mut bc = Client::connect(
        &relay.url(),
        b_ident.device.signing_key(),
        &ClientOptions::default(),
    )
    .await
    .unwrap()
    .0;
    let on = bc.peers_list().await.unwrap().contains(&id.to_string());
    bc.close().await;
    on
}

/// A queued relay allowlist removal whose device's pin can't be read
/// waits, and is due again only after the retry interval (not on every
/// pass); it is not made as if there were no pin. Once the pin reads
/// again and is a verified pin other than the forgotten one (the row was
/// queued with "no pin", by an earlier build that did not record when),
/// the removal is dropped and A stays allowlisted (#521 review).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_allowlist_removal_waits_while_the_pin_cant_be_read() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("allow-unread-b"), scratch("allow-unread-a"));
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let b_dd = DataDir::new(&b_dir);
    let pin_path = b_dd.peers_dir().unwrap().join(format!("{a_id}.json"));
    let good = std::fs::read(&pin_path).unwrap();
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();

    std::fs::write(&pin_path, b"not a pin").unwrap();
    let key = format!("relay_remove/{a_id}");
    let queued_at = Timestamp::now().unix_millis();
    h.wire().set_meta(&key, r#"{"due":0,"pin":null}"#).unwrap();
    wake_relay_loop(&h, &a_id, 3).await;
    let row = removal_row(&h, &a_id).expect("the removal waits while the pin can't be read");
    // Not looked at again on every pass: due after the retry interval,
    // with what it was queued for kept.
    assert!(row["due"].as_i64().unwrap() >= queued_at + 50_000, "{row}");
    assert_eq!(row["pin"], Value::Null, "{row}");

    std::fs::write(&pin_path, &good).unwrap();
    // The retry interval over.
    h.wire().set_meta(&key, r#"{"due":0,"pin":null}"#).unwrap();
    wake_relay_loop(&h, &a_id, 1).await;
    until_b("the stale removal dropped", || {
        h.wire().meta(&key).unwrap().is_none()
    })
    .await;
    daemon.shutdown().await;
    assert!(
        on_bs_allowlist(&relay, &b_dir, &a_id).await,
        "A is still on B's relay allowlist"
    );
}

/// A removal queued with no pin, recording when: a verified pin from
/// before that time is the one it was queued for, not a new pair, so the
/// removal is made once the pin reads again (#521 review).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_allowlist_removal_queued_with_no_pin_removes_an_older_pin() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("allow-queued-b"), scratch("allow-queued-a"));
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let b_dd = DataDir::new(&b_dir);
    let pin_path = b_dd.peers_dir().unwrap().join(format!("{a_id}.json"));
    let good = std::fs::read(&pin_path).unwrap();
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    assert!(on_bs_allowlist(&relay, &b_dir, &a_id).await);
    tokio::time::sleep(Duration::from_millis(5)).await;

    std::fs::write(&pin_path, b"not a pin").unwrap();
    let key = format!("relay_remove/{a_id}");
    let queued = Timestamp::now().unix_millis();
    let row = json!({"due": 0, "pin": null, "queued": queued}).to_string();
    h.wire().set_meta(&key, &row).unwrap();
    wake_relay_loop(&h, &a_id, 2).await;
    let left = removal_row(&h, &a_id).expect("waits while the pin can't be read");
    assert_eq!(left["queued"], json!(queued), "{left}");

    std::fs::write(&pin_path, &good).unwrap();
    h.wire().set_meta(&key, &row).unwrap();
    wake_relay_loop(&h, &a_id, 1).await;
    until_b("the removal made", || {
        h.wire().meta(&key).unwrap().is_none()
    })
    .await;
    daemon.shutdown().await;
    assert!(
        !on_bs_allowlist(&relay, &b_dir, &a_id).await,
        "A is off B's relay allowlist"
    );
}

/// A device whose pin can't be read when the connector starts (mode 000)
/// is not loaded, and counts as unverified, not as "not unverified": a
/// task of it stored waiting for B's approval does not start when B
/// approves it, it ends `CANCELED` with `peer_unverified`, and no grant
/// can be issued to it (#521 review).
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_whose_pin_cant_be_read_at_start_runs_nothing() {
    use batonly_connector::orchestrator::OrchestratorError;
    use batonly_connector::policy::ApprovalOutcome;
    use batonly_core::protocol::TaskReason;
    use std::os::unix::fs::PermissionsExt as _;
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir, a2_dir) = (
        scratch("unread-start-b"),
        scratch("unread-start-a"),
        scratch("unread-start-a2"),
    );
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    // A second paired device, so the connector has a relay to connect to.
    let _ = pair(&relay, &b_dir, &a2_dir).await;
    let fake = fake();
    let task_id = {
        let daemon = start_b(&b_dir, &fake).await;
        let h = daemon.handle();
        let mut spec = GrantSpec::default();
        spec.skills
            .insert("summarise".into(), batonly_core::grant::SkillPolicy::Ask);
        h.issue_tied(&a_id, &spec).await.unwrap();
        let mut a = A::open(&a_dir).await;
        a.until("the grant", |r| r.grant(&b).unwrap().is_some())
            .await;
        let local = a
            .req
            .send_task(
                &b,
                &SendTask {
                    text: "Summarise this".into(),
                    skill_id: Some("summarise".into()),
                    ..SendTask::default()
                },
            )
            .unwrap()
            .local_id;
        a.until_state(&local, TaskState::AuthRequired).await;
        let pending = batonly_connector::daemon::pending_approvals(&b_dir).unwrap();
        assert_eq!(pending.len(), 1);
        daemon.shutdown().await;
        pending[0].task_id.clone()
    };
    let pin_path = DataDir::new(&b_dir)
        .peers_dir()
        .unwrap()
        .join(format!("{a_id}.json"));
    let readable = Writable(pin_path.clone());
    std::fs::set_permissions(&pin_path, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(&pin_path).is_ok() {
        // Permissions don't bind this user (root): nothing to test.
        return;
    }

    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    assert!(h.orchestrator().peer_unverified(&a_id));
    assert_eq!(
        h.orchestrator().peer_refusal(&a_id),
        Some(TaskReason::PeerUnverified)
    );
    let approved = h
        .orchestrator()
        .approve(&task_id, ApprovalOutcome::Approved)
        .await;
    assert!(
        matches!(approved, Err(OrchestratorError::PeerUnverified)),
        "{approved:?}"
    );
    until_b("the task canceled", || {
        canceled_reasons(&h) == [TaskReason::PeerUnverified.as_str()]
    })
    .await;
    assert!(fake.submissions().is_empty(), "nothing reached the runtime");
    assert!(h.issue_tied(&a_id, &GrantSpec::default()).await.is_err());
    daemon.shutdown().await;
    drop(readable);
}

/// `batonly grant revoke` by full device ID while the pin can't be read:
/// the connector still holds the peer and its grant, and revokes it
/// (#521 review; the CLI side, which sends a full ID no readable pin
/// matches, is in batonly-cli's tests).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grant_revoke_by_full_id_works_while_the_pin_cant_be_read() {
    use batonly_connector::daemon::{CommandOutcome, submit_command};
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("revoke-unread-b"), scratch("revoke-unread-a"));
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &GrantSpec::default()).await.unwrap();
    let b_dd = DataDir::new(&b_dir);
    let pin_path = b_dd.peers_dir().unwrap().join(format!("{a_id}.json"));
    std::fs::write(&pin_path, b"not a pin").unwrap();
    let e = b_dd.find_peer(a_id.as_str()).unwrap_err().to_string();
    assert!(e.contains("could not"), "{e}");
    // A reload keeps the peer: the unreadable file is not "not paired".
    h.reload_peers();
    assert!(loaded_verified(&h, &a_id));
    assert!(granted(&h, &a_id));

    let out = submit_command(
        &b_dir,
        &json!({"op": "grant.revoke", "peer": a_id, "reason": ""}),
        T,
    )
    .await
    .unwrap();
    let CommandOutcome::Done(v) = out else {
        panic!("not run")
    };
    assert_eq!(v["ok"], true, "{v}");
    assert!(!granted(&h, &a_id));
    daemon.shutdown().await;
}

/// B forgets A (A's `pair.remove`) but can't delete A's pin (its peers
/// folder is read-only): the pin does not come back. Reloads of the peer
/// files and a restart leave it out; once the folder is writable again
/// the tick deletes it (#521 review).
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pin_b_could_not_delete_does_not_come_back() {
    use std::os::unix::fs::PermissionsExt as _;
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir, a2_dir) = (
        scratch("forgetting-b"),
        scratch("forgetting-a"),
        scratch("forgetting-a2"),
    );
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    // A second paired device, so the connector has a relay to connect to
    // after its restart.
    let (_, a2_id) = pair(&relay, &b_dir, &a2_dir).await;
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &GrantSpec::default()).await.unwrap();
    let b_dd = DataDir::new(&b_dir);
    let peers = b_dd.peers_dir().unwrap();
    let writable = Writable(peers.clone());
    std::fs::set_permissions(&peers, std::fs::Permissions::from_mode(0o500)).unwrap();
    if std::fs::write(peers.join("probe"), b"").is_ok() {
        // Permissions don't bind this user (root): nothing to test.
        let _ = std::fs::remove_file(peers.join("probe"));
        drop(writable);
        daemon.shutdown().await;
        return;
    }

    let remove = to_b(
        &b_dir,
        &key_of(&a_dir),
        10_000,
        "pair.remove",
        json!({}),
        Timestamp::now(),
    );
    assert_eq!(deliver(&h, &remove).await, ReceiveOutcome::Accepted);
    until_b("A's grant revoked", || !granted(&h, &a_id)).await;
    let forgetting = format!("forgetting/{a_id}");
    until_b("the failed delete recorded", || {
        h.wire().meta(&forgetting).unwrap().is_some()
    })
    .await;
    assert!(
        b_dd.load_peer(&a_id).unwrap().is_some(),
        "the pin could not go"
    );
    // Reloads (and the tick's) leave it out.
    h.reload_peers();
    let ticks = h.passes();
    until_b("a few ticks", || h.passes() >= ticks + 3).await;
    assert!(!loaded_verified(&h, &a_id), "the pin came back");
    assert!(loaded_verified(&h, &a2_id));
    daemon.shutdown().await;

    // A restart too.
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    assert!(!loaded_verified(&h, &a_id), "the pin came back at start");
    assert!(!granted(&h, &a_id));

    // The folder writable again: the tick deletes the pin.
    drop(writable);
    until_b("the pin deleted", || {
        b_dd.load_peer(&a_id).unwrap().is_none()
    })
    .await;
    until_b("the row dropped", || {
        h.wire().meta(&forgetting).unwrap().is_none()
    })
    .await;
    assert!(!loaded_verified(&h, &a_id));
    daemon.shutdown().await;
}

/// A rotation whose new pin B can't save (its peers folder is read-only)
/// fails closed, as with an unreadable pin: the old key is forgotten at
/// once (grant revoked, no longer loaded; its file, which can't be
/// deleted either, stays forgotten and goes once the folder is writable),
/// and nothing is pinned for the new key (#521 review).
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_whose_new_pin_cant_be_saved_forgets_the_old_key() {
    use std::os::unix::fs::PermissionsExt as _;
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir, new_dir) = (
        scratch("rot-unsaved-b"),
        scratch("rot-unsaved-a"),
        scratch("rot-unsaved-new"),
    );
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let (new_ident, _) = DataDir::new(&new_dir).identity(Timestamp::now()).unwrap();
    let new_key = DeviceKey::from_seed(&new_ident.device.seed());
    let new = new_key.device_id();
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &GrantSpec::default()).await.unwrap();
    let b_dd = DataDir::new(&b_dir);
    let peers = b_dd.peers_dir().unwrap();
    let writable = Writable(peers.clone());
    std::fs::set_permissions(&peers, std::fs::Permissions::from_mode(0o500)).unwrap();
    if std::fs::write(peers.join("probe"), b"").is_ok() {
        // Permissions don't bind this user (root): nothing to test.
        let _ = std::fs::remove_file(peers.join("probe"));
        drop(writable);
        daemon.shutdown().await;
        return;
    }

    let a_key = key_of(&a_dir);
    let at = Timestamp::now();
    let r = Rotation::sign(&a_key, &new_key, new_ident.enc_keys.current_statement(), at).unwrap();
    let env = to_b(
        &b_dir,
        &a_key,
        10_000,
        "identity.update",
        json!({ "rotate": r }),
        at,
    );
    assert_eq!(deliver(&h, &env).await, ReceiveOutcome::Accepted);
    until_b("the old key forgotten", || !granted(&h, &a_id)).await;
    assert!(!loaded_verified(&h, &a_id), "the old key is not loaded");
    assert!(fake.dropped_peers().contains(&a_id), "its token dropped");
    assert!(
        h.wire()
            .meta(&format!("rotated_at/{a_id}"))
            .unwrap()
            .is_none()
    );
    // Nothing for the new key.
    assert!(b_dd.load_peer(&new).unwrap().is_none(), "no new pin");
    assert!(h.wire().meta(&format!("rotation/{new}")).unwrap().is_none());
    assert!(
        h.wire()
            .meta(&format!("relay_allow/{new}"))
            .unwrap()
            .is_none()
    );
    assert!(!loaded_verified(&h, &new));
    assert!(h.confirm_peer(&new).is_err());
    // The old pin's file could not go either: it stays forgotten, and is
    // deleted once the folder is writable again.
    assert!(
        h.wire()
            .meta(&format!("forgetting/{a_id}"))
            .unwrap()
            .is_some()
    );
    h.reload_peers();
    assert!(!loaded_verified(&h, &a_id), "the old pin came back");
    drop(writable);
    until_b("the old pin deleted", || {
        b_dd.load_peer(&a_id).unwrap().is_none()
    })
    .await;
    assert!(b_dd.load_peer(&new).unwrap().is_none(), "still no new pin");
    daemon.shutdown().await;
}

/// Deliver a rotation of A's key (in `a_dir`) to a fresh key to B's
/// connector; returns the new key's device ID.
async fn rotate_a(
    h: &batonly_connector::daemon::DaemonHandle,
    b_dir: &Path,
    a_dir: &Path,
    new_dir: &Path,
    at: Timestamp,
) -> DeviceId {
    let (new_ident, _) = DataDir::new(new_dir).identity(Timestamp::now()).unwrap();
    let new_key = DeviceKey::from_seed(&new_ident.device.seed());
    let a_key = key_of(a_dir);
    let r = Rotation::sign(&a_key, &new_key, new_ident.enc_keys.current_statement(), at).unwrap();
    let env = to_b(
        b_dir,
        &a_key,
        10_000,
        "identity.update",
        json!({ "rotate": r }),
        at,
    );
    assert_eq!(deliver(h, &env).await, ReceiveOutcome::Accepted);
    new_key.device_id()
}

/// After a rotation failed closed: the old key is forgotten, and nothing
/// of the new key is left (no pin, no record, not loaded, nothing to
/// confirm).
async fn assert_both_keys_gone(
    h: &batonly_connector::daemon::DaemonHandle,
    fake: &FakeAdapter,
    b_dir: &Path,
    old: &DeviceId,
    new: &DeviceId,
) {
    let b_dd = DataDir::new(b_dir);
    until_b("the old key forgotten", || !granted(h, old)).await;
    until_b("the old pin deleted", || {
        b_dd.load_peer(old).unwrap().is_none()
    })
    .await;
    assert!(!loaded_verified(h, old));
    assert!(fake.dropped_peers().contains(old), "its token dropped");
    assert!(
        h.wire()
            .meta(&format!("rotated_at/{old}"))
            .unwrap()
            .is_none()
    );
    assert!(b_dd.load_peer(new).unwrap().is_none(), "no new pin");
    assert!(h.wire().meta(&format!("rotation/{new}")).unwrap().is_none());
    assert!(
        h.wire()
            .meta(&format!("relay_allow/{new}"))
            .unwrap()
            .is_none()
    );
    h.reload_peers();
    assert!(!loaded_verified(h, new));
    assert!(h.confirm_peer(new).is_err());
}

/// A rotation whose `rotation/<new>` record can't be written (the wire
/// store refuses it) fails closed: the record is written before the pin,
/// so no pin of the new key is left without it, and the old key is
/// forgotten (#521 review).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_whose_record_cant_be_written_forgets_the_old_key() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir, new_dir) = (
        scratch("rot-norecord-b"),
        scratch("rot-norecord-a"),
        scratch("rot-norecord-new"),
    );
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &GrantSpec::default()).await.unwrap();
    let conn = rusqlite::Connection::open(
        batonly_connector::daemon::connector_dir(&b_dir).join("wire.sqlite"),
    )
    .unwrap();
    conn.execute_batch(
        "CREATE TRIGGER no_rotation_record BEFORE INSERT ON meta
         WHEN NEW.key LIKE 'rotation/%'
         BEGIN SELECT RAISE(ABORT, 'test: rotation record refused'); END;",
    )
    .unwrap();
    let new = rotate_a(&h, &b_dir, &a_dir, &new_dir, Timestamp::now()).await;
    assert_both_keys_gone(&h, &fake, &b_dir, &a_id, &new).await;
    conn.execute_batch("DROP TRIGGER no_rotation_record")
        .unwrap();
    daemon.shutdown().await;
}

/// The connector stopped after recording a rotation and before pinning
/// its key (the record is written first): acted on again, the rotation
/// finds no pin to admit and fails closed (#521 review).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_recorded_but_never_pinned_fails_closed_when_acted_on_again() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir, new_dir) = (
        scratch("rot-halfway-b"),
        scratch("rot-halfway-a"),
        scratch("rot-halfway-new"),
    );
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &GrantSpec::default()).await.unwrap();
    let (new_ident, _) = DataDir::new(&new_dir).identity(Timestamp::now()).unwrap();
    let new = DeviceKey::from_seed(&new_ident.device.seed()).device_id();
    let at = Timestamp::now();
    // What the first try left: the record, no pin.
    h.wire()
        .set_meta(
            &format!("rotation/{new}"),
            &json!({"old": a_id, "at": at, "grant": null}).to_string(),
        )
        .unwrap();
    assert_eq!(rotate_a(&h, &b_dir, &a_dir, &new_dir, at).await, new);
    assert_both_keys_gone(&h, &fake, &b_dir, &a_id, &new).await;
    daemon.shutdown().await;
}

/// A `forgetting/` row covers only the pin it was written for: a new pin
/// of the same device written after it (paired again) is loaded, by a
/// reload and at start, and the stale row is dropped (#521 review).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_pin_after_a_forgetting_row_is_loaded() {
    use batonly_connector::daemon::wire::WireStore;
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir, a2_dir) = (
        scratch("forget-new-b"),
        scratch("forget-new-a"),
        scratch("forget-new-a2"),
    );
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    // A second paired device, so the connector has a relay while A is
    // not loaded.
    let _ = pair(&relay, &b_dir, &a2_dir).await;
    let b_dd = DataDir::new(&b_dir);
    let pin = b_dd.load_peer(&a_id).unwrap().unwrap();
    let pin_path = b_dd.peers_dir().unwrap().join(format!("{a_id}.json"));
    std::fs::remove_file(&pin_path).unwrap();
    // The row of an earlier pin of A, forgotten before this one was made.
    let key = format!("forgetting/{a_id}");
    let earlier = Timestamp::from_unix_millis(pin.record.paired_at.unix_millis() - 60_000);
    let row = json!({
        "pin": {"paired_at": earlier, "peer_paired_at_ms": pin.peer_paired_at_ms},
        "at": earlier.unix_millis() + 1,
    })
    .to_string();
    let fake = fake();

    // A reload: A's new pin, written while the connector runs, is loaded.
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    assert!(!loaded_verified(&h, &a_id));
    h.wire().set_meta(&key, &row).unwrap();
    b_dd.save_peer(&pin).unwrap();
    h.reload_peers();
    assert!(loaded_verified(&h, &a_id), "the new pin is loaded");
    until_b("the stale row dropped", || {
        h.wire().meta(&key).unwrap().is_none()
    })
    .await;
    assert!(
        b_dd.load_peer(&a_id).unwrap().is_some(),
        "the new pin is kept"
    );
    daemon.shutdown().await;

    // At start.
    WireStore::open(&batonly_connector::daemon::connector_dir(&b_dir).join("wire.sqlite"))
        .unwrap()
        .set_meta(&key, &row)
        .unwrap();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    assert!(loaded_verified(&h, &a_id), "the new pin is loaded at start");
    until_b("the stale row dropped", || {
        h.wire().meta(&key).unwrap().is_none()
    })
    .await;
    assert!(
        b_dd.load_peer(&a_id).unwrap().is_some(),
        "the new pin is kept"
    );
    daemon.shutdown().await;
}

/// The revocation reasons in the audit log of `grant`.
fn audited_revocations(
    h: &batonly_connector::daemon::DaemonHandle,
    b_dir: &Path,
    grant: &batonly_core::types::Uuid7,
) -> Vec<String> {
    use batonly_connector::audit::{self, AuditEvent};
    h.orchestrator().release_audit_log(grant);
    let log = audit::log_path(&b_dir.join("connector").join("audit"), grant);
    audit::verify(&log, grant, None)
        .unwrap()
        .into_iter()
        .filter_map(|r| match r.event {
            AuditEvent::Revocation { reason, .. } => Some(reason),
            _ => None,
        })
        .collect()
}

/// B's user marks A as an own device, through the confirmation's command.
async fn mark_own(h: &batonly_connector::daemon::DaemonHandle, b_dir: &Path, a_id: &DeviceId) {
    let shown = batonly_connector::daemon::own_device::Shown::of(
        &DataDir::new(b_dir).load_peer(a_id).unwrap().unwrap().record,
    );
    let v = run_command(
        b_dir,
        json!({"op": "peer.own.set", "peer": a_id, "shown": shown}),
    )
    .await;
    assert_eq!(v["ok"], true, "{v}");
    assert!(h.holds_own_device(a_id));
}

/// Run `body` on B's running connector through its command queue, as the
/// CLI queues it: with the person's yes (`confirmed: true`) on a dialog op
/// that has no `confirmed` of its own.
async fn run_command(b_dir: &Path, body: Value) -> Value {
    run_command_raw(
        b_dir,
        batonly_connector::daemon::with_user_confirmation(&body),
    )
    .await
}

/// Run `body` on B's running connector through its command queue, exactly
/// as given.
async fn run_command_raw(b_dir: &Path, body: Value) -> Value {
    use batonly_connector::daemon::{CommandOutcome, submit_command};
    match submit_command(b_dir, &body, T).await.unwrap() {
        CommandOutcome::Done(v) => v,
        CommandOutcome::Queued(st) => panic!("the connector did not run it: {st:?}"),
    }
}

/// "Remove everyone's access" (C52, `sharing.remove_all`): with no
/// `confirmed` (it only narrows), every friend is removed as "Remove"
/// removes one (the grant revoked with `peer_unpaired`, the pin forgotten,
/// the friend told), and the owner's own device keeps its pin and grant.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remove_everyone_removes_every_friend_and_keeps_own_devices() {
    common::watchdog();
    let relay = Relay::start().await;
    let b_dir = scratch("remove-all-b");
    let (friend_dir, own_dir) = (scratch("remove-all-friend"), scratch("remove-all-own"));
    let (b, friend_id) = pair(&relay, &b_dir, &friend_dir).await;
    let (_, own_id) = pair(&relay, &b_dir, &own_dir).await;
    let fake = fake();
    let daemon = start_b_sharing(&b_dir, &fake, true).await;
    let h = daemon.handle();
    let friend_grant = h.issue_tied(&friend_id, &auto_spec()).await.unwrap();
    let own_grant = h.issue_tied(&own_id, &auto_spec()).await.unwrap();
    mark_own(&h, &b_dir, &own_id).await;
    let mut friend = A::open(&friend_dir).await;
    friend
        .until("the grant", |r| r.grant(&b).unwrap().is_some())
        .await;

    let v = run_command_raw(&b_dir, json!({"op": "sharing.remove_all"})).await;
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["removed"], 1, "{v}");
    assert_eq!(v["remaining"], json!([]), "{v}");
    assert_eq!(v["links_stopped"], 0, "{v}");

    // The friend: revoked, forgotten here, and told.
    let revoked = h.grant_for(&friend_id).unwrap().unwrap();
    assert_eq!(revoked.grant_id, friend_grant.grant_id);
    assert_eq!(revoked.status, GrantStatus::Revoked);
    assert!(
        DataDir::new(&b_dir)
            .load_peer(&friend_id)
            .unwrap()
            .is_none()
    );
    friend.until("B forgotten", |r| !r.knows(&b)).await;
    // The owner's own device: kept, with its grant.
    assert!(DataDir::new(&b_dir).load_peer(&own_id).unwrap().is_some());
    assert!(h.holds_own_device(&own_id));
    let kept = h.grant_for(&own_id).unwrap().unwrap();
    assert_eq!(kept.grant_id, own_grant.grant_id);
    assert_ne!(kept.status, GrantStatus::Revoked);

    // Again: nobody left to remove, the own device still kept.
    let v = run_command_raw(&b_dir, json!({"op": "sharing.remove_all"})).await;
    assert_eq!(
        (v["removed"].clone(), v["remaining"].clone()),
        (json!(0), json!([])),
        "{v}"
    );
    assert!(DataDir::new(&b_dir).load_peer(&own_id).unwrap().is_some());
}

/// "Remove everyone's access" reads the pins on disk, not only the ones
/// the connector has loaded: a friend whose pin file appeared after the
/// last reload is removed too, and a pin file that can't be read is named
/// in `remaining` (so the window never says "Nobody has access now.").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remove_everyone_reads_the_pins_on_disk_and_names_one_it_cant_read() {
    common::watchdog();
    let relay = Relay::start().await;
    let b_dir = scratch("remove-all-disk-b");
    let (loaded_dir, late_dir) = (scratch("remove-all-loaded"), scratch("remove-all-late"));
    let (_, loaded_id) = pair(&relay, &b_dir, &loaded_dir).await;
    let (_, late_id) = pair(&relay, &b_dir, &late_dir).await;
    // The late friend's pin is put aside while the connector starts, so
    // it is on disk but not loaded when the press comes.
    let pin = b_dir.join("peers").join(format!("{late_id}.json"));
    let aside = b_dir.join(format!("{late_id}.aside"));
    std::fs::rename(&pin, &aside).unwrap();
    let fake = fake();
    let daemon = start_b_sharing(&b_dir, &fake, true).await;
    let h = daemon.handle();
    h.issue_tied(&loaded_id, &auto_spec()).await.unwrap();
    std::fs::rename(&aside, &pin).unwrap();
    // A pin file that can't be read, of a device never loaded.
    let unread: DeviceId = batonly_core::types::b64u_encode([9_u8; 32])
        .parse()
        .unwrap();
    let unread_pin = b_dir.join("peers").join(format!("{unread}.json"));
    std::fs::write(&unread_pin, "not a pin").unwrap();

    let v = run_command_raw(&b_dir, json!({"op": "sharing.remove_all"})).await;
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["removed"], 2, "{v}");
    assert_eq!(v["remaining"], json!([unread]), "{v}");
    for gone in [&loaded_id, &late_id] {
        assert!(
            DataDir::new(&b_dir).load_peer(gone).unwrap().is_none(),
            "{gone}"
        );
    }
    assert!(unread_pin.exists());

    // Once it is gone, nobody is left.
    std::fs::remove_file(&unread_pin).unwrap();
    let v = run_command_raw(&b_dir, json!({"op": "sharing.remove_all"})).await;
    assert_eq!(
        (v["removed"].clone(), v["remaining"].clone()),
        (json!(0), json!([])),
        "{v}"
    );
}

/// A `peers` folder that can't be listed names nobody: the press is
/// refused before anything is touched, links included.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remove_everyone_refuses_when_the_paired_devices_cant_be_listed() {
    use std::os::unix::fs::PermissionsExt as _;
    common::watchdog();
    let relay = Relay::start().await;
    let b_dir = scratch("remove-all-unlisted-b");
    let friend_dir = scratch("remove-all-unlisted-friend");
    let (_, friend_id) = pair(&relay, &b_dir, &friend_dir).await;
    let fake = fake();
    let daemon = start_b_sharing(&b_dir, &fake, true).await;
    let h = daemon.handle();
    h.issue_tied(&friend_id, &auto_spec()).await.unwrap();
    let peers = b_dir.join("peers");
    let was = std::fs::metadata(&peers).unwrap().permissions();
    std::fs::set_permissions(&peers, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read_dir(&peers).is_ok() {
        // Run as root: nothing stops the listing here.
        std::fs::set_permissions(&peers, was).unwrap();
        return;
    }
    let v = run_command_raw(&b_dir, json!({"op": "sharing.remove_all"})).await;
    std::fs::set_permissions(&peers, was).unwrap();
    assert_eq!(v["ok"], false, "{v}");
    assert_eq!(v["code"], "peers_unreadable", "{v}");
    assert!(
        DataDir::new(&b_dir)
            .load_peer(&friend_id)
            .unwrap()
            .is_some()
    );
    assert_ne!(
        h.grant_for(&friend_id).unwrap().unwrap().status,
        GrantStatus::Revoked
    );
}

/// B's user unpairs A (`batonly pair remove` on B's computer, the
/// `peer.remove` command): A's grant is revoked with `peer_unpaired` (its
/// running task `CANCELED`, the revocation in the audit log), the
/// own-device mark goes with the pin, `pair.remove` is the one envelope
/// pushed to A after it, and A is taken off B's relay allowlist. A gets
/// it and forgets B: its open task ends `peer_unpaired` and it notes that
/// B unpaired it. A second run changes nothing and sends nothing; the
/// unpairing's row goes once its `pair.remove` is pushed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bs_user_unpairs_a_and_a_is_told() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-user-unpairs-b"), scratch("b-user-unpairs-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    fake.script(Behaviour::Block);
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    let grant = h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    mark_own(&h, &b_dir, &a_id).await;
    let confirmed = format!("own_device_confirmed/{a_id}");
    assert!(h.wire().meta(&confirmed).unwrap().is_some());
    let mut a = A::open(&a_dir).await;
    a.until("the grant", |r| r.grant(&b).unwrap().is_some())
        .await;
    let local = a.send(&b).unwrap();
    a.until_state(&local, TaskState::Working).await;
    let before = h.wire().sent_kinds(&a_id).unwrap().len();

    let pinned = DataDir::new(&b_dir).load_peer(&a_id).unwrap();
    let v = run_command(
        &b_dir,
        batonly_connector::daemon::unpair_command(&a_id, pinned.as_ref()),
    )
    .await;
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["outcome"], "unpaired", "{v}");
    assert_eq!(v["revoked"], json!(grant.grant_id), "{v}");
    assert_eq!(v["queued"], true, "{v}");
    assert_eq!(v["rotation"], false, "{v}");
    let envelope = v["envelope"].as_str().unwrap().to_owned();

    // B: revoked and audited, the task canceled, A forgotten with its mark.
    let revoked = h.grant_for(&a_id).unwrap().unwrap();
    assert_eq!(revoked.status, GrantStatus::Revoked);
    // An own device is not a friend: its card is kept (C16, #1417).
    until_b("the task canceled", || {
        canceled_reasons(&h) == [reason::PEER_UNPAIRED]
    })
    .await;
    until_b("the revocation audited", || {
        audited_revocations(&h, &b_dir, &grant.grant_id)
            == [batonly_connector::revocation::PEER_UNPAIRED]
    })
    .await;
    assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_none());
    assert!(!h.holds_own_device(&a_id));
    assert!(h.wire().meta(&confirmed).unwrap().is_none());
    assert!(
        h.wire()
            .meta_prefixed("")
            .unwrap()
            .iter()
            .all(|(k, _)| !(k.starts_with("own_device") && k.ends_with(a_id.as_str()))),
        "the own-device rows of A are gone"
    );
    // The `pair.remove` is queued once, and it is pushed. The protocol fixes
    // no order between it and the `grant.revoke` of the same unpairing
    // (pairing.md: B revokes, then unpairs; the receiver drops the grant with
    // the pair either way): on a slow machine (the Windows runner) the
    // revoke row is written after the remove, so the one thing allowed after
    // the remove is that `grant.revoke`; the task's last events are dropped.
    let kinds = h.wire().sent_kinds(&a_id).unwrap();
    assert_eq!(
        kinds.iter().filter(|k| *k == "pair.remove").count(),
        1,
        "{kinds:?}"
    );
    let at = kinds.iter().position(|k| k == "pair.remove").unwrap();
    assert!(
        kinds[at + 1..].iter().all(|k| k == "grant.revoke") && kinds.len() - at <= 2,
        "{kinds:?}"
    );
    until_b("the pair.remove taken by the relay", || {
        batonly_connector::daemon::unpair_progress(&b_dir, &a_id, &envelope)
            .unwrap()
            .delivery
            == batonly_connector::daemon::Delivery::Taken
    })
    .await;
    until_b("A off B's relay allowlist", || {
        h.wire()
            .meta(&format!("relay_remove/{a_id}"))
            .unwrap()
            .is_none()
    })
    .await;
    until_b("the removal noted", || {
        batonly_connector::daemon::unpair_progress(&b_dir, &a_id, &envelope)
            .unwrap()
            .off_allowlist
    })
    .await;
    assert!(!on_bs_allowlist(&relay, &b_dir, &a_id).await);
    assert!(kinds.len() > before);

    // A: told, B forgotten, the open task ended, a note kept.
    a.until("B forgotten", |r| !r.knows(&b)).await;
    let ended = a.task(&local);
    assert_eq!(ended.state, Some(TaskState::Canceled));
    assert_eq!(ended.reason.as_deref(), Some(reason::PEER_UNPAIRED));
    let notes = batonly_client::requester::unpaired_notices(a.req.store()).unwrap();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0].peer, b);

    // Again: nothing to do, nothing sent.
    let again = h.unpair(&a_id).await.unwrap();
    assert_eq!(
        again.outcome,
        batonly_connector::daemon::UnpairOutcome::NotPaired
    );
    assert!(!again.queued && again.envelope.is_none());
    assert_eq!(h.wire().sent_kinds(&a_id).unwrap(), kinds);
    until_b("the unpairing's row gone", || {
        h.wire()
            .meta(&format!("unpairing/{a_id}"))
            .unwrap()
            .is_none()
    })
    .await;
    daemon.shutdown().await;
}

/// A stop right after B's user asked to unpair A (only the unpairing's
/// row written): the next start finishes it, revoking the grant, telling
/// A and forgetting it. Then a row as a stop right after the pin was
/// forgotten would leave it (not marked done) is finished without
/// sealing the `pair.remove` again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unpairing_a_stop_interrupted_is_finished() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-unpair-stop-b"), scratch("b-unpair-stop-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    // The tick an hour away, its first pass done: nothing but the test
    // carries the record on before the stop.
    let daemon = start_b_ticking(&b_dir, &fake, false, Duration::from_secs(3600)).await;
    let h = daemon.handle();
    until_b("the first tick", || h.passes() >= 1).await;
    let grant = h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let mut a = A::open(&a_dir).await;
    a.until("the grant", |r| r.grant(&b).unwrap().is_some())
        .await;
    assert!(h.record_unpairing(&a_id).unwrap());
    let row = format!("unpairing/{a_id}");
    assert!(h.wire().meta(&row).unwrap().is_some());
    // Nor is a grant issued to it, with a message of its own.
    let e = h
        .issue_tied(&a_id, &auto_spec())
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("being unpaired"), "{e}");
    // Until it is finished, nothing from A is admitted.
    let refused = a.send(&b).unwrap();
    a.until_state(&refused, TaskState::Rejected).await;
    assert_eq!(
        a.task(&refused).reason.as_deref(),
        Some(reason::PEER_UNVERIFIED)
    );
    // The handle holds the grant's audit log open: let it go, as a stop does.
    drop(h);
    daemon.shutdown().await;
    assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some());

    // The tick an hour away: only its first pass, at start, finishes it.
    let daemon = start_b_ticking(&b_dir, &fake, false, Duration::from_secs(3600)).await;
    let h = daemon.handle();
    until_b("A forgotten", || {
        DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_none()
    })
    .await;
    until_b("the grant revoked", || {
        h.grant_for(&a_id)
            .unwrap()
            .is_some_and(|g| g.status == GrantStatus::Revoked)
    })
    .await;
    until_b("the revocation audited", || {
        audited_revocations(&h, &b_dir, &grant.grant_id)
            == [batonly_connector::revocation::PEER_UNPAIRED]
    })
    .await;
    a.until("B forgotten", |r| !r.knows(&b)).await;
    let kinds = h.wire().sent_kinds(&a_id).unwrap();
    assert_eq!(kinds.iter().filter(|k| *k == "pair.remove").count(), 1);
    // The tick's first pass (an hour to the next) may already have seen the
    // `pair.remove` pushed and dropped the record: which comes first is not
    // for the test to say. When it is still there, it is marked done, and
    // the checks below run on it.
    if let Some(v) = h.wire().meta(&row).unwrap() {
        let done: Value = serde_json::from_str(&v).unwrap();
        assert_eq!(done["forgotten"], true, "{done}");

        // Not marked done: finished again, nothing sealed twice.
        let mut undone = done.clone();
        undone["forgotten"] = json!(false);
        h.wire().set_meta(&row, &undone.to_string()).unwrap();
        h.resume_unpairings().await;
        assert_eq!(h.wire().sent_kinds(&a_id).unwrap(), kinds);
    }
    // Its `pair.remove` pushed: the row goes.
    h.resume_unpairings().await;
    assert!(h.wire().meta(&row).unwrap().is_none());
    let again = h.unpair(&a_id).await.unwrap();
    assert_eq!(
        again.outcome,
        batonly_connector::daemon::UnpairOutcome::NotPaired
    );
    daemon.shutdown().await;
}

/// B's user unpairs a rotated key that waits for its re-check (they
/// don't match): the new key is forgotten and told, the rotation is
/// dropped, and nothing of the old key's grant is re-issued.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bs_user_unpairs_a_rotated_key_and_drops_the_rotation() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir, new_dir) = (
        scratch("b-unpair-rot-b"),
        scratch("b-unpair-rot-a"),
        scratch("b-unpair-rot-new"),
    );
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let (new_ident, _) = DataDir::new(&new_dir).identity(Timestamp::now()).unwrap();
    let new_key = DeviceKey::from_seed(&new_ident.device.seed());
    let new = new_key.device_id();
    let at = Timestamp::now();
    let a_key = key_of(&a_dir);
    let r = Rotation::sign(&a_key, &new_key, new_ident.enc_keys.current_statement(), at).unwrap();
    let env = to_b(
        &b_dir,
        &a_key,
        10_000,
        "identity.update",
        json!({ "rotate": r }),
        at,
    );
    assert_eq!(deliver(&h, &env).await, ReceiveOutcome::Accepted);
    until_b("the old key's grant revoked", || !granted(&h, &a_id)).await;
    assert!(
        batonly_connector::daemon::reverify::pending_rotations(&b_dir)
            .unwrap()
            .contains(&new)
    );

    let u = h.unpair(&new).await.unwrap();
    assert_eq!(
        u.outcome,
        batonly_connector::daemon::UnpairOutcome::Unpaired
    );
    assert!(u.rotation && u.queued, "{u:?}");
    assert_eq!(u.revoked, None, "the new key had no grant");
    assert!(DataDir::new(&b_dir).load_peer(&new).unwrap().is_none());
    assert!(h.wire().meta(&format!("rotation/{new}")).unwrap().is_none());
    assert_eq!(
        batonly_connector::daemon::reverify::pending_rotations(&b_dir)
            .unwrap()
            .len(),
        0
    );
    assert_eq!(
        h.wire()
            .sent_kinds(&new)
            .unwrap()
            .last()
            .map(String::as_str),
        Some("pair.remove")
    );
    let ticks = h.passes();
    until_b("a few ticks", || h.passes() >= ticks + 3).await;
    assert!(!granted(&h, &new), "nothing re-issued");
    assert!(h.confirm_peer(&new).is_err(), "nothing to re-check");
    daemon.shutdown().await;
}

/// A `peer.remove` names the pin B's user was shown. One that reaches the
/// connector after the device was paired again changes nothing (the new
/// pair keeps its grant and pin, nothing is sent), and one that waited in
/// the queue too long lapses unrun.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_unpairing_command_changes_nothing() {
    use batonly_connector::daemon::unpair_command;
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-unpair-stale-b"), scratch("b-unpair-stale-a"));
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let shown = DataDir::new(&b_dir).load_peer(&a_id).unwrap().unwrap();
    let stale = unpair_command(&a_id, Some(&shown));

    // Paired again before the command runs.
    let guard = DataDir::new(&b_dir).pairing_guard().unwrap();
    pair(&relay, &b_dir, &a_dir).await;
    drop(guard);
    let now = DataDir::new(&b_dir).load_peer(&a_id).unwrap().unwrap();
    assert_ne!(now.record.paired_at, shown.record.paired_at);
    let v = run_command(&b_dir, stale).await;
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["outcome"], "paired_again", "{v}");
    assert!(v["envelope"].is_null() && v["revoked"].is_null(), "{v}");
    assert!(granted(&h, &a_id), "the grant stays");
    assert_eq!(
        DataDir::new(&b_dir)
            .load_peer(&a_id)
            .unwrap()
            .unwrap()
            .record
            .paired_at,
        now.record.paired_at
    );
    assert!(
        !h.wire()
            .sent_kinds(&a_id)
            .unwrap()
            .contains(&"pair.remove".to_owned())
    );
    assert!(
        h.wire()
            .meta(&format!("unpairing/{a_id}"))
            .unwrap()
            .is_none()
    );

    // A command for the current pin that waited longer than the limit.
    let waited =
        Timestamp::now().plus_seconds(-(batonly_connector::daemon::UNPAIR_MAX_AGE_MS / 1000) - 60);
    let n = h
        .wire()
        .enqueue_command(
            &batonly_connector::daemon::with_user_confirmation(&unpair_command(&a_id, Some(&now))),
            waited,
        )
        .unwrap();
    let mut result = None;
    until_b("the command answered", || {
        result = h.wire().command_result(n).unwrap();
        result.is_some()
    })
    .await;
    let result = result.unwrap();
    assert_eq!(result["ok"], false, "{result}");
    assert!(
        result["error"]
            .as_str()
            .unwrap()
            .contains("waited too long"),
        "{result}"
    );
    assert!(granted(&h, &a_id));
    assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some());

    // A command that names no pin is refused.
    let v = run_command(&b_dir, json!({"op": "peer.remove", "peer": a_id})).await;
    assert_eq!(v["ok"], false, "{v}");
    assert!(granted(&h, &a_id));
    daemon.shutdown().await;
}

/// A stop right after the unpairing's record, and the device paired again
/// before the next start: that start revokes the old pair's grant (audited
/// with `peer_unpaired`), keeps the new pin, sends nothing, and drops the
/// record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_interrupted_unpairing_then_a_new_pairing_revokes_only_the_old_grant() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-unpair-again-b"), scratch("b-unpair-again-a"));
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    // The tick an hour away, its first pass done: nothing but the test
    // carries the record on before the stop.
    let daemon = start_b_ticking(&b_dir, &fake, false, Duration::from_secs(3600)).await;
    let h = daemon.handle();
    until_b("the first tick", || h.passes() >= 1).await;
    let grant = h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    assert!(h.record_unpairing(&a_id).unwrap());
    // The row names the grant to revoke (no clock is compared).
    let row: Value = serde_json::from_str(
        &h.wire()
            .meta(&format!("unpairing/{a_id}"))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(row["grant"]["id"], json!(grant.grant_id), "{row}");
    assert_eq!(row["grant"]["revision"], json!(grant.revision), "{row}");
    drop(h);
    daemon.shutdown().await;

    pair(&relay, &b_dir, &a_dir).await;
    let new_pin = DataDir::new(&b_dir).load_peer(&a_id).unwrap().unwrap();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    // Done before the connector was ready.
    let left = h.wire().meta(&format!("unpairing/{a_id}")).unwrap();
    assert_eq!(left, None);
    assert_eq!(
        h.grant_for(&a_id).unwrap().unwrap().status,
        GrantStatus::Revoked
    );
    until_b("the revocation audited", || {
        audited_revocations(&h, &b_dir, &grant.grant_id)
            == [batonly_connector::revocation::PEER_UNPAIRED]
    })
    .await;
    let kept = DataDir::new(&b_dir).load_peer(&a_id).unwrap().unwrap();
    assert_eq!(kept.record.paired_at, new_pin.record.paired_at);
    assert!(
        !h.wire()
            .sent_kinds(&a_id)
            .unwrap()
            .contains(&"pair.remove".to_owned())
    );
    // The new pair can be granted.
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    assert!(granted(&h, &a_id));
    daemon.shutdown().await;
}

/// The same, but the grant is no longer the revision the unpairing's row
/// names (B re-issued it for the new pair): it stays, the new pin is kept,
/// and the row goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_interrupted_unpairing_keeps_a_grant_reissued_since() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (
        scratch("b-unpair-reissued-b"),
        scratch("b-unpair-reissued-a"),
    );
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b_ticking(&b_dir, &fake, false, Duration::from_secs(3600)).await;
    let h = daemon.handle();
    until_b("the first tick", || h.passes() >= 1).await;
    let grant = h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    assert!(h.record_unpairing(&a_id).unwrap());
    // As if the row had been written for an earlier revision.
    let key = format!("unpairing/{a_id}");
    let mut row: Value = serde_json::from_str(&h.wire().meta(&key).unwrap().unwrap()).unwrap();
    row["grant"]["revision"] = json!(grant.revision + 7);
    h.wire().set_meta(&key, &row.to_string()).unwrap();
    drop(h);
    daemon.shutdown().await;

    pair(&relay, &b_dir, &a_dir).await;
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    assert_eq!(h.wire().meta(&key).unwrap(), None);
    assert!(granted(&h, &a_id), "a grant not named by the row stays");
    assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some());
    daemon.shutdown().await;
}

/// An unpairing record that does not read is finished towards
/// forgetting: the grant is revoked, the device forgotten and queued off
/// the relay allowlist, nothing is sent to it, and the record goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_unpairing_record_still_unpairs() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-unpair-garbled-b"), scratch("b-unpair-garbled-a"));
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b_ticking(&b_dir, &fake, false, Duration::from_secs(3600)).await;
    let h = daemon.handle();
    until_b("the first tick", || h.passes() >= 1).await;
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    assert!(h.record_unpairing(&a_id).unwrap());
    let key = format!("unpairing/{a_id}");
    h.wire().set_meta(&key, "not a record").unwrap();
    h.resume_unpairings().await;
    assert_eq!(h.wire().meta(&key).unwrap(), None);
    assert!(!granted(&h, &a_id));
    assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_none());
    assert!(
        h.wire()
            .meta(&format!("relay_remove/{a_id}"))
            .unwrap()
            .is_some()
            || h.wire()
                .meta(&format!("relay_removed/{a_id}"))
                .unwrap()
                .is_some()
    );
    assert!(
        !h.wire()
            .sent_kinds(&a_id)
            .unwrap()
            .contains(&"pair.remove".to_owned())
    );
    daemon.shutdown().await;
}

// ---- B erases its relay data (#561) ----

/// Whether B's connector holds its relay connection now.
async fn b_connected(d: &Daemon) -> bool {
    d.wait_connected(Duration::from_millis(1)).await
}

/// Wait until B's connector has no relay connection.
async fn until_b_disconnected(d: &Daemon) {
    let deadline = tokio::time::Instant::now() + T;
    while b_connected(d).await {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for the connection to close"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The preview command's answer.
async fn erase_preview(b_dir: &Path) -> Value {
    let v = run_command(b_dir, batonly_connector::daemon::erase::preview_body()).await;
    assert_eq!(v["ok"], true, "{v}");
    v
}

/// B erases its relay data (`batonly connector relay erase`): the
/// preview counts the pairs and open tasks and changes nothing; the
/// confirmed erase unpairs A (grant revoked and audited, its open task
/// `CANCELED` with `peer_unpaired`, A told and forgetting B), then the
/// relay purges (it closes the connector's connection). Local task
/// history stays. Run again, it changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::many_single_char_names)]
async fn bs_user_erases_its_relay_data() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-erase-b"), scratch("b-erase-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    fake.script(Behaviour::Block);
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    let grant = h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let mut a = A::open(&a_dir).await;
    a.until("the grant", |r| r.grant(&b).unwrap().is_some())
        .await;
    let local = a.send(&b).unwrap();
    a.until_state(&local, TaskState::Working).await;

    let p = erase_preview(&b_dir).await;
    assert_eq!(p["pairs"], 1, "{p}");
    assert_eq!(p["open_tasks"], 1, "{p}");
    // The preview changed nothing.
    assert!(granted(&h, &a_id));
    assert!(b_connected(&daemon).await);
    let plan = p["plan_id"].as_str().unwrap().to_owned();

    let v = run_command(
        &b_dir,
        batonly_connector::daemon::erase::erase_body(true, &plan),
    )
    .await;
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["code"], "erased", "{v}");
    assert_eq!(v["pairs_removed"], 1, "{v}");
    assert_eq!(v["tasks_ended"], 1, "{v}");
    assert_eq!(v["peers_told"], 1, "{v}");
    assert_eq!(v["relays_erased"].as_array().unwrap().len(), 1, "{v}");

    assert_eq!(
        h.grant_for(&a_id).unwrap().unwrap().status,
        GrantStatus::Revoked
    );
    until_b("the revocation audited", || {
        audited_revocations(&h, &b_dir, &grant.grant_id)
            == [batonly_connector::revocation::PEER_UNPAIRED]
    })
    .await;
    assert_eq!(canceled_reasons(&h), [reason::PEER_UNPAIRED]);
    assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_none());
    // The relay purged and closed the connection; with no pair the
    // connector has no relay to go back to.
    until_b_disconnected(&daemon).await;
    a.until("B forgotten", |r| !r.knows(&b)).await;
    assert_eq!(
        a.task(&local).reason.as_deref(),
        Some(reason::PEER_UNPAIRED)
    );

    // The relay holds nothing for B any more: a fresh connection as B
    // finds an empty allowlist. (Nothing here took A off it before the
    // purge: the purge did.)
    assert!(!on_bs_allowlist(&relay, &b_dir, &a_id).await);
    assert!(v["reconnects"] == false, "no relay set in the config: {v}");

    // Again: nothing is left to change.
    let again = run_command(
        &b_dir,
        batonly_connector::daemon::erase::erase_body(true, ""),
    )
    .await;
    assert_eq!(again["ok"], false, "{again}");
    assert_eq!(again["code"], "relay_unreachable", "{again}");
    assert_eq!(again["purge_sent"], false, "{again}");
    daemon.shutdown().await;
}

// ---- What B reads of its own `pair.remove` (#1331) ----

/// B with the test points on (`faults`), as [`start_b`].
async fn start_b_with_points(
    b_dir: &Path,
    fake: &FakeAdapter,
    faults: &Arc<batonly_connector::daemon::supervise::Faults>,
) -> Daemon {
    let mut o = DaemonOptions::new(b_dir.to_path_buf(), agents(), Arc::new(fake.clone()));
    o.tick = Duration::from_millis(100);
    o.orchestrator.ready_poll = Duration::from_millis(10);
    o.test_commands = true;
    o.faults = Some(Arc::clone(faults));
    let d = Daemon::start(o).unwrap();
    assert!(d.wait_ready(T).await, "daemon reconciled");
    let h = d.handle();
    until_b("the first passes", || h.passes() >= 1).await;
    drop(h);
    until_connected_or_unpaired(&d, b_dir).await;
    d
}

/// Wait until B's code waits at the held point `name`.
async fn until_at(faults: &batonly_connector::daemon::supervise::Faults, name: &str) {
    let start = format!("start:{name}");
    until_b(&format!("B at {name}"), || {
        faults.command_log().contains(&start)
    })
    .await;
}

/// Where B's `pair.remove` `envelope` to `a_id` stands, as `batonly pair
/// remove` reads it.
fn delivery(b_dir: &Path, a_id: &DeviceId, envelope: &str) -> batonly_connector::daemon::Delivery {
    batonly_connector::daemon::unpair_progress(b_dir, a_id, envelope)
        .unwrap()
        .delivery
}

/// B's erase, run in the background; its preview taken first.
async fn erase_in_background(b_dir: &Path) -> tokio::task::JoinHandle<Value> {
    let p = erase_preview(b_dir).await;
    assert_eq!(p["pairs"], 1, "{p}");
    let plan = p["plan_id"].as_str().unwrap().to_owned();
    let dir = b_dir.to_path_buf();
    tokio::spawn(async move {
        run_command(
            &dir,
            batonly_connector::daemon::erase::erase_body(true, &plan),
        )
        .await
    })
}

/// B's user unpairs A (the `peer.remove` command); the `pair.remove`'s
/// envelope ID.
async fn unpair_a(b_dir: &Path, a_id: &DeviceId) -> String {
    let pinned = DataDir::new(b_dir).load_peer(a_id).unwrap();
    let v = run_command(
        b_dir,
        batonly_connector::daemon::unpair_command(a_id, pinned.as_ref()),
    )
    .await;
    assert_eq!(v["outcome"], "unpaired", "{v}");
    assert_eq!(v["queued"], true, "{v}");
    v["envelope"].as_str().unwrap().to_owned()
}

/// The write (#1331): the relay took B's `pair.remove` and its row is
/// marked done; B is held right there. The erase counts A as told, as the
/// note that the relay took it is written with the row, not after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_erase_counts_a_pair_remove_taken_the_moment_its_row_is_done() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-erase-row-done-b"), scratch("b-erase-row-done-a"));
    let (b, _) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let faults = batonly_connector::daemon::supervise::Faults::new();
    let daemon = start_b_with_points(&b_dir, &fake, &faults).await;
    let mut a = A::open(&a_dir).await;
    faults.hold_point("pair_remove_row_done");
    faults.hold_point("erase_told");

    let erase = erase_in_background(&b_dir).await;
    // The erase decided how many devices were told while the row was done
    // and B had written nothing after it.
    until_at(&faults, "erase_told").await;
    until_at(&faults, "pair_remove_row_done").await;
    faults.release_point("pair_remove_row_done");
    faults.release_point("erase_told");
    let v = erase.await.unwrap();
    assert_eq!(v["code"], "erased", "{v}");
    assert_eq!(v["peers_told"], 1, "{v}");
    a.until("B forgotten", |r| !r.knows(&b)).await;
    daemon.shutdown().await;
}

/// The write (#1331), as `batonly pair remove` reads it: held where the
/// relay took B's `pair.remove` and its row is marked done, the progress
/// already says taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unpair_progress_says_taken_the_moment_the_row_is_done() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (
        scratch("b-unpair-row-done-b"),
        scratch("b-unpair-row-done-a"),
    );
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let faults = batonly_connector::daemon::supervise::Faults::new();
    let daemon = start_b_with_points(&b_dir, &fake, &faults).await;
    let mut a = A::open(&a_dir).await;
    faults.hold_point("pair_remove_row_done");

    let envelope = unpair_a(&b_dir, &a_id).await;
    until_at(&faults, "pair_remove_row_done").await;
    assert_eq!(
        delivery(&b_dir, &a_id, &envelope),
        batonly_connector::daemon::Delivery::Taken
    );
    faults.release_point("pair_remove_row_done");
    a.until("B forgotten", |r| !r.knows(&b)).await;
    daemon.shutdown().await;
}

/// The read (#1331): the erase looks at B's `pair.remove` while it waits
/// to be pushed, and the relay takes it between that look's read of the
/// outbox and its read of the notes. That look says "waiting", never
/// "given up", and the erase counts A as told.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_erase_counts_a_pair_remove_taken_in_the_middle_of_its_look() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-erase-mid-look-b"), scratch("b-erase-mid-look-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let faults = batonly_connector::daemon::supervise::Faults::new();
    let daemon = start_b_with_points(&b_dir, &fake, &faults).await;
    let mut a = A::open(&a_dir).await;
    faults.hold_point("pair_remove_push");
    faults.hold_point("erase_told_read");

    let erase = erase_in_background(&b_dir).await;
    // The erase's first look read the outbox (the row waits: its push is
    // held) and stops before the notes.
    until_at(&faults, "erase_told_read").await;
    until_at(&faults, "pair_remove_push").await;
    let envelope = h_envelope(&daemon, &a_id);
    assert_eq!(
        delivery(&b_dir, &a_id, &envelope),
        batonly_connector::daemon::Delivery::Waiting
    );
    // The relay takes it now, in the middle of that look.
    faults.release_point("pair_remove_push");
    until_b("the pair.remove taken", || {
        delivery(&b_dir, &a_id, &envelope) == batonly_connector::daemon::Delivery::Taken
    })
    .await;
    faults.release_point("erase_told_read");
    let v = erase.await.unwrap();
    assert_eq!(v["code"], "erased", "{v}");
    assert_eq!(v["peers_told"], 1, "{v}");
    a.until("B forgotten", |r| !r.knows(&b)).await;
    daemon.shutdown().await;
}

/// The read (#1331), as `batonly pair remove` reads it (another process):
/// the relay takes B's `pair.remove` between the progress's read of the
/// outbox and its read of the notes. That read says "waiting", never
/// "given up"; the next says taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unpair_progress_never_says_given_up_for_one_taken_in_the_middle_of_its_read() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (
        scratch("b-unpair-mid-read-b"),
        scratch("b-unpair-mid-read-a"),
    );
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let faults = batonly_connector::daemon::supervise::Faults::new();
    let daemon = start_b_with_points(&b_dir, &fake, &faults).await;
    let mut a = A::open(&a_dir).await;
    faults.hold_point("pair_remove_push");

    let envelope = unpair_a(&b_dir, &a_id).await;
    until_at(&faults, "pair_remove_push").await;
    let (dir, peer, id, f) = (
        b_dir.clone(),
        a_id.clone(),
        envelope.clone(),
        Arc::clone(&faults),
    );
    let read = tokio::task::spawn_blocking(move || {
        batonly_connector::daemon::unpair_progress_with(&dir, &peer, &id, || {
            // The relay takes it now, in the middle of this read.
            f.release_point("pair_remove_push");
            let deadline = std::time::Instant::now() + T;
            while delivery(&dir, &peer, &id) != batonly_connector::daemon::Delivery::Taken {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the pair.remove taken"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        })
        .unwrap()
        .delivery
    })
    .await
    .unwrap();
    assert_eq!(read, batonly_connector::daemon::Delivery::Waiting);
    assert_eq!(
        delivery(&b_dir, &a_id, &envelope),
        batonly_connector::daemon::Delivery::Taken
    );
    a.until("B forgotten", |r| !r.knows(&b)).await;
    daemon.shutdown().await;
}

/// The `pair.remove` B sealed for `a_id` (its unpairing row's envelope).
fn h_envelope(d: &Daemon, a_id: &DeviceId) -> String {
    let row = d
        .handle()
        .wire()
        .meta(&format!("unpairing/{a_id}"))
        .unwrap()
        .expect("the unpairing row");
    let row: Value = serde_json::from_str(&row).unwrap();
    row["envelope"].as_str().unwrap().to_owned()
}

/// Without an explicit yes nothing happens, and an erase for pairs that
/// are not the ones the preview named changes nothing either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_erase_needs_a_yes_and_the_preview_it_was_asked_on() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-erase-nc-b"), scratch("b-erase-nc-a"));
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let plan = erase_preview(&b_dir).await["plan_id"]
        .as_str()
        .unwrap()
        .to_owned();

    for (body, code) in [
        (
            batonly_connector::daemon::erase::erase_body(false, &plan),
            "not_confirmed",
        ),
        (
            batonly_connector::daemon::erase::erase_body(true, "somebody-else"),
            "preview_changed",
        ),
        // A command with no `confirmed` at all.
        (
            json!({"op": "relay.erase", "plan_id": plan}),
            "not_confirmed",
        ),
        // The text "true" is not a yes.
        (
            json!({"op": "relay.erase", "plan_id": plan, "confirmed": "true"}),
            "not_confirmed",
        ),
    ] {
        let v = run_command_raw(&b_dir, body).await;
        assert_eq!(v["ok"], false, "{v}");
        assert_eq!(v["code"], code, "{v}");
        assert_eq!(v["reason"], code, "`reason` mirrors `code`: {v}");
        assert!(v["error"].is_string() && v["params"].is_object(), "{v}");
        assert!(granted(&h, &a_id), "{code}: the grant stays");
        assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some());
        assert!(b_connected(&daemon).await, "{code}: no purge was sent");
    }
    assert!(
        !h.wire()
            .sent_kinds(&a_id)
            .unwrap()
            .contains(&"pair.remove".to_owned())
    );
    daemon.shutdown().await;
}

/// A relay that can't be reached changes nothing: the pair and the grant
/// stay, and nothing is queued.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_erase_with_no_relay_connection_changes_nothing() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-erase-down-b"), scratch("b-erase-down-a"));
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let plan = erase_preview(&b_dir).await["plan_id"]
        .as_str()
        .unwrap()
        .to_owned();
    relay.running.shutdown().await.unwrap();
    until_b_disconnected(&daemon).await;
    let v = run_command(
        &b_dir,
        batonly_connector::daemon::erase::erase_body(true, &plan),
    )
    .await;
    assert_eq!(v["ok"], false, "{v}");
    assert_eq!(v["code"], "relay_unreachable", "{v}");
    assert_eq!(v["purge_sent"], false, "{v}");
    assert!(granted(&h, &a_id));
    assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some());
    assert!(
        !h.wire()
            .sent_kinds(&a_id)
            .unwrap()
            .contains(&"pair.remove".to_owned())
    );
    daemon.shutdown().await;
}

/// While pairing holds the data directory an erase is `busy`, and one
/// that waited in the queue longer than the limit lapses unrun.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_erase_is_busy_while_pairing_and_a_stale_one_lapses() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-erase-busy-b"), scratch("b-erase-busy-a"));
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let plan = erase_preview(&b_dir).await["plan_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let guard = DataDir::new(&b_dir).pairing_guard().unwrap();
    let v = run_command(
        &b_dir,
        batonly_connector::daemon::erase::erase_body(true, &plan),
    )
    .await;
    drop(guard);
    assert_eq!(v["code"], "busy", "{v}");
    assert!(granted(&h, &a_id));

    let waited = Timestamp::now()
        .plus_seconds(-(batonly_connector::daemon::erase::ERASE_MAX_AGE_MS / 1000) - 60);
    let n = h
        .wire()
        .enqueue_command(
            &batonly_connector::daemon::erase::erase_body(true, &plan),
            waited,
        )
        .unwrap();
    let mut result = None;
    until_b("the command answered", || {
        result = h.wire().command_result(n).unwrap();
        result.is_some()
    })
    .await;
    let result = result.unwrap();
    assert_eq!(result["ok"], false, "{result}");
    assert!(
        result["error"]
            .as_str()
            .unwrap()
            .contains("waited too long"),
        "{result}"
    );
    assert!(granted(&h, &a_id));
    assert!(b_connected(&daemon).await);
    daemon.shutdown().await;
}

/// A connector that holds the relay connection with no pair (an erase
/// that stopped after the unpairing, or a relay set in its config)
/// erases again: nothing to unpair, the relay purges.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_erase_with_no_pairs_left_still_purges() {
    common::watchdog();
    let relay = Relay::start().await;
    let b_dir = scratch("b-erase-none-b");
    let fake = fake();
    let mut o = DaemonOptions::new(b_dir.clone(), agents(), Arc::new(fake.clone()));
    o.relay_url = Some(relay.url());
    o.tick = Duration::from_millis(100);
    o.orchestrator.ready_poll = Duration::from_millis(10);
    let daemon = Daemon::start(o).unwrap();
    assert!(daemon.wait_ready(T).await && daemon.wait_connected(T).await);
    let p = erase_preview(&b_dir).await;
    assert_eq!(p["pairs"], 0, "{p}");
    let v = run_command(
        &b_dir,
        batonly_connector::daemon::erase::erase_body(true, p["plan_id"].as_str().unwrap()),
    )
    .await;
    assert_eq!(v["code"], "erased", "{v}");
    assert_eq!(v["pairs_removed"], 0, "{v}");
    assert_eq!(v["tasks_ended"], 0, "{v}");
    // A relay set in the config is dialled again after the purge, and the
    // relay registers the device again: the result says so.
    assert_eq!(v["reconnects"], true, "{v}");
    assert!(daemon.wait_connected(T).await, "redialled");
    daemon.shutdown().await;
}

/// A relay that refuses the purge after the tell: tasks ended and the
/// device told, but nothing is forgotten (the pin, the pair and the
/// device's place stay), the unpairing record is gone so the tick does
/// not finish it, and the result says what happened in counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::many_single_char_names)]
async fn a_refused_purge_forgets_nothing() {
    common::watchdog();
    let relay = Relay::start_limited(1).await;
    let (b_dir, a_dir) = (scratch("b-erase-refused-b"), scratch("b-erase-refused-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    // Spend B's control-op allowance at the relay, so the purge is
    // refused as rate limited.
    {
        let (ident, _) = DataDir::new(&b_dir).identity(Timestamp::now()).unwrap();
        let mut c = Client::connect(
            &relay.url(),
            ident.device.signing_key(),
            &ClientOptions::default(),
        )
        .await
        .unwrap()
        .0;
        let mut n = 0;
        while c.peers_list().await.is_ok() && n < 50 {
            n += 1;
        }
        assert!(n < 50, "the allowance ran out");
        c.close().await;
    }
    let fake = fake();
    fake.script(Behaviour::Block);
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    let grant = h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let mut a = A::open(&a_dir).await;
    a.until("the grant", |r| r.grant(&b).unwrap().is_some())
        .await;
    let local = a.send(&b).unwrap();
    a.until_state(&local, TaskState::Working).await;
    let plan = erase_preview(&b_dir).await["plan_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let v = run_command(
        &b_dir,
        batonly_connector::daemon::erase::erase_body(true, &plan),
    )
    .await;
    assert_eq!(v["ok"], false, "{v}");
    assert_eq!(v["code"], "relay_refused", "{v}");
    assert_eq!(v["reason"], "relay_refused", "`reason` mirrors `code`: {v}");
    assert_eq!(v["params"]["relay_code"], "relay.rate_limited", "{v}");
    assert_eq!(v["relay_code"], "relay.rate_limited", "{v}");
    assert_eq!(v["pairs_kept"], 1, "{v}");
    assert_eq!(v["tasks_ended"], 1, "{v}");
    assert_eq!(v["peers_total"], 1, "{v}");
    // Ended and told: the grant is revoked, the task canceled, A told.
    assert_eq!(
        h.grant_for(&a_id).unwrap().unwrap().status,
        GrantStatus::Revoked
    );
    until_b("the revocation audited", || {
        audited_revocations(&h, &b_dir, &grant.grant_id)
            == [batonly_connector::revocation::PEER_UNPAIRED]
    })
    .await;
    a.until("B forgotten", |r| !r.knows(&b)).await;
    // But nothing is forgotten here, and no record is left to finish.
    assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some());
    assert!(
        h.wire()
            .meta(&format!("unpairing/{a_id}"))
            .unwrap()
            .is_none()
    );
    assert!(b_connected(&daemon).await);
    daemon.shutdown().await;
}

/// B stops (or dies) part way through an erase, before the relay has
/// answered: the next start cancels the erase's unpairing records, so the
/// pair, its pin and the connector's way to the relay stay, and the erase
/// can be run again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_during_an_erase_before_the_relays_ok_forgets_nothing() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-erase-kill-b"), scratch("b-erase-kill-a"));
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b_ticking(&b_dir, &fake, false, Duration::from_secs(3600)).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    assert!(h.record_erase_unpairing(&a_id).unwrap());
    let row = format!("unpairing/{a_id}");
    assert!(h.wire().meta(&row).unwrap().is_some());
    drop(h);
    daemon.shutdown().await;

    // The tick an hour away: only the first pass, at start, acts.
    let daemon = start_b_ticking(&b_dir, &fake, false, Duration::from_secs(3600)).await;
    let h = daemon.handle();
    until_b("the record cancelled", || {
        h.wire().meta(&row).unwrap().is_none()
    })
    .await;
    assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some());
    assert!(granted(&h, &a_id));
    // It can be run again.
    let p = erase_preview(&b_dir).await;
    let v = run_command(
        &b_dir,
        batonly_connector::daemon::erase::erase_body(true, p["plan_id"].as_str().unwrap()),
    )
    .await;
    assert_eq!(v["code"], "erased", "{v}");
    daemon.shutdown().await;
}

/// A stop after the relay answered ok but before the pairs were forgotten:
/// the next start finishes forgetting them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_after_the_relays_ok_finishes_forgetting_at_start() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-erase-ok-b"), scratch("b-erase-ok-a"));
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b_ticking(&b_dir, &fake, false, Duration::from_secs(3600)).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    assert!(h.record_erase_unpairing(&a_id).unwrap());
    h.mark_erase_ok(&a_id);
    drop(h);
    daemon.shutdown().await;
    assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some());

    let daemon = start_b_ticking(&b_dir, &fake, false, Duration::from_secs(3600)).await;
    until_b("A forgotten", || {
        DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_none()
    })
    .await;
    daemon.shutdown().await;
}

/// A device paired again between the preview and the erase changes the
/// plan: nothing is changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_paired_again_after_the_preview_changes_the_plan() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-erase-repair-b"), scratch("b-erase-repair-a"));
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let plan = erase_preview(&b_dir).await["plan_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let guard = DataDir::new(&b_dir).pairing_guard().unwrap();
    pair(&relay, &b_dir, &a_dir).await;
    drop(guard);
    // The pairing replaced the connector's relay connection: ask again
    // until it is back.
    let mut v;
    loop {
        v = run_command(
            &b_dir,
            batonly_connector::daemon::erase::erase_body(true, &plan),
        )
        .await;
        if v["code"] != "relay_unreachable" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(v["code"], "preview_changed", "{v}");
    assert!(granted(&h, &a_id));
    assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some());
    daemon.shutdown().await;
}

// ---- A relay that holds the purge answer (#561) ----

use batonly_relay::mailbox::{
    Acked, AllowOutcome, Expired, Item, Mailbox, MailboxError, MailboxTotals, NewEnvelope,
    OpenOutcome, Quota, Result as MbResult, StoreOutcome, TokenOpen,
};

/// Decides when `device.purge` answers, and how.
#[derive(Default)]
struct PurgeGate {
    hold: std::sync::atomic::AtomicBool,
    arrived: std::sync::atomic::AtomicBool,
    answer: std::sync::Mutex<Option<bool>>,
    wake: std::sync::Condvar,
}

/// Lets a held purge go (refused) when a test ends, so a failing test does
/// not wait in the relay's teardown.
struct ReleaseOnDrop(Arc<PurgeGate>);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        self.0.answer(false);
    }
}

impl PurgeGate {
    fn hold(&self) {
        self.hold.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    fn arrived(&self) -> bool {
        self.arrived.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Let the held purge answer: `true` ok, `false` refused.
    fn answer(&self, ok: bool) {
        *self.answer.lock().unwrap() = Some(ok);
        self.wake.notify_all();
    }
}

/// A memory mailbox whose `purge_device` waits for the [`PurgeGate`].
struct HoldPurge {
    inner: MemoryMailbox,
    gate: Arc<PurgeGate>,
}

impl Mailbox for HoldPurge {
    fn register_device(&self, device: &DeviceId, now: i64) -> MbResult<bool> {
        self.inner.register_device(device, now)
    }

    fn device_exists(&self, device: &DeviceId) -> MbResult<bool> {
        self.inner.device_exists(device)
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

    fn purge_device(&self, device: &DeviceId, now: i64) -> MbResult<()> {
        use std::sync::atomic::Ordering;
        if self.gate.hold.swap(false, Ordering::SeqCst) {
            self.gate.arrived.store(true, Ordering::SeqCst);
            let mut a = self.gate.answer.lock().unwrap();
            while a.is_none() {
                a = self.gate.wake.wait(a).unwrap();
            }
            if a.take() == Some(false) {
                return Err(MailboxError("refused for the test".to_owned()));
            }
        }
        self.inner.purge_device(device, now)
    }
}

impl Relay {
    /// A relay whose purge waits for `gate`.
    async fn start_holding(gate: &Arc<PurgeGate>) -> Self {
        let mut c = batonly_relay::config::Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            relay_id: "127.0.0.1".to_owned(),
            ..batonly_relay::config::Config::default()
        };
        c.timeouts.sweep_ms = 3_600_000;
        c.timeouts.shutdown_grace_ms = 2_000;
        let running = batonly_relay::start(
            c,
            Arc::new(HoldPurge {
                inner: MemoryMailbox::new(),
                gate: Arc::clone(gate),
            }),
            Arc::new(batonly_relay_client::clock::SystemClock),
        )
        .await
        .unwrap();
        Self { running }
    }
}

/// B with the erase pause set, its tick an hour away.
async fn start_b_pausing(
    b_dir: &Path,
    fake: &FakeAdapter,
    pause: &Arc<batonly_connector::daemon::erase::ErasePause>,
) -> Daemon {
    let mut o = DaemonOptions::new(b_dir.to_path_buf(), agents(), Arc::new(fake.clone()));
    o.tick = Duration::from_secs(3600);
    o.orchestrator.ready_poll = Duration::from_millis(10);
    o.erase_pause = Some(Arc::clone(pause));
    let d = Daemon::start(o).unwrap();
    assert!(d.wait_ready(T).await, "daemon reconciled");
    // Both first passes (the ticker's and the safety task's) before a test
    // writes state by hand that a pass would act on.
    let h = d.handle();
    until_b("the first passes", || h.passes() >= 1).await;
    drop(h);
    until_connected_or_unpaired(&d, b_dir).await;
    d
}

fn row_json(h: &batonly_connector::daemon::DaemonHandle, a: &DeviceId) -> Option<Value> {
    h.wire()
        .meta(&format!("unpairing/{a}"))
        .unwrap()
        .map(|v| serde_json::from_str(&v).unwrap())
}

/// The real erase flow, driven to a stop: while the relay holds the
/// purge, the unpairing rows are the erase's (`erase: true`) and no
/// marker exists (a stale one of an earlier run is cleared); once the
/// relay answered ok, the marker (naming the row) is written before the
/// first thing is forgotten; a stop there leaves the pins; the next start
/// finishes forgetting and clears the marker.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::many_single_char_names)]
async fn the_real_erase_marks_the_relays_ok_before_it_forgets() {
    common::watchdog();
    let gate = Arc::new(PurgeGate::default());
    let _release = ReleaseOnDrop(Arc::clone(&gate));
    let relay = Relay::start_holding(&gate).await;
    let (b_dir, a_dir) = (scratch("b-erase-real-b"), scratch("b-erase-real-a"));
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let pause = Arc::new(batonly_connector::daemon::erase::ErasePause::new());
    let daemon = start_b_pausing(&b_dir, &fake, &pause).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let marker = format!("erase_ok/{a_id}");
    // A marker an earlier run left says nothing about this one.
    h.wire().set_meta(&marker, "an-earlier-envelope").unwrap();
    let plan = erase_preview(&b_dir).await["plan_id"]
        .as_str()
        .unwrap()
        .to_owned();
    gate.hold();
    let cmd = tokio::spawn({
        let b_dir = b_dir.clone();
        async move {
            run_command(
                &b_dir,
                batonly_connector::daemon::erase::erase_body(true, &plan),
            )
            .await
        }
    });
    until_b("the purge held at the relay", || gate.arrived()).await;
    // Before the relay answered: the erase's rows, no marker, pins kept.
    let row = row_json(&h, &a_id).expect("the unpairing row");
    assert_eq!(row["erase"], true, "{row}");
    assert!(h.wire().meta(&marker).unwrap().is_none(), "no marker yet");
    assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some());
    gate.answer(true);
    let reached = tokio::time::timeout(T, pause.reached.acquire())
        .await
        .expect("the erase reached the pause")
        .unwrap();
    reached.forget();
    // The relay answered ok: the marker names the row; nothing forgotten.
    let envelope = row["envelope"].as_str().unwrap();
    assert_eq!(h.wire().meta(&marker).unwrap().as_deref(), Some(envelope));
    assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some());
    // A stop here, as a crash would.
    drop(h);
    daemon.shutdown().await;
    cmd.abort();
    assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some());

    let daemon = start_b_ticking(&b_dir, &fake, false, Duration::from_secs(3600)).await;
    let h = daemon.handle();
    until_b("A forgotten at start", || {
        DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_none()
    })
    .await;
    until_b("the marker cleared", || {
        h.wire().meta(&marker).unwrap().is_none()
    })
    .await;
    daemon.shutdown().await;
}

/// The relay refuses the held purge: no marker is ever written, and after
/// a restart the pins are still there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::many_single_char_names)]
async fn a_refused_purge_in_the_real_flow_leaves_no_marker_and_survives_a_restart() {
    common::watchdog();
    let gate = Arc::new(PurgeGate::default());
    let _release = ReleaseOnDrop(Arc::clone(&gate));
    let relay = Relay::start_holding(&gate).await;
    let (b_dir, a_dir) = (scratch("b-erase-real2-b"), scratch("b-erase-real2-a"));
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b_ticking(&b_dir, &fake, false, Duration::from_secs(3600)).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let marker = format!("erase_ok/{a_id}");
    let plan = erase_preview(&b_dir).await["plan_id"]
        .as_str()
        .unwrap()
        .to_owned();
    gate.hold();
    let cmd = tokio::spawn({
        let b_dir = b_dir.clone();
        async move {
            run_command(
                &b_dir,
                batonly_connector::daemon::erase::erase_body(true, &plan),
            )
            .await
        }
    });
    until_b("the purge held at the relay", || gate.arrived()).await;
    assert_eq!(row_json(&h, &a_id).unwrap()["erase"], true);
    gate.answer(false);
    let v = cmd.await.unwrap();
    assert_eq!(v["code"], "relay_refused", "{v}");
    assert!(h.wire().meta(&marker).unwrap().is_none());
    assert!(row_json(&h, &a_id).is_none());
    assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some());
    drop(h);
    daemon.shutdown().await;

    let daemon = start_b_ticking(&b_dir, &fake, false, Duration::from_secs(3600)).await;
    // Give the first pass time to (wrongly) do something.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some());
    assert!(daemon.handle().wire().meta(&marker).unwrap().is_none());
    daemon.shutdown().await;
}

/// An unreadable pairing record stops the erase before anything is
/// changed: no grant revoked, no row, nothing told, still connected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_record_stops_the_erase_before_anything_changes() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-erase-unread-b"), scratch("b-erase-unread-a"));
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let peers = DataDir::new(&b_dir).peers_dir().unwrap();
    std::fs::write(peers.join(format!("{a_id}.json")), "not a pin").unwrap();
    let plan = erase_preview(&b_dir).await["plan_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let v = run_command(
        &b_dir,
        batonly_connector::daemon::erase::erase_body(true, &plan),
    )
    .await;
    assert_eq!(v["code"], "error", "{v}");
    assert_eq!(v["nothing_changed"], true, "{v}");
    assert!(
        v["message"].as_str().unwrap().contains("grant revoke"),
        "{v}"
    );
    assert!(granted(&h, &a_id));
    assert!(row_json(&h, &a_id).is_none());
    assert!(b_connected(&daemon).await);
    daemon.shutdown().await;
}

// ---- #425 per-requester copies and the erase (#561) ----

/// B's connector with `research` served a copy per requester (#425), on
/// the fake instance runtime.
async fn start_b_with_copies(b_dir: &Path, fake: &FakeAdapter, retain_revoke_days: u32) -> Daemon {
    start_b_with_copies_on(
        b_dir,
        fake,
        retain_revoke_days,
        batonly_connector::instances::runtime::FakeInstanceRuntime::new(),
        0,
    )
    .await
}

/// [`start_b_with_copies`] on the instance runtime `rt`.
async fn start_b_with_copies_on(
    b_dir: &Path,
    fake: &FakeAdapter,
    retain_revoke_days: u32,
    rt: batonly_connector::instances::runtime::FakeInstanceRuntime,
    fail_ends: u32,
) -> Daemon {
    start_b_with_copies_hooked(b_dir, fake, retain_revoke_days, rt, fail_ends, None, None).await
}

/// [`start_b_with_copies_on`]; `on_end_failure` runs when an injected end
/// failure fires (what another process does while the end runs).
async fn start_b_with_copies_hooked(
    b_dir: &Path,
    fake: &FakeAdapter,
    retain_revoke_days: u32,
    rt: batonly_connector::instances::runtime::FakeInstanceRuntime,
    fail_ends: u32,
    on_end_failure: Option<Arc<dyn Fn() + Send + Sync>>,
    fail_purges: Option<Arc<std::sync::atomic::AtomicU32>>,
) -> Daemon {
    use batonly_connector::daemon::copies::fake_namespace;
    use batonly_connector::daemon::{CopiesSetup, FakeCopyRouter, connector_dir};
    let mut o = DaemonOptions::new(b_dir.to_path_buf(), agents(), Arc::new(fake.clone()));
    o.tick = Duration::from_secs(3600);
    o.orchestrator.ready_poll = Duration::from_millis(10);
    let cdir = connector_dir(b_dir);
    std::fs::create_dir_all(&cdir).unwrap();
    let mut setup = CopiesSetup::new(
        ["research".to_owned()],
        Arc::new(rt),
        Arc::new(FakeCopyRouter::new(Arc::new(fake.clone()))),
        fake_namespace(&cdir).unwrap(),
    );
    setup.settings.retain_after_revoke_days = retain_revoke_days;
    setup.fail_ends = fail_ends;
    setup.on_end_failure = on_end_failure;
    o.copies = Some(setup);
    o.fail_purges = fail_purges;
    let d = Daemon::start(o).unwrap();
    assert!(d.wait_ready(T).await, "daemon reconciled");
    // Both first passes (the ticker's and the safety task's) before a test
    // writes state by hand that a pass would act on.
    let h = d.handle();
    until_b("the first passes", || h.passes() >= 1).await;
    drop(h);
    until_connected_or_unpaired(&d, b_dir).await;
    d
}

/// The copies `instance list` shows.
async fn copies_listed(h: &batonly_connector::daemon::DaemonHandle) -> Vec<Value> {
    let v = h.instance_command(&json!({"op": "instance.list"})).await;
    assert_eq!(v["ok"], true, "{v}");
    v["instances"].as_array().cloned().unwrap_or_default()
}

/// An erase the relay refuses ends the grant but not the requester: its
/// copy is not purged as at an unpair (the erase may be run again); a
/// completed erase purges it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_erase_purges_the_requesters_copies_only_once_the_relay_confirms() {
    common::watchdog();
    // Refused: B's control-op allowance spent.
    let relay = Relay::start_limited(1).await;
    let (b_dir, a_dir) = (scratch("b-erase-copy-b"), scratch("b-erase-copy-a"));
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    {
        let (ident, _) = DataDir::new(&b_dir).identity(Timestamp::now()).unwrap();
        let mut c = Client::connect(
            &relay.url(),
            ident.device.signing_key(),
            &ClientOptions::default(),
        )
        .await
        .unwrap()
        .0;
        let mut n = 0;
        while c.peers_list().await.is_ok() && n < 50 {
            n += 1;
        }
        c.close().await;
    }
    let fake = fake();
    let daemon = start_b_with_copies(&b_dir, &fake, 0).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    assert_eq!(copies_listed(&h).await.len(), 1);
    let plan = erase_preview(&b_dir).await["plan_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let v = run_command(
        &b_dir,
        batonly_connector::daemon::erase::erase_body(true, &plan),
    )
    .await;
    assert_eq!(v["code"], "relay_refused", "{v}");
    let kept = copies_listed(&h).await;
    assert_eq!(kept.len(), 1, "the copy is kept: {kept:?}");
    assert_ne!(kept[0]["ended"]["reason"], "unpaired", "{kept:?}");
    assert_eq!(
        kept[0]["peer"].as_str(),
        Some(a_id.as_str()),
        "the device still maps to its requester"
    );
    drop(h);
    daemon.shutdown().await;

    // Confirmed: the copy goes with the unpairing.
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-erase-copy2-b"), scratch("b-erase-copy2-a"));
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let daemon = start_b_with_copies(&b_dir, &fake, 0).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    assert_eq!(copies_listed(&h).await.len(), 1);
    // A key as a purge that kept a tombstone would have made it.
    #[cfg(unix)]
    {
        let p = batonly_connector::daemon::connector_dir(&b_dir).join("tombstone.key");
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        std::io::Write::write_all(&mut o.open(&p).unwrap(), &[5_u8; 32]).unwrap();
    }
    let plan = erase_preview(&b_dir).await["plan_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let v = run_command(
        &b_dir,
        batonly_connector::daemon::erase::erase_body(true, &plan),
    )
    .await;
    assert_eq!(v["code"], "erased", "{v}");
    assert_eq!(copies_listed(&h).await, Vec::<Value>::new());
    // The context tombstone key goes with the erase (instances.md § 2.3).
    assert!(
        !batonly_connector::daemon::connector_dir(&b_dir)
            .join("tombstone.key")
            .exists(),
        "the tombstone key is deleted"
    );
    daemon.shutdown().await;
}

/// An erase the relay confirmed, then a stop before the pair was
/// forgotten, and the device paired again meanwhile: at the restart the
/// erased pair's requester ends (its kept copy purged), and the new pair is
/// a new requester with a new copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_erase_finished_after_a_re_pair_purges_the_old_requesters_copies() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (
        scratch("b-erase-repair-copy-b"),
        scratch("b-erase-repair-copy-a"),
    );
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    // Kept after a revoke, so only the requester's end can purge it.
    let daemon = start_b_with_copies(&b_dir, &fake, 30).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let first = copies_listed(&h).await;
    let (old, old_rq) = (
        first[0]["instance_id"].clone(),
        first[0]["requester_id"].clone(),
    );
    // The erase ended the grant and the relay answered ok; then a stop.
    // Not the connector's own reason: it is reserved (#279 PR 3, Q3), and this
    // setup only needs the grant ended.
    h.revoke_grant(&a_id, "test setup").await.unwrap();
    assert!(h.record_erase_unpairing(&a_id).unwrap());
    h.mark_erase_ok(&a_id);
    assert_eq!(copies_listed(&h).await.len(), 1, "kept after the revoke");
    drop(h);
    daemon.shutdown().await;
    // Paired again while B was stopped.
    let guard = DataDir::new(&b_dir).pairing_guard().unwrap();
    pair(&relay, &b_dir, &a_dir).await;
    drop(guard);

    let daemon = start_b_with_copies(&b_dir, &fake, 30).await;
    let h = daemon.handle();
    assert_eq!(copies_listed(&h).await, Vec::<Value>::new());
    assert!(
        h.wire()
            .meta(&format!("erase_ok/{a_id}"))
            .unwrap()
            .is_none()
    );
    // The new pair's grant: a new requester and a new copy.
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let copies = copies_listed(&h).await;
    assert_eq!(copies.len(), 1);
    assert_ne!(copies[0]["instance_id"], old);
    assert_ne!(copies[0]["requester_id"], old_rq, "a new requester");
    daemon.shutdown().await;
}

/// The same, when ending the old requester fails (injected, as a store
/// error would, before anything is written): the unpairing row and
/// `erase_ok` are kept for the next pass, never dropped with the old
/// requester still mapped; a later start finishes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_end_of_the_old_requester_keeps_the_unpairing_for_the_next_pass() {
    use batonly_connector::instances::runtime::FakeInstanceRuntime;
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (
        scratch("b-erase-fail-copy-b"),
        scratch("b-erase-fail-copy-a"),
    );
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let rt = FakeInstanceRuntime::new();
    let daemon = start_b_with_copies_on(&b_dir, &fake, 30, rt.clone(), 0).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let old = copies_listed(&h).await[0]["instance_id"].clone();
    // Not the connector's own reason: it is reserved (#279 PR 3, Q3), and this
    // setup only needs the grant ended.
    h.revoke_grant(&a_id, "test setup").await.unwrap();
    assert!(h.record_erase_unpairing(&a_id).unwrap());
    h.mark_erase_ok(&a_id);
    drop(h);
    daemon.shutdown().await;
    let guard = DataDir::new(&b_dir).pairing_guard().unwrap();
    pair(&relay, &b_dir, &a_dir).await;
    drop(guard);
    let (row, ok) = (format!("unpairing/{a_id}"), format!("erase_ok/{a_id}"));

    // Every end fails in this run: the row, erase_ok and the copy stay.
    let daemon = start_b_with_copies_on(&b_dir, &fake, 30, rt.clone(), u32::MAX).await;
    let h = daemon.handle();
    until_b("a tick ran", || h.passes() > 0).await;
    assert!(h.wire().meta(&row).unwrap().is_some(), "the row is kept");
    assert!(h.wire().meta(&ok).unwrap().is_some(), "erase_ok is kept");
    assert_eq!(copies_listed(&h).await[0]["instance_id"], old);
    drop(h);
    daemon.shutdown().await;

    // The next start finishes it.
    let daemon = start_b_with_copies_on(&b_dir, &fake, 30, rt, 0).await;
    let h = daemon.handle();
    until_b("the row dropped", || h.wire().meta(&row).unwrap().is_none()).await;
    assert!(h.wire().meta(&ok).unwrap().is_none());
    until_b_async_copies(&h).await;
    daemon.shutdown().await;
}

/// Wait until `instance list` shows no copy.
async fn until_b_async_copies(h: &batonly_connector::daemon::DaemonHandle) {
    let deadline = tokio::time::Instant::now() + T;
    while !copies_listed(h).await.is_empty() {
        assert!(tokio::time::Instant::now() < deadline, "copies left");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// B's user unpairs A while ending A's requester fails (injected before
/// anything is written): the pin and the unpairing row stay, the next
/// pass finishes it, and A paired again afterwards is a new requester.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unpair_whose_requester_end_fails_keeps_the_pin_until_it_succeeds() {
    use batonly_connector::instances::runtime::FakeInstanceRuntime;
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (
        scratch("b-unpair-fail-copy-b"),
        scratch("b-unpair-fail-copy-a"),
    );
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let rt = FakeInstanceRuntime::new();
    let daemon = start_b_with_copies_on(&b_dir, &fake, 0, rt.clone(), u32::MAX).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let old_rq = copies_listed(&h).await[0]["requester_id"].clone();
    let row = format!("unpairing/{a_id}");
    let u = h.unpair(&a_id).await.unwrap();
    assert!(u.retrying, "{u:?}");
    assert!(h.wire().meta(&row).unwrap().is_some(), "the row is kept");
    assert!(
        DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some(),
        "the pin is kept"
    );
    drop(h);
    daemon.shutdown().await;

    // The next start finishes the unpairing.
    let daemon = start_b_with_copies_on(&b_dir, &fake, 0, rt.clone(), 0).await;
    let h = daemon.handle();
    until_b("A forgotten", || {
        DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_none()
    })
    .await;
    until_b_async_copies(&h).await;
    drop(h);
    daemon.shutdown().await;

    // Paired again: a new requester for its grant.
    pair(&relay, &b_dir, &a_dir).await;
    let daemon = start_b_with_copies_on(&b_dir, &fake, 0, rt, 0).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    assert_ne!(copies_listed(&h).await[0]["requester_id"], old_rq);
    daemon.shutdown().await;
}

/// #786, K6A-02: A's own `pair.remove` while ending its requester fails,
/// and a pairing is made while that runs (the seen-pin race: the new pin
/// is on disk when the unpairing row is to be written). No row can be
/// written for the pin seen, so a note keeps the requester end owed: the
/// new pairing is kept, no grant is issued to it meanwhile, and the next
/// pass ends the old requester and deletes the note.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pairing_made_while_a_peers_unpair_runs_leaves_the_requester_end_owed() {
    use batonly_connector::instances::runtime::FakeInstanceRuntime;
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-race-b"), scratch("b-race-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    // The pairing lands (its pin changes) when the end fails.
    let hook: Arc<dyn Fn() + Send + Sync> = {
        let (dir, id) = (b_dir.clone(), a_id.clone());
        Arc::new(move || {
            let d = DataDir::new(&dir);
            let mut s = d.load_peer(&id).unwrap().unwrap();
            s.record.paired_at =
                Timestamp::from_unix_millis(s.record.paired_at.unix_millis() + 5000);
            d.save_peer(&s).unwrap();
        })
    };
    let daemon = start_b_with_copies_hooked(
        &b_dir,
        &fake,
        0,
        FakeInstanceRuntime::new(),
        1,
        Some(hook),
        None,
    )
    .await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let old_rq = copies_listed(&h).await[0]["requester_id"].clone();
    let (row, note) = (format!("unpairing/{a_id}"), format!("end_owed/{a_id}"));
    let mut a = A::open(&a_dir).await;
    assert_eq!(a.req.unpair(&b).unwrap(), UnpairOutcome::Unpaired);
    a.req.flush(&mut a.client).await.unwrap();
    until_b("the end noted as owed", || {
        h.wire().meta(&note).unwrap().is_some()
    })
    .await;
    assert!(
        h.wire().meta(&row).unwrap().is_none(),
        "no row: the pin on disk is not the one seen"
    );
    assert!(
        DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some(),
        "the new pairing is kept"
    );
    assert_eq!(
        copies_listed(&h).await.len(),
        1,
        "the old copy is still there"
    );
    // Nothing is granted to, or accepted from, the device meanwhile.
    let e = h.issue_tied(&a_id, &auto_spec()).await.unwrap_err();
    assert!(e.to_string().contains("being unpaired"), "{e}");
    assert!(
        !e.to_string().contains("pair again after that"),
        "the device is paired again already: {e}"
    );
    assert!(h.admission_refused(&a_id), "its tasks are refused");
    // The next pass ends the old requester and drops the note.
    h.resume_unpairings().await;
    assert!(h.wire().meta(&note).unwrap().is_none(), "the note is gone");
    until_b_async_copies(&h).await;
    assert!(!h.admission_refused(&a_id), "its tasks are accepted again");
    assert!(
        DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some(),
        "the new pairing is still kept"
    );
    // A new grant is a new requester.
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    assert_ne!(copies_listed(&h).await[0]["requester_id"], old_rq);
    daemon.shutdown().await;
}

/// #786, K6A-09: a failing requester end of an unpairing row waits (the
/// row's `tries` and `next_try`) instead of running on every pass, and the
/// pass after the wait finishes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failing_requester_end_backs_off_instead_of_retrying_every_pass() {
    use batonly_connector::instances::runtime::FakeInstanceRuntime;
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-backoff-b"), scratch("b-backoff-a"));
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    // The first unpair attempt and the first pass fail; a third attempt
    // would work.
    let daemon = start_b_with_copies_on(&b_dir, &fake, 0, FakeInstanceRuntime::new(), 2).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let u = h.unpair(&a_id).await.unwrap();
    assert!(u.retrying, "{u:?}");
    let row = format!("unpairing/{a_id}");
    assert_eq!(row_json(&h, &a_id).unwrap()["tries"], 0);
    // Pass 1 fails and starts the wait.
    h.resume_unpairings().await;
    let r = row_json(&h, &a_id).unwrap();
    assert_eq!(r["tries"], 1, "{r}");
    assert!(r["next_try"].as_i64().unwrap() > 0, "{r}");
    // Pass 2 is inside the wait (made certain, however slow the machine:
    // the wait is set two minutes out, inside the longest wait): nothing is tried (a try would have
    // worked and forgotten the pin).
    let mut far = r.clone();
    far["next_try"] = json!(Timestamp::now().unix_millis() + 120_000);
    h.wire().set_meta(&row, &far.to_string()).unwrap();
    h.resume_unpairings().await;
    let r = row_json(&h, &a_id).unwrap();
    assert_eq!(r["tries"], 1, "{r}");
    assert!(
        DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some(),
        "no try inside the wait"
    );
    // The wait is over: the pass finishes it.
    let mut due = r.clone();
    due["next_try"] = json!(1);
    h.wire().set_meta(&row, &due.to_string()).unwrap();
    h.resume_unpairings().await;
    until_b("A forgotten", || {
        DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_none()
    })
    .await;
    until_b_async_copies(&h).await;
    daemon.shutdown().await;
}

/// #786, K6A-08 and K6A-11: an erase the relay confirmed whose requester
/// end fails names the pair as still being finished, and a second erase
/// the relay then refuses does not drop the owed end: the row and the
/// relay's ok stay, and the next start finishes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_failed_erase_does_not_drop_an_owed_requester_end() {
    use batonly_connector::instances::runtime::FakeInstanceRuntime;
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-erase2-b"), scratch("b-erase2-a"));
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let rt = FakeInstanceRuntime::new();
    // The second purge is made to fail (injected, no race with a bucket).
    let purges = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let daemon = start_b_with_copies_hooked(
        &b_dir,
        &fake,
        0,
        rt.clone(),
        u32::MAX,
        None,
        Some(Arc::clone(&purges)),
    )
    .await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let erase = |b_dir: PathBuf| async move {
        let plan = erase_preview(&b_dir).await["plan_id"]
            .as_str()
            .unwrap()
            .to_owned();
        run_command(
            &b_dir,
            batonly_connector::daemon::erase::erase_body(true, &plan),
        )
        .await
    };
    // Fault one: the relay erased, ending the requester fails.
    let v = erase(b_dir.clone()).await;
    assert_eq!(v["code"], "erased", "{v}");
    assert_eq!(v["pairs_removed"], 0, "{v}");
    assert_eq!(v["pairs_pending"], 1, "the pair is named as pending: {v}");
    assert_eq!(v["pairs_pending_names"].as_array().unwrap().len(), 1, "{v}");
    let (row, ok) = (format!("unpairing/{a_id}"), format!("erase_ok/{a_id}"));
    assert!(h.wire().meta(&row).unwrap().is_some());
    assert!(h.wire().meta(&ok).unwrap().is_some());
    // The relay closed the connection; the connector dials again.
    assert!(daemon.wait_connected(T).await, "reconnected");
    purges.store(1, std::sync::atomic::Ordering::SeqCst);
    // Fault two: the second erase is refused by the relay.
    let v = erase(b_dir.clone()).await;
    assert_eq!(v["code"], "relay_refused", "{v}");
    assert!(
        h.wire().meta(&row).unwrap().is_some(),
        "the owed end's row survives the failed erase"
    );
    assert!(
        h.wire().meta(&ok).unwrap().is_some(),
        "so does the relay's ok"
    );
    h.resume_unpairings().await;
    assert!(h.wire().meta(&row).unwrap().is_some(), "and a pass");
    assert!(h.wire().meta(&ok).unwrap().is_some());
    assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some());
    drop(h);
    daemon.shutdown().await;
    // The re-run (a start whose ends work) finishes it.
    let daemon = start_b_with_copies_on(&b_dir, &fake, 0, rt, 0).await;
    let h = daemon.handle();
    until_b("A forgotten", || {
        DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_none()
    })
    .await;
    until_b_async_copies(&h).await;
    assert!(h.wire().meta(&ok).unwrap().is_none(), "erase_ok cleared");
    daemon.shutdown().await;
}

/// What a hook does to the pin of `a_id` while B's end of its requester
/// fails.
#[derive(Clone, Copy)]
enum PinChange {
    /// The pin file is deleted (nothing to record an unpairing for).
    Gone,
    /// The pin file does not read.
    Unreadable,
    /// A new pin (paired again).
    New,
}

/// Change the pin of `id` in `dir`.
fn change_pin(dir: &Path, id: &DeviceId, how: PinChange) {
    let d = DataDir::new(dir);
    match how {
        PinChange::Gone => {
            std::fs::remove_file(d.peers_dir().unwrap().join(format!("{id}.json"))).unwrap();
        }
        PinChange::Unreadable => {
            std::fs::write(
                d.peers_dir().unwrap().join(format!("{id}.json")),
                "not a pin",
            )
            .unwrap();
        }
        PinChange::New => {
            let mut s = d.load_peer(id).unwrap().unwrap();
            s.record.paired_at =
                Timestamp::from_unix_millis(s.record.paired_at.unix_millis() + 5000);
            d.save_peer(&s).unwrap();
        }
    }
}

/// B with copies where the first end fails and `how` happens to the pin
/// meanwhile; A unpairs; waits until the end is noted as owed. Returns what
/// the tests go on with.
async fn owed_by(
    name: &str,
    how: PinChange,
) -> (
    common::Scratch,
    common::Scratch,
    Relay,
    Daemon,
    DeviceId,
    A,
    DeviceId,
) {
    use batonly_connector::instances::runtime::FakeInstanceRuntime;
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch(&format!("{name}-b")), scratch(&format!("{name}-a")));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let hook: Arc<dyn Fn() + Send + Sync> = {
        let (dir, id) = (b_dir.clone(), a_id.clone());
        Arc::new(move || change_pin(&dir, &id, how))
    };
    let daemon = start_b_with_copies_hooked(
        &b_dir,
        &fake,
        0,
        FakeInstanceRuntime::new(),
        1,
        Some(hook),
        None,
    )
    .await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let note = format!("end_owed/{a_id}");
    let mut a = A::open(&a_dir).await;
    assert_eq!(a.req.unpair(&b).unwrap(), UnpairOutcome::Unpaired);
    a.req.flush(&mut a.client).await.unwrap();
    until_b("the end noted as owed", || {
        h.wire().meta(&note).unwrap().is_some()
    })
    .await;
    drop(h);
    (a_dir, b_dir, relay, daemon, a_id, a, b)
}

/// #786, K6A-02 (the `NotPaired` and `Err` arms of `retire_peer`): the pin
/// is gone, or does not read, when no row can be recorded: the end is
/// noted, the tick ends the requester and drops the note.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_vanished_or_unreadable_pin_leaves_the_requester_end_owed() {
    common::watchdog();
    for (name, how) in [
        ("owed-gone", PinChange::Gone),
        ("owed-bad", PinChange::Unreadable),
    ] {
        let (_a_dir, _b_dir, _relay, daemon, a_id, _a, _b) = Box::pin(owed_by(name, how)).await;
        let h = daemon.handle();
        let (row, note) = (format!("unpairing/{a_id}"), format!("end_owed/{a_id}"));
        assert!(h.wire().meta(&row).unwrap().is_none(), "{name}: no row");
        assert_eq!(copies_listed(&h).await.len(), 1, "{name}: still there");
        assert!(h.admission_refused(&a_id), "{name}: refused meanwhile");
        h.resume_unpairings().await;
        assert!(h.wire().meta(&note).unwrap().is_none(), "{name}: note gone");
        until_b_async_copies(&h).await;
        daemon.shutdown().await;
    }
}

/// #786, K6A-02: another retirement that ends the requester (B's user
/// unpairs the device) also takes the note away.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_retirement_that_ends_the_requester_clears_the_note() {
    common::watchdog();
    let (_a_dir, b_dir, _relay, daemon, a_id, _a, _b) =
        Box::pin(owed_by("owed-clear", PinChange::New)).await;
    let h = daemon.handle();
    let note = format!("end_owed/{a_id}");
    let u = h.unpair(&a_id).await.unwrap();
    assert!(!u.retrying, "{u:?}");
    assert!(h.wire().meta(&note).unwrap().is_none(), "the note is gone");
    until_b_async_copies(&h).await;
    assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_none());
    daemon.shutdown().await;
}

/// #786, K6A-16: a note waits behind an unpairing row the tick can act on
/// (the row's own retry ends it), but runs when the row's pin does not
/// read (the row waits without limit).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_note_waits_behind_a_row_the_tick_can_act_on_but_not_behind_one_it_cannot() {
    use batonly_connector::instances::runtime::FakeInstanceRuntime;
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-notebehind-b"), scratch("b-notebehind-a"));
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    // The first end the row's retry makes fails.
    let daemon = start_b_with_copies_on(&b_dir, &fake, 0, FakeInstanceRuntime::new(), 1).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let (row, note) = (format!("unpairing/{a_id}"), format!("end_owed/{a_id}"));
    assert!(h.record_unpairing(&a_id).unwrap());
    h.wire().set_meta(&note, "{}").unwrap();
    h.resume_unpairings().await;
    assert_eq!(row_json(&h, &a_id).unwrap()["tries"], 1, "the row tried");
    assert_eq!(
        h.wire().meta(&note).unwrap().as_deref(),
        Some("{}"),
        "the note was left to the row (a try would have ended it)"
    );
    assert_eq!(copies_listed(&h).await.len(), 1);
    // The row's pin does not read: the row waits, so the note's own retry
    // runs, ends the requester and goes; the row stays.
    change_pin(&b_dir, &a_id, PinChange::Unreadable);
    h.resume_unpairings().await;
    assert!(h.wire().meta(&note).unwrap().is_none(), "the note ran");
    until_b_async_copies(&h).await;
    assert!(h.wire().meta(&row).unwrap().is_some(), "the row waits");
    daemon.shutdown().await;
}

/// #786, K6A-17: a wait set far beyond the longest one (a clock set back)
/// counts as due.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wait_beyond_the_longest_one_is_due() {
    use batonly_connector::instances::runtime::FakeInstanceRuntime;
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-farwait-b"), scratch("b-farwait-a"));
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b_with_copies_on(&b_dir, &fake, 0, FakeInstanceRuntime::new(), 1).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let u = h.unpair(&a_id).await.unwrap();
    assert!(u.retrying, "{u:?}");
    let row = format!("unpairing/{a_id}");
    let mut far = row_json(&h, &a_id).unwrap();
    far["tries"] = json!(1);
    far["next_try"] = json!(Timestamp::now().unix_millis() + 30 * 86_400_000);
    h.wire().set_meta(&row, &far.to_string()).unwrap();
    h.resume_unpairings().await;
    until_b("A forgotten", || {
        DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_none()
    })
    .await;
    daemon.shutdown().await;
}

/// #786, K6A-12: a failed erase does not cancel the owed end that a row of
/// B's user carries (its requester end failed): the row stays for the tick.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_erase_does_not_cancel_a_row_of_an_earlier_unpair() {
    use batonly_connector::instances::runtime::FakeInstanceRuntime;
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-erase12-b"), scratch("b-erase12-a"));
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    // The erase's purge is made to fail (injected).
    let daemon = start_b_with_copies_hooked(
        &b_dir,
        &fake,
        0,
        FakeInstanceRuntime::new(),
        u32::MAX,
        None,
        Some(Arc::new(std::sync::atomic::AtomicU32::new(1))),
    )
    .await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let u = h.unpair(&a_id).await.unwrap();
    assert!(u.retrying, "{u:?}");
    let plan = erase_preview(&b_dir).await["plan_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let v = run_command(
        &b_dir,
        batonly_connector::daemon::erase::erase_body(true, &plan),
    )
    .await;
    assert_eq!(v["code"], "relay_refused", "{v}");
    let r = row_json(&h, &a_id).expect("the unpair's row survives the failed erase");
    assert_eq!(r["erase"], false, "{r}");
    assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some());
    daemon.shutdown().await;
}

/// #786, K6A-13: an erase after a re-pair replaces an owed row of the old
/// pin; the old requester's end is noted first, so the later failure of
/// that erase does not leave it mapped under the new pin.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_erase_after_a_re_pair_notes_the_end_the_replaced_row_owed() {
    use batonly_connector::instances::runtime::FakeInstanceRuntime;
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-erase13-b"), scratch("b-erase13-a"));
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let rt = FakeInstanceRuntime::new();
    // The second purge is made to fail (injected).
    let purges = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let daemon = start_b_with_copies_hooked(
        &b_dir,
        &fake,
        0,
        rt.clone(),
        u32::MAX,
        None,
        Some(Arc::clone(&purges)),
    )
    .await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let erase = |b_dir: PathBuf| async move {
        let plan = erase_preview(&b_dir).await["plan_id"]
            .as_str()
            .unwrap()
            .to_owned();
        run_command(
            &b_dir,
            batonly_connector::daemon::erase::erase_body(true, &plan),
        )
        .await
    };
    let v = erase(b_dir.clone()).await;
    assert_eq!(v["code"], "erased", "{v}");
    assert_eq!(v["pairs_pending"], 1, "{v}");
    let pending = v["pairs_pending_names"][0].as_str().unwrap();
    assert!(
        pending.contains(a_id.as_str()),
        "named with its ID: {pending}"
    );
    assert!(daemon.wait_connected(T).await, "reconnected");
    // The device is paired again (a new pin), then a second erase fails.
    change_pin(&b_dir, &a_id, PinChange::New);
    purges.store(1, std::sync::atomic::Ordering::SeqCst);
    let v = erase(b_dir.clone()).await;
    assert_eq!(v["code"], "relay_refused", "{v}");
    let (row, note) = (format!("unpairing/{a_id}"), format!("end_owed/{a_id}"));
    assert!(
        h.wire().meta(&note).unwrap().is_some(),
        "the replaced row's end is noted"
    );
    assert!(
        h.wire().meta(&row).unwrap().is_none(),
        "the new row is cancelled"
    );
    assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some());
    drop(h);
    daemon.shutdown().await;
    // A start whose ends work ends the old requester through the note.
    let daemon = start_b_with_copies_on(&b_dir, &fake, 0, rt, 0).await;
    let h = daemon.handle();
    until_b_async_copies(&h).await;
    assert!(h.wire().meta(&note).unwrap().is_none());
    assert!(
        DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some(),
        "the new pairing is kept"
    );
    daemon.shutdown().await;
}

/// #786, K6A-20: a device's own `pair.remove` whose end fails lands on an
/// erase's row the relay has not confirmed; the end is noted too, so the
/// erase's cancel (here the tick dropping its unconfirmed row) does not
/// take it along.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peers_unpair_riding_on_an_unconfirmed_erase_row_is_also_noted() {
    use batonly_connector::instances::runtime::FakeInstanceRuntime;
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-ride-b"), scratch("b-ride-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b_with_copies_on(&b_dir, &fake, 0, FakeInstanceRuntime::new(), 1).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    // The first half of an erase: its row, no relay ok.
    assert!(h.record_erase_unpairing(&a_id).unwrap());
    let (row, note) = (format!("unpairing/{a_id}"), format!("end_owed/{a_id}"));
    let mut a = A::open(&a_dir).await;
    assert_eq!(a.req.unpair(&b).unwrap(), UnpairOutcome::Unpaired);
    a.req.flush(&mut a.client).await.unwrap();
    until_b("the end noted", || h.wire().meta(&note).unwrap().is_some()).await;
    assert_eq!(row_json(&h, &a_id).unwrap()["erase"], true);
    // The erase is refused (here: the tick drops its row, as a start would).
    h.resume_unpairings().await;
    assert!(
        h.wire().meta(&row).unwrap().is_none(),
        "the erase's row went"
    );
    assert!(h.wire().meta(&note).unwrap().is_none(), "the note ran");
    until_b_async_copies(&h).await;
    daemon.shutdown().await;
}

/// #786, K6A-21: an unpairing row that is there but does not read is
/// replaced with the end noted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_unpairing_row_replaced_leaves_its_end_noted() {
    use batonly_connector::instances::runtime::FakeInstanceRuntime;
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-badrow-b"), scratch("b-badrow-a"));
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b_with_copies_on(&b_dir, &fake, 0, FakeInstanceRuntime::new(), 0).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    h.wire()
        .set_meta(&format!("unpairing/{a_id}"), "not a record")
        .unwrap();
    assert!(h.record_erase_unpairing(&a_id).unwrap());
    assert!(
        h.wire()
            .meta(&format!("end_owed/{a_id}"))
            .unwrap()
            .is_some(),
        "the end is noted"
    );
    assert!(row_json(&h, &a_id).is_some(), "the new row reads");
    daemon.shutdown().await;
}

/// #786, K6A-15 and K6A-23: a key rotation from a device whose unpairing
/// waits (a note, or an unfinished row) is refused: its grant stays, and
/// nothing is recorded for the new key. (A new key that waits is a
/// different case: [`a_rotation_to_a_key_whose_unpairing_waits_retires_the_old_key`].)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_from_a_device_whose_unpairing_waits_is_refused() {
    use batonly_connector::instances::runtime::FakeInstanceRuntime;
    common::watchdog();
    for tag in ["note", "row", "both"] {
        let relay = Relay::start().await;
        let (b_dir, a_dir, new_dir) = (
            scratch(&format!("b-rotrefuse-{tag}-b")),
            scratch(&format!("b-rotrefuse-{tag}-a")),
            scratch(&format!("b-rotrefuse-{tag}-new")),
        );
        let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
        let fake = fake();
        let daemon = start_b_with_copies_on(&b_dir, &fake, 0, FakeInstanceRuntime::new(), 0).await;
        let h = daemon.handle();
        h.issue_tied(&a_id, &auto_spec()).await.unwrap();
        let (new_ident, _) = DataDir::new(&new_dir).identity(Timestamp::now()).unwrap();
        let new_key = DeviceKey::from_seed(&new_ident.device.seed());
        match tag {
            "row" => assert!(h.record_unpairing(&a_id).unwrap()),
            "both" => {
                // The old key waiting wins: refused, nothing retired.
                for id in [a_id.clone(), new_key.device_id()] {
                    h.wire()
                        .set_meta(&format!("end_owed/{id}"), &owed_note_not_due())
                        .unwrap();
                }
            }
            _ => h
                .wire()
                .set_meta(&format!("end_owed/{a_id}"), &owed_note_not_due())
                .unwrap(),
        }
        let at = Timestamp::now();
        let a_key = key_of(&a_dir);
        let r =
            Rotation::sign(&a_key, &new_key, new_ident.enc_keys.current_statement(), at).unwrap();
        let env = to_b(
            &b_dir,
            &a_key,
            10_000,
            "identity.update",
            json!({ "rotate": r }),
            at,
        );
        let _ = deliver(&h, &env).await;
        // Absence has no event to wait for: the rotation, had it been
        // accepted, revokes the grant at once.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(granted(&h, &a_id), "{tag}: the grant stays");
        assert!(
            DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some(),
            "{tag}: the old pin stays"
        );
        assert!(
            h.wire()
                .meta(&format!("rotation/{}", new_key.device_id()))
                .unwrap()
                .is_none(),
            "{tag}: nothing recorded for the new key"
        );
        daemon.shutdown().await;
    }
}

/// #786, K6A-27 (Sam, 28 Nov): a key rotation whose NEW key has an unpairing
/// waiting (a note, an unfinished row, or a row that can't be read), while
/// the old key has none, is not accepted, but the device signed that it
/// left the old key: the old key is retired as on an unreadable pin (its
/// pin and grant gone, its requester ended with its copies purged) and
/// neither key is trusted. The new key is left as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_to_a_key_whose_unpairing_waits_retires_the_old_key() {
    use batonly_connector::instances::runtime::FakeInstanceRuntime;
    common::watchdog();
    for tag in ["note", "unreadable row", "unfinished row of a paired key"] {
        let n = tag.len();
        let relay = Relay::start().await;
        let (b_dir, a_dir, new_dir) = (
            scratch(&format!("k6a27-{n}-b")),
            scratch(&format!("k6a27-{n}-a")),
            scratch(&format!("k6a27-{n}-new")),
        );
        let (_, old) = pair(&relay, &b_dir, &a_dir).await;
        // The third case's new key is a paired device with its own grant.
        let paired_new = tag.starts_with("unfinished");
        let new = if paired_new {
            pair(&relay, &b_dir, &new_dir).await.1
        } else {
            key_of(&new_dir).device_id()
        };
        let fake = fake();
        let daemon = start_b_with_copies_on(&b_dir, &fake, 0, FakeInstanceRuntime::new(), 0).await;
        let h = daemon.handle();
        h.issue_tied(&old, &auto_spec()).await.unwrap();
        let old_rq = copies_listed(&h).await[0]["requester_id"].clone();
        if paired_new {
            h.issue_tied(&new, &auto_spec()).await.unwrap();
        }
        match tag {
            "note" => h
                .wire()
                .set_meta(&format!("end_owed/{new}"), &owed_note_not_due())
                .unwrap(),
            "unreadable row" => h
                .wire()
                .set_meta(&format!("unpairing/{new}"), "not a record")
                .unwrap(),
            _ => assert!(h.record_unpairing(&new).unwrap()),
        }
        let (new_ident, _) = DataDir::new(&new_dir).identity(Timestamp::now()).unwrap();
        let at = Timestamp::now();
        let old_key = key_of(&a_dir);
        let r = Rotation::sign(
            &old_key,
            &key_of(&new_dir),
            new_ident.enc_keys.current_statement(),
            at,
        )
        .unwrap();
        let env = to_b(
            &b_dir,
            &old_key,
            10_000,
            "identity.update",
            json!({ "rotate": r }),
            at,
        );
        let _ = deliver(&h, &env).await;
        until_b(&format!("{tag}: the old key's grant revoked"), || {
            !granted(&h, &old)
        })
        .await;
        until_b(&format!("{tag}: the old key forgotten"), || {
            DataDir::new(&b_dir).load_peer(&old).unwrap().is_none()
        })
        .await;
        assert_eq!(
            h.grant_for(&old).unwrap().unwrap().status,
            GrantStatus::Revoked,
            "{tag}"
        );
        // Its requester ended: its copy is gone (as at an unpair).
        let deadline = tokio::time::Instant::now() + T;
        while copies_listed(&h)
            .await
            .iter()
            .any(|c| c["requester_id"] == old_rq)
        {
            assert!(tokio::time::Instant::now() < deadline, "{tag}: copy left");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // Nothing for the new key: no rotation record, no pin of its own
        // made by the rotation, and what waited still waits.
        assert!(
            h.wire().meta(&format!("rotation/{new}")).unwrap().is_none(),
            "{tag}: no rotation recorded"
        );
        let waits = |k: &str| h.wire().meta(&format!("{k}/{new}")).unwrap().is_some();
        match tag {
            "note" => assert!(waits("end_owed"), "{tag}"),
            "unreadable row" => assert!(waits("unpairing"), "{tag}"),
            _ => {
                assert!(waits("unpairing"), "{tag}");
                assert!(granted(&h, &new), "{tag}: the new key's grant stays");
            }
        }
        let pin = DataDir::new(&b_dir).load_peer(&new).unwrap();
        assert_eq!(
            pin.is_some(),
            paired_new,
            "{tag}: the new key's pin as it was"
        );
        daemon.shutdown().await;
    }
}

/// K6A-27 on a plain connector (no per-requester copies): the old key is
/// retired and its requester mapping ended all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_to_a_key_whose_unpairing_waits_retires_the_old_key_without_copies() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir, new_dir) = (
        scratch("k6a27-plain-b"),
        scratch("k6a27-plain-a"),
        scratch("k6a27-plain-new"),
    );
    let (_, old) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b_sharing(&b_dir, &fake, false).await;
    let h = daemon.handle();
    h.issue_tied(&old, &auto_spec()).await.unwrap();
    // A requester for the old key, as a starter task would have made.
    // The daemon's own store: a second connection to the file can be a
    // different file to SQLite on Windows (a short and a long spelling of
    // the temp path), and then neither sees the other's writes.
    let store = h.orchestrator().store();
    store.ensure_requester(&old, Timestamp::now()).unwrap();
    assert!(store.requester_for_device(&old).unwrap().is_some());
    let new_key = key_of(&new_dir);
    h.wire()
        .set_meta(
            &format!("end_owed/{}", new_key.device_id()),
            &owed_note_not_due(),
        )
        .unwrap();
    let (new_ident, _) = DataDir::new(&new_dir).identity(Timestamp::now()).unwrap();
    let at = Timestamp::now();
    let old_key = key_of(&a_dir);
    let r = Rotation::sign(
        &old_key,
        &new_key,
        new_ident.enc_keys.current_statement(),
        at,
    )
    .unwrap();
    let env = to_b(
        &b_dir,
        &old_key,
        10_000,
        "identity.update",
        json!({ "rotate": r }),
        at,
    );
    let _ = deliver(&h, &env).await;
    until_b("the old key's grant revoked", || !granted(&h, &old)).await;
    until_b("the old key forgotten", || {
        DataDir::new(&b_dir).load_peer(&old).unwrap().is_none()
    })
    .await;
    // The pin is forgotten only after the end succeeded (inline, in the
    // retirement), so no waiting is needed.
    assert!(
        store.requester_for_device(&old).unwrap().is_none(),
        "the old key's requester is still mapped: {}",
        wire_state(&h, &[&old])
    );
    assert!(
        h.wire()
            .meta(&format!("rotation/{}", new_key.device_id()))
            .unwrap()
            .is_none(),
        "a rotation was recorded for the new key (it was accepted, not retired): {}",
        wire_state(&h, &[&old])
    );
    assert!(
        h.wire()
            .meta(&format!("end_owed/{}", new_key.device_id()))
            .unwrap()
            .is_some(),
        "the new key's note is gone: {}",
        wire_state(&h, &[&old])
    );
    daemon.shutdown().await;
}

/// A `pair.remove` the relay refuses (A had already taken B off its
/// allowlist) while ending A's requester fails: the unpairing row stays for
/// the end to be retried, never dropped with the pin and requester kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_pair_remove_keeps_the_row_while_the_requester_end_fails() {
    use batonly_connector::instances::runtime::FakeInstanceRuntime;
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-refused-copy-b"), scratch("b-refused-copy-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon =
        start_b_with_copies_on(&b_dir, &fake, 0, FakeInstanceRuntime::new(), u32::MAX).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    // A takes B off its allowlist: B's pair.remove will be refused.
    {
        let (ident, _) = DataDir::new(&a_dir).identity(Timestamp::now()).unwrap();
        let mut ac = Client::connect(
            &relay.url(),
            ident.device.signing_key(),
            &ClientOptions::default(),
        )
        .await
        .unwrap()
        .0;
        ac.peers_remove(&b).await.unwrap();
        ac.close().await;
    }
    let u = h.unpair(&a_id).await.unwrap();
    let envelope = u.envelope.clone().unwrap();
    until_b("the pair.remove refused", || {
        !h.wire().is_pending(&envelope).unwrap_or(true)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        h.wire()
            .meta(&format!("unpairing/{a_id}"))
            .unwrap()
            .is_some(),
        "the row is kept"
    );
    assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some());
    daemon.shutdown().await;
}

/// A confirmed erase whose requester end fails (same pin, not paired
/// again): the pair is not counted as removed, and the pin, the unpairing
/// row and `erase_ok` all survive passes of the tick; a later clean start
/// finishes it (the pin forgotten, the copy purged).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_erase_whose_requester_end_fails_keeps_the_row_and_erase_ok_until_it_succeeds() {
    use batonly_connector::instances::runtime::FakeInstanceRuntime;
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-erase-keep-b"), scratch("b-erase-keep-a"));
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let rt = FakeInstanceRuntime::new();
    let daemon = start_b_with_copies_on(&b_dir, &fake, 0, rt.clone(), u32::MAX).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let plan = erase_preview(&b_dir).await["plan_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let v = run_command(
        &b_dir,
        batonly_connector::daemon::erase::erase_body(true, &plan),
    )
    .await;
    assert_eq!(v["code"], "erased", "{v}");
    assert_eq!(v["pairs_removed"], 0, "the pair is not removed yet: {v}");
    let (row, ok) = (format!("unpairing/{a_id}"), format!("erase_ok/{a_id}"));
    for pass in 0..2 {
        h.resume_unpairings().await;
        assert!(h.wire().meta(&row).unwrap().is_some(), "row, pass {pass}");
        assert!(
            h.wire().meta(&ok).unwrap().is_some(),
            "erase_ok, pass {pass}"
        );
        assert!(
            DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some(),
            "the pin is kept, pass {pass}"
        );
    }
    drop(h);
    daemon.shutdown().await;

    // A start whose ends fail too is a pass as well.
    let daemon = start_b_with_copies_on(&b_dir, &fake, 0, rt.clone(), u32::MAX).await;
    let h = daemon.handle();
    until_b("a tick ran", || h.passes() > 0).await;
    assert!(
        h.wire().meta(&row).unwrap().is_some(),
        "row kept at a start"
    );
    assert!(
        h.wire().meta(&ok).unwrap().is_some(),
        "erase_ok kept at a start"
    );
    drop(h);
    daemon.shutdown().await;

    // A clean start finishes it.
    let daemon = start_b_with_copies_on(&b_dir, &fake, 0, rt, 0).await;
    let h = daemon.handle();
    until_b("A forgotten", || {
        DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_none()
    })
    .await;
    until_b_async_copies(&h).await;
    assert!(h.wire().meta(&ok).unwrap().is_none(), "erase_ok cleared");
    daemon.shutdown().await;
}

/// A peer's own `pair.remove` while ending its requester fails (#425,
/// `retire_peer`'s failed-end branch): the pin is kept and the unpairing
/// row names the pin seen; with the end working again the next pass
/// finishes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peers_pair_remove_whose_requester_end_fails_is_finished_by_the_next_pass() {
    use batonly_connector::instances::runtime::FakeInstanceRuntime;
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-peer-fail-b"), scratch("b-peer-fail-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let rt = FakeInstanceRuntime::new();
    let daemon = start_b_with_copies_on(&b_dir, &fake, 0, rt.clone(), 1).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let paired_at = {
        let s = DataDir::new(&b_dir).load_peer(&a_id).unwrap().unwrap();
        serde_json::to_value(s.record.paired_at).unwrap()
    };
    let mut a = A::open(&a_dir).await;
    assert_eq!(a.req.unpair(&b).unwrap(), UnpairOutcome::Unpaired);
    a.req.flush(&mut a.client).await.unwrap();
    let row = format!("unpairing/{a_id}");
    until_b("the row written", || h.wire().meta(&row).unwrap().is_some()).await;
    assert!(
        DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some(),
        "the pin is kept while the end fails"
    );
    assert_eq!(
        row_json(&h, &a_id).unwrap()["pin"]["paired_at"],
        paired_at,
        "the row names the pin seen"
    );
    // The end works now: the next pass finishes it.
    h.resume_unpairings().await;
    until_b("A forgotten", || {
        DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_none()
    })
    .await;
    until_b_async_copies(&h).await;
    daemon.shutdown().await;
}

/// The same, and the device is paired again before the next pass: the row
/// names the pin seen, so the new pairing is kept (never unpaired by the
/// tick), and the old pair's requester is ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peers_pair_remove_whose_end_failed_does_not_unpair_a_pairing_made_since() {
    use batonly_connector::instances::runtime::FakeInstanceRuntime;
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-peer-fail2-b"), scratch("b-peer-fail2-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let rt = FakeInstanceRuntime::new();
    let daemon = start_b_with_copies_on(&b_dir, &fake, 0, rt.clone(), u32::MAX).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let mut a = A::open(&a_dir).await;
    assert_eq!(a.req.unpair(&b).unwrap(), UnpairOutcome::Unpaired);
    a.req.flush(&mut a.client).await.unwrap();
    let row = format!("unpairing/{a_id}");
    until_b("the row written", || h.wire().meta(&row).unwrap().is_some()).await;
    drop(a);
    drop(h);
    daemon.shutdown().await;

    let guard = DataDir::new(&b_dir).pairing_guard().unwrap();
    pair(&relay, &b_dir, &a_dir).await;
    drop(guard);
    let new_pin = std::fs::read(
        DataDir::new(&b_dir)
            .peers_dir()
            .unwrap()
            .join(format!("{a_id}.json")),
    )
    .unwrap();
    let daemon = start_b_with_copies_on(&b_dir, &fake, 0, rt, 0).await;
    let h = daemon.handle();
    until_b("the row dropped", || h.wire().meta(&row).unwrap().is_none()).await;
    assert!(
        DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some(),
        "the new pairing is kept"
    );
    assert_eq!(
        std::fs::read(
            DataDir::new(&b_dir)
                .peers_dir()
                .unwrap()
                .join(format!("{a_id}.json"))
        )
        .unwrap(),
        new_pin,
        "its pin is untouched"
    );
    until_b_async_copies(&h).await;
    daemon.shutdown().await;
}

/// 12q (starter ledger): in a connector with no per-requester copies, A's
/// unpair ends the requester the device maps to, so a pairing of the same
/// key later is a new requester with a fresh allowance.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unpair_without_copies_ends_the_requester_mapping() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("starter-unpair-b"), scratch("starter-unpair-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let store = h.orchestrator().store();
    let rq = store.ensure_requester(&a_id, Timestamp::now()).unwrap();
    assert_eq!(store.requester_for_device(&a_id).unwrap(), Some(rq));
    let mut a = A::open(&a_dir).await;
    a.until("the grant", |r| r.grant(&b).unwrap().is_some())
        .await;
    assert_eq!(a.req.unpair(&b).unwrap(), UnpairOutcome::Unpaired);
    a.req.flush(&mut a.client).await.unwrap();
    until_b("A forgotten", || {
        DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_none()
    })
    .await;
    until_b("the requester's mapping ended", || {
        store.requester_for_device(&a_id).unwrap().is_none()
    })
    .await;
    daemon.shutdown().await;
}

/// An erase the relay has not answered unpairs nothing: the requester stays
/// mapped, with its ledger.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unconfirmed_erase_keeps_the_requester_mapping() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("starter-erase-b"), scratch("starter-erase-a"));
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let store = h.orchestrator().store();
    let rq = store.ensure_requester(&a_id, Timestamp::now()).unwrap();
    let plan = erase_preview(&b_dir).await["plan_id"]
        .as_str()
        .unwrap()
        .to_owned();
    relay.running.shutdown().await.unwrap();
    until_b_disconnected(&daemon).await;
    let v = run_command(
        &b_dir,
        batonly_connector::daemon::erase::erase_body(true, &plan),
    )
    .await;
    assert_eq!(v["ok"], false, "{v}");
    assert_eq!(store.requester_for_device(&a_id).unwrap(), Some(rq));
    daemon.shutdown().await;
}

/// B's key rotation delivered by A's old key, as the daemon sees it.
async fn rotate_b_side(
    relay: &Relay,
    b_dir: &Path,
    a_dir: &Path,
    new_dir: &Path,
    h: &batonly_connector::daemon::DaemonHandle,
    a_id: &DeviceId,
) -> (DeviceId, batonly_core::crypto::DeviceIdentity) {
    let _ = relay;
    let (new_ident, _) = DataDir::new(new_dir).identity(Timestamp::now()).unwrap();
    let new_key = DeviceKey::from_seed(&new_ident.device.seed());
    let new = new_key.device_id();
    let at = Timestamp::now();
    let a_key = key_of(a_dir);
    let r = Rotation::sign(&a_key, &new_key, new_ident.enc_keys.current_statement(), at).unwrap();
    let env = to_b(
        b_dir,
        &a_key,
        10_000,
        "identity.update",
        json!({ "rotate": r }),
        at,
    );
    assert_eq!(deliver(h, &env).await, ReceiveOutcome::Accepted);
    until_b("the old key's grant revoked", || !granted(h, a_id)).await;
    (new, new_ident)
}

/// 12q (12Q-A-14): an accepted rotation without copies keeps the requester
/// (so its ledger and streak) on the new key and leaves the old key unmapped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_without_copies_moves_the_requester_to_the_new_key() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir, new_dir) = (
        scratch("starter-rot-b"),
        scratch("starter-rot-a"),
        scratch("starter-rot-new"),
    );
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let store = h.orchestrator().store();
    let rq = store.ensure_requester(&a_id, Timestamp::now()).unwrap();
    let (new, new_ident) = rotate_b_side(&relay, &b_dir, &a_dir, &new_dir, &h, &a_id).await;
    common::reverify_rotated(&h, &b_dir, new_ident, &relay.url(), 0)
        .await
        .unwrap();
    assert!(granted(&h, &new));
    assert_eq!(store.requester_for_device(&new).unwrap(), Some(rq));
    assert_eq!(store.requester_for_device(&a_id).unwrap(), None);
    daemon.shutdown().await;
}

/// A rotation unpaired before B's re-check ends the requester.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dropped_rotation_without_copies_ends_the_requester() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir, new_dir) = (
        scratch("starter-drop-b"),
        scratch("starter-drop-a"),
        scratch("starter-drop-new"),
    );
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let store = h.orchestrator().store();
    store.ensure_requester(&a_id, Timestamp::now()).unwrap();
    let (new, _ident) = rotate_b_side(&relay, &b_dir, &a_dir, &new_dir, &h, &a_id).await;
    h.unpair(&new).await.unwrap();
    assert_eq!(store.requester_for_device(&a_id).unwrap(), None);
    assert_eq!(store.requester_for_device(&new).unwrap(), None);
    daemon.shutdown().await;
}

/// A move that fails takes the rotation records back; the rotation stays
/// waiting and the requester stays on the old key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_requester_move_takes_the_rotation_records_back() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir, new_dir) = (
        scratch("starter-fail-b"),
        scratch("starter-fail-a"),
        scratch("starter-fail-new"),
    );
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let store = h.orchestrator().store();
    let rq = store.ensure_requester(&a_id, Timestamp::now()).unwrap();
    let (new, new_ident) = rotate_b_side(&relay, &b_dir, &a_dir, &new_dir, &h, &a_id).await;
    // The move cannot be written.
    let db = batonly_connector::daemon::connector_dir(&b_dir).join("tasks.sqlite");
    let c = rusqlite::Connection::open(&db).unwrap();
    c.execute_batch(
        "CREATE TRIGGER no_move BEFORE INSERT ON requester_devices
         BEGIN SELECT RAISE(ABORT, 'injected'); END;",
    )
    .unwrap();
    assert!(
        common::reverify_rotated(&h, &b_dir, new_ident, &relay.url(), 0)
            .await
            .is_err()
    );
    assert!(h.wire().meta(&format!("rotation/{new}")).unwrap().is_some());
    // The grant's rotation record was taken back, not left behind (12Q-A-17
    // review: the loop this replaces checked nothing once the records were
    // gone).
    assert!(
        h.wire().meta_prefixed("rotated/").unwrap().is_empty(),
        "no rotation record of a grant is left: {:?}",
        h.wire().meta_prefixed("rotated/").unwrap()
    );
    assert_eq!(store.requester_for_device(&a_id).unwrap(), Some(rq));
    assert_eq!(store.requester_for_device(&new).unwrap(), None);
    assert!(!granted(&h, &new));
    drop(c);
    daemon.shutdown().await;
}

/// The requester moved and the re-issue then failed (another requester holds
/// the shared agent): dropping the rotation ends the requester wherever it
/// maps, never leaving it on a declined key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_moved_requester_is_ended_when_the_rotation_is_dropped_after_a_failed_reissue() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir, c_dir, new_dir) = (
        scratch("starter-move-b"),
        scratch("starter-move-a"),
        scratch("starter-move-c"),
        scratch("starter-move-new"),
    );
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let (_, c_id) = pair(&relay, &b_dir, &c_dir).await;
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let store = h.orchestrator().store();
    let rq = store.ensure_requester(&a_id, Timestamp::now()).unwrap();
    let (new, new_ident) = rotate_b_side(&relay, &b_dir, &a_dir, &new_dir, &h, &a_id).await;
    // The agent is free now: C takes it, so the re-issue to the new key fails.
    h.issue_tied(&c_id, &auto_spec()).await.unwrap();
    assert!(
        common::reverify_rotated(&h, &b_dir, new_ident, &relay.url(), 0)
            .await
            .is_err()
    );
    // The move was made before the re-issue failed.
    assert_eq!(store.requester_for_device(&new).unwrap(), Some(rq));
    h.unpair(&new).await.unwrap();
    assert_eq!(store.requester_for_device(&new).unwrap(), None);
    assert_eq!(store.requester_for_device(&a_id).unwrap(), None);
    daemon.shutdown().await;
}

/// 12q (12Q-A-19): the dropped-rotation hook, through `try_finish_rotation`
/// (`finish_rotation`), for both reasons. The requester of the rotated pair
/// ends; the requester of a key that was paired again since does not unless
/// its device history holds the old key (a confirm moved it and failed).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dropped_rotation_ends_only_the_rotated_requester() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir, new_dir) = (
        scratch("starter-dropwho-b"),
        scratch("starter-dropwho-a"),
        scratch("starter-dropwho-new"),
    );
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b_ticking(&b_dir, &fake, false, Duration::from_secs(3600)).await;
    let h = daemon.handle();
    let store = h.orchestrator().store();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    store.ensure_requester(&a_id, Timestamp::now()).unwrap();
    let (new, new_ident) = rotate_b_side(&relay, &b_dir, &a_dir, &new_dir, &h, &a_id).await;
    let rotation = format!("rotation/{new}");
    let waiting = h.wire().meta(&rotation).unwrap().expect("a rotation waits");
    let new_key = DeviceKey::from_seed(&new_ident.device.seed());

    // Reason 1: the new key's pin is gone. Its requester is the old key's,
    // which ends.
    let remove = to_b(
        &b_dir,
        &new_key,
        10_000,
        "pair.remove",
        json!({}),
        Timestamp::now(),
    );
    assert_eq!(deliver(&h, &remove).await, ReceiveOutcome::Accepted);
    until_b("the new key forgotten", || {
        DataDir::new(&b_dir).load_peer(&new).unwrap().is_none()
    })
    .await;
    let rq = store.ensure_requester(&a_id, Timestamp::now()).unwrap();
    assert_eq!(store.requester_for_device(&a_id).unwrap(), Some(rq));
    h.wire().set_meta(&rotation, &waiting).unwrap();
    let e = h.finish_rotation(&new).await.unwrap_err().to_string();
    assert!(e.contains("no pinned key"), "{e}");
    assert_eq!(store.requester_for_device(&a_id).unwrap(), None);

    // Reason 2: the new key was paired again since.
    let guard = DataDir::new(&b_dir).pairing_guard().unwrap();
    pair(&relay, &b_dir, &new_dir).await;
    drop(guard);
    // (a) A confirm moved the rotated requester to the new key and failed:
    // its device history holds the old key, so it ends.
    let rq = store.ensure_requester(&a_id, Timestamp::now()).unwrap();
    assert!(
        store
            .commit_rotation(&rq, &a_id, &new, Timestamp::now(), &[])
            .unwrap()
    );
    assert_eq!(store.requester_for_device(&new).unwrap(), Some(rq));
    h.wire().set_meta(&rotation, &waiting).unwrap();
    let e = h.finish_rotation(&new).await.unwrap_err().to_string();
    assert!(e.contains("paired again"), "{e}");
    assert_eq!(store.requester_for_device(&new).unwrap(), None);
    assert_eq!(store.requester_for_device(&a_id).unwrap(), None);
    // (b) The fresh pair has a requester of its own (a new starter task of
    // its own): it is not the rotated one and stays, with the old key's
    // requester ended.
    let old_rq = store.ensure_requester(&a_id, Timestamp::now()).unwrap();
    let fresh = store.ensure_requester(&new, Timestamp::now()).unwrap();
    assert_ne!(old_rq, fresh);
    h.wire().set_meta(&rotation, &waiting).unwrap();
    let e = h.finish_rotation(&new).await.unwrap_err().to_string();
    assert!(e.contains("paired again"), "{e}");
    assert_eq!(
        store.requester_for_device(&new).unwrap(),
        Some(fresh),
        "the requester of the fresh pair is not the rotated one"
    );
    assert_eq!(store.requester_for_device(&a_id).unwrap(), None);
    daemon.shutdown().await;
}

/// The relay closes the connection when it purges. The connector must not
/// dial again until the erase has forgotten the pairs: a connection made in
/// between registers the device anew and outlives the last pair (the
/// `bs_user_erases_its_relay_data` flake: a 30 s wait that never ended).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_connector_does_not_redial_between_the_purge_and_the_forgetting() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("b-erase-nodial-b"), scratch("b-erase-nodial-a"));
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let pause = Arc::new(batonly_connector::daemon::erase::ErasePause::new());
    let daemon = start_b_pausing(&b_dir, &fake, &pause).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let plan = erase_preview(&b_dir).await["plan_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let cmd = tokio::spawn({
        let b_dir = b_dir.clone();
        async move {
            run_command(
                &b_dir,
                batonly_connector::daemon::erase::erase_body(true, &plan),
            )
            .await
        }
    });
    // Purged and held before the forgetting.
    let reached = tokio::time::timeout(T, pause.reached.acquire())
        .await
        .expect("the erase reached the pause")
        .unwrap();
    reached.forget();
    until_b_disconnected(&daemon).await;
    // Longer than the connector's first redial wait (250 ms plus jitter):
    // it must still be off.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        !b_connected(&daemon).await,
        "redialled between the purge and the forgetting"
    );
    pause.release.add_permits(1);
    let v = cmd.await.unwrap();
    assert_eq!(v["code"], "erased", "{v}");
    assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_none());
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        !b_connected(&daemon).await,
        "connected with no pair and no relay set"
    );
    drop(h);
    daemon.shutdown().await;
}

/// N4 (invite.md § Not admitted; C8, C13): while B's connector keeps an
/// invite link, a device it has not admitted gets nothing opened but an
/// `invite.request`, whatever token carried it at the relay: a stranger who
/// holds the link (open, spent or withdrawn) and A after it was removed
/// each push a task, an answer and an `invite.request`. The task and the
/// answer are dropped as `unknown_sender`, with no reply; the request is
/// kept for admission (C13), never put in the inbox. Sharing is paused
/// here, so no request is answered and nobody is let in: how each is
/// answered is tested in `daemon_e2e` (the C13 tests).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_not_admitted_gets_nothing_opened_while_a_link_is_kept() {
    use batonly_connector::invites::{InviteStore, State, Withdrawal};
    use batonly_core::pairing::invite::{InviteJoining, InviteLink, JoinerKind};

    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("n4-b"), scratch("n4-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    // Requests are kept, not answered, while sharing is paused (N5).
    h.pause_sharing().await.unwrap();

    // A link kept on B, as `invite.make` keeps it (C12).
    let (b_id, _) = DataDir::new(&b_dir).identity(Timestamp::now()).unwrap();
    let store =
        InviteStore::open(&b_dir, Arc::new(DataDir::new(&b_dir).key_store().unwrap())).unwrap();
    let link = InviteLink::create(
        &relay.url(),
        b_id.device.device_id(),
        b_id.enc_keys.current().secret.public_key(),
        Some("Sam".into()),
        vec![],
        Timestamp::now(),
    )
    .unwrap();
    let rec = store
        .create(&link, b_id.enc_keys.current_statement(), Timestamp::now())
        .unwrap();
    store
        .update(&rec.id, batonly_connector::invites::InviteRecord::opened)
        .unwrap();

    let stranger = DeviceIdentity::generate(Timestamp::now()).unwrap();
    let pushes = |who: &DeviceIdentity| {
        let req = InviteJoining::new(
            link.clone(),
            &who.device,
            who.enc_keys.current_statement(),
            JoinerKind::Iphone,
            vec![],
            Timestamp::now(),
        )
        .unwrap()
        .request();
        let key = DeviceKey::from_seed(&who.device.seed());
        let now = Timestamp::now();
        vec![
            to_b(
                &b_dir,
                &key,
                1,
                "a2a.request",
                json!({"a2a_version": "1.0", "rpc": {"jsonrpc": "2.0", "id": "t1", "method": "SendMessage", "params": {}}}),
                now,
            ),
            to_b(
                &b_dir,
                &key,
                2,
                "a2a.response",
                json!({"rpc": {"jsonrpc": "2.0", "id": "t1", "result": {}}}),
                now,
            ),
            to_b(
                &b_dir,
                &key,
                3,
                "invite.request",
                Value::Object(req.to_body()),
                now,
            ),
        ]
    };
    let refused = |envs: Vec<Value>, what: &str| {
        // In the order `pushes` makes them: a task, an answer, a request.
        for (i, env) in envs.into_iter().enumerate() {
            let got = h.receive_envelope(&env);
            let want = if i == 2 {
                // Kept for admission (C13), never the inbox.
                ReceiveOutcome::Accepted
            } else {
                ReceiveOutcome::Dropped(ErrorCode::UnknownSender)
            };
            assert_eq!(got, want, "{what}: {}", env["h"]["id"]);
        }
    };

    // A stranger on the open link, then on it spent, then withdrawn.
    refused(pushes(&stranger), "open link");
    store
        .update(&rec.id, |r| {
            r.state = State::Spent;
            r.holder = Some(a_id.clone());
            Ok(())
        })
        .unwrap();
    refused(pushes(&stranger), "spent link");
    store.withdraw(&rec.id, Withdrawal::HolderRemoved).unwrap();
    refused(pushes(&stranger), "withdrawn link");

    // A, removed: it unpairs, B forgets it, and then it pushes.
    let mut a = A::open(&a_dir).await;
    assert_eq!(a.req.unpair(&b).unwrap(), UnpairOutcome::Unpaired);
    a.req.flush(&mut a.client).await.unwrap();
    until_b("A forgotten", || {
        DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_none()
    })
    .await;
    // The pin goes before A's own `pair.remove` row is marked done (`retire_peer`
    // awaits `sync_own_device` after the pin is gone): wait for the row too, so
    // the inbox checked below holds only what came after.
    until_b("A's pair.remove row done", || {
        h.wire().pending_inbox().unwrap().is_empty()
    })
    .await;
    let (a_identity, _) = DataDir::new(&a_dir).identity(Timestamp::now()).unwrap();
    refused(pushes(&a_identity), "removed device");
    // Nothing of theirs reached the inbox; their four requests wait for
    // admission, and nobody was let in.
    assert!(h.wire().pending_inbox().unwrap().is_empty());
    assert_eq!(
        h.wire().meta_prefixed("invite_request/").unwrap().len(),
        4,
        "the requests kept for admission"
    );
    let stranger_id = stranger.device.device_id();
    for d in [&stranger_id, &a_id] {
        assert!(
            DataDir::new(&b_dir).load_peer(d).unwrap().is_none(),
            "{d} was let in"
        );
    }
    daemon.shutdown().await;
}
