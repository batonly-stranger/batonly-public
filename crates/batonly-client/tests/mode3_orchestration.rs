//! A's Mode 3 orchestrator (`Mode3Host`, #22) end to end against the fake
//! harness: A's real `Requester` and store, a scripted B that speaks the
//! wire contract, the fake sandbox backend, a real in-process relay for the
//! stream, and a keep-awake backend that counts.
//!
//! Nothing waits on a fixed time except the "must not happen" windows: each
//! step waits on what the test can observe (records, the fakes' state,
//! queued envelopes) with a generous backstop.
#![cfg(unix)]
#![allow(
    clippy::too_many_lines,
    clippy::missing_panics_doc,
    // The tests drive A's requester behind a plain mutex, as the app's
    // worker does; the host takes the same lock for short calls only.
    clippy::await_holding_lock,
    clippy::assert_is_empty,
    clippy::wrong_self_convention
)]

mod support;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use batonly_client::credentials::OpenRouterProvider;
use batonly_client::credentials::mock::{MGMT_KEY, MockOpenRouter};
use batonly_client::mode3::host::{
    HostConfig, HostTimers, Mail, Mode3Event, Mode3Host, PairStanding, RelayInfo, SandboxSsh,
};
use batonly_client::mode3::record::{self, AttemptRecord, AttemptState};
use batonly_client::mode3::secrets::StreamSecrets;
use batonly_client::mode3::tunnel_end::{Gates, SshServer, TunnelLimits};
use batonly_client::mode3::view::{Mode3Env, Mode3Send};
use batonly_client::model::Caps;
use batonly_client::power::KeepAwake;
use batonly_client::requester::{Requester, SendTask};
use batonly_core::mode3::{ACloseReason, CloseReason, Ed25519PublicKey, TunnelOffer};
use batonly_core::types::{DeviceId, Timestamp, Uuid7};
use batonly_proxy::Secret;
use batonly_relay::mailbox::MemoryMailbox;
use batonly_relay_client::client::{Client, Options};
use batonly_relay_client::stream::{StreamConn, Timing};
use batonly_sandbox::ssh::AuthorizedKey;
use batonly_sandbox::{SandboxError, SandboxName, SandboxProvider, SandboxState};
use ed25519_dalek::SigningKey;
use serde_json::json;
use support::fake_sandbox::{FakePower, FakeProvider, FakeSsh};
use support::scripted_b::{FromA, ScriptedB};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

/// The backstop for anything a test waits on: only a hang reaches it.
const T: Duration = Duration::from_secs(60);

/// How long a test watches for something that must not happen.
const QUIET: Duration = Duration::from_millis(600);

/// The fake SSH side as the host's trait.
struct SshAdapter(Arc<FakeSsh>);

#[async_trait]
impl SandboxSsh for SshAdapter {
    fn set_authorized_keys(&self, keys: &[AuthorizedKey]) -> Result<(), SandboxError> {
        self.0.set_authorized_keys(keys)
    }

    async fn host_key(&self, name: &SandboxName) -> Result<Ed25519PublicKey, SandboxError> {
        self.0.host_key(name).await
    }

    fn server(&self, name: &SandboxName) -> Arc<dyn SshServer> {
        self.0.server(name)
    }
}

fn timing() -> Timing {
    Timing {
        reconnect_min: Duration::from_millis(20),
        reconnect_max: Duration::from_millis(200),
        give_up_after: Some(T),
        ..Timing::default()
    }
}

fn fast() -> HostTimers {
    HostTimers {
        tick: Duration::from_millis(25),
        idle_tick: Duration::from_millis(25),
        offer_ttl: Duration::from_secs(600),
        close_wait: Duration::from_millis(300),
        state_check: Duration::from_millis(100),
        sweep: Duration::from_millis(200),
        inspection_keep: Duration::from_hours(24),
        call_timeout: Duration::from_secs(5),
        ..HostTimers::default()
    }
}

/// The longest one test may run. A test that is still going after this is
/// hung (a lock held across an await, a wait nothing ends): the watchdog
/// ends the process with the test's name and what it was waiting for, so a
/// hang is a fast red test and not a runner stuck until the job's timeout.
const TEST_LIMIT: Duration = Duration::from_secs(420);

/// What each running test was last waiting for, by test name.
static LAST_WAIT: std::sync::Mutex<Vec<(String, String)>> = std::sync::Mutex::new(Vec::new());

fn this_test() -> String {
    std::thread::current()
        .name()
        .unwrap_or("unnamed")
        .to_owned()
}

fn note_wait(what: &str) {
    let name = this_test();
    let mut v = LAST_WAIT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match v.iter_mut().find(|(n, _)| *n == name) {
        Some(e) => what.clone_into(&mut e.1),
        None => v.push((name, what.to_owned())),
    }
}

/// Ends the process if its test runs past [`TEST_LIMIT`]; stops when the
/// test ends (the rig is dropped).
struct Watchdog(Arc<std::sync::atomic::AtomicBool>);

impl Watchdog {
    fn start() -> Self {
        let name = this_test();
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = Arc::clone(&done);
        std::thread::spawn(move || {
            let start = std::time::Instant::now();
            while start.elapsed() < TEST_LIMIT {
                if flag.load(Ordering::SeqCst) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
            let last = LAST_WAIT
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, w)| w.clone())
                .unwrap_or_default();
            eprintln!(
                "HUNG: test {name} ran past {TEST_LIMIT:?}; last waiting for: {last:?}. \
                 Ending the process so the runner isn't held."
            );
            std::process::exit(101);
        });
        Self(done)
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Waits (up to [`T`]) until `cond` holds.
async fn until(what: &str, mut cond: impl FnMut() -> bool) {
    note_wait(what);
    let start = tokio::time::Instant::now();
    while !cond() {
        assert!(start.elapsed() < T, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The key store, with removal that can be made to fail.
struct FlakyKeys {
    inner: Arc<dyn batonly_core::crypto::KeyStore>,
    fail_remove: Arc<std::sync::atomic::AtomicBool>,
}

impl batonly_core::crypto::KeyStore for FlakyKeys {
    fn get(
        &self,
        n: &str,
    ) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, batonly_core::crypto::KeyStoreError> {
        self.inner.get(n)
    }
    fn put(&self, n: &str, v: &[u8]) -> Result<(), batonly_core::crypto::KeyStoreError> {
        self.inner.put(n, v)
    }
    fn delete(&self, n: &str) -> Result<(), batonly_core::crypto::KeyStoreError> {
        if self.fail_remove.load(Ordering::SeqCst) {
            return Err(batonly_core::crypto::KeyStoreError::Io("refused".into()));
        }
        self.inner.delete(n)
    }
    fn shred(&self, n: &str) -> Result<(), batonly_core::crypto::KeyStoreError> {
        if self.fail_remove.load(Ordering::SeqCst) {
            return Err(batonly_core::crypto::KeyStoreError::Io("refused".into()));
        }
        self.inner.shred(n)
    }
    fn shred_temp_files(&self) -> Result<usize, batonly_core::crypto::KeyStoreError> {
        self.inner.shred_temp_files()
    }
    fn lock(
        &self,
    ) -> Result<batonly_core::crypto::StoreLock<'_>, batonly_core::crypto::KeyStoreError> {
        self.inner.lock()
    }
}

/// What a test makes of the requester's answers: closes and offers that
/// can't be queued (as when the worker doesn't answer), counted with the
/// time of each try.
#[derive(Default)]
struct MailFaults {
    /// This many of the next closes fail (`usize::MAX`: every one).
    fail_closes: std::sync::atomic::AtomicUsize,
    /// Every offer fails while this is set.
    fail_offers: std::sync::atomic::AtomicBool,
    closes: Mutex<Vec<std::time::Instant>>,
    offers: Mutex<Vec<std::time::Instant>>,
}

impl MailFaults {
    fn closes(&self) -> Vec<std::time::Instant> {
        self.closes.lock().unwrap().clone()
    }

    fn offers(&self) -> Vec<std::time::Instant> {
        self.offers.lock().unwrap().clone()
    }
}

/// The requester's mail with [`MailFaults`] in front.
struct FaultyMail {
    inner: Arc<dyn Mail>,
    faults: Arc<MailFaults>,
}

#[async_trait]
impl Mail for FaultyMail {
    async fn offer(&self, peer: &DeviceId, offer: &TunnelOffer) -> Result<(), String> {
        self.faults
            .offers
            .lock()
            .unwrap()
            .push(std::time::Instant::now());
        if self.faults.fail_offers.load(Ordering::SeqCst) {
            return Err("a test made the offer fail".into());
        }
        self.inner.offer(peer, offer).await
    }

    async fn close(
        &self,
        peer: &DeviceId,
        task_id: &str,
        tunnel_id: Option<&Uuid7>,
        why: ACloseReason,
    ) -> Result<(), String> {
        self.faults
            .closes
            .lock()
            .unwrap()
            .push(std::time::Instant::now());
        let fail = self
            .faults
            .fail_closes
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| match n {
                0 => None,
                usize::MAX => Some(n),
                _ => Some(n - 1),
            })
            .is_ok();
        if fail {
            return Err("a test made the close fail".into());
        }
        self.inner.close(peer, task_id, tunnel_id, why).await
    }

    async fn pair_standing(&self, peer: &DeviceId) -> PairStanding {
        self.inner.pair_standing(peer).await
    }

    async fn cancel_owed(&self, local_id: &str) -> Option<bool> {
        self.inner.cancel_owed(local_id).await
    }

    async fn allowed(&self, peer: &DeviceId, agent: &str, image: &str) -> Option<bool> {
        self.inner.allowed(peer, agent, image).await
    }

    async fn drop_unpushed_offers(&self, peer: &DeviceId, task_id: &str) -> usize {
        self.inner.drop_unpushed_offers(peer, task_id).await
    }

    async fn tidy_rows(&self) {
        self.inner.tidy_rows().await;
    }

    async fn attach_gate(
        &self,
        peer: &DeviceId,
        latch: Arc<std::sync::atomic::AtomicBool>,
    ) -> Option<Gates> {
        self.inner.attach_gate(peer, latch).await
    }

    async fn bind(&self, peer: &DeviceId, task_id: &str) -> Result<Option<String>, String> {
        self.inner.bind(peer, task_id).await
    }
}

struct Rig {
    a: Arc<Mutex<Requester>>,
    b: ScriptedB,
    dir: tempfile::TempDir,
    results: tempfile::TempDir,
    provider: Arc<FakeProvider>,
    ssh: Arc<FakeSsh>,
    power: (
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<std::sync::atomic::AtomicUsize>,
    ),
    relay: batonly_relay::Running,
    stream_url: String,
    a_key: SigningKey,
    _mock: MockOpenRouter,
    host: Option<Mode3Host>,
    events: mpsc::UnboundedReceiver<Mode3Event>,
    opts: Opts,
    /// Removing a secret from the key store fails while this is set.
    fail_remove: Arc<std::sync::atomic::AtomicBool>,
    /// Closes and offers made to fail, and counted.
    mail: Arc<MailFaults>,
    _watchdog: Watchdog,
}

#[derive(Clone)]
struct Opts {
    timers: HostTimers,
    keep_s: u64,
}

impl Rig {
    /// `None` on a machine that can't run Mode 3 (an Intel Mac has no
    /// sandbox platform: the send is refused `platform_unsupported`).
    async fn new() -> Option<Self> {
        Self::with(Opts {
            timers: fast(),
            keep_s: 3600,
        })
        .await
    }

    async fn with(opts: Opts) -> Option<Self> {
        batonly_client::mode3::approval::host_platform()?;
        let mut c = batonly_relay::config::Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            relay_id: "127.0.0.1".to_owned(),
            ..batonly_relay::config::Config::default()
        };
        c.timeouts.sweep_ms = 3_600_000;
        c.timeouts.shutdown_grace_ms = 2_000;
        let relay = batonly_relay::start(
            c,
            Arc::new(MemoryMailbox::new()),
            Arc::new(batonly_relay_client::clock::SystemClock),
        )
        .await
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mock = MockOpenRouter::start().await;
        let mut b = ScriptedB::new();
        let mut a = b.pair_own_device(dir.path(), &relay.ws_url());
        a.set_credential_provider(Arc::new(
            OpenRouterProvider::new(&mock.base_url, Secret::new(MGMT_KEY)).unwrap(),
        ));
        a.set_battery_probe(|| Some(false));
        a.set_usage_settle(Duration::ZERO);
        a.set_usage_settle_min(Duration::ZERO);
        a.set_usage_settle_max(Duration::ZERO);
        b.share(&mut a, &ScriptedB::sandbox(&[]));
        // A's device key, for the tunnel ends.
        let (me, _) = batonly_relay_client::device_dir::DataDir::new(dir.path())
            .identity(Timestamp::now())
            .unwrap();
        let a_key = me.device.signing_key().clone();
        // The relay lets the two devices reach each other.
        let (mut ca, _) = Client::connect(&relay.ws_url(), &a_key, &Options::default())
            .await
            .unwrap();
        let (mut cb, _) =
            Client::connect(&relay.ws_url(), b.key.signing_key(), &Options::default())
                .await
                .unwrap();
        ca.peers_allow(&b.id()).await.unwrap();
        cb.peers_allow(&a.device_id()).await.unwrap();
        let stream_url = cb.hello().stream_url.clone().unwrap();
        // A approves the offer as it stands.
        let offer = a
            .mode3_offer(&b.id(), "research", &Mode3Env::default())
            .unwrap()
            .expect("an offer");
        a.approve_mode3(
            &b.id(),
            "research",
            offer.card_revision,
            &offer.image,
            offer.resources_granted,
            Vec::new(),
        )
        .unwrap();
        let provider = Arc::new(FakeProvider::new());
        let ssh = Arc::new(FakeSsh::new(Arc::clone(&provider)));
        let (_events_tx, events) = mpsc::unbounded_channel();
        let mut rig = Self {
            a: Arc::new(Mutex::new(a)),
            b,
            dir,
            results: tempfile::tempdir().unwrap(),
            provider,
            ssh,
            power: Default::default(),
            relay,
            stream_url,
            a_key,
            _mock: mock,
            host: None,
            events,
            opts,
            fail_remove: Arc::default(),
            mail: Arc::default(),
            _watchdog: Watchdog::start(),
        };
        // Held open by the test while it runs (the channel's other end is
        // the host's).
        std::mem::forget(ca);
        std::mem::forget(cb);
        rig.start_host();
        Some(rig)
    }

    fn secrets(&self) -> StreamSecrets {
        let ks = batonly_relay_client::device_dir::DataDir::new(self.dir.path())
            .key_store()
            .unwrap();
        StreamSecrets::new(Arc::new(FlakyKeys {
            inner: Arc::new(ks),
            fail_remove: Arc::clone(&self.fail_remove),
        }))
    }

    /// A new host on the same store, backend and key store (as after a
    /// restart of A's app).
    fn start_host(&mut self) {
        self.host = None;
        let power = FakePower::default();
        self.power = (Arc::clone(&power.held), Arc::clone(&power.taken));
        let (tx, rx) = mpsc::unbounded_channel();
        self.events = rx;
        let store = self.a.lock().unwrap().shared_store();
        // The requester is served by a thread of its own, as the app's worker
        // serves it: the host only sends requests and waits (bounded) for
        // answers, so a test holding the requester for a while can't block
        // it, only make its calls come back "no answer".
        let (channel_mail, mut server) =
            batonly_client::mode3::mail::channel(Duration::from_secs(5));
        let requester = Arc::clone(&self.a);
        std::thread::spawn(move || {
            while let Some(call) = server.next_blocking() {
                let guard = requester
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                call.answer(&guard);
            }
        });
        let mail: Arc<dyn Mail> = Arc::new(FaultyMail {
            inner: Arc::new(channel_mail),
            faults: Arc::clone(&self.mail),
        });
        let host = Mode3Host::start(
            HostConfig {
                provider: Arc::clone(&self.provider) as Arc<dyn SandboxProvider>,
                ssh: Arc::new(SshAdapter(Arc::clone(&self.ssh))),
                keep_awake: KeepAwake::with_backend(Box::new(power)),
                secrets: self.secrets(),
                store,
                mail,
                pair_reader: Some(self.a.lock().unwrap().pair_reader()),
                key: self.a_key.clone(),
                data_root: self.dir.path().to_path_buf(),
                results_base: Some(self.results.path().to_path_buf()),
                timing: timing(),
                tunnel_limits: TunnelLimits {
                    grace: Duration::from_secs(1),
                    recheck_after: Duration::from_millis(50),
                    ..TunnelLimits::default()
                },
                timers: self.opts.timers.clone(),
            },
            tx,
        );
        host.set_relay(Some(RelayInfo {
            relay_url: self.relay.ws_url(),
            stream_url: self.stream_url.clone(),
            options: Options::default(),
        }));
        self.host = Some(host);
    }

    /// The relay is unknown to the host, and the host has taken that in: a
    /// message to the actor is answered only after the ones sent before it,
    /// so a step that runs on its own tick cannot see a request with the
    /// old relay still set.
    async fn no_relay(&self) {
        self.host().set_relay(None);
        let _ = self.host().destroy_sandbox("no-such-attempt").await;
    }

    fn host(&self) -> &Mode3Host {
        self.host.as_ref().unwrap()
    }

    fn relay_info(&self) -> RelayInfo {
        RelayInfo {
            relay_url: self.relay.ws_url(),
            stream_url: self.stream_url.clone(),
            options: Options::default(),
        }
    }

    /// The store A and the host share.
    fn store(&self) -> Arc<batonly_client::store::Store> {
        self.with_a(|a| a.shared_store())
    }

    /// B asks for the sandbox while A's app is stopped: the request waits
    /// in the inbox for the next start.
    fn request_while_stopped(&mut self, task_id: &str) {
        self.host = None;
        let mut a = self.a.lock().unwrap();
        self.b.request_tunnel(&mut a, task_id);
    }

    fn waiting_requests(&self) -> usize {
        self.with_a(|a| record::requests(a.store()).unwrap().len())
    }

    /// The peer file of B: what a pair's standing is read from.
    fn peer_file(&self) -> std::path::PathBuf {
        self.dir
            .path()
            .join("peers")
            .join(format!("{}.json", self.b.id()))
    }

    fn with_a<R>(&self, f: impl FnOnce(&mut Requester) -> R) -> R {
        f(&mut self.a.lock().unwrap())
    }

    fn records(&self) -> Vec<AttemptRecord> {
        self.with_a(|a| record::all(a.store()).unwrap().list)
    }

    fn record_of(&self, task_id: &str) -> Option<AttemptRecord> {
        self.records()
            .into_iter()
            .rev()
            .find(|r| r.task_id == task_id)
    }

    fn state_of(&self, task_id: &str) -> Option<AttemptState> {
        self.record_of(task_id).map(|r| r.state)
    }

    /// Sends a Mode 3 task and has B accept it as `task_id` (working).
    async fn task(&mut self, task_id: &str) -> String {
        let req = SendTask {
            text: "do the thing".into(),
            agent_id: Some("research".into()),
            mode: Some(3),
            caps: Caps {
                spend_usd: Some("1.00".parse().unwrap()),
                ..Caps::default()
            },
            mode3: Some(Mode3Send {
                keep_s: Some(self.opts.keep_s),
                battery_ok: true,
                ..Mode3Send::default()
            }),
            ..SendTask::default()
        };
        let peer = self.b.id();
        let task = {
            let mut a = self.a.lock().unwrap();
            a.send_task_minting(&peer, &req).await.unwrap()
        };
        self.accept(task_id);
        task.local_id
    }

    fn accept(&mut self, task_id: &str) {
        let mut a = self.a.lock().unwrap();
        let from_a = self.b.take_from_a(&a);
        self.b.accept_send(&mut a, &from_a, task_id);
        self.b
            .status(&mut a, task_id, "TASK_STATE_WORKING", json!({}));
    }

    /// B asks for the sandbox.
    fn request(&mut self, task_id: &str) {
        let mut a = self.a.lock().unwrap();
        self.b.request_tunnel(&mut a, task_id);
        drop(a);
        self.host().poke();
    }

    /// B asks for the sandbox while A's host is stopped: the row is
    /// committed and waits.
    fn request_without_host(&mut self, task_id: &str) {
        let mut a = self.a.lock().unwrap();
        self.b.request_tunnel(&mut a, task_id);
    }

    /// What A queued for B since the last look.
    fn from_a(&mut self) -> Vec<FromA> {
        let a = self.a.lock().unwrap();
        self.b.take_from_a(&a)
    }

    /// Waits for A's offer for `task_id`, checked as B checks it.
    async fn offer(&mut self, task_id: &str) -> (TunnelOffer, Vec<FromA>) {
        note_wait("A's offer");
        let mut seen: Vec<FromA> = Vec::new();
        let start = tokio::time::Instant::now();
        loop {
            seen.extend(self.from_a());
            if seen.iter().any(|e| e.is("tunnel.offer")) {
                break;
            }
            assert!(start.elapsed() < T, "no offer");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let offer = self.b.check_offer(&seen, task_id, 48 * 3600);
        (offer, seen)
    }

    /// B attaches `conn` and echoes a few bytes.
    async fn attach(&mut self, offer: &TunnelOffer, conn: u32) -> StreamConn {
        note_wait("B's stream attach");
        let cfg = self.b.stream_config(
            offer,
            &self.relay.ws_url(),
            &self.stream_url,
            conn,
            timing(),
        );
        let mut s = match tokio::time::timeout(T, StreamConn::connect(cfg))
            .await
            .unwrap()
        {
            Ok(s) => s,
            Err(e) => {
                // Let A's logging of what its end saw come out first.
                tokio::time::sleep(Duration::from_millis(500)).await;
                panic!("B's connection {conn} failed: {e}");
            }
        };
        s.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        tokio::time::timeout(T, s.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"ping");
        s
    }

    fn status(&mut self, task_id: &str, state: &str) {
        let mut a = self.a.lock().unwrap();
        self.b.status(&mut a, task_id, state, json!({}));
        drop(a);
        if let Some(h) = &self.host {
            h.poke();
        }
    }

    /// A's app stops and starts again (the old host's tunnel ends are given
    /// a moment to go before the new one's wait on the relay).
    async fn restart(&mut self) {
        self.host = None;
        tokio::time::sleep(Duration::from_millis(2500)).await;
        self.start_host();
    }

    /// The model keys of the tasks that ended are settled and deleted, so a
    /// resubmission may mint a new one.
    async fn settle_keys(&self) {
        for _ in 0..6 {
            let a_arc = Arc::clone(&self.a);
            a_arc.lock().unwrap().service_credentials().await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    fn sandbox_names(&self) -> Vec<String> {
        self.provider.names()
    }

    /// Every file under A's data directory and the results folder, as bytes
    /// (the store and its write-ahead log included).
    fn everything_stored(&self) -> Vec<(String, Vec<u8>)> {
        // Whatever can't be listed or read can't be cleared: the scan
        // fails rather than skip it. Only an entry that went between the
        // listing and the read (a temporary file, a journal) is passed.
        fn walk(dir: &std::path::Path, out: &mut Vec<(String, Vec<u8>)>) {
            let gone = |e: &std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
            let list = std::fs::read_dir(dir)
                .unwrap_or_else(|e| panic!("can't list {} for the scan: {e}", dir.display()));
            for e in list {
                let e =
                    e.unwrap_or_else(|e| panic!("can't list {} for the scan: {e}", dir.display()));
                let p = e.path();
                let kind = match e.file_type() {
                    Ok(k) => k,
                    Err(e) if gone(&e) => continue,
                    Err(e) => panic!("can't tell what {} is for the scan: {e}", p.display()),
                };
                if kind.is_dir() {
                    walk(&p, out);
                } else {
                    match std::fs::read(&p) {
                        Ok(b) => out.push((p.display().to_string(), b)),
                        Err(e) if gone(&e) => {}
                        Err(e) => panic!("can't read {} for the scan: {e}", p.display()),
                    }
                }
            }
        }
        let mut out = Vec::new();
        walk(self.dir.path(), &mut out);
        walk(self.results.path(), &mut out);
        out
    }
}

/// A host event of the kind, if one is waiting.
fn drain(rig: &mut Rig) -> Vec<Mode3Event> {
    let mut v = Vec::new();
    while let Ok(e) = rig.events.try_recv() {
        v.push(e);
    }
    v
}

fn closes(from_a: &[FromA], task_id: &str) -> Vec<batonly_core::mode3::TunnelClose> {
    from_a
        .iter()
        .filter(|e| e.is("tunnel.close") && e.body.get("task_id") == Some(&json!(task_id)))
        .map(|e| serde_json::from_value(serde_json::Value::Object(e.body.clone())).unwrap())
        .collect()
}

// ---------- the happy path ----------

/// A request, a sandbox, an offer B accepts, the stream, the keep-awake
/// while `WORKING`, copy-out into the results folder, B's terminal event
/// and close, and a destroyed sandbox with nothing left behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_attempt_from_request_to_destroyed() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let local = rig.task("b1").await;
    rig.request("b1");
    let (offer, _) = rig.offer("b1").await;
    let name = rig.record_of("b1").unwrap().sandbox;
    assert_eq!(rig.sandbox_names(), vec![name.clone()]);
    // B's key is the only one authorised, and the offer's end is the
    // sandbox's.
    assert_eq!(rig.ssh.keys(), vec![rig.b.client_key("b1")]);
    assert_eq!(offer.host_key.to_b64u(), support::fake_sandbox::HOST_KEY);

    // B attaches; the task is WORKING, so the computer stays awake.
    let s = rig.attach(&offer, 0).await;
    until("serving", || {
        rig.state_of("b1") == Some(AttemptState::Serving)
    })
    .await;
    until("the keep-awake held", || rig.host().awake_held() == 1).await;
    assert_eq!(rig.power.0.load(Ordering::SeqCst), 1);
    // Between turns the hold is let go, and taken again on the next.
    rig.status("b1", "TASK_STATE_INPUT_REQUIRED");
    until("released between turns", || rig.host().awake_held() == 0).await;
    assert_eq!(rig.power.0.load(Ordering::SeqCst), 0);
    rig.status("b1", "TASK_STATE_WORKING");
    until("held again", || rig.host().awake_held() == 1).await;

    // The guest writes its result.
    assert!(
        rig.provider
            .put_output(&name, "report/summary.md", b"# done")
    );
    {
        let mut a = rig.a.lock().unwrap();
        rig.b.end_task(
            &mut a,
            "b1",
            "TASK_STATE_COMPLETED",
            &json!({}),
            (Some(&offer.tunnel_id), CloseReason::TaskEnded, None),
        );
    }
    rig.host().poke();
    until("destroyed", || {
        rig.state_of("b1") == Some(AttemptState::Destroyed)
    })
    .await;
    let r = rig.record_of("b1").unwrap();
    assert!(r.teardown_done && r.copied);
    // The result is in the task's results folder, under `outputs/`.
    let out = r.outputs.unwrap();
    assert_eq!(out.files.len(), 1, "{out:?}");
    let dir = std::path::PathBuf::from(out.dir.unwrap());
    assert!(dir.starts_with(rig.results.path()), "{dir:?}");
    assert_eq!(
        std::fs::read(dir.join(&out.files[0].name)).unwrap(),
        b"# done"
    );
    // Nothing is left: no sandbox, no authorised key, no secret, no hold.
    assert!(rig.sandbox_names().is_empty());
    assert!(rig.ssh.keys().is_empty());
    assert!(rig.secrets().get(&r.tunnel_id).unwrap().is_none());
    until("the hold released", || rig.host().awake_held() == 0).await;
    assert_eq!(rig.power.0.load(Ordering::SeqCst), 0);
    // B closed first: A sent nothing of its own.
    assert!(closes(&rig.from_a(), "b1").is_empty());
    drop(s);
    let _ = local;
}

/// `stream_secret` is in no row, file, write-ahead log or outbox note A
/// keeps, in no encoding, through a whole attempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_secret_is_never_stored_by_a() {
    use base64::Engine as _;
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (offer, _) = rig.offer("b1").await;
    let name = rig.record_of("b1").unwrap().sandbox;
    let tunnel = rig.record_of("b1").unwrap().tunnel_id;
    let bytes = *offer.stream_secret.as_bytes();
    let hex = bytes.iter().fold(String::new(), |mut h, b| {
        use std::fmt::Write as _;
        let _ = write!(h, "{b:02x}");
        h
    });
    let forms: Vec<Vec<u8>> = vec![
        bytes.to_vec(),
        hex.to_uppercase().into_bytes(),
        hex.into_bytes(),
        base64::engine::general_purpose::STANDARD
            .encode(bytes)
            .into_bytes(),
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(bytes)
            .into_bytes(),
        base64::engine::general_purpose::URL_SAFE
            .encode(bytes)
            .into_bytes(),
        format!("{:?}", bytes.to_vec()).into_bytes(),
    ];
    // The scan looks at something: the database file is there and not empty.
    let stored = rig.everything_stored();
    assert!(
        stored
            .iter()
            .any(|(p, b)| p.contains("sqlite") && !b.is_empty()),
        "no database file seen"
    );
    // While the attempt is live the secret is in the key store only (a
    // file there, by name), nowhere else.
    let s = rig.attach(&offer, 0).await;
    let key_store_entry = format!("m3ss-{tunnel}");
    let stored = rig.everything_stored();
    // The scan reaches what it must clear: the write-ahead log with what
    // was written since the last checkpoint, and the key store, where it
    // finds the secret under its entry (so it would find it elsewhere).
    assert!(
        stored
            .iter()
            .any(|(p, b)| p.ends_with("-wal") && !b.is_empty()),
        "no write-ahead log with content seen"
    );
    let keys_dir = rig.dir.path().join("keys").display().to_string();
    let in_key_store: Vec<&(String, Vec<u8>)> = stored
        .iter()
        .filter(|(p, _)| p.starts_with(&keys_dir))
        .collect();
    assert!(in_key_store.len() > 1, "the key store was not scanned");
    assert!(
        in_key_store
            .iter()
            .any(|(p, b)| p.contains(&key_store_entry) && b.as_slice() == bytes.as_slice()),
        "the scan did not find the secret under its key store entry"
    );
    for (path, content) in stored {
        if path.starts_with(&keys_dir) && path.contains(&key_store_entry) {
            continue;
        }
        for f in &forms {
            assert!(
                !content.windows(f.len()).any(|w| w == f.as_slice()),
                "the secret is in {path}"
            );
        }
    }
    // The outbox note of the offer says only what it is.
    let texts: Vec<String> = rig.with_a(|a| {
        a.store()
            .meta_prefixed(batonly_client::store::OUTBOX_NOTE)
            .unwrap()
            .into_iter()
            .map(|(_, v)| v)
            .collect()
    });
    assert!(texts.iter().any(|t| t.contains("tunnel.offer")));
    // End it, and the entry goes too.
    rig.provider.put_output(&name, "x.txt", b"x");
    rig.status("b1", "TASK_STATE_COMPLETED");
    until("destroyed", || {
        rig.state_of("b1") == Some(AttemptState::Destroyed)
    })
    .await;
    let after = rig.everything_stored();
    assert!(
        after.iter().any(|(p, _)| p.starts_with(&keys_dir)),
        "the key store was not scanned"
    );
    for (path, content) in after {
        assert!(
            !path.contains(&key_store_entry),
            "the entry is still there: {path}"
        );
        for f in &forms {
            assert!(
                !content.windows(f.len()).any(|w| w == f.as_slice()),
                "the secret is still in {path}"
            );
        }
    }
    drop(s);
}

/// The scan itself fails on what it can't read: a file it can't open is not
/// passed over.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_scan_fails_on_a_file_it_cant_read() {
    use std::os::unix::fs::PermissionsExt as _;
    let Some(rig) = Rig::new().await else {
        return;
    };
    let hidden = rig.dir.path().join("unreadable-for-the-scan");
    std::fs::write(&hidden, b"x").unwrap();
    std::fs::set_permissions(&hidden, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(&hidden).is_ok() {
        // Running as a user no permission stops (root): nothing to show.
        return;
    }
    let scan = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| rig.everything_stored()));
    std::fs::set_permissions(&hidden, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(scan.is_err(), "an unreadable file was passed over");
    assert!(
        rig.everything_stored()
            .iter()
            .any(|(p, _)| p.ends_with("unreadable-for-the-scan"))
    );
}

// ---------- keep-awake on every end path ----------

/// The hold the task's turn took is let go however the attempt ends: the
/// sandbox lost, B's close with no terminal event after it (a sequence
/// gap), and a withdrawal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hold_is_let_go_on_every_end_path() {
    for how in ["sandbox_lost", "b_closes_first", "withdrawn"] {
        let Some(mut rig) = Rig::new().await else {
            return;
        };
        rig.task("b1").await;
        rig.request("b1");
        let (offer, _) = rig.offer("b1").await;
        let name = rig.record_of("b1").unwrap().sandbox;
        let _s = rig.attach(&offer, 0).await;
        until("held", || rig.host().awake_held() == 1).await;
        assert_eq!(rig.power.0.load(Ordering::SeqCst), 1, "{how}");
        match how {
            "sandbox_lost" => rig.provider.crash(&name),
            "b_closes_first" => {
                let mut a = rig.a.lock().unwrap();
                // B's close, the terminal event lost on the way.
                rig.b.close_raw(
                    &mut a,
                    "b1",
                    Some(&offer.tunnel_id),
                    CloseReason::Unreachable,
                    None,
                );
            }
            _ => {
                let peer = rig.b.id();
                rig.with_a(|a| a.unmark_own_device(&peer).unwrap());
                rig.host().withdraw(&peer);
            }
        }
        rig.host().poke();
        until("over", || {
            rig.record_of("b1")
                .is_some_and(|r| r.state.is_final() && r.teardown_done)
                || rig.state_of("b1") == Some(AttemptState::Kept)
        })
        .await;
        assert_eq!(rig.host().awake_held(), 0, "{how}");
        assert_eq!(rig.power.0.load(Ordering::SeqCst), 0, "{how}");
        // An end of A's own is told to B; B's own is not answered.
        let sent = rig.from_a();
        match how {
            "sandbox_lost" => {
                let c = ScriptedB::check_close_from_a(&sent, "b1");
                assert_eq!(c.reason, CloseReason::SandboxLost);
                assert_eq!(c.tunnel_id.as_ref(), Some(&offer.tunnel_id));
            }
            "withdrawn" => {
                assert_eq!(
                    ScriptedB::check_close_from_a(&sent, "b1").reason,
                    CloseReason::TaskEnded
                );
            }
            _ => assert!(closes(&sent, "b1").is_empty()),
        }
    }
}

// ---------- the offer, once ----------

/// A repeated request gets the same offer again (same tunnel, secret, host
/// key and end), and a second sandbox is never made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_repeated_request_is_answered_with_the_same_offer() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (first, _) = rig.offer("b1").await;
    {
        let mut a = rig.a.lock().unwrap();
        rig.b.request_tunnel_again(&mut a, "b1");
    }
    rig.host().poke();
    let mut again = Vec::new();
    until("the offer again", || {
        again.extend(rig.from_a());
        again.iter().any(|e| e.is("tunnel.offer"))
    })
    .await;
    ScriptedB::check_repeat_offer(&again, "b1", &first);
    assert_eq!(rig.sandbox_names().len(), 1);
    assert_eq!(rig.provider.creates.load(Ordering::SeqCst), 1);
}

/// A request from a task that has ended is refused with `task_ended`, and
/// nothing is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_for_an_ended_task_makes_nothing() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.status("b1", "TASK_STATE_COMPLETED");
    {
        // B's script never asks for an ended task; this request is made
        // by hand, as a late or replayed one would be.
        let mut a = rig.a.lock().unwrap();
        rig.b.send(
            &mut a,
            "tunnel.request",
            json!({"task_id": "b1",
                   "client_key": "U1TDw55SP0x13ArCbIsZAvRHsG878VBGHDp-nHErxX4"}),
        );
    }
    rig.host().poke();
    tokio::time::sleep(QUIET).await;
    assert!(rig.sandbox_names().is_empty());
    let sent = rig.from_a();
    let c = closes(&sent, "b1");
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].reason, CloseReason::TaskEnded);
    assert!(rig.records().is_empty());
}

// ---------- failures before an offer ----------

async fn fails_with(code: &str, script: impl FnOnce(&Rig)) {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    script(&rig);
    rig.task("b1").await;
    rig.request("b1");
    let mut seen: Vec<FromA> = Vec::new();
    until("the close", || {
        seen.extend(rig.from_a());
        !closes(&seen, "b1").is_empty()
    })
    .await;
    let c = ScriptedB::check_close_from_a(&seen, "b1");
    assert_eq!(c.reason, CloseReason::Error);
    assert_eq!(c.detail.as_deref(), Some(code));
    assert!(c.tunnel_id.is_none(), "no offer was made");
    assert!(!seen.iter().any(|e| e.is("tunnel.offer")));
    until("failed and torn down", || {
        rig.record_of("b1")
            .is_some_and(|r| r.state == AttemptState::Failed && r.teardown_done)
    })
    .await;
    assert!(rig.sandbox_names().is_empty());
    assert!(rig.ssh.keys().is_empty());
    // Backend text never reached B.
    for e in &seen {
        let text = serde_json::to_string(&e.body).unwrap();
        assert!(!text.contains("sandbox backend"), "{text}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_pull_closes_with_pull_failed() {
    fails_with("pull_failed", |r| {
        *r.provider.fail_pull.lock().unwrap() = Some(SandboxError::Backend {
            op: "pull",
            detail: "registry said no".into(),
        });
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_image_over_its_limit_closes_with_image_too_large() {
    fails_with("image_too_large", |r| {
        *r.provider.fail_pull.lock().unwrap() =
            Some(SandboxError::Policy("image is over its limit".into()));
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_create_closes_with_backend_error() {
    fails_with("backend_error", |r| {
        *r.provider.fail_create.lock().unwrap() = Some(SandboxError::Timeout { op: "create" });
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_disk_closes_with_disk_full() {
    fails_with("disk_full", |r| {
        *r.provider.fail_create.lock().unwrap() =
            Some(SandboxError::Io(std::io::Error::from_raw_os_error(28)));
    })
    .await;
}

// ---------- no attach, B gives up ----------

/// B never attaches: the sandbox is destroyed when the offer's life ends,
/// and B is told `error no_attach`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_attach_within_the_offer_destroys_the_sandbox() {
    let Some(mut rig) = Rig::with(Opts {
        timers: HostTimers {
            offer_ttl: Duration::from_millis(400),
            ..fast()
        },
        keep_s: 3600,
    })
    .await
    else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (_offer, mut seen) = rig.offer("b1").await;
    until("destroyed", || {
        rig.state_of("b1") == Some(AttemptState::Destroyed)
    })
    .await;
    seen.extend(rig.from_a());
    let c = ScriptedB::check_close_from_a(&seen, "b1");
    assert_eq!(c.reason, CloseReason::Error);
    assert_eq!(c.detail.as_deref(), Some("no_attach"));
    assert!(rig.sandbox_names().is_empty());
    assert!(rig.ssh.keys().is_empty());
}

/// B's `start_timeout` before the sandbox is made ends the attempt without
/// one (and without a close of A's).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_timeout_before_the_offer_ends_the_attempt() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    // The pull never finishes, so B's window ends first.
    let (gate, rx) = tokio::sync::watch::channel(false);
    *rig.provider.pull_gate.lock().unwrap() = Some(rx);
    rig.request("b1");
    until("preparing", || {
        rig.state_of("b1") == Some(AttemptState::Preparing)
    })
    .await;
    {
        let mut a = rig.a.lock().unwrap();
        rig.b.end_task(
            &mut a,
            "b1",
            "TASK_STATE_FAILED",
            &json!({"reason": "sandbox_unavailable", "resubmittable": true,
                    "side_effects_possible": false}),
            (None, CloseReason::StartTimeout, None),
        );
    }
    rig.host().poke();
    until("over", || {
        rig.record_of("b1")
            .is_some_and(|r| r.state.is_final() && r.teardown_done)
    })
    .await;
    assert!(rig.sandbox_names().is_empty());
    assert!(!rig.from_a().iter().any(|e| e.is("tunnel.offer")));
    drop(gate);
}

// ---------- slots ----------

/// `max_sandboxes` is 2: a third request waits, and is served when a slot
/// frees.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_third_sandbox_waits_for_a_slot() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    for t in ["b1", "b2", "b3"] {
        rig.task(t).await;
        rig.request(t);
    }
    until("two offers", || {
        ["b1", "b2", "b3"]
            .iter()
            .filter(|t| {
                rig.state_of(t)
                    .is_some_and(|s| matches!(s, AttemptState::Offered | AttemptState::Serving))
            })
            .count()
            == 2
    })
    .await;
    tokio::time::sleep(QUIET).await;
    let waiting: Vec<_> = ["b1", "b2", "b3"]
        .into_iter()
        .filter(|t| rig.state_of(t) == Some(AttemptState::Requested))
        .collect();
    assert_eq!(waiting.len(), 1, "one waits");
    assert_eq!(rig.sandbox_names().len(), 2);
    // One ends: the waiting one goes ahead.
    let live = ["b1", "b2", "b3"]
        .into_iter()
        .find(|t| rig.state_of(t) == Some(AttemptState::Offered))
        .unwrap();
    rig.status(live, "TASK_STATE_COMPLETED");
    until("the third is offered", || {
        rig.state_of(waiting[0]) == Some(AttemptState::Offered)
    })
    .await;
}

/// Two kept sandboxes hold both slots of `rig` (tasks `b1` and `b2`).
async fn two_kept(rig: &mut Rig) {
    for t in ["b1", "b2"] {
        rig.task(t).await;
        rig.request(t);
        let (offer, _) = rig.offer(t).await;
        let _s = rig.attach(&offer, 0).await;
        {
            let mut a = rig.a.lock().unwrap();
            rig.b.detach_timeout(&mut a, t, &offer.tunnel_id);
        }
        rig.host().poke();
        until("kept", || rig.state_of(t) == Some(AttemptState::Kept)).await;
    }
}

/// The Mode 3 view of the task B knows as `task_id`, as the app reads it.
fn mode3_view(rig: &Rig, task_id: &str) -> Option<batonly_client::mode3::view::TaskMode3> {
    let local = rig.record_of(task_id)?.local_id;
    rig.with_a(|a| {
        let t = a.store().task(&local).unwrap()?;
        batonly_client::mode3::view::TaskMode3::of(a.store(), &t)
    })
}

/// #761: a request that finds every slot taken says so: the task's view
/// is `waiting_for_slot` with the tasks whose sandboxes hold the slots
/// (kept ones marked, with their `keep_until`), and the app is told once.
/// Nothing kept is destroyed for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wait_for_a_slot_names_its_holders() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    two_kept(&mut rig).await;
    let held: Vec<String> = {
        let mut v: Vec<String> = ["b1", "b2"]
            .iter()
            .map(|t| rig.record_of(t).unwrap().local_id)
            .collect();
        v.sort();
        v
    };
    drain(&mut rig);
    let local = rig.task("b3").await;
    rig.request("b3");
    until("the wait is written", || {
        rig.record_of("b3").is_some_and(|r| r.slot_wait.is_some())
    })
    .await;
    tokio::time::sleep(QUIET).await;
    let s = mode3_view(&rig, "b3").unwrap().sandbox.unwrap();
    assert_eq!(s.state, "waiting_for_slot");
    assert!(s.slot_wait_until.is_some());
    assert_eq!(
        s.slot_holders
            .iter()
            .map(|h| h.local_id.clone())
            .collect::<Vec<_>>(),
        held
    );
    for h in &s.slot_holders {
        assert!(h.state == "kept" && h.keep_until.is_some(), "{h:?}");
    }
    // Told once, however many steps the wait takes.
    let told = drain(&mut rig)
        .into_iter()
        .filter(|e| {
            *e == Mode3Event::Notice {
                kind: "mode3_waiting_for_slot",
                local_id: local.clone(),
            }
        })
        .count();
    assert_eq!(told, 1);
    // The kept sandboxes are still there, and still kept.
    assert_eq!(rig.state_of("b3"), Some(AttemptState::Requested));
    assert_eq!(rig.sandbox_names().len(), 2);
    for t in ["b1", "b2"] {
        assert_eq!(rig.state_of(t), Some(AttemptState::Kept));
    }
}

/// #761: the wait for a slot ends: after `slot_wait` the attempt fails,
/// B is told `error no_sandbox_slot`, the view says
/// `mode3_no_sandbox_slot`, and the kept sandboxes are untouched. A
/// restart of the host during the wait keeps its end where it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wait_for_a_slot_ends_with_its_code_at_the_deadline() {
    let Some(mut rig) = Rig::with(Opts {
        timers: HostTimers {
            slot_wait: Duration::from_secs(12),
            ..fast()
        },
        keep_s: 3600,
    })
    .await
    else {
        return;
    };
    two_kept(&mut rig).await;
    rig.from_a();
    rig.task("b3").await;
    rig.request("b3");
    until("the wait is written", || {
        rig.record_of("b3").is_some_and(|r| r.slot_wait.is_some())
    })
    .await;
    let ends = rig.record_of("b3").unwrap().slot_wait.unwrap().until;
    rig.restart().await;
    tokio::time::sleep(QUIET).await;
    let after = rig.record_of("b3").unwrap();
    assert_eq!(after.state, AttemptState::Requested);
    assert_eq!(after.slot_wait.map(|w| w.until), Some(ends.clone()));
    assert_eq!(
        mode3_view(&rig, "b3")
            .unwrap()
            .sandbox
            .unwrap()
            .slot_wait_until,
        Some(ends)
    );
    let mut seen: Vec<FromA> = Vec::new();
    until("the close", || {
        seen.extend(rig.from_a());
        !closes(&seen, "b3").is_empty()
    })
    .await;
    let c = ScriptedB::check_close_from_a(&seen, "b3");
    assert_eq!(c.reason, CloseReason::Error);
    assert_eq!(c.detail.as_deref(), Some("no_sandbox_slot"));
    assert!(c.tunnel_id.is_none(), "no offer was made");
    assert!(!seen.iter().any(|e| e.is("tunnel.offer")));
    until("failed and torn down", || {
        rig.record_of("b3")
            .is_some_and(|r| r.state == AttemptState::Failed && r.teardown_done)
    })
    .await;
    let r = rig.record_of("b3").unwrap();
    assert_eq!(r.error_code.as_deref(), Some("no_sandbox_slot"));
    // It waited (and said so) before it gave up; the wait is over.
    assert!(r.slot_wait_told && r.slot_wait.is_none());
    let s = mode3_view(&rig, "b3").unwrap().sandbox.unwrap();
    assert_eq!(s.state, "gone");
    assert_eq!(s.error_code.as_deref(), Some("mode3_no_sandbox_slot"));
    // Nothing kept was destroyed to make room.
    assert_eq!(rig.sandbox_names().len(), 2);
    for t in ["b1", "b2"] {
        assert_eq!(rig.state_of(t), Some(AttemptState::Kept));
    }
}

/// #761: the app is told of the wait once per attempt: not again when the
/// holders change, and not again after a restart of the host.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_wait_for_a_slot_is_told_once_though_its_holders_change() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let mut first = None;
    for t in ["b1", "b2"] {
        rig.task(t).await;
        rig.request(t);
        let (offer, _) = rig.offer(t).await;
        first.get_or_insert(offer);
    }
    drain(&mut rig);
    let local = rig.task("b3").await;
    rig.request("b3");
    let states = |rig: &Rig| {
        let mut v: Vec<String> = rig
            .record_of("b3")
            .and_then(|r| r.slot_wait)
            .map(|w| w.holders.into_iter().map(|h| h.state).collect())
            .unwrap_or_default();
        v.sort();
        v
    };
    until("both in use", || states(&rig) == ["in_use", "in_use"]).await;
    // One of the holders is interrupted and kept: the holders change.
    let offer = first.unwrap();
    let _s = rig.attach(&offer, 0).await;
    {
        let mut a = rig.a.lock().unwrap();
        rig.b.detach_timeout(&mut a, "b1", &offer.tunnel_id);
    }
    rig.host().poke();
    until("one kept", || states(&rig) == ["in_use", "kept"]).await;
    let told = |rig: &mut Rig| {
        drain(rig)
            .into_iter()
            .filter(|e| {
                *e == Mode3Event::Notice {
                    kind: "mode3_waiting_for_slot",
                    local_id: local.clone(),
                }
            })
            .count()
    };
    assert_eq!(told(&mut rig), 1);
    rig.restart().await;
    tokio::time::sleep(QUIET).await;
    assert_eq!(rig.state_of("b3"), Some(AttemptState::Requested));
    assert_eq!(told(&mut rig), 0, "not told again after a restart");
}

/// Review of #768, finding 1: a task that ends while its attempt waits
/// for a slot (B's terminal event, no `tunnel.close`) stops waiting at
/// once, as a withdrawal: no `no_sandbox_slot`, nothing kept destroyed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_task_that_ends_while_it_waits_for_a_slot_stops_waiting() {
    let Some(mut rig) = Rig::with(Opts {
        timers: HostTimers {
            slot_wait: Duration::from_secs(600),
            ..fast()
        },
        keep_s: 3600,
    })
    .await
    else {
        return;
    };
    two_kept(&mut rig).await;
    rig.from_a();
    rig.task("b3").await;
    rig.request("b3");
    until("the wait is shown", || {
        mode3_view(&rig, "b3")
            .and_then(|m| m.sandbox)
            .is_some_and(|s| s.state == "waiting_for_slot")
    })
    .await;
    rig.status("b3", "TASK_STATE_CANCELED");
    until("failed and torn down", || {
        rig.record_of("b3")
            .is_some_and(|r| r.state == AttemptState::Failed && r.teardown_done)
    })
    .await;
    let r = rig.record_of("b3").unwrap();
    assert_eq!(r.end_cause.as_deref(), Some("task_ended"));
    assert_ne!(r.error_code.as_deref(), Some("no_sandbox_slot"));
    assert!(r.slot_wait.is_none());
    let s = mode3_view(&rig, "b3").unwrap().sandbox.unwrap();
    assert_eq!(s.state, "gone");
    assert_eq!(s.error_code, None);
    assert!(s.slot_holders.is_empty() && s.slot_wait_until.is_none());
    let sent = closes(&rig.from_a(), "b3");
    assert!(
        sent.iter()
            .all(|c| c.reason == CloseReason::TaskEnded && c.detail.is_none()),
        "{sent:?}"
    );
    assert_eq!(rig.sandbox_names().len(), 2);
    for t in ["b1", "b2"] {
        assert_eq!(rig.state_of(t), Some(AttemptState::Kept));
    }
}

/// #761: a slot that comes free before the deadline starts the waiting
/// attempt, and its view no longer says it waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slot_freed_before_the_deadline_starts_the_attempt() {
    let Some(mut rig) = Rig::with(Opts {
        timers: HostTimers {
            slot_wait: Duration::from_secs(120),
            ..fast()
        },
        keep_s: 3600,
    })
    .await
    else {
        return;
    };
    for t in ["b1", "b2"] {
        rig.task(t).await;
        rig.request(t);
        rig.offer(t).await;
    }
    rig.task("b3").await;
    rig.request("b3");
    until("the wait is shown", || {
        mode3_view(&rig, "b3")
            .and_then(|m| m.sandbox)
            .is_some_and(|s| s.state == "waiting_for_slot" && s.slot_holders.len() == 2)
    })
    .await;
    let s = mode3_view(&rig, "b3").unwrap().sandbox.unwrap();
    assert!(
        s.slot_holders
            .iter()
            .all(|h| h.state == "in_use" && h.keep_until.is_none()),
        "{s:?}"
    );
    // One of the two ends: the third gets its sandbox and its offer.
    rig.status("b1", "TASK_STATE_COMPLETED");
    until("the third is offered", || {
        rig.state_of("b3") == Some(AttemptState::Offered)
    })
    .await;
    let s = mode3_view(&rig, "b3").unwrap().sandbox.unwrap();
    assert_eq!(s.state, "running");
    assert!(s.slot_holders.is_empty() && s.slot_wait_until.is_none());
    assert_eq!(s.error_code, None);
    assert!(closes(&rig.from_a(), "b3").is_empty());
}

// ---------- withdrawal ----------

/// The mark is withdrawn while a tunnel is served: the tunnel end closes,
/// outputs are copied, the sandbox is destroyed, B is told, the hold is
/// let go and nothing is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn withdrawing_the_mark_mid_serve_tears_the_attempt_down() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (offer, _) = rig.offer("b1").await;
    let name = rig.record_of("b1").unwrap().sandbox;
    let _s = rig.attach(&offer, 0).await;
    until("held", || rig.host().awake_held() == 1).await;
    rig.provider.put_output(&name, "half.txt", b"half");
    let peer = rig.b.id();
    rig.with_a(|a| a.unmark_own_device(&peer).unwrap());
    rig.host().withdraw(&peer);
    until("destroyed", || {
        rig.state_of("b1") == Some(AttemptState::Destroyed)
    })
    .await;
    let r = rig.record_of("b1").unwrap();
    assert!(r.teardown_done && r.copied);
    assert_eq!(r.outputs.as_ref().map(|o| o.files.len()), Some(1));
    assert!(rig.sandbox_names().is_empty());
    assert!(rig.ssh.keys().is_empty());
    assert_eq!(rig.host().awake_held(), 0);
    let c = ScriptedB::check_close_from_a(&rig.from_a(), "b1");
    assert_eq!(c.reason, CloseReason::TaskEnded);
}

/// A new stream connection after the mark was withdrawn is refused by the
/// attach gate, and the attempt ends as a withdrawal without waiting for a
/// poke.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attach_after_the_withdrawal_is_refused_and_ends_the_attempt() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (offer, _) = rig.offer("b1").await;
    let _s0 = rig.attach(&offer, 0).await;
    let peer = rig.b.id();
    rig.with_a(|a| a.unmark_own_device(&peer).unwrap());
    // B's master reconnects as conn 1: refused at the gate.
    let cfg = rig
        .b
        .stream_config(&offer, &rig.relay.ws_url(), &rig.stream_url, 1, timing());
    let _ = tokio::time::timeout(Duration::from_secs(5), StreamConn::connect(cfg)).await;
    until("destroyed", || {
        rig.state_of("b1") == Some(AttemptState::Destroyed)
    })
    .await;
    assert!(rig.sandbox_names().is_empty());
}

/// A restart with a pair that is no longer held: nothing is resumed; the
/// attempt is torn down.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_with_an_unheld_pair_withdraws_instead_of_resuming() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (offer, _) = rig.offer("b1").await;
    let _s = rig.attach(&offer, 0).await;
    until("serving", || {
        rig.state_of("b1") == Some(AttemptState::Serving)
    })
    .await;
    // A's app stops; the mark is withdrawn by the CLI meanwhile.
    rig.host = None;
    let peer = rig.b.id();
    rig.with_a(|a| a.unmark_own_device(&peer).unwrap());
    rig.restart().await;
    until("destroyed", || {
        rig.state_of("b1") == Some(AttemptState::Destroyed)
    })
    .await;
    assert!(rig.sandbox_names().is_empty());
    assert!(rig.ssh.keys().is_empty());
}

/// A restart with a pair file that can't be read: its key is not authorised
/// (the pair is not known to be held), and nothing is ended for it (it is not
/// known to be withdrawn).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_with_an_unreadable_pair_authorises_nothing_and_ends_nothing() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (offer, _) = rig.offer("b1").await;
    let _s = rig.attach(&offer, 0).await;
    until("serving", || {
        rig.state_of("b1") == Some(AttemptState::Serving)
    })
    .await;
    rig.host = None;
    let file = rig
        .dir
        .path()
        .join("peers")
        .join(format!("{}.json", rig.b.id()));
    let good = std::fs::read(&file).unwrap();
    std::fs::write(&file, b"not json").unwrap();
    rig.restart().await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(rig.ssh.keys().is_empty(), "not authorised on a guess");
    assert_eq!(rig.state_of("b1"), Some(AttemptState::Serving));
    assert_eq!(rig.sandbox_names().len(), 1, "nothing destroyed");
    // Readable again: the key comes back.
    std::fs::write(&file, good).unwrap();
    until("authorised again", || {
        rig.ssh.keys() == vec![rig.b.client_key("b1")]
    })
    .await;
}

/// An offer the requester did not queue (no answer in time) is queued again
/// by a later step, without B asking again (N1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_offer_not_queued_is_queued_again_by_a_later_step() {
    let Some(mut rig) = Rig::with(Opts {
        timers: HostTimers {
            retry_after: Duration::from_millis(200),
            ..fast()
        },
        keep_s: 3600,
    })
    .await
    else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (_offer, _) = rig.offer("b1").await;
    let tid = rig.record_of("b1").unwrap().tunnel_id;
    // The flag is written just after the envelope is queued.
    until("flag set", || {
        rig.record_of("b1").is_some_and(|r| r.offer_queued)
    })
    .await;
    // As if that offer's queuing had got no answer.
    rig.with_a(|a| {
        record::update(a.store(), &tid, |x| {
            x.offer_queued = false;
            true
        })
        .unwrap();
    });
    rig.host().poke();
    let mut sent = Vec::new();
    until("queued again", || {
        sent.extend(rig.from_a());
        sent.iter().any(|e| e.is("tunnel.offer"))
    })
    .await;
    until("flag set", || {
        rig.record_of("b1").is_some_and(|r| r.offer_queued)
    })
    .await;
}

/// A close an attempt owes (it ended for A's own reason and none was
/// queued) is asked again by the steps, with the reason it has (N1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_owed_close_is_queued_by_a_later_step() {
    let Some(mut rig) = Rig::with(Opts {
        timers: HostTimers {
            retry_after: Duration::from_millis(200),
            ..fast()
        },
        keep_s: 3600,
    })
    .await
    else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (offer, _) = rig.offer("b1").await;
    let _s = rig.attach(&offer, 0).await;
    let (gate, rx) = tokio::sync::watch::channel(false);
    *rig.provider.list_gate.lock().unwrap() = Some(rx);
    rig.status("b1", "TASK_STATE_COMPLETED");
    until("ending", || {
        rig.state_of("b1") == Some(AttemptState::Ending)
    })
    .await;
    let tid = rig.record_of("b1").unwrap().tunnel_id;
    rig.with_a(|a| {
        record::update(a.store(), &tid, |x| {
            x.end_cause = Some("error".into());
            x.error_code = Some("deadline".into());
            x.close_sent = false;
            true
        })
        .unwrap();
    });
    rig.host().poke();
    let mut sent = Vec::new();
    until("the close", || {
        sent.extend(rig.from_a());
        !closes(&sent, "b1").is_empty()
    })
    .await;
    let c = ScriptedB::check_close_from_a(&sent, "b1");
    assert_eq!(c.reason, CloseReason::Error);
    let _ = gate.send(true);
}

/// What only the worker knows (a flag recorded in the store alone) ends a
/// served attempt although the pair file on disk still reads held (N3: the
/// production wiring reads the disk and asks the worker too).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_workers_stricter_reading_ends_a_served_attempt() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (offer, _) = rig.offer("b1").await;
    let _s = rig.attach(&offer, 0).await;
    until("serving", || {
        rig.state_of("b1") == Some(AttemptState::Serving)
    })
    .await;
    let peer = rig.b.id();
    // A flag this process holds in memory only: the disk reader can't see it.
    rig.with_a(|a| a.flag_unrecorded_in_memory_only(&peer));
    rig.host().poke();
    until("withdrawn", || {
        rig.record_of("b1")
            .is_some_and(|r| r.state.is_final() || r.state == AttemptState::Ending)
    })
    .await;
}

/// A close that failed once is sent again with the cause it already had
/// (not `task_ended`), and the cause is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cause_set_earlier_is_kept_on_a_retried_close() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (offer, _) = rig.offer("b1").await;
    let _s = rig.attach(&offer, 0).await;
    let (gate, rx) = tokio::sync::watch::channel(false);
    *rig.provider.list_gate.lock().unwrap() = Some(rx);
    rig.status("b1", "TASK_STATE_COMPLETED");
    until("ending", || {
        rig.state_of("b1") == Some(AttemptState::Ending)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    // The attempt had ended for a lost sandbox and its close did not go.
    let tid = rig.record_of("b1").unwrap().tunnel_id;
    rig.with_a(|a| {
        record::update(a.store(), &tid, |x| {
            x.end_cause = Some("sandbox_lost".into());
            x.close_sent = false;
            true
        })
        .unwrap();
    });
    let peer = rig.b.id();
    rig.with_a(|a| a.unmark_own_device(&peer).unwrap());
    rig.host().withdraw(&peer);
    let mut sent = Vec::new();
    until("A tells B", || {
        sent.extend(rig.from_a());
        !closes(&sent, "b1").is_empty()
    })
    .await;
    assert_eq!(
        ScriptedB::check_close_from_a(&sent, "b1").reason,
        CloseReason::SandboxLost
    );
    assert_eq!(
        rig.record_of("b1").unwrap().end_cause.as_deref(),
        Some("sandbox_lost")
    );
    let _ = gate.send(true);
}

/// B closed first: a withdrawal while the attempt ends sends nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawal_after_bs_own_close_sends_nothing() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (offer, _) = rig.offer("b1").await;
    let _s = rig.attach(&offer, 0).await;
    let (gate, rx) = tokio::sync::watch::channel(false);
    *rig.provider.list_gate.lock().unwrap() = Some(rx);
    {
        let mut a = rig.a.lock().unwrap();
        rig.b.close_raw(
            &mut a,
            "b1",
            Some(&offer.tunnel_id),
            CloseReason::TaskEnded,
            None,
        );
    }
    rig.host().poke();
    until("ending", || {
        rig.state_of("b1") == Some(AttemptState::Ending)
    })
    .await;
    assert!(rig.record_of("b1").unwrap().closed_by_b_at.is_some());
    // The record as it stands: a withdrawal that changes nothing rewrites
    // nothing (F-1, and P6: B's task_ended cause alone would owe a close here).
    let before = rig.record_of("b1").unwrap().updated_ms;
    let peer = rig.b.id();
    rig.with_a(|a| a.unmark_own_device(&peer).unwrap());
    rig.host().withdraw(&peer);
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(rig.record_of("b1").unwrap().updated_ms, before);
    assert!(closes(&rig.from_a(), "b1").is_empty(), "B knows");
    let _ = gate.send(true);
}

// ---------- restart recovery ----------

/// A restart while serving resumes the tunnel end with `restarted` and the
/// authorised keys written again; B's `conn + 1` is served.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_while_serving_resumes_the_tunnel() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (offer, _) = rig.offer("b1").await;
    let mut s0 = rig.attach(&offer, 0).await;
    until("serving", || {
        rig.state_of("b1") == Some(AttemptState::Serving)
    })
    .await;
    // The restart: keys are written again from the live records.
    rig.restart().await;
    until("keys rewritten", || {
        rig.ssh.keys() == vec![rig.b.client_key("b1")]
    })
    .await;
    // B's connection from before the restart is reset by A's restarted
    // end (mode3.md § 3.3): the end was started again, not forgotten. (That
    // the next connection is then served is the tunnel end's own test,
    // `a_restart_leaves_no_stale_waiter_in_the_way_of_the_next_conn`.)
    let mut buf = [0u8; 1];
    let end = tokio::time::timeout(T, s0.read(&mut buf)).await.unwrap();
    assert!(end.is_err(), "reset, not served: {end:?}");
    assert_eq!(rig.state_of("b1"), Some(AttemptState::Serving));
    assert_eq!(rig.record_of("b1").unwrap().conn, 0);
    assert_eq!(rig.sandbox_names().len(), 1);
}

/// A restart that cut the preparation short redoes it, with the one
/// sandbox of the name (no second one) and one secret.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_during_preparation_redoes_it_once() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    let (gate, rx) = tokio::sync::watch::channel(false);
    *rig.provider.pull_gate.lock().unwrap() = Some(rx);
    rig.request("b1");
    until("preparing", || {
        rig.state_of("b1") == Some(AttemptState::Preparing)
    })
    .await;
    rig.host = None;
    *rig.provider.pull_gate.lock().unwrap() = None;
    rig.restart().await;
    let (offer, _) = rig.offer("b1").await;
    assert_eq!(rig.sandbox_names().len(), 1);
    let r = rig.record_of("b1").unwrap();
    assert_eq!(r.tunnel_id, offer.tunnel_id.as_str(), "the same attempt");
    drop(gate);
}

/// A final record whose teardown didn't finish is finished after a
/// restart: the sandbox destroyed, the key and secret removed, the close
/// sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_finishes_an_unfinished_teardown() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (offer, _) = rig.offer("b1").await;
    let _ = offer;
    let r = rig.record_of("b1").unwrap();
    // Simulate the stop between the final state and its teardown.
    rig.host = None;
    rig.with_a(|a| {
        record::update(a.store(), &r.tunnel_id, |x| {
            x.advance(AttemptState::Ending, 1);
            true
        })
        .unwrap();
        record::update(a.store(), &r.tunnel_id, |x| {
            x.advance(AttemptState::Destroyed, 2);
            x.copied = true;
            x.teardown_done = false;
            true
        })
        .unwrap();
    });
    assert_eq!(rig.sandbox_names().len(), 1);
    rig.start_host();
    until("torn down", || {
        rig.record_of("b1").is_some_and(|r| r.teardown_done)
    })
    .await;
    assert!(rig.sandbox_names().is_empty());
    assert!(rig.ssh.keys().is_empty());
    assert!(rig.secrets().get(&r.tunnel_id).unwrap().is_none());
}

/// Copy-out cut short by a restart is redone from the start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_while_copying_redoes_the_copy() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (offer, _) = rig.offer("b1").await;
    let _ = offer;
    let r = rig.record_of("b1").unwrap();
    rig.provider.put_output(&r.sandbox, "late.txt", b"late");
    rig.host = None;
    rig.status("b1", "TASK_STATE_COMPLETED");
    rig.with_a(|a| {
        record::update(a.store(), &r.tunnel_id, |x| {
            x.advance(AttemptState::Ending, 1)
        })
        .unwrap();
    });
    rig.start_host();
    until("destroyed", || {
        rig.state_of("b1") == Some(AttemptState::Destroyed)
    })
    .await;
    let out = rig.record_of("b1").unwrap().outputs.unwrap();
    assert_eq!(out.files.len(), 1);
}

/// The pair is forgotten while a teardown is unfinished: the close can't be
/// queued for a gone peer, and the teardown still finishes (F5).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_teardown_finishes_when_the_peer_is_gone() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (_offer, _) = rig.offer("b1").await;
    let r = rig.record_of("b1").unwrap();
    rig.host = None;
    rig.with_a(|a| {
        record::update(a.store(), &r.tunnel_id, |x| {
            x.advance(AttemptState::Ending, 1)
        })
        .unwrap();
        record::update(a.store(), &r.tunnel_id, |x| {
            x.advance(AttemptState::Failed, 2)
        })
        .unwrap();
        record::update(a.store(), &r.tunnel_id, |x| {
            x.error_code = Some("backend_error".into());
            x.teardown_done = false;
            true
        })
        .unwrap();
    });
    let peer = rig.b.id();
    rig.with_a(|a| a.unpair(&peer).unwrap());
    rig.start_host();
    until("torn down", || {
        rig.record_of("b1").is_some_and(|r| r.teardown_done)
    })
    .await;
    assert!(rig.sandbox_names().is_empty());
    assert!(rig.secrets().get(&r.tunnel_id).unwrap().is_none());
}

/// A destroy that fails is not a finished teardown (H1): the record says so,
/// and the teardown is tried again until the sandbox is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_destroy_is_retried_not_recorded_as_done() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (_offer, _) = rig.offer("b1").await;
    *rig.provider.fail_destroy.lock().unwrap() = Some(SandboxError::Incomplete {
        op: "destroy",
        left: 1,
    });
    rig.status("b1", "TASK_STATE_COMPLETED");
    until("the sandbox is gone and the teardown done", || {
        rig.sandbox_names().is_empty() && rig.record_of("b1").is_some_and(|r| r.teardown_done)
    })
    .await;
    let destroys = rig
        .provider
        .ops()
        .iter()
        .filter(|o| o.starts_with("destroy"))
        .count();
    assert!(destroys >= 2, "tried again: {destroys}");
}

// ---------- surviving mutations, kept sandboxes, cleanup ----------

/// The secret of a kept attempt is deleted when it is kept, and the old
/// attempt's after a handover; the guest processes of a kept sandbox are
/// stopped (the fake's call log) before copy-out and again on reuse; the
/// offer's end is the lifetime given to `create`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_sandbox_holds_no_secret_and_reuse_stops_its_processes() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let local = rig.task("b1").await;
    rig.request("b1");
    let (first, _) = rig.offer("b1").await;
    let rec1 = rig.record_of("b1").unwrap();
    // The offer ends when the sandbox does: the lifetime `create` was given.
    let spec = rig.provider.get(&rec1.sandbox).unwrap().spec;
    let created = rec1
        .created_at
        .as_deref()
        .unwrap()
        .parse::<Timestamp>()
        .unwrap();
    let end = created.unix_millis() + i64::try_from(spec.max_lifetime.as_millis()).unwrap();
    assert!(
        (first.expires_at.unix_millis() - end).abs() < 5_000,
        "expires_at {} vs created + lifetime {end}",
        first.expires_at.unix_millis()
    );
    let _s = rig.attach(&first, 0).await;
    {
        let mut a = rig.a.lock().unwrap();
        rig.b.detach_timeout(&mut a, "b1", &first.tunnel_id);
    }
    rig.host().poke();
    until("kept", || rig.state_of("b1") == Some(AttemptState::Kept)).await;
    assert!(
        rig.secrets().get(&rec1.tunnel_id).unwrap().is_none(),
        "kept: no secret"
    );
    let stops = |rig: &Rig| {
        rig.provider
            .ops()
            .iter()
            .filter(|o| o.starts_with("stop_guest_processes"))
            .count()
    };
    assert!(stops(&rig) >= 1, "stopped before copy-out");
    let before = stops(&rig);
    rig.settle_keys().await;
    {
        let a_arc = Arc::clone(&rig.a);
        let mut a = a_arc.lock().unwrap();
        a.resubmit_task_minting(&local, Vec::new()).await.unwrap();
        let from_a = rig.b.take_from_a(&a);
        rig.b.accept_send(&mut a, &from_a, "b2");
        rig.b.status(&mut a, "b2", "TASK_STATE_WORKING", json!({}));
    }
    rig.request("b2");
    let (_second, _) = rig.offer("b2").await;
    assert!(stops(&rig) > before, "stopped again on reuse");
    assert!(
        rig.secrets().get(&rec1.tunnel_id).unwrap().is_none(),
        "handed over: none"
    );
}

/// B's close is not acted on at once: the terminal event may still come.
/// With a long wait the attempt stays served; the event then ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bs_close_waits_for_the_terminal_event() {
    let Some(mut rig) = Rig::with(Opts {
        timers: HostTimers {
            close_wait: Duration::from_secs(300),
            ..fast()
        },
        keep_s: 3600,
    })
    .await
    else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (offer, _) = rig.offer("b1").await;
    let _s = rig.attach(&offer, 0).await;
    {
        let mut a = rig.a.lock().unwrap();
        rig.b.close_raw(
            &mut a,
            "b1",
            Some(&offer.tunnel_id),
            CloseReason::Unreachable,
            None,
        );
    }
    rig.host().poke();
    tokio::time::sleep(QUIET * 2).await;
    assert_eq!(
        rig.state_of("b1"),
        Some(AttemptState::Serving),
        "not at once"
    );
    rig.status("b1", "TASK_STATE_COMPLETED");
    until("ended by the event", || {
        rig.state_of("b1") == Some(AttemptState::Destroyed)
    })
    .await;
}

/// A withdrawal also destroys what is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn withdrawal_destroys_a_kept_sandbox() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (offer, _) = rig.offer("b1").await;
    let _s = rig.attach(&offer, 0).await;
    {
        let mut a = rig.a.lock().unwrap();
        rig.b.detach_timeout(&mut a, "b1", &offer.tunnel_id);
    }
    until("kept", || rig.state_of("b1") == Some(AttemptState::Kept)).await;
    let peer = rig.b.id();
    rig.with_a(|a| a.unmark_own_device(&peer).unwrap());
    rig.host().withdraw(&peer);
    until("destroyed", || {
        rig.state_of("b1") == Some(AttemptState::Destroyed)
    })
    .await;
    assert!(rig.sandbox_names().is_empty());
}

/// The approval is looked at again before a sandbox is made: one revoked
/// after B's request made nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_approval_makes_no_sandbox() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    let peer = rig.b.id();
    rig.with_a(|a| a.revoke_mode3_approval(&peer, "research").unwrap());
    rig.request("b1");
    until("failed", || {
        rig.state_of("b1") == Some(AttemptState::Failed)
    })
    .await;
    assert_eq!(rig.provider.creates.load(Ordering::SeqCst), 0);
    assert_eq!(rig.provider.pulls.load(Ordering::SeqCst), 0);
}

/// A kept sandbox holds a slot (max 2): two kept, and a third request waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kept_sandboxes_count_against_the_slots() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    for t in ["b1", "b2"] {
        rig.task(t).await;
        rig.request(t);
        let (offer, _) = rig.offer(t).await;
        let _s = rig.attach(&offer, 0).await;
        {
            let mut a = rig.a.lock().unwrap();
            rig.b.detach_timeout(&mut a, t, &offer.tunnel_id);
        }
        rig.host().poke();
        until("kept", || rig.state_of(t) == Some(AttemptState::Kept)).await;
    }
    rig.task("b3").await;
    rig.request("b3");
    tokio::time::sleep(QUIET).await;
    assert_eq!(rig.state_of("b3"), Some(AttemptState::Requested));
    assert_eq!(rig.sandbox_names().len(), 2);
}

/// Cleanup: an old finished record, and the send row of a task that can't
/// run again, are removed by the sweep.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sweep_removes_old_records_and_send_rows() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let local = rig.task("b1").await;
    rig.request("b1");
    let (_offer, _) = rig.offer("b1").await;
    rig.status("b1", "TASK_STATE_COMPLETED");
    until("destroyed", || {
        rig.state_of("b1") == Some(AttemptState::Destroyed)
    })
    .await;
    until("its send row is swept", || {
        rig.with_a(|a| record::sent(a.store(), &local).unwrap().is_none())
    })
    .await;
    // An old record goes; a recent one stays.
    let id = rig.record_of("b1").unwrap().tunnel_id;
    rig.with_a(|a| {
        record::update(a.store(), &id, |r| {
            r.updated_ms = 1;
            r.ended_at = Some("2020-01-01T00:00:00Z".into());
            true
        })
        .unwrap();
    });
    until("pruned", || rig.record_of("b1").is_none()).await;
}

// ---------- withdrawal and cleanup, host side ----------

/// A withdrawal takes back the offer the relay hasn't taken yet: B never
/// sees it, and is told `task_ended`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawal_takes_back_the_unpushed_offer() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    until("offered", || {
        rig.state_of("b1") == Some(AttemptState::Offered)
    })
    .await;
    let peer = rig.b.id();
    rig.with_a(|a| a.unmark_own_device(&peer).unwrap());
    rig.host().withdraw(&peer);
    until("destroyed", || {
        rig.state_of("b1") == Some(AttemptState::Destroyed)
    })
    .await;
    let sent = rig.from_a();
    assert!(!sent.iter().any(|e| e.is("tunnel.offer")), "{sent:?}");
    assert_eq!(
        ScriptedB::check_close_from_a(&sent, "b1").reason,
        CloseReason::TaskEnded
    );
}

/// B's close for a task A never bound ends the waiting request with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bs_close_removes_its_waiting_request() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    {
        let mut a = rig.a.lock().unwrap();
        rig.b.request_tunnel_raw(&mut a, "ghost");
    }
    rig.host().poke();
    tokio::time::sleep(QUIET).await;
    let waiting = |rig: &Rig| rig.with_a(|a| record::requests(a.store()).unwrap().len());
    assert_eq!(waiting(&rig), 1, "kept while the task isn't bound");
    {
        let mut a = rig.a.lock().unwrap();
        rig.b
            .close_raw(&mut a, "ghost", None, CloseReason::StartTimeout, None);
    }
    rig.host().poke();
    until("the request goes with the close", || waiting(&rig) == 0).await;
}

/// The relay is unknown: the task's end still ends the attempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_task_ending_ends_the_attempt_while_the_relay_is_unknown() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (_offer, _) = rig.offer("b1").await;
    // A's app restarts and has no relay yet.
    rig.host = None;
    tokio::time::sleep(Duration::from_millis(400)).await;
    rig.start_host();
    rig.no_relay().await;
    rig.status("b1", "TASK_STATE_COMPLETED");
    until("destroyed", || {
        rig.state_of("b1") == Some(AttemptState::Destroyed)
    })
    .await;
}

/// The relay's stream endpoint stays unknown for the whole life of B's
/// request: the attempt ends (`deadline`), with a slot free and no wait
/// for a slot shown.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_ends_at_its_deadline_while_the_relay_is_unknown() {
    let Some(mut rig) = Rig::with(Opts {
        timers: HostTimers {
            slot_wait: Duration::from_secs(3),
            ..fast()
        },
        keep_s: 3600,
    })
    .await
    else {
        return;
    };
    rig.no_relay().await;
    rig.task("b1").await;
    rig.request("b1");
    tokio::time::sleep(QUIET).await;
    assert_eq!(rig.state_of("b1"), Some(AttemptState::Requested));
    let s = mode3_view(&rig, "b1").unwrap().sandbox.unwrap();
    assert_eq!(s.state, "preparing");
    assert!(s.slot_holders.is_empty() && s.slot_wait_until.is_none());
    until("failed", || {
        rig.record_of("b1")
            .is_some_and(|r| r.state == AttemptState::Failed)
    })
    .await;
    let r = rig.record_of("b1").unwrap();
    assert_eq!(r.error_code.as_deref(), Some("deadline"));
    assert!(!r.slot_wait_told);
    assert!(rig.sandbox_names().is_empty());
}

/// A wait for a slot is no longer shown once a slot is free, though the
/// attempt can't start yet (the relay's stream endpoint is unknown).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_freed_slot_clears_the_wait_though_the_attempt_cannot_start() {
    let Some(mut rig) = Rig::with(Opts {
        timers: HostTimers {
            slot_wait: Duration::from_secs(600),
            ..fast()
        },
        keep_s: 3600,
    })
    .await
    else {
        return;
    };
    for t in ["b1", "b2"] {
        rig.task(t).await;
        rig.request(t);
        rig.offer(t).await;
    }
    rig.task("b3").await;
    rig.request("b3");
    until("the wait is shown", || {
        mode3_view(&rig, "b3")
            .and_then(|m| m.sandbox)
            .is_some_and(|s| s.state == "waiting_for_slot")
    })
    .await;
    rig.no_relay().await;
    rig.status("b1", "TASK_STATE_COMPLETED");
    until("the first is gone", || {
        rig.record_of("b1")
            .is_some_and(|r| r.state.is_final() && r.teardown_done)
    })
    .await;
    until("the wait is cleared", || {
        rig.record_of("b3").is_some_and(|r| r.slot_wait.is_none())
    })
    .await;
    assert_eq!(rig.state_of("b3"), Some(AttemptState::Requested));
    let s = mode3_view(&rig, "b3").unwrap().sandbox.unwrap();
    assert_eq!(s.state, "preparing");
    assert!(s.slot_holders.is_empty() && s.slot_wait_until.is_none());
}

/// The image A approved is the one the task will run: an approval for
/// another image makes no sandbox.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_for_another_image_makes_no_sandbox() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    // The block this task sent names another image than the approval's.
    let id = rig.with_a(|a| {
        a.store()
            .meta_prefixed(record::SENT)
            .unwrap()
            .into_iter()
            .next()
            .unwrap()
    });
    let mut v: serde_json::Value = serde_json::from_str(&id.1).unwrap();
    v["request"]["image"] =
        json!("alpine@sha256:2829893486be257df5049ab3b7fc95afbd0fc09d89803cbc580bda1ba5386b29");
    rig.with_a(|a| a.store().set_meta(&id.0, &v.to_string()).unwrap());
    rig.request("b1");
    until("failed", || {
        rig.state_of("b1") == Some(AttemptState::Failed)
    })
    .await;
    assert_eq!(rig.provider.creates.load(Ordering::SeqCst), 0);
}

/// A destroy that fails leaves the record unfinished while the sandbox is
/// still there, and the teardown is tried again later (H1, seen from the
/// outside).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unfinished_teardown_is_seen_while_the_sandbox_exists() {
    let Some(mut rig) = Rig::with(Opts {
        timers: HostTimers {
            retry_after: Duration::from_secs(3),
            ..fast()
        },
        keep_s: 3600,
    })
    .await
    else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (_o, _) = rig.offer("b1").await;
    *rig.provider.fail_destroy.lock().unwrap() = Some(SandboxError::Incomplete {
        op: "destroy",
        left: 1,
    });
    rig.status("b1", "TASK_STATE_COMPLETED");
    until("destroyed, teardown not done", || {
        rig.record_of("b1")
            .is_some_and(|r| r.state == AttemptState::Destroyed && !r.teardown_done)
    })
    .await;
    assert_eq!(rig.sandbox_names().len(), 1, "the sandbox is still there");
    until("done after the retry", || {
        rig.record_of("b1").is_some_and(|r| r.teardown_done)
    })
    .await;
    assert!(rig.sandbox_names().is_empty());
}

// ---------- slots with kept sandboxes, rows that stay ----------

/// Two kept sandboxes fill both slots; a third request waits, and a
/// resubmission that takes a kept sandbox still gets its offer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resubmission_gets_its_offer_while_a_third_request_waits() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let mut first_local = String::new();
    for t in ["b1", "b2"] {
        let local = rig.task(t).await;
        if t == "b1" {
            first_local = local;
        }
        rig.request(t);
        let (offer, _) = rig.offer(t).await;
        let _s = rig.attach(&offer, 0).await;
        {
            let mut a = rig.a.lock().unwrap();
            rig.b.detach_timeout(&mut a, t, &offer.tunnel_id);
        }
        rig.host().poke();
        until("kept", || rig.state_of(t) == Some(AttemptState::Kept)).await;
    }
    rig.task("b3").await;
    rig.request("b3");
    tokio::time::sleep(QUIET).await;
    assert_eq!(rig.state_of("b3"), Some(AttemptState::Requested));
    // The view says "preparing" until the worker has looked at the waiting
    // task once; on a loaded machine that is later than the quiet above, so
    // it is waited for (not asserted at a fixed time).
    let view_state = |rig: &Rig| {
        mode3_view(rig, "b3")
            .and_then(|v| v.sandbox)
            .map(|s| s.state)
    };
    until("b3's view says it waits for a slot", || {
        view_state(&rig).as_deref() == Some("waiting_for_slot")
    })
    .await;
    let holders = |rig: &Rig| {
        let s = mode3_view(rig, "b3").unwrap().sandbox.unwrap();
        assert_eq!(s.state, "waiting_for_slot");
        let mut v: Vec<String> = s.slot_holders.into_iter().map(|h| h.state).collect();
        v.sort();
        v
    };
    assert_eq!(holders(&rig), ["kept", "kept"]);
    rig.settle_keys().await;
    {
        let a_arc = Arc::clone(&rig.a);
        let mut a = a_arc.lock().unwrap();
        a.resubmit_task_minting(&first_local, Vec::new())
            .await
            .unwrap();
        let from_a = rig.b.take_from_a(&a);
        rig.b.accept_send(&mut a, &from_a, "b4");
        rig.b.status(&mut a, "b4", "TASK_STATE_WORKING", json!({}));
    }
    rig.request("b4");
    let (second, _) = rig.offer("b4").await;
    assert!(second.prev_tunnel_id.is_some(), "it took the kept sandbox");
    assert_eq!(
        rig.state_of("b3"),
        Some(AttemptState::Requested),
        "b3 still waits"
    );
    // The waiting task's view follows: the taken sandbox is in use now.
    until("the holders follow", || holders(&rig) == ["in_use", "kept"]).await;
    assert!(closes(&rig.from_a(), "b3").is_empty());
}

/// A send row of a task that may still run stays through sweeps; a kept
/// record with an old end stays while its sandbox is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn needed_rows_and_a_kept_record_stay_through_the_sweep() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let local = rig.task("b1").await;
    rig.request("b1");
    let (offer, _) = rig.offer("b1").await;
    let _s = rig.attach(&offer, 0).await;
    {
        let mut a = rig.a.lock().unwrap();
        rig.b.detach_timeout(&mut a, "b1", &offer.tunnel_id);
    }
    rig.host().poke();
    until("kept", || rig.state_of("b1") == Some(AttemptState::Kept)).await;
    let id = rig.record_of("b1").unwrap().tunnel_id;
    rig.with_a(|a| {
        record::update(a.store(), &id, |r| {
            r.ended_at = Some("2020-01-01T00:00:00Z".into());
            r.updated_ms = 1;
            true
        })
        .unwrap();
    });
    // Several sweeps (every 200 ms here).
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(
        rig.state_of("b1"),
        Some(AttemptState::Kept),
        "a kept sandbox's record stays"
    );
    assert!(
        rig.with_a(|a| record::sent(a.store(), &local).unwrap().is_some()),
        "a resubmittable task's send row stays"
    );
}

// ---------- failing writes, unreadable pairs, prune ----------

/// A keys-file write that fails when an attempt's key is taken out holds the
/// teardown (the file still names the key) until it works; the other
/// attempt's key stays in the file all along.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_key_removal_holds_the_teardown_until_it_is_written() {
    let Some(mut rig) = Rig::with(Opts {
        timers: HostTimers {
            retry_after: Duration::from_millis(200),
            ..fast()
        },
        keep_s: 3600,
    })
    .await
    else {
        return;
    };
    for t in ["b1", "b2"] {
        rig.task(t).await;
        rig.request(t);
        let (_o, _) = rig.offer(t).await;
    }
    let both = rig.ssh.keys();
    assert_eq!(both.len(), 2);
    rig.ssh.fail_write.store(true, Ordering::SeqCst);
    rig.status("b1", "TASK_STATE_COMPLETED");
    until("b1 destroyed, teardown held", || {
        rig.record_of("b1")
            .is_some_and(|r| r.state == AttemptState::Destroyed && !r.teardown_done)
    })
    .await;
    // The real writer drops the instance's part when a write fails: no key
    // of A's is in the file until it is written again.
    assert!(rig.ssh.keys().is_empty());
    assert_eq!(rig.state_of("b2"), Some(AttemptState::Offered));
    rig.ssh.fail_write.store(false, Ordering::SeqCst);
    until("written, teardown done", || {
        rig.record_of("b1").is_some_and(|r| r.teardown_done)
    })
    .await;
    assert_eq!(
        rig.ssh.keys(),
        vec![rig.b.client_key("b2")],
        "b2's key is back after the retry"
    );
}

/// A secret that can't be removed once is removed by a later sweep, and
/// the record says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_secret_that_could_not_be_removed_is_removed_by_the_sweep() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (_o, _) = rig.offer("b1").await;
    rig.fail_remove.store(true, Ordering::SeqCst);
    rig.status("b1", "TASK_STATE_COMPLETED");
    until("destroyed with the secret kept", || {
        rig.record_of("b1")
            .is_some_and(|r| r.state == AttemptState::Destroyed && !r.secret_gone)
    })
    .await;
    let id = rig.record_of("b1").unwrap().tunnel_id;
    assert!(rig.secrets().get(&id).unwrap().is_some());
    rig.fail_remove.store(false, Ordering::SeqCst);
    until("removed and recorded", || {
        rig.record_of("b1")
            .is_some_and(|r| r.secret_gone && r.teardown_done)
    })
    .await;
    assert!(rig.secrets().get(&id).unwrap().is_none());
}

/// A pair whose standing can't be read is not a withdrawal: the attempt, its
/// sandbox and its key stay; once it reads again it goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_pair_withdraws_nothing() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (offer, _) = rig.offer("b1").await;
    let _s = rig.attach(&offer, 0).await;
    until("serving", || {
        rig.state_of("b1") == Some(AttemptState::Serving)
    })
    .await;
    let path = rig
        .dir
        .path()
        .join("peers")
        .join(format!("{}.json", rig.b.id()));
    let good = std::fs::read(&path).unwrap();
    std::fs::write(&path, b"not json").unwrap();
    tokio::time::sleep(QUIET * 2).await;
    assert_eq!(rig.state_of("b1"), Some(AttemptState::Serving));
    assert_eq!(rig.sandbox_names().len(), 1);
    assert_eq!(rig.ssh.keys().len(), 1);
    std::fs::write(&path, good).unwrap();
    tokio::time::sleep(QUIET).await;
    assert_eq!(rig.state_of("b1"), Some(AttemptState::Serving));
}

/// A tunnel end withdrawn on an unreadable pair, the pair then reading held
/// again: the attempt is not stuck; the task's end ends it (B1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawn_end_on_a_pair_that_reads_again_still_ends_with_the_task() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (offer, _) = rig.offer("b1").await;
    let _s = rig.attach(&offer, 0).await;
    until("serving", || {
        rig.state_of("b1") == Some(AttemptState::Serving)
    })
    .await;
    let path = rig
        .dir
        .path()
        .join("peers")
        .join(format!("{}.json", rig.b.id()));
    let good = std::fs::read(&path).unwrap();
    std::fs::write(&path, b"not json").unwrap();
    // B's next connection meets the gate while the pair can't be read, and
    // the file is put back only after A's gate has read it (held for a
    // second), so the end is really withdrawn.
    let cfg = rig
        .b
        .stream_config(&offer, &rig.relay.ws_url(), &rig.stream_url, 1, timing());
    let connect = tokio::spawn(async move { StreamConn::connect(cfg).await });
    tokio::time::sleep(Duration::from_secs(1)).await;
    std::fs::write(&path, good).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), connect).await;
    tokio::time::sleep(QUIET).await;
    assert_eq!(
        rig.state_of("b1"),
        Some(AttemptState::Serving),
        "not withdrawn"
    );
    rig.status("b1", "TASK_STATE_COMPLETED");
    until("ended with the task", || {
        rig.state_of("b1") == Some(AttemptState::Destroyed)
    })
    .await;
    assert!(rig.sandbox_names().is_empty());
}

/// The same while the offer waits for B: the offer's life ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawn_end_on_an_offered_attempt_ends_by_the_offers_life() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (offer, _) = rig.offer("b1").await;
    let path = rig
        .dir
        .path()
        .join("peers")
        .join(format!("{}.json", rig.b.id()));
    let good = std::fs::read(&path).unwrap();
    std::fs::write(&path, b"not json").unwrap();
    let cfg = rig
        .b
        .stream_config(&offer, &rig.relay.ws_url(), &rig.stream_url, 0, timing());
    // B's attach is answered while the pair can't be read: A resets it,
    // and it is never served. The pair file is put back only after that
    // (an attach still unanswered then would be served, and the attempt
    // would be a served one, not one that waits for its offer's life).
    let attach = tokio::time::timeout(Duration::from_secs(10), StreamConn::connect(cfg)).await;
    if let Ok(Ok(mut conn)) = attach {
        let mut buf = [0u8; 1];
        let end = tokio::time::timeout(Duration::from_secs(10), conn.read(&mut buf)).await;
        assert!(
            matches!(end, Ok(Ok(0) | Err(_))),
            "the attach was not refused: {end:?}"
        );
    }
    assert!(rig.record_of("b1").unwrap().attached_at.is_none());
    std::fs::write(&path, good).unwrap();
    // The offer's life passes (its start is moved back past the life, not
    // waited for: a wait is a race with the refused attach on a slow
    // machine).
    let id = rig.record_of("b1").unwrap().tunnel_id;
    rig.with_a(|a| {
        record::update(a.store(), &id, |r| {
            r.offered_at = Some(batonly_client::clock::rfc3339(
                batonly_client::clock::now_ms() - 2 * 600_000,
            ));
            true
        })
        .unwrap();
    });
    until("ended by the offer's life", || {
        rig.state_of("b1") == Some(AttemptState::Destroyed)
    })
    .await;
    let sent = rig.from_a();
    let c = ScriptedB::check_close_from_a(&sent, "b1");
    assert_eq!(c.detail.as_deref(), Some("no_attach"));
}

/// The sandbox's hard end passing ends the attempt with `deadline`, even
/// for a withdrawn tunnel end (it can't show the deadline itself).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hard_end_ends_the_attempt_with_deadline() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (_offer, _) = rig.offer("b1").await;
    let id = rig.record_of("b1").unwrap().tunnel_id;
    rig.with_a(|a| {
        record::update(a.store(), &id, |r| {
            r.deadline = Some("2020-01-01T00:00:00Z".into());
            true
        })
        .unwrap();
    });
    until("ended", || {
        rig.state_of("b1") == Some(AttemptState::Destroyed)
    })
    .await;
    let c = ScriptedB::check_close_from_a(&rig.from_a(), "b1");
    assert_eq!(c.detail.as_deref(), Some("deadline"));
}

/// An unreadable pair at restart authorises no key; it comes back once the
/// pair reads held again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_comes_back_when_the_pair_reads_again() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (_offer, _) = rig.offer("b1").await;
    let path = rig
        .dir
        .path()
        .join("peers")
        .join(format!("{}.json", rig.b.id()));
    let good = std::fs::read(&path).unwrap();
    rig.host = None;
    std::fs::write(&path, b"not json").unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    rig.start_host();
    tokio::time::sleep(QUIET).await;
    assert!(
        rig.ssh.keys().is_empty(),
        "no key on a pair that can't be read"
    );
    assert_eq!(rig.state_of("b1"), Some(AttemptState::Offered));
    std::fs::write(&path, good).unwrap();
    until("the key is back", || {
        rig.ssh.keys() == vec![rig.b.client_key("b1")]
    })
    .await;
}

/// A request row waits while the pair can't be read, and is served once it
/// can.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_row_waits_on_an_unreadable_pair() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.host = None;
    rig.request_without_host("b1");
    let path = rig
        .dir
        .path()
        .join("peers")
        .join(format!("{}.json", rig.b.id()));
    let good = std::fs::read(&path).unwrap();
    std::fs::write(&path, b"not json").unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    rig.start_host();
    tokio::time::sleep(QUIET * 2).await;
    assert_eq!(
        rig.with_a(|a| record::requests(a.store()).unwrap().len()),
        1,
        "kept"
    );
    assert!(rig.records().is_empty() && rig.sandbox_names().is_empty());
    std::fs::write(&path, good).unwrap();
    let (_offer, _) = rig.offer("b1").await;
}

/// A sandbox to be kept is kept when the pair can't be read at the end: an
/// unreadable standing is not a withdrawal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_pair_at_the_end_still_keeps_the_sandbox() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (offer, _) = rig.offer("b1").await;
    let _s = rig.attach(&offer, 0).await;
    let path = rig
        .dir
        .path()
        .join("peers")
        .join(format!("{}.json", rig.b.id()));
    let good = std::fs::read(&path).unwrap();
    std::fs::write(&path, b"not json").unwrap();
    {
        let mut a = rig.a.lock().unwrap();
        rig.b.detach_timeout(&mut a, "b1", &offer.tunnel_id);
    }
    until("kept", || rig.state_of("b1") == Some(AttemptState::Kept)).await;
    std::fs::write(&path, good).unwrap();
    assert_eq!(rig.sandbox_names().len(), 1);
}

/// A destroy that fails while the keys file can't be written either is
/// retried; both clear, and the teardown ends done (N1, R4).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_destroy_is_retried_while_the_keys_file_is_wrong() {
    let Some(mut rig) = Rig::with(Opts {
        timers: HostTimers {
            retry_after: Duration::from_millis(200),
            ..fast()
        },
        keep_s: 3600,
    })
    .await
    else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (_o, _) = rig.offer("b1").await;
    rig.ssh.fail_write.store(true, Ordering::SeqCst);
    *rig.provider.fail_destroy.lock().unwrap() = Some(SandboxError::Incomplete {
        op: "destroy",
        left: 1,
    });
    rig.status("b1", "TASK_STATE_COMPLETED");
    // The destroy was tried again although the keys file stays wrong.
    until("the sandbox is gone while the file is wrong", || {
        rig.sandbox_names().is_empty()
    })
    .await;
    assert!(!rig.record_of("b1").unwrap().teardown_done);
    rig.ssh.fail_write.store(false, Ordering::SeqCst);
    until("done", || {
        rig.record_of("b1").is_some_and(|r| r.teardown_done)
    })
    .await;
    let destroys = rig
        .provider
        .ops()
        .iter()
        .filter(|o| o.starts_with("destroy"))
        .count();
    assert!(
        destroys == 2,
        "one failed destroy and one that worked, no more: {destroys}"
    );
}

/// A keys write that fails while a sandbox is being prepared leaves the
/// other attempt's key out of the file until the retry writes it back; the
/// retry's third failure raises one notice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_keys_write_in_prepare_is_retried_and_noticed() {
    let Some(mut rig) = Rig::with(Opts {
        timers: HostTimers {
            retry_after: Duration::from_millis(150),
            ..fast()
        },
        keep_s: 3600,
    })
    .await
    else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (_o, _) = rig.offer("b1").await;
    drain(&mut rig);
    rig.ssh.fail_write.store(true, Ordering::SeqCst);
    rig.task("b2").await;
    rig.request("b2");
    until("b2 failed", || {
        rig.state_of("b2") == Some(AttemptState::Failed)
    })
    .await;
    assert!(rig.ssh.keys().is_empty(), "the part was dropped");
    until("the notice", || {
        drain(&mut rig).iter().any(|e| {
            matches!(
                e,
                Mode3Event::Notice {
                    kind: "mode3_keys_unwritable",
                    ..
                }
            )
        })
    })
    .await;
    rig.ssh.fail_write.store(false, Ordering::SeqCst);
    until("b1's key is back", || {
        rig.ssh.keys() == vec![rig.b.client_key("b1")]
    })
    .await;
}

/// A resubmittable task keeps its send row and its inputs when its
/// `updated_at` can't be read, and when its predecessor was resubmitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rows_and_inputs_stay_on_an_unreadable_clock_and_a_resubmitted_predecessor() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let local = rig.task("b1").await;
    rig.request("b1");
    let (offer, _) = rig.offer("b1").await;
    let _s = rig.attach(&offer, 0).await;
    {
        let mut a = rig.a.lock().unwrap();
        rig.b.detach_timeout(&mut a, "b1", &offer.tunnel_id);
    }
    until("kept", || rig.state_of("b1") == Some(AttemptState::Kept)).await;
    rig.host().destroy_sandbox(&local).await.unwrap();
    until("destroyed", || {
        rig.state_of("b1") == Some(AttemptState::Destroyed)
    })
    .await;
    let inputs = rig.dir.path().join("mode3").join("inputs").join(&local);
    std::fs::create_dir_all(&inputs).unwrap();
    std::fs::write(inputs.join("f.txt"), b"x").unwrap();
    for (updated, resubmitted) in [("garbage", false), ("", true)] {
        rig.with_a(|a| {
            let mut t = a.store().task(&local).unwrap().unwrap();
            t.updated_at = if updated.is_empty() {
                batonly_client::clock::rfc3339(batonly_client::clock::now_ms())
            } else {
                updated.into()
            };
            t.resubmitted = resubmitted;
            t.version += 1;
            assert!(a.store().put_task(&t).unwrap());
        });
        tokio::time::sleep(Duration::from_millis(1000)).await;
        assert!(
            rig.with_a(|a| record::sent(a.store(), &local).unwrap().is_some()),
            "row, updated_at {updated:?}"
        );
        assert!(
            inputs.join("f.txt").exists(),
            "inputs, updated_at {updated:?}"
        );
    }
}

/// An unconfirmed task keeps its input folder too (and past the long clock
/// it goes).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unconfirmed_tasks_inputs_stay_inside_the_clock() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let local = rig.task("b1").await;
    let inputs = rig.dir.path().join("mode3").join("inputs").join(&local);
    std::fs::create_dir_all(&inputs).unwrap();
    std::fs::write(inputs.join("f.txt"), b"x").unwrap();
    let age = |days: u64| {
        batonly_client::clock::rfc3339(batonly_client::clock::now_ms() - days * 24 * 3600 * 1000)
    };
    for (days, stays) in [(1u64, true), (200, false)] {
        rig.with_a(|a| {
            let mut t = a.store().task(&local).unwrap().unwrap();
            t.state = Some(batonly_client::model::TaskState::Rejected);
            t.resubmittable = None;
            t.delivery = batonly_client::model::DeliveryState::Sending;
            t.updated_at = age(days);
            t.version += 1;
            assert!(a.store().put_task(&t).unwrap());
        });
        tokio::time::sleep(Duration::from_millis(1000)).await;
        assert_eq!(inputs.join("f.txt").exists(), stays, "{days} days");
        assert_eq!(
            rig.with_a(|a| record::sent(a.store(), &local).unwrap().is_some()),
            stays,
            "row, {days} days"
        );
    }
}

/// The host key can't be had after the key went in, and the file can't be
/// written to take it out again (the writer fails early and leaves the old
/// file, with the stale key in it): the attempt fails, the file is written
/// again by the retry, and the stale key goes (R1, both writer failure
/// modes).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_key_removal_after_a_host_key_failure_is_retried() {
    let Some(mut rig) = Rig::with(Opts {
        timers: HostTimers {
            retry_after: Duration::from_millis(200),
            ..fast()
        },
        keep_s: 3600,
    })
    .await
    else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (_o, _) = rig.offer("b1").await;
    rig.task("b2").await;
    rig.ssh.fail_host_key.store(true, Ordering::SeqCst);
    // The key of b2 is written, then the removal fails.
    rig.ssh.fail_after_writes.store(1, Ordering::SeqCst);
    rig.request("b2");
    until("b2 failed", || {
        rig.state_of("b2") == Some(AttemptState::Failed)
    })
    .await;
    assert_eq!(
        rig.ssh.keys().len(),
        2,
        "the early failure left b2's key listed"
    );
    rig.ssh.fail_host_key.store(false, Ordering::SeqCst);
    rig.ssh.fail_after_writes.store(-1, Ordering::SeqCst);
    until("the stale key is gone", || {
        rig.ssh.keys() == vec![rig.b.client_key("b1")]
    })
    .await;
}

/// The attempt was already ending (the task's end) when the pair was
/// withdrawn: B is still told, with `task_ended`, unless it was told or B
/// closed first (the flake of the review: an ordering of unmark and a step
/// that left the attempt `Ending` with no close).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawal_during_the_end_still_tells_b() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (offer, _) = rig.offer("b1").await;
    let _s = rig.attach(&offer, 0).await;
    // Copy-out waits at the listing, so the attempt stays `Ending`.
    let (gate, rx) = tokio::sync::watch::channel(false);
    *rig.provider.list_gate.lock().unwrap() = Some(rx);
    rig.status("b1", "TASK_STATE_COMPLETED");
    until("ending", || {
        rig.state_of("b1") == Some(AttemptState::Ending)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    let peer = rig.b.id();
    rig.with_a(|a| a.unmark_own_device(&peer).unwrap());
    rig.host().withdraw(&peer);
    let mut sent = Vec::new();
    until("A tells B", || {
        sent.extend(rig.from_a());
        !closes(&sent, "b1").is_empty()
    })
    .await;
    let c = ScriptedB::check_close_from_a(&sent, "b1");
    assert_eq!(c.reason, CloseReason::TaskEnded);
    assert_eq!(
        rig.record_of("b1").unwrap().end_cause.as_deref(),
        Some("task_ended"),
        "marked as a withdrawal is"
    );
    // Told once, however many steps follow (R2).
    tokio::time::sleep(Duration::from_millis(400)).await;
    sent.extend(rig.from_a());
    assert_eq!(closes(&sent, "b1").len(), 1);
    let _ = gate.send(true);
}

/// The whole host on a current-thread runtime, as the app's worker runs it:
/// nothing in it may need a second thread to make progress.
#[tokio::test(flavor = "current_thread")]
async fn a_full_attempt_on_a_current_thread_runtime() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (offer, _) = rig.offer("b1").await;
    let name = rig.record_of("b1").unwrap().sandbox;
    let _s = rig.attach(&offer, 0).await;
    rig.provider.put_output(&name, "r.txt", b"x");
    rig.status("b1", "TASK_STATE_COMPLETED");
    until("destroyed", || {
        rig.state_of("b1") == Some(AttemptState::Destroyed)
    })
    .await;
    assert!(rig.sandbox_names().is_empty());
}

/// An old finished record of a task still open is not pruned.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_of_an_open_task_is_not_pruned() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (_o, _) = rig.offer("b1").await;
    let local = rig.record_of("b1").unwrap().local_id;
    let mut old: AttemptRecord = rig.record_of("b1").unwrap();
    old.tunnel_id = "019a0000-0000-7000-8000-000000000001".into();
    old.secret_ref = record::secret_ref(&old.tunnel_id);
    old.sandbox = "bt-0000aaaa0001".into();
    old.state = AttemptState::Destroyed;
    old.teardown_done = true;
    old.secret_gone = true;
    old.ended_at = Some("2020-01-01T00:00:00Z".into());
    rig.with_a(|a| record::put(a.store(), &old).unwrap());
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert!(
        rig.records().iter().any(|r| r.tunnel_id == old.tunnel_id),
        "the task {local} is still open"
    );
}

// ---------- send rows and prune ----------

/// The send row of a task that can be resubmitted stays after its attempt
/// is over, whatever its age within the long clock (no 24 h rule): the
/// sandbox of the failed attempt is destroyed, and the row is still there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resubmittable_tasks_send_row_outlives_its_attempt() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let local = rig.task("b1").await;
    rig.request("b1");
    let (offer, _) = rig.offer("b1").await;
    let _s = rig.attach(&offer, 0).await;
    {
        let mut a = rig.a.lock().unwrap();
        rig.b.detach_timeout(&mut a, "b1", &offer.tunnel_id);
    }
    until("kept", || rig.state_of("b1") == Some(AttemptState::Kept)).await;
    rig.host().destroy_sandbox(&local).await.unwrap();
    until("destroyed", || {
        rig.state_of("b1") == Some(AttemptState::Destroyed)
    })
    .await;
    // Inside the long clock (100 days) the row stays; past it (200 days)
    // it goes. (The store ignores a task whose version isn't raised.)
    let age = |days: u64| {
        let ms = batonly_client::clock::now_ms() - days * 24 * 3600 * 1000;
        batonly_client::clock::rfc3339(ms)
    };
    for (days, stays) in [(100u64, true), (200, false)] {
        rig.with_a(|a| {
            let mut t = a.store().task(&local).unwrap().unwrap();
            t.updated_at = age(days);
            t.version += 1;
            assert!(a.store().put_task(&t).unwrap(), "the store took the change");
        });
        tokio::time::sleep(Duration::from_millis(1000)).await;
        assert_eq!(
            rig.with_a(|a| record::sent(a.store(), &local).unwrap().is_some()),
            stays,
            "{days} days"
        );
    }
}

/// A send row of a task whose request B never confirmed stays even when the
/// task has ended (the task may still be sent again).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unconfirmed_tasks_send_row_stays() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let local = rig.task("b1").await;
    rig.with_a(|a| {
        let mut t = a.store().task(&local).unwrap().unwrap();
        t.state = Some(batonly_client::model::TaskState::Rejected);
        t.resubmittable = None;
        t.delivery = batonly_client::model::DeliveryState::Sending;
        t.version += 1;
        assert!(a.store().put_task(&t).unwrap(), "the store took the change");
    });
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert!(rig.with_a(|a| record::sent(a.store(), &local).unwrap().is_some()));
}

/// Pruning an old record removes its outputs folder first and then the
/// record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pruning_removes_the_outputs_folder_and_the_record() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (_o, _) = rig.offer("b1").await;
    rig.status("b1", "TASK_STATE_COMPLETED");
    until("destroyed", || {
        rig.record_of("b1")
            .is_some_and(|r| r.state == AttemptState::Destroyed && r.teardown_done && r.secret_gone)
    })
    .await;
    let id = rig.record_of("b1").unwrap().tunnel_id;
    let folder = rig.dir.path().join("mode3").join("outputs").join(&id);
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("left.txt"), b"x").unwrap();
    rig.with_a(|a| {
        record::update(a.store(), &id, |r| {
            r.ended_at = Some("2020-01-01T00:00:00Z".into());
            true
        })
        .unwrap();
    });
    until("pruned", || rig.record_of("b1").is_none()).await;
    assert!(!folder.exists(), "the folder went with it");
}

// ---------- sweeps ----------

/// Sandboxes no attempt names are destroyed; one a live attempt names is
/// not; temporary secret files go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sweep_destroys_orphans_and_keeps_live_sandboxes() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (_offer, _) = rig.offer("b1").await;
    let live = rig.record_of("b1").unwrap().sandbox;
    // An orphan: made by A's backend, named by no record.
    let img: batonly_sandbox::ImageRef = support::scripted_b::IMAGE.parse().unwrap();
    rig.provider
        .pull(&img, batonly_sandbox::PullLimit::new(64, 1024).unwrap())
        .await
        .unwrap();
    rig.provider
        .create(&batonly_sandbox::SandboxSpec {
            name: SandboxName::parse("bt-0000orphan1").unwrap(),
            image: img,
            resources: batonly_sandbox::Resources::DEFAULT,
            egress: Vec::new(),
            max_lifetime: Duration::from_secs(3600),
            disk_mib: None,
        })
        .await
        .unwrap();
    assert_eq!(rig.sandbox_names().len(), 2);
    until("the orphan is gone", || {
        rig.sandbox_names() == vec![live.clone()]
    })
    .await;
}

/// A stream secret A made that no attempt record names is removed by the
/// sweep, which goes by A's own notes: an entry of the same shape that A
/// did not make (B's side of this data directory keeps its attempts'
/// secrets in the same key store) is never touched, nor is the secret of
/// a live attempt, and nothing is removed while a record can't be read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sweep_removes_only_a_secret_a_made_that_no_attempt_names() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (_offer, _) = rig.offer("b1").await;
    let live = rig.record_of("b1").unwrap().tunnel_id;
    let orphan = "019a7a3e-7400-7000-8000-0000000000f1";
    let not_as = "019a7a3e-7400-7000-8000-0000000000f2";
    let stored = |rig: &Rig, t: &str| rig.secrets().get(t).unwrap().is_some();
    let note = |t: &str| format!("{}{t}", record::SECRET_MADE);
    let noted = |rig: &Rig, t: &str| rig.with_a(|a| a.store().meta(&note(t)).unwrap().is_some());
    let sweeps = fast().sweep * 4;
    assert!(noted(&rig, &live), "A notes a secret it makes");
    // A record that can't be read: nothing goes (it may be that record's).
    let junk = format!("{}junk", record::ATTEMPT);
    rig.with_a(|a| a.store().set_meta(&junk, "{").unwrap());
    rig.secrets().create(not_as).unwrap();
    rig.secrets().create(orphan).unwrap();
    rig.with_a(|a| a.store().set_meta(&note(orphan), "1").unwrap());
    tokio::time::sleep(sweeps).await;
    assert!(stored(&rig, orphan), "not while a record can't be read");
    // Every record read: A's orphan goes with its note, and only it.
    rig.with_a(|a| a.store().delete_meta(&junk).unwrap());
    until("the orphan secret is gone", || !stored(&rig, orphan)).await;
    until("its note is gone", || !noted(&rig, orphan)).await;
    tokio::time::sleep(sweeps).await;
    assert!(stored(&rig, not_as), "an entry A did not make stays");
    assert!(stored(&rig, &live), "a live attempt's secret stays");
    assert!(noted(&rig, &live));
    assert_eq!(rig.state_of("b1"), Some(AttemptState::Offered));
    // The attempt ends: its secret goes, and then its note.
    rig.status("b1", "TASK_STATE_COMPLETED");
    until("the live one's note is gone", || !noted(&rig, &live)).await;
    assert!(!stored(&rig, &live));
    assert!(stored(&rig, not_as));
}

/// A kept sandbox past its `keep_until` is destroyed by the sweep.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_sandbox_is_destroyed_when_its_keep_ends() {
    let Some(mut rig) = Rig::with(Opts {
        timers: fast(),
        keep_s: 3600,
    })
    .await
    else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (offer, _) = rig.offer("b1").await;
    let _s = rig.attach(&offer, 0).await;
    {
        let mut a = rig.a.lock().unwrap();
        rig.b.detach_timeout(&mut a, "b1", &offer.tunnel_id);
    }
    rig.host().poke();
    until("kept", || rig.state_of("b1") == Some(AttemptState::Kept)).await;
    assert_eq!(rig.sandbox_names().len(), 1, "paused, not destroyed");
    let name = SandboxName::parse(&rig.record_of("b1").unwrap().sandbox).unwrap();
    assert_eq!(
        rig.provider.state(&name).await.unwrap(),
        Some(SandboxState::Paused)
    );
    // The keep ends: its `keep_until` is moved into the past (a keep of a
    // second could end between two polls of a starved test and be missed).
    let id = rig.record_of("b1").unwrap().tunnel_id;
    rig.with_a(|a| {
        record::update(a.store(), &id, |r| {
            r.keep_until = Some(batonly_client::clock::rfc3339(
                batonly_client::clock::now_ms() - 1000,
            ));
            true
        })
        .unwrap();
    });
    until("destroyed after keep_s", || {
        rig.state_of("b1") == Some(AttemptState::Destroyed)
    })
    .await;
    assert!(rig.sandbox_names().is_empty());
    assert!(
        rig.secrets()
            .get(&rig.record_of("b1").unwrap().tunnel_id)
            .unwrap()
            .is_none()
    );
}

// ---------- resubmission into a kept sandbox ----------

/// A detach ends the attempt `FAILED sandbox_unavailable`, the sandbox is
/// kept paused; A's resubmission (a new task on B) takes the same sandbox:
/// `prev_tunnel_id` named, a new tunnel and secret, the old key refused,
/// the old processes gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resubmission_reuses_the_kept_sandbox() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let local = rig.task("b1").await;
    rig.request("b1");
    let (first, _) = rig.offer("b1").await;
    let s0 = rig.attach(&first, 0).await;
    let rec1 = rig.record_of("b1").unwrap();
    rig.provider.start_process(&rec1.sandbox);
    {
        let mut a = rig.a.lock().unwrap();
        rig.b.detach_timeout(&mut a, "b1", &first.tunnel_id);
    }
    rig.host().poke();
    until("kept", || rig.state_of("b1") == Some(AttemptState::Kept)).await;
    drop(s0);
    // The interruption is told to the app, with the offer to resubmit.
    until("interrupted", || {
        drain(&mut rig).iter().any(|e| {
            matches!(
                e,
                Mode3Event::Notice {
                    kind: "mode3_interrupted",
                    ..
                }
            )
        })
    })
    .await;
    // "Resubmit on wake" is off: nothing was asked for, now or at a later
    // start (F3).
    assert!(!rig.record_of("b1").unwrap().auto_owed);

    // A resubmits on wake: B's task `b1` becomes a new attempt `b2`.
    rig.settle_keys().await;
    let peer = rig.b.id();
    {
        let a_arc = Arc::clone(&rig.a);
        let mut a = a_arc.lock().unwrap();
        let r = a.resubmit_task_minting(&local, Vec::new()).await.unwrap();
        assert_eq!(r.task.mode, 3);
        let from_a = rig.b.take_from_a(&a);
        rig.b.accept_send(&mut a, &from_a, "b2");
        rig.b.status(&mut a, "b2", "TASK_STATE_WORKING", json!({}));
        let _ = peer;
    }
    rig.request("b2");
    let (second, _) = rig.offer("b2").await;
    assert_eq!(second.prev_tunnel_id.as_ref(), Some(&first.tunnel_id));
    assert_ne!(second.tunnel_id, first.tunnel_id);
    assert_ne!(
        second.stream_secret.as_bytes(),
        first.stream_secret.as_bytes()
    );
    let rec2 = rig.record_of("b2").unwrap();
    assert!(rec2.reused);
    assert_eq!(rec2.sandbox, rec1.sandbox, "the same sandbox");
    assert_eq!(rig.sandbox_names().len(), 1);
    assert_eq!(rig.provider.creates.load(Ordering::SeqCst), 1, "no new one");
    // The old attempt's key is out, the new one's in; the old process is gone.
    assert_eq!(rig.ssh.keys(), vec![rig.b.client_key("b2")]);
    let sb = rig.provider.get(&rec1.sandbox).unwrap();
    assert_eq!(sb.processes, 0, "the old guest processes are stopped");
    // The old attempt's record was handed over, with nothing left to tear down.
    let old = rig.record_of("b1").unwrap();
    assert!(old.handed_over && old.state == AttemptState::Destroyed && old.teardown_done);
    let _s = rig.attach(&second, 0).await;
}

/// With "resubmit on wake" on, an interrupted attempt's record says its
/// resubmission was asked for (what a later start of the app goes by, F3),
/// and the app is asked for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_interrupted_attempt_records_that_its_resubmission_was_asked_for() {
    use batonly_client::mode3::approval::Mode3Settings;
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.with_a(|a| {
        let mut s = Mode3Settings::load(a.store()).unwrap();
        s.resubmit_on_wake = true;
        s.save(a.store()).unwrap();
    });
    let local = rig.task("b1").await;
    rig.request("b1");
    let (first, _) = rig.offer("b1").await;
    let s0 = rig.attach(&first, 0).await;
    {
        let mut a = rig.a.lock().unwrap();
        rig.b.detach_timeout(&mut a, "b1", &first.tunnel_id);
    }
    rig.host().poke();
    until("kept", || rig.state_of("b1") == Some(AttemptState::Kept)).await;
    drop(s0);
    until("asked", || {
        drain(&mut rig)
            .iter()
            .any(|e| matches!(e, Mode3Event::AutoResubmit(l) if *l == local))
    })
    .await;
    let rec = rig.record_of("b1").unwrap();
    assert!(rec.auto_owed && !rec.auto_resubmitted);
}

/// A setting that can't be read when an attempt is interrupted is not
/// taken for "off" (the app is asked, and reads the setting again at each
/// try) and not for "on" beyond this run (nothing is written for a later
/// start).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_setting_at_the_interruption_asks_but_records_nothing() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let local = rig.task("b1").await;
    rig.request("b1");
    let (first, _) = rig.offer("b1").await;
    let s0 = rig.attach(&first, 0).await;
    let store = rig.store();
    store.fail_meta_reads(batonly_client::mode3::approval::SETTINGS);
    {
        let mut a = rig.a.lock().unwrap();
        rig.b.detach_timeout(&mut a, "b1", &first.tunnel_id);
    }
    rig.host().poke();
    until("kept", || rig.state_of("b1") == Some(AttemptState::Kept)).await;
    drop(s0);
    until("asked", || {
        drain(&mut rig)
            .iter()
            .any(|e| matches!(e, Mode3Event::AutoResubmit(l) if *l == local))
    })
    .await;
    let _ = store.meta_read_failed();
    assert!(!rig.record_of("b1").unwrap().auto_owed);
}

/// A resubmission whose block changed (the approval no longer holds) gets
/// no sandbox from the kept one: the attempt fails cleanly.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resubmission_checks_the_approval_before_it_mints_a_key() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let local = rig.task("b1").await;
    rig.request("b1");
    let (first, _) = rig.offer("b1").await;
    let _s = rig.attach(&first, 0).await;
    {
        let mut a = rig.a.lock().unwrap();
        rig.b.detach_timeout(&mut a, "b1", &first.tunnel_id);
    }
    rig.host().poke();
    until("kept", || rig.state_of("b1") == Some(AttemptState::Kept)).await;
    // A revokes the approval: the resubmission is refused before a key.
    rig.settle_keys().await;
    let peer = rig.b.id();
    rig.with_a(|a| a.revoke_mode3_approval(&peer, "research").unwrap());
    let e = {
        let a_arc = Arc::clone(&rig.a);
        let mut a = a_arc.lock().unwrap();
        a.resubmit_task_minting(&local, Vec::new())
            .await
            .unwrap_err()
    };
    assert!(
        matches!(
            e,
            batonly_client::requester::RequesterError::Coded {
                code: "mode3_not_approved",
                ..
            }
        ),
        "{e:?}"
    );
    assert!(rig.from_a().iter().all(|m| !m.is("a2a.request")));
}

// ---------- read errors, a withdrawal during preparation, bounded tries ----------

/// With a `retry_after` short enough to see a whole run of tries.
async fn rig_retrying_every(ms: u64, offer_ttl: Duration) -> Option<Rig> {
    Rig::with(Opts {
        timers: HostTimers {
            retry_after: Duration::from_millis(ms),
            offer_ttl,
            ..fast()
        },
        keep_s: 3600,
    })
    .await
}

/// Waits until `count` has stayed the same for two seconds, and returns it.
async fn settled(what: &str, mut count: impl FnMut() -> usize) -> usize {
    note_wait(what);
    let start = tokio::time::Instant::now();
    let (mut last, mut since) = (count(), tokio::time::Instant::now());
    loop {
        assert!(start.elapsed() < T, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
        let now = count();
        if now != last {
            (last, since) = (now, tokio::time::Instant::now());
        } else if since.elapsed() >= Duration::from_secs(2) {
            return last;
        }
    }
}

/// The tries are no oftener than `wait`, which is well above the rig's tick
/// (so a try at every step would show). The tries are stamped by the mail,
/// a little after the host's own stamp, and by how long varies with the
/// machine's load: a single gap can be short by that much, but the delays
/// don't add up, so the whole run of tries is checked: its span is at least
/// `wait` for every gap, less one `wait` of room for the first and last
/// delays (a try at every tick would be a span of a third of that).
fn spaced(tries: &[std::time::Instant], wait: Duration) {
    assert!(wait >= fast().tick * 2, "a wait the tick can't hide");
    let (Some(first), Some(last)) = (tries.first(), tries.last()) else {
        return;
    };
    let gaps = u32::try_from(tries.len() - 1).unwrap();
    let span = *last - *first;
    assert!(
        span + wait >= wait * gaps,
        "{} tries only {span:?} apart in all",
        tries.len()
    );
}

/// H3: a task that can't be read when its request is taken is not taken
/// for ended or gone: nothing is refused, the request waits, and the next
/// step makes its sandbox.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_task_that_cant_be_read_keeps_its_request_waiting() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let local = rig.task("b1").await;
    rig.request_while_stopped("b1");
    let store = rig.store();
    store.fail_one_meta_read(&batonly_client::store::task_read(&local), 0);
    rig.start_host();
    until("the read failed", || !store.meta_read_armed()).await;
    let (_offer, seen) = rig.offer("b1").await;
    assert!(closes(&seen, "b1").is_empty(), "nothing was refused");
    assert_eq!(rig.records().len(), 1, "one attempt");
    assert_eq!(rig.sandbox_names().len(), 1);
}

/// H3: while the task of a served attempt can't be read, the attempt is
/// not ended, its sandbox and key stay, and the connection goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_task_that_cant_be_read_ends_nothing_of_a_served_attempt() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let local = rig.task("b1").await;
    rig.request("b1");
    let (offer, _) = rig.offer("b1").await;
    let mut s = rig.attach(&offer, 0).await;
    until("serving", || {
        rig.state_of("b1") == Some(AttemptState::Serving)
    })
    .await;
    let store = rig.store();
    store.fail_meta_reads(&batonly_client::store::task_read(&local));
    tokio::time::sleep(QUIET).await;
    let _ = store.meta_read_failed();
    assert_eq!(rig.state_of("b1"), Some(AttemptState::Serving));
    assert_eq!(rig.sandbox_names().len(), 1);
    assert_eq!(rig.ssh.keys().len(), 1);
    assert!(closes(&rig.from_a(), "b1").is_empty(), "B was told nothing");
    s.write_all(b"pong").await.unwrap();
    let mut buf = [0u8; 4];
    tokio::time::timeout(T, s.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"pong");
}

/// H3: a task that can't be read when the copy-out finishes is not taken
/// for gone: the sandbox that was to be kept is kept, not destroyed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_task_that_cant_be_read_after_the_copy_still_keeps_the_sandbox() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let local = rig.task("b1").await;
    rig.request("b1");
    let (offer, _) = rig.offer("b1").await;
    let s = rig.attach(&offer, 0).await;
    let (gate, rx) = tokio::sync::watch::channel(false);
    *rig.provider.list_gate.lock().unwrap() = Some(rx);
    {
        let mut a = rig.a.lock().unwrap();
        rig.b.detach_timeout(&mut a, "b1", &offer.tunnel_id);
    }
    rig.host().poke();
    until("ending", || {
        rig.state_of("b1") == Some(AttemptState::Ending)
    })
    .await;
    drop(s);
    // The copy-out is under way (it waits at the listing) when the task
    // stops being readable.
    until("the copy-out to start", || {
        rig.provider.lists.load(Ordering::SeqCst) >= 1
    })
    .await;
    let store = rig.store();
    store.fail_meta_reads(&batonly_client::store::task_read(&local));
    let _ = gate.send(true);
    until("copied", || rig.record_of("b1").is_some_and(|r| r.copied)).await;
    tokio::time::sleep(QUIET).await;
    assert_eq!(rig.state_of("b1"), Some(AttemptState::Ending), "left");
    let _ = store.meta_read_failed();
    until("kept", || rig.state_of("b1") == Some(AttemptState::Kept)).await;
    assert_eq!(rig.sandbox_names().len(), 1, "the sandbox is kept");
}

/// S1: a cancel mark that can't be read is not "canceled": the request
/// waits and gets its sandbox on a later step.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancel_mark_that_cant_be_read_refuses_nothing() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let local = rig.task("b1").await;
    rig.request_while_stopped("b1");
    let store = rig.store();
    store.fail_one_meta_read(&format!("requester/mode3_cancel_owed/{local}"), 0);
    rig.start_host();
    until("the read failed", || !store.meta_read_armed()).await;
    let (_offer, seen) = rig.offer("b1").await;
    assert!(closes(&seen, "b1").is_empty(), "nothing was refused");
    assert_eq!(rig.records().len(), 1);
}

/// H5: a pair that can't be read when the sandbox is about to be made
/// fails nothing: the attempt waits as it is and is made once the pair
/// reads held again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_pair_at_the_prepare_fails_nothing() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    // No relay: the request is taken, and its sandbox waits.
    rig.no_relay().await;
    rig.request("b1");
    until("requested", || {
        rig.state_of("b1") == Some(AttemptState::Requested)
    })
    .await;
    let path = rig.peer_file();
    let good = std::fs::read(&path).unwrap();
    std::fs::write(&path, b"not json").unwrap();
    rig.host().set_relay(Some(rig.relay_info()));
    tokio::time::sleep(QUIET).await;
    assert_eq!(rig.state_of("b1"), Some(AttemptState::Requested));
    assert!(rig.sandbox_names().is_empty());
    assert!(closes(&rig.from_a(), "b1").is_empty(), "nothing was failed");
    std::fs::write(&path, good).unwrap();
    let _ = rig.offer("b1").await;
}

/// H6: a withdrawal while the sandbox is being made stops the making: the
/// job that was pulling writes no key and makes no sandbox once it is let
/// go, and B is told the task's attempt ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawal_during_the_preparation_leaves_no_key_and_no_sandbox() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    let (gate, rx) = tokio::sync::watch::channel(false);
    *rig.provider.pull_gate.lock().unwrap() = Some(rx);
    rig.request("b1");
    until("preparing", || {
        rig.state_of("b1") == Some(AttemptState::Preparing)
    })
    .await;
    let peer = rig.b.id();
    rig.with_a(|a| a.unmark_own_device(&peer).unwrap());
    rig.host().withdraw(&peer);
    until("over", || {
        rig.record_of("b1")
            .is_some_and(|r| r.state.is_final() && r.teardown_done)
    })
    .await;
    // The pull is let go only now: a job that was not stopped would go on.
    let _ = gate.send(true);
    tokio::time::sleep(QUIET).await;
    assert!(rig.ssh.keys().is_empty(), "no key was authorised");
    assert!(rig.sandbox_names().is_empty(), "no sandbox was made");
    assert_eq!(rig.provider.creates.load(Ordering::SeqCst), 0);
    let sent = rig.from_a();
    assert!(!sent.iter().any(|e| e.is("tunnel.offer")));
    let c = ScriptedB::check_close_from_a(&sent, "b1");
    assert_eq!(c.reason, CloseReason::TaskEnded);
}

/// H8: a kept sandbox is handed only to a resubmission to the same agent:
/// when the task it was kept for went to another agent, the resubmission
/// gets a fresh sandbox and the kept one is left alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_sandbox_is_not_handed_to_another_agents_task() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    let local = rig.task("b1").await;
    rig.request("b1");
    let (first, _) = rig.offer("b1").await;
    let s0 = rig.attach(&first, 0).await;
    {
        let mut a = rig.a.lock().unwrap();
        rig.b.detach_timeout(&mut a, "b1", &first.tunnel_id);
    }
    rig.host().poke();
    until("kept", || rig.state_of("b1") == Some(AttemptState::Kept)).await;
    drop(s0);
    rig.settle_keys().await;
    {
        let a_arc = Arc::clone(&rig.a);
        let mut a = a_arc.lock().unwrap();
        a.resubmit_task_minting(&local, Vec::new()).await.unwrap();
        let from_a = rig.b.take_from_a(&a);
        rig.b.accept_send(&mut a, &from_a, "b2");
        rig.b.status(&mut a, "b2", "TASK_STATE_WORKING", json!({}));
        // The task the sandbox was kept for is another agent's now.
        let mut before = a.store().task(&local).unwrap().unwrap();
        before.agent_key = format!("{}/another-agent", rig.b.id());
        before.version += 1;
        assert!(a.store().put_task(&before).unwrap());
    }
    rig.request("b2");
    let (second, _) = rig.offer("b2").await;
    assert!(second.prev_tunnel_id.is_none(), "no sandbox was taken over");
    let rec2 = rig.record_of("b2").unwrap();
    assert!(!rec2.reused);
    assert_eq!(
        rig.provider.creates.load(Ordering::SeqCst),
        2,
        "a fresh one"
    );
    let old = rig.record_of("b1").unwrap();
    assert!(old.state == AttemptState::Kept && !old.handed_over);
    assert_ne!(rec2.sandbox, old.sandbox);
}

/// P3: the refusal of a request whose close can't be queued is tried a
/// limited number of times, no oftener than `retry_after`; then the row
/// goes and nothing more is tried.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_that_cant_be_queued_is_given_up_after_its_tries() {
    let wait = Duration::from_millis(60);
    let Some(mut rig) = rig_retrying_every(60, Duration::from_secs(600)).await else {
        return;
    };
    rig.task("b1").await;
    rig.request_while_stopped("b1");
    // The task ends while its request waits: the request is refused.
    {
        let mut a = rig.a.lock().unwrap();
        rig.b
            .status(&mut a, "b1", "TASK_STATE_COMPLETED", json!({}));
    }
    assert_eq!(rig.waiting_requests(), 1);
    rig.mail.fail_closes.store(usize::MAX, Ordering::SeqCst);
    rig.start_host();
    until("the row goes", || rig.waiting_requests() == 0).await;
    let tries = rig.mail.closes();
    assert_eq!(tries.len(), 30, "the bound");
    spaced(&tries, wait);
    tokio::time::sleep(QUIET).await;
    assert_eq!(rig.mail.closes().len(), 30, "nothing more is tried");
    assert!(rig.records().is_empty() && rig.sandbox_names().is_empty());
}

/// F4: a request row that went another way takes its count of refusal
/// tries with it: the same row, there again, gets its full number.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_row_that_went_another_way_leaves_no_count_of_tries() {
    let Some(mut rig) = rig_retrying_every(100, Duration::from_secs(600)).await else {
        return;
    };
    rig.task("b1").await;
    rig.request_while_stopped("b1");
    {
        let mut a = rig.a.lock().unwrap();
        rig.b
            .status(&mut a, "b1", "TASK_STATE_COMPLETED", json!({}));
    }
    let (key, raw) = rig.with_a(|a| {
        let row = record::requests(a.store()).unwrap().remove(0);
        (row.key, row.raw)
    });
    rig.mail.fail_closes.store(usize::MAX, Ordering::SeqCst);
    rig.start_host();
    until("some tries", || rig.mail.closes().len() >= 3).await;
    rig.with_a(|a| a.store().delete_meta(&key).unwrap());
    let before = settled("the tries to stop", || rig.mail.closes().len()).await;
    assert!(before < 30, "the row went before its bound: {before}");
    rig.with_a(|a| a.store().set_meta(&key, &raw).unwrap());
    rig.host().poke();
    until("the row is taken up again", || {
        rig.mail.closes().len() > before
    })
    .await;
    until("the row goes", || rig.waiting_requests() == 0).await;
    assert_eq!(rig.mail.closes().len() - before, 30, "a full count again");
}

/// P4: the close of an attempt that failed before its offer is asked
/// again when it could not be queued, with the code stored and no tunnel.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_attempts_close_is_asked_again_with_its_code_and_no_tunnel() {
    let Some(mut rig) = rig_retrying_every(50, Duration::from_secs(600)).await else {
        return;
    };
    rig.task("b1").await;
    *rig.provider.fail_pull.lock().unwrap() = Some(SandboxError::Backend {
        op: "pull",
        detail: "registry said no".into(),
    });
    rig.mail.fail_closes.store(2, Ordering::SeqCst);
    rig.request("b1");
    let mut sent = Vec::new();
    until("the close", || {
        sent.extend(rig.from_a());
        !closes(&sent, "b1").is_empty()
    })
    .await;
    let c = ScriptedB::check_close_from_a(&sent, "b1");
    assert_eq!(c.reason, CloseReason::Error);
    assert_eq!(c.detail.as_deref(), Some("pull_failed"));
    assert!(c.tunnel_id.is_none(), "it never had an offer");
    assert_eq!(rig.state_of("b1"), Some(AttemptState::Failed));
    assert_eq!(
        rig.mail.closes().len(),
        3,
        "two failed, the third was queued"
    );
    tokio::time::sleep(QUIET).await;
    assert_eq!(rig.mail.closes().len(), 3, "sent once");
}

/// A request withdrawn before its sandbox was made tells B `task_ended`
/// also when the first close could not be queued.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawn_request_tells_b_task_ended_on_a_later_try() {
    let Some(mut rig) = rig_retrying_every(50, Duration::from_secs(600)).await else {
        return;
    };
    rig.task("b1").await;
    rig.no_relay().await;
    rig.request("b1");
    until("requested", || {
        rig.state_of("b1") == Some(AttemptState::Requested)
    })
    .await;
    rig.mail.fail_closes.store(1, Ordering::SeqCst);
    let peer = rig.b.id();
    rig.with_a(|a| a.unmark_own_device(&peer).unwrap());
    rig.host().withdraw(&peer);
    let mut sent = Vec::new();
    until("the close", || {
        sent.extend(rig.from_a());
        !closes(&sent, "b1").is_empty()
    })
    .await;
    let c = ScriptedB::check_close_from_a(&sent, "b1");
    assert_eq!(c.reason, CloseReason::TaskEnded);
    assert!(c.tunnel_id.is_none());
    assert!(rig.sandbox_names().is_empty());
}

/// N1, P7: an offer that can't be queued and, later, the close of the same
/// attempt each have their own bounded number of tries, no oftener than
/// `retry_after`: the offer's tries don't use up the close's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_offer_and_a_close_that_cant_be_queued_have_their_own_bounded_tries() {
    let wait = Duration::from_millis(60);
    // The offer's life is long enough for all its tries, with room.
    let Some(mut rig) = rig_retrying_every(60, Duration::from_secs(20)).await else {
        return;
    };
    rig.mail.fail_offers.store(true, Ordering::SeqCst);
    rig.mail.fail_closes.store(usize::MAX, Ordering::SeqCst);
    rig.task("b1").await;
    rig.request("b1");
    until("offered", || {
        rig.state_of("b1") == Some(AttemptState::Offered)
    })
    .await;
    // The offer: the first try and the bounded tries after it, while the
    // attempt waits for an attach that can't come.
    let offers = settled("the offer's tries", || rig.mail.offers().len()).await;
    assert_eq!(offers, 31, "one try and 30 more");
    spaced(&rig.mail.offers()[1..], wait);
    assert_eq!(rig.state_of("b1"), Some(AttemptState::Offered));
    assert!(rig.mail.closes().is_empty());
    // No attach within the offer's life: the attempt ends, and its close
    // has a count of its own.
    until("over", || {
        rig.record_of("b1")
            .is_some_and(|r| r.state.is_final() && r.teardown_done)
    })
    .await;
    let closes_tried = settled("the close's tries", || rig.mail.closes().len()).await;
    assert_eq!(closes_tried, 31, "one try and 30 more");
    spaced(&rig.mail.closes()[1..], wait);
    assert!(closes(&rig.from_a(), "b1").is_empty());
    assert!(rig.sandbox_names().is_empty());
}

/// N2: a withdrawal stops the peer's served connection also while the
/// attempt records can't be read (the live attempts are found without
/// them).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawal_stops_the_connection_while_the_records_cant_be_read() {
    let Some(mut rig) = Rig::new().await else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (offer, _) = rig.offer("b1").await;
    let mut s = rig.attach(&offer, 0).await;
    until("serving", || {
        rig.state_of("b1") == Some(AttemptState::Serving)
    })
    .await;
    let store = rig.store();
    store.fail_meta_reads(record::ATTEMPT);
    let peer = rig.b.id();
    rig.host().withdraw(&peer);
    let mut buf = [0u8; 1];
    let end = tokio::time::timeout(Duration::from_secs(3), s.read(&mut buf)).await;
    let _ = store.meta_read_failed();
    assert!(
        matches!(end, Ok(Ok(0) | Err(_))),
        "the connection is still served: {end:?}"
    );
}

/// R6: the attach is written to the record when it happens, also for a
/// connection that comes and goes between two steps of the orchestrator.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_short_connection_is_recorded_as_served_without_a_step_seeing_it() {
    // Steps only when something is said to the orchestrator, or rarely.
    let Some(mut rig) = Rig::with(Opts {
        timers: HostTimers {
            tick: Duration::from_secs(8),
            idle_tick: Duration::from_secs(8),
            ..fast()
        },
        keep_s: 3600,
    })
    .await
    else {
        return;
    };
    rig.task("b1").await;
    rig.request("b1");
    let (offer, _) = rig.offer("b1").await;
    assert!(rig.record_of("b1").unwrap().attached_at.is_none());
    // B attaches, echoes and is gone again at once.
    drop(rig.attach(&offer, 0).await);
    let seen = tokio::time::timeout(
        Duration::from_secs(3),
        until("the attach to be recorded", || {
            rig.record_of("b1")
                .is_some_and(|r| r.attached_at.is_some() && r.state == AttemptState::Serving)
        }),
    )
    .await;
    assert!(seen.is_ok(), "the attach was not recorded when it happened");
}
