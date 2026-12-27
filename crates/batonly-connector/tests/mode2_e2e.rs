//! Mode 2 end to end on one machine, no network and no real keys (#17,
//! #18): an in-process relay, A and B paired, B's connector with the
//! loopback Mode 2 proxy, a mock OpenRouter (key management and the model)
//! and the fake runtime. The test plays B's agent: while the task runs it
//! calls the proxy with the shared profile's token, as OpenClaw or Hermes
//! would.
//!
//! Covered: a Mode 2 task completes, usage reaches A and the key is
//! deleted; the spend cap ends the task `cap_spend` and kills the run; the
//! wall-clock cap; key renewal (`credential.request` → a new key); the
//! sweeper; and A's key never reaching B's disk. And Mode 1 through the
//! metered Mode 1 proxy on B's own key (#284): the spend and turn caps end
//! a task as in Mode 2, usage records say `payer: "provider"`, tasks run
//! one at a time, and nothing reaches B's model once the task has ended.

#![allow(
    clippy::missing_panics_doc,
    clippy::too_many_lines,
    clippy::similar_names
)]

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use batonly_client::credentials::mock::{MGMT_KEY, MODEL, MockOpenRouter};
use batonly_client::credentials::{CredentialProvider, OpenRouterProvider};
use batonly_client::model::{Caps, TaskState};
use batonly_client::requester::{Requester, SendTask};
use batonly_client::store::Store;
use batonly_connector::daemon::{AgentSpec, Daemon, DaemonOptions, GrantSpec, SkillSpec};
use batonly_connector::mode2::Mode2Settings;
use batonly_connector::runtime::fake::{Behaviour, FakeAdapter, openclaw_like, text_artifact};
use batonly_connector::runtime::{AdapterCapabilities, CancelSupport, RuntimeFailure};
use batonly_core::grant::Mode2Provider;
use batonly_core::pairing::{Confirmation, PairingPayload};
use batonly_core::types::{DeviceId, Timestamp};
use batonly_proxy::{PriceSource, Proxy, ProxyConfig, Secret};
use batonly_relay::mailbox::MemoryMailbox;
use batonly_relay_client::client::{Client, Options as ClientOptions};
use batonly_relay_client::device_dir::{DataDir, StoredPeer};
use batonly_relay_client::pairing::{self, Decision, Device, Inviter, Paired, PairingUi};
use common::IssueTied as _;
use serde_json::{Value, json};

const T: Duration = Duration::from_secs(30);
const TOKEN: &str = "btyp_test-profile-token-0123456789abcdef";

struct Relay {
    running: batonly_relay::Running,
}

impl Relay {
    /// With its blob store in memory; its blob URLs point at `blob_url`
    /// when given (a proxy in front of it), else at the relay itself.
    async fn start(blob_url: Option<String>) -> Self {
        let mut c = batonly_relay::config::Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            relay_id: "127.0.0.1".to_owned(),
            ..batonly_relay::config::Config::default()
        };
        c.blobs.backend = batonly_relay::config::BlobBackend::Memory;
        c.blobs.public_url = blob_url;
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

async fn pair(relay: &Relay, b_dir: &Path, a_dir: &Path) -> (DeviceId, DeviceId) {
    let (b_dd, a_dd) = (DataDir::new(b_dir), DataDir::new(a_dir));
    let (b_id, _) = b_dd.identity(Timestamp::now()).unwrap();
    let (a_id, _) = a_dd.identity(Timestamp::now()).unwrap();
    let opts = pairing::Options::default();
    let url = relay.running.ws_url();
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
            name: Some("B"),
            features: &[],
        },
        Device {
            identity: &a_id,
            name: Some("A"),
            features: &[],
        },
    );
    let inviter = Inviter::open(&mut bc, b_dev, &url, &opts).await.unwrap();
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
        description: None,
        skills: vec![SkillSpec {
            id: "summarise".into(),
            name: None,
            description: None,
            tags: vec![],
        }],
        mode3: None,
    }]
}

fn caps() -> AdapterCapabilities {
    AdapterCapabilities {
        cancel: CancelSupport::Stops,
        poll_interval: Duration::from_millis(10),
        ..openclaw_like()
    }
}

/// The whole setup.
/// [`World`]'s usage settle time ([`Requester::set_usage_settle`]).
const SETTLE: Duration = Duration::from_millis(500);

struct World {
    _relay: Relay,
    mock: MockOpenRouter,
    fake: FakeAdapter,
    daemon: Daemon,
    proxy_url: String,
    b: DeviceId,
    b_dir: PathBuf,
    a_dir: PathBuf,
    a: Requester,
    client: Client,
    /// Removed when the test ends.
    _dirs: (tempfile::TempDir, tempfile::TempDir),
}

async fn world(grant: GrantSpec) -> World {
    // Boxed: the set-up future is large (clippy::large_futures on Windows).
    Box::pin(world_with(grant, None)).await
}

/// [`world`], with the relay's blob URLs pointing at `blob_url`.
async fn world_with(grant: GrantSpec, blob_url: Option<String>) -> World {
    Box::pin(world_full(grant, blob_url, |_| {})).await
}

/// [`world`], with B's Mode 2 settings changed by `m2`.
async fn world_full(
    grant: GrantSpec,
    blob_url: Option<String>,
    m2: impl FnOnce(&mut Mode2Settings),
) -> World {
    Box::pin(world_opts(grant, blob_url, m2, |_, _| {})).await
}

/// [`world_full`], with B's daemon options changed by `opts` (given B's
/// data folder) before it starts.
async fn world_opts(
    grant: GrantSpec,
    blob_url: Option<String>,
    m2: impl FnOnce(&mut Mode2Settings),
    opts: impl FnOnce(&mut DaemonOptions, &Path),
) -> World {
    let relay = Relay::start(blob_url).await;
    let dirs = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (b_dir, a_dir) = (dirs.0.path().to_owned(), dirs.1.path().to_owned());
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let mock = MockOpenRouter::start().await;
    let fake = FakeAdapter::new(caps(), Arc::new(batonly_connector::clock::SystemClock));
    let (mut o, proxy_url) = b_options(&b_dir, &fake, &mock, m2).await;
    opts(&mut o, &b_dir);
    let daemon = Daemon::start(o).unwrap();
    assert!(daemon.wait_ready(T).await);
    assert!(daemon.wait_connected(T).await);
    daemon.handle().issue_tied(&a_id, &grant).await.unwrap();

    let mut a = Requester::open(&a_dir).unwrap();
    a.set_credential_provider(Arc::new(
        OpenRouterProvider::new(&mock.base_url, Secret::new(MGMT_KEY)).unwrap(),
    ));
    // A key without B's final record is deleted this long after it was
    // disabled (#159): short, so the tests don't wait a minute.
    a.set_usage_settle(SETTLE);
    // Renewals are sized from the first read: the wait for a figure to
    // settle has its own tests (batonly-client, `mode2_own_caps`).
    a.set_renewal_settle(Duration::ZERO, Duration::ZERO, Duration::from_secs(3600));
    // Nor longer for B's final record (#308): a key replaced while its
    // task runs is deleted after the settle time too.
    a.set_usage_settle_max(SETTLE);
    // The mock books at once: no lag to wait for.
    a.set_usage_settle_min(Duration::ZERO);
    let url = a.any_relay().unwrap();
    let client = a.connect(&url).await.unwrap();
    let mut w = World {
        _relay: relay,
        mock,
        fake,
        daemon,
        proxy_url,
        b,
        b_dir,
        a_dir,
        a,
        client,
        _dirs: dirs,
    };
    let b = w.b.clone();
    w.until("the grant and card", |r| {
        r.grant(&b).unwrap().is_some() && !r.cards(&b).unwrap().is_empty()
    })
    .await;
    w
}

/// B's daemon options on `b_dir`: the fake runtime `fake`, and the
/// loopback Mode 2 proxy in front of `mock`, with B's Mode 2 settings
/// changed by `m2`. And the proxy's URL.
async fn b_options(
    b_dir: &Path,
    fake: &FakeAdapter,
    mock: &MockOpenRouter,
    m2: impl FnOnce(&mut Mode2Settings),
) -> (DaemonOptions, String) {
    let proxy = Proxy::bind(ProxyConfig {
        upstream_base_url: mock.base_url.clone(),
        prices: PriceSource::OpenRouter,
        interim_interval: Duration::from_millis(100),
        reconcile_delays: vec![Duration::from_millis(20)],
        reconcile_wait: Duration::from_millis(200),
        profile_token: Some(Secret::new(TOKEN)),
        // Longer than any wait here: a call the mock holds in flight
        // through the grace is never aborted by it under load (#216).
        completion_grace: 2 * T,
        // Fetched for every check, so a test can change the list.
        zero_retention_ttl: Duration::ZERO,
        ..ProxyConfig::default()
    })
    .await
    .unwrap();
    let proxy_url = proxy.base_url();
    let mut o = DaemonOptions::new(b_dir.to_path_buf(), agents(), Arc::new(fake.clone()));
    o.tick = Duration::from_millis(100);
    o.orchestrator.ready_poll = Duration::from_millis(10);
    // The shared profile's model, as `[mode2] model` names it: its price
    // ends a session that cannot buy the smallest call (M2-06).
    let mut settings = Mode2Settings {
        allowed_base_urls: vec![(Mode2Provider::OpenRouter, mock.base_url.clone())],
        handover_quiet: Duration::ZERO,
        model: Some(MODEL.into()),
        ..Mode2Settings::default()
    };
    m2(&mut settings);
    o.mode2_proxy = Some((proxy.into(), settings));
    (o, proxy_url)
}

/// [`world`] for Mode 1 (#284): B's connector with the metered Mode 1
/// proxy, on a key of B's own at the mock, pricing from its model list.
async fn world_mode1(grant: GrantSpec) -> (World, String) {
    let relay = Relay::start(None).await;
    let dirs = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (b_dir, a_dir) = (dirs.0.path().to_owned(), dirs.1.path().to_owned());
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let mock = MockOpenRouter::start().await;
    let hash = mock.state.insert("b-own-key");
    let b_key = mock.state.keys.lock().unwrap()[&hash].key.clone();
    let proxy = Proxy::bind(ProxyConfig {
        upstream_base_url: mock.base_url.clone(),
        prices: PriceSource::OpenRouter,
        interim_interval: Duration::from_millis(100),
        reconcile_delays: vec![Duration::from_millis(20)],
        reconcile_wait: Duration::from_millis(200),
        profile_token: Some(Secret::new(TOKEN)),
        probe_secret: Some(Secret::generate_probe()),
        refuse_profile_tools: true,
        profile_tools_allowed: Vec::new(),
        completion_grace: 2 * T,
        passthrough: Some(batonly_proxy::Passthrough {
            key: Some(Secret::new(b_key.clone())),
            ..batonly_proxy::Passthrough::default()
        }),
        ..ProxyConfig::default()
    })
    .await
    .unwrap();
    let model = batonly_connector::daemon::config::HermesModel {
        provider: "openrouter".into(),
        model: MODEL.into(),
        base_url: Some(mock.base_url.clone()),
        api_key_env: None,
        api_key_file: None,
        friends: false,
    };
    let m1caps = batonly_connector::mode2::mode1_caps_at_start(&proxy, &model).await;
    assert_eq!(
        m1caps,
        batonly_connector::policy::Mode1Caps {
            spend: true,
            turns: true,
            friends: false,
        }
    );
    let proxy_url = proxy.base_url();
    let fake = FakeAdapter::new(caps(), Arc::new(batonly_connector::clock::SystemClock));
    let mut o = DaemonOptions::new(b_dir.clone(), agents(), Arc::new(fake.clone()));
    o.tick = Duration::from_millis(100);
    o.orchestrator.ready_poll = Duration::from_millis(10);
    o.mode1_proxy = Some((
        proxy.into(),
        Mode2Settings {
            handover_quiet: Duration::ZERO,
            model: Some(MODEL.into()),
            ..Mode2Settings::default()
        },
        m1caps,
    ));
    let daemon = Daemon::start(o).unwrap();
    assert!(daemon.wait_ready(T).await);
    assert!(daemon.wait_connected(T).await);
    daemon.handle().issue_tied(&a_id, &grant).await.unwrap();
    let a = Requester::open(&a_dir).unwrap();
    let url = a.any_relay().unwrap();
    let client = a.connect(&url).await.unwrap();
    let mut w = World {
        _relay: relay,
        mock,
        fake,
        daemon,
        proxy_url,
        b,
        b_dir,
        a_dir,
        a,
        client,
        _dirs: dirs,
    };
    let b = w.b.clone();
    w.until("the grant and card", |r| {
        r.grant(&b).unwrap().is_some() && !r.cards(&b).unwrap().is_empty()
    })
    .await;
    (w, b_key)
}

/// A Mode 1 grant with B's caps per task (#284).
fn mode1_grant(spend: Option<&str>, turns: Option<u64>) -> GrantSpec {
    GrantSpec {
        modes: vec![1],
        spend_usd: spend.map(str::to_owned),
        turns,
        ..auto_spec()
    }
}

/// What the connector serves: mode 2 only, with `[mode2]`.
fn mode2_grant() -> GrantSpec {
    GrantSpec {
        modes: vec![],
        spend_usd: Some("1.00".into()),
        ..auto_spec()
    }
}

/// Bring A's key `cid` within the renewal window of its deadline, so an
/// `expiring` request for it is answered.
fn near_deadline(a: &Requester, cid: &str) {
    near_deadline_in(a.store(), cid);
}

/// [`near_deadline`], through any handle on A's store.
fn near_deadline_in(store: &Store, cid: &str) {
    let key = format!("requester/ledger/{cid}");
    let mut row: Value = serde_json::from_str(&store.meta(&key).unwrap().unwrap()).unwrap();
    row["deadline_ms"] =
        json!(u64::try_from(Timestamp::now().unix_millis()).unwrap() + 5 * 60 * 1000);
    store.set_meta(&key, &row.to_string()).unwrap();
}

impl World {
    async fn until(&mut self, what: &str, mut cond: impl FnMut(&Requester) -> bool) {
        let deadline = tokio::time::Instant::now() + T;
        loop {
            if cond(&self.a) {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for {what}"
            );
            self.a
                .sync(
                    &mut self.client,
                    Duration::from_millis(150),
                    |_: &Store| tokio::time::Instant::now() >= deadline,
                    |_| {},
                )
                .await
                .unwrap();
        }
    }

    /// Keep syncing for `d` (to show something does not happen).
    async fn settle(&mut self, d: Duration) {
        let end = tokio::time::Instant::now() + d;
        self.until("time to pass", |_| tokio::time::Instant::now() >= end)
            .await;
    }

    async fn send(&mut self, spend: Option<&str>, wall_clock: Option<u64>) -> String {
        let b = self.b.clone();
        let v = self
            .a
            .send_task_minting(
                &b,
                &SendTask {
                    text: "Summarise.".into(),
                    mode: Some(2),
                    caps: Caps {
                        spend_usd: spend.map(|s| s.parse().unwrap()),
                        wall_clock_s: wall_clock,
                        turns: None,
                    },
                    ..SendTask::default()
                },
            )
            .await
            .unwrap();
        self.a.flush(&mut self.client).await.unwrap();
        v.local_id
    }

    /// A Mode 1 task (#284) in a context of its own, with A's caps.
    async fn send_mode1(&mut self, spend: Option<&str>, turns: Option<u64>) -> String {
        let b = self.b.clone();
        let v = self
            .a
            .send_task(
                &b,
                &SendTask {
                    text: "Summarise.".into(),
                    mode: Some(1),
                    caps: Caps {
                        spend_usd: spend.map(|s| s.parse().unwrap()),
                        wall_clock_s: Some(600),
                        turns,
                    },
                    ..SendTask::default()
                },
            )
            .unwrap();
        self.a.flush(&mut self.client).await.unwrap();
        v.local_id
    }

    /// The B-side task, once WORKING.
    async fn b_working(&self) -> String {
        let deadline = tokio::time::Instant::now() + T;
        loop {
            let open = self
                .daemon
                .handle()
                .orchestrator()
                .store()
                .open_tasks()
                .unwrap();
            // WORKING and handed to the runtime: B's agent has the task.
            if let Some(t) = open.iter().find(|t| {
                t.state == batonly_core::a2a::TaskState::Working && t.runtime.handle.is_some()
            }) {
                return t.task_id.clone();
            }
            assert!(tokio::time::Instant::now() < deadline, "never WORKING");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Until B's driver is in the task's completion grace: the runtime
    /// reported it done or failed, and the driver waits for the call in
    /// flight (a renewed key is refused from then on).
    async fn until_completing(&self, task: &str) {
        let deadline = tokio::time::Instant::now() + T;
        while !self.daemon.handle().orchestrator().mode2_completing(task) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "never in the completion grace"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// One model call through B's proxy, as B's agent makes it.
    async fn model_call(&self, max_tokens: Option<u64>) -> (u16, Value) {
        let mut body = json!({"model": MODEL, "messages": [{"role": "user", "content": "hi"}]});
        if let Some(m) = max_tokens {
            body["max_tokens"] = json!(m);
        }
        http_post(
            &format!("{}/chat/completions", self.proxy_url),
            TOKEN,
            &body,
        )
        .await
    }
}

/// A tiny HTTP/1.1 POST over loopback.
async fn http_post(url: &str, token: &str, body: &Value) -> (u16, Value) {
    use http_body_util::BodyExt as _;
    let client: hyper_util::client::legacy::Client<_, http_body_util::Full<bytes::Bytes>> =
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build_http();
    let req = hyper::Request::post(url)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(http_body_util::Full::new(bytes::Bytes::from(
            body.to_string(),
        )))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Every file under `dir`, as bytes.
fn files_contain(dir: &Path, needle: &str) -> Vec<PathBuf> {
    let mut hits = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if std::fs::read(&p)
                .is_ok_and(|b| b.windows(needle.len()).any(|w| w == needle.as_bytes()))
            {
                hits.push(p);
            }
        }
    }
    hits
}

/// #289 PR 1: the Mode 2 event pump is restarted when it panics; the daemon
/// is ready again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_panic_in_the_mode2_event_pump_restarts_it() {
    let faults = batonly_connector::daemon::supervise::Faults::new();
    faults.panic_task("mode2_events", 1);
    let f = Arc::clone(&faults);
    let w = Box::pin(world_opts(
        mode2_grant(),
        None,
        |_| {},
        move |o, _| o.faults = Some(f),
    ))
    .await;
    let h = w.daemon.handle();
    let until = tokio::time::Instant::now() + T;
    while h.health().restarts != 1 || !h.health().down.is_empty() {
        assert!(tokio::time::Instant::now() < until, "{:?}", h.health());
        tokio::task::yield_now().await;
    }
    assert!(w.daemon.wait_ready(T).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mode2_task_completes_and_its_key_is_deleted() {
    let mut w = world(mode2_grant()).await;
    // H3: a connector with the Mode 2 proxy serves mode 2 only, so no Mode 1
    // task can run on the proxy-backed agent beside a Mode 2 session.
    let grant = w.a.grant(&w.b).unwrap().unwrap();
    assert_eq!(
        grant.agents[0].modes,
        [batonly_core::types::Mode::APaysTokens]
    );
    let a_id = w.a.device_id();
    let both = GrantSpec {
        modes: vec![2, 1],
        ..mode2_grant()
    };
    let e = w
        .daemon
        .handle()
        .issue_tied(&a_id, &both)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("mode 2 only"), "{e}");
    let mode1 = SendTask {
        text: "x".into(),
        mode: Some(1),
        ..SendTask::default()
    };
    let b = w.b.clone();
    assert!(w.a.send_task_minting(&b, &mode1).await.is_err());
    // The task runs until the test, as the agent, has made its call.
    w.fake.script(Behaviour::Block);
    let local = w.send(Some("0.50"), Some(600)).await;
    // The ledger row and the key, named with the prefix, capped and expiring.
    let ledger = w.a.ledger().unwrap();
    assert_eq!(ledger.len(), 1);
    assert_eq!(ledger[0].state, "live");
    let keys = w.mock.state.live();
    assert_eq!(keys.len(), 1);
    assert!(
        keys[0].name.starts_with(&w.a.key_prefix()),
        "{}",
        keys[0].name
    );
    assert!(keys[0].name.starts_with("batonly-"));
    assert!((keys[0].limit - 0.5).abs() < 1e-9);
    let exp = keys[0].expires_at.clone().unwrap();
    assert!(exp.ends_with('Z') && !exp.contains('.'), "{exp}");
    let api_key = keys[0].key.clone();

    let task = w.b_working().await;
    // B's agent calls the model through the proxy.
    let (status, body) = w.model_call(Some(100)).await;
    assert_eq!(status, 200, "{body}");
    assert!(body["usage"]["cost"].as_f64().unwrap() > 0.0);
    w.fake.release_blocked(&Behaviour::Complete {
        after_polls: 1,
        artifacts: vec![text_artifact("result", "Done.")],
    });

    w.until("COMPLETED", |r| {
        r.store()
            .task(&local)
            .unwrap()
            .is_some_and(|t| t.state == Some(TaskState::Completed))
    })
    .await;
    // The final usage record reached A; the key is deleted once released.
    w.until("final usage and the key deleted", |r| {
        r.store()
            .task(&local)
            .unwrap()
            .and_then(|t| t.usage)
            .is_some_and(|u| u.is_final && u.turns == 1)
            && r.ledger().unwrap().iter().all(|e| e.state == "deleted")
    })
    .await;
    assert!(w.mock.state.live().is_empty(), "the key was deleted");
    // After the task the profile token is refused (403 task_ended).
    let (status, body) = w.model_call(None).await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"]["code"], "task_ended");

    // A's key never reached B's disk (stores, audit log, config).
    w.daemon
        .handle()
        .orchestrator()
        .release_audit_log(&w.a.grant(&w.b).unwrap().unwrap().grant_id);
    assert_eq!(files_contain(&w.b_dir, &api_key), Vec::<PathBuf>::new());
    // B's audit log has the usage record.
    let grant = w.a.grant(&w.b).unwrap().unwrap();
    let log = batonly_connector::audit::log_path(
        &w.b_dir.join("connector").join("audit"),
        &grant.grant_id,
    );
    let records = batonly_connector::audit::verify(&log, &grant.grant_id, None).unwrap();
    assert!(records.iter().any(|r| matches!(&r.event,
        batonly_connector::audit::AuditEvent::Usage { task_id, is_final: true, .. } if *task_id == task)));
    w.daemon.shutdown().await;
}

/// B's daemon stopped and started again on the same folder, in this
/// process, as the connector does to load the owner's skills (C19): the
/// same fake runtime and mock, a new proxy.
async fn restart_b(w: World) -> World {
    let World {
        _relay: relay,
        mock,
        fake,
        daemon,
        b,
        b_dir,
        a_dir,
        a,
        client,
        _dirs: dirs,
        ..
    } = w;
    daemon.shutdown().await;
    let (o, proxy_url) = b_options(&b_dir, &fake, &mock, |_| {}).await;
    let daemon = Daemon::start(o).unwrap();
    assert!(daemon.wait_ready(T).await);
    assert!(daemon.wait_connected(T).await);
    World {
        _relay: relay,
        mock,
        fake,
        daemon,
        proxy_url,
        b,
        b_dir,
        a_dir,
        a,
        client,
        _dirs: dirs,
    }
}

/// C19 follow-up (PR 1584's untested Mode 2 key carry): a card that comes
/// once a restart for the owner's skills is decided waits in B's durable
/// inbox with its Mode 2 key, never reaching the runtime; the next run in
/// this process acts on it with that key, so A is never asked for
/// another.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_card_held_for_a_skills_restart_keeps_its_mode2_key() {
    let mut w = world(mode2_grant()).await;
    assert!(w.daemon.handle().decide_skills_restart());
    w.fake.script(Behaviour::Block);
    let local = w.send(Some("0.50"), Some(600)).await;
    // B holds the card's key in memory, and the card waits.
    let deadline = tokio::time::Instant::now() + T;
    while w.daemon.handle().held_key_count() != 1 {
        assert!(tokio::time::Instant::now() < deadline, "the key never came");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    w.settle(Duration::from_millis(500)).await;
    assert!(w.fake.submissions().is_empty(), "the card was admitted");
    assert_eq!(
        w.daemon
            .handle()
            .orchestrator()
            .store()
            .open_tasks()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(w.daemon.handle().held_key_count(), 1);

    let mut w = restart_b(w).await;
    // The key came along: the card runs on it.
    w.b_working().await;
    let (status, body) = w.model_call(Some(100)).await;
    assert_eq!(status, 200, "{body}");
    w.fake.release_blocked(&Behaviour::Complete {
        after_polls: 1,
        artifacts: vec![text_artifact("result", "Done.")],
    });
    w.until("COMPLETED", |r| {
        r.store()
            .task(&local)
            .unwrap()
            .is_some_and(|t| t.state == Some(TaskState::Completed))
    })
    .await;
    // One key in all: A was not asked for another.
    assert_eq!(w.a.ledger().unwrap().len(), 1);
    assert_eq!(w.daemon.handle().held_key_count(), 0);
    w.daemon.shutdown().await;
}

/// #159: the provider books a key's spend late. A finished key is
/// disabled, not deleted, until its booked spend reaches B's final record,
/// then deleted with that figure noted; one whose figure never gets there
/// is deleted after the longest wait with what was booked (#308).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_finished_key_is_disabled_until_its_spend_is_booked() {
    let mut w = world(mode2_grant()).await;
    w.a.set_usage_settle(Duration::from_secs(3600));
    w.a.set_usage_settle_min(Duration::from_secs(3600));
    w.a.set_usage_settle_max(Duration::from_secs(3600));
    *w.mock.state.hold_usage.lock().unwrap() = true;
    w.fake.script(Behaviour::Block);
    let local = w.send(Some("0.50"), Some(600)).await;
    w.b_working().await;
    let (status, body) = w.model_call(Some(100)).await;
    assert_eq!(status, 200, "{body}");
    let cost = body["usage"]["cost"].as_f64().unwrap();
    w.fake.release_blocked(&Behaviour::Complete {
        after_polls: 1,
        artifacts: vec![text_artifact("result", "Done.")],
    });
    w.until("final usage and the key disabled", |r| {
        r.store()
            .task(&local)
            .unwrap()
            .and_then(|t| t.usage)
            .is_some_and(|u| u.is_final)
            && r.ledger().unwrap().iter().all(|e| e.disabled_ms.is_some())
    })
    .await;
    // Disabled, so it can't spend, but kept while nothing is booked.
    let keys = w.mock.state.all();
    assert_eq!(keys.len(), 1);
    assert!(keys[0].disabled && !keys[0].deleted, "{keys:?}");
    w.a.service_credentials().await.unwrap();
    let e = w.a.ledger().unwrap().remove(0);
    assert_ne!(e.state, "deleted");
    // OpenRouter books it, but not before the booking lag has passed: kept,
    // whatever B reported (a B that under-reports gains nothing).
    w.mock.state.book();
    w.a.service_credentials().await.unwrap();
    assert_ne!(w.a.ledger().unwrap()[0].state, "deleted");
    assert_eq!(w.mock.state.live().len(), 1);
    // Past it: the booked figure reaches B's record, so the key goes, its
    // figure noted.
    w.a.set_usage_settle_min(Duration::ZERO);
    w.a.service_credentials().await.unwrap();
    let e = w.a.ledger().unwrap().remove(0);
    assert_eq!(e.state, "deleted");
    let noted: f64 = e.usage_usd.unwrap().parse().unwrap();
    assert!((noted - cost).abs() < 2e-6, "{noted} vs {cost}");
    assert!(w.mock.state.live().is_empty());

    // Never booked in full: deleted once the settle time has passed.
    w.fake.script(Behaviour::Block);
    let local = w.send(Some("0.50"), Some(600)).await;
    w.b_working().await;
    let (status, body) = w.model_call(Some(100)).await;
    assert_eq!(status, 200, "{body}");
    w.fake.release_blocked(&Behaviour::Complete {
        after_polls: 1,
        artifacts: vec![text_artifact("result", "Done.")],
    });
    w.until("the second key disabled", |r| {
        r.ledger()
            .unwrap()
            .iter()
            .any(|e| e.local_id == local && e.disabled_ms.is_some())
    })
    .await;
    assert_eq!(w.mock.state.live().len(), 1, "kept while unbooked");
    // Past the settle time: kept while B's provider-reported figure isn't
    // booked (#308), until the longest wait.
    w.a.set_usage_settle(Duration::ZERO);
    w.a.service_credentials().await.unwrap();
    assert_eq!(w.mock.state.live().len(), 1, "kept past the settle time");
    w.a.set_usage_settle_max(Duration::ZERO);
    w.a.service_credentials().await.unwrap();
    assert!(w.mock.state.live().is_empty());
    let e =
        w.a.ledger()
            .unwrap()
            .into_iter()
            .find(|e| e.local_id == local)
            .unwrap();
    assert_eq!(e.state, "deleted");
    w.daemon.shutdown().await;
}

/// A Mode 2 task that spent some of its cap fails as resubmittable; A
/// resubmits it with a fresh key capped at what is left, and the new
/// attempt completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resubmitted_mode2_task_gets_a_key_for_what_is_left() {
    use batonly_connector::runtime::RuntimeFailure;

    let mut w = world(mode2_grant()).await;
    w.fake.script(Behaviour::Block);
    let local = w.send(Some("0.50"), Some(600)).await;
    w.b_working().await;
    let (status, body) = w.model_call(Some(100)).await;
    assert_eq!(status, 200, "{body}");
    let cost = body["usage"]["cost"].as_f64().unwrap();
    assert!(cost > 0.0 && cost < 0.5);
    w.fake.release_blocked(&Behaviour::Fail {
        after_polls: 1,
        failure: RuntimeFailure::Error,
    });
    w.until("FAILED, resubmittable, with its final usage", |r| {
        r.store().task(&local).unwrap().is_some_and(|t| {
            t.state == Some(TaskState::Failed)
                && t.resubmittable == Some(true)
                && t.usage.as_ref().is_some_and(|u| u.is_final)
        })
    })
    .await;

    w.fake.script(Behaviour::Complete {
        after_polls: 1,
        artifacts: vec![text_artifact("result", "Done the second time.")],
    });
    let r = w.a.resubmit_task_minting(&local, Vec::new()).await.unwrap();
    assert_eq!(r.task.resubmit_of.as_deref(), Some(local.as_str()));
    // A fresh key, for the new attempt, capped at what the first one left.
    let key =
        w.a.ledger()
            .unwrap()
            .into_iter()
            .find(|e| e.local_id == r.task.local_id)
            .expect("a key for the new attempt");
    let minted = w
        .mock
        .state
        .live()
        .into_iter()
        .find(|k| k.name == key.name)
        .expect("live at the provider");
    assert!(
        (minted.limit - (0.5 - cost)).abs() < 2e-6,
        "limit {} for {} spent",
        minted.limit,
        cost
    );
    w.a.flush(&mut w.client).await.unwrap();
    let again = r.task.local_id.clone();
    w.until("the second attempt COMPLETED", |r| {
        r.store()
            .task(&again)
            .unwrap()
            .is_some_and(|t| t.state == Some(TaskState::Completed))
    })
    .await;
    // Once only.
    assert!(w.a.resubmit_task_minting(&local, Vec::new()).await.is_err());
    w.daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_spend_cap_ends_the_task_and_kills_the_run() {
    let mut w = world(mode2_grant()).await;
    w.fake.script(Behaviour::Block);
    // $0.05 at $100 per million output tokens is 500 tokens; each call
    // wants 400.
    let local = w.send(Some("0.05"), Some(600)).await;
    let task = w.b_working().await;
    let mut refused = None;
    for _ in 0..10 {
        let (status, body) = w.model_call(None).await;
        if status != 200 {
            refused = Some((status, body));
            break;
        }
    }
    let (status, body) = refused.expect("the cap refused a call");
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"]["code"], "cap_spend");
    // Every call was clamped to what was left.
    assert!(
        w.mock
            .state
            .max_tokens
            .lock()
            .unwrap()
            .iter()
            .all(Option::is_some)
    );
    w.until("FAILED cap_spend", |r| {
        r.store().task(&local).unwrap().is_some_and(|t| {
            t.state == Some(TaskState::Failed) && t.reason.as_deref() == Some("cap_spend")
        })
    })
    .await;
    let view = w.a.store().task(&local).unwrap().unwrap();
    assert_eq!(view.resubmittable, Some(false));
    // The runtime was canceled (the kill), and the usage stayed in the cap.
    assert!(
        w.fake.cancel_calls().iter().any(|_| true),
        "runtime canceled"
    );
    let b_task = w
        .daemon
        .handle()
        .orchestrator()
        .store()
        .task(&task)
        .unwrap()
        .unwrap();
    assert_eq!(b_task.meta["runtime_stopped"], true);
    let spent: f64 = w.mock.state.all().iter().map(|k| k.usage).sum();
    assert!(spent <= 0.05 + 1e-9, "spent {spent}");
    w.until("final usage with cap_hit, key deleted", |r| {
        r.store()
            .task(&local)
            .unwrap()
            .and_then(|t| t.usage)
            .is_some_and(|u| u.is_final && u.cap_hit.as_deref() == Some("cap_spend"))
            && r.ledger().unwrap().iter().all(|e| e.state == "deleted")
    })
    .await;
    assert!(w.mock.state.live().is_empty());
    w.daemon.shutdown().await;
}

/// M2-06: a request that does not fit in what is left of the cap is
/// refused alone (413 `request_over_cap`); a turn the runtime then
/// completes with no call charged since ends `cap_spend`, one with a call
/// charged since completes. A request with `n > 1` over the cap is the
/// same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_over_the_cap_is_refused_and_the_turn_ends_on_the_cap() {
    let mut w = world(mode2_grant()).await;
    let url = format!("{}/chat/completions", w.proxy_url);
    let long =
        json!({"model": MODEL, "messages": [{"role": "user", "content": "a".repeat(30_000)}]});
    let many =
        json!({"model": MODEL, "n": 1_000_000, "messages": [{"role": "user", "content": "hi"}]});
    for (over, charged_after, want) in [
        (&long, false, "cap_spend"),
        (&long, true, "completed"),
        (&many, false, "cap_spend"),
    ] {
        w.fake.script(Behaviour::Block);
        let local = w.send(Some("0.06"), Some(600)).await;
        let _task = w.b_working().await;
        let (status, body) = http_post(&url, TOKEN, over).await;
        assert_eq!(status, 413, "{body}");
        assert_eq!(body["error"]["code"], "request_over_cap");
        if charged_after {
            let (status, body) = w.model_call(Some(10)).await;
            assert_eq!(status, 200, "{body}");
        }
        w.fake.release_blocked(&Behaviour::complete_text("done"));
        w.until(want, |r| {
            r.store().task(&local).unwrap().is_some_and(|t| match want {
                "completed" => t.state == Some(TaskState::Completed),
                _ => t.state == Some(TaskState::Failed) && t.reason.as_deref() == Some("cap_spend"),
            })
        })
        .await;
    }
    w.daemon.shutdown().await;
}

/// [`call_in_background`], returned once the mock has the call: the
/// proxy has it in flight, and the mock holds it there until
/// [`MockState::release_completions`](batonly_client::credentials::mock::MockState::release_completions).
async fn call_held_in_flight(w: &World) -> tokio::task::JoinHandle<(u16, Value)> {
    w.mock.state.hold_completions();
    let before = w.mock.state.completions_received();
    let in_flight = call_in_background(w);
    let deadline = tokio::time::Instant::now() + T;
    while w.mock.state.completions_received() == before {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the call never reached the model"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    in_flight
}

/// A model call of B's agent, sent in the background.
fn call_in_background(w: &World) -> tokio::task::JoinHandle<(u16, Value)> {
    let url = format!("{}/chat/completions", w.proxy_url);
    tokio::spawn(async move {
        http_post(
            &url,
            TOKEN,
            &json!({"model": MODEL, "max_tokens": 100, "messages": [{"role": "user", "content": "title?"}]}),
        )
        .await
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_in_flight_when_the_agent_finishes_is_metered_at_its_cost() {
    // Live #39: Hermes reports its task done while its title-generation
    // call is still running. The real proxy lets that call finish and
    // meters it at what it cost, not its reservation.
    let mut w = world(mode2_grant()).await;
    w.fake.script(Behaviour::Block);
    let local = w.send(Some("0.50"), Some(600)).await;
    let task = w.b_working().await;
    let in_flight = call_held_in_flight(&w).await;
    w.fake.release_blocked(&Behaviour::Complete {
        after_polls: 0,
        artifacts: vec![text_artifact("result", "Done.")],
    });
    // The driver waits for the call in the grace; then the call finishes.
    w.until_completing(&task).await;
    w.mock.state.release_completions();
    let (status, body) = in_flight.await.unwrap();
    assert_eq!(status, 200, "{body}");
    w.until("COMPLETED with the final usage", |r| {
        r.store().task(&local).unwrap().is_some_and(|t| {
            t.state == Some(TaskState::Completed) && t.usage.as_ref().is_some_and(|u| u.is_final)
        })
    })
    .await;
    let b_task = w
        .daemon
        .handle()
        .orchestrator()
        .store()
        .task(&task)
        .unwrap()
        .unwrap();
    let rec = b_task.consumption.record.unwrap();
    assert!(rec["cap_hit"].is_null());
    assert_eq!(rec["model"]["cost_source"], "provider_reported");
    let charged: f64 = rec["model"]["cost_usd"].as_str().unwrap().parse().unwrap();
    let billed: f64 = w.mock.state.all().iter().map(|k| k.usage).sum();
    assert!(
        (charged - billed).abs() < 1e-9,
        "charged {charged}, billed {billed}"
    );
    w.daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancel_during_the_completion_grace_sends_a_final_record_with_the_aborted_call() {
    let mut w = world(mode2_grant()).await;
    w.fake.script(Behaviour::Block);
    let local = w.send(Some("0.50"), Some(600)).await;
    let task = w.b_working().await;
    let in_flight = call_held_in_flight(&w).await;
    w.fake.release_blocked(&Behaviour::Complete {
        after_polls: 0,
        artifacts: vec![text_artifact("result", "Done.")],
    });
    // The driver is now in complete(), waiting for the call.
    w.until_completing(&task).await;
    let handle = w.daemon.handle();
    let orch = handle.orchestrator();
    assert_eq!(
        orch.store().task(&task).unwrap().unwrap().state,
        batonly_core::a2a::TaskState::Working
    );
    orch.cancel_by_provider(&task).await.unwrap();
    let (status, _) = in_flight.await.unwrap();
    assert_eq!(status, 403);
    let b_task = orch.store().task(&task).unwrap().unwrap();
    assert_eq!(b_task.state, batonly_core::a2a::TaskState::Canceled);
    let rec = b_task.consumption.record.unwrap();
    assert_eq!(rec["final"], true);
    assert_eq!(rec["turns"], 1);
    let charged: f64 = rec["model"]["cost_usd"].as_str().unwrap().parse().unwrap();
    assert!(charged > 0.0, "the aborted call is charged");
    w.until("A has the final record with the aborted call", |r| {
        r.store().task(&local).unwrap().is_some_and(|t| {
            t.state == Some(TaskState::Canceled)
                && t.usage.as_ref().is_some_and(|u| {
                    u.is_final && u.turns == 1 && u.cost_usd.as_deref().is_some_and(|c| c != "0")
                })
        })
    })
    .await;
    w.daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_in_flight_when_the_turn_fails_is_metered_at_its_cost() {
    // #169: a failed turn ends the session as a finished one does, so a
    // side call still running gets the grace instead of being aborted and
    // charged its reservation.
    let mut w = world(mode2_grant()).await;
    w.fake.script(Behaviour::Block);
    let local = w.send(Some("0.50"), Some(600)).await;
    let task = w.b_working().await;
    let in_flight = call_held_in_flight(&w).await;
    w.fake.release_blocked(&Behaviour::Fail {
        after_polls: 0,
        failure: RuntimeFailure::Error,
    });
    // The driver waits for the call in the grace; then the call finishes.
    w.until_completing(&task).await;
    w.mock.state.release_completions();
    let (status, body) = in_flight.await.unwrap();
    assert_eq!(status, 200, "{body}");
    w.until("FAILED with the final usage", |r| {
        r.store().task(&local).unwrap().is_some_and(|t| {
            t.state == Some(TaskState::Failed)
                && t.reason.as_deref() == Some("runtime_error")
                && t.usage.as_ref().is_some_and(|u| u.is_final)
        })
    })
    .await;
    let b_task = w
        .daemon
        .handle()
        .orchestrator()
        .store()
        .task(&task)
        .unwrap()
        .unwrap();
    let rec = b_task.consumption.record.unwrap();
    assert!(rec["cap_hit"].is_null());
    assert_eq!(rec["model"]["cost_source"], "provider_reported");
    let charged: f64 = rec["model"]["cost_usd"].as_str().unwrap().parse().unwrap();
    let billed: f64 = w.mock.state.all().iter().map(|k| k.usage).sum();
    assert!(
        (charged - billed).abs() < 1e-9,
        "charged {charged}, billed {billed}"
    );
    w.daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancel_after_a_failed_turn_sends_the_session_s_final_record() {
    // #169: while a failed turn's session waits for its last call, the
    // session stays registered, so a cancel then ends it and sends its own
    // final record (with the aborted call), not one signed from the last
    // known totals.
    let mut w = world(mode2_grant()).await;
    w.fake.script(Behaviour::Block);
    let local = w.send(Some("0.50"), Some(600)).await;
    let task = w.b_working().await;
    let in_flight = call_held_in_flight(&w).await;
    w.fake.release_blocked(&Behaviour::Fail {
        after_polls: 0,
        failure: RuntimeFailure::Error,
    });
    // The driver is now in the grace, waiting for the call.
    w.until_completing(&task).await;
    let handle = w.daemon.handle();
    let orch = handle.orchestrator();
    assert_eq!(
        orch.store().task(&task).unwrap().unwrap().state,
        batonly_core::a2a::TaskState::Working
    );
    orch.cancel_by_provider(&task).await.unwrap();
    let (status, _) = in_flight.await.unwrap();
    assert_eq!(status, 403);
    let b_task = orch.store().task(&task).unwrap().unwrap();
    assert_eq!(b_task.state, batonly_core::a2a::TaskState::Canceled);
    let rec = b_task.consumption.record.unwrap();
    assert_eq!(rec["final"], true);
    assert_eq!(rec["turns"], 1);
    let charged: f64 = rec["model"]["cost_usd"].as_str().unwrap().parse().unwrap();
    assert!(charged > 0.0, "the aborted call is charged");
    w.until("A has the final record with the aborted call", |r| {
        r.store().task(&local).unwrap().is_some_and(|t| {
            t.state == Some(TaskState::Canceled)
                && t.usage.as_ref().is_some_and(|u| {
                    u.is_final && u.turns == 1 && u.cost_usd.as_deref().is_some_and(|c| c != "0")
                })
        })
    })
    .await;
    w.daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_renewed_during_the_completion_grace_is_released_and_the_old_one_kept() {
    // #169: the proxy refuses a renewed key once the task is in its
    // completion grace; B then releases the new key `not_needed` and keeps
    // the old one (not "replaced", which would delete the key the call in
    // flight is using).
    let mut w = world(mode2_grant()).await;
    w.fake.script(Behaviour::Block);
    let local = w.send(Some("0.50"), Some(600)).await;
    let task = w.b_working().await;
    let first = w.mock.state.live()[0].clone();
    let first_id = w.a.ledger().unwrap()[0].credential_id.clone();
    // The mock holds the call in flight until the test releases it (#216:
    // a fixed delay could run out first under load).
    let in_flight = call_held_in_flight(&w).await;
    w.fake.release_blocked(&Behaviour::Complete {
        after_polls: 0,
        artifacts: vec![text_artifact("result", "Done.")],
    });
    // The driver is now in complete(), waiting for the call; B asks A for
    // a new key near the old one's deadline (`expiring`: A keeps the old
    // key live until B releases it), which A mints and sends.
    w.until_completing(&task).await;
    let mut row = w.a.ledger().unwrap()[0].clone();
    row.deadline_ms = u64::try_from(Timestamp::now().unix_millis()).unwrap() + 5 * 60 * 1000;
    w.a.store()
        .set_meta(
            &format!("requester/ledger/{first_id}"),
            &serde_json::to_string(&row).unwrap(),
        )
        .unwrap();
    let mut b = serde_json::Map::new();
    b.insert("task_id".into(), json!(task));
    b.insert("credential_id".into(), json!(first_id));
    b.insert("reason".into(), json!("expiring"));
    let a_id = w.a.device_id();
    assert!(w.daemon.handle().send_raw(&a_id, "credential.request", b));
    let fid = first_id.clone();
    w.until("the new key minted and released", |r| {
        r.ledger()
            .unwrap()
            .iter()
            .any(|e| e.credential_id != fid && e.state == "deleted")
    })
    .await;
    let handle = w.daemon.handle();
    let b_task = handle.orchestrator().store().task(&task).unwrap().unwrap();
    assert_eq!(
        b_task.state,
        batonly_core::a2a::TaskState::Working,
        "still in the grace"
    );
    assert_eq!(b_task.credential.unwrap().credential_id, first_id);
    assert!(
        w.mock.state.live().iter().any(|k| k.hash == first.hash),
        "the key in use is kept"
    );
    // The call finishes on the old key and the task completes.
    w.mock.state.release_completions();
    let (status, body) = in_flight.await.unwrap();
    assert_eq!(status, 200, "{body}");
    w.until("COMPLETED and every key deleted", |r| {
        r.store()
            .task(&local)
            .unwrap()
            .is_some_and(|t| t.state == Some(TaskState::Completed))
            && r.ledger().unwrap().iter().all(|e| e.state == "deleted")
    })
    .await;
    w.daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_replaced_while_a_call_uses_it_stays_live_until_the_call_is_costed() {
    // #195: a renewal outside the completion grace, while a model call
    // admitted with the old key is still running. B takes the new key but
    // holds back the old one's release until the call is done (and costed),
    // so A doesn't disable a key a call still needs; then releases it.
    let mut w = world(mode2_grant()).await;
    w.fake.script(Behaviour::Block);
    let local = w.send(Some("0.50"), Some(600)).await;
    let task = w.b_working().await;
    let first = w.mock.state.live()[0].clone();
    let first_id = w.a.ledger().unwrap()[0].credential_id.clone();
    let in_flight = call_held_in_flight(&w).await;
    // An `expiring` renewal, as B's timer sends near the deadline.
    let mut row = w.a.ledger().unwrap()[0].clone();
    row.deadline_ms = u64::try_from(Timestamp::now().unix_millis()).unwrap() + 5 * 60 * 1000;
    w.a.store()
        .set_meta(
            &format!("requester/ledger/{first_id}"),
            &serde_json::to_string(&row).unwrap(),
        )
        .unwrap();
    let mut b = serde_json::Map::new();
    b.insert("task_id".into(), json!(task));
    b.insert("credential_id".into(), json!(first_id));
    b.insert("reason".into(), json!("expiring"));
    let a_id = w.a.device_id();
    assert!(w.daemon.handle().send_raw(&a_id, "credential.request", b));
    let handle = w.daemon.handle();
    let b_cred = |h: &batonly_connector::daemon::DaemonHandle| {
        h.orchestrator()
            .store()
            .task(&task)
            .unwrap()
            .unwrap()
            .credential
            .unwrap()
    };
    let fid = first_id.clone();
    w.until("B takes the new key", |_| {
        b_cred(&handle).credential_id != fid
    })
    .await;
    // The call is still running on the old key: B holds its release back,
    // and A keeps it live.
    w.settle(Duration::from_secs(2)).await;
    assert_eq!(b_cred(&handle).replaced, vec![first_id.clone()]);
    let old_row =
        w.a.ledger()
            .unwrap()
            .into_iter()
            .find(|e| e.credential_id == first_id)
            .unwrap();
    assert_eq!(old_row.state, "live", "not released while a call uses it");
    assert!(old_row.disabled_ms.is_none(), "not disabled");
    assert!(
        w.mock.state.live().iter().any(|k| k.hash == first.hash),
        "the key in use is live"
    );
    // The call ends and is costed on the old key; B then releases it, and
    // A disables and deletes it with its spend noted.
    w.mock.state.release_completions();
    let (status, body) = in_flight.await.unwrap();
    assert_eq!(status, 200, "{body}");
    let fid = first_id.clone();
    w.until("the old key released and deleted", |r| {
        r.ledger()
            .unwrap()
            .iter()
            .any(|e| e.credential_id == fid && e.state == "deleted")
    })
    .await;
    assert_eq!(b_cred(&handle).replaced, Vec::<String>::new());
    let old_row =
        w.a.ledger()
            .unwrap()
            .into_iter()
            .find(|e| e.credential_id == first_id)
            .unwrap();
    assert!(
        old_row.disabled_ms.is_some(),
        "disabled before it was deleted"
    );
    assert!(
        old_row
            .usage_usd
            .as_deref()
            .is_some_and(|u| u.parse::<f64>().unwrap() > 0.0),
        "the call's spend on the old key is noted: {:?}",
        old_row.usage_usd
    );
    let b_task = handle.orchestrator().store().task(&task).unwrap().unwrap();
    assert_eq!(b_task.state, batonly_core::a2a::TaskState::Working);
    // The task ends: its key goes too.
    w.fake.release_blocked(&Behaviour::Complete {
        after_polls: 0,
        artifacts: vec![text_artifact("result", "Done.")],
    });
    w.until("COMPLETED and every key deleted", |r| {
        r.store()
            .task(&local)
            .unwrap()
            .is_some_and(|t| t.state == Some(TaskState::Completed))
            && r.ledger().unwrap().iter().all(|e| e.state == "deleted")
    })
    .await;
    assert!(w.mock.state.live().is_empty());
    w.daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_wall_clock_cap_ends_a_mode2_task() {
    let mut w = world(mode2_grant()).await;
    w.fake.script(Behaviour::Block);
    let local = w.send(Some("0.50"), Some(2)).await;
    w.until("FAILED cap_wall_clock", |r| {
        r.store().task(&local).unwrap().is_some_and(|t| {
            t.state == Some(TaskState::Failed) && t.reason.as_deref() == Some("cap_wall_clock")
        })
    })
    .await;
    // The proxy refuses the agent from then on.
    let (status, _) = w.model_call(None).await;
    assert_eq!(status, 403);
    w.until("key deleted", |r| {
        r.ledger().unwrap().iter().all(|e| e.state == "deleted")
    })
    .await;
    assert!(w.mock.state.live().is_empty());
    w.daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn renewals_are_bounded_and_replace_the_old_key() {
    // B's timer sends `credential.request` 10 minutes before expiry (unit
    // tested in orchestrator.rs with a manual clock); here the requests are
    // sent at once, and the rest is the real round trip. A's own $1.00
    // (the grant's maximum) is the cap, and renewals use it too.
    let mut w = world(mode2_grant()).await;
    w.fake.script(Behaviour::Block);
    let local = w.send(Some("1.00"), Some(600)).await;
    let view = w.a.store().task(&local).unwrap().unwrap();
    assert_eq!(
        view.caps.spend_usd.as_ref().map(|s| s.as_str().to_owned()),
        Some("1.00".into())
    );
    let task = w.b_working().await;
    let first = w.mock.state.live()[0].clone();
    assert!((first.limit - 1.0).abs() < 1e-9);
    let first_id = w.a.ledger().unwrap()[0].credential_id.clone();
    let a_id = w.a.device_id();
    let ask = |w: &World, cid: &str, reason: &str| {
        let mut b = serde_json::Map::new();
        b.insert("task_id".into(), json!(task));
        b.insert("credential_id".into(), json!(cid));
        b.insert("reason".into(), json!(reason));
        assert!(w.daemon.handle().send_raw(&a_id, "credential.request", b));
    };
    // H2: an `expiring` request for a key far from its deadline gets
    // nothing, nor does one naming a key that is not the task's.
    ask(&w, &first_id, "expiring");
    ask(&w, "019a7a3e-5c00-7000-8000-0000000000f9", "missing");
    w.settle(Duration::from_secs(2)).await;
    assert_eq!(w.a.ledger().unwrap().len(), 1, "no key minted");
    // Spend on the first key, then ask near its deadline: the new key's
    // limit is the cap minus what the provider reports for the first.
    let (status, body) = w.model_call(Some(50)).await;
    assert_eq!(status, 200, "{body}");
    // Near its deadline, the same request is answered.
    let mut row = w.a.ledger().unwrap()[0].clone();
    row.deadline_ms = u64::try_from(Timestamp::now().unix_millis()).unwrap() + 5 * 60 * 1000;
    w.a.store()
        .set_meta(
            &format!("requester/ledger/{first_id}"),
            &serde_json::to_string(&row).unwrap(),
        )
        .unwrap();
    ask(&w, &first_id, "expiring");
    w.until("a second key", |r| r.ledger().unwrap().len() == 2)
        .await;
    let first_usage = w
        .mock
        .state
        .all()
        .iter()
        .find(|k| k.hash == first.hash)
        .unwrap()
        .usage;
    assert!(first_usage > 0.0);
    let second = w
        .mock
        .state
        .all()
        .into_iter()
        .find(|k| k.hash != first.hash)
        .unwrap();
    // What is left, less the tenth the old key keeps for the calls B
    // starts on it before it switches.
    assert!(
        (second.limit - 0.9 * (1.0 - first_usage)).abs() < 2e-6,
        "limit {} after {first_usage} spent",
        second.limit
    );
    // B takes it and releases the first; A deletes that one.
    w.until("first key released and deleted", |r| {
        r.ledger()
            .unwrap()
            .iter()
            .any(|e| e.handle.as_deref() == Some(first.hash.as_str()) && e.state == "deleted")
    })
    .await;
    let live = w.mock.state.live();
    assert_eq!(live.len(), 1);
    assert_ne!(live[0].hash, first.hash);
    // Calls now go out with the new key.
    let (status, body) = w.model_call(Some(10)).await;
    assert_eq!(status, 200, "{body}");
    assert_ne!(live[0].key, first.key);
    let used = w.mock.state.all();
    assert!(used.iter().any(|k| k.hash == live[0].hash && k.usage > 0.0));
    // At most MAX_RENEWALS: `expiring` for the newest key each time; the
    // first renewal above was one of them.
    let newest = |r: &Requester| {
        r.ledger()
            .unwrap()
            .into_iter()
            .filter(|e| e.state != "deleted" && e.superseded_ms.is_none())
            .max_by_key(|e| e.created_ms)
            .unwrap()
            .credential_id
    };
    for _ in 1..batonly_client::requester::MAX_RENEWALS {
        let before = w.a.ledger().unwrap().len();
        let cid = newest(&w.a);
        near_deadline(&w.a, &cid);
        ask(&w, &cid, "expiring");
        w.until("a renewal", |r| r.ledger().unwrap().len() == before + 1)
            .await;
    }
    let cid = newest(&w.a);
    near_deadline(&w.a, &cid);
    ask(&w, &cid, "expiring");
    w.settle(Duration::from_secs(2)).await;
    assert_eq!(
        w.a.ledger().unwrap().len(),
        1 + batonly_client::requester::MAX_RENEWALS,
        "renewals capped"
    );
    // Each replaced key is deleted: one live key is left.
    let state = w.mock.state.clone();
    w.until("old keys deleted", |_| state.live().len() == 1)
        .await;
    // Cancel; everything is cleaned up.
    w.a.cancel_task(&local).unwrap();
    w.until("CANCELED and no keys", |r| {
        r.store()
            .task(&local)
            .unwrap()
            .is_some_and(|t| t.state == Some(TaskState::Canceled))
            && r.ledger().unwrap().iter().all(|e| e.state == "deleted")
    })
    .await;
    assert!(w.mock.state.live().is_empty());
    w.daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sweeper_deletes_stale_batonly_keys_only() {
    let w = world(mode2_grant()).await;
    let prefix = w.a.key_prefix();
    // Another app's key and another device's Batonly key.
    let other = w.mock.state.insert("my-own-key");
    let foreign = w
        .mock
        .state
        .insert("batonly-otherdev-019a7a3e-5c00-7000-8000-0000000000e1");
    // More than a page of keys before this device's orphans, so they are
    // only found on the second page.
    for i in 0..120 {
        w.mock.state.insert(&format!("unrelated-{i}"));
    }
    // Orphans of this device (minted, never recorded) from 2026-11-12: one
    // plain, one expired, one disabled (the API hides the last two unless
    // asked for them).
    let orphan = w
        .mock
        .state
        .insert(&format!("{prefix}019a7a3e-5c00-7000-8000-0000000000e1"));
    let expired = w.mock.state.insert_with(
        &format!("{prefix}019a7a3e-5c00-7000-8000-0000000000e2"),
        Some("2026-11-12T00:00:00Z"),
        false,
    );
    let disabled = w.mock.state.insert_with(
        &format!("{prefix}019a7a3e-5c00-7000-8000-0000000000e3"),
        None,
        true,
    );
    let provider = OpenRouterProvider::new(&w.mock.base_url, Secret::new(MGMT_KEY)).unwrap();
    let listed = provider.list(&prefix).await.unwrap();
    assert_eq!(
        listed.len(),
        3,
        "the second page, expired and disabled included"
    );
    // Refuses to delete a key that is not Batonly's.
    assert!(provider.revoke(&other).await.is_err());
    // A fresh start of A's side sweeps at once.
    drop(w.client);
    drop(w.a);
    let mut a = Requester::open(&w.a_dir).unwrap();
    a.set_credential_provider(Arc::new(provider));
    a.set_usage_settle(SETTLE);
    // Renewals are sized from the first read: the wait for a figure to
    // settle has its own tests (batonly-client, `mode2_own_caps`).
    a.set_renewal_settle(Duration::ZERO, Duration::ZERO, Duration::from_secs(3600));
    a.set_usage_settle_max(SETTLE);
    a.set_usage_settle_min(Duration::ZERO);
    let report = a.service_credentials().await.unwrap();
    assert!(report.swept);
    assert_eq!(report.deleted, 3);
    let live: Vec<String> = w.mock.state.live().iter().map(|k| k.hash.clone()).collect();
    assert!(!live.contains(&orphan));
    assert!(!live.contains(&expired));
    assert!(!live.contains(&disabled));
    assert!(live.contains(&other));
    assert!(live.contains(&foreign));
    w.daemon.shutdown().await;
}

/// The desktop app's backend in Mode 2: it says where the management key
/// goes while it is missing, then mints a key for a send, and a fresh one
/// for what is left when the task is sent again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_app_sends_and_resubmits_a_mode2_task_with_its_own_keys() {
    use batonly_client::backend::AppBackend;
    use batonly_client::model::SendTaskRequest;
    use batonly_client::relay_backend::{ModelKeys, RelayBackend};
    use batonly_connector::runtime::RuntimeFailure;

    let w = world(mode2_grant()).await;
    let World {
        _relay,
        mock,
        fake,
        daemon,
        proxy_url,
        b,
        a_dir,
        a,
        client,
        _dirs,
        ..
    } = w;
    // The app needs the data directory to itself.
    client.close().await;
    drop(a);
    let key_file = a_dir.join("openrouter-mgmt-test");
    // The app's settle waits (30 s after a disable, a figure unchanged for
    // 20 s) are pinned by batonly-client's own tests; here they would only
    // add 50 s of waiting, so the wait ends at the first read.
    let backend = Arc::new(
        RelayBackend::start_configured(
            &a_dir,
            None,
            ModelKeys {
                file: key_file.clone(),
                api_base: mock.base_url.clone(),
            },
            batonly_client::requester::Holder::DesktopApp,
            |r| r.set_renewal_settle(Duration::ZERO, Duration::ZERO, Duration::from_secs(3600)),
        )
        .unwrap(),
    );
    let blocking = |f: Box<dyn FnOnce() -> Value + Send>| tokio::task::spawn_blocking(f);
    let agent_key = format!("{b}/research");
    let deadline = tokio::time::Instant::now() + T;
    loop {
        let be = Arc::clone(&backend);
        let agents = blocking(Box::new(move || json!(be.agents().unwrap())))
            .await
            .unwrap();
        if agents.as_array().is_some_and(|a| !a.is_empty()) {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "no agent");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let request = SendTaskRequest {
        agent_key,
        skill_id: Some("summarise".into()),
        mode: 2,
        caps: Caps {
            spend_usd: Some("0.50".parse().unwrap()),
            wall_clock_s: Some(600),
            turns: None,
        },
        prompt: "Summarise.".into(),
        attachments: Vec::new(),
        follow_up_of: None,
        notices_shown_ms: None,
        mode3: None,
        card: None,
    };

    // No key file yet: the app says where it goes, and nothing is sent.
    assert_eq!(
        backend.missing_model_key().as_deref(),
        Some(key_file.display().to_string().as_str())
    );
    let be = Arc::clone(&backend);
    let r = request.clone();
    let e = tokio::task::spawn_blocking(move || be.send(r))
        .await
        .unwrap()
        .unwrap_err();
    assert!(e.to_string().contains("openrouter-mgmt-test"), "{e}");
    assert!(mock.state.live().is_empty());

    std::fs::write(&key_file, MGMT_KEY).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert_eq!(backend.missing_model_key(), None);
    fake.script(Behaviour::Block);
    let be = Arc::clone(&backend);
    let r = request.clone();
    let sent = tokio::task::spawn_blocking(move || be.send(r))
        .await
        .unwrap()
        .unwrap();
    let keys = mock.state.live();
    assert_eq!(keys.len(), 1);
    assert!((keys[0].limit - 0.5).abs() < 1e-9);

    // B's agent spends some, then fails: resubmittable.
    let deadline = tokio::time::Instant::now() + T;
    loop {
        let working = daemon
            .handle()
            .orchestrator()
            .store()
            .open_tasks()
            .unwrap()
            .iter()
            .any(|t| t.runtime.handle.is_some());
        if working {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "never WORKING");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let body =
        json!({"model": MODEL, "messages": [{"role": "user", "content": "hi"}], "max_tokens": 100});
    let (status, reply) = http_post(&format!("{proxy_url}/chat/completions"), TOKEN, &body).await;
    assert_eq!(status, 200, "{reply}");
    let cost = reply["usage"]["cost"].as_f64().unwrap();
    fake.release_blocked(&Behaviour::Fail {
        after_polls: 1,
        failure: RuntimeFailure::Error,
    });
    let until =
        |what: &'static str, local: String, cond: fn(&batonly_client::model::TaskView) -> bool| {
            let be = Arc::clone(&backend);
            async move {
                let deadline = tokio::time::Instant::now() + T;
                loop {
                    if be.task(&local).ok().as_ref().is_some_and(cond) {
                        return;
                    }
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "timed out waiting for {what}"
                    );
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        };
    until("FAILED with its final usage", sent.local_id.clone(), |t| {
        t.state == Some(TaskState::Failed)
            && t.resubmittable == Some(true)
            && t.usage.as_ref().is_some_and(|u| u.is_final)
    })
    .await;

    // Sent again from the app: a fresh key for what is left.
    fake.script(Behaviour::Complete {
        after_polls: 1,
        artifacts: vec![text_artifact("result", "Done the second time.")],
    });
    let be = Arc::clone(&backend);
    let id = sent.local_id.clone();
    let again = tokio::task::spawn_blocking(move || be.resubmit(&id))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(again.resubmit_of.as_deref(), Some(sent.local_id.as_str()));
    let fresh: Vec<_> = mock
        .state
        .live()
        .into_iter()
        .filter(|k| (k.limit - (0.5 - cost)).abs() < 2e-6)
        .collect();
    assert_eq!(
        fresh.len(),
        1,
        "a key for what is left: {:?}",
        mock.state.live()
    );
    until(
        "the second attempt COMPLETED",
        again.local_id.clone(),
        |t| t.state == Some(TaskState::Completed),
    )
    .await;
    // The app deletes the keys once B released them and their figure has
    // settled (here at the first read, see the settle times above).
    let deadline = tokio::time::Instant::now() + T;
    while !mock.state.live().is_empty() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "keys left: {:?}",
            mock.state.live()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    drop(backend);
    daemon.shutdown().await;
}

/// A TCP proxy to `upstream` for the relay's blob URLs. While `hold` is
/// set, each new connection whose request starts with `method` (`PUT` for
/// an upload, `GET` for a download) is accepted but not passed on, a
/// transfer that makes no progress, until it is cleared; `held` counts
/// those connections. Other requests go through.
fn holding_proxy(
    listener: tokio::net::TcpListener,
    upstream: std::net::SocketAddr,
    method: &'static [u8],
    hold: tokio::sync::watch::Receiver<bool>,
    held: Arc<std::sync::atomic::AtomicUsize>,
) {
    tokio::spawn(async move {
        loop {
            let Ok((mut down, _)) = listener.accept().await else {
                return;
            };
            let mut hold = hold.clone();
            let held = Arc::clone(&held);
            tokio::spawn(async move {
                let mut head = [0u8; 4];
                let deadline = tokio::time::Instant::now() + T;
                while down.peek(&mut head).await.unwrap_or(0) < head.len()
                    && tokio::time::Instant::now() < deadline
                {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                if head.starts_with(method) && *hold.borrow_and_update() {
                    held.fetch_add(1, Ordering::SeqCst);
                    let _ = hold.wait_for(|h| !*h).await;
                }
                let Ok(mut up) = tokio::net::TcpStream::connect(upstream).await else {
                    return;
                };
                let _ = tokio::io::copy_bidirectional(&mut down, &mut up).await;
            });
        }
    });
}

/// A TCP proxy to `upstream` for the relay's blob URLs that holds each
/// upload request (`PUT`) back for `pace` before passing it on, also on a
/// reused connection: a transfer of many files, each a short call. `puts`
/// counts them.
fn pacing_proxy(
    listener: tokio::net::TcpListener,
    upstream: std::net::SocketAddr,
    pace: Duration,
    puts: Arc<std::sync::atomic::AtomicUsize>,
) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    tokio::spawn(async move {
        loop {
            let Ok((down, _)) = listener.accept().await else {
                return;
            };
            let puts = Arc::clone(&puts);
            tokio::spawn(async move {
                let Ok(up) = tokio::net::TcpStream::connect(upstream).await else {
                    return;
                };
                let (mut down_r, mut down_w) = down.into_split();
                let (mut up_r, mut up_w) = up.into_split();
                tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut up_r, &mut down_w).await;
                });
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    let n = match down_r.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    // A request's head comes in one piece; its body waits
                    // for `100 Continue`.
                    if buf[..n].starts_with(b"PUT ") {
                        puts.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(pace).await;
                    }
                    if up_w.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
}

/// Which of A's file transfers hangs.
#[derive(Clone, Copy, PartialEq)]
enum Hung {
    /// The upload of a task's file, as it is sent.
    Upload,
    /// The download of a completed task's result file.
    Download,
    /// A task's eight files go up one by one, each a short call (3.5 s),
    /// while OpenRouter takes 4 s to answer a disable: a round must not be
    /// cut off at the end of each file.
    ManyFiles,
}

/// How long the paced proxy holds each upload back ([`Hung::ManyFiles`]).
const PACE: Duration = Duration::from_millis(3500);

/// #270: a Mode 2 task that ends while the desktop app transfers another
/// task's files has its key disabled during the transfer (the app's key
/// watch: every 10 s it reads the relay's deliveries and disables finished
/// keys), not once the transfer is over (up to its 10 min limit).
async fn a_key_finished_during_a_transfer_is_disabled(hung: Hung) {
    use base64::Engine as _;
    use batonly_client::backend::AppBackend;
    use batonly_client::model::SendTaskRequest;
    use batonly_client::relay_backend::{ModelKeys, RelayBackend};
    use batonly_core::a2a::{Artifact, Part};

    // The relay's blob URLs go through a proxy that can hold transfers.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let blob_url = format!("http://{}", listener.local_addr().unwrap());
    // Boxed: the set-up future is large (clippy::large_futures on Windows).
    let w = Box::pin(world_with(mode2_grant(), Some(blob_url))).await;
    let (hold, hold_rx) = tokio::sync::watch::channel(false);
    let held = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let method: &'static [u8] = match hung {
        Hung::Upload | Hung::ManyFiles => b"PUT ",
        Hung::Download => b"GET ",
    };
    let World {
        _relay: relay,
        mock,
        fake,
        daemon,
        b,
        a_dir,
        a,
        client,
        _dirs,
        ..
    } = w;
    if hung == Hung::ManyFiles {
        pacing_proxy(
            listener,
            relay.running.local_addr(),
            PACE,
            Arc::clone(&held),
        );
        // A slow but answering OpenRouter: each disable takes 4 s.
        *mock.state.update_delay.lock().unwrap() = Duration::from_secs(4);
    } else {
        holding_proxy(
            listener,
            relay.running.local_addr(),
            method,
            hold_rx,
            Arc::clone(&held),
        );
    }
    // The app needs the data directory to itself.
    client.close().await;
    drop(a);
    let key_file = a_dir.join("openrouter-mgmt-test");
    std::fs::write(&key_file, MGMT_KEY).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let results = a_dir.join("results");
    let backend = Arc::new(
        RelayBackend::start_with_keys(
            &a_dir,
            Some(results),
            ModelKeys {
                file: key_file,
                api_base: mock.base_url.clone(),
            },
        )
        .unwrap(),
    );
    let deadline = tokio::time::Instant::now() + T;
    loop {
        let be = Arc::clone(&backend);
        let agents = tokio::task::spawn_blocking(move || be.agents().unwrap())
            .await
            .unwrap();
        if agents.first().is_some_and(|a| a.accepts_files) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no agent taking files"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let request = |prompt: &str| SendTaskRequest {
        agent_key: format!("{b}/research"),
        skill_id: Some("summarise".into()),
        mode: 2,
        caps: Caps {
            spend_usd: Some("0.50".parse().unwrap()),
            wall_clock_s: Some(600),
            turns: None,
        },
        prompt: prompt.into(),
        attachments: Vec::new(),
        follow_up_of: None,
        notices_shown_ms: None,
        mode3: None,
        card: None,
    };
    // A send with files is refused at once while the app is not connected
    // to the relay ("Try again when it's back online"), as it is while the
    // app is still reconnecting on a loaded machine: try again until it is
    // connected, up to `T`. Any other answer is the result.
    let send = |r: SendTaskRequest| {
        let be = Arc::clone(&backend);
        tokio::task::spawn_blocking(move || {
            let start = std::time::Instant::now();
            loop {
                match be.send(r.clone()) {
                    Err(e)
                        if r.attachments.is_empty()
                            || !e.to_string().contains("connected to the relay") =>
                    {
                        return Err(e);
                    }
                    Err(e) if start.elapsed() >= T => {
                        return Err(batonly_client::backend::BackendError::Other(format!(
                            "the app was not connected to the relay within {T:?}: {e}"
                        )));
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(50)),
                    ok => return ok,
                }
            }
        })
    };

    // B runs one task at a time. Running and blocked at B, its key live:
    // for an upload, the task whose key is watched; for a download, the
    // task that will send a result file, the watched one queued behind it.
    let b_running = || {
        daemon
            .handle()
            .orchestrator()
            .store()
            .open_tasks()
            .unwrap()
            .iter()
            .any(|t| t.runtime.handle.is_some())
    };
    let until_running = async || {
        let deadline = tokio::time::Instant::now() + T;
        while !b_running() {
            assert!(tokio::time::Instant::now() < deadline, "never WORKING");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    fake.script(Behaviour::Block);
    send(request("Summarise.")).await.unwrap().unwrap();
    let first = mock.state.live();
    assert_eq!(first.len(), 1);
    let first = first[0].hash.clone();
    until_running().await;

    // A transfer that makes no progress meanwhile.
    hold.send_replace(true);
    let (watched, uploading) = match hung {
        // A second task's file, as it is sent.
        Hung::Upload => {
            let notes = a_dir.join("notes.txt");
            std::fs::write(&notes, "Quarterly numbers: 1, 2, 3.\n").unwrap();
            let mut r = request("Chart these.");
            r.attachments =
                batonly_client::files::describe(&[notes.display().to_string()]).unwrap();
            (first, Some(send(r)))
        }
        // A second task's eight files, each a short upload.
        Hung::ManyFiles => {
            let paths: Vec<String> = (0..8)
                .map(|i| {
                    let p = a_dir.join(format!("part-{i}.txt"));
                    std::fs::write(&p, format!("Part {i}: 1, 2, 3.\n")).unwrap();
                    p.display().to_string()
                })
                .collect();
            let mut r = request("Chart these.");
            r.attachments = batonly_client::files::describe(&paths).unwrap();
            (first, Some(send(r)))
        }
        // The first task's result file, once it completed (past the
        // inline limit, so B sends it as a blob), with the watched task
        // then running at B.
        Hung::Download => {
            fake.script(Behaviour::Block);
            send(request("Then this.")).await.unwrap().unwrap();
            let watched = mock
                .state
                .live()
                .into_iter()
                .find(|k| k.hash != first)
                .expect("the second task's key")
                .hash;
            let csv = "1,2,3\n".repeat(40 * 1024);
            fake.release_blocked(&Behaviour::Complete {
                after_polls: 1,
                artifacts: vec![Artifact {
                    artifact_id: "report".into(),
                    name: Some("report".into()),
                    description: None,
                    parts: vec![Part {
                        raw: Some(base64::engine::general_purpose::STANDARD.encode(&csv)),
                        filename: Some("chart.csv".into()),
                        media_type: Some("text/csv".into()),
                        ..Part::default()
                    }],
                    metadata: None,
                    extensions: Vec::new(),
                }],
            });
            (watched, None)
        }
    };
    let deadline = tokio::time::Instant::now() + T;
    while held.load(Ordering::SeqCst) == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "no transfer started"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The watched task is the one running at B now. For a download, any
    // running task is not enough (the first one may still be open at B): it
    // is the second that the agent has, blocked, for `release_blocked`.
    until_running().await;
    if hung == Hung::Download {
        let deadline = tokio::time::Instant::now() + T;
        while fake.submissions().len() < 2 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the watched task never reached the agent"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    assert!(
        !mock
            .state
            .all()
            .into_iter()
            .any(|k| k.hash == watched && k.disabled),
        "the watched key is live before its task ends"
    );

    // The watched task ends meanwhile: its key is disabled while the
    // transfer still hangs, within the watch's 10 s and a round's reading
    // (30 s allowed for a loaded machine).
    fake.release_blocked(&Behaviour::Complete {
        after_polls: 1,
        artifacts: vec![text_artifact("result", "Done.")],
    });
    let ended = tokio::time::Instant::now();
    loop {
        let k = mock
            .state
            .all()
            .into_iter()
            .find(|k| k.hash == watched)
            .unwrap();
        if k.disabled {
            break;
        }
        if ended.elapsed() >= Duration::from_secs(30) {
            // Let the transfer go, so the app can stop.
            hold.send_replace(false);
            panic!("the finished key is still live during the transfer: {k:?}");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if hung != Hung::ManyFiles {
        assert_eq!(
            held.load(Ordering::SeqCst),
            1,
            "the transfer was still held, not tried again"
        );
    }
    if let Some(s) = &uploading {
        assert!(!s.is_finished(), "the upload was still going on");
    }

    // The transfer goes through once let go.
    hold.send_replace(false);
    if let Some(s) = uploading {
        let sent = s.await.unwrap().unwrap();
        let files = if hung == Hung::ManyFiles { 8 } else { 1 };
        assert_eq!(sent.attachments.len(), files);
    } else {
        let deadline = tokio::time::Instant::now() + T;
        loop {
            let be = Arc::clone(&backend);
            let tasks = tokio::task::spawn_blocking(move || be.tasks().unwrap())
                .await
                .unwrap();
            if tasks.iter().any(|t| {
                t.artifacts
                    .iter()
                    .any(|a| a.name == "chart.csv" && a.local_path.is_some())
            }) {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the result file never arrived"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    tokio::task::spawn_blocking(move || drop(backend))
        .await
        .unwrap();
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_app_disables_a_finished_key_while_it_uploads_files() {
    Box::pin(a_key_finished_during_a_transfer_is_disabled(Hung::Upload)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_app_disables_a_finished_key_while_it_downloads_results() {
    Box::pin(a_key_finished_during_a_transfer_is_disabled(Hung::Download)).await;
}

/// The key watch runs across all of a transfer's files: a round whose
/// slow disable outlasts one file's upload is not cut off (and restarted
/// 10 s later) at the end of each file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_app_disables_a_finished_key_while_it_uploads_many_short_files() {
    Box::pin(a_key_finished_during_a_transfer_is_disabled(
        Hung::ManyFiles,
    ))
    .await;
}

/// A `credential.request` from B changes no task, but makes key
/// housekeeping due at once for a caller that does it outside its sync
/// passes (the desktop app), so B's request isn't left for its clock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_request_makes_key_housekeeping_due() {
    let mut w = world(mode2_grant()).await;
    w.fake.script(Behaviour::Block);
    let _local = w.send(Some("1.00"), Some(600)).await;
    let task = w.b_working().await;
    let first_id = w.a.ledger().unwrap()[0].credential_id.clone();
    w.a.set_keys_in_sync(false);
    let _ = w.a.take_keys_wanted();
    near_deadline(&w.a, &first_id);
    let mut b = serde_json::Map::new();
    b.insert("task_id".into(), json!(task));
    b.insert("credential_id".into(), json!(first_id));
    b.insert("reason".into(), json!("expiring"));
    let a_id = w.a.device_id();
    assert!(w.daemon.handle().send_raw(&a_id, "credential.request", b));
    let deadline = tokio::time::Instant::now() + T;
    let mut wanted = false;
    while !wanted {
        assert!(tokio::time::Instant::now() < deadline, "never due");
        w.settle(Duration::from_millis(200)).await;
        wanted = w.a.take_keys_wanted();
    }
    // Not answered inside the sync: left to the caller's own pass.
    assert_eq!(w.a.ledger().unwrap().len(), 1);
    w.a.service_credentials().await.unwrap();
    assert_eq!(w.a.ledger().unwrap().len(), 2, "answered");
}

/// The sync inside a settling does only the disables of finished keys:
/// no mint (a renewal B asked for waits for the caller's own pass), so
/// dropping it midway cuts no mint off. Dropped midway, it leaves key
/// housekeeping in later syncs as it was (off for the desktop app).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_disables_only_sync_mints_nothing_and_dropped_changes_nothing() {
    use batonly_client::requester::SyncKeys;

    let mut w = world(mode2_grant()).await;
    w.fake.script(Behaviour::Block);
    let _local = w.send(Some("1.00"), Some(600)).await;
    let task = w.b_working().await;
    let first_id = w.a.ledger().unwrap()[0].credential_id.clone();
    w.a.set_keys_in_sync(false);
    near_deadline(&w.a, &first_id);
    let mut b = serde_json::Map::new();
    b.insert("task_id".into(), json!(task));
    b.insert("credential_id".into(), json!(first_id));
    b.insert("reason".into(), json!("expiring"));
    let a_id = w.a.device_id();
    assert!(w.daemon.handle().send_raw(&a_id, "credential.request", b));
    // Dropped midway, more than once.
    for _ in 0..3 {
        let _ = tokio::time::timeout(
            Duration::from_millis(100),
            w.a.sync_with(
                &mut w.client,
                Duration::from_secs(1),
                SyncKeys::Disables,
                |_| false,
                |_| {},
            ),
        )
        .await;
        assert!(!w.a.keys_in_sync());
    }
    // Run to its end: the request is received, nothing minted.
    let deadline = tokio::time::Instant::now() + T;
    while !w.a.take_keys_wanted() {
        assert!(tokio::time::Instant::now() < deadline, "no request");
        w.a.sync_with(
            &mut w.client,
            Duration::from_millis(200),
            SyncKeys::Disables,
            |_| false,
            |_| {},
        )
        .await
        .unwrap();
    }
    assert!(!w.a.keys_in_sync());
    // Plain syncs don't answer it either (housekeeping stays off).
    w.settle(Duration::from_secs(1)).await;
    assert_eq!(w.a.ledger().unwrap().len(), 1, "nothing minted");
    w.a.service_credentials().await.unwrap();
    assert_eq!(w.a.ledger().unwrap().len(), 2, "answered by the own pass");
}

/// B's connector resubmits an interrupted Mode 2 task by itself (#43) and
/// asks for a key (`credential.request`, `missing`, no key named): A
/// answers once, for the attempt it linked, capped at what the old attempt
/// left; a made-up task, or a second request, gets nothing more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_automatic_resubmission_gets_one_fresh_key_for_what_is_left() {
    use batonly_connector::runtime::RuntimeFailure;

    let mut w = world(mode2_grant()).await;
    w.fake.script(Behaviour::Block);
    let local = w.send(Some("0.50"), Some(600)).await;
    w.b_working().await;
    let (status, body) = w.model_call(Some(100)).await;
    assert_eq!(status, 200, "{body}");
    let cost = body["usage"]["cost"].as_f64().unwrap();
    w.fake.release_blocked(&Behaviour::Fail {
        after_polls: 1,
        failure: RuntimeFailure::Error,
    });
    w.until("FAILED with its final usage, key released", |r| {
        r.store().task(&local).unwrap().is_some_and(|t| {
            t.state == Some(TaskState::Failed) && t.usage.as_ref().is_some_and(|u| u.is_final)
        }) && r.ledger().unwrap().iter().all(|e| e.state != "live")
    })
    .await;

    // What A holds once B's automatic resubmission started (#133's
    // seeding): the old task marked, the new attempt linked to it.
    let store = batonly_client::requester::open_store(&w.a_dir).unwrap();
    let mut old = store.task(&local).unwrap().unwrap();
    old.resubmitted = true;
    old.version += 1;
    store.put_task(&old).unwrap();
    let mut new = old.clone();
    new.local_id = "auto-attempt-2".into();
    new.task_id = Some("b-task-2".into());
    new.resubmit_of = Some(local.clone());
    new.resubmitted = false;
    new.state = Some(TaskState::Working);
    new.usage = None;
    store.put_task(&new).unwrap();
    let peer = w.b.clone();
    let ask = |task: &str| {
        (
            format!("requester/credreq/{peer}/{task}"),
            json!({"task_id": task, "reason": "missing", "peer": peer}).to_string(),
        )
    };
    // Not linked by B's resubmitted_as: nothing.
    let mut unmarked = old.clone();
    unmarked.resubmitted = false;
    unmarked.version += 1;
    store.put_task(&unmarked).unwrap();
    let (ask_key, ask_body) = ask("b-task-2");
    store.set_meta(&ask_key, &ask_body).unwrap();
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!(r.renewed, 0, "{r:?}");
    assert!(store.meta(&ask_key).unwrap().is_none(), "refused");
    old.version = unmarked.version + 1;
    store.put_task(&old).unwrap();
    store.set_meta(&ask_key, &ask_body).unwrap();
    // A made-up task of B's: nothing.
    let (fake_key, fake_body) = ask("made-up");
    store.set_meta(&fake_key, &fake_body).unwrap();

    let before = w.mock.state.live().len();
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!(r.renewed, 1, "{r:?}");
    let keys: Vec<_> =
        w.a.ledger()
            .unwrap()
            .into_iter()
            .filter(|e| e.local_id == "auto-attempt-2")
            .collect();
    assert_eq!(keys.len(), 1);
    let minted = w
        .mock
        .state
        .live()
        .into_iter()
        .find(|k| k.name == keys[0].name)
        .expect("live at the provider");
    assert!(
        (minted.limit - (0.5 - cost)).abs() < 2e-6,
        "limit {} for {cost} spent",
        minted.limit
    );
    assert_eq!(w.mock.state.live().len(), before + 1, "one key only");
    // Both requests are answered or dropped; asking again gets nothing new.
    assert!(store.meta(&ask_key).unwrap().is_none());
    assert!(store.meta(&fake_key).unwrap().is_none());
    store.set_meta(&ask_key, &ask_body).unwrap();
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!(r.renewed, 0, "the attempt has a key now: {r:?}");
    // The attempt's cap is what was left, so a renewal of its key gets no
    // more than that either (not the 0.50 B's caps named).
    let saved = store.task("auto-attempt-2").unwrap().unwrap();
    let left: f64 = saved
        .caps
        .spend_usd
        .as_ref()
        .unwrap()
        .as_str()
        .parse()
        .unwrap();
    assert!((left - (0.5 - cost)).abs() < 2e-6, "cap {left}");
    near_deadline(&w.a, &keys[0].credential_id);
    let renew = json!({"task_id": "b-task-2", "reason": "expiring", "peer": peer, "credential_id": keys[0].credential_id}).to_string();
    store.set_meta(&ask_key, &renew).unwrap();
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!(r.renewed, 1, "{r:?}");
    let renewed =
        w.a.ledger()
            .unwrap()
            .into_iter()
            .filter(|e| e.local_id == "auto-attempt-2")
            .max_by_key(|e| e.created_ms)
            .unwrap();
    let key = w
        .mock
        .state
        .live()
        .into_iter()
        .find(|k| k.name == renewed.name)
        .expect("the renewal is live");
    assert!(
        key.limit <= 0.5 - cost + 1e-6,
        "renewal limit {}",
        key.limit
    );
    w.daemon.shutdown().await;
}

/// An attempt that never got a key does not make A forget what the attempts
/// before it spent (#37): B seeds attempt 2 with the full cap, never asks
/// for its key, fails it and seeds attempt 3; attempt 3's first key is
/// still capped at what attempt 1 left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_keyless_attempt_does_not_reset_what_is_left() {
    use batonly_connector::runtime::RuntimeFailure;

    let mut w = world(mode2_grant()).await;
    w.fake.script(Behaviour::Block);
    let local = w.send(Some("0.50"), Some(600)).await;
    w.b_working().await;
    let (status, body) = w.model_call(Some(100)).await;
    assert_eq!(status, 200, "{body}");
    let cost = body["usage"]["cost"].as_f64().unwrap();
    assert!(cost > 0.0);
    w.fake.release_blocked(&Behaviour::Fail {
        after_polls: 1,
        failure: RuntimeFailure::Error,
    });
    w.until("FAILED with its final usage, key released", |r| {
        r.store().task(&local).unwrap().is_some_and(|t| {
            t.state == Some(TaskState::Failed) && t.usage.as_ref().is_some_and(|u| u.is_final)
        }) && r.ledger().unwrap().iter().all(|e| e.state != "live")
    })
    .await;

    let store = batonly_client::requester::open_store(&w.a_dir).unwrap();
    let mut old = store.task(&local).unwrap().unwrap();
    old.resubmitted = true;
    old.version += 1;
    store.put_task(&old).unwrap();
    // Attempt 2: seeded with the full cap, never got a key, failed.
    let mut second = old.clone();
    second.local_id = "auto-attempt-2".into();
    second.task_id = Some("b-task-2".into());
    second.resubmit_of = Some(local.clone());
    second.resubmitted = true;
    second.state = Some(TaskState::Failed);
    second.resubmittable = Some(true);
    second.usage = None;
    store.put_task(&second).unwrap();
    // Attempt 3, asking for its first key.
    let mut third = second.clone();
    third.local_id = "auto-attempt-3".into();
    third.task_id = Some("b-task-3".into());
    third.resubmit_of = Some("auto-attempt-2".into());
    third.resubmitted = false;
    third.state = Some(TaskState::Working);
    store.put_task(&third).unwrap();
    let peer = w.b.clone();
    store
        .set_meta(
            &format!("requester/credreq/{peer}/b-task-3"),
            &json!({"task_id": "b-task-3", "reason": "missing", "peer": peer}).to_string(),
        )
        .unwrap();
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!(r.renewed, 1, "{r:?}");
    let keys: Vec<_> =
        w.a.ledger()
            .unwrap()
            .into_iter()
            .filter(|e| e.local_id == "auto-attempt-3")
            .collect();
    assert_eq!(keys.len(), 1);
    let minted = w
        .mock
        .state
        .live()
        .into_iter()
        .find(|k| k.name == keys[0].name)
        .expect("live at the provider");
    assert!(
        (minted.limit - (0.5 - cost)).abs() < 2e-6,
        "limit {} for {cost} spent by attempt 1",
        minted.limit
    );
    w.daemon.shutdown().await;
}

/// #150: B keeps the key sealed in the `SendMessage`, spends with it, and
/// answers with an internal error, so A records `connector_fault` (no task
/// on B). A deletes that key at once, and sending the task again is capped
/// at what the provider says the key left, not the full cap again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connector_fault_attempt_loses_its_key_and_again_gets_only_what_is_left() {
    let mut w = world(mode2_grant()).await;
    w.fake.script(Behaviour::Block);
    let local = w.send(Some("0.50"), Some(600)).await;
    w.b_working().await;
    let (status, body) = w.model_call(Some(100)).await;
    assert_eq!(status, 200, "{body}");
    let cost = body["usage"]["cost"].as_f64().unwrap();
    assert!(cost > 0.0 && cost < 0.5);
    // What A records for an INTERNAL_ERROR answer to its SendMessage.
    let store = batonly_client::requester::open_store(&w.a_dir).unwrap();
    let mut v = store.task(&local).unwrap().unwrap();
    v.task_id = None;
    v.state = None;
    v.usage = None;
    v.reason = Some("connector_fault".into());
    v.resubmittable = Some(true);
    v.version += 1;
    store.put_task(&v).unwrap();
    let first =
        w.a.ledger()
            .unwrap()
            .into_iter()
            .find(|e| e.local_id == local)
            .unwrap();

    // Disabled first, then deleted once settled (no final record: after
    // the settle time, #159).
    assert!(w.a.settle_keys(&local, T).await.unwrap());
    assert!(
        w.mock.state.live().iter().all(|k| k.name != first.name),
        "the faulted attempt's key is deleted"
    );
    let noted =
        w.a.ledger()
            .unwrap()
            .into_iter()
            .find(|e| e.credential_id == first.credential_id)
            .unwrap();
    assert_eq!(noted.state, "deleted");
    assert!(
        noted.usage_usd.is_some(),
        "its spend was read before deleting it"
    );

    let again = w.a.resubmit_task_minting(&local, Vec::new()).await.unwrap();
    assert_eq!(again.task.resubmit_of.as_deref(), Some(local.as_str()));
    let key =
        w.a.ledger()
            .unwrap()
            .into_iter()
            .find(|e| e.local_id == again.task.local_id)
            .expect("a key for the new task");
    let minted = w
        .mock
        .state
        .live()
        .into_iter()
        .find(|k| k.name == key.name)
        .expect("live at the provider");
    assert!(
        (minted.limit - (0.5 - cost)).abs() < 2e-6,
        "limit {} for {cost} spent",
        minted.limit
    );
    w.daemon.shutdown().await;
}

/// #150 (S1): after B rejects A's resubmission, A may resubmit the old
/// task again (B keeps it resubmittable, #139), and the rejected attempt's
/// spend still counts: a B that ran an attempt and called it rejected
/// gains nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_rejected_resubmission_a_may_resubmit_and_its_spend_counts() {
    Box::pin(earlier_attempt_spend_counts(false)).await;
}

/// #139: the same after the relay expired A's resubmission (`undelivered`):
/// A may resubmit again, and the expired attempt's key still counts, since
/// the relay's notice is only a hint (B may have fetched it unacked).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_an_undelivered_resubmission_a_may_resubmit_and_its_spend_counts() {
    Box::pin(earlier_attempt_spend_counts(true)).await;
}

async fn earlier_attempt_spend_counts(undelivered: bool) {
    use batonly_connector::runtime::RuntimeFailure;

    let mut w = world(mode2_grant()).await;
    w.fake.script(Behaviour::Block);
    let local = w.send(Some("0.50"), Some(600)).await;
    w.b_working().await;
    let (status, body) = w.model_call(Some(100)).await;
    assert_eq!(status, 200, "{body}");
    let cost = body["usage"]["cost"].as_f64().unwrap();
    w.fake.release_blocked(&Behaviour::Fail {
        after_polls: 1,
        failure: RuntimeFailure::Error,
    });
    w.until("FAILED, resubmittable, with its final usage", |r| {
        r.store().task(&local).unwrap().is_some_and(|t| {
            t.state == Some(TaskState::Failed)
                && t.resubmittable == Some(true)
                && t.usage.as_ref().is_some_and(|u| u.is_final)
        })
    })
    .await;
    // A's first resubmission, which B rejected; its key spent 0.10.
    let store = batonly_client::requester::open_store(&w.a_dir).unwrap();
    let mut old = store.task(&local).unwrap().unwrap();
    old.resubmitted = true;
    old.version += 1;
    store.put_task(&old).unwrap();
    let mut refused = old.clone();
    refused.local_id = "refused-attempt".into();
    refused.task_id = None;
    refused.resubmit_of = Some(local.clone());
    refused.resubmitted = false;
    if undelivered {
        refused.state = None;
        refused.delivery = batonly_client::model::DeliveryState::Expired;
        refused.reason = Some("undelivered".into());
    } else {
        refused.state = Some(TaskState::Rejected);
        refused.reason = Some("request_refused".into());
    }
    refused.usage = None;
    store.put_task(&refused).unwrap();
    let mut row =
        w.a.ledger()
            .unwrap()
            .into_iter()
            .find(|e| e.local_id == local)
            .unwrap();
    row.credential_id = "0197e000-0000-7000-8000-00000000abcd".into();
    row.name = format!("{}{}", w.a.key_prefix(), row.credential_id);
    row.local_id = "refused-attempt".into();
    row.state = "deleted".into();
    row.usage_usd = Some("0.10".into());
    store
        .set_meta(
            &format!("requester/ledger/{}", row.credential_id),
            &serde_json::to_string(&row).unwrap(),
        )
        .unwrap();

    let r = w.a.resubmit_task_minting(&local, Vec::new()).await.unwrap();
    let key =
        w.a.ledger()
            .unwrap()
            .into_iter()
            .find(|e| e.local_id == r.task.local_id)
            .expect("a key for the new attempt");
    let minted = w
        .mock
        .state
        .live()
        .into_iter()
        .find(|k| k.name == key.name)
        .expect("live at the provider");
    assert!(
        (minted.limit - (0.5 - cost - 0.10)).abs() < 2e-6,
        "limit {} for {cost} + 0.10 spent",
        minted.limit
    );
    // That one is not rejected: no third.
    assert!(w.a.resubmit_task_minting(&local, Vec::new()).await.is_err());
    w.daemon.shutdown().await;
}

/// #142 (F3): renewals count over the whole resubmission chain, so a B
/// that resubmits doesn't get a fresh budget of renewals per attempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn renewals_are_counted_over_the_resubmission_chain() {
    let mut w = world(mode2_grant()).await;
    w.fake.script(Behaviour::Block);
    let local = w.send(Some("0.50"), Some(600)).await;
    let task = w.b_working().await;
    w.until("A knows B's task", |r| {
        r.store()
            .task(&local)
            .unwrap()
            .is_some_and(|t| t.task_id.as_deref() == Some(task.as_str()))
    })
    .await;
    let store = batonly_client::requester::open_store(&w.a_dir).unwrap();
    // This task is attempt 2: attempt 1 already had four renewals.
    let mut now = store.task(&local).unwrap().unwrap();
    let mut first = now.clone();
    first.local_id = "attempt-1".into();
    first.task_id = Some("b-attempt-1".into());
    first.state = Some(TaskState::Failed);
    first.resubmittable = Some(true);
    first.resubmitted = true;
    store.put_task(&first).unwrap();
    now.resubmit_of = Some("attempt-1".into());
    now.version += 1;
    store.put_task(&now).unwrap();
    let mine =
        w.a.ledger()
            .unwrap()
            .into_iter()
            .find(|e| e.local_id == local)
            .unwrap();
    for i in 0..5 {
        let mut e = mine.clone();
        e.credential_id = format!("0197e000-0000-7000-8000-0000000000{i:02}");
        e.name = format!("{}{}", w.a.key_prefix(), e.credential_id);
        e.local_id = "attempt-1".into();
        e.state = "deleted".into();
        e.usage_usd = Some("0.00".into());
        store
            .set_meta(
                &format!("requester/ledger/{}", e.credential_id),
                &serde_json::to_string(&e).unwrap(),
            )
            .unwrap();
    }
    let peer = w.b.clone();
    let ask = |cid: &str| {
        near_deadline_in(&store, cid);
        store
            .set_meta(
                &format!("requester/credreq/{peer}/{task}"),
                &json!({"task_id": task, "credential_id": cid, "reason": "expiring", "peer": peer})
                    .to_string(),
            )
            .unwrap();
    };
    // The fifth renewal of the chain is answered...
    ask(&mine.credential_id);
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!(r.renewed, 1, "{r:?}");
    let newest =
        w.a.ledger()
            .unwrap()
            .into_iter()
            .filter(|e| e.local_id == local && e.state == "live")
            .max_by_key(|e| e.created_ms)
            .unwrap();
    assert_ne!(newest.credential_id, mine.credential_id);
    assert!(!newest.pending, "its provide was queued");
    // ... a sixth is not, though this attempt has had only one.
    ask(&newest.credential_id);
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!(r.renewed, 0, "{r:?}");
    assert_eq!(
        w.a.ledger()
            .unwrap()
            .iter()
            .filter(|e| e.local_id == local)
            .count(),
        2
    );
    w.daemon.shutdown().await;
}

/// #142 (F5): A minted a renewal for B's request and stopped before the
/// `credential.provide` (and the ledger changes stored with it) went in.
/// On the next pass that key is `unsent`: deleted, not counted, and B's
/// request, still stored, is answered with a fresh key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_renewal_minted_but_never_sent_is_answered_again() {
    let mut w = world(mode2_grant()).await;
    w.fake.script(Behaviour::Block);
    let local = w.send(Some("0.50"), Some(600)).await;
    let task = w.b_working().await;
    w.until("A knows B's task", |r| {
        r.store()
            .task(&local)
            .unwrap()
            .is_some_and(|t| t.task_id.as_deref() == Some(task.as_str()))
    })
    .await;
    let store = batonly_client::requester::open_store(&w.a_dir).unwrap();
    let mine =
        w.a.ledger()
            .unwrap()
            .into_iter()
            .find(|e| e.local_id == local)
            .unwrap();
    // The leftover: minted (live at the provider), pending, never sent.
    let mut left = mine.clone();
    left.credential_id = "0197e000-0000-7000-8000-0000000000ee".into();
    left.name = format!("{}{}", w.a.key_prefix(), left.credential_id);
    left.handle = Some(w.mock.state.insert(&left.name));
    left.created_ms += 1;
    left.pending = true;
    store
        .set_meta(
            &format!("requester/ledger/{}", left.credential_id),
            &serde_json::to_string(&left).unwrap(),
        )
        .unwrap();
    let peer = w.b.clone();
    near_deadline(&w.a, &mine.credential_id);
    store
        .set_meta(
            &format!("requester/credreq/{peer}/{task}"),
            &json!({"task_id": task, "credential_id": mine.credential_id, "reason": "expiring", "peer": peer})
                .to_string(),
        )
        .unwrap();
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!(r.renewed, 1, "{r:?}");
    let ledger = w.a.ledger().unwrap();
    let gone = ledger
        .iter()
        .find(|e| e.credential_id == left.credential_id)
        .unwrap();
    assert_eq!(gone.state, "deleted");
    assert!(
        w.mock
            .state
            .live()
            .iter()
            .all(|k| Some(&k.hash) != left.handle.as_ref()),
        "the unsent key is deleted at the provider"
    );
    let fresh: Vec<_> = ledger
        .iter()
        .filter(|e| {
            e.local_id == local
                && e.state == "live"
                && e.credential_id != left.credential_id
                && e.credential_id != mine.credential_id
        })
        .collect();
    assert_eq!(fresh.len(), 1, "{ledger:?}");
    assert!(!fresh[0].pending);
    let old = ledger
        .iter()
        .find(|e| e.credential_id == mine.credential_id)
        .unwrap();
    assert!(old.superseded_ms.is_some(), "the key it replaces is marked");
    assert!(gone.unsent, "still marked once deleted");
    // Deleted, it still doesn't count: the next request, naming the fresh
    // key, is answered as this chain's second renewal, not its third.
    near_deadline(&w.a, &fresh[0].credential_id);
    store
        .set_meta(
            &format!("requester/credreq/{peer}/{task}"),
            &json!({"task_id": task, "credential_id": fresh[0].credential_id, "reason": "expiring", "peer": peer})
                .to_string(),
        )
        .unwrap();
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!(r.renewed, 1, "{r:?}");
    let counted =
        w.a.ledger()
            .unwrap()
            .into_iter()
            .filter(|e| e.local_id == local && !e.unsent)
            .count();
    assert_eq!(counted, 3, "the first key and two renewals");
    w.daemon.shutdown().await;
}

/// B's grant resubmits interrupted tasks by itself; the Mode 2 attempt asks
/// A for a key (`credential.request`, `missing`, no `credential_id`), and
/// A, following the attempt (#133), answers it (#137): the attempt runs
/// with A's new key and completes on both sides. The path where A never
/// answers is covered B-side in `auto_resubmit.rs`
/// (`a_mode_2_resubmission_with_no_key_from_a_fails_and_frees_its_slot`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b_s_automatic_mode2_attempt_gets_a_key_from_a_and_completes() {
    let grant = GrantSpec {
        auto_resubmit: 1,
        ..mode2_grant()
    };
    let mut w = world(grant).await;
    w.fake.script(Behaviour::Block);
    let local = w.send(Some("0.50"), Some(600)).await;
    let first = w.b_working().await;
    // The runtime drops the turn by itself (interrupted).
    w.fake
        .release_blocked(&Behaviour::CancelUnrequested { after_polls: 1 });

    let orch = w.daemon.handle().orchestrator().clone();
    let attempt = |o: &batonly_connector::orchestrator::Orchestrator| {
        o.store()
            .task(&first)
            .unwrap()
            .and_then(|t| t.resubmitted_as)
            .and_then(|id| o.store().task(&id).unwrap())
    };
    let seeded = |r: &Requester| {
        r.store()
            .tasks()
            .unwrap()
            .into_iter()
            .find(|v| v.resubmit_of.as_deref() == Some(local.as_str()))
    };
    w.until("the attempt completed on B and on A", |r| {
        attempt(&orch).is_some_and(|t| t.state.is_terminal())
            && seeded(r).is_some_and(|v| v.state.is_some_and(TaskState::is_terminal))
    })
    .await;
    let t = attempt(&orch).unwrap();
    assert!(t.connector_resubmission);
    assert_eq!(t.attempt, 2);
    assert_eq!(t.state, batonly_core::a2a::TaskState::Completed);
    let cid = t
        .credential
        .as_ref()
        .expect("the key A sent")
        .credential_id
        .clone();
    assert!(
        orch.store().open_tasks().unwrap().is_empty(),
        "the slot is free"
    );

    let v = seeded(&w.a).unwrap();
    assert_eq!(v.state, Some(TaskState::Completed));
    assert_eq!(v.task_id.as_deref(), Some(t.task_id.as_str()));
    let old = w.a.store().task(&local).unwrap().unwrap();
    assert!(old.resubmitted);
    let keys: Vec<_> =
        w.a.ledger()
            .unwrap()
            .into_iter()
            .filter(|e| e.local_id == v.local_id)
            .collect();
    assert_eq!(keys.len(), 1, "one key for the attempt");
    assert_eq!(keys[0].credential_id, cid);
    w.daemon.shutdown().await;
}

// ---------------- #166 adversarial review: regressions ----------------

use std::sync::atomic::{AtomicBool, Ordering};

struct Hostile {
    inner: OpenRouterProvider,
    slow_renew: Arc<AtomicBool>,
    fail_disable: Arc<AtomicBool>,
    /// Signalled once a held renewal has started. By then A has written
    /// the renewal's `minting` row, so a cut-off lands mid-mint.
    renewing: Arc<tokio::sync::Notify>,
}

#[async_trait::async_trait]
impl CredentialProvider for Hostile {
    fn provider(&self) -> Mode2Provider {
        self.inner.provider()
    }
    fn format(&self) -> batonly_core::grant::Mode2Format {
        self.inner.format()
    }
    fn base_url(&self) -> String {
        self.inner.base_url()
    }
    async fn mint(
        &self,
        r: &batonly_client::credentials::MintRequest,
    ) -> Result<batonly_client::credentials::MintedKey, batonly_client::credentials::CredentialError>
    {
        self.inner.mint(r).await
    }
    async fn renew(
        &self,
        r: &batonly_client::credentials::MintRequest,
    ) -> Result<batonly_client::credentials::MintedKey, batonly_client::credentials::CredentialError>
    {
        if self.slow_renew.load(Ordering::SeqCst) {
            // Held open until the caller's pass is cut off (dropped), so
            // the cut-off cannot miss the mint however slow the machine.
            self.renewing.notify_one();
            std::future::pending::<()>().await;
        }
        self.inner.renew(r).await
    }
    async fn revoke(&self, h: &str) -> Result<(), batonly_client::credentials::CredentialError> {
        self.inner.revoke(h).await
    }
    async fn disable(&self, h: &str) -> Result<bool, batonly_client::credentials::CredentialError> {
        if self.fail_disable.load(Ordering::SeqCst) {
            return Err(batonly_client::credentials::CredentialError::Provider(
                "disable key: 500".into(),
            ));
        }
        self.inner.disable(h).await
    }
    async fn set_limit(
        &self,
        h: &str,
        limit: &batonly_core::types::Usd,
    ) -> Result<Option<batonly_core::types::Usd>, batonly_client::credentials::CredentialError>
    {
        self.inner.set_limit(h, limit).await
    }
    async fn usage(
        &self,
        h: &str,
    ) -> Result<Option<batonly_core::types::Usd>, batonly_client::credentials::CredentialError>
    {
        self.inner.usage(h).await
    }
    async fn list(
        &self,
        p: &str,
    ) -> Result<
        Vec<batonly_client::credentials::KeyInfo>,
        batonly_client::credentials::CredentialError,
    > {
        self.inner.list(p).await
    }
}

fn hostile(w: &mut World) -> (Arc<AtomicBool>, Arc<AtomicBool>, Arc<tokio::sync::Notify>) {
    let slow = Arc::new(AtomicBool::new(false));
    let fail = Arc::new(AtomicBool::new(false));
    let renewing = Arc::new(tokio::sync::Notify::new());
    w.a.set_credential_provider(Arc::new(Hostile {
        inner: OpenRouterProvider::new(&w.mock.base_url, Secret::new(MGMT_KEY)).unwrap(),
        slow_renew: slow.clone(),
        fail_disable: fail.clone(),
        renewing: renewing.clone(),
    }));
    (slow, fail, renewing)
}

/// A pass cut off while a renewal mint is in flight (a crash, or `follow`'s
/// bound on a step) leaves a `minting` row with no handle. Once it is old
/// and no key by its name exists, the sweeper clears it, and the task can
/// be resubmitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mint_cut_off_mid_pass_does_not_block_resubmission() {
    use batonly_connector::runtime::RuntimeFailure;
    let mut w = world(mode2_grant()).await;
    let (slow, _fail, renewing) = hostile(&mut w);
    w.fake.script(Behaviour::Block);
    let local = w.send(Some("0.50"), Some(600)).await;
    let task = w.b_working().await;
    let first_id = w.a.ledger().unwrap()[0].credential_id.clone();
    let a_id = w.a.device_id();
    near_deadline(&w.a, &first_id);
    let mut b = serde_json::Map::new();
    b.insert("task_id".into(), json!(task));
    b.insert("credential_id".into(), json!(first_id));
    b.insert("reason".into(), json!("expiring"));
    slow.store(true, Ordering::SeqCst);
    assert!(w.daemon.handle().send_raw(&a_id, "credential.request", b));
    // As follow does: the pass is cancelled while the renewal mint is in
    // flight. The renewal is held open until then, and the pass is dropped
    // only once it has started (#235), so the `minting` row always exists.
    // The stored request may also wait for the next credential pass, which
    // a quiet sync never starts, so drive both until the renewal begins.
    let drive = async {
        loop {
            let _ =
                w.a.sync(
                    &mut w.client,
                    Duration::from_millis(150),
                    |_: &Store| false,
                    |_| {},
                )
                .await;
            let _ = w.a.service_credentials().await;
        }
    };
    tokio::time::timeout(Duration::from_secs(60), async {
        tokio::select! {
            () = renewing.notified() => {}
            _ = drive => {}
        }
    })
    .await
    .expect("the renewal mint never started within 60 s");
    slow.store(false, Ordering::SeqCst);
    let stuck =
        w.a.ledger()
            .unwrap()
            .into_iter()
            .find(|e| e.state == "minting" && e.handle.is_none())
            .expect("a minting row left behind");
    w.fake.release_blocked(&Behaviour::Fail {
        after_polls: 1,
        failure: RuntimeFailure::Error,
    });
    w.until("FAILED resubmittable with final usage", |r| {
        r.store().task(&local).unwrap().is_some_and(|t| {
            t.state == Some(TaskState::Failed)
                && t.resubmittable == Some(true)
                && t.usage.as_ref().is_some_and(|u| u.is_final)
        })
    })
    .await;
    w.a.set_usage_settle(Duration::ZERO);
    for _ in 0..3 {
        w.a.service_credentials().await.unwrap();
    }
    // Old enough, and the next pass sweeps.
    let mut old = stuck.clone();
    old.created_ms -= batonly_client::requester::UNSENT_AGE_MS;
    w.a.store()
        .set_meta(
            &format!("requester/ledger/{}", old.credential_id),
            &serde_json::to_string(&old).unwrap(),
        )
        .unwrap();
    w.a.store().set_meta("requester/last_sweep", "0").unwrap();
    w.a.service_credentials().await.unwrap();
    let row =
        w.a.ledger()
            .unwrap()
            .into_iter()
            .find(|e| e.credential_id == old.credential_id)
            .unwrap();
    assert_eq!((row.state.as_str(), row.unsent), ("deleted", true));
    assert!(
        w.a.settle_keys(&local, Duration::from_secs(5))
            .await
            .unwrap()
    );
    // Even without B's final record (lost or withheld): the swept row
    // spent nothing, and counts as such.
    let mut t = w.a.store().task(&local).unwrap().unwrap();
    t.usage.as_mut().unwrap().is_final = false;
    t.touch();
    assert!(w.a.store().put_task(&t).unwrap());
    let r = w.a.resubmit_task_minting(&local, Vec::new()).await;
    assert!(r.is_ok(), "{:?}", r.map(|_| ()).map_err(|e| e.to_string()));
    w.daemon.shutdown().await;
}

/// A disable that fails must not leave the finished key live: it is
/// deleted at once instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_whose_disable_fails_is_deleted_at_once() {
    let mut w = world(mode2_grant()).await;
    let (_slow, fail, _renewing) = hostile(&mut w);
    fail.store(true, Ordering::SeqCst);
    w.fake.script(Behaviour::Block);
    let local = w.send(Some("0.50"), Some(600)).await;
    w.b_working().await;
    let (status, _) = w.model_call(Some(100)).await;
    assert_eq!(status, 200);
    w.fake.release_blocked(&Behaviour::Complete {
        after_polls: 1,
        artifacts: vec![text_artifact("result", "Done.")],
    });
    w.until("COMPLETED with final usage", |r| {
        r.store().task(&local).unwrap().is_some_and(|t| {
            t.state == Some(TaskState::Completed) && t.usage.as_ref().is_some_and(|u| u.is_final)
        })
    })
    .await;
    w.a.set_usage_settle(Duration::ZERO);
    for _ in 0..3 {
        w.a.service_credentials().await.unwrap();
    }
    assert!(
        w.a.settle_keys(&local, Duration::from_secs(5))
            .await
            .unwrap()
    );
    assert!(w.mock.state.live().is_empty(), "the key was deleted");
    let row = w.a.ledger().unwrap().remove(0);
    assert_eq!(row.state, "deleted");
    assert!(row.usage_usd.is_some(), "its spend was noted first");
    w.daemon.shutdown().await;
}

struct Flaky {
    inner: OpenRouterProvider,
    disable_fails: Arc<std::sync::atomic::AtomicUsize>,
}

#[async_trait::async_trait]
impl CredentialProvider for Flaky {
    fn provider(&self) -> Mode2Provider {
        self.inner.provider()
    }
    fn format(&self) -> batonly_core::grant::Mode2Format {
        self.inner.format()
    }
    fn base_url(&self) -> String {
        self.inner.base_url()
    }
    async fn mint(
        &self,
        r: &batonly_client::credentials::MintRequest,
    ) -> Result<batonly_client::credentials::MintedKey, batonly_client::credentials::CredentialError>
    {
        self.inner.mint(r).await
    }
    async fn revoke(&self, h: &str) -> Result<(), batonly_client::credentials::CredentialError> {
        self.inner.revoke(h).await
    }
    async fn disable(&self, h: &str) -> Result<bool, batonly_client::credentials::CredentialError> {
        if self.disable_fails.load(Ordering::SeqCst) > 0 {
            self.disable_fails.fetch_sub(1, Ordering::SeqCst);
            return Err(batonly_client::credentials::CredentialError::Provider(
                "OpenRouter timed out".into(),
            ));
        }
        self.inner.disable(h).await
    }
    async fn set_limit(
        &self,
        h: &str,
        limit: &batonly_core::types::Usd,
    ) -> Result<Option<batonly_core::types::Usd>, batonly_client::credentials::CredentialError>
    {
        self.inner.set_limit(h, limit).await
    }
    async fn usage(
        &self,
        h: &str,
    ) -> Result<Option<batonly_core::types::Usd>, batonly_client::credentials::CredentialError>
    {
        self.inner.usage(h).await
    }
    async fn list(
        &self,
        p: &str,
    ) -> Result<
        Vec<batonly_client::credentials::KeyInfo>,
        batonly_client::credentials::CredentialError,
    > {
        self.inner.list(p).await
    }
}

/// One passing disable failure (a timeout) is retried, not taken as "can't
/// disable": the key isn't deleted before its spend is booked (#159).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_passing_disable_failure_is_retried_and_the_spend_still_noted() {
    let mut w = world(mode2_grant()).await;
    let fails = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    w.a.set_credential_provider(Arc::new(Flaky {
        inner: OpenRouterProvider::new(&w.mock.base_url, Secret::new(MGMT_KEY)).unwrap(),
        disable_fails: fails.clone(),
    }));
    w.a.set_usage_settle(Duration::from_secs(3600));
    w.a.set_usage_settle_min(Duration::ZERO);
    *w.mock.state.hold_usage.lock().unwrap() = true;
    w.fake.script(Behaviour::Block);
    let local = w.send(Some("0.50"), Some(600)).await;
    w.b_working().await;
    fails.store(1, Ordering::SeqCst);
    let (status, body) = w.model_call(Some(100)).await;
    assert_eq!(status, 200, "{body}");
    let cost = body["usage"]["cost"].as_f64().unwrap();
    w.fake.release_blocked(&Behaviour::Complete {
        after_polls: 1,
        artifacts: vec![text_artifact("result", "Done.")],
    });
    w.until("final usage", |r| {
        r.store()
            .task(&local)
            .unwrap()
            .and_then(|t| t.usage)
            .is_some_and(|u| u.is_final)
    })
    .await;
    for _ in 0..3 {
        w.a.service_credentials().await.unwrap();
    }
    // Kept, now disabled, while nothing is booked.
    let row = w.a.ledger().unwrap().remove(0);
    assert_ne!(row.state, "deleted");
    assert!(row.disabled_ms.is_some(), "disabled on a later pass");
    // Booked: deleted with the figure.
    w.mock.state.book();
    w.a.service_credentials().await.unwrap();
    let row = w.a.ledger().unwrap().remove(0);
    assert_eq!(row.state, "deleted");
    let noted: f64 = row.usage_usd.unwrap().parse().unwrap();
    assert!((noted - cost).abs() < 2e-6, "{noted} vs {cost}");
    w.daemon.shutdown().await;
}

/// How A's key ceiling came to be below a task's stored spend cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lowered {
    /// A lowered it (`set_key_ceiling`): the stored caps were lowered
    /// with it, so keys are sized from the lowered cap.
    BySetting,
    /// The stored cap is above the ceiling (the ceiling written without
    /// being applied): every key is still sized from the ceiling.
    StoredAbove,
}

/// The ceiling the tests lower to, USD.
const LOW: f64 = 2.0;

/// A grant whose maximum is far above A's ceiling.
fn big_grant() -> GrantSpec {
    GrantSpec {
        modes: vec![],
        spend_usd: Some("50.00".into()),
        ..auto_spec()
    }
}

fn lower(w: &World, how: Lowered) {
    let c = batonly_client::requester::KeyCeiling {
        spend_usd: "2.00".parse().unwrap(),
        lifetime_s: batonly_client::requester::DEFAULT_KEY_LIFETIME_CEILING_S,
    };
    match how {
        Lowered::BySetting => {
            w.a.set_key_ceiling(&c).unwrap();
        }
        Lowered::StoredAbove => {
            w.a.store()
                .set_meta("requester/key_ceiling", &serde_json::to_string(&c).unwrap())
                .unwrap();
        }
    }
}

/// What a key minted after `cost` was spent should be worth: the ceiling
/// less what was spent, whether the stored cap was lowered to the ceiling
/// or is still above it (an attempt's cap counts at no more than the
/// ceiling wherever a key is sized from it).
fn expected_limit(cost: f64) -> f64 {
    LOW - cost
}

/// The provider's limit of the newest key of task `local`.
fn newest_limit(w: &World, local: &str) -> f64 {
    let row =
        w.a.ledger()
            .unwrap()
            .into_iter()
            .filter(|e| e.local_id == local)
            .max_by_key(|e| e.created_ms)
            .expect("a key");
    w.mock
        .state
        .all()
        .into_iter()
        .find(|k| k.name == row.name)
        .expect("minted")
        .limit
}

async fn a_renewal_stays_within_the_ceiling(how: Lowered) {
    let mut w = world(big_grant()).await;
    w.fake.script(Behaviour::Block);
    let local = w.send(Some("10"), Some(600)).await;
    let task = w.b_working().await;
    let (status, body) = w.model_call(Some(50)).await;
    assert_eq!(status, 200, "{body}");
    let cost = body["usage"]["cost"].as_f64().unwrap();
    let first_id = w.a.ledger().unwrap()[0].credential_id.clone();
    lower(&w, how);
    if how == Lowered::BySetting {
        // The running task's key is not switched off: its limit is
        // lowered in place to the new ceiling, and the task goes on.
        let v = w.a.store().task(&local).unwrap().unwrap();
        assert_eq!(v.caps.spend_usd.unwrap().as_str(), "2.00");
        let row = w.a.ledger().unwrap().remove(0);
        assert_eq!((row.state.as_str(), row.over_ceiling), ("live", false));
        assert_eq!(row.ceiling_limit_usd.as_deref(), Some("2.00"));
        let state = w.mock.state.clone();
        let first = row.name.clone();
        w.until("the $10 key lowered to $2", |_| {
            state
                .all()
                .iter()
                .any(|k| k.name == first && (k.limit - LOW).abs() < 1e-9 && !k.disabled)
        })
        .await;
        w.until("the lower limit noted", |r| {
            let row = r.ledger().unwrap().remove(0);
            row.ceiling_limit_usd.is_none() && row.limit_usd.as_deref() == Some("2.00")
        })
        .await;
    }
    // B asks for a renewal near the key's deadline: its limit is lowered
    // to what it spent and a slice of what the ceiling leaves.
    near_deadline(&w.a, &first_id);
    let mut b = serde_json::Map::new();
    b.insert("task_id".into(), json!(task));
    b.insert("credential_id".into(), json!(first_id));
    b.insert("reason".into(), json!("expiring"));
    assert!(
        w.daemon
            .handle()
            .send_raw(&w.a.device_id(), "credential.request", b)
    );
    w.until("a second key", |r| r.ledger().unwrap().len() == 2)
        .await;
    // Less the tenth the replaced key keeps.
    let limit = newest_limit(&w, &local);
    assert!(
        (limit - 0.9 * expected_limit(cost)).abs() < 2e-6,
        "{how:?}: renewal limit {limit} after {cost} spent"
    );
    // B can't cycle back to a key released for the ceiling once a later
    // one was sent: with that one released too, asking for the first
    // again gets nothing.
    let second =
        w.a.ledger()
            .unwrap()
            .into_iter()
            .max_by_key(|e| e.created_ms)
            .unwrap();
    let mut gone = second.clone();
    gone.state = "released".into();
    w.a.store()
        .set_meta(
            &format!("requester/ledger/{}", second.credential_id),
            &serde_json::to_string(&gone).unwrap(),
        )
        .unwrap();
    let mut b = serde_json::Map::new();
    b.insert("task_id".into(), json!(task));
    b.insert("credential_id".into(), json!(first_id));
    b.insert("reason".into(), json!("missing"));
    assert!(
        w.daemon
            .handle()
            .send_raw(&w.a.device_id(), "credential.request", b)
    );
    w.settle(Duration::from_secs(2)).await;
    assert_eq!(w.a.ledger().unwrap().len(), 2, "{how:?}: no third key");
    w.a.cancel_task(&local).unwrap();
    w.daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_renewal_after_the_ceiling_is_lowered_is_sized_from_the_lowered_cap() {
    Box::pin(a_renewal_stays_within_the_ceiling(Lowered::BySetting)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_renewal_of_a_task_capped_above_the_ceiling_is_minted_within_it() {
    Box::pin(a_renewal_stays_within_the_ceiling(Lowered::StoredAbove)).await;
}

/// The first attempt fails resubmittable after spending; returns its
/// local ID and what it spent.
async fn failed_after_spending(w: &mut World) -> (String, f64) {
    use batonly_connector::runtime::RuntimeFailure;
    w.fake.script(Behaviour::Block);
    let local = w.send(Some("10"), Some(600)).await;
    w.b_working().await;
    let (status, body) = w.model_call(Some(100)).await;
    assert_eq!(status, 200, "{body}");
    let cost = body["usage"]["cost"].as_f64().unwrap();
    w.fake.release_blocked(&Behaviour::Fail {
        after_polls: 1,
        failure: RuntimeFailure::Error,
    });
    w.until(
        "FAILED, resubmittable, with its final usage, key released",
        |r| {
            r.store().task(&local).unwrap().is_some_and(|t| {
                t.state == Some(TaskState::Failed)
                    && t.resubmittable == Some(true)
                    && t.usage.as_ref().is_some_and(|u| u.is_final)
            }) && r.ledger().unwrap().iter().all(|e| e.state != "live")
        },
    )
    .await;
    (local, cost)
}

async fn a_resubmission_through_b_stays_within_the_ceiling(how: Lowered) {
    let mut w = world(big_grant()).await;
    let (local, cost) = failed_after_spending(&mut w).await;
    lower(&w, how);
    w.fake.script(Behaviour::Complete {
        after_polls: 1,
        artifacts: vec![text_artifact("result", "Done.")],
    });
    let r = w.a.resubmit_task_minting(&local, Vec::new()).await.unwrap();
    let limit = newest_limit(&w, &r.task.local_id);
    assert!(
        (limit - expected_limit(cost)).abs() < 2e-6,
        "{how:?}: resubmission limit {limit} after {cost} spent"
    );
    w.daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resubmission_through_b_after_the_ceiling_is_lowered_is_minted_within_it() {
    Box::pin(a_resubmission_through_b_stays_within_the_ceiling(
        Lowered::BySetting,
    ))
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resubmission_through_b_of_a_task_capped_above_the_ceiling_is_minted_within_it() {
    Box::pin(a_resubmission_through_b_stays_within_the_ceiling(
        Lowered::StoredAbove,
    ))
    .await;
}

async fn b_s_own_resubmission_stays_within_the_ceiling(how: Lowered) {
    let mut w = world(big_grant()).await;
    let (local, cost) = failed_after_spending(&mut w).await;
    // What A holds once B's automatic resubmission started: the old task
    // marked, the new attempt linked to it, with the old caps.
    let store = batonly_client::requester::open_store(&w.a_dir).unwrap();
    let mut old = store.task(&local).unwrap().unwrap();
    old.resubmitted = true;
    old.version += 1;
    store.put_task(&old).unwrap();
    let mut new = old.clone();
    new.local_id = "auto-attempt-2".into();
    new.task_id = Some("b-task-2".into());
    new.resubmit_of = Some(local.clone());
    new.resubmitted = false;
    new.state = Some(TaskState::Working);
    new.usage = None;
    store.put_task(&new).unwrap();
    // Lowered after B seeded the attempt: the running attempt's cap, not
    // the ended one's.
    lower(&w, how);
    if how == Lowered::BySetting {
        let cap = |id: &str| store.task(id).unwrap().unwrap().caps.spend_usd.unwrap();
        assert_eq!(cap("auto-attempt-2").as_str(), "2.00");
        assert_eq!(cap(&local).as_str(), "10");
    }
    let peer = w.b.clone();
    store
        .set_meta(
            &format!("requester/credreq/{peer}/b-task-2"),
            &json!({"task_id": "b-task-2", "reason": "missing", "peer": peer}).to_string(),
        )
        .unwrap();
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!(r.renewed, 1, "{r:?}");
    let limit = newest_limit(&w, "auto-attempt-2");
    assert!(
        (limit - expected_limit(cost)).abs() < 2e-6,
        "{how:?}: first key of B's attempt {limit} after {cost} spent"
    );
    w.daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b_s_own_resubmission_after_the_ceiling_is_lowered_is_minted_within_it() {
    Box::pin(b_s_own_resubmission_stays_within_the_ceiling(
        Lowered::BySetting,
    ))
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b_s_own_resubmission_of_a_task_capped_above_the_ceiling_is_minted_within_it() {
    Box::pin(b_s_own_resubmission_stays_within_the_ceiling(
        Lowered::StoredAbove,
    ))
    .await;
}

/// The audit records of A's grant on B.
fn b_audit(w: &World) -> Vec<batonly_connector::audit::AuditRecord> {
    let grant = w.a.grant(&w.b).unwrap().unwrap();
    w.daemon
        .handle()
        .orchestrator()
        .release_audit_log(&grant.grant_id);
    let log = batonly_connector::audit::log_path(
        &w.b_dir.join("connector").join("audit"),
        &grant.grant_id,
    );
    batonly_connector::audit::verify(&log, &grant.grant_id, None).unwrap()
}

/// B's audit records of Mode 2 privacy events: (task, code, params).
fn b_privacy(w: &World) -> Vec<(String, String, Value)> {
    b_audit(w)
        .into_iter()
        .filter_map(|r| match r.event {
            batonly_connector::audit::AuditEvent::Mode2Privacy {
                task_id,
                code,
                params,
            } => Some((task_id, code, params)),
            _ => None,
        })
        .collect()
}

/// Wait until B's audit log, read from disk, has `n` privacy events (the
/// first per model comes at once, the summary with the final record).
async fn b_privacy_soon(w: &World, n: usize) -> Vec<(String, String, Value)> {
    let deadline = tokio::time::Instant::now() + T;
    loop {
        let p = b_privacy(w);
        if p.len() >= n {
            return p;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{} of {n} privacy events in B's audit log",
            p.len()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// #524: a grant with mode 2 is issued only if the shared agent's model has
/// a zero-retention endpoint on OpenRouter. A model without one is refused
/// with a code and params, new grant or revision. A list that can't be
/// fetched refuses a new grant (fail closed) but lets a revision of a grant
/// that already has mode 2 through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_with_mode2_needs_a_zero_retention_endpoint_for_the_model() {
    let w = Box::pin(world_full(mode2_grant(), None, |s| {
        s.model = Some(MODEL.into());
    }))
    .await;
    // The world's grant passed the check: the mock lists the model.
    assert_eq!(*w.mock.state.zdr_fetches.lock().unwrap(), 1);
    let a_id = w.a.device_id();
    let h = w.daemon.handle();
    let revision = w.a.grant(&w.b).unwrap().unwrap().revision;
    let latest = || {
        h.orchestrator()
            .store()
            .grants()
            .unwrap()
            .iter()
            .filter(|g| g.requester == a_id && g.status == batonly_core::grant::GrantStatus::Active)
            .map(|g| g.revision)
            .max()
    };
    // No zero-retention endpoint for the model: a revision is refused.
    *w.mock.state.zdr_answer.lock().unwrap() = Some((
        200,
        json!({"data": [{"model_id": "other/model", "pricing": {"prompt": "0", "completion": "0"}, "safety_retention": false}]}),
    ));
    let e = h.issue_tied(&a_id, &mode2_grant()).await.unwrap_err();
    assert_eq!(e.code(), Some("mode2_model_without_zero_retention"), "{e}");
    assert_eq!(
        e.params(),
        json!({"model": MODEL, "cancelling_only": false})
    );
    assert!(e.to_string().contains("zero-retention"), "{e}");
    // Only through a Safety Retention endpoint: refused the same way.
    *w.mock.state.zdr_answer.lock().unwrap() = Some((
        200,
        json!({"data": [{"model_id": MODEL, "tag": "google-vertex/global", "safety_retention": true}]}),
    ));
    let e = h.issue_tied(&a_id, &mode2_grant()).await.unwrap_err();
    assert_eq!(e.code(), Some("mode2_model_without_zero_retention"), "{e}");
    assert_eq!(latest(), Some(revision), "nothing was issued");
    // The list can't be had: the revision goes through (A already holds
    // mode 2, and every call still asks for zero retention).
    *w.mock.state.zdr_answer.lock().unwrap() = Some((503, json!({"error": "down"})));
    let g = h.issue_tied(&a_id, &mode2_grant()).await.unwrap();
    assert_eq!(g.revision, revision + 1);
    // A new grant, though, fails closed on the same answer.
    h.revoke_grant(&a_id, "revoked").await.unwrap();
    assert_eq!(latest(), None);
    let e = h.issue_tied(&a_id, &mode2_grant()).await.unwrap_err();
    assert_eq!(e.code(), Some("mode2_zero_retention_unknown"), "{e}");
    assert_eq!(e.params(), json!({"model": MODEL}));
    assert_eq!(latest(), None, "nothing was issued");
    // Listed again: issued.
    *w.mock.state.zdr_answer.lock().unwrap() = None;
    let g = h.issue_tied(&a_id, &mode2_grant()).await.unwrap();
    assert_eq!(g.revision, 1, "a new grant");
    assert_eq!(*w.mock.state.zdr_fetches.lock().unwrap(), 6);
    w.daemon.shutdown().await;
}

/// #524: finishing a key rotation runs the Mode 2 model check only when
/// it will re-issue a grant with mode 2: with no rotation waiting,
/// OpenRouter is not asked (nor a failure there reported).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn finishing_without_a_rotation_waiting_runs_no_model_check() {
    let w = Box::pin(world_full(mode2_grant(), None, |s| {
        s.model = Some(MODEL.into());
    }))
    .await;
    let fetches = || *w.mock.state.zdr_fetches.lock().unwrap();
    let before = fetches();
    // Even a list that can't be had does not matter here.
    *w.mock.state.zdr_answer.lock().unwrap() = Some((503, json!({"error": "down"})));
    let h = w.daemon.handle();
    assert!(h.finish_rotation(&w.a.device_id()).await.unwrap().is_none());
    assert_eq!(fetches(), before, "no model check");
    w.daemon.shutdown().await;
}

/// #524: model calls that went through A's own provider key (BYOK) are
/// recorded in B's audit log (`mode2_byok_seen`), never sent to A: the
/// first per model at once, on disk while the task still runs (no final
/// record yet, so a crash or restart can't lose it), and a summary with
/// the count once it ends. By default the task goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_byok_call_is_recorded_for_b_and_the_task_goes_on() {
    let mut w = world(mode2_grant()).await;
    *w.mock.state.byok.lock().unwrap() = true;
    w.fake.script(Behaviour::Block);
    let local = w.send(Some("0.50"), Some(600)).await;
    let task = w.b_working().await;
    let (status, body) = w.model_call(Some(100)).await;
    assert_eq!(status, 200, "{body}");
    let first = (
        task.clone(),
        "mode2_byok_seen".to_owned(),
        json!({"model": MODEL, "providers": [], "calls": 1, "source": "response", "task_ended": false, "stage": "first"}),
    );
    assert_eq!(b_privacy_soon(&w, 1).await, vec![first.clone()]);
    let b_task = |w: &World| {
        w.daemon
            .handle()
            .orchestrator()
            .store()
            .task(&task)
            .unwrap()
            .unwrap()
    };
    assert!(!b_task(&w).state.is_terminal(), "still running");
    assert!(
        b_task(&w)
            .consumption
            .record
            .is_none_or(|r| r["final"] != true),
        "no final record yet"
    );
    let (status, body) = w.model_call(Some(100)).await;
    assert_eq!(status, 200, "{body}");
    w.fake.release_blocked(&Behaviour::Complete {
        after_polls: 1,
        artifacts: vec![text_artifact("result", "Done.")],
    });
    w.until("COMPLETED", |r| {
        r.store()
            .task(&local)
            .unwrap()
            .is_some_and(|t| t.state == Some(TaskState::Completed))
    })
    .await;
    assert_eq!(
        b_privacy_soon(&w, 2).await,
        vec![
            first,
            (
                task.clone(),
                "mode2_byok_seen".to_owned(),
                json!({"model": MODEL, "providers": [], "calls": 2, "source": "response", "task_ended": false, "stage": "summary"})
            )
        ],
        "the first at once, then the summary with the count"
    );
    let view = serde_json::to_string(&w.a.store().task(&local).unwrap().unwrap())
        .unwrap()
        .to_ascii_lowercase();
    assert!(
        !view.contains("byok") && !view.contains("provider key"),
        "{view}"
    );
    w.daemon.shutdown().await;
}

/// #524: with `byok_ends_tasks` (for tasks that load a private skill), a
/// BYOK call ends the task `FAILED`, not resubmittable, and the runtime is
/// stopped. A sees only the generic runtime-error wording; why is in B's
/// log and audit log.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_byok_call_ends_the_task_when_b_ends_such_tasks() {
    let mut w = Box::pin(world_full(mode2_grant(), None, |s| {
        s.byok_ends_tasks = true;
    }))
    .await;
    *w.mock.state.byok.lock().unwrap() = true;
    w.fake.script(Behaviour::Block);
    let local = w.send(Some("0.50"), Some(600)).await;
    let task = w.b_working().await;
    let (status, body) = w.model_call(Some(100)).await;
    assert_eq!(status, 200, "{body}");
    w.until("FAILED", |r| {
        r.store()
            .task(&local)
            .unwrap()
            .is_some_and(|t| t.state == Some(TaskState::Failed))
    })
    .await;
    let view = w.a.store().task(&local).unwrap().unwrap();
    assert_eq!(view.reason.as_deref(), Some("runtime_error"));
    assert_eq!(view.resubmittable, Some(false));
    // A's view: the generic wording, nothing of BYOK.
    assert_eq!(
        view.status_message.as_deref(),
        Some("B's agent failed the task")
    );
    let text = serde_json::to_string(&view).unwrap().to_ascii_lowercase();
    assert!(
        !text.contains("byok") && !text.contains("provider key") && !text.contains("mode2_"),
        "{text}"
    );
    let b_task = w
        .daemon
        .handle()
        .orchestrator()
        .store()
        .task(&task)
        .unwrap()
        .unwrap();
    assert_eq!(b_task.meta["detail"], "B's agent failed the task");
    // No further call goes upstream.
    let (status, _) = w.model_call(Some(100)).await;
    assert_eq!(status, 403);
    assert_eq!(w.mock.state.completions_received(), 1);
    let seen = |stage: &str| {
        (
            task.clone(),
            "mode2_byok_seen".to_owned(),
            json!({"model": MODEL, "providers": [], "calls": 1, "source": "response", "task_ended": true, "stage": stage}),
        )
    };
    assert_eq!(
        b_privacy_soon(&w, 2).await,
        vec![seen("first"), seen("summary")]
    );
    w.daemon.shutdown().await;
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

/// #284: a Mode 1 task stops at its spend cap on B's own key as a Mode 2
/// task stops on A's: its caps keep `spend_usd` (enforced now), calls are
/// clamped to what is left, the proxy refuses 403 `cap_spend`, the task
/// ends `FAILED` `cap_spend` (not resubmittable) with the runtime stopped,
/// B's key spent no more than the cap, and A gets the final usage record
/// with the real spend, `mode: 1`, `payer: "provider"`. Once the task has
/// ended nothing reaches B's model (a turn that outlived it is refused).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mode1_task_stops_at_its_spend_cap_on_bs_key() {
    let (mut w, b_key) = Box::pin(world_mode1(mode1_grant(Some("1.00"), Some(100)))).await;
    w.fake.script(Behaviour::Block);
    let local = w.send_mode1(Some("0.05"), None).await;
    let task = w.b_working().await;
    let b_task = |w: &World| {
        w.daemon
            .handle()
            .orchestrator()
            .store()
            .task(&task)
            .unwrap()
            .unwrap()
    };
    assert_eq!(
        b_task(&w).caps.spend_usd.map(|s| s.as_str().to_owned()),
        Some("0.05".to_owned()),
        "Mode 1 keeps the spend cap it now enforces"
    );
    assert_eq!(b_task(&w).caps.turns, Some(100));
    let mut refused = None;
    for _ in 0..10 {
        let (status, body) = w.model_call(None).await;
        if status != 200 {
            refused = Some((status, body));
            break;
        }
    }
    let (status, body) = refused.expect("the cap refused a call");
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"]["code"], "cap_spend");
    assert!(
        w.mock
            .state
            .max_tokens
            .lock()
            .unwrap()
            .iter()
            .all(Option::is_some),
        "every call clamped"
    );
    w.until("FAILED cap_spend", |r| {
        r.store().task(&local).unwrap().is_some_and(|t| {
            t.state == Some(TaskState::Failed) && t.reason.as_deref() == Some("cap_spend")
        })
    })
    .await;
    assert_eq!(
        w.a.store().task(&local).unwrap().unwrap().resubmittable,
        Some(false)
    );
    assert!(
        w.fake.cancel_calls().iter().any(|_| true),
        "runtime canceled"
    );
    assert_eq!(b_task(&w).meta["runtime_stopped"], true);
    let spent: f64 = w
        .mock
        .state
        .all()
        .iter()
        .filter(|k| k.key == b_key)
        .map(|k| k.usage)
        .sum();
    assert!(spent > 0.0 && spent <= 0.05 + 1e-9, "spent {spent}");
    w.until("final usage with cap_hit", |r| {
        r.store()
            .task(&local)
            .unwrap()
            .and_then(|t| t.usage)
            .is_some_and(|u| u.is_final && u.cap_hit.as_deref() == Some("cap_spend"))
    })
    .await;
    let usage = w.a.store().task(&local).unwrap().unwrap().usage.unwrap();
    let cost: f64 = usage.cost_usd.unwrap().parse().unwrap();
    assert!((cost - spent).abs() < 1e-6, "record {cost}, billed {spent}");
    assert_eq!(usage.cost_source, "provider_reported");
    let rec = b_task(&w).consumption.record.unwrap();
    assert_eq!(rec["mode"], 1);
    assert_eq!(rec["payer"], "provider");
    assert_eq!(rec["final"], true);
    // The task is over: B's agent's next call reaches nothing.
    let calls = w.mock.state.completions_received();
    let (status, body) = w.model_call(None).await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(w.mock.state.completions_received(), calls);
    // B's key never reached B's disk.
    w.daemon
        .handle()
        .orchestrator()
        .release_audit_log(&w.a.grant(&w.b).unwrap().unwrap().grant_id);
    assert_eq!(files_contain(&w.b_dir, &b_key), Vec::<PathBuf>::new());
    w.daemon.shutdown().await;
}

/// #284: A's turn cap ends a Mode 1 task `cap_turns`; a Mode 1 task that
/// completes sends its final record (`payer: "provider"`, the real spend);
/// and Mode 1 tasks run one at a time (O22): the second waits `SUBMITTED`
/// until the first has ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mode1_turn_caps_records_and_one_task_at_a_time() {
    let (mut w, _) = Box::pin(world_mode1(mode1_grant(None, None))).await;
    w.fake.set_default(Behaviour::Block);
    let first = w.send_mode1(None, Some(2)).await;
    let task = w.b_working().await;
    // No spend cap in the grant or the task: none enforced.
    let rec = w
        .daemon
        .handle()
        .orchestrator()
        .store()
        .task(&task)
        .unwrap()
        .unwrap();
    assert!(rec.caps.spend_usd.is_none());
    assert_eq!(rec.caps.turns, Some(2));
    let second = w.send_mode1(None, None).await;
    for _ in 0..2 {
        let (status, body) = w.model_call(Some(50)).await;
        assert_eq!(status, 200, "{body}");
    }
    // The second waits while the first's session runs.
    w.settle(Duration::from_millis(500)).await;
    let open = w
        .daemon
        .handle()
        .orchestrator()
        .store()
        .open_tasks()
        .unwrap();
    assert_eq!(
        open.iter()
            .filter(|t| t.state == batonly_core::a2a::TaskState::Working)
            .count(),
        1,
        "one Mode 1 task at a time"
    );
    let (status, body) = w.model_call(Some(50)).await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"]["code"], "cap_turns");
    w.until("the first FAILED cap_turns", |r| {
        r.store().task(&first).unwrap().is_some_and(|t| {
            t.state == Some(TaskState::Failed)
                && t.reason.as_deref() == Some("cap_turns")
                && t.usage.as_ref().is_some_and(|u| u.is_final && u.turns == 2)
        })
    })
    .await;
    // Now the second runs; it completes after one call.
    let next = loop {
        let t = w.b_working().await;
        if t != task {
            break t;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let (status, body) = w.model_call(Some(50)).await;
    assert_eq!(status, 200, "{body}");
    let cost = body["usage"]["cost"].as_f64().unwrap();
    w.fake.release_blocked(&Behaviour::Complete {
        after_polls: 1,
        artifacts: vec![text_artifact("result", "Done.")],
    });
    w.until("the second COMPLETED with its final record", |r| {
        r.store().task(&second).unwrap().is_some_and(|t| {
            t.state == Some(TaskState::Completed)
                && t.usage.as_ref().is_some_and(|u| {
                    u.is_final
                        && u.turns == 1
                        && u.cap_hit.is_none()
                        && u.cost_usd
                            .as_deref()
                            .and_then(|c| c.parse::<f64>().ok())
                            .is_some_and(|c| (c - cost).abs() < 1e-9)
                })
        })
    })
    .await;
    let rec = w
        .daemon
        .handle()
        .orchestrator()
        .store()
        .task(&next)
        .unwrap()
        .unwrap()
        .consumption
        .record
        .unwrap();
    assert_eq!(rec["payer"], "provider");
    w.daemon.shutdown().await;
}

// ---------- Mode 3 switched on (12e PR 3c) ----------

/// The Mode 3 entry of the card A holds for B's agent, if it has one.
#[cfg(unix)]
fn mode3_entry(r: &Requester, b: &DeviceId) -> Option<Value> {
    let cards = r.cards(b).unwrap();
    assert_eq!(cards.len(), 1);
    let ext = cards[0]["capabilities"]["extensions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["uri"] == batonly_connector::daemon::card::COMPUTE_EXTENSION)
        .unwrap()
        .clone();
    ext["params"]["modes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["mode"] == 3)
        .cloned()
}

/// A connector that hosts Mode 3 (the attempt host and the Mode 2 proxy)
/// with its agent set up for it, end to end with A over the relay:
///
/// - a grant gets mode 3 only when B names it, and the card A holds lists
///   Mode 3 only then;
/// - the entry carries the agent's sandbox, which A reads with the same
///   type, and `own_device: true` only while B holds the pair;
/// - the grant's `mode3.max_keep_s` reaches A under the signature;
/// - an agent that is not set up is refused `--mode 3`, and gets none.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b_lists_mode_3_for_a_set_up_agent_and_says_own_device_only_while_held() {
    use batonly_connector::daemon::own_device::Shown;
    let sandbox = common::card_sandbox();
    let host = |o: &mut DaemonOptions, b_dir: &Path| {
        // The host is never asked to run anything here: no Mode 3 task is
        // sent, so no home, gateway or process exists.
        o.mode3_host = Some(batonly_connector::mode3::host::HostConfig::new(
            b_dir.to_owned(),
            batonly_connector::daemon::connector_dir(b_dir),
            "hermes".into(),
            b_dir.join("batonly-ssh"),
            "batonly-connector".into(),
        ));
    };
    let sb = sandbox.clone();
    let mut w = Box::pin(world_opts(
        mode2_grant(),
        None,
        |_| {},
        move |o, b_dir| {
            host(o, b_dir);
            o.mode3_sandboxes = [("research".to_owned(), sb)].into_iter().collect();
        },
    ))
    .await;
    let (b, a_id) = (w.b.clone(), w.a.device_id());
    let h = w.daemon.handle();

    // The grant B issued without naming a mode: mode 2 only, as before,
    // and no Mode 3 in the card.
    let grant = w.a.grant(&b).unwrap().unwrap();
    assert_eq!(
        grant.agents[0].modes,
        [batonly_core::types::Mode::APaysTokens]
    );
    assert!(grant.mode3.is_none());
    assert_eq!(mode3_entry(&w.a, &b), None);

    // B names mode 3, with a keep limit.
    let with3 = GrantSpec {
        modes: vec![2, 3],
        mode3_max_keep_s: Some(900),
        ..mode2_grant()
    };
    let issued = h.issue_tied(&a_id, &with3).await.unwrap();
    assert_eq!(issued.mode3.map(|m| m.max_keep_s), Some(900));
    w.until("the grant with mode 3 and its card", |r| {
        r.grant(&b)
            .unwrap()
            .is_some_and(|g| g.revision == issued.revision)
            && mode3_entry(r, &b).is_some()
    })
    .await;
    let got = w.a.grant(&b).unwrap().unwrap();
    assert_eq!(got, issued, "A verified the grant B signed");
    assert_eq!(
        got.agents[0].modes,
        [
            batonly_core::types::Mode::APaysTokens,
            batonly_core::types::Mode::AHostsExecution
        ]
    );
    // Not marked: the entry has the sandbox and no `own_device`.
    assert!(!h.holds_own_device(&a_id));
    let entry = mode3_entry(&w.a, &b).unwrap();
    assert!(entry.get("own_device").is_none(), "{entry}");
    assert_eq!(
        batonly_core::mode3::CardSandbox::from_card(&entry["sandbox"]).unwrap(),
        sandbox
    );
    let card = w.a.cards(&b).unwrap().remove(0);
    assert_eq!(
        batonly_client::cards::mode3_sandbox(&card).map(|(s, _)| s),
        Some(sandbox.clone())
    );
    assert!(!batonly_client::cards::verified_mode3_own_device(
        &card,
        &got,
        &b,
        Timestamp::now()
    ));

    // B's user marks the pair: the card is sent again with the member.
    let shown = Shown::of(
        &DataDir::new(&w.b_dir)
            .load_peer(&a_id)
            .unwrap()
            .unwrap()
            .record,
    );
    assert_eq!(h.set_own_device(&a_id, &shown).await, Ok(false));
    w.until("the card that says own device", |r| {
        mode3_entry(r, &b).is_some_and(|e| e["own_device"] == true)
    })
    .await;
    let card = w.a.cards(&b).unwrap().remove(0);
    assert!(batonly_client::cards::verified_mode3_own_device(
        &card,
        &got,
        &b,
        Timestamp::now()
    ));
    assert_eq!(
        mode3_entry(&w.a, &b).unwrap()["sandbox"],
        entry["sandbox"],
        "the sandbox is the same"
    );

    // Mode 3 taken out of the grant: the card has no entry again.
    let without = GrantSpec {
        modes: vec![2],
        ..mode2_grant()
    };
    let issued = h.issue_tied(&a_id, &without).await.unwrap();
    assert!(issued.mode3.is_none());
    w.until("the card without mode 3", |r| {
        r.grant(&b)
            .unwrap()
            .is_some_and(|g| g.revision == issued.revision)
            && mode3_entry(r, &b).is_none()
    })
    .await;
    w.daemon.shutdown().await;
}

/// The same connector with the agent not set up (no sandbox: what an
/// agent without an enabled template, or any OpenClaw agent, is to the
/// daemon), and one without the attempt host: `--mode 3` is refused, the
/// grant in force is untouched and no card lists Mode 3, held or not.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mode_3_is_refused_for_an_agent_that_is_not_set_up() {
    use batonly_connector::daemon::own_device::Shown;
    for hosted in [true, false] {
        let mut w = Box::pin(world_opts(
            mode2_grant(),
            None,
            |_| {},
            move |o, b_dir| {
                if hosted {
                    // A host, but no agent with a sandbox.
                    o.mode3_host = Some(batonly_connector::mode3::host::HostConfig::new(
                        b_dir.to_owned(),
                        batonly_connector::daemon::connector_dir(b_dir),
                        "hermes".into(),
                        b_dir.join("batonly-ssh"),
                        "batonly-connector".into(),
                    ));
                } else {
                    // A sandbox, but nothing to host it (not Hermes).
                    o.mode3_sandboxes = [("research".to_owned(), common::card_sandbox())]
                        .into_iter()
                        .collect();
                }
            },
        ))
        .await;
        let (b, a_id) = (w.b.clone(), w.a.device_id());
        let h = w.daemon.handle();
        let before = w.a.grant(&b).unwrap().unwrap();
        for modes in [vec![3], vec![2, 3]] {
            let spec = GrantSpec {
                modes,
                ..mode2_grant()
            };
            let e = h.issue_tied(&a_id, &spec).await.unwrap_err();
            assert!(
                e.to_string().contains("does not serve mode 3"),
                "hosted {hosted}: {e}"
            );
        }
        // Marked as an own device: still nothing.
        let shown = Shown::of(
            &DataDir::new(&w.b_dir)
                .load_peer(&a_id)
                .unwrap()
                .unwrap()
                .record,
        );
        assert_eq!(h.set_own_device(&a_id, &shown).await, Ok(false));
        w.settle(Duration::from_millis(500)).await;
        assert_eq!(w.a.grant(&b).unwrap().unwrap(), before, "hosted {hosted}");
        assert_eq!(mode3_entry(&w.a, &b), None, "hosted {hosted}");
        assert!(!w.a.cards(&b).unwrap()[0].to_string().contains("own_device"));
        w.daemon.shutdown().await;
    }
}

/// [`World::until`], for a world taken apart.
#[cfg(unix)]
async fn a_until(
    a: &mut Requester,
    client: &mut Client,
    what: &str,
    mut cond: impl FnMut(&Requester) -> bool,
) {
    let deadline = tokio::time::Instant::now() + T;
    loop {
        if cond(a) {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        a.sync(
            client,
            Duration::from_millis(150),
            |_: &Store| tokio::time::Instant::now() >= deadline,
            |_| {},
        )
        .await
        .unwrap();
    }
}

/// A grant of mode 3 alone, and Mode 3 then withdrawn for the agent (its
/// template disabled or edited, or its sandbox removed, seen at B's next
/// start): the agent's only granted mode is no longer served, so B issues
/// no card for it and tells A to drop the one it holds. A is never left
/// with a card that lists a sandbox and `own_device` B would not sign
/// today, and nothing is sent again at the start after.
#[cfg(unix)]
#[allow(clippy::many_single_char_names, clippy::assert_is_empty)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawn_mode_3_removes_the_card_of_a_mode_3_only_grant() {
    use batonly_connector::daemon::own_device::Shown;
    let host = |b_dir: &Path| {
        batonly_connector::mode3::host::HostConfig::new(
            b_dir.to_owned(),
            batonly_connector::daemon::connector_dir(b_dir),
            "hermes".into(),
            b_dir.join("batonly-ssh"),
            "batonly-connector".into(),
        )
    };
    let mut w = Box::pin(world_opts(
        mode2_grant(),
        None,
        |_| {},
        move |o, b_dir| {
            o.mode3_host = Some(host(b_dir));
            o.mode3_sandboxes = [("research".to_owned(), common::card_sandbox())]
                .into_iter()
                .collect();
        },
    ))
    .await;
    let (b, a_id) = (w.b.clone(), w.a.device_id());
    let h = w.daemon.handle();
    let shown = Shown::of(
        &DataDir::new(&w.b_dir)
            .load_peer(&a_id)
            .unwrap()
            .unwrap()
            .record,
    );
    assert_eq!(h.set_own_device(&a_id, &shown).await, Ok(false));
    let only3 = GrantSpec {
        modes: vec![3],
        ..mode2_grant()
    };
    let issued = h.issue_tied(&a_id, &only3).await.unwrap();
    assert_eq!(
        issued.agents[0].modes,
        [batonly_core::types::Mode::AHostsExecution]
    );
    w.until("the card with mode 3 alone", |r| {
        r.grant(&b)
            .unwrap()
            .is_some_and(|g| g.revision == issued.revision)
            && mode3_entry(r, &b).is_some_and(|e| e["own_device"] == true)
    })
    .await;
    // From here B's daemon is replaced twice: the world's parts, by name.
    let World {
        _relay,
        mock,
        fake,
        daemon,
        b_dir,
        mut a,
        mut client,
        _dirs,
        ..
    } = w;
    daemon.shutdown().await;

    // B starts again with Mode 3 withdrawn for the agent (the host is
    // still there; the agent is no longer set up).
    let start = || {
        let (b_dir, fake, upstream) = (b_dir.clone(), fake.clone(), mock.base_url.clone());
        async move {
            let proxy = Proxy::bind(ProxyConfig {
                upstream_base_url: upstream.clone(),
                prices: PriceSource::OpenRouter,
                profile_token: Some(Secret::new(TOKEN)),
                zero_retention_ttl: Duration::ZERO,
                ..ProxyConfig::default()
            })
            .await
            .unwrap();
            let mut o = DaemonOptions::new(b_dir.clone(), agents(), Arc::new(fake));
            o.tick = Duration::from_millis(100);
            o.orchestrator.ready_poll = Duration::from_millis(10);
            o.mode2_proxy = Some((
                proxy.into(),
                Mode2Settings {
                    allowed_base_urls: vec![(Mode2Provider::OpenRouter, upstream)],
                    handover_quiet: Duration::ZERO,
                    model: Some(MODEL.into()),
                    ..Mode2Settings::default()
                },
            ));
            o.mode3_host = Some(host(&b_dir));
            let d = Daemon::start(o).unwrap();
            assert!(d.wait_ready(T).await && d.wait_connected(T).await);
            d
        }
    };
    let card_updates = |d: &Daemon| {
        d.handle()
            .wire()
            .sent_kinds(&a_id)
            .unwrap()
            .iter()
            .filter(|k| *k == "card.update")
            .count()
    };
    let daemon = start().await;
    a_until(&mut a, &mut client, "the card is gone", |r| {
        r.cards(&b).unwrap().is_empty()
    })
    .await;
    // The grant stands; a Mode 3 task would be refused at admission.
    assert_eq!(a.grant(&b).unwrap().unwrap(), issued);
    let sent = card_updates(&daemon);
    daemon.shutdown().await;

    // Nothing changed since: the next start sends no card.update.
    let daemon = start().await;
    let end = tokio::time::Instant::now() + Duration::from_millis(500);
    a_until(&mut a, &mut client, "time to pass", |_| {
        tokio::time::Instant::now() >= end
    })
    .await;
    assert_eq!(card_updates(&daemon), sent, "sent again");
    assert!(a.cards(&b).unwrap().is_empty());
    daemon.shutdown().await;
}
