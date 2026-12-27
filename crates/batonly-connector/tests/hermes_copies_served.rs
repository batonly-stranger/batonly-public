//! 12c PR 6a2 B5h: per-requester copies on Hermes, built by the connector's
//! own builder (`build_hermes_copies`, `hermes_copies_config`; served since the lift
//! B5j: `connector run` no longer refuses `per_requester` with Hermes). B's daemon runs the **real**
//! `HermesInstances` (under the real instance manager) and `HermesCopyRouter`
//! on the pool's fake gateway starts (feature `test-util`) and a fake runtime
//! adapter behind each copy; requesters are paired devices.
//!
//! - two requesters each get their own copy and gateway; each task carries
//!   only its own nonce; no shared gateway or home exists (D33), and no peer
//!   of a copy's requester exists on a shared Hermes identity (D26);
//! - the daemon's shared adapter is the pool's front: ready with no
//!   gateway, through the real `serve` ordering (no wait on the daemon's own
//!   copies start);
//! - the guards line says why a task waits, once per change, with counts only;
//! - the start check lets a Hermes `per_requester` agent through (Windows aside).
#![cfg(unix)]
#![allow(
    clippy::missing_panics_doc,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::assert_is_empty
)]

mod common;

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use batonly_client::model::TaskState as ClientTaskState;
use batonly_client::requester::{Requester, SendTask};
use batonly_client::store::Store;
use batonly_connector::daemon::config::{
    CopiesInputs, HermesCopies, HermesSetup, ReleaseCheck, SupervisorTimings, build_hermes_copies,
    copies_inputs, hermes_copies_config,
};
use batonly_connector::daemon::{
    AgentSpec, ConnectorConfig, Daemon, DaemonOptions, GrantSpec, SkillSpec, connector_dir,
};
use batonly_connector::instances::{InstanceId, InstanceSettings};
use batonly_connector::mode2::{Mode1Metering, Mode2Settings, bind_mode1, mode1_prices};
use batonly_connector::runtime::fake::{Behaviour, FakeAdapter, openclaw_like};
use batonly_connector::runtime::hermes::instances::InstanceGateway;
use batonly_connector::runtime::hermes::instances::copy_adapter::GatewayOpener;
use batonly_connector::runtime::hermes::profile::HermesHome;
use batonly_connector::runtime::{AdapterCapabilities, CancelSupport, RuntimeAdapter};
use batonly_core::a2a::A2aRequest;
use batonly_core::a2a::TaskState;
use batonly_core::grant::Grant;
use batonly_core::pairing::{Confirmation, PairingPayload};
use batonly_core::types::{DeviceId, Timestamp};
use batonly_relay::mailbox::MemoryMailbox;
use batonly_relay_client::client::{Client, Options as ClientOptions};
use batonly_relay_client::device_dir::{DataDir, StoredPeer};
use batonly_relay_client::pairing::{self, Decision, Device, Inviter, Paired, PairingUi};
use common::IssueTied as _;
use serde_json::{Value, json};

const AGENT: &str = "research";
const T: Duration = Duration::from_secs(if cfg!(windows) { 180 } else { 120 });

// ---- the relay and the pairing (as copies_e2e) ----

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
}

fn scratch(name: &str) -> common::Scratch {
    common::Scratch::new("batonly-hermescopies", name)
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

/// Pair B (inviter) and A (joiner). Returns A's device ID.
async fn pair(relay: &Relay, b_dir: &Path, a_dir: &Path) -> DeviceId {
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
        pairing::join(payload, &mut ac, a_dev, &a_ui, &opts),
    );
    bp.unwrap();
    ap.unwrap();
    bc.close().await;
    ac.close().await;
    a_id.device.device_id()
}

fn agents() -> Vec<AgentSpec> {
    vec![AgentSpec {
        id: AGENT.into(),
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

/// A `SendMessage` as `handle_request` takes it, in A context `context`.
fn send_message(grant: &Grant, context: &str, text: &str) -> A2aRequest {
    let id = batonly_connector::ids::new_id();
    serde_json::from_value(json!({
        "a2a_version": "1.0",
        "extensions": ["https://batonly.ai/ext/task/v1"],
        "rpc": {
            "jsonrpc": "2.0",
            "id": id,
            "method": "SendMessage",
            "params": {
                "message": {
                    "messageId": batonly_connector::ids::new_id(),
                    "contextId": context,
                    "role": "ROLE_USER",
                    "parts": [{"text": text}],
                },
                "configuration": {"acceptedOutputModes": ["text/plain"], "returnImmediately": true},
            },
        },
        "task": {
            "grant_id": grant.grant_id.as_str(),
            "grant_revision": grant.revision,
            "agent_id": AGENT,
            "skill_id": "summarise",
            "mode": 1,
        },
    }))
    .unwrap()
}

fn task_id_of(resp: &batonly_core::a2a::JsonRpcResponse) -> String {
    let v = serde_json::to_value(resp).unwrap();
    v["result"]["task"]["id"]
        .as_str()
        .or_else(|| v["result"]["id"].as_str())
        .unwrap_or_else(|| panic!("no task in {v}"))
        .to_owned()
}

// ---- B's side: the connector's own Hermes copies builder ----

const MODEL: &str = "test/model";

/// What a copy's gateway start does in the test: no process, counted.
#[derive(Default)]
struct Gateways {
    /// Every copy a gateway was started for, in order.
    started: Mutex<Vec<String>>,
}

struct B {
    daemon: Daemon,
    adapter: Arc<dyn RuntimeAdapter>,
    gateways: Arc<Gateways>,
    /// One fake runtime adapter per copy (by the copy's ID).
    fakes: Arc<Mutex<HashMap<String, FakeAdapter>>>,
    /// Every guards line the router wrote.
    guard_lines: Arc<Mutex<Vec<String>>>,
    cdir: PathBuf,
    _proxy: Arc<batonly_proxy::Proxy>,
}

impl B {
    fn h(&self) -> batonly_connector::daemon::DaemonHandle {
        self.daemon.handle()
    }

    async fn copies(&self) -> Vec<Value> {
        let v = self
            .h()
            .instance_command(&json!({"op": "instance.list"}))
            .await;
        assert_eq!(v["ok"], true, "{v}");
        v["instances"].as_array().cloned().unwrap_or_default()
    }

    async fn copy_of(&self, peer: &DeviceId) -> InstanceId {
        self.copies()
            .await
            .into_iter()
            .find(|c| c["peer"].as_str() == Some(peer.as_str()))
            .unwrap_or_else(|| panic!("no copy of {peer}"))["instance_id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()
    }

    fn task(&self, id: &str) -> batonly_connector::store::TaskRecord {
        self.h().orchestrator().store().task(id).unwrap().unwrap()
    }

    async fn terminal(&self, id: &str) -> TaskState {
        let deadline = tokio::time::Instant::now() + T;
        loop {
            let s = self.task(id).state;
            if s.is_terminal() {
                return s;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for {id}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// What copy `id`'s runtime adapter was sent, as text.
    fn sent_to(&self, id: &InstanceId) -> String {
        self.fakes
            .lock()
            .unwrap()
            .get(id.as_str())
            .map(|f| format!("{:?}", f.submissions()))
            .unwrap_or_default()
    }
}

/// The Hermes connector's config: one agent served with a copy per
/// requester, paid by B's Mode 1 model.
fn hermes_cfg() -> ConnectorConfig {
    ConnectorConfig::parse(&format!(
        "relay = \"ws://127.0.0.1:9/v1/ws\"\n[runtime]\nkind = \"hermes\"\n[runtime.model]\nprovider = \"openrouter\"\nmodel = \"{MODEL}\"\nbase_url = \"http://127.0.0.1:9/v1\"\napi_key_env = \"OPENROUTER_API_KEY\"\n[[agents]]\nid = \"{AGENT}\"\nisolation = \"per_requester\"\nskills = [{{ id = \"summarise\" }}]\n"
    ))
    .unwrap()
}

/// Everything the builder gives, over fakes, before a daemon runs: the
/// connector dir, the bound Mode 1 proxy and the built copies.
struct Built {
    cdir: PathBuf,
    proxy: Arc<batonly_proxy::Proxy>,
    endpoint: batonly_connector::mode2::ProxyEndpoint,
    front: Arc<dyn RuntimeAdapter>,
    setup: Option<batonly_connector::daemon::CopiesSetup>,
    gateways: Arc<Gateways>,
    fakes: Arc<Mutex<HashMap<String, FakeAdapter>>>,
    guard_lines: Arc<Mutex<Vec<String>>>,
    block: Arc<AtomicBool>,
}

async fn build(b_dir: &Path, settings: InstanceSettings) -> Built {
    build_over(b_dir, settings, None).await
}

/// [`build`], over the Mode 1 proxy given instead of a new one.
async fn build_over(
    b_dir: &Path,
    settings: InstanceSettings,
    reuse: Option<(
        Arc<batonly_proxy::Proxy>,
        batonly_connector::mode2::ProxyEndpoint,
    )>,
) -> Built {
    let cdir = connector_dir(b_dir);
    std::fs::create_dir_all(&cdir).unwrap();
    let cdir = std::fs::canonicalize(&cdir).unwrap();
    let hm = batonly_connector::daemon::config::HermesModel {
        provider: "custom".into(),
        model: MODEL.into(),
        base_url: Some("http://127.0.0.1:9/v1".into()),
        api_key_env: None,
        api_key_file: None,
        friends: false,
    };
    let (proxy, endpoint) = if let Some(r) = reuse {
        r
    } else {
        let (proxy, endpoint) = bind_mode1(
            MODEL,
            "http://127.0.0.1:9/v1".into(),
            None,
            Some(Mode1Metering {
                prices: mode1_prices(&hm),
                connector_dir: cdir.clone(),
                friends: false,
            }),
        )
        .await
        .unwrap();
        (Arc::new(proxy), endpoint)
    };
    let cfg = hermes_cfg();
    let mut inputs: CopiesInputs = copies_inputs(
        &cfg,
        None,
        Some((&proxy, &endpoint)),
        &BTreeMap::new(),
        None,
    )
    .unwrap();
    inputs.settings = settings;
    let setup = HermesSetup {
        agent: AGENT,
        connector_dir: &cdir,
        hermes_bin: None,
        port: 0,
        mode1_file_turns: false,
        manage_gateway: true,
        model: None,
        mode1: None,
        mode2: None,
        supervisor: SupervisorTimings::default(),
        allow_unreviewed_version: false,
        allow_install_env: false,
        shared_skills: &[],
        lookup: None,
        neutral_path: batonly_connector::neutral_path::NeutralSetting::Off,
    };
    let release = ReleaseCheck {
        bin: PathBuf::from("/nonexistent/hermes"),
        version: "test".into(),
        install_dir: PathBuf::from("/nonexistent"),
    };
    let clock: Arc<dyn batonly_connector::clock::Clock> =
        Arc::new(batonly_connector::clock::SystemClock);
    let icfg = hermes_copies_config(&setup, &release, &inputs, Arc::clone(&clock));
    let mut facts = batonly_connector::runtime::hermes::copy_facts("test", false, clock.now());
    facts.capabilities.poll_interval = Duration::from_millis(5);
    let fakes: Arc<Mutex<HashMap<String, FakeAdapter>>> = Arc::default();
    let block = Arc::new(AtomicBool::new(false));
    let opener: GatewayOpener = {
        let (fakes, block) = (Arc::clone(&fakes), Arc::clone(&block));
        Arc::new(move |gw, _device| {
            let agent = gw.home().agent().to_owned();
            let f = fakes
                .lock()
                .unwrap()
                .entry(agent.clone())
                .or_insert_with(|| {
                    let f = FakeAdapter::new(
                        AdapterCapabilities {
                            streaming: true,
                            cancel: CancelSupport::Stops,
                            poll_interval: Duration::from_millis(5),
                            ..openclaw_like()
                        },
                        Arc::new(batonly_connector::clock::SystemClock),
                    );
                    f.set_default(if block.load(Ordering::SeqCst) {
                        Behaviour::Block
                    } else {
                        Behaviour::complete_text(&format!("answer from {agent}"))
                    });
                    f
                })
                .clone();
            Ok(Arc::new(f) as Arc<dyn RuntimeAdapter>)
        })
    };
    let guard_lines: Arc<Mutex<Vec<String>>> = Arc::default();
    let gl = Arc::clone(&guard_lines);
    let copies = build_hermes_copies(
        icfg,
        facts,
        Some(opener),
        Arc::clone(&inputs.skills),
        Some(Arc::new(move |l: &str| {
            gl.lock().unwrap().push(l.to_owned());
        })),
    )
    .unwrap();
    let gateways = Arc::new(Gateways::default());
    let g = Arc::clone(&gateways);
    let HermesCopies {
        instances,
        front,
        setup,
        ..
    } = copies;
    instances.set_fake_start(Arc::new(move |id, home| {
        let g = Arc::clone(&g);
        Box::pin(async move {
            g.started.lock().unwrap().push(id.as_str().to_owned());
            Ok(InstanceGateway::fake(
                home,
                1,
                Duration::ZERO,
                Arc::new(|| {}),
            ))
        })
    }));
    Built {
        cdir,
        proxy,
        endpoint,
        front,
        setup: Some(setup),
        gateways,
        fakes,
        guard_lines,
        block,
    }
}

fn daemon_options(b_dir: &Path, built: &mut Built) -> DaemonOptions {
    // As `run_from_config` does: the front is the daemon's adapter, the
    // copies' setup goes in `copies`, and the Mode 1 proxy is the one the
    // copies' routes point at.
    let mut o = DaemonOptions::new(b_dir.to_path_buf(), agents(), built.front.clone());
    o.tick = Duration::from_millis(100);
    o.orchestrator.ready_poll = Duration::from_millis(10);
    o.mode1_proxy = Some((
        Arc::clone(&built.proxy),
        Mode2Settings {
            handover_quiet: Duration::ZERO,
            ..Mode2Settings::default()
        },
        batonly_connector::policy::Mode1Caps::default(),
    ));
    o.copies = built.setup.take();
    o
}

async fn start_b(b_dir: &Path, mut built: Built) -> B {
    let o = daemon_options(b_dir, &mut built);
    let daemon = Daemon::start(o).unwrap();
    assert!(daemon.wait_ready(T).await, "daemon reconciled");
    assert!(daemon.wait_connected(T).await, "daemon connected");
    B {
        daemon,
        adapter: built.front,
        gateways: built.gateways,
        fakes: built.fakes,
        guard_lines: built.guard_lines,
        cdir: built.cdir,
        _proxy: built.proxy,
    }
}

fn settings(max_running: u32) -> InstanceSettings {
    InstanceSettings {
        hermes_max_running: max_running,
        // Low enough for any test machine: the memory gate is read, not
        // tripped.
        hermes_min_free_memory_mb: 1,
        ..InstanceSettings::default()
    }
}

type Who = (DeviceId, Grant);

async fn two(name: &str, max_running: u32, block: bool) -> (common::Scratch, B, Relay, Who, Who) {
    let relay = Relay::start().await;
    let b_dir = scratch(&format!("{name}-b"));
    let (a1_dir, a2_dir) = (
        scratch(&format!("{name}-a1")),
        scratch(&format!("{name}-a2")),
    );
    let a1 = pair(&relay, &b_dir, &a1_dir).await;
    let a2 = pair(&relay, &b_dir, &a2_dir).await;
    let built = build(&b_dir, settings(max_running)).await;
    built.block.store(block, Ordering::SeqCst);
    let bb = start_b(&b_dir, built).await;
    let h = bb.h();
    let g1 = h.issue_tied(&a1, &auto_spec()).await.unwrap();
    let g2 = h.issue_tied(&a2, &auto_spec()).await.unwrap();
    drop(h);
    (b_dir, bb, relay, (a1, g1), (a2, g2))
}

async fn send(b: &B, who: &Who, ctx: &str, text: &str) -> String {
    task_id_of(
        &b.h()
            .orchestrator()
            .handle_request(&who.0, None, send_message(&who.1, ctx, text))
            .await,
    )
}

fn artifact_text(t: &batonly_connector::store::TaskRecord) -> String {
    serde_json::to_string(&t.artifacts).unwrap()
}

// ---- the tests ----

/// Through the Hermes builder: two requesters each get their own copy and
/// their own gateway, each task carries only its own nonce, and what each
/// copy's runtime was sent holds nothing of the other's. The shared
/// gateway is not started: no gateway starts for the shared agent, and no
/// shared home is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn built_two_requesters_each_get_only_their_own_nonce() {
    common::watchdog();
    let (_dir, bb, _relay, x, y) = two("b5h-nonce", 4, false).await;
    let (cx, cy) = (bb.copy_of(&x.0).await, bb.copy_of(&y.0).await);
    assert_ne!(cx, cy);
    let (nx, ny) = ("nonce-x-7f3a91", "nonce-y-c20d58");
    let tx = send(&bb, &x, "ctx-x", &format!("X says {nx}")).await;
    let ty = send(&bb, &y, "ctx-y", &format!("Y says {ny}")).await;
    assert_eq!(bb.terminal(&tx).await, TaskState::Completed);
    assert_eq!(bb.terminal(&ty).await, TaskState::Completed);
    let (ax, ay) = (artifact_text(&bb.task(&tx)), artifact_text(&bb.task(&ty)));
    assert!(
        ax.contains(&format!("answer from {cx}")) && !ax.contains(cy.as_str()),
        "{ax}"
    );
    assert!(
        ay.contains(&format!("answer from {cy}")) && !ay.contains(cx.as_str()),
        "{ay}"
    );
    let (sx, sy) = (bb.sent_to(&cx), bb.sent_to(&cy));
    assert!(sx.contains(nx) && !sx.contains(ny), "copy X was sent {sx}");
    assert!(sy.contains(ny) && !sy.contains(nx), "copy Y was sent {sy}");
    // One gateway per copy, none for anything else: the shared gateway is
    // not started for a per_requester agent (D33).
    let mut started = bb.gateways.started.lock().unwrap().clone();
    started.sort();
    let mut want = vec![cx.as_str().to_owned(), cy.as_str().to_owned()];
    want.sort();
    assert_eq!(started, want, "a gateway for each copy and no other");
    for id in bb.fakes.lock().unwrap().keys() {
        assert!(
            [cx.as_str(), cy.as_str()].contains(&id.as_str()),
            "a runtime adapter was opened for {id}, which is not a copy"
        );
    }
    assert!(
        HermesHome::root_for(&bb.cdir, AGENT).is_ok_and(|r| !r.exists()),
        "no shared Hermes home was written"
    );
    bb.daemon.shutdown().await;
}

/// D26 for Hermes: no peer of a copy's requester exists on a shared Hermes
/// identity: the shared agent has no home, so no token of any requester is
/// kept under its name, before and after the tasks. The daemon's shared
/// adapter is the front, which refuses a task no copy minted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn built_no_peer_of_a_copys_requester_exists_on_a_shared_hermes_identity() {
    common::watchdog();
    let (_dir, bb, _relay, x, y) = two("b5h-peers", 4, false).await;
    let shared_tokens = |bb: &B| HermesHome::tokens_at(&bb.cdir, AGENT);
    assert!(shared_tokens(&bb).is_empty(), "after the grants");
    for (who, ctx) in [(&x, "ctx-x"), (&y, "ctx-y")] {
        let t = send(&bb, who, ctx, "hello").await;
        assert_eq!(bb.terminal(&t).await, TaskState::Completed);
    }
    assert!(shared_tokens(&bb).is_empty(), "after the tasks");
    // A task sent straight to the front is refused: it runs in no shared
    // agent.
    let sub = batonly_connector::runtime::RuntimeSubmission {
        task_id: "t".into(),
        agent_id: AGENT.into(),
        peer: x.0.clone(),
        mode: batonly_core::types::Mode::BHosts,
        runtime_context_id: "c".into(),
        message: batonly_core::a2a::Message {
            message_id: "m".into(),
            context_id: Some("c".into()),
            task_id: None,
            role: batonly_core::a2a::Role::User,
            parts: vec![batonly_core::a2a::Part::text("hi")],
            metadata: None,
            extensions: vec![],
            reference_task_ids: vec![],
        },
        files: vec![],
        accepted_output_modes: vec![],
        continues: None,
        still_live: batonly_connector::runtime::LiveCheck::default(),
    };
    assert!(bb.adapter.submit(sub).await.is_err());
    bb.daemon.shutdown().await;
}

/// The lift (B5j): `connector run` no longer refuses a Hermes
/// `per_requester` agent at `check_copies_served` (Windows aside).
#[test]
fn the_start_check_lets_a_hermes_per_requester_agent_through() {
    let r = batonly_connector::daemon::check_copies_served(&hermes_cfg());
    if cfg!(windows) {
        assert!(r.unwrap_err().contains("Windows can't do that yet"));
    } else {
        r.unwrap();
    }
}

/// B5G-01's question for Hermes, and what `serve` does with copies: the front
/// the daemon takes is ready with no gateway and before any daemon exists
/// (nothing of the daemon's own copies start is waited for). `serve` starts
/// a copies-built daemon first and waits for the adapter after (B5G-01), and
/// that order comes up. And it really reconciles: a copy made in an earlier run
/// has its proxy profile registered in this run's fresh proxy by the
/// router's start (B5H-02), which a router whose start did nothing would not
/// do.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn serve_starts_a_copies_built_hermes_connector_and_reconciles_its_copies() {
    common::watchdog();
    let relay = Relay::start().await;
    let b_dir = scratch("b5h-serve-b");
    let a_dir = scratch("b5h-serve-a");
    let a = pair(&relay, &b_dir, &a_dir).await;
    // Run 1: a requester is granted, its copy is made and ready; the
    // connector stops.
    let first = start_b(&b_dir, build(&b_dir, settings(4)).await).await;
    let _g = first.h().issue_tied(&a, &auto_spec()).await.unwrap();
    let copy = first.copy_of(&a).await;
    first.daemon.shutdown().await;
    // Run 2, through `serve`, over a fresh proxy that knows no profile.
    let mut built = build(&b_dir, settings(4)).await;
    let profile = batonly_connector::runtime::openclaw::instances::profile_id(&copy).unwrap();
    assert!(
        built.proxy.profile_calls(&profile).is_none(),
        "the fresh proxy knows no copy"
    );
    batonly_connector::daemon::wait_runtime_ready(built.front.as_ref(), Duration::from_secs(5))
        .await
        .expect("the front is ready with no daemon and no gateway");
    assert!(
        built.gateways.started.lock().unwrap().is_empty(),
        "no gateway was started to be ready"
    );
    let o = daemon_options(&b_dir, &mut built);
    let proxy = Arc::clone(&built.proxy);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let adapter = built.front.clone();
    let serving = tokio::spawn(async move {
        batonly_connector::daemon::serve(adapter, o, Duration::from_secs(30), async move {
            let _ = stopped.await;
        })
        .await
    });
    // The router's start registered the copy's profile.
    let deadline = tokio::time::Instant::now() + T;
    while proxy.profile_calls(&profile).is_none() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the copies were never reconciled"
        );
        assert!(!serving.is_finished(), "serve ended before it served");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    stop.send(()).unwrap();
    let ended = tokio::time::timeout(T, serving)
        .await
        .expect("serve stops")
        .unwrap()
        .expect("serve ended cleanly");
    assert!(matches!(ended, batonly_connector::daemon::Ended::Stopped));
}

/// The guards line: while a task waits `runtime_busy`, one line says how
/// many gateways run of the most allowed, the free memory and which limit
/// holds, once per change (not at every poll), with no copy content,
/// token or home path in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_guards_line_appears_once_while_a_task_waits() {
    common::watchdog();
    let (dir, bb, _relay, x, y) = two("b5h-guards", 1, true).await;
    let (cx, cy) = (bb.copy_of(&x.0).await, bb.copy_of(&y.0).await);
    let tx = send(&bb, &x, "ctx-x", "X holds the only slot secret-x-1d4c").await;
    let deadline = tokio::time::Instant::now() + T;
    while bb.task(&tx).state != TaskState::Working {
        assert!(tokio::time::Instant::now() < deadline, "X's task never ran");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let ty = send(&bb, &y, "ctx-y", "Y waits").await;
    // Y waits through several of the daemon's polls.
    let busy = |bb: &B| -> Vec<String> {
        bb.guard_lines
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.contains("(runtime_busy)"))
            .cloned()
            .collect()
    };
    while busy(&bb).is_empty() {
        assert!(tokio::time::Instant::now() < deadline, "no guards line");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(600)).await;
    let lines = busy(&bb);
    assert_eq!(lines.len(), 1, "once per change, not per poll: {lines:?}");
    let l = &lines[0];
    assert!(l.contains("1 of 1 gateways running"), "{l}");
    assert!(l.contains("free memory"), "{l}");
    assert!(l.contains("hermes_max_running"), "{l}");
    for secret in [
        "secret-x-1d4c",
        "Y waits",
        cx.as_str(),
        cy.as_str(),
        dir.as_path().to_str().unwrap(),
        "btyp_",
    ] {
        assert!(!l.contains(secret), "the line leaks {secret}: {l}");
    }
    assert_ne!(bb.task(&ty).state, TaskState::Working, "Y is still waiting");
    bb.daemon.shutdown().await;
}

/// A paired requester's end of the relay (as `copies_e2e`).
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
                    |_: &Store| tokio::time::Instant::now() >= deadline,
                    |_| {},
                )
                .await
                .unwrap();
        }
    }
}

/// B5H-02: the requester of an earlier run gets a task completed through
/// the real relay by a connector started with `serve` over the Hermes
/// builder's output: the copy was taken in (profile registered **and**
/// verified), is served, its gateway starts lazily and its adapter answers
/// with the copy's own result. A router whose start fails after registering
/// the profile leaves the copy failed and the task unanswered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_requester_of_an_earlier_run_gets_a_task_completed_through_serve() {
    common::watchdog();
    let relay = Relay::start().await;
    let b_dir = scratch("b5h-rt-b");
    let a_dir = scratch("b5h-rt-a");
    let a = pair(&relay, &b_dir, &a_dir).await;
    // Run 1: the grant and the copy.
    let (copy, port, mut proxy1) = {
        let built1 = build(&b_dir, settings(4)).await;
        let (port, proxy1) = (built1.endpoint.port, Arc::clone(&built1.proxy));
        let first = start_b(&b_dir, built1).await;
        let _g = first.h().issue_tied(&a, &auto_spec()).await.unwrap();
        let copy = first.copy_of(&a).await;
        first.daemon.shutdown().await;
        (copy, port, proxy1)
    };
    // The earlier run's proxy stops with the connector: nothing holds its
    // port, as after a real restart.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        match Arc::try_unwrap(proxy1) {
            Ok(p) => {
                p.shutdown().await;
                break;
            }
            Err(held) => {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the earlier run's proxy is still held"
                );
                proxy1 = held;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
    // Run 2: `serve` over a fresh builder output and a fresh proxy, as a
    // restarted connector binds one: on another port than the one the copy's
    // home names (B5k: the home follows the proxy). A listener holds the old
    // port while the new proxy binds, so the two ports differ.
    let hold = std::net::TcpListener::bind(("127.0.0.1", port)).ok();
    let mut built = build(&b_dir, settings(4)).await;
    drop(hold);
    let new_port = built.endpoint.port;
    assert_ne!(new_port, port, "the new proxy is on another port");
    let home_config = HermesHome::instance_at(&built.cdir, copy.as_str())
        .unwrap()
        .config_path();
    assert!(
        std::fs::read_to_string(&home_config)
            .unwrap()
            .contains(&format!("127.0.0.1:{port}/v1")),
        "before the start the home names the old port"
    );
    let (gateways, fakes) = (Arc::clone(&built.gateways), Arc::clone(&built.fakes));
    let o = daemon_options(&b_dir, &mut built);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let adapter = built.front.clone();
    let serving = tokio::spawn(async move {
        batonly_connector::daemon::serve(adapter, o, Duration::from_secs(30), async move {
            let _ = stopped.await;
        })
        .await
    });
    let mut req = A::open(&a_dir).await;
    let b_id = DataDir::new(&*b_dir)
        .identity(Timestamp::now())
        .unwrap()
        .0
        .device
        .device_id();
    req.until("B's card", |r| !r.cards(&b_id).unwrap().is_empty())
        .await;
    let nonce = "nonce-rt-4e8b27";
    let local = req
        .req
        .send_task(
            &b_id,
            &SendTask {
                text: format!("after the restart {nonce}"),
                ..SendTask::default()
            },
        )
        .unwrap()
        .local_id;
    req.until("the task completes", |r| {
        r.store()
            .task(&local)
            .unwrap()
            .is_some_and(|t| t.state == Some(ClientTaskState::Completed))
    })
    .await;
    let after = std::fs::read_to_string(&home_config).unwrap();
    assert!(
        after.contains(&format!("127.0.0.1:{new_port}/v1"))
            && !after.contains(&format!("127.0.0.1:{port}/v1")),
        "the home follows the new proxy"
    );
    assert_eq!(
        gateways.started.lock().unwrap().clone(),
        vec![copy.as_str().to_owned()],
        "the copy's own gateway started, and no other"
    );
    let sent = format!(
        "{:?}",
        fakes
            .lock()
            .unwrap()
            .get(copy.as_str())
            .unwrap()
            .submissions()
    );
    assert!(sent.contains(nonce), "the copy was sent the task: {sent}");
    stop.send(()).unwrap();
    let ended = tokio::time::timeout(T, serving)
        .await
        .expect("serve stops")
        .unwrap()
        .expect("serve ended cleanly");
    assert!(matches!(ended, batonly_connector::daemon::Ended::Stopped));
}

/// 12c 6a2 B5i: `instance list` carries the Hermes guards for B's doctor:
/// gateways running of the most, and free memory against the floor. Numbers
/// only: nothing of a copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn instance_list_reports_the_hermes_guards() {
    common::watchdog();
    let (_dir, bb, _relay, x, _y) = two("b5i-status", 4, false).await;
    let nonce = "nonce-status-5e1d09";
    let t = send(&bb, &x, "ctx-s", &format!("says {nonce}")).await;
    assert_eq!(bb.terminal(&t).await, TaskState::Completed);
    let list = bb
        .h()
        .instance_command(&json!({"op": "instance.list"}))
        .await;
    assert_eq!(list["ok"], true, "{list}");
    let rt = &list["runtime"];
    assert_eq!(rt["runtime"], "hermes", "{list}");
    assert_eq!(rt["max_running"], 4, "{list}");
    assert!(rt["running"].as_u64().is_some_and(|n| n <= 4), "{list}");
    assert!(rt["min_free_memory_mb"].as_u64().is_some(), "{list}");
    assert!(!rt.to_string().contains(nonce), "{list}");
    bb.daemon.shutdown().await;
}
