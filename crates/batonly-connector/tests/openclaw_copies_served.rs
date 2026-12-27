//! 12c PR 6a2 B3b: per-requester copies on OpenClaw, the task path (served since
//! the lift B5j: `connector run` no longer refuses `per_requester`). B's connector daemon runs
//! the **real** `OpenClawAdapter`, `OpenClawInstances` (under the real
//! instance manager) and `OpenClawCopyRouter` against the fake OpenClaw
//! gateway (`tests/openclaw_fake`); requesters are paired devices that send
//! their tasks through the orchestrator.
//!
//! - a requester's task runs in that requester's own copy (agent, session,
//!   workspace) and never in another's; the proxy profile is on around it;
//! - `check_session` is read before each result, again for the next result
//!   of the same session, and a refusal delivers nothing;
//! - a result is held for `check_session` and a revoke, a rotation or a
//!   failure of the copy meanwhile ends the task with no result;
//! - a live mismatch of one copy suspends that copy alone: the manager fails
//!   it at the next tick, the other copy serves, `instance retry` brings it
//!   back (B3A-05);
//! - a probe that cannot answer fails closed after the bound.
#![cfg(unix)]
#![allow(
    clippy::missing_panics_doc,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::assert_is_empty
)]

mod common;
mod openclaw_fake;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use batonly_connector::daemon::CopyRouter as _;
use batonly_connector::daemon::config::{CopiesInputs, start_openclaw_with_copies};
use batonly_connector::daemon::{
    AgentSpec, CopiesSetup, Daemon, DaemonOptions, GrantSpec, ReceiveOutcome, SkillSpec,
    connector_dir,
};
use batonly_connector::instances::store::Payer;
use batonly_connector::instances::{CarriedSkills, InstanceId, InstanceSettings};
use batonly_connector::runtime::openclaw::OpenClawAdapter;
use batonly_connector::runtime::openclaw::copy_router::OpenClawCopyRouter;
use batonly_connector::runtime::openclaw::instances::{
    ArchiveCache, CopyProxies, InstancesConfig, OpenClawInstances, ProxyTarget,
    instance_session_key,
};
use batonly_connector::runtime::{
    AdapterError, LiveCheck, RuntimeAdapter, RuntimeFile, RuntimeHandle, RuntimeSubmission,
};
use batonly_core::a2a::A2aRequest;
use batonly_core::a2a::TaskState;
use batonly_core::a2a::{Message, Part, Role};
use batonly_core::crypto::DeviceKey;
use batonly_core::envelope::{Payload, SealParams, new_envelope_id, seal_payload};
use batonly_core::grant::Grant;
use batonly_core::pairing::{Confirmation, PairingPayload, Rotation};
use batonly_core::types::Mode;
use batonly_core::types::{DeviceId, Timestamp};
use batonly_relay::mailbox::MemoryMailbox;
use batonly_relay_client::client::{Client, Options as ClientOptions};
use batonly_relay_client::device_dir::{DataDir, StoredPeer};
use batonly_relay_client::pairing::{self, Decision, Device, Inviter, Paired, PairingUi};
use common::IssueTied as _;
use openclaw_fake::{FakeControl, FakeOpenClaw};
use serde_json::{Value, json};

const AGENT: &str = "research";
const MODEL: &str = "openai/gpt-4o-mini";
/// A backstop for a real hang, not a timing check.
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
    common::Scratch::new("batonly-ocserved", name)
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

// ---- B's side: the real OpenClaw adapter, copies and router ----

/// Proxies that accept every profile and say when each was turned on or
/// off (B1A-05: the router is the one that does).
#[derive(Default)]
struct Proxies {
    log: Mutex<Vec<(String, bool)>>,
}

#[async_trait::async_trait]
impl CopyProxies for Proxies {
    fn target(&self, _: Payer) -> Option<ProxyTarget> {
        Some(ProxyTarget {
            port: 18_901,
            model: MODEL.into(),
        })
    }
    fn add(
        &self,
        _: &InstanceId,
        _: Payer,
        _: &batonly_proxy::Secret,
        _: &batonly_proxy::Secret,
    ) -> Result<(), String> {
        Ok(())
    }
    fn set_enabled(&self, id: &InstanceId, enabled: bool) -> Result<(), String> {
        self.log
            .lock()
            .unwrap()
            .push((id.as_str().to_owned(), enabled));
        Ok(())
    }
    async fn remove(&self, _: &InstanceId) -> Result<(), String> {
        Ok(())
    }
}

struct B {
    daemon: Daemon,
    oc: FakeOpenClaw,
    control: Arc<FakeControl>,
    inst: Arc<OpenClawInstances>,
    router: Arc<OpenClawCopyRouter>,
    proxies: Arc<Proxies>,
    config_path: PathBuf,
    _root: tempfile::TempDir,
}

impl B {
    fn h(&self) -> batonly_connector::daemon::DaemonHandle {
        self.daemon.handle()
    }

    /// `instance list`'s rows.
    async fn copies(&self) -> Vec<Value> {
        let v = self
            .h()
            .instance_command(&json!({"op": "instance.list"}))
            .await;
        assert_eq!(v["ok"], true, "{v}");
        v["instances"].as_array().cloned().unwrap_or_default()
    }

    /// The copy of `peer`.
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

    async fn state_of(&self, id: &InstanceId) -> String {
        self.copies()
            .await
            .into_iter()
            .find(|c| c["instance_id"].as_str() == Some(id.as_str()))
            .map_or_else(
                || "gone".to_owned(),
                |c| c["state"].as_str().unwrap().to_owned(),
            )
    }

    fn task(&self, id: &str) -> batonly_connector::store::TaskRecord {
        self.h().orchestrator().store().task(id).unwrap().unwrap()
    }

    /// The gateway's sessions whose key starts `agent:<agent>:`.
    fn sessions_of(&self, agent: &str) -> Vec<String> {
        let prefix = format!("agent:{agent}:");
        let mut keys: Vec<String> = self
            .oc
            .lock()
            .sessions
            .keys()
            .filter(|k| k.starts_with(&prefix))
            .cloned()
            .collect();
        keys.sort();
        keys
    }

    /// Wait until task `id` is terminal; its state.
    async fn terminal(&self, id: &str) -> TaskState {
        self.terminal_within(id, T).await
    }

    /// [`Self::terminal`] with a bound that must hold on its own: a hold or
    /// a poll loop that never ends is not hidden by a long wait.
    async fn terminal_within(&self, id: &str, within: Duration) -> TaskState {
        let deadline = tokio::time::Instant::now() + within;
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
}

fn write_base(dir: &Path, port: u16) -> PathBuf {
    let ws_main = dir.join("ws-main");
    std::fs::create_dir_all(&ws_main).unwrap();
    let cfg = json!({
        "gateway": {"mode":"local","port":port,"bind":"loopback",
                    "auth":{"mode":"token","token":"gw-test-token"},"tailscale":{"mode":"off"}},
        "discovery": {"mdns":{"mode":"off"}},
        "agents": {"ownership":"explicit",
                   "defaults":{"systemAgent":{"agentId":"main"},"heartbeat":{"agentId":"main"}},
                   "entries":{"main":{"workspace": ws_main.to_str().unwrap()}}},
        "talk": {"agentId":"main"},
    });
    let p = dir.join("openclaw.json");
    std::fs::write(&p, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
    p
}

/// B's daemon over the real OpenClaw adapter, copies and router; a result
/// waits at most `hold` for `check_session`.
async fn start_b(b_dir: &Path, hold: Duration) -> B {
    start_b_with(b_dir, hold, false).await
}

/// [`start_b`], with everything built by the connector's own builder
/// ([`start_openclaw_with_copies`], 12c 6a2 B5g) instead of by hand; a
/// result then waits the router's default `check_session` hold.
async fn start_b_with(b_dir: &Path, hold: Duration, via_builder: bool) -> B {
    let (o, p) = prep_b(b_dir, hold, via_builder).await;
    let daemon = Daemon::start(o).unwrap();
    assert!(daemon.wait_ready(T).await, "daemon reconciled");
    assert!(daemon.wait_connected(T).await, "daemon connected");
    B {
        daemon,
        oc: p.oc,
        control: p.control,
        inst: p.inst,
        router: p.router,
        proxies: p.proxies,
        config_path: p.config_path,
        _root: p.root,
    }
}

/// Everything of B but the daemon: its options (copies set) and the parts.
struct Prep {
    adapter: Arc<OpenClawAdapter>,
    oc: FakeOpenClaw,
    control: Arc<FakeControl>,
    inst: Arc<OpenClawInstances>,
    router: Arc<OpenClawCopyRouter>,
    proxies: Arc<Proxies>,
    config_path: PathBuf,
    root: tempfile::TempDir,
}

async fn prep_b(b_dir: &Path, hold: Duration, via_builder: bool) -> (DaemonOptions, Prep) {
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let oc = FakeOpenClaw::start(AGENT).await;
    let config_path = write_base(&root, oc.port());
    let control = FakeControl::new(&oc, &config_path);
    // Each copy's sessions report the copy's own provider, as a real
    // gateway's `chat.history` does.
    *control.copy_providers.lock().unwrap() = true;
    let mut cfg = openclaw_fake::adapter_config(
        &oc.url,
        AGENT,
        config_path.clone(),
        &root,
        root.join("journal.json"),
    );
    cfg.settle = Duration::ZERO;
    cfg.live_check_interval = Duration::ZERO;
    cfg.poll_live_check_interval = Duration::ZERO;
    cfg.peer_ready_wait = Duration::from_secs(10);
    std::fs::create_dir_all(root.join("openclaw-state/agents")).unwrap();
    std::fs::create_dir_all(root.join("oc-tmp")).unwrap();
    let cdir = connector_dir(b_dir);
    std::fs::create_dir_all(&cdir).unwrap();
    let icfg = InstancesConfig {
        purge_wait: Duration::from_millis(500),
        stop_poll: Duration::from_millis(10),
        archive_cache: ArchiveCache::At(root.join("oc-tmp/cache")),
        ..InstancesConfig::new(
            AGENT,
            config_path.clone(),
            root.clone(),
            root.join("openclaw-state"),
            cdir.clone(),
        )
    };
    let proxies = Arc::new(Proxies::default());
    let (adapter, inst, router, setup) = if via_builder {
        let built = start_openclaw_with_copies(
            cfg,
            control.clone(),
            icfg,
            CopiesInputs {
                proxies: proxies.clone(),
                payers: Arc::default(),
                model_keys: Vec::new(),
                settings: InstanceSettings::default(),
                skills: Arc::new(|_: &str, _: &Grant| CarriedSkills::default()),
            },
            &[],
        )
        .await
        .unwrap();
        (built.adapter, built.instances, built.router, built.setup)
    } else {
        let inst = Arc::new(
            OpenClawInstances::new(icfg, control.clone(), proxies.clone(), Arc::default()).unwrap(),
        );
        let adapter = Arc::new(
            OpenClawAdapter::start_with_instances(cfg, control.clone(), inst.clone())
                .await
                .unwrap(),
        );
        let router = Arc::new(OpenClawCopyRouter::with_hold(
            adapter.clone(),
            inst.clone(),
            hold,
        ));
        let setup = CopiesSetup::new(
            [AGENT.to_owned()],
            inst.clone(),
            router.clone(),
            inst.namespace().unwrap(),
        );
        (adapter, inst, router, setup)
    };
    let mut o = DaemonOptions::new(
        b_dir.to_path_buf(),
        agents(),
        adapter.clone() as Arc<dyn RuntimeAdapter>,
    );
    o.tick = Duration::from_millis(100);
    o.orchestrator.ready_poll = Duration::from_millis(10);
    o.copies = Some(setup);
    (
        o,
        Prep {
            adapter,
            oc,
            control,
            inst,
            router,
            proxies,
            config_path,
            root: dir,
        },
    )
}

/// Two paired requesters, both granted: B, their device IDs and grants.
async fn two(
    name: &str,
    hold: Duration,
) -> (
    common::Scratch,
    B,
    Relay,
    (DeviceId, Grant),
    (DeviceId, Grant),
) {
    two_with(name, hold, false).await
}

/// [`two`], with B's side built by the connector's builder when
/// `via_builder`.
async fn two_with(
    name: &str,
    hold: Duration,
    via_builder: bool,
) -> (
    common::Scratch,
    B,
    Relay,
    (DeviceId, Grant),
    (DeviceId, Grant),
) {
    let relay = Relay::start().await;
    let b_dir = scratch(&format!("{name}-b"));
    let a1_dir = scratch(&format!("{name}-a1"));
    let a2_dir = scratch(&format!("{name}-a2"));
    let a1 = pair(&relay, &b_dir, &a1_dir).await;
    let a2 = pair(&relay, &b_dir, &a2_dir).await;
    let bb = start_b_with(&b_dir, hold, via_builder).await;
    let h = bb.h();
    let g1 = h.issue_tied(&a1, &auto_spec()).await.unwrap();
    let g2 = h.issue_tied(&a2, &auto_spec()).await.unwrap();
    (b_dir, bb, relay, (a1, g1), (a2, g2))
}

/// A task of `who` in A context `ctx`; the B-side task ID.
async fn send(b: &B, who: &(DeviceId, Grant), ctx: &str, text: &str) -> String {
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

/// A tool no copy's session may be offered, in the shape `tools.effective`
/// answers.
fn effective_with(tool: &str) -> Value {
    json!({"toolAccess": {"tools": [{"id": tool}]}, "groups": []})
}

// ---- the tests ----

/// A requester's task runs in that requester's own copy: its agent, its
/// session, nothing in the other copy or the shared agent; the copy's proxy
/// profile is on around it and off after (B1A-05).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_task_of_x_runs_in_the_copy_of_x_and_never_touches_y() {
    common::watchdog();
    let (_dir, bb, _relay, x, y) = two("own", Duration::from_secs(30)).await;
    let (cx, cy) = (bb.copy_of(&x.0).await, bb.copy_of(&y.0).await);
    assert_ne!(cx, cy);
    let tx = send(&bb, &x, "ctx-x", "X asks about apples").await;
    assert_eq!(bb.terminal(&tx).await, TaskState::Completed);
    // X's copy ran it; Y's copy and the shared agent saw nothing.
    assert_eq!(bb.sessions_of(cx.as_str()).len(), 1, "X's session");
    assert!(bb.sessions_of(cy.as_str()).is_empty(), "Y's copy untouched");
    assert!(
        bb.sessions_of(AGENT).is_empty(),
        "the shared agent untouched"
    );
    assert!(artifact_text(&bb.task(&tx)).contains("X asks about apples"));
    assert!(bb.oc.requests(cx.as_str()) > 0);
    assert_eq!(bb.oc.requests(cy.as_str()), 0, "Y's peer was never called");
    // Then Y: its own copy only, and nothing of X's text in it.
    let ty = send(&bb, &y, "ctx-y", "Y asks about pears").await;
    assert_eq!(bb.terminal(&ty).await, TaskState::Completed);
    let y_text = artifact_text(&bb.task(&ty));
    assert!(y_text.contains("Y asks about pears") && !y_text.contains("apples"));
    assert_eq!(bb.sessions_of(cy.as_str()).len(), 1);
    assert_eq!(bb.sessions_of(cx.as_str()).len(), 1, "X's copy unchanged");
    for (id, text) in [(&cx, "apples"), (&cy, "pears")] {
        let other = if *id == cx { "pears" } else { "apples" };
        let sessions = bb.oc.lock().sessions.clone();
        for (k, s) in &sessions {
            let has = |w: &str| s.messages.iter().any(|m| m.to_string().contains(w));
            if k.starts_with(&format!("agent:{id}:")) {
                assert!(has(text) && !has(other), "{k}");
            }
        }
    }
    // The profile: on at the start of each copy's task, off once it ended
    // (the end is settled at a tick, so wait for it).
    let deadline = tokio::time::Instant::now() + T;
    loop {
        let log = bb.proxies.log.lock().unwrap().clone();
        let ok = [&cx, &cy].iter().all(|c| {
            let mine: Vec<bool> = log
                .iter()
                .filter(|(i, _)| i == c.as_str())
                .map(|(_, on)| *on)
                .collect();
            mine.starts_with(&[true]) && mine.contains(&false)
        });
        if ok {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "profile log: {log:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    bb.daemon.shutdown().await;
}

/// A context ID of X's, named by Y, runs in Y's copy as a new conversation:
/// Y's task never reaches X's session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_task_naming_anothers_context_runs_in_its_own_copy() {
    common::watchdog();
    let (_dir, bb, _relay, x, y) = two("ctx", Duration::from_secs(30)).await;
    let cy = bb.copy_of(&y.0).await;
    let tx = send(&bb, &x, "shared-name", "X's private note").await;
    assert_eq!(bb.terminal(&tx).await, TaskState::Completed);
    let x_ctx = bb.task(&tx).runtime.context_id;
    let ty = send(&bb, &y, "shared-name", "what did X say?").await;
    assert_eq!(bb.terminal(&ty).await, TaskState::Completed);
    let y_ctx = bb.task(&ty).runtime.context_id;
    assert_ne!(x_ctx, y_ctx, "one A context name, two runtime contexts");
    assert!(
        bb.sessions_of(cy.as_str())
            .iter()
            .all(|k| !k.contains(&x_ctx))
    );
    assert!(!artifact_text(&bb.task(&ty)).contains("private note"));
    bb.daemon.shutdown().await;
}

/// G2 (D17): `check_session` is read before each result, and a result of the
/// same session is checked again; a session offered a tool beyond the copy's
/// allowlist delivers nothing and the task fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn check_session_is_read_before_each_result_and_a_refusal_delivers_nothing() {
    common::watchdog();
    let (_dir, bb, _relay, x, _y) = two("check", Duration::from_secs(30)).await;
    let cx = bb.copy_of(&x.0).await;
    // Two results of one session (one A context): each is checked.
    let t1 = send(&bb, &x, "ctx-1", "first").await;
    assert_eq!(bb.terminal(&t1).await, TaskState::Completed);
    let after_first = bb.control.effective_calls.lock().unwrap().len();
    assert!(after_first >= 1, "the first result was checked");
    let t2 = send(&bb, &x, "ctx-1", "second").await;
    assert_eq!(bb.terminal(&t2).await, TaskState::Completed);
    let after_second = bb.control.effective_calls.lock().unwrap().len();
    assert!(
        after_second > after_first,
        "the second result of the same session is checked again: {after_first} then {after_second}"
    );
    let sessions = bb.sessions_of(cx.as_str());
    assert_eq!(sessions.len(), 1, "one session, two results");
    assert!(
        bb.control
            .effective_calls
            .lock()
            .unwrap()
            .iter()
            .all(|k| k == &sessions[0]),
        "only the copy's own session was read"
    );
    // The session is now offered a tool beyond the allowlist: refused.
    *bb.control.effective.lock().unwrap() = effective_with("exec");
    let t3 = send(&bb, &x, "ctx-1", "third").await;
    let state = bb.terminal(&t3).await;
    assert_eq!(state, TaskState::Failed, "refused, not delivered");
    assert!(bb.task(&t3).artifacts.is_empty(), "no result");
    assert!(!artifact_text(&bb.task(&t3)).contains("third"));
    assert_eq!(bb.router.held_results(), 0, "nothing left held");
    // And a session that moved to another provider is refused too.
    *bb.control.effective.lock().unwrap() = json!({"toolAccess": {"tools": []}, "groups": []});
    *bb.control.session_model.lock().unwrap() =
        Some(("batonly-proxy-ffffffffffff".to_owned(), MODEL.to_owned()));
    let t4 = send(&bb, &x, "ctx-2", "fourth").await;
    assert_eq!(bb.terminal(&t4).await, TaskState::Failed);
    assert!(bb.task(&t4).artifacts.is_empty());
    bb.daemon.shutdown().await;
}

/// D28, G4: a session the gateway cannot answer for ("not yet") holds the
/// result, bounded; past the bound the turn is stopped and the task fails
/// without it. A read that errors fails closed the same way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_probe_that_cannot_answer_fails_closed_after_the_bound() {
    common::watchdog();
    let (_dir, bb, _relay, x, _y) = two("closed", Duration::from_millis(600)).await;
    // The session reports no provider yet: "not yet" until the bound.
    *bb.control.copy_providers.lock().unwrap() = false;
    let t1 = send(&bb, &x, "ctx-a", "held then refused").await;
    // The bound is 0.6 s: the wait is far shorter than the 120 s backstop,
    // so a hold that never ends is not masked.
    assert_eq!(
        bb.terminal_within(&t1, Duration::from_secs(30)).await,
        TaskState::Failed
    );
    assert!(bb.task(&t1).artifacts.is_empty());
    assert_eq!(bb.router.held_results(), 0);
    // The gateway's read fails outright: closed too.
    *bb.control.copy_providers.lock().unwrap() = true;
    *bb.control.effective_error.lock().unwrap() = Some(
        batonly_connector::runtime::AdapterError::Unavailable("tools.effective failed".into()),
    );
    let t2 = send(&bb, &x, "ctx-b", "never checked").await;
    assert_eq!(
        bb.terminal_within(&t2, Duration::from_secs(30)).await,
        TaskState::Failed
    );
    assert!(bb.task(&t2).artifacts.is_empty());
    *bb.control.effective_error.lock().unwrap() = None;
    let t3 = send(&bb, &x, "ctx-c", "answers again").await;
    assert_eq!(bb.terminal(&t3).await, TaskState::Completed);
    bb.daemon.shutdown().await;
}

/// G2: a revoke while a result is held for `check_session` ends the task
/// with nothing delivered, and nothing stays held.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoke_while_a_result_is_held_delivers_nothing() {
    common::watchdog();
    let (_dir, bb, _relay, x, _y) = two("revoke", Duration::from_secs(120)).await;
    // "Not yet" for as long as the test wants: the result is held.
    *bb.control.copy_providers.lock().unwrap() = false;
    let t = send(&bb, &x, "ctx-1", "held result").await;
    let deadline = tokio::time::Instant::now() + T;
    while bb.router.held_results() == 0 {
        assert!(tokio::time::Instant::now() < deadline, "never held");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!bb.task(&t).state.is_terminal());
    bb.h().revoke_grant(&x.0, "done").await.unwrap();
    // The session now names its provider and would pass the check: what
    // ends the task is the revoke, not the hold running out.
    *bb.control.copy_providers.lock().unwrap() = true;
    let state = bb.terminal_within(&t, Duration::from_secs(30)).await;
    assert_ne!(
        state,
        TaskState::Completed,
        "the held result was not delivered"
    );
    assert!(bb.task(&t).artifacts.is_empty());
    let deadline = tokio::time::Instant::now() + T;
    while bb.router.held_results() != 0 {
        assert!(tokio::time::Instant::now() < deadline, "the hold was kept");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    bb.daemon.shutdown().await;
}

/// G1, G2: A's key rotation while a result is held holds the copy; the next
/// look at the result is refused (the copy is not serving) and nothing is
/// delivered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_while_a_result_is_held_delivers_nothing() {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir, new_dir) = (scratch("rot-b"), scratch("rot-a"), scratch("rot-new"));
    let a = pair(&relay, &b_dir, &a_dir).await;
    let bb = start_b(&b_dir, Duration::from_secs(120)).await;
    let g = bb.h().issue_tied(&a, &auto_spec()).await.unwrap();
    *bb.control.copy_providers.lock().unwrap() = false;
    let t = task_id_of(
        &bb.h()
            .orchestrator()
            .handle_request(&a, None, send_message(&g, "ctx-1", "held result"))
            .await,
    );
    let deadline = tokio::time::Instant::now() + T;
    while bb.router.held_results() == 0 {
        assert!(tokio::time::Instant::now() < deadline, "never held");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // A rotates its device key.
    let (new_ident, _) = DataDir::new(&new_dir).identity(Timestamp::now()).unwrap();
    let new_key = DeviceKey::from_seed(&new_ident.device.seed());
    let a_key = {
        let (id, _) = DataDir::new(&a_dir).identity(Timestamp::now()).unwrap();
        DeviceKey::from_seed(&id.device.seed())
    };
    let at = Timestamp::now();
    let r = Rotation::sign(&a_key, &new_key, new_ident.enc_keys.current_statement(), at).unwrap();
    let env = {
        let (bi, _) = DataDir::new(&b_dir).identity(Timestamp::now()).unwrap();
        let Value::Object(body) = json!({ "rotate": r }) else {
            unreachable!()
        };
        seal_payload(
            &SealParams {
                sender: &a_key,
                to: &bi.device.device_id(),
                recipient_enc_pk: &bi.enc_keys.current().secret.public_key(),
                id: new_envelope_id(at).unwrap(),
                ts: u64::try_from(at.unix_millis()).unwrap(),
                ttl: 3600,
            },
            &Payload::new(10_000, "identity.update", body),
        )
        .unwrap()
        .to_value()
    };
    assert_eq!(bb.h().receive_envelope(&env), ReceiveOutcome::Accepted);
    // The session now names its provider and would pass the check: what
    // ends the task is the rotation, not the hold (120 s) running out.
    *bb.control.copy_providers.lock().unwrap() = true;
    let state = bb.terminal_within(&t, Duration::from_secs(30)).await;
    assert_ne!(state, TaskState::Completed);
    assert!(
        bb.task(&t).artifacts.is_empty(),
        "no result after the rotation"
    );
    bb.daemon.shutdown().await;
}

/// B3A-05 with the real runtime under the real manager: a live mismatch of
/// one copy suspends that copy alone (the other still serves); the runtime
/// refuses the suspended copy's submit and result at once (the store still
/// says `ready`); the tick fails it through the manager; `instance retry`
/// makes it ready again and it serves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_copy_the_runtime_suspended_is_failed_at_the_tick_and_retried_to_ready() {
    common::watchdog();
    let (_dir, bb, _relay, x, y) = two("suspend", Duration::from_secs(30)).await;
    let (cx, cy) = (bb.copy_of(&x.0).await, bb.copy_of(&y.0).await);
    let t0 = send(&bb, &x, "ctx-0", "before").await;
    assert_eq!(bb.terminal(&t0).await, TaskState::Completed);
    // The gateway runs another entry for X's copy than the file holds.
    let file: Value = json5::from_str(&std::fs::read_to_string(&bb.config_path).unwrap()).unwrap();
    let mut drifted = file["agents"]["entries"][cx.as_str()].clone();
    drifted["tools"]["allow"] = json!(["exec"]);
    bb.control
        .live_entry_drift
        .lock()
        .unwrap()
        .insert(cx.as_str().to_owned(), drifted);
    // The next look at the gateway (a task of Y) finds it: X's copy is
    // suspended in the runtime, Y's copy serves.
    let ty = send(&bb, &y, "ctx-y", "Y while X drifts").await;
    assert_eq!(
        bb.terminal(&ty).await,
        TaskState::Completed,
        "the other copy serves"
    );
    assert!(
        bb.inst.copy_failed(&cx),
        "X's copy is suspended in the runtime"
    );
    assert!(!bb.inst.copy_failed(&cy));
    // Until the tick the store still says ready, but the runtime refuses X's
    // copy: its task does not get a result.
    let tx = send(&bb, &x, "ctx-1", "X while suspended").await;
    let state = bb.terminal(&tx).await;
    assert_ne!(
        state,
        TaskState::Completed,
        "nothing served by a suspended copy"
    );
    assert!(bb.task(&tx).artifacts.is_empty());
    // The tick hands the suspended copy to the manager.
    bb.h().tick_copies_now().await;
    assert_eq!(bb.state_of(&cx).await, "failed");
    assert_eq!(bb.state_of(&cy).await, "ready");
    assert!(bb.inst.suspended_copies().is_empty(), "handled once");
    // `instance retry`: verified again, then ready, and it serves.
    let v = bb
        .h()
        .instance_command(&json!({"op": "instance.retry", "instance": cx.as_str()}))
        .await;
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(bb.state_of(&cx).await, "ready");
    assert!(!bb.inst.copy_failed(&cx));
    let t2 = send(&bb, &x, "ctx-2", "after the retry").await;
    assert_eq!(bb.terminal(&t2).await, TaskState::Completed);
    assert!(artifact_text(&bb.task(&t2)).contains("after the retry"));
    // A tick later nothing fails the healthy copy again.
    bb.h().tick_copies_now().await;
    assert_eq!(bb.state_of(&cx).await, "ready");
    bb.daemon.shutdown().await;
}

/// Instances.md § 2.4, the per-copy skill check with the real runtime under
/// the real manager: a skill planted in one copy's workspace fails that
/// copy's next task `runtime_unavailable` before anything is sent to the
/// gateway, fails that copy alone (the other copy serves, and the runtime as
/// a whole stays synced), the tick records it `failed` with
/// `skills_changed_outside`, and `instance retry` rewrites the workspace and
/// serves again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_skill_file_fails_that_copy_and_task_only() {
    common::watchdog();
    let (_dir, bb, _relay, x, y) = two("skills-changed", Duration::from_secs(30)).await;
    let (cx, cy) = (bb.copy_of(&x.0).await, bb.copy_of(&y.0).await);
    let t0 = send(&bb, &x, "ctx-0", "before").await;
    assert_eq!(bb.terminal(&t0).await, TaskState::Completed);
    // Something else writes a skill into X's workspace.
    let planted = bb.inst.workspace(&cx).join("skills/planted");
    std::fs::create_dir_all(&planted).unwrap();
    std::fs::write(planted.join("SKILL.md"), "---\nname: planted\n---\nx\n").unwrap();
    let sessions_before = bb.sessions_of(cx.as_str()).len();
    let tx = send(&bb, &x, "ctx-1", "X after the change").await;
    assert_eq!(bb.terminal(&tx).await, TaskState::Failed);
    assert_eq!(bb.task(&tx).meta["reason"], "runtime_unavailable");
    assert!(bb.task(&tx).artifacts.is_empty());
    assert_eq!(
        bb.sessions_of(cx.as_str()).len(),
        sessions_before,
        "nothing was sent to the gateway for it"
    );
    assert!(
        bb.inst.copy_failed(&cx),
        "that copy is failed in the runtime"
    );
    // Only that copy: Y serves, and the runtime is still synced.
    assert!(!bb.inst.copy_failed(&cy));
    assert!(bb.inst.is_synced());
    let ty = send(&bb, &y, "ctx-y", "Y while X is failed").await;
    assert_eq!(bb.terminal(&ty).await, TaskState::Completed);
    assert!(artifact_text(&bb.task(&ty)).contains("Y while X is failed"));
    // The tick records it, with the cause.
    bb.h().tick_copies_now().await;
    assert_eq!(bb.state_of(&cx).await, "failed");
    assert_eq!(bb.state_of(&cy).await, "ready");
    let row = bb
        .copies()
        .await
        .into_iter()
        .find(|c| c["instance_id"].as_str() == Some(cx.as_str()))
        .unwrap();
    assert_eq!(row["failed"]["code"], "skills_changed_outside", "{row}");
    assert_eq!(row["failed"]["params"]["files"], json!(["skills"]), "{row}");
    // `instance retry` writes the workspace again.
    let v = bb
        .h()
        .instance_command(&json!({"op": "instance.retry", "instance": cx.as_str()}))
        .await;
    assert_eq!(v["ok"], true, "{v}");
    assert!(!planted.exists(), "the retry rewrote the skills");
    let t2 = send(&bb, &x, "ctx-2", "X after the retry").await;
    assert_eq!(bb.terminal(&t2).await, TaskState::Completed);
    bb.daemon.shutdown().await;
}

/// The same check while a turn works: a skill planted then stops that turn
/// at its next poll, delivers nothing, and fails that copy alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_skill_changed_while_a_turn_works_stops_that_turn() {
    common::watchdog();
    let (_dir, bb, _relay, x, y) = two("skills-working", Duration::from_secs(120)).await;
    let (cx, cy) = (bb.copy_of(&x.0).await, bb.copy_of(&y.0).await);
    let t = send(&bb, &x, "ctx-1", "SLOW 9999 a long job").await;
    let deadline = tokio::time::Instant::now() + T;
    while bb.task(&t).state != TaskState::Working {
        assert!(tokio::time::Instant::now() < deadline, "never working");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The task is `working` once it is submitted; the turn runs in the
    // gateway a moment later (more so on a loaded host). A skill planted
    // before that fails the submit's own check and there is no turn to
    // stop, which is not what this test is about: wait until the copy's
    // run is active in the gateway.
    let prefix = format!("agent:{cx}:");
    let deadline = tokio::time::Instant::now() + T;
    while !bb
        .oc
        .state
        .lock()
        .unwrap()
        .sessions
        .iter()
        .any(|(k, s)| k.starts_with(&prefix) && s.active)
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the turn never ran in the gateway"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let planted = bb.inst.workspace(&cx).join("skills/planted");
    std::fs::create_dir_all(&planted).unwrap();
    std::fs::write(planted.join("SKILL.md"), "x").unwrap();
    let state = bb.terminal_within(&t, Duration::from_secs(30)).await;
    assert_eq!(state, TaskState::Failed);
    assert!(bb.task(&t).artifacts.is_empty());
    assert!(
        bb.control
            .aborts
            .lock()
            .unwrap()
            .iter()
            .any(|k| k.starts_with(&format!("agent:{cx}:"))),
        "the copy's turn was aborted in the gateway"
    );
    assert!(bb.inst.copy_failed(&cx));
    assert!(!bb.inst.copy_failed(&cy));
    let ty = send(&bb, &y, "ctx-y", "Y still serves").await;
    assert_eq!(bb.terminal(&ty).await, TaskState::Completed);
    bb.daemon.shutdown().await;
}

/// R844-01 (a): a result held for `check_session` and a live check that
/// suspends the copy meanwhile: when the session answers, nothing is
/// delivered, before any tick and with the store still saying `ready`
/// (the first tick of the copies ran at the start; the next is a minute on).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_result_held_while_the_copy_is_suspended_is_refused_before_any_tick() {
    common::watchdog();
    let (_dir, bb, _relay, x, _y) = two("hold-suspend", Duration::from_secs(120)).await;
    let cx = bb.copy_of(&x.0).await;
    *bb.control.copy_providers.lock().unwrap() = false;
    let t = send(&bb, &x, "ctx-1", "held, then suspended").await;
    let deadline = tokio::time::Instant::now() + T;
    while bb.router.held_results() == 0 {
        assert!(tokio::time::Instant::now() < deadline, "never held");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The gateway runs another entry for X's copy: the next poll's live
    // check suspends it. And the session now answers.
    let file: Value = json5::from_str(&std::fs::read_to_string(&bb.config_path).unwrap()).unwrap();
    let mut drifted = file["agents"]["entries"][cx.as_str()].clone();
    drifted["tools"]["allow"] = json!(["exec"]);
    bb.control
        .live_entry_drift
        .lock()
        .unwrap()
        .insert(cx.as_str().to_owned(), drifted);
    *bb.control.copy_providers.lock().unwrap() = true;
    let state = bb.terminal_within(&t, Duration::from_secs(30)).await;
    assert_eq!(state, TaskState::Failed, "refused, not delivered");
    assert!(bb.task(&t).artifacts.is_empty(), "no result");
    assert!(bb.inst.copy_failed(&cx), "suspended in the runtime");
    assert_eq!(
        bb.state_of(&cx).await,
        "ready",
        "the store has not heard of it yet: only the runtime's flag stopped the result"
    );
    assert_eq!(bb.router.held_results(), 0);
    bb.daemon.shutdown().await;
}

/// R844-01: a turn that is still working when its copy is suspended is
/// stopped at the next poll (the turn is aborted in the gateway), not left
/// running until the tick.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_working_turn_of_a_suspended_copy_is_stopped_at_the_next_poll() {
    common::watchdog();
    let (_dir, bb, _relay, x, _y) = two("working", Duration::from_secs(120)).await;
    let cx = bb.copy_of(&x.0).await;
    // A turn that keeps working (the fake needs 9999 polls).
    let t = send(&bb, &x, "ctx-1", "SLOW 9999 a long job").await;
    let deadline = tokio::time::Instant::now() + T;
    while bb.task(&t).state != TaskState::Working {
        assert!(tokio::time::Instant::now() < deadline, "never working");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let file: Value = json5::from_str(&std::fs::read_to_string(&bb.config_path).unwrap()).unwrap();
    let mut drifted = file["agents"]["entries"][cx.as_str()].clone();
    drifted["tools"]["allow"] = json!(["exec"]);
    bb.control
        .live_entry_drift
        .lock()
        .unwrap()
        .insert(cx.as_str().to_owned(), drifted);
    let state = bb.terminal_within(&t, Duration::from_secs(30)).await;
    assert_eq!(state, TaskState::Failed);
    assert!(
        bb.control
            .aborts
            .lock()
            .unwrap()
            .iter()
            .any(|k| k.starts_with(&format!("agent:{cx}:"))),
        "the copy's turn was aborted in the gateway"
    );
    assert_eq!(bb.state_of(&cx).await, "ready", "before any tick");
    bb.daemon.shutdown().await;
}

/// R844-01: the runtime's flag is read again after the check passed (the
/// check can take long): a copy that stops being served during it gets no
/// result, whatever the session said.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_copy_that_stops_being_served_during_its_check_gets_no_result() {
    common::watchdog();
    let (_dir, bb, _relay, x, _y) = two("after-gate", Duration::from_secs(120)).await;
    let inst = bb.inst.clone();
    // While the session's tools are read, the runtime's whole sync is lost.
    *bb.control.on_effective.lock().unwrap() = Some(Box::new(move || inst.force_unsynced()));
    let t = send(&bb, &x, "ctx-1", "the flag turns during the check").await;
    let state = bb.terminal_within(&t, Duration::from_secs(30)).await;
    assert_eq!(state, TaskState::Failed);
    assert!(bb.task(&t).artifacts.is_empty(), "no result");
    bb.daemon.shutdown().await;
}

fn submission(agent: &str, ctx: &str, mode: Mode, peer: &DeviceId) -> RuntimeSubmission {
    RuntimeSubmission {
        task_id: "t-direct".to_owned(),
        agent_id: agent.to_owned(),
        peer: peer.clone(),
        mode,
        runtime_context_id: ctx.to_owned(),
        message: Message {
            message_id: "m-direct".to_owned(),
            context_id: None,
            task_id: None,
            role: Role::User,
            parts: vec![Part::text("hello")],
            metadata: None,
            extensions: Vec::new(),
            reference_task_ids: Vec::new(),
        },
        files: Vec::new(),
        accepted_output_modes: Vec::new(),
        continues: None,
        still_live: LiveCheck::default(),
    }
}

/// R844-01 (c): a copy's adapter driven directly refuses what is not its
/// own: another copy's handle, an unknown copy's key, the shared agent's
/// key, a submission for another agent, another copy's context, a context no
/// copy minted, a Mode 3 task, a failing context lookup, and a copy the
/// runtime does not hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_copys_adapter_refuses_everything_that_is_not_its_own() {
    common::watchdog();
    let (_dir, bb, _relay, x, _y) = two("direct", Duration::from_secs(30)).await;
    let cx = bb.copy_of(&x.0).await;
    let cy: InstanceId = "rh-req-aaaaaaaaaaaa".parse().unwrap();
    let unknown: InstanceId = "rh-req-ffffffffffff".parse().unwrap();
    let (c1, c2, c3) = (cx.clone(), cy.clone(), unknown.clone());
    // Which copy minted each context (the daemon's lookup, replaced: no
    // task is sent in this test).
    bb.router.set_contexts(Arc::new(move |ctx: &str| match ctx {
        "ctx-x" => Ok(Some(c1.clone())),
        "ctx-y" => Ok(Some(c2.clone())),
        "ctx-unknown" => Ok(Some(c3.clone())),
        "ctx-err" => Err("the store is down".to_owned()),
        _ => Ok(None),
    }));
    let ax = bb.router.adapter(&cx).unwrap();
    let dev = &x.0;
    let cases: Vec<(&str, RuntimeSubmission)> = vec![
        (
            "a submission for another agent",
            submission(cy.as_str(), "ctx-x", Mode::BHosts, dev),
        ),
        (
            "another copy's context",
            submission(cx.as_str(), "ctx-y", Mode::BHosts, dev),
        ),
        (
            "a context no copy minted",
            submission(cx.as_str(), "ctx-none", Mode::BHosts, dev),
        ),
        (
            "a Mode 3 task",
            submission(cx.as_str(), "ctx-x", Mode::AHostsExecution, dev),
        ),
    ];
    for (what, sub) in cases {
        let r = ax.submit(sub).await;
        assert!(
            matches!(r, Err(AdapterError::Unsupported(_))),
            "{what}: {r:?}"
        );
    }
    let r = ax
        .submit(submission(cx.as_str(), "ctx-err", Mode::BHosts, dev))
        .await;
    assert!(
        matches!(r, Err(AdapterError::Unavailable(_))),
        "lookup: {r:?}"
    );
    // A copy the runtime does not hold serves nothing, whatever it names.
    let au = bb.router.adapter(&unknown).unwrap();
    let r = au
        .submit(submission(
            unknown.as_str(),
            "ctx-unknown",
            Mode::BHosts,
            dev,
        ))
        .await;
    assert!(
        matches!(r, Err(AdapterError::Unavailable(_))),
        "unknown: {r:?}"
    );
    // D-03 (#425 B5c): the store's probe alone refuses a submit. The
    // runtime still holds this copy as served; only the probe says no.
    bb.router.set_probe(Arc::new(|_: &InstanceId| false));
    let r = ax
        .submit(submission(cx.as_str(), "ctx-x", Mode::BHosts, dev))
        .await;
    assert!(
        matches!(&r, Err(AdapterError::Unavailable(m)) if m.contains("is not serving")),
        "probe: {r:?}"
    );
    // Handles that are not this copy's, in this context.
    let handle = |key: Option<String>, ctx: &str| RuntimeHandle {
        task_id: "rt-1".to_owned(),
        context_id: ctx.to_owned(),
        session_key: key,
    };
    let handles = [
        (
            "another copy's key",
            handle(Some(instance_session_key(&cy, "c1")), "c1"),
        ),
        (
            "an unknown copy's key",
            handle(Some(instance_session_key(&unknown, "c1")), "c1"),
        ),
        (
            "the shared agent's key",
            handle(
                Some(format!("agent:{AGENT}:a2a:default:direct:peer:c1")),
                "c1",
            ),
        ),
        (
            "this copy's key in another context",
            handle(Some(instance_session_key(&cx, "c1")), "c2"),
        ),
        ("no key", handle(None, "c1")),
    ];
    for (what, h) in handles {
        let r = ax.status(&h).await;
        assert!(
            matches!(r, Err(AdapterError::NotFound)),
            "status, {what}: {r:?}"
        );
        let r = ax.cancel(&h).await;
        assert!(
            matches!(r, Err(AdapterError::NotFound)),
            "cancel, {what}: {r:?}"
        );
    }
    bb.daemon.shutdown().await;
}

/// D-01 (#425 B5c): a copy's file turn reads the runtime's flag at each
/// poll, so a copy that stops being served (a suspend, a lost sync) stops
/// its running file turn at the next poll, aborted in the gateway, not when
/// the turn ends. The file turn here would need 9999 polls: only the check
/// at each poll ends it within the bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_copys_file_turn_stops_at_the_next_poll_once_the_copy_is_not_served() {
    common::watchdog();
    let (_dir, bb, _relay, x, _y) = two("file-turn", Duration::from_secs(120)).await;
    let cx = bb.copy_of(&x.0).await;
    let c1 = cx.clone();
    bb.router.set_contexts(Arc::new(move |ctx: &str| {
        Ok((ctx == "ctx-f").then(|| c1.clone()))
    }));
    let ax = bb.router.adapter(&cx).unwrap();
    let mut sub = submission(cx.as_str(), "ctx-f", Mode::APaysTokens, &x.0);
    let rows = (0..8000)
        .map(|i| format!("row {i:06}: quarterly numbers"))
        .collect::<Vec<_>>()
        .join("\n");
    sub.files.push(RuntimeFile {
        filename: Some("rows.csv".into()),
        media_type: Some("text/csv".into()),
        bytes: Arc::from(format!("SLOW-TURN\n{rows}").as_bytes()),
    });
    // The runtime loses its whole sync once the file turn has been polled.
    let (oc, inst) = (bb.oc.clone(), bb.inst.clone());
    let turned = tokio::spawn(async move {
        loop {
            let polled = oc
                .lock()
                .tasks
                .values()
                .any(|t| t.message_id.contains("-files-") && t.polls >= 3);
            if polled {
                inst.force_unsynced();
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
    let r = tokio::time::timeout(Duration::from_secs(20), ax.submit(sub))
        .await
        .expect("the file turn ran on after the copy stopped being served");
    turned.await.unwrap();
    assert!(
        matches!(&r, Err(AdapterError::Unavailable(m)) if m.contains("file part 1")),
        "{r:?}"
    );
    assert!(
        bb.control
            .aborts
            .lock()
            .unwrap()
            .iter()
            .any(|k| k.starts_with(&format!("agent:{cx}:"))),
        "the file turn was aborted in the gateway"
    );
    bb.daemon.shutdown().await;
}

// ---- 12c 6a2 B5g: the same, built by the connector's own builder ----

/// Through [`start_openclaw_with_copies`] (what `connector run` will call
/// once the lift lands): two requesters each get their own copy, each task
/// carries only its own nonce, and nothing of one reaches the other's copy
/// or the shared agent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn built_two_requesters_each_get_only_their_own_nonce() {
    common::watchdog();
    let (_dir, bb, _relay, x, y) = two_with("b5g-nonce", Duration::from_secs(30), true).await;
    let (cx, cy) = (bb.copy_of(&x.0).await, bb.copy_of(&y.0).await);
    assert_ne!(cx, cy);
    let (nx, ny) = ("nonce-x-7f3a91", "nonce-y-c20d58");
    let tx = send(&bb, &x, "ctx-x", &format!("X says {nx}")).await;
    let ty = send(&bb, &y, "ctx-y", &format!("Y says {ny}")).await;
    assert_eq!(bb.terminal(&tx).await, TaskState::Completed);
    assert_eq!(bb.terminal(&ty).await, TaskState::Completed);
    let (ax, ay) = (artifact_text(&bb.task(&tx)), artifact_text(&bb.task(&ty)));
    assert!(ax.contains(nx) && !ax.contains(ny), "{ax}");
    assert!(ay.contains(ny) && !ay.contains(nx), "{ay}");
    // Each copy's session holds its own nonce and not the other's; the
    // shared agent ran nothing.
    for (id, mine, other) in [(&cx, nx, ny), (&cy, ny, nx)] {
        let sessions = bb.oc.lock().sessions.clone();
        let mut seen = 0;
        for (k, s) in &sessions {
            if k.starts_with(&format!("agent:{id}:")) {
                seen += 1;
                let has = |w: &str| s.messages.iter().any(|m| m.to_string().contains(w));
                assert!(has(mine) && !has(other), "{k}");
            }
        }
        assert_eq!(seen, 1, "one session in {id}");
    }
    assert!(
        bb.sessions_of(AGENT).is_empty(),
        "the shared agent untouched"
    );
    bb.daemon.shutdown().await;
}

/// B5c K1: a copy's file turn reads the runtime's flag again once its
/// session check passed, as a result's gate does: a copy that stops being
/// served during that check gets its file turn refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_copys_file_turn_is_refused_when_serving_stops_during_its_check() {
    common::watchdog();
    let (_dir, bb, _relay, x, _y) = two("file-check", Duration::from_secs(120)).await;
    let cx = bb.copy_of(&x.0).await;
    let c1 = cx.clone();
    bb.router.set_contexts(Arc::new(move |ctx: &str| {
        Ok((ctx == "ctx-f").then(|| c1.clone()))
    }));
    let ax = bb.router.adapter(&cx).unwrap();
    let mut sub = submission(cx.as_str(), "ctx-f", Mode::APaysTokens, &x.0);
    let rows = (0..8000)
        .map(|i| format!("row {i:06}: quarterly numbers"))
        .collect::<Vec<_>>()
        .join("\n");
    sub.files.push(RuntimeFile {
        filename: Some("rows.csv".into()),
        media_type: Some("text/csv".into()),
        bytes: Arc::from(rows.as_bytes()),
    });
    // While the file turn's session is checked, the whole sync is lost.
    let inst = bb.inst.clone();
    *bb.control.on_effective.lock().unwrap() = Some(Box::new(move || inst.force_unsynced()));
    let r = tokio::time::timeout(Duration::from_secs(20), ax.submit(sub))
        .await
        .unwrap();
    assert!(
        matches!(&r, Err(AdapterError::Unavailable(m)) if m.contains("file part 1")),
        "{r:?}"
    );
    bb.daemon.shutdown().await;
}

/// B5c K3: a copy the runtime stopped serving is refused at a submit and at
/// a follow, on each half of the flag: the copy failed by a live check, or
/// the runtime's whole sync lost (another copy).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_copy_not_served_is_refused_at_submit_and_at_follow() {
    common::watchdog();
    let (_dir, bb, _relay, x, y) = two("submit-follow", Duration::from_secs(120)).await;
    let cx = bb.copy_of(&x.0).await;
    let cy = bb.copy_of(&y.0).await;
    let (c1, c2) = (cx.clone(), cy.clone());
    bb.router.set_contexts(Arc::new(move |ctx: &str| {
        Ok(match ctx {
            "ctx-x" => Some(c1.clone()),
            "ctx-y" => Some(c2.clone()),
            _ => None,
        })
    }));
    let unavailable = |r: &Result<_, AdapterError>| matches!(r, Err(AdapterError::Unavailable(_)));
    // A live check fails copy x alone.
    let file: Value = json5::from_str(&std::fs::read_to_string(&bb.config_path).unwrap()).unwrap();
    let mut drifted = file["agents"]["entries"][cx.as_str()].clone();
    drifted["tools"]["allow"] = json!(["exec"]);
    bb.control
        .live_entry_drift
        .lock()
        .unwrap()
        .insert(cx.as_str().to_owned(), drifted);
    bb.inst.suspend_mismatched().await.unwrap();
    assert!(bb.inst.copy_failed(&cx));
    assert!(bb.inst.is_synced());
    let ax = bb.router.adapter(&cx).unwrap();
    let r = ax
        .submit(submission(cx.as_str(), "ctx-x", Mode::BHosts, &x.0))
        .await;
    assert!(unavailable(&r), "submit, failed copy: {r:?}");
    let r = ax.follow_session(&instance_session_key(&cx, "ctx-x")).await;
    assert!(
        matches!(r, Err(AdapterError::Unavailable(_))),
        "follow, failed copy: {r:?}"
    );
    // The whole sync is lost: copy y, never failed itself, serves nothing.
    assert!(!bb.inst.copy_failed(&cy));
    bb.inst.force_unsynced();
    let ay = bb.router.adapter(&cy).unwrap();
    let r = ay
        .submit(submission(cy.as_str(), "ctx-y", Mode::BHosts, &y.0))
        .await;
    assert!(unavailable(&r), "submit, unsynced: {r:?}");
    let r = ay.follow_session(&instance_session_key(&cy, "ctx-y")).await;
    assert!(
        matches!(r, Err(AdapterError::Unavailable(_))),
        "follow, unsynced: {r:?}"
    );
    bb.daemon.shutdown().await;
}

/// D26: with copies built, no requester has a peer on the shared entry:
/// the config's `channels.a2a.peers` names only copies' task peers (never
/// a `bt-` requester peer), before and after the tasks, and the shared
/// agent's entry is not in `exposeAgents`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn built_no_peer_of_a_copys_requester_exists_on_the_shared_entry() {
    common::watchdog();
    let (_dir, bb, _relay, x, y) = two_with("b5g-peers", Duration::from_secs(30), true).await;
    let peers_now = |bb: &B| -> Vec<String> {
        let text = std::fs::read_to_string(&bb.config_path).unwrap();
        let v: Value = json5::from_str(&text).unwrap();
        v.pointer("/channels/a2a/peers")
            .and_then(Value::as_object)
            .map(|o| o.keys().cloned().collect())
            .unwrap_or_default()
    };
    let check = |bb: &B, when: &str| {
        let peers = peers_now(bb);
        assert!(!peers.is_empty(), "{when}: the copies' peers are there");
        for p in &peers {
            assert!(p.starts_with("rh-req-"), "{when}: peer {p} is not a copy's");
        }
        let text = std::fs::read_to_string(&bb.config_path).unwrap();
        let v: Value = json5::from_str(&text).unwrap();
        // Exactly the dead end (no Mode 3 slots here): never the shared
        // agent (the field instances.rs checks).
        assert_eq!(
            v.pointer("/channels/a2a/exposeAgents"),
            Some(&json!(["rh-none"])),
            "{when}: exposeAgents"
        );
    };
    check(&bb, "after the grants");
    for (who, text) in [(&x, "x"), (&y, "y")] {
        let t = send(&bb, who, &format!("ctx-{text}"), text).await;
        assert_eq!(bb.terminal(&t).await, TaskState::Completed);
    }
    check(&bb, "after the tasks");
    bb.daemon.shutdown().await;
}

/// B5G-01: `serve` (what `connector run` calls) starts the daemon of a
/// copies-built adapter before it waits for readiness, since the adapter is
/// not ready until the daemon's startup has synced the copies. The old
/// order (wait, then start) never gets there: it gives up after the wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn serve_starts_a_copies_built_runtime_and_it_turns_ready() {
    common::watchdog();
    let b_dir = scratch("b5g-serve-b");
    let (o, p) = prep_b(&b_dir, Duration::from_secs(30), true).await;
    assert!(
        !matches!(
            p.adapter.readiness().await,
            batonly_connector::runtime::Readiness::Ready { .. }
        ),
        "not ready before the copies are synced"
    );
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let adapter = p.adapter.clone() as Arc<dyn RuntimeAdapter>;
    let serving = tokio::spawn(async move {
        batonly_connector::daemon::serve(adapter, o, Duration::from_secs(20), async {
            let _ = stop_rx.await;
        })
        .await
    });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        if matches!(
            p.adapter.readiness().await,
            batonly_connector::runtime::Readiness::Ready { .. }
        ) {
            break;
        }
        assert!(
            !serving.is_finished(),
            "serve ended before the runtime was ready: {:?}",
            serving.await
        );
        assert!(
            tokio::time::Instant::now() < deadline,
            "the copies-built runtime never turned ready under serve"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // Still serving, and it stops cleanly when asked.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!serving.is_finished(), "serve is running");
    stop_tx.send(()).unwrap();
    let ended = tokio::time::timeout(T, serving).await.unwrap().unwrap();
    assert_eq!(ended.unwrap(), batonly_connector::daemon::Ended::Stopped);
}

/// 12c 6a2 B5i (B2-03): the way back from `per_requester` to a shared agent
/// on OpenClaw. After the last copy is purged, the config still holds the
/// dead end `rh-none`, which the shared adapter refuses as a reserved name:
/// before the clean-up a shared start fails, after it the shared adapter
/// starts on the same config and serves. The same copy-then-purge, then the
/// start the daemon makes (`leave_copies_with`, as `connector run` calls it
/// for a config with no `per_requester` agent and no copy in the store).
#[tokio::test]
async fn a_shared_agent_starts_after_the_last_purge_and_not_before() {
    use batonly_connector::daemon::config::leave_copies_with;
    use batonly_connector::instances::{InstanceRuntime as _, InstanceSpec, RuntimeRecord};
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let oc = FakeOpenClaw::start(AGENT).await;
    let config_path = write_base(&root, oc.port());
    let control = FakeControl::new(&oc, &config_path);
    *control.copy_providers.lock().unwrap() = true;
    std::fs::create_dir_all(root.join("openclaw-state/agents")).unwrap();
    std::fs::create_dir_all(root.join("oc-tmp")).unwrap();
    let cdir = root.join("connector");
    std::fs::create_dir_all(&cdir).unwrap();
    let adapter_cfg = || {
        let mut c = openclaw_fake::adapter_config(
            &oc.url,
            AGENT,
            config_path.clone(),
            &root,
            root.join("journal.json"),
        );
        c.settle = Duration::ZERO;
        c.live_check_interval = Duration::ZERO;
        c.poll_live_check_interval = Duration::ZERO;
        c
    };
    let icfg = InstancesConfig {
        purge_wait: Duration::from_millis(500),
        stop_poll: Duration::from_millis(10),
        archive_cache: ArchiveCache::At(root.join("oc-tmp/cache")),
        ..InstancesConfig::new(
            AGENT,
            config_path.clone(),
            root.clone(),
            root.join("openclaw-state"),
            cdir.clone(),
        )
    };
    // The copies' connector: one copy, made and purged.
    let inst = Arc::new(
        OpenClawInstances::new(
            icfg.clone(),
            control.clone(),
            Arc::new(Proxies::default()),
            Arc::default(),
        )
        .unwrap(),
    );
    let copies_adapter =
        OpenClawAdapter::start_with_instances(adapter_cfg(), control.clone(), inst.clone())
            .await
            .unwrap();
    let id: InstanceId = "rh-req-0123456789ab".parse().unwrap();
    let ws = inst.workspace(&id);
    std::fs::create_dir_all(&ws).unwrap();
    inst.create(&InstanceSpec {
        instance_id: id.clone(),
        agent_id: AGENT.into(),
        dir: ws,
        payer: Payer::Requester,
        skills: CarriedSkills::default(),
    })
    .await
    .unwrap();
    inst.purge(&RuntimeRecord::bare(id.clone())).await.unwrap();
    copies_adapter.stop().await;
    let left: Value =
        serde_json::from_str(&std::fs::read_to_string(&config_path).unwrap()).unwrap();
    assert!(
        left.to_string().contains("rh-none"),
        "the last purge leaves the dead end behind"
    );
    assert!(!left.to_string().contains(id.as_str()), "the copy is gone");
    // Before the clean-up: the shared agent does not start on that config.
    let before = OpenClawAdapter::start(adapter_cfg(), control.clone()).await;
    assert!(
        before.is_err(),
        "a shared start over the dead end is refused (no way back without hand edits)"
    );
    // The daemon's clean-up for a start with no `per_requester` agent.
    leave_copies_with(
        control.clone(),
        icfg,
        std::collections::BTreeSet::from([id.as_str().to_owned()]),
    )
    .await
    .unwrap();
    let after: Value =
        serde_json::from_str(&std::fs::read_to_string(&config_path).unwrap()).unwrap();
    assert!(!after.to_string().contains("rh-none"), "{after}");
    assert!(!after.to_string().contains("rh-req-"), "{after}");
    let shared = OpenClawAdapter::start(adapter_cfg(), control.clone())
        .await
        .expect("the shared agent starts after the last purge");
    shared.stop().await;
}

/// 12c 6a2 B5i: `instance list` carries the runtime's report for B's doctor:
/// serving, whether `rh-none` is as the connector wrote it, and (item 963)
/// whether OpenClaw's gateway has named its version. A changed
/// dead end reads as not verified. Flags only: nothing of a copy.
#[tokio::test]
async fn instance_list_reports_serving_and_whether_rh_none_is_verified() {
    let (_b_dir, bb, _relay, x, _y) = two_with("b5i-status", Duration::from_secs(5), true).await;
    let list = bb
        .h()
        .instance_command(&json!({"op": "instance.list"}))
        .await;
    assert_eq!(list["ok"], true, "{list}");
    assert_eq!(
        list["runtime"],
        json!({"runtime": "openclaw", "serving": true, "dead_end_verified": true,
               "openclaw_ready": true}),
        "{list}"
    );
    // B (or a bug) changes the dead end: it is no longer verified.
    let mut cfg: Value =
        serde_json::from_str(&std::fs::read_to_string(&bb.config_path).unwrap()).unwrap();
    cfg["agents"]["entries"]["rh-none"]["workspace"] = json!("/somewhere/else");
    std::fs::write(&bb.config_path, cfg.to_string()).unwrap();
    let list = bb
        .h()
        .instance_command(&json!({"op": "instance.list"}))
        .await;
    assert_eq!(list["runtime"]["dead_end_verified"], false, "{list}");
    assert!(
        !list["runtime"].to_string().contains(x.0.as_str()),
        "{list}"
    );
    bb.daemon.shutdown().await;
}
