//! 12c PR 6a2 B2: the OpenClaw adapter learns per-requester copies (dark).
//!
//! The adapter with copies against the fake OpenClaw gateway and the real
//! `OpenClawInstances`: its template write, its file check and its live
//! check all hold the copies' template, the shared entry stays unreachable,
//! nothing is written or served before the copies are synced, and a copy
//! never reads another copy's files or keys. With no copies the adapter
//! takes the old paths (pinned at the end).
#![cfg(unix)]
#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::assert_is_empty
)]

mod openclaw_fake;

/// C105: the doctor with copies and no connector running.
#[path = "openclaw_copies_adapter/c105.rs"]
mod c105;

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use batonly_connector::instances::runtime::RuntimeToken;
use batonly_connector::instances::store::{CarriedSkills, Payer};
use batonly_connector::instances::{InstanceId, InstanceRuntime as _, InstanceSpec};
use batonly_connector::runtime::openclaw::instances::{
    ArchiveCache, CopyProxies, InstancesConfig, NONE_AGENT, OpenClawInstances, PeerExpect,
    ProxyTarget, provider_name,
};
use batonly_connector::runtime::openclaw::{OpenClawAdapter, OpenClawConfig, OpenClawControl as _};
use batonly_connector::runtime::{
    AdapterError, GATEWAY_NOT_REACHABLE, GATEWAY_UNREACHABLE, LOCKDOWN_PREFIX, Readiness,
    RuntimeAdapter as _,
};
use batonly_core::types::DeviceId;
use openclaw_fake::{FakeControl, FakeOpenClaw};
use serde_json::{Value, json};

const AGENT: &str = "shared";
const C1: &str = "rh-req-0123456789ab";
const C2: &str = "rh-req-ba9876543210";
const MODEL: &str = "openai/gpt-4o-mini";

/// Proxies that accept every profile (the proxy itself is not under test).
#[derive(Default)]
struct Proxies {
    profiles: Mutex<Vec<String>>,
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
        id: &InstanceId,
        _: Payer,
        _: &batonly_proxy::Secret,
        _: &batonly_proxy::Secret,
    ) -> Result<(), String> {
        self.profiles.lock().unwrap().push(id.as_str().to_owned());
        Ok(())
    }
    fn set_enabled(&self, _: &InstanceId, _: bool) -> Result<(), String> {
        Ok(())
    }
    async fn remove(&self, id: &InstanceId) -> Result<(), String> {
        self.profiles.lock().unwrap().retain(|p| p != id.as_str());
        Ok(())
    }
}

/// A named edit of a config, for the cases below.
type Case = (&'static str, Box<dyn Fn(&mut Value)>);

struct Rig {
    _oc: FakeOpenClaw,
    control: Arc<FakeControl>,
    cfg: OpenClawConfig,
    inst: Arc<OpenClawInstances>,
    icfg: InstancesConfig,
    root: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

fn write_base(dir: &Path, port: u16) -> std::path::PathBuf {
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

impl Rig {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let oc = FakeOpenClaw::start(AGENT).await;
        let config_path = write_base(&root, oc.port());
        let control = FakeControl::new(&oc, &config_path);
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
        cfg.peer_ready_wait = Duration::from_secs(5);
        std::fs::create_dir_all(root.join("connector")).unwrap();
        std::fs::create_dir_all(root.join("openclaw-state/agents")).unwrap();
        std::fs::create_dir_all(root.join("oc-tmp")).unwrap();
        let icfg = InstancesConfig {
            purge_wait: Duration::from_millis(200),
            stop_poll: Duration::from_millis(10),
            archive_cache: ArchiveCache::At(root.join("oc-tmp/cache")),
            ..InstancesConfig::new(
                AGENT,
                config_path,
                root.clone(),
                root.join("openclaw-state"),
                root.join("connector"),
            )
        };
        let inst = Arc::new(
            OpenClawInstances::new(
                icfg.clone(),
                control.clone(),
                Arc::new(Proxies::default()),
                Arc::default(),
            )
            .unwrap(),
        );
        Self {
            _oc: oc,
            control,
            cfg,
            inst,
            icfg,
            root,
            _dir: dir,
        }
    }

    /// The copies' runtime of a connector started again over the same files:
    /// its template knows no copy until a sync.
    fn restarted(&mut self) -> Arc<OpenClawInstances> {
        self.inst = Arc::new(
            OpenClawInstances::new(
                self.icfg.clone(),
                self.control.clone(),
                Arc::new(Proxies::default()),
                Arc::default(),
            )
            .unwrap(),
        );
        Arc::clone(&self.inst)
    }

    async fn adapter(&self) -> OpenClawAdapter {
        OpenClawAdapter::start_with_instances(
            self.cfg.clone(),
            self.control.clone(),
            self.inst.clone(),
        )
        .await
        .unwrap()
    }

    fn spec(&self, c: &str) -> InstanceSpec {
        let id: InstanceId = c.parse().unwrap();
        let dir = self.inst.workspace(&id);
        std::fs::create_dir_all(&dir).unwrap();
        InstanceSpec {
            instance_id: id,
            agent_id: AGENT.into(),
            dir,
            payer: Payer::Requester,
            skills: CarriedSkills::new(Vec::new()),
        }
    }

    /// The copies in `ids`, created with their peer tokens, then one sync
    /// of all of them (what the router's start does).
    async fn sync(&self, ids: &[&str]) {
        let mut specs = Vec::new();
        for c in ids {
            let s = self.spec(c);
            let rec = self.inst.create(&s).await.unwrap();
            self.inst
                .add_token(&rec, &RuntimeToken::mint())
                .await
                .unwrap();
            specs.push((s, PeerExpect::Present));
        }
        let report = self.inst.sync_all(&specs).await.unwrap();
        assert!(report.failed.is_empty(), "{:?}", report.failed);
    }

    /// A sync of the copies in `ids` again (they exist), as a restarted
    /// connector's start does; the report must hold no failure.
    async fn resync(&self, ids: &[&str]) {
        let specs: Vec<_> = ids
            .iter()
            .map(|c| (self.spec(c), PeerExpect::Present))
            .collect();
        let report = self.inst.sync_all(&specs).await.unwrap();
        assert!(report.failed.is_empty(), "{:?}", report.failed);
    }

    fn config(&self) -> Value {
        json5::from_str(&std::fs::read_to_string(&self.cfg.config_path).unwrap()).unwrap()
    }

    fn write_config(&self, c: &Value) {
        std::fs::write(
            &self.cfg.config_path,
            serde_json::to_string_pretty(c).unwrap(),
        )
        .unwrap();
    }

    fn edit(&self, f: impl FnOnce(&mut Value)) {
        let mut c = self.config();
        f(&mut c);
        self.write_config(&c);
    }
}

async fn ready(a: &OpenClawAdapter) -> Readiness {
    let mut r = a.readiness().await;
    for _ in 0..20 {
        if !matches!(r, Readiness::WarmingUp) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        r = a.readiness().await;
    }
    r
}

fn is_ready(r: &Readiness) -> bool {
    matches!(r, Readiness::Ready { .. })
}

fn refused(r: &Readiness) -> String {
    match r {
        Readiness::Unavailable(m) if m.starts_with(LOCKDOWN_PREFIX) => m.clone(),
        other => panic!("not a lockdown refusal: {other:?}"),
    }
}

/// Nothing is written, and nothing served, before the copies are synced as
/// a whole; after the sync the one template write puts the dead end, the
/// shared entry (unreachable) and the copies in one state.
#[tokio::test]
async fn nothing_is_written_or_served_before_the_copies_are_synced() {
    let r = Rig::new().await;
    let a = r.adapter().await;
    assert_eq!(r.control.patch_count(), 0, "start wrote nothing");
    let before = r.config();
    match ready(&a).await {
        Readiness::Unavailable(m) => assert!(m.contains("not taken in"), "{m}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(r.control.patch_count(), 0, "readiness wrote nothing");
    assert_eq!(r.config(), before);
    // The copies sync (two copies), then the adapter writes its part.
    r.sync(&[C1, C2]).await;
    let synced = r.control.patch_count();
    assert!(is_ready(&ready(&a).await));
    assert!(
        r.control.patch_count() > synced,
        "the shared entry is written now"
    );
    let c = r.config();
    assert!(c["agents"]["entries"][AGENT].is_object(), "shared entry");
    assert_eq!(c["channels"]["a2a"]["exposeAgents"], json!([NONE_AGENT]));
    for k in [C1, C2] {
        assert!(c["channels"]["a2a"]["peers"][k]["token"].is_string(), "{k}");
    }
    assert!(
        !c["bindings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["agentId"] == AGENT),
        "nothing routes to the shared agent"
    );
    // The shared entry has no peer and the adapter will not add one.
    let dev: DeviceId = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA"
        .parse()
        .unwrap();
    let e = a.provision_peer(&dev).await.unwrap_err();
    assert!(matches!(e, AdapterError::Unavailable(_)), "{e:?}");
    assert!(
        c["channels"]["a2a"]["peers"]
            .as_object()
            .unwrap()
            .keys()
            .all(|k| k.starts_with("rh-req-")),
        "only copies' peers"
    );
    assert_eq!(r.config(), c, "the refused peer wrote nothing");
}

/// An install that already has copies in its config (the gateway outlived
/// the connector) is never overwritten before the sync took them in.
#[tokio::test]
async fn copies_already_in_the_config_are_kept_by_the_template_write() {
    let mut r = Rig::new().await;
    r.sync(&[C1, C2]).await;
    let held = r.config();
    // A restarted connector: a new adapter and a new runtime over the same
    // files; the copies' sync is what makes the template known.
    r.restarted();
    let a = r.adapter().await;
    assert!(!is_ready(&ready(&a).await), "not before the sync");
    assert_eq!(r.config(), held, "nothing written before the sync");
    r.resync(&[C1, C2]).await;
    assert!(is_ready(&ready(&a).await));
    let c = r.config();
    for k in [C1, C2] {
        assert_eq!(
            c["channels"]["a2a"]["peers"][k], held["channels"]["a2a"]["peers"][k],
            "{k}'s token kept"
        );
        assert_eq!(c["agents"]["entries"][k], held["agents"]["entries"][k]);
        assert_eq!(
            c["models"]["providers"][provider_name(&k.parse().unwrap())],
            held["models"]["providers"][provider_name(&k.parse().unwrap())]
        );
    }
}

/// A whole-sync failure stops serving until one succeeds (G4).
#[tokio::test]
async fn a_failed_whole_sync_stops_serving() {
    let r = Rig::new().await;
    r.sync(&[C1]).await;
    let a = r.adapter().await;
    r.resync(&[C1]).await;
    assert!(is_ready(&ready(&a).await));
    // B puts an agent of their own into the copies' namespace: the sync
    // refuses it (never overwrites it) and the whole sync fails.
    r.edit(|c| {
        c["agents"]["entries"]["rh-req-ffffffffffff"] = json!({"workspace": "/b/own"});
    });
    assert!(
        r.inst
            .sync_all(&[(r.spec(C1), PeerExpect::Present)])
            .await
            .is_err()
    );
    match ready(&a).await {
        Readiness::Unavailable(m) => {
            assert!(m.contains("not taken in"), "{m}");
            // C87: the gateway is up, so this is the sync's own reason,
            // never "gateway not answering".
            assert!(
                !(m.starts_with(GATEWAY_NOT_REACHABLE) || m.starts_with(GATEWAY_UNREACHABLE)),
                "a config mismatch with the gateway up is not gateway down: {m}"
            );
        }
        other => panic!("{other:?}"),
    }
    // B renames it; the next sync succeeds and serving resumes.
    r.edit(|c| {
        c["agents"]["entries"]
            .as_object_mut()
            .unwrap()
            .remove("rh-req-ffffffffffff");
    });
    r.resync(&[C1]).await;
    assert!(is_ready(&ready(&a).await));
}

/// C87 (#1772): with copies not synced yet and the gateway down, readiness
/// says the gateway does not answer (the with-copies waiting line), not the
/// copies' own "not synced"; once the gateway answers it says the copies'
/// reason again (the copies are still not synced until the sync succeeds).
#[tokio::test]
async fn a_down_gateway_is_said_not_copies_not_synced() {
    let r = Rig::new().await;
    let a = r.adapter().await;
    *r.control.gateway_down.lock().unwrap() = true;
    match ready(&a).await {
        Readiness::Unavailable(m) => assert!(
            m.starts_with(GATEWAY_NOT_REACHABLE) || m.starts_with(GATEWAY_UNREACHABLE),
            "the gateway is down, not the copies: {m}"
        ),
        other => panic!("{other:?}"),
    }
    *r.control.gateway_down.lock().unwrap() = false;
    match ready(&a).await {
        Readiness::Unavailable(m) => assert!(m.contains("not taken in"), "{m}"),
        other => panic!("{other:?}"),
    }
}

/// The file check holds each copy's own entry, workspace, provider and key
/// exactly: a copy that names another's files or keys is refused, and the
/// config back as it was is accepted again (the test is not vacuous).
#[tokio::test]
async fn a_copy_never_reads_another_copys_files_or_keys() {
    let r = Rig::new().await;
    r.sync(&[C1, C2]).await;
    let a = r.adapter().await;
    r.resync(&[C1, C2]).await;
    assert!(is_ready(&ready(&a).await));
    let good = r.config();
    let p1 = provider_name(&C1.parse().unwrap());
    let p2 = provider_name(&C2.parse().unwrap());
    let cases: Vec<Case> = vec![
        (
            "workspace of another copy",
            Box::new(|c: &mut Value| {
                c["agents"]["entries"][C2]["workspace"] =
                    c["agents"]["entries"][C1]["workspace"].clone();
            }),
        ),
        (
            "model on another copy's provider",
            Box::new(|c: &mut Value| {
                c["agents"]["entries"][C2]["model"]["primary"] =
                    c["agents"]["entries"][C1]["model"]["primary"].clone();
            }),
        ),
        (
            "another copy's proxy key",
            Box::new({
                let (p1, p2) = (p1.clone(), p2.clone());
                move |c: &mut Value| {
                    c["models"]["providers"][&p2]["apiKey"] =
                        c["models"]["providers"][&p1]["apiKey"].clone();
                }
            }),
        ),
        (
            "another copy's task token",
            Box::new(|c: &mut Value| {
                c["channels"]["a2a"]["peers"][C2]["token"] =
                    c["channels"]["a2a"]["peers"][C1]["token"].clone();
            }),
        ),
        (
            "a binding of another copy's peer",
            Box::new(|c: &mut Value| {
                c["bindings"].as_array_mut().unwrap().push(json!({
                    "agentId": C1,
                    "match": {"channel": "a2a", "accountId": "*",
                              "peer": {"kind": "direct", "id": C2}}}));
            }),
        ),
    ];
    for (why, f) in &cases {
        r.write_config(&good);
        r.edit(|c| f(c));
        let got = ready(&a).await;
        assert!(
            matches!(&got, Readiness::Unavailable(m) if m.starts_with(LOCKDOWN_PREFIX)),
            "{why}: not a lockdown refusal: {got:?}"
        );
        r.write_config(&good);
        assert!(is_ready(&ready(&a).await), "{why}: back as it was");
    }
}

/// A file missing from a copy's workspace, or one that is not its own, is
/// refused on disk (the carried files exactly, #427, #424).
#[tokio::test]
async fn a_missing_or_foreign_file_in_a_copy_is_refused() {
    let r = Rig::new().await;
    r.sync(&[C1, C2]).await;
    let a = r.adapter().await;
    r.resync(&[C1, C2]).await;
    assert!(is_ready(&ready(&a).await));
    let w1 = r.inst.workspace(&C1.parse().unwrap());
    let w2 = r.inst.workspace(&C2.parse().unwrap());
    // A missing file: the disclosure block's file.
    let agents_md = w2.join("AGENTS.md");
    let text = std::fs::read(&agents_md).unwrap();
    std::fs::remove_file(&agents_md).unwrap();
    refused(&ready(&a).await);
    std::fs::write(&agents_md, text).unwrap();
    assert!(is_ready(&ready(&a).await));
    // A copy's workspace replaced by a link to another copy's.
    let moved = r.root.join("aside");
    std::fs::rename(&w1, &moved).unwrap();
    std::os::unix::fs::symlink(&w2, &w1).unwrap();
    refused(&ready(&a).await);
    std::fs::remove_file(&w1).unwrap();
    std::fs::rename(&moved, &w1).unwrap();
    assert!(is_ready(&ready(&a).await));
    // A foreign skill (one the copy does not carry): since the per-copy
    // skill check (#425) only that copy is failed and the others keep
    // serving, so the adapter stays ready and refuses nothing. Last, because
    // a failed copy stays failed.
    let stray = w1.join("skills/planted/SKILL.md");
    std::fs::create_dir_all(stray.parent().unwrap()).unwrap();
    std::fs::write(
        &stray,
        "---\nname: planted\ndescription: x\n---\nNot approved.\n",
    )
    .unwrap();
    assert!(
        is_ready(&ready(&a).await),
        "a copy's foreign skill fails that copy alone, not the adapter"
    );
    assert!(
        r.inst.copy_failed(&C1.parse().unwrap()),
        "the copy with the foreign skill is failed"
    );
    assert!(
        !r.inst.copy_failed(&C2.parse().unwrap()),
        "the other copy keeps serving"
    );
}

/// The live check holds the copies' template too: what the gateway runs
/// for a copy, the dead end or the bindings is checked, and a mismatch
/// refuses the adapter (a refusal, not "unreachable").
#[tokio::test]
async fn the_live_check_holds_the_copies_template() {
    let r = Rig::new().await;
    r.sync(&[C1, C2]).await;
    let a = r.adapter().await;
    r.resync(&[C1, C2]).await;
    assert!(is_ready(&ready(&a).await));
    let live = r.control.live_config().await.unwrap();
    let cases: Vec<Case> = vec![
        (
            "the dead end differs live",
            Box::new(|c: &mut Value| {
                c["agents"]["entries"][NONE_AGENT]["model"]["primary"] = json!("fake/m");
            }),
        ),
        (
            "the channel-wide binding goes to the shared agent live",
            Box::new(|c: &mut Value| {
                c["bindings"][1]["agentId"] = json!(AGENT);
            }),
        ),
        (
            "the shared agent is exposed live",
            Box::new(|c: &mut Value| {
                c["channels"]["a2a"]["exposeAgents"] = json!([NONE_AGENT, AGENT]);
            }),
        ),
    ];
    for (why, f) in &cases {
        let mut bad = live.clone();
        f(&mut bad);
        *r.control.stale_live.lock().unwrap() = Some(bad);
        match ready(&a).await {
            Readiness::Unavailable(m) => {
                assert!(
                    m.starts_with(LOCKDOWN_PREFIX) && m.contains("(live)"),
                    "{why}: {m}"
                );
            }
            other => panic!("{why}: {other:?}"),
        }
        *r.control.stale_live.lock().unwrap() = None;
        assert!(is_ready(&ready(&a).await), "{why}: back as it was");
    }
}

/// With no copies the adapter takes the old paths unchanged: the same
/// patch `patch_with_slots` makes, no dead end, no `rh-none`, and the
/// shared entry reachable with its own peers.
#[tokio::test]
async fn an_adapter_with_no_copies_takes_the_old_paths() {
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let oc = FakeOpenClaw::start(AGENT).await;
    let config_path = write_base(&root, oc.port());
    let control = FakeControl::new(&oc, &config_path);
    let mut cfg = openclaw_fake::adapter_config(
        &oc.url,
        AGENT,
        config_path.clone(),
        &root,
        root.join("journal.json"),
    );
    cfg.settle = Duration::ZERO;
    cfg.live_check_interval = Duration::ZERO;
    cfg.peer_ready_wait = Duration::from_secs(5);
    let before: Value = json5::from_str(&std::fs::read_to_string(&config_path).unwrap()).unwrap();
    let a = OpenClawAdapter::start(cfg.clone(), control.clone())
        .await
        .unwrap();
    let ws = root.join("batonly-shared").join(AGENT);
    let (want, replace) = batonly_connector::runtime::openclaw::shared_config::patch_with_slots(
        &before,
        AGENT,
        ws.to_str().unwrap(),
        &std::collections::BTreeMap::new(),
        None,
        None,
        &[],
    )
    .unwrap();
    {
        let patches = control.patches.lock().unwrap();
        assert_eq!(patches.len(), 1);
        assert_eq!(patches[0].0["bindings"], want["bindings"]);
        assert_eq!(patches[0].0["channels"], want["channels"]);
        assert_eq!(patches[0].1, replace);
    }
    let c: Value = json5::from_str(&std::fs::read_to_string(&config_path).unwrap()).unwrap();
    assert!(c["agents"]["entries"].get(NONE_AGENT).is_none());
    assert_eq!(c["channels"]["a2a"]["exposeAgents"], json!([AGENT]));
    assert_eq!(c["bindings"][0]["agentId"], AGENT);
    let dev: DeviceId = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA"
        .parse()
        .unwrap();
    let (peer, _) = a.provision_peer(&dev).await.unwrap();
    let c: Value = json5::from_str(&std::fs::read_to_string(&config_path).unwrap()).unwrap();
    assert!(c["channels"]["a2a"]["peers"][&peer]["token"].is_string());
    assert!(is_ready(&ready(&a).await));
}

/// An adapter built over copies of another agent or config file is refused
/// at start (their writes would not share its lock or file).
#[tokio::test]
async fn copies_for_another_agent_or_file_are_refused() {
    let r = Rig::new().await;
    let mut other = r.cfg.clone();
    other.agent_id = "other".into();
    let e = OpenClawAdapter::start_with_instances(other, r.control.clone(), r.inst.clone())
        .await
        .unwrap_err();
    assert!(e.to_string().contains("another agent"), "{e}");
}

/// 12c 6a2 B3: a live mismatch in **one copy's own parts** (its entry, its
/// provider, its peer, its binding) suspends that copy alone; the other
/// copy keeps serving and the adapter stays ready. A mismatch anywhere else
/// (the dead end, the channel-wide bindings, `exposeAgents`) still stops all
/// serving and suspends no copy.
#[tokio::test]
async fn a_live_mismatch_in_one_copy_suspends_only_that_copy() {
    let r = Rig::new().await;
    r.sync(&[C1, C2]).await;
    let a = r.adapter().await;
    r.resync(&[C1, C2]).await;
    assert!(is_ready(&ready(&a).await));
    let id1: InstanceId = C1.parse().unwrap();
    let id2: InstanceId = C2.parse().unwrap();
    assert!(!r.inst.copy_failed(&id1) && !r.inst.copy_failed(&id2));
    // The gateway runs another entry for copy 1 than the file holds.
    let mut drifted = r.config()["agents"]["entries"][C1].clone();
    drifted["tools"]["allow"] = json!(["exec"]);
    r.control
        .live_entry_drift
        .lock()
        .unwrap()
        .insert(C1.to_owned(), drifted);
    assert!(
        is_ready(&ready(&a).await),
        "the other copy keeps serving: {:?}",
        ready(&a).await
    );
    assert!(r.inst.copy_failed(&id1), "copy 1 is suspended");
    assert!(!r.inst.copy_failed(&id2), "copy 2 is not");
    let c = r.config();
    assert!(c["channels"]["a2a"]["peers"][C1].is_null(), "no peer left");
    assert!(c["channels"]["a2a"]["peers"][C2]["token"].is_string());
    let failures = r.inst.suspended_copies();
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert_eq!(failures[0].0, id1);
    assert!(failures[0].1.contains("agents.entries"), "{failures:?}");
    assert!(
        !failures[0].1.contains("exec"),
        "field names, never values: {failures:?}"
    );
    // Not drained by a look: it stays until the manager has dealt with it.
    assert_eq!(r.inst.suspended_copies().len(), 1);
    r.inst.failure_handled(&id1);
    assert!(r.inst.suspended_copies().is_empty(), "handed over once");
    // Still ready afterwards, with the copy held and checked as suspended.
    assert!(is_ready(&ready(&a).await));
}

/// The same for a copy's provider, and for a copy whose peer reappears
/// live after the connector removed it.
#[tokio::test]
async fn a_live_provider_drift_of_one_copy_is_that_copys_alone() {
    let r = Rig::new().await;
    r.sync(&[C1, C2]).await;
    let a = r.adapter().await;
    r.resync(&[C1, C2]).await;
    assert!(is_ready(&ready(&a).await));
    let p2 = provider_name(&C2.parse().unwrap());
    let mut live = r.control.live_config().await.unwrap();
    live["models"]["providers"][&p2]["baseUrl"] = json!("http://127.0.0.1:1/v1");
    *r.control.stale_live.lock().unwrap() = Some(live);
    // The stale live view keeps showing the drift after the repair, so the
    // second look refuses too; what matters is what was suspended.
    let _ = ready(&a).await;
    *r.control.stale_live.lock().unwrap() = None;
    assert!(r.inst.copy_failed(&C2.parse().unwrap()));
    assert!(!r.inst.copy_failed(&C1.parse().unwrap()));
    assert!(is_ready(&ready(&a).await), "the repaired state checks");
}

/// A mismatch that is not one copy's alone suspends nobody.
#[tokio::test]
async fn a_live_mismatch_outside_the_copies_suspends_no_copy() {
    let r = Rig::new().await;
    r.sync(&[C1, C2]).await;
    let a = r.adapter().await;
    r.resync(&[C1, C2]).await;
    assert!(is_ready(&ready(&a).await));
    let mut bad = r.control.live_config().await.unwrap();
    bad["agents"]["entries"][C1]["tools"]["allow"] = json!(["exec"]);
    bad["channels"]["a2a"]["exposeAgents"] = json!([NONE_AGENT, AGENT]);
    *r.control.stale_live.lock().unwrap() = Some(bad);
    let m = refused(&ready(&a).await);
    assert!(m.contains("(live)"), "{m}");
    assert!(
        !r.inst.copy_failed(&C1.parse().unwrap()),
        "nobody suspended"
    );
    assert_eq!(r.inst.suspended_copies().len(), 0);
    assert!(r.config()["channels"]["a2a"]["peers"][C1]["token"].is_string());
}

/// B2-04: a whole sync that fails while a readiness waits for the config
/// lock is seen: the flag is read again under the lock.
#[tokio::test]
async fn a_sync_that_fails_while_readiness_waits_is_seen() {
    let r = Rig::new().await;
    r.sync(&[C1, C2]).await;
    let a = Arc::new(r.adapter().await);
    assert!(is_ready(&ready(&a).await));
    let lock = r.inst.config_lock();
    let held = lock.lock().await;
    let waiting = {
        let a = Arc::clone(&a);
        tokio::spawn(async move { a.readiness().await })
    };
    // The readiness runs as far as the lock (one thread, so one yield is
    // enough to reach it), then the sync fails.
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    r.inst.force_unsynced();
    drop(held);
    match waiting.await.unwrap() {
        Readiness::Unavailable(m) => assert!(m.contains("not taken in"), "{m}"),
        other => panic!("served after a failed sync: {other:?}"),
    }
}

/// B2-02: the copies and the adapter hold one heartbeat era: the adapter
/// sets it from the gateway's release at its start.
#[tokio::test]
async fn the_adapter_sets_the_copies_heartbeat_era() {
    use batonly_connector::lockdown::HeartbeatEra;
    let mut r = Rig::new().await;
    r.cfg.allow_unreviewed_version = true;
    assert_eq!(r.inst.era(), HeartbeatEra::Runner, "the strict default");
    *r.control.version.lock().unwrap() = "2026.11.10".into();
    *r.control.gateway_version.lock().unwrap() = Some("2026.11.10".into());
    let _a = r.adapter().await;
    assert_eq!(
        r.inst.era(),
        HeartbeatEra::Retired,
        "the adapter set the gateway's release's rules"
    );
}

/// B3A-03: the era follows a gateway that answers late: the adapter starts
/// with the gateway not naming its release (the copies read the strict
/// rules), and sets the release's rules once it does.
#[tokio::test]
async fn the_copies_era_follows_a_gateway_that_answers_late() {
    use batonly_connector::lockdown::HeartbeatEra;
    let mut r = Rig::new().await;
    r.cfg.allow_unreviewed_version = true;
    r.sync(&[C1]).await;
    *r.control.version.lock().unwrap() = "2026.11.10".into();
    *r.control.gateway_version.lock().unwrap() = None;
    let a = r.adapter().await;
    assert_eq!(
        r.inst.era(),
        HeartbeatEra::Runner,
        "the gateway named no release: the strict rules"
    );
    assert!(
        !is_ready(&a.readiness().await),
        "nothing before it names one"
    );
    *r.control.gateway_version.lock().unwrap() = Some("2026.11.10".into());
    // (The base config's heartbeat settings are refused by a 2026.11.5+
    // gateway; what counts here is the rules the copies read.)
    let _ = ready(&a).await;
    assert_eq!(
        r.inst.era(),
        HeartbeatEra::Retired,
        "the copies read the rules the adapter reads now"
    );
}

/// B3A-01: a binding that ties a copy to the shared agent is not one
/// copy's drift: it stops all serving and suspends no copy.
#[tokio::test]
async fn a_binding_tying_a_copy_to_the_shared_agent_stops_all_serving() {
    let r = Rig::new().await;
    r.sync(&[C1, C2]).await;
    let a = r.adapter().await;
    r.resync(&[C1, C2]).await;
    assert!(is_ready(&ready(&a).await));
    let mut bad = r.control.live_config().await.unwrap();
    bad["bindings"].as_array_mut().unwrap().push(json!({
        "agentId": AGENT,
        "match": {"channel": "a2a", "accountId": "*",
                  "peer": {"kind": "direct", "id": C1}}}));
    *r.control.stale_live.lock().unwrap() = Some(bad);
    let m = refused(&ready(&a).await);
    assert!(m.contains("(live)"), "{m}");
    for c in [C1, C2] {
        assert!(
            !r.inst.copy_failed(&c.parse().unwrap()),
            "{c}: not suspended"
        );
    }
    assert!(r.inst.suspended_copies().is_empty());
}

/// B3A-02 (R842-04): the live config is read again inside the suspend,
/// under the lock: the gateway shows copy 1 drifted to the caller's read,
/// and is right again when the suspend looks (a write that ran in between),
/// so nobody is suspended; the caller's read is the refusal of that one
/// look only.
#[tokio::test]
async fn the_suspend_reads_the_gateway_again_under_the_lock() {
    let r = Rig::new().await;
    r.sync(&[C1, C2]).await;
    let a = r.adapter().await;
    r.resync(&[C1, C2]).await;
    assert!(is_ready(&ready(&a).await));
    let mut drifted = r.config()["agents"]["entries"][C1].clone();
    drifted["tools"]["allow"] = json!(["exec"]);
    r.control
        .live_entry_drift
        .lock()
        .unwrap()
        .insert(C1.to_owned(), drifted);
    let control = r.control.clone();
    *r.control.after_live.lock().unwrap() = Some((
        0,
        Box::new(move || control.live_entry_drift.lock().unwrap().clear()),
    ));
    let m = refused(&ready(&a).await);
    assert!(m.contains("(live)"), "{m}");
    for c in [C1, C2] {
        assert!(
            !r.inst.copy_failed(&c.parse().unwrap()),
            "{c}: not suspended"
        );
    }
    assert!(r.inst.suspended_copies().is_empty());
    assert!(is_ready(&ready(&a).await), "the gateway is right again");
}

/// B3A-04: a suspend whose write does not check still queues every copy it
/// marked; the manager hears of them, and the adapter serves again once the
/// repair checks.
#[tokio::test]
async fn a_suspend_whose_write_failed_is_still_queued() {
    let r = Rig::new().await;
    r.sync(&[C1, C2]).await;
    let a = r.adapter().await;
    r.resync(&[C1, C2]).await;
    assert!(is_ready(&ready(&a).await));
    let id1: InstanceId = C1.parse().unwrap();
    let mut drifted = r.config()["agents"]["entries"][C1].clone();
    drifted["tools"]["allow"] = json!(["exec"]);
    r.control
        .live_entry_drift
        .lock()
        .unwrap()
        .insert(C1.to_owned(), drifted);
    *r.control.patch_error.lock().unwrap() = Some(AdapterError::Unavailable("write".into()));
    refused(&ready(&a).await);
    assert!(r.inst.copy_failed(&id1), "marked: it may not spend");
    let q = r.inst.suspended_copies();
    assert_eq!(q.len(), 1, "queued whatever the write did: {q:?}");
    assert_eq!(q[0].0, id1);
    // The write works again: the next look repairs it, the adapter serves,
    // and the copy is still one entry.
    *r.control.patch_error.lock().unwrap() = None;
    assert!(is_ready(&ready(&a).await));
    assert_eq!(r.inst.suspended_copies().len(), 1, "a set, not a list");
}

/// B3A-04, and a peer that reappears live: a copy suspended already, whose
/// file parts already are what the template says, is not written again
/// (every write of a peer restarts the channel for every copy's turn); the
/// queue is a set.
#[tokio::test]
async fn a_copy_suspended_already_is_not_written_again() {
    let r = Rig::new().await;
    r.sync(&[C1, C2]).await;
    let a = r.adapter().await;
    r.resync(&[C1, C2]).await;
    assert!(is_ready(&ready(&a).await));
    let id1: InstanceId = C1.parse().unwrap();
    let mut drifted = r.config()["agents"]["entries"][C1].clone();
    drifted["tools"]["allow"] = json!(["exec"]);
    r.control
        .live_entry_drift
        .lock()
        .unwrap()
        .insert(C1.to_owned(), drifted);
    assert!(
        is_ready(&ready(&a).await),
        "copy 1 suspended, copy 2 serves"
    );
    assert!(r.inst.copy_failed(&id1));
    // The gateway's view lags: its peer is back live although the file
    // has none.
    let mut live = r.control.live_config().await.unwrap();
    live["channels"]["a2a"]["peers"][C1] = json!({"token": "__OPENCLAW_REDACTED__"});
    *r.control.stale_live.lock().unwrap() = Some(live);
    let writes = r.control.patch_count();
    for _ in 0..3 {
        refused(&ready(&a).await);
    }
    assert_eq!(
        r.control.patch_count(),
        writes,
        "nothing to change in the file: no write"
    );
    assert_eq!(r.inst.suspended_copies().len(), 1, "one entry, a set");
    *r.control.stale_live.lock().unwrap() = None;
    assert!(is_ready(&ready(&a).await), "the gateway caught up");
}

/// B3A-04: the manager is told only while the runtime still holds the copy
/// as failed: a copy B retried (a sync succeeded for it) is not failed
/// again from an old entry, and an entry stays until it is handled.
#[tokio::test]
async fn the_queue_names_only_copies_still_suspended() {
    let r = Rig::new().await;
    r.sync(&[C1, C2]).await;
    let a = r.adapter().await;
    r.resync(&[C1, C2]).await;
    assert!(is_ready(&ready(&a).await));
    let id1: InstanceId = C1.parse().unwrap();
    let mut drifted = r.config()["agents"]["entries"][C1].clone();
    drifted["tools"]["allow"] = json!(["exec"]);
    r.control
        .live_entry_drift
        .lock()
        .unwrap()
        .insert(C1.to_owned(), drifted);
    assert!(is_ready(&ready(&a).await));
    assert_eq!(r.inst.suspended_copies().len(), 1);
    assert_eq!(r.inst.suspended_copies().len(), 1, "a look does not drain");
    // B's retry: a sync that succeeds for the copy (its peer is gone: the
    // record of a suspended copy expects none).
    let specs = vec![
        (r.spec(C1), PeerExpect::Absent),
        (r.spec(C2), PeerExpect::Present),
    ];
    let report = r.inst.sync_all(&specs).await.unwrap();
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert!(!r.inst.copy_failed(&id1));
    assert!(
        r.inst.suspended_copies().is_empty(),
        "healthy again: the tick must not fail it"
    );
}

/// #1495, per-requester copies: the copies' sync writes the dead end
/// before the adapter's own write, so it judges B's gateway-wide settings
/// first too. OpenClaw's onboard defaults are refused and nothing is
/// written; removed, the sync goes ahead.
#[tokio::test]
async fn the_copies_sync_refuses_openclaw_defaults_before_any_write() {
    let r = Rig::new().await;
    r.edit(|c| {
        c["plugins"] =
            json!({"entries": {"anthropic": {"enabled": true}, "codex": {"enabled": true}}});
        c["wizard"] = json!({"lastRunCommand": "onboard"});
    });
    let before = std::fs::read(&r.cfg.config_path).unwrap();
    let report = r.inst.sync_all(&[]).await;
    assert!(report.is_err(), "{report:?}");
    assert_eq!(r.control.patch_count(), 0, "no write before the refusal");
    assert_eq!(std::fs::read(&r.cfg.config_path).unwrap(), before);
    r.edit(|c| {
        c.as_object_mut().unwrap().remove("plugins");
        c.as_object_mut().unwrap().remove("wizard");
    });
    r.sync(&[C1]).await;
    assert!(
        r.control.patch_count() > 0,
        "the dead end and the copy are written now"
    );
}

/// #884 (SECURITY): an owner who set OpenClaw up with an OpenRouter key
/// (`openclaw onboard --auth-choice openrouter-api-key`: a login named in
/// `auth`, the provider plugin on, `openrouter/auto` as everyone's default
/// model with its alias) can share, and a copy still runs only on Batonly's
/// proxy: its entry is pinned to its own `batonly-proxy-<id>` provider with
/// no fallbacks, so neither the default model nor the owner's login is
/// ever tried for a friend's card. The owner's settings are left as they
/// were.
#[tokio::test]
async fn a_copy_is_pinned_to_the_proxy_beside_an_openrouter_login() {
    let r = Rig::new().await;
    r.edit(|c| {
        c["auth"] = json!({"profiles": {"openrouter:default": {"provider": "openrouter", "mode": "api_key"}}});
        c["plugins"] = json!({"entries": {"openrouter": {"enabled": true}}});
        c["agents"]["defaults"]["models"] = json!({"openrouter/auto": {"alias": "OpenRouter"}});
        c["agents"]["defaults"]["model"] = json!({"primary": "openrouter/auto"});
        c["meta"] = json!({"migrations": {"modelPolicyAllowlist": true}});
    });
    r.sync(&[C1]).await;
    let c = r.config();
    let id1: InstanceId = C1.parse().unwrap();
    let p1 = provider_name(&id1);
    let model = &c["agents"]["entries"][C1]["model"];
    assert_eq!(model["fallbacks"], json!([]), "{model}");
    assert!(
        model["primary"]
            .as_str()
            .is_some_and(|m| m.starts_with(&format!("{p1}/"))),
        "{model}"
    );
    let provider = &c["models"]["providers"][&p1];
    assert!(
        provider["baseUrl"]
            .as_str()
            .is_some_and(|u| u.starts_with("http://127.0.0.1:")),
        "{provider}"
    );
    assert!(provider["apiKey"].is_string(), "the copy's own proxy token");
    // The owner's OpenRouter setup is untouched, and names nothing of Batonly's.
    assert_eq!(
        c["auth"],
        json!({"profiles": {"openrouter:default": {"provider": "openrouter", "mode": "api_key"}}})
    );
    assert_eq!(
        c["agents"]["defaults"]["model"],
        json!({"primary": "openrouter/auto"})
    );
    assert_eq!(
        c["plugins"]["entries"]["openrouter"],
        json!({"enabled": true})
    );
    // A login aimed at the copy's provider is refused before any write.
    let before_patches = r.control.patch_count();
    r.edit(|c| {
        c["auth"]["order"] = json!({});
        c["auth"]["order"][p1.as_str()] = json!(["openrouter:default"]);
    });
    let before = std::fs::read(&r.cfg.config_path).unwrap();
    assert!(r.inst.sync_all(&[]).await.is_err());
    assert_eq!(r.control.patch_count(), before_patches, "no write");
    assert_eq!(std::fs::read(&r.cfg.config_path).unwrap(), before);
}

/// Item 963 (Tess): a connector that starts before OpenClaw's gateway
/// answers holds the copies' rule for B's global `tools.profile` refused
/// (the version is unknown), and its first sync fails on onboard's
/// `tools.profile: "full"`. The daemon's start asks again; each sync asks
/// the versions itself while its rule is refused, so once the gateway
/// names a reviewed version the same sync goes through, with nothing
/// removed or changed in B's settings. An unreviewed version stays refused
/// (fail closed).
#[tokio::test]
async fn a_sync_before_the_gateway_answers_goes_through_once_it_does() {
    let r = Rig::new().await;
    r.edit(|c| {
        c["tools"] = json!({"profile": "full"});
    });
    // The gateway does not name its version yet.
    *r.control.gateway_version.lock().unwrap() = None;
    let e = r.inst.sync_all(&[]).await.unwrap_err().to_string();
    assert!(e.contains("tools.profile"), "{e}");
    assert_eq!(r.control.patch_count(), 0, "nothing written");
    // A version outside the reviewed range: still refused.
    *r.control.gateway_version.lock().unwrap() = Some("2026.12.1".into());
    let e = r.inst.sync_all(&[]).await.unwrap_err().to_string();
    assert!(e.contains("tools.profile"), "{e}");
    // The gateway answers with a reviewed release: the start's next try syncs.
    *r.control.gateway_version.lock().unwrap() = Some("2026.11.3".into());
    r.sync(&[C1]).await;
    assert_eq!(r.config()["tools"]["profile"], "full", "B's setting stays");
}

/// Item 963: without `tools.profile` the copies sync whether or not the
/// gateway has named its version (nothing for the rule to refuse).
#[tokio::test]
async fn a_sync_without_the_global_profile_needs_no_version() {
    let r = Rig::new().await;
    *r.control.gateway_version.lock().unwrap() = None;
    r.sync(&[C1]).await;
}

/// Item 937 (Tess, sharing running with copies): `connector doctor`, and
/// the app's check that runs it, judged the shared agent as if it served
/// alone and refused the connector's own dead end: "bindings[0] (agent
/// rh-none bound to a2a), bindings[1] (...), channels.a2a.exposeAgents
/// must be [\"shared\"]". With the agent's copies on (`copies`), the
/// Lockdown line judges it as the run path does: exactly the connector's
/// copy writes taken out, the rest as written. Without copies the same
/// file is refused, and with copies a binding the connector did not write
/// is still refused.
#[tokio::test]
async fn the_doctor_accepts_the_copies_dead_end_the_connector_wrote() {
    use batonly_connector::runtime::openclaw::doctor::{DoctorInput, checks};
    let r = Rig::new().await;
    r.sync(&[C1, C2]).await;
    let a = r.adapter().await;
    r.resync(&[C1, C2]).await;
    assert!(is_ready(&ready(&a).await));
    let c = r.config();
    assert_eq!(c["channels"]["a2a"]["exposeAgents"][0], NONE_AGENT, "{c}");
    assert!(
        c["bindings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["agentId"] == NONE_AGENT),
        "{c}"
    );
    let lockdown = |copies: bool| {
        let r = &r;
        async move {
            let input = DoctorInput {
                gateway_url: &r.cfg.gateway_url,
                agent_id: AGENT,
                config_path: &r.cfg.config_path,
                config_port: 0,
                allow_unreviewed: false,
                records_dir: &r.root.join("connector"),
                gateway_wait: Duration::ZERO,
                lookup: None,
                copies,
                copies_retry: false,
                connector_running: true,
            };
            let lines = checks(&input, r.control.as_ref()).await;
            let names: Vec<String> = lines
                .iter()
                .map(|c| format!("{:?} {}: {}", c.status, c.name, c.detail))
                .collect();
            lines
                .into_iter()
                .find(|c| c.name == "Lockdown")
                .unwrap_or_else(|| panic!("no Lockdown line: {names:#?}"))
        }
    };
    // The config line (the copies' peers), with or without copies.
    let r2 = &r;
    let config_line = |copies: bool| async move {
        let input = DoctorInput {
            gateway_url: &r2.cfg.gateway_url,
            agent_id: AGENT,
            config_path: &r2.cfg.config_path,
            config_port: 0,
            allow_unreviewed: false,
            records_dir: &r2.root.join("connector"),
            gateway_wait: Duration::ZERO,
            lookup: None,
            copies,
            copies_retry: false,
            connector_running: true,
        };
        checks(&input, r2.control.as_ref())
            .await
            .into_iter()
            .find(|c| c.name == "OpenClaw config")
            .expect("the config line")
    };
    let with = lockdown(true).await;
    assert_eq!(
        with.status,
        batonly_connector::daemon::doctor::Status::Pass,
        "{}",
        with.detail
    );
    // Without copies (isolation shared) the same file is refused: the
    // copies' peers first, and with them out, the rh-none dead end.
    assert_eq!(
        config_line(false).await.status,
        batonly_connector::daemon::doctor::Status::Fail
    );
    let saved = r.config();
    r.edit(|c| {
        c["channels"]["a2a"]["peers"] = json!({});
    });
    let without = lockdown(false).await;
    assert_eq!(
        without.status,
        batonly_connector::daemon::doctor::Status::Fail,
        "{}",
        without.detail
    );
    assert!(without.detail.contains("rh-none"), "{}", without.detail);
    r.write_config(&saved);
    assert_eq!(
        config_line(true).await.status,
        batonly_connector::daemon::doctor::Status::Pass
    );
    // A copy peer with no copy entry of the connector's: refused with copies on.
    r.edit(|c| {
        c["channels"]["a2a"]["peers"]["rh-req-00000000000f"] = json!({"token": "x"});
    });
    let stray = config_line(true).await;
    assert_eq!(
        stray.status,
        batonly_connector::daemon::doctor::Status::Fail,
        "{}",
        stray.detail
    );
    assert!(
        stray.detail.contains("rh-req-00000000000f"),
        "{}",
        stray.detail
    );
    r.edit(|c| {
        c["channels"]["a2a"]["peers"]
            .as_object_mut()
            .unwrap()
            .remove("rh-req-00000000000f");
    });
    // A binding the connector did not write: refused with copies on too.
    r.edit(|c| {
        c["bindings"].as_array_mut().unwrap().push(
            json!({"agentId": NONE_AGENT, "match": {"channel": "a2a", "accountId": "other"}}),
        );
    });
    let extra = lockdown(true).await;
    assert_eq!(
        extra.status,
        batonly_connector::daemon::doctor::Status::Fail,
        "{}",
        extra.detail
    );
}
