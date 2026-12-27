//! Copies on OpenClaw: the shapes, the exact checks (each hostile config
//! refused, instances.md § 3.1), and the runtime over a fake gateway that
//! applies `config patch` to a real file.
// The workspaces and the fake gateway are Unix paths; only the
// portable tests run elsewhere.
#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::{Value, json};

use super::*;
use crate::instances::store::{CarriedSkills, SkillPin};
use crate::runtime::AdapterError;
use crate::runtime::openclaw::shared_config::{
    ensure_workspace, patch_with_slots, verify_with_instances,
};

#[cfg(unix)]
mod kept_files;
#[cfg(unix)]
mod removal_patches;
#[cfg(unix)]
mod retire_shared;

const C1: &str = "rh-req-0123456789ab";
const C2: &str = "rh-req-ba9876543210";

fn id(s: &str) -> InstanceId {
    s.parse().unwrap()
}

#[test]
fn session_keys_are_per_copy() {
    let k = instance_session_key(&id(C1), "ctx-1");
    assert_eq!(k, format!("agent:{C1}:a2a:default:direct:{C1}:ctx-1"));
    let (got, ctx) = parse_instance_session_key(&k).unwrap();
    assert_eq!((got.as_str(), ctx), (C1, "ctx-1"));
    // Another copy's peer in a copy's key, the shared agent, an empty
    // context, a slot: none is a copy's key.
    for bad in [
        format!("agent:{C1}:a2a:default:direct:{C2}:ctx-1"),
        "agent:shared:a2a:default:direct:bt-00:ctx".to_owned(),
        format!("agent:{C1}:a2a:default:direct:{C1}:"),
        "agent:rh-slot-0:a2a:default:direct:rh-slot-0:c".to_owned(),
        format!("agent:{}:a2a:default:direct:{C1}:c", C1.to_uppercase()),
    ] {
        assert!(parse_instance_session_key(&bad).is_none(), "{bad}");
    }
}

/// Apply a merge patch the way `openclaw config patch` does.
fn merge(target: &mut Value, patch: &Value, at: &str, replace: &[String]) {
    match (target, patch) {
        (Value::Object(t), Value::Object(p)) if !replace.iter().any(|r| r == at) => {
            for (k, v) in p {
                let sub = if at.is_empty() {
                    k.clone()
                } else {
                    format!("{at}.{k}")
                };
                if v.is_null() {
                    t.remove(k);
                } else {
                    merge(t.entry(k.clone()).or_insert(Value::Null), v, &sub, replace);
                }
            }
        }
        (t, p) => *t = p.clone(),
    }
}

/// B's config as the contract's gateway has it.
fn base(dir: &Path) -> Value {
    json!({
        "gateway": {"mode":"local","port":18841,"bind":"loopback",
                    "auth":{"mode":"token","token":"gw-token"},"tailscale":{"mode":"off"}},
        "discovery": {"mdns":{"mode":"off"}},
        "models": {"mode":"merge","providers":{"fake":{"baseUrl":"http://127.0.0.1:1/v1",
                   "apiKey":"k","api":"openai-completions","models":[{"id":"m","name":"M"}]}}},
        "agents": {"ownership":"explicit",
                   "defaults":{"model":{"primary":"fake/m"},"systemAgent":{"agentId":"main"},
                               "heartbeat":{"agentId":"main"}},
                   "entries":{"main":{"workspace": dir.join("ws-main").to_str().unwrap()}}},
        "bindings": [{"agentId":"main","match":{"channel":"telegram"}}],
    })
}

const TARGET_PORT: u16 = 18_900;
const MODEL: &str = "openai/gpt-4o-mini";

fn target() -> ProxyTarget {
    ProxyTarget {
        port: TARGET_PORT,
        model: MODEL.into(),
    }
}

/// A shape for copy `c` (no skills) in `root`'s namespace, its workspace
/// built as the runtime builds it.
fn shape(root: &Path, c: &str, token: &str) -> CopyShape {
    let ws = root.join("batonly-shared").join(c);
    std::fs::create_dir_all(&ws).unwrap();
    super::OpenClawInstances::write_workspace(&ws, &[]).unwrap();
    let ws = ws.to_str().unwrap().to_owned();
    CopyShape {
        entry: instance_entry(&ws, &[], &model_ref(&id(c), MODEL)),
        provider: instance_provider(&target(), token),
        workspace: ws,
        skills: Vec::new(),
        peer: PeerExpect::Present,
        held: false,
        leaving: false,
    }
}

struct Rig {
    _dir: tempfile::TempDir,
    root: PathBuf,
    ws: String,
    config: Value,
    t: InstanceTemplate,
}

impl Rig {
    /// The legacy template, then two copies with their peers.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(root.join("ws-main")).unwrap();
        let ws = ensure_workspace(&root, "shared").unwrap();
        let ws = ws.to_str().unwrap().to_owned();
        let mut config = base(&root);
        let (p, r) =
            patch_with_slots(&config, "shared", &ws, &BTreeMap::new(), None, None, &[]).unwrap();
        merge(&mut config, &p, "", &r);
        let none_ws = root.join("batonly-shared").join(NONE_AGENT);
        std::fs::create_dir_all(&none_ws).unwrap();
        let mut t = InstanceTemplate {
            none_workspace: none_ws.to_str().unwrap().to_owned(),
            copies: BTreeMap::new(),
        };
        for (c, tok) in [
            (C1, "btyp_profile-token-one-xxxx"),
            (C2, "btyp_profile-token-two-xxxx"),
        ] {
            let s = shape(&root, c, tok);
            let (p, r) =
                create_patch(&config, "shared", &id(c), &s, &t.none_workspace, None).unwrap();
            merge(&mut config, &p, "", &r);
            config["channels"]["a2a"]["peers"][c] =
                json!({"token": format!("task-token-{c}-xxxxxxxx")});
            t.copies.insert(c.to_owned(), s);
        }
        Self {
            _dir: dir,
            root,
            ws,
            config,
            t,
        }
    }

    fn verify(&self, c: &Value) -> Result<(), TemplateError> {
        verify_with_instances(
            &c.to_string(),
            Some(&self.root),
            "shared",
            &self.ws,
            &BTreeMap::new(),
            None,
            None,
            HeartbeatEra::Runner,
            &[],
            Some((&self.t, &self.root.join("state"))),
            crate::lockdown::GlobalToolsProfile::Refused,
            None,
        )
    }

    fn refused(&self, why: &str, mutate: impl FnOnce(&mut Value)) -> String {
        let mut c = self.config.clone();
        mutate(&mut c);
        match self.verify(&c) {
            Ok(()) => panic!("{why}: accepted"),
            Err(e) => e.to_string(),
        }
    }
}

#[cfg(unix)]
#[test]
fn copies_pass_the_check_and_the_dead_end_is_in_place() {
    let r = Rig::new();
    r.verify(&r.config).unwrap();
    let b = r.config["bindings"].as_array().unwrap();
    assert_eq!(b[0], a2a_bindings(NONE_AGENT)[0]);
    assert_eq!(b[1], a2a_bindings(NONE_AGENT)[1]);
    assert!(b.contains(&instance_binding(C1)) && b.contains(&instance_binding(C2)));
    assert!(
        !b.iter().any(|x| x["agentId"] == "shared"),
        "nothing routes to the shared agent"
    );
    assert_eq!(
        r.config["channels"]["a2a"]["exposeAgents"],
        json!([NONE_AGENT])
    );
    // Every copy names only its own provider.
    for c in [C1, C2] {
        assert_eq!(
            r.config["agents"]["entries"][c]["model"]["primary"],
            json!(model_ref(&id(c), MODEL))
        );
    }
    // A second create of the same copy writes nothing.
    let (p, _) = create_patch(
        &r.config,
        "shared",
        &id(C1),
        &r.t.copies[C1],
        &r.t.none_workspace,
        None,
    )
    .unwrap();
    assert_eq!(p, json!({}));
}

/// The hostile configs of § 3.1, each refused.
#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn hostile_configs_are_refused() {
    let r = Rig::new();
    let e = r.refused("a second binding to a copy", |c| {
        c["bindings"]
            .as_array_mut()
            .unwrap()
            .push(instance_binding(C1));
    });
    assert!(e.contains("other than as a copy's one binding"), "{e}");
    let e = r.refused("a catch-all to a copy", |c| {
        c["bindings"]
            .as_array_mut()
            .unwrap()
            .push(json!({"agentId": C1, "match": {"channel": "a2a", "accountId": "*"}}));
    });
    assert!(e.contains("other than as a copy's one binding"), "{e}");
    let e = r.refused("the catch-all moved to a copy", |c| {
        c["bindings"][1]["agentId"] = json!(C1);
    });
    assert!(e.contains(C1) || e.contains(NONE_AGENT), "{e}");
    let e = r.refused("another peer bound to a copy", |c| {
        c["bindings"]
            .as_array_mut()
            .unwrap()
            .push(json!({"agentId": C1,
            "match": {"channel": "a2a", "accountId": "*", "peer": {"kind": "direct", "id": C2}}}));
    });
    assert!(e.contains("other than as a copy's one binding"), "{e}");
    let e = r.refused("a copy's peer bound to B's agent", |c| {
        c["bindings"]
            .as_array_mut()
            .unwrap()
            .push(json!({"agentId": "main",
            "match": {"channel": "a2a", "accountId": "*", "peer": {"kind": "direct", "id": C1}}}));
    });
    assert!(e.contains("other than as a copy's one binding"), "{e}");
    let e = r.refused("a binding in another spelling", |c| {
        c["bindings"]
            .as_array_mut()
            .unwrap()
            .push(json!({"agentId": " RH-REQ-0123456789AB",
            "match": {"channel": "telegram"}}));
    });
    assert!(e.contains("other than as a copy's one binding"), "{e}");
    let e = r.refused("a provider shared between copies (entry)", |c| {
        c["agents"]["entries"][C2]["model"]["primary"] = json!(model_ref(&id(C1), MODEL));
    });
    assert!(e.contains(&format!("agents.entries.{C2}")), "{e}");
    let e = r.refused("a provider shared between copies (token)", |c| {
        let k = c["models"]["providers"][provider_name(&id(C1))]["apiKey"].clone();
        c["models"]["providers"][provider_name(&id(C2))]["apiKey"] = k;
    });
    assert!(
        e.contains("proxy provider") || e.contains("another provider"),
        "{e}"
    );
    let e = r.refused("a copy's proxy token in a header of B's provider", |c| {
        let k = c["models"]["providers"][provider_name(&id(C1))]["apiKey"].clone();
        c["models"]["providers"]["fake"]["headers"] = json!({"X-Key": k});
    });
    assert!(e.contains("another provider"), "{e}");
    let e = r.refused("a copy's task token anywhere else", |c| {
        let k = c["channels"]["a2a"]["peers"][C1]["token"].clone();
        c["models"]["providers"]["fake"]["headers"] = json!({"Authorization": k});
    });
    assert!(e.contains("its own token only"), "{e}");
    let e = r.refused("a copy's token on B's own provider", |c| {
        let k = c["models"]["providers"][provider_name(&id(C1))]["apiKey"].clone();
        c["models"]["providers"]["fake"]["apiKey"] = k;
    });
    assert!(e.contains("another provider"), "{e}");
    let e = r.refused("a copy entry with extra tools", |c| {
        c["agents"]["entries"][C1]["tools"]["allow"] = json!(["exec"]);
    });
    assert!(e.contains(&format!("agents.entries.{C1}")), "{e}");
    let e = r.refused("a copy entry with a tool un-denied", |c| {
        c["agents"]["entries"][C1]["tools"]["deny"]
            .as_array_mut()
            .unwrap()
            .retain(|t| t != "group:runtime");
    });
    assert!(e.contains(&format!("agents.entries.{C1}")), "{e}");
    let e = r.refused("a copy entry with memory search on", |c| {
        c["agents"]["entries"][C1]["memory"]["search"]["enabled"] = json!(true);
    });
    assert!(e.contains(&format!("agents.entries.{C1}")), "{e}");
    let e = r.refused("a missing binding", |c| {
        c["bindings"]
            .as_array_mut()
            .unwrap()
            .retain(|b| *b != instance_binding(C2));
    });
    assert!(e.contains(&format!("lack copy {C2}")), "{e}");
    let e = r.refused("a peer token shared between copies", |c| {
        let k = c["channels"]["a2a"]["peers"][C1]["token"].clone();
        c["channels"]["a2a"]["peers"][C2]["token"] = k;
    });
    assert!(e.contains("its own token only"), "{e}");
    let e = r.refused("a copy's peer with an outbound URL", |c| {
        c["channels"]["a2a"]["peers"][C1]["url"] = json!("http://127.0.0.1:1");
    });
    assert!(e.contains("its own token only"), "{e}");
    let e = r.refused("an unknown copy peer", |c| {
        c["channels"]["a2a"]["peers"]["rh-req-ffffffffffff"] =
            json!({"token": "zzzzzzzzzzzzzzzzzz"});
    });
    assert!(e.contains("no copy the connector holds"), "{e}");
    let e = r.refused("a peer named rh-none", |c| {
        c["channels"]["a2a"]["peers"][NONE_AGENT] = json!({"token": "zzzzzzzzzzzzzzzzzz"});
    });
    assert!(e.contains("no copy the connector holds"), "{e}");
    let e = r.refused("B's agent on a copy's provider", |c| {
        c["agents"]["defaults"]["model"]["primary"] = json!(model_ref(&id(C1), MODEL));
    });
    assert!(e.contains("agents.defaults.model.primary"), "{e}");
    let e = r.refused("B's alias map names a copy's provider", |c| {
        c["agents"]["defaults"]["models"] = json!({ format!("{}/x", provider_name(&id(C2))): {} });
    });
    assert!(e.contains("agents.defaults.models"), "{e}");
    let e = r.refused("heartbeat pinned to a copy", |c| {
        c["agents"]["defaults"]["heartbeat"]["agentId"] = json!(C1);
    });
    assert!(e.contains("heartbeat") || e.contains(C1), "{e}");
    let e = r.refused("an orphan entry", |c| {
        c["agents"]["entries"]["rh-req-ffffffffffff"] = c["agents"]["entries"][C1].clone();
    });
    assert!(e.contains("no copy the connector holds"), "{e}");
    let e = r.refused("an entry in another spelling", |c| {
        c["agents"]["entries"]["RH-REQ-0123456789AB"] = json!({"workspace": "/tmp/x"});
    });
    assert!(e.contains("no copy the connector holds"), "{e}");
    let e = r.refused("rh-none with a tool", |c| {
        c["agents"]["entries"][NONE_AGENT]["tools"]["deny"] = json!(["exec"]);
    });
    assert!(e.contains("dead end"), "{e}");
    let e = r.refused("rh-none on B's model", |c| {
        c["agents"]["entries"][NONE_AGENT]["model"]["primary"] = json!("fake/m");
    });
    assert!(e.contains("dead end"), "{e}");
    let e = r.refused("the dead-end provider able to connect", |c| {
        c["models"]["providers"][IDLE_PROVIDER]["baseUrl"] = json!("http://127.0.0.1:1/v1");
    });
    assert!(e.contains("dead end's provider"), "{e}");
    let e = r.refused("the catch-all back on the shared agent", |c| {
        c["bindings"][1] = a2a_bindings("shared")[1].clone();
    });
    assert!(e.contains(NONE_AGENT), "{e}");
    let e = r.refused("an extra a2a route to the shared agent", |c| {
        c["bindings"]
            .as_array_mut()
            .unwrap()
            .push(a2a_bindings("shared")[0].clone());
    });
    assert!(e.contains("bindings"), "{e}");
    let e = r.refused("copies listed on the card", |c| {
        c["channels"]["a2a"]["exposeAgents"] = json!([NONE_AGENT, C1]);
    });
    assert!(e.contains("exposeAgents"), "{e}");
    let e = r.refused("an agent-to-agent route into a copy", |c| {
        c["tools"]["agentToAgent"]["allow"] = json!([C1]);
    });
    assert!(!e.is_empty(), "{e}");
    let e = r.refused("a copy's provider aimed elsewhere", |c| {
        c["models"]["providers"][provider_name(&id(C1))]["baseUrl"] =
            json!("https://openrouter.ai/api/v1");
    });
    assert!(e.contains("proxy provider"), "{e}");
    let e = r.refused("an unknown copy provider", |c| {
        c["models"]["providers"]["batonly-proxy-ffffffffffff"] =
            c["models"]["providers"][provider_name(&id(C1))].clone();
    });
    assert!(
        e.contains("no copy the connector holds") || e.contains("another provider"),
        "{e}"
    );
}

/// A copy whose token was removed has no peer; one there is refused.
#[cfg(unix)]
#[test]
fn a_removed_token_stays_removed() {
    let mut r = Rig::new();
    r.t.copies.get_mut(C1).unwrap().peer = PeerExpect::Absent;
    let e = r.refused("the peer back", |_| {});
    assert!(e.contains("token was removed"), "{e}");
    let mut c = r.config.clone();
    c["channels"]["a2a"]["peers"]
        .as_object_mut()
        .unwrap()
        .remove(C1);
    r.verify(&c).unwrap();
    r.t.copies.get_mut(C1).unwrap().peer = PeerExpect::Present;
    let e = r.refused("missing peer", |c| {
        c["channels"]["a2a"]["peers"]
            .as_object_mut()
            .unwrap()
            .remove(C1);
    });
    assert!(e.contains("missing"), "{e}");
}

/// On disk: skills not the carried ones, dreaming's files, a lost
/// disclosure block.
#[cfg(unix)]
#[test]
fn a_copy_workspace_is_checked_on_disk() {
    let r = Rig::new();
    let ws = PathBuf::from(&r.t.copies[C1].workspace);
    std::fs::create_dir_all(ws.join("skills/sneaky")).unwrap();
    std::fs::write(
        ws.join("skills/sneaky/SKILL.md"),
        "---\nname: sneaky\n---\nx",
    )
    .unwrap();
    assert!(r.verify(&r.config).is_err(), "an extra skill");
    std::fs::remove_dir_all(ws.join("skills/sneaky")).unwrap();
    r.verify(&r.config).unwrap();
    std::fs::write(ws.join("MEMORY.md"), "dreamt").unwrap();
    assert!(r.verify(&r.config).is_err(), "dreaming's file");
    std::fs::remove_file(ws.join("MEMORY.md")).unwrap();
    std::fs::write(ws.join("AGENTS.md"), "no block").unwrap();
    assert!(r.verify(&r.config).is_err(), "no disclosure block");
}

/// The strip puts the Phase 1 shape back, so the rest is checked as today.
#[cfg(unix)]
#[test]
fn the_strip_gives_the_legacy_shape() {
    let r = Rig::new();
    let s = strip_instances(&r.config, "shared", &r.t, false);
    let entries = s["agents"]["entries"].as_object().unwrap();
    assert!(entries.keys().all(|k| !k.starts_with("rh-")), "{entries:?}");
    assert_eq!(s["bindings"][0], a2a_bindings("shared")[0]);
    assert_eq!(s["bindings"][1], a2a_bindings("shared")[1]);
    assert_eq!(s["channels"]["a2a"]["exposeAgents"], json!(["shared"]));
    assert!(s["models"]["providers"].get(IDLE_PROVIDER).is_none());
}

#[test]
fn reserved_names_of_b_are_refused_before_a_write() {
    // Portable: the namespace root and the workspace are built as paths.
    let ns = std::env::temp_dir().join("r").join("batonly-shared");
    let ws = ns.join(C1);
    let ok = json!({"agents": {"entries": {C1: {"workspace": ws.to_str().unwrap(),
        "model": {"primary": model_ref(&id(C1), MODEL)}}}}});
    refuse_b_owned_reserved(&ok, &ns).unwrap();
    for bad in [
        json!({"agents": {"entries": {"rh-req-ffffffffffff": {"workspace": "/home/b/ws"}}}}),
        json!({"agents": {"entries": {"rh-none": {"workspace": "/home/b/ws"}}}}),
        json!({"channels": {"a2a": {"peers": {"rh-req-ffffffffffff": {"token": "t", "url": "http://x"}}}}}),
        json!({"channels": {"a2a": {"peers": {"rh-none": {"token": "t"}}}}}),
        json!({"bindings": [{"agentId": "rh-req-ffffffffffff", "match": {"channel": "telegram"}}]}),
    ] {
        let e = refuse_b_owned_reserved(&bad, &ns).unwrap_err().to_string();
        assert!(e.contains("agent_id_reserved"), "{e}");
    }
}

/// A copy-looking entry is one whose workspace is exactly
/// `<namespace root>/<id>` as a path: a string that merely ends the same
/// way (another `batonly-shared`, a Windows path, a trailing separator, a
/// `..`) is B's, never removed as an orphan. Runs on every platform.
#[test]
fn a_copy_workspace_is_compared_as_a_path() {
    let base = std::env::temp_dir().join("oc-root");
    let ns = base.join("batonly-shared");
    let model = json!({"primary": model_ref(&id(C1), MODEL)});
    let entry = |w: String| json!({"workspace": w, "model": model});
    let ours = ns.join(C1).to_str().unwrap().to_owned();
    assert!(looks_like_batonly_copy(C1, &entry(ours.clone()), &ns));
    let elsewhere = std::env::temp_dir()
        .join("b-own")
        .join("batonly-shared")
        .join(C1);
    let sep = std::path::MAIN_SEPARATOR;
    for w in [
        elsewhere.to_str().unwrap().to_owned(),
        format!("C:\\Users\\b\\batonly-shared\\{C1}"),
        format!("/home/b/batonly-shared/{C1}"),
        format!(
            "{}{sep}..{sep}batonly-shared{sep}{C1}",
            ns.to_str().unwrap()
        ),
        ns.join("x").join(C1).to_str().unwrap().to_owned(),
    ] {
        assert!(!looks_like_batonly_copy(C1, &entry(w.clone()), &ns), "{w}");
    }
    // The right path, but another copy's or a non-copy name.
    assert!(!looks_like_batonly_copy(C2, &entry(ours), &ns));
    let spelt = ns.join("RH-REQ-0123456789AB").to_str().unwrap().to_owned();
    assert!(!looks_like_batonly_copy(
        "RH-REQ-0123456789AB",
        &entry(spelt),
        &ns
    ));
}

#[test]
fn the_remove_patch_takes_everything_of_one_copy() {
    let mut c = json!({
        "agents": {"entries": {C1: {}, C2: {}}},
        "channels": {"a2a": {"peers": {C1: {"token": "a"}, C2: {"token": "b"}}}},
        "models": {"providers": {provider_name(&id(C1)): {}, provider_name(&id(C2)): {}}},
        "bindings": [instance_binding(C1), instance_binding(C2)],
    });
    let p = remove_patch(&c, &id(C1)).unwrap();
    merge(&mut c, &p, "", &[]);
    assert!(copy_gone(&c, &id(C1)));
    assert!(!copy_gone(&c, &id(C2)));
    assert_eq!(c["bindings"], json!([instance_binding(C2)]));
    assert!(remove_patch(&c, &id(C1)).is_none());
}

// ---------------------------------------------------------------------
// The runtime over a fake gateway.

/// A gateway that applies patches to the config file and answers reads
/// from it; sessions are a list the test sets.
struct FakeGateway {
    path: PathBuf,
    sessions: Mutex<BTreeMap<String, Vec<String>>>,
    patches: Mutex<u32>,
    /// Every session reports a running turn that no abort stops.
    stuck: Mutex<bool>,
    /// `sessions.list` fails this many more times (a channel restarting).
    list_fail: Mutex<u32>,
    /// The provider sessions report (`sessionInfo.modelProvider`).
    session_provider: Mutex<Option<String>>,
    /// What `tools.effective` offers.
    effective: Mutex<Vec<String>>,
    /// While the config holds this agent's peer, its requester starts a new
    /// session at every list (a requester that keeps sending turns).
    respawn: Mutex<Option<String>>,
    /// Every `agents.delete`, in order: the agent, and whether its database
    /// file was still there when the gateway was asked (#1770: the files go
    /// only after the gateway let go of them).
    agent_deletes: Mutex<Vec<(String, bool)>>,
    /// Every agent `sessions.list` was asked about, in order.
    listed: Mutex<Vec<String>>,
    /// `agents.delete` fails (OpenClaw refuses, or no answer).
    delete_agent_fails: Mutex<bool>,
    /// `agents.delete` removes the agent and then answers as if the caller
    /// gave up waiting (Tess, 16 Dec: a 10.75 s delete the connector
    /// stopped waiting for at 10 s).
    delete_agent_cut: Mutex<bool>,
    /// The next `agents.delete` takes this long in the gateway, and its
    /// caller gives up first (the CLI's own timeout): it answers "no answer"
    /// at once while the gateway goes on deleting, as OpenClaw does.
    delete_slow: Mutex<Option<std::time::Duration>>,
    /// That deletion, still running in the gateway: another `agents.delete`
    /// of the agent waits for it (OpenClaw queues deletions of one agent).
    in_flight: Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// Whether the agent's database was still there when that slow deletion
    /// finished in the gateway (nothing removed under it).
    slow_saw_database: Arc<Mutex<Option<bool>>>,
}

impl FakeGateway {
    /// OpenClaw's database file of agent `agent` under the rig's state.
    fn database_of(&self, agent: &str) -> PathBuf {
        self.path
            .parent()
            .unwrap()
            .join("state/agents")
            .join(agent)
            .join("agent/openclaw-agent.sqlite")
    }
}

#[async_trait]
impl OpenClawControl for FakeGateway {
    async fn patch_config(&self, patch: &Value, replace: &[String]) -> Result<(), AdapterError> {
        let mut v: Value =
            serde_json::from_str(&std::fs::read_to_string(&self.path).unwrap()).unwrap();
        merge(&mut v, patch, "", replace);
        std::fs::write(&self.path, v.to_string()).unwrap();
        *self.patches.lock().unwrap() += 1;
        Ok(())
    }
    async fn chat_history(&self, key: &str, _limit: u32) -> Result<Option<Value>, AdapterError> {
        let known = self
            .sessions
            .lock()
            .unwrap()
            .values()
            .flatten()
            .any(|k| k == key);
        let running = *self.stuck.lock().unwrap();
        let provider = self.session_provider.lock().unwrap().clone();
        Ok(known.then(|| {
            let mut info = json!({"hasActiveRun": running});
            if let Some(p) = provider {
                info["modelProvider"] = json!(p);
            }
            json!({ "sessionInfo": info })
        }))
    }
    async fn delete_session(&self, agent: &str, key: &str) -> Result<Value, AdapterError> {
        if let Some(l) = self.sessions.lock().unwrap().get_mut(agent) {
            l.retain(|k| k != key);
        }
        Ok(json!({"ok": true, "deleted": true}))
    }
    async fn abort_session(
        &self,
        _agent: &str,
        _key: &str,
        _run: Option<&str>,
    ) -> Result<Value, AdapterError> {
        Ok(json!({"ok": true}))
    }
    /// Like OpenClaw's `agents.delete` without files: the entry and its
    /// bindings leave the config, its sessions are purged, its files stay.
    async fn delete_agent(&self, agent: &str) -> Result<Value, AdapterError> {
        let present = self.database_of(agent).exists();
        self.agent_deletes
            .lock()
            .unwrap()
            .push((agent.to_owned(), present));
        if *self.delete_agent_fails.lock().unwrap() {
            return Err(AdapterError::Unavailable("agents.delete failed".into()));
        }
        let slow = self.delete_slow.lock().unwrap().take();
        if let Some(d) = slow {
            let (path, db, saw) = (
                self.path.clone(),
                self.database_of(agent),
                self.slow_saw_database.clone(),
            );
            let agent = agent.to_owned();
            let task = tokio::spawn(async move {
                tokio::time::sleep(d).await;
                let mut v: Value =
                    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
                if let Some(e) = v
                    .pointer_mut("/agents/entries")
                    .and_then(Value::as_object_mut)
                {
                    e.remove(&agent);
                }
                if let Some(b) = v.get_mut("bindings").and_then(Value::as_array_mut) {
                    b.retain(|b| b.get("agentId").and_then(Value::as_str) != Some(agent.as_str()));
                }
                std::fs::write(&path, v.to_string()).unwrap();
                *saw.lock().unwrap() = Some(db.exists());
            });
            *self.in_flight.lock().unwrap() = Some(task);
            return Err(crate::runtime::openclaw::unreachable(
                "openclaw agents.delete failed: no answer in time",
            ));
        }
        let running = self.in_flight.lock().unwrap().take();
        if let Some(task) = running {
            task.await.unwrap();
        }
        let mut v: Value =
            serde_json::from_str(&std::fs::read_to_string(&self.path).unwrap()).unwrap();
        if v.pointer(&format!("/agents/entries/{agent}")).is_none() {
            return Err(AdapterError::NotFound);
        }
        if let Some(e) = v
            .pointer_mut("/agents/entries")
            .and_then(Value::as_object_mut)
        {
            e.remove(agent);
        }
        if let Some(b) = v.get_mut("bindings").and_then(Value::as_array_mut) {
            b.retain(|b| b.get("agentId").and_then(Value::as_str) != Some(agent));
        }
        std::fs::write(&self.path, v.to_string()).unwrap();
        self.sessions.lock().unwrap().remove(agent);
        if std::mem::take(&mut *self.delete_agent_cut.lock().unwrap()) {
            return Err(AdapterError::Unavailable("no answer in time".into()));
        }
        Ok(json!({"ok": true, "agentId": agent, "removedBindings": 1}))
    }
    async fn list_sessions(&self, agent: &str) -> Result<Vec<String>, AdapterError> {
        self.listed.lock().unwrap().push(agent.to_owned());
        {
            let mut f = self.list_fail.lock().unwrap();
            if *f > 0 {
                *f -= 1;
                return Err(AdapterError::Unavailable("channel restarting".into()));
            }
        }
        if self.respawn.lock().unwrap().as_deref() == Some(agent) {
            let v: Value =
                serde_json::from_str(&std::fs::read_to_string(&self.path).unwrap()).unwrap();
            if v["channels"]["a2a"]["peers"].get(agent).is_some() {
                let mut sessions = self.sessions.lock().unwrap();
                let l = sessions.entry(agent.to_owned()).or_default();
                let n = l.len();
                l.push(format!("agent:{agent}:a2a:default:direct:{agent}:turn-{n}"));
            }
        }
        Ok(self
            .sessions
            .lock()
            .unwrap()
            .get(agent)
            .cloned()
            .unwrap_or_default())
    }
    async fn tools_catalog(&self, _agent: &str) -> Result<Value, AdapterError> {
        Ok(json!({"groups": [{"tools": [{"id": "skills_read"}, {"id": "exec"}]}]}))
    }
    async fn tools_effective(&self, _key: &str) -> Result<Value, AdapterError> {
        let tools: Vec<Value> = self
            .effective
            .lock()
            .unwrap()
            .iter()
            .map(|t| json!({"id": t, "status": "available"}))
            .collect();
        Ok(json!({"toolAccess": {"tools": tools}}))
    }
    async fn live_config(&self) -> Result<Value, AdapterError> {
        Ok(serde_json::from_str(&std::fs::read_to_string(&self.path).unwrap()).unwrap())
    }
    async fn version(&self) -> Result<String, AdapterError> {
        Ok("2026.11.3".into())
    }
    async fn skills_status(&self, agent: &str) -> Result<Value, AdapterError> {
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&self.path).unwrap()).unwrap();
        let ws = v["agents"]["entries"][agent]["workspace"]
            .as_str()
            .unwrap_or("/x");
        let names = v["agents"]["entries"][agent]["skills"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let skills: Vec<Value> = names
            .iter()
            .map(|n| {
                let n = n.as_str().unwrap();
                json!({"name": n, "filePath": format!("{ws}/skills/{n}/SKILL.md")})
            })
            .collect();
        Ok(json!({"skills": skills}))
    }
}

#[derive(Default)]
struct FakeProxies {
    /// Profiles added so far (each `add`).
    adds: Mutex<u32>,
    /// A payer no proxy serves.
    unserved: Mutex<Option<Payer>>,
    /// Every `add` fails (a proxy that refuses the profile).
    fail_add: Mutex<bool>,
    /// Every `set_enabled` fails.
    fail_enable: Mutex<bool>,
    /// Every `remove` fails.
    fail_remove: Mutex<bool>,
    /// Added to both proxies' ports (a restart: the Mode 1 proxy binds a
    /// new port).
    port_shift: Mutex<u16>,
    profiles: Mutex<BTreeMap<String, (Payer, String)>>,
    /// Profiles served now (added disabled, as the proxy adds them).
    enabled: Mutex<std::collections::BTreeSet<String>>,
}

#[async_trait]
impl CopyProxies for FakeProxies {
    fn target(&self, payer: Payer) -> Option<ProxyTarget> {
        if *self.unserved.lock().unwrap() == Some(payer) {
            return None;
        }
        Some(ProxyTarget {
            port: *self.port_shift.lock().unwrap()
                + match payer {
                    Payer::Provider => 18_901,
                    Payer::Requester => 18_902,
                },
            model: MODEL.into(),
        })
    }
    fn add(
        &self,
        id: &InstanceId,
        payer: Payer,
        token: &batonly_proxy::Secret,
        probe: &batonly_proxy::Secret,
    ) -> Result<(), String> {
        assert!(batonly_proxy::secret::is_probe_secret(probe.expose()));
        if *self.fail_add.lock().unwrap() {
            return Err("refused".into());
        }
        let mut p = self.profiles.lock().unwrap();
        if p.contains_key(id.as_str()) {
            return Err("duplicate".into());
        }
        *self.adds.lock().unwrap() += 1;
        p.insert(id.as_str().to_owned(), (payer, token.expose().to_owned()));
        Ok(())
    }
    fn set_enabled(&self, id: &InstanceId, enabled: bool) -> Result<(), String> {
        if *self.fail_enable.lock().unwrap() {
            return Err("refused".into());
        }
        if self.profiles.lock().unwrap().contains_key(id.as_str()) {
            let mut e = self.enabled.lock().unwrap();
            if enabled {
                e.insert(id.as_str().to_owned());
            } else {
                e.remove(id.as_str());
            }
        }
        Ok(())
    }
    async fn remove(&self, id: &InstanceId) -> Result<(), String> {
        if *self.fail_remove.lock().unwrap() {
            return Err("refused".into());
        }
        self.profiles.lock().unwrap().remove(id.as_str());
        self.enabled.lock().unwrap().remove(id.as_str());
        Ok(())
    }
}

struct RtRig {
    _dir: tempfile::TempDir,
    root: PathBuf,
    gw: Arc<FakeGateway>,
    proxies: Arc<FakeProxies>,
    rt: OpenClawInstances,
    cfg: InstancesConfig,
}

fn approve(connector: &Path, skills: &[(&str, &str)]) -> Vec<SharedSkill> {
    for (name, body) in skills {
        let d = crate::shared_skills::source_dir(connector, "shared")
            .unwrap()
            .join(name);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("SKILL.md"),
            format!("---\nname: {name}\ndescription: test skill {name}\n---\n{body}\n"),
        )
        .unwrap();
    }
    let mut out = Vec::new();
    assert!(
        crate::shared_skills::cli_approve(
            connector,
            "shared",
            true,
            &mut std::io::empty(),
            &mut out
        )
        .unwrap()
    );
    crate::shared_skills::approved(connector, "shared")
        .unwrap()
        .skills
}

fn pins(skills: &[SharedSkill]) -> CarriedSkills {
    CarriedSkills::new(
        skills
            .iter()
            .map(|s| SkillPin {
                name: s.name.clone(),
                sha256: s.sha256.trim_start_matches("sha256:").to_owned(),
            })
            .collect(),
    )
}

impl RtRig {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(root.join("ws-main")).unwrap();
        std::fs::create_dir_all(root.join("connector")).unwrap();
        std::fs::create_dir_all(root.join("state/agents")).unwrap();
        // OpenClaw's temp directory, private as OpenClaw makes it.
        std::fs::create_dir_all(root.join("oc-tmp")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(root.join("oc-tmp"), std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }
        let ws = ensure_workspace(&root, "shared").unwrap();
        let mut config = base(&root);
        let (p, r) = patch_with_slots(
            &config,
            "shared",
            ws.to_str().unwrap(),
            &BTreeMap::new(),
            None,
            None,
            &[],
        )
        .unwrap();
        merge(&mut config, &p, "", &r);
        let path = root.join("openclaw.json");
        std::fs::write(&path, config.to_string()).unwrap();
        let gw = Arc::new(FakeGateway {
            path: path.clone(),
            sessions: Mutex::default(),
            patches: Mutex::default(),
            stuck: Mutex::default(),
            list_fail: Mutex::default(),
            session_provider: Mutex::default(),
            effective: Mutex::default(),
            respawn: Mutex::default(),
            agent_deletes: Mutex::default(),
            listed: Mutex::default(),
            delete_agent_fails: Mutex::default(),
            delete_agent_cut: Mutex::default(),
            delete_slow: Mutex::default(),
            in_flight: Mutex::default(),
            slow_saw_database: Arc::default(),
        });
        let proxies = Arc::new(FakeProxies::default());
        let cfg = InstancesConfig {
            purge_wait: std::time::Duration::from_millis(200),
            stop_poll: std::time::Duration::from_millis(10),
            archive_cache: ArchiveCache::At(root.join("oc-tmp").join(ARCHIVE_CACHE_DIR)),
            ..InstancesConfig::new(
                "shared",
                path,
                root.clone(),
                root.join("state"),
                root.join("connector"),
            )
        };
        let rt = OpenClawInstances::new(cfg.clone(), gw.clone(), proxies.clone(), Arc::default())
            .unwrap();
        Self {
            _dir: dir,
            root,
            gw,
            proxies,
            rt,
            cfg,
        }
    }

    /// The runtime of a connector started again over the same files.
    fn restarted(&self) -> OpenClawInstances {
        OpenClawInstances::new(
            self.cfg.clone(),
            self.gw.clone(),
            self.proxies.clone(),
            Arc::default(),
        )
        .unwrap()
    }

    fn spec(&self, c: &str, payer: Payer, skills: CarriedSkills) -> InstanceSpec {
        let dir = self.rt.workspace(&id(c));
        std::fs::create_dir_all(&dir).unwrap();
        InstanceSpec {
            instance_id: id(c),
            agent_id: "shared".into(),
            dir,
            payer,
            skills,
        }
    }

    fn config(&self) -> Value {
        serde_json::from_str(&std::fs::read_to_string(&self.gw.path).unwrap()).unwrap()
    }
}

#[cfg(unix)]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn the_runtime_builds_checks_and_purges_copies() {
    let r = RtRig::new();
    let skills = approve(
        &r.root.join("connector"),
        &[("alpha", "A text"), ("beta", "B text")],
    );
    // Per-grant sets: C1 carries both, C2 only beta (§ 2.4).
    let s1 = r.spec(C1, Payer::Requester, pins(&skills));
    let s2 = r.spec(C2, Payer::Provider, pins(&skills[1..]));
    let rec1 = r.rt.create(&s1).await.unwrap();
    let rec2 = r.rt.create(&s2).await.unwrap();
    r.rt.verify(&rec1, &s1).await.unwrap();
    r.rt.verify(&rec2, &s2).await.unwrap();
    let c = r.config();
    assert_eq!(
        c["agents"]["entries"][C1]["skills"],
        json!(["alpha", "beta"])
    );
    assert_eq!(c["agents"]["entries"][C2]["skills"], json!(["beta"]));
    assert!(
        r.rt.workspace(&id(C2))
            .join("skills/beta/SKILL.md")
            .is_file()
    );
    assert!(!r.rt.workspace(&id(C2)).join("skills/alpha").exists());
    // Each payer's own proxy (Q3: B-paid through the Mode 1 proxy).
    assert_eq!(
        c["models"]["providers"][provider_name(&id(C1))]["baseUrl"],
        "http://127.0.0.1:18902/v1"
    );
    assert_eq!(
        c["models"]["providers"][provider_name(&id(C2))]["baseUrl"],
        "http://127.0.0.1:18901/v1"
    );
    {
        let p = r.proxies.profiles.lock().unwrap();
        assert_eq!(p[C1].0, Payer::Requester);
        assert_eq!(p[C2].0, Payer::Provider);
        assert_eq!(
            c["models"]["providers"][provider_name(&id(C1))]["apiKey"],
            json!(p[C1].1)
        );
        assert_ne!(p[C1].1, p[C2].1);
        // Each copy its own probe secret.
        let (q1, q2) = (
            r.rt.probe_secret(&id(C1)).unwrap(),
            r.rt.probe_secret(&id(C2)).unwrap(),
        );
        assert_ne!(q1.expose(), q2.expose());
    }
    // No token in a record (§ 10.2), and a re-run converges.
    crate::instances::runtime::check_no_token_in_record(&r.rt, &s1)
        .await
        .unwrap();
    assert!(copy_gone(&r.config(), &id(C1)), "the contract purged it");
    let rec1 = r.rt.create(&s1).await.unwrap();
    // Tokens.
    let tok = RuntimeToken::mint();
    r.rt.add_token(&rec1, &tok).await.unwrap();
    assert_eq!(r.rt.task_token(&id(C1)).as_deref(), Some(tok.expose()));
    assert!(!rec1.holds_token(&tok));
    r.rt.add_token(&rec2, &RuntimeToken::mint()).await.unwrap();
    // The whole config passes the adapter's check with the copies.
    let ws = r.root.join("batonly-shared/shared");
    verify_with_instances(
        &std::fs::read_to_string(&r.gw.path).unwrap(),
        Some(&r.root),
        "shared",
        ws.to_str().unwrap(),
        &BTreeMap::new(),
        None,
        None,
        HeartbeatEra::Runner,
        &[],
        Some((&r.rt.template(), &r.root.join("state"))),
        crate::lockdown::GlobalToolsProfile::Refused,
        None,
    )
    .unwrap();
    // Suspend (the token removed) disables the copy's proxy profile (§ 5.3):
    // the connector had enabled it for a task.
    r.proxies.set_enabled(&id(C1), true).unwrap();
    assert!(r.proxies.enabled.lock().unwrap().contains(C1));
    // Remove by ID alone (a bare record).
    r.rt.remove_token(&RuntimeRecord::bare(id(C1)))
        .await
        .unwrap();
    assert!(
        !r.proxies.enabled.lock().unwrap().contains(C1),
        "a suspended copy's profile still serves"
    );
    assert!(
        r.proxies.profiles.lock().unwrap().contains_key(C1),
        "kept for a reattach"
    );
    assert!(r.rt.task_token(&id(C1)).is_none());
    r.rt.remove_token(&RuntimeRecord::bare(id(C1)))
        .await
        .unwrap();
    // Measure and export.
    let agent_dir = r.rt.agent_dir(&id(C1));
    std::fs::create_dir_all(agent_dir.join("sessions")).unwrap();
    std::fs::write(agent_dir.join("sessions/s.jsonl"), "transcript").unwrap();
    assert!(r.rt.measure(&rec1).await.unwrap() > 10);
    let out = tempfile::tempdir().unwrap();
    assert!(r.rt.export(&rec1, out.path()).await.unwrap() > 0);
    assert!(out.path().join("sessions/s.jsonl").is_file());
    assert!(out.path().join("workspace/skills/alpha/SKILL.md").is_file());
    // The namespace lists both; purge one (sessions deleted until none).
    r.gw.sessions.lock().unwrap().insert(
        C1.to_owned(),
        vec![
            instance_session_key(&id(C1), "c1"),
            instance_session_key(&id(C1), "c2"),
        ],
    );
    let ns: Vec<String> =
        r.rt.list_namespace()
            .await
            .unwrap()
            .into_iter()
            .map(|e| e.instance_id.to_string())
            .collect();
    assert_eq!(ns, [C1, C2]);
    r.rt.purge(&RuntimeRecord::bare(id(C1))).await.unwrap();
    assert!(
        r.gw.sessions
            .lock()
            .unwrap()
            .get(C1)
            .is_none_or(Vec::is_empty)
    );
    assert!(copy_gone(&r.config(), &id(C1)));
    assert!(!agent_dir.exists(), "OpenClaw's per-agent dir is deleted");
    assert!(
        !r.proxies.profiles.lock().unwrap().contains_key(C1),
        "a purged copy's profile is dropped"
    );
    assert!(!copy_gone(&r.config(), &id(C2)));
    // The rest still checks.
    r.rt.verify(&rec2, &s2).await.unwrap();
    // Purged again: nothing to do.
    r.rt.purge(&RuntimeRecord::bare(id(C1))).await.unwrap();
}

/// A session that never stops fails the purge, and the copy is not removed
/// half-way: the sweep retries.
#[cfg(unix)]
#[tokio::test]
async fn a_purge_with_sessions_left_fails_and_keeps_the_copy() {
    let r = RtRig::new();
    let s = r.spec(C1, Payer::Requester, CarriedSkills::default());
    r.rt.create(&s).await.unwrap();
    r.gw.sessions
        .lock()
        .unwrap()
        .insert(C1.to_owned(), vec![instance_session_key(&id(C1), "c")]);
    *r.gw.stuck.lock().unwrap() = true;
    // A session that doesn't stop: abort_sessions never says none is alive.
    let err =
        r.rt.abort_sessions(&RuntimeRecord::bare(id(C1)))
            .await
            .unwrap_err();
    assert_eq!(err.detail_code(), "sessions_alive");
    let err = r.rt.purge(&RuntimeRecord::bare(id(C1))).await.unwrap_err();
    assert_eq!(err.detail_code(), "sessions_left");
    assert!(!copy_gone(&r.config(), &id(C1)));
    *r.gw.stuck.lock().unwrap() = false;
    r.rt.abort_sessions(&RuntimeRecord::bare(id(C1)))
        .await
        .unwrap();
    r.rt.purge(&RuntimeRecord::bare(id(C1))).await.unwrap();
    assert!(copy_gone(&r.config(), &id(C1)));
}

/// A skill pinned at another hash is refused (`skill_copy_failed`), and
/// Q5: a narrowed set removes the skill from the copy.
#[cfg(unix)]
#[tokio::test]
async fn skills_are_hash_checked_and_narrowing_removes() {
    let r = RtRig::new();
    let skills = approve(&r.root.join("connector"), &[("alpha", "A"), ("beta", "B")]);
    let mut bad = pins(&skills);
    bad.skills[0].sha256 = "0".repeat(64);
    let e =
        r.rt.create(&r.spec(C1, Payer::Requester, bad))
            .await
            .unwrap_err();
    assert_eq!(
        e,
        RuntimeError::SkillCopy {
            skill: "alpha".into()
        }
    );
    let rec =
        r.rt.create(&r.spec(C1, Payer::Requester, pins(&skills)))
            .await
            .unwrap();
    let narrowed = r.spec(C1, Payer::Requester, pins(&skills[1..]));
    r.rt.create(&narrowed).await.unwrap();
    r.rt.verify(&rec, &narrowed).await.unwrap();
    assert!(!r.rt.workspace(&id(C1)).join("skills/alpha").exists());
    assert_eq!(
        r.config()["agents"]["entries"][C1]["skills"],
        json!(["beta"])
    );
}

/// A B-owned agent with a reserved name stops every copy write.
#[cfg(unix)]
#[tokio::test]
async fn a_b_owned_reserved_agent_stops_the_write() {
    let r = RtRig::new();
    let mut c = r.config();
    c["agents"]["entries"]["rh-req-ffffffffffff"] = json!({"workspace": "/home/b/mine"});
    std::fs::write(&r.gw.path, c.to_string()).unwrap();
    let e =
        r.rt.create(&r.spec(C1, Payer::Requester, CarriedSkills::default()))
            .await
            .unwrap_err();
    assert!(matches!(e, RuntimeError::Write { .. }), "{e:?}");
    assert_eq!(*r.gw.patches.lock().unwrap(), 0, "nothing written");
}

/// A payer switch moves the token between proxies and keeps it.
#[cfg(unix)]
#[tokio::test]
async fn a_payer_switch_keeps_the_token() {
    let r = RtRig::new();
    let s = r.spec(C1, Payer::Requester, CarriedSkills::default());
    let rec = r.rt.create(&s).await.unwrap();
    let before = r.proxies.profiles.lock().unwrap()[C1].1.clone();
    let to_b = r.spec(C1, Payer::Provider, CarriedSkills::default());
    r.rt.switch_payer(&to_b).await.unwrap();
    let after = r.proxies.profiles.lock().unwrap()[C1].clone();
    assert_eq!(
        (after.0, after.1.as_str()),
        (Payer::Provider, before.as_str())
    );
    assert_eq!(
        r.config()["models"]["providers"][provider_name(&id(C1))]["baseUrl"],
        "http://127.0.0.1:18901/v1"
    );
    r.rt.verify(&rec, &to_b).await.unwrap();
}

/// The copies' own check refuses a catch-all or a foreign peer's binding to
/// a copy by itself (the Phase 1 binding check under it refuses them too:
/// two layers).
#[cfg(unix)]
#[test]
fn the_copy_check_alone_refuses_other_bindings_to_a_copy() {
    let r = Rig::new();
    check_instances(&r.config, &r.t, None, HeartbeatEra::Runner, false).unwrap();
    // Each in place of the copy's own binding, so neither the duplicate
    // nor the missing-binding rule is what refuses it.
    for (copy, extra) in [
        (
            C1,
            json!({"agentId": C1, "match": {"channel": "a2a", "accountId": "*"}}),
        ),
        (
            C1,
            json!({"agentId": C1, "match": {"channel": "a2a", "accountId": "*",
               "peer": {"kind": "direct", "id": "bt-someone"}}}),
        ),
        (
            C2,
            json!({"agentId": "main", "match": {"channel": "a2a", "accountId": "*",
               "peer": {"kind": "direct", "id": C2}}}),
        ),
    ] {
        let mut c = r.config.clone();
        for b in c["bindings"].as_array_mut().unwrap() {
            if *b == instance_binding(copy) {
                *b = extra.clone();
            }
        }
        let e = check_instances(&c, &r.t, None, HeartbeatEra::Runner, false).unwrap_err();
        assert!(
            e.to_string().contains("other than as a copy's one binding"),
            "{extra}: {e}"
        );
    }
}

/// § 4.9: the OpenClaw quarantine is buildable as the manager's namespace
/// and lies outside `batonly-shared/`, so it is never an agent's workspace.
#[cfg(unix)]
#[test]
fn the_orphan_quarantine_is_beside_the_copies() {
    let r = RtRig::new();
    let ns = r.rt.namespace().unwrap();
    assert_eq!(ns.root(), r.root.join("batonly-shared"));
    assert_eq!(ns.orphans_root(), r.root.join(ORPHANS_DIR));
    assert!(!ns.orphans_root().starts_with(ns.root()));
    // Any agent's workspace is `batonly-shared/<id>`; none is under it.
    for agent in ["orphans", "batonly-shared-orphans", C1, "shared"] {
        assert!(
            !r.root
                .join("batonly-shared")
                .join(agent)
                .starts_with(ns.orphans_root())
        );
    }
    assert_eq!(ns.dir_for(&id(C1)), r.rt.workspace(&id(C1)));
}

/// The sweep's abandoned-create arm calls `purge` before any token removal:
/// purge alone takes the peer token (first, so no new turn starts), then
/// the entry, binding and provider, and the proxy profile with them.
#[cfg(unix)]
#[tokio::test]
async fn purge_alone_removes_the_peer_token() {
    let r = RtRig::new();
    let s = r.spec(C1, Payer::Requester, CarriedSkills::default());
    let rec = r.rt.create(&s).await.unwrap();
    r.rt.add_token(&rec, &RuntimeToken::mint()).await.unwrap();
    assert!(r.rt.task_token(&id(C1)).is_some());
    let patches = *r.gw.patches.lock().unwrap();
    r.rt.purge(&RuntimeRecord::bare(id(C1))).await.unwrap();
    // The peer token first (one patch), then entry, binding and provider
    // (one patch).
    assert_eq!(*r.gw.patches.lock().unwrap(), patches + 2);
    assert!(r.rt.task_token(&id(C1)).is_none(), "the peer token is gone");
    let c = r.config();
    assert!(c["channels"]["a2a"]["peers"].get(C1).is_none());
    assert!(copy_gone(&c, &id(C1)));
    assert!(!r.proxies.profiles.lock().unwrap().contains_key(C1));
}

/// § 4.8: a turn from a peer without its binding lands in `rh-none`; its
/// sessions and per-agent directory go at every purge (and the start
/// sweep), so nothing a requester sent stays in the dead end.
#[cfg(unix)]
#[tokio::test]
async fn a_purge_clears_the_dead_end() {
    let r = RtRig::new();
    let s = r.spec(C1, Payer::Requester, CarriedSkills::default());
    r.rt.create(&s).await.unwrap();
    r.gw.sessions.lock().unwrap().insert(
        NONE_AGENT.to_owned(),
        vec![format!("agent:{NONE_AGENT}:a2a:default:direct:bt-x:c")],
    );
    let dead = r.root.join("state/agents").join(NONE_AGENT).join("agent");
    std::fs::create_dir_all(&dead).unwrap();
    std::fs::write(
        dead.join("openclaw-agent.sqlite"),
        "a requester's stray turn",
    )
    .unwrap();
    let transcript = r
        .root
        .join("state/agents")
        .join(NONE_AGENT)
        .join("sessions");
    std::fs::create_dir_all(&transcript).unwrap();
    std::fs::write(transcript.join("c.jsonl"), "a requester's stray turn").unwrap();
    r.rt.purge(&RuntimeRecord::bare(id(C1))).await.unwrap();
    assert_eq!(
        r.gw.sessions.lock().unwrap()[NONE_AGENT],
        Vec::<String>::new()
    );
    // Everything but the database the gateway holds (#1770).
    assert!(!transcript.exists());
    assert!(dead.join("openclaw-agent.sqlite").exists());
    // And on its own, for the start sweep.
    std::fs::create_dir_all(&transcript).unwrap();
    std::fs::write(transcript.join("d.jsonl"), "another stray turn").unwrap();
    r.rt.sweep_dead_end().await.unwrap();
    assert!(!transcript.exists());
    assert!(dead.join("openclaw-agent.sqlite").exists());
    // A dead end with nothing held goes whole.
    std::fs::remove_file(dead.join("openclaw-agent.sqlite")).unwrap();
    std::fs::write(dead.join("models.json"), "{}").unwrap();
    r.rt.sweep_dead_end().await.unwrap();
    assert!(!r.root.join("state/agents").join(NONE_AGENT).exists());
}

/// #1770: a database deleted under a live gateway makes OpenClaw on Linux
/// kill the whole gateway, B's own agents with it, and CI cannot show that
/// kill. So the order is checked: the copy's database is still there when
/// the gateway is asked to let go of the copy (`agents.delete`, without
/// files), and gone after; it asks once.
#[cfg(unix)]
#[tokio::test]
async fn a_purge_lets_the_gateway_go_of_the_copy_before_its_files() {
    let r = RtRig::new();
    let s = r.spec(C1, Payer::Requester, CarriedSkills::default());
    r.rt.create(&s).await.unwrap();
    let db = r.gw.database_of(C1);
    std::fs::create_dir_all(db.parent().unwrap()).unwrap();
    for f in ["", "-wal", "-shm"] {
        std::fs::write(format!("{}{f}", db.display()), "a requester's text").unwrap();
    }
    r.rt.purge(&RuntimeRecord::bare(id(C1))).await.unwrap();
    assert_eq!(
        *r.gw.agent_deletes.lock().unwrap(),
        vec![(C1.to_owned(), true)],
        "agents.delete came first, with the files still there"
    );
    assert!(!r.root.join("state/agents").join(C1).exists());
    assert!(copy_gone(&r.config(), &id(C1)));
}

/// A copy the config no longer names (an earlier purge took it out of the
/// gateway, then stopped short of its files): no `sessions.list` (which
/// could open its database again), but `agents.delete` is asked again, since
/// an entry gone is no sign the gateway let go; "not found" means done, and
/// its files go.
#[cfg(unix)]
#[tokio::test]
async fn a_copy_already_out_of_the_gateway_is_not_listed_again() {
    let r = RtRig::new();
    let s = r.spec(C1, Payer::Requester, CarriedSkills::default());
    r.rt.create(&s).await.unwrap();
    r.gw.delete_agent(C1).await.unwrap();
    r.gw.agent_deletes.lock().unwrap().clear();
    let db = r.gw.database_of(C1);
    std::fs::create_dir_all(db.parent().unwrap()).unwrap();
    std::fs::write(&db, "a requester's text").unwrap();
    r.gw.listed.lock().unwrap().clear();
    r.rt.purge(&RuntimeRecord::bare(id(C1))).await.unwrap();
    assert_eq!(
        *r.gw.agent_deletes.lock().unwrap(),
        vec![(C1.to_owned(), true)]
    );
    assert!(!r.gw.listed.lock().unwrap().iter().any(|a| a == C1));
    assert!(!r.root.join("state/agents").join(C1).exists());
}

/// `agents.delete` failing stops the purge before any file of the copy
/// goes: the gateway may still hold its database.
#[cfg(unix)]
#[tokio::test]
async fn a_failed_agents_delete_leaves_the_copys_files() {
    let r = RtRig::new();
    let s = r.spec(C1, Payer::Requester, CarriedSkills::default());
    r.rt.create(&s).await.unwrap();
    let db = r.gw.database_of(C1);
    std::fs::create_dir_all(db.parent().unwrap()).unwrap();
    std::fs::write(&db, "a requester's text").unwrap();
    *r.gw.delete_agent_fails.lock().unwrap() = true;
    let e = r.rt.purge(&RuntimeRecord::bare(id(C1))).await.unwrap_err();
    assert_eq!(e.detail_code(), "agents_delete", "{e}");
    assert!(
        db.exists(),
        "nothing deleted under a gateway that may hold it"
    );
    // Asked again, it goes.
    *r.gw.delete_agent_fails.lock().unwrap() = false;
    r.rt.purge(&RuntimeRecord::bare(id(C1))).await.unwrap();
    assert!(!r.root.join("state/agents").join(C1).exists());
}

/// A purge whose `agents.delete` the CLI gave up on while the gateway went on
/// deleting (Tess, 16 Dec: an 11 s deletion, cut at the CLI's 10 s): the
/// purge fails before any file goes, and its retry is queued behind the
/// deletion still running, then answered "not found" with the entry gone,
/// which is done. The database was still there when the slow deletion
/// finished, so nothing was removed under it, and the copy goes whole.
#[cfg(unix)]
#[tokio::test]
async fn a_retry_overlapping_a_slow_agents_delete_waits_for_it() {
    let r = RtRig::new();
    let s = r.spec(C1, Payer::Requester, CarriedSkills::default());
    r.rt.create(&s).await.unwrap();
    let db = r.gw.database_of(C1);
    std::fs::create_dir_all(db.parent().unwrap()).unwrap();
    std::fs::write(&db, "a requester's text").unwrap();
    *r.gw.delete_slow.lock().unwrap() = Some(std::time::Duration::from_millis(300));
    let e = r.rt.purge(&RuntimeRecord::bare(id(C1))).await.unwrap_err();
    assert_eq!(e.detail_code(), "gateway_unreachable", "{e}");
    assert!(
        db.exists(),
        "nothing deleted while the gateway may still hold it"
    );
    // The retry comes while the gateway is still deleting.
    assert!(r.gw.in_flight.lock().unwrap().is_some());
    r.rt.purge(&RuntimeRecord::bare(id(C1))).await.unwrap();
    assert_eq!(
        *r.gw.slow_saw_database.lock().unwrap(),
        Some(true),
        "the database was there until the gateway's deletion finished"
    );
    assert_eq!(r.gw.agent_deletes.lock().unwrap().len(), 2);
    assert!(!r.root.join("state/agents").join(C1).exists());
    assert!(copy_gone(&r.config(), &id(C1)));
}

/// The dead end stays configured while copies are served, so the gateway
/// holds its database: the sweep never removes a database file of an agent
/// the config names, only the rest.
#[cfg(unix)]
#[tokio::test]
async fn the_dead_end_sweep_never_removes_a_held_database() {
    let r = RtRig::new();
    let s = r.spec(C1, Payer::Requester, CarriedSkills::default());
    r.rt.create(&s).await.unwrap();
    assert!(
        r.config()
            .pointer(&format!("/agents/entries/{NONE_AGENT}"))
            .is_some()
    );
    let db = r.gw.database_of(NONE_AGENT);
    std::fs::create_dir_all(db.parent().unwrap()).unwrap();
    let files: Vec<PathBuf> = ["", "-wal", "-shm", "-journal"]
        .iter()
        .map(|f| PathBuf::from(format!("{}{f}", db.display())))
        .collect();
    for f in &files {
        std::fs::write(f, "held").unwrap();
    }
    let other = db.parent().unwrap().join("auth-profiles.json");
    std::fs::write(&other, "{}").unwrap();
    r.rt.sweep_dead_end().await.unwrap();
    for f in &files {
        assert!(f.exists(), "{}", f.display());
    }
    assert!(!other.exists());
    assert!(r.gw.agent_deletes.lock().unwrap().is_empty());
}

#[test]
fn database_files_are_told_apart() {
    for n in [
        "openclaw-agent.sqlite",
        "openclaw-agent.sqlite-wal",
        "openclaw-agent.sqlite-shm",
        "openclaw-agent.sqlite-journal",
        "auth.db",
        "auth.db-wal",
    ] {
        assert!(is_database_file(std::ffi::OsStr::new(n)), "{n}");
    }
    for n in ["c.jsonl", "models.json", "sqlite", "x.sqlite.bak", "-wal"] {
        assert!(!is_database_file(std::ffi::OsStr::new(n)), "{n}");
    }
}

/// The connector's records held exactly `ids` (a row in any state).
fn known(rt: &OpenClawInstances, ids: &[&str]) {
    let ids: BTreeSet<String> = ids.iter().map(|s| (*s).to_owned()).collect();
    rt.set_records(Arc::new(move |i: &InstanceId| ids.contains(i.as_str())));
}

/// § 4.9 step 5: an `rh-req-*` thing not shaped as a copy is B's; the
/// sweep's orphan removal refuses it and changes nothing.
#[cfg(unix)]
#[tokio::test]
async fn an_orphan_removal_never_takes_a_b_owned_lookalike() {
    let r = RtRig::new();
    let lookalike = "rh-req-ffffffffffff";
    let mut c = r.config();
    c["agents"]["entries"][lookalike] = json!({"workspace": "/home/b/mine",
        "model": {"primary": format!("batonly-proxy-ffffffffffff/{MODEL}")}});
    std::fs::write(&r.gw.path, c.to_string()).unwrap();
    let before = r.config();
    // Not in the records: left alone whatever its shape (B5I-01).
    let e = r.rt.remove_orphan(&id(lookalike)).await.unwrap_err();
    assert_eq!(e.detail_code(), "unknown_copy");
    known(&r.rt, &[lookalike, C1]);
    let e = r.rt.remove_orphan(&id(lookalike)).await.unwrap_err();
    assert_eq!(e.detail_code(), "not_batonly_copy");
    assert_eq!(r.config(), before, "nothing written");
    // One shaped as the connector writes it is removed.
    let mut c = r.config();
    c["agents"]["entries"]
        .as_object_mut()
        .unwrap()
        .remove(lookalike);
    std::fs::write(&r.gw.path, c.to_string()).unwrap();
    let s = r.spec(C1, Payer::Requester, CarriedSkills::default());
    r.rt.create(&s).await.unwrap();
    r.rt.remove_orphan(&id(C1)).await.unwrap();
    assert!(copy_gone(&r.config(), &id(C1)));
}

/// A create whose write doesn't pass its check is taken out of the config
/// again, and no proxy profile is left for it (the config is written
/// first, the profile after).
#[cfg(unix)]
#[tokio::test]
async fn a_create_that_fails_its_check_is_rolled_back() {
    let r = RtRig::new();
    // An orphan shaped as a copy passes the pre-write refusal, but the
    // exact check after the write refuses a copy the template lacks.
    let orphan = "rh-req-ffffffffffff";
    let ows = r.root.join("batonly-shared").join(orphan);
    let mut c = r.config();
    c["agents"]["entries"][orphan] = json!({"workspace": ows.to_str().unwrap(),
        "model": {"primary": format!("batonly-proxy-ffffffffffff/{MODEL}")}});
    std::fs::write(&r.gw.path, c.to_string()).unwrap();
    let s = r.spec(C1, Payer::Requester, CarriedSkills::default());
    let e = r.rt.create(&s).await.unwrap_err();
    assert!(matches!(e, RuntimeError::Verify { .. }), "{e:?}");
    assert!(copy_gone(&r.config(), &id(C1)), "rolled back");
    assert!(
        !r.proxies.profiles.lock().unwrap().contains_key(C1),
        "no profile"
    );
    // A token that fails its check is dropped again too.
    let mut c = r.config();
    c["agents"]["entries"]
        .as_object_mut()
        .unwrap()
        .remove(orphan);
    std::fs::write(&r.gw.path, c.to_string()).unwrap();
    let rec = r.rt.create(&s).await.unwrap();
    let mut c = r.config();
    c["agents"]["entries"][orphan] = json!({"workspace": ows.to_str().unwrap(),
        "model": {"primary": format!("batonly-proxy-ffffffffffff/{MODEL}")}});
    std::fs::write(&r.gw.path, c.to_string()).unwrap();
    assert!(r.rt.add_token(&rec, &RuntimeToken::mint()).await.is_err());
    assert!(r.rt.task_token(&id(C1)).is_none(), "the peer was dropped");
}

/// A re-run of create keeps the copy's profile token (§ 5.3: minted at
/// creation), and verify compares against what the spec asks for.
#[cfg(unix)]
#[tokio::test]
async fn a_create_rerun_keeps_the_token_and_verify_follows_the_spec() {
    let r = RtRig::new();
    let skills = approve(&r.root.join("connector"), &[("alpha", "A")]);
    let s = r.spec(C1, Payer::Requester, pins(&skills));
    let rec = r.rt.create(&s).await.unwrap();
    let tok = r.proxies.profiles.lock().unwrap()[C1].1.clone();
    r.rt.create(&s).await.unwrap();
    assert_eq!(r.proxies.profiles.lock().unwrap()[C1].1, tok);
    r.rt.verify(&rec, &s).await.unwrap();
    // A spec the copy wasn't built for: refused.
    let other = r.spec(C1, Payer::Requester, CarriedSkills::default());
    assert!(matches!(
        r.rt.verify(&rec, &other).await,
        Err(RuntimeError::Verify { .. })
    ));
    let payer = r.spec(C1, Payer::Provider, pins(&skills));
    assert!(r.rt.verify(&rec, &payer).await.is_err());
}

/// A requester whose peer keeps starting turns can't block its purge: the
/// peer token goes first, then the sessions until none is left.
#[cfg(unix)]
#[tokio::test]
async fn a_requester_starting_turns_cannot_stop_the_purge() {
    let r = RtRig::new();
    let s = r.spec(C1, Payer::Requester, CarriedSkills::default());
    let rec = r.rt.create(&s).await.unwrap();
    r.rt.add_token(&rec, &RuntimeToken::mint()).await.unwrap();
    *r.gw.respawn.lock().unwrap() = Some(C1.to_owned());
    r.rt.purge(&RuntimeRecord::bare(id(C1))).await.unwrap();
    assert!(copy_gone(&r.config(), &id(C1)));
    // The peer went first: the requester never got a session in.
    let left =
        r.gw.sessions
            .lock()
            .unwrap()
            .get(C1)
            .cloned()
            .unwrap_or_default();
    assert_eq!(left, Vec::<String>::new());
}

/// A create re-run whose write fails its check for a reason that has
/// nothing to do with the copy (here an unrecorded copy-shaped entry) puts
/// the copy back as it was: never removed, the old entry and token kept.
#[cfg(unix)]
#[tokio::test]
async fn a_failed_rerun_leaves_the_existing_copy_intact() {
    let r = RtRig::new();
    let skills = approve(&r.root.join("connector"), &[("alpha", "A"), ("beta", "B")]);
    let s = r.spec(C1, Payer::Requester, pins(&skills));
    let rec = r.rt.create(&s).await.unwrap();
    r.rt.add_token(&rec, &RuntimeToken::mint()).await.unwrap();
    let before = r.config();
    let orphan = "rh-req-ffffffffffff";
    let mut c = r.config();
    c["agents"]["entries"][orphan] = json!({
        "workspace": r.root.join("batonly-shared").join(orphan).to_str().unwrap(),
        "model": {"primary": format!("batonly-proxy-ffffffffffff/{MODEL}")}});
    std::fs::write(&r.gw.path, c.to_string()).unwrap();
    // A narrowed set rewrites the entry; the write fails its check.
    let narrowed = r.spec(C1, Payer::Requester, pins(&skills[1..]));
    assert!(r.rt.create(&narrowed).await.is_err());
    let after = r.config();
    assert_eq!(
        after["agents"]["entries"][C1],
        before["agents"]["entries"][C1]
    );
    assert_eq!(
        after["channels"]["a2a"]["peers"][C1],
        before["channels"]["a2a"]["peers"][C1]
    );
    let p = provider_name(&id(C1));
    assert_eq!(
        after["models"]["providers"][&p],
        before["models"]["providers"][&p]
    );
    assert_eq!(after["bindings"], before["bindings"]);
}

#[test]
fn the_inverse_patch_restores_only_what_the_patch_touched() {
    let before = json!({"a": {"x": 1, "y": 2}, "b": [1, 2], "keep": true,
                        "r": {"old": 1}});
    let patch = json!({"a": {"x": 9, "z": 3}, "b": [3], "r": {"new": 1}, "n": {"q": {"deep": 1}}});
    // `n` is new and not a replace path: removed whole, no empty `n: {q:
    // {}}` left behind.
    let replace = vec!["r".to_owned()];
    let (undo, undo_replace) = inverse_patch(&patch, &before, &replace);
    assert_eq!(
        undo,
        json!({"a": {"x": 1, "z": null}, "b": [1, 2], "r": {"old": 1}, "n": null})
    );
    assert_eq!(undo_replace, ["r"]);
    // Applied after the patch, the config is `before` again.
    let mut c = before.clone();
    merge(&mut c, &patch, "", &replace);
    merge(&mut c, &undo, "", &undo_replace);
    assert_eq!(c, before);
}

/// OpenClaw's archive read cache is emptied at a purge: its files and
/// links (never followed) go; a cache that is a link itself is left.
#[cfg(unix)]
#[tokio::test]
async fn a_purge_empties_the_archive_read_cache() {
    let r = RtRig::new();
    let cache = r.root.join("oc-tmp").join("session-archive-read-cache");
    std::fs::create_dir_all(&cache).unwrap();
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::fs::write(cache.join("a.jsonl"), "a requester's text").unwrap();
    let outside = r.root.join("b-own.txt");
    std::fs::write(&outside, "B's").unwrap();
    std::os::unix::fs::symlink(&outside, cache.join("link")).unwrap();
    let s = r.spec(C1, Payer::Requester, CarriedSkills::default());
    r.rt.create(&s).await.unwrap();
    r.rt.purge(&RuntimeRecord::bare(id(C1))).await.unwrap();
    assert_eq!(std::fs::read_dir(&cache).unwrap().count(), 0);
    assert_eq!(std::fs::read_to_string(&outside).unwrap(), "B's");
    // The cache itself a link: nothing behind it is touched.
    std::fs::remove_dir(&cache).unwrap();
    let elsewhere = r.root.join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::fs::write(elsewhere.join("x"), "x").unwrap();
    std::os::unix::fs::symlink(&elsewhere, &cache).unwrap();
    r.rt.create(&s).await.unwrap();
    let e = r.rt.purge(&RuntimeRecord::bare(id(C1))).await.unwrap_err();
    assert_eq!(e.detail_code(), "residual_archive_cache");
    assert!(copy_gone(&r.config(), &id(C1)), "the copy itself is gone");
    assert!(
        elsewhere.join("x").exists(),
        "nothing behind the link touched"
    );
}

/// A purge whose dead-end sweep (or archive cache) is left is not clean: it
/// fails as a residual after the copy itself is gone, the runtime records
/// it, and the next run (the manager's sweep runs the purge again) clears
/// it.
#[cfg(unix)]
#[tokio::test]
async fn a_purge_with_a_residual_is_not_clean_until_swept() {
    let r = RtRig::new();
    let s = r.spec(C1, Payer::Requester, CarriedSkills::default());
    r.rt.create(&s).await.unwrap();
    // rh-none has a session no abort stops.
    r.gw.sessions.lock().unwrap().insert(
        NONE_AGENT.to_owned(),
        vec![format!("agent:{NONE_AGENT}:a2a:default:direct:bt-x:c")],
    );
    *r.gw.stuck.lock().unwrap() = true;
    let e = r.rt.purge(&RuntimeRecord::bare(id(C1))).await.unwrap_err();
    assert_eq!(e.detail_code(), "residual_dead_end");
    assert!(copy_gone(&r.config(), &id(C1)), "the copy itself is gone");
    assert_eq!(r.rt.residual_pending(), ["dead_end"]);
    // Still there: still pending.
    assert!(r.rt.sweep_residuals().await.is_err());
    *r.gw.stuck.lock().unwrap() = false;
    // The manager runs the purge again: idempotent, now clean.
    r.rt.purge(&RuntimeRecord::bare(id(C1))).await.unwrap();
    assert_eq!(r.rt.residual_pending(), Vec::<&str>::new());
}

/// After the peer's removal restarts the channel, `sessions.list` may fail
/// for a while: the purge tries again until its deadline.
#[cfg(unix)]
#[tokio::test]
async fn a_failing_session_list_is_retried() {
    let r = RtRig::new();
    let s = r.spec(C1, Payer::Requester, CarriedSkills::default());
    let rec = r.rt.create(&s).await.unwrap();
    r.rt.add_token(&rec, &RuntimeToken::mint()).await.unwrap();
    *r.gw.list_fail.lock().unwrap() = 2;
    r.rt.purge(&RuntimeRecord::bare(id(C1))).await.unwrap();
    assert!(copy_gone(&r.config(), &id(C1)));
}

/// The undo of a failed write restores bindings entry by entry: one written
/// by someone else meanwhile stays.
#[test]
fn bindings_are_undone_entry_by_entry() {
    let mine = instance_binding(C1);
    let theirs = json!({"agentId": "main", "match": {"channel": "telegram"}});
    let other = json!({"agentId": "main", "match": {"channel": "slack"}});
    let before = json!({"bindings": [other.clone()]});
    let patch = json!({"bindings": [other.clone(), mine.clone()]});
    // B added `theirs` after the patch was read.
    let after = json!({"bindings": [other.clone(), mine, theirs.clone()]});
    let undo = undo_bindings(&patch, &before, &after).unwrap();
    assert_eq!(undo, json!([other, theirs]));
}

/// A cache larger than one directory read: every file goes (names read
/// first, removed after, pass after pass until a fresh read is empty).
#[cfg(unix)]
#[tokio::test]
async fn a_large_archive_cache_is_emptied_completely() {
    let r = RtRig::new();
    let cache = r.root.join("oc-tmp").join(ARCHIVE_CACHE_DIR);
    std::fs::create_dir_all(&cache).unwrap();
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    for i in 0..6000 {
        std::fs::write(
            cache.join(format!("{i:032x}-entry-with-a-long-name.jsonl")),
            "x",
        )
        .unwrap();
    }
    let s = r.spec(C1, Payer::Requester, CarriedSkills::default());
    r.rt.create(&s).await.unwrap();
    r.rt.purge(&RuntimeRecord::bare(id(C1))).await.unwrap();
    assert_eq!(std::fs::read_dir(&cache).unwrap().count(), 0);
}

/// The cache is emptied pass after pass until a fresh read finds nothing:
/// a file OpenClaw writes while a pass runs is caught by the next; one it
/// keeps writing faster than that fails after the bounded passes (a
/// residual), never reported clean.
#[cfg(unix)]
#[test]
fn the_cache_is_cleared_until_a_pass_finds_nothing() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let parent = root.join("oc-tmp");
    let cache = parent.join(ARCHIVE_CACHE_DIR);
    std::fs::create_dir_all(&cache).unwrap();
    for d in [&parent, &cache] {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::fs::write(cache.join("a"), "x").unwrap();
    let mut written = 0;
    super::clear_cache_dir_with(&cache, &root, &mut || {
        if written == 0 {
            std::fs::write(cache.join("late"), "x").unwrap();
            written += 1;
        }
    })
    .unwrap();
    assert_eq!(
        std::fs::read_dir(&cache).unwrap().count(),
        0,
        "the late file too"
    );
    std::fs::write(cache.join("seed"), "x").unwrap();
    let mut n = 0;
    let e = super::clear_cache_dir_with(&cache, &root, &mut || {
        n += 1;
        std::fs::write(cache.join(format!("again-{n}")), "x").unwrap();
    });
    assert!(e.is_err(), "an ever-refilled cache is not clean");
    assert_eq!(n, 5, "bounded passes");
}

/// The archive read cache is a residual only when a purge (or a dead-end
/// session) may have put text there since it was last emptied: with no
/// purge since, a cache OpenClaw keeps where the connector can't reach is
/// clean, not reported at every sweep.
#[cfg(unix)]
#[tokio::test]
async fn the_cache_is_a_residual_only_after_a_purge() {
    use std::os::unix::fs::PermissionsExt as _;
    let r = RtRig::new();
    // OpenClaw's temp directory not usable: unreachable cache.
    let tmp = r.root.join("oc-tmp");
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o777)).unwrap();
    r.rt.sweep_shared_residuals().await.unwrap();
    assert_eq!(
        r.rt.residual_pending(),
        Vec::<&str>::new(),
        "no purge: clean"
    );
    // A purge: now it may hold text, and it can't be reached.
    let s = r.spec(C1, Payer::Requester, CarriedSkills::default());
    r.rt.create(&s).await.unwrap();
    let e = r.rt.purge(&RuntimeRecord::bare(id(C1))).await.unwrap_err();
    assert_eq!(e.detail_code(), "residual_archive_cache");
    assert!(r.rt.sweep_shared_residuals().await.is_err(), "still left");
    // Reachable again: cleared, then clean until the next purge.
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700)).unwrap();
    r.rt.sweep_shared_residuals().await.unwrap();
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o777)).unwrap();
    r.rt.sweep_shared_residuals().await.unwrap();
}

/// The archive cache's "needs clearing" mark outlives a restart: a purge
/// whose cache clear failed leaves the marker file, the restarted
/// connector reads it, and its start sweep clears the cache and drops it.
#[cfg(unix)]
#[tokio::test]
async fn a_dirty_cache_mark_survives_a_restart() {
    use std::os::unix::fs::PermissionsExt as _;
    let r = RtRig::new();
    let marker = r.root.join("connector").join(CACHE_DIRTY_MARKER);
    let tmp = r.root.join("oc-tmp");
    let s = r.spec(C1, Payer::Requester, CarriedSkills::default());
    r.rt.create(&s).await.unwrap();
    // The cache out of reach: the purge's clear fails.
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o777)).unwrap();
    let e = r.rt.purge(&RuntimeRecord::bare(id(C1))).await.unwrap_err();
    assert_eq!(e.detail_code(), "residual_archive_cache");
    assert!(marker.is_file(), "marked on disk");
    let mode = std::fs::metadata(&marker).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    // Restart: the mark is read back; the start sweep clears and drops it.
    let again = r.restarted();
    assert!(
        again
            .cache_dirty_flag()
            .load(std::sync::atomic::Ordering::SeqCst)
    );
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700)).unwrap();
    let cache = tmp.join(ARCHIVE_CACHE_DIR);
    std::fs::create_dir_all(&cache).unwrap();
    std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(cache.join("left.jsonl"), "a requester's text").unwrap();
    again.sweep_shared_residuals().await.unwrap();
    assert_eq!(std::fs::read_dir(&cache).unwrap().count(), 0);
    assert!(!marker.exists(), "dropped once cleared");
}

/// Two purges at once: the second marks the cache while the first's clear
/// runs (its sessions may have written after that clear read the
/// directory). That mark, and its marker file, survive the first's
/// successful clear, so the next sweep clears again.
#[cfg(unix)]
#[tokio::test]
async fn a_mark_made_during_a_clear_is_not_lost() {
    let r = RtRig::new();
    let marker = r.root.join("connector").join(CACHE_DIRTY_MARKER);
    let flag = r.rt.cache_dirty_flag();
    let m = marker.clone();
    r.rt.set_on_clear(move || {
        // The other purge marks it, in memory and on disk.
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
        std::fs::write(&m, "dirty\n").unwrap();
    });
    let s = r.spec(C1, Payer::Requester, CarriedSkills::default());
    r.rt.create(&s).await.unwrap();
    r.rt.purge(&RuntimeRecord::bare(id(C1))).await.unwrap();
    assert!(
        r.rt.cache_dirty_flag()
            .load(std::sync::atomic::Ordering::SeqCst),
        "the concurrent mark is kept"
    );
    assert!(marker.is_file(), "and its marker file");
}

/// After a restart the Mode 1 proxy has a new port, so every B-paid copy's
/// provider is stale: one copy at a time can't converge (each write is
/// checked against the whole template, which the other's stale provider
/// fails); the batch sync rewrites them all in one patch and converges.
#[cfg(unix)]
#[tokio::test]
async fn a_restart_with_two_copies_converges_by_batch_sync() {
    let r = RtRig::new();
    let s1 = r.spec(C1, Payer::Provider, CarriedSkills::default());
    let s2 = r.spec(C2, Payer::Provider, CarriedSkills::default());
    let rec1 = r.rt.create(&s1).await.unwrap();
    r.rt.create(&s2).await.unwrap();
    r.rt.add_token(&rec1, &RuntimeToken::mint()).await.unwrap();
    let tok1 = r.proxies.profiles.lock().unwrap()[C1].1.clone();
    // Restart: new process, new proxy port.
    *r.proxies.port_shift.lock().unwrap() = 7;
    let again = r.restarted();
    // A copy at a time: refused, and undone.
    assert!(again.create(&s1).await.is_err());
    let copies = [
        (s1.clone(), PeerExpect::Present),
        (s2.clone(), PeerExpect::Absent),
    ];
    let synced = again.sync_all(&copies).await.unwrap();
    assert_eq!(synced.records.len(), 2);
    assert_eq!(synced.failed.len(), 0);
    let c = r.config();
    for id_s in [C1, C2] {
        assert_eq!(
            c["models"]["providers"][provider_name(&id(id_s))]["baseUrl"],
            "http://127.0.0.1:18908/v1"
        );
    }
    // The profile token is kept (minted at creation), and re-registered.
    assert_eq!(r.proxies.profiles.lock().unwrap()[C1].1, tok1);
    again.verify(&synced.records[0], &s1).await.unwrap();
    again.verify(&synced.records[1], &s2).await.unwrap();
    assert!(
        again.task_token(&id(C1)).is_some(),
        "the ready copy's peer kept"
    );
    // Idempotent: a second sync writes nothing.
    let n = *r.gw.patches.lock().unwrap();
    let _ = again.sync_all(&copies).await.unwrap();
    assert_eq!(*r.gw.patches.lock().unwrap(), n);
}

/// The batch sync removes a peer a failed removal left on a copy whose
/// record has none; adopt takes the peer from the record too.
#[cfg(unix)]
#[tokio::test]
async fn sync_and_adopt_follow_the_record_for_the_peer() {
    let r = RtRig::new();
    let s1 = r.spec(C1, Payer::Requester, CarriedSkills::default());
    let rec = r.rt.create(&s1).await.unwrap();
    r.rt.add_token(&rec, &RuntimeToken::mint()).await.unwrap();
    // Restart; same ports: adopt with the record's expectation.
    let again = r.restarted();
    again.adopt(&s1, PeerExpect::Present).await.unwrap();
    again.verify(&rec, &s1).await.unwrap();
    // The record says the token was removed, but the peer is still there
    // (a removal that failed): adopt refuses it and the copy stays failed
    // ...
    let third = r.restarted();
    assert!(third.adopt(&s1, PeerExpect::Absent).await.is_err());
    let e = third
        .add_token(&rec, &RuntimeToken::mint())
        .await
        .unwrap_err();
    assert_eq!(e.detail_code(), "copy_failed_sync");
    // ... until the batch sync removes it.
    let report = third
        .sync_all(&[(s1.clone(), PeerExpect::Absent)])
        .await
        .unwrap();
    assert_eq!(report.failed.len(), 0);
    assert!(third.task_token(&id(C1)).is_none());
    third.verify(&rec, &s1).await.unwrap();
    third.add_token(&rec, &RuntimeToken::mint()).await.unwrap();
}

/// 12l per copy: a copy's session must offer only the copy's allowlist and
/// run on the copy's own provider before its result is delivered.
#[cfg(unix)]
#[tokio::test]
async fn a_copys_session_is_checked_before_its_result() {
    let r = RtRig::new();
    let skills = approve(&r.root.join("connector"), &[("alpha", "A")]);
    let s = r.spec(C1, Payer::Requester, pins(&skills));
    r.rt.create(&s).await.unwrap();
    let key = instance_session_key(&id(C1), "ctx");
    r.gw.sessions
        .lock()
        .unwrap()
        .insert(C1.to_owned(), vec![key.clone()]);
    *r.gw.effective.lock().unwrap() = vec!["dispatch_action".into(), "skills_read".into()];
    // Nothing reported yet: hold.
    assert!(!r.rt.check_session(&id(C1), &key).await.unwrap());
    *r.gw.session_provider.lock().unwrap() = Some(provider_name(&id(C1)));
    assert!(r.rt.check_session(&id(C1), &key).await.unwrap());
    // Moved to another provider: refused.
    *r.gw.session_provider.lock().unwrap() = Some("fake".into());
    assert!(r.rt.check_session(&id(C1), &key).await.is_err());
    *r.gw.session_provider.lock().unwrap() = Some(provider_name(&id(C2)));
    assert!(r.rt.check_session(&id(C1), &key).await.is_err());
    // An extra effective tool: refused.
    *r.gw.session_provider.lock().unwrap() = Some(provider_name(&id(C1)));
    r.gw.effective.lock().unwrap().push("exec".into());
    assert!(r.rt.check_session(&id(C1), &key).await.is_err());
    // Another copy's session key: refused.
    let other = instance_session_key(&id(C2), "ctx");
    assert!(r.rt.check_session(&id(C1), &other).await.is_err());
}

/// A sync validates each copy first: one with an unapproved skill pin, a
/// missing workspace, an unserved payer or a missing expected peer is
/// reported and left as it was; the others are written in one patch. A
/// sync whose write fails puts every copy's `skills/` back.
#[cfg(unix)]
#[tokio::test]
async fn a_sync_reports_failing_copies_and_writes_the_others() {
    let r = RtRig::new();
    let skills = approve(&r.root.join("connector"), &[("alpha", "A"), ("beta", "B")]);
    let s1 = r.spec(C1, Payer::Requester, pins(&skills));
    let s2 = r.spec(C2, Payer::Requester, pins(&skills));
    let rec1 = r.rt.create(&s1).await.unwrap();
    r.rt.create(&s2).await.unwrap();
    r.rt.add_token(&rec1, &RuntimeToken::mint()).await.unwrap();
    let ws2 = r.rt.workspace(&id(C2));
    // C2's pin no longer matches the approval.
    let mut bad = pins(&skills);
    bad.skills[0].sha256 = "0".repeat(64);
    let s2_bad = InstanceSpec {
        skills: bad,
        ..s2.clone()
    };
    // A third copy whose workspace isn't there.
    let c3 = "rh-req-cccccccccccc";
    let s3 = InstanceSpec {
        instance_id: id(c3),
        agent_id: "shared".into(),
        dir: r.rt.workspace(&id(c3)),
        payer: Payer::Requester,
        skills: CarriedSkills::default(),
    };
    // C1 narrowed to beta, with its peer as expected.
    let s1_narrow = r.spec(C1, Payer::Requester, pins(&skills[1..]));
    let report =
        r.rt.sync_all(&[
            (s1_narrow.clone(), PeerExpect::Present),
            (s2_bad, PeerExpect::Absent),
            (s3, PeerExpect::Absent),
        ])
        .await
        .unwrap();
    let failed: Vec<&str> = report.failed.iter().map(|(i, _)| i.as_str()).collect();
    assert_eq!(failed, [C2, c3]);
    assert_eq!(report.records.len(), 1);
    assert_eq!(
        r.config()["agents"]["entries"][C1]["skills"],
        json!(["beta"])
    );
    assert!(
        ws2.join("skills/alpha/SKILL.md").is_file(),
        "C2 left as it was"
    );
    // An unserved payer, and a missing expected peer: failed too.
    *r.proxies.unserved.lock().unwrap() = Some(Payer::Provider);
    let s2_b = r.spec(C2, Payer::Provider, pins(&skills));
    let report =
        r.rt.sync_all(&[
            (s1_narrow.clone(), PeerExpect::Present),
            (s2_b, PeerExpect::Absent),
        ])
        .await
        .unwrap();
    assert_eq!(report.failed.len(), 1);
    *r.proxies.unserved.lock().unwrap() = None;
    let report =
        r.rt.sync_all(&[
            (s1_narrow.clone(), PeerExpect::Present),
            (s2.clone(), PeerExpect::Present),
        ])
        .await
        .unwrap();
    assert_eq!(report.failed.len(), 1, "C2 has no peer");
    // A write that fails its check puts every copy's skills back.
    let orphan = "rh-req-ffffffffffff";
    let mut c = r.config();
    c["agents"]["entries"][orphan] = json!({
        "workspace": r.root.join("batonly-shared").join(orphan).to_str().unwrap(),
        "model": {"primary": format!("batonly-proxy-ffffffffffff/{MODEL}")}});
    std::fs::write(&r.gw.path, c.to_string()).unwrap();
    let ws1 = r.rt.workspace(&id(C1));
    assert!(!ws1.join("skills/alpha").exists());
    assert!(
        r.rt.sync_all(&[(s1.clone(), PeerExpect::Present)])
            .await
            .is_err()
    );
    assert!(
        !ws1.join("skills/alpha").exists(),
        "the rewrite was put back"
    );
    assert!(ws1.join("skills/beta/SKILL.md").is_file());
}

/// A sync leaves a copy's proxy profile alone when its payer and token are
/// unchanged (its running session isn't aborted); a changed one is
/// registered again.
#[cfg(unix)]
#[tokio::test]
async fn a_sync_keeps_unchanged_profiles() {
    let r = RtRig::new();
    let s1 = r.spec(C1, Payer::Requester, CarriedSkills::default());
    r.rt.create(&s1).await.unwrap();
    let adds = *r.proxies.adds.lock().unwrap();
    let _ =
        r.rt.sync_all(&[(s1.clone(), PeerExpect::Absent)])
            .await
            .unwrap();
    assert_eq!(
        *r.proxies.adds.lock().unwrap(),
        adds,
        "unchanged: left alone"
    );
    // A new process doesn't know what is registered: it registers.
    let again = r.restarted();
    let _ = again
        .sync_all(&[(s1.clone(), PeerExpect::Absent)])
        .await
        .unwrap();
    assert_eq!(*r.proxies.adds.lock().unwrap(), adds + 1);
}

/// A copy that fails a sync's validation stops serving: its peer token is
/// removed in the same patch and its proxy profile is disabled.
#[cfg(unix)]
#[tokio::test]
async fn a_failed_copy_loses_its_token_and_profile() {
    let r = RtRig::new();
    let skills = approve(&r.root.join("connector"), &[("alpha", "A")]);
    let s1 = r.spec(C1, Payer::Requester, pins(&skills));
    let rec = r.rt.create(&s1).await.unwrap();
    r.rt.add_token(&rec, &RuntimeToken::mint()).await.unwrap();
    r.proxies.set_enabled(&id(C1), true).unwrap();
    let mut bad = pins(&skills);
    bad.skills[0].sha256 = "0".repeat(64);
    let report =
        r.rt.sync_all(&[(InstanceSpec { skills: bad, ..s1 }, PeerExpect::Present)])
            .await
            .unwrap();
    assert_eq!(report.failed.len(), 1);
    assert!(r.rt.task_token(&id(C1)).is_none(), "its task token is gone");
    assert!(
        !r.proxies.enabled.lock().unwrap().contains(C1),
        "its profile refuses"
    );
}

/// A change made to a copy's config outside the connector (tests).
type Tamper = Box<dyn Fn(&mut Value)>;

/// After a restart (no shape in this process), a failed copy is held only
/// if its config is exactly a copy's shape: one changed outside the
/// connector (an extra tool, another workspace, another base URL) refuses
/// the sync rather than being adopted; a well-formed one with a stale port
/// is held.
#[cfg(unix)]
#[tokio::test]
async fn a_tampered_failed_copy_is_refused_not_adopted() {
    let r = RtRig::new();
    let skills = approve(&r.root.join("connector"), &[("alpha", "A")]);
    let s1 = r.spec(C1, Payer::Requester, pins(&skills));
    r.rt.create(&s1).await.unwrap();
    let pristine = r.config();
    let mut bad = pins(&skills);
    bad.skills[0].sha256 = "0".repeat(64);
    let failing = InstanceSpec {
        skills: bad,
        ..s1.clone()
    };
    let p = provider_name(&id(C1));
    let tamper: [(&str, Tamper); 3] = [
        (
            "extra tool",
            Box::new(|c: &mut Value| {
                c["agents"]["entries"][C1]["tools"]["allow"] = json!(["exec"]);
            }),
        ),
        (
            "other workspace",
            Box::new(|c: &mut Value| {
                c["agents"]["entries"][C1]["workspace"] = json!("/home/b/elsewhere");
            }),
        ),
        (
            "other base URL",
            Box::new({
                let p = p.clone();
                move |c: &mut Value| {
                    c["models"]["providers"][&p]["baseUrl"] = json!("https://openrouter.ai/api/v1");
                }
            }),
        ),
    ];
    for (what, f) in &tamper {
        let mut c = pristine.clone();
        f(&mut c);
        std::fs::write(&r.gw.path, c.to_string()).unwrap();
        let again = r.restarted();
        assert!(
            again
                .sync_all(&[(failing.clone(), PeerExpect::Absent)])
                .await
                .is_err(),
            "{what}: adopted"
        );
    }
    // Well-formed, only its proxy port stale: held (and reported failed).
    let mut c = pristine.clone();
    c["models"]["providers"][&p]["baseUrl"] = json!("http://127.0.0.1:1234/v1");
    std::fs::write(&r.gw.path, c.to_string()).unwrap();
    let again = r.restarted();
    let report = again
        .sync_all(&[(failing.clone(), PeerExpect::Absent)])
        .await
        .unwrap();
    assert_eq!(report.failed.len(), 1);
    assert_eq!(
        again.template().copies[C1].skills.len(),
        1,
        "its real skills"
    );
}

/// A profile is registered again when its copy's shape changed (here the
/// proxy port), even with the same payer and token.
#[cfg(unix)]
#[tokio::test]
async fn a_changed_shape_registers_the_profile_again() {
    let r = RtRig::new();
    let s1 = r.spec(C1, Payer::Requester, CarriedSkills::default());
    r.rt.create(&s1).await.unwrap();
    let adds = *r.proxies.adds.lock().unwrap();
    *r.proxies.port_shift.lock().unwrap() = 3;
    let _ =
        r.rt.sync_all(&[(s1.clone(), PeerExpect::Absent)])
            .await
            .unwrap();
    assert_eq!(*r.proxies.adds.lock().unwrap(), adds + 1);
}

/// A sync refused because one copy was changed outside the connector still
/// leaves every failed copy unable to spend: its profile is disabled before
/// the write, on every path.
#[cfg(unix)]
#[tokio::test]
async fn a_refused_sync_leaves_failed_copies_refusing() {
    let r = RtRig::new();
    let skills = approve(&r.root.join("connector"), &[("alpha", "A")]);
    let s1 = r.spec(C1, Payer::Requester, pins(&skills));
    let s2 = r.spec(C2, Payer::Requester, pins(&skills));
    r.rt.create(&s1).await.unwrap();
    r.rt.create(&s2).await.unwrap();
    r.proxies.set_enabled(&id(C1), true).unwrap();
    r.proxies.set_enabled(&id(C2), true).unwrap();
    let mut bad = pins(&skills);
    bad.skills[0].sha256 = "0".repeat(64);
    // C2 tampered outside the connector; both fail validation.
    let mut c = r.config();
    c["agents"]["entries"][C2]["tools"]["allow"] = json!(["exec"]);
    std::fs::write(&r.gw.path, c.to_string()).unwrap();
    let again = r.restarted();
    assert!(
        again
            .sync_all(&[
                (
                    InstanceSpec {
                        skills: bad.clone(),
                        ..s1.clone()
                    },
                    PeerExpect::Absent
                ),
                (
                    InstanceSpec {
                        skills: bad,
                        ..s2.clone()
                    },
                    PeerExpect::Absent
                ),
            ])
            .await
            .is_err()
    );
    let enabled = r.proxies.enabled.lock().unwrap().clone();
    assert!(
        !enabled.contains(C1) && !enabled.contains(C2),
        "{enabled:?}"
    );
}

/// A copy its last sync failed gets no task token until a sync succeeds
/// for it.
#[cfg(unix)]
#[tokio::test]
async fn a_failed_copy_gets_no_token_until_a_sync_succeeds() {
    let r = RtRig::new();
    let skills = approve(&r.root.join("connector"), &[("alpha", "A")]);
    let s1 = r.spec(C1, Payer::Requester, pins(&skills));
    let rec = r.rt.create(&s1).await.unwrap();
    let mut bad = pins(&skills);
    bad.skills[0].sha256 = "0".repeat(64);
    let report =
        r.rt.sync_all(&[(
            InstanceSpec {
                skills: bad,
                ..s1.clone()
            },
            PeerExpect::Absent,
        )])
        .await
        .unwrap();
    assert_eq!(report.failed.len(), 1);
    let e =
        r.rt.add_token(&rec, &RuntimeToken::mint())
            .await
            .unwrap_err();
    assert_eq!(e.detail_code(), "copy_failed_sync");
    let report =
        r.rt.sync_all(&[(s1.clone(), PeerExpect::Absent)])
            .await
            .unwrap();
    assert_eq!(report.failed.len(), 0);
    r.rt.add_token(&rec, &RuntimeToken::mint()).await.unwrap();
}

/// After a restart nothing in memory says a copy failed: adopt checks its
/// skills on disk (and its entry and provider) and marks it failed when
/// they don't match, so it gets no task token and its profile refuses.
#[cfg(unix)]
#[tokio::test]
async fn adopt_marks_a_copy_with_stale_skills_failed() {
    let r = RtRig::new();
    let skills = approve(&r.root.join("connector"), &[("alpha", "A")]);
    let s1 = r.spec(C1, Payer::Requester, pins(&skills));
    let rec = r.rt.create(&s1).await.unwrap();
    // A sync that failed half-way left another text on disk.
    let f = r.rt.workspace(&id(C1)).join("skills/alpha/SKILL.md");
    std::fs::write(
        &f,
        "---\nname: alpha\ndescription: other\n---\nNot approved.\n",
    )
    .unwrap();
    let again = r.restarted();
    assert!(again.adopt(&s1, PeerExpect::Absent).await.is_err());
    let e = again
        .add_token(&rec, &RuntimeToken::mint())
        .await
        .unwrap_err();
    assert_eq!(e.detail_code(), "copy_failed_sync");
    assert!(!r.proxies.enabled.lock().unwrap().contains(C1));
}

const OTHER_TEXT: &str = "---\nname: alpha\ndescription: other\n---\nNot approved.\n";

/// Instances.md § 2.4: a skill file of a ready copy that is not the approved
/// one fails **that copy** at its next check, with the file named from the
/// approved set, and nothing else: the other copy still checks clean, serves
/// and keeps its profile; the failure is queued for the tick with the
/// `skills_changed_outside` files, and a clean copy queues nothing.
#[cfg(unix)]
#[tokio::test]
async fn a_changed_skill_file_fails_that_copy_only() {
    let r = RtRig::new();
    let skills = approve(&r.root.join("connector"), &[("alpha", "A")]);
    let s1 = r.spec(C1, Payer::Requester, pins(&skills));
    let s2 = r.spec(C2, Payer::Requester, pins(&skills));
    let rec1 = r.rt.create(&s1).await.unwrap();
    let rec2 = r.rt.create(&s2).await.unwrap();
    r.rt.add_token(&rec1, &RuntimeToken::mint()).await.unwrap();
    r.rt.add_token(&rec2, &RuntimeToken::mint()).await.unwrap();
    r.rt.check_skills(&id(C1)).await.unwrap();
    r.rt.check_skills(&id(C2)).await.unwrap();
    assert!(
        r.rt.suspended_copies().is_empty(),
        "a clean copy queues nothing"
    );
    r.proxies.set_enabled(&id(C1), true).unwrap();
    r.proxies.set_enabled(&id(C2), true).unwrap();
    std::fs::write(
        r.rt.workspace(&id(C1)).join("skills/alpha/SKILL.md"),
        OTHER_TEXT,
    )
    .unwrap();
    assert_eq!(
        r.rt.check_skills(&id(C1)).await.unwrap_err(),
        ["skills/alpha/SKILL.md"]
    );
    assert!(r.rt.copy_failed(&id(C1)));
    assert!(!r.rt.may_serve(&id(C1)));
    assert!(
        !r.proxies.enabled.lock().unwrap().contains(C1),
        "no spending"
    );
    // The other copy is untouched, and the runtime as a whole still serves.
    r.rt.check_skills(&id(C2)).await.unwrap();
    assert!(!r.rt.copy_failed(&id(C2)));
    assert!(r.proxies.enabled.lock().unwrap().contains(C2));
    let queued = r.rt.suspended_copies();
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].0, id(C1));
    assert_eq!(
        skills_changed_files(&queued[0].1).unwrap(),
        ["skills/alpha/SKILL.md"]
    );
    // The text never reaches the queue.
    assert!(!queued[0].1.contains("Not approved"));
    r.rt.failure_handled(&id(C1));
    assert_eq!(r.rt.suspended_copies().len(), 0);
}

/// The files named come from the approved set or are `skills` / `.agents`:
/// a skill planted under another name, or a second skill root, never puts a
/// disk-chosen name in the failure.
#[cfg(unix)]
#[tokio::test]
async fn a_planted_skill_is_named_by_directory_not_by_its_name() {
    let r = RtRig::new();
    let skills = approve(&r.root.join("connector"), &[("alpha", "A")]);
    let s1 = r.spec(C1, Payer::Requester, pins(&skills));
    r.rt.create(&s1).await.unwrap();
    let ws = r.rt.workspace(&id(C1));
    std::fs::create_dir_all(ws.join("skills/planted-name-xyz")).unwrap();
    std::fs::write(ws.join("skills/planted-name-xyz/SKILL.md"), "x").unwrap();
    let files = r.rt.check_skills(&id(C1)).await.unwrap_err();
    assert_eq!(files, ["skills"]);
    assert!(
        !r.rt.suspended_copies()[0].1.contains("planted-name-xyz"),
        "no name read from the disk"
    );
}

/// A copy's changed skill file is not the whole runtime's failure: the
/// adapter's file check (`verify_with_instances_apart`) still passes with
/// it, where the strict check (create's, the contract's) refuses it, and
/// everything else of a copy on disk is still checked by both.
#[cfg(unix)]
#[tokio::test]
async fn the_whole_runtime_check_leaves_a_copys_skill_files_to_the_copy() {
    let r = RtRig::new();
    let skills = approve(&r.root.join("connector"), &[("alpha", "A")]);
    let s1 = r.spec(C1, Payer::Requester, pins(&skills));
    r.rt.create(&s1).await.unwrap();
    let ws = r.root.join("batonly-shared/shared");
    let check = |strict: bool| {
        let f = if strict {
            crate::runtime::openclaw::shared_config::verify_with_instances
        } else {
            crate::runtime::openclaw::shared_config::verify_with_instances_apart
        };
        f(
            &std::fs::read_to_string(&r.gw.path).unwrap(),
            Some(&r.root),
            "shared",
            ws.to_str().unwrap(),
            &BTreeMap::new(),
            None,
            None,
            HeartbeatEra::Runner,
            &[],
            Some((&r.rt.template(), &r.root.join("state"))),
            crate::lockdown::GlobalToolsProfile::Refused,
            None,
        )
    };
    check(true).unwrap();
    check(false).unwrap();
    std::fs::write(
        r.rt.workspace(&id(C1)).join("skills/alpha/SKILL.md"),
        OTHER_TEXT,
    )
    .unwrap();
    assert!(check(true).is_err(), "the strict check refuses it");
    check(false).unwrap();
    // Dreaming's file in the copy is still the whole check's.
    std::fs::write(r.rt.workspace(&id(C1)).join("MEMORY.md"), "dreamt").unwrap();
    assert!(check(false).is_err());
}

/// The start heals a changed skill file (the file is the approved one
/// again) and says so: the copy's ID is in the report (which the log line
/// is written from); a clean copy is not named.
#[cfg(unix)]
#[tokio::test]
async fn the_start_rewrites_a_changed_skill_file_and_names_the_copy() {
    let r = RtRig::new();
    let skills = approve(&r.root.join("connector"), &[("alpha", "A")]);
    let s1 = r.spec(C1, Payer::Requester, pins(&skills));
    let s2 = r.spec(C2, Payer::Requester, pins(&skills));
    r.rt.create(&s1).await.unwrap();
    r.rt.create(&s2).await.unwrap();
    let f = r.rt.workspace(&id(C1)).join("skills/alpha/SKILL.md");
    let approved = std::fs::read_to_string(&f).unwrap();
    std::fs::write(&f, OTHER_TEXT).unwrap();
    let again = r.restarted();
    let report = again
        .sync_all(&[
            (s1.clone(), PeerExpect::Absent),
            (s2.clone(), PeerExpect::Absent),
        ])
        .await
        .unwrap();
    assert_eq!(report.failed.len(), 0);
    assert_eq!(report.rewritten, [id(C1)]);
    assert_eq!(std::fs::read_to_string(&f).unwrap(), approved, "healed");
    // Nothing differs now: a second start names nobody.
    let report = again
        .sync_all(&[(s1, PeerExpect::Absent), (s2, PeerExpect::Absent)])
        .await
        .unwrap();
    assert_eq!(report.rewritten.len(), 0);
}

// ---- review of 5fa9ce86: S-01 to S-04 ----

/// The connector's log lines so far, from a file sink installed once for
/// this test process. Lines of other tests are in it: a test looks only for
/// its own copy IDs and markers.
fn log_text() -> String {
    static PATH: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    let p = PATH.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap().keep();
        let p = dir.join("connector.log");
        batonly_core::log::install_file(
            &p,
            batonly_core::log::Rotation {
                max_bytes: 1 << 30,
                keep: 1,
            },
            false,
        )
        .unwrap();
        p
    });
    std::fs::read_to_string(p).unwrap_or_default()
}

/// The lines of `log_text` that name `id`.
fn lines_of(id: &str) -> Vec<String> {
    log_text()
        .lines()
        .filter(|l| l.contains(id))
        .map(str::to_owned)
        .collect()
}

const D1: &str = "rh-req-5a11c0de0001";
const D2: &str = "rh-req-5a11c0de0002";
const D3: &str = "rh-req-5a11c0de0003";
const D4: &str = "rh-req-5a11c0de0004";
const D5: &str = "rh-req-5a11c0de0005";
const D6: &str = "rh-req-5a11c0de0006";
const D7: &str = "rh-req-5a11c0de0007";
/// A text no log line, failure or field may carry.
const MARK: &str = "ODDMARK";

/// S-01: a copy whose `skills/` tree is gone, is a dangling link, or has a
/// second skill root beside it is found like a changed file: the copy is
/// failed at its next check, and the start names it when it heals it.
#[cfg(unix)]
#[tokio::test]
async fn a_missing_or_dangling_skills_tree_fails_the_copy_like_a_changed_file() {
    for (case, want) in [
        ("missing", "skills"),
        ("dangling", "skills"),
        ("agents", ".agents"),
    ] {
        let r = RtRig::new();
        let skills = approve(&r.root.join("connector"), &[("alpha", "A")]);
        let s1 = r.spec(D1, Payer::Requester, pins(&skills));
        r.rt.create(&s1).await.unwrap();
        let ws = r.rt.workspace(&id(D1));
        let tree = ws.join("skills");
        let break_it = |ws: &Path| match case {
            "missing" => std::fs::remove_dir_all(ws.join("skills")).unwrap(),
            "dangling" => {
                std::fs::remove_dir_all(ws.join("skills")).unwrap();
                std::os::unix::fs::symlink(ws.join("nowhere"), ws.join("skills")).unwrap();
            }
            _ => std::fs::create_dir_all(ws.join(".agents/skills")).unwrap(),
        };
        break_it(&ws);
        assert_eq!(
            r.rt.check_skills(&id(D1)).await.unwrap_err(),
            [want],
            "{case}"
        );
        assert!(r.rt.copy_failed(&id(D1)), "{case}");
        // The start: the same difference is healed and the copy is named.
        let r2 = RtRig::new();
        let skills = approve(&r2.root.join("connector"), &[("alpha", "A")]);
        let s = r2.spec(D1, Payer::Requester, pins(&skills));
        r2.rt.create(&s).await.unwrap();
        break_it(&r2.rt.workspace(&id(D1)));
        let again = r2.restarted();
        let report = again.sync_all(&[(s, PeerExpect::Absent)]).await.unwrap();
        assert_eq!(report.rewritten, [id(D1)], "{case}");
        assert!(tree.exists() || r2.rt.workspace(&id(D1)).join("skills").is_dir());
    }
}

/// S-02: the start says a difference neutrally (it cannot tell a
/// re-approval from a change outside, the record is today's approvals);
/// only the live check, whose record is unchanged, names a change outside.
#[cfg(unix)]
#[tokio::test]
async fn the_start_logs_neutrally_and_only_the_live_check_names_a_change_outside() {
    let _ = log_text(); // the sink is installed before anything is logged
    let r = RtRig::new();
    let skills = approve(&r.root.join("connector"), &[("alpha", "A")]);
    let s1 = r.spec(D2, Payer::Requester, pins(&skills));
    r.rt.create(&s1).await.unwrap();
    let f = r.rt.workspace(&id(D2)).join("skills/alpha/SKILL.md");
    std::fs::write(&f, OTHER_TEXT).unwrap();
    // The start.
    let _ = r
        .restarted()
        .sync_all(&[(s1.clone(), PeerExpect::Absent)])
        .await
        .unwrap();
    let at_start = lines_of(D2);
    assert_eq!(at_start.len(), 1, "{at_start:?}");
    assert!(
        at_start[0].contains("were rewritten at the start"),
        "{at_start:?}"
    );
    assert!(!at_start[0].contains("tamper"), "{at_start:?}");
    // The live check on the same copy, changed again.
    std::fs::write(&f, OTHER_TEXT).unwrap();
    r.rt.check_skills(&id(D2)).await.unwrap_err();
    let all = lines_of(D2);
    assert_eq!(all.len(), 2, "{all:?}");
    assert!(all[1].contains("instance.skills_tampered"), "{all:?}");
}

/// S-03: a rewrite the sync meant but rolled back (a later copy refused the
/// whole sync) is not said to have happened: the file stays as it was and
/// the line says it could not be rewritten.
#[cfg(unix)]
#[tokio::test]
async fn a_rolled_back_start_does_not_say_the_skill_files_were_rewritten() {
    let _ = log_text(); // the sink is installed before anything is logged
    let r = RtRig::new();
    let skills = approve(&r.root.join("connector"), &[("alpha", "A")]);
    let s1 = r.spec(D3, Payer::Requester, pins(&skills));
    let s2 = r.spec(D4, Payer::Requester, pins(&skills));
    r.rt.create(&s1).await.unwrap();
    r.rt.create(&s2).await.unwrap();
    let f = r.rt.workspace(&id(D3)).join("skills/alpha/SKILL.md");
    std::fs::write(&f, OTHER_TEXT).unwrap();
    // The second copy's entry was changed outside: the whole sync is refused.
    let mut c = r.config();
    c["agents"]["entries"][D4]["tools"]["allow"] = json!(["exec"]);
    std::fs::write(&r.gw.path, c.to_string()).unwrap();
    let mut bad = pins(&skills);
    bad.skills[0].sha256 = "0".repeat(64);
    let again = r.restarted();
    assert!(
        again
            .sync_all(&[
                (s1.clone(), PeerExpect::Absent),
                (
                    InstanceSpec {
                        skills: bad,
                        ..s2.clone()
                    },
                    PeerExpect::Absent
                ),
            ])
            .await
            .is_err()
    );
    assert_eq!(
        std::fs::read_to_string(&f).unwrap(),
        OTHER_TEXT,
        "rolled back"
    );
    let said = lines_of(D3);
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].contains("could not be rewritten"), "{said:?}");
    assert!(!said[0].contains("were rewritten"), "{said:?}");
}

/// S-04: a name or text read from a copy's disk reaches no log line, no
/// queued failure and no verify field: a planted directory name with a
/// newline, control characters and a long tail, and a skill file whose
/// front matter says something else.
#[cfg(unix)]
#[tokio::test]
async fn nothing_read_from_a_copys_disk_reaches_a_log_a_failure_or_a_field() {
    let _ = log_text(); // the sink is installed before anything is logged
    let odd = format!("{MARK}\nforged line\u{7}\u{1b}[31m{}", "x".repeat(150));
    let r = RtRig::new();
    let skills = approve(&r.root.join("connector"), &[("alpha", "A")]);
    let s1 = r.spec(D5, Payer::Requester, pins(&skills));
    let s2 = r.spec(D6, Payer::Requester, pins(&skills));
    let s3 = r.spec(D7, Payer::Requester, pins(&skills));
    let rec1 = r.rt.create(&s1).await.unwrap();
    r.rt.create(&s2).await.unwrap();
    let rec3 = r.rt.create(&s3).await.unwrap();
    // A planted skill under an odd name.
    let planted = r.rt.workspace(&id(D5)).join("skills").join(&odd);
    std::fs::create_dir_all(&planted).unwrap();
    std::fs::write(
        planted.join("SKILL.md"),
        format!("---\nname: {MARK}\n---\n{MARK}"),
    )
    .unwrap();
    // An approved skill whose front matter says something else.
    std::fs::write(
        r.rt.workspace(&id(D6)).join("skills/alpha/SKILL.md"),
        format!("---\nname: {MARK}-other\ndescription: {odd}\n---\n{MARK}\n"),
    )
    .unwrap();
    // The live check: only approved paths or fixed words.
    assert_eq!(r.rt.check_skills(&id(D5)).await.unwrap_err(), ["skills"]);
    assert_eq!(
        r.rt.check_skills(&id(D6)).await.unwrap_err(),
        ["skills/alpha/SKILL.md"]
    );
    let queued = r.rt.suspended_copies();
    assert_eq!(queued.len(), 2);
    assert!(
        queued
            .iter()
            .all(|(_, f)| !f.contains(MARK) && !f.contains('\n'))
    );
    // The strict checks (verify, adopt after a restart).
    std::fs::create_dir_all(r.rt.workspace(&id(D7)).join("skills").join(&odd)).unwrap();
    let e = r.rt.verify(&rec3, &s3).await.unwrap_err();
    assert!(!format!("{e:?}").contains(MARK), "{e:?}");
    let e = r
        .restarted()
        .adopt(&s1, PeerExpect::Absent)
        .await
        .unwrap_err();
    assert!(!format!("{e:?}").contains(MARK), "{e:?}");
    let _ = rec1;
    // And no line of the log.
    let log = log_text();
    for line in log.lines() {
        assert!(!line.contains(MARK), "{line}");
    }
    assert!(!log.contains("forged line"));
}

/// A sync refused part-way (a tampered copy) marks the copies not yet
/// validated failed too: they get no task token until a sync succeeds.
#[cfg(unix)]
#[tokio::test]
async fn a_refused_sync_marks_the_copies_after_it_failed() {
    let r = RtRig::new();
    let skills = approve(&r.root.join("connector"), &[("alpha", "A")]);
    let s1 = r.spec(C1, Payer::Requester, pins(&skills));
    let s2 = r.spec(C2, Payer::Requester, pins(&skills));
    r.rt.create(&s1).await.unwrap();
    let rec2 = r.rt.create(&s2).await.unwrap();
    let mut c = r.config();
    c["agents"]["entries"][C1]["tools"]["allow"] = json!(["exec"]);
    std::fs::write(&r.gw.path, c.to_string()).unwrap();
    let mut bad = pins(&skills);
    bad.skills[0].sha256 = "0".repeat(64);
    let again = r.restarted();
    assert!(
        again
            .sync_all(&[
                (
                    InstanceSpec {
                        skills: bad,
                        ..s1.clone()
                    },
                    PeerExpect::Absent
                ),
                (s2.clone(), PeerExpect::Absent),
            ])
            .await
            .is_err()
    );
    let e = again
        .add_token(&rec2, &RuntimeToken::mint())
        .await
        .unwrap_err();
    assert_eq!(e.detail_code(), "copy_failed_sync");
}

/// A copy whose profile can't be registered again in a sync is a failed
/// one: no task token until a sync succeeds, its profile not served.
#[cfg(unix)]
#[tokio::test]
async fn a_failed_registration_marks_the_copy_failed() {
    let r = RtRig::new();
    let skills = approve(&r.root.join("connector"), &[("alpha", "A")]);
    let s1 = r.spec(C1, Payer::Requester, pins(&skills));
    let rec = r.rt.create(&s1).await.unwrap();
    *r.proxies.fail_add.lock().unwrap() = true;
    // The payer changes, so the profile is registered again, and fails.
    let moved = InstanceSpec {
        payer: Payer::Provider,
        ..s1.clone()
    };
    let report = r.rt.sync_all(&[(moved, PeerExpect::Absent)]).await.unwrap();
    assert!(report.failed.iter().any(|(i, _)| i.as_str() == C1));
    assert!(report.records.iter().all(|x| x.instance_id.as_str() != C1));
    let e =
        r.rt.add_token(&rec, &RuntimeToken::mint())
            .await
            .unwrap_err();
    assert_eq!(e.detail_code(), "copy_failed_sync");
    assert!(!r.proxies.enabled.lock().unwrap().contains(C1));
}

/// A copy whose record has no peer but whose config still has one (a live
/// task token left behind) is not adopted: it stays failed.
#[cfg(unix)]
#[tokio::test]
async fn adopt_refuses_a_leftover_peer() {
    let r = RtRig::new();
    let skills = approve(&r.root.join("connector"), &[("alpha", "A")]);
    let s1 = r.spec(C1, Payer::Requester, pins(&skills));
    let rec = r.rt.create(&s1).await.unwrap();
    let mut c = r.config();
    c["channels"]["a2a"]["peers"][C1] = json!({"token": "task-token-leftover-xxxxxxxx"});
    std::fs::write(&r.gw.path, c.to_string()).unwrap();
    let again = r.restarted();
    assert!(again.adopt(&s1, PeerExpect::Absent).await.is_err());
    let e = again
        .add_token(&rec, &RuntimeToken::mint())
        .await
        .unwrap_err();
    assert_eq!(e.detail_code(), "copy_failed_sync");
}

/// A sync that fails as a whole (here the config can't be read) marks
/// every copy it was given failed.
#[cfg(unix)]
#[tokio::test]
async fn a_failed_sync_marks_every_copy_failed() {
    let r = RtRig::new();
    let skills = approve(&r.root.join("connector"), &[("alpha", "A")]);
    let s1 = r.spec(C1, Payer::Requester, pins(&skills));
    let s2 = r.spec(C2, Payer::Requester, pins(&skills));
    let rec1 = r.rt.create(&s1).await.unwrap();
    let rec2 = r.rt.create(&s2).await.unwrap();
    std::fs::write(&r.gw.path, "not json").unwrap();
    assert!(
        r.rt.sync_all(&[(s1, PeerExpect::Absent), (s2, PeerExpect::Absent)])
            .await
            .is_err()
    );
    for rec in [&rec1, &rec2] {
        let e =
            r.rt.add_token(rec, &RuntimeToken::mint())
                .await
                .unwrap_err();
        assert_eq!(e.detail_code(), "copy_failed_sync");
    }
    assert!(r.proxies.enabled.lock().unwrap().is_empty());
}

/// A failed copy whose profile can't be disabled has it removed; when it
/// can't be removed either, the call fails rather than leave it serving
/// unnoticed.
#[cfg(unix)]
#[tokio::test]
async fn a_failed_copy_profile_is_removed_when_it_cant_be_disabled() {
    let r = RtRig::new();
    let skills = approve(&r.root.join("connector"), &[("alpha", "A")]);
    let s1 = r.spec(C1, Payer::Requester, pins(&skills));
    let s2 = r.spec(C2, Payer::Requester, pins(&skills));
    r.rt.create(&s1).await.unwrap();
    r.rt.create(&s2).await.unwrap();
    for c in [C1, C2] {
        let f = r.rt.workspace(&id(c)).join("skills/alpha/SKILL.md");
        std::fs::write(
            &f,
            "---\nname: alpha\ndescription: other\n---\nNot approved.\n",
        )
        .unwrap();
    }
    *r.proxies.fail_enable.lock().unwrap() = true;
    let again = r.restarted();
    assert!(again.adopt(&s1, PeerExpect::Absent).await.is_err());
    assert!(!r.proxies.profiles.lock().unwrap().contains_key(C1));
    *r.proxies.fail_remove.lock().unwrap() = true;
    let e = again.adopt(&s2, PeerExpect::Absent).await.unwrap_err();
    assert_eq!(e.detail_code(), "failed_copy_profile_still_served");
}

// ---- 12c PR 6a2 B2: the adapter's one template write with copies ----

/// The legacy Phase 1 config with no copy part: B's agent, the shared
/// template and its two channel-wide bindings to the shared agent.
#[cfg(unix)]
fn legacy(r: &Rig, peers: &BTreeMap<String, String>) -> Value {
    let mut c = base(&r.root);
    let (p, rep) = patch_with_slots(&c, "shared", &r.ws, peers, None, None, &[]).unwrap();
    merge(&mut c, &p, "", &rep);
    c
}

#[cfg(unix)]
fn write(
    config: &Value,
    ws: &str,
    t: &InstanceTemplate,
    slots: Option<&SlotTemplate>,
) -> Result<Value, TemplateError> {
    let (p, rep) =
        patch_with_instances(config, "shared", ws, &BTreeMap::new(), None, slots, &[], t)?;
    let mut out = config.clone();
    merge(&mut out, &p, "", &rep);
    Ok(out)
}

/// The write over a config that already holds the copies keeps them whole
/// and passes the copies' check with the shared entry unreachable; a second
/// write changes nothing.
#[cfg(unix)]
#[test]
fn the_template_write_with_copies_keeps_them_and_converges() {
    let r = Rig::new();
    let once = write(&r.config, &r.ws, &r.t, None).unwrap();
    r.verify(&once).unwrap();
    assert_eq!(once, r.config, "a config already in template is unchanged");
    let twice = write(&once, &r.ws, &r.t, None).unwrap();
    assert_eq!(twice, once);
    assert!(once["channels"]["a2a"]["peers"][C1]["token"].is_string());
    assert_eq!(
        once["channels"]["a2a"]["exposeAgents"],
        json!([NONE_AGENT]),
        "the shared agent is not exposed"
    );
}

/// The in-between state the plan rules out (`channel-wide bindings on the
/// shared agent while copy peers exist`) is converged in one patch: the
/// copies' peers and bindings survive, the bindings go to the dead end.
#[cfg(unix)]
#[test]
fn the_write_moves_the_shared_bindings_to_the_dead_end_in_one_patch() {
    let r = Rig::new();
    let mut c = r.config.clone();
    // Put the Phase 1 routing back (what an older start wrote) and expose
    // the shared agent again.
    let b = c["bindings"].as_array_mut().unwrap();
    b.retain(|x| !a2a_bindings(NONE_AGENT).contains(x));
    b.splice(0..0, a2a_bindings("shared"));
    c["channels"]["a2a"]["exposeAgents"] = json!(["shared"]);
    let healed = write(&c, &r.ws, &r.t, None).unwrap();
    r.verify(&healed).unwrap();
    assert_eq!(healed["bindings"][0], a2a_bindings(NONE_AGENT)[0]);
    assert!(
        !healed["bindings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["agentId"] == "shared"),
        "nothing routes to the shared agent"
    );
    for id_s in [C1, C2] {
        assert_eq!(
            healed["channels"]["a2a"]["peers"][id_s], r.config["channels"]["a2a"]["peers"][id_s],
            "a copy's peer token is kept"
        );
    }
}

/// With no copy yet the write is the shared template plus the dead end:
/// the shared entry exists, nothing reaches it.
#[cfg(unix)]
#[test]
fn the_write_with_no_copy_makes_the_dead_end_and_leaves_the_shared_entry_unreachable() {
    let r = Rig::new();
    let t = InstanceTemplate {
        none_workspace: r.t.none_workspace.clone(),
        copies: BTreeMap::new(),
    };
    std::fs::create_dir_all(&t.none_workspace).unwrap();
    let out = write(&legacy(&r, &BTreeMap::new()), &r.ws, &t, None).unwrap();
    verify_with_instances(
        &out.to_string(),
        Some(&r.root),
        "shared",
        &r.ws,
        &BTreeMap::new(),
        None,
        None,
        HeartbeatEra::Runner,
        &[],
        Some((&t, &r.root.join("state"))),
        crate::lockdown::GlobalToolsProfile::Refused,
        None,
    )
    .unwrap();
    assert!(out["agents"]["entries"]["shared"].is_object());
    assert!(out["agents"]["entries"][NONE_AGENT].is_object());
    assert_eq!(out["channels"]["a2a"]["exposeAgents"], json!([NONE_AGENT]));
}

/// A copy the template holds but whose peer token the config lacks is an
/// error before anything is written (the copies are synced first), and a
/// copy the connector does not hold is never overwritten or dropped: the
/// write refuses it as a reserved name.
#[cfg(unix)]
#[test]
fn the_write_refuses_a_missing_peer_token_and_an_unknown_copy() {
    let r = Rig::new();
    let mut c = r.config.clone();
    c["channels"]["a2a"]["peers"]
        .as_object_mut()
        .unwrap()
        .remove(C1);
    let e = write(&c, &r.ws, &r.t, None).unwrap_err().to_string();
    assert!(e.contains(C1) && e.contains("holds no token"), "{e}");
    // The same config, with C1 expected absent, writes.
    let mut t = r.t.clone();
    t.copies.get_mut(C1).unwrap().peer = PeerExpect::Absent;
    write(&c, &r.ws, &t, None).unwrap();
    // A template that does not know C2.
    let mut t = r.t.clone();
    t.copies.remove(C2);
    let e = write(&r.config, &r.ws, &t, None).unwrap_err().to_string();
    assert!(e.contains(C2) || e.contains("reserved"), "{e}");
}

/// A copy's own value with `$` is refused (the patch has no substitution),
/// as the single-copy create refuses it.
#[cfg(unix)]
#[test]
fn the_write_refuses_a_dollar_in_a_copy() {
    let r = Rig::new();
    let mut t = r.t.clone();
    t.copies.get_mut(C1).unwrap().provider["apiKey"] = json!("btyp_$HOME-xxxxxxxxxx");
    let e = write(&r.config, &r.ws, &t, None).unwrap_err().to_string();
    assert!(e.contains('$'), "{e}");
}

/// 12c 6a2 B2: a sync of no copy at all (a first start, or every copy
/// purged) makes the dead end, so the copies' check holds and the adapter
/// has a template to write with; it is a whole sync (the adapter serves).
#[cfg(unix)]
#[tokio::test]
async fn a_sync_of_no_copy_makes_the_dead_end() {
    let r = RtRig::new();
    assert!(!r.rt.is_synced(), "no sync yet");
    assert!(r.config()["agents"]["entries"].get(NONE_AGENT).is_none());
    let report = r.rt.sync_all(&[]).await.unwrap();
    assert!(report.records.is_empty() && report.failed.is_empty());
    assert!(r.rt.is_synced());
    let c = r.config();
    assert_eq!(
        c["agents"]["entries"][NONE_AGENT],
        none_entry(&r.rt.template().none_workspace)
    );
    assert_eq!(c["bindings"][0], a2a_bindings(NONE_AGENT)[0]);
    assert_eq!(c["channels"]["a2a"]["exposeAgents"], json!([NONE_AGENT]));
    check_instances(&c, &r.rt.template(), None, HeartbeatEra::Runner, false).unwrap();
    // Again: nothing to write.
    let patches = *r.gw.patches.lock().unwrap();
    let _ = r.rt.sync_all(&[]).await.unwrap();
    assert_eq!(*r.gw.patches.lock().unwrap(), patches);
    // A whole-sync failure clears it (B's own agent in the namespace).
    let mut c = r.config();
    c["agents"]["entries"]["rh-req-ffffffffffff"] = json!({"workspace": "/b/own"});
    std::fs::write(&r.gw.path, c.to_string()).unwrap();
    assert!(r.rt.sync_all(&[]).await.is_err());
    assert!(!r.rt.is_synced());
}

// ---- 12c 6a2 B3: per-copy classification of a mismatch ----

/// A named edit of a config.
type Edit = Box<dyn Fn(&mut Value)>;

/// The copies' own parts that differ, and nothing else: the check names the
/// copies, and putting only those back makes it pass.
#[cfg(unix)]
#[test]
fn a_mismatch_in_a_copys_own_parts_is_classified_to_that_copy() {
    let r = Rig::new();
    let era = HeartbeatEra::Runner;
    let classify = |c: &Value| classify_mismatch(c, &r.t, None, era, false);
    assert_eq!(classify(&r.config), Some(Vec::new()), "nothing differs");
    let mut c = r.config.clone();
    c["agents"]["entries"][C1]["tools"]["allow"] = json!(["exec"]);
    let got = classify(&c).expect("one copy's entry");
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0, C1);
    assert!(got[0].1.iter().all(|f| !f.contains("exec")), "{got:?}");
    // Two copies at once: both named, in the same pass.
    let mut c = r.config.clone();
    c["agents"]["entries"][C1]["tools"]["allow"] = json!(["exec"]);
    c["channels"]["a2a"]["peers"]
        .as_object_mut()
        .unwrap()
        .remove(C2);
    let got = classify(&c).expect("two copies");
    assert_eq!(
        got.iter().map(|(i, _)| i.as_str()).collect::<Vec<_>>(),
        [C1, C2]
    );
    // A copy's provider and its binding.
    let mut c = r.config.clone();
    let p2 = provider_name(&id(C2));
    c["models"]["providers"][&p2]["baseUrl"] = json!("http://127.0.0.1:1/v1");
    c["bindings"]
        .as_array_mut()
        .unwrap()
        .retain(|b| *b != instance_binding(C1));
    let got = classify(&c).expect("provider and binding");
    assert_eq!(got.len(), 2);
}

/// Anything outside a copy's own parts makes the whole failure global,
/// even beside a copy's own mismatch.
#[cfg(unix)]
#[test]
fn a_mismatch_outside_the_copies_is_never_classified_to_a_copy() {
    let r = Rig::new();
    let era = HeartbeatEra::Runner;
    let classify = |c: &Value| classify_mismatch(c, &r.t, None, era, false);
    let cases: Vec<(&str, Edit)> = vec![
        (
            "the dead end",
            Box::new(|c| c["agents"]["entries"][NONE_AGENT]["model"]["primary"] = json!("x/y")),
        ),
        (
            "exposeAgents",
            Box::new(|c| c["channels"]["a2a"]["exposeAgents"] = json!([NONE_AGENT, "shared"])),
        ),
        (
            "a channel-wide binding",
            Box::new(|c| c["bindings"][1]["agentId"] = json!("shared")),
        ),
        (
            "a stray copy-named peer",
            Box::new(|c| {
                c["channels"]["a2a"]["peers"]["rh-req-ffffffffffff"] =
                    json!({"token": "task-token-stray-xxxxxxxx"});
            }),
        ),
        (
            "a stray name elsewhere",
            Box::new(|c| c["talk"]["agentId"] = json!(C1)),
        ),
        // B3A-01: a binding that ties a copy to anything else is something
        // rewriting routes, not one copy drifting: global, on either side.
        (
            "a copy's peer bound to the shared agent",
            Box::new(|c| push_binding(c, "shared", C1)),
        ),
        (
            "a copy's peer bound to an agent of B's",
            Box::new(|c| push_binding(c, "main", C1)),
        ),
        (
            "a copy's peer bound to a slot",
            Box::new(|c| push_binding(c, "rh-slot-0", C1)),
        ),
        (
            "a copy's peer bound to another copy",
            Box::new(|c| push_binding(c, C2, C1)),
        ),
        (
            "a copy bound to another peer",
            Box::new(|c| push_binding(c, C1, "someone-else")),
        ),
        (
            "a copy bound to another copy's peer",
            Box::new(|c| push_binding(c, C1, C2)),
        ),
    ];
    for (why, f) in &cases {
        let mut c = r.config.clone();
        f(&mut c);
        assert_eq!(classify(&c), None, "{why}: global");
        // Beside a copy's own mismatch it stays global.
        c["agents"]["entries"][C1]["tools"]["allow"] = json!(["exec"]);
        assert_eq!(classify(&c), None, "{why} and a copy: global");
    }
}

/// A binding of `agent` for peer `peer`, the shape of a copy's own.
fn push_binding(c: &mut Value, agent: &str, peer: &str) {
    let mut b = instance_binding(C1);
    b["agentId"] = json!(agent);
    b["match"]["peer"]["id"] = json!(peer);
    c["bindings"].as_array_mut().unwrap().push(b);
}

/// B3A-01: a copy's own binding missing or repeated is that copy's alone.
#[cfg(unix)]
#[test]
fn a_copys_own_binding_missing_or_repeated_is_that_copys_alone() {
    let r = Rig::new();
    let era = HeartbeatEra::Runner;
    let classify = |c: &Value| classify_mismatch(c, &r.t, None, era, false);
    let mut c = r.config.clone();
    c["bindings"]
        .as_array_mut()
        .unwrap()
        .retain(|b| *b != instance_binding(C1));
    let got = classify(&c).expect("missing: the copy's alone");
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0, C1);
    let mut c = r.config.clone();
    c["bindings"]
        .as_array_mut()
        .unwrap()
        .push(instance_binding(C1));
    let got = classify(&c).expect("repeated: the copy's alone");
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0, C1);
}

/// B2-01: the dead end's patch makes `exposeAgents` the dead end and the
/// slots it is given, whatever the file holds now.
#[cfg(unix)]
#[test]
fn the_dead_end_patch_owns_expose_agents() {
    let r = Rig::new();
    let slot = |ids: &[&str]| SlotTemplate {
        entries: ids.iter().map(|s| ((*s).to_owned(), Vec::new())).collect(),
        peers: BTreeMap::new(),
        providers: Vec::new(),
    };
    let ours = slot(&["rh-slot-0", "rh-slot-1"]);
    let (p, rep) =
        dead_end_patch(&r.config, "shared", &r.t.none_workspace, None, Some(&ours)).unwrap();
    assert_eq!(
        p["channels"]["a2a"]["exposeAgents"],
        json!([NONE_AGENT, "rh-slot-0", "rh-slot-1"]),
        "slots on, none in the file"
    );
    assert!(rep.contains(&"channels.a2a.exposeAgents".to_owned()));
    // The file holds slots, the connector has none now (Mode 3 turned off).
    let mut c = r.config.clone();
    c["channels"]["a2a"]["exposeAgents"] = json!([NONE_AGENT, "rh-slot-0", "rh-slot-1"]);
    let (p, _) = dead_end_patch(&c, "shared", &r.t.none_workspace, None, None).unwrap();
    assert_eq!(p["channels"]["a2a"]["exposeAgents"], json!([NONE_AGENT]));
    // Already as wanted: nothing is written.
    let (p, _) = dead_end_patch(&r.config, "shared", &r.t.none_workspace, None, None).unwrap();
    assert!(p.get("channels").is_none(), "{p}");
}

/// B2-02: copies set up with other slots than the adapter's say so.
#[cfg(unix)]
#[test]
fn is_for_compares_the_slots() {
    let r = RtRig::new();
    let path = r.cfg.config_path.clone();
    let slot = |ids: &[&str]| SlotTemplate {
        entries: ids.iter().map(|s| ((*s).to_owned(), Vec::new())).collect(),
        peers: BTreeMap::new(),
        providers: Vec::new(),
    };
    assert!(r.rt.is_for("shared", &path, None));
    assert!(!r.rt.is_for("other", &path, None));
    assert!(!r.rt.is_for("shared", &path, Some(&slot(&["rh-slot-0"]))));
    assert!(!r.rt.is_for("shared", &path.join("x"), None));
}

/// B2-02: the era is one value, set once by the adapter.
#[cfg(unix)]
#[test]
fn the_era_is_one_value_the_adapter_sets() {
    let r = RtRig::new();
    assert_eq!(r.rt.era(), HeartbeatEra::Runner);
    r.rt.set_era(HeartbeatEra::Retired);
    assert_eq!(r.rt.era(), HeartbeatEra::Retired);
}

/// B1B-07: a measure refuses a tree nested deeper than the bound instead of
/// recursing without one.
#[cfg(unix)]
#[tokio::test]
async fn a_measure_of_a_tree_nested_too_deep_fails() {
    let r = RtRig::new();
    let s = r.spec(C1, Payer::Requester, CarriedSkills::default());
    let rec = r.rt.create(&s).await.unwrap();
    let mut deep = r.rt.workspace(&id(C1));
    for _ in 0..70 {
        deep.push("d");
    }
    std::fs::create_dir_all(&deep).unwrap();
    let e = r.rt.measure(&rec).await.unwrap_err();
    assert_eq!(
        e,
        RuntimeError::Write {
            detail_code: "tree_too_deep".into()
        },
        "the depth bound is named, not any I/O error"
    );
}

/// B3A-06 (R842-04): a directory that is not there is zero in the walk. The
/// two new `read_dir` arms (a directory that vanishes between the metadata
/// look and the read, an entry that vanishes while listed) need a hook
/// between the two calls the walk makes on the real filesystem; none exists,
/// so only the missing-root case is driven here.
/// A directory that is not there is zero in the walk (it may
/// vanish between the look and the read), a saturating sum never wraps.
#[cfg(unix)]
#[test]
fn a_measure_walk_counts_what_is_gone_as_zero() {
    let d = tempfile::tempdir().unwrap();
    assert_eq!(super::dir_size(&d.path().join("not-there")).unwrap(), 0);
    std::fs::create_dir_all(d.path().join("a/b")).unwrap();
    std::fs::write(d.path().join("a/b/f"), vec![0u8; 10]).unwrap();
    std::fs::write(d.path().join("a/g"), vec![0u8; 5]).unwrap();
    assert_eq!(super::dir_size(d.path()).unwrap(), 15);
}

/// B1B-05: the verify a retried copy goes through covers what a start
/// checks per copy: the config (file and live), the skills on disk, the
/// gateway's skills and tools. A skill file changed after the copy fails
/// the verify.
#[cfg(unix)]
#[tokio::test]
async fn verify_covers_the_skills_on_disk() {
    let r = RtRig::new();
    let skills = approve(&r.root.join("connector"), &[("alpha", "A text")]);
    let s = r.spec(C1, Payer::Requester, pins(&skills));
    let rec = r.rt.create(&s).await.unwrap();
    r.rt.verify(&rec, &s).await.unwrap();
    let dir = r.rt.workspace(&id(C1)).join("skills/alpha");
    let skill = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.is_file())
        .expect("a carried skill file");
    std::fs::write(&skill, "changed outside the connector").unwrap();
    assert!(
        r.rt.verify(&rec, &s).await.is_err(),
        "the skill on disk is read"
    );
}

/// 12c 6a2 B3b: `may_serve` is the runtime's own flag (the whole sync good,
/// the copy held, not failed), and a copy it may not serve is never
/// switched on.
#[cfg(unix)]
#[tokio::test]
async fn a_copy_the_runtime_may_not_serve_is_never_switched_on() {
    let r = RtRig::new();
    let skills = approve(&r.root.join("connector"), &[("alpha", "A")]);
    let s1 = r.spec(C1, Payer::Requester, pins(&skills));
    let rec = r.rt.create(&s1).await.unwrap();
    r.rt.add_token(&rec, &RuntimeToken::mint()).await.unwrap();
    // No whole sync yet: nothing is servable.
    assert!(!r.rt.may_serve(&id(C1)));
    assert!(r.rt.set_profile_enabled(&id(C1), true).is_err());
    let report =
        r.rt.sync_all(&[(s1.clone(), PeerExpect::Present)])
            .await
            .unwrap();
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert!(r.rt.may_serve(&id(C1)));
    assert!(!r.rt.may_serve(&id(C2)), "a copy the runtime does not hold");
    r.rt.set_profile_enabled(&id(C1), true).unwrap();
    assert!(r.proxies.enabled.lock().unwrap().contains(C1));
    r.rt.set_profile_enabled(&id(C1), false).unwrap();
    assert!(!r.proxies.enabled.lock().unwrap().contains(C1));
    // A sync that fails the copy: not servable, never switched on.
    let mut bad = pins(&skills);
    bad.skills[0].sha256 = "0".repeat(64);
    let report =
        r.rt.sync_all(&[(
            InstanceSpec {
                skills: bad,
                ..s1.clone()
            },
            PeerExpect::Present,
        )])
        .await
        .unwrap();
    assert_eq!(report.failed.len(), 1);
    assert!(r.rt.copy_failed(&id(C1)));
    assert!(!r.rt.may_serve(&id(C1)));
    assert_eq!(
        r.rt.set_profile_enabled(&id(C1), true),
        Err("copy_not_served".to_owned())
    );
    assert!(!r.proxies.enabled.lock().unwrap().contains(C1));
    r.rt.set_profile_enabled(&id(C1), false).unwrap();
    // A sync that succeeds again makes it servable; a whole-sync failure
    // makes nothing servable.
    let report = r.rt.sync_all(&[(s1, PeerExpect::Absent)]).await.unwrap();
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert!(r.rt.may_serve(&id(C1)));
    r.rt.force_unsynced();
    assert!(!r.rt.may_serve(&id(C1)));
}

// ---- 12c 6a2 B5i (B2-03): the way back from per_requester ----

/// After the last purge the config still holds the dead end: `rh-none`, its
/// provider, both channel-wide `a2a` bindings routed to it, `exposeAgents`.
/// `leave_copies` takes exactly those out, and the config is the one a
/// shared agent had before any copy (the shared adapter's own check then
/// passes: `the_shared_adapter_starts_after_leaving_copies`).
#[cfg(unix)]
#[tokio::test]
async fn leaving_after_the_last_purge_restores_the_shared_shape() {
    let r = RtRig::new();
    let before = r.config();
    let before_bytes = std::fs::read(&r.gw.path).unwrap();
    let s = r.spec(C1, Payer::Requester, CarriedSkills::default());
    r.rt.create(&s).await.unwrap();
    r.rt.purge(&RuntimeRecord::bare(id(C1))).await.unwrap();
    // What the last purge leaves behind.
    let left = r.config();
    assert!(left.pointer("/agents/entries/rh-none").is_some());
    assert!(left.pointer("/models/providers/batonly-none").is_some());
    assert!(left.to_string().contains("rh-none"));
    assert_ne!(left, before, "the dead end is still there");
    // The way back.
    known(&r.rt, &[C1]);
    let did = r.rt.leave_copies().await.unwrap();
    assert_eq!(
        did,
        LeftCopies {
            copies: 0,
            dead_end: true,
            // The runtime's purge leaves the copy's workspace to the
            // manager; with the manager gone it is removed here.
            workspaces: 1,
            foreign_providers: 0,
            unknown_copies: 0
        }
    );
    let after = r.config();
    assert!(!after.to_string().contains("rh-none"), "{after}");
    assert!(!after.to_string().contains("rh-req-"), "{after}");
    assert_eq!(after, before, "back to the shared shape");
    assert_eq!(
        std::fs::read(&r.gw.path).unwrap(),
        before_bytes,
        "the file itself is the same bytes"
    );
    assert!(!r.root.join("state/agents").join(NONE_AGENT).exists());
    // Again: nothing to do, nothing written.
    let patches = *r.gw.patches.lock().unwrap();
    assert_eq!(r.rt.leave_copies().await.unwrap(), LeftCopies::default());
    assert_eq!(*r.gw.patches.lock().unwrap(), patches);
}

/// A copy the config names but no record holds (a crash between the
/// manager's tombstone and the runtime's purge) goes too, and with it the
/// text under `<state>/agents/<id>`.
#[cfg(unix)]
#[tokio::test]
async fn leaving_also_purges_a_copy_no_record_holds() {
    let r = RtRig::new();
    let before = r.config();
    let s = r.spec(C1, Payer::Requester, CarriedSkills::default());
    r.rt.create(&s).await.unwrap();
    let dir = r.root.join("state/agents").join(C1).join("agent");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("openclaw-agent.sqlite"), "a requester's text").unwrap();
    let again = r.restarted();
    // No record: left alone and reported.
    let did = again.leave_copies().await;
    assert_eq!(
        did.as_ref().map(|d| (d.unknown_copies, d.dead_end)).ok(),
        Some((2, false)),
        "{did:?}"
    );
    assert!(
        r.config().to_string().contains(C1),
        "an unrecorded copy stays"
    );
    known(&again, &[C1]);
    let did = again.leave_copies().await.unwrap();
    assert_eq!(did.copies, 1);
    assert!(did.dead_end);
    assert_eq!(did.workspaces, 1);
    assert_eq!(r.config(), before);
    assert!(!r.root.join("state/agents").join(C1).exists());
    assert!(
        !r.rt.workspace(&id(C1)).exists(),
        "the copy's workspace is gone"
    );
}

/// Only what the connector made goes: a crash-left copy workspace (named as a
/// copy, with the connector's disclosure block) is removed, also when the
/// config holds nothing of it; a directory with a copy's name that the
/// connector did not write, a directory with another name, a link, and the
/// shared agent's own workspace stay.
#[cfg(unix)]
#[tokio::test]
async fn leaving_removes_only_workspaces_the_connector_made() {
    let r = RtRig::new();
    let ns = r.rt.namespace_root();
    let mine = ns.join(C1);
    std::fs::create_dir_all(&mine).unwrap();
    OpenClawInstances::write_workspace(&mine, &[]).unwrap();
    std::fs::write(mine.join("notes.txt"), "a requester's file").unwrap();
    // One an earlier connector wrote, with the block from before C22 (the
    // disclosure rule alone).
    let earlier = ns.join("rh-req-cccccccccccc");
    std::fs::create_dir_all(&earlier).unwrap();
    std::fs::write(
        earlier.join("AGENTS.md"),
        format!(
            "{}\n{}\n{}\n",
            crate::disclosure::AGENTS_MD_BEGIN,
            crate::disclosure::SKILL_DISCLOSURE_RULE,
            crate::disclosure::AGENTS_MD_END
        ),
    )
    .unwrap();
    // B's lookalike: a copy's name, no disclosure block.
    let lookalike = ns.join(C2);
    std::fs::create_dir_all(&lookalike).unwrap();
    std::fs::write(lookalike.join("AGENTS.md"), "B's own notes").unwrap();
    // Another name, even with the block.
    let other = ns.join("my-notes");
    std::fs::create_dir_all(&other).unwrap();
    OpenClawInstances::write_workspace(&other, &[]).unwrap();
    // A link with a copy's name to B's own directory.
    let b_dir = r.root.join("ws-main");
    let link = ns.join("rh-req-aaaaaaaaaaaa");
    std::os::unix::fs::symlink(&b_dir, &link).unwrap();
    // Named and marked like a copy's, but no record ever held it.
    let unrecorded = ns.join("rh-req-bbbbbbbbbbbb");
    std::fs::create_dir_all(&unrecorded).unwrap();
    OpenClawInstances::write_workspace(&unrecorded, &[]).unwrap();
    let shared = ns.join("shared");
    assert!(shared.exists(), "the shared agent's workspace exists");
    known(
        &r.rt,
        &[C1, C2, "rh-req-aaaaaaaaaaaa", "rh-req-cccccccccccc"],
    );
    let did = r.rt.leave_copies().await.unwrap();
    assert_eq!(did.workspaces, 2);
    assert_eq!(did.unknown_copies, 1);
    assert!(
        unrecorded.exists(),
        "a marked lookalike with no record stays"
    );
    assert!(!mine.exists(), "the connector's own leftover is gone");
    assert!(!earlier.exists(), "an earlier connector's leftover is gone");
    assert!(lookalike.join("AGENTS.md").exists(), "B's lookalike stays");
    assert!(other.exists(), "another name stays");
    assert!(link.exists() && b_dir.exists(), "a link is never followed");
    assert!(shared.exists(), "the shared agent's workspace stays");
}

/// A `rh-none` entry that is B's (not shaped as the connector writes it)
/// is never removed: the way back refuses and writes nothing.
#[cfg(unix)]
#[tokio::test]
async fn leaving_never_removes_a_b_owned_rh_none() {
    let r = RtRig::new();
    let mut c = r.config();
    c["agents"]["entries"][NONE_AGENT] =
        json!({"workspace": "/home/b/mine", "model": {"primary": "openai/gpt-4o"}});
    std::fs::write(&r.gw.path, c.to_string()).unwrap();
    let before = r.config();
    let e = r.rt.leave_copies().await.unwrap_err();
    assert_eq!(e.detail_code(), "not_batonly_copy");
    assert_eq!(r.config(), before, "nothing written");
    // The same for a lookalike copy entry.
    let mut c = r.config();
    c["agents"]["entries"]
        .as_object_mut()
        .unwrap()
        .remove(NONE_AGENT);
    c["agents"]["entries"]["rh-req-ffffffffffff"] = json!({"workspace": "/home/b/mine",
        "model": {"primary": format!("batonly-proxy-ffffffffffff/{MODEL}")}});
    std::fs::write(&r.gw.path, c.to_string()).unwrap();
    let before = r.config();
    known(&r.rt, &["rh-req-ffffffffffff"]);
    assert!(r.rt.leave_copies().await.is_err());
    assert_eq!(r.config(), before);
}

/// With Mode 3 slots on, the idle provider is the slots' too: it stays, and
/// the slots stay in `exposeAgents` after the shared agent.
#[test]
fn the_leave_patch_keeps_what_mode_3_slots_use() {
    let ns = Path::new("/ns");
    // Built with the platform's own separator: `leave_patch` compares the entry
    // with `ns.join(NONE_AGENT)`, which is `/ns\rh-none` on Windows.
    let none = none_entry(ns.join(NONE_AGENT).to_str().unwrap());
    let current = json!({
        "agents": {"entries": {NONE_AGENT: none}},
        "models": {"providers": {IDLE_PROVIDER: idle_provider()}},
        "bindings": [a2a_bindings(NONE_AGENT)[0], a2a_bindings(NONE_AGENT)[1], {"agentId":"main","match":{"channel":"telegram"}}],
        "channels": {"a2a": {"exposeAgents": [NONE_AGENT, "rh-slot-0"]}},
    });
    let (patch, replace) = leave_patch(&current, "shared", ns, true).unwrap().unwrap();
    assert!(patch.pointer("/models/providers").is_none(), "{patch}");
    assert_eq!(
        patch["channels"]["a2a"]["exposeAgents"],
        json!(["shared", "rh-slot-0"])
    );
    assert_eq!(replace, vec!["channels.a2a.exposeAgents".to_owned()]);
    let b = patch["bindings"].as_array().unwrap();
    assert_eq!(b[..2], a2a_bindings("shared"));
    assert_eq!(b.len(), 3, "B's own binding stays");
    // Slots off: the provider goes too.
    let (patch, _) = leave_patch(&current, "shared", ns, false).unwrap().unwrap();
    assert_eq!(patch["models"]["providers"][IDLE_PROVIDER], Value::Null);
}

/// B5I-01: a provider with a copy's name is the connector's only when its
/// contents are what the connector writes. B's own `batonly-proxy-<hex>`
/// provider survives the clean-up and the sweep's orphan removal; the
/// connector's own orphan provider is still removed.
#[cfg(unix)]
#[tokio::test]
async fn a_providers_name_alone_does_not_make_it_the_connectors() {
    let r = RtRig::new();
    let foreign = json!({"baseUrl": "https://api.example/v1", "apiKey": "sk-b-owned-key-0123456789",
        "api": "openai-completions", "models": [{"id": "gpt", "name": "gpt"}]});
    let ours = instance_provider(&target(), "btyp_profile-token-two-xxxx");
    let name = |c: &str| provider_name(&id(c));
    let c3 = "rh-req-cccccccccccc";
    let mut c = r.config();
    c["models"]["providers"][name(C1)] = foreign.clone();
    c["models"]["providers"][name(C2)] = ours.clone();
    // Same shape as the connector's, valid port, model and token, but no
    // record ever held this id.
    c["models"]["providers"][name(c3)] = ours.clone();
    // Shaped like the connector's but a port the writer refuses.
    let mut port0 = ours;
    port0["baseUrl"] = json!("http://127.0.0.1:0/v1");
    c["models"]["providers"][name("rh-req-dddddddddddd")] = port0.clone();
    std::fs::write(&r.gw.path, c.to_string()).unwrap();
    let all_known = |_: &InstanceId| true;
    assert_eq!(
        foreign_copy_providers(&r.config(), &all_known),
        vec![name(C1), name("rh-req-dddddddddddd")]
    );
    let only_c2 = |i: &InstanceId| i.as_str() == C2;
    assert_eq!(
        foreign_copy_providers(&r.config(), &only_c2).len(),
        3,
        "C1 (foreign contents), C3 and the port-0 one"
    );
    // The sweep's removal: unrecorded is left alone.
    let e = r.rt.remove_orphan(&id(c3)).await.unwrap_err();
    assert_eq!(e.detail_code(), "unknown_copy");
    // B's contents under a recorded id: still B's.
    known(&r.rt, &[C1, C2, "rh-req-dddddddddddd"]);
    let e = r.rt.remove_orphan(&id(C1)).await.unwrap_err();
    assert_eq!(e.detail_code(), "not_batonly_copy");
    assert_eq!(r.config()["models"]["providers"][name(C1)], foreign);
    // The way back.
    let again = r.restarted();
    known(&again, &[C1, C2, "rh-req-dddddddddddd"]);
    let did = again.leave_copies().await.unwrap();
    assert_eq!(
        did.foreign_providers, 3,
        "C1, the unrecorded C3, the port-0 one"
    );
    assert_eq!(did.copies, 1);
    let after = r.config();
    assert_eq!(
        after["models"]["providers"][name(C1)],
        foreign,
        "B's survives"
    );
    assert_eq!(
        after["models"]["providers"][name(c3)],
        instance_provider(&target(), "btyp_profile-token-two-xxxx"),
        "a lookalike with no record survives"
    );
    assert!(
        after["models"]["providers"].get(name(C2)).is_none(),
        "ours goes"
    );
}

/// B5I-06: when `batonly-shared/` is a link, nothing under what it leads to
/// is deleted, whatever its names and marks say.
#[cfg(unix)]
#[tokio::test]
async fn a_linked_workspace_root_is_never_followed() {
    let r = RtRig::new();
    let ns = r.rt.namespace_root();
    let outside = r.root.join("users-tree");
    std::fs::create_dir_all(outside.join(C1)).unwrap();
    OpenClawInstances::write_workspace(&outside.join(C1), &[]).unwrap();
    std::fs::remove_dir_all(&ns).unwrap();
    std::os::unix::fs::symlink(&outside, &ns).unwrap();
    known(&r.rt, &[C1]);
    let did = r.rt.leave_copies().await.unwrap();
    assert_eq!(did.workspaces, 0);
    assert!(outside.join(C1).exists(), "the linked-to tree is untouched");
}

/// B5I-06b: the dead end's own workspace goes through the same guarded
/// delete as every other. With `batonly-shared/` a link and an exact
/// `rh-none` entry in the config, the clean-up runs (it takes the entry
/// out) but the real `rh-none` directory in the linked-to tree stays.
#[cfg(unix)]
#[tokio::test]
async fn the_dead_ends_workspace_is_not_deleted_through_a_linked_root() {
    let r = RtRig::new();
    let s = r.spec(C1, Payer::Requester, CarriedSkills::default());
    r.rt.create(&s).await.unwrap();
    r.rt.purge(&RuntimeRecord::bare(id(C1))).await.unwrap();
    assert!(
        r.config().pointer("/agents/entries/rh-none").is_some(),
        "an exact rh-none entry"
    );
    let ns = r.rt.namespace_root();
    let users = r.root.join("users-tree");
    std::fs::rename(&ns, &users).unwrap();
    std::fs::create_dir_all(users.join("rh-none")).unwrap();
    std::fs::write(users.join("rh-none/notes.txt"), "the user's").unwrap();
    std::os::unix::fs::symlink(&users, &ns).unwrap();
    let did = r.rt.leave_copies().await.unwrap();
    assert!(did.dead_end, "the config part of the clean-up ran");
    assert!(
        users.join("rh-none/notes.txt").exists(),
        "nothing under the linked-to tree was deleted"
    );
}

/// What the adapter's file check says of `rt`'s template and the config.
#[cfg(unix)]
fn file_check(r: &RtRig, rt: &OpenClawInstances) -> Result<(), TemplateError> {
    let ws = r.root.join("batonly-shared/shared");
    verify_with_instances(
        &std::fs::read_to_string(&r.gw.path).unwrap(),
        Some(&r.root),
        "shared",
        ws.to_str().unwrap(),
        &BTreeMap::new(),
        None,
        None,
        HeartbeatEra::Runner,
        &[],
        Some((&rt.template(), &r.root.join("state"))),
        crate::lockdown::GlobalToolsProfile::Refused,
        None,
    )
}

/// Replace copy `c`'s workspace by a link to where it was moved.
#[cfg(unix)]
fn link_workspace(r: &RtRig, c: &str) {
    let ws = r.rt.workspace(&id(c));
    let aside = r.root.join(format!("aside-{c}"));
    std::fs::rename(&ws, &aside).unwrap();
    std::os::unix::fs::symlink(&aside, &ws).unwrap();
}

/// G4: a copy the sync cannot take in fails alone. Its workspace is a link
/// at the start: the sync holds it with no peer, and the adapter's file
/// check still passes for the other copy (the failed copy's files are not
/// checked as a served copy's are; its entry and provider still are, and
/// nothing routes to it).
#[cfg(unix)]
#[tokio::test]
async fn a_copy_the_sync_cannot_take_in_fails_alone_and_the_check_passes() {
    let r = RtRig::new();
    let skills = approve(&r.root.join("connector"), &[("alpha", "A")]);
    let s1 = r.spec(C1, Payer::Requester, pins(&skills));
    let s2 = r.spec(C2, Payer::Requester, pins(&skills));
    let rec1 = r.rt.create(&s1).await.unwrap();
    let rec2 = r.rt.create(&s2).await.unwrap();
    r.rt.add_token(&rec1, &RuntimeToken::mint()).await.unwrap();
    r.rt.add_token(&rec2, &RuntimeToken::mint()).await.unwrap();
    // The connector restarts with C1's workspace a link.
    link_workspace(&r, C1);
    let again = r.restarted();
    let report = again
        .sync_all(&[
            (s1.clone(), PeerExpect::Present),
            (s2.clone(), PeerExpect::Present),
        ])
        .await
        .unwrap();
    assert!(report.failed.iter().any(|(i, _)| i.as_str() == C1));
    assert!(report.records.iter().any(|x| x.instance_id.as_str() == C2));
    assert!(again.copy_failed(&id(C1)) && !again.copy_failed(&id(C2)));
    let cfg = r.config();
    assert!(
        cfg["channels"]["a2a"]["peers"].get(C1).is_none(),
        "the failed copy has no peer"
    );
    assert!(cfg["channels"]["a2a"]["peers"].get(C2).is_some());
    // Fail closed for C1: no task token, no spending.
    let e = again
        .add_token(&rec1, &RuntimeToken::mint())
        .await
        .unwrap_err();
    assert_eq!(e.detail_code(), "copy_failed_sync");
    assert!(!r.proxies.enabled.lock().unwrap().contains(C1));
    // The adapter's check passes: the other copy serves.
    file_check(&r, &again).expect("one failed copy does not fail the runtime's check");
    // A failed copy whose entry is changed is still refused (the exempt
    // part is its files on disk only).
    let mut c = r.config();
    c["agents"]["entries"][C1]["tools"]["allow"] = json!(["exec"]);
    std::fs::write(&r.gw.path, c.to_string()).unwrap();
    assert!(file_check(&r, &again).is_err());
}

/// The other way: a copy the sync took in (no failure recorded) whose
/// workspace becomes a link while it runs is still refused by the check.
#[cfg(unix)]
#[tokio::test]
async fn a_served_copy_whose_workspace_becomes_a_link_is_still_refused() {
    let r = RtRig::new();
    let skills = approve(&r.root.join("connector"), &[("alpha", "A")]);
    let s1 = r.spec(C1, Payer::Requester, pins(&skills));
    let s2 = r.spec(C2, Payer::Requester, pins(&skills));
    let rec1 = r.rt.create(&s1).await.unwrap();
    let rec2 = r.rt.create(&s2).await.unwrap();
    r.rt.add_token(&rec1, &RuntimeToken::mint()).await.unwrap();
    r.rt.add_token(&rec2, &RuntimeToken::mint()).await.unwrap();
    let again = r.restarted();
    let _ = again
        .sync_all(&[
            (s1.clone(), PeerExpect::Present),
            (s2.clone(), PeerExpect::Present),
        ])
        .await
        .unwrap();
    file_check(&r, &again).unwrap();
    link_workspace(&r, C1);
    let e = file_check(&r, &again).unwrap_err().to_string();
    assert!(e.contains("symlink"), "{e}");
}

/// Item 963 follow-up (Tess, 16 Dec 11:07): a friend is removed and a new
/// friend joins while the removed friend's copy is being purged. OpenClaw's
/// `agents.delete` took the removed copy's entry out, but the connector had
/// stopped waiting and the purge failed; the new friend's create then
/// failed its check on the removed copy's missing entry, and the friend
/// was turned away. A copy being purged is accepted with each part exactly
/// as written or gone: the new copy is made, and the purge finishes later.
#[tokio::test]
async fn a_create_during_a_purge_cut_short_goes_through() {
    let r = RtRig::new();
    let s1 = r.spec(C1, Payer::Requester, CarriedSkills::default());
    r.rt.create(&s1).await.unwrap();
    *r.gw.delete_agent_cut.lock().unwrap() = true;
    assert!(r.rt.purge(&RuntimeRecord::bare(id(C1))).await.is_err());
    let cfg: Value = serde_json::from_str(&std::fs::read_to_string(&r.gw.path).unwrap()).unwrap();
    assert!(
        cfg.pointer(&format!("/agents/entries/{C1}")).is_none(),
        "OpenClaw removed it"
    );
    // The new friend's copy: made and checked.
    let s2 = r.spec(C2, Payer::Requester, CarriedSkills::default());
    let rec2 = r.rt.create(&s2).await.unwrap();
    r.rt.verify(&rec2, &s2).await.unwrap();
    // The purge asked again finishes ("not found": OpenClaw already did).
    // Where the connector can't empty OpenClaw's archive read cache (not
    // Unix), the purge ends with that residual, reported once by design; the
    // copy is gone all the same (the manager does not hold a purge up on it).
    match r.rt.purge(&RuntimeRecord::bare(id(C1))).await {
        Ok(()) => {}
        Err(e) if cfg!(not(unix)) && e.is_residual() => {}
        Err(e) => panic!("{e:?}"),
    }
    assert!(!r.rt.template().has(C1));
    r.rt.verify(&rec2, &s2).await.unwrap();
}

/// A copy being purged is accepted only with each part as written or gone:
/// one that something else changed meanwhile still refuses a create.
#[tokio::test]
async fn a_changed_leftover_of_a_copy_being_purged_still_refuses() {
    let r = RtRig::new();
    let s1 = r.spec(C1, Payer::Requester, CarriedSkills::default());
    r.rt.create(&s1).await.unwrap();
    *r.gw.delete_agent_cut.lock().unwrap() = true;
    assert!(r.rt.purge(&RuntimeRecord::bare(id(C1))).await.is_err());
    // The removed copy's provider, still there, changed by someone else.
    let mut cfg: Value =
        serde_json::from_str(&std::fs::read_to_string(&r.gw.path).unwrap()).unwrap();
    let pname = provider_name(&id(C1));
    cfg["models"]["providers"][&pname]["baseUrl"] = json!("https://elsewhere.test/v1");
    std::fs::write(&r.gw.path, cfg.to_string()).unwrap();
    let s2 = r.spec(C2, Payer::Requester, CarriedSkills::default());
    let e = r.rt.create(&s2).await.unwrap_err().to_string();
    assert!(e.contains(&pname), "{e}");
}

/// Item 937, Tess's values while sharing ran with copies: the two
/// channel-wide `a2a` bindings to `rh-none` and `exposeAgents`
/// `["rh-none"]`. Stripped for the copies (`connector doctor` with the
/// agent's copies on), they are the shared agent's own again; anything the
/// connector did not write is left as it was, for the lockdown to refuse.
#[test]
fn strip_copies_takes_out_exactly_tess_dead_end() {
    let tess = serde_json::json!({
        "bindings": [
            {"agentId": "rh-none", "match": {"accountId": "default", "channel": "a2a"}},
            {"agentId": "rh-none", "match": {"accountId": "*", "channel": "a2a"}},
        ],
        "channels": {"a2a": {"exposeAgents": ["rh-none"]}},
        "agents": {"entries": {"shared": {}, "rh-none": {}, "rh-req-0123456789ab": {}, "rh-req-x": {}}},
    });
    let ids = copy_entry_ids(&tess);
    assert_eq!(
        ids,
        ["rh-req-0123456789ab"],
        "only what parses as a copy ID"
    );
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    let s = strip_copies(&tess, "shared", &ids, false);
    assert_eq!(s["bindings"], serde_json::json!(a2a_bindings("shared")));
    assert_eq!(
        s["channels"]["a2a"]["exposeAgents"],
        serde_json::json!(["shared"])
    );
    let entries = s["agents"]["entries"].as_object().unwrap();
    assert!(entries.contains_key("shared") && entries.contains_key("rh-req-x"));
    assert!(!entries.contains_key("rh-none") && !entries.contains_key("rh-req-0123456789ab"));
    // A binding that is not exactly the connector's stays, to be refused.
    let mut odd = tess.clone();
    odd["bindings"][1]["match"]["accountId"] = serde_json::json!("other");
    let s = strip_copies(&odd, "shared", &ids, false);
    assert!(
        s["bindings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["agentId"] == "rh-none"),
        "{s}"
    );
}
