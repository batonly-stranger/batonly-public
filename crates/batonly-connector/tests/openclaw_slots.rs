//! OpenClaw's Mode 3 slots (#22, mode3.md § 7.2, § 7.4, § 7.6) against the
//! fake OpenClaw gateway and operator side: the pool in the template, the
//! assign / free / quarantine state machine, the read-back checks, the slot
//! binding the wrapper reads, and fresh `contextId`s.
#![cfg(unix)]
#![allow(
    clippy::too_many_lines,
    clippy::assert_is_empty,
    clippy::many_single_char_names
)]

mod openclaw_fake;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use batonly_connector::mode3::registry::{AttemptLookup as _, FileRegistry, SlotRecordState};
use batonly_connector::mode3::{AttemptName, Mode3Runtime, template};
use batonly_connector::runtime::openclaw::OpenClawControl as _;
use batonly_connector::runtime::openclaw::slots::{
    self, SlotLease, SlotRelease, SlotRequest, SlotsConfig,
};
use batonly_connector::runtime::openclaw::{OpenClawAdapter, OpenClawConfig, shared_config};
use batonly_connector::runtime::{LOCKDOWN_PREFIX, Readiness, RuntimeAdapter as _};
use openclaw_fake::{FakeControl, FakeOpenClaw, Session};
use serde_json::{Value, json};

const AGENT: &str = "shared";
const TEMPLATE_AGENT: &str = "research";
const WRAPPER: &str = "/opt/batonly/bin/batonly-ssh";

struct T {
    oc: FakeOpenClaw,
    control: Arc<FakeControl>,
    cfg: OpenClawConfig,
    data: PathBuf,
    _dir: tempfile::TempDir,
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

/// An approved OpenClaw Mode 3 template for [`TEMPLATE_AGENT`].
fn approve_template(connector_dir: &Path) {
    let root =
        template::template_root(connector_dir, Mode3Runtime::OpenClaw, TEMPLATE_AGENT).unwrap();
    std::fs::create_dir_all(root.join("skills/greet")).unwrap();
    std::fs::write(
        root.join("AGENTS.md"),
        format!("# Research\n{}", template::agents_md_block()),
    )
    .unwrap();
    std::fs::write(root.join("SOUL.md"), "careful\n").unwrap();
    std::fs::write(
        root.join("skills/greet/SKILL.md"),
        "---\nname: greet\ndescription: greets\n---\nSay hi.\n",
    )
    .unwrap();
    let t = template::scan(connector_dir, Mode3Runtime::OpenClaw, TEMPLATE_AGENT).unwrap();
    template::save_approval(
        connector_dir,
        &template::Approval {
            version: template::APPROVAL_VERSION,
            runtime: Mode3Runtime::OpenClaw,
            agent: TEMPLATE_AGENT.into(),
            hash: t.hash,
            files: t.files,
            skills: t.skills,
            approved_at: 0,
        },
    )
    .unwrap();
}

fn mode2_endpoint() -> batonly_connector::mode2::ProxyEndpoint {
    batonly_connector::mode2::ProxyEndpoint {
        port: 18_791,
        profile_token: batonly_proxy::Secret::new("btyp_profile-token-slots"),
        model: "openai/gpt-4o-mini".into(),
        probe_secret: batonly_proxy::Secret::generate_probe(),
    }
}

async fn setup() -> T {
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let oc = FakeOpenClaw::start(AGENT).await;
    let config_path = write_base(&root, oc.port());
    let control = FakeControl::new(&oc, &config_path);
    let data = root.join("data");
    let connector_dir = data.join("connector");
    std::fs::create_dir_all(&connector_dir).unwrap();
    approve_template(&connector_dir);
    let mut cfg = openclaw_fake::adapter_config(
        &oc.url,
        AGENT,
        config_path,
        &root,
        root.join("journal.json"),
    );
    cfg.settle = Duration::ZERO;
    cfg.live_check_interval = Duration::ZERO;
    cfg.stop_wait = Duration::from_millis(300);
    cfg.stop_poll = Duration::from_millis(5);
    cfg.mode2 = Some(mode2_endpoint());
    let mut sc = SlotsConfig::new(
        slots::DEFAULT_SLOTS,
        data.clone(),
        connector_dir,
        WRAPPER.into(),
    );
    // The recovery window has its own test.
    sc.recovery_window = Duration::ZERO;
    cfg.mode3_slots = Some(sc);
    T {
        oc,
        control,
        cfg,
        data,
        _dir: dir,
    }
}

impl T {
    async fn adapter(&self) -> OpenClawAdapter {
        OpenClawAdapter::start(self.cfg.clone(), self.control.clone())
            .await
            .unwrap()
    }
    fn config(&self) -> Value {
        json5::from_str(&std::fs::read_to_string(&self.cfg.config_path).unwrap()).unwrap()
    }
    fn edit(&self, f: impl FnOnce(&mut Value)) {
        let mut c = self.config();
        f(&mut c);
        std::fs::write(
            &self.cfg.config_path,
            serde_json::to_string_pretty(&c).unwrap(),
        )
        .unwrap();
    }
    fn registry(&self) -> FileRegistry {
        FileRegistry::in_data_dir(&self.data)
    }
    fn idle(&self, slot: &str) -> Value {
        slots::idle_entry(
            self.data.join("mode3-slots").join(slot).to_str().unwrap(),
            WRAPPER,
        )
    }
    /// A session in the slot, running or not.
    fn session(&self, lease: &SlotLease, active: bool) {
        self.oc.lock().sessions.insert(
            lease.session_key.clone(),
            Session {
                messages: vec![json!({"role": "user", "content": "work"})],
                active,
            },
        );
    }
}

/// The model token these tests mint for attempt `att` (one per attempt).
fn token_of(att: &str) -> String {
    format!("btyp_tok-{att}")
}

fn attempt(s: &str) -> AttemptName {
    AttemptName::new(s).unwrap()
}

async fn assign(a: &OpenClawAdapter, task: &str, att: &str) -> SlotLease {
    a.assign_slot(&SlotRequest {
        agent: TEMPLATE_AGENT,
        task,
        attempt: &attempt(att),
        model_token: &token_of(att),
    })
    .await
    .unwrap()
}

fn ready(r: &Readiness) -> bool {
    matches!(r, Readiness::Ready { .. })
}

/// The pool is written once, at start, with the Phase 1 template: idle
/// entries, one peer and one peer binding per slot, the slots in
/// `exposeAgents`. A restart rotates the slot peers' tokens (never adopts
/// tokens found in the config). The card lists agents in `agents.entries`
/// order (here `rh-slot-0`, `rh-slot-1`, `shared`), which readiness accepts.
#[tokio::test]
async fn the_pool_is_part_of_the_template() {
    let t = setup().await;
    let a = t.adapter().await;
    assert!(ready(&a.readiness().await));
    let c = t.config();
    for s in ["rh-slot-0", "rh-slot-1"] {
        assert_eq!(c["agents"]["entries"][s], t.idle(s), "{s}");
        assert!(t.data.join("mode3-slots").join(s).is_dir());
        let tok = c["channels"]["a2a"]["peers"][s]["token"].as_str().unwrap();
        assert_eq!(tok.len(), 64);
        // No credentials for a slot without an attempt.
        assert!(a.submit_credentials(s).is_err());
    }
    assert_eq!(
        c["channels"]["a2a"]["exposeAgents"],
        json!([AGENT, "rh-slot-0", "rh-slot-1"])
    );
    assert_eq!(
        c["bindings"],
        json!([
            shared_config::a2a_bindings(AGENT)[0],
            shared_config::a2a_bindings(AGENT)[1],
            slots::slot_binding("rh-slot-0"),
            slots::slot_binding("rh-slot-1"),
        ])
    );
    assert_eq!(
        c["agents"]["entries"][AGENT]["model"]["primary"],
        "batonly-mode2/openai/gpt-4o-mini"
    );
    assert_eq!(
        t.oc.lock().skills,
        ["rh-slot-0", "rh-slot-1", AGENT],
        "the card's order is not exposeAgents'"
    );
    let tokens = c["channels"]["a2a"]["peers"].clone();
    // The credentials carry the slot peer's token.
    let l = assign(&a, "t0", "a0").await;
    let cr = a.submit_credentials(&l.slot).unwrap();
    assert_eq!(cr.peer, l.slot);
    assert_eq!(cr.token, tokens[&l.slot]["token"].as_str().unwrap());
    assert_eq!(cr.context_id, l.context_id);
    assert!(!format!("{cr:?}").contains(&cr.token));
    a.turn_resolved(&l.session_key);
    assert_eq!(
        a.release_slot(&l.slot).await.unwrap(),
        SlotRelease::Quarantined
    );
    drop(a);
    let a = t.adapter().await;
    assert!(ready(&a.readiness().await));
    let rotated = t.config()["channels"]["a2a"]["peers"].clone();
    for s in ["rh-slot-0", "rh-slot-1"] {
        assert_ne!(rotated[s]["token"], tokens[s]["token"], "{s}");
    }
    // Slot 0 came back quarantined (its turn left no session); a new
    // gateway process seen and the window passed, a recheck frees it.
    *t.control.pid.lock().unwrap() += 1;
    assert!(ready(&a.readiness().await));
    a.recheck_quarantined().await;
    assert_eq!(a.slots().unwrap().free_count(), 2);
}

/// #428: memory dreaming runs over every agent's workspace, slots included,
/// and has no per-agent switch. With the pool, the template still turns it
/// off and readiness refuses it on; the pool removes its files from the
/// idle workspaces at start; an attempt's workspace holds only the approved
/// copy, is never reused, and is deleted when the slot is freed, so a
/// previous attempt's dreaming output can't carry over.
#[tokio::test]
async fn slots_run_without_memory_dreaming() {
    let t = setup().await;
    let idle0 = t.data.join("mode3-slots/rh-slot-0");
    std::fs::create_dir_all(idle0.join("memory/.dreams/session-corpus")).unwrap();
    std::fs::write(idle0.join("DREAMS.md"), "x").unwrap();
    std::fs::write(idle0.join("MEMORY.md"), "x").unwrap();
    let a = t.adapter().await;
    assert_eq!(
        t.config()["plugins"],
        batonly_connector::lockdown::openclaw_plugins_template()
    );
    for gone in ["memory", "DREAMS.md", "MEMORY.md"] {
        assert!(!idle0.join(gone).exists(), "{gone}");
    }
    assert!(ready(&a.readiness().await));

    // An attempt's workspace: the approved files only, then dreaming's
    // output appears in it (as if it had run), and the slot is freed.
    let off = json!({"search": {"enabled": false}});
    assert_eq!(
        t.config()["agents"]["entries"]["rh-slot-0"]["memory"],
        off,
        "idle"
    );
    let l = assign(&a, "t1", "a1").await;
    assert_eq!(
        t.config()["agents"]["entries"][&l.slot]["memory"],
        off,
        "assigned"
    );
    let mut names: Vec<String> = std::fs::read_dir(&l.workspace)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["AGENTS.md", "SOUL.md", "skills"]);
    std::fs::create_dir_all(l.workspace.join("memory/.dreams")).unwrap();
    std::fs::write(l.workspace.join("MEMORY.md"), "A's turn").unwrap();
    // Dreaming turned back on with the slot assigned: not ready.
    t.edit(|c| {
        c["plugins"]["entries"]["memory-core"]["config"]["dreaming"]["enabled"] = json!(true);
    });
    assert!(!ready(&a.readiness().await));
    t.edit(|c| {
        c["plugins"]["entries"]["memory-core"]["config"]["dreaming"]["enabled"] = json!(false);
    });
    assert!(ready(&a.readiness().await));
    assert_eq!(a.release_slot(&l.slot).await.unwrap(), SlotRelease::Freed);
    assert!(!l.workspace.exists(), "the attempt's workspace is deleted");
    // The next attempt on the slot starts from the template again.
    let l2 = assign(&a, "t2", "a2").await;
    assert_eq!(l2.slot, l.slot);
    assert!(!l2.workspace.join("MEMORY.md").exists());
    assert!(!l2.workspace.join("memory").exists());
}

/// Assign writes only the slot's entry, in the assigned shape, checks it
/// (file, live, `sandbox explain`, `tools.catalog`) and binds the slot;
/// release frees it. Every attempt gets a fresh `contextId`.
#[tokio::test]
async fn assign_and_free() {
    let t = setup().await;
    let a = t.adapter().await;
    let reg = t.registry();
    let p0 = t.control.patch_count();
    let l1 = assign(&a, "t1", "a1").await;
    assert_eq!(l1.slot, "rh-slot-0");
    assert_eq!(t.control.patch_count(), p0 + 1, "one config patch");
    {
        let patches = t.control.patches.lock().unwrap();
        let (patch, replace) = patches.last().unwrap();
        assert_eq!(
            replace,
            &[
                "agents.entries.rh-slot-0",
                "models.providers.batonly-mode3-0"
            ]
        );
        let keys: Vec<&String> = patch["agents"]["entries"]
            .as_object()
            .unwrap()
            .keys()
            .collect();
        assert_eq!(keys, ["rh-slot-0"], "only the slot's entry");
        let provs: Vec<&String> = patch["models"]["providers"]
            .as_object()
            .unwrap()
            .keys()
            .collect();
        assert_eq!(provs, ["batonly-mode3-0"], "and only its provider");
        assert!(patch.get("channels").is_none() && patch.get("bindings").is_none());
    }
    assert_eq!(
        t.control.explains.lock().unwrap().last().unwrap(),
        "rh-slot-0"
    );
    let entry = &t.config()["agents"]["entries"]["rh-slot-0"];
    assert_eq!(entry["sandbox"]["ssh"]["target"], "batonly@rh-a1");
    assert_eq!(entry["sandbox"]["ssh"]["command"], WRAPPER);
    assert_eq!(
        entry["workspace"],
        t.data.join("mode3/t1/openclaw").to_str().unwrap()
    );
    assert!(l1.workspace.join("AGENTS.md").is_file());
    assert!(l1.workspace.join("skills/greet/SKILL.md").is_file());
    assert_eq!(
        l1.session_key,
        format!(
            "agent:rh-slot-0:a2a:default:direct:rh-slot-0:{}",
            l1.context_id
        )
    );
    assert_eq!(a.slots().unwrap().lease("rh-slot-0"), Some(l1.clone()));
    // The wrapper's binding.
    reg.check_openclaw_slot(&attempt("a1")).unwrap();
    assert!(reg.check_openclaw_slot(&attempt("a2")).is_err());
    assert!(ready(&a.readiness().await));

    let l2 = assign(&a, "t2", "a2").await;
    assert_eq!(l2.slot, "rh-slot-1");
    let e = a
        .assign_slot(&SlotRequest {
            agent: TEMPLATE_AGENT,
            task: "t3",
            attempt: &attempt("a3"),
            model_token: "btyp_tok-a3",
        })
        .await
        .unwrap_err();
    assert!(e.to_string().contains("no free slot"), "{e}");
    assert!(!t.data.join("mode3/t3").exists());

    // No session ever ran: freed at once.
    assert_eq!(
        a.release_slot("rh-slot-0").await.unwrap(),
        SlotRelease::Freed
    );
    assert_eq!(
        t.config()["agents"]["entries"]["rh-slot-0"],
        t.idle("rh-slot-0")
    );
    assert!(reg.check_openclaw_slot(&attempt("a1")).is_err());
    assert!(!l1.workspace.exists());
    assert!(t.control.aborts.lock().unwrap().is_empty());
    assert!(a.release_slot("rh-slot-0").await.is_err(), "not assigned");
    assert!(ready(&a.readiness().await));

    // The slot is reused with a new contextId; none ever repeats.
    let mut seen: HashSet<String> = [l1.context_id.clone(), l2.context_id.clone()].into();
    for i in 3..8 {
        let l = assign(&a, &format!("t{i}"), &format!("a{i}")).await;
        assert_eq!(l.slot, "rh-slot-0");
        assert!(seen.insert(l.context_id.clone()), "contextId reused");
        assert_eq!(a.release_slot(&l.slot).await.unwrap(), SlotRelease::Freed);
    }
    // A reserved attempt name.
    assert!(
        a.assign_slot(&SlotRequest {
            agent: TEMPLATE_AGENT,
            task: "t9",
            attempt: &attempt("idle"),
            model_token: "btyp_tok-idle",
        })
        .await
        .is_err()
    );
}

/// A slot whose session still runs is stopped (`sessions.abort`) before it
/// is freed; one that keeps running is quarantined: written idle, unbound,
/// and not reused until the session is seen ended.
#[tokio::test]
async fn a_running_session_is_stopped_or_the_slot_quarantined() {
    let t = setup().await;
    let a = t.adapter().await;
    let reg = t.registry();

    let l = assign(&a, "t1", "a1").await;
    t.session(&l, true);
    assert_eq!(a.release_slot(&l.slot).await.unwrap(), SlotRelease::Freed);
    assert_eq!(
        *t.control.aborts.lock().unwrap(),
        std::slice::from_ref(&l.session_key)
    );

    let l = assign(&a, "t2", "a2").await;
    assert_eq!(l.slot, "rh-slot-0");
    t.session(&l, true);
    *t.control.abort_ignored.lock().unwrap() = true;
    assert_eq!(
        a.release_slot(&l.slot).await.unwrap(),
        SlotRelease::Quarantined
    );
    assert_eq!(
        t.config()["agents"]["entries"]["rh-slot-0"],
        t.idle("rh-slot-0")
    );
    assert_eq!(a.slots().unwrap().quarantined(), ["rh-slot-0"]);
    let recs = reg.slot_records().unwrap();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].state, SlotRecordState::Quarantined);
    assert!(reg.check_openclaw_slot(&attempt("a2")).is_err());
    assert!(ready(&a.readiness().await));

    // The next attempt gets the other slot.
    let l3 = assign(&a, "t3", "a3").await;
    assert_eq!(l3.slot, "rh-slot-1");
    assert!(
        a.assign_slot(&SlotRequest {
            agent: TEMPLATE_AGENT,
            task: "t4",
            attempt: &attempt("a4"),
            model_token: "btyp_tok-a4",
        })
        .await
        .is_err()
    );
    // The quarantined session ends: the slot is free again.
    t.oc.lock().sessions.get_mut(&l.session_key).unwrap().active = false;
    let l4 = assign(&a, "t4", "a4").await;
    assert_eq!(l4.slot, "rh-slot-0");
    assert!(a.slots().unwrap().quarantined().is_empty());
}

/// A slow gateway call must not run the stop wait out between a
/// `sessions.abort` and the pass that sees it worked: a session the release
/// stopped is deleted before the release returns, however long its first
/// pass took. (It once returned with the stopped session still there when
/// that pass outlasted `stop_wait`.) One that keeps running gets that one
/// pass more, without another abort, and no more.
#[tokio::test]
async fn a_slow_pass_still_deletes_the_session_it_stopped() {
    let mut t = setup().await;
    t.cfg.stop_wait = Duration::from_millis(20);
    let a = t.adapter().await;
    let l = assign(&a, "t1", "a1").await;
    t.session(&l, true);
    // Another key on the slot agent.
    t.oc.lock()
        .sessions
        .insert(format!("agent:{}:main", l.slot), Session::default());
    // Every transcript read outlasts the whole stop wait.
    *t.control.history_delay.lock().unwrap() = Duration::from_millis(40);
    assert_eq!(a.release_slot(&l.slot).await.unwrap(), SlotRelease::Freed);
    assert_eq!(
        *t.control.aborts.lock().unwrap(),
        std::slice::from_ref(&l.session_key)
    );
    assert!(t.oc.lock().sessions.is_empty());

    // The same with no wait at all (a recheck, the purge before reuse).
    t.oc.lock().sessions.insert(
        "agent:rh-slot-0:cron:x".to_owned(),
        Session {
            messages: vec![json!({"role": "user", "content": "x"})],
            active: true,
        },
    );
    let l2 = assign(&a, "t2", "a2").await;
    assert_eq!(l2.slot, "rh-slot-0");
    assert!(t.oc.lock().sessions.is_empty());

    // A session that keeps running: one pass after the abort, then the
    // release gives up and the slot is quarantined.
    t.session(&l2, true);
    *t.control.abort_ignored.lock().unwrap() = true;
    let reads = *t.control.history_reads.lock().unwrap();
    assert_eq!(
        a.release_slot(&l2.slot).await.unwrap(),
        SlotRelease::Quarantined
    );
    assert_eq!(*t.control.history_reads.lock().unwrap() - reads, 2);
    assert_eq!(t.control.aborts.lock().unwrap().len(), 3);
    assert!(t.oc.lock().sessions.contains_key(&l2.session_key));
}

/// A read-back that shows a widened slot fails the assignment: the slot is
/// written idle again and freed, its record and workspace removed. A
/// widened entry in the file later is a lockdown refusal.
#[tokio::test]
async fn a_widened_slot_is_refused() {
    let t = setup().await;
    let a = t.adapter().await;
    let reg = t.registry();
    let mut explain = json!({
        "agentId": "rh-slot-0",
        "sandbox": {"mode": "all", "backend": "ssh", "workspaceAccess": "none",
                    "sessionIsSandboxed": true,
                    "tools": {"allow": slots::SLOT_TOOLS, "deny": slots::slot_deny_list()}},
        "elevated": {"enabled": false, "allowedByConfig": true},
    });
    *t.control.explain_override.lock().unwrap() = Some(explain.clone());
    let e = a
        .assign_slot(&SlotRequest {
            agent: TEMPLATE_AGENT,
            task: "t1",
            attempt: &attempt("a1"),
            model_token: "btyp_tok-a1",
        })
        .await
        .unwrap_err();
    assert!(e.to_string().contains("elevated"), "{e}");
    assert_eq!(
        t.config()["agents"]["entries"]["rh-slot-0"],
        t.idle("rh-slot-0")
    );
    assert!(reg.slot_records().unwrap().is_empty());
    assert!(!t.data.join("mode3/t1/openclaw").exists());
    assert_eq!(a.slots().unwrap().free_count(), 2);
    // A catalog with a tool nobody reviewed.
    explain["elevated"]["allowedByConfig"] = json!(false);
    *t.control.explain_override.lock().unwrap() = Some(explain);
    t.control.catalog.lock().unwrap()["groups"][0]["tools"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id": "brand_new_tool"}));
    assert!(
        a.assign_slot(&SlotRequest {
            agent: TEMPLATE_AGENT,
            task: "t1",
            attempt: &attempt("a1"),
            model_token: "btyp_tok-a1",
        })
        .await
        .is_err()
    );
    assert_eq!(a.slots().unwrap().free_count(), 2);
    *t.control.explain_override.lock().unwrap() = None;
    *t.control.catalog.lock().unwrap() = serde_json::from_str(
        &std::fs::read_to_string(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/openclaw-tools-catalog.json"),
        )
        .unwrap(),
    )
    .unwrap();

    // An unapproved edit of the template: refused before any write.
    let root = template::template_root(
        &t.cfg.mode3_slots.as_ref().unwrap().connector_dir,
        Mode3Runtime::OpenClaw,
        TEMPLATE_AGENT,
    )
    .unwrap();
    let soul = root.join("SOUL.md");
    std::fs::write(&soul, "edited\n").unwrap();
    let before = t.control.patch_count();
    assert!(
        a.assign_slot(&SlotRequest {
            agent: TEMPLATE_AGENT,
            task: "t1",
            attempt: &attempt("a1"),
            model_token: "btyp_tok-a1",
        })
        .await
        .is_err()
    );
    assert_eq!(t.control.patch_count(), before);
    std::fs::write(&soul, "careful\n").unwrap();

    // Assigned, then widened in the file behind the connector's back.
    let l = assign(&a, "t1", "a1").await;
    for (what, f) in [
        (
            "elevated",
            Box::new(|c: &mut Value| {
                c["agents"]["entries"]["rh-slot-0"]["tools"]["elevated"]["enabled"] = json!(true);
            }) as Box<dyn Fn(&mut Value)>,
        ),
        (
            "identityData",
            Box::new(|c: &mut Value| {
                c["agents"]["entries"]["rh-slot-0"]["sandbox"]["ssh"]["identityData"] = json!("k");
            }),
        ),
        (
            "another command",
            Box::new(|c: &mut Value| {
                c["agents"]["entries"]["rh-slot-0"]["sandbox"]["ssh"]["command"] =
                    json!("/usr/bin/ssh");
            }),
        ),
        (
            "idle slot armed",
            Box::new(|c: &mut Value| {
                c["agents"]["entries"]["rh-slot-1"]["tools"]["deny"] = json!([]);
            }),
        ),
        (
            "talk on a slot",
            Box::new(|c: &mut Value| c["talk"]["agentId"] = json!("rh-slot-1")),
        ),
    ] {
        let good = t.config();
        t.edit(|c| f(c));
        match a.readiness().await {
            Readiness::Unavailable(why) => {
                assert!(why.starts_with(LOCKDOWN_PREFIX), "{what}: {why}");
            }
            r => panic!("{what}: {r:?}"),
        }
        std::fs::write(
            &t.cfg.config_path,
            serde_json::to_string_pretty(&good).unwrap(),
        )
        .unwrap();
    }
    assert!(ready(&a.readiness().await));
    assert_eq!(a.release_slot(&l.slot).await.unwrap(), SlotRelease::Freed);
}

/// The live skills check (#588) in `check_assigned` refuses a slot whose
/// `skills.status` names an extra skill not in the approved list: the slot
/// goes back to idle and no turn runs.
#[tokio::test]
async fn live_skills_extra_skill_refuses() {
    let t = setup().await;
    let a = t.adapter().await;
    // The gateway reports a skill "rogue" that is not in the template.
    let ws_pat = t
        .data
        .join("mode3/t1/openclaw")
        .to_string_lossy()
        .into_owned();
    *t.control.skills_status_override.lock().unwrap() = Some(json!({"skills": [
        {"name": "greet", "source": "openclaw-workspace", "modelVisible": true,
         "filePath": format!("{ws_pat}/skills/greet/SKILL.md")},
        {"name": "rogue", "source": "openclaw-workspace", "modelVisible": true,
         "filePath": format!("{ws_pat}/skills/rogue/SKILL.md")}
    ]}));
    let e = a
        .assign_slot(&SlotRequest {
            agent: TEMPLATE_AGENT,
            task: "t1",
            attempt: &attempt("a1"),
            model_token: "btyp_tok-a1",
        })
        .await
        .unwrap_err();
    assert!(e.to_string().contains("rogue"), "{e}");
    assert_eq!(
        t.config()["agents"]["entries"]["rh-slot-0"],
        t.idle("rh-slot-0"),
        "slot returned to idle"
    );
    assert_eq!(a.slots().unwrap().free_count(), 2);
    assert!(
        a.submit_credentials("rh-slot-0").is_err(),
        "no turn can run on the refused slot"
    );
    *t.control.skills_status_override.lock().unwrap() = None;
}

/// The live skills check refuses when an approved skill is missing from
/// `skills.status`.
#[tokio::test]
async fn live_skills_missing_skill_refuses() {
    let t = setup().await;
    let a = t.adapter().await;
    // The gateway reports no skills at all, but the template approves "greet".
    *t.control.skills_status_override.lock().unwrap() = Some(json!({"skills": []}));
    let e = a
        .assign_slot(&SlotRequest {
            agent: TEMPLATE_AGENT,
            task: "t1",
            attempt: &attempt("a1"),
            model_token: "btyp_tok-a1",
        })
        .await
        .unwrap_err();
    assert!(e.to_string().contains("greet"), "{e}");
    assert_eq!(
        t.config()["agents"]["entries"]["rh-slot-0"],
        t.idle("rh-slot-0"),
    );
    assert_eq!(a.slots().unwrap().free_count(), 2);
    assert!(
        a.submit_credentials("rh-slot-0").is_err(),
        "no turn can run on the refused slot"
    );
    *t.control.skills_status_override.lock().unwrap() = None;
}

/// The live skills check refuses when a skill's file path does not match
/// the workspace copy.
#[tokio::test]
async fn live_skills_wrong_path_refuses() {
    let t = setup().await;
    let a = t.adapter().await;
    // The gateway says "greet" is read from elsewhere.
    *t.control.skills_status_override.lock().unwrap() = Some(json!({"skills": [
        {"name": "greet", "source": "openclaw-workspace", "modelVisible": true,
         "filePath": "/tmp/elsewhere/skills/greet/SKILL.md"}
    ]}));
    let e = a
        .assign_slot(&SlotRequest {
            agent: TEMPLATE_AGENT,
            task: "t1",
            attempt: &attempt("a1"),
            model_token: "btyp_tok-a1",
        })
        .await
        .unwrap_err();
    assert!(e.to_string().contains("greet"), "{e}");
    assert_eq!(
        t.config()["agents"]["entries"]["rh-slot-0"],
        t.idle("rh-slot-0"),
    );
    assert_eq!(a.slots().unwrap().free_count(), 2);
    assert!(
        a.submit_credentials("rh-slot-0").is_err(),
        "no turn can run on the refused slot"
    );
    *t.control.skills_status_override.lock().unwrap() = None;
}

/// The live skills check refuses when `skills.status` returns an error.
#[tokio::test]
async fn live_skills_status_error_refuses() {
    let t = setup().await;
    let a = t.adapter().await;
    *t.control.skills_status_error.lock().unwrap() = Some(
        batonly_connector::runtime::AdapterError::Unavailable("gateway unreachable".into()),
    );
    let e = a
        .assign_slot(&SlotRequest {
            agent: TEMPLATE_AGENT,
            task: "t1",
            attempt: &attempt("a1"),
            model_token: "btyp_tok-a1",
        })
        .await
        .unwrap_err();
    assert!(e.to_string().contains("gateway unreachable"), "{e}");
    assert_eq!(
        t.config()["agents"]["entries"]["rh-slot-0"],
        t.idle("rh-slot-0"),
    );
    assert_eq!(a.slots().unwrap().free_count(), 2);
    assert!(
        a.submit_credentials("rh-slot-0").is_err(),
        "no turn can run on the refused slot"
    );
    *t.control.skills_status_error.lock().unwrap() = None;
}

/// A workshop skill in the slot agent's workshop directory is refused at
/// assign: OpenClaw exempts workshop skills from the agent filter, so one
/// there would reach the model outside the approved list.
#[tokio::test]
async fn workshop_skill_in_slot_refuses() {
    let t = setup().await;
    let a = t.adapter().await;
    // Plant a workshop skill for the slot agent in OpenClaw's state dir.
    let state_dir = t.cfg.state_dir.as_ref().unwrap();
    let ws_dir = state_dir.join("agents/rh-slot-0/agent/workshop-skills/learned");
    std::fs::create_dir_all(&ws_dir).unwrap();
    std::fs::write(
        ws_dir.join("SKILL.md"),
        "---\ndescription: learned\n---\nlearned.\n",
    )
    .unwrap();
    let e = a
        .assign_slot(&SlotRequest {
            agent: TEMPLATE_AGENT,
            task: "t1",
            attempt: &attempt("a1"),
            model_token: "btyp_tok-a1",
        })
        .await
        .unwrap_err();
    assert!(e.to_string().contains("workshop"), "{e}");
    assert_eq!(
        t.config()["agents"]["entries"]["rh-slot-0"],
        t.idle("rh-slot-0"),
    );
    assert_eq!(a.slots().unwrap().free_count(), 2);
    // Clean up and verify assign works again.
    std::fs::remove_dir_all(state_dir.join("agents/rh-slot-0")).unwrap();
    let l = assign(&a, "t2", "a2").await;
    assert_eq!(l.slot, "rh-slot-0");
    assert_eq!(a.release_slot(&l.slot).await.unwrap(), SlotRelease::Freed);
}

/// A connector that restarts with slots still recorded quarantines them
/// (their sessions may run), writes them idle, and frees each once its
/// session is seen ended.
#[tokio::test]
async fn a_restart_quarantines_slots_left_in_use() {
    let t = setup().await;
    let a = t.adapter().await;
    let l = assign(&a, "t1", "a1").await;
    t.session(&l, true);
    drop(a);
    let a = t.adapter().await;
    assert!(ready(&a.readiness().await));
    assert_eq!(
        t.config()["agents"]["entries"]["rh-slot-0"],
        t.idle("rh-slot-0")
    );
    assert_eq!(a.slots().unwrap().quarantined(), ["rh-slot-0"]);
    assert_eq!(
        t.registry().slot_records().unwrap()[0].state,
        SlotRecordState::Quarantined
    );
    assert!(t.registry().check_openclaw_slot(&attempt("a1")).is_err());
    // Still running (the stop doesn't take): the next attempt takes slot 1.
    *t.control.abort_ignored.lock().unwrap() = true;
    let l2 = assign(&a, "t2", "a2").await;
    assert_eq!(l2.slot, "rh-slot-1");
    assert_ne!(l2.context_id, l.context_id);
    a.release_slot(&l2.slot).await.unwrap();
    // Ended: freed by the recheck.
    *t.control.abort_ignored.lock().unwrap() = false;
    t.oc.lock().sessions.get_mut(&l.session_key).unwrap().active = false;
    a.recheck_quarantined().await;
    assert!(a.slots().unwrap().quarantined().is_empty());
    assert!(t.registry().slot_records().unwrap().is_empty());

    // An entry left assigned without a record (its session key unknown):
    // quarantined until every session of the slot agent is gone.
    let l = assign(&a, "t3", "a3").await;
    t.session(&l, true);
    *t.control.abort_ignored.lock().unwrap() = true;
    drop(a);
    t.registry().remove_slot(&l.slot).unwrap();
    let a = t.adapter().await;
    assert_eq!(
        a.slots().unwrap().quarantined(),
        std::slice::from_ref(&l.slot)
    );
    assert_eq!(t.config()["agents"]["entries"][&l.slot], t.idle(&l.slot));
    a.recheck_quarantined().await;
    assert_eq!(
        a.slots().unwrap().quarantined(),
        std::slice::from_ref(&l.slot),
        "a session of the slot agent still runs"
    );
    t.oc.lock().sessions.get_mut(&l.session_key).unwrap().active = false;
    a.recheck_quarantined().await;
    assert!(a.slots().unwrap().quarantined().is_empty());
    assert!(!t.oc.lock().sessions.contains_key(&l.session_key));
}

/// With Mode 3 off again, the template write removes every slot (entries,
/// bindings, peers), and a slot entry left in the file is refused.
#[tokio::test]
async fn slots_off_removes_the_pool() {
    let t = setup().await;
    let a = t.adapter().await;
    assign(&a, "t1", "a1").await;
    drop(a);
    let mut cfg = t.cfg.clone();
    cfg.mode3_slots = None;
    let a = OpenClawAdapter::start(cfg, t.control.clone())
        .await
        .unwrap();
    assert!(ready(&a.readiness().await));
    let c = t.config();
    let entries = c["agents"]["entries"].as_object().unwrap();
    assert!(
        !entries.keys().any(|k| k.starts_with("rh-slot-")),
        "{entries:?}"
    );
    assert_eq!(c["channels"]["a2a"]["exposeAgents"], json!([AGENT]));
    assert!(
        c["channels"]["a2a"]["peers"]
            .as_object()
            .unwrap()
            .is_empty()
    );
    assert_eq!(c["bindings"], json!(shared_config::a2a_bindings(AGENT)));
    assert!(c.pointer("/models/providers/batonly-none").is_none());
    assert!(a.slots().is_none());
    t.edit(|c| c["agents"]["entries"]["rh-slot-0"] = json!({}));
    assert!(!ready(&a.readiness().await));
}

/// An agent of B's own in the slot namespace is refused, never deleted or
/// overwritten: with slots off, and with slots on.
#[tokio::test]
async fn b_s_own_rh_slot_agent_is_refused() {
    let t = setup().await;
    let ws = t.data.join("b-own");
    std::fs::create_dir_all(&ws).unwrap();
    t.edit(|c| {
        c["agents"]["entries"]["rh-slot-0"] = json!({"workspace": ws.to_str().unwrap()});
    });
    let mut off = t.cfg.clone();
    off.mode3_slots = None;
    assert!(
        OpenClawAdapter::start(off, t.control.clone())
            .await
            .is_err()
    );
    let e = OpenClawAdapter::start(t.cfg.clone(), t.control.clone())
        .await
        .unwrap_err();
    assert!(
        e.to_string()
            .contains("agent_id_reserved (agent=rh-slot-0, prefix=rh-): "),
        "{e}"
    );
    assert_eq!(
        t.config()["agents"]["entries"]["rh-slot-0"]["workspace"],
        ws.to_str().unwrap(),
        "B's agent is left as it was"
    );
}

/// B's agent-to-agent patterns never reach the slots: the first Mode 3
/// start narrows a list written before any slot existed, and afterwards a
/// pattern that could match a slot is refused in the file (where the
/// slots are taken out before the lockdown runs) and in what the gateway
/// runs. An agent of B's own with a reserved ID is refused by name.
#[tokio::test]
async fn agent_to_agent_patterns_never_reach_the_slots() {
    let t = setup().await;
    t.edit(|c| {
        c["tools"] = json!({"agentToAgent": {"allow": ["main", "r*", "*-0", "*slot*"]}});
    });
    let a = t.adapter().await;
    assert!(ready(&a.readiness().await));
    let c = t.config();
    assert!(c["agents"]["entries"].get("rh-slot-0").is_some());
    assert_eq!(c["tools"]["agentToAgent"]["allow"], json!(["main"]));
    let refused = |r: Readiness, what: &str| match r {
        Readiness::Unavailable(why) => {
            assert!(why.starts_with(LOCKDOWN_PREFIX), "{why}");
            assert!(why.contains(what), "{why}");
        }
        r => panic!("{what}: {r:?}"),
    };
    for bad in ["r*", "*-0", "*slot*", "rh-req-1", "rh-s*"] {
        t.edit(|c| c["tools"]["agentToAgent"]["allow"] = json!(["main", bad]));
        refused(a.readiness().await, "admits");
    }
    // (A slot named outright is caught by the slot check first.)
    for slot in ["rh-slot-1", "rh-slot-9"] {
        t.edit(|c| c["tools"]["agentToAgent"]["allow"] = json!(["main", slot]));
        refused(a.readiness().await, "names a Mode 3 slot");
    }
    t.edit(|c| c["tools"]["agentToAgent"]["allow"] = json!(["main"]));
    assert!(ready(&a.readiness().await));
    // The file is fine, the gateway still runs a pattern.
    let mut live = t.config();
    live["tools"]["agentToAgent"]["allow"] = json!(["main", "*-0"]);
    *t.control.stale_live.lock().unwrap() = Some(live);
    refused(
        a.readiness().await,
        "the gateway runs tools.agentToAgent.allow",
    );
    *t.control.stale_live.lock().unwrap() = None;
    assert!(ready(&a.readiness().await));
    // B's own agent with a reserved ID: told to rename it, while running
    // and at the next start; never deleted.
    let ws = t.data.join("b-own");
    std::fs::create_dir_all(&ws).unwrap();
    t.edit(|c| c["agents"]["entries"]["rh-notes"] = json!({"workspace": ws.to_str().unwrap()}));
    refused(
        a.readiness().await,
        "agent_id_reserved (agent=rh-notes, prefix=rh-): ",
    );
    drop(a);
    let e = OpenClawAdapter::start(t.cfg.clone(), t.control.clone())
        .await
        .unwrap_err()
        .to_string();
    assert!(
        e.contains("agent_id_reserved (agent=rh-notes, prefix=rh-): "),
        "{e}"
    );
    assert!(t.config()["agents"]["entries"].get("rh-notes").is_some());
}

/// An automation that targets a slot (as its agent, or through a session
/// of the slot's) is refused by the live check, like one on the shared
/// agent; B's own jobs are not.
#[tokio::test]
async fn automations_targeting_a_slot_are_refused() {
    let t = setup().await;
    let a = t.adapter().await;
    assert!(ready(&a.readiness().await));
    *t.control.cron_jobs.lock().unwrap() = vec![json!({"id": "own", "agentId": "main"})];
    assert!(ready(&a.readiness().await));
    for (id, job) in [
        ("slot-agent", json!({"agentId": "rh-slot-0"})),
        (
            "slot-session",
            json!({"agentId": "main",
                   "sessionTarget": "session:agent:rh-slot-1:a2a:default:direct:rh-slot-1:c"}),
        ),
        (
            "slot-owner",
            json!({"agentId": "main", "owner": {"agentId": "rh-slot-1"}}),
        ),
        ("slot-resolved", json!({"effectiveAgentId": "rh-slot-0"})),
        // A slot outside this pool is Batonly's too.
        ("other-slot", json!({"agentId": "rh-slot-9"})),
    ] {
        let mut job = job;
        job["id"] = json!(id);
        *t.control.cron_jobs.lock().unwrap() = vec![json!({"id": "own", "agentId": "main"}), job];
        match a.readiness().await {
            Readiness::Unavailable(why) => {
                assert!(why.starts_with(LOCKDOWN_PREFIX), "{why}");
                assert!(
                    why.contains(&format!(
                        "openclaw_cron_targets_shared_agent (agent={AGENT}, jobs={id})"
                    )),
                    "{why}"
                );
            }
            r => panic!("{id}: {r:?}"),
        }
    }
    t.control.cron_jobs.lock().unwrap().clear();
    assert!(ready(&a.readiness().await));
}

/// H1: a session is deleted (and seen gone) before its slot is freed, so
/// OpenClaw's restart recovery can't resume it into the next attempt's
/// sandbox; a missing session after a submitted turn is not "ended".
#[tokio::test]
async fn a_slot_is_freed_only_after_its_session_is_deleted() {
    let t = setup().await;
    let a = t.adapter().await;
    let reg = t.registry();

    // A turn ran; the gateway restarts, and its recovery resumes the
    // interrupted session a few reads later. Meanwhile the session looks
    // ended: the release deletes it before freeing the slot.
    let l1 = assign(&a, "t1", "a1").await;
    a.submit_credentials(&l1.slot).unwrap();
    a.turn_resolved(&l1.session_key);
    assert!(reg.slot_records().unwrap()[0].turn_submitted);
    t.session(&l1, true);
    t.oc.restart_delayed(3);
    assert_eq!(a.release_slot(&l1.slot).await.unwrap(), SlotRelease::Freed);
    assert!(t.control.deletes.lock().unwrap().contains(&l1.session_key));
    let l2 = assign(&a, "t2", "a2").await;
    assert_eq!(l2.slot, l1.slot, "the slot is reused");
    // Recovery would have run by now: nothing of A1's session is left.
    for _ in 0..5 {
        assert!(
            t.control
                .chat_history(&l1.session_key, 1)
                .await
                .unwrap()
                .is_none()
        );
    }
    assert!(!t.oc.lock().sessions.contains_key(&l1.session_key));
    reg.check_openclaw_slot(&attempt("a2")).unwrap();
    assert!(reg.check_openclaw_slot(&attempt("a1")).is_err());
    assert_eq!(a.release_slot(&l2.slot).await.unwrap(), SlotRelease::Freed);

    // A turn was submitted but no session shows (yet): not ended, so the
    // slot is quarantined, not freed.
    let l3 = assign(&a, "t3", "a3").await;
    a.submit_credentials(&l3.slot).unwrap();
    a.turn_resolved(&l3.session_key);
    assert_eq!(
        a.release_slot(&l3.slot).await.unwrap(),
        SlotRelease::Quarantined
    );
    a.recheck_quarantined().await;
    assert_eq!(
        a.slots().unwrap().quarantined(),
        std::slice::from_ref(&l3.slot)
    );
    // The session shows up, idle: the recheck deletes it, then frees.
    t.session(&l3, false);
    a.recheck_quarantined().await;
    assert!(a.slots().unwrap().quarantined().is_empty());
    assert!(!t.oc.lock().sessions.contains_key(&l3.session_key));

    // A session that can't be deleted keeps its slot quarantined.
    let l4 = assign(&a, "t4", "a4").await;
    t.session(&l4, false);
    *t.control.delete_error.lock().unwrap() = Some(
        batonly_connector::runtime::AdapterError::Unavailable("refused".into()),
    );
    assert_eq!(
        a.release_slot(&l4.slot).await.unwrap(),
        SlotRelease::Quarantined
    );
    a.recheck_quarantined().await;
    assert_eq!(a.slots().unwrap().quarantined().len(), 1);
    *t.control.delete_error.lock().unwrap() = None;
    a.recheck_quarantined().await;
    assert!(a.slots().unwrap().quarantined().is_empty());
}

/// H1: no slot is freed within the recovery window after the adapter
/// starts (or sees the gateway come back): a released slot is quarantined
/// and freed by a recheck after the window.
#[tokio::test]
async fn no_slot_is_freed_within_the_recovery_window() {
    let mut t = setup().await;
    // 2 s, and the window is reopened just before the release below: under
    // CI load the adapter start and the assign alone can outlast a short
    // window (it flaked at 400 ms on macOS).
    t.cfg.mode3_slots.as_mut().unwrap().recovery_window = Duration::from_secs(2);
    let a = t.adapter().await;
    assert!(ready(&a.readiness().await));
    assert!(a.slots().unwrap().fenced());
    let l = assign(&a, "t1", "a1").await;
    // The gateway is seen down then up: the window opens again from now.
    t.oc.lock().down = true;
    assert!(!ready(&a.readiness().await));
    t.oc.lock().down = false;
    assert!(ready(&a.readiness().await));
    assert!(a.slots().unwrap().fenced());
    assert_eq!(
        a.release_slot(&l.slot).await.unwrap(),
        SlotRelease::Quarantined
    );
    a.recheck_quarantined().await;
    assert_eq!(a.slots().unwrap().quarantined().len(), 1);
    // Wait for the window to close (polled, not a fixed sleep).
    let until = std::time::Instant::now() + Duration::from_secs(20);
    while a.slots().unwrap().fenced() {
        assert!(std::time::Instant::now() < until, "window never closed");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    a.recheck_quarantined().await;
    assert!(a.slots().unwrap().quarantined().is_empty());
    // The gateway is seen down then up again: the window opens again.
    t.oc.lock().down = true;
    assert!(!ready(&a.readiness().await));
    t.oc.lock().down = false;
    assert!(ready(&a.readiness().await));
    assert!(a.slots().unwrap().fenced());
}

/// H2: rechecks run one at a time and free a slot only while it is still
/// the same quarantined slot, so a slot an attempt just took is never
/// freed (nor its binding removed) under it.
#[tokio::test]
async fn concurrent_rechecks_never_free_a_taken_slot() {
    let t = setup().await;
    let a = Arc::new(t.adapter().await);
    let reg = t.registry();
    *t.control.history_delay.lock().unwrap() = Duration::from_millis(20);
    for round in 0..4 {
        // Quarantine both slots with sessions that have ended.
        let mut ls = Vec::new();
        for i in 0..2 {
            let l = assign(&a, &format!("q{round}{i}"), &format!("q{round}{i}")).await;
            a.submit_credentials(&l.slot).unwrap();
            a.turn_resolved(&l.session_key);
            ls.push(l);
        }
        for l in &ls {
            assert_eq!(
                a.release_slot(&l.slot).await.unwrap(),
                SlotRelease::Quarantined
            );
            t.session(l, false);
        }
        let (task, att) = (format!("n{round}"), attempt(&format!("n{round}")));
        let req = SlotRequest {
            agent: TEMPLATE_AGENT,
            task: &task,
            attempt: &att,
            model_token: &token_of(&format!("n{round}")),
        };
        let (r1, r2, got) = tokio::join!(
            a.recheck_quarantined(),
            a.recheck_quarantined(),
            a.assign_slot(&req),
        );
        let ((), ()) = (r1, r2);
        let got = got.unwrap();
        a.recheck_quarantined().await;
        // The new attempt still holds its slot, bound.
        assert_eq!(a.slots().unwrap().lease(&got.slot), Some(got.clone()));
        reg.check_openclaw_slot(&got.attempt).unwrap();
        assert_eq!(
            t.config()["agents"]["entries"][&got.slot]["sandbox"]["ssh"]["target"],
            format!("batonly@rh-{}", got.attempt)
        );
        assert_eq!(a.release_slot(&got.slot).await.unwrap(), SlotRelease::Freed);
        a.recheck_quarantined().await;
        assert_eq!(a.slots().unwrap().free_count(), 2, "round {round}");
    }
}

/// A release whose unbinding can't be recorded quarantines the slot.
#[tokio::test]
async fn an_unrecorded_unbinding_quarantines() {
    let t = setup().await;
    let a = t.adapter().await;
    let l = assign(&a, "t1", "a1").await;
    // The record can't be replaced: a directory stands in its place.
    let rec = t.registry().slots_dir().join(format!("{}.json", l.slot));
    std::fs::remove_file(&rec).unwrap();
    std::fs::create_dir_all(rec.join("x")).unwrap();
    let r = a.release_slot(&l.slot).await;
    std::fs::remove_dir_all(&rec).unwrap();
    assert_eq!(r.unwrap(), SlotRelease::Quarantined);
    assert_eq!(
        t.config()["agents"]["entries"][&l.slot],
        t.idle(&l.slot),
        "written idle all the same"
    );
}

/// M1: at most one turn in flight per slot; a release while a turn's
/// dispatch hasn't resolved quarantines (the detached dispatch could still
/// create the session after a delete); the slot is written idle before any
/// session is stopped; every session of the slot agent is deleted, not
/// only the attempt's; and a slot is purged before it is reused.
#[tokio::test]
async fn releases_cover_in_flight_turns_and_every_session_of_the_slot() {
    let t = setup().await;
    let a = t.adapter().await;
    let l = assign(&a, "t1", "a1").await;
    a.submit_credentials(&l.slot).unwrap();
    assert!(
        a.submit_credentials(&l.slot)
            .unwrap_err()
            .to_string()
            .contains("in flight")
    );
    t.session(&l, true);
    // Another key on the slot agent (B's agent sent to it, say).
    t.oc.lock().sessions.insert(
        format!("agent:{}:main", l.slot),
        Session {
            messages: vec![json!({"role": "user", "content": "x"})],
            active: false,
        },
    );
    assert_eq!(
        a.release_slot(&l.slot).await.unwrap(),
        SlotRelease::Quarantined,
        "the dispatch is unresolved"
    );
    // Idle first: the abort found the idle entry already in place.
    assert_eq!(
        *t.control.abort_targets.lock().unwrap(),
        [json!("batonly@rh-idle")]
    );
    assert!(t.oc.lock().sessions.keys().all(|k| !k.contains(&l.slot)));
    a.recheck_quarantined().await;
    assert_eq!(a.slots().unwrap().quarantined().len(), 1);
    // The unresolved dispatch creates the session after all: a recheck
    // deletes it without waiting for the dispatch (the slot stays
    // quarantined until that resolves).
    t.session(&l, true);
    a.recheck_quarantined().await;
    assert!(t.oc.lock().sessions.keys().all(|k| !k.contains(&l.slot)));
    assert_eq!(a.slots().unwrap().quarantined().len(), 1);
    a.turn_resolved(&l.session_key);
    a.recheck_quarantined().await;
    assert!(a.slots().unwrap().quarantined().is_empty());

    // A session appears on a free slot: it is deleted before the slot is
    // reused.
    t.oc.lock().sessions.insert(
        "agent:rh-slot-0:cron:x".to_owned(),
        Session {
            messages: vec![json!({"role": "user", "content": "x"})],
            active: false,
        },
    );
    let l2 = assign(&a, "t2", "a2").await;
    assert_eq!(l2.slot, "rh-slot-0");
    assert!(!t.oc.lock().sessions.contains_key("agent:rh-slot-0:cron:x"));
    // One that can't be deleted: that slot is skipped (quarantined).
    a.release_slot(&l2.slot).await.unwrap();
    *t.control.delete_error.lock().unwrap() = Some(
        batonly_connector::runtime::AdapterError::Unavailable("no".into()),
    );
    t.oc.lock().sessions.insert(
        "agent:rh-slot-0:cron:y".to_owned(),
        Session {
            messages: vec![json!({"role": "user", "content": "y"})],
            active: false,
        },
    );
    let l3 = assign(&a, "t3", "a3").await;
    assert_eq!(l3.slot, "rh-slot-1");
    assert_eq!(a.slots().unwrap().quarantined(), ["rh-slot-0"]);
    *t.control.delete_error.lock().unwrap() = None;
}

/// M2: a turn was submitted but its session never showed (the gateway was
/// down, ingress refused it): the slot is freed once a new gateway process
/// was seen since the submit and the window passed, after deleting the
/// missing key (idempotent).
#[tokio::test]
async fn a_session_that_never_showed_ends_after_a_gateway_restart() {
    let t = setup().await;
    let a = t.adapter().await;
    let l = assign(&a, "t1", "a1").await;
    a.submit_credentials(&l.slot).unwrap();
    a.turn_resolved(&l.session_key);
    assert_eq!(
        a.release_slot(&l.slot).await.unwrap(),
        SlotRelease::Quarantined
    );
    a.recheck_quarantined().await;
    assert_eq!(a.slots().unwrap().quarantined().len(), 1, "same gateway");
    // The gateway restarts (a new pid), seen by the live check.
    *t.control.pid.lock().unwrap() += 1;
    assert!(ready(&a.readiness().await));
    a.recheck_quarantined().await;
    assert!(a.slots().unwrap().quarantined().is_empty());
    assert!(
        t.control.deletes.lock().unwrap().contains(&l.session_key),
        "the missing key was deleted anyway"
    );
}

/// L2: a connector that restarts mid-free (the entry still assigned in the
/// config, its record kept) cuts the slot off at the first recheck: written
/// idle before anything else, and freed only once clean.
#[tokio::test]
async fn a_restart_mid_free_writes_the_slot_idle_first() {
    let t = setup().await;
    let a = t.adapter().await;
    let l = assign(&a, "t1", "a1").await;
    let assigned = t.config()["agents"]["entries"][&l.slot].clone();
    drop(a);
    let a = t.adapter().await;
    assert_eq!(
        a.slots().unwrap().quarantined(),
        std::slice::from_ref(&l.slot)
    );
    a.recheck_quarantined().await;
    let now = &t.config()["agents"]["entries"][&l.slot];
    assert_ne!(*now, assigned);
    assert_eq!(*now, t.idle(&l.slot));
    assert!(a.slots().unwrap().quarantined().is_empty());
}

/// Turn 1 of an attempt ran and resolved, turn 2 is submitted and its
/// dispatch hasn't landed: the state the two tests below start from.
async fn with_a_second_turn_in_flight(a: &OpenClawAdapter, t: &T) -> (SlotLease, SlotLease) {
    let l = assign(a, "t1", "a1").await;
    let other = assign(a, "t2", "a2").await;
    a.submit_credentials(&l.slot).unwrap();
    t.session(&l, false);
    a.turn_resolved(&l.session_key);
    a.submit_credentials(&l.slot).unwrap();
    (l, other)
}

/// After a race laid out with timers: a slot is never free with a session
/// of its agent present (on a stalled host the race may not form; the rule
/// holds either way), and the next recheck, whose purge begins with the
/// dispatch resolved, deletes what is left and frees the slot.
async fn never_free_with_a_session(a: &OpenClawAdapter, t: &T, l: &SlotLease, free: bool) {
    let present = t.oc.lock().sessions.contains_key(&l.session_key);
    assert!(
        !(free && present),
        "{} was freed with {} present",
        l.slot,
        l.session_key
    );
    *t.control.history_delay.lock().unwrap() = Duration::ZERO;
    *t.control.patch_delay.lock().unwrap() = Duration::ZERO;
    a.recheck_quarantined().await;
    assert!(a.slots().unwrap().quarantined().is_empty());
    assert!(t.oc.lock().sessions.is_empty());
}

/// A recheck purges a slot while its turn's dispatch is in flight, then
/// takes the config lock. A dispatch that lands (its session shows) and
/// resolves in between must not free the slot: what the purge read is
/// older than the session. The slot is freed only on a purge that began
/// with the dispatch resolved.
#[tokio::test]
async fn a_recheck_frees_only_on_a_purge_begun_after_the_dispatch_resolved() {
    let t = setup().await;
    let a = t.adapter().await;
    let (l, other) = with_a_second_turn_in_flight(&a, &t).await;
    assert_eq!(
        a.release_slot(&l.slot).await.unwrap(),
        SlotRelease::Quarantined,
        "the dispatch is unresolved"
    );
    assert!(t.oc.lock().sessions.is_empty());
    assert_eq!(
        a.slots().unwrap().quarantined(),
        std::slice::from_ref(&l.slot)
    );

    // The recheck's purge takes about 200 ms (two reads of 100 ms). Another
    // release holds the config lock from 150 ms to about 450 ms. The
    // dispatch lands and resolves at 300 ms: after the purge, before the
    // recheck gets the lock.
    *t.control.history_delay.lock().unwrap() = Duration::from_millis(100);
    *t.control.patch_delay.lock().unwrap() = Duration::from_millis(300);
    let recheck = a.recheck_quarantined();
    let holder = async {
        tokio::time::sleep(Duration::from_millis(150)).await;
        a.release_slot(&other.slot).await.unwrap()
    };
    let dispatch = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        t.session(&l, false);
        a.turn_resolved(&l.session_key);
    };
    let ((), _, ()) = tokio::join!(recheck, holder, dispatch);
    let free = !a.slots().unwrap().quarantined().contains(&l.slot);
    never_free_with_a_session(&a, &t, &l, free).await;
}

/// The same in a release: its purge ends clean while the dispatch is in
/// flight, the dispatch lands and resolves before the release takes the
/// config lock, and the slot is quarantined, not freed.
#[tokio::test]
async fn a_release_frees_only_on_a_purge_begun_after_the_dispatch_resolved() {
    let t = setup().await;
    let a = t.adapter().await;
    let (l, other) = with_a_second_turn_in_flight(&a, &t).await;
    // The release's idle write holds the config lock for 300 ms, its purge
    // runs from 300 to about 500 ms. Another release holds the lock from
    // 350 to about 650 ms. The dispatch lands and resolves at 580 ms.
    *t.control.history_delay.lock().unwrap() = Duration::from_millis(100);
    *t.control.patch_delay.lock().unwrap() = Duration::from_millis(300);
    let release = a.release_slot(&l.slot);
    let holder = async {
        tokio::time::sleep(Duration::from_millis(350)).await;
        a.release_slot(&other.slot).await.unwrap()
    };
    let dispatch = async {
        tokio::time::sleep(Duration::from_millis(580)).await;
        t.session(&l, false);
        a.turn_resolved(&l.session_key);
    };
    let (r, _, ()) = tokio::join!(release, holder, dispatch);
    never_free_with_a_session(&a, &t, &l, r.unwrap() == SlotRelease::Freed).await;
}

/// The usual end of a cancelled turn: its dispatch resolves while the
/// release is purging. What that purge read may be older than a session
/// the dispatch created, so the release purges once more, and frees the
/// slot on that.
#[tokio::test]
async fn a_dispatch_resolved_during_the_release_gets_another_purge() {
    let t = setup().await;
    let a = t.adapter().await;
    let l = assign(&a, "t1", "a1").await;
    a.submit_credentials(&l.slot).unwrap();
    t.session(&l, false);
    // Each read is a point where the release waits.
    *t.control.history_delay.lock().unwrap() = Duration::from_millis(10);
    let release = a.release_slot(&l.slot);
    // No timer: this runs once the release waits on its purge's first read.
    let resolve = async {
        tokio::task::yield_now().await;
        a.turn_resolved(&l.session_key);
    };
    let (r, ()) = tokio::join!(release, resolve);
    assert_eq!(r.unwrap(), SlotRelease::Freed);
    assert_eq!(
        t.control
            .deletes
            .lock()
            .unwrap()
            .iter()
            .filter(|k| **k == l.session_key)
            .count(),
        2,
        "deleted by the first purge, and again (missing) by the second"
    );
    assert!(t.oc.lock().sessions.is_empty());
}

// ---------- 12e PR 4: the slot's provider, its turns, the release gate ----------

fn slot_provider_in(c: &Value, k: usize) -> Option<Value> {
    c["models"]["providers"]
        .get(format!("batonly-mode3-{k}"))
        .cloned()
}

fn mode3_submission(task: &str, text: &str) -> batonly_connector::runtime::RuntimeSubmission {
    use batonly_core::a2a::{Message, Part, Role};
    batonly_connector::runtime::RuntimeSubmission {
        task_id: task.into(),
        agent_id: TEMPLATE_AGENT.into(),
        peer: batonly_core::types::DeviceId::from_verifying_key(
            &ed25519_dalek::SigningKey::from_bytes(&[9; 32]).verifying_key(),
        ),
        mode: batonly_core::types::Mode::AHostsExecution,
        runtime_context_id: "ctx-of-a".into(),
        message: Message {
            message_id: batonly_connector::ids::new_id(),
            context_id: Some("ctx-of-a".into()),
            task_id: None,
            role: Role::User,
            parts: vec![Part::text(text)],
            metadata: None,
            extensions: Vec::new(),
            reference_task_ids: Vec::new(),
        },
        files: Vec::new(),
        accepted_output_modes: vec!["text/plain".into()],
        still_live: batonly_connector::runtime::LiveCheck::default(),
        continues: None,
    }
}

/// § 7.2 step 4: an assigned slot's model is its own provider, written in
/// the same patch as the entry and keyed with the attempt's token (never
/// the long-lived Mode 2 one); nothing else may name it; the idle write
/// removes it.
#[tokio::test]
async fn an_assigned_slot_has_its_own_provider_with_the_attempts_token() {
    let t = setup().await;
    let a = t.adapter().await;
    assert!(slot_provider_in(&t.config(), 0).is_none());
    let l = assign(&a, "t1", "a1").await;
    assert_eq!(l.slot, "rh-slot-0");
    let c = t.config();
    assert_eq!(
        slot_provider_in(&c, 0).unwrap(),
        slots::slot_provider(
            "http://127.0.0.1:18791/v1",
            "openai/gpt-4o-mini",
            "btyp_tok-a1"
        )
    );
    assert_eq!(
        c["agents"]["entries"]["rh-slot-0"]["model"],
        json!({"primary": "batonly-mode3-0/openai/gpt-4o-mini", "fallbacks": []})
    );
    assert!(slot_provider_in(&c, 1).is_none(), "the idle slot has none");
    // The long-lived Mode 2 token is the shared agent's only.
    let slot_text = format!(
        "{}{}",
        c["agents"]["entries"]["rh-slot-0"],
        slot_provider_in(&c, 0).unwrap()
    );
    assert!(!slot_text.contains("btyp_profile-token-slots"));
    assert!(!slot_text.contains("batonly-mode2"));
    assert!(ready(&a.readiness().await));
    a.check_slot_before_turn(&l.slot).await.unwrap();

    // B's own agent on the slot's provider: A's key would pay for it.
    t.edit(|c| {
        c["agents"]["entries"]["main"]["model"] = json!("batonly-mode3-0/openai/gpt-4o-mini");
    });
    assert!(!ready(&a.readiness().await));
    let e = a.check_slot_before_turn(&l.slot).await.unwrap_err();
    assert!(!e.to_string().contains("btyp_tok-a1"), "{e}");
    t.edit(|c| {
        c["agents"]["entries"]["main"]
            .as_object_mut()
            .unwrap()
            .remove("model");
    });
    a.check_slot_before_turn(&l.slot).await.unwrap();
    // The provider pointed elsewhere, or its key copied to another one.
    t.edit(|c| {
        c["models"]["providers"]["batonly-mode3-0"]["baseUrl"] =
            json!("https://example.invalid/v1");
    });
    assert!(a.check_slot_before_turn(&l.slot).await.is_err());
    t.edit(|c| {
        c["models"]["providers"]["batonly-mode3-0"]["baseUrl"] = json!("http://127.0.0.1:18791/v1");
        c["models"]["providers"]["mine"] =
            json!({"baseUrl": "https://example.invalid/v1", "apiKey": "btyp_tok-a1"});
    });
    assert!(a.check_slot_before_turn(&l.slot).await.is_err());
    t.edit(|c| {
        c["models"]["providers"]
            .as_object_mut()
            .unwrap()
            .remove("mine");
    });
    a.check_slot_before_turn(&l.slot).await.unwrap();

    // A second attempt gets its own provider and token.
    let l2 = assign(&a, "t2", "a2").await;
    assert_eq!(
        slot_provider_in(&t.config(), 1).unwrap()["apiKey"],
        "btyp_tok-a2"
    );
    // The release removes the provider with the idle write, in one patch.
    assert_eq!(a.release_slot(&l.slot).await.unwrap(), SlotRelease::Freed);
    let c = t.config();
    assert!(slot_provider_in(&c, 0).is_none());
    assert_eq!(c["agents"]["entries"]["rh-slot-0"], t.idle("rh-slot-0"));
    {
        let patches = t.control.patches.lock().unwrap();
        let (patch, _) = patches.last().unwrap();
        assert!(patch["models"]["providers"]["batonly-mode3-0"].is_null());
        assert_eq!(patch["agents"]["entries"]["rh-slot-0"], t.idle("rh-slot-0"));
    }
    assert!(
        a.check_slot_before_turn(&l.slot).await.is_err(),
        "no attempt"
    );
    assert!(ready(&a.readiness().await));
    assert_eq!(a.release_slot(&l2.slot).await.unwrap(), SlotRelease::Freed);
    assert!(slot_provider_in(&t.config(), 1).is_none());
}

/// The attempt's token must be a plain one of its own: never the
/// long-lived Mode 2 profile token, never one with `$`.
#[tokio::test]
async fn the_long_lived_token_never_reaches_a_slot() {
    let t = setup().await;
    let a = t.adapter().await;
    let before = t.control.patch_count();
    for bad in ["btyp_profile-token-slots", "has$dollar", "", "two words"] {
        let e = a
            .assign_slot(&SlotRequest {
                agent: TEMPLATE_AGENT,
                task: "t1",
                attempt: &attempt("a1"),
                model_token: bad,
            })
            .await
            .unwrap_err();
        assert!(e.to_string().contains("model token"), "{bad:?}: {e}");
    }
    assert_eq!(t.control.patch_count(), before, "nothing was written");
    assert_eq!(a.slots().unwrap().free_count(), 2);
    assert!(!t.data.join("mode3/t1").exists());
}

/// Mode 3 runs only on the reviewed OpenClaw release. B's opt-in for an
/// unreviewed one serves Modes 1 and 2; it never opens a slot, and a slot
/// already assigned fails its check before the next turn.
#[tokio::test]
async fn mode3_has_no_opt_in_for_an_unreviewed_release() {
    let mut t = setup().await;
    t.cfg.allow_unreviewed_version = true;
    let a = t.adapter().await;
    assert_eq!(a.mode3_release_problem(), None);
    let l = assign(&a, "t1", "a1").await;
    a.check_slot_before_turn(&l.slot).await.unwrap();
    // The gateway is upgraded under the connector.
    *t.control.gateway_version.lock().unwrap() = Some("2026.11.10".into());
    assert!(ready(&a.readiness().await), "the opt-in still serves it");
    let why = a.mode3_release_problem().unwrap();
    assert!(why.contains("openclaw_version_unreviewed"), "{why}");
    let e = a.check_slot_before_turn(&l.slot).await.unwrap_err();
    assert!(
        e.to_string()
            .starts_with(&format!("runtime unavailable: {LOCKDOWN_PREFIX}")),
        "{e}"
    );
    let before = t.control.patch_count();
    let e = a
        .assign_slot(&SlotRequest {
            agent: TEMPLATE_AGENT,
            task: "t2",
            attempt: &attempt("a2"),
            model_token: "btyp_tok-a2",
        })
        .await
        .unwrap_err();
    assert!(e.to_string().contains("openclaw_version_unreviewed"), "{e}");
    assert_eq!(t.control.patch_count(), before, "no slot was written");
    // The slot it had is still released cleanly.
    assert_eq!(a.release_slot(&l.slot).await.unwrap(), SlotRelease::Freed);
    // A pre-release or an older release is no reviewed release either.
    for v in ["2026.11.3-beta.1", "2026.11.2"] {
        *t.control.gateway_version.lock().unwrap() = Some(v.into());
        assert!(ready(&a.readiness().await));
        assert!(a.mode3_release_problem().is_some(), "{v}");
    }
    // A newer release is no reviewed release either: from 2026.11.13 on it
    // is refused outright (#927), so the adapter is not even ready.
    *t.control.gateway_version.lock().unwrap() = Some("2026.12.0".into());
    assert!(!ready(&a.readiness().await));
    assert!(a.mode3_release_problem().is_some(), "2026.12.0");
    *t.control.gateway_version.lock().unwrap() = Some("2026.11.3".into());
    assert!(ready(&a.readiness().await));
    assert_eq!(a.mode3_release_problem(), None);
}

/// A Mode 3 turn goes to the attempt's slot as the slot's own peer, with
/// the attempt's own contextId, and its result is passed on once it is seen
/// in the slot's own session. The shared agent sees nothing of it.
#[tokio::test]
async fn a_mode3_turn_runs_in_its_slot_and_nowhere_else() {
    use batonly_connector::runtime::openclaw::slot_turns::SlotTurns;
    use batonly_connector::runtime::{AdapterError, RuntimeState};
    let t = setup().await;
    let a = Arc::new(t.adapter().await);
    let l = assign(&a, "t1", "a1").await;
    let turns = SlotTurns::new(Arc::clone(&a), &l);
    let sub = mode3_submission("t1", "list the files");
    assert_eq!(turns.session_key(&sub), Some(l.session_key.clone()));

    // Only its own task, and only Mode 3.
    let mut other = mode3_submission("t2", "hi");
    assert!(matches!(
        turns.submit(other.clone()).await,
        Err(AdapterError::Unsupported(_))
    ));
    other.task_id = "t1".into();
    other.mode = batonly_core::types::Mode::APaysTokens;
    assert!(matches!(
        turns.submit(other).await,
        Err(AdapterError::Unsupported(_))
    ));
    // And the shared adapter refuses a Mode 3 task by itself.
    assert!(matches!(
        a.submit(mode3_submission("t1", "hi")).await,
        Err(AdapterError::Unsupported(_))
    ));
    assert!(t.oc.lock().tasks.is_empty(), "nothing was sent");

    let h = turns.submit(sub).await.unwrap();
    assert_eq!(h.context_id, l.context_id, "the attempt's own context");
    assert_eq!(h.session_key.as_deref(), Some(l.session_key.as_str()));
    {
        let s = t.oc.lock();
        let task = &s.tasks[&h.task_id];
        assert_eq!(task.peer, "rh-slot-0", "sent as the slot's peer");
        assert_eq!(task.context, l.context_id);
        assert_ne!(task.context, "ctx-of-a", "never A's context");
        assert!(s.sessions.contains_key(&l.session_key));
        assert!(
            !s.sessions.keys().any(|k| k.starts_with("agent:shared:")),
            "no session of the shared agent"
        );
    }
    // One turn in flight per slot.
    assert!(turns.submit(mode3_submission("t1", "again")).await.is_err());
    // Not released while the dispatch is in flight.
    let u = turns.status(&h).await.unwrap();
    assert_eq!(u.state, RuntimeState::Completed);
    assert_eq!(
        u.artifacts[0].parts[0].text.as_deref(),
        Some("ok: list the files")
    );
    // Resolved: the next turn may go (an answer of A's, the same session).
    let h2 = turns
        .submit(mode3_submission("t1", "and the next"))
        .await
        .unwrap();
    assert_eq!(h2.session_key, h.session_key);
    assert_eq!(
        turns.status(&h2).await.unwrap().state,
        RuntimeState::Completed
    );
    // A handle of another session is not this attempt's.
    let mut foreign = h2.clone();
    foreign.session_key = Some("agent:shared:a2a:default:direct:bt-x:c".into());
    assert!(matches!(
        turns.status(&foreign).await,
        Err(AdapterError::NotFound)
    ));
    assert!(matches!(
        turns.cancel(&foreign).await,
        Err(AdapterError::NotFound)
    ));
    // The session is deleted and the slot freed.
    assert_eq!(a.release_slot(&l.slot).await.unwrap(), SlotRelease::Freed);
    assert!(!t.oc.lock().sessions.contains_key(&l.session_key));
    // Released: the adapter of the ended attempt sends nothing more.
    let n = t.oc.lock().tasks.len();
    assert!(turns.submit(mode3_submission("t1", "late")).await.is_err());
    assert_eq!(t.oc.lock().tasks.len(), n);
}

/// OpenClaw's A2A task does not say which agent ran it. A turn that did not
/// run in the slot's own session, or whose session was offered a tool
/// outside the sandbox allowlist, fails without its result.
#[tokio::test]
async fn a_result_from_outside_the_slot_is_not_passed_on() {
    use batonly_connector::runtime::openclaw::slot_turns::SlotTurns;
    use batonly_connector::runtime::{RuntimeFailure, RuntimeState};
    let t = setup().await;
    let a = Arc::new(t.adapter().await);
    let l = assign(&a, "t1", "a1").await;
    let turns = SlotTurns::new(Arc::clone(&a), &l);
    // The gateway routes the slot's peer to the shared agent.
    t.oc.lock().routed_to = Some(AGENT.into());
    let h = turns
        .submit(mode3_submission("t1", "who am i"))
        .await
        .unwrap();
    let u = turns.status(&h).await.unwrap();
    assert_eq!(u.state, RuntimeState::Failed(RuntimeFailure::Error));
    assert!(u.artifacts.is_empty(), "no result of another agent's turn");
    t.oc.lock().routed_to = None;

    // In the slot, but the session has a tool that runs on B.
    *t.control.effective.lock().unwrap() = json!({"toolAccess": {"tools": [
        {"id": "exec", "status": "available"},
        {"id": "web_fetch", "status": "available"}]}, "groups": []});
    let h = turns
        .submit(mode3_submission("t1", "fetch it"))
        .await
        .unwrap();
    let u = turns.status(&h).await.unwrap();
    assert_eq!(u.state, RuntimeState::Failed(RuntimeFailure::Error));
    assert!(u.artifacts.is_empty());
    // With exactly the allowlist it passes.
    *t.control.effective.lock().unwrap() = json!({"toolAccess": {"tools": [
        {"id": "exec", "status": "available"},
        {"id": "read", "status": "available"},
        {"id": "web_fetch", "status": "excluded"}]}, "groups": []});
    let h = turns
        .submit(mode3_submission("t1", "read it"))
        .await
        .unwrap();
    assert_eq!(
        turns.status(&h).await.unwrap().state,
        RuntimeState::Completed
    );
}

/// A stopped turn's dispatch is seen resolved (its A2A task is final), so
/// the slot is freed. A send that was refused or got no clear answer never
/// showed a session: the slot is quarantined, and only a new gateway
/// process frees it.
#[tokio::test]
async fn a_stopped_turn_frees_its_slot_and_a_send_without_a_session_does_not() {
    use batonly_connector::runtime::AdapterError;
    use batonly_connector::runtime::openclaw::slot_turns::SlotTurns;
    let t = setup().await;
    let a = Arc::new(t.adapter().await);
    let l = assign(&a, "t1", "a1").await;
    let turns = SlotTurns::new(Arc::clone(&a), &l);
    let h = turns
        .submit(mode3_submission("t1", "SLOW 9999 work"))
        .await
        .unwrap();
    assert!(t.oc.lock().sessions[&l.session_key].active);
    let out = turns.cancel(&h).await.unwrap();
    assert!(out.runtime_stopped);
    assert_eq!(
        t.control.aborts.lock().unwrap().as_slice(),
        std::slice::from_ref(&l.session_key)
    );
    assert_eq!(a.release_slot(&l.slot).await.unwrap(), SlotRelease::Freed);

    // A send OpenClaw refused, and one with no clear answer: no session
    // ever showed, so the slot is not reused on this gateway process (a
    // session that shows late would run in the next attempt's slot).
    for (task, att, lost) in [("t2", "a2", false), ("t3", "a3", true)] {
        let l = assign(&a, task, att).await;
        let turns = SlotTurns::new(Arc::clone(&a), &l);
        if lost {
            t.oc.lock().no_answer = 1;
            assert!(matches!(
                turns.submit(mode3_submission(task, "lost")).await,
                Err(AdapterError::SubmitOutcomeUnknown(_))
            ));
        } else {
            t.oc.lock().body_cap = 10;
            let e = turns
                .submit(mode3_submission(task, "too big"))
                .await
                .unwrap_err();
            assert!(!matches!(e, AdapterError::SubmitOutcomeUnknown(_)), "{e}");
            t.oc.lock().body_cap = 1024 * 1024;
        }
        turns.stop().await;
        assert_eq!(
            a.release_slot(&l.slot).await.unwrap(),
            SlotRelease::Quarantined,
            "{task}"
        );
        a.recheck_quarantined().await;
        assert_eq!(
            a.slots().unwrap().quarantined(),
            std::slice::from_ref(&l.slot)
        );
        assert!(
            slot_provider_in(&t.config(), 0).is_none(),
            "quarantined, but idle and without its provider"
        );
        assert!(!l.workspace.exists());
        // The gateway process that might still run it is gone.
        *t.control.pid.lock().unwrap() += 1;
        assert!(ready(&a.readiness().await));
        a.recheck_quarantined().await;
        assert!(a.slots().unwrap().quarantined().is_empty(), "{task}");
        assert_eq!(a.slots().unwrap().free_count(), 2);
    }
}

/// #776 item 8: a send the connector's own rate limiter stopped never left
/// the connector, so no session can show late: the slot is freed at release
/// without a new gateway process. A send that did leave (the test above:
/// OpenClaw's own refusal, and one with no answer) still quarantines it.
#[tokio::test]
async fn a_send_that_never_left_the_connector_does_not_quarantine_the_slot() {
    use batonly_connector::runtime::AdapterError;
    use batonly_connector::runtime::openclaw::slot_turns::SlotTurns;
    let mut t = setup().await;
    // One request a minute per peer, and no waiting for the next one.
    t.cfg.rate_limit_per_minute = 5;
    t.cfg.rate_headroom = 4;
    t.cfg.max_rate_wait = Duration::ZERO;
    let a = Arc::new(t.adapter().await);

    // The first send takes the slot peer's one request; it left, and its
    // turn is never resolved here, so the slot is quarantined at release.
    let l1 = assign(&a, "t1", "a1").await;
    let turns = SlotTurns::new(Arc::clone(&a), &l1);
    turns
        .submit(mode3_submission("t1", "work"))
        .await
        .expect("the first send is within the budget");
    assert_eq!(
        a.release_slot(&l1.slot).await.unwrap(),
        SlotRelease::Quarantined
    );
    *t.control.pid.lock().unwrap() += 1;
    assert!(ready(&a.readiness().await));
    a.recheck_quarantined().await;
    assert!(a.slots().unwrap().quarantined().is_empty());

    // The same slot's peer has no request left: the connector stops the
    // send itself, and nothing reaches OpenClaw.
    let l2 = assign(&a, "t2", "a2").await;
    assert_eq!(l2.slot, l1.slot, "the same slot, so the same peer budget");
    let seen = |t: &T| t.oc.lock().requests.get(&l2.slot).copied().unwrap_or(0);
    let sent_before = seen(&t);
    let turns = SlotTurns::new(Arc::clone(&a), &l2);
    let e = turns
        .submit(mode3_submission("t2", "never sent"))
        .await
        .unwrap_err();
    assert_eq!(e, AdapterError::RateLimited);
    assert_eq!(seen(&t), sent_before, "nothing was sent");
    assert_eq!(
        a.release_slot(&l2.slot).await.unwrap(),
        SlotRelease::Freed,
        "no session can show: the slot is free on this gateway process"
    );
    assert!(a.slots().unwrap().quarantined().is_empty());
    assert_eq!(a.slots().unwrap().free_count(), 2);
    // Also across a restart of the connector: no turn was ever recorded
    // as submitted for the attempt.
    assert!(
        t.registry()
            .slot_records()
            .unwrap()
            .iter()
            .all(|r| r.slot != l2.slot || !r.turn_submitted),
        "the slot's record does not claim a submitted turn"
    );
}

/// The "an earlier try left" rule of the not-sent path: a send whose first
/// try reached OpenClaw (which answered "rate limited") and whose next try
/// the connector's own limiter stopped did leave, so no turn can be ruled
/// out and the session may still show late: the slot stays quarantined.
#[tokio::test]
async fn a_send_whose_first_try_reached_openclaw_still_quarantines_the_slot() {
    use batonly_connector::runtime::AdapterError;
    use batonly_connector::runtime::openclaw::slot_turns::SlotTurns;
    let mut t = setup().await;
    // One request a minute per peer and no waiting: the retry after the
    // server's answer is stopped by the connector's own limiter.
    t.cfg.rate_limit_per_minute = 5;
    t.cfg.rate_headroom = 4;
    t.cfg.max_rate_wait = Duration::ZERO;
    let a = Arc::new(t.adapter().await);
    // OpenClaw answers every request "rate limited".
    t.oc.lock().rate_limit = 0;
    let l = assign(&a, "t1", "a1").await;
    let turns = SlotTurns::new(Arc::clone(&a), &l);
    let e = turns
        .submit(mode3_submission("t1", "reached the server"))
        .await
        .unwrap_err();
    assert_eq!(e, AdapterError::RateLimited);
    assert_eq!(
        t.oc.lock().requests.get(&l.slot).copied(),
        Some(1),
        "the first try reached OpenClaw, the later ones did not"
    );
    assert_eq!(
        a.release_slot(&l.slot).await.unwrap(),
        SlotRelease::Quarantined,
        "a send that left holds the slot until a new gateway process"
    );
    assert_eq!(
        a.slots().unwrap().quarantined(),
        std::slice::from_ref(&l.slot)
    );
}

/// When the slot's record cannot be put back, a not-sent turn is not taken
/// back: it is only resolved, and the slot stays quarantined at release.
#[tokio::test]
async fn a_not_sent_turn_whose_record_cannot_be_rewritten_keeps_the_slot_quarantined() {
    let t = setup().await;
    let a = t.adapter().await;
    let l = assign(&a, "t1", "a1").await;
    let c = a.submit_credentials(&l.slot).unwrap();
    // The record's temporary file name is taken by a directory: the
    // rewrite fails (the submit's own write is already done).
    let block = t.registry().slots_dir().join(format!(".{}.tmp", l.slot));
    std::fs::create_dir_all(&block).unwrap();
    assert!(
        !a.turn_not_sent(&c.session_key),
        "the record could not be rewritten: nothing was taken back"
    );
    std::fs::remove_dir(&block).unwrap();
    assert_eq!(
        a.release_slot(&l.slot).await.unwrap(),
        SlotRelease::Quarantined
    );
}

/// The attempt's workspace is deleted only once the slot is confirmed idle.
/// When the idle write fails, the slot is quarantined with its entry and
/// provider, the workspace stays, and the sweep removes it after a recheck
/// wrote the slot idle.
#[tokio::test]
async fn the_workspace_outlives_a_failed_idle_write() {
    use batonly_connector::runtime::AdapterError;
    use std::collections::BTreeSet;
    let t = setup().await;
    let a = t.adapter().await;
    let l = assign(&a, "t1", "a1").await;
    *t.control.patch_error.lock().unwrap() = Some(AdapterError::Unavailable(
        "openclaw config patch failed".into(),
    ));
    assert!(a.release_slot(&l.slot).await.is_err());
    assert!(l.workspace.is_dir(), "the entry may still name it");
    assert!(slot_provider_in(&t.config(), 0).is_some());
    // The wrapper serves nothing of the attempt any more.
    assert!(t.registry().check_openclaw_slot(&attempt("a1")).is_err());
    assert_eq!(
        a.slots().unwrap().quarantined(),
        std::slice::from_ref(&l.slot)
    );
    // The file still passes its checks (the old entry is accepted until
    // the idle write happens), and the sweep leaves the workspace alone.
    assert!(ready(&a.readiness().await));
    let (removed, problems) = a.sweep_slot_workspaces(&BTreeSet::new());
    assert!(
        removed.is_empty() && problems.is_empty(),
        "{removed:?} {problems:?}"
    );
    assert!(l.workspace.is_dir());
    // A write that reports success without taking effect is no idle write:
    // the recheck keeps the entry, and the sweep still leaves the workspace.
    *t.control.patch_error.lock().unwrap() = None;
    *t.control.patch_noop_from.lock().unwrap() = Some(0);
    a.recheck_quarantined().await;
    assert!(slot_provider_in(&t.config(), 0).is_some());
    assert!(a.sweep_slot_workspaces(&BTreeSet::new()).0.is_empty());
    assert!(l.workspace.is_dir());
    assert!(ready(&a.readiness().await));
    // The gateway takes writes again: the recheck writes the slot idle,
    // removes the provider, and the sweep removes the workspace.
    *t.control.patch_noop_from.lock().unwrap() = None;
    a.recheck_quarantined().await;
    let c = t.config();
    assert_eq!(c["agents"]["entries"]["rh-slot-0"], t.idle("rh-slot-0"));
    assert!(slot_provider_in(&c, 0).is_none());
    // A workspace of a task that still runs here is never swept.
    let live: BTreeSet<String> = ["t1".to_owned()].into();
    assert!(a.sweep_slot_workspaces(&live).0.is_empty());
    assert!(l.workspace.is_dir());
    let (removed, problems) = a.sweep_slot_workspaces(&BTreeSet::new());
    assert_eq!(removed, ["t1"]);
    assert!(problems.is_empty(), "{problems:?}");
    assert!(!l.workspace.exists());
    assert!(ready(&a.readiness().await));
}

/// After a restart, a slot a previous connector left assigned is cut off:
/// quarantined, written idle with its provider removed by the first
/// recheck, and its workspace swept. Its attempt's token is nowhere.
#[tokio::test]
async fn a_restart_removes_the_provider_a_previous_connector_left() {
    use std::collections::BTreeSet;
    let t = setup().await;
    let a = t.adapter().await;
    let l = assign(&a, "t1", "a1").await;
    drop(a);
    assert!(slot_provider_in(&t.config(), 0).is_some());
    let a = t.adapter().await;
    assert_eq!(
        a.slots().unwrap().quarantined(),
        std::slice::from_ref(&l.slot)
    );
    assert!(a.submit_credentials(&l.slot).is_err(), "never resumed");
    assert!(t.registry().check_openclaw_slot(&attempt("a1")).is_err());
    assert!(ready(&a.readiness().await));
    a.recheck_quarantined().await;
    let c = t.config();
    assert_eq!(c["agents"]["entries"]["rh-slot-0"], t.idle("rh-slot-0"));
    assert!(slot_provider_in(&c, 0).is_none());
    assert!(!c.to_string().contains("btyp_tok-a1"));
    let (removed, _) = a.sweep_slot_workspaces(&BTreeSet::new());
    assert_eq!(removed, ["t1"]);
    // A provider left without its entry (the entry already idle) goes too.
    drop(a);
    t.edit(|c| {
        c["models"]["providers"]["batonly-mode3-1"] = slots::slot_provider(
            "http://127.0.0.1:18791/v1",
            "openai/gpt-4o-mini",
            "btyp_tok-old",
        );
    });
    let a = t.adapter().await;
    assert!(
        a.slots()
            .unwrap()
            .quarantined()
            .contains(&"rh-slot-1".to_owned())
    );
    a.recheck_quarantined().await;
    assert!(slot_provider_in(&t.config(), 1).is_none());
    // And one for a slot the pool no longer has is removed by the template.
    drop(a);
    t.edit(|c| {
        c["models"]["providers"]["batonly-mode3-7"] = json!({"baseUrl": "http://127.0.0.1:1/v1"});
    });
    let a = t.adapter().await;
    assert!(ready(&a.readiness().await));
    assert!(
        t.config()["models"]["providers"]
            .get("batonly-mode3-7")
            .is_none()
    );
}

/// The router over B's OpenClaw adapter: a Mode 3 task goes to its
/// attempt's slot or nowhere. With no attempt (never begun, ended, or from
/// before a restart) it is refused and nothing is sent, and the shared
/// adapter neither follows nor stops a slot's session.
#[tokio::test]
async fn the_router_never_hands_a_mode3_task_to_the_shared_agent() {
    use batonly_connector::runtime::mode3_router::Mode3Router;
    use batonly_connector::runtime::openclaw::slot_turns::SlotTurns;
    use batonly_connector::runtime::{AdapterError, RuntimeAdapter, SessionRecovery, TaskPresence};
    let t = setup().await;
    let a = Arc::new(t.adapter().await);
    let router = Mode3Router::new(Arc::clone(&a) as Arc<dyn RuntimeAdapter>);
    assert!(router.routes_mode3());
    assert!(matches!(
        router.submit(mode3_submission("t1", "run it")).await,
        Err(AdapterError::Unavailable(_))
    ));
    assert_eq!(router.session_key(&mode3_submission("t1", "run it")), None);
    assert!(t.oc.lock().tasks.is_empty(), "nothing was sent");

    let l = assign(&a, "t1", "a1").await;
    router.register("t1", Arc::new(SlotTurns::new(Arc::clone(&a), &l)));
    assert!(router.has_mode3_attempt("t1"));
    let h = router
        .submit(mode3_submission("t1", "SLOW 9999 run"))
        .await
        .unwrap();
    assert_eq!(t.oc.lock().tasks[&h.task_id].peer, "rh-slot-0");
    // Another Mode 3 task has no attempt: still refused.
    assert!(router.submit(mode3_submission("t2", "x")).await.is_err());
    assert_eq!(t.oc.lock().tasks.len(), 1);

    // The attempt ends: its handle is answered "not found", never passed on.
    let ended = router.unregister("t1").unwrap();
    assert!(!router.has_mode3_attempt("t1"));
    assert!(matches!(
        router.status(&h).await,
        Err(AdapterError::NotFound)
    ));
    assert!(matches!(
        router.lookup(&h).await.unwrap(),
        TaskPresence::Unknown
    ));
    assert!(router.submit(mode3_submission("t1", "late")).await.is_err());
    // What the host's end does through the attempt's own adapter: stop the
    // turn (its A2A task is then seen final), then one last look.
    assert!(ended.cancel(&h).await.unwrap().runtime_stopped);
    ended.stop().await;

    // After a restart nothing knows the attempt: a fresh router refuses the
    // task, and the shared adapter does not follow or stop the slot's
    // session (its key is not the shared agent's).
    let fresh = Mode3Router::new(Arc::clone(&a) as Arc<dyn RuntimeAdapter>);
    assert!(fresh.submit(mode3_submission("t1", "again")).await.is_err());
    assert!(matches!(
        fresh.follow_session(&l.session_key).await.unwrap(),
        SessionRecovery::Unknown
    ));
    let aborts = t.control.aborts.lock().unwrap().len();
    let out = a.cancel(&h).await.unwrap();
    assert!(!out.runtime_stopped);
    assert_eq!(t.control.aborts.lock().unwrap().len(), aborts);
    assert_eq!(t.oc.lock().tasks.len(), 1, "no second turn anywhere");
    // The slot is given back; its running session is stopped and deleted.
    assert_eq!(a.release_slot(&l.slot).await.unwrap(), SlotRelease::Freed);
    assert!(!t.oc.lock().sessions.contains_key(&l.session_key));
}

/// The shared agent's live checks read only the shared agent's sessions: a
/// slot session runs the slot's own model and has the sandbox tools, by
/// design, and must not make the adapter stop serving. The slot's own
/// result check holds the slot's session to the slot's provider.
#[tokio::test]
async fn the_shared_agents_live_checks_leave_slot_sessions_alone() {
    use batonly_connector::runtime::openclaw::slot_turns::SlotTurns;
    use batonly_connector::runtime::{RuntimeFailure, RuntimeState};
    let t = setup().await;
    let a = Arc::new(t.adapter().await);
    let l = assign(&a, "t1", "a1").await;
    let turns = SlotTurns::new(Arc::clone(&a), &l);
    *t.control.effective.lock().unwrap() = json!({"toolAccess": {"tools": [
        {"id": "exec", "status": "available"},
        {"id": "write", "status": "available"}]}, "groups": []});
    *t.control.session_model.lock().unwrap() =
        Some(("batonly-mode3-0".into(), "openai/gpt-4o-mini".into()));
    let h = turns
        .submit(mode3_submission("t1", "build it"))
        .await
        .unwrap();
    assert_eq!(
        turns.status(&h).await.unwrap().state,
        RuntimeState::Completed
    );
    assert!(
        ready(&a.readiness().await),
        "a slot session's model and tools are not the shared agent's"
    );
    // The slot's session moved to another model (B's own key would pay).
    *t.control.session_model.lock().unwrap() =
        Some(("batonly-mode2".into(), "openai/gpt-4o-mini".into()));
    let h = turns.submit(mode3_submission("t1", "again")).await.unwrap();
    let u = turns.status(&h).await.unwrap();
    assert_eq!(u.state, RuntimeState::Failed(RuntimeFailure::Error));
    assert!(u.artifacts.is_empty());
}

/// An assignment that fails its checks is undone only by a confirmed idle
/// write. If that write reports success without taking effect, the slot is
/// not freed and the workspace is not deleted: the file still holds the
/// entry and the attempt's token, so the slot is quarantined with both
/// until a recheck has really written it idle.
#[tokio::test]
async fn a_failed_assignment_is_undone_only_by_a_confirmed_idle_write() {
    use std::collections::BTreeSet;
    let t = setup().await;
    let a = t.adapter().await;
    // The read-back refuses the slot (a tool outside the allowlist).
    t.control.catalog.lock().unwrap()["groups"][0]["tools"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id": "brand_new_tool"}));
    // The assign's own patch applies; the one that undoes it does not.
    let n = t.control.patch_count();
    *t.control.patch_noop_from.lock().unwrap() = Some(n + 1);
    let req = SlotRequest {
        agent: TEMPLATE_AGENT,
        task: "t1",
        attempt: &attempt("a1"),
        model_token: "btyp_tok-a1",
    };
    assert!(a.assign_slot(&req).await.is_err());
    let c = t.config();
    assert_eq!(
        slot_provider_in(&c, 0).unwrap()["apiKey"],
        "btyp_tok-a1",
        "the file still holds the token"
    );
    assert_eq!(a.slots().unwrap().quarantined(), ["rh-slot-0"]);
    assert_eq!(a.slots().unwrap().free_count(), 1);
    let ws = t.data.join("mode3/t1/openclaw");
    assert!(ws.is_dir(), "the entry still names it");
    assert!(a.sweep_slot_workspaces(&BTreeSet::new()).0.is_empty());
    assert!(t.registry().check_openclaw_slot(&attempt("a1")).is_err());
    // Writes take effect again: the recheck finishes it.
    *t.control.patch_noop_from.lock().unwrap() = None;
    a.recheck_quarantined().await;
    let c = t.config();
    assert!(slot_provider_in(&c, 0).is_none());
    assert_eq!(c["agents"]["entries"]["rh-slot-0"], t.idle("rh-slot-0"));
    assert_eq!(a.sweep_slot_workspaces(&BTreeSet::new()).0, ["t1"]);
    assert!(!ws.exists());
    assert_eq!(a.slots().unwrap().free_count(), 2);

    // With a write that takes effect, a failed assignment frees the slot
    // and removes the workspace at once.
    let req = SlotRequest {
        agent: TEMPLATE_AGENT,
        task: "t2",
        attempt: &attempt("a2"),
        model_token: "btyp_tok-a2",
    };
    assert!(a.assign_slot(&req).await.is_err());
    assert_eq!(a.slots().unwrap().free_count(), 2);
    assert!(slot_provider_in(&t.config(), 0).is_none());
    assert!(!t.data.join("mode3/t2").join("openclaw").exists());
}

/// 12c 6a2 B2: Mode 3 slots next to per-requester copies. The adapter's
/// file and live checks (and the slot read-back in `slots.rs`) hold the
/// copies' template: a slot attempt is assigned and freed with copies in
/// the config, `exposeAgents` stays the dead end then the slots, and no
/// copy part is touched by the slot's own patch.
#[tokio::test]
async fn a_slot_attempt_beside_copies_keeps_the_copies_template() {
    use batonly_connector::instances::runtime::RuntimeToken;
    use batonly_connector::instances::store::{CarriedSkills, Payer};
    use batonly_connector::instances::{InstanceId, InstanceRuntime as _, InstanceSpec};
    use batonly_connector::runtime::openclaw::instances::{
        ArchiveCache, CopyProxies, InstancesConfig, NONE_AGENT, OpenClawInstances, PeerExpect,
        ProxyTarget,
    };

    struct Proxies;
    #[async_trait::async_trait]
    impl CopyProxies for Proxies {
        fn target(&self, _: Payer) -> Option<ProxyTarget> {
            Some(ProxyTarget {
                port: 18_901,
                model: "openai/gpt-4o-mini".into(),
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
        fn set_enabled(&self, _: &InstanceId, _: bool) -> Result<(), String> {
            Ok(())
        }
        async fn remove(&self, _: &InstanceId) -> Result<(), String> {
            Ok(())
        }
    }

    const C1: &str = "rh-req-0123456789ab";
    let t = setup().await;
    // An install with Mode 3 and no copies writes the Phase 1 template
    // with the slots; the copies come with the next start.
    drop(t.adapter().await);
    let root = t.cfg.workspace_root.clone();
    std::fs::create_dir_all(root.join("openclaw-state/agents")).unwrap();
    std::fs::create_dir_all(root.join("oc-tmp")).unwrap();
    let slot_template = slots::SlotPool::new(
        t.cfg.mode3_slots.as_ref().unwrap(),
        &t.config(),
        t.cfg.mode2.as_ref(),
    )
    .unwrap()
    .template();
    let icfg = InstancesConfig {
        slots: Some(slot_template),
        archive_cache: ArchiveCache::At(root.join("oc-tmp/cache")),
        purge_wait: Duration::from_millis(200),
        stop_poll: Duration::from_millis(10),
        ..InstancesConfig::new(
            AGENT,
            t.cfg.config_path.clone(),
            root.clone(),
            root.join("openclaw-state"),
            t.data.join("connector"),
        )
    };
    let inst = Arc::new(
        OpenClawInstances::new(icfg, t.control.clone(), Arc::new(Proxies), Arc::default()).unwrap(),
    );
    let id: InstanceId = C1.parse().unwrap();
    let dir = inst.workspace(&id);
    std::fs::create_dir_all(&dir).unwrap();
    let spec = InstanceSpec {
        instance_id: id,
        agent_id: AGENT.into(),
        dir,
        payer: Payer::Requester,
        skills: CarriedSkills::new(Vec::new()),
    };
    let rec = inst.create(&spec).await.unwrap();
    inst.add_token(&rec, &RuntimeToken::mint()).await.unwrap();
    let a =
        OpenClawAdapter::start_with_instances(t.cfg.clone(), t.control.clone(), Arc::clone(&inst))
            .await
            .unwrap();
    assert!(
        !ready(&a.readiness().await),
        "not served before the copies are synced"
    );
    let report = inst
        .sync_all(&[(spec.clone(), PeerExpect::Present)])
        .await
        .unwrap();
    assert!(report.failed.is_empty());
    assert!(ready(&a.readiness().await), "{:?}", a.readiness().await);
    let c = t.config();
    assert_eq!(
        c["channels"]["a2a"]["exposeAgents"],
        json!([NONE_AGENT, "rh-slot-0", "rh-slot-1"])
    );
    let copy_before = (
        c["agents"]["entries"][C1].clone(),
        c["channels"]["a2a"]["peers"][C1].clone(),
    );
    // A slot attempt: assigned (its read-back checks the live config with
    // the copies in it), then freed.
    let l = assign(&a, "t1", "a1").await;
    assert_eq!(l.slot, "rh-slot-0");
    assert!(ready(&a.readiness().await));
    assert_eq!(
        a.release_slot("rh-slot-0").await.unwrap(),
        SlotRelease::Freed
    );
    assert!(ready(&a.readiness().await));
    let c = t.config();
    assert_eq!(
        c["channels"]["a2a"]["exposeAgents"],
        json!([NONE_AGENT, "rh-slot-0", "rh-slot-1"])
    );
    assert_eq!(
        (
            c["agents"]["entries"][C1].clone(),
            c["channels"]["a2a"]["peers"][C1].clone()
        ),
        copy_before,
        "the copy is as it was"
    );
    // The shared entry is still unreachable.
    assert!(
        !c["bindings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["agentId"] == AGENT)
    );
}

/// 12c 6a2 B3 (B2-01, B2-02): Mode 3 slots on or off with per-requester
/// copies. One owner writes `exposeAgents` (the dead end and the slots the
/// connector is set up with now), so the sync converges in each case and
/// the adapter and the copies read the same slots.
mod copies_with_slots {
    use super::*;
    use batonly_connector::instances::runtime::RuntimeToken;
    use batonly_connector::instances::store::{CarriedSkills, Payer};
    use batonly_connector::instances::{InstanceId, InstanceRuntime as _, InstanceSpec};
    use batonly_connector::runtime::openclaw::instances::{
        ArchiveCache, CopyProxies, InstancesConfig, NONE_AGENT, OpenClawInstances, PeerExpect,
        ProxyTarget,
    };

    const C1: &str = "rh-req-0123456789ab";

    struct Proxies;
    #[async_trait::async_trait]
    impl CopyProxies for Proxies {
        fn target(&self, _: Payer) -> Option<ProxyTarget> {
            Some(ProxyTarget {
                port: 18_901,
                model: "openai/gpt-4o-mini".into(),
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
        fn set_enabled(&self, _: &InstanceId, _: bool) -> Result<(), String> {
            Ok(())
        }
        async fn remove(&self, _: &InstanceId) -> Result<(), String> {
            Ok(())
        }
    }

    /// The copies' runtime over `t`'s files, set up with Mode 3 slots or not.
    fn copies(t: &T, with_slots: bool) -> (Arc<OpenClawInstances>, InstanceSpec) {
        let root = t.cfg.workspace_root.clone();
        std::fs::create_dir_all(root.join("openclaw-state/agents")).unwrap();
        std::fs::create_dir_all(root.join("oc-tmp")).unwrap();
        let slots = with_slots.then(|| {
            slots::SlotPool::new(
                t.cfg.mode3_slots.as_ref().unwrap(),
                &t.config(),
                t.cfg.mode2.as_ref(),
            )
            .unwrap()
            .template()
        });
        let icfg = InstancesConfig {
            slots,
            archive_cache: ArchiveCache::At(root.join("oc-tmp/cache")),
            purge_wait: Duration::from_millis(200),
            stop_poll: Duration::from_millis(10),
            ..InstancesConfig::new(
                AGENT,
                t.cfg.config_path.clone(),
                root.clone(),
                root.join("openclaw-state"),
                t.data.join("connector"),
            )
        };
        let inst = Arc::new(
            OpenClawInstances::new(icfg, t.control.clone(), Arc::new(Proxies), Arc::default())
                .unwrap(),
        );
        let id: InstanceId = C1.parse().unwrap();
        let dir = inst.workspace(&id);
        std::fs::create_dir_all(&dir).unwrap();
        let spec = InstanceSpec {
            instance_id: id,
            agent_id: AGENT.into(),
            dir,
            payer: Payer::Requester,
            skills: CarriedSkills::new(Vec::new()),
        };
        (inst, spec)
    }

    /// The copy made (first time only), then the whole sync, as a start does.
    async fn sync(inst: &OpenClawInstances, spec: &InstanceSpec, first: bool) {
        if first {
            let rec = inst.create(spec).await.unwrap();
            inst.add_token(&rec, &RuntimeToken::mint()).await.unwrap();
        }
        let report = inst
            .sync_all(&[(spec.clone(), PeerExpect::Present)])
            .await
            .unwrap();
        assert!(report.failed.is_empty(), "{:?}", report.failed);
    }

    async fn adapter(t: &T, inst: &Arc<OpenClawInstances>) -> OpenClawAdapter {
        OpenClawAdapter::start_with_instances(t.cfg.clone(), t.control.clone(), Arc::clone(inst))
            .await
            .unwrap()
    }

    fn expose(t: &T) -> Value {
        t.config()["channels"]["a2a"]["exposeAgents"].clone()
    }

    /// First start with slots and copies, no earlier start that wrote the
    /// slots into the config: the sync's dead end holds the slots too.
    #[tokio::test]
    async fn the_first_start_with_slots_and_copies_converges() {
        let t = setup().await;
        let (inst, spec) = copies(&t, true);
        sync(&inst, &spec, true).await;
        assert_eq!(
            expose(&t),
            json!([NONE_AGENT, "rh-slot-0", "rh-slot-1"]),
            "one owner writes exposeAgents"
        );
        let a = adapter(&t, &inst).await;
        assert!(ready(&a.readiness().await), "{:?}", a.readiness().await);
        // A second sync changes nothing.
        let patches = t.control.patch_count();
        sync(&inst, &spec, false).await;
        assert_eq!(t.control.patch_count(), patches, "converged");
    }

    /// Mode 3 enabled later on an install that already has copies.
    #[tokio::test]
    async fn mode3_enabled_later_converges() {
        let mut t = setup().await;
        let slots_cfg = t.cfg.mode3_slots.take();
        let (inst, spec) = copies(&t, false);
        sync(&inst, &spec, true).await;
        let a = adapter(&t, &inst).await;
        assert!(ready(&a.readiness().await), "{:?}", a.readiness().await);
        assert_eq!(expose(&t), json!([NONE_AGENT]));
        drop(a);
        // The connector is started again with `[mode3]` on.
        t.cfg.mode3_slots = slots_cfg;
        let (inst, spec) = copies(&t, true);
        sync(&inst, &spec, false).await;
        assert_eq!(expose(&t), json!([NONE_AGENT, "rh-slot-0", "rh-slot-1"]));
        let a = adapter(&t, &inst).await;
        assert!(ready(&a.readiness().await), "{:?}", a.readiness().await);
    }

    /// Mode 3 turned off again: the copies' sync no longer exposes slots.
    #[tokio::test]
    async fn mode3_turned_off_converges() {
        let mut t = setup().await;
        let (inst, spec) = copies(&t, true);
        sync(&inst, &spec, true).await;
        let a = adapter(&t, &inst).await;
        assert!(ready(&a.readiness().await), "{:?}", a.readiness().await);
        drop(a);
        t.cfg.mode3_slots = None;
        let (inst, spec) = copies(&t, false);
        sync(&inst, &spec, false).await;
        assert_eq!(expose(&t), json!([NONE_AGENT]), "no slot is exposed");
        // B3A-08: the adapter is started over it and is ready, with no
        // slot entry, peer, binding or provider left in the config.
        let a = adapter(&t, &inst).await;
        assert!(ready(&a.readiness().await), "{:?}", a.readiness().await);
        let c = t.config();
        let text = c.to_string();
        assert!(
            !text.contains("rh-slot-"),
            "nothing of a slot is left in the config: {text}"
        );
    }

    /// B3A-08: a connector started again beside copies rotates the slot
    /// peers' tokens (never adopts those found in the config) and leaves the
    /// copy's peer alone; the adapter is ready both times.
    #[tokio::test]
    async fn a_restart_rotates_the_slot_tokens_and_leaves_the_copies_alone() {
        let t = setup().await;
        let (inst, spec) = copies(&t, true);
        sync(&inst, &spec, true).await;
        let a = adapter(&t, &inst).await;
        assert!(ready(&a.readiness().await), "{:?}", a.readiness().await);
        let before = t.config()["channels"]["a2a"]["peers"].clone();
        drop(a);
        // The restart: a new runtime over the same files, a new adapter.
        let (inst, spec) = copies(&t, true);
        sync(&inst, &spec, false).await;
        let a = adapter(&t, &inst).await;
        assert!(ready(&a.readiness().await), "{:?}", a.readiness().await);
        let after = t.config()["channels"]["a2a"]["peers"].clone();
        for s in ["rh-slot-0", "rh-slot-1"] {
            assert_ne!(
                before[s]["token"], after[s]["token"],
                "{s}: a restart rotates the slot token"
            );
            assert_eq!(after[s]["token"].as_str().unwrap().len(), 64);
        }
        assert_eq!(
            before[C1]["token"], after[C1]["token"],
            "the copy's task token is kept"
        );
    }

    /// B2-02: copies set up with other slots than the adapter's are refused
    /// at the adapter's start (the two would check different `exposeAgents`).
    #[tokio::test]
    async fn copies_and_adapter_must_hold_the_same_slots() {
        let t = setup().await;
        let (inst, _) = copies(&t, false);
        let e = OpenClawAdapter::start_with_instances(
            t.cfg.clone(),
            t.control.clone(),
            Arc::clone(&inst),
        )
        .await
        .unwrap_err();
        assert!(e.to_string().contains("slot"), "{e}");
        // And the other way round.
        let (inst, _) = copies(&t, true);
        let mut off = t.cfg.clone();
        off.mode3_slots = None;
        let e = OpenClawAdapter::start_with_instances(off, t.control.clone(), inst)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("slot"), "{e}");
    }
}
