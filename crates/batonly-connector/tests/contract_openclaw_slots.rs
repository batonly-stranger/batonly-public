//! Runtime contract test (#22): Mode 3 slots on a real OpenClaw gateway.
//!
//! Runs only with `BATONLY_CONTRACT_OPENCLAW=<prefix>` (an install from
//! `scripts/contract/install-openclaw.sh`); otherwise it passes at once.
//! Everything OpenClaw writes stays in a temporary sandbox (the harness's
//! `Sandbox`, as `contract_openclaw.rs`). B's provider is the harness's
//! fake model, which must never be called: slot turns go to the (unbound)
//! Mode 2 proxy port or to the idle slot's unresolvable model.
//!
//! It checks what the slot code relies on in the installed OpenClaw:
//! - the template with the pool (idle slot entries, slot peers and peer
//!   bindings, `exposeAgents`) is accepted by `config patch` and the gateway
//!   runs it exactly (`config.get`);
//! - an assigned slot entry (sandbox `all` over SSH to the wrapper, the § 7.4
//!   tool lists, elevated off, the Mode 2 proxy model) is accepted and
//!   hot-reloaded as written, and `openclaw sandbox explain --agent
//!   rh-slot-0` reports mode `all`, backend `ssh`, the session sandboxed,
//!   elevated off, and a sandbox tool policy leaving exactly the allowlist;
//! - `tools.catalog` for the slot reduces to the allowlist;
//! - an idle slot explains as everything denied, and a turn sent to it
//!   reaches no provider (B's fake model gets no call);
//! - a shared agent ID that sorts after `rh-slot-` (`zeta`): the Agent Card
//!   lists agents in `agents.entries` order, and readiness still passes;
//! - a turn that runs (its model call hangs) with a second one queued
//!   behind it: the release writes the slot idle first, stops and deletes
//!   every session of the slot agent (`sessions.delete` drains the queued
//!   one), and quarantines until the dispatch resolves; nothing re-creates
//!   a session afterwards; then the slot is freed.
//!
//! Not run here (it needs a gateway restart mid-turn and recovery's 5 s+
//! backoff): that recovery skips a deleted session. The source shows it
//! (`recoverStore` walks the store's entries; `sessions.delete` removes the
//! entry), and the fake gateway's tests model it.
#![cfg(unix)]
#![allow(clippy::too_many_lines, clippy::assert_is_empty)]

mod contract;

use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Child, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use batonly_connector::mode3::{AttemptName, Mode3Runtime, template};
use batonly_connector::runtime::RuntimeAdapter as _;
use batonly_connector::runtime::openclaw::slots::{self, SlotRelease, SlotRequest, SlotsConfig};
use batonly_connector::runtime::openclaw::{CliControl, OpenClawAdapter, OpenClawControl as _};
use contract::Sandbox;
use contract::fake_model::{FakeModel, MODEL};
use serde_json::{Value, json};

const VAR: &str = "BATONLY_CONTRACT_OPENCLAW";
/// Sorts after `rh-slot-`: the card lists it last.
const AGENT: &str = "zeta";
const TEMPLATE_AGENT: &str = "coder";
/// The attempt's own model token (never sent anywhere: the Mode 2 proxy
/// port is unbound here).
const ATTEMPT_TOKEN: &str = "btyp_contract-attempt-token";

struct Gateway(Option<Child>);

impl Drop for Gateway {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            contract::kill_group(c.id(), Duration::from_secs(30));
            let _ = c.wait();
        }
    }
}

fn read_json5(p: &Path) -> Value {
    json5::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn approve_template(connector_dir: &Path) {
    let root =
        template::template_root(connector_dir, Mode3Runtime::OpenClaw, TEMPLATE_AGENT).unwrap();
    std::fs::create_dir_all(root.join("skills/greet")).unwrap();
    std::fs::write(
        root.join("AGENTS.md"),
        format!("# Coder\n{}", template::agents_md_block()),
    )
    .unwrap();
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

#[tokio::test(flavor = "multi_thread")]
async fn openclaw_slots_contract() {
    let Some(install) = contract::install(VAR, "openclaw") else {
        contract::skip(VAR);
        return;
    };
    contract::refuse_inherited_runtime_env();
    let sb = Sandbox::new("openclaw-slots");
    let port = contract::free_port();
    let oc_state = sb.root().join("openclaw");
    let config_path = oc_state.join("openclaw.json");
    let data = sb.root().join("data");
    let connector_dir = data.join("connector");
    let cwd = sb.root().join("cwd");
    for d in [&oc_state, &connector_dir, &cwd] {
        sb.guard(d);
        std::fs::create_dir_all(d).unwrap();
    }
    sb.guard(&config_path);
    let mut env = sb.base_env();
    env.extend([
        (
            "PATH".to_owned(),
            format!(
                "{}:/usr/bin:/bin:/usr/sbin:/sbin",
                install.prefix.join("node/bin").display()
            ),
        ),
        (
            "OPENCLAW_HOME".to_owned(),
            sb.home().to_string_lossy().into(),
        ),
        (
            "OPENCLAW_STATE_DIR".to_owned(),
            oc_state.to_string_lossy().into(),
        ),
        (
            "OPENCLAW_CONFIG_PATH".to_owned(),
            config_path.to_string_lossy().into(),
        ),
        ("OPENCLAW_DISABLE_BONJOUR".to_owned(), "1".to_owned()),
    ]);
    contract::assert_scrubbed(&env);
    let main_ws = sb.root().join("workspace-main");
    std::fs::create_dir_all(&main_ws).unwrap();
    // B's provider is the fake model: it must get no call at all.
    let fake = FakeModel::start().await;
    let base = json!({
        "gateway": {"mode": "local", "port": port, "bind": "loopback",
                    "auth": {"mode": "token", "token": format!("ct-gw-{}", batonly_connector::ids::new_id())},
                    "tailscale": {"mode": "off"}},
        "discovery": {"mdns": {"mode": "off"}},
        "models": {"mode": "merge", "providers": {"fake": {
            "baseUrl": fake.base_url(), "apiKey": "sk-b-contract-fake", "api": "openai-completions",
            "models": [{"id": MODEL, "name": "Fake"}]}}},
        "agents": {"ownership": "explicit",
                   "defaults": {"model": {"primary": format!("fake/{MODEL}")}, "systemAgent": {"agentId": "main"},
                                "heartbeat": {"agentId": "main", "every": "0m"}},
                   "entries": {"main": {"workspace": main_ws}}},
    });
    std::fs::write(&config_path, serde_json::to_string_pretty(&base).unwrap()).unwrap();
    approve_template(&connector_dir);

    let log = std::fs::File::create(sb.root().join("gateway.log")).unwrap();
    let _gw = Gateway(Some(
        std::process::Command::new(&install.bin)
            .args([
                "gateway",
                "run",
                "--port",
                &port.to_string(),
                "--bind",
                "loopback",
            ])
            .env_clear()
            .envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .current_dir(&cwd)
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .expect("start the OpenClaw gateway"),
    ));
    let t0 = Instant::now();
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(
            t0.elapsed() < Duration::from_secs(180),
            "gateway did not come up"
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    let mut control = CliControl::new(install.bin.clone(), env.clone());
    // A scratch OpenClaw: its config writes need no backup (#393 B-01).
    control.unbacked_writes = true;
    control.cwd = Some(connector_dir.clone());
    control.clear_env = true;
    let control = Arc::new(control);
    let mut cfg = contract::openclaw_config(
        &format!("http://127.0.0.1:{port}"),
        AGENT,
        config_path.clone(),
        &connector_dir,
        &oc_state,
    );
    cfg.settle = Duration::ZERO;
    cfg.live_check_interval = Duration::from_secs(1);
    // The `latest` leg: B's opt-in for an unreviewed release.
    cfg.allow_unreviewed_version =
        batonly_connector::runtime::openclaw::unreviewed_version(&install.version).is_some();
    // CONTRACT ONLY (#927): the connector refuses OpenClaw 2026.11.13 and
    // later even with the opt-in; the `latest` leg still has to run the
    // newest release, so this field skips only that hard refusal.
    cfg.contract_serve_refused_version =
        batonly_connector::runtime::openclaw::refused_version(&install.version).is_some();
    // The slots' "Mode 2 proxy": accepts and never answers, so a slot's
    // turn keeps running (its model call hangs) until it is stopped.
    let hang = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let hang_port = hang.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for c in hang.incoming().flatten() {
            held.push(c);
        }
    });
    cfg.mode2 = Some(batonly_connector::mode2::ProxyEndpoint {
        port: hang_port,
        profile_token: batonly_proxy::Secret::generate(),
        model: "openai/gpt-4o-mini".into(),
        probe_secret: batonly_proxy::Secret::generate_probe(),
    });
    let wrapper = sb.root().join("bin/batonly-ssh");
    let mut sc = SlotsConfig::new(2, data.clone(), connector_dir.clone(), wrapper.clone());
    // The window is unit-tested; here the release must free at once.
    sc.recovery_window = Duration::ZERO;
    cfg.mode3_slots = Some(sc);

    // The template with the pool: written, accepted, and run exactly.
    let a = OpenClawAdapter::start(cfg.clone(), control.clone())
        .await
        .expect("template with the slot pool");
    contract::until_ready(&a, Duration::from_secs(300)).await;
    let file = read_json5(&config_path);
    assert_eq!(
        file["channels"]["a2a"]["exposeAgents"],
        json!([AGENT, "rh-slot-0", "rh-slot-1"])
    );
    let idle_explain = control.sandbox_explain("rh-slot-1").await.unwrap();
    eprintln!("idle slot explain: {idle_explain}");
    assert_eq!(idle_explain["sandbox"]["mode"], "all");
    assert_eq!(idle_explain["elevated"]["enabled"], false);
    let idle_allow: Vec<&str> = idle_explain["sandbox"]["tools"]["allow"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let idle_deny: Vec<&str> = idle_explain["sandbox"]["tools"]["deny"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(idle_deny.contains(&"*"), "idle deny: {idle_deny:?}");
    eprintln!("idle allow (all denied by '*'): {idle_allow:?}");
    assert_eq!(
        read_json5(&config_path)["agents"]["entries"]["rh-slot-1"]["model"]["primary"],
        slots::IDLE_MODEL
    );
    // A turn in the idle slot reaches no provider (not B's: no fallback to
    // agents.defaults.model).
    // (Test only: the idle slot's token from the config; the connector
    // hands out a slot's credentials only for an assigned attempt.)
    let idle_token = read_json5(&config_path)["channels"]["a2a"]["peers"]["rh-slot-1"]["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let idle_ctx = batonly_connector::ids::new_id();
    let idle_task = send_turn(port, &idle_token, &idle_ctx, "idle slot probe").await;
    let state = wait_final(port, &idle_token, &idle_task).await;
    eprintln!("idle slot turn ended {state}");
    assert_ne!(state, "TASK_STATE_COMPLETED");
    assert!(fake.requests().is_empty(), "B's model was called");

    // #588: plant a marker skill in B's managed skills dir and B's own
    // personal skills dir; it must not appear in the slot's skills, while
    // the template's approved skill ("greet") must.
    let managed_skills = oc_state.join("skills/marker-managed");
    std::fs::create_dir_all(&managed_skills).unwrap();
    std::fs::write(
        managed_skills.join("SKILL.md"),
        "---\nname: marker-managed\ndescription: marker\n---\nMarker.\n",
    )
    .unwrap();
    // Note: personal skills (~/.agents/skills) are only scanned with the
    // default state dir; this test sets OPENCLAW_STATE_DIR, so a personal
    // marker here would not be scanned by OpenClaw. The managed marker
    // (planted in the state dir) is the effective test.
    // Also plant the marker in the main agent's workspace (B's own agent).
    let main_marker = main_ws.join("skills/marker-main");
    std::fs::create_dir_all(&main_marker).unwrap();
    std::fs::write(
        main_marker.join("SKILL.md"),
        "---\nname: marker-main\ndescription: marker\n---\nMarker.\n",
    )
    .unwrap();

    // Assign: one patch, then the read-back, explain and catalog checks.
    let attempt = AttemptName::new("0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b").unwrap();
    let lease = a
        .assign_slot(&SlotRequest {
            agent: TEMPLATE_AGENT,
            task: "t1",
            attempt: &attempt,
            model_token: ATTEMPT_TOKEN,
        })
        .await
        .expect("assign a slot on the real gateway");
    assert_eq!(lease.slot, "rh-slot-0");
    let live = control.live_config().await.unwrap();
    assert_eq!(
        live["agents"]["entries"]["rh-slot-0"],
        read_json5(&config_path)["agents"]["entries"]["rh-slot-0"]
    );
    // § 7.2 step 4: the slot's own provider came with the entry, in the
    // one patch, keyed with the attempt's token; the gateway runs it (it
    // hot-reloads `models` without restarting the A2A channel), and the
    // slot's model is that provider's, never the long-lived Mode 2 one.
    let file = read_json5(&config_path);
    let provider = &file["models"]["providers"]["batonly-mode3-0"];
    assert_eq!(provider["apiKey"], ATTEMPT_TOKEN);
    assert_eq!(
        file["agents"]["entries"]["rh-slot-0"]["model"]["primary"]
            .as_str()
            .unwrap()
            .split('/')
            .next(),
        Some("batonly-mode3-0")
    );
    assert_eq!(
        live["models"]["providers"]["batonly-mode3-0"]["baseUrl"], provider["baseUrl"],
        "the gateway runs the slot's provider"
    );
    let explain = control.sandbox_explain("rh-slot-0").await.unwrap();
    eprintln!("assigned slot explain: {explain}");
    slots::check_explain("rh-slot-0", &explain).unwrap();
    let catalog = control.tools_catalog("rh-slot-0").await.unwrap();
    slots::check_catalog("rh-slot-0", &catalog).unwrap();
    assert!(matches!(
        a.readiness().await,
        batonly_connector::runtime::Readiness::Ready { .. }
    ));
    // #588: the slot's entry must list exactly the approved template's
    // skill ("greet"), not any marker skill from B's folders.
    let slot_entry = &read_json5(&config_path)["agents"]["entries"]["rh-slot-0"];
    let slot_skills: Vec<&str> = slot_entry["skills"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        slot_skills,
        vec!["greet"],
        "the slot carries the approved skill"
    );
    assert!(
        !slot_skills.contains(&"marker-managed"),
        "managed marker must not appear"
    );
    // Personal marker not planted (see note above); OPENCLAW_STATE_DIR
    // means OpenClaw would not scan ~/.agents/skills in this setup.
    assert!(
        !slot_skills.contains(&"marker-main"),
        "main workspace marker must not appear"
    );
    // #588: skills.status for the slot must list only "greet", not any
    // marker or bundled skill (the entry's skills list limits it).
    let slot_status = control.skills_status("rh-slot-0").await.unwrap();
    let empty = Vec::new();
    let slot_status_skills: Vec<&str> = slot_status["skills"]
        .as_array()
        .unwrap_or(&empty)
        .iter()
        .filter(|s| s.get("blockedByAgentFilter") != Some(&json!(true)))
        .filter_map(|s| s["name"].as_str())
        .collect();
    eprintln!("slot skills.status (eligible): {slot_status_skills:?}");
    assert_eq!(
        slot_status_skills,
        vec!["greet"],
        "skills.status must report only the approved skill"
    );
    // Positive control: the main agent sees the managed marker (#588).
    let main_status = control.skills_status("main").await.unwrap();
    let main_empty = Vec::new();
    let main_skills: Vec<&str> = main_status["skills"]
        .as_array()
        .unwrap_or(&main_empty)
        .iter()
        .filter_map(|s| s["name"].as_str())
        .collect();
    eprintln!("main agent skills: {main_skills:?}");
    assert!(
        main_skills.contains(&"marker-managed"),
        "positive control: the main agent must see the managed marker"
    );
    // A turn in the slot, running (its model call hangs), and a second
    // one queued behind it in the same session.
    let cr = a.submit_credentials(&lease.slot).unwrap();
    assert!(a.submit_credentials(&lease.slot).is_err(), "one in flight");
    let task = send_turn(port, &cr.token, &cr.context_id, "slot probe").await;
    let t0 = Instant::now();
    loop {
        let h = control.chat_history(&cr.session_key, 5).await.unwrap();
        let running = h.as_ref().is_some_and(|h| {
            h.pointer("/sessionInfo/hasActiveRun") == Some(&json!(true))
                || h.pointer("/sessionInfo/status") == Some(&json!("running"))
        });
        if running {
            break;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(120),
            "no running turn: {h:?}"
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    // #588: OpenClaw stages the sandbox on the host under
    // `<state dir>/sandboxes/<scope>/skills` (the default workspace root).
    // Its skill sync writes `.gitignore` first, copies the skills, and
    // writes `.openclaw-sync.json` last and only when every copy worked.
    // So: read only a `skills/` that holds that marker, and compare its
    // directories (not those two files). The idle slot's earlier turn may
    // have staged a scope with no skill, so wait for one that holds a skill
    // and require that every staged scope holds nothing but the approved
    // skill.
    let sandboxes = oc_state.join("sandboxes");
    let t1 = Instant::now();
    let staged: Vec<(String, Vec<String>)> = loop {
        let found: Vec<(String, Vec<String>)> = std::fs::read_dir(&sandboxes)
            .into_iter()
            .flatten()
            .filter_map(|e| {
                let scope = e.ok()?.path();
                let skills = scope.join("skills");
                if !skills.join(".openclaw-sync.json").is_file() {
                    return None;
                }
                let mut dirs: Vec<String> = std::fs::read_dir(&skills)
                    .ok()?
                    .filter_map(|e| {
                        let e = e.ok()?;
                        e.file_type()
                            .ok()?
                            .is_dir()
                            .then(|| e.file_name().to_string_lossy().into_owned())
                    })
                    .collect();
                dirs.sort();
                Some((scope.file_name()?.to_string_lossy().into_owned(), dirs))
            })
            .collect();
        if found.iter().any(|(_, dirs)| !dirs.is_empty()) || t1.elapsed() > Duration::from_secs(60)
        {
            break found;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    };
    eprintln!("staged sandbox skills: {staged:?}");
    assert!(
        staged
            .iter()
            .any(|(_, dirs)| dirs == &vec!["greet".to_owned()]),
        "no completed staged sandbox skills/ holding the approved skill under {}: {staged:?}",
        sandboxes.display()
    );
    for (scope, dirs) in &staged {
        assert!(
            dirs.is_empty() || dirs == &vec!["greet".to_owned()],
            "the staged sandbox {scope}: skills/ must hold only the approved skill, got {dirs:?}"
        );
    }
    let queued = send_turn(port, &cr.token, &cr.context_id, "queued probe").await;

    // Release while the dispatch is in flight: written idle first, every
    // session of the slot agent stopped and deleted, and the slot
    // quarantined until the dispatch resolves.
    assert_eq!(
        a.release_slot("rh-slot-0").await.unwrap(),
        SlotRelease::Quarantined
    );
    assert!(
        control
            .chat_history(&cr.session_key, 5)
            .await
            .unwrap()
            .is_none()
    );
    assert!(control.list_sessions("rh-slot-0").await.unwrap().is_empty());
    for (what, id) in [("running", &task), ("queued", &queued)] {
        eprintln!(
            "{what} turn after delete: {}",
            final_within(port, &cr.token, id, 60).await
        );
    }
    a.turn_resolved(&cr.session_key);
    // Nothing comes back: no resumed or queued run re-creates a session.
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(
            control
                .chat_history(&cr.session_key, 5)
                .await
                .unwrap()
                .is_none()
        );
        assert!(control.list_sessions("rh-slot-0").await.unwrap().is_empty());
    }
    assert!(fake.requests().is_empty(), "B's model was called");
    a.recheck_quarantined().await;
    assert!(
        a.slots().unwrap().quarantined().is_empty(),
        "freed once resolved"
    );
    let live = control.live_config().await.unwrap();
    assert_eq!(
        live["agents"]["entries"]["rh-slot-0"],
        slots::idle_entry(
            data.canonicalize()
                .unwrap()
                .join("mode3-slots/rh-slot-0")
                .to_str()
                .unwrap(),
            wrapper.to_str().unwrap()
        )
    );
    assert!(
        control
            .chat_history(&lease.session_key, 5)
            .await
            .unwrap()
            .is_none(),
        "the session was deleted"
    );
    assert!(matches!(
        a.readiness().await,
        batonly_connector::runtime::Readiness::Ready { .. }
    ));
}

/// `SendMessage` (`returnImmediately`) to the gateway as `token`'s peer;
/// returns the task ID.
async fn send_turn(port: u16, token: &str, ctx: &str, text: &str) -> String {
    let body = json!({"jsonrpc": "2.0", "id": "1", "method": "SendMessage", "params": {
        "message": {"messageId": batonly_connector::ids::new_id(), "contextId": ctx,
                    "role": "ROLE_USER", "parts": [{"text": text}]},
        "configuration": {"returnImmediately": true}}});
    let (status, out) = contract::post_json(port, "/a2a/v1", token, &body).await;
    assert_eq!(status, 200, "{out}");
    let v = json_of(&out);
    v.pointer("/result/task/id")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("no task: {out}"))
        .to_owned()
}

/// `GetTask` until the task is no longer submitted or working; its state.
async fn wait_final(port: u16, token: &str, task: &str) -> String {
    let t0 = Instant::now();
    loop {
        let body =
            json!({"jsonrpc": "2.0", "id": "2", "method": "GetTask", "params": {"id": task}});
        let (_, out) = contract::post_json(port, "/a2a/v1", token, &body).await;
        let state = json_of(&out)
            .pointer("/result/status/state")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        if !matches!(
            state.as_str(),
            "" | "TASK_STATE_SUBMITTED" | "TASK_STATE_WORKING"
        ) {
            return state;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(180),
            "task {task}: {out}"
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// The task's state once it is final, or `"(still <state>)"` after
/// `secs` seconds.
async fn final_within(port: u16, token: &str, task: &str, secs: u64) -> String {
    let t0 = Instant::now();
    loop {
        let body =
            json!({"jsonrpc": "2.0", "id": "3", "method": "GetTask", "params": {"id": task}});
        let (_, out) = contract::post_json(port, "/a2a/v1", token, &body).await;
        let state = json_of(&out)
            .pointer("/result/status/state")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        if !matches!(
            state.as_str(),
            "" | "TASK_STATE_SUBMITTED" | "TASK_STATE_WORKING"
        ) {
            return state;
        }
        if t0.elapsed() >= Duration::from_secs(secs) {
            return format!("(still {state})");
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// The JSON object in an HTTP body (chunked or not).
fn json_of(body: &str) -> Value {
    let (Some(i), Some(j)) = (body.find('{'), body.rfind('}')) else {
        return Value::Null;
    };
    serde_json::from_str(&body[i..=j]).unwrap_or(Value::Null)
}
