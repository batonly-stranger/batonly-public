//! Runtime contract test (C16 part B, #1417): each of the three exits erases
//! the first OpenClaw friend's words on a **real** OpenClaw gateway, through
//! a real `Daemon` and the shared agent (no copy), while a second friend of
//! the same agent keeps theirs. The fake-gateway test of part A
//! (`daemon_e2e/erase_every_friend.rs`) stands a fake in for OpenClaw's
//! agent database; this one measures what the real gateway keeps.
//!
//! Exits: Remove (`unpair`), "Forget this browser" (the friend's device
//! sends `pair.remove` over the relay; the page side, C32, is not built)
//! and the end of access (the friend's grant runs out, the pin stays).
//! Each exit has its own friend; the second friend, C, is served once at
//! the start and checked after every exit.
//!
//! After each exit: no byte of the friend's marker is left in the owner's
//! connector folder; OpenClaw's state folder holds it only in the agent's
//! own database (`agents/<agent>/agent/openclaw-agent.sqlite` and its
//! `-wal`), where no row OpenClaw reads as text holds it any more; C's
//! words and session are kept; the agent is kept.
//!
//! What a real gateway keeps (OpenClaw 2026.11.3, run on 15 Dec 2026): it
//! keeps sessions in that database, not in `sessions/` files. The erase's
//! `sessions.delete` moves the friend's transcript into a
//! `session_transcript_archives` row (reason `deleted`, zstd-compressed),
//! which OpenClaw prunes only when its session disk budget is over its
//! high-water mark (oldest first) or at a full history reset; the A2A
//! `conversations` row keeps the friend's peer name (no text). Both are
//! asserted on the pinned release (another release prints them), so a pin
//! moved to a release that keeps more fails here. That the archive holds
//! the friend's words was checked by hand (decompressed, 15 Dec 2026): the
//! test has no zstd decoder, and checks the row by its session key. The erase does not
//! edit that database (Steerer, 15 Dec 2026): the named residual. The
//! `[residual]` lines print where the marker's bytes are.
//!
//! Shard 6 of `openclaw_contract` (one stage, "erase every friend"), on
//! the reviewed release only: its own sandbox, gateway, relay and daemon,
//! in parallel with the other shards.
#![allow(
    clippy::too_many_lines,
    clippy::doc_markdown,
    clippy::assert_is_empty,
    clippy::similar_names,
    clippy::large_futures,
    clippy::missing_panics_doc
)]

use super::{common, contract};

use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use batonly_connector::clock::{Clock as _, ManualClock};
use batonly_connector::daemon::{
    AgentSpec, Daemon, DaemonHandle, DaemonOptions, GrantSpec, SkillSpec,
    connector_dir as connector_dir_of,
};
use batonly_connector::runtime::RuntimeAdapter;
use batonly_connector::runtime::openclaw::{CliControl, OpenClawAdapter};
use batonly_core::a2a::{A2aRequest, TaskState};
use batonly_core::grant::Grant;
use batonly_core::pairing::{Confirmation, PairingPayload};
use batonly_core::types::{DeviceId, Timestamp};
use batonly_relay::mailbox::MemoryMailbox;
use batonly_relay_client::client::{Client, Options as ClientOptions};
use batonly_relay_client::device_dir::{DataDir, StoredPeer};
use batonly_relay_client::pairing::{self, Decision, Device, Inviter, Paired, PairingUi};
use common::IssueTied as _;
use contract::Sandbox;
use contract::fake_model::{Behaviour, FakeModel, MODEL};
use serde_json::json;

const AGENT: &str = "research";
/// A backstop for a real hang; every wait polls.
const T: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Exit {
    Remove,
    Forget,
    AccessEnd,
}

/// Every file under `dir` whose bytes contain `needle` (relative paths).
fn files_with(dir: &Path, needle: &str) -> Vec<String> {
    fn walk(base: &Path, p: &Path, needle: &[u8], out: &mut Vec<String>) {
        let Ok(m) = std::fs::symlink_metadata(p) else {
            return;
        };
        if m.is_dir() {
            for e in std::fs::read_dir(p).into_iter().flatten().flatten() {
                walk(base, &e.path(), needle, out);
            }
        } else if m.is_file()
            && std::fs::read(p).is_ok_and(|b| b.windows(needle.len()).any(|w| w == needle))
        {
            out.push(p.strip_prefix(base).unwrap_or(p).display().to_string());
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, needle.as_bytes(), &mut out);
    out.sort();
    out
}

/// A copy of OpenClaw's agent database in `dir` (with its `-wal`), made
/// under `scratch` (inside the sandbox: the copy holds the friend's words),
/// opened, and the folder of the copy: the live gateway's file is never
/// opened.
fn open_copy(dir: &Path, scratch: &Path) -> (rusqlite::Connection, PathBuf) {
    let tmp = scratch.join(format!("oc-db-{}", batonly_connector::ids::new_id()));
    std::fs::create_dir_all(&tmp).unwrap();
    for f in ["openclaw-agent.sqlite", "openclaw-agent.sqlite-wal"] {
        if dir.join(f).is_file() {
            std::fs::copy(dir.join(f), tmp.join(f)).unwrap();
        }
    }
    // OpenClaw's file, not a connector store (#1337): a copy, read only by
    // this test.
    #[allow(clippy::disallowed_methods)]
    let db = rusqlite::Connection::open(tmp.join("openclaw-agent.sqlite")).unwrap();
    (db, tmp)
}

/// The tables of the SQLite database in `dir` (`openclaw-agent.sqlite`,
/// read from a copy with its `-wal`, so the live gateway's file is never
/// opened) that have a row with `needle` in a text or blob column: what
/// OpenClaw still reads, as against bytes in freed pages or the log.
fn tables_with(dir: &Path, scratch: &Path, needle: &str) -> Vec<String> {
    let (db, tmp) = open_copy(dir, scratch);
    let tables: Vec<String> = db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let mut out = Vec::new();
    for t in tables {
        // A table that can't be read fails the test: an empty answer must
        // mean "not there", never "not read".
        let mut q = db
            .prepare(&format!("SELECT * FROM \"{t}\""))
            .unwrap_or_else(|e| panic!("reading OpenClaw's table {t}: {e}"));
        let n = q.column_count();
        let mut rows = q
            .query([])
            .unwrap_or_else(|e| panic!("reading OpenClaw's table {t}: {e}"));
        let mut hit = false;
        while let Some(r) = rows
            .next()
            .unwrap_or_else(|e| panic!("reading OpenClaw's table {t}: {e}"))
        {
            hit = (0..n).any(|i| match r.get_ref(i) {
                Ok(rusqlite::types::ValueRef::Text(b) | rusqlite::types::ValueRef::Blob(b)) => {
                    b.windows(needle.len()).any(|w| w == needle.as_bytes())
                }
                _ => false,
            });
            if hit {
                break;
            }
        }
        if hit {
            out.push(t);
        }
    }
    drop(db);
    let _ = std::fs::remove_dir_all(&tmp);
    out
}

/// How many `session_transcript_archives` rows of the database in `dir`
/// (read from a copy, as [`tables_with`]) are a deleted session of `peer`.
fn deleted_archives(dir: &Path, scratch: &Path, peer: &str) -> usize {
    let (db, tmp) = open_copy(dir, scratch);
    let n: i64 = db
        .query_row(
            "SELECT count(*) FROM session_transcript_archives WHERE reason = 'deleted' AND instr(session_key, ?1) > 0",
            [peer],
            |r| r.get(0),
        )
        .unwrap();
    drop(db);
    let _ = std::fs::remove_dir_all(&tmp);
    usize::try_from(n).unwrap()
}

struct Gateway(Option<Child>);

impl Drop for Gateway {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            contract::kill_group(c.id(), Duration::from_secs(30));
            let _ = c.wait();
        }
    }
}

// ---- the relay and the pairing (as contract_openclaw_copies_served) ----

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

/// Pair B (inviter) and a friend (joiner). Returns the friend's device ID.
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

/// The friend's own `pair.remove` to B, sealed with its keys and pushed to
/// the relay ("Forget this browser").
async fn forget_this_browser(relay: &Relay, a_dir: &Path, b: &DeviceId) {
    use batonly_core::envelope::{Payload, SealParams, new_envelope_id, seal_payload};
    let a_dd = DataDir::new(a_dir);
    let (ident, _) = a_dd.identity(Timestamp::now()).unwrap();
    let b_enc = a_dd.load_peer(b).unwrap().unwrap().record.enc_pk();
    let key = batonly_core::crypto::DeviceKey::from_seed(&ident.device.seed());
    let now = Timestamp::now();
    let env = seal_payload(
        &SealParams {
            sender: &key,
            to: b,
            recipient_enc_pk: &b_enc,
            id: new_envelope_id(now).unwrap(),
            ts: u64::try_from(now.unix_millis()).unwrap(),
            ttl: 3600,
        },
        &Payload::new(10_000, "pair.remove", serde_json::Map::new()),
    )
    .unwrap()
    .to_value();
    let mut c = Client::connect(
        &relay.running.ws_url(),
        ident.device.signing_key(),
        &ClientOptions::default(),
    )
    .await
    .unwrap()
    .0;
    c.push(&env, None).await.unwrap();
    c.close().await;
}

/// A `SendMessage` as `handle_request` takes it, in context `context`.
fn send_message(grant: &Grant, context: &str, text: &str) -> A2aRequest {
    serde_json::from_value(json!({
        "a2a_version": "1.0",
        "extensions": ["https://batonly.ai/ext/task/v1"],
        "rpc": {
            "jsonrpc": "2.0",
            "id": batonly_connector::ids::new_id(),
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
            "skill_id": contract::SKILL,
            "mode": 1,
        },
    }))
    .unwrap()
}

/// Pass one card as `peer` and wait until it completes.
async fn one_card(h: &DaemonHandle, peer: &DeviceId, grant: &Grant, text: &str) {
    let resp = h
        .orchestrator()
        .handle_request(
            peer,
            None,
            send_message(grant, &batonly_connector::ids::new_id(), text),
        )
        .await;
    let v = serde_json::to_value(&resp).unwrap();
    let id = v["result"]["task"]["id"]
        .as_str()
        .or_else(|| v["result"]["id"].as_str())
        .unwrap_or_else(|| panic!("no task in {v}"))
        .to_owned();
    let t0 = Instant::now();
    loop {
        let t = h.orchestrator().store().task(&id).unwrap().unwrap();
        if t.state.is_terminal() {
            assert_eq!(t.state, TaskState::Completed, "{:?}", t.meta);
            return;
        }
        assert!(t0.elapsed() < T, "card {id} did not finish");
        contract::crash_loop::check_watched();
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

async fn until(what: &str, mut cond: impl FnMut() -> bool) {
    let t0 = Instant::now();
    while !cond() {
        assert!(t0.elapsed() < T, "timed out: {what}");
        contract::crash_loop::check_watched();
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Mark `peer`'s pin as let in by an invite link (the end of access is
/// for those friends), and have the connector read it again.
fn let_in_by_link(b_dir: &Path, h: &DaemonHandle, peer: &DeviceId) {
    let dir = DataDir::new(b_dir);
    let mut s = dir.load_peer(peer).unwrap().unwrap();
    s.record.joined_by_link = true;
    dir.save_peer(&s).unwrap();
    h.reload_peers();
}

fn cards_of(h: &DaemonHandle, peer: &DeviceId) -> usize {
    h.orchestrator()
        .store()
        .tasks_in_states(&TaskState::ALL)
        .unwrap()
        .into_iter()
        .filter(|t| &t.requester == peer)
        .count()
}

/// The shard's one stage.
pub(super) const STAGE: &str = "erase every friend";

/// Shard 6: the three exits on a real gateway, as one stage.
pub(super) async fn run(install: &contract::Install, label: &str) -> contract::Stages {
    let mut st = contract::Stages::new(format!("openclaw {} (shard 6: {label})", install.version))
        .with_total(super::total())
        .owning(&super::shard_stages(6));
    st.run(STAGE, Box::pin(erase_every_friend(install))).await;
    st
}

async fn erase_every_friend(install: &contract::Install) -> String {
    let sb = Sandbox::new("openclaw-erase");
    let port = contract::free_port();
    let oc_state = sb.root().join("openclaw");
    let config_path = oc_state.join("openclaw.json");
    let b_dir = sb.root().join("data");
    let connector_dir = connector_dir_of(&b_dir);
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
    let fake = FakeModel::start().await;
    // Answer with the whole turn, so the friend's marker is in the reply
    // OpenClaw stores too.
    fake.on("", Behaviour::EchoTurn);
    std::fs::write(
        &config_path,
        serde_json::to_string_pretty(&json!({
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
        }))
        .unwrap(),
    )
    .unwrap();
    let log_path = sb.root().join("gateway.log");
    let log = std::fs::File::create(&log_path).unwrap();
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
    // The harness's waits fail on a crash loop, with the log's last lines.
    contract::crash_loop::watch(&log_path, contract::crash_loop::OPENCLAW_START);
    let t0 = Instant::now();
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(t0.elapsed() < T, "gateway did not come up");
        contract::crash_loop::check_watched();
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let mut cli = CliControl::new(install.bin.clone(), env.clone());
    cli.unbacked_writes = true;
    cli.cwd = Some(connector_dir.clone());
    cli.clear_env = true;
    let mut cfg = contract::openclaw_config(
        &format!("http://127.0.0.1:{port}"),
        AGENT,
        config_path.clone(),
        &connector_dir,
        &oc_state,
    );
    cfg.settle = Duration::ZERO;
    cfg.shared_skills =
        contract::approve_shared_skill(&connector_dir, AGENT, &contract::nonce("codeword"));
    cfg.allow_unreviewed_version =
        batonly_connector::runtime::openclaw::unreviewed_version(&install.version).is_some();
    cfg.contract_serve_refused_version =
        batonly_connector::runtime::openclaw::refused_version(&install.version).is_some();
    let adapter = Arc::new(
        OpenClawAdapter::start(cfg, Arc::new(cli))
            .await
            .expect("the shared agent's adapter"),
    );
    batonly_connector::daemon::wait_runtime_ready(adapter.as_ref(), T)
        .await
        .expect("the shared agent is ready");

    let relay = Relay::start().await;
    let dirs: Vec<PathBuf> = ["c", "rm", "fg", "end"]
        .iter()
        .map(|n| sb.root().join(format!("friend-{n}")))
        .collect();
    let mut ids = Vec::new();
    for d in &dirs {
        std::fs::create_dir_all(d).unwrap();
        ids.push(pair(&relay, &b_dir, d).await);
    }
    let b_id = DataDir::new(&b_dir)
        .identity(Timestamp::now())
        .unwrap()
        .0
        .device
        .device_id();

    let clock = ManualClock::new(Timestamp::now());
    let mut o = DaemonOptions::new(
        b_dir.clone(),
        vec![AgentSpec {
            id: AGENT.into(),
            name: Some("Research assistant".into()),
            description: Some("Summarises things.".into()),
            skills: vec![SkillSpec {
                id: contract::SKILL.into(),
                name: Some("Code word".into()),
                description: Some("The code word".into()),
                tags: vec![],
            }],
            mode3: None,
        }],
        adapter.clone() as Arc<dyn RuntimeAdapter>,
    );
    o.tick = Duration::from_millis(200);
    o.clock = Arc::new(clock.clone());
    // Several friends on the one shared agent, so each erase is seen to be
    // the one friend's only.
    o.sharing.multiple_requesters = true;
    let daemon = Daemon::start(o).expect("the daemon");
    assert!(daemon.wait_ready(T).await && daemon.wait_connected(T).await);
    let h = daemon.handle();
    let spec = |ends: Option<Timestamp>| GrantSpec {
        skills: [(
            contract::SKILL.to_owned(),
            batonly_core::grant::SkillPolicy::Auto,
        )]
        .into(),
        expires_at: ends,
        ..GrantSpec::default()
    };

    // C, the friend who stays.
    let c_id = ids[0].clone();
    let card_c = contract::nonce("card-c");
    let g_c = h.issue_tied(&c_id, &spec(None)).await.unwrap();
    let_in_by_link(&b_dir, &h, &c_id);
    one_card(&h, &c_id, &g_c, &format!("Plan {card_c}")).await;
    let agent_db = format!("agents/{AGENT}/agent/");
    let c_peer = batonly_connector::runtime::openclaw::peer_name(&c_id);

    let mut findings: Vec<(Exit, Vec<String>, Vec<String>)> = Vec::new();
    // Where the database copies go (inside the sandbox).
    let scratch = sb.root().join("db-copies");
    std::fs::create_dir_all(&scratch).unwrap();
    // What a release keeps is asserted for the pinned release only (the one
    // measured and reviewed); another release prints it.
    let pinned = include_str!("../../../../scripts/contract/versions.env")
        .lines()
        .find_map(|l| l.strip_prefix("OPENCLAW_PINNED="))
        .expect("OPENCLAW_PINNED in versions.env")
        .trim();
    let exact = install.version == pinned;
    if !exact {
        println!(
            "[residual] OpenClaw {} is not the pinned {pinned}: what it keeps is printed, not asserted",
            install.version
        );
    }
    for (exit, (a_id, a_dir)) in [Exit::Remove, Exit::Forget, Exit::AccessEnd]
        .into_iter()
        .zip(ids[1..].iter().zip(&dirs[1..]))
    {
        let card_a = contract::nonce(&format!("card-{exit:?}"));
        let ends = (exit == Exit::AccessEnd).then(|| clock.now().plus_seconds(60));
        let g_a = h.issue_tied(a_id, &spec(ends)).await.unwrap();
        let_in_by_link(&b_dir, &h, a_id);
        one_card(&h, a_id, &g_a, &format!("Summarise {card_a}")).await;
        assert!(
            !tables_with(&oc_state.join(&agent_db), &scratch, &card_a).is_empty(),
            "{exit:?}: the friend's words are in the agent's sessions before the exit"
        );
        match exit {
            Exit::Remove => {
                h.unpair(a_id).await.unwrap();
            }
            Exit::Forget => forget_this_browser(&relay, a_dir, &b_id).await,
            Exit::AccessEnd => {
                // Within the relay's 15-minute clock window.
                clock.advance(120);
            }
        }
        until(&format!("{exit:?}: the cards erased"), || {
            cards_of(&h, a_id) == 0
        })
        .await;
        if exit == Exit::AccessEnd {
            assert!(DataDir::new(&b_dir).load_peer(a_id).unwrap().is_some());
        } else {
            until(&format!("{exit:?}: the friend forgotten"), || {
                DataDir::new(&b_dir).load_peer(a_id).unwrap().is_none()
            })
            .await;
        }
        until(&format!("{exit:?}: the sessions erased"), || {
            h.wire()
                .meta_prefixed("friend_erase_sessions/")
                .unwrap()
                .is_empty()
        })
        .await;
        // Two more expiry passes: anything the erase noted has run.
        let want = h.expiry_runs() + 2;
        until("two expiry passes", || h.expiry_runs() >= want).await;

        let a_peer = batonly_connector::runtime::openclaw::peer_name(a_id);
        let in_oc = files_with(&oc_state, &card_a);
        let in_sandbox = files_with(sb.root(), &card_a);
        println!("[residual] {exit:?}: under OpenClaw's state folder: {in_oc:?}");
        println!("[residual] {exit:?}: anywhere in the sandbox: {in_sandbox:?}");
        assert_eq!(
            files_with(&b_dir, &card_a),
            Vec::<String>::new(),
            "{exit:?}: the friend's words in the owner's connector"
        );
        assert!(
            in_oc.iter().all(|f| f.starts_with(&agent_db)),
            "{exit:?}: the friend's words outside the agent's own database: {in_oc:?}"
        );
        // The rows OpenClaw still reads (not freed pages or the log).
        let a_rows = tables_with(&oc_state.join(&agent_db), &scratch, &card_a);
        let a_peer_rows = tables_with(&oc_state.join(&agent_db), &scratch, &a_peer);
        println!("[residual] {exit:?}: live rows with the friend's words: {a_rows:?}");
        println!("[residual] {exit:?}: live rows naming the friend's peer: {a_peer_rows:?}");
        // OpenClaw 2026.11.3: `sessions.delete` keeps the deleted
        // transcript in the agent's database, zstd-compressed, as a
        // `session_transcript_archives` row (reason `deleted`), until its
        // own disk budget prunes the oldest archives or a full reset; and
        // the A2A `conversations` row keeps the peer name (no text). The
        // erase does not edit that database (Steerer, 15 Dec 2026): this
        // is the named residual. Nothing else names the friend.
        assert_eq!(
            a_rows,
            Vec::<String>::new(),
            "{exit:?}: the friend's words in a live row OpenClaw reads as text"
        );
        if exact {
            assert_eq!(
                a_peer_rows,
                ["conversations", "session_transcript_archives"],
                "{exit:?}: rows naming the friend"
            );
            assert!(
                deleted_archives(&oc_state.join(&agent_db), &scratch, &a_peer) >= 1,
                "{exit:?}: the friend's deleted transcript is archived"
            );
            // The folder may be there, empty.
            let files = std::fs::read_dir(oc_state.join(format!("agents/{AGENT}/sessions")))
                .map_or(0, Iterator::count);
            assert_eq!(
                files, 0,
                "{exit:?}: the pinned release keeps no session files"
            );
        }
        findings.push((exit, a_rows, a_peer_rows));
        assert!(
            !tables_with(&oc_state.join(&agent_db), &scratch, &card_c).is_empty(),
            "{exit:?}: C's words are kept"
        );
        assert!(
            !tables_with(&oc_state.join(&agent_db), &scratch, &c_peer).is_empty(),
            "{exit:?}: C's session is kept"
        );
        assert_eq!(
            deleted_archives(&oc_state.join(&agent_db), &scratch, &c_peer),
            0,
            "{exit:?}: C's session was not deleted"
        );
        assert_eq!(cards_of(&h, &c_id), 1, "{exit:?}: C's card is kept");
        assert!(oc_state.join(&agent_db).is_dir(), "the agent is kept");
    }
    daemon.shutdown().await;
    println!(
        "[residual] summary (exit, live rows with the words, live rows naming the peer): {findings:?}"
    );
    format!(
        "three exits erased the friend's words, C's kept; OpenClaw {}{}",
        install.version,
        if exact {
            ""
        } else {
            " (not the pinned release: residuals printed, not asserted)"
        }
    )
}
