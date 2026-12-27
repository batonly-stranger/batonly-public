//! 12q, PR B: a starter task end to end on the real Mode 2 proxy, with a
//! local stand-in for OpenRouter, B's starter key a distinctive fake, and a
//! scan of everything the run leaves (logs, audit, store, checkpoint, Debug
//! output, bytes sent to A) for that key.
//!
//! The scan needs the run's own stderr, so the test runs itself in a child
//! process (`starter_e2e_run`, enabled by an environment variable) and reads
//! what it printed.
#![allow(clippy::too_many_lines)]

mod common;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use batonly_connector::blob::MemoryBlobStore;
use batonly_connector::clock::ManualClock;
use batonly_connector::mode2::{Mode2Settings, ProxyMode2};
use batonly_connector::orchestrator::{AskRequester, Config, Deps, Orchestrator};
use batonly_connector::outbox::MemoryOutbox;
use batonly_connector::runtime::fake::{Behaviour, FakeAdapter, openclaw_like};
use batonly_connector::store::{TaskRecord, TaskStore, UnitState};
use batonly_core::a2a::{A2aRequest, JsonRpcResponse, TaskState};
use batonly_core::grant::{AgentStarter, Mode2Provider};
use batonly_core::types::Mode;
use batonly_proxy::{Proxy, Secret};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use tokio::sync::mpsc;

const EXT: &str = "https://batonly.ai/ext/task/v1";
const TOKEN: &str = "btyp_test-profile-token-0123456789abcdef";
/// B's starter key: distinctive, so a leak is found by searching for it.
const FAKE_KEY: &str = "sk-or-v1-FAKESTARTERKEY-9f3a1c7e5b2d4a60-DISTINCTIVE";
const MODEL: &str = batonly_client::credentials::mock::MODEL;
const INNER: &str = "BATONLY_STARTER_E2E_INNER";
const DIR: &str = "BATONLY_STARTER_E2E_DIR";

/// The stand-in upstream: answers every chat call with the current reply
/// and records each `Authorization` header.
struct Upstream {
    url: String,
    auth: Arc<Mutex<Vec<String>>>,
    reply: Arc<Mutex<(u16, Value)>>,
}

async fn upstream() -> Upstream {
    let auth = Arc::new(Mutex::new(Vec::new()));
    let reply = Arc::new(Mutex::new((200, ok_body())));
    let (a, r) = (auth.clone(), reply.clone());
    let app = axum::Router::new().route(
        "/chat/completions",
        axum::routing::post(move |headers: axum::http::HeaderMap| {
            let (a, r) = (a.clone(), r.clone());
            async move {
                a.lock().unwrap().push(
                    headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_owned(),
                );
                let (s, b) = r.lock().unwrap().clone();
                (axum::http::StatusCode::from_u16(s).unwrap(), axum::Json(b))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Upstream { url, auth, reply }
}

fn ok_body() -> Value {
    json!({"id": "gen-1", "object": "chat.completion", "model": MODEL,
           "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
           "usage": {"prompt_tokens": 5, "completion_tokens": 1, "total_tokens": 6, "cost": 0.000_01}})
}

/// One model call of B's agent with the profile token; its status.
async fn agent_call(base: &str) -> u16 {
    use http_body_util::BodyExt as _;
    let client: hyper_util::client::legacy::Client<_, http_body_util::Full<bytes::Bytes>> =
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build_http();
    let body = json!({"model": MODEL, "max_tokens": 100,
                      "messages": [{"role": "user", "content": "title?"}]});
    let req = hyper::Request::post(format!("{base}/chat/completions"))
        .header("authorization", format!("Bearer {TOKEN}"))
        .header("content-type", "application/json")
        .body(http_body_util::Full::new(bytes::Bytes::from(
            body.to_string(),
        )))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    let status = resp.status().as_u16();
    let _ = resp.into_body().collect().await;
    status
}

struct Run {
    orch: Orchestrator,
    outbox: Arc<MemoryOutbox>,
    fake: FakeAdapter,
    proxy: Arc<ProxyMode2>,
    up: Upstream,
    db: PathBuf,
}

async fn run_for(dir: &Path) -> Run {
    let up = upstream().await;
    let price = batonly_proxy::ModelPrice {
        input_per_token: 1_000,
        output_per_token: 1_000,
        per_request: 0,
        max_completion_tokens: None,
    };
    let p = Proxy::bind(batonly_proxy::ProxyConfig {
        upstream_base_url: up.url.clone(),
        prices: batonly_proxy::PriceSource::Fixed(HashMap::from([(MODEL.to_owned(), price)])),
        profile_token: Some(Secret::new(TOKEN)),
        starter_key: Some(Secret::new(FAKE_KEY)),
        reconcile_delays: vec![Duration::from_millis(1)],
        ..batonly_proxy::ProxyConfig::default()
    })
    .await
    .unwrap();
    // The proxy reads the real clock for a task's wall clock, so the fake
    // clock starts at the real time, not at a fixed date that the real clock
    // passes (the fixed 2026-12-01T00:00Z plus the 1 h cap failed from
    // 01:00 UTC that day).
    let start = batonly_core::types::Timestamp::now();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let proxy = Arc::new(ProxyMode2::new(
        p,
        SigningKey::from_bytes(&[7u8; 32]),
        Mode2Settings {
            allowed_base_urls: vec![(Mode2Provider::OpenRouter, up.url.clone())],
            handover_quiet: Duration::ZERO,
            starter: true,
            ..Mode2Settings::default()
        },
        tx,
    ));
    let clock = ManualClock::new(start);
    let fake = FakeAdapter::new(openclaw_like(), Arc::new(clock.clone()));
    let db = dir.join("tasks.db");
    std::fs::create_dir_all(dir.join("audit")).unwrap();
    let outbox = Arc::new(MemoryOutbox::new());
    let orch = Orchestrator::new(Deps {
        store: TaskStore::open(&db).unwrap(),
        adapter: Arc::new(fake.clone()),
        outbox: outbox.clone(),
        blobs: Arc::new(MemoryBlobStore::new()),
        proxy: proxy.clone(),
        hook: Arc::new(AskRequester),
        clock: Arc::new(clock),
        offers: HashMap::from([("research".to_owned(), common::offer())]),
        config: Config {
            ready_wait: Duration::from_secs(2),
            ready_poll: Duration::from_millis(1),
            cancel_timeout: Duration::from_secs(1),
            starter_configured: true,
            audit_dir: Some(dir.join("audit")),
            ..Config::default()
        },
        unverified: Arc::new(|_: &batonly_core::types::DeviceId| false),
    });
    // The daemon's own pump: the proxy's events go to the orchestrator.
    let o = orch.clone();
    tokio::spawn(async move {
        while let Some((id, ev)) = rx.recv().await {
            o.on_proxy_event(&id, ev).await;
        }
    });
    let mut g = common::grant();
    let a = &mut g.agents[0];
    a.modes = vec![Mode::APaysTokens];
    a.default_mode = Mode::APaysTokens;
    *a = a.clone().with_starter(Some(AgentStarter {
        tasks: 3,
        spend_usd: "0.25".parse().unwrap(),
    }));
    g.concurrent_tasks = 10;
    // The real clock now drives the run: the fixture's 2027-02-12 expiry
    // would refuse the task after that date.
    g.expires_at = None;
    orch.store().put_grant(&g).unwrap();
    Run {
        orch,
        outbox,
        fake,
        proxy,
        up,
        db,
    }
}

fn starter_task() -> Value {
    json!({"grant_id": "019a7a3e-4000-7000-8000-000000000001", "grant_revision": 3,
           "agent_id": "research", "skill_id": "summarise", "mode": 1})
}

impl Run {
    async fn send(&self) -> JsonRpcResponse {
        let msg = json!({"messageId": batonly_connector::ids::new_id(),
                         "contextId": "019a7a3e-5c00-7000-8000-0000000000c1",
                         "role": "ROLE_USER", "parts": [{"text": "Summarise this"}]});
        let req: A2aRequest = serde_json::from_value(json!({
            "a2a_version": "1.0", "extensions": [EXT],
            "rpc": {"jsonrpc": "2.0", "id": batonly_connector::ids::new_id(), "method": "SendMessage",
                    "params": {"message": msg, "configuration": {"acceptedOutputModes": ["text/plain"]}}},
            "task": starter_task()
        }))
        .unwrap();
        self.orch
            .handle_request(&common::requester(), Some("env-1"), req)
            .await
    }

    /// Wait for the connector-wide key flag to read `want` (the mark on the
    /// record and the flag are set one after the other).
    async fn flag_is(&self, want: bool, what: &str) {
        for _ in 0..5000 {
            if self.orch.starter_key_failed() == want {
                return;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        panic!("{what}");
    }

    fn task(&self, id: &str) -> TaskRecord {
        self.orch.store().task(id).unwrap().unwrap()
    }

    async fn until(&self, id: &str, what: &str, f: impl Fn(&TaskRecord) -> bool) -> TaskRecord {
        for _ in 0..5000 {
            let t = self.task(id);
            if f(&t) {
                return t;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        panic!("{what}: {:?} {:?}", self.task(id).state, self.task(id).meta);
    }
}

fn id_of(r: &JsonRpcResponse) -> String {
    r.result.as_ref().unwrap()["task"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("no task in {r:?}"))
        .to_owned()
}

fn reason(t: &TaskRecord) -> &str {
    t.meta
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// The run itself, in the child process.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn starter_e2e_run() {
    let Some(dir) = std::env::var_os(DIR).filter(|_| std::env::var_os(INNER).is_some()) else {
        return;
    };
    let dir = PathBuf::from(dir);
    let r = run_for(&dir).await;

    // 1. A starter task runs on the starter session, on B's key.
    // The runtime holds the turn until the test, which acts as the agent,
    // has made its call and lets it go.
    r.fake.script(Behaviour::Block);
    let id = id_of(&r.send().await);
    let t = r
        .until(&id, "the task never ran", |t| {
            t.state == TaskState::Working && t.runtime.handle.is_some()
        })
        .await;
    assert!(r.proxy.session_running(&t.task_id));
    assert_eq!(agent_call(&r.proxy.base_url()).await, 200);
    assert_eq!(*r.up.auth.lock().unwrap(), [format!("Bearer {FAKE_KEY}")]);
    r.fake.release_blocked(&Behaviour::Complete {
        after_polls: 0,
        artifacts: vec![batonly_connector::runtime::fake::text_artifact(
            "result",
            "a summary",
        )],
    });
    let t = r
        .until(&id, "the task never completed", |t| t.state.is_terminal())
        .await;
    assert_eq!(t.state, TaskState::Completed, "{:?}", t.meta);
    let u = r.orch.store().starter_unit(&id).unwrap().unwrap();
    assert_eq!(u.state, UnitState::Settled, "{u:?}");
    assert!(u.spent_pico.is_some_and(|s| s > 0 && s < 250_000_000_000));

    // 2. B's key fails (401): the agent's turn fails, the typed event marks
    // the key, and starter tasks are unavailable until B acts.
    *r.up.reply.lock().unwrap() = (
        401,
        json!({"error": {"code": 401, "message": "No auth credentials found"}}),
    );
    r.fake.script(Behaviour::Block);
    let id2 = id_of(&r.send().await);
    r.until(&id2, "the second task never ran", |t| {
        t.state == TaskState::Working && t.runtime.handle.is_some()
    })
    .await;
    assert_eq!(agent_call(&r.proxy.base_url()).await, 401);
    // The record's mark is written just after the flag: wait on the record,
    // which is what the assertions below read.
    r.until(&id2, "the key failure was never marked", |t| {
        t.starter.as_ref().is_some_and(|s| s.key_failed)
    })
    .await;
    r.flag_is(true, "the key failure never set the flag").await;
    r.fake.rescript_running(&Behaviour::Fail {
        after_polls: 0,
        failure: batonly_connector::runtime::RuntimeFailure::Error,
    });
    let t2 = r
        .until(&id2, "the second task never failed", |t| {
            t.state.is_terminal()
        })
        .await;
    assert_eq!(
        (t2.state, reason(&t2)),
        (TaskState::Failed, "runtime_error")
    );
    assert!(t2.starter.as_ref().is_some_and(|s| s.key_failed));
    let u2 = r.orch.store().starter_unit(&id2).unwrap().unwrap();
    assert_eq!(
        u2.fault_class,
        Some(batonly_connector::store::FaultClass::BKey)
    );
    assert_eq!(u2.state, UnitState::Refunded, "{u2:?}");
    // Unavailable while the key is marked failed.
    let id3 = id_of(&r.send().await);
    let t3 = r.task(&id3);
    assert_eq!(
        (t3.state, reason(&t3)),
        (TaskState::Rejected, "starter_unavailable")
    );
    // B acts: starter tasks are available again.
    *r.up.reply.lock().unwrap() = (200, ok_body());
    r.orch.starter_key_resume();
    assert!(!r.orch.starter_key_failed());

    // 2b. B resumes while a task that failed on the key is still open: that
    // task's later end must not set the connector-wide flag again (12Q-B-13).
    *r.up.reply.lock().unwrap() = (
        401,
        json!({"error": {"code": 401, "message": "No auth credentials found"}}),
    );
    r.fake.script(Behaviour::Block);
    let idb = id_of(&r.send().await);
    r.until(&idb, "the task never ran", |t| {
        t.state == TaskState::Working && t.runtime.handle.is_some()
    })
    .await;
    assert_eq!(agent_call(&r.proxy.base_url()).await, 401);
    r.until(&idb, "the key failure was never marked", |t| {
        t.starter.as_ref().is_some_and(|s| s.key_failed)
    })
    .await;
    r.flag_is(true, "the key failure never set the flag").await;
    *r.up.reply.lock().unwrap() = (200, ok_body());
    r.orch.starter_key_resume();
    r.fake.rescript_running(&Behaviour::Fail {
        after_polls: 0,
        failure: batonly_connector::runtime::RuntimeFailure::Error,
    });
    r.until(&idb, "the task never failed", |t| t.state.is_terminal())
        .await;
    assert!(
        !r.orch.starter_key_failed(),
        "the old task's end set the flag again after B resumed"
    );
    // Held by the stand-in until the end of the test, not completed.
    r.fake.script(Behaviour::Block);
    let id4 = id_of(&r.send().await);
    assert!(
        matches!(
            r.task(&id4).state,
            TaskState::Submitted | TaskState::Working
        ),
        "admitted: {:?}",
        r.task(&id4).state
    );

    // 3. Nothing the run left holds the key: Debug output, the bytes sent
    // to A, and (the parent checks) the log, the audit log and the store.
    let sent = serde_json::to_string(&r.outbox.sent()).unwrap();
    assert!(!sent.contains(FAKE_KEY));
    assert!(!format!("{:?}", r.proxy).contains(FAKE_KEY));
    for t in [&t, &t2, &t3] {
        assert!(!serde_json::to_string(t).unwrap().contains(FAKE_KEY));
        assert!(!format!("{t:?}").contains(FAKE_KEY));
    }
    // (The audit log is read by the parent once this process has exited: on
    // Windows the open log is locked against reading while it runs.)
    let _ = r.db;
    r.orch.abort_drivers();
}

/// Every file under `dir` that holds the key (or what is left of it).
fn walk(dir: &Path, hits: &mut Vec<PathBuf>, scanned: &mut usize) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            walk(&p, hits, scanned);
        } else {
            *scanned += 1;
            let bytes = std::fs::read(&p).unwrap();
            if bytes
                .windows(b"FAKESTARTERKEY".len())
                .any(|w| w == b"FAKESTARTERKEY")
            {
                hits.push(p);
            }
        }
    }
}

/// The same run in a child process, and a search of everything it left for
/// the key: its stderr and stdout, and every file in its directory (the
/// store and its checkpoints, the audit log).
#[test]
fn the_starter_key_appears_nowhere_a_starter_run_leaves() {
    if std::env::var_os(INNER).is_some() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "starter_e2e_run",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(INNER, "1")
        .env(DIR, dir.path())
        .output()
        .unwrap();
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{text}");
    assert!(
        text.contains("starter_key_failed 401"),
        "the log of the run was not captured: {text}"
    );
    // The audit log has the typed key failure, and not the key.
    let audit = std::fs::read_dir(dir.path().join("audit"))
        .unwrap()
        .map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap())
        .collect::<String>();
    assert!(audit.contains("starter_key_failed"), "{audit}");
    assert!(audit.contains("\"status\":401"), "{audit}");
    assert!(!text.contains(FAKE_KEY), "the key is in the log");
    assert!(
        !text.contains("FAKESTARTERKEY"),
        "part of the key is in the log"
    );
    // The search finds a key where there is one (a control).
    let control = tempfile::tempdir().unwrap();
    std::fs::write(control.path().join("f"), format!("x{FAKE_KEY}x")).unwrap();
    let (mut found, mut n) = (Vec::new(), 0);
    walk(control.path(), &mut found, &mut n);
    assert_eq!(found.len(), 1);
    let (mut hits, mut scanned) = (Vec::new(), 0);
    walk(dir.path(), &mut hits, &mut scanned);
    assert!(scanned >= 2, "only {scanned} file(s) were scanned");
    assert!(hits.is_empty(), "the key is in {hits:?}");
}
