//! The owner's computer for the friend's page tests (C67, #1468). Dev only:
//! an example, never built into the connector, the app or the page.
//!
//! One process holds a real relay (in memory, on 127.0.0.1) and the owner's
//! real connector daemon on the fake runtime, with one skill switched on as
//! a card ("trip-planner") and "Something else" on, then makes an invite
//! link. The friend's page (`apps/friend-page/tests/engine-e2e.mjs` and the
//! browser test on the joined page) joins it with its own core and relay
//! connection, exactly as it does against the owner's app.
//!
//! It prints one JSON line when ready, `{"ready": true, "link", "relay"}`,
//! then reads one command per line on stdin and answers each with one line
//! `{"id", "ok", "result"|"error"}`:
//!
//! - `{"op": "call", "name", "params"}`: a control socket op of the owner's
//!   app (with `confirmed: true` when the op asks for the person's yes, as
//!   the app sends it after its dialog).
//! - `{"op": "script", "do": "complete"|"ask"|"block"|"fail"|"working",
//!   "text"}`: what the agent does with the next card. `"do":
//!   "complete_file"` with `filename` and `media_type`: the piece is a file
//!   whose contents are `text` (C38: it comes back to the friend as a
//!   sealed file part).
//! - `{"op": "submitted"}`: what the agent was given for each card so far,
//!   oldest first (`{text, files: [{filename, media_type, text}]}`): the
//!   proof that a friend's file reached the agent (C38).
//! - `{"op": "release", "do", "text"}`: a card the agent holds (`block`,
//!   `working`) goes on as `do`. It waits (up to 30 s) until the runtime
//!   holds a blocked card: the page and the proxy see the card worked on a
//!   moment before the runtime has it, and a release before that would
//!   change nothing. Answers `{"released": n}`.
//! - `{"op": "advance_owner", "secs" | "ms"}`: the owner's clock (and the
//!   runtime's) moves on (negative moves it back). Answers
//!   `{"offset_ms"}`, the owner's offset from real time after the move.
//! - `{"op": "advance_relay", "ms"}`: the relay's clock moves on (negative
//!   moves it back); expired envelopes are swept at once. Answers
//!   `{"offset_ms"}`, the relay's offset after the move.
//! - `{"op": "clocks"}`: `{"owner_ms", "relay_ms"}`, each clock's offset
//!   from real time, so a test puts back exactly what it moved.
//! - `{"op": "owner_stop"}`, `{"op": "owner_start"}`: the owner's computer
//!   goes off and comes back (same folder, same keys).
//! - `{"op": "relay_seen"}`: every envelope the relay stored, exactly as
//!   pushed (`{from, to, raw}`), for the proof that a card travels sealed.
//! - `{"op": "quit"}`.
//!
//! With `--not-offered`, the owner never touches what the agent offers:
//! no switch is pressed, so no owner's record exists and the agent is not
//! offered as cards (the card carries no `cards`), as after `batonly
//! connector init` alone (Tess's Hermes finding).
//!
//! With `--proxy`, friends' cards run on the owner's key as the connector
//! runs them (C16): a metered Mode 1 proxy with friends' cards on, against
//! the OpenRouter stand-in, and no route until a test sets one. Then also:
//!
//! - `{"op": "plan_route"}`: the start check sets the route (the model
//!   chosen, or null).
//! - `{"op": "owner_key", "disabled"}`: the stand-in refuses (or takes
//!   again) the owner's key.
//! - `{"op": "model_call", "max_tokens"}`: one model call through the proxy
//!   on the agent's profile token, as the agent makes it while it works a
//!   card (`{status, body}`).
//!
//! `--origin <http origin>` (repeatable): the page origins the relay lets
//! in (`[browser] origins`); without one, only clients without an Origin
//! (Node).

#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use batonly_connector::clock::Clock;
use batonly_connector::control_client::{Stream, pointer_path};
use batonly_connector::daemon::{AgentSpec, Daemon, DaemonOptions, OwnerSkillsSetup, SkillSpec};
use batonly_connector::owner_skills::{Root, RootKind};
use batonly_connector::runtime::fake::{Behaviour, FakeAdapter, openclaw_like, text_artifact};
use batonly_connector::runtime::{AdapterCapabilities, CancelSupport, RuntimeFailure};
use batonly_core::a2a::{Artifact, Part};
use batonly_core::types::{DeviceId, Timestamp};
use batonly_relay::mailbox::{
    Acked, AllowOutcome, Expired, Item, Mailbox, MailboxTotals, MemoryMailbox, NewEnvelope,
    OpenOutcome, Quota, StoreOutcome, TokenOpen,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};

const AGENT: &str = "shared";
const SKILL: &str = "trip-planner";
/// The owner's first name, set before the link is made (the page shows it).
const OWNER_NAME: &str = "Sam";
/// A backstop for one control socket answer.
const T: Duration = Duration::from_secs(30);

/// The relay's mailbox, recording every envelope it stores exactly as
/// pushed: what the relay sees of a card.
struct Tap {
    inner: MemoryMailbox,
    seen: Mutex<Vec<Value>>,
}

#[allow(clippy::too_many_arguments)]
impl Mailbox for Tap {
    fn register_device(&self, d: &DeviceId, now: i64) -> batonly_relay::mailbox::Result<bool> {
        self.inner.register_device(d, now)
    }
    fn register_browser_device(
        &self,
        d: &DeviceId,
        now: i64,
    ) -> batonly_relay::mailbox::Result<bool> {
        self.inner.register_browser_device(d, now)
    }
    fn sign_in(&self, d: &DeviceId, now: i64) -> batonly_relay::mailbox::Result<bool> {
        self.inner.sign_in(d, now)
    }
    fn device_exists(&self, d: &DeviceId) -> batonly_relay::mailbox::Result<bool> {
        self.inner.device_exists(d)
    }
    fn purge_device(&self, d: &DeviceId, now: i64) -> batonly_relay::mailbox::Result<()> {
        self.inner.purge_device(d, now)
    }
    fn allow_peer(
        &self,
        d: &DeviceId,
        p: &DeviceId,
        max: u32,
    ) -> batonly_relay::mailbox::Result<AllowOutcome> {
        self.inner.allow_peer(d, p, max)
    }
    fn remove_peer(&self, d: &DeviceId, p: &DeviceId) -> batonly_relay::mailbox::Result<()> {
        self.inner.remove_peer(d, p)
    }
    fn peers(&self, d: &DeviceId) -> batonly_relay::mailbox::Result<Vec<DeviceId>> {
        self.inner.peers(d)
    }
    fn is_peer(&self, d: &DeviceId, p: &DeviceId) -> batonly_relay::mailbox::Result<bool> {
        self.inner.is_peer(d, p)
    }
    fn open_pair_token(
        &self,
        d: &DeviceId,
        token: &str,
        open: &TokenOpen,
    ) -> batonly_relay::mailbox::Result<OpenOutcome> {
        self.inner.open_pair_token(d, token, open)
    }
    fn close_pair_token(&self, d: &DeviceId, token: &str) -> batonly_relay::mailbox::Result<()> {
        self.inner.close_pair_token(d, token)
    }
    fn store(
        &self,
        env: &NewEnvelope<'_>,
        pair_token: Option<&str>,
        quota: &Quota,
        now: i64,
    ) -> batonly_relay::mailbox::Result<StoreOutcome> {
        lock(&self.seen).push(json!({
            "from": env.from.as_str(), "to": env.to.as_str(), "raw": env.raw,
        }));
        self.inner.store(env, pair_token, quota, now)
    }
    fn fetch(
        &self,
        d: &DeviceId,
        after: u64,
        limit: u32,
        max_bytes: usize,
        now: i64,
    ) -> batonly_relay::mailbox::Result<Vec<Item>> {
        self.inner.fetch(d, after, limit, max_bytes, now)
    }
    fn count_after(
        &self,
        d: &DeviceId,
        after: u64,
        now: i64,
    ) -> batonly_relay::mailbox::Result<u64> {
        self.inner.count_after(d, after, now)
    }
    fn count(&self, d: &DeviceId, now: i64) -> batonly_relay::mailbox::Result<u64> {
        self.inner.count(d, now)
    }
    fn ack(
        &self,
        d: &DeviceId,
        cursors: &[u64],
        now: i64,
    ) -> batonly_relay::mailbox::Result<Vec<Acked>> {
        self.inner.ack(d, cursors, now)
    }
    fn expire(&self, now: i64, notice_ttl_ms: i64) -> batonly_relay::mailbox::Result<Vec<Expired>> {
        self.inner.expire(now, notice_ttl_ms)
    }
    fn log_connect(&self, d: &DeviceId, ip: &str, at: i64) -> batonly_relay::mailbox::Result<i64> {
        self.inner.log_connect(d, ip, at)
    }
    fn log_disconnect(&self, id: i64, at: i64) -> batonly_relay::mailbox::Result<()> {
        self.inner.log_disconnect(id, at)
    }
    fn prune_connection_logs(&self, before: i64) -> batonly_relay::mailbox::Result<u64> {
        self.inner.prune_connection_logs(before)
    }
    fn connection_logs(
        &self,
        d: &DeviceId,
    ) -> batonly_relay::mailbox::Result<Vec<(String, i64, Option<i64>)>> {
        self.inner.connection_logs(d)
    }
    fn totals(&self) -> batonly_relay::mailbox::Result<MailboxTotals> {
        self.inner.totals()
    }
}

/// Real time plus a test's offset: a test moves the owner's time on past a
/// limit (an approval's wait, a card's hour). The control socket stamps a
/// command with real time and the queue judges its age on this clock, so
/// while the offset is not 0 a confirmed command looks that much older (or,
/// set back, dated after now) and lapses past 5 minutes or below 0. Only a
/// test of that lapse sends one then; every test puts the offset back
/// exactly (`clocks`).
#[derive(Clone)]
struct Ahead(Arc<std::sync::atomic::AtomicI64>);

impl Clock for Ahead {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_millis(
            Timestamp::now().unix_millis() + self.0.load(std::sync::atomic::Ordering::SeqCst),
        )
    }
}

impl batonly_relay_client::clock::Clock for Ahead {
    fn now_ms(&self) -> i64 {
        Clock::now(self).unix_millis()
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The owner's app on the control socket.
struct Socket {
    c: Stream,
    n: u32,
}

impl Socket {
    async fn open(dir: &Path) -> Result<Self, String> {
        let pointer: Value = serde_json::from_slice(
            &std::fs::read(pointer_path(dir)).map_err(|e| format!("pointer: {e}"))?,
        )
        .map_err(|e| format!("pointer: {e}"))?;
        let endpoint = PathBuf::from(pointer["path"].as_str().unwrap_or_default());
        let c = Stream::connect(&endpoint, T)
            .await
            .map_err(|e| format!("socket: {e}"))?;
        let mut s = Self { c, n: 0 };
        s.call(
            "hello",
            json!({"versions": [1], "client": "cli", "client_version": "0.1.0"}),
        )
        .await?;
        Ok(s)
    }

    /// `op`, with the person's yes (`confirmed: true`) when the op asks for
    /// one, as the app sends it after its own dialog.
    async fn call(&mut self, op: &str, params: Value) -> Result<Value, String> {
        let v = self.send(op, &params).await?;
        if v["code"] != "not_confirmed" {
            return Ok(v);
        }
        let mut params = params;
        if let Some(p) = params.as_object_mut() {
            p.insert("confirmed".into(), json!(true));
        }
        self.send(op, &params).await
    }

    async fn send(&mut self, op: &str, params: &Value) -> Result<Value, String> {
        self.n += 1;
        let id = self.n.to_string();
        self.c
            .send(&json!({"id": id, "op": op, "params": params}))
            .await
            .map_err(|e| format!("send: {e}"))?;
        loop {
            let v = self
                .c
                .recv(Some(T))
                .await
                .map_err(|e| format!("recv: {e:?}"))?;
            if v.get("id") == Some(&json!(id)) && !v.contains_key("progress") {
                return Ok(Value::Object(v));
            }
        }
    }

    async fn ok(&mut self, op: &str, params: Value) -> Result<Value, String> {
        let v = self.call(op, params).await?;
        if v["ok"] == true {
            Ok(v["result"].clone())
        } else {
            Err(format!("{op}: {v}"))
        }
    }
}

/// Friends' cards on the owner's key (`--proxy`).
struct OwnerKey {
    mock: batonly_client::credentials::mock::MockOpenRouter,
    hash: String,
    proxy: Arc<batonly_proxy::Proxy>,
    endpoint: batonly_connector::mode2::ProxyEndpoint,
    caps: batonly_connector::policy::Mode1Caps,
    _dir: tempfile::TempDir,
}

impl OwnerKey {
    async fn start() -> Result<Self, String> {
        use batonly_connector::mode2::{
            Mode1Metering, bind_mode1_with_tools, mode1_caps_at_start, mode1_prices, mode1_upstream,
        };
        use batonly_core::friends::{FIRST_MODEL, SECOND_MODEL};
        let mock = batonly_client::credentials::mock::MockOpenRouter::start().await;
        *lock(&mock.state.more_models) =
            vec![FIRST_MODEL.id.to_owned(), SECOND_MODEL.id.to_owned()];
        let hash = mock.state.insert("owner-key");
        let key = lock(&mock.state.keys)[&hash].key.clone();
        let dir = tempfile::tempdir().map_err(|e| format!("temp: {e}"))?;
        let key_file = dir.path().join("model-key");
        batonly_connector::starter_key::write_model_key(&key_file, &key)
            .map_err(|e| format!("key file: {e}"))?;
        let model = batonly_connector::daemon::config::HermesModel {
            provider: "openrouter".into(),
            model: FIRST_MODEL.id.to_owned(),
            base_url: Some(mock.base_url.clone()),
            api_key_env: None,
            api_key_file: Some(key_file),
            friends: true,
        };
        let (upstream, key) = mode1_upstream(&model)?;
        let (proxy, endpoint) = bind_mode1_with_tools(
            &model.model,
            upstream,
            key,
            Some(Mode1Metering {
                prices: mode1_prices(&model),
                connector_dir: dir.path().to_owned(),
                friends: true,
            }),
            Vec::new(),
        )
        .await?;
        let caps = mode1_caps_at_start(&proxy, &model).await;
        Ok(Self {
            mock,
            hash,
            proxy: Arc::new(proxy),
            endpoint,
            caps,
            _dir: dir,
        })
    }

    /// One chat call through the proxy on the agent's profile token.
    async fn model_call(&self, max_tokens: Option<u64>) -> Result<Value, String> {
        use http_body_util::BodyExt as _;
        let client: hyper_util::client::legacy::Client<_, http_body_util::Full<bytes::Bytes>> =
            hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                .build_http();
        let mut body = json!({"model": self.endpoint.model,
            "messages": [{"role": "user", "content": "Plan the trip."}]});
        if let Some(m) = max_tokens {
            body["max_tokens"] = json!(m);
        }
        let req = hyper::Request::post(format!("{}/chat/completions", self.proxy.base_url()))
            .header(
                "authorization",
                format!("Bearer {}", self.endpoint.profile_token.expose()),
            )
            .header("content-type", "application/json")
            .body(http_body_util::Full::new(bytes::Bytes::from(
                body.to_string(),
            )))
            .map_err(|e| format!("request: {e}"))?;
        let resp = client
            .request(req)
            .await
            .map_err(|e| format!("model call: {e}"))?;
        let status = resp.status().as_u16();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| format!("model call: {e}"))?
            .to_bytes();
        let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Ok(json!({"status": status, "body": body}))
    }
}

struct Owner {
    dir: PathBuf,
    key: Option<OwnerKey>,
    relay_url: String,
    /// Real time, moved on by a test past a time limit.
    clock: Ahead,
    fake: FakeAdapter,
    skills: OwnerSkillsSetup,
    daemon: Option<Daemon>,
}

fn agents() -> Vec<AgentSpec> {
    vec![AgentSpec {
        id: AGENT.into(),
        name: Some("Sam's agent".into()),
        description: Some("Plans trips.".into()),
        skills: vec![SkillSpec {
            id: SKILL.into(),
            name: Some("Trip planner".into()),
            description: Some("Plans a trip".into()),
            tags: vec![],
        }],
        mode3: None,
    }]
}

fn caps() -> AdapterCapabilities {
    AdapterCapabilities {
        cancel: CancelSupport::Stops,
        poll_interval: Duration::from_millis(20),
        ..openclaw_like()
    }
}

impl Owner {
    async fn start(&mut self) -> Result<(), String> {
        let mut o = DaemonOptions::new(self.dir.clone(), agents(), Arc::new(self.fake.clone()));
        o.tick = Duration::from_millis(100);
        o.orchestrator.ready_poll = Duration::from_millis(10);
        o.control_socket = true;
        o.relay_url = Some(self.relay_url.clone());
        o.clock = Arc::new(self.clock.clone());
        o.owner_skills = Some(self.skills.clone());
        if let Some(k) = &self.key {
            o.mode1_proxy = Some((
                Arc::clone(&k.proxy),
                // No wait for the proxy to go quiet between cards (30 s in
                // the connector): the tests pass cards one after another.
                batonly_connector::mode2::Mode2Settings {
                    handover_quiet: Duration::ZERO,
                    ..batonly_connector::mode2::Mode2Settings::default()
                },
                k.caps,
            ));
        }
        let d = Daemon::start(o).map_err(|e| format!("daemon: {e}"))?;
        if !(d.wait_ready(T).await && d.wait_connected(T).await) {
            return Err("the daemon did not start".into());
        }
        self.daemon = Some(d);
        Ok(())
    }

    async fn stop(&mut self) {
        if let Some(d) = self.daemon.take() {
            d.shutdown().await;
        }
    }
}

fn behaviour(c: &Value) -> Result<Behaviour, String> {
    let text = c["text"].as_str().unwrap_or("ok").to_owned();
    Ok(match c["do"].as_str().unwrap_or_default() {
        "complete" => Behaviour::Complete {
            after_polls: 2,
            artifacts: vec![text_artifact("result", &text)],
        },
        "ask" => Behaviour::AskInput {
            after_polls: 2,
            question: text,
        },
        "complete_file" => Behaviour::Complete {
            after_polls: 2,
            artifacts: vec![Artifact {
                artifact_id: "piece".into(),
                name: Some("piece".into()),
                description: None,
                parts: vec![Part {
                    raw: Some(base64::engine::general_purpose::STANDARD.encode(text.as_bytes())),
                    filename: c["filename"].as_str().map(str::to_owned),
                    media_type: c["media_type"].as_str().map(str::to_owned),
                    ..Part::default()
                }],
                metadata: None,
                extensions: Vec::new(),
            }],
        },
        "block" => Behaviour::Block,
        "working" => Behaviour::WorkingWith {
            artifacts: vec![text_artifact("result", &text)],
        },
        "fail" => Behaviour::Fail {
            after_polls: 2,
            failure: RuntimeFailure::Error,
        },
        other => return Err(format!("unknown behaviour {other:?}")),
    })
}

/// How many cards the agent holds, once it holds one: waits up to 30 s,
/// so a release sent just before the card is held is not lost.
async fn wait_until_held(fake: &FakeAdapter) -> usize {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut held = fake.blocked();
    while held == 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        held = fake.blocked();
    }
    held
}

async fn run(
    c: &Value,
    owner: &mut Owner,
    relay_clock: &Ahead,
    tap: &Tap,
) -> Result<Value, String> {
    match c["op"].as_str().unwrap_or_default() {
        "call" => {
            let mut s = Socket::open(&owner.dir).await?;
            s.call(
                c["name"].as_str().unwrap_or_default(),
                c.get("params").cloned().unwrap_or_else(|| json!({})),
            )
            .await
        }
        "submitted" => Ok(Value::Array(
            owner
                .fake
                .submissions()
                .iter()
                .map(|s| {
                    let text: Vec<&str> = s
                        .message
                        .parts
                        .iter()
                        .filter_map(|p| p.text.as_deref())
                        .collect();
                    let files: Vec<Value> = s
                        .files
                        .iter()
                        .map(|f| {
                            json!({
                                "filename": f.filename,
                                "media_type": f.media_type,
                                "text": String::from_utf8_lossy(&f.bytes),
                            })
                        })
                        .collect();
                    json!({"text": text.join("\n\n"), "files": files})
                })
                .collect(),
        )),
        "script" => {
            owner.fake.script(behaviour(c)?);
            Ok(Value::Null)
        }
        "release" => {
            let then = behaviour(c)?;
            let held = wait_until_held(&owner.fake).await;
            owner.fake.release_blocked(&then);
            Ok(json!({ "released": held }))
        }
        "advance_owner" => {
            let ms = c["ms"]
                .as_i64()
                .unwrap_or_else(|| c["secs"].as_i64().unwrap_or(0) * 1000);
            let was = owner
                .clock
                .0
                .fetch_add(ms, std::sync::atomic::Ordering::SeqCst);
            Ok(json!({ "offset_ms": was + ms }))
        }
        "advance_relay" => {
            let ms = c["ms"].as_i64().unwrap_or(0);
            let was = relay_clock
                .0
                .fetch_add(ms, std::sync::atomic::Ordering::SeqCst);
            Ok(json!({ "offset_ms": was + ms }))
        }
        "clocks" => Ok(json!({
            "owner_ms": owner.clock.0.load(std::sync::atomic::Ordering::SeqCst),
            "relay_ms": relay_clock.0.load(std::sync::atomic::Ordering::SeqCst),
        })),
        "owner_stop" => {
            owner.stop().await;
            Ok(Value::Null)
        }
        "owner_start" => {
            owner.start().await?;
            Ok(Value::Null)
        }
        "relay_seen" => Ok(Value::Array(lock(&tap.seen).clone())),
        "plan_route" => {
            let k = owner.key.as_ref().ok_or("no --proxy")?;
            let models = batonly_connector::mode2::friends_models(Some("US"));
            Ok(json!(
                batonly_connector::mode2::plan_friends_at_start(&k.proxy, &models, true).await
            ))
        }
        "owner_key" => {
            let k = owner.key.as_ref().ok_or("no --proxy")?;
            let mut keys = lock(&k.mock.state.keys);
            let key = keys.get_mut(&k.hash).ok_or("no key")?;
            key.disabled = c["disabled"] == true;
            Ok(Value::Null)
        }
        "model_call" => {
            let k = owner.key.as_ref().ok_or("no --proxy")?;
            k.model_call(c["max_tokens"].as_u64()).await
        }
        other => Err(format!("unknown op {other:?}")),
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    if let Err(e) = Box::pin(serve()).await {
        eprintln!("friend_page_owner: {e}");
        std::process::exit(1);
    }
}

/// The relay, in memory on 127.0.0.1, on its own clock (the expired notice
/// is the relay's), recording what it stores.
async fn start_relay(
    origins: Vec<String>,
) -> Result<(batonly_relay::Running, Arc<Tap>, Ahead), String> {
    let relay_clock = Ahead(Arc::new(std::sync::atomic::AtomicI64::new(0)));
    let tap = Arc::new(Tap {
        inner: MemoryMailbox::new(),
        seen: Mutex::new(Vec::new()),
    });
    let mut config = batonly_relay::config::Config {
        listen: "127.0.0.1:0".parse().map_err(|e| format!("{e}"))?,
        relay_id: "127.0.0.1".to_owned(),
        ..batonly_relay::config::Config::default()
    };
    config.timeouts.sweep_ms = 200;
    config.timeouts.shutdown_grace_ms = 500;
    config.browser.origins = origins;
    // The file store in the relay's memory, served at its own address
    // (C38: a friend's file and a piece that is a file).
    config.blobs.backend = batonly_relay::config::BlobBackend::Memory;
    let relay = batonly_relay::start(
        config,
        Arc::clone(&tap) as Arc<dyn Mailbox>,
        Arc::new(relay_clock.clone()),
    )
    .await
    .map_err(|e| format!("relay: {e}"))?;
    Ok((relay, tap, relay_clock))
}

async fn serve() -> Result<(), String> {
    let mut origins = Vec::new();
    let mut with_key = false;
    // `--not-offered`: the owner never touches what the agent offers (no
    // switch, so no owner's record: the agent is not offered as cards, as
    // after `batonly connector init` alone; Tess's Hermes finding).
    let mut not_offered = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--origin" => origins.push(args.next().ok_or("--origin needs a value")?),
            "--proxy" => with_key = true,
            "--not-offered" => not_offered = true,
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let work = tempfile::tempdir().map_err(|e| format!("temp: {e}"))?;

    let (relay, tap, relay_clock) = start_relay(origins).await?;
    let relay_url = relay.ws_url();

    // The owner's skill, in the owner's program's own folder.
    let src = work.path().join("skills");
    let skill_dir = src.join(SKILL);
    std::fs::create_dir_all(&skill_dir).map_err(|e| format!("{e}"))?;
    std::fs::write(
        skill_dir.join("SKILL.md"),
        format!("---\nname: {SKILL}\ndescription: Plans a trip\n---\nPlan the trip.\n"),
    )
    .map_err(|e| format!("{e}"))?;
    let dir = work.path().join("owner");
    std::fs::create_dir_all(&dir).map_err(|e| format!("{e}"))?;
    let clock = Ahead(Arc::new(std::sync::atomic::AtomicI64::new(0)));
    let fake = FakeAdapter::new(caps(), Arc::new(clock.clone()) as Arc<dyn Clock>);
    let key = if with_key {
        Some(OwnerKey::start().await?)
    } else {
        None
    };
    let mut owner = Owner {
        dir: dir.clone(),
        key,
        relay_url,
        clock: clock.clone(),
        fake,
        skills: OwnerSkillsSetup {
            roots: vec![Root {
                kind: RootKind::OpenclawManaged,
                dir: src,
            }],
            ..OwnerSkillsSetup::default()
        },
        daemon: None,
    };

    // The owner switches the skill on and "Something else" on; the skill
    // loads at the next start, as in the app. With `--not-offered`, nothing.
    owner.start().await?;
    if !not_offered {
        let mut s = Socket::open(&dir).await?;
        s.ok("skill.switch_on", json!({"agent": AGENT, "skill": SKILL}))
            .await?;
        s.ok("sharing.something_else_on", json!({"agent": AGENT}))
            .await?;
    }
    owner.stop().await;
    let cdir = batonly_connector::daemon::connector_dir(&dir);
    let loaded = batonly_connector::owner_skills::loadable(&cdir, AGENT)?;
    owner.skills.loaded = BTreeMap::from([(AGENT.to_owned(), loaded)]);
    owner.start().await?;

    let link = {
        let mut s = Socket::open(&dir).await?;
        // The owner's first name, chosen as the app chooses it (`batonly
        // invite name`): without it the link carries the first name of the
        // computer account the harness runs as, which differs between
        // machines (train 108: a CI runner's account read "Batonly").
        s.ok("invite.name", json!({"name": OWNER_NAME})).await?;
        let made = s.ok("invite.make", json!({})).await?;
        let id = made["invite"].as_str().unwrap_or_default().to_owned();
        s.ok("invite.link", json!({"invite": id})).await?["link"].clone()
    };
    println!(
        "{}",
        json!({"ready": true, "link": link, "relay": owner.relay_url})
    );

    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let c: Value = match serde_json::from_str(&line) {
            Ok(c) => c,
            Err(e) => {
                println!(
                    "{}",
                    json!({"ok": false, "error": format!("not JSON: {e}")})
                );
                continue;
            }
        };
        if c["op"] == "quit" {
            break;
        }
        let out = match run(&c, &mut owner, &relay_clock, &tap).await {
            Ok(r) => json!({"id": c["id"], "ok": true, "result": r}),
            Err(e) => json!({"id": c["id"], "ok": false, "error": e}),
        };
        println!("{out}");
    }
    owner.stop().await;
    let _ = relay.shutdown().await;
    Ok(())
}
