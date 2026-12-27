//! The desktop app's real backend ([`RelayBackend`]) end to end on one
//! machine: an in-process relay, pairing, B's connector daemon with the fake
//! runtime, and A's side driven only through the [`AppBackend`] trait the
//! app uses.

#![allow(
    clippy::missing_panics_doc,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::assert_is_empty
)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use batonly_client::backend::{AppBackend, EventSink};
use batonly_client::model::{SendTaskRequest, TaskState, TaskView};
use batonly_client::pairing::{PairRole, PairStage, PairStart, PairingView};
use batonly_client::relay_backend::RelayBackend;
use batonly_client::requester::Requester;
use batonly_connector::daemon::{
    AgentSpec, CommandOutcome, Daemon, DaemonOptions, GrantSpec, SkillSpec, submit_command,
};
use batonly_connector::runtime::fake::{Behaviour, FakeAdapter, openclaw_like};
use batonly_connector::runtime::{AdapterCapabilities, CancelSupport};
use batonly_core::grant::Caps;
use batonly_core::pairing::{Confirmation, PairingPayload};
use batonly_core::types::{DeviceId, Timestamp};
use batonly_relay::mailbox::MemoryMailbox;
use batonly_relay_client::client::{Client, Options as ClientOptions};
use batonly_relay_client::device_dir::{DataDir, StoredPeer};
use batonly_relay_client::pairing::{self, Decision, Device, Inviter, Paired, PairingUi};
use serde_json::json;

const T: Duration = Duration::from_secs(30);

struct Relay {
    running: batonly_relay::Running,
}

impl Relay {
    async fn start() -> Self {
        Self::with_auths(300).await
    }

    /// A relay allowing `auth_per_hour` successful auths per device.
    async fn with_auths(auth_per_hour: u32) -> Self {
        let mut c = batonly_relay::config::Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            relay_id: "127.0.0.1".to_owned(),
            ..batonly_relay::config::Config::default()
        };
        c.timeouts.sweep_ms = 3_600_000;
        c.timeouts.shutdown_grace_ms = 2_000;
        c.limits.auth_per_hour = auth_per_hour;
        // Files go through the relay's blob store.
        c.blobs.backend = batonly_relay::config::BlobBackend::Memory;
        let running = batonly_relay::start(
            c,
            Arc::new(MemoryMailbox::new()),
            Arc::new(batonly_relay_client::clock::SystemClock),
        )
        .await
        .unwrap();
        Self { running }
    }

    fn url(&self) -> String {
        self.running.ws_url()
    }
}

mod common;

fn scratch(name: &str) -> common::Scratch {
    common::Scratch::new("batonly-e2e", name)
}

/// Matches at once and saves the pair to the data directory.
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

/// Pair B (inviter) and A (joiner) over the relay, as `batonly pair show`
/// and `pair join` do. Returns (B's, A's) device IDs.
async fn pair(relay: &Relay, b_dir: &Path, a_dir: &Path) -> (DeviceId, DeviceId) {
    pair_at(&relay.url(), b_dir, a_dir).await
}

/// [`pair`] through the relay at `url`, which the peers record.
async fn pair_at(url: &str, b_dir: &Path, a_dir: &Path) -> (DeviceId, DeviceId) {
    let (b_dd, a_dd) = (DataDir::new(b_dir), DataDir::new(a_dir));
    let (b_id, _) = b_dd.identity(Timestamp::now()).unwrap();
    let (a_id, _) = a_dd.identity(Timestamp::now()).unwrap();
    let opts = pairing::Options::default();
    let url = url.to_owned();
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
    (b_id.device.device_id(), a_id.device.device_id())
}

fn agents() -> Vec<AgentSpec> {
    vec![AgentSpec {
        id: "research".into(),
        name: Some("Research assistant".into()),
        description: Some("Summarises things. Shared by Sam.".into()),
        skills: vec![SkillSpec {
            id: "summarise".into(),
            name: Some("Summarise".into()),
            description: Some("Summarise a text".into()),
            tags: vec![],
        }],
        mode3: None,
    }]
}

fn caps() -> AdapterCapabilities {
    AdapterCapabilities {
        cancel: CancelSupport::Stops,
        poll_interval: Duration::from_millis(5),
        ..openclaw_like()
    }
}

async fn start_b(b_dir: &Path, fake: &FakeAdapter) -> Daemon {
    start_b_acting(b_dir, fake, true).await
}

/// `act`: whether the daemon acts on committed payloads (false holds them
/// in the inbox, to stop between the ack and the action).
async fn start_b_acting(b_dir: &Path, fake: &FakeAdapter, act: bool) -> Daemon {
    let mut o = DaemonOptions::new(b_dir.to_path_buf(), agents(), Arc::new(fake.clone()));
    o.act_on_inbox = act;
    o.tick = Duration::from_millis(100);
    o.orchestrator.ready_poll = Duration::from_millis(10);
    let d = Daemon::start(o).unwrap();
    assert!(d.wait_ready(T).await, "daemon reconciled");
    assert!(d.wait_connected(T).await, "daemon connected");
    d
}

async fn issue_grant_via_cli(b_dir: &Path, a: &DeviceId) {
    let out = submit_command(
        b_dir,
        // As `batonly grant issue` queues it: with the person's yes.
        &batonly_connector::daemon::with_user_confirmation(
            &json!({"op": "grant.issue", "peer": a, "spec": GrantSpec { expect_new: true, ..auto_spec() }}),
        ),
        T,
    )
    .await
    .unwrap();
    let CommandOutcome::Done(v) = out else {
        panic!("the daemon did not run the command")
    };
    assert_eq!(v["ok"], true, "{v}");
}

/// Every update the backend pushed, in order, and how often it said the
/// agents or the warnings changed.
#[derive(Default)]
struct Seen(
    Mutex<Vec<(Option<TaskView>, TaskView)>>,
    AtomicUsize,
    AtomicUsize,
    Mutex<Vec<PairingView>>,
);

impl EventSink for Seen {
    fn task_updated(&self, previous: Option<&TaskView>, current: &TaskView) {
        self.0
            .lock()
            .unwrap()
            .push((previous.cloned(), current.clone()));
    }

    fn agents_changed(&self) {
        self.1.fetch_add(1, Ordering::SeqCst);
    }

    fn status_changed(&self) {
        self.2.fetch_add(1, Ordering::SeqCst);
    }

    fn pairing_changed(&self, view: &PairingView) {
        self.3.lock().unwrap().push(view.clone());
    }
}

impl Seen {
    /// The newest pairing view, once it satisfies `cond`.
    async fn pairing(&self, what: &str, cond: impl Fn(&PairingView) -> bool) -> PairingView {
        let mut found = None;
        until(what, || {
            found = self.3.lock().unwrap().last().filter(|v| cond(v)).cloned();
            found.is_some()
        })
        .await;
        found.unwrap()
    }

    fn latest(&self, local_id: &str) -> Option<TaskView> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|(_, t)| t.local_id == local_id)
            .map(|(_, t)| t.clone())
    }
}

/// Poll `cond` until it holds, or panic after the timeout.
async fn until(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + T;
    while !cond() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// How long a task flow may show no progress at all before a wait gives up
/// ([`until_moving`]).
const STILL: Duration = Duration::from_secs(60);
/// The most any task-flow wait takes, progress or not.
const BACKSTOP: Duration = Duration::from_mins(4);

/// What shows a task flow between A, the relay and B moving: the updates A
/// pushed to the UI, what B's runtime got, the relay's blob objects and
/// transfers in flight, and the results folder's entries (A's staging
/// folder appears while it downloads).
struct Probe<'a> {
    seen: &'a Seen,
    fake: &'a FakeAdapter,
    relay: &'a Relay,
    results: &'a Path,
}

type Mark = (
    usize,
    usize,
    usize,
    Option<usize>,
    Option<u32>,
    Vec<std::ffi::OsString>,
);

impl Probe<'_> {
    fn mark(&self) -> Mark {
        let mut entries: Vec<_> = std::fs::read_dir(self.results)
            .map(|d| d.flatten().map(|e| e.file_name()).collect())
            .unwrap_or_default();
        entries.sort();
        (
            self.seen.0.lock().unwrap().len(),
            self.fake.submissions().len(),
            self.fake.known_tasks(),
            self.relay.running.memory_blob_objects(),
            self.relay.running.memory_blob_transfers(),
            entries,
        )
    }
}

/// Poll `cond` until it holds. A task flow's speed is the machine's (the
/// file test took 9-23 s on a loaded CI runner, once over 39 s, and about
/// 3 s on a developer machine, with the same traffic between B and the
/// relay each time: slow, not stuck), so
/// instead of a fixed deadline this gives up only when `probe` saw nothing
/// move for [`STILL`], or after [`BACKSTOP`].
async fn until_moving(what: &str, probe: &Probe<'_>, mut cond: impl FnMut() -> bool) {
    let start = tokio::time::Instant::now();
    let (mut last, mut moved) = (probe.mark(), start);
    while !cond() {
        let now = tokio::time::Instant::now();
        let mark = probe.mark();
        if mark != last {
            (last, moved) = (mark, now);
        }
        assert!(
            now - moved < STILL && now - start < BACKSTOP,
            "timed out waiting for {what}: nothing moved for {:?} ({:?} in all); \
             last (updates, submissions, runtime tasks, blobs, transfers, results): {last:?}",
            now - moved,
            now - start,
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The backend's call blocks on its worker: run it off the async threads.
async fn blocking<R: Send + 'static>(f: impl FnOnce() -> R + Send + 'static) -> R {
    tokio::task::spawn_blocking(f).await.unwrap()
}

struct Setup {
    relay: Relay,
    daemon: Daemon,
    fake: FakeAdapter,
    backend: Arc<RelayBackend>,
    seen: Arc<Seen>,
    agent_key: String,
    b_dir: common::Scratch,
    a_dir: common::Scratch,
    results: common::Scratch,
}

impl Setup {
    fn probe(&self) -> Probe<'_> {
        Probe {
            seen: &self.seen,
            fake: &self.fake,
            relay: &self.relay,
            results: &self.results,
        }
    }
}

async fn setup(name: &str, behaviour: Behaviour) -> Setup {
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch(&format!("{name}-b")), scratch(&format!("{name}-a")));
    let results = scratch(&format!("{name}-results"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = FakeAdapter::new(caps(), Arc::new(batonly_connector::clock::SystemClock));
    fake.script(behaviour);
    let daemon = start_b(&b_dir, &fake).await;
    issue_grant_via_cli(&b_dir, &a_id).await;

    let backend = Arc::new(RelayBackend::start(&a_dir, Some(results.clone())).unwrap());
    let seen = Arc::new(Seen::default());
    backend.set_sink(seen.clone());
    // The app fetches agents again only when told they changed.
    let agents = agents_once_changed(&backend, &seen, 0).await;
    assert_eq!(agents.len(), 1);
    let agent = &agents[0];
    assert_eq!(agent.key, format!("{b}/research"));
    assert_eq!(agent.peer_name, "Sam's MacBook");
    assert_eq!(agent.modes, [1]);
    Setup {
        relay,
        b_dir,
        daemon,
        fake,
        a_dir,
        results,
        backend,
        seen,
        agent_key: agent.key.clone(),
    }
}

/// Wait for an "agents changed" after `seen_before` of them, then fetch
/// the agents, as the app does.
async fn agents_once_changed(
    backend: &Arc<RelayBackend>,
    seen: &Seen,
    seen_before: usize,
) -> Vec<batonly_client::model::AgentSummary> {
    let deadline = tokio::time::Instant::now() + T;
    loop {
        if seen.1.load(Ordering::SeqCst) > seen_before {
            let be = Arc::clone(backend);
            let agents = blocking(move || be.agents().unwrap()).await;
            if !agents.is_empty() {
                return agents;
            }
        }
        assert!(tokio::time::Instant::now() < deadline, "no agent arrived");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn request(agent_key: &str, prompt: &str) -> SendTaskRequest {
    SendTaskRequest {
        agent_key: agent_key.into(),
        skill_id: Some("summarise".into()),
        mode: 1,
        caps: Caps::default(),
        prompt: prompt.into(),
        attachments: Vec::new(),
        follow_up_of: None,
        notices_shown_ms: None,
        mode3: None,
        card: None,
    }
}

/// A send with files is refused at once while the app is not connected to
/// the relay ("Try again when it's back online"), as it is while the app is
/// still connecting on a loaded machine, and then no transfer ever starts.
/// Try again on that refusal only, up to `T`; any other answer is the result.
fn send_retrying(
    be: &RelayBackend,
    r: &SendTaskRequest,
) -> batonly_client::backend::BackendResult<TaskView> {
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
}

async fn send(s: &Setup, prompt: &str) -> TaskView {
    let be = Arc::clone(&s.backend);
    let req = request(&s.agent_key, prompt);
    blocking(move || be.send(req).unwrap()).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_task_sent_from_the_app_completes_and_its_results_are_saved() {
    let s = setup("rb-happy", Behaviour::complete_text("Five bullet points.")).await;

    // Only one of A's sides per data directory while the app runs.
    let err = Requester::open(&s.a_dir).unwrap_err().to_string();
    // It names what holds it: the app, which a command has to wait for.
    assert!(err.contains("the Batonly desktop app"), "{err}");
    assert!(err.contains("quit the app first"), "{err}");

    let sent = send(&s, "Summarise the report.").await;
    assert_eq!(sent.state, None, "sending, not yet accepted");
    until_moving("COMPLETED", &s.probe(), || {
        s.seen
            .latest(&sent.local_id)
            .is_some_and(|t| t.state == Some(TaskState::Completed))
    })
    .await;

    let done = s.seen.latest(&sent.local_id).unwrap();
    assert_eq!(
        done.artifacts[0].text.as_deref(),
        Some("Five bullet points.")
    );
    let dir = PathBuf::from(done.results_dir.clone().expect("results saved"));
    assert!(dir.starts_with(&s.results));
    assert!(dir.join("result.md").is_file());
    // The store has the results folder too, so a restart keeps it.
    let stored = s.backend.task(&sent.local_id).unwrap();
    assert_eq!(stored.state, Some(TaskState::Completed));
    assert_eq!(stored.results_dir, done.results_dir);
    assert_eq!(s.backend.tasks().unwrap().len(), 1);
    assert!(
        s.backend.warnings().is_empty(),
        "{:?}",
        s.backend.warnings()
    );
    assert_eq!(s.fake.submissions().len(), 1);
    // Every update after the first came with the view before it.
    let updates = s.seen.0.lock().unwrap().clone();
    assert!(updates.iter().skip(1).all(|(p, _)| p.is_some()));

    // A task that completed while the app was closed (here: its results
    // folder forgotten) gets its results saved at the next start.
    let Setup {
        b_dir: _b_dir,
        a_dir,
        results,
        backend,
        daemon,
        ..
    } = s;
    drop(backend);
    let store = batonly_client::requester::open_store(&a_dir).unwrap();
    let mut v = store.task(&sent.local_id).unwrap().unwrap();
    std::fs::remove_dir_all(v.results_dir.take().unwrap()).unwrap();
    v.touch();
    assert!(store.put_task(&v).unwrap());
    let backend = RelayBackend::start(&a_dir, Some(results.clone())).unwrap();
    let probe = Probe {
        seen: &s.seen,
        fake: &s.fake,
        relay: &s.relay,
        results: &results,
    };
    until_moving("results saved again at start", &probe, || {
        backend.task(&sent.local_id).unwrap().results_dir.is_some()
    })
    .await;
    let again = backend.task(&sent.local_id).unwrap();
    let dir = PathBuf::from(again.results_dir.unwrap());
    assert!(dir.join("result.md").is_file());
    drop(backend);
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_app_stays_off_the_relay_while_pairing_runs() {
    let s = setup("rb-pairing", Behaviour::complete_text("ok")).await;
    let guard = DataDir::new(&s.a_dir).pairing_guard().unwrap();
    until("the pairing warning", || {
        s.backend.warnings().iter().any(|w| w.contains("Pairing"))
    })
    .await;
    // A task sent meanwhile waits in the outbox.
    let t = send(&s, "While pairing").await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(s.fake.submissions().is_empty());
    drop(guard);
    until_moving("COMPLETED after pairing", &s.probe(), || {
        s.seen
            .latest(&t.local_id)
            .is_some_and(|t| t.state == Some(TaskState::Completed))
    })
    .await;
    assert!(
        s.backend.warnings().is_empty(),
        "{:?}",
        s.backend.warnings()
    );
    assert!(
        s.seen.2.load(Ordering::SeqCst) >= 2,
        "warnings changed twice"
    );
    s.daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_paired_while_the_app_runs_shows_up() {
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("rb-late-b"), scratch("rb-late-a"));
    let backend = Arc::new(RelayBackend::start(&a_dir, None).unwrap());
    let seen = Arc::new(Seen::default());
    backend.set_sink(seen.clone());
    // Nothing paired yet is not a fault: no warning while the backend looks
    // (C46, #1447; it used to say "No paired device yet").
    for _ in 0..25 {
        assert!(backend.warnings().is_empty(), "{:?}", backend.warnings());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let before = seen.1.load(Ordering::SeqCst);

    let (_b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = FakeAdapter::new(caps(), Arc::new(batonly_connector::clock::SystemClock));
    let daemon = start_b(&b_dir, &fake).await;
    issue_grant_via_cli(&b_dir, &a_id).await;
    let agents = agents_once_changed(&backend, &seen, before).await;
    assert_eq!(agents[0].agent_id, "research");
    until("connected", || backend.warnings().is_empty()).await;
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancel_and_answer_go_through_the_backend() {
    let s = setup("rb-cancel", Behaviour::Block).await;
    let t = send(&s, "Take your time").await;
    until_moving("WORKING", &s.probe(), || {
        s.seen
            .latest(&t.local_id)
            .is_some_and(|t| t.state == Some(TaskState::Working))
    })
    .await;
    let (be, id) = (Arc::clone(&s.backend), t.local_id.clone());
    blocking(move || be.cancel(&id).unwrap()).await;
    until_moving("CANCELED", &s.probe(), || {
        s.seen
            .latest(&t.local_id)
            .is_some_and(|t| t.state == Some(TaskState::Canceled))
    })
    .await;
    assert_eq!(s.fake.cancel_calls().len(), 1);

    // Unknown task: a clear error, not a hang.
    let be = Arc::clone(&s.backend);
    let err = blocking(move || be.cancel("nope").unwrap_err().to_string()).await;
    assert!(err.contains("no such task"), "{err}");

    // An agent that asks a question, answered from the app.
    s.fake.script(Behaviour::AskInput {
        after_polls: 1,
        question: "Which report?".into(),
    });
    let t = send(&s, "Summarise the report.").await;
    until_moving("INPUT_REQUIRED", &s.probe(), || {
        s.seen
            .latest(&t.local_id)
            .is_some_and(|t| t.state == Some(TaskState::InputRequired))
    })
    .await;
    let (be, id) = (Arc::clone(&s.backend), t.local_id.clone());
    let answered = blocking(move || be.answer(&id, "The Q3 one.").unwrap()).await;
    assert!(answered.timeline.iter().any(|e| e.text == "The Q3 one."));
    until_moving("the answer to reach B", &s.probe(), || {
        s.fake.submissions().len() >= 3
    })
    .await;
    s.daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sending_checks_the_card_and_the_files() {
    let s = setup("rb-checks", Behaviour::complete_text("ok")).await;
    let be = Arc::clone(&s.backend);
    let key = s.agent_key.clone();
    let (unknown, mode2, files) = blocking(move || {
        let mut r = request("nobody/none", "hi");
        let unknown = be.send(r.clone()).unwrap_err().to_string();
        r = request(&key, "hi");
        r.mode = 2;
        let mode2 = be.send(r).unwrap_err().to_string();
        // A file that has gone missing since it was picked: nothing is sent.
        let mut r = request(&key, "hi");
        r.attachments.push(batonly_client::model::Attachment {
            path: "/nonexistent/batonly-missing.txt".into(),
            name: "batonly-missing.txt".into(),
            size: 1,
            sha256: None,
        });
        let files = send_retrying(&be, &r).unwrap_err().to_string();
        (unknown, mode2, files)
    })
    .await;
    assert!(unknown.contains("no such agent"), "{unknown}");
    assert!(mode2.to_lowercase().contains("mode"), "{mode2}");
    assert!(files.contains("batonly-missing.txt"), "{files}");
    assert!(s.fake.submissions().is_empty());
    s.daemon.shutdown().await;
}

/// C46 (#1447): with no paired device the app shows no warning (nothing is
/// wrong; Tess saw a red "No paired device yet" while her computer shared
/// its agent), and lists no agent and no task.
#[test]
fn with_no_paired_device_the_app_shows_no_warning() {
    let dir = scratch("rb-unpaired");
    let be = RelayBackend::start(&dir, None).unwrap();
    // The backend looks at once and then every second: no warning
    // through its first looks.
    for _ in 0..75 {
        assert!(be.warnings().is_empty(), "{:?}", be.warnings());
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(be.agents().unwrap().is_empty());
    assert!(be.tasks().unwrap().is_empty());
}

// ---------- pairing from the app ----------

/// Run a test peer's pairing session on a thread of its own (the session's
/// future stays on one thread, as in the CLI and the app).
fn on_own_thread<R: Send + 'static, F: Future<Output = R>>(
    make: impl FnOnce() -> F + Send + 'static,
) -> std::thread::JoinHandle<R> {
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(make())
    })
}

/// Device C joins `payload` from `c_dir`, answering with `ui`.
fn c_joins(
    payload: PairingPayload,
    c_dir: PathBuf,
    name: Option<&'static str>,
    ui: Arc<WordsUi>,
) -> std::thread::JoinHandle<Result<Paired, pairing::PairError>> {
    on_own_thread(move || async move {
        let (c_id, _) = DataDir::new(&c_dir).identity(Timestamp::now()).unwrap();
        let mut cc = Client::connect(
            &payload.relay,
            c_id.device.signing_key(),
            &ClientOptions::default(),
        )
        .await
        .unwrap()
        .0;
        let dev = Device {
            identity: &c_id,
            name,
            features: &[],
        };
        let r = pairing::join(payload, &mut cc, dev, &*ui, &pairing::Options::default()).await;
        cc.close().await;
        r
    })
}

async fn joined<R: Send + 'static>(h: std::thread::JoinHandle<R>) -> R {
    blocking(move || h.join().unwrap()).await
}

/// Records the words it was shown and answers `decision`.
struct WordsUi {
    dir: DataDir,
    decision: Decision,
    words: Mutex<Option<Vec<String>>>,
}

impl WordsUi {
    fn new(dir: &Path, decision: Decision) -> Self {
        Self {
            dir: DataDir::new(dir),
            decision,
            words: Mutex::new(None),
        }
    }
}

impl PairingUi for WordsUi {
    fn confirm(&self, c: Confirmation) -> impl Future<Output = Decision> + Send {
        *self.words.lock().unwrap() = Some(
            c.safety_code
                .words()
                .iter()
                .map(|w| (*w).to_owned())
                .collect(),
        );
        std::future::ready(self.decision)
    }

    fn persist(&self, paired: &Paired) -> Result<(), String> {
        self.dir
            .save_peer(&StoredPeer::from_paired(paired))
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

fn words_of(v: &PairingView) -> Option<Vec<String>> {
    match &v.stage {
        PairStage::Confirm { peer } | PairStage::Waiting { peer } => Some(peer.words.clone()),
        _ => None,
    }
}

fn confirm_peer(v: &PairingView) -> Option<String> {
    match &v.stage {
        PairStage::Confirm { peer } => Some(peer.device_id.clone()),
        _ => None,
    }
}

async fn decide(backend: &Arc<RelayBackend>, v: &PairingView, matched: bool) {
    let (be, id, peer) = (Arc::clone(backend), v.id, confirm_peer(v).expect("asking"));
    blocking(move || be.pair_decide(id, &peer, matched).unwrap()).await;
}

async fn start_pairing(backend: &Arc<RelayBackend>, start: PairStart) -> PairingView {
    let be = Arc::clone(backend);
    blocking(move || be.pair_start(start).unwrap()).await
}

/// B (an inviter in this test, standing in for `batonly pair show`) opens a
/// link; returns its client and the link.
async fn b_opens_link(
    relay: &Relay,
    b_dir: &Path,
) -> (Client, batonly_core::crypto::DeviceIdentity, String) {
    let (b_id, _) = DataDir::new(b_dir).identity(Timestamp::now()).unwrap();
    let mut bc = Client::connect(
        &relay.url(),
        b_id.device.signing_key(),
        &ClientOptions::default(),
    )
    .await
    .unwrap()
    .0;
    let dev = Device {
        identity: &b_id,
        name: Some("Sam's MacBook"),
        features: &[],
    };
    let inviter = Inviter::open(&mut bc, dev, &relay.url(), &pairing::Options::default())
        .await
        .unwrap();
    let link = inviter.link().as_str().to_owned();
    // Hand the session back: the test runs it on its own task.
    drop(inviter);
    (bc, b_id, link)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_app_joins_a_link_and_the_agents_follow() {
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("ap-join-b"), scratch("ap-join-a"));
    let backend = Arc::new(RelayBackend::start(&a_dir, None).unwrap());
    let seen = Arc::new(Seen::default());
    backend.set_sink(seen.clone());

    // B shows a link (as `batonly pair show` does) and runs its session.
    let b_ui = Arc::new(WordsUi::new(&b_dir, Decision::Match));
    let (link_tx, link_rx) = std::sync::mpsc::channel();
    let b_session = {
        let (b_ui, b_dir, url) = (Arc::clone(&b_ui), b_dir.clone(), relay.url());
        on_own_thread(move || async move {
            let (b_id, _) = DataDir::new(&b_dir).identity(Timestamp::now()).unwrap();
            let mut bc =
                Client::connect(&url, b_id.device.signing_key(), &ClientOptions::default())
                    .await
                    .unwrap()
                    .0;
            let opts = pairing::Options::default();
            let dev = Device {
                identity: &b_id,
                name: Some("Sam's MacBook"),
                features: &[],
            };
            let inviter = Inviter::open(&mut bc, dev, &url, &opts).await.unwrap();
            link_tx.send(inviter.link().as_str().to_owned()).unwrap();
            let r = inviter.run(&mut bc, dev, &*b_ui, &opts).await;
            bc.close().await;
            r
        })
    };
    let link = blocking(move || link_rx.recv().unwrap()).await;

    let first = start_pairing(
        &backend,
        PairStart::Join {
            link,
            name: Some(" Alex's laptop ".into()),
        },
    )
    .await;
    assert_eq!(first.role, PairRole::Join);
    assert_eq!(first.stage, PairStage::Connecting);

    let asking = seen
        .pairing("the safety code", |v| confirm_peer(v).is_some())
        .await;
    let PairStage::Confirm { peer } = &asking.stage else {
        unreachable!()
    };
    assert_eq!(peer.name.as_deref(), Some("Sam's MacBook"));
    assert_eq!(peer.relay_host, "127.0.0.1");
    // Both screens show the same six words.
    until("B saw the words", || b_ui.words.lock().unwrap().is_some()).await;
    assert_eq!(Some(peer.words.clone()), *b_ui.words.lock().unwrap());
    assert_eq!(peer.words.len(), 6);

    // A second session can't start meanwhile, here or in `batonly pair`.
    let be = Arc::clone(&backend);
    let again = blocking(move || be.pair_start(PairStart::Show { name: None })).await;
    assert!(again.is_err());
    assert!(DataDir::new(&a_dir).pairing_guard().is_err());

    decide(&backend, &asking, true).await;
    let done = seen
        .pairing("paired", |v| matches!(v.stage, PairStage::Paired { .. }))
        .await;
    let PairStage::Paired {
        name,
        other_joiners,
        ..
    } = &done.stage
    else {
        unreachable!()
    };
    assert_eq!(name.as_deref(), Some("Sam's MacBook"));
    assert_eq!(*other_joiners, 0);
    let b_paired = joined(b_session).await.unwrap();
    assert_eq!(b_paired.record.name.as_deref(), Some("Alex's laptop"));
    assert_eq!(backend.pairing().unwrap(), done);

    // Saved like `batonly pair` saves it, and the lock is free again.
    let (peers, _) = DataDir::new(&a_dir).load_peers();
    assert_eq!(peers.len(), 1);
    drop(DataDir::new(&a_dir).pairing_guard().unwrap());

    // The app connects on its own and B's agents arrive.
    let before = seen.1.load(Ordering::SeqCst);
    let fake = FakeAdapter::new(caps(), Arc::new(batonly_connector::clock::SystemClock));
    let daemon = start_b(&b_dir, &fake).await;
    let a_id = b_paired.record.device_id.clone();
    issue_grant_via_cli(&b_dir, &a_id).await;
    let agents = agents_once_changed(&backend, &seen, before).await;
    assert_eq!(agents[0].peer_name, "Sam's MacBook");
    until("connected", || backend.warnings().is_empty()).await;
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_app_shows_a_link_while_connected_and_carries_on_afterwards() {
    let s = setup("ap-show", Behaviour::complete_text("ok")).await;
    let first = start_pairing(
        &s.backend,
        PairStart::Show {
            name: Some("Alex's laptop".into()),
        },
    )
    .await;
    assert_eq!(first.role, PairRole::Show);
    let shown = s
        .seen
        .pairing("the link", |v| matches!(v.stage, PairStage::Link { .. }))
        .await;
    let PairStage::Link { link, .. } = &shown.stage else {
        unreachable!()
    };
    // The link is on the relay this device already uses.
    let payload = PairingPayload::parse_link(link).unwrap();
    assert_eq!(payload.relay, s.relay.url());

    // The app is off the relay while the link is open: a task waits.
    let waiting = send(&s, "While pairing").await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(s.fake.submissions().is_empty(), "sent while pairing");

    // A third device, C, joins it.
    let c_dir = scratch("ap-show-c");
    let c_ui = Arc::new(WordsUi::new(&c_dir, Decision::Match));
    let c_session = c_joins(
        payload,
        c_dir.to_path_buf(),
        Some("Kim's PC"),
        Arc::clone(&c_ui),
    );
    let asking = s
        .seen
        .pairing("C's safety code", |v| confirm_peer(v).is_some())
        .await;
    until("C saw the words", || c_ui.words.lock().unwrap().is_some()).await;
    assert_eq!(words_of(&asking), *c_ui.words.lock().unwrap());
    decide(&s.backend, &asking, true).await;
    s.seen
        .pairing("paired", |v| matches!(v.stage, PairStage::Paired { .. }))
        .await;
    joined(c_session).await.unwrap();
    assert_eq!(DataDir::new(&s.a_dir).load_peers().0.len(), 2);

    // The app reconnects: the waiting task and a new one go through.
    until_moving("the waiting task COMPLETED", &s.probe(), || {
        s.seen
            .latest(&waiting.local_id)
            .is_some_and(|t| t.state == Some(TaskState::Completed))
    })
    .await;
    let t = send(&s, "After pairing").await;
    until_moving("COMPLETED after pairing", &s.probe(), || {
        s.seen
            .latest(&t.local_id)
            .is_some_and(|t| t.state == Some(TaskState::Completed))
    })
    .await;
    until("no warnings", || s.backend.warnings().is_empty()).await;
    s.daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn words_that_dont_match_or_a_cancel_end_without_a_pair() {
    let s = setup("ap-nomatch", Behaviour::complete_text("ok")).await;

    // Joining a link from another relay is refused up front: one relay per device.
    let other = Relay::start().await;
    let (oc, _, other_link) = b_opens_link(&other, &scratch("ap-nomatch-o")).await;
    let be = Arc::clone(&s.backend);
    let link = other_link.clone();
    let err = blocking(move || be.pair_start(PairStart::Join { link, name: None }))
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("only one relay"), "{err}");
    oc.close().await;
    // So is something that isn't a link.
    let be = Arc::clone(&s.backend);
    let err = blocking(move || {
        be.pair_start(PairStart::Join {
            link: "hello".into(),
            name: None,
        })
    })
    .await
    .unwrap_err()
    .to_string();
    assert!(err.contains("isn't a Batonly pairing link"), "{err}");

    // The app shows a link; C joins; the words "don't match" on the app.
    let first = start_pairing(&s.backend, PairStart::Show { name: None }).await;
    let shown = s
        .seen
        .pairing("the link", |v| {
            v.id == first.id && matches!(v.stage, PairStage::Link { .. })
        })
        .await;
    let PairStage::Link { link, .. } = &shown.stage else {
        unreachable!()
    };
    let payload = PairingPayload::parse_link(link).unwrap();
    let c_dir = scratch("ap-nomatch-c");
    let c_ui = Arc::new(WordsUi::new(&c_dir, Decision::Match));
    let c_session = c_joins(payload, c_dir.to_path_buf(), None, c_ui);
    let asking = s
        .seen
        .pairing("C's safety code", |v| confirm_peer(v).is_some())
        .await;
    decide(&s.backend, &asking, false).await;
    // C hears the decline; the session ends on the app too (a new link is
    // needed: pairing.md § Aborts and timeouts).
    assert!(joined(c_session).await.is_err());
    let ended = s
        .seen
        .pairing("ended", |v| {
            v.id == first.id && matches!(v.stage, PairStage::Failed { .. })
        })
        .await;
    let PairStage::Failed { message, .. } = &ended.stage else {
        unreachable!()
    };
    assert!(message.contains("don't match"), "{message}");
    assert!(!ended.declined_one);
    // A stale answer is refused.
    let (be, id, peer) = (
        Arc::clone(&s.backend),
        asking.id,
        confirm_peer(&asking).unwrap(),
    );
    assert!(
        blocking(move || be.pair_decide(id, &peer, true))
            .await
            .is_err()
    );

    // A new link, then Cancel: nothing new is paired and the app goes
    // back online.
    let second = start_pairing(&s.backend, PairStart::Show { name: None }).await;
    s.seen
        .pairing("the second link", |v| {
            v.id == second.id && matches!(v.stage, PairStage::Link { .. })
        })
        .await;
    let (be, id) = (Arc::clone(&s.backend), second.id);
    blocking(move || be.pair_cancel(id)).await;
    let ended = s
        .seen
        .pairing("cancelled", |v| {
            v.id == second.id && matches!(v.stage, PairStage::Failed { .. })
        })
        .await;
    let PairStage::Failed { message, .. } = &ended.stage else {
        unreachable!()
    };
    assert!(message.contains("cancelled"), "{message}");
    assert_eq!(DataDir::new(&s.a_dir).load_peers().0.len(), 1);
    let t = send(&s, "After cancelling").await;
    until_moving("COMPLETED after cancelling", &s.probe(), || {
        s.seen
            .latest(&t.local_id)
            .is_some_and(|t| t.state == Some(TaskState::Completed))
    })
    .await;
    s.daemon.shutdown().await;
}

/// B shows a link on its own thread (as `batonly pair show`), answering
/// `decision`; returns the link and B's session.
fn b_shows_link(
    relay: &Relay,
    b_dir: &Path,
    decision: Decision,
) -> (
    String,
    std::thread::JoinHandle<Result<Paired, pairing::PairError>>,
) {
    let (link_tx, link_rx) = std::sync::mpsc::channel();
    let (b_dir, url) = (b_dir.to_path_buf(), relay.url());
    let session = on_own_thread(move || async move {
        let (b_id, _) = DataDir::new(&b_dir).identity(Timestamp::now()).unwrap();
        let mut bc = Client::connect(&url, b_id.device.signing_key(), &ClientOptions::default())
            .await
            .unwrap()
            .0;
        // If the app says no (or cancels) before B's accept reaches it, the
        // app can't send a decline yet (B hasn't allowed it), so B would wait
        // out its whole window: keep that short here.
        let opts = pairing::Options {
            timeout: Duration::from_secs(5),
            ..pairing::Options::default()
        };
        let dev = Device {
            identity: &b_id,
            name: Some("Sam's MacBook"),
            features: &[],
        };
        let inviter = Inviter::open(&mut bc, dev, &url, &opts).await.unwrap();
        link_tx.send(inviter.link().as_str().to_owned()).unwrap();
        let ui = WordsUi::new(&b_dir, decision);
        let r = inviter.run(&mut bc, dev, &ui, &opts).await;
        bc.close().await;
        r
    });
    (link_rx.recv().unwrap(), session)
}

/// B's session ended without a pair: declined by the app; or, when the app
/// said no before B's accept reached it, the relay refused B's accept (the
/// app had already taken B off its allowlist) or B timed out; possibly
/// wrapped in the note that the app is still on B's allowlist.
fn assert_b_paired_nothing(r: &Result<Paired, pairing::PairError>) {
    use pairing::PairError::{CleanupNeeded, Declined, Relay, TimedOut};
    let refused = |e: &pairing::PairError| matches!(e, Relay(c) if c.code() == Some(batonly_relay_client::frames::ErrorCode::NotAllowed));
    let ok = match r {
        Err(Declined(_) | TimedOut) => true,
        Err(e) if refused(e) => true,
        Err(CleanupNeeded { error, .. }) => {
            matches!(**error, Declined(_) | TimedOut) || refused(error)
        }
        _ => false,
    };
    assert!(ok, "B should end without a pair: {r:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joiner_that_says_no_or_cancels_while_asked_pairs_nothing() {
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("ap-jno-b"), scratch("ap-jno-a"));
    let backend = Arc::new(RelayBackend::start(&a_dir, None).unwrap());
    let seen = Arc::new(Seen::default());
    backend.set_sink(seen.clone());

    // "Don't match" on the app.
    let (link, b_session) = b_shows_link(&relay, &b_dir, Decision::Match);
    let first = start_pairing(&backend, PairStart::Join { link, name: None }).await;
    let asking = seen
        .pairing("the safety code", |v| {
            v.id == first.id && confirm_peer(v).is_some()
        })
        .await;
    decide(&backend, &asking, false).await;
    let ended = seen
        .pairing("ended", |v| {
            v.id == first.id && matches!(v.stage, PairStage::Failed { .. })
        })
        .await;
    let PairStage::Failed { message, .. } = &ended.stage else {
        unreachable!()
    };
    assert!(message.contains("don't match"), "{message}");
    assert_b_paired_nothing(&joined(b_session).await);

    // Cancel while the question is on screen.
    let (link, b_session) = b_shows_link(&relay, &b_dir, Decision::Match);
    let second = start_pairing(&backend, PairStart::Join { link, name: None }).await;
    seen.pairing("the safety code again", |v| {
        v.id == second.id && confirm_peer(v).is_some()
    })
    .await;
    let (be, id) = (Arc::clone(&backend), second.id);
    blocking(move || be.pair_cancel(id)).await;
    let ended = seen
        .pairing("cancelled", |v| {
            v.id == second.id && matches!(v.stage, PairStage::Failed { .. })
        })
        .await;
    let PairStage::Failed { message, .. } = &ended.stage else {
        unreachable!()
    };
    assert!(message.contains("cancelled"), "{message}");
    assert_b_paired_nothing(&joined(b_session).await);

    assert!(DataDir::new(&a_dir).load_peers().0.is_empty());
    assert!(DataDir::new(&b_dir).load_peers().0.is_empty());
    // The lock is free for the next attempt.
    drop(DataDir::new(&a_dir).pairing_guard().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn devices_left_on_the_allowlist_are_removed_when_the_app_connects() {
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("ap-tidy-b"), scratch("ap-tidy-a"));
    let (b, _) = pair(&relay, &b_dir, &a_dir).await;
    // A failed pairing left a stranger on A's allowlist.
    let (a_id, _) = DataDir::new(&a_dir).identity(Timestamp::now()).unwrap();
    let stranger = DataDir::new(&scratch("ap-tidy-x"))
        .identity(Timestamp::now())
        .unwrap()
        .0
        .device
        .device_id();
    let mut ac = Client::connect(
        &relay.url(),
        a_id.device.signing_key(),
        &ClientOptions::default(),
    )
    .await
    .unwrap()
    .0;
    ac.peers_allow(&stranger).await.unwrap();
    assert_eq!(ac.peers_list().await.unwrap().len(), 2);
    ac.close().await;

    let backend = Arc::new(RelayBackend::start(&a_dir, None).unwrap());
    until("connected", || backend.warnings().is_empty()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(Arc::into_inner(backend).expect("only reference"));

    let mut ac = Client::connect(
        &relay.url(),
        a_id.device.signing_key(),
        &ClientOptions::default(),
    )
    .await
    .unwrap()
    .0;
    assert_eq!(ac.peers_list().await.unwrap(), vec![b.to_string()]);
    ac.close().await;
}

// ---------- files ----------

/// A file goes up with a task (B's runtime gets it, decrypted and checked),
/// and B's binary result comes back into the task's results folder; the
/// file A uploaded is deleted once the task is over.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn files_go_up_with_a_task_and_result_files_land_in_the_results_folder() {
    use base64::Engine as _;
    use batonly_core::a2a::{Artifact, Part};

    let chart: Vec<u8> = (0..200 * 1024).map(|i: u32| (i * 7 % 251) as u8).collect();
    let behaviour = Behaviour::Complete {
        after_polls: 1,
        artifacts: vec![Artifact {
            artifact_id: "report".into(),
            name: Some("report".into()),
            description: None,
            parts: vec![
                Part::text("Here is the chart."),
                Part {
                    raw: Some(base64::engine::general_purpose::STANDARD.encode(&chart)),
                    filename: Some("chart.bin".into()),
                    media_type: Some("application/octet-stream".into()),
                    ..Part::default()
                },
            ],
            metadata: None,
            extensions: Vec::new(),
        }],
    };
    let s = setup("rb-files", behaviour).await;
    let agents = {
        let be = Arc::clone(&s.backend);
        blocking(move || be.agents().unwrap()).await
    };
    assert!(agents[0].accepts_files, "the card says files are accepted");

    let notes = s.a_dir.join("notes.txt");
    std::fs::write(&notes, "Quarterly numbers: 1, 2, 3.\n").unwrap();
    let mut r = request(&s.agent_key, "Chart these.");
    r.attachments = batonly_client::files::describe(&[notes.display().to_string()]).unwrap();
    let be = Arc::clone(&s.backend);
    let sent = blocking(move || send_retrying(&be, &r).unwrap()).await;

    let done = {
        let mut found = None;
        until_moving("COMPLETED with its results folder", &s.probe(), || {
            found = s
                .seen
                .latest(&sent.local_id)
                .filter(|t| t.state == Some(TaskState::Completed) && t.results_dir.is_some());
            found.is_some()
        })
        .await;
        found.unwrap()
    };

    // B's runtime got the file as A sent it.
    let subs = s.fake.submissions();
    assert_eq!(subs.len(), 1);
    assert_eq!(subs[0].files.len(), 1);
    assert_eq!(&*subs[0].files[0].bytes, b"Quarterly numbers: 1, 2, 3.\n");

    // The result file is in the task's folder, and its artifact points there.
    let dir = PathBuf::from(done.results_dir.as_deref().unwrap());
    assert!(dir.starts_with(&s.results));
    let file = done
        .artifacts
        .iter()
        .find(|a| a.name == "chart.bin")
        .expect("the file artifact");
    let at = PathBuf::from(file.local_path.as_deref().expect("downloaded"));
    assert!(at.starts_with(&dir), "{at:?} in {dir:?}");
    assert_eq!(std::fs::read(&at).unwrap(), chart);
    // No staging left behind.
    assert!(
        std::fs::read_dir(&s.results)
            .unwrap()
            .flatten()
            .all(|e| !e.file_name().to_string_lossy().starts_with(".incoming-"))
    );
    assert!(
        s.backend.warnings().is_empty(),
        "{:?}",
        s.backend.warnings()
    );
    // The file A uploaded was deleted at the relay once the task ended.
    let store = batonly_client::requester::open_store(&s.a_dir).unwrap();
    until_moving("A's upload deleted", &s.probe(), || {
        batonly_client::requester::uploads_in(&store, &sent.local_id)
            .unwrap()
            .is_empty()
    })
    .await;
    s.daemon.shutdown().await;
}

/// B's connector restarts mid-task and the runtime lost the task: the app
/// shows it interrupted, sends it again with its file uploaded again, and
/// the new attempt completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_app_sends_an_interrupted_task_again_with_its_files() {
    use batonly_connector::runtime::fake::RestartBehaviour;

    let s = setup("rb-resubmit", Behaviour::Block).await;
    s.fake.set_restart_behaviour(RestartBehaviour::Vanish);
    let notes = s.a_dir.join("notes.txt");
    std::fs::write(&notes, "Quarterly numbers: 1, 2, 3.\n").unwrap();
    let mut r = request(&s.agent_key, "Chart these.");
    r.attachments = batonly_client::files::describe(&[notes.display().to_string()]).unwrap();
    let be = Arc::clone(&s.backend);
    let sent = blocking(move || send_retrying(&be, &r).unwrap()).await;
    until_moving("WORKING", &s.probe(), || {
        s.seen
            .latest(&sent.local_id)
            .is_some_and(|t| t.state == Some(TaskState::Working))
    })
    .await;
    // ... and handed to the runtime, so the restart finds it running (B
    // reports WORKING before it stores the runtime's handle).
    until_moving("the runtime has it", &s.probe(), || {
        s.daemon
            .handle()
            .orchestrator()
            .store()
            .open_tasks()
            .unwrap()
            .iter()
            .any(|t| t.runtime.handle.is_some())
    })
    .await;

    // The connector dies; the runtime restarts and has lost the task.
    let Setup {
        a_dir: _a_dir,
        b_dir,
        results,
        relay,
        daemon,
        fake,
        backend,
        seen,
        ..
    } = s;
    let probe = Probe {
        seen: &seen,
        fake: &fake,
        relay: &relay,
        results: &results,
    };
    daemon.kill().await;
    fake.restart(0);
    let daemon = start_b(&b_dir, &fake).await;
    until_moving("Interrupted", &probe, || {
        seen.latest(&sent.local_id)
            .is_some_and(|t| t.reason.as_deref() == Some("interrupted"))
    })
    .await;
    let old = seen.latest(&sent.local_id).unwrap();
    assert_eq!(old.resubmittable, Some(true));

    fake.script(Behaviour::complete_text("Charted on the second attempt."));
    let be = Arc::clone(&backend);
    let id = sent.local_id.clone();
    let again = blocking(move || be.resubmit(&id).unwrap()).await;
    assert_eq!(again.resubmit_of.as_deref(), Some(sent.local_id.as_str()));
    until_moving("the second attempt COMPLETED", &probe, || {
        seen.latest(&again.local_id)
            .is_some_and(|t| t.state == Some(TaskState::Completed))
    })
    .await;
    assert!(
        seen.latest(&sent.local_id).unwrap().resubmitted,
        "the UI was told"
    );
    // B's runtime got the file again, from a new upload.
    let subs = fake.submissions();
    assert_eq!(subs.len(), 2);
    assert_eq!(&*subs[1].files[0].bytes, b"Quarterly numbers: 1, 2, 3.\n");

    // Once only.
    let be = Arc::clone(&backend);
    let id = sent.local_id.clone();
    assert!(blocking(move || be.resubmit(&id)).await.is_err());
    // A completed task isn't resubmittable.
    let be = Arc::clone(&backend);
    let id = again.local_id.clone();
    assert!(blocking(move || be.resubmit(&id)).await.is_err());
    daemon.shutdown().await;
}

/// A new task that attaches an earlier task's file again ("Edit and send
/// again") names its contents: it goes only while the file is still those
/// bytes; "Send again" refuses a changed file the same way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_earlier_tasks_file_is_sent_again_only_unchanged() {
    use batonly_connector::runtime::fake::RestartBehaviour;

    let s = setup("rb-same-file", Behaviour::Block).await;
    s.fake.set_restart_behaviour(RestartBehaviour::Vanish);
    let notes = s.a_dir.join("notes.txt");
    std::fs::write(&notes, "Quarterly numbers: 1, 2, 3.\n").unwrap();
    let mut r = request(&s.agent_key, "Chart these.");
    r.attachments = batonly_client::files::describe(&[notes.display().to_string()]).unwrap();
    let be = Arc::clone(&s.backend);
    let first = blocking(move || send_retrying(&be, &r).unwrap()).await;
    // What the store keeps of the file: where it was, its size and hash.
    let original = first.attachments[0].clone();
    assert!(original.sha256.is_some() && !original.path.is_empty());
    until_moving("the runtime has the first task", &s.probe(), || {
        s.fake.submissions().len() == 1
    })
    .await;

    // Unchanged: a new task takes it.
    let mut r = request(&s.agent_key, "Chart these again.");
    r.attachments = vec![original.clone()];
    let be = Arc::clone(&s.backend);
    let second = blocking(move || send_retrying(&be, &r).unwrap()).await;
    assert_eq!(second.attachments[0].sha256, original.sha256);
    until_moving("the runtime has the second task", &s.probe(), || {
        s.fake.submissions().len() == 2
    })
    .await;

    // Other contents of the same size at the same path: nothing is sent.
    std::fs::write(&notes, "Private notes, not for B!!!\n").unwrap();
    assert_eq!(std::fs::metadata(&notes).unwrap().len(), original.size);
    let mut r = request(&s.agent_key, "Chart these once more.");
    r.attachments = vec![original.clone()];
    let be = Arc::clone(&s.backend);
    let refused = blocking(move || send_retrying(&be, &r))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        refused.contains("is not the file that was attached"),
        "{refused}"
    );
    let be = Arc::clone(&s.backend);
    let tasks = blocking(move || be.tasks().unwrap()).await;
    assert_eq!(tasks.len(), 2, "no third task");

    // "Send again" of the interrupted first task: refused too while the
    // file is changed (its upload is checked against the old hash).
    let Setup {
        a_dir: _a_dir,
        b_dir,
        results,
        relay,
        daemon,
        fake,
        backend,
        seen,
        ..
    } = s;
    let probe = Probe {
        seen: &seen,
        fake: &fake,
        relay: &relay,
        results: &results,
    };
    until_moving("the runtime's handle is stored", &probe, || {
        daemon
            .handle()
            .orchestrator()
            .store()
            .open_tasks()
            .unwrap()
            .iter()
            .any(|t| t.runtime.handle.is_some())
    })
    .await;
    daemon.kill().await;
    fake.restart(0);
    let daemon = start_b(&b_dir, &fake).await;
    until_moving("Interrupted", &probe, || {
        seen.latest(&first.local_id)
            .is_some_and(|t| t.reason.as_deref() == Some("interrupted"))
    })
    .await;
    let be = Arc::clone(&backend);
    let id = first.local_id.clone();
    let refused = blocking(move || be.resubmit(&id))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        refused.contains("changed since the task was sent"),
        "{refused}"
    );
    assert_eq!(fake.submissions().len(), 2, "B's runtime got nothing new");
    daemon.shutdown().await;
}

/// Offline, a send with files is refused (files go up over the connection),
/// and nothing is queued.
#[test]
fn files_need_the_relay() {
    let a_dir = scratch("rb-files-offline");
    let backend = RelayBackend::start(&a_dir, None).unwrap();
    let mut r = request("x/research", "with a file");
    let f = a_dir.join("f.txt");
    std::fs::write(&f, "x").unwrap();
    r.attachments = batonly_client::files::describe(&[f.display().to_string()]).unwrap();
    let err = backend.send(r).unwrap_err().to_string();
    assert!(err.contains("connected to the relay"), "{err}");
    assert!(backend.tasks().unwrap().is_empty());
}

/// A TCP proxy to `upstream` that counts the connections it accepts. While
/// `cut` is set, it drops each new connection 200 ms after accepting it.
async fn cutting_proxy(
    upstream: std::net::SocketAddr,
    cut: Arc<std::sync::atomic::AtomicBool>,
    accepted: Arc<AtomicUsize>,
) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut down, _)) = listener.accept().await else {
                return;
            };
            accepted.fetch_add(1, Ordering::SeqCst);
            let Ok(mut up) = tokio::net::TcpStream::connect(upstream).await else {
                continue;
            };
            let cut_now = cut.load(Ordering::SeqCst);
            tokio::spawn(async move {
                let copy = tokio::io::copy_bidirectional(&mut down, &mut up);
                if cut_now {
                    let _ = tokio::time::timeout(Duration::from_millis(200), copy).await;
                } else {
                    let _ = copy.await;
                }
            });
        }
    });
    addr
}

/// A paired app whose connections, through a proxy that counts them, are
/// all cut 200 ms after they open; when the proxy saw the app's first one.
async fn app_behind_a_cutting_proxy(
    name: &str,
    relay: &Relay,
) -> (
    common::Scratch,
    RelayBackend,
    Arc<AtomicUsize>,
    tokio::time::Instant,
) {
    let cut = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let accepted = Arc::new(AtomicUsize::new(0));
    let proxy = cutting_proxy(
        relay.running.local_addr(),
        Arc::clone(&cut),
        Arc::clone(&accepted),
    )
    .await;
    let url = format!("ws://127.0.0.1:{}/v1/ws", proxy.port());
    let (b_dir, a_dir) = (scratch(&format!("{name}-b")), scratch(&format!("{name}-a")));
    pair_at(&url, &b_dir, &a_dir).await;
    cut.store(true, Ordering::SeqCst);
    let before = accepted.load(Ordering::SeqCst);
    let backend = RelayBackend::start(&a_dir, None).unwrap();
    // Counted from the proxy, not from the app's "connected" state, which
    // lasts only 0.2 s here.
    let deadline = tokio::time::Instant::now() + T;
    while accepted.load(Ordering::SeqCst) <= before {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the app never connected"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let first = tokio::time::Instant::now();
    accepted.fetch_sub(before, Ordering::SeqCst);
    (a_dir, backend, accepted, first)
}

/// #245: when the relay's connections drop soon after they open, the app
/// reconnects with growing waits, not every 500 ms. Its backoff used to
/// start over on every successful connect.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connections_that_drop_at_once_back_off() {
    let relay = Relay::start().await;
    let (_dir, backend, accepted, first) = app_behind_a_cutting_proxy("rb-backoff", &relay).await;
    let at_first = accepted.load(Ordering::SeqCst);
    // Waits jittered from 0.5, 1, 2 and 4 s between 0.2 s connections:
    // two to four more in 6 s. Starting over at 500 ms gave about eight.
    tokio::time::sleep_until(first + Duration::from_secs(6)).await;
    let more = accepted.load(Ordering::SeqCst) - at_first;
    // The ceiling is the check that matters (a backoff that starts over at
    // 500 ms gives about eight): a slow machine only lowers the count. The
    // floor is not a timing claim: the app does reconnect, however late on
    // a loaded runner (it counted 0 in 6 s once, in the exit-gate run).
    assert!(more <= 5, "{more} reconnects in 6 s");
    let deadline = tokio::time::Instant::now() + T;
    while accepted.load(Ordering::SeqCst) - at_first < 2 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the app did not reconnect twice: {}",
            accepted.load(Ordering::SeqCst) - at_first
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    blocking(move || drop(backend)).await;
}

/// #245: a rate-limited auth's `retry_after_ms` is waited out, not just
/// the backoff (relay.md).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rate_limited_auth_waits_for_retry_after() {
    // Two auths an hour for A: pairing takes one, the app's first
    // connection the other, and the next attempt is refused with a
    // retry_after of about 30 minutes.
    let relay = Relay::with_auths(2).await;
    let (_dir, backend, accepted, _) = app_behind_a_cutting_proxy("rb-retry-after", &relay).await;
    // Wait for the refusal itself, not a connection count, so a slow
    // auth cut by the proxy doesn't shift what is counted.
    until("the rate-limited auth", || {
        backend
            .warnings()
            .iter()
            .any(|w| w.contains("too many connections"))
    })
    .await;
    let refused = accepted.load(Ordering::SeqCst);
    // The backoff alone would try again within about 2 s.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        refused,
        "tried again before retry_after"
    );
    blocking(move || drop(backend)).await;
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
