//! The Hermes adapter (#73) against a fake Hermes A2A listener that models
//! spike #2 and the live run: blocking `SendMessage`, empty `COMPLETED`
//! during warm-up and on a graceful stop, unrequested `CANCELED`, tasks lost
//! on restart, the anti-loop cap, per-peer tokens and `[client
//! disconnected]`.
#![allow(
    clippy::too_many_lines,
    clippy::assert_is_empty,
    clippy::many_single_char_names
)]

#[path = "hermes/fake.rs"]
mod fake;

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use batonly_connector::clock::{Clock, ManualClock, SystemClock};
use batonly_connector::runtime::hermes::control::AdmissionStatus;
use batonly_connector::runtime::hermes::profile::{
    CONNECTOR_PEER_NAME, GatewayEnv, HermesHome, ModelEndpoint, PeerToken, SharedProfile,
};
use batonly_connector::runtime::hermes::{HermesAdapter, HermesConfig};
use batonly_connector::runtime::{
    AdapterError, CancelOutcome, CancelSupport, Readiness, RuntimeAdapter, RuntimeFailure,
    RuntimeFile, RuntimeHandle, RuntimeState, RuntimeSubmission, RuntimeUpdate, SessionRecovery,
    TaskPresence,
};
use batonly_core::a2a::{Message, Part, Role};
use batonly_core::types::{DeviceId, Mode, Timestamp};
use ed25519_dalek::SigningKey;
use fake::{CONNECTOR_TOKEN, FakeHermes};
use tokio::sync::mpsc;

/// A backstop for waits on an event (an update, readiness, a fake's state):
/// it only fires on a real hang, never on a slow, loaded machine.
const BACKSTOP: Duration = Duration::from_secs(120);

fn device(n: u8) -> DeviceId {
    DeviceId::from_verifying_key(&SigningKey::from_bytes(&[n; 32]).verifying_key())
}

const ALICE_TOKEN: &str = "tok-alice";
const BOB_TOKEN: &str = "tok-bob";

struct Env {
    hermes: FakeHermes,
    home: HermesHome,
    _dir: tempfile::TempDir,
}

fn profile() -> SharedProfile {
    SharedProfile {
        name: "batonly-shared".into(),
        model: ModelEndpoint {
            provider: "custom".into(),
            model: "fake-model".into(),
            base_url: Some("http://127.0.0.1:18102/v1".into()),
            api_key: Some("fake-key-not-real".into()),
        },
        extra_toolsets: Vec::new(),
        lookup: None,
    }
}

/// A fake gateway and a connector home pointing at it, with `connector`
/// as the token the home's `.env` names.
async fn env_with(connector: &str) -> Env {
    let hermes = FakeHermes::start(&[("peer-alice", ALICE_TOKEN), ("peer-bob", BOB_TOKEN)]).await;
    let dir = tempfile::tempdir().unwrap();
    let genv = GatewayEnv {
        port: hermes.addr.port(),
        connector: PeerToken {
            name: CONNECTOR_PEER_NAME.into(),
            token: connector.into(),
        },
        peers: vec![PeerToken {
            name: "peer-alice".into(),
            token: ALICE_TOKEN.into(),
        }],
        max_turns: 20,
        reply_timeout_s: 3600,
        drain_timeout_s: 30,
    };
    let home = HermesHome::write(dir.path(), &profile(), &genv).unwrap();
    hermes.set_home(home.root());
    Env {
        hermes,
        home,
        _dir: dir,
    }
}

async fn env() -> Env {
    env_with(CONNECTOR_TOKEN).await
}

fn config(e: &Env) -> HermesConfig {
    let mut c = HermesConfig::from_home(&e.home).unwrap();
    c.peers.insert(
        device(1),
        PeerToken {
            name: "peer-alice".into(),
            token: ALICE_TOKEN.into(),
        },
    );
    c.peers.insert(
        device(2),
        PeerToken {
            name: "peer-bob".into(),
            token: BOB_TOKEN.into(),
        },
    );
    c.probe_retry = Duration::from_millis(20);
    c.probe_timeout = Duration::from_secs(5);
    // A backstop, not a test of the idle check: on a loaded machine the
    // fake's keepalives (every 50 ms) can stall for seconds, and a short
    // timeout would end a held stream that is fine (no test here relies on
    // a silent stream).
    c.stream_idle_timeout = BACKSTOP;
    c.poll_interval = Duration::from_millis(20);
    c.control = e.hermes.control();
    c.stop_wait = Duration::from_secs(1);
    c.stop_poll = Duration::from_millis(20);
    c
}

fn adapter(e: &Env) -> HermesAdapter {
    HermesAdapter::new(config(e), Arc::new(SystemClock)).unwrap()
}

fn submission(peer: u8, ctx: &str, text: &str) -> RuntimeSubmission {
    RuntimeSubmission {
        task_id: "a-task".into(),
        agent_id: "research".into(),
        peer: device(peer),
        mode: Mode::BHosts,
        runtime_context_id: ctx.into(),
        message: Message {
            message_id: batonly_connector::ids::new_id(),
            context_id: Some(ctx.into()),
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

/// Poll readiness until `Ready`, with a deadline.
async fn until_ready(a: &HermesAdapter) -> Readiness {
    // A time limit, not a count of tries: each try takes longer on a
    // loaded machine.
    let deadline = std::time::Instant::now() + BACKSTOP;
    while std::time::Instant::now() < deadline {
        let r = a.readiness().await;
        if matches!(r, Readiness::Ready { .. }) {
            return r;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "never ready: {:?} / {:?}",
        a.readiness().await,
        a.last_probe_error()
    );
}

/// Ready, with the probe answered by the fake's auto reply.
async fn ready(e: &Env, a: &HermesAdapter) {
    e.hermes.set_auto_reply(true);
    until_ready(a).await;
    e.hermes.set_auto_reply(false);
}

async fn next(rx: &mut mpsc::Receiver<RuntimeUpdate>) -> RuntimeUpdate {
    tokio::time::timeout(BACKSTOP, rx.recv())
        .await
        .expect("an update in time")
        .expect("stream still open")
}

/// Read updates until a final one.
async fn final_update(rx: &mut mpsc::Receiver<RuntimeUpdate>) -> RuntimeUpdate {
    loop {
        let u = next(rx).await;
        if u.state.is_final() {
            return u;
        }
    }
}

fn text(u: &RuntimeUpdate) -> String {
    u.artifacts
        .iter()
        .flat_map(|a| a.parts.iter())
        .filter_map(|p| p.text.clone())
        .collect()
}

fn unavailable(r: Readiness) -> String {
    match r {
        Readiness::Unavailable(why) => why,
        r => panic!("expected Unavailable, got {r:?}"),
    }
}

#[tokio::test]
async fn capabilities_match_spike_2() {
    let e = env().await;
    let c = adapter(&e).capabilities();
    assert!(c.streaming);
    assert!(!c.push, "push is blocked to loopback with per-peer tokens");
    // #204: the stop goes through the gateway's control channel (the Unix
    // socket, or the Windows named pipe, #438).
    let expected = if cfg!(any(unix, windows)) {
        CancelSupport::Stops
    } else {
        CancelSupport::StateOnly
    };
    assert_eq!(c.cancel, expected);
    assert!(!c.file_parts);
    assert!(!c.task_continuation);
    assert!(!c.keeps_tasks_across_restart);
    // #214: queued admissions run in the next gateway process, and a
    // drain-interrupted session is marked for its next turn.
    assert!(c.may_resume_after_restart);
    assert!(adapter(&e).lost_turn_blocks_context(), "#39 S7");
    assert_eq!(adapter(&e).info().kind, "hermes");
}

#[tokio::test]
async fn the_config_comes_from_the_home_and_hides_the_token() {
    let e = env().await;
    let c = HermesConfig::from_home(&e.home).unwrap();
    assert_eq!(
        c.base_url(),
        format!("http://127.0.0.1:{}/", e.hermes.addr.port())
    );
    assert_eq!(c.max_turns_per_context, 20);
    let shown = format!("{c:?}");
    assert!(!shown.contains(CONNECTOR_TOKEN), "{shown}");
    let mut bad = c;
    bad.max_turns_per_context = 21;
    assert!(HermesAdapter::new(bad, Arc::new(SystemClock)).is_err());
}

#[tokio::test]
async fn submit_returns_on_the_first_frame_and_never_blocks_on_send_message() {
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    // The fake holds the turn (no auto reply) until the test finishes it,
    // which happens only after submit returned: submit returning at all
    // proves it did not wait for the reply. The timeout is only a backstop
    // against a hang.
    let h = tokio::time::timeout(BACKSTOP, a.submit(submission(1, "ctx-1", "summarise this")))
        .await
        .expect("submit hung (does it wait for the reply?)")
        .unwrap();
    assert_eq!(h.context_id, "ctx-1");
    assert!(
        h.session_key
            .as_deref()
            .unwrap()
            .starts_with("hermes:ctx-1:40001-")
    );
    // Still held when submit returned.
    let t = e.hermes.task(&h.task_id).unwrap();
    assert_eq!(t.state, "TASK_STATE_WORKING");
    assert_eq!(
        t.token, ALICE_TOKEN,
        "submitted with the requester's own token"
    );
    assert!(
        e.hermes.calls().iter().all(|(_, m)| m != "SendMessage"),
        "SendMessage blocks; the adapter must stream"
    );

    let mut rx = a.subscribe(&h).await.unwrap().unwrap();
    assert_eq!(next(&mut rx).await.state, RuntimeState::Working);
    e.hermes.finish(&h.task_id, "the summary");
    let u = final_update(&mut rx).await;
    assert_eq!(u.state, RuntimeState::Completed);
    assert_eq!(text(&u), "the summary");
    // status() answers from the held stream without another call.
    assert_eq!(a.status(&h).await.unwrap().state, RuntimeState::Completed);
    // The key the core checkpoints before submitting names the same process.
    let key = a.session_key(&submission(1, "ctx-1", "x")).unwrap();
    assert_eq!(
        key.rsplit_once(':').unwrap().1,
        h.session_key.unwrap().rsplit_once(':').unwrap().1
    );
}

#[tokio::test]
async fn frames_split_anywhere_are_reassembled() {
    let e = env().await;
    e.hermes.set_chunked(Some(7));
    let a = adapter(&e);
    ready(&e, &a).await;
    let h = a.submit(submission(1, "ctx-chunk", "hello")).await.unwrap();
    let mut rx = a.subscribe(&h).await.unwrap().unwrap();
    e.hermes
        .finish(&h.task_id, "a reply split into 7-byte pieces");
    let u = final_update(&mut rx).await;
    assert_eq!(u.state, RuntimeState::Completed);
    assert_eq!(text(&u), "a reply split into 7-byte pieces");
}

#[tokio::test]
async fn the_submitting_stream_is_held_so_hermes_does_not_fail_the_task() {
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    let h = a
        .submit(submission(1, "ctx-held", "long job"))
        .await
        .unwrap();
    // Nobody subscribes for a while; the fake's keepalives (every 50 ms)
    // would fail the task if the adapter had let go of the stream.
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        e.hermes.task(&h.task_id).unwrap().state,
        "TASK_STATE_WORKING"
    );
    e.hermes.finish(&h.task_id, "done");
    let mut rx = a.subscribe(&h).await.unwrap().unwrap();
    assert_eq!(final_update(&mut rx).await.state, RuntimeState::Completed);
}

#[tokio::test]
async fn readiness_waits_for_a_real_turn_not_just_health() {
    let e = env().await;
    let a = adapter(&e);
    // /health and /metrics answer, but the first two turns come back
    // COMPLETED and empty (spike #2 §5).
    e.hermes.set_warmup(2);
    e.hermes.set_auto_reply(true);
    let mut warming = 0;
    let deadline = std::time::Instant::now() + BACKSTOP;
    let since = loop {
        match a.readiness().await {
            Readiness::Ready { since } => break since,
            Readiness::WarmingUp => warming += 1,
            Readiness::Unavailable(why) => panic!("unavailable: {why}"),
        }
        assert!(
            std::time::Instant::now() < deadline,
            "never ready: {:?}",
            a.last_probe_error()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert!(warming >= 2, "reported ready before a probe turn worked");
    let probes: Vec<_> = e
        .hermes
        .tasks()
        .into_iter()
        .filter(|t| t.ctx.starts_with("batonly-probe-"))
        .collect();
    assert_eq!(probes.len(), 3, "two empty probes, then one that worked");
    assert!(probes.iter().all(|t| t.token == CONNECTOR_TOKEN));
    // Each probe used a fresh context, so probes never hit the turn cap.
    let ctxs: std::collections::HashSet<_> = probes.iter().map(|t| t.ctx.clone()).collect();
    assert_eq!(ctxs.len(), 3);
    // `since` is the gateway's start, from /metrics, not the probe's end.
    let age = Timestamp::now().unix_millis() - since.unix_millis();
    assert!((0..10_000).contains(&age), "since is {age} ms ago");
}

#[tokio::test]
async fn a_gateway_that_is_not_this_homes_is_refused() {
    // The home's .env names a token the gateway on that port never got.
    let e = env_with("tok-some-other-home").await;
    let a = adapter(&e);
    e.hermes.set_auto_reply(true);
    let why = unavailable(a.readiness().await);
    assert!(why.contains("does not know the connector's token"), "{why}");
    assert!(
        e.hermes.tasks().is_empty(),
        "no probe went to a foreign gateway"
    );
    assert!(matches!(
        a.submit(submission(1, "ctx", "x")).await,
        Err(AdapterError::Unavailable(_))
    ));
}

#[tokio::test]
async fn a_gateway_that_accepts_any_token_is_refused() {
    // B's own default gateway in localhost-only mode accepts every caller.
    let e = env().await;
    e.hermes.set_accept_any(true);
    let a = adapter(&e);
    e.hermes.set_auto_reply(true);
    let why = unavailable(a.readiness().await);
    assert!(why.contains("accepts a token it was never given"), "{why}");
    assert!(e.hermes.tasks().is_empty());
}

#[tokio::test]
async fn an_interrupted_turn_on_a_stopping_gateway_is_not_a_result() {
    // Checked live: past the drain timeout a stopping gateway interrupts
    // the turn and reports the task COMPLETED and empty.
    let e = env().await;
    e.hermes.set_age(120);
    let a = adapter(&e);
    ready(&e, &a).await;
    let h = a.submit(submission(1, "ctx-int", "work")).await.unwrap();
    let mut rx = a.subscribe(&h).await.unwrap().unwrap();
    e.hermes.finish(&h.task_id, "");
    let u = final_update(&mut rx).await;
    assert_eq!(
        u.state,
        RuntimeState::Canceled,
        "the core ends it interrupted"
    );
    assert_eq!(a.status(&h).await.unwrap().state, RuntimeState::Canceled);
}

#[tokio::test]
async fn an_empty_completed_task_sends_the_adapter_back_to_probing() {
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    e.hermes.set_warmup(1);
    let h = a.submit(submission(1, "ctx-empty", "hello")).await.unwrap();
    let mut rx = a.subscribe(&h).await.unwrap().unwrap();
    let u = final_update(&mut rx).await;
    // The core decides (runtime_not_ready inside its window); the adapter
    // reports what Hermes said.
    assert_eq!(u.state, RuntimeState::Completed);
    assert!(u.artifacts.is_empty());
    assert_eq!(a.readiness().await, Readiness::WarmingUp);
    e.hermes.set_auto_reply(true);
    until_ready(&a).await;
}

#[tokio::test]
async fn a_gateway_restart_is_noticed_and_probed_again() {
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    let Readiness::Ready { since: first } = a.readiness().await else {
        panic!("not ready");
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    e.hermes.kill_restart(0);
    assert_eq!(a.readiness().await, Readiness::WarmingUp);
    e.hermes.set_auto_reply(true);
    let Readiness::Ready { since } = until_ready(&a).await else {
        unreachable!()
    };
    assert!(since.unix_millis() > first.unix_millis());
}

#[tokio::test]
async fn clock_steps_and_host_sleep_are_not_restarts() {
    let e = env().await;
    let clock = ManualClock::new(Timestamp::now());
    let a = HermesAdapter::new(config(&e), Arc::new(clock.clone())).unwrap();
    ready(&e, &a).await;
    let probes = |e: &Env| {
        e.hermes
            .tasks()
            .iter()
            .filter(|t| t.ctx.starts_with("batonly-probe-"))
            .count()
    };
    let before = probes(&e);
    let h = a.submit(submission(1, "ctx-sleep", "work")).await.unwrap();
    // The host slept an hour; then the clock is stepped back a day.
    clock.advance(3600);
    assert!(matches!(a.readiness().await, Readiness::Ready { .. }));
    clock.advance(-86_400);
    assert!(matches!(a.readiness().await, Readiness::Ready { .. }));
    assert_eq!(probes(&e), before, "no new probe: same process");
    // Same process, so the turn may still run.
    assert_eq!(
        a.follow_session(h.session_key.as_deref().unwrap())
            .await
            .unwrap(),
        SessionRecovery::Unknown
    );

    // Without a gateway.pid record, only uptime going down is a restart.
    e.hermes.set_pid_file(false);
    e.hermes.set_age(30);
    let b = HermesAdapter::new(config(&e), Arc::new(clock.clone())).unwrap();
    ready(&e, &b).await;
    clock.advance(7200);
    assert!(matches!(b.readiness().await, Readiness::Ready { .. }));
    e.hermes.kill_restart(0);
    assert_eq!(b.readiness().await, Readiness::WarmingUp);
    // And with no record a lost task is never ruled out.
    assert_eq!(
        b.follow_session(h.session_key.as_deref().unwrap())
            .await
            .unwrap(),
        SessionRecovery::Unknown
    );
}

#[tokio::test]
async fn uptime_going_down_is_a_new_process_even_with_the_same_record() {
    // A stale gateway.pid (the new process has not rewritten it yet) must
    // not hide a restart that uptime shows.
    let e = env().await;
    e.hermes.set_age(30);
    let a = adapter(&e);
    ready(&e, &a).await;
    e.hermes.set_age(0);
    assert_eq!(a.readiness().await, Readiness::WarmingUp);
}

/// A wall-clock step back in the gateway's machine (seen on CI runners)
/// makes `/metrics` uptime go down for the same process. With the
/// supervisor's gate verifying the same gateway (pid and start time) both
/// times, that is not a new process: no new probe, still ready. A gateway
/// verified under another identity is a new process, uptime or not.
#[tokio::test]
async fn uptime_going_down_under_the_same_verified_gateway_is_a_clock_step() {
    use batonly_connector::runtime::hermes::identity::{GateState, GateView, GatewayIdentity};
    let e = env().await;
    e.hermes.set_age(30);
    let a = adapter(&e);
    let gateway = |pid: u32| GatewayIdentity {
        pid,
        start_time: "27770892".into(),
    };
    let current = Arc::new(std::sync::Mutex::new(gateway(4242)));
    let c = Arc::clone(&current);
    a.set_gate(
        Arc::new(move || GateView {
            state: GateState::Verified,
            identity: Some(c.lock().unwrap().clone()),
        }),
        Arc::new(|_, _| Ok(())),
    );
    ready(&e, &a).await;
    let probes = |e: &Env| {
        e.hermes
            .tasks()
            .iter()
            .filter(|t| t.ctx.starts_with("batonly-probe-"))
            .count()
    };
    let before = probes(&e);
    // The wall clock steps back about 3 s: uptime 30 s -> 27 s, more than
    // the adapter's slack.
    e.hermes.set_age(27);
    assert!(matches!(a.readiness().await, Readiness::Ready { .. }));
    assert_eq!(probes(&e), before, "no new probe: same verified gateway");
    // A new verified gateway is a new process, even with uptime going up.
    *current.lock().unwrap() = gateway(4343);
    e.hermes.set_age(40);
    assert_eq!(a.readiness().await, Readiness::WarmingUp);
}

/// #575: the supervisor's verification only excuses an uptime drop. A
/// `gateway.pid` record that names another process (pid and start time) is a
/// new process even when the gate still shows the same verified gateway and
/// uptime did not move.
#[tokio::test]
async fn a_changed_pid_record_under_the_same_verified_gateway_is_a_new_process() {
    use batonly_connector::runtime::hermes::identity::{GateState, GateView, GatewayIdentity};
    let e = env().await;
    e.hermes.set_age(30);
    let a = adapter(&e);
    let verified = GatewayIdentity {
        pid: 4242,
        start_time: "27770892".into(),
    };
    a.set_gate(
        Arc::new(move || GateView {
            state: GateState::Verified,
            identity: Some(verified.clone()),
        }),
        Arc::new(|_, _| Ok(())),
    );
    ready(&e, &a).await;
    assert!(matches!(a.readiness().await, Readiness::Ready { .. }));
    // Another process's record, as a restart writes it; uptime is unchanged.
    let rec = serde_json::json!({"pid": 50_001, "kind": "hermes-gateway",
        "start_time": 1_794_999_999.5});
    std::fs::write(e.home.root().join("gateway.pid"), rec.to_string()).unwrap();
    assert_eq!(a.readiness().await, Readiness::WarmingUp);
}

#[tokio::test]
async fn an_unreachable_gateway_is_unavailable() {
    let e = env().await;
    let a = adapter(&e);
    e.hermes.set_down(true);
    assert!(matches!(a.readiness().await, Readiness::Unavailable(_)));
}

#[tokio::test]
async fn the_lockdown_is_checked_on_every_readiness_call() {
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;

    // A toolset Hermes registers that the profile does not disable.
    e.hermes.set_skills(&["a2a", "todo", "brand_new_toolset"]);
    let why = unavailable(a.readiness().await);
    assert!(why.contains("brand_new_toolset"), "{why}");
    e.hermes.set_skills(&["a2a", "todo"]);
    assert!(matches!(a.readiness().await, Readiness::Ready { .. }));

    // The config on disk is edited to enable the terminal.
    let p = e.home.config_path();
    let original = std::fs::read_to_string(&p).unwrap();
    std::fs::write(&p, original.replace("  - \"terminal\"\n", "")).unwrap();
    let why = unavailable(a.readiness().await);
    assert!(why.contains("terminal"), "{why}");
    std::fs::write(&p, &original).unwrap();

    // A forwarded route (streaming: false) has no early task ID.
    e.hermes.set_streaming(false);
    let why = unavailable(a.readiness().await);
    assert!(why.contains("streaming"), "{why}");
}

#[tokio::test]
async fn submit_rechecks_the_lockdown_for_follow_ups() {
    // An answer to input-required reaches submit without a readiness call
    // from the core.
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    let p = e.home.config_path();
    let original = std::fs::read_to_string(&p).unwrap();
    std::fs::write(&p, original.replace("  - \"terminal\"\n", "")).unwrap();
    let n = e.hermes.tasks().len();
    let err = a
        .submit(submission(1, "ctx-follow", "the answer"))
        .await
        .unwrap_err();
    assert!(
        matches!(&err, AdapterError::Unavailable(w) if w.contains("terminal")),
        "{err:?}"
    );
    assert_eq!(e.hermes.tasks().len(), n, "Hermes saw nothing");
}

#[tokio::test]
async fn unrequested_cancel_and_shutdown_failures_are_reported_as_canceled() {
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    // Spike #2's graceful stop: CANCELED nobody asked for.
    let h = a.submit(submission(1, "ctx-stop", "work")).await.unwrap();
    let mut rx = a.subscribe(&h).await.unwrap().unwrap();
    assert_eq!(next(&mut rx).await.state, RuntimeState::Working);
    e.hermes.graceful_restart_canceled(0).await;
    // The core ends a CANCELED it did not ask for as `interrupted`.
    assert_eq!(final_update(&mut rx).await.state, RuntimeState::Canceled);

    // The other shutdown flavour: pending replies failed by `disconnect()`.
    e.hermes.set_auto_reply(true);
    until_ready(&a).await;
    e.hermes.set_auto_reply(false);
    let h = a.submit(submission(1, "ctx-stop2", "work")).await.unwrap();
    let mut rx = a.subscribe(&h).await.unwrap().unwrap();
    e.hermes.fail(&h.task_id, "[agent shutting down]");
    let u = final_update(&mut rx).await;
    assert_eq!(u.state, RuntimeState::Canceled);
    assert!(u.message.is_none());
}

#[tokio::test]
async fn tasks_lost_in_a_crash_are_not_found_and_their_fenced_turn_does_not_run() {
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    let h = a.submit(submission(1, "ctx-lost", "work")).await.unwrap();
    e.hermes.kill_restart(0);
    // The held stream just ends; status falls back to GetTask: -32001.
    // Polled, not after a fixed wait: until the adapter has seen the
    // stream end it still answers from it (#258, seen on loaded CI).
    let deadline = std::time::Instant::now() + BACKSTOP;
    let status = loop {
        let s = a.status(&h).await;
        if s == Err(AdapterError::NotFound) || std::time::Instant::now() >= deadline {
            break s;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(status, Err(AdapterError::NotFound));
    assert_eq!(a.lookup(&h).await.unwrap(), TaskPresence::Unknown);
    let key = h.session_key.as_deref().unwrap();
    // #214: a replaced gateway process alone proves nothing, as admissions
    // outlive it; without the task there is nothing to look up.
    assert_eq!(
        a.follow_session(key).await.unwrap(),
        SessionRecovery::Unknown
    );
    assert_eq!(
        a.follow_task(key, None).await.unwrap(),
        SessionRecovery::Unknown
    );
    // The new process fenced the lost turn `unknown`, which pauses its
    // conversation: nothing runs there until B's operator discards it, as
    // with the paused notice (#39 S7). Nothing to stop either.
    assert_eq!(
        e.hermes.admission_of(&h.task_id).unwrap().status,
        AdmissionStatus::Unknown
    );
    assert_eq!(
        a.follow_task(key, Some(&h)).await.unwrap(),
        SessionRecovery::NotRunning
    );
    assert!(e.hermes.cancels().is_empty());
}

/// #214: Hermes's graceful shutdown marks the running sessions
/// `resume_pending` and interrupts the turns at its drain timeout; the
/// session's next turn is told about it, so neither the unrequested
/// `CANCELED` nor the lost task may say the turn is over.
#[tokio::test]
async fn a_turn_the_drain_interrupted_may_be_continued() {
    for canceled in [true, false] {
        let e = env().await;
        e.hermes.set_age(120);
        let a = adapter(&e);
        ready(&e, &a).await;
        let h = a
            .submit(submission(1, "ctx-drained", "work"))
            .await
            .unwrap();
        let mut rx = a.subscribe(&h).await.unwrap().unwrap();
        assert_eq!(next(&mut rx).await.state, RuntimeState::Working);
        if canceled {
            // Spike #2's flavour, as the core sees it.
            e.hermes.graceful_restart_canceled(0).await;
        } else {
            // The live test's: COMPLETED and empty from a warm gateway.
            e.hermes.graceful_restart(0).await;
        }
        assert_eq!(final_update(&mut rx).await.state, RuntimeState::Canceled);
        let key = h.session_key.as_deref().unwrap();
        assert_eq!(
            a.after_unrequested_cancel(&h).await.unwrap(),
            SessionRecovery::Unknown,
            "{canceled}"
        );
        ready(&e, &a).await;
        assert_eq!(
            a.follow_task(key, Some(&h)).await.unwrap(),
            SessionRecovery::Unknown,
            "{canceled}"
        );
        assert!(e.hermes.cancels().is_empty(), "settled: nothing to stop");
        // Once Hermes cleared the flag (the session's next turn finished),
        // nothing continues it.
        e.hermes.set_resume_pending(&h.context_id, false);
        assert_eq!(
            a.follow_task(key, Some(&h)).await.unwrap(),
            SessionRecovery::NotRunning
        );
        assert_eq!(
            a.after_unrequested_cancel(&h).await.unwrap(),
            SessionRecovery::NotRunning
        );
    }
}

/// #214: two tasks in one context, the second queued behind the first,
/// when the gateway restarts gracefully. The queued admission would run in
/// the next process with nobody waiting for its reply: it is dropped, and
/// then it provably never runs. The first was running: the drain
/// interrupted it and marked its session for the next turn.
#[cfg(unix)] // the stop needs the gateway's Unix control socket
#[tokio::test]
async fn a_queued_turn_a_restart_left_behind_is_dropped_and_does_not_run() {
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    let first = a.submit(submission(1, "ctx-rq", "one")).await.unwrap();
    let second = a.submit(submission(1, "ctx-rq", "two")).await.unwrap();
    e.hermes
        .set_admission(&second.task_id, AdmissionStatus::Queued, None, false);
    e.hermes.graceful_restart_canceled(0).await;
    ready(&e, &a).await;
    let key = |h: &RuntimeHandle| h.session_key.clone().unwrap();
    assert_eq!(
        a.follow_task(&key(&second), Some(&second)).await.unwrap(),
        SessionRecovery::NotRunning
    );
    assert_eq!(
        e.hermes.cancels(),
        vec![(
            format!("sess-{}", second.context_id),
            format!("adm-{}", second.task_id)
        )]
    );
    assert_eq!(
        e.hermes
            .admission_of(&second.task_id)
            .unwrap()
            .outcome
            .as_deref(),
        Some("cancelled")
    );
    assert_eq!(
        a.follow_task(&key(&first), Some(&first)).await.unwrap(),
        SessionRecovery::Unknown
    );
    assert_eq!(e.hermes.cancels().len(), 1, "a settled turn is not stopped");
}

/// #214: a turn the new process already runs (a queued admission it
/// claimed) is stopped too; once stopped it is over unless its session is
/// marked to be continued.
#[cfg(unix)] // the stop needs the gateway's Unix control socket
#[tokio::test]
async fn a_turn_running_unattended_after_a_restart_is_stopped() {
    for (pending, expected) in [
        (false, SessionRecovery::NotRunning),
        (true, SessionRecovery::Unknown),
    ] {
        let e = env().await;
        let a = adapter(&e);
        ready(&e, &a).await;
        let h = a
            .submit(submission(1, "ctx-claimed", "work"))
            .await
            .unwrap();
        e.hermes.finish(&h.task_id, "");
        e.hermes
            .set_admission(&h.task_id, AdmissionStatus::Queued, None, false);
        e.hermes.kill_restart(0);
        ready(&e, &a).await;
        e.hermes
            .set_admission(&h.task_id, AdmissionStatus::Started, None, false);
        e.hermes.set_resume_pending(&h.context_id, pending);
        assert_eq!(
            a.follow_task(h.session_key.as_deref().unwrap(), Some(&h))
                .await
                .unwrap(),
            expected,
            "{pending}"
        );
        assert_eq!(e.hermes.cancels().len(), 1, "{pending}");
    }
    // A stop that does not take leaves it may-continue.
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    e.hermes.set_stop_mode(fake::StopMode::Ignores);
    let h = a
        .submit(submission(1, "ctx-claimed", "work"))
        .await
        .unwrap();
    assert_eq!(
        a.follow_task(h.session_key.as_deref().unwrap(), Some(&h))
            .await
            .unwrap(),
        SessionRecovery::Unknown
    );
    // A gateway that drains (or restarts) as the stop lands: the stop is
    // not its own, but the settled admission decides, and the drain marked
    // the session to be continued.
    for mode in [fake::StopMode::Drains, fake::StopMode::Restarts] {
        let e = env().await;
        let a = adapter(&e);
        ready(&e, &a).await;
        e.hermes.set_stop_mode(mode);
        let h = a
            .submit(submission(1, "ctx-draining", "work"))
            .await
            .unwrap();
        let key = h.session_key.clone().unwrap();
        assert_eq!(
            a.follow_task(&key, Some(&h)).await.unwrap(),
            SessionRecovery::Unknown,
            "{mode:?}"
        );
        e.hermes.set_resume_pending(&h.context_id, false);
        assert_eq!(
            a.follow_task(&key, Some(&h)).await.unwrap(),
            SessionRecovery::NotRunning,
            "{mode:?}"
        );
    }
}

/// #214 review: the gateway drains (or is down) for the whole `stop_wait`,
/// as when spike #2's `CANCELED` arrives at the start of a 30 s drain: the
/// check says the turn may continue, and the stop is retried in the
/// background until a ready gateway takes it, so the next process does not
/// run the turn unattended.
#[cfg(unix)] // the stop needs the gateway's Unix control socket
#[tokio::test]
async fn a_turn_that_cannot_be_stopped_yet_is_stopped_later() {
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    let h = a.submit(submission(1, "ctx-later", "work")).await.unwrap();
    e.hermes.set_draining(true);
    assert_eq!(
        a.after_unrequested_cancel(&h).await.unwrap(),
        SessionRecovery::Unknown
    );
    assert!(e.hermes.cancels().is_empty(), "no stop while draining");
    e.hermes.set_draining(false);
    let deadline = std::time::Instant::now() + BACKSTOP;
    while !e.hermes.turn_stopped(&h.task_id) && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(e.hermes.turn_stopped(&h.task_id), "never stopped later");
    assert_eq!(e.hermes.cancels().len(), 1);
    // Settled now: nothing runs it, nothing retries it.
    assert_eq!(
        a.follow_task(h.session_key.as_deref().unwrap(), Some(&h))
            .await
            .unwrap(),
        SessionRecovery::NotRunning
    );
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(e.hermes.cancels().len(), 1);

    // The retry holds the adapter only weakly and ends on `stop` (#205's
    // kill waits for the last strong reference).
    for how in ["stop", "drop"] {
        let e = env().await;
        let a = adapter(&e);
        ready(&e, &a).await;
        let h = a.submit(submission(1, "ctx-later", "work")).await.unwrap();
        // The A2A task ends (so its held stream lets go of the adapter)
        // while its admission still runs.
        e.hermes
            .set_admission(&h.task_id, AdmissionStatus::Started, None, false);
        let mut rx = a.subscribe(&h).await.unwrap().unwrap();
        e.hermes.fail(&h.task_id, "[agent shutting down]");
        final_update(&mut rx).await;
        e.hermes.set_draining(true);
        assert_eq!(
            a.after_unrequested_cancel(&h).await.unwrap(),
            SessionRecovery::Unknown
        );
        let weak = a.downgrade_for_test();
        if how == "stop" {
            a.stop().await;
        }
        drop(a);
        // Polled: the retry lets go when it next runs (#258).
        let deadline = std::time::Instant::now() + BACKSTOP;
        while weak.upgrade().is_some() && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            weak.upgrade().is_none(),
            "{how}: the retry kept the adapter alive"
        );
        e.hermes.set_draining(false);
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(
            e.hermes.cancels().is_empty(),
            "{how}: retried after it was let go"
        );
    }
}

/// #214 review: a `steering` admission may be put back in the queue
/// (`_requeue_transfer`), so its stop is retried until it settles.
#[cfg(unix)] // the stop needs the gateway's Unix control socket
#[tokio::test]
async fn a_steering_turn_is_stopped_if_it_is_requeued() {
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    let h = a
        .submit(submission(1, "ctx-steering", "work"))
        .await
        .unwrap();
    e.hermes.set_admission(
        &h.task_id,
        AdmissionStatus::Terminal,
        Some("steering"),
        false,
    );
    assert_eq!(
        a.after_unrequested_cancel(&h).await.unwrap(),
        SessionRecovery::Unknown
    );
    assert!(e.hermes.cancels().is_empty());
    e.hermes
        .set_admission(&h.task_id, AdmissionStatus::Queued, None, false);
    let deadline = std::time::Instant::now() + BACKSTOP;
    while e.hermes.cancels().is_empty() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        e.hermes.cancels().len(),
        1,
        "the requeued turn was not stopped"
    );
    assert_eq!(
        e.hermes
            .admission_of(&h.task_id)
            .unwrap()
            .outcome
            .as_deref(),
        Some("cancelled")
    );
}

/// #214: what a settled or missing admission says, with and without the
/// session marked `resume_pending`.
#[tokio::test]
async fn a_settled_or_missing_admission_rules_the_turn_out_unless_its_session_resumes() {
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    let h = a
        .submit(submission(1, "ctx-settled", "work"))
        .await
        .unwrap();
    let key = h.session_key.clone().unwrap();
    let follow = |h: RuntimeHandle| {
        let a = a.clone();
        let key = key.clone();
        async move { a.follow_task(&key, Some(&h)).await.unwrap() }
    };
    for (outcome, pending, expected) in [
        ("completed", false, SessionRecovery::NotRunning),
        ("failed", false, SessionRecovery::NotRunning),
        ("interrupted", false, SessionRecovery::NotRunning),
        ("completed", true, SessionRecovery::Unknown),
        ("interrupted", true, SessionRecovery::Unknown),
        // Dropped while queued: its text never reached a turn.
        ("cancelled", true, SessionRecovery::NotRunning),
        ("cancelled", false, SessionRecovery::NotRunning),
    ] {
        e.hermes
            .set_admission(&h.task_id, AdmissionStatus::Terminal, Some(outcome), false);
        e.hermes.set_resume_pending(&h.context_id, pending);
        assert_eq!(follow(h.clone()).await, expected, "{outcome} {pending}");
    }
    e.hermes.set_resume_pending(&h.context_id, false);
    // Handed on, or in another context: the work may go on.
    for (outcome, replaced) in [("steering", false), ("steered", false), ("cancelled", true)] {
        e.hermes.set_admission(
            &h.task_id,
            AdmissionStatus::Terminal,
            Some(outcome),
            replaced,
        );
        assert_eq!(
            follow(h.clone()).await,
            SessionRecovery::Unknown,
            "{outcome} {replaced}"
        );
    }
    e.hermes.set_admission(
        &h.task_id,
        AdmissionStatus::Terminal,
        Some("completed"),
        false,
    );
    e.hermes.move_admission(&h.task_id, "ctx-elsewhere");
    assert_eq!(follow(h.clone()).await, SessionRecovery::Unknown);
    // state.db cannot be read: nothing is ruled out.
    e.hermes.set_down(true);
    assert_eq!(follow(h.clone()).await, SessionRecovery::Unknown);
    e.hermes.set_down(false);

    // No admission at all: only a replaced gateway process rules it out,
    // and only while the context is not marked to be continued.
    let ghost = RuntimeHandle {
        task_id: "never-admitted".into(),
        context_id: "ctx-ghost".into(),
        session_key: Some(key.clone()),
    };
    assert_eq!(
        follow(ghost.clone()).await,
        SessionRecovery::Unknown,
        "same process"
    );
    e.hermes.kill_restart(0);
    assert_eq!(follow(ghost.clone()).await, SessionRecovery::NotRunning);
    e.hermes.set_resume_pending("ctx-ghost", true);
    assert_eq!(follow(ghost.clone()).await, SessionRecovery::Unknown);
    assert!(e.hermes.cancels().is_empty());
}

#[tokio::test]
async fn a_dropped_stream_is_interrupted_with_the_turn_maybe_running() {
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    let h = a.submit(submission(1, "ctx-drop", "work")).await.unwrap();
    // What Hermes reports when the submitting stream's client went away
    // (checked against Hermes b5f15a6): FAILED "[client disconnected]".
    e.hermes.fail(&h.task_id, "[client disconnected]");
    let mut rx = a.subscribe(&h).await.unwrap().unwrap();
    let u = final_update(&mut rx).await;
    assert_eq!(u.state, RuntimeState::NotFound);
    // Same gateway process: the turn may still run.
    assert_eq!(
        a.follow_session(h.session_key.as_deref().unwrap())
            .await
            .unwrap(),
        SessionRecovery::Unknown
    );
    // With the task (#214), the core's call: the turn runs on with nobody
    // waiting for its reply, so it is stopped, and then it is over.
    let expected = if cfg!(any(unix, windows)) {
        SessionRecovery::NotRunning
    } else {
        SessionRecovery::Unknown
    };
    assert_eq!(
        a.follow_task(h.session_key.as_deref().unwrap(), Some(&h))
            .await
            .unwrap(),
        expected
    );
    assert_eq!(e.hermes.turn_stopped(&h.task_id), cfg!(any(unix, windows)));
    // A fresh adapter (the connector restarted) sees the same via GetTask.
    let b = adapter(&e);
    assert_eq!(b.lookup(&h).await.unwrap(), TaskPresence::Unknown);
}

#[tokio::test]
async fn a_submit_cut_off_before_the_first_frame_may_have_run() {
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    e.hermes.set_drop_after_headers(true);
    let err = a
        .submit(submission(1, "ctx-cut", "work"))
        .await
        .unwrap_err();
    assert!(
        matches!(err, AdapterError::SubmitOutcomeUnknown(_)),
        "{err:?}"
    );
    assert!(
        e.hermes.tasks().iter().any(|t| t.ctx == "ctx-cut"),
        "Hermes did get it"
    );
}

/// A stream that sends nothing (no frame, no keepalive) for the idle
/// timeout counts as dropped: the submit fails with its fate unknown (Hermes
/// has the message) instead of waiting forever. The fake never sends a
/// byte, so the idle timeout is the only way out: no race with the
/// machine's load.
#[tokio::test]
async fn a_silent_stream_fails_at_the_idle_timeout() {
    let e = env().await;
    let mut c = config(&e);
    c.stream_idle_timeout = Duration::from_secs(1);
    let a = HermesAdapter::new(c, Arc::new(SystemClock)).unwrap();
    ready(&e, &a).await;
    e.hermes.set_silent(true);
    let err = tokio::time::timeout(BACKSTOP, a.submit(submission(1, "ctx-silent", "work")))
        .await
        .expect("submit hung past the idle timeout")
        .unwrap_err();
    assert!(
        matches!(&err, AdapterError::SubmitOutcomeUnknown(w) if w.contains("went silent")),
        "{err:?}"
    );
    assert!(
        e.hermes.tasks().iter().any(|t| t.ctx == "ctx-silent"),
        "Hermes did get it"
    );
}

#[tokio::test]
async fn a_restarted_connector_reattaches_with_subscribe_to_task() {
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    let h = a
        .submit(submission(1, "ctx-reattach", "work"))
        .await
        .unwrap();
    let b = adapter(&e);
    let TaskPresence::Known(u) = b.lookup(&h).await.unwrap() else {
        panic!("Hermes still knows a running task");
    };
    assert_eq!(u.state, RuntimeState::Working);
    let mut rx = b.subscribe(&h).await.unwrap().unwrap();
    e.hermes.finish(&h.task_id, "late result");
    let u = final_update(&mut rx).await;
    assert_eq!(
        (u.state, text(&u).as_str()),
        (RuntimeState::Completed, "late result")
    );
    assert!(
        e.hermes
            .calls()
            .iter()
            .any(|(p, m)| p == "batonly-connector" && m == "SubscribeToTask")
    );
    // Unknown tasks: not found.
    let gone = RuntimeHandle {
        task_id: "task-nope".into(),
        context_id: "c".into(),
        session_key: None,
    };
    assert_eq!(
        b.subscribe(&gone).await.unwrap_err(),
        AdapterError::NotFound
    );
}

#[cfg(unix)]
const STOPPED: CancelOutcome = CancelOutcome {
    runtime_stopped: true,
    runtime_may_continue: false,
};

#[cfg(unix)] // the stop needs the gateway's Unix control socket
#[tokio::test]
async fn cancel_stops_the_turn_through_the_session_authority() {
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    let h = a.submit(submission(1, "ctx-cancel", "work")).await.unwrap();
    let mut rx = a.subscribe(&h).await.unwrap().unwrap();
    assert_eq!(a.cancel(&h).await.unwrap(), STOPPED);
    assert_eq!(final_update(&mut rx).await.state, RuntimeState::Canceled);
    assert!(e.hermes.turn_stopped(&h.task_id));
    // Exactly this task's admission, in its own session.
    assert_eq!(
        e.hermes.cancels(),
        vec![(
            format!("sess-{}", h.context_id),
            format!("adm-{}", h.task_id)
        )]
    );
    // Again: -32002, and the admission is already terminal: stopped, no
    // second prompt.cancel.
    assert_eq!(a.cancel(&h).await.unwrap(), STOPPED);
    assert_eq!(e.hermes.cancels().len(), 1);

    // A task that really finished has stopped, without a prompt.cancel.
    let h = a
        .submit(submission(1, "ctx-cancel2", "work"))
        .await
        .unwrap();
    let mut rx = a.subscribe(&h).await.unwrap().unwrap();
    e.hermes.finish(&h.task_id, "ok");
    final_update(&mut rx).await;
    assert_eq!(a.cancel(&h).await.unwrap(), STOPPED);
    assert_eq!(e.hermes.cancels().len(), 1);

    // A task Hermes does not know, with no admission either: not stopped,
    // and may continue (not the core's NotFound, which says it will not).
    let gone = RuntimeHandle {
        task_id: "task-nope".into(),
        context_id: "c".into(),
        session_key: None,
    };
    assert_eq!(a.cancel(&gone).await.unwrap(), CancelOutcome::NOT_STOPPED);
    assert_eq!(e.hermes.cancels().len(), 1);
}

#[cfg(unix)] // the stop needs the gateway's Unix control socket
#[tokio::test]
async fn a_failed_task_whose_turn_runs_on_is_stopped_too() {
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    let h = a.submit(submission(1, "ctx-fail", "work")).await.unwrap();
    let mut rx = a.subscribe(&h).await.unwrap().unwrap();
    // Hermes failed the task (say, `[client disconnected]`) while its
    // turn runs on: CancelTask is -32002, and the turn is still stopped.
    e.hermes.fail(&h.task_id, "[client disconnected]");
    final_update(&mut rx).await;
    assert_eq!(a.cancel(&h).await.unwrap(), STOPPED);
    assert_eq!(e.hermes.cancels().len(), 1);
    assert!(e.hermes.turn_stopped(&h.task_id));
}

#[cfg(unix)] // the stop needs the gateway's Unix control socket
#[tokio::test]
async fn a_stop_that_does_not_take_says_the_turn_may_continue() {
    for (mode, cancels) in [
        // Hermes answers but the turn runs on past the wait.
        (fake::StopMode::Ignores, true),
        // Hermes refuses the stop.
        (fake::StopMode::Refuses, true),
        // The turn is fenced `unknown`: nothing to stop or prove.
        (fake::StopMode::Unknown, false),
    ] {
        let e = env().await;
        let a = adapter(&e);
        ready(&e, &a).await;
        e.hermes.set_stop_mode(mode);
        let h = a.submit(submission(1, "ctx-c", "work")).await.unwrap();
        assert_eq!(
            a.cancel(&h).await.unwrap(),
            CancelOutcome::NOT_STOPPED,
            "{mode:?}"
        );
        assert_eq!(!e.hermes.cancels().is_empty(), cancels, "{mode:?}");
        assert!(!e.hermes.turn_stopped(&h.task_id));
    }
    // The gateway's state cannot be read at all: not stopped.
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    let h = a.submit(submission(1, "ctx-c", "work")).await.unwrap();
    let mut c = config(&e);
    c.control =
        Arc::new(batonly_connector::runtime::hermes::control::GatewayControl::new(e.home.root()));
    let real = HermesAdapter::new(c, Arc::new(SystemClock)).unwrap();
    assert_eq!(real.cancel(&h).await.unwrap(), CancelOutcome::NOT_STOPPED);
}

#[tokio::test]
async fn a_turn_in_another_context_is_never_stopped() {
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    let h = a.submit(submission(1, "ctx-mine", "work")).await.unwrap();
    // The admission Hermes has for this task ID is not in this task's
    // conversation: leave it alone.
    e.hermes.move_admission(&h.task_id, "ctx-someone-else");
    assert_eq!(a.cancel(&h).await.unwrap(), CancelOutcome::NOT_STOPPED);
    assert!(e.hermes.cancels().is_empty());
}

#[cfg(unix)] // the stop needs the gateway's Unix control socket
#[tokio::test]
async fn stopping_one_requesters_turn_leaves_the_others_running() {
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    let mine = a.submit(submission(1, "ctx-alice", "work")).await.unwrap();
    let theirs = a.submit(submission(2, "ctx-bob", "work")).await.unwrap();
    let mut rx = a.subscribe(&theirs).await.unwrap().unwrap();
    assert_eq!(a.cancel(&mine).await.unwrap(), STOPPED);
    assert!(e.hermes.turn_stopped(&mine.task_id));
    assert!(!e.hermes.turn_stopped(&theirs.task_id));
    assert!(
        e.hermes
            .cancels()
            .iter()
            .all(|(_, adm)| *adm == format!("adm-{}", mine.task_id))
    );
    e.hermes.finish(&theirs.task_id, "done");
    let u = final_update(&mut rx).await;
    assert_eq!(u.state, RuntimeState::Completed);
    assert_eq!(text(&u), "done");
}

#[tokio::test]
async fn a_file_turn_running_when_the_task_ends_is_stopped() {
    let e = env().await;
    let mut c = config(&e);
    c.file_text_per_message = 32 * 1024;
    let a = HermesAdapter::new(c, Arc::new(SystemClock)).unwrap();
    ready(&e, &a).await;
    let live = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let mut sub = submission(1, "ctx-files", "summarise it");
    sub.mode = Mode::APaysTokens;
    sub.files = vec![RuntimeFile {
        filename: Some("log.txt".into()),
        media_type: Some("text/plain".into()),
        bytes: Arc::from("x".repeat(64 * 1024).as_bytes()),
    }];
    let l = Arc::clone(&live);
    sub.still_live = batonly_connector::runtime::LiveCheck::new(move || {
        l.load(std::sync::atomic::Ordering::SeqCst)
    });
    let n = e.hermes.tasks().len();
    let submit = tokio::spawn({
        let a = a.clone();
        async move { a.submit(sub).await }
    });
    // The first file turn runs (the fake never finishes it by itself).
    let part = e.hermes.wait_working(1).await.pop().unwrap();
    live.store(false, std::sync::atomic::Ordering::SeqCst);
    let r = tokio::time::timeout(BACKSTOP, submit)
        .await
        .expect("submit returned")
        .unwrap();
    assert_eq!(r.unwrap_err(), AdapterError::Stopped);
    assert!(e.hermes.turn_stopped(&part.id), "the file turn was stopped");
    assert_eq!(e.hermes.tasks().len(), n + 1, "no more turns were sent");

    // A file turn that cannot be stopped: submit says it may still run.
    e.hermes.set_stop_mode(fake::StopMode::Ignores);
    let live = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let mut sub = submission(1, "ctx-files2", "summarise it");
    sub.mode = Mode::APaysTokens;
    sub.files = vec![RuntimeFile {
        filename: Some("log.txt".into()),
        media_type: Some("text/plain".into()),
        bytes: Arc::from("x".repeat(64 * 1024).as_bytes()),
    }];
    let l = Arc::clone(&live);
    sub.still_live = batonly_connector::runtime::LiveCheck::new(move || {
        l.load(std::sync::atomic::Ordering::SeqCst)
    });
    let submit = tokio::spawn({
        let a = a.clone();
        async move { a.submit(sub).await }
    });
    let deadline = std::time::Instant::now() + BACKSTOP;
    while !e
        .hermes
        .tasks()
        .iter()
        .any(|t| t.ctx == "ctx-files2" && t.state == "TASK_STATE_WORKING")
    {
        assert!(std::time::Instant::now() < deadline, "no file turn ran");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    live.store(false, std::sync::atomic::Ordering::SeqCst);
    let r = tokio::time::timeout(BACKSTOP, submit)
        .await
        .expect("submit returned")
        .unwrap();
    assert!(
        matches!(r, Err(AdapterError::SubmitOutcomeUnknown(_))),
        "{r:?}"
    );
}

#[cfg(unix)] // the stop needs the gateway's Unix control socket
#[tokio::test]
async fn a_queued_turn_a_restarted_gateway_forgot_is_still_stopped() {
    // #204 review: two tasks in one context, the second queued; the gateway
    // restarts (and forgets both A2A tasks), but the queued admission is
    // durable and the next process would run it. Canceling it must drop
    // it, not report "will not continue" off the -32001.
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    let first = a.submit(submission(1, "ctx-q", "one")).await.unwrap();
    let second = a.submit(submission(1, "ctx-q", "two")).await.unwrap();
    e.hermes
        .set_admission(&second.task_id, AdmissionStatus::Queued, None, false);
    e.hermes.kill_restart(0);
    ready(&e, &a).await;
    assert_eq!(a.cancel(&second).await.unwrap(), STOPPED);
    assert_eq!(
        e.hermes.cancels(),
        vec![(
            format!("sess-{}", second.context_id),
            format!("adm-{}", second.task_id)
        )]
    );
    // The first was running when the gateway went down: its admission was
    // interrupted by the old process, which may have marked the session to
    // be continued. Not provably stopped; may continue.
    assert_eq!(a.cancel(&first).await.unwrap(), CancelOutcome::NOT_STOPPED);
    assert_eq!(e.hermes.cancels().len(), 1);
}

#[cfg(unix)] // the stop needs the gateway's Unix control socket
#[tokio::test]
async fn a_queued_turn_is_dropped() {
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    let h = a.submit(submission(1, "ctx-queued", "work")).await.unwrap();
    e.hermes
        .set_admission(&h.task_id, AdmissionStatus::Queued, None, false);
    assert_eq!(a.cancel(&h).await.unwrap(), STOPPED);
    assert_eq!(e.hermes.cancels().len(), 1);
}

#[cfg(unix)] // the stop needs the gateway's Unix control socket
#[tokio::test]
async fn a_turn_settled_by_a_draining_or_restarted_gateway_is_not_stopped() {
    // #204 review: a graceful restart marks running sessions resume_pending,
    // and its drain timeout interrupts the turns (terminal admissions) that
    // the next process then continues. A terminal row then proves nothing.
    for mode in [fake::StopMode::Drains, fake::StopMode::Restarts] {
        let e = env().await;
        let a = adapter(&e);
        ready(&e, &a).await;
        e.hermes.set_stop_mode(mode);
        let h = a.submit(submission(1, "ctx-drain", "work")).await.unwrap();
        assert_eq!(
            a.cancel(&h).await.unwrap(),
            CancelOutcome::NOT_STOPPED,
            "{mode:?}"
        );
        assert_eq!(e.hermes.cancels().len(), 1, "{mode:?}");
    }
    // A turn that finished while the gateway drains: not provably stopped.
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    let h = a.submit(submission(1, "ctx-drain2", "work")).await.unwrap();
    e.hermes.finish(&h.task_id, "ok");
    e.hermes.set_draining(true);
    assert_eq!(a.cancel(&h).await.unwrap(), CancelOutcome::NOT_STOPPED);
}

#[cfg(unix)] // the stop needs the gateway's Unix control socket
#[tokio::test]
async fn a_task_that_replied_but_is_still_queued_is_dropped() {
    // #204 review: a paused or "saved and will be answered" notice ends the
    // A2A task COMPLETED while its admission is still queued.
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    let h = a.submit(submission(1, "ctx-notice", "work")).await.unwrap();
    let mut rx = a.subscribe(&h).await.unwrap().unwrap();
    e.hermes
        .set_admission(&h.task_id, AdmissionStatus::Queued, None, false);
    e.hermes.finish(&h.task_id, "saved");
    final_update(&mut rx).await;
    assert_eq!(a.cancel(&h).await.unwrap(), STOPPED);
    assert_eq!(e.hermes.cancels().len(), 1, "dropped, not taken as over");
}

#[tokio::test]
async fn an_admission_handed_on_is_not_stopped() {
    // #204 review: `steering` may be requeued (`_requeue_transfer`),
    // `steered` ran inside another claim, a replaced row has a successor.
    for (outcome, replaced) in [
        (Some("steering"), false),
        (Some("steered"), false),
        (Some("cancelled"), true),
    ] {
        let e = env().await;
        let a = adapter(&e);
        ready(&e, &a).await;
        let h = a.submit(submission(1, "ctx-steer", "work")).await.unwrap();
        e.hermes
            .set_admission(&h.task_id, AdmissionStatus::Terminal, outcome, replaced);
        assert_eq!(
            a.cancel(&h).await.unwrap(),
            CancelOutcome::NOT_STOPPED,
            "{outcome:?} {replaced}"
        );
        assert!(e.hermes.cancels().is_empty());
    }
}

#[tokio::test]
async fn contexts_rotate_at_the_turn_cap() {
    let e = env().await;
    e.hermes.set_cap(3);
    let mut c = config(&e);
    c.max_turns_per_context = 3;
    let a = HermesAdapter::new(c, Arc::new(SystemClock)).unwrap();
    ready(&e, &a).await;
    e.hermes.set_auto_reply(true);
    let mut ctxs = Vec::new();
    for i in 0..7 {
        let h = a
            .submit(submission(1, "ctx-long", &format!("turn {i}")))
            .await
            .unwrap();
        let mut rx = a.subscribe(&h).await.unwrap().unwrap();
        let u = final_update(&mut rx).await;
        assert_eq!(u.state, RuntimeState::Completed, "turn {i}");
        ctxs.push(h.context_id);
    }
    assert!(ctxs[..3].iter().all(|c| c == "ctx-long"));
    assert!(ctxs[3..6].iter().all(|c| c == &ctxs[3]));
    assert!(ctxs[3].starts_with("ctx-long-r"));
    assert_ne!(ctxs[6], ctxs[3]);
    assert_eq!(
        a.hermes_context("ctx-long").as_deref(),
        Some(ctxs[6].as_str())
    );
    assert!(
        e.hermes
            .tasks()
            .iter()
            .all(|t| t.state != "TASK_STATE_REJECTED"),
        "no message hit the anti-loop cap"
    );
}

#[tokio::test]
async fn a_follow_up_after_a_connector_restart_keeps_the_rotated_context() {
    let e = env().await;
    e.hermes.set_cap(3);
    let mut c = config(&e);
    c.max_turns_per_context = 3;
    let a = HermesAdapter::new(c.clone(), Arc::new(SystemClock)).unwrap();
    ready(&e, &a).await;
    e.hermes.set_auto_reply(true);
    let mut last = None;
    for i in 0..4 {
        let h = a
            .submit(submission(1, "ctx-q", &format!("turn {i}")))
            .await
            .unwrap();
        let mut rx = a.subscribe(&h).await.unwrap().unwrap();
        final_update(&mut rx).await;
        last = Some(h);
    }
    let last = last.unwrap();
    assert!(last.context_id.starts_with("ctx-q-r"));
    // The connector restarts: a new adapter knows nothing of the rotation,
    // but the follow-up carries the runtime task it answers.
    let b = HermesAdapter::new(c, Arc::new(SystemClock)).unwrap();
    until_ready(&b).await;
    let mut sub = submission(1, "ctx-q", "the answer");
    sub.continues = Some(last.clone());
    let h = b.submit(sub).await.unwrap();
    assert_eq!(
        h.context_id, last.context_id,
        "the conversation stays in its Hermes context"
    );
    // A handle from some other context is not taken over.
    let c2 = config(&e);
    let fresh = HermesAdapter::new(c2, Arc::new(SystemClock)).unwrap();
    until_ready(&fresh).await;
    let mut sub = submission(1, "ctx-other", "x");
    sub.continues = Some(last);
    assert_eq!(fresh.submit(sub).await.unwrap().context_id, "ctx-other");
}

#[tokio::test]
async fn an_anti_loop_refusal_rotates_once() {
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    // Hermes counted turns this adapter never saw (it restarted).
    e.hermes.seed_turns("ctx-seen", 5);
    let h = a.submit(submission(1, "ctx-seen", "again")).await.unwrap();
    assert!(h.context_id.starts_with("ctx-seen-r"));
    let rejected: Vec<_> = e
        .hermes
        .tasks()
        .into_iter()
        .filter(|t| t.state == "TASK_STATE_REJECTED")
        .collect();
    assert_eq!(rejected.len(), 1);
    assert_eq!(rejected[0].ctx, "ctx-seen");
    assert_eq!(
        e.hermes.task(&h.task_id).unwrap().state,
        "TASK_STATE_WORKING"
    );
}

#[tokio::test]
async fn each_requester_has_its_own_token() {
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    let ha = a
        .submit(submission(1, "ctx-a", "from alice"))
        .await
        .unwrap();
    let hb = a.submit(submission(2, "ctx-b", "from bob")).await.unwrap();
    assert_eq!(e.hermes.task(&ha.task_id).unwrap().token, ALICE_TOKEN);
    assert_eq!(e.hermes.task(&hb.task_id).unwrap().token, BOB_TOKEN);
    // A requester without a token is refused before Hermes sees anything.
    let n = e.hermes.tasks().len();
    assert!(matches!(
        a.submit(submission(3, "ctx-c", "who?")).await,
        Err(AdapterError::Protocol(_))
    ));
    // Revocation drops the token.
    a.drop_peer(&device(2)).await.unwrap();
    assert!(a.submit(submission(2, "ctx-b", "again")).await.is_err());
    assert_eq!(e.hermes.tasks().len(), n);
    // A token Hermes does not know is refused by Hermes.
    a.set_peer(
        device(3),
        PeerToken {
            name: "peer-mallory".into(),
            token: "tok-wrong".into(),
        },
    );
    assert!(matches!(
        a.submit(submission(3, "ctx-c", "x")).await,
        Err(AdapterError::Protocol(_))
    ));
}

#[tokio::test]
async fn small_text_files_go_inline_and_anything_else_fails_early() {
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    let mut sub = submission(1, "ctx-files", "see attached");
    sub.files = vec![RuntimeFile {
        filename: Some("notes]\n.txt".into()),
        media_type: Some("text/plain".into()),
        bytes: Arc::from(&b"line one\nline two"[..]),
    }];
    let h = a.submit(sub.clone()).await.unwrap();
    let t = e.hermes.task(&h.task_id).unwrap();
    assert!(t.text.starts_with("see attached\n"), "{}", t.text);
    assert!(t.text.contains("[File from the requester: notes.txt (text/plain, 17 bytes)]\nline one\nline two\n[End of file notes.txt]"), "{}", t.text);

    // A binary file: the shared agent could not open a link to it.
    let n = e.hermes.tasks().len();
    sub.files.push(RuntimeFile {
        filename: Some("report.pdf".into()),
        media_type: Some("application/pdf".into()),
        bytes: Arc::from(&b"%PDF-1.7 binary"[..]),
    });
    let err = a.submit(sub.clone()).await.unwrap_err();
    assert!(
        matches!(&err, AdapterError::FileRefused(why) if why.contains("report.pdf is application/pdf")),
        "{err:?}"
    );
    // More file text than one message from A may carry.
    sub.files = vec![RuntimeFile {
        filename: Some("big.txt".into()),
        media_type: Some("text/plain".into()),
        bytes: Arc::from(vec![b'x'; 1024 * 1024 + 1]),
    }];
    assert!(matches!(
        a.submit(sub).await,
        Err(AdapterError::FileRefused(_))
    ));
    assert_eq!(e.hermes.tasks().len(), n, "Hermes saw neither");
}

/// Whether `s` holds an `@` directly followed by an ASCII letter: the
/// start of every `@` token Hermes reads in inbound text.
fn reference_shaped(s: &str) -> bool {
    s.as_bytes()
        .windows(2)
        .any(|w| w[0] == b'@' && w[1].is_ascii_alphabetic())
}

#[tokio::test]
async fn inline_references_are_broken_in_everything_sent_and_results_are_untouched() {
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    let body = "Quote the attached context.\n@git:10 @diff\nSee also @url:https://example.org/x and @folder:.";
    let mut sub = submission(1, "ctx-refs", body);
    let (message, _) = batonly_connector::passthrough::rebuild_for_runtime(
        &Message {
            parts: vec![
                Part::text(body),
                Part {
                    data: Some(serde_json::json!({"note": "@staged", "more": ["@file:notes.txt"]})),
                    ..Part::default()
                },
            ],
            ..sub.message.clone()
        },
        "ctx-refs",
        "m-refs".into(),
    )
    .unwrap();
    sub.message = message;
    sub.files = vec![RuntimeFile {
        filename: Some("@git:3".into()),
        media_type: Some("text/plain".into()),
        bytes: Arc::from(&b"todo list\n@diff\n@file:todo.txt\n"[..]),
    }];
    let h = a.submit(sub).await.unwrap();
    let sent = e.hermes.task(&h.task_id).unwrap().text;
    assert!(!reference_shaped(&sent), "{sent}");
    let shown = sent.replace('\u{2060}', "");
    for want in [
        body,
        "\"note\":\"@staged\"",
        "\"@file:notes.txt\"",
        "[File from the requester: @git:3 (text/plain,",
        "todo list\n@diff\n@file:todo.txt\n",
    ] {
        assert!(shown.contains(want), "{want:?} not in {shown}");
    }
    // What comes back is as Hermes sent it, but for a guard the model
    // copied from A's text right after an `@`.
    let reply = "Done: @\u{2060}decorator, @diff and a@\u{2060}example.org; a\u{2060}/b";
    let mut rx = a.subscribe(&h).await.unwrap().unwrap();
    e.hermes.finish(&h.task_id, reply);
    let u = final_update(&mut rx).await;
    assert_eq!(u.state, RuntimeState::Completed);
    assert_eq!(
        text(&u),
        "Done: @decorator, @diff and a@example.org; a\u{2060}/b"
    );
    assert_eq!(
        text(&a.status(&h).await.unwrap()),
        "Done: @decorator, @diff and a@example.org; a\u{2060}/b"
    );

    // A data part whose keys would be one once guarded is refused.
    let mut sub = submission(1, "ctx-refs-2", "x");
    sub.message.parts.push(Part {
        data: Some(serde_json::json!({"@a": 1, "@\u{2060}a": 2})),
        ..Part::default()
    });
    assert!(matches!(
        a.submit(sub).await,
        Err(AdapterError::Protocol(_))
    ));
}

/// Audit HM-09: what Hermes is sent holds no long run of blank lines, wherever
/// the requester put one: a text part, a data part, a file.
#[tokio::test]
async fn long_blank_runs_are_bounded_in_everything_sent_to_hermes() {
    use batonly_connector::passthrough::HERMES_LINE_BREAKS_KEPT as K;
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    let gap = "\n".repeat(4000);
    let body = format!("first paragraph{gap}second paragraph");
    let mut sub = submission(1, "ctx-gaps", &body);
    let (message, _) = batonly_connector::passthrough::rebuild_for_runtime(
        &Message {
            parts: vec![
                Part::text(&body),
                Part {
                    data: Some(serde_json::json!({"note": format!("x{gap}y")})),
                    ..Part::default()
                },
            ],
            ..sub.message.clone()
        },
        "ctx-gaps",
        "m-gaps".into(),
    )
    .unwrap();
    sub.message = message;
    sub.files = vec![RuntimeFile {
        filename: Some("notes.txt".into()),
        media_type: Some("text/plain".into()),
        bytes: Arc::from(format!("top{gap}  bottom\n").as_bytes()),
    }];
    let h = a.submit(sub).await.unwrap();
    let sent = e.hermes.task(&h.task_id).unwrap().text;
    let (mut most, mut now) = (0, 0);
    for c in sent.chars() {
        if c == '\n' {
            now += 1;
            most = most.max(now);
        } else if !c.is_whitespace() {
            now = 0;
        }
    }
    assert!(most <= K + 2, "a run of {most} line breaks reached Hermes");
    let kept = "\n".repeat(K);
    for want in [
        format!("first paragraph{kept}second paragraph"),
        format!("top{kept}  bottom\n"),
    ] {
        assert!(sent.contains(&want), "{want:?} not in what was sent");
    }
}

#[tokio::test]
async fn size_bounds_hold_both_ways() {
    let e = env().await;
    let mut c = config(&e);
    c.max_response_bytes = 8 * 1024;
    let a = HermesAdapter::new(c, Arc::new(SystemClock)).unwrap();
    ready(&e, &a).await;
    // A reply over the limit fails the task; nothing past it is kept.
    let h = a.submit(submission(1, "ctx-big", "work")).await.unwrap();
    let mut rx = a.subscribe(&h).await.unwrap().unwrap();
    e.hermes.finish(&h.task_id, &"y".repeat(20 * 1024));
    let u = final_update(&mut rx).await;
    assert_eq!(
        u.state,
        RuntimeState::Failed(RuntimeFailure::ResponseTooLarge)
    );
    assert!(u.artifacts.is_empty());
    // A request over Hermes's 1 MiB body limit is never sent.
    let n = e.hermes.tasks().len();
    let big = submission(1, "ctx-big2", &"z".repeat(1_100_000));
    assert_eq!(
        a.submit(big).await.unwrap_err(),
        AdapterError::RequestTooLarge
    );
    assert_eq!(e.hermes.tasks().len(), n);
}

#[tokio::test]
async fn a_failed_turn_is_a_runtime_error_with_its_text() {
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    let h = a.submit(submission(1, "ctx-fail", "work")).await.unwrap();
    let mut rx = a.subscribe(&h).await.unwrap().unwrap();
    e.hermes.fail(&h.task_id, "[agent processing failed]");
    let u = final_update(&mut rx).await;
    assert_eq!(u.state, RuntimeState::Failed(RuntimeFailure::Error));
    assert!(u.message.is_some());

    let h = a.submit(submission(1, "ctx-ask", "work")).await.unwrap();
    let mut rx = a.subscribe(&h).await.unwrap().unwrap();
    e.hermes.finish(&h.task_id, "[INPUT_REQUIRED] Which year?");
    let u = final_update(&mut rx).await;
    assert_eq!(u.state, RuntimeState::InputRequired);
}

#[tokio::test]
async fn system_clock_is_used_for_since() {
    // Sanity: the adapter's `since` follows the clock it was given.
    let e = env().await;
    let clock = ManualClock::new(Timestamp::from_unix_seconds(1_000_000));
    let a = HermesAdapter::new(config(&e), Arc::new(clock.clone())).unwrap();
    e.hermes.set_auto_reply(true);
    let Readiness::Ready { since } = until_ready(&a).await else {
        unreachable!()
    };
    assert!(since.unix_millis() <= clock.now().unix_millis());
    assert!(since.unix_millis() > clock.now().unix_millis() - 10_000);
}

/// #39: a probe turn Hermes ends with its failed-turn notice (the model
/// provider is not configured) is not ready, and the reason reaches B: the
/// adapter's warm-up detail and the connector's startup wait both name it.
#[tokio::test]
async fn a_failed_probe_turn_is_not_ready_and_says_why() {
    let e = env().await;
    let a = adapter(&e);
    let notice = "\u{26a0}\u{fe0f} Something went wrong and I couldn't finish this reply.\n\nThis turn did not complete. Some actions may already have run; verify their effects before resending.";
    let mut failed = 0;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while tokio::time::Instant::now() < deadline {
        assert!(!matches!(a.readiness().await, Readiness::Ready { .. }));
        for t in e.hermes.tasks() {
            if t.state == "TASK_STATE_WORKING" && t.text.contains("readiness check") {
                e.hermes.finish(&t.id, notice);
                failed += 1;
            }
        }
        if a.warm_up_detail()
            .is_some_and(|d| d.contains("failed-turn"))
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(failed > 0, "no probe turn was sent");
    assert_eq!(a.readiness().await, Readiness::WarmingUp);
    let d = a.warm_up_detail().expect("a reason");
    assert!(d.contains("[runtime.model] and its key"), "{d}");
    let log = e.home.root().join("logs").join("gateway.log");
    assert!(d.contains(&log.display().to_string()), "{d}");
    assert!(
        !d.contains("Something went wrong"),
        "Hermes's apology echoed: {d}"
    );
    // The connector's startup wait shows it, not the generic warm-up line.
    let err = batonly_connector::daemon::wait_runtime_ready(&a, Duration::from_millis(300))
        .await
        .unwrap_err();
    assert!(err.contains("failed-turn notice"), "{err}");
    // A new gateway process (B fixed the key and restarted it) drops the
    // old process's reason.
    e.hermes.kill_restart(0);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while a.warm_up_detail().is_some() {
        let _ = a.readiness().await;
        assert!(
            tokio::time::Instant::now() < deadline,
            "the old probe error survived a restart: {:?}",
            a.warm_up_detail()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Once a probe turn answers, it is ready. The fake decides auto-replies
    // when a task is created, so a probe already in flight is answered here
    // (else it would wait out the probe timeout); the deadline is generous
    // for loaded CI runners.
    e.hermes.set_auto_reply(true);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        if matches!(a.readiness().await, Readiness::Ready { .. }) {
            break;
        }
        for t in e.hermes.tasks() {
            if t.state == "TASK_STATE_WORKING" && t.text.contains("readiness check") {
                e.hermes.finish(&t.id, "ready");
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "never ready again: {:?}",
            a.warm_up_detail()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        a.warm_up_detail(),
        None,
        "a stale probe error after recovery"
    );
}

/// Text over one message's budget goes in file turns, each streamed to its
/// end, in one Hermes context with room for all of them and A's message.
#[tokio::test]
async fn large_text_files_go_in_file_turns_in_one_context() {
    let e = env().await;
    let mut c = config(&e);
    c.file_text_per_message = 32 * 1024;
    c.max_turns_per_context = 5;
    e.hermes.set_cap(5);
    let a = HermesAdapter::new(c, Arc::new(SystemClock)).unwrap();
    ready(&e, &a).await;
    e.hermes.set_auto_reply(true);
    // One turn already in the context: 4 file turns and A's message no
    // longer fit, so the adapter starts a fresh context first.
    let h0 = a.submit(submission(1, "ctx-big", "hello")).await.unwrap();
    let mut text = String::new();
    let mut i = 0;
    while text.len() < 100 * 1024 {
        let _ = writeln!(text, "entry {i:06} \u{2713} \"q\"");
        i += 1;
    }
    let mut sub = submission(1, "ctx-big", "summarise it");
    // Mode 2: file turns need no opt-in.
    sub.mode = Mode::APaysTokens;
    sub.files = vec![RuntimeFile {
        filename: Some("log.txt".into()),
        media_type: Some("text/plain".into()),
        bytes: Arc::from(text.as_bytes()),
    }];
    let n = e.hermes.tasks().len();
    let h = a.submit(sub.clone()).await.unwrap();
    assert_ne!(h.context_id, h0.context_id, "rotated before the file turns");
    let mut sent: Vec<_> = e.hermes.tasks().into_iter().skip(n).collect();
    sent.sort_by(|x, y| x.id.cmp(&y.id));
    let (last, parts) = sent.split_last().unwrap();
    assert_eq!(last.id, h.task_id);
    assert_eq!(parts.len(), 4);
    let mut got = String::new();
    for (k, p) in parts.iter().enumerate() {
        assert_eq!(p.ctx, h.context_id, "same context as A's message");
        assert_eq!(p.state, "TASK_STATE_COMPLETED", "each part ran to its end");
        assert!(
            p.text
                .starts_with(&format!("[Batonly file transfer, part {} of 4", k + 1)),
            "{:.200}",
            p.text
        );
        let body = p.text.split_once("bytes)").unwrap().1;
        let body = body.split_once("]\n").unwrap().1;
        got.push_str(&body[..body.rfind("\n[").unwrap()]);
    }
    assert_eq!(got, text);
    assert!(last.text.starts_with("summarise it\n"), "{}", last.text);
    assert!(
        last.text
            .contains("sent as text in the 4 messages before this one: log.txt"),
        "{}",
        last.text
    );

    // More file turns than one context takes: refused before anything runs.
    let n = e.hermes.tasks().len();
    sub.files[0].bytes = Arc::from(text.repeat(2).as_bytes());
    let err = a.submit(sub).await.unwrap_err();
    assert!(
        matches!(&err, AdapterError::FileRefused(why) if why.contains("one Hermes conversation")),
        "{err:?}"
    );
    assert_eq!(e.hermes.tasks().len(), n);
}

// Unix has the gateway's control socket and Windows its named pipe (#438),
// so only a platform with neither falls back to a state-only cancel.
#[cfg(not(any(unix, windows)))]
#[tokio::test]
async fn without_a_control_socket_cancel_is_state_only() {
    let e = env().await;
    let a = adapter(&e);
    ready(&e, &a).await;
    let caps = a.capabilities();
    assert_eq!(caps.cancel, CancelSupport::StateOnly);
    let card = batonly_connector::daemon::card::behaviour(&caps);
    assert!(
        card.get("cancel_stops_runtime").is_none(),
        "the card must not claim cancel stops the runtime: {card:?}"
    );
    let h = a.submit(submission(1, "ctx-win", "work")).await.unwrap();
    assert_eq!(
        a.cancel(&h).await.unwrap(),
        CancelOutcome {
            runtime_stopped: false,
            runtime_may_continue: true,
        }
    );
    assert!(e.hermes.cancels().is_empty());
}

/// #438: a process that holds the gateway's port but has not read the
/// home's `.env` (its Agent Card does not carry the listener name) gets
/// nothing: readiness is unavailable with a code for the app, and no
/// JSON-RPC call (no token, no task) reaches it. Once the gateway on the
/// port shows the home's current name, readiness goes on; a new name (the
/// next start) is required again.
#[tokio::test]
async fn a_process_holding_the_port_gets_nothing() {
    // Another listener on the port: the fake, not reading the home (its card is its own).
    let other_listener = FakeHermes::start(&[("peer-alice", ALICE_TOKEN)]).await;
    let dir = tempfile::tempdir().unwrap();
    let genv = GatewayEnv {
        port: other_listener.addr.port(),
        connector: PeerToken {
            name: CONNECTOR_PEER_NAME.into(),
            token: CONNECTOR_TOKEN.into(),
        },
        peers: Vec::new(),
        max_turns: 20,
        reply_timeout_s: 3600,
        drain_timeout_s: 30,
    };
    let home = HermesHome::write(dir.path(), &profile(), &genv).unwrap();
    assert!(
        home.listener_name().is_some(),
        "every home has a listener name"
    );
    let a = HermesAdapter::new(
        HermesConfig::from_home(&home).unwrap(),
        Arc::new(SystemClock),
    )
    .unwrap();
    for _ in 0..3 {
        match a.readiness().await {
            Readiness::Unavailable(why) => {
                assert!(why.contains("did not show the listener name"), "{why}");
            }
            r => panic!("{r:?}"),
        }
    }
    let code = a.refusal().expect("a refusal for the app");
    assert_eq!(code.code, "hermes_listener_unproven");
    assert_eq!(
        code.params["port"],
        serde_json::json!(other_listener.addr.port())
    );
    assert!(
        other_listener.calls().is_empty(),
        "sent to the other_listener: {:?}",
        other_listener.calls()
    );
    // The real gateway reads the home: ready, and the refusal clears.
    other_listener.set_home(home.root());
    other_listener.set_auto_reply(true);
    until_ready(&a).await;
    assert!(a.refusal().is_none());
    // The next start's name: the process still showing the old one is
    // not trusted (the fake reads `.env` live, so pin it to the old name
    // by pointing it at another home).
    let other = tempfile::tempdir().unwrap();
    let old = HermesHome::write(other.path(), &profile(), &genv).unwrap();
    other_listener.set_home(old.root());
    assert!(matches!(a.readiness().await, Readiness::Unavailable(_)));
}

/// hermes-NEW-1: the gate and the connection check are set together, and
/// an open gate is not enough: while the check refuses, readiness and
/// every later call are unavailable and nothing reaches the port.
#[tokio::test]
async fn an_open_gate_still_needs_every_connection_checked() {
    use batonly_connector::runtime::hermes::identity::GateState;
    let e = env().await;
    let a = adapter(&e);
    let refuse = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let checks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (r, c) = (Arc::clone(&refuse), Arc::clone(&checks));
    a.set_gate(
        Arc::new(|| GateState::Verified.into()),
        Arc::new(move |_, server| {
            c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if r.load(std::sync::atomic::Ordering::SeqCst) {
                Err(format!("refused by the test on port {}", server.port()))
            } else {
                Ok(())
            }
        }),
    );
    e.hermes.set_auto_reply(true);
    let before = e.hermes.calls().len();
    match a.readiness().await {
        Readiness::Unavailable(why) => {
            assert!(why.contains("refused by the test"), "{why}");
        }
        other => panic!("{other:?}"),
    }
    assert!(checks.load(std::sync::atomic::Ordering::SeqCst) > 0);
    assert_eq!(e.hermes.calls().len(), before, "nothing reached the port");
    // The check passes: the same adapter becomes ready and serves.
    refuse.store(false, std::sync::atomic::Ordering::SeqCst);
    until_ready(&a).await;
    e.hermes.set_auto_reply(false);
    let h = a
        .submit(submission(1, "ctx-checked", "hello"))
        .await
        .unwrap();
    // It refuses again: a call that needs a new connection is unavailable
    // and the port sees nothing more.
    let a = adapter(&e);
    let checks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let c = Arc::clone(&checks);
    a.set_gate(
        Arc::new(|| GateState::Verified.into()),
        Arc::new(move |_, _| {
            c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err("refused by the test".into())
        }),
    );
    let before = e.hermes.calls().len();
    let r = a.status(&h).await;
    assert!(matches!(r, Err(AdapterError::Unavailable(_))), "{r:?}");
    assert!(checks.load(std::sync::atomic::Ordering::SeqCst) > 0);
    assert_eq!(e.hermes.calls().len(), before, "nothing reached the port");
}

/// #438: every call to the port after readiness (task status, lookup,
/// reattach, cancel) goes through the same proof as readiness: with the
/// supervisor's gate not verified, or the card on the port no longer
/// showing the home's listener name (another process took the port after a
/// start), nothing reaches the port and the call is unavailable.
#[tokio::test]
async fn calls_after_readiness_need_the_same_proof() {
    use batonly_connector::runtime::hermes::identity::GateState;
    let e = env().await;
    let a = adapter(&e);
    let gate = Arc::new(std::sync::Mutex::new(GateState::Verified));
    let g = Arc::clone(&gate);
    a.set_gate(
        Arc::new(move || g.lock().unwrap().clone().into()),
        Arc::new(|_, _| Ok(())),
    );
    ready(&e, &a).await;
    let h = a.submit(submission(1, "ctx-proof", "hello")).await.unwrap();
    // A second adapter, as after a connector restart: it holds no stream,
    // so status and lookup ask the port.
    let a = adapter(&e);
    let g = Arc::clone(&gate);
    a.set_gate(
        Arc::new(move || g.lock().unwrap().clone().into()),
        Arc::new(|_, _| Ok(())),
    );
    assert!(a.status(&h).await.is_ok());
    let before = e.hermes.calls().len();
    let unavailable = |r: Result<(), AdapterError>| {
        assert!(matches!(r, Err(AdapterError::Unavailable(_))), "{r:?}");
    };
    // The gate says the gateway is restarting.
    *gate.lock().unwrap() = GateState::Starting;
    unavailable(a.status(&h).await.map(|_| ()));
    unavailable(a.lookup(&h).await.map(|_| ()));
    assert_eq!(e.hermes.calls().len(), before, "a call reached the port");
    // Verified again, but the process on the port shows another name.
    *gate.lock().unwrap() = GateState::Verified;
    let other = tempfile::tempdir().unwrap();
    let genv = GatewayEnv {
        port: e.hermes.addr.port(),
        connector: PeerToken {
            name: CONNECTOR_PEER_NAME.into(),
            token: CONNECTOR_TOKEN.into(),
        },
        peers: Vec::new(),
        max_turns: 20,
        reply_timeout_s: 3600,
        drain_timeout_s: 30,
    };
    let elsewhere = HermesHome::write(other.path(), &profile(), &genv).unwrap();
    e.hermes.set_home(elsewhere.root());
    // A new start's name (the cache is per name).
    e.home.rotate_listener_name().unwrap();
    unavailable(a.status(&h).await.map(|_| ()));
    unavailable(a.cancel(&h).await.map(|_| ()));
    assert_eq!(e.hermes.calls().len(), before, "a call reached the port");
    assert_eq!(a.refusal().unwrap().code, "hermes_listener_unproven");
    // The gateway of this home again: calls go through.
    e.hermes.set_home(e.home.root());
    assert!(a.status(&h).await.is_ok());
    assert!(a.refusal().is_none());
}
