//! The Hermes copy router (12c PR 6a2 B4b), on the pool's fake gateway
//! starts and the fake runtime's adapter behind them (the rig of
//! [`super::adapter_tests`]): the start (registration, verify, skills), a
//! task's turn, the failures it hands the manager, and the bounds of tick and
//! shutdown. Each guard has a test that fails when the guard is removed (the
//! mutation table is on the PR). No test waits on a real-time margin: waits
//! are polls of an observable state with a backstop for a hang, and the
//! bounds run on paused time.

use super::super::copy_adapter::CopyFault;
use super::super::router::HermesCopyRouter;
use super::adapter_tests::{BACKSTOP, Rig, submission, tamper_config, tamper_soul};
use super::*;
use crate::daemon::{CopyExpect, CopyRouter, TurnGate};
use crate::instances::store::{FailureCode, InstanceRecord, InstanceState};
use crate::runtime::{Readiness, RuntimeState};

/// A rig and the router over its link.
struct Rr {
    rig: Rig,
    router: HermesCopyRouter,
}

impl Rr {
    fn new(settings: InstanceSettings) -> Self {
        Self::over(Rig::new(settings))
    }

    /// With the backstop as the bound of tick and shutdown: no test that is
    /// not about the bounds waits on a real-time margin.
    fn over(rig: Rig) -> Self {
        Self::bounded(rig, BACKSTOP, BACKSTOP)
    }

    fn bounded(rig: Rig, tick: Duration, shutdown: Duration) -> Self {
        let router = HermesCopyRouter::with_link(
            Arc::clone(&rig.f.rt),
            Arc::clone(&rig.link),
            tick,
            shutdown,
        );
        Self { rig, router }
    }

    /// The gate until it says go (a start is polled, never timed), then the
    /// turn started.
    async fn turn(&self, rec: &InstanceRecord, task: &str) {
        let deadline = std::time::Instant::now() + BACKSTOP;
        loop {
            match self.router.before_turn(rec, task).await {
                TurnGate::Go => break,
                TurnGate::Wait { .. } => {
                    assert!(std::time::Instant::now() < deadline, "the start hung");
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                TurnGate::Fail(why) => panic!("the turn can't run: {why}"),
            }
        }
        self.router.turn_started(rec, task).await.unwrap();
    }

    fn expect(rec: &InstanceRecord) -> CopyExpect {
        CopyExpect {
            record: rec.clone(),
            peer_present: rec.state == InstanceState::Ready,
        }
    }
}

// ---- The start ----

/// A connector start registers the profile of every copy that has a home,
/// whatever its state (a held copy that becomes ready later in the run must
/// serve), and verifies only the `ready` ones: a tampered held copy is not
/// reported, a tampered ready one is, alone.
#[tokio::test]
async fn start_registers_every_copy_and_verifies_only_ready_ones() {
    let rig = Rr::new(pool_settings(4));
    let good = rig.rig.copy(Payer::Provider, "c-good").await;
    let bad = rig.rig.copy(Payer::Requester, "c-bad").await;
    let mut held = rig.rig.copy(Payer::Provider, "c-held").await;
    held.state = InstanceState::Held;
    tamper_config(&rig.rig.f, &bad.instance_id);
    tamper_config(&rig.rig.f, &held.instance_id);
    // A new process: a fresh runtime over the same homes, an empty proxy.
    let mut f = rig.rig.f;
    f.rt = Arc::new(HermesInstances::new(
        f.rt.config().clone(),
        Arc::new(|_| {}),
    ));
    f.proxy.clear();
    let starts = Arc::new(Starts::default());
    starts.install(&f, Duration::ZERO);
    let rig = Rr::over(Rig::with_starts(f, starts));
    let report = rig
        .router
        .start(&[Rr::expect(&good), Rr::expect(&bad), Rr::expect(&held)])
        .await
        .unwrap();
    let failed: Vec<&InstanceId> = report.failed.iter().map(|(i, _)| i).collect();
    assert_eq!(failed, [&bad.instance_id], "only the ready, tampered copy");
    for c in [&good, &bad, &held] {
        assert!(
            rig.rig.f.proxy.get(&c.instance_id).is_some(),
            "a profile for every copy with a home"
        );
    }
    // Run again (a start that is tried again): no copy is refused as
    // registered twice.
    let again = rig
        .router
        .start(&[Rr::expect(&good), Rr::expect(&held)])
        .await
        .unwrap();
    assert!(again.failed.is_empty());
}

/// B1B-05: what the start checks of a copy is what `create` and `verify`
/// check, so the manager's retry of a copy the start failed passes the same
/// checks and then the start itself.
#[tokio::test]
async fn a_copy_the_start_failed_passes_after_create_and_verify() {
    let rig = Rr::new(pool_settings(4));
    let bad = rig.rig.copy(Payer::Provider, "c").await;
    let spec = spec(&rig.rig.f, &bad.instance_id, Payer::Provider, Vec::new());
    tamper_config(&rig.rig.f, &bad.instance_id);
    let report = rig.router.start(&[Rr::expect(&bad)]).await.unwrap();
    assert_eq!(report.failed.len(), 1);
    let rt = RuntimeRecord {
        instance_id: bad.instance_id.clone(),
        data: bad.runtime.clone().unwrap(),
    };
    rig.rig.f.rt.create(&spec).await.unwrap();
    rig.rig.f.rt.verify(&rt, &spec).await.unwrap();
    assert!(
        rig.router
            .start(&[Rr::expect(&bad)])
            .await
            .unwrap()
            .failed
            .is_empty(),
        "the retried copy serves"
    );
}

/// A skill B withdrew is taken out of the copy before it serves: the copy's
/// record says the new set, so its `SOUL.md` must say it too.
#[tokio::test]
async fn sync_skills_rewrites_the_copy_before_the_start_verifies_it() {
    let rig = Rr::new(pool_settings(4));
    let pin = approve_skill(
        &rig.rig.f.connector,
        "summarise",
        "Summarise in three lines.",
    );
    let mut rec = rig.rig.copy_with(Payer::Provider, "c", vec![pin]).await;
    // Today's approvals say none: the record is updated, the home is not.
    rec.skills = CarriedSkills::default();
    let report = rig.router.start(&[Rr::expect(&rec)]).await.unwrap();
    assert_eq!(report.failed.len(), 1, "the home still carries the skill");
    rig.router
        .sync_skills(&rec, &CarriedSkills::default())
        .await
        .unwrap();
    let report = rig.router.start(&[Rr::expect(&rec)]).await.unwrap();
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    let soul = std::fs::read_to_string(
        rig.rig
            .f
            .rt
            .home(&rec.instance_id)
            .unwrap()
            .root()
            .join("SOUL.md"),
    )
    .unwrap();
    assert!(!soul.contains("Summarise in three lines"));
    // A copy that was never built carries nothing and is no failure.
    let mut unbuilt = rec.clone();
    unbuilt.instance_id = InstanceId::mint();
    unbuilt.runtime = None;
    rig.router
        .sync_skills(&unbuilt, &CarriedSkills::default())
        .await
        .unwrap();
    assert!(
        rig.router
            .start(&[Rr::expect(&unbuilt)])
            .await
            .unwrap()
            .failed
            .is_empty()
    );
}

// ---- A task's turn ----

/// The same task prepared and started again and again (it stays `SUBMITTED`)
/// leaves one open task, and once it ends the gateway idle-stops: no
/// reservation or count is left behind (GAP-13).
#[tokio::test]
async fn a_task_prepared_ten_times_leaves_nothing_when_it_ends() {
    let mut s = pool_settings(4);
    s.hermes_idle_stop_s = 0;
    let rig = Rr::new(s);
    let rec = rig.rig.copy(Payer::Provider, "c").await;
    for _ in 0..10 {
        rig.turn(&rec, "t1").await;
        assert_eq!(rig.router.before_turn(&rec, "t1").await, TurnGate::Go);
    }
    assert_eq!(rig.rig.starts.starts(), 1);
    rig.router.turn_ended(&rec.instance_id, "t1", true).await;
    rig.router.tick().await;
    assert_eq!(rig.rig.starts.live(&rec.instance_id), 0, "idle-stopped");
}

/// A turn is given back once: a second end of the same task, or the end of
/// one that never started, takes nothing from another task's count.
#[tokio::test]
async fn an_end_given_twice_does_not_take_another_tasks_count() {
    let mut s = pool_settings(4);
    s.hermes_idle_stop_s = 0;
    let rig = Rr::new(s);
    let rec = rig.rig.copy(Payer::Provider, "c").await;
    rig.turn(&rec, "t1").await;
    rig.turn(&rec, "t2").await;
    rig.router.turn_ended(&rec.instance_id, "t1", false).await;
    rig.router.turn_ended(&rec.instance_id, "t1", false).await;
    rig.router
        .turn_ended(&rec.instance_id, "never", false)
        .await;
    rig.router.tick().await;
    assert_eq!(
        rig.rig.starts.live(&rec.instance_id),
        1,
        "t2 still runs: its gateway is not idle"
    );
    rig.router.turn_ended(&rec.instance_id, "t2", true).await;
    rig.router.tick().await;
    assert_eq!(rig.rig.starts.live(&rec.instance_id), 0);
}

/// A turn whose gateway is not running (a restart left none) does not
/// start, and leaves no turn behind.
#[tokio::test]
async fn a_turn_with_no_gateway_does_not_start() {
    let rig = Rr::new(pool_settings(4));
    let rec = rig.rig.copy(Payer::Provider, "c").await;
    assert!(rig.router.turn_started(&rec, "left-open").await.is_err());
    assert!(rig.router.adapter(&rec.instance_id).is_some());
    // Nothing of it to give back.
    rig.router
        .turn_ended(&rec.instance_id, "left-open", true)
        .await;
}

/// A start that waits says why; the wait ends when the gateway is up.
#[tokio::test]
async fn a_cold_copy_waits_for_its_gateway_then_goes() {
    let f = fx_with(pool_settings(4));
    let starts = Arc::new(Starts::default());
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    *starts.gate.lock().unwrap() = Some(Arc::clone(&gate));
    starts.install(&f, Duration::ZERO);
    let rig = Rr::over(Rig::with_starts(f, starts));
    let rec = rig.rig.copy(Payer::Provider, "c").await;
    assert_eq!(
        rig.router.before_turn(&rec, "t1").await,
        TurnGate::Wait {
            waiting_on: "runtime_starting",
            until: None
        }
    );
    gate.add_permits(1);
    rig.turn(&rec, "t1").await;
}

/// A copy whose gateway would not start fails with it: the task is refused,
/// the manager is told with the code and attempts, and a retry's verify
/// takes it out of the list again.
#[tokio::test]
async fn a_gateway_that_will_not_start_fails_the_copy() {
    let rig = Rr::new(pool_settings(4));
    rig.rig.f.rt.pool.set_fake_start(Arc::new(|_id, _home| {
        Box::pin(async { Err("boom".to_owned()) })
    }));
    let rec = rig.rig.copy(Payer::Provider, "c").await;
    let deadline = std::time::Instant::now() + BACKSTOP;
    let why = loop {
        match rig.router.before_turn(&rec, "t1").await {
            TurnGate::Fail(why) => break why,
            TurnGate::Wait { .. } => {
                assert!(std::time::Instant::now() < deadline, "hung");
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            TurnGate::Go => panic!("it must not go"),
        }
    };
    assert_eq!(why, "gateway_start_failed");
    let named = rig.router.pending_failures();
    assert_eq!(named.len(), 1);
    assert_eq!(named[0].0, rec.instance_id);
    let f = rig
        .router
        .failure_for(&rec.instance_id, &named[0].1)
        .unwrap();
    assert_eq!(f.code, FailureCode::GatewayStartFailed);
    assert!(f.params.contains_key("attempts") && f.params.contains_key("detail_code"));
    // The copy is not served meanwhile.
    assert!(matches!(
        rig.router.before_turn(&rec, "t2").await,
        TurnGate::Fail(_)
    ));
    // B's retry: verify gives the next task another chance, and the copy is
    // no longer named.
    let spec = spec(&rig.rig.f, &rec.instance_id, Payer::Provider, Vec::new());
    let rt = RuntimeRecord {
        instance_id: rec.instance_id.clone(),
        data: rec.runtime.clone().unwrap(),
    };
    rig.rig.f.rt.verify(&rt, &spec).await.unwrap();
    assert!(rig.router.pending_failures().is_empty());
}

/// A `SOUL.md` changed outside stops the copy at once (a turn is refused),
/// is named for the manager with its files, and is let go when the copy is
/// healthy again.
#[tokio::test]
async fn a_soul_changed_outside_stops_the_copy() {
    let rig = Rr::new(pool_settings(4));
    let rec = rig.rig.copy(Payer::Provider, "c").await;
    rig.turn(&rec, "t1").await;
    tamper_soul(&rig.rig.f, &rec.instance_id);
    assert!(matches!(
        rig.router.before_turn(&rec, "t2").await,
        TurnGate::Fail(_)
    ));
    let named = rig.router.pending_failures();
    assert_eq!(named.len(), 1);
    let f = rig
        .router
        .failure_for(&rec.instance_id, &named[0].1)
        .unwrap();
    assert_eq!(f.code, FailureCode::SkillsChangedOutside);
    assert_eq!(f.params["files"], serde_json::json!(["SOUL.md"]));
    // Still named until the manager has dealt with it.
    assert_eq!(rig.router.pending_failures().len(), 1);
    rig.router.failure_handled(&rec.instance_id);
    assert!(rig.router.pending_failures().is_empty());
    // Found again at the next turn, and let go once the copy is healthy
    // (a retry rewrote it) without the manager's say.
    let _ = rig.router.before_turn(&rec, "t3").await;
    assert_eq!(rig.router.pending_failures().len(), 1);
    let spec = spec(&rig.rig.f, &rec.instance_id, Payer::Provider, Vec::new());
    rig.rig.f.rt.create(&spec).await.unwrap();
    assert!(rig.router.pending_failures().is_empty());
}

// ---- The bounds (B1A-07), on paused time ----

/// The daemon's tick waits for the pool's housekeeping at most its bound
/// and never stacks a second beside one still running.
#[tokio::test(start_paused = true)]
async fn the_tick_is_bounded_and_not_stacked() {
    let mut s = pool_settings(4);
    s.hermes_idle_stop_s = 0;
    let f = fx_with(s);
    let starts = Arc::new(Starts::default());
    // A stop takes an hour: the tick that stops an idle gateway is slow.
    starts.install_with(&f, Duration::ZERO, Duration::from_secs(3600));
    let rig = Rr::bounded(
        Rig::with_starts(f, starts),
        Duration::from_secs(5),
        Duration::from_secs(5),
    );
    let idle = rig.rig.copy(Payer::Provider, "c1").await;
    let busy = rig.rig.copy(Payer::Provider, "c2").await;
    rig.turn(&idle, "t1").await;
    rig.turn(&busy, "t2").await;
    rig.router.turn_ended(&idle.instance_id, "t1", true).await;
    let t0 = tokio::time::Instant::now();
    rig.router.tick().await;
    let waited = t0.elapsed();
    assert!(
        waited >= Duration::from_secs(5) && waited < Duration::from_secs(600),
        "waited its bound, not the stop: {waited:?}"
    );
    // The second copy goes idle while the first tick is still stopping the
    // first: a second tick is not stacked beside it, so it is not stopped.
    rig.router.turn_ended(&busy.instance_id, "t2", true).await;
    let t1 = tokio::time::Instant::now();
    rig.router.tick().await;
    assert!(t1.elapsed() < Duration::from_secs(1), "returned at once");
    assert!(
        rig.rig.f.rt.gateway(&busy.instance_id).is_some(),
        "the second tick did not run beside the first"
    );
}

/// A shutdown refuses every start from its first moment, waits for the stops
/// at most its bound, and what it refused stays refused.
#[tokio::test(start_paused = true)]
async fn shutdown_is_bounded_and_refuses_starts_after_it() {
    let f = fx_with(pool_settings(4));
    let starts = Arc::new(Starts::default());
    starts.install_with(&f, Duration::ZERO, Duration::from_secs(3600));
    let rig = Rr::bounded(
        Rig::with_starts(f, starts),
        Duration::from_secs(5),
        Duration::from_secs(5),
    );
    let rec = rig.rig.copy(Payer::Provider, "c").await;
    rig.turn(&rec, "t1").await;
    let front = rig.router.front();
    assert!(matches!(front.readiness().await, Readiness::Ready { .. }));
    let t0 = tokio::time::Instant::now();
    rig.router.shutdown().await;
    let waited = t0.elapsed();
    assert!(
        waited >= Duration::from_secs(5) && waited < Duration::from_secs(600),
        "bounded: {waited:?}"
    );
    assert!(matches!(
        rig.router.before_turn(&rec, "t2").await,
        TurnGate::Fail(_)
    ));
    // Refused because of the shutdown, not because no gateway runs.
    assert!(
        rig.router
            .turn_started(&rec, "t2")
            .await
            .unwrap_err()
            .contains("no turn starts")
    );
    assert_eq!(
        rig.router.start(&[Rr::expect(&rec)]).await.unwrap_err(),
        "the Hermes copies' runtime was shut down"
    );
    assert!(rig.router.adapter(&rec.instance_id).is_none());
    assert!(matches!(front.readiness().await, Readiness::Unavailable(_)));
    let starts_before = rig.rig.starts.starts();
    let _ = rig.router.before_turn(&rec, "t3").await;
    assert_eq!(rig.rig.starts.starts(), starts_before, "no start after it");
}

/// A task runs through the router: its turn started (the gateway the pool
/// handed back is the one its adapter uses), a result delivered, the turn
/// given back.
#[tokio::test]
async fn a_task_runs_through_the_router() {
    let mut s = pool_settings(4);
    s.hermes_idle_stop_s = 0;
    let rig = Rr::new(s);
    let rec = rig.rig.copy(Payer::Provider, "c").await;
    let adapter = rig.router.adapter(&rec.instance_id).unwrap();
    // No turn yet: nothing is sent.
    assert!(adapter.submit(submission(&rec, "t1", "c")).await.is_err());
    rig.turn(&rec, "t1").await;
    let h = adapter.submit(submission(&rec, "t1", "c")).await.unwrap();
    let u = adapter.status(&h).await.unwrap();
    assert_eq!(u.state, RuntimeState::Completed);
    rig.router.turn_ended(&rec.instance_id, "t1", true).await;
    // Given back: its result is no longer answered.
    assert!(adapter.status(&h).await.is_err());
    rig.router.tick().await;
    assert_eq!(rig.rig.starts.live(&rec.instance_id), 0, "idle-stopped");
}

/// A `SOUL.md` that could not be read is recorded as its own case, not as
/// tampering.
#[tokio::test]
async fn an_unreadable_soul_is_recorded_as_such() {
    let rig = Rr::new(pool_settings(4));
    let rec = rig.rig.copy(Payer::Provider, "c").await;
    let record = rig
        .rig
        .f
        .rt
        .home(&rec.instance_id)
        .unwrap()
        .soul_record_path()
        .unwrap();
    std::fs::remove_file(&record).unwrap();
    std::fs::create_dir(&record).unwrap();
    assert!(matches!(
        rig.router.before_turn(&rec, "t1").await,
        TurnGate::Fail(_)
    ));
    let named = rig.router.pending_failures();
    assert_eq!(named.len(), 1);
    let f = rig
        .router
        .failure_for(&rec.instance_id, &named[0].1)
        .unwrap();
    assert_eq!(f.code, FailureCode::RuntimeVerifyFailed);
    assert_eq!(f.params["detail_code"], "soul_unreadable");
}

// ---- Pins for the guards the B4b review found unpinned ----

/// A memory probe whose first reading is held until the test lets it go.
struct Gated {
    reached: Arc<tokio::sync::Notify>,
    go: Arc<tokio::sync::Semaphore>,
    once: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl HostProbe for Gated {
    async fn available_memory_mb(&self) -> Option<u64> {
        if !self.once.swap(true, std::sync::atomic::Ordering::SeqCst) {
            self.reached.notify_one();
            self.go.acquire().await.unwrap().forget();
        }
        Some(1_000_000)
    }
    async fn gateway_rss_mb(&self, _home: &HermesHome, _pid: Option<u32>) -> Option<u64> {
        None
    }
}

/// A rig whose first start request is held at the pool's memory probe until
/// `go` gets a permit (`reached` is notified when it is held). Gateway stops
/// take `stop_takes`; the shutdown bound is `shutdown`.
fn gated_rig(
    stop_takes: Duration,
    shutdown: Duration,
) -> (Rr, Arc<tokio::sync::Notify>, Arc<tokio::sync::Semaphore>) {
    let mut f = fx_with(pool_settings(4));
    let (reached, go) = (
        Arc::new(tokio::sync::Notify::new()),
        Arc::new(tokio::sync::Semaphore::new(0)),
    );
    let mut cfg = f.rt.config().clone();
    cfg.probe = Arc::new(Gated {
        reached: Arc::clone(&reached),
        go: Arc::clone(&go),
        once: std::sync::atomic::AtomicBool::new(false),
    });
    f.rt = Arc::new(HermesInstances::new(cfg, Arc::new(|_| {})));
    let starts = Arc::new(Starts::default());
    starts.install_with(&f, Duration::ZERO, stop_takes);
    (
        Rr::bounded(Rig::with_starts(f, starts), BACKSTOP, shutdown),
        reached,
        go,
    )
}

/// R852-01: a `before_turn` that is inside the pool's start request when the
/// shutdown begins finishes it before the shutdown stops anything, so no
/// gateway outlives the shutdown (the router's lock; when its wait gives up,
/// the pool's closed flag, see the next tests).
#[tokio::test]
async fn a_shutdown_waits_for_a_start_in_flight_and_no_gateway_outlives_it() {
    let (rr, reached, go) = gated_rig(Duration::ZERO, BACKSTOP);
    let rec = rr.rig.copy(Payer::Provider, "c").await;
    let router = Arc::new(rr.router);
    let a = {
        let (router, rec) = (Arc::clone(&router), rec.clone());
        tokio::spawn(async move { router.before_turn(&rec, "t1").await })
    };
    // The turn is inside the pool's start request, held at the probe.
    reached.notified().await;
    let b = {
        let router = Arc::clone(&router);
        tokio::spawn(async move { router.shutdown().await })
    };
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    go.add_permits(1);
    tokio::time::timeout(BACKSTOP, a).await.unwrap().unwrap();
    tokio::time::timeout(BACKSTOP, b).await.unwrap().unwrap();
    assert_eq!(rr.rig.starts.live(&rec.instance_id), 0, "no live gateway");
    assert!(rr.rig.f.rt.gateway(&rec.instance_id).is_none());
}

/// R859-01: a start asked of the pool after the shutdown (a `before_turn`
/// queued behind it, past the router's own checks) starts nothing: the pool
/// is closed by the shutdown itself.
#[tokio::test]
async fn a_start_asked_after_the_shutdown_starts_nothing() {
    let rig = Rr::new(pool_settings(4));
    let rec = rig.rig.copy(Payer::Provider, "c").await;
    rig.router.shutdown().await;
    let before = rig.rig.starts.starts();
    // As a turn that slipped past the router's checks would ask.
    let got = rig.rig.f.rt.ensure_running(&rec.instance_id, "late").await;
    assert!(
        matches!(
            got,
            StartState::Unavailable {
                code: "shutting_down",
                ..
            }
        ),
        "{got:?}"
    );
    tokio::task::yield_now().await;
    assert_eq!(
        rig.rig.starts.starts(),
        before,
        "no start after the shutdown"
    );
    assert!(rig.rig.f.rt.gateway(&rec.instance_id).is_none());
}

/// R859-01 with R852-01's other half: a shutdown whose wait for the router's
/// lock times out goes on without that exclusion; the turn held inside the
/// pool's start request then finds the pool closed, and no gateway outlives
/// the shutdown.
#[tokio::test]
async fn a_shutdown_that_stops_waiting_for_a_start_still_leaves_no_gateway() {
    // A shutdown bound far shorter than the held start: its lock wait ends.
    let (rr, reached, go) = gated_rig(Duration::ZERO, Duration::from_millis(20));
    let rec = rr.rig.copy(Payer::Provider, "c").await;
    let router = Arc::new(rr.router);
    let a = {
        let (router, rec) = (Arc::clone(&router), rec.clone());
        tokio::spawn(async move { router.before_turn(&rec, "t1").await })
    };
    reached.notified().await;
    // The shutdown ends while the turn is still held.
    tokio::time::timeout(BACKSTOP, router.shutdown())
        .await
        .unwrap();
    go.add_permits(1);
    let gate = tokio::time::timeout(BACKSTOP, a).await.unwrap().unwrap();
    assert!(matches!(gate, TurnGate::Fail(_)), "{gate:?}");
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert_eq!(rr.rig.starts.live(&rec.instance_id), 0, "no live gateway");
    assert!(rr.rig.f.rt.gateway(&rec.instance_id).is_none());
}

/// B5b K1 (kimi3): a start in flight when the pool closes (the close
/// alone, before any stop has moved the copy's epoch on) publishes nothing:
/// the gateway it made is stopped, not handed out.
#[tokio::test]
async fn a_start_that_ends_after_the_pool_closed_publishes_nothing() {
    let rig = Rr::new(pool_settings(4));
    let rec = rig.rig.copy(Payer::Provider, "c").await;
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    *rig.rig.starts.gate.lock().unwrap() = Some(Arc::clone(&gate));
    let _ = rig.rig.f.rt.ensure_running(&rec.instance_id, "t1").await;
    let deadline = std::time::Instant::now() + BACKSTOP;
    while rig.rig.starts.starts() == 0 {
        assert!(std::time::Instant::now() < deadline, "no start");
        tokio::task::yield_now().await;
    }
    rig.rig.f.rt.pool.close();
    gate.add_permits(1);
    while rig.rig.starts.live(&rec.instance_id) != 0
        && rig.rig.f.rt.gateway(&rec.instance_id).is_none()
    {
        assert!(std::time::Instant::now() < deadline, "the start hung");
        tokio::task::yield_now().await;
    }
    assert!(
        rig.rig.f.rt.gateway(&rec.instance_id).is_none(),
        "published after the close"
    );
    assert_eq!(rig.rig.starts.live(&rec.instance_id), 0, "no live gateway");
    assert_eq!(rig.rig.starts.starts(), 1);
}

/// B5b K1 (kimi3): a start try that fails after the pool closed is not
/// followed by another try on another port.
#[tokio::test]
async fn a_start_that_fails_after_the_pool_closed_is_not_tried_again() {
    let rig = Rr::new(pool_settings(4));
    let rec = rig.rig.copy(Payer::Provider, "c").await;
    let tries = Arc::new(std::sync::atomic::AtomicU32::new(0));
    // Tries that have failed (their error is about to reach the pool).
    let failed = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let (t, d, g) = (Arc::clone(&tries), Arc::clone(&failed), Arc::clone(&gate));
    rig.rig
        .f
        .rt
        .pool
        .set_fake_start(Arc::new(move |_id, _home| {
            let (t, d, g) = (Arc::clone(&t), Arc::clone(&d), Arc::clone(&g));
            Box::pin(async move {
                t.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                g.acquire().await.unwrap().forget();
                d.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Err("boom".to_owned())
            })
        }));
    let _ = rig.rig.f.rt.ensure_running(&rec.instance_id, "t1").await;
    let deadline = std::time::Instant::now() + BACKSTOP;
    while tries.load(std::sync::atomic::Ordering::SeqCst) == 0 {
        assert!(std::time::Instant::now() < deadline, "no start");
        tokio::task::yield_now().await;
    }
    rig.rig.f.rt.pool.close();
    // Room for every try the settings allow.
    gate.add_permits(10);
    // The first try has failed (polled, with the backstop for a hang); the
    // pool's answer to it, a next try or none, follows within a few polls,
    // and a next try would count at once (its permit is there).
    while failed.load(std::sync::atomic::Ordering::SeqCst) == 0 {
        assert!(std::time::Instant::now() < deadline, "the first try hung");
        tokio::task::yield_now().await;
    }
    for _ in 0..200 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        tries.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "tried again after the close"
    );
    assert!(rig.rig.f.rt.gateway(&rec.instance_id).is_none());
}

/// R852-06: the shutdown's wait for a start in flight and its stops share
/// one bound: with a start held past the bound and a gateway whose stop
/// takes an hour, it returns after one bound, not two.
#[tokio::test(start_paused = true)]
async fn the_shutdown_takes_one_bound_in_all() {
    let bound = Duration::from_secs(5);
    let (rr, reached, go) = gated_rig(Duration::from_secs(3600), bound);
    let held = rr.rig.copy(Payer::Provider, "c1").await;
    let running = rr.rig.copy(Payer::Provider, "c2").await;
    let rr = Arc::new(rr);
    // The first start request is held: c1's turn holds the router's lock.
    let a = {
        let (rr, rec) = (Arc::clone(&rr), held.clone());
        tokio::spawn(async move { rr.router.before_turn(&rec, "t1").await })
    };
    reached.notified().await;
    // c2's gateway runs (its turn shares the lock), and its stop takes an
    // hour.
    rr.turn(&running, "t2").await;
    let t0 = tokio::time::Instant::now();
    rr.router.shutdown().await;
    let waited = t0.elapsed();
    assert!(
        waited >= bound && waited < bound + Duration::from_secs(1),
        "one bound, not two: {waited:?}"
    );
    // No time was left for the stops, yet they began (in the background):
    // the running gateway is no longer handed out.
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert!(
        rr.rig.f.rt.gateway(&running.instance_id).is_none(),
        "its stop began"
    );
    go.add_permits(1);
    let gate = tokio::time::timeout(BACKSTOP, a).await.unwrap().unwrap();
    assert!(matches!(gate, TurnGate::Fail(_)), "{gate:?}");
}

/// R852-03: a failed start's mark outlives a lifecycle stop (a token change
/// or a skills sync between the failed start and the daemon's tick): the
/// copy is still named, and only a passing verify clears it.
#[tokio::test]
async fn a_failed_starts_mark_outlives_a_lifecycle_stop() {
    let rig = Rr::new(pool_settings(4));
    let rec = rig.rig.copy(Payer::Provider, "c").await;
    fail_the_start(&rig, &rec).await;
    rig.rig
        .f
        .rt
        .pool
        .stop(&rec.instance_id, pool::GatewayCause::Lifecycle)
        .await;
    assert!(rig.rig.f.rt.start_failure(&rec.instance_id).is_some());
    let named = rig.router.pending_failures();
    assert_eq!(named.len(), 1, "still named after the stop");
    assert!(matches!(
        rig.router.before_turn(&rec, "t2").await,
        TurnGate::Fail(_)
    ));
}

/// The gate until it fails `gateway_start_failed` (every start errs).
async fn fail_the_start(rig: &Rr, rec: &InstanceRecord) {
    rig.rig.f.rt.pool.set_fake_start(Arc::new(|_id, _home| {
        Box::pin(async { Err("boom".to_owned()) })
    }));
    let deadline = std::time::Instant::now() + BACKSTOP;
    loop {
        match rig.router.before_turn(rec, "t1").await {
            TurnGate::Fail(why) => {
                assert_eq!(why, "gateway_start_failed");
                return;
            }
            TurnGate::Wait { .. } => {
                assert!(std::time::Instant::now() < deadline, "hung");
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            TurnGate::Go => panic!("it must not go"),
        }
    }
}

/// R852-02: the start stops a gateway an earlier connector left on a copy's
/// home: a spawn record that cannot be read leaves it unproven, and that copy
/// is reported failed (the start's only such stop).
#[cfg(unix)]
#[tokio::test]
async fn the_start_reports_a_copy_whose_leftover_gateway_cannot_be_stopped() {
    let rig = Rr::new(pool_settings(4));
    let good = rig.rig.copy(Payer::Provider, "c1").await;
    let left = rig.rig.copy(Payer::Provider, "c2").await;
    let home = rig.rig.f.rt.home(&left.instance_id).unwrap();
    std::fs::write(home.spawn_record_path(), "{not json").unwrap();
    let report = rig
        .router
        .start(&[Rr::expect(&good), Rr::expect(&left)])
        .await
        .unwrap();
    let failed: Vec<&InstanceId> = report.failed.iter().map(|(i, _)| i).collect();
    assert_eq!(failed, [&left.instance_id]);
}

/// R852-04: a mark that is no longer true goes at the next start that takes
/// the copy in.
#[tokio::test]
async fn a_passing_start_clears_a_copys_mark() {
    let rig = Rr::new(pool_settings(4));
    let rec = rig.rig.copy(Payer::Provider, "c").await;
    rig.rig
        .link
        .set_fault(&rec.instance_id, CopyFault::SoulChanged);
    let report = rig.router.start(&[Rr::expect(&rec)]).await.unwrap();
    assert!(report.failed.is_empty());
    assert!(rig.rig.link.fault(&rec.instance_id).is_none());
}

/// R852-03: the failure is recorded as it was named, from one read: a copy
/// not named has nothing to record, and a cause that goes between the name
/// and the failure does not change what the name said (the copy is let go
/// at the next look).
#[tokio::test]
async fn a_failure_is_recorded_as_it_was_named() {
    let rig = Rr::new(pool_settings(4));
    let rec = rig.rig.copy(Payer::Provider, "c").await;
    assert!(
        rig.router
            .failure_for(&rec.instance_id, "gateway")
            .is_none(),
        "not named: nothing to record"
    );
    fail_the_start(&rig, &rec).await;
    let named = rig.router.pending_failures();
    assert_eq!(named.len(), 1);
    // The cause goes after the name (a retry's verify, and the start that
    // clears the copy's mark).
    rig.rig.f.rt.clear_failure(&rec.instance_id);
    rig.rig.link.clear_fault(&rec.instance_id);
    let f = rig
        .router
        .failure_for(&rec.instance_id, &named[0].1)
        .unwrap();
    assert_eq!(f.code, FailureCode::GatewayStartFailed);
    assert!(
        rig.router.pending_failures().is_empty(),
        "let go at the next look"
    );
}

/// R852-06: a gateway the pool hands back that is not this copy's is never
/// kept: the turn is refused and given back.
#[tokio::test]
async fn a_gateway_that_is_not_this_copys_is_not_taken() {
    let mut s = pool_settings(4);
    s.hermes_idle_stop_s = 0;
    let rig = Rr::new(s);
    let a = rig.rig.copy(Payer::Provider, "c1").await;
    let b = rig.rig.copy(Payer::Provider, "c2").await;
    let other = rig.rig.f.rt.home(&b.instance_id).unwrap();
    // A pool that starts copy a's gateway on copy b's home.
    rig.rig
        .f
        .rt
        .pool
        .set_fake_start(Arc::new(move |_id, _home| {
            let home = other.clone();
            Box::pin(async move {
                Ok(pool::InstanceGateway::fake(
                    home,
                    1,
                    Duration::ZERO,
                    Arc::new(|| {}),
                ))
            })
        }));
    let deadline = std::time::Instant::now() + BACKSTOP;
    while !matches!(rig.router.before_turn(&a, "t1").await, TurnGate::Go) {
        assert!(std::time::Instant::now() < deadline, "hung");
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let e = rig.router.turn_started(&a, "t1").await.unwrap_err();
    assert!(e.contains("not this copy's"), "{e}");
    assert!(rig.rig.link.turn("t1").is_none(), "nothing kept");
    // Given back: with no open task the gateway idle-stops.
    rig.router.tick().await;
    assert!(rig.rig.f.rt.gateway(&a.instance_id).is_none());
}

// ---- HM-07 in the pool (instances.md 7.2) ----

/// The tick sweeps a stopped copy's home of records nothing wrote for longer
/// than the retention period, and only once a day: a store planted old again
/// the same day stays until the next day's sweep. (The sweep of one home is
/// tested in `profile.rs`; this is the pool's call of it.)
#[tokio::test]
async fn the_tick_sweeps_a_stopped_copys_home_of_old_records_once_a_day() {
    let rig = Rr::new(pool_settings(4));
    let rec = rig.rig.copy(Payer::Provider, "c").await;
    let home = HermesHome::instance_at(
        &rig.rig.f.rt.config().connector_dir,
        rec.instance_id.as_str(),
    )
    .unwrap();
    let root = home.root().to_path_buf();
    let store = ["state.db", "state.db-wal"];
    let plant_old = || {
        let old = std::time::SystemTime::now()
            - crate::runtime::hermes::profile::HERMES_CONTENT_RETENTION
            - Duration::from_secs(3600);
        for f in store {
            let p = root.join(f);
            std::fs::write(&p, b"x").unwrap();
            std::fs::File::options()
                .write(true)
                .open(&p)
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
    };
    let there = || store.iter().all(|f| root.join(f).exists());
    plant_old();
    rig.rig.f.rt.tick().await;
    assert!(!there(), "the first tick sweeps the stopped copy's home");
    plant_old();
    rig.rig.f.rt.tick().await;
    assert!(there(), "a second tick the same day does not sweep again");
}

// ---- The host guards: memory_low and rss_restart (instances.md 7.2) ----

/// A probe that reads the numbers the test sets.
struct SetProbe {
    mem: Arc<std::sync::atomic::AtomicU64>,
    rss: Arc<std::sync::atomic::AtomicU64>,
}

#[async_trait::async_trait]
impl HostProbe for SetProbe {
    async fn available_memory_mb(&self) -> Option<u64> {
        Some(self.mem.load(std::sync::atomic::Ordering::SeqCst))
    }
    async fn gateway_rss_mb(&self, _home: &HermesHome, _pid: Option<u32>) -> Option<u64> {
        Some(self.rss.load(std::sync::atomic::Ordering::SeqCst))
    }
}

/// A rig over a probe the test sets, and the warnings the pool shows as
/// `(code, shown)` in order (`true`: appeared, `false`: cleared).
#[allow(clippy::type_complexity)]
fn probed_rig(
    settings: InstanceSettings,
    mem: u64,
    rss: u64,
) -> (
    Rr,
    Arc<std::sync::atomic::AtomicU64>,
    Arc<std::sync::atomic::AtomicU64>,
    Arc<std::sync::Mutex<Vec<(&'static str, bool)>>>,
) {
    let mut f = fx_with(settings);
    let mem = Arc::new(std::sync::atomic::AtomicU64::new(mem));
    let rss = Arc::new(std::sync::atomic::AtomicU64::new(rss));
    let seen: Arc<std::sync::Mutex<Vec<(&'static str, bool)>>> = Arc::default();
    let mut cfg = f.rt.config().clone();
    cfg.probe = Arc::new(SetProbe {
        mem: Arc::clone(&mem),
        rss: Arc::clone(&rss),
    });
    let sink = Arc::clone(&seen);
    f.rt = Arc::new(HermesInstances::new(
        cfg,
        Arc::new(move |e| match e {
            PoolEvent::Warning { code, .. } => sink.lock().unwrap().push((code, true)),
            PoolEvent::WarningCleared { code } => sink.lock().unwrap().push((code, false)),
            PoolEvent::ProcessChanged { .. } => {}
        }),
    ));
    let starts = Arc::new(Starts::default());
    starts.install(&f, Duration::ZERO);
    (Rr::over(Rig::with_starts(f, starts)), mem, rss, seen)
}

/// Free memory under `hermes_min_free_memory_mb` holds a cold copy's start
/// (nothing starts, the task waits) and shows `memory_low` once; when the
/// memory is back the start goes ahead and the warning clears once.
#[tokio::test]
async fn memory_below_the_minimum_holds_a_cold_start_and_shows_memory_low_until_it_recovers() {
    let mut s = pool_settings(4);
    s.hermes_min_free_memory_mb = 1000;
    let (rig, mem, _rss, seen) = probed_rig(s, 10, 0);
    let rec = rig.rig.copy(Payer::Provider, "c").await;
    for _ in 0..3 {
        assert!(matches!(
            rig.router.before_turn(&rec, "t1").await,
            TurnGate::Wait { .. }
        ));
    }
    assert_eq!(rig.rig.starts.live(&rec.instance_id), 0, "nothing started");
    // Shown once, not once per call (a held start may show other warnings
    // too, such as `gateways_busy`).
    let shown = |code: &str, on: bool| {
        seen.lock()
            .unwrap()
            .iter()
            .filter(|e| **e == (code, on))
            .count()
    };
    assert_eq!(shown("memory_low", true), 1);
    assert_eq!(shown("memory_low", false), 0);
    mem.store(5000, std::sync::atomic::Ordering::SeqCst);
    rig.turn(&rec, "t1").await;
    assert_eq!(rig.rig.starts.live(&rec.instance_id), 1, "it started");
    assert_eq!(shown("memory_low", true), 1);
    assert_eq!(shown("memory_low", false), 1, "cleared once");
}

/// A gateway over `hermes_max_rss_mb` is stopped when its task ends and
/// shows `rss_restart`; the next task starts it fresh.
#[tokio::test]
async fn a_gateway_over_the_rss_limit_is_stopped_when_its_task_ends_and_the_next_task_starts_it_fresh()
 {
    let mut s = pool_settings(4);
    s.hermes_max_rss_mb = 100;
    let (rig, _mem, rss, seen) = probed_rig(s, 100_000, 5000);
    let rec = rig.rig.copy(Payer::Provider, "c").await;
    rig.turn(&rec, "t1").await;
    assert_eq!(rig.rig.starts.live(&rec.instance_id), 1, "it is running");
    rig.rig.f.rt.task_ended(&rec.instance_id).await;
    assert_eq!(rig.rig.starts.live(&rec.instance_id), 0, "stopped at idle");
    assert!(
        seen.lock().unwrap().contains(&("rss_restart", true)),
        "{:?}",
        seen.lock().unwrap()
    );
    rss.store(10, std::sync::atomic::Ordering::SeqCst);
    rig.turn(&rec, "t2").await;
    assert_eq!(rig.rig.starts.live(&rec.instance_id), 1, "started fresh");
}
