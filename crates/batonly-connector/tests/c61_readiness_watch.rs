//! C61 (#1462): while sharing runs and no card comes, the orchestrator's
//! tick asks the runtime's readiness at least once per
//! `Config::readiness_watch`, so a lockdown refusal (a switch such as
//! OpenClaw memory dreaming turned back on by hand) reaches the status
//! without waiting for a card, and the end of it does too. One ask at a
//! time; none at all when the watch is off. The refusal's cause code is
//! what `status.get` carries to the app (`runtime::refusal_cause`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use batonly_connector::blob::MemoryBlobStore;
use batonly_connector::clock::ManualClock;
use batonly_connector::lockdown;
use batonly_connector::orchestrator::{
    AskRequester, Config, Deps, NoProxy, Orchestrator, READINESS_WATCH_EVERY,
};
use batonly_connector::outbox::MemoryOutbox;
use batonly_connector::runtime::fake::{FakeAdapter, openclaw_like};
use batonly_connector::runtime::{
    CAUSE_CONFIG_CHANGED, CAUSE_ENTRY_CHANGED, CAUSE_RELEASE_UNREVIEWED, CAUSE_SETTING_ON,
    LOCKDOWN_PREFIX, Readiness, refusal_cause,
};
use batonly_connector::store::TaskStore;
use serde_json::json;

struct Watched {
    orch: Orchestrator,
    fake: FakeAdapter,
    seen: Arc<Mutex<Vec<Readiness>>>,
    _dir: tempfile::TempDir,
}

fn watched(every: Option<Duration>) -> Watched {
    let dir = tempfile::tempdir().unwrap();
    let clock = ManualClock::new(batonly_core::types::Timestamp::from_unix_seconds(
        1_800_000_000,
    ));
    let fake = FakeAdapter::new(openclaw_like(), Arc::new(clock.clone()));
    let config = Config {
        readiness_watch: every,
        ..Config::default()
    };
    let orch = Orchestrator::new(Deps {
        store: TaskStore::open(&dir.path().join("tasks.db")).unwrap(),
        adapter: Arc::new(fake.clone()),
        outbox: Arc::new(MemoryOutbox::new()),
        blobs: Arc::new(MemoryBlobStore::new()),
        proxy: Arc::new(NoProxy),
        hook: Arc::new(AskRequester),
        clock: Arc::new(clock),
        offers: HashMap::new(),
        config,
        unverified: Arc::new(|_: &batonly_core::types::DeviceId| false),
    });
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s = Arc::clone(&seen);
    orch.set_readiness_observer(Arc::new(move |r: &Readiness| {
        s.lock().unwrap().push(r.clone());
    }));
    Watched {
        orch,
        fake,
        seen,
        _dir: dir,
    }
}

/// Let the watch's background ask run.
async fn settle() {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
}

fn dreaming_on() -> String {
    lockdown::openclaw_dreaming_problem(&json!({
        "plugins": {"entries": {"memory-core": {"config": {"dreaming": {"enabled": true}}}}}
    }))
    .expect("dreaming on is refused")
}

fn last(w: &Watched) -> Option<Readiness> {
    w.seen.lock().unwrap().last().cloned()
}

#[tokio::test(start_paused = true)]
async fn a_switch_turned_on_with_no_card_pauses_within_the_interval_and_resumes() {
    let w = watched(Some(READINESS_WATCH_EVERY));
    assert_eq!(READINESS_WATCH_EVERY, Duration::from_secs(60));
    // Sharing runs: the first tick asks (nothing was asked yet).
    w.orch.tick().await.unwrap();
    settle().await;
    assert!(matches!(last(&w), Some(Readiness::Ready { .. })));
    assert_eq!(w.fake.readiness_calls(), 1);

    // B turns dreaming on by hand; no card comes.
    w.fake.set_refused(Some(&dreaming_on()));
    tokio::time::advance(Duration::from_secs(30)).await;
    w.orch.tick().await.unwrap();
    settle().await;
    assert_eq!(
        w.fake.readiness_calls(),
        1,
        "not asked again before the interval"
    );
    tokio::time::advance(Duration::from_secs(30)).await;
    w.orch.tick().await.unwrap();
    settle().await;
    assert_eq!(w.fake.readiness_calls(), 2);
    let Some(Readiness::Unavailable(why)) = last(&w) else {
        panic!("the refusal reaches the status: {:?}", last(&w));
    };
    assert!(why.starts_with(LOCKDOWN_PREFIX), "{why}");
    assert_eq!(refusal_cause(&why), Some(CAUSE_SETTING_ON));

    // Turned off again: the next ask passes, and sharing goes on.
    w.fake.set_refused(None);
    tokio::time::advance(READINESS_WATCH_EVERY).await;
    w.orch.tick().await.unwrap();
    settle().await;
    assert_eq!(w.fake.readiness_calls(), 3);
    assert!(matches!(last(&w), Some(Readiness::Ready { .. })));
}

#[tokio::test(start_paused = true)]
async fn asks_never_pile_up_within_the_interval() {
    let w = watched(Some(READINESS_WATCH_EVERY));
    // Two ticks before the first ask could run: one ask only.
    w.orch.tick().await.unwrap();
    w.orch.tick().await.unwrap();
    settle().await;
    assert_eq!(w.fake.readiness_calls(), 1);
    // Many ticks within the interval: none.
    for _ in 0..30 {
        tokio::time::advance(Duration::from_secs(1)).await;
        w.orch.tick().await.unwrap();
    }
    settle().await;
    assert_eq!(w.fake.readiness_calls(), 1);
}

#[tokio::test(start_paused = true)]
async fn the_watch_off_asks_nothing() {
    let w = watched(None);
    for _ in 0..3 {
        w.orch.tick().await.unwrap();
        tokio::time::advance(Duration::from_secs(120)).await;
    }
    settle().await;
    assert_eq!(w.fake.readiness_calls(), 0);
    assert!(w.seen.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn another_lockdown_refusal_is_watched_with_its_own_cause() {
    let w = watched(Some(READINESS_WATCH_EVERY));
    w.fake.set_refused(Some(
        "openclaw_version_unreviewed (version=\"2099.1.1\"): not reviewed",
    ));
    w.orch.tick().await.unwrap();
    settle().await;
    let Some(Readiness::Unavailable(why)) = last(&w) else {
        panic!("refused: {:?}", last(&w));
    };
    assert_eq!(refusal_cause(&why), Some(CAUSE_RELEASE_UNREVIEWED));
    // A runtime that is only down is not a lockdown refusal: no cause.
    w.fake.set_refused(None);
    w.fake.set_unavailable(true);
    tokio::time::advance(READINESS_WATCH_EVERY).await;
    w.orch.tick().await.unwrap();
    settle().await;
    let Some(Readiness::Unavailable(why)) = last(&w) else {
        panic!("down: {:?}", last(&w));
    };
    assert_eq!(refusal_cause(&why), None);
}

#[test]
fn refusal_causes_from_the_lockdowns_own_texts() {
    let lock = |p: &str| format!("{LOCKDOWN_PREFIX}{p}");
    // File check and live check of the three switches.
    assert_eq!(refusal_cause(&lock(&dreaming_on())), Some(CAUSE_SETTING_ON));
    let live = lockdown::openclaw_live_dreaming_problem(&json!({
        "plugins": {"entries": {"memory-core": {"config": {"dreaming": {"enabled": true}}}}}
    }))
    .unwrap();
    assert_eq!(
        refusal_cause(&lock(&format!("(live) {live}"))),
        Some(CAUSE_SETTING_ON)
    );
    let research = lockdown::openclaw_dreaming_problem(&json!({
        "plugins": {"entries": {
            "memory-core": {"config": {"dreaming": {"enabled": false}}},
            "deep-research": {"enabled": true}
        }}
    }))
    .unwrap();
    assert_eq!(refusal_cause(&lock(&research)), Some(CAUSE_SETTING_ON));
    let hook = lockdown::openclaw_hooks_problem(&json!({}), true).unwrap();
    assert_eq!(refusal_cause(&lock(&hook)), Some(CAUSE_SETTING_ON));
    // A release.
    // A newer OpenClaw (an update) is the release cause; an older or
    // unreadable one, or Hermes, is not (its step would be wrong).
    for (why, cause) in [
        (
            "openclaw_version_refused (version=2026.12.1, first_refused=2026.11.13): why",
            CAUSE_RELEASE_UNREVIEWED,
        ),
        (
            "openclaw_version_unreviewed (version=2026.11.9, min=2026.3.1, max=2026.11.3): why",
            CAUSE_RELEASE_UNREVIEWED,
        ),
        (
            "openclaw_version_unreviewed (version=2026.1.1, min=2026.3.1, max=2026.11.3): why",
            CAUSE_CONFIG_CHANGED,
        ),
        (
            "openclaw_version_unknown (version=\"x\"): why",
            CAUSE_CONFIG_CHANGED,
        ),
        (
            "hermes_version_unreviewed (version=9.9.9): why",
            CAUSE_CONFIG_CHANGED,
        ),
    ] {
        assert_eq!(refusal_cause(&lock(why)), Some(cause), "{why}");
    }
    // Another plugin whose name starts like a switch is not the switch.
    assert_eq!(
        refusal_cause(&lock(
            "plugins.entries.deep-research-pro not allowed: with a shared agent, plugins must be exactly ..."
        )),
        Some(CAUSE_CONFIG_CHANGED)
    );
    // The shared agent's entry, file and live.
    assert_eq!(
        refusal_cause(&lock(
            "OpenClaw config does not match the template: agents.entries.shared is not exactly the template (tools)"
        )),
        Some(CAUSE_ENTRY_CHANGED)
    );
    assert_eq!(
        refusal_cause(&lock(
            "(live) the gateway runs agents.entries.shared other than the template (model)"
        )),
        Some(CAUSE_ENTRY_CHANGED)
    );
    // Anything else the lockdown refuses.
    assert_eq!(
        refusal_cause(&lock(
            "the gateway runs channels.a2a other than the template"
        )),
        Some(CAUSE_CONFIG_CHANGED)
    );
    // Not a lockdown refusal.
    assert_eq!(refusal_cause("OpenClaw gateway not reachable"), None);
}
