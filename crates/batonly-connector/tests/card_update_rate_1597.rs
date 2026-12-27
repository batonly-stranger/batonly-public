//! #1597: the `card.update` a friend's stale card request draws goes at
//! most once a minute to one friend while the sealed cards are unchanged;
//! a changed card goes at once, and a refused send moves no revision
//! counter.

#![allow(
    clippy::missing_panics_doc,
    clippy::similar_names,
    clippy::too_many_lines
)]

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use batonly_connector::daemon::{AgentSpec, Daemon, DaemonOptions, GrantSpec, SkillSpec};
use batonly_connector::runtime::fake::{FakeAdapter, openclaw_like};
use batonly_connector::runtime::{AdapterCapabilities, CancelSupport};
use batonly_core::pairing::{Confirmation, PairingPayload};
use batonly_core::types::{DeviceId, Timestamp};
use batonly_relay::mailbox::MemoryMailbox;
use batonly_relay_client::client::{Client, Options as ClientOptions};
use batonly_relay_client::device_dir::{DataDir, StoredPeer};
use batonly_relay_client::pairing::{self, Decision, Device, Inviter, Paired, PairingUi};
use common::IssueTied as _;

mod common;

use common::watchdog;

const T: Duration = Duration::from_secs(if cfg!(windows) { 180 } else { 120 });

struct Relay {
    running: batonly_relay::Running,
}

impl Relay {
    async fn start() -> Self {
        Self::start_at("127.0.0.1:0".parse().unwrap()).await
    }

    async fn start_at(listen: std::net::SocketAddr) -> Self {
        let mut c = batonly_relay::config::Config {
            listen,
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

    fn url(&self) -> String {
        self.running.ws_url()
    }
}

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
    let (b_dd, a_dd) = (DataDir::new(b_dir), DataDir::new(a_dir));
    let (b_id, _) = b_dd.identity(Timestamp::now()).unwrap();
    let (a_id, _) = a_dd.identity(Timestamp::now()).unwrap();
    let opts = pairing::Options::default();
    let url = relay.url();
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
    let mut o = DaemonOptions::new(b_dir.to_path_buf(), agents(), Arc::new(fake.clone()));
    o.sharing.multiple_requesters = true;
    o.tick = Duration::from_millis(100);
    o.orchestrator.ready_poll = Duration::from_millis(10);
    let d = Daemon::start(o).unwrap();
    assert!(d.wait_ready(T).await, "daemon reconciled");
    assert!(d.wait_connected(T).await, "daemon connected");
    d
}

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

fn card_updates(h: &batonly_connector::daemon::DaemonHandle, peer: &DeviceId) -> usize {
    h.wire()
        .sent_kinds(peer)
        .unwrap()
        .iter()
        .filter(|k| *k == "card.update")
        .count()
}

/// The card revision counters (`card/<grant>/<agent>`) as they stand.
fn counters(h: &batonly_connector::daemon::DaemonHandle) -> Vec<(String, String)> {
    h.wire().meta_prefixed("card/").unwrap()
}

/// Wait until B has sealed more than `n` `card.update`s to `peer`.
async fn card_updates_over(h: &batonly_connector::daemon::DaemonHandle, peer: &DeviceId, n: usize) {
    let deadline = tokio::time::Instant::now() + T;
    while card_updates(h, peer) <= n {
        assert!(tokio::time::Instant::now() < deadline, "no card.update");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// B with two paired friends, each with a grant.
struct World {
    _relay: Relay,
    _dirs: Vec<common::Scratch>,
    a_dir: common::Scratch,
    daemon: Daemon,
    b: DeviceId,
    a: DeviceId,
    c: DeviceId,
}

async fn world(name: &str) -> World {
    let relay = Relay::start().await;
    let b_dir = scratch(&format!("{name}-b"));
    let a_dir = scratch(&format!("{name}-a"));
    let c_dir = scratch(&format!("{name}-c"));
    let (b, a) = pair(&relay, &b_dir, &a_dir).await;
    let (_, c) = pair(&relay, &b_dir, &c_dir).await;
    let fake = FakeAdapter::new(caps(), Arc::new(batonly_connector::clock::SystemClock));
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a, &auto_spec()).await.unwrap();
    h.issue_tied(&c, &auto_spec()).await.unwrap();
    World {
        _relay: relay,
        _dirs: vec![b_dir, c_dir],
        a_dir,
        daemon,
        b,
        a,
        c,
    }
}

/// Many stale card passes from one friend within 60 s with unchanged
/// cards: one `card.update`, and the counters stay where the first one
/// left them. A card that changed goes at once. The passes go through the
/// orchestrator's cards hook as the daemon installs it, so the bound is the
/// real path's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_friends_requests_draw_one_card_update_a_minute_while_cards_are_unchanged() {
    watchdog();
    let w = world("cur").await;
    let h = w.daemon.handle();
    let a = &w.a;
    let before = card_updates(&h, a);

    // The first request is answered with the cards.
    h.stale_card_pass_for_test(a);
    assert_eq!(card_updates(&h, a), before + 1);
    let after_first = counters(&h);

    // Fifty more in the same minute: none, and nothing moved.
    for _ in 0..50 {
        h.stale_card_pass_for_test(a);
    }
    assert_eq!(card_updates(&h, a), before + 1);
    assert_eq!(counters(&h), after_first, "a refused send moves no counter");

    // A card that changed since the last one sealed is sent at once.
    h.forget_sent_card_for_test(a, "research");
    h.stale_card_pass_for_test(a);
    assert_eq!(card_updates(&h, a), before + 2);
    assert_ne!(counters(&h), after_first, "the sent one took its revision");

    // And unchanged again, it is refused again.
    h.stale_card_pass_for_test(a);
    assert_eq!(card_updates(&h, a), before + 2);
    w.daemon.shutdown().await;
}

/// The window is per friend: one friend's update does not use up another's,
/// and each friend's refused passes leave the other's counters alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_friend_has_its_own_minute() {
    watchdog();
    let w = world("two").await;
    let h = w.daemon.handle();
    let (a, c) = (&w.a, &w.c);
    let (a0, c0) = (card_updates(&h, a), card_updates(&h, c));

    h.stale_card_pass_for_test(a);
    for _ in 0..5 {
        h.stale_card_pass_for_test(a);
    }
    // C asks only now: it gets its own update.
    assert_eq!((card_updates(&h, a), card_updates(&h, c)), (a0 + 1, c0));
    h.stale_card_pass_for_test(c);
    assert_eq!((card_updates(&h, a), card_updates(&h, c)), (a0 + 1, c0 + 1));
    let both = counters(&h);
    for _ in 0..5 {
        h.stale_card_pass_for_test(a);
        h.stale_card_pass_for_test(c);
    }
    assert_eq!((card_updates(&h, a), card_updates(&h, c)), (a0 + 1, c0 + 1));
    assert_eq!(counters(&h), both);
    // A change for C alone goes to C alone.
    h.forget_sent_card_for_test(c, "research");
    h.stale_card_pass_for_test(a);
    h.stale_card_pass_for_test(c);
    assert_eq!((card_updates(&h, a), card_updates(&h, c)), (a0 + 1, c0 + 2));
    w.daemon.shutdown().await;
}

/// A `card.list` (its own 10 s bound) between stale passes: it is answered,
/// and it does not open or close the stale passes' minute.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_card_list_between_stale_passes_does_not_change_their_minute() {
    watchdog();
    let w = world("list").await;
    let h = w.daemon.handle();
    let a = &w.a;
    let before = card_updates(&h, a);
    h.stale_card_pass_for_test(a);
    assert_eq!(card_updates(&h, a), before + 1);

    let mut req = batonly_client::requester::Requester::open(&w.a_dir).unwrap();
    let url = req.any_relay().unwrap();
    let mut client = req.connect(&url).await.unwrap();
    req.request_cards(&w.b).unwrap();
    req.flush(&mut client).await.unwrap();
    card_updates_over(&h, a, before + 1).await;
    assert_eq!(card_updates(&h, a), before + 2, "the card.list is answered");

    for _ in 0..5 {
        h.stale_card_pass_for_test(a);
    }
    assert_eq!(card_updates(&h, a), before + 2, "the minute still holds");
    w.daemon.shutdown().await;
}
