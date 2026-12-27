//! C16 erase, part A (#1417; Sam, 15 Dec 2026): a friend with a copy of
//! their own loses what they wrote at each of the three exits, Remove,
//! "Forget this browser" (the stand-in device sends `pair.remove`, as the
//! page will, C32) and the end of access, and their copy is purged at once;
//! a second friend keeps their words and their copy. After the exit every
//! file of the owner's connector is read byte by byte. The card of a friend
//! let in by an invite link says their copy is kept no days after access
//! ends.

use batonly_connector::clock::{Clock as _, ManualClock};

use super::*;

const CARD_A: &str = "ERASE-MARKER-COPY-A";
const CARD_C: &str = "ERASE-MARKER-COPY-C";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Exit {
    Remove,
    Forget,
    AccessEnd,
}

/// Every file under `dir` whose bytes hold `needle`.
fn files_holding(dir: &Path, needle: &str) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if std::fs::read(&p)
                .is_ok_and(|b| b.windows(needle.len()).any(|w| w == needle.as_bytes()))
            {
                out.push(p);
            }
        }
    }
    out
}

/// A's `pair.remove` to B, sealed with A's own keys.
fn pair_remove(a_dir: &Path, b: &DeviceId) -> Value {
    let a_dd = DataDir::new(a_dir);
    let (ident, _) = a_dd.identity(Timestamp::now()).unwrap();
    let b_enc = a_dd.load_peer(b).unwrap().unwrap().record.enc_pk();
    let key = DeviceKey::from_seed(&ident.device.seed());
    let now = Timestamp::now();
    seal_payload(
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
    .to_value()
}

/// Wait for two more finished expiry passes: the erase that a pass or an
/// unpair began has finished by then, also its wire part.
async fn settled(h: &batonly_connector::daemon::DaemonHandle) {
    let want = h.expiry_runs() + 2;
    until_b("two expiry passes", || h.expiry_runs() >= want).await;
}

/// Mark `peer`'s pin as let in by an invite link.
fn let_in_by_link(b_dir: &Path, h: &batonly_connector::daemon::DaemonHandle, peer: &DeviceId) {
    let dir = DataDir::new(b_dir);
    let mut s = dir.load_peer(peer).unwrap().unwrap();
    s.record.joined_by_link = true;
    dir.save_peer(&s).unwrap();
    h.reload_peers();
}

async fn copy_friend_exit(exit: Exit, tag: &str) {
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir, c_dir) = (
        scratch(&format!("{tag}-b")),
        scratch(&format!("{tag}-a")),
        scratch(&format!("{tag}-c")),
    );
    let (b_id, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let (_, c_id) = pair(&relay, &b_dir, &c_dir).await;
    let clock = ManualClock::new(Timestamp::now());
    let fake = fake();
    let rt = FakeInstanceRuntime::new();
    let router = Arc::new(FakeCopyRouter::new(Arc::new(fake.clone())));
    let mut opts = options(&b_dir, &fake);
    opts.clock = Arc::new(clock.clone());
    let cdir = connector_dir(&b_dir);
    std::fs::create_dir_all(&cdir).unwrap();
    opts.copies = Some(CopiesSetup::new(
        ["research".to_owned()],
        Arc::new(rt.clone()),
        router.clone(),
        fake_namespace(&cdir).unwrap(),
    ));
    let daemon = Daemon::start(opts).unwrap();
    assert!(daemon.wait_ready(T).await && daemon.wait_connected(T).await);
    let bb = B {
        daemon,
        fake,
        rt,
        router,
    };
    let h = bb.h();
    let_in_by_link(&b_dir, &h, &a_id);
    let_in_by_link(&b_dir, &h, &c_id);
    let spec_a = if exit == Exit::AccessEnd {
        GrantSpec {
            expires_at: Some(clock.now().plus_seconds(60)),
            ..auto_spec()
        }
    } else {
        auto_spec()
    };
    h.issue_tied(&a_id, &spec_a).await.unwrap();
    h.issue_tied(&c_id, &auto_spec()).await.unwrap();
    let copy_a: InstanceId = bb.copy_of(&a_id).await.unwrap()["instance_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let copy_c: InstanceId = bb.copy_of(&c_id).await.unwrap()["instance_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let mut a = A::open(&a_dir).await;
    a.until("A's card", |r| !r.cards(&b_id).unwrap().is_empty())
        .await;
    // A friend let in by a link is told the copy goes when access ends.
    assert_eq!(
        a.card_params(&b_id)["retention"]["after_expiry_days"],
        json!(0),
        "{}",
        a.card_params(&b_id)
    );
    let la = a.send(&b_id, &format!("Summarise {CARD_A}"), None);
    a.until_state(&la, TaskState::Completed).await;
    let mut c = A::open(&c_dir).await;
    c.until("C's card", |r| !r.cards(&b_id).unwrap().is_empty())
        .await;
    let lc = c.send(&b_id, &format!("Summarise {CARD_C}"), None);
    c.until_state(&lc, TaskState::Completed).await;
    let orch = h.orchestrator();
    let store = orch.store();
    let of = |peer: &DeviceId| {
        store
            .tasks_in_states(&batonly_core::a2a::TaskState::ALL)
            .unwrap()
            .into_iter()
            .filter(|t| &t.requester == peer)
            .count()
    };
    assert_eq!((of(&a_id), of(&c_id)), (1, 1));

    match exit {
        Exit::Remove => {
            h.unpair(&a_id).await.unwrap();
        }
        Exit::Forget => {
            a.client
                .push(&pair_remove(&a_dir, &b_id), None)
                .await
                .unwrap();
        }
        Exit::AccessEnd => {
            clock.advance(120);
        }
    }
    until_b("A's cards erased", || of(&a_id) == 0).await;
    if exit != Exit::AccessEnd {
        until_b("A forgotten", || {
            DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_none()
        })
        .await;
    }
    settled(&h).await;
    // The copy list stops naming the device at once; the purge follows.
    let folder = fake_namespace(&cdir).unwrap().dir_for(&copy_a);
    until_b("A's copy and its folder gone", || {
        !bb.rt.has_entry(&copy_a) && !folder.exists()
    })
    .await;
    assert!(bb.copy_of(&a_id).await.is_none());
    assert!(bb.rt.has_entry(&copy_c), "C's copy is kept");
    assert_eq!(of(&c_id), 1, "C's card is kept");
    if exit == Exit::AccessEnd {
        assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some());
    }
    bb.daemon.shutdown().await;
    assert_eq!(
        files_holding(&b_dir, CARD_A),
        Vec::<std::path::PathBuf>::new()
    );
    assert!(!files_holding(&b_dir, CARD_C).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remove_erases_a_copy_friends_words_only() {
    Box::pin(copy_friend_exit(Exit::Remove, "erase-copy-rm")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forget_this_browser_erases_a_copy_friends_words_only() {
    Box::pin(copy_friend_exit(Exit::Forget, "erase-copy-fg")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_end_of_access_erases_a_copy_friends_words_only() {
    Box::pin(copy_friend_exit(Exit::AccessEnd, "erase-copy-end")).await;
}
