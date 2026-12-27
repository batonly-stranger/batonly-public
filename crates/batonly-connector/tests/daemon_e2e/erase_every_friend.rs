//! C16 erase, part A (#1417; Sam, 15 Dec 2026): the first OpenClaw friend,
//! who has no copy of their own, loses what they wrote at each of the three
//! exits, Remove, "Forget this browser" (the friend's device sends
//! `pair.remove`; the page side, C32, is not built, so the stand-in device
//! sends it) and the end of access, while a second friend of the same shared
//! agent keeps theirs. The connector drives the OpenClaw adapter against the
//! fake gateway, which writes each turn where OpenClaw keeps it under a real
//! state directory (`openclaw_fake::write_turn`).
//!
//! After the exit, every file of the owner's connector (task store, wire
//! store, blob store, their logs) is read byte by byte, and so is OpenClaw's
//! state directory: the friend's marker words are found in one file only,
//! the stand-in for the agent's own database
//! (`agents/<agent>/agent/openclaw-agent.sqlite`), which the erase does not
//! edit (Steerer, 15 Dec 2026: the residual part B measures). The second
//! friend's words are still in the connector and in their session.

use batonly_client::blobs;
use batonly_connector::runtime::openclaw::OpenClawAdapter;

use super::*;

/// The friend's words: what they type on the card and the file they add.
const CARD_A: &str = "ERASE-MARKER-CARD-A";
const FILE_A: &str = "ERASE-MARKER-FILE-A";
/// The second friend's words.
const CARD_C: &str = "ERASE-MARKER-CARD-C";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Exit {
    /// The owner presses Remove (`unpair`).
    Remove,
    /// The friend's device sends `pair.remove`.
    Forget,
    /// The friend's access runs out.
    AccessEnd,
}

/// Every file under `dir` whose bytes hold `needle`, relative to `dir`.
fn files_holding(dir: &Path, needle: &str) -> Vec<String> {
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
                out.push(
                    p.strip_prefix(dir)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/"),
                );
            }
        }
    }
    out.sort();
    out
}

/// Wait for two more finished expiry passes: the erase that a pass or an
/// unpair began has finished by then, also its wire part.
async fn settled(h: &batonly_connector::daemon::DaemonHandle) {
    let want = h.expiry_runs() + 2;
    until_b("two expiry passes", || h.expiry_runs() >= want).await;
}

/// Mark `peer`'s pin as let in by an invite link (the end of access is
/// for those friends), and have the connector read it again.
fn let_in_by_link(b_dir: &Path, h: &batonly_connector::daemon::DaemonHandle, peer: &DeviceId) {
    let dir = DataDir::new(b_dir);
    let mut s = dir.load_peer(peer).unwrap().unwrap();
    s.record.joined_by_link = true;
    dir.save_peer(&s).unwrap();
    h.reload_peers();
}

/// One exit for the first OpenClaw friend (A), with a second friend (C) on
/// the same shared agent.
#[allow(clippy::too_many_lines)]
async fn first_friend_exit(exit: Exit, tag: &str) {
    watchdog();
    let relay = relay_with_blobs().await;
    let (b_dir, a_dir, c_dir) = (
        scratch(&format!("{tag}-b")),
        scratch(&format!("{tag}-a")),
        scratch(&format!("{tag}-c")),
    );
    let (b_id, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let (_, c_id) = pair(&relay, &b_dir, &c_dir).await;
    let oc_dir = std::fs::canonicalize(scratch(&format!("{tag}-oc"))).unwrap();
    std::fs::create_dir_all(oc_dir.join("ws-main")).unwrap();
    let config_path = oc_dir.join("openclaw.json");
    std::fs::write(
        &config_path,
        json!({"agents": {"ownership": "explicit",
                          "defaults": {"systemAgent": {"agentId": "main"}, "heartbeat": {"agentId": "main"}},
                          "entries": {"main": {"workspace": oc_dir.join("ws-main")}}}})
        .to_string(),
    )
    .unwrap();
    let oc = openclaw_fake::FakeOpenClaw::start("research").await;
    let control = openclaw_fake::FakeControl::new(&oc, &config_path);
    let mut cfg = openclaw_fake::adapter_config(
        &oc.url,
        "research",
        config_path.clone(),
        &oc_dir,
        oc_dir.join("journal.sqlite"),
    );
    let state_dir = cfg.state_dir.clone().unwrap();
    oc.lock().state_dir = Some(state_dir.clone());
    cfg.poll_initial = Duration::from_millis(5);
    cfg.poll_max = Duration::from_millis(20);
    cfg.settle = Duration::ZERO;
    let adapter = OpenClawAdapter::start(cfg, control.clone()).await.unwrap();
    batonly_connector::daemon::wait_runtime_ready(&adapter, T)
        .await
        .unwrap();
    let clock = ManualClock::new(Timestamp::now());
    let mut opts = DaemonOptions::new(b_dir.to_path_buf(), agents(), Arc::new(adapter));
    opts.tick = Duration::from_millis(100);
    opts.orchestrator.ready_poll = Duration::from_millis(10);
    opts.clock = Arc::new(clock.clone());
    // Two friends on the one shared agent, so the erase is seen to be
    // the one friend's only.
    opts.sharing.multiple_requesters = true;
    let daemon = Daemon::start(opts).unwrap();
    assert!(daemon.wait_ready(T).await && daemon.wait_connected(T).await);
    let h = daemon.handle();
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
    let_in_by_link(&b_dir, &h, &a_id);
    let_in_by_link(&b_dir, &h, &c_id);

    // A passes a card with a file; C passes one.
    let mut a = A::open(&a_dir).await;
    a.until("A's card", |r| !r.cards(&b_id).unwrap().is_empty())
        .await;
    let (max, _) = a.req.file_limits(&b_id, "research").unwrap().unwrap();
    let notes = a_dir.join("notes.md");
    std::fs::write(&notes, format!("# Notes\n{FILE_A}\n")).unwrap();
    let picked = batonly_client::files::describe(&[notes.display().to_string()]).unwrap();
    let url = a.req.relay_for(&b_id).unwrap();
    let A { req, client } = a;
    let (client, sent) = blobs::upload(client, &url, &b_id, &picked, max).await;
    let mut a = A { req, client };
    let local_a = a
        .req
        .send_task(
            &b_id,
            &SendTask {
                text: format!("Summarise {CARD_A}"),
                files: sent.unwrap(),
                ..SendTask::default()
            },
        )
        .unwrap()
        .local_id;
    let mut c = A::open(&c_dir).await;
    c.until("C's card", |r| !r.cards(&b_id).unwrap().is_empty())
        .await;
    let local_c = send(&mut c, &b_id, &format!("Plan {CARD_C}"));
    // The fake gateway answers a turn when it is polled.
    let done = |r: &Requester, id: &str| {
        r.store()
            .task(id)
            .unwrap()
            .is_some_and(|t| t.state == Some(TaskState::Completed))
    };
    a.until("A's card done", |r| done(r, &local_a)).await;
    c.until("C's card done", |r| done(r, &local_c)).await;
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
    // Both friends' words are where OpenClaw keeps them, before the exit.
    let sessions = "agents/research/sessions".to_owned();
    assert!(
        files_holding(&state_dir, CARD_A)
            .iter()
            .any(|f| f.starts_with(&sessions)),
        "{:?}",
        files_holding(&state_dir, CARD_A)
    );

    match exit {
        Exit::Remove => {
            h.unpair(&a_id).await.unwrap();
        }
        Exit::Forget => {
            let (a_key, b_enc) = a_keys(&a_dir, &b_id);
            let remove = seal_to(&a_key, &b_id, &b_enc, 10_000, "pair.remove", json!({}));
            a.client.push(&remove, None).await.unwrap();
            until_b("A forgotten", || {
                DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_none()
            })
            .await;
        }
        Exit::AccessEnd => {
            clock.advance(120);
            runs(&h, 2).await;
            // The pin stays: no removal.
            assert!(DataDir::new(&b_dir).load_peer(&a_id).unwrap().is_some());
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
    until_b("A's sessions erased", || {
        h.wire()
            .meta_prefixed("friend_erase_sessions/")
            .unwrap()
            .is_empty()
    })
    .await;
    assert_eq!(of(&c_id), 1, "C's card is kept");
    daemon.shutdown().await;

    // The owner's connector: no byte of A's words anywhere; C's are there.
    for m in [CARD_A, FILE_A] {
        assert_eq!(
            files_holding(&b_dir, m),
            Vec::<String>::new(),
            "{m} in the connector"
        );
    }
    assert!(
        !files_holding(&b_dir, CARD_C).is_empty(),
        "C's card is kept"
    );
    // OpenClaw: A's words are left only in the agent's own database (the
    // named residual); C's session still holds C's.
    let residual = vec!["agents/research/agent/openclaw-agent.sqlite".to_owned()];
    assert_eq!(files_holding(&state_dir, CARD_A), residual);
    assert_eq!(files_holding(&state_dir, FILE_A), residual);
    let c_files = files_holding(&state_dir, CARD_C);
    assert!(
        c_files
            .iter()
            .any(|f| f.starts_with(&sessions)
                && Path::new(f).extension().is_some_and(|e| e == "jsonl")),
        "{c_files:?}"
    );
    let index = std::fs::read_to_string(state_dir.join(&sessions).join("sessions.json")).unwrap();
    let a_peer = batonly_connector::runtime::openclaw::peer_name(&a_id);
    let c_peer = batonly_connector::runtime::openclaw::peer_name(&c_id);
    assert!(
        !index.contains(&a_peer) && index.contains(&c_peer),
        "{index}"
    );
    // The agent itself is not deleted.
    assert!(state_dir.join("agents/research/agent").is_dir());
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remove_erases_the_first_openclaw_friends_words_only() {
    Box::pin(first_friend_exit(Exit::Remove, "erase-rm")).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forget_this_browser_erases_the_first_openclaw_friends_words_only() {
    Box::pin(first_friend_exit(Exit::Forget, "erase-fg")).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_end_of_access_erases_the_first_openclaw_friends_words_only() {
    Box::pin(first_friend_exit(Exit::AccessEnd, "erase-end")).await;
}
