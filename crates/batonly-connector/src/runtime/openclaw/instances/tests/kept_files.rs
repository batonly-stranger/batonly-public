//! C101 (#1821): the dead end's database files, kept while the gateway held
//! them, go by themselves at the next look that finds nothing holding them
//! (the gateway stopped), on Linux and macOS; while a process holds them
//! they stay; the retired shared agent's are never removed (they can hold
//! the owner's sign-in); on Windows the archive read cache is reported at
//! each purge, not cleared.
//!
//! The holder is a real SQLite connection in WAL mode, in another process
//! (this test binary started again: SQLite's locks are per process), as
//! OpenClaw's gateway holds an agent's database.

use std::io::{BufRead as _, Write as _};

use super::*;
use crate::runtime::openclaw::instances::kept_files::{self, KEPT_MARKER, Swept};

/// The environment variable that makes [`holder_child`] hold a database.
const HOLDER_ENV: &str = "BATONLY_TEST_KEPT_HOLDER_DB";

/// Not a test by itself: run in a child process with [`HOLDER_ENV`] set, it
/// opens that database in WAL mode, writes a friend's words, says `ready`
/// and holds the database open until its stdin closes or it is killed.
#[test]
fn holder_child() {
    let Some(db) = std::env::var_os(HOLDER_ENV) else {
        return;
    };
    let c = rusqlite::Connection::open(&db).unwrap();
    let mode: String = c
        .query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS t(x TEXT); INSERT INTO t VALUES('a friend''s words');",
    )
    .unwrap();
    let n: i64 = c
        .query_row("SELECT count(*) FROM t", [], |r| r.get(0))
        .unwrap();
    assert!(n > 0);
    println!("holder-ready");
    std::io::stdout().flush().unwrap();
    let mut rest = String::new();
    let _ = std::io::Read::read_to_string(&mut std::io::stdin(), &mut rest);
    drop(c);
}

/// A process holding `db` open as the gateway does, until it is killed.
struct Holder(std::process::Child);

impl Holder {
    fn start(db: &Path) -> Self {
        let name = format!(
            "{}::holder_child",
            module_path!()
                .split_once("::")
                .map_or(module_path!(), |(_, rest)| rest)
        );
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name, "--nocapture", "--test-threads=1"])
            // Nothing of this process's environment: only the database.
            .env_clear()
            .env(HOLDER_ENV, db)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let out = child.stdout.take().unwrap();
        let mut lines = std::io::BufReader::new(out).lines();
        loop {
            let line = lines
                .next()
                .expect("the holder ended before it was ready")
                .unwrap();
            if line.contains("holder-ready") {
                break;
            }
        }
        Self(child)
    }

    /// The gateway stops (killed: its files stay as it left them).
    fn stop(mut self) {
        self.0.kill().unwrap();
        self.0.wait().unwrap();
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// How long a test waits for the holder's handle to be gone: `elsewhere`
/// on any runner, 30 s on a GitHub-hosted one (shared, loaded machines).
fn wait_budget(elsewhere: std::time::Duration) -> std::time::Duration {
    if std::env::var("RUNNER_ENVIRONMENT").as_deref() == Ok("github-hosted") {
        std::time::Duration::from_secs(30)
    } else {
        elsewhere
    }
}

fn names(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

/// The dead end's database, held by a running "gateway", stays at the dead
/// end's sweep and at every look while it runs; once it stops, the next
/// look removes the dead end's whole folder by itself, and nothing is
/// recorded any more. No gateway call is made for it.
#[tokio::test]
async fn a_kept_database_goes_at_the_next_stop() {
    let r = RtRig::new();
    let s = r.spec(C1, Payer::Requester, CarriedSkills::default());
    r.rt.create(&s).await.unwrap();
    let db = r.gw.database_of(NONE_AGENT);
    std::fs::create_dir_all(db.parent().unwrap()).unwrap();
    let gateway = Holder::start(&db);
    let shm = PathBuf::from(format!("{}-shm", db.display()));
    assert!(shm.exists(), "SQLite's WAL sidecar is there");
    std::fs::write(db.parent().unwrap().join("auth-profiles.json"), "{}").unwrap();

    r.rt.sweep_dead_end().await.unwrap();
    assert!(db.exists(), "held: kept");
    assert_eq!(
        kept_files::recorded(&r.cfg.connector_dir),
        names(&[NONE_AGENT])
    );
    let calls = r.gw.agent_deletes.lock().unwrap().len();

    // The gateway runs: every look leaves it.
    for _ in 0..2 {
        assert_eq!(
            r.rt.remove_kept_files().await,
            Swept {
                removed: vec![],
                held: names(&[NONE_AGENT]),
            }
        );
        assert!(db.exists() && shm.exists());
    }

    // The gateway stops: the next look removes the folder. A child spawned
    // by another test in this binary can briefly inherit this process's open
    // `-shm` handle between fork and exec (it is opened CLOEXEC), and the
    // Linux /proc look can count it as holding the folder for one look;
    // the following look removes it. On a GitHub-hosted runner the wait is
    // longer (30 s; 5 s elsewhere); it ends at the first look that removes it.
    gateway.stop();
    let want = Swept {
        removed: names(&[NONE_AGENT]),
        held: vec![],
    };
    let deadline = std::time::Instant::now() + wait_budget(std::time::Duration::from_secs(5));
    let swept = loop {
        let got = r.rt.remove_kept_files().await;
        if got == want || std::time::Instant::now() >= deadline {
            break got;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    };
    assert_eq!(swept, want);
    assert!(!r.root.join("state/agents").join(NONE_AGENT).exists());
    assert_eq!(
        kept_files::recorded(&r.cfg.connector_dir),
        Vec::<String>::new()
    );
    assert!(!r.cfg.connector_dir.join(KEPT_MARKER).exists());
    assert_eq!(r.gw.agent_deletes.lock().unwrap().len(), calls);
    // Nothing more to do.
    assert_eq!(r.rt.remove_kept_files().await, Swept::default());
}

/// The retired shared agent's database is kept at the move to copies and
/// is not removed even once nothing holds it: it can hold the owner's
/// sign-in for that agent. B's own agent beside it is never touched.
#[tokio::test]
async fn the_retired_shared_agents_database_is_not_removed() {
    let r = RtRig::new();
    let db = r
        .root
        .join("state/agents/shared/agent/openclaw-agent.sqlite");
    std::fs::create_dir_all(db.parent().unwrap()).unwrap();
    let own = r.root.join("state/agents/main/agent/openclaw-agent.sqlite");
    std::fs::create_dir_all(own.parent().unwrap()).unwrap();
    std::fs::write(&own, "B's own").unwrap();
    let gateway = Holder::start(&db);

    r.rt.retire_shared().await.unwrap();
    assert!(db.exists(), "held: kept");
    assert_eq!(
        kept_files::recorded(&r.cfg.connector_dir),
        Vec::<String>::new()
    );
    gateway.stop();
    assert_eq!(r.rt.remove_kept_files().await, Swept::default());
    assert!(db.exists(), "the shared agent's database stays");
    assert_eq!(std::fs::read_to_string(&own).unwrap(), "B's own");
}

/// The watch removes the kept folder within a few looks of the holder
/// stopping (five watch periods; 30 s on a GitHub-hosted runner), with no
/// other call.
#[tokio::test]
async fn the_watch_removes_it_once_the_holder_stops() {
    let r = RtRig::new();
    let rt = Arc::new(r.restarted());
    let db = r.gw.database_of(NONE_AGENT);
    std::fs::create_dir_all(db.parent().unwrap()).unwrap();
    let gateway = Holder::start(&db);
    rt.sweep_dead_end().await.unwrap();
    let watch = rt.watch_kept_files();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(db.exists(), "held: kept");
    gateway.stop();
    let dir = r.root.join("state/agents").join(NONE_AGENT);
    // Hosted runners get 30 s (a sibling test's child can hold the handle
    // for a while there); elsewhere the bound stays at five watch periods.
    let deadline = std::time::Instant::now() + wait_budget(kept_files::WATCH_EVERY * 5);
    while dir.exists() && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    watch.abort();
    assert!(!dir.exists(), "the watch removed it");
}

/// Only the dead end is ever recorded or removed: another name, noted or
/// written into the record by hand, is never used, and a link is removed,
/// never followed.
#[test]
fn what_is_removed_is_only_the_dead_ends_folder() {
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let connector = root.join("connector");
    let state = root.join("state");
    std::fs::create_dir_all(&connector).unwrap();
    std::fs::create_dir_all(state.join("agents/main/agent")).unwrap();
    std::fs::write(state.join("agents/main/agent/openclaw-agent.sqlite"), "B's").unwrap();

    kept_files::note_kept(&connector, "main");
    kept_files::note_kept(&connector, "../outside");
    assert_eq!(kept_files::recorded(&connector), Vec::<String>::new());
    kept_files::note_kept(&connector, NONE_AGENT);
    assert_eq!(kept_files::recorded(&connector), names(&[NONE_AGENT]));

    // A hand-edited record: only the dead end is used.
    let outside = root.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("keep.txt"), "B's").unwrap();
    std::fs::write(
        connector.join(KEPT_MARKER),
        format!("../outside\nmain\n{}\n{NONE_AGENT}\n", outside.display()),
    )
    .unwrap();
    assert_eq!(kept_files::recorded(&connector), names(&[NONE_AGENT]));

    // `rh-none` is a link to a folder elsewhere: the link goes, not what
    // it points at.
    std::os::unix::fs::symlink(&outside, state.join("agents").join(NONE_AGENT)).unwrap();
    let swept = kept_files::remove_unheld(&connector, &state);
    assert_eq!(swept.removed, names(&[NONE_AGENT]));
    assert!(
        std::fs::symlink_metadata(state.join("agents").join(NONE_AGENT)).is_err(),
        "the link is gone"
    );
    assert_eq!(
        std::fs::read_to_string(outside.join("keep.txt")).unwrap(),
        "B's"
    );
    assert_eq!(
        std::fs::read_to_string(state.join("agents/main/agent/openclaw-agent.sqlite")).unwrap(),
        "B's"
    );
    assert!(!connector.join(KEPT_MARKER).exists());
}

/// Windows (`ArchiveCache::Skip`): the archive read cache is not cleared;
/// a purge reports it once (the log line, [`WINDOWS_CACHE_LEFT`]) and it is
/// not a residual the sweeps retry. Run here with the Windows setting: the
/// cache path itself is never looked at.
#[tokio::test]
async fn the_windows_cache_is_reported_at_each_purge_not_retried() {
    let r = RtRig::new();
    let mut cfg = r.cfg.clone();
    cfg.archive_cache = ArchiveCache::Skip;
    let rt = OpenClawInstances::new(cfg, r.gw.clone(), r.proxies.clone(), Arc::default()).unwrap();
    let reports = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = reports.clone();
    rt.set_on_clear(move || {
        seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    });
    let s = r.spec(C1, Payer::Requester, CarriedSkills::default());
    rt.create(&s).await.unwrap();
    rt.purge(&RuntimeRecord::bare(id(C1))).await.unwrap();
    assert_eq!(reports.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(rt.residual_pending().is_empty(), "not a residual");
    assert!(
        !r.cfg
            .connector_dir
            .join(crate::runtime::openclaw::instances::CACHE_DIRTY_MARKER)
            .exists()
    );
    // A sweep after it reports nothing more.
    rt.sweep_residuals().await.unwrap();
    assert_eq!(reports.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(WINDOWS_CACHE_LEFT.contains("until OpenClaw clears it"));
}
