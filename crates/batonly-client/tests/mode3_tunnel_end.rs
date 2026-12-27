//! A's tunnel end (#22, mode3.md § 3.1, § 8) against a real in-process
//! relay, with a fake SSH server (`cat`, one process per connection): B's
//! side is a plain `StreamConn` per `conn`.
//!
//! No test depends on how fast the machine is (#22: these ran on a CI box
//! at load ~130): each waits on what it can observe (events, the status and
//! link watches, the fake's counters) with a generous backstop ([`T`]), and
//! the fake holds a state check or a persist until the test lets it go
//! wherever the order matters. The only fixed waits are [`QUIET`] windows
//! that check something does *not* happen, which a slow machine can only
//! make pass.
#![cfg(unix)]

use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use batonly_client::mode3::tunnel_end::{
    Boot, Refusal, ServeEnd, ServerProcess, SshServer, TunnelConfig, TunnelEnd, TunnelEvent,
    TunnelEvents, TunnelLimits, TunnelLink, TunnelStatus,
};
use batonly_core::mode3::StreamSecret;
use batonly_core::types::{DeviceId, Uuid7};
use batonly_relay::mailbox::MemoryMailbox;
use batonly_relay_client::client::{Client, Options};
use batonly_relay_client::stream::frame::TunnelId;
use batonly_relay_client::stream::{LinkState, StreamConfig, StreamConn, Timing};
use batonly_sandbox::SandboxState;
use ed25519_dalek::SigningKey;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The backstop for anything the test waits on: only a hang reaches it.
const T: Duration = Duration::from_secs(120);

/// How long a test watches for something that must not happen.
const QUIET: Duration = Duration::from_secs(3);

fn id(k: &SigningKey) -> DeviceId {
    DeviceId::from_verifying_key(&k.verifying_key())
}

fn timing() -> Timing {
    Timing {
        reconnect_min: Duration::from_millis(20),
        reconnect_max: Duration::from_millis(200),
        // B's connects never give up before the test's own backstop.
        give_up_after: Some(T),
        ..Timing::default()
    }
}

/// A fake SSH server: `cat`, so a connection echoes; it records every
/// process it starts.
#[derive(Default)]
struct Cat {
    stopped: AtomicBool,
    /// The state check never answers.
    hang: AtomicBool,
    /// State checks started so far (the first is number 1).
    checks: AtomicU32,
    /// The checks (by number) that can't read the state.
    unknown: Mutex<Range<u32>>,
    /// Checks from this number on wait until [`Cat::release`] before they
    /// read the state (0: none waits).
    hold_from: AtomicU32,
    /// Open once [`Cat::release`] was called.
    gate: tokio::sync::watch::Sender<bool>,
    /// The boot identity checks report.
    boot: Mutex<Option<String>>,
    /// `stop_sandbox` calls.
    sandbox_stops: AtomicU32,
    pids: Mutex<Vec<u32>>,
}

#[async_trait]
impl SshServer for Cat {
    async fn check(&self) -> Result<Boot, Refusal> {
        let n = self.checks.fetch_add(1, Ordering::SeqCst) + 1;
        if self.hang.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        let hold_from = self.hold_from.load(Ordering::SeqCst);
        if hold_from != 0 && n >= hold_from {
            let mut gate = self.gate.subscribe();
            let _ = gate.wait_for(|open| *open).await;
        }
        if self.unknown.lock().unwrap().contains(&n) {
            return Err(Refusal::StateUnknown("status call failed".into()));
        }
        if self.stopped.load(Ordering::SeqCst) {
            Err(Refusal::NotRunning(Some(SandboxState::Stopped)))
        } else {
            Ok(self.boot.lock().unwrap().clone())
        }
    }

    async fn stop_sandbox(&self) -> Result<(), String> {
        self.sandbox_stops.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn spawn(&self) -> std::io::Result<ServerProcess> {
        let child = tokio::process::Command::new("cat")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        self.pids.lock().unwrap().push(child.id().unwrap());
        ServerProcess::from_child(child)
    }
}

impl Cat {
    fn pids(&self) -> Vec<u32> {
        self.pids.lock().unwrap().clone()
    }

    fn checks(&self) -> u32 {
        self.checks.load(Ordering::SeqCst)
    }

    /// Lets every held check read the state.
    fn release(&self) {
        self.gate.send_replace(true);
    }
}

/// Polls `cond` until it holds; panics at the backstop.
async fn eventually(what: &str, cond: impl Fn() -> bool) {
    let started = std::time::Instant::now();
    while !cond() {
        assert!(started.elapsed() < T, "timed out waiting: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Whether `pid` still runs as this test's child (a zombie counts as gone,
/// and so does the PID reused by another process).
fn alive(pid: u32) -> bool {
    let out = std::process::Command::new("ps")
        .args(["-o", "stat=,ppid=", "-p", &pid.to_string()])
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&out.stdout);
    let mut fields = out.split_whitespace();
    let (Some(stat), Some(parent)) = (fields.next(), fields.next()) else {
        return false;
    };
    !stat.starts_with('Z') && parent == std::process::id().to_string()
}

async fn gone(pid: u32) {
    eventually(&format!("process {pid} to end"), || !alive(pid)).await;
}

/// A gate a blocking `persist` waits at until the test opens it. Opens when
/// dropped, so a failing test doesn't leave the blocking thread (and the
/// runtime's shutdown) stuck.
#[derive(Default)]
struct PersistGate {
    entered: AtomicBool,
    open: Mutex<bool>,
    opened: Condvar,
}

impl PersistGate {
    fn wait(&self) {
        self.entered.store(true, Ordering::SeqCst);
        let open = self.open.lock().unwrap();
        drop(self.opened.wait_while(open, |o| !*o).unwrap());
    }

    fn open(&self) {
        *self.open.lock().unwrap() = true;
        self.opened.notify_all();
    }
}

struct OpenOnDrop(Arc<PersistGate>);

impl Drop for OpenOnDrop {
    fn drop(&mut self) {
        self.0.open();
    }
}

struct Setup {
    _relay: batonly_relay::Running,
    a: TunnelConfig,
    b: StreamConfig,
    persisted: Arc<Mutex<Vec<u32>>>,
}

impl Setup {
    fn b(&self, conn: u32) -> StreamConfig {
        StreamConfig {
            conn,
            ..self.b.clone()
        }
    }
}

async fn setup(conn: u32, restarted: bool) -> Setup {
    let mut c = batonly_relay::config::Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        relay_id: "127.0.0.1".to_owned(),
        ..batonly_relay::config::Config::default()
    };
    c.timeouts.sweep_ms = 3_600_000;
    c.timeouts.shutdown_grace_ms = 2_000;
    let relay = batonly_relay::start(
        c,
        Arc::new(MemoryMailbox::new()),
        Arc::new(batonly_relay_client::clock::SystemClock),
    )
    .await
    .unwrap();
    let (ka, kb) = (
        SigningKey::from_bytes(&[0xa; 32]),
        SigningKey::from_bytes(&[0xb; 32]),
    );
    let (mut ca, _) = Client::connect(&relay.ws_url(), &ka, &Options::default())
        .await
        .unwrap();
    let (mut cb, _) = Client::connect(&relay.ws_url(), &kb, &Options::default())
        .await
        .unwrap();
    ca.peers_allow(&id(&kb)).await.unwrap();
    cb.peers_allow(&id(&ka)).await.unwrap();
    let stream_url = cb.hello().stream_url.clone().unwrap();
    let tunnel_id: Uuid7 = "019a7a3e-7400-7000-8000-0000000000f2".parse().unwrap();
    let secret = StreamSecret::from_bytes([5; 32]);
    let persisted = Arc::new(Mutex::new(Vec::new()));
    let p = Arc::clone(&persisted);
    let a = TunnelConfig {
        relay_url: relay.ws_url(),
        stream_url: stream_url.clone(),
        key: ka.clone(),
        peer: id(&kb),
        tunnel_id: tunnel_id.clone(),
        stream_secret: secret.clone(),
        conn,
        restarted,
        persist: Arc::new(move |c| {
            p.lock().unwrap().push(c);
            Ok(())
        }),
        deadline: None,
        wall_clock: TunnelConfig::system_clock(),
        allow_attach: TunnelConfig::always_attach(),
        keep_serving: TunnelConfig::always_attach(),
        keep_serving_late: TunnelConfig::always_attach(),
        options: Options::default(),
        timing: timing(),
        // No timer that ends something early (a check timing out, the
        // grace for an ending connection) can fire under load unless the
        // test sets it short on purpose.
        limits: TunnelLimits {
            grace: T,
            check_timeout: Duration::from_hours(1),
            recheck_after: Duration::from_millis(50),
            ..TunnelLimits::default()
        },
    };
    let b = StreamConfig {
        relay_url: relay.ws_url(),
        stream_url,
        key: kb,
        peer: id(&ka),
        secret,
        tunnel_id: TunnelId::from(&tunnel_id),
        conn,
        options: Options::default(),
        timing: timing(),
    };
    Setup {
        _relay: relay,
        a,
        b,
        persisted,
    }
}

async fn next(rx: &mut TunnelEvents) -> TunnelEvent {
    tokio::time::timeout(T, rx.recv()).await.unwrap().unwrap()
}

async fn connect(cfg: StreamConfig) -> StreamConn {
    tokio::time::timeout(T, StreamConn::connect(cfg))
        .await
        .unwrap()
        .unwrap()
}

async fn echo(s: &mut StreamConn, data: &[u8]) {
    s.write_all(data).await.unwrap();
    let mut buf = vec![0u8; data.len()];
    tokio::time::timeout(T, s.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(buf, data);
}

/// B's end of a connection A ended sees a reset.
async fn assert_reset(s: &mut StreamConn) {
    let mut buf = [0u8; 16];
    let err = tokio::time::timeout(T, s.read(&mut buf))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset, "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serves_a_conn_and_retires_it_when_the_next_attaches() {
    let s = setup(0, false).await;
    let cat = Arc::new(Cat::default());
    let (end, mut events) = TunnelEnd::start(s.a.clone(), cat.clone()).unwrap();
    let mut link = end.link_state();
    assert_eq!(*link.borrow(), TunnelLink::Idle);

    // conn 0: served, bytes exact both ways (more than one frame).
    let mut b0 = connect(s.b(0)).await;
    assert_eq!(next(&mut events).await, TunnelEvent::Serving { conn: 0 });
    let big: Vec<u8> = (0..300_000u32).map(|i| (i % 253) as u8).collect();
    echo(&mut b0, &big).await;
    tokio::time::timeout(
        T,
        link.wait_for(|l| {
            *l == TunnelLink::Serving {
                conn: 0,
                link: LinkState::Attached,
            }
        }),
    )
    .await
    .unwrap()
    .unwrap();
    let p0 = cat.pids()[0];
    assert!(alive(p0));

    // conn 1 attaches: conn 0 is retired (server killed, stream reset), the
    // new conn is persisted and served.
    let mut b1 = connect(s.b(1)).await;
    assert_eq!(next(&mut events).await, TunnelEvent::Retired { conn: 0 });
    assert_eq!(next(&mut events).await, TunnelEvent::Serving { conn: 1 });
    assert_eq!(*s.persisted.lock().unwrap(), [1]);
    assert!(!alive(p0), "conn 0's server is gone");
    assert_reset(&mut b0).await;
    echo(&mut b1, b"after the switch").await;

    // And again: A now waits on conn 2.
    let mut b2 = connect(s.b(2)).await;
    assert_eq!(next(&mut events).await, TunnelEvent::Retired { conn: 1 });
    assert_eq!(next(&mut events).await, TunnelEvent::Serving { conn: 2 });
    assert_reset(&mut b1).await;
    echo(&mut b2, b"two").await;
    assert_eq!(*s.persisted.lock().unwrap(), [1, 2]);

    // B closing its side cleanly ends the server, and A's FIN reaches B.
    b2.shutdown().await.unwrap();
    let mut rest = Vec::new();
    tokio::time::timeout(T, b2.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rest, b"");
    match next(&mut events).await {
        TunnelEvent::Ended { conn: 2, end } => {
            assert_eq!(end, ServeEnd::Closed);
        }
        e => panic!("{e:?}"),
    }

    tokio::time::timeout(T, end.close()).await.unwrap();
    for pid in cat.pids() {
        assert!(!alive(pid), "no server process left");
    }
    assert_eq!(cat.pids().len(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_conn_is_refused_while_the_sandbox_is_not_running() {
    let s = setup(0, false).await;
    let cat = Arc::new(Cat::default());
    cat.stopped.store(true, Ordering::SeqCst);
    let (end, mut events) = TunnelEnd::start(s.a.clone(), cat.clone()).unwrap();
    let mut b0 = connect(s.b(0)).await;
    assert_eq!(
        next(&mut events).await,
        TunnelEvent::Refused {
            conn: 0,
            why: Refusal::NotRunning(Some(SandboxState::Stopped)),
        }
    );
    assert_reset(&mut b0).await;
    assert!(cat.pids().is_empty(), "no server started");

    // Running again: B's next conn is served.
    cat.stopped.store(false, Ordering::SeqCst);
    let mut b1 = connect(s.b(1)).await;
    assert_eq!(next(&mut events).await, TunnelEvent::Retired { conn: 0 });
    assert_eq!(next(&mut events).await, TunnelEvent::Serving { conn: 1 });
    echo(&mut b1, b"ok").await;
    end.close().await;
    assert!(!alive(cat.pids()[0]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn freeze_ends_every_server_and_refuses_later_attaches() {
    let s = setup(0, false).await;
    let cat = Arc::new(Cat::default());
    let (end, mut events) = TunnelEnd::start(s.a.clone(), cat.clone()).unwrap();
    let mut b0 = connect(s.b(0)).await;
    assert_eq!(next(&mut events).await, TunnelEvent::Serving { conn: 0 });
    echo(&mut b0, b"before").await;
    let link = end.link_state();

    tokio::time::timeout(T, end.freeze()).await.unwrap();
    assert_eq!(
        next(&mut events).await,
        TunnelEvent::Status(TunnelStatus::Frozen)
    );
    // Returned only once the server is gone.
    assert!(!alive(cat.pids()[0]));
    assert_eq!(*link.borrow(), TunnelLink::Idle);
    assert_reset(&mut b0).await;

    // B's master restarts as conn 1: refused, no server started.
    let mut b1 = connect(s.b(1)).await;
    assert_eq!(
        next(&mut events).await,
        TunnelEvent::Refused {
            conn: 1,
            why: Refusal::Frozen,
        }
    );
    assert_reset(&mut b1).await;
    assert_eq!(cat.pids().len(), 1);
    assert!(s.persisted.lock().unwrap().is_empty(), "conn didn't move");
    end.close().await;
}

/// `allow_attach` is asked before each new connection is served: while it
/// says yes the attach is served; once it says no the attach is refused
/// (RST, no server started, `conn` not persisted) and the status becomes
/// `Withdrawn`, which stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allow_attach_false_refuses_the_connection_and_withdraws() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let mut s = setup(0, false).await;
    let allow = Arc::new(AtomicBool::new(true));
    let asked = Arc::new(AtomicUsize::new(0));
    let (a, n) = (Arc::clone(&allow), Arc::clone(&asked));
    s.a.allow_attach = Arc::new(move || {
        n.fetch_add(1, Ordering::SeqCst);
        a.load(Ordering::SeqCst)
    });
    let cat = Arc::new(Cat::default());
    let (end, mut events) = TunnelEnd::start(s.a.clone(), cat.clone()).unwrap();
    let mut b0 = connect(s.b(0)).await;
    assert_eq!(next(&mut events).await, TunnelEvent::Serving { conn: 0 });
    echo(&mut b0, b"yes").await;
    // Asked at the attach and again before the connection is served.
    assert_eq!(asked.load(Ordering::SeqCst), 2);

    // The pair is no longer held: conn 1 is refused and nothing is served.
    allow.store(false, Ordering::SeqCst);
    let mut b1 = connect(s.b(1)).await;
    let status = end.status();
    let refused = until(&mut events, |e| matches!(e, TunnelEvent::Refused { .. })).await;
    assert_eq!(
        refused,
        TunnelEvent::Refused {
            conn: 1,
            why: Refusal::Withdrawn,
        }
    );
    assert_reset(&mut b1).await;
    // The connection being served ends with it (F1): stopped, its stream
    // reset, its server process gone.
    assert_reset(&mut b0).await;
    assert!(!alive(cat.pids()[0]));
    assert_eq!(*status.borrow(), TunnelStatus::Withdrawn);
    assert_eq!(cat.pids().len(), 1, "no server for the refused conn");
    assert!(s.persisted.lock().unwrap().is_empty(), "conn didn't move");

    // Saying yes again does not bring it back: a withdrawn tunnel end
    // refuses every later attach, the answer being checked once more.
    allow.store(true, Ordering::SeqCst);
    assert!(
        matches!(*status.borrow(), TunnelStatus::Withdrawn),
        "the status stays final"
    );
    end.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_the_tunnel_end_leaves_no_server_process() {
    let s = setup(0, false).await;
    let cat = Arc::new(Cat::default());
    let (end, mut events) = TunnelEnd::start(s.a.clone(), cat.clone()).unwrap();
    let mut b0 = connect(s.b(0)).await;
    assert_eq!(next(&mut events).await, TunnelEvent::Serving { conn: 0 });
    echo(&mut b0, b"x").await;
    drop(end);
    // Killed on drop.
    gone(cat.pids()[0]).await;
    assert_reset(&mut b0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn after_a_restart_conn_is_reset_and_the_next_one_served() {
    let s = setup(3, true).await;
    let cat = Arc::new(Cat::default());
    let (end, mut events) = TunnelEnd::start(s.a.clone(), cat.clone()).unwrap();
    // B's master from before A's restart, on conn 3: reset at once.
    let err = tokio::time::timeout(T, StreamConn::connect(s.b(3)))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset, "{err}");
    // B's next master, conn 4: served and persisted.
    let mut b4 = connect(s.b(4)).await;
    assert_eq!(next(&mut events).await, TunnelEvent::Retired { conn: 3 });
    assert_eq!(next(&mut events).await, TunnelEvent::Serving { conn: 4 });
    assert_eq!(*s.persisted.lock().unwrap(), [4]);
    echo(&mut b4, b"resumed").await;
    end.close().await;
}

/// The gate's answer changes between the attach and the serve (the persist
/// and the state check take time): the connection is not served.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_gate_that_flips_before_the_serve_refuses_the_connection() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let mut s = setup(0, false).await;
    let asked = Arc::new(AtomicUsize::new(0));
    let n = Arc::clone(&asked);
    // Yes at the attach, no from then on.
    s.a.allow_attach = Arc::new(move || n.fetch_add(1, Ordering::SeqCst) == 0);
    let cat = Arc::new(Cat::default());
    let (end, mut events) = TunnelEnd::start(s.a.clone(), cat.clone()).unwrap();
    let mut b0 = connect(s.b(0)).await;
    let ev = until(&mut events, |e| {
        matches!(e, TunnelEvent::Refused { .. } | TunnelEvent::Serving { .. })
    })
    .await;
    assert_eq!(
        ev,
        TunnelEvent::Refused {
            conn: 0,
            why: Refusal::Withdrawn
        }
    );
    assert_reset(&mut b0).await;
    assert_eq!(*end.status().borrow(), TunnelStatus::Withdrawn);
    assert!(cat.pids().is_empty(), "no server was started for it");
    end.close().await;
}

/// The served connection is stopped when the gate asked again says the pair
/// is gone, without any attach and without the orchestrator.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_served_connection_stops_when_the_gate_says_the_pair_is_gone() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let mut s = setup(0, false).await;
    let keep = Arc::new(AtomicBool::new(true));
    let k = Arc::clone(&keep);
    s.a.keep_serving = Arc::new(move || k.load(Ordering::SeqCst));
    s.a.limits.gate_poll = Duration::from_millis(50);
    let cat = Arc::new(Cat::default());
    let (end, mut events) = TunnelEnd::start(s.a.clone(), cat.clone()).unwrap();
    let mut b0 = connect(s.b(0)).await;
    assert_eq!(next(&mut events).await, TunnelEvent::Serving { conn: 0 });
    echo(&mut b0, b"yes").await;
    // Still held: it goes on past several polls.
    tokio::time::sleep(Duration::from_millis(300)).await;
    echo(&mut b0, b"again").await;
    keep.store(false, Ordering::SeqCst);
    let stopped = until(&mut events, |e| matches!(e, TunnelEvent::Stopped { .. })).await;
    assert_eq!(
        stopped,
        TunnelEvent::Stopped {
            conn: 0,
            why: Refusal::Withdrawn,
        }
    );
    assert_reset(&mut b0).await;
    assert_eq!(*end.status().borrow(), TunnelStatus::Withdrawn);
    end.close().await;
}

/// A gate whose look hangs (a store that doesn't answer) does not hold up
/// the tunnel end: the connection is served meanwhile, the look is not
/// asked twice at once, each poll without an answer is counted by the late
/// gate, and that one ends the connection as a withdrawal (N5).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_gate_look_that_hangs_is_counted_and_never_blocks_the_tunnel_end() {
    use std::sync::atomic::{AtomicU32, Ordering};
    let mut s = setup(0, false).await;
    let (release, held) = std::sync::mpsc::channel::<()>();
    let held = std::sync::Mutex::new(held);
    let asked = Arc::new(AtomicU32::new(0));
    let late = Arc::new(AtomicU32::new(0));
    let (n, l) = (Arc::clone(&asked), Arc::clone(&late));
    s.a.keep_serving = Arc::new(move || {
        n.fetch_add(1, Ordering::SeqCst);
        // Hangs until the test lets go.
        let _ = held.lock().unwrap().recv();
        true
    });
    s.a.keep_serving_late = Arc::new(move || l.fetch_add(1, Ordering::SeqCst) < 3);
    s.a.limits.gate_poll = Duration::from_millis(50);
    let cat = Arc::new(Cat::default());
    let (end, mut events) = TunnelEnd::start(s.a.clone(), cat.clone()).unwrap();
    let mut b0 = connect(s.b(0)).await;
    assert_eq!(next(&mut events).await, TunnelEvent::Serving { conn: 0 });
    // Served while the look hangs.
    echo(&mut b0, b"yes").await;
    let stopped = until(&mut events, |e| matches!(e, TunnelEvent::Stopped { .. })).await;
    assert_eq!(
        stopped,
        TunnelEvent::Stopped {
            conn: 0,
            why: Refusal::Withdrawn,
        }
    );
    assert_eq!(asked.load(Ordering::SeqCst), 1, "one look at a time");
    assert_eq!(
        late.load(Ordering::SeqCst),
        4,
        "three late looks pass, the fourth stops"
    );
    assert_eq!(*end.status().borrow(), TunnelStatus::Withdrawn);
    drop(release);
    end.close().await;
}

#[tokio::test]
async fn a_foreign_stream_url_is_refused_at_start() {
    let s = setup(0, false).await;
    let mut a = s.a.clone();
    a.stream_url = "wss://elsewhere.example/v1/stream".into();
    let err = TunnelEnd::start(a, Arc::new(Cat::default())).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
}

/// Skips events until one matches.
async fn until(rx: &mut TunnelEvents, want: impl Fn(&TunnelEvent) -> bool) -> TunnelEvent {
    loop {
        let e = next(rx).await;
        if want(&e) {
            return e;
        }
    }
}

/// A wall clock the test moves forward (the machine sleeping).
fn jumping_clock() -> (
    batonly_client::mode3::tunnel_end::WallClock,
    Arc<AtomicU64>,
    SystemTime,
) {
    let jump = Arc::new(AtomicU64::new(0));
    let j = Arc::clone(&jump);
    let base = SystemTime::now();
    (
        Arc::new(move || base + Duration::from_secs(j.load(Ordering::SeqCst))),
        jump,
        base,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_deadline_stops_the_session_and_the_sandbox_and_ends_waiting() {
    let mut s = setup(0, false).await;
    // Wall-clock time that jumps, as after a sleep: Tokio's clock would
    // still be an hour short.
    let (clock, jump, base) = jumping_clock();
    s.a.wall_clock = clock;
    s.a.deadline = Some(base + Duration::from_hours(1));
    s.a.limits.deadline_poll = Duration::from_millis(100);
    let cat = Arc::new(Cat::default());
    let (end, mut events) = TunnelEnd::start(s.a.clone(), cat.clone()).unwrap();
    let mut status = end.status();
    let mut b0 = connect(s.b(0)).await;
    assert_eq!(next(&mut events).await, TunnelEvent::Serving { conn: 0 });
    echo(&mut b0, b"in time").await;
    jump.store(7200, Ordering::SeqCst);
    tokio::time::timeout(T, status.wait_for(|s| *s == TunnelStatus::DeadlinePassed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        until(&mut events, |e| matches!(e, TunnelEvent::Stopped { .. })).await,
        TunnelEvent::Stopped {
            conn: 0,
            why: Refusal::Deadline
        }
    );
    assert_eq!(
        until(&mut events, |e| matches!(
            e,
            TunnelEvent::SandboxStopped { .. }
        ))
        .await,
        TunnelEvent::SandboxStopped { error: None }
    );
    assert_eq!(cat.sandbox_stops.load(Ordering::SeqCst), 1);
    assert!(!alive(cat.pids()[0]));
    assert_reset(&mut b0).await;
    assert_eq!(*end.link_state().borrow(), TunnelLink::Idle);
    // The waiters are gone: conn 1 never opens (an abandoned waiter may
    // still deliver its RST, which the stream does for up to 10 s).
    let r = tokio::time::timeout(QUIET, StreamConn::connect(s.b(1))).await;
    assert!(!matches!(r, Ok(Ok(_))), "conn 1 opened after the deadline");
    assert_eq!(cat.pids().len(), 1);
    assert!(s.persisted.lock().unwrap().is_empty());
    end.close().await;
    assert_eq!(*status.borrow(), TunnelStatus::DeadlinePassed, "final");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_deadline_leaves_a_frozen_sandbox_to_the_copy_out() {
    // Review of d6f86cd: once A has frozen the tunnel for copy-out, the
    // deadline must not stop the sandbox under it.
    let mut s = setup(0, false).await;
    let (clock, jump, base) = jumping_clock();
    s.a.wall_clock = clock;
    s.a.deadline = Some(base + Duration::from_hours(1));
    s.a.limits.deadline_poll = Duration::from_millis(100);
    let cat = Arc::new(Cat::default());
    let (end, mut events) = TunnelEnd::start(s.a.clone(), cat.clone()).unwrap();
    let status = end.status();
    let mut b0 = connect(s.b(0)).await;
    assert_eq!(next(&mut events).await, TunnelEvent::Serving { conn: 0 });
    echo(&mut b0, b"before the freeze").await;
    tokio::time::timeout(T, end.freeze()).await.unwrap();
    assert_eq!(
        next(&mut events).await,
        TunnelEvent::Status(TunnelStatus::Frozen)
    );
    jump.store(7200, Ordering::SeqCst);
    // B's conn 1 attaches with the wall clock beyond the deadline: the
    // tunnel end handles it (refused as frozen, not as past the deadline)
    // and goes round again with the deadline long passed.
    let mut b1 = connect(s.b(1)).await;
    assert_eq!(
        next(&mut events).await,
        TunnelEvent::Refused {
            conn: 1,
            why: Refusal::Frozen,
        }
    );
    assert_reset(&mut b1).await;
    assert_eq!(*status.borrow(), TunnelStatus::Frozen);
    tokio::time::timeout(T, end.close()).await.unwrap();
    // Everything the tunnel end did after the freeze: it only closed.
    assert_eq!(
        rest(&mut events).await,
        [TunnelEvent::Status(TunnelStatus::Closed)]
    );
    assert_eq!(
        cat.sandbox_stops.load(Ordering::SeqCst),
        0,
        "no stop after freeze"
    );
}

/// The events left once the tunnel end is gone.
async fn rest(rx: &mut TunnelEvents) -> Vec<TunnelEvent> {
    let mut all = Vec::new();
    while let Some(e) = tokio::time::timeout(T, rx.recv()).await.unwrap() {
        all.push(e);
    }
    all
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_past_the_deadline_serves_and_waits_for_nothing() {
    let mut s = setup(0, false).await;
    s.a.deadline = Some(SystemTime::now());
    let cat = Arc::new(Cat::default());
    let (end, _events) = TunnelEnd::start(s.a.clone(), cat.clone()).unwrap();
    let mut status = end.status();
    tokio::time::timeout(T, status.wait_for(|s| *s == TunnelStatus::DeadlinePassed))
        .await
        .unwrap()
        .unwrap();
    // Nobody waits on conn 0: B's connect neither attaches nor is reset.
    assert!(
        tokio::time::timeout(QUIET, StreamConn::connect(s.b(0)))
            .await
            .is_err()
    );
    assert_eq!(cat.pids(), [] as [u32; 0]);
    end.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sandbox_found_stopped_after_the_server_started_is_stopped() {
    let s = setup(0, false).await;
    let cat = Arc::new(Cat::default());
    // The recheck (check 2) waits until the sandbox has stopped.
    cat.hold_from.store(2, Ordering::SeqCst);
    let (end, mut events) = TunnelEnd::start(s.a.clone(), cat.clone()).unwrap();
    let mut b0 = connect(s.b(0)).await;
    assert_eq!(next(&mut events).await, TunnelEvent::Serving { conn: 0 });
    // It stops between the first check and the second.
    eventually("the recheck to start", || cat.checks() == 2).await;
    cat.stopped.store(true, Ordering::SeqCst);
    cat.release();
    assert_eq!(
        next(&mut events).await,
        TunnelEvent::Stopped {
            conn: 0,
            why: Refusal::NotRunning(Some(SandboxState::Stopped)),
        }
    );
    assert_eq!(
        next(&mut events).await,
        TunnelEvent::SandboxStopped { error: None }
    );
    assert!(!alive(cat.pids()[0]));
    assert_reset(&mut b0).await;
    end.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sandbox_booted_again_behind_the_check_is_stopped() {
    let s = setup(0, false).await;
    let cat = Arc::new(Cat::default());
    *cat.boot.lock().unwrap() = Some("boot-1".into());
    // The recheck (check 2) waits until the sandbox has booted again.
    cat.hold_from.store(2, Ordering::SeqCst);
    let (end, mut events) = TunnelEnd::start(s.a.clone(), cat.clone()).unwrap();
    let mut b0 = connect(s.b(0)).await;
    assert_eq!(next(&mut events).await, TunnelEvent::Serving { conn: 0 });
    // Stopped and booted again by the handshake: running, but a new boot.
    eventually("the recheck to start", || cat.checks() == 2).await;
    *cat.boot.lock().unwrap() = Some("boot-2".into());
    cat.release();
    assert_eq!(
        next(&mut events).await,
        TunnelEvent::Stopped {
            conn: 0,
            why: Refusal::Rebooted,
        }
    );
    assert_eq!(
        next(&mut events).await,
        TunnelEvent::SandboxStopped { error: None }
    );
    assert_eq!(cat.sandbox_stops.load(Ordering::SeqCst), 1);
    assert_reset(&mut b0).await;
    end.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recheck_that_cannot_read_the_state_keeps_the_session() {
    let s = setup(0, false).await;
    let cat = Arc::new(Cat::default());
    *cat.boot.lock().unwrap() = Some("boot-1".into());
    // The first two rechecks (checks 2 and 3) fail; the third (check 4)
    // passes.
    *cat.unknown.lock().unwrap() = 2..4;
    let (end, mut events) = TunnelEnd::start(s.a.clone(), cat.clone()).unwrap();
    let mut b0 = connect(s.b(0)).await;
    assert_eq!(next(&mut events).await, TunnelEvent::Serving { conn: 0 });
    for _ in 0..2 {
        match next(&mut events).await {
            TunnelEvent::CheckUnavailable {
                conn: 0,
                retrying: true,
                ..
            } => {}
            e => panic!("{e:?}"),
        }
    }
    // The session survived both, and the third recheck has run.
    eventually("the third recheck", || cat.checks() == 4).await;
    echo(&mut b0, b"still here").await;
    assert_eq!(cat.sandbox_stops.load(Ordering::SeqCst), 0);
    assert!(alive(cat.pids()[0]));
    assert_eq!(*end.status().borrow(), TunnelStatus::Open);

    // A first check that can't read the state refuses: conn 1's (check 5).
    *cat.unknown.lock().unwrap() = 5..u32::MAX;
    let mut s1 = connect(s.b(1)).await;
    // Nothing came of the passing recheck: conn 0 ends by its retire.
    assert_eq!(next(&mut events).await, TunnelEvent::Retired { conn: 0 });
    match next(&mut events).await {
        TunnelEvent::Refused {
            conn: 1,
            why: Refusal::StateUnknown(_),
        } => {}
        e => panic!("{e:?}"),
    }
    assert_reset(&mut s1).await;
    assert_eq!(cat.sandbox_stops.load(Ordering::SeqCst), 0);
    end.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rechecking_gives_up_quietly_after_its_retries() {
    let mut s = setup(0, false).await;
    s.a.limits.recheck_retries = 2;
    let cat = Arc::new(Cat::default());
    // Every recheck (check 2 on) can't read the state.
    *cat.unknown.lock().unwrap() = 2..u32::MAX;
    let (end, mut events) = TunnelEnd::start(s.a.clone(), cat.clone()).unwrap();
    let mut b0 = connect(s.b(0)).await;
    assert_eq!(next(&mut events).await, TunnelEvent::Serving { conn: 0 });
    let mut seen = Vec::new();
    for _ in 0..3 {
        match next(&mut events).await {
            TunnelEvent::CheckUnavailable { retrying, .. } => seen.push(retrying),
            e => panic!("{e:?}"),
        }
    }
    assert_eq!(seen, [true, true, false]);
    echo(&mut b0, b"alive").await;
    assert_eq!(cat.sandbox_stops.load(Ordering::SeqCst), 0);
    end.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retires_past_the_burst_wait_for_the_rate() {
    // An interval no test run comes near, so "at once" and "not yet" don't
    // depend on the machine's speed.
    let mut s = setup(0, false).await;
    s.a.limits.retire_burst = 1;
    s.a.limits.retire_interval = Duration::from_hours(1);
    let cat = Arc::new(Cat::default());
    let (end, mut events) = TunnelEnd::start(s.a.clone(), cat.clone()).unwrap();
    let _b0 = connect(s.b(0)).await;
    assert_eq!(next(&mut events).await, TunnelEvent::Serving { conn: 0 });
    // The first retire is within the burst: conn 2 is waited on at once
    // (not an hour later).
    let _b1 = connect(s.b(1)).await;
    assert_eq!(next(&mut events).await, TunnelEvent::Retired { conn: 0 });
    assert_eq!(next(&mut events).await, TunnelEvent::Serving { conn: 1 });
    let mut b2 = connect(s.b(2)).await;
    assert_eq!(next(&mut events).await, TunnelEvent::Retired { conn: 1 });
    assert_eq!(next(&mut events).await, TunnelEvent::Serving { conn: 2 });
    // The second is past it: conn 3's waiter isn't open yet.
    assert!(
        tokio::time::timeout(QUIET, StreamConn::connect(s.b(3)))
            .await
            .is_err(),
        "conn 3 attached within the interval"
    );
    // conn 2 is served meanwhile.
    echo(&mut b2, b"rate").await;
    end.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retire_past_the_rate_opens_the_next_waiter_an_interval_later() {
    let mut s = setup(0, false).await;
    // No burst: the first retire already waits for the rate.
    s.a.limits.retire_burst = 0;
    let interval = Duration::from_secs(2);
    s.a.limits.retire_interval = interval;
    let cat = Arc::new(Cat::default());
    let (end, mut events) = TunnelEnd::start(s.a.clone(), cat.clone()).unwrap();
    let _b0 = connect(s.b(0)).await;
    assert_eq!(next(&mut events).await, TunnelEvent::Serving { conn: 0 });
    // Before conn 1 attaches, so before its retire: conn 2's waiter opens
    // an interval after the retire, so no sooner than an interval from here,
    // however slow the machine.
    let before = std::time::Instant::now();
    let _b1 = connect(s.b(1)).await;
    assert_eq!(next(&mut events).await, TunnelEvent::Retired { conn: 0 });
    assert_eq!(next(&mut events).await, TunnelEvent::Serving { conn: 1 });
    // ... and it does open.
    let mut b2 = connect(s.b(2)).await;
    let waited = before.elapsed();
    assert!(waited >= interval, "{waited:?}");
    assert_eq!(next(&mut events).await, TunnelEvent::Retired { conn: 1 });
    assert_eq!(next(&mut events).await, TunnelEvent::Serving { conn: 2 });
    echo(&mut b2, b"rate").await;
    end.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn too_many_retires_in_the_window_end_waiting_with_a_final_status() {
    let mut s = setup(0, false).await;
    s.a.limits.max_retires = 2;
    let cat = Arc::new(Cat::default());
    let (end, mut events) = TunnelEnd::start(s.a.clone(), cat.clone()).unwrap();
    let _b0 = connect(s.b(0)).await;
    assert_eq!(next(&mut events).await, TunnelEvent::Serving { conn: 0 });
    let _b1 = connect(s.b(1)).await;
    assert_eq!(next(&mut events).await, TunnelEvent::Retired { conn: 0 });
    assert_eq!(next(&mut events).await, TunnelEvent::Serving { conn: 1 });
    let mut b2 = connect(s.b(2)).await;
    assert_eq!(next(&mut events).await, TunnelEvent::Retired { conn: 1 });
    let limit = TunnelStatus::ChurnLimit { retires: 2 };
    assert_eq!(next(&mut events).await, TunnelEvent::Status(limit.clone()));
    assert_eq!(next(&mut events).await, TunnelEvent::Serving { conn: 2 });
    assert_eq!(*end.status().borrow(), limit);
    // The served one continues; conn 3 finds nobody.
    echo(&mut b2, b"still").await;
    assert!(
        tokio::time::timeout(QUIET, StreamConn::connect(s.b(3)))
            .await
            .is_err(),
        "conn 3 attached"
    );
    let status = end.status();
    end.close().await;
    assert_eq!(*status.borrow(), limit, "a final status stays");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_persist_refuses_the_new_conn_and_keeps_the_old() {
    let mut s = setup(0, false).await;
    let tries = Arc::new(Mutex::new(0u32));
    let t = Arc::clone(&tries);
    s.a.persist = Arc::new(move |_| {
        *t.lock().unwrap() += 1;
        Err(std::io::Error::other("disk full"))
    });
    let cat = Arc::new(Cat::default());
    let (end, mut events) = TunnelEnd::start(s.a.clone(), cat.clone()).unwrap();
    let status = end.status();
    let mut b0 = connect(s.b(0)).await;
    assert_eq!(next(&mut events).await, TunnelEvent::Serving { conn: 0 });
    let mut b1 = connect(s.b(1)).await;
    let failed = TunnelStatus::PersistFailed {
        conn: 1,
        error: "disk full".into(),
    };
    assert_eq!(next(&mut events).await, TunnelEvent::Status(failed.clone()));
    assert_eq!(*status.borrow(), failed);
    assert_eq!(*tries.lock().unwrap(), 2, "tried twice");
    assert_reset(&mut b1).await;
    // conn 0 is still current and served.
    echo(&mut b0, b"still conn 0").await;
    assert_eq!(cat.pids().len(), 1);
    end.close().await;
    assert_eq!(*status.borrow(), failed, "a final status stays");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_persist_that_fails_once_is_retried() {
    let mut s = setup(0, false).await;
    let tries = Arc::new(Mutex::new(Vec::new()));
    let t = Arc::clone(&tries);
    s.a.persist = Arc::new(move |c| {
        let mut t = t.lock().unwrap();
        t.push(c);
        if t.len() == 1 {
            Err(std::io::Error::other("busy"))
        } else {
            Ok(())
        }
    });
    let cat = Arc::new(Cat::default());
    let (end, mut events) = TunnelEnd::start(s.a.clone(), cat.clone()).unwrap();
    let _b0 = connect(s.b(0)).await;
    assert_eq!(next(&mut events).await, TunnelEvent::Serving { conn: 0 });
    let mut b1 = connect(s.b(1)).await;
    assert_eq!(next(&mut events).await, TunnelEvent::Retired { conn: 0 });
    assert_eq!(next(&mut events).await, TunnelEvent::Serving { conn: 1 });
    assert_eq!(*tries.lock().unwrap(), [1, 1]);
    echo(&mut b1, b"ok").await;
    end.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn freeze_does_not_wait_for_a_persist_in_flight() {
    let mut s = setup(0, false).await;
    // A persist stuck on a slow disk until the test lets it go (after the
    // freeze returned).
    let gate = Arc::new(PersistGate::default());
    let _open = OpenOnDrop(Arc::clone(&gate));
    let g = Arc::clone(&gate);
    s.a.persist = Arc::new(move |_| {
        g.wait();
        Ok(())
    });
    let cat = Arc::new(Cat::default());
    let (end, mut events) = TunnelEnd::start(s.a.clone(), cat.clone()).unwrap();
    let _b0 = connect(s.b(0)).await;
    assert_eq!(next(&mut events).await, TunnelEvent::Serving { conn: 0 });
    let mut b1 = connect(s.b(1)).await;
    eventually("conn 1's persist to start", || {
        gate.entered.load(Ordering::SeqCst)
    })
    .await;
    // The persist can't finish before the freeze returns.
    tokio::time::timeout(T, end.freeze())
        .await
        .expect("freeze returns while the persist is stuck");
    assert_eq!(
        next(&mut events).await,
        TunnelEvent::Status(TunnelStatus::Frozen)
    );
    assert_eq!(
        next(&mut events).await,
        TunnelEvent::Refused {
            conn: 1,
            why: Refusal::Frozen
        }
    );
    assert!(!alive(cat.pids()[0]));
    assert_reset(&mut b1).await;
    assert_eq!(*end.status().borrow(), TunnelStatus::Frozen);
    gate.open();
    end.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn freeze_does_not_wait_for_a_state_check_in_flight() {
    let s = setup(0, false).await;
    let cat = Arc::new(Cat::default());
    cat.hang.store(true, Ordering::SeqCst);
    let (end, mut events) = TunnelEnd::start(s.a.clone(), cat.clone()).unwrap();
    let mut b0 = connect(s.b(0)).await;
    eventually("conn 0's check to start", || cat.checks() == 1).await;
    // The check never answers (and doesn't time out within the backstop):
    // the freeze returning at all shows it didn't wait.
    tokio::time::timeout(T, end.freeze())
        .await
        .expect("freeze returns while the check hangs");
    assert_eq!(
        next(&mut events).await,
        TunnelEvent::Status(TunnelStatus::Frozen)
    );
    assert_eq!(
        next(&mut events).await,
        TunnelEvent::Refused {
            conn: 0,
            why: Refusal::Frozen
        }
    );
    assert_reset(&mut b0).await;
    assert_eq!(cat.pids(), [] as [u32; 0]);
    end.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_state_check_that_hangs_times_out_and_refuses() {
    let mut s = setup(0, false).await;
    s.a.limits.check_timeout = Duration::from_millis(300);
    let cat = Arc::new(Cat::default());
    cat.hang.store(true, Ordering::SeqCst);
    let (end, mut events) = TunnelEnd::start(s.a.clone(), cat.clone()).unwrap();
    let mut b0 = connect(s.b(0)).await;
    match next(&mut events).await {
        TunnelEvent::Refused {
            conn: 0,
            why: Refusal::StateUnknown(_),
        } => {}
        e => panic!("{e:?}"),
    }
    assert_reset(&mut b0).await;
    end.close().await;
}
