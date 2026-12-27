//! The control socket's tests (#387 E1, E2b): framing and limits, the peer
//! check with an injected peer uid, refusal shapes, the `hello` rules, the
//! lane rule (a pause is a queue row, never a direct write), the stale
//! socket and the folder checks, and real round trips over a socket in a
//! temporary folder. Nothing here signals a process.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use batonly_relay_client::device_dir;

use crate::daemon::DaemonLock;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::Notify;

use super::frame::{self, LineReader};
use super::path::{self, Problem};
use super::server::{Backend, CommandStatus, HelloInfo, Limits, PeerUid};
use super::{DaemonLink, Running};
use crate::daemon::events::EventLog;
use crate::daemon::status::{Fixed, StatusBoard};

/// A status board with no daemon behind it (its counts are zero until
/// [`StatusBoard::set_live`]).
fn test_board(fixed: Fixed) -> Arc<StatusBoard> {
    Arc::new(StatusBoard::new(
        Arc::new(EventLog::with_boot("boot-1")),
        Arc::new(crate::clock::SystemClock),
        fixed,
        None,
    ))
}

fn own_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// The peer uid the test says the connecting process has.
struct FixedPeer(u32);

impl PeerUid for FixedPeer {
    fn peer_uid(&self, _: &UnixStream) -> std::io::Result<u32> {
        Ok(self.0)
    }
}

/// A backend whose queued rows stay unfinished until the test finishes
/// them.
struct Fake {
    rows: Mutex<Vec<(Value, Option<Value>)>>,
    done: Notify,
    wakes: AtomicUsize,
    paused: Mutex<bool>,
    events: EventLog,
    /// How long `status` takes (a slow store).
    status_delay: Mutex<Duration>,
    /// The query the last `activity.list` asked for.
    activity_asked: Mutex<Option<crate::daemon::activity::ActivityQuery>>,
}

impl Default for Fake {
    fn default() -> Self {
        Self {
            rows: Mutex::default(),
            done: Notify::new(),
            wakes: AtomicUsize::new(0),
            paused: Mutex::new(false),
            events: EventLog::with_boot("boot-1"),
            status_delay: Mutex::new(Duration::ZERO),
            activity_asked: Mutex::new(None),
        }
    }
}

impl Fake {
    fn finish(&self, n: i64, v: Value) {
        let i = usize::try_from(n - 1).unwrap();
        self.rows.lock().unwrap()[i].1 = Some(v);
        self.done.notify_waiters();
    }

    fn bodies(&self) -> Vec<Value> {
        self.rows
            .lock()
            .unwrap()
            .iter()
            .map(|(b, _)| b.clone())
            .collect()
    }
}

impl Backend for Fake {
    fn hello(&self) -> HelloInfo {
        HelloInfo {
            connector_version: "0.0.0-test".into(),
            boot: "boot-1".into(),
            started_at: "2026-12-02T00:00:00Z".into(),
            restart_needed: false,
        }
    }
    fn status(&self) -> Result<Value, Value> {
        let delay = *self.status_delay.lock().unwrap();
        std::thread::sleep(delay);
        Ok(json!({"connector": {"running": true}}))
    }
    fn paused(&self) -> Result<bool, Value> {
        Ok(*self.paused.lock().unwrap())
    }
    fn sharing_after(&self, n: i64) -> Result<bool, Value> {
        let skip = usize::try_from(n).unwrap();
        Ok(self.rows.lock().unwrap().iter().skip(skip).any(|(b, _)| {
            b["op"]
                .as_str()
                .is_some_and(|op| op.starts_with("sharing."))
        }))
    }
    fn approvals(&self) -> Result<Vec<Value>, Value> {
        Ok(Vec::new())
    }
    fn activity(&self, q: crate::daemon::activity::ActivityQuery) -> Result<Value, Value> {
        *self.activity_asked.lock().unwrap() = Some(q);
        Ok(json!({"connector_running": true, "running": [], "waiting": [], "recent": []}))
    }
    fn peers(&self) -> Result<Value, Value> {
        Ok(json!({"peers": []}))
    }
    fn grants(&self) -> Result<Value, Value> {
        Ok(json!({"grants": []}))
    }
    fn config_get(&self) -> Result<Value, Value> {
        Ok(json!({"config": {}, "file_hash": "h", "backups": []}))
    }
    fn config_diff(&self, _: &Value) -> Result<Value, Value> {
        Ok(json!({"preview_id": "p", "changes": [], "restart_needed": false, "live": []}))
    }
    fn command_status(&self, n: i64) -> Result<CommandStatus, Value> {
        let rows = self.rows.lock().unwrap();
        let Some((_, r)) = usize::try_from(n - 1).ok().and_then(|i| rows.get(i)) else {
            return Ok(CommandStatus::Unknown);
        };
        Ok(r.clone()
            .map_or(CommandStatus::Waiting, CommandStatus::Done))
    }
    fn enqueue(&self, body: &Value) -> Result<i64, Value> {
        let mut rows = self.rows.lock().unwrap();
        rows.push((body.clone(), None));
        Ok(i64::try_from(rows.len()).unwrap())
    }
    fn result(&self, n: i64) -> Result<Option<Value>, Value> {
        let i = usize::try_from(n - 1).unwrap();
        Ok(self.rows.lock().unwrap()[i].1.clone())
    }
    fn started(&self, _: i64) -> bool {
        false
    }
    fn wake(&self) {
        self.wakes.fetch_add(1, Ordering::SeqCst);
    }
    fn done(&self) -> &Notify {
        &self.done
    }
    fn events(&self) -> &EventLog {
        &self.events
    }
}

/// A data directory with its private `connector/` folder, and its lock.
fn data_dir() -> (tempfile::TempDir, DaemonLock) {
    let d = tempfile::tempdir().unwrap();
    device_dir::private_dir(d.path()).unwrap();
    device_dir::private_dir(&crate::daemon::connector_dir(d.path())).unwrap();
    let lock = DaemonLock::take(d.path()).unwrap().unwrap();
    // These tests use the default path (no per-user folder is offered):
    // it must fit, which a long system temp folder would break.
    let socket = std::path::absolute(d.path())
        .unwrap()
        .join("connector")
        .join(path::SOCKET_NAME);
    assert!(
        socket.as_os_str().len() <= path::PATH_MAX_BYTES,
        "the temp folder is too long for the default socket path: {}",
        socket.display()
    );
    (d, lock)
}

/// A stand-in for the per-user temporary folder (macOS `$TMPDIR`, Linux
/// `$XDG_RUNTIME_DIR`): private (0700, the user's own), removed when
/// dropped, and never under the system temp folder, which on Linux is
/// `/tmp` and refused as a fallback base (`shared_temp`). It goes under
/// `$HOME` (short on CI runners and here), else the crate's folder, and is
/// short enough that `<base>/batonly-<16 hex>/control.sock` fits in
/// [`path::PATH_MAX_BYTES`]; the asserts say so if a machine's layout
/// breaks that, rather than a test failing for another reason.
fn private_base() -> tempfile::TempDir {
    let parent = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|h| h.is_absolute() && h.is_dir())
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")));
    let base = tempfile::Builder::new()
        .prefix(".bct")
        .tempdir_in(&parent)
        .unwrap();
    // `tempfile` makes it 0700 and ours already; set it again explicitly.
    // `device_dir::private_dir` is not used: it also refuses a folder whose
    // PARENT another user can write to, which a CI runner's home can be
    // (`/home/runner`), and the code under test checks the base itself only.
    std::fs::set_permissions(
        base.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let p = base.path();
    assert!(
        !p.components().any(|c| c == std::path::Component::ParentDir),
        "{}",
        p.display()
    );
    assert!(
        !p.starts_with("/tmp") && !p.starts_with("/private/tmp"),
        "{}",
        p.display()
    );
    let longest = p
        .join(format!("batonly-{}", "0".repeat(16)))
        .join(path::SOCKET_NAME);
    assert!(
        longest.as_os_str().len() <= path::PATH_MAX_BYTES,
        "the stand-in base {} is too long for a socket path",
        p.display()
    );
    assert_eq!(path::check_folder(p, own_uid()), Ok(()));
    base
}

fn no_env(_: &str) -> Option<OsString> {
    None
}

struct Setup {
    dir: tempfile::TempDir,
    _lock: DaemonLock,
    running: Option<Running>,
    fake: Arc<Fake>,
}

impl Setup {
    fn path(&self) -> PathBuf {
        self.running.as_ref().unwrap().path().to_path_buf()
    }

    async fn client(&self) -> Client {
        Client::connect(&self.path()).await
    }
}

fn setup_with(limits: Limits, peer: u32) -> Setup {
    let (dir, lock) = data_dir();
    let fake = Arc::new(Fake::default());
    let running = super::start_with(
        &lock,
        Arc::clone(&fake) as Arc<dyn Backend>,
        limits,
        Arc::new(FixedPeer(peer)),
        &no_env,
    );
    assert!(running.is_some(), "no socket");
    Setup {
        dir,
        _lock: lock,
        running,
        fake,
    }
}

fn setup(limits: Limits) -> Setup {
    setup_with(limits, own_uid())
}

struct Client {
    rd: BufReader<OwnedReadHalf>,
    wr: OwnedWriteHalf,
}

impl Client {
    async fn connect(path: &Path) -> Self {
        let s = UnixStream::connect(path).await.unwrap();
        let (rd, wr) = s.into_split();
        Self {
            rd: BufReader::new(rd),
            wr,
        }
    }

    async fn send_raw(&mut self, bytes: &[u8]) {
        let _ = self.wr.write_all(bytes).await;
    }

    async fn send(&mut self, v: &Value) {
        let mut line = v.to_string().into_bytes();
        line.push(b'\n');
        self.send_raw(&line).await;
    }

    /// The next line, or `None` once the server closed.
    async fn recv(&mut self) -> Option<Value> {
        let mut line = String::new();
        // A bound for a hung server, not a measure of its speed: a loaded
        // runner took more than 5 s once (#1066).
        let n = tokio::time::timeout(Duration::from_secs(60), self.rd.read_line(&mut line))
            .await
            .expect("no line within 60 s")
            .unwrap_or(0);
        (n > 0).then(|| serde_json::from_str(&line).unwrap())
    }

    /// Send `msg` and return its final line (past any `progress`).
    async fn answer(&mut self, msg: Value) -> Value {
        self.send(&msg).await;
        loop {
            let v = self.recv().await.unwrap();
            if v.get("progress").is_none() {
                return v;
            }
        }
    }

    async fn hello(&mut self) -> Value {
        self.send(&json!({"id": "h", "op": "hello", "params": {"versions": [1], "client": "cli", "client_version": "0.1.0"}}))
            .await;
        let v = self.recv().await.unwrap();
        assert_eq!(v["ok"], true, "{v}");
        v
    }
}

/// The refusal shape of ui-contract.md § 5.2: `command_refusal` plus `id`.
fn assert_refusal(v: &Value, id: Option<&str>, code: &str) {
    assert_eq!(v["ok"], false, "{v}");
    assert_eq!(v["code"], code, "{v}");
    assert_eq!(v["reason"], code, "{v}");
    assert!(v["error"].is_string(), "{v}");
    assert!(v["params"].is_object(), "{v}");
    match id {
        Some(id) => assert_eq!(v["id"], id, "{v}"),
        None => assert!(v.get("id").is_none(), "{v}"),
    }
}

// ---- framing (no socket) ----

#[tokio::test]
async fn control_line_reader_splits_lines_and_bounds_them() {
    let (mut a, b) = tokio::io::duplex(1024);
    let mut r = LineReader::new(b, 8);
    a.write_all(b"12345678\nab").await.unwrap();
    r.read_some().await.unwrap();
    assert_eq!(r.take_line().unwrap().unwrap(), b"12345678");
    assert_eq!(r.take_line().unwrap(), None);
    assert!(r.has_partial());
    a.write_all(b"cdefghi").await.unwrap();
    r.read_some().await.unwrap();
    // "abcdefghi" is 9 bytes with no newline yet: over the limit already.
    assert_eq!(r.take_line(), Err(frame::TooLarge));
}

#[test]
fn control_requests_parse_only_in_their_one_shape() {
    let ok = frame::parse_request(br#"{"id":"a-1_Z","op":"status.get"}"#).unwrap();
    assert_eq!((ok.id.as_str(), ok.op.as_str()), ("a-1_Z", "status.get"));
    assert!(ok.params.is_empty());
    let p = frame::parse_request(br#"{"id":"a","op":"x","params":{"k":1}}"#).unwrap();
    assert_eq!(p.params["k"], 1);
    for (line, id) in [
        (&b"not json"[..], None),
        (b"[1]", None),
        (br#"{"op":"x"}"#, None),
        (br#"{"id":"","op":"x"}"#, None),
        (br#"{"id":"a b","op":"x"}"#, None),
        (br#"{"id":5,"op":"x"}"#, None),
        (br#"{"id":"a"}"#, Some("a")),
        (br#"{"id":"a","op":"x","params":[]}"#, Some("a")),
        (br#"{"id":"a","op":"x","extra":1}"#, Some("a")),
    ] {
        assert_eq!(
            frame::parse_request(line).unwrap_err().as_deref(),
            id,
            "{}",
            String::from_utf8_lossy(line)
        );
    }
    assert!(frame::valid_id(&"x".repeat(64)));
    assert!(!frame::valid_id(&"x".repeat(65)));
}

#[test]
fn control_hello_picks_the_highest_common_version() {
    assert_eq!(frame::choose_version(&[1, 2, 7]), Some(1));
    assert_eq!(frame::choose_version(&[2]), None);
    let ok = json!({"versions": [1], "client": "desktop", "client_version": "1.2.3"});
    assert!(frame::parse_hello(ok.as_object().unwrap()).is_some());
    for bad in [
        json!({}),
        json!({"versions": []}),
        json!({"versions": ["1"]}),
        json!({"versions": [1], "client": 3}),
        json!({"versions": [1], "client_version": "x".repeat(65)}),
    ] {
        assert!(
            frame::parse_hello(bad.as_object().unwrap()).is_none(),
            "{bad}"
        );
    }
}

#[test]
fn control_queued_results_keep_their_members_and_codes() {
    let ok = super::server::answer("r", json!({"ok": true, "since": "t", "canceled": []}));
    assert_eq!(
        ok,
        json!({"id": "r", "ok": true, "result": {"since": "t", "canceled": []}})
    );
    let refused = crate::daemon::command_refusal("queue_full", "full", json!({}));
    let v = super::server::answer("r", refused);
    assert_refusal(&v, Some("r"), "queue_full");
}

// ---- hello ----

#[tokio::test]
async fn control_hello_answers_versions_and_the_connector() {
    let s = setup(Limits::default());
    let mut c = s.client().await;
    let v = c.hello().await;
    assert_eq!(v["id"], "h");
    let r = &v["result"];
    assert_eq!(r["version"], 1);
    assert_eq!(
        r["features"],
        json!([
            "queue",
            "events",
            "status",
            "sharer",
            "grant_preview",
            "config_read",
            "config_write",
            "pairing",
            "invites",
            "lookup",
            "web_search",
            "friends"
        ])
    );
    assert_eq!(r["connector_version"], "0.0.0-test");
    assert_eq!(r["boot"], "boot-1");
    assert_eq!(r["restart_needed"], false);
    // A second hello is refused, and the connection stays.
    c.send(&json!({"id": "h2", "op": "hello", "params": {"versions": [1]}}))
        .await;
    assert_refusal(&c.recv().await.unwrap(), Some("h2"), "bad_request");
    c.send(&json!({"id": "s", "op": "status.get"})).await;
    assert_eq!(c.recv().await.unwrap()["ok"], true);
}

#[tokio::test]
async fn control_first_request_must_be_hello() {
    let s = setup(Limits::default());
    let mut c = s.client().await;
    c.send(&json!({"id": "a", "op": "status.get"})).await;
    assert_refusal(&c.recv().await.unwrap(), Some("a"), "hello_required");
    assert_eq!(c.recv().await, None, "not closed");
}

#[tokio::test]
async fn control_hello_without_a_common_version_is_refused() {
    let s = setup(Limits::default());
    let mut c = s.client().await;
    c.send(&json!({"id": "a", "op": "hello", "params": {"versions": [2, 3]}}))
        .await;
    let v = c.recv().await.unwrap();
    assert_refusal(&v, Some("a"), "api_version_unsupported");
    assert_eq!(v["params"]["supported"], json!([1]));
    assert_eq!(c.recv().await, None, "not closed");
    let mut c = s.client().await;
    c.send(&json!({"id": "a", "op": "hello", "params": {"versions": "1"}}))
        .await;
    assert_refusal(&c.recv().await.unwrap(), Some("a"), "bad_frame");
    assert_eq!(c.recv().await, None, "not closed");
}

#[tokio::test]
async fn control_hello_must_come_in_time() {
    let s = setup(Limits {
        hello_within: Duration::from_millis(150),
        ..Limits::default()
    });
    let mut c = s.client().await;
    assert_eq!(c.recv().await, None, "not closed without hello");
}

// ---- frames and limits ----

#[tokio::test]
async fn control_request_over_the_limit_is_refused_and_closed() {
    let s = setup(Limits {
        request_max: 128,
        ..Limits::default()
    });
    let mut c = s.client().await;
    c.hello().await;
    let big = json!({"id": "a", "op": "status.get", "params": {"pad": "x".repeat(200)}});
    c.send(&big).await;
    let v = c.recv().await.unwrap();
    assert_refusal(&v, None, "request_too_large");
    assert_eq!(v["params"]["limit_bytes"], 128);
    assert_eq!(c.recv().await, None, "not closed");
}

#[tokio::test]
async fn control_bad_frames_are_refused_and_closed() {
    let s = setup(Limits::default());
    for (raw, id) in [
        (&b"nonsense\n"[..], None),
        (b"{\"id\":\"a\",\"op\":\"status.get\",\"x\":1}\n", Some("a")),
        (b"{\"id\":\"a b\",\"op\":\"status.get\"}\n", None),
    ] {
        let mut c = s.client().await;
        c.hello().await;
        c.send_raw(raw).await;
        assert_refusal(&c.recv().await.unwrap(), id, "bad_frame");
        assert_eq!(c.recv().await, None, "not closed");
    }
}

#[tokio::test]
async fn control_line_must_arrive_whole_in_time() {
    let s = setup(Limits {
        line_within: Duration::from_millis(150),
        ..Limits::default()
    });
    let mut c = s.client().await;
    c.hello().await;
    c.send_raw(b"{\"id\":\"a\",").await;
    assert_eq!(c.recv().await, None, "a half line was waited for");
}

#[tokio::test]
async fn control_unknown_ops_are_unknown_command_and_the_connection_stays() {
    let s = setup(Limits::default());
    let mut c = s.client().await;
    c.hello().await;
    for op in [
        "test.panic",
        "test.hold",
        // Not built (skills, agent.try).
        "skill.approve",
        "agent.try",
        "nope",
    ] {
        c.send(&json!({"id": "u", "op": op})).await;
        assert_refusal(&c.recv().await.unwrap(), Some("u"), "unknown_command");
    }
    assert!(s.fake.bodies().is_empty(), "something was queued");
}

#[tokio::test]
async fn control_duplicate_request_id_is_refused() {
    let s = setup(Limits::default());
    let mut c = s.client().await;
    c.hello().await;
    c.send(&json!({"id": "r", "op": "sharing.resume", "params": {"confirmed": true}}))
        .await;
    assert_eq!(c.recv().await.unwrap()["progress"]["state"], "waiting");
    c.send(&json!({"id": "r", "op": "status.get"})).await;
    assert_refusal(&c.recv().await.unwrap(), Some("r"), "duplicate_request_id");
    // The params reach the queue body as they are, with the op.
    assert_eq!(
        s.fake.bodies(),
        vec![json!({"op": "sharing.resume", "confirmed": true})]
    );
}

#[tokio::test]
async fn control_in_flight_limit_spares_pause() {
    let s = setup(Limits {
        in_flight: 1,
        ..Limits::default()
    });
    let mut c = s.client().await;
    c.hello().await;
    c.send(&json!({"id": "r1", "op": "sharing.resume"})).await;
    assert_eq!(c.recv().await.unwrap()["progress"]["command"], 1);
    c.send(&json!({"id": "r2", "op": "status.get"})).await;
    let v = c.recv().await.unwrap();
    assert_refusal(&v, Some("r2"), "too_many_requests");
    assert_eq!(v["params"]["limit"], 1);
    assert!(v["params"]["retry_after_ms"].as_u64().unwrap() > 0);
    // A pause is never refused for load.
    c.send(&json!({"id": "p", "op": "sharing.pause"})).await;
    let v = c.recv().await.unwrap();
    assert_eq!(v["id"], "p");
    assert_eq!(v["progress"]["command"], 2);
}

#[tokio::test]
async fn control_queued_ops_per_minute_are_bounded() {
    let s = setup(Limits {
        queued_per_minute: 1,
        ..Limits::default()
    });
    let mut c = s.client().await;
    c.hello().await;
    c.send(&json!({"id": "r1", "op": "sharing.resume"})).await;
    assert_eq!(c.recv().await.unwrap()["progress"]["command"], 1);
    s.fake.finish(1, json!({"ok": true, "was_paused": true}));
    assert_eq!(
        c.recv().await.unwrap(),
        json!({"id": "r1", "ok": true, "result": {"was_paused": true}})
    );
    c.send(&json!({"id": "r2", "op": "sharing.resume"})).await;
    let v = c.recv().await.unwrap();
    assert_refusal(&v, Some("r2"), "too_many_requests");
    assert_eq!(v["params"]["limit"], 1);
    assert_eq!(s.fake.bodies().len(), 1, "the refused one was queued");
    // Reads are not queued ops.
    c.send(&json!({"id": "s", "op": "status.get"})).await;
    assert_eq!(c.recv().await.unwrap()["ok"], true);
}

#[tokio::test]
async fn control_connection_limit_closes_the_idle_one_first() {
    let s = setup(Limits {
        connections: 1,
        ..Limits::default()
    });
    let mut first = s.client().await;
    first.hello().await;
    let mut second = s.client().await;
    second.hello().await;
    assert_eq!(first.recv().await, None, "the idle one was not closed");
    // Now the one connection has a request in flight: nothing to close.
    second
        .send(&json!({"id": "r", "op": "sharing.resume"}))
        .await;
    assert!(second.recv().await.unwrap()["progress"].is_object());
    let mut third = s.client().await;
    let v = third.recv().await.unwrap();
    assert_refusal(&v, None, "too_many_connections");
    assert_eq!(v["params"]["limit"], 1);
    assert_eq!(third.recv().await, None);
}

#[tokio::test]
async fn control_idle_connection_is_closed() {
    let s = setup(Limits {
        idle_close: Duration::from_millis(150),
        ..Limits::default()
    });
    let mut c = s.client().await;
    c.hello().await;
    assert_eq!(c.recv().await, None, "an idle connection stayed open");
}

#[tokio::test]
async fn control_output_over_the_cap_closes_the_connection() {
    let s = setup(Limits {
        output_max: 16,
        ..Limits::default()
    });
    let mut c = s.client().await;
    c.send(&json!({"id": "h", "op": "hello", "params": {"versions": [1]}}))
        .await;
    assert_eq!(c.recv().await, None, "an answer over the cap was sent");
}

// ---- the peer check ----

#[tokio::test]
async fn control_peer_of_another_user_is_refused_before_a_byte_is_read() {
    let me = own_uid();
    let others = if me == 0 { vec![501] } else { vec![me + 1, 0] };
    for other in others {
        let s = setup_with(Limits::default(), other);
        let mut c = s.client().await;
        c.send(&json!({"id": "h", "op": "hello", "params": {"versions": [1]}}))
            .await;
        let v = c.recv().await.unwrap();
        assert_eq!(
            v,
            json!({"ok": false, "code": "peer_not_same_user", "params": {},
                "error": v["error"], "reason": "peer_not_same_user"}),
            "uid {other}"
        );
        assert_eq!(c.recv().await, None, "uid {other}: not closed");
    }
}

#[tokio::test]
async fn control_os_peer_check_reads_this_users_uid() {
    let (a, _b) = UnixStream::pair().unwrap();
    assert_eq!(super::server::OsPeer.peer_uid(&a).unwrap(), own_uid());
}

// ---- the lane rule ----

#[tokio::test]
async fn control_pause_is_a_queue_row_not_a_direct_write() {
    let (dir, lock) = data_dir();
    let wake = Arc::new(Notify::new());
    let done = Arc::new(Notify::new());
    let link = DaemonLink::new(
        dir.path(),
        Arc::clone(&wake),
        Arc::clone(&done),
        Arc::new(EventLog::with_boot("boot-1")),
        test_board(Fixed::default()),
    )
    .unwrap();
    let running = super::start_with(
        &lock,
        Arc::new(link),
        Limits::default(),
        Arc::new(FixedPeer(own_uid())),
        &no_env,
    )
    .unwrap();
    let mut c = Client::connect(running.path()).await;
    c.hello().await;
    let woken = wake.notified();
    tokio::pin!(woken);
    woken.as_mut().enable();
    c.send(&json!({"id": "p1", "op": "sharing.pause"})).await;
    let v = c.recv().await.unwrap();
    assert_eq!(v["progress"]["state"], "waiting", "{v}");
    let n = v["progress"]["command"].as_i64().unwrap();
    tokio::time::timeout(Duration::from_secs(5), woken)
        .await
        .expect("the executor was not woken");
    // The row is in the commands table, unfinished; the pause itself is
    // not written by the socket.
    let wire = crate::daemon::wire::WireStore::open(
        &crate::daemon::connector_dir(dir.path()).join("wire.sqlite"),
    )
    .unwrap();
    let rows = wire.pending_commands_limited(10).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].n, n);
    assert_eq!(rows[0].body, json!({"op": "sharing.pause"}));
    assert_eq!(
        crate::daemon::activity::sharing_paused(dir.path()).unwrap(),
        None
    );
    // A second pause while the first waits joins it.
    c.send(&json!({"id": "p2", "op": "sharing.pause"})).await;
    let v = c.recv().await.unwrap();
    assert_eq!(v["progress"]["command"], n, "{v}");
    assert_eq!(wire.pending_commands_limited(10).unwrap().len(), 1);
    // The executor's answer reaches both through the notifier.
    let result = json!({"ok": true, "since": "2026-12-02T00:00:00Z", "already_paused": false, "canceled": []});
    wire.finish_command(n, &result, batonly_core::types::Timestamp::now())
        .unwrap();
    done.notify_waiters();
    let mut answers = [c.recv().await.unwrap(), c.recv().await.unwrap()];
    answers.sort_by_key(|v| v["id"].as_str().unwrap().to_owned());
    for (v, id) in answers.iter().zip(["p1", "p2"]) {
        assert_eq!(
            *v,
            json!({"id": id, "ok": true, "result": {"since": "2026-12-02T00:00:00Z", "already_paused": false, "canceled": []}})
        );
    }
    running.shutdown().await;
}

#[tokio::test]
async fn control_reads_come_from_the_stores() {
    let (dir, lock) = data_dir();
    let link = DaemonLink::new(
        dir.path(),
        Arc::new(Notify::new()),
        Arc::new(Notify::new()),
        Arc::new(EventLog::with_boot("boot-1")),
        test_board(Fixed::default()),
    )
    .unwrap();
    let running = super::start_with(
        &lock,
        Arc::new(link),
        Limits::default(),
        Arc::new(FixedPeer(own_uid())),
        &no_env,
    )
    .unwrap();
    let mut c = Client::connect(running.path()).await;
    let hello = c.hello().await;
    c.send(&json!({"id": "s", "op": "status.get"})).await;
    let v = c.recv().await.unwrap();
    let r = &v["result"];
    assert_eq!(r["seq"], 0);
    assert_eq!(r["connector"]["running"], true);
    assert_eq!(r["connector"]["pid"], std::process::id());
    assert_eq!(r["connector"]["boot"], hello["result"]["boot"]);
    assert_eq!(r["sharing"]["paused_since"], Value::Null);
    c.send(&json!({"id": "a", "op": "approvals.list"})).await;
    let v = c.recv().await.unwrap();
    assert_eq!(
        v,
        json!({"id": "a", "ok": true, "result": {"items": [], "seq": 0}})
    );
    running.shutdown().await;
}

// ---- stopping ----

#[tokio::test]
async fn control_stop_answers_waiting_requests_and_removes_its_files() {
    let mut s = setup(Limits::default());
    let socket = s.path();
    let pointer = path::pointer_path(s.dir.path());
    assert!(pointer.exists());
    let mut c = s.client().await;
    c.hello().await;
    c.send(&json!({"id": "r", "op": "sharing.resume"})).await;
    assert!(c.recv().await.unwrap()["progress"].is_object());
    let started = std::time::Instant::now();
    s.running.take().unwrap().shutdown().await;
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "{:?}",
        started.elapsed()
    );
    assert_refusal(&c.recv().await.unwrap(), Some("r"), "connector_stopping");
    assert_eq!(c.recv().await, None);
    assert!(!socket.exists(), "the socket was left");
    assert!(!pointer.exists(), "the pointer file was left");
}

// ---- the path, the bind and the folder checks ----

#[test]
fn control_folder_checks_refuse_links_open_folders_and_others() {
    use std::os::unix::fs::PermissionsExt as _;
    let d = tempfile::tempdir().unwrap();
    let me = own_uid();
    let ok = d.path().join("ok");
    std::fs::create_dir(&ok).unwrap();
    std::fs::set_permissions(&ok, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(path::check_folder(&ok, me), Ok(()));
    assert_eq!(path::check_folder(&ok, me + 1), Err(Problem::NotOwner));
    let open = d.path().join("open");
    std::fs::create_dir(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(path::check_folder(&open, me), Err(Problem::OpenToOthers));
    let link = d.path().join("link");
    std::os::unix::fs::symlink(&ok, &link).unwrap();
    assert_eq!(path::check_folder(&link, me), Err(Problem::Link));
    let file = d.path().join("file");
    std::fs::write(&file, b"").unwrap();
    assert_eq!(path::check_folder(&file, me), Err(Problem::NotFolder));
}

fn read_pointer(data: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path::pointer_path(data)).unwrap()).unwrap()
}

#[tokio::test]
async fn control_socket_is_0600_and_the_pointer_names_it() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let s = setup(Limits::default());
    let socket = s.path();
    assert_eq!(
        socket,
        std::path::absolute(s.dir.path())
            .unwrap()
            .join("connector/control.sock")
    );
    let m = std::fs::symlink_metadata(&socket).unwrap();
    assert_eq!(m.permissions().mode() & 0o777, 0o600);
    assert_eq!(m.uid(), own_uid());
    let pointer = path::pointer_path(s.dir.path());
    assert_eq!(
        std::fs::metadata(&pointer).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        read_pointer(s.dir.path()),
        json!({"path": socket.to_string_lossy(), "boot": "boot-1"})
    );
    // Nothing of the private bind folder is left beside it.
    let names: Vec<_> = std::fs::read_dir(socket.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".c"))
        .collect();
    assert!(names.is_empty(), "{names:?}");
}

fn start_fake(lock: &DaemonLock) -> Option<Running> {
    super::start_with(
        lock,
        Arc::new(Fake::default()),
        Limits::default(),
        Arc::new(FixedPeer(own_uid())),
        &no_env,
    )
}

#[tokio::test]
async fn control_stale_socket_is_replaced_under_the_lock_and_nothing_else_is() {
    let (dir, lock) = data_dir();
    let socket = crate::daemon::connector_dir(dir.path()).join("control.sock");
    // A dead connector's socket (bound, then its listener gone).
    drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
    assert!(socket.exists());
    let running = start_fake(&lock).expect("the stale socket was not replaced");
    let mut c = Client::connect(running.path()).await;
    c.hello().await;
    running.shutdown().await;
    assert!(!socket.exists());

    // A file at the path is left alone: no socket, and the pointer says
    // why.
    std::fs::write(&socket, b"keep").unwrap();
    assert!(start_fake(&lock).is_none());
    assert_eq!(std::fs::read(&socket).unwrap(), b"keep");
    assert_eq!(
        read_pointer(dir.path()),
        json!({"code": "control_path_unsafe", "params": {"path": std::path::absolute(&socket).unwrap().to_string_lossy(), "problem": "not_socket"}})
    );
    std::fs::remove_file(&socket).unwrap();

    // A link at the path is left alone too.
    let target = dir.path().join("elsewhere");
    std::os::unix::fs::symlink(&target, &socket).unwrap();
    assert!(start_fake(&lock).is_none());
    assert!(
        std::fs::symlink_metadata(&socket)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(read_pointer(dir.path())["params"]["problem"], "link");
    assert!(!target.exists());
}

#[tokio::test]
async fn control_a_dead_connectors_socket_is_left_until_the_next_start() {
    // Dropped without a stop (a crash): the files stay, and the next start
    // under the lock replaces them.
    let (_dir, lock) = data_dir();
    let first = start_fake(&lock).unwrap();
    let socket = first.path().to_path_buf();
    drop(first);
    assert!(socket.exists());
    let second = start_fake(&lock).unwrap();
    let mut c = Client::connect(second.path()).await;
    c.hello().await;
    second.shutdown().await;
}

#[tokio::test]
async fn control_long_data_dir_uses_the_private_per_user_folder() {
    let (outer, _) = data_dir();
    let data = outer.path().join("d".repeat(80));
    device_dir::private_dir(&data).unwrap();
    device_dir::private_dir(&crate::daemon::connector_dir(&data)).unwrap();
    let lock = DaemonLock::take(&data).unwrap().unwrap();
    // The default path must be too long, whatever the temp folder.
    assert!(
        std::path::absolute(&data)
            .unwrap()
            .join("connector/control.sock")
            .as_os_str()
            .len()
            > path::PATH_MAX_BYTES
    );
    let base = private_base();
    let base_path = base.path().to_path_buf();
    let env = move |_: &str| Some(base_path.clone().into_os_string());
    let running = super::start_with(
        &lock,
        Arc::new(Fake::default()),
        Limits::default(),
        Arc::new(FixedPeer(own_uid())),
        &env,
    )
    .unwrap();
    let folder = base
        .path()
        .join(format!("batonly-{}", path::data_dir_hash(&data)));
    assert_eq!(running.path(), folder.join("control.sock"));
    assert_eq!(path::check_folder(&folder, own_uid()), Ok(()));
    let mut c = Client::connect(running.path()).await;
    c.hello().await;
    running.shutdown().await;
    assert!(!folder.exists(), "the empty fallback folder was left");

    // No per-user folder: no socket, and the pointer says so.
    assert!(
        super::start_with(
            &lock,
            Arc::new(Fake::default()),
            Limits::default(),
            Arc::new(FixedPeer(own_uid())),
            &no_env,
        )
        .is_none()
    );
    assert_eq!(
        read_pointer(&data),
        json!({"code": "control_path_unavailable", "params": {}})
    );
}

#[test]
fn control_fallback_base_must_be_the_users_private_folder() {
    use std::os::unix::fs::PermissionsExt as _;
    let long = PathBuf::from("/").join("d".repeat(120));
    let base = private_base();
    std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let b = base.path().to_path_buf();
    let env = move |_: &str| Some(b.clone().into_os_string());
    assert!(matches!(
        path::socket_path(&long, own_uid(), &env),
        Err(path::NoSocket::Unavailable)
    ));
    std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let (socket, folder) = path::socket_path(&long, own_uid(), &env).unwrap();
    assert_eq!(socket.parent(), folder.as_deref());
    assert!(socket.as_os_str().len() <= path::PATH_MAX_BYTES);
    // Relative and empty bases are refused.
    let rel = |_: &str| Some(OsString::from("relative/dir"));
    assert!(matches!(
        path::socket_path(&long, own_uid(), &rel),
        Err(path::NoSocket::Unavailable)
    ));
}

// ---- the daemon ----

/// The daemon serves the socket when asked, the pause goes through its
/// executor, and a clean stop removes the socket and the pointer file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::many_single_char_names)] // as the daemon's other tests
async fn control_daemon_round_trip_pauses_through_the_executor() {
    use crate::clock::SystemClock;
    use crate::runtime::fake::{FakeAdapter, openclaw_like};
    let d = tempfile::tempdir().unwrap();
    device_dir::DataDir::new(d.path()).ensure_root().unwrap();
    let fake = FakeAdapter::new(openclaw_like(), Arc::new(SystemClock));
    let mut o = crate::daemon::DaemonOptions::new(
        d.path().to_path_buf(),
        vec![crate::daemon::AgentSpec {
            id: "research".into(),
            name: None,
            description: None,
            skills: Vec::new(),
            mode3: None,
        }],
        Arc::new(fake),
    );
    o.tick = Duration::from_secs(3600);
    o.control_socket = true;
    let daemon = crate::daemon::Daemon::start(o).unwrap();
    assert!(daemon.wait_ready(Duration::from_secs(30)).await);
    let pointer = read_pointer(d.path());
    let socket = PathBuf::from(pointer["path"].as_str().unwrap());
    let mut c = Client::connect(&socket).await;
    let hello = c.hello().await;
    assert_eq!(pointer["boot"], hello["result"]["boot"]);
    c.send(&json!({"id": "p", "op": "sharing.pause"})).await;
    let mut n = None;
    let answer = loop {
        let v = c.recv().await.unwrap();
        match v.get("progress") {
            Some(p) => n = p["command"].as_i64(),
            None => break v,
        }
    };
    assert_eq!(answer["ok"], true, "{answer}");
    assert_eq!(answer["result"]["already_paused"], false, "{answer}");
    assert!(
        crate::daemon::activity::sharing_paused(d.path())
            .unwrap()
            .is_some()
    );
    // It ran as a row of the commands table.
    let wire = crate::daemon::wire::WireStore::open(
        &crate::daemon::connector_dir(d.path()).join("wire.sqlite"),
    )
    .unwrap();
    assert!(wire.command_result(n.unwrap()).unwrap().is_some());
    c.send(&json!({"id": "s", "op": "status.get"})).await;
    let v = c.recv().await.unwrap();
    assert!(v["result"]["sharing"]["paused_since"].is_string(), "{v}");
    daemon.shutdown().await;
    assert!(!socket.exists(), "the socket was left");
    assert!(!path::pointer_path(d.path()).exists());
}

/// PR E2a: over the socket a `sharing.resume` needs the yes, end to end:
/// the socket's body reaches the executor, which refuses it without
/// `confirmed: true` (`not_confirmed`) and leaves sharing paused, and runs
/// it with the yes. (The pieces are also pinned apart: the params allow
/// list in `control_params_are_allow_listed_per_op`, the executor's check
/// in `daemon::commands`.)
#[tokio::test]
async fn control_resume_over_the_socket_needs_a_yes() {
    use crate::clock::SystemClock;
    use crate::runtime::fake::{FakeAdapter, openclaw_like};
    let d = tempfile::tempdir().unwrap();
    device_dir::DataDir::new(d.path()).ensure_root().unwrap();
    let fake = FakeAdapter::new(openclaw_like(), Arc::new(SystemClock));
    let mut o = crate::daemon::DaemonOptions::new(
        d.path().to_path_buf(),
        vec![crate::daemon::AgentSpec {
            id: "research".into(),
            name: None,
            description: None,
            skills: Vec::new(),
            mode3: None,
        }],
        Arc::new(fake),
    );
    o.tick = Duration::from_secs(3600);
    o.control_socket = true;
    let daemon = crate::daemon::Daemon::start(o).unwrap();
    assert!(daemon.wait_ready(Duration::from_secs(30)).await);
    let pointer = read_pointer(d.path());
    let socket = PathBuf::from(pointer["path"].as_str().unwrap());
    let mut c = Client::connect(&socket).await;
    c.hello().await;
    let v = c.answer(json!({"id": "p", "op": "sharing.pause"})).await;
    assert_eq!(v["ok"], true, "{v}");
    let paused = || {
        crate::daemon::activity::sharing_paused(d.path())
            .unwrap()
            .is_some()
    };
    assert!(paused());
    // No yes: refused by the executor, nothing changes.
    let v = c.answer(json!({"id": "r1", "op": "sharing.resume"})).await;
    assert_eq!(v["ok"], false, "{v}");
    assert_eq!(v["code"], "not_confirmed", "{v}");
    assert!(paused(), "an unconfirmed resume changed the pause");
    // A string is not a yes either: the socket's own allow list takes only
    // a boolean `confirmed`, so it is refused before it reaches the queue
    // (and the executor refuses a non-boolean from the file queue).
    let v = c
        .answer(json!({"id": "r2", "op": "sharing.resume", "params": {"confirmed": "true"}}))
        .await;
    assert_eq!(v["code"], "bad_request", "{v}");
    assert!(paused());
    // An explicit false reaches the executor and is refused there.
    let v = c
        .answer(json!({"id": "r2b", "op": "sharing.resume", "params": {"confirmed": false}}))
        .await;
    assert_eq!(v["code"], "not_confirmed", "{v}");
    assert!(paused());
    // The yes: it runs.
    let v = c
        .answer(json!({"id": "r3", "op": "sharing.resume", "params": {"confirmed": true}}))
        .await;
    assert_eq!(v["ok"], true, "{v}");
    assert!(!paused(), "a confirmed resume left sharing paused");
    daemon.shutdown().await;
}

/// #387 PR H2: `config.update` and `config.undo` over the socket, end to
/// end on a real daemon. Without the yes (no `confirmed`, or `false`) the
/// executor refuses them `not_confirmed` and the file is byte-identical; a
/// string `confirmed` is refused by the socket. With the yes the previewed
/// change is written, `config.get` lists its backup, and the undo puts it
/// back; a `backup_id` the connector does not list is `bad_request`.
#[tokio::test]
async fn control_config_writes_over_the_socket_need_a_yes() {
    use crate::clock::SystemClock;
    use crate::runtime::fake::{FakeAdapter, openclaw_like};
    let d = tempfile::tempdir().unwrap();
    device_dir::DataDir::new(d.path()).ensure_root().unwrap();
    let toml_file = crate::daemon::config_path(d.path());
    std::fs::create_dir_all(toml_file.parent().unwrap()).unwrap();
    let text =
        "[runtime]\nkind = \"fake\"\n[[agents]]\nid = \"research\"\n[mode3]\nmax_concurrent = 3\n";
    std::fs::write(&toml_file, text).unwrap();
    let fake = FakeAdapter::new(openclaw_like(), Arc::new(SystemClock));
    let mut o = crate::daemon::DaemonOptions::new(
        d.path().to_path_buf(),
        vec![crate::daemon::AgentSpec {
            id: "research".into(),
            name: None,
            description: None,
            skills: Vec::new(),
            mode3: None,
        }],
        Arc::new(fake),
    );
    o.tick = Duration::from_secs(3600);
    o.control_socket = true;
    let daemon = crate::daemon::Daemon::start(o).unwrap();
    assert!(daemon.wait_ready(Duration::from_secs(30)).await);
    let pointer = read_pointer(d.path());
    let socket = PathBuf::from(pointer["path"].as_str().unwrap());
    let mut c = Client::connect(&socket).await;
    let hello = c.hello().await;
    assert!(
        hello["result"]["features"]
            .as_array()
            .unwrap()
            .contains(&json!("config_write")),
        "{hello}"
    );
    let patch = json!({"mode3": {"max_concurrent": 4}});
    let v = c
        .answer(json!({"id": "d", "op": "config.diff", "params": {"patch": patch}}))
        .await;
    let preview_id = v["result"]["preview_id"].as_str().unwrap().to_owned();
    for (id, confirmed) in [("u1", None), ("u2", Some(json!(false)))] {
        let mut params = json!({"patch": patch, "preview_id": preview_id});
        if let Some(c) = confirmed {
            params["confirmed"] = c;
        }
        let v = c
            .answer(json!({"id": id, "op": "config.update", "params": params}))
            .await;
        assert_refusal(&v, Some(id), "not_confirmed");
        assert_eq!(std::fs::read_to_string(&toml_file).unwrap(), text);
    }
    let v = c
        .answer(json!({"id": "u3", "op": "config.update",
            "params": {"patch": patch, "preview_id": preview_id, "confirmed": "true"}}))
        .await;
    assert_refusal(&v, Some("u3"), "bad_request");
    assert_eq!(v["params"], json!({"member": "confirmed"}));
    assert_eq!(std::fs::read_to_string(&toml_file).unwrap(), text);
    // The yes: written.
    let v = c
        .answer(json!({"id": "u4", "op": "config.update",
            "params": {"patch": patch, "preview_id": preview_id, "confirmed": true}}))
        .await;
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["result"]["restart_needed"], true, "{v}");
    assert_eq!(v["result"]["live"], json!([]), "{v}");
    let backup = v["result"]["backup_id"].as_str().unwrap().to_owned();
    assert!(
        std::fs::read_to_string(&toml_file)
            .unwrap()
            .contains("max_concurrent = 4")
    );
    let v = c.answer(json!({"id": "g", "op": "config.get"})).await;
    assert_eq!(v["result"]["backups"][0]["backup_id"], backup, "{v}");
    // The same preview again: the file changed, so `preview_changed`.
    let v = c
        .answer(json!({"id": "u5", "op": "config.update",
            "params": {"patch": patch, "preview_id": preview_id, "confirmed": true}}))
        .await;
    assert_refusal(&v, Some("u5"), "preview_changed");
    // Undo: not without the yes, not an ID the connector does not list.
    let v = c
        .answer(json!({"id": "x1", "op": "config.undo", "params": {"backup_id": backup}}))
        .await;
    assert_refusal(&v, Some("x1"), "not_confirmed");
    let v = c
        .answer(json!({"id": "x2", "op": "config.undo",
            "params": {"backup_id": "../connector.toml", "confirmed": true}}))
        .await;
    assert_refusal(&v, Some("x2"), "bad_request");
    assert_eq!(v["params"], json!({"member": "backup_id"}));
    let v = c
        .answer(json!({"id": "x3", "op": "config.undo",
            "params": {"backup_id": backup, "confirmed": true}}))
        .await;
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(std::fs::read_to_string(&toml_file).unwrap(), text);
    daemon.shutdown().await;
}

/// `hello` names `config_write` only while both `config.update` and
/// `config.undo` are served, with their policies (dialog) and lanes (slow).
#[test]
fn control_config_write_is_named_only_with_both_ops() {
    use super::server::{FEATURES, Kind, kind_of};
    let served = ["config.update", "config.undo"]
        .iter()
        .all(|op| kind_of(op) == Some(Kind::Queued));
    assert_eq!(FEATURES.contains(&"config_write"), served);
    for op in ["config.update", "config.undo"] {
        assert_eq!(
            crate::daemon::confirm_of(op),
            Some(crate::daemon::Confirm::Dialog),
            "{op}"
        );
        assert!(!crate::daemon::is_safety_op(Some(op)), "{op}");
    }
}

// ---- fix round: params, bounds, pause answers, eviction, paths, docs ----

#[tokio::test]
async fn control_params_are_allow_listed_per_op() {
    let s = setup(Limits::default());
    let mut c = s.client().await;
    c.hello().await;
    for (op, params) in [
        ("sharing.pause", json!({"peer": "x"})),
        ("sharing.pause", json!({"confirmed": true})),
        ("sharing.resume", json!({"confirmed": "yes"})),
        ("sharing.resume", json!({"confirmed": true, "peer": "x"})),
        ("sharing.resume", json!({"op": "grant.revoke"})),
    ] {
        c.send(&json!({"id": "b", "op": op, "params": params}))
            .await;
        assert_refusal(&c.recv().await.unwrap(), Some("b"), "bad_request");
    }
    assert!(s.fake.bodies().is_empty(), "something was queued");
}

#[tokio::test]
async fn control_one_connection_has_its_own_in_flight_limit() {
    let s = setup(Limits {
        conn_in_flight: 2,
        ..Limits::default()
    });
    let mut c = s.client().await;
    c.hello().await;
    for id in ["r1", "r2"] {
        c.send(&json!({"id": id, "op": "sharing.resume"})).await;
        assert_eq!(c.recv().await.unwrap()["progress"]["state"], "waiting");
    }
    c.send(&json!({"id": "r3", "op": "status.get"})).await;
    let v = c.recv().await.unwrap();
    assert_refusal(&v, Some("r3"), "too_many_requests");
    assert_eq!(v["params"]["limit"], 2);
    assert!(v["params"]["retry_after_ms"].as_u64().unwrap() > 0);
    // A pause is not counted against it.
    c.send(&json!({"id": "p", "op": "sharing.pause"})).await;
    assert!(c.recv().await.unwrap()["progress"].is_object());
    // Another connection is not held by this one's limit.
    let mut other = s.client().await;
    other.hello().await;
    other.send(&json!({"id": "s", "op": "status.get"})).await;
    assert_eq!(other.recv().await.unwrap()["ok"], true);
}

#[tokio::test]
async fn control_safety_ops_have_their_own_bound() {
    let s = setup(Limits {
        safety_in_flight: 1,
        in_flight: 1,
        ..Limits::default()
    });
    let mut c = s.client().await;
    c.hello().await;
    // The other requests' limit is full; a pause still goes.
    c.send(&json!({"id": "r", "op": "sharing.resume"})).await;
    assert!(c.recv().await.unwrap()["progress"].is_object());
    c.send(&json!({"id": "p1", "op": "sharing.pause"})).await;
    assert_eq!(c.recv().await.unwrap()["progress"]["command"], 2);
    c.send(&json!({"id": "p2", "op": "sharing.pause"})).await;
    let v = c.recv().await.unwrap();
    assert_refusal(&v, Some("p2"), "too_many_requests");
    assert_eq!(v["params"]["limit"], 1);
}

#[tokio::test]
async fn control_pause_is_answered_from_the_last_while_sharing_stays_paused() {
    let s = setup(Limits::default());
    let mut c = s.client().await;
    c.hello().await;
    c.send(&json!({"id": "p1", "op": "sharing.pause"})).await;
    assert_eq!(c.recv().await.unwrap()["progress"]["command"], 1);
    let done = json!({"ok": true, "since": "2026-12-02T00:00:00Z", "already_paused": false, "canceled": []});
    *s.fake.paused.lock().unwrap() = true;
    s.fake.finish(1, done.clone());
    assert_eq!(c.recv().await.unwrap()["ok"], true);
    // Still paused: answered from row 1, nothing queued.
    c.send(&json!({"id": "p2", "op": "sharing.pause"})).await;
    let v = c.recv().await.unwrap();
    assert_eq!(v["id"], "p2");
    assert_eq!(v["result"]["since"], "2026-12-02T00:00:00Z", "{v}");
    assert_eq!(s.fake.bodies().len(), 1);
    // Resumed since (by any path): a new pause is a new row.
    *s.fake.paused.lock().unwrap() = false;
    c.send(&json!({"id": "p3", "op": "sharing.pause"})).await;
    assert_eq!(c.recv().await.unwrap()["progress"]["command"], 2);
    assert_eq!(s.fake.bodies().len(), 2);
}

#[tokio::test]
async fn control_a_connection_before_hello_is_closed_first() {
    let s = setup(Limits {
        connections: 2,
        ..Limits::default()
    });
    let mut said_hello = s.client().await;
    said_hello.hello().await;
    let mut silent = s.client().await;
    // Make sure the silent one is registered before the third connects.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut third = s.client().await;
    third.hello().await;
    assert_eq!(silent.recv().await, None, "the pre-hello one stayed");
    said_hello
        .send(&json!({"id": "s", "op": "status.get"}))
        .await;
    assert_eq!(said_hello.recv().await.unwrap()["ok"], true);
}

#[test]
fn control_fallback_base_in_the_shared_temp_folder_is_refused() {
    let long = PathBuf::from("/").join("d".repeat(120));
    for base in [
        "/tmp",
        "/tmp/",
        "/tmp/mine",
        "/private/tmp/mine",
        "/var/../tmp/mine",
        "/Users/me/../../tmp",
    ] {
        let env = move |_: &str| Some(OsString::from(base));
        match path::socket_path(&long, own_uid(), &env) {
            Err(path::NoSocket::Unsafe { problem, .. }) => {
                assert_eq!(problem, Problem::SharedTemp, "{base}");
            }
            other => panic!("{base}: {other:?}"),
        }
    }
}

#[tokio::test]
async fn control_bind_sweeps_old_private_folders_only() {
    let (dir, lock) = data_dir();
    let cdir = crate::daemon::connector_dir(dir.path());
    let old = cdir.join(".c0000abcd");
    let fresh = cdir.join(".c0000beef");
    let other = cdir.join(".cnot-ours");
    for d in [&old, &fresh, &other] {
        std::fs::create_dir(d).unwrap();
    }
    std::fs::write(old.join("s"), b"").unwrap();
    let hour_ago = std::time::SystemTime::now() - Duration::from_secs(3600);
    std::fs::File::open(&old)
        .unwrap()
        .set_modified(hour_ago)
        .unwrap();
    std::fs::File::open(&other)
        .unwrap()
        .set_modified(hour_ago)
        .unwrap();
    let running = start_fake(&lock).unwrap();
    assert!(!old.exists(), "an old bind folder was left");
    assert!(fresh.exists(), "a fresh bind folder was removed");
    assert!(other.exists(), "a folder not named as ours was removed");
    running.shutdown().await;
}

/// The codes errors.md § Control socket codes lists are the ones the
/// socket and the pointer file can carry, no more, no less.
#[test]
fn control_the_documented_socket_codes_are_the_ones_emitted() {
    const DOC: &str = include_str!("../../../../docs/protocol/errors.md");
    let section = DOC
        .split("\n## Control socket codes (B only)")
        .nth(1)
        .expect("errors.md has the control socket codes section");
    let section = section.split("\n## ").next().unwrap_or(section);
    let mut documented: Vec<&str> = section
        .lines()
        .filter_map(|l| l.strip_prefix("| `"))
        .filter_map(|l| l.split_once("` |").map(|(code, _)| code))
        .collect();
    documented.sort_unstable();
    let mut emitted: Vec<&str> = frame::code::ALL
        .iter()
        .chain(path::code::ALL)
        .copied()
        .collect();
    emitted.sort_unstable();
    assert_eq!(documented, emitted);
}

// ---- D1: the pause shortcut never skips a resume queued after it ----

/// (a) A pause row still waits, a resume is queued after it through the
/// file queue, and a second pause comes: it is a row of its own, above the
/// resume, so the executor ends paused.
#[tokio::test]
async fn control_pause_after_a_queued_resume_is_a_new_row() {
    let (dir, lock) = data_dir();
    let link = DaemonLink::new(
        dir.path(),
        Arc::new(Notify::new()),
        Arc::new(Notify::new()),
        Arc::new(EventLog::with_boot("boot-1")),
        test_board(Fixed::default()),
    )
    .unwrap();
    let running = super::start_with(
        &lock,
        Arc::new(link),
        Limits::default(),
        Arc::new(FixedPeer(own_uid())),
        &no_env,
    )
    .unwrap();
    let mut c = Client::connect(running.path()).await;
    c.hello().await;
    c.send(&json!({"id": "p1", "op": "sharing.pause"})).await;
    let n = c.recv().await.unwrap()["progress"]["command"]
        .as_i64()
        .unwrap();
    // The CLI's resume, through the file queue (another store handle).
    let wire = crate::daemon::wire::WireStore::open(
        &crate::daemon::connector_dir(dir.path()).join("wire.sqlite"),
    )
    .unwrap();
    let m = wire
        .enqueue_command(
            &crate::daemon::control::resume_body(),
            batonly_core::types::Timestamp::now(),
        )
        .unwrap();
    assert!(m > n);
    c.send(&json!({"id": "p2", "op": "sharing.pause"})).await;
    let second = c.recv().await.unwrap()["progress"]["command"]
        .as_i64()
        .unwrap();
    assert!(second > m, "the second pause joined row {n}: {second}");
    let ops: Vec<_> = wire
        .pending_commands_limited(10)
        .unwrap()
        .into_iter()
        .map(|r| r.body["op"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(ops, ["sharing.pause", "sharing.resume", "sharing.pause"]);
    running.shutdown().await;
}

/// (b) The last pause finished and sharing is still paused, but a resume
/// row waits: a pause is a new row, not the old answer.
#[tokio::test]
async fn control_pause_while_a_resume_waits_is_not_answered_from_the_last() {
    let s = setup(Limits::default());
    let mut c = s.client().await;
    c.hello().await;
    c.send(&json!({"id": "p1", "op": "sharing.pause"})).await;
    assert_eq!(c.recv().await.unwrap()["progress"]["command"], 1);
    *s.fake.paused.lock().unwrap() = true;
    s.fake.finish(
        1,
        json!({"ok": true, "since": "t", "already_paused": false, "canceled": []}),
    );
    assert_eq!(c.recv().await.unwrap()["ok"], true);
    c.send(&json!({"id": "r", "op": "sharing.resume", "params": {"confirmed": true}}))
        .await;
    assert_eq!(c.recv().await.unwrap()["progress"]["command"], 2);
    c.send(&json!({"id": "p2", "op": "sharing.pause"})).await;
    let v = c.recv().await.unwrap();
    assert_eq!(v["id"], "p2");
    assert_eq!(v["progress"]["command"], 3, "{v}");
    let ops: Vec<_> = s
        .fake
        .bodies()
        .iter()
        .map(|b| b["op"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(ops, ["sharing.pause", "sharing.resume", "sharing.pause"]);
}

// ---- K7: a data dir whose path is not UTF-8 ----

#[test]
fn control_a_data_dir_path_that_is_not_utf8_gets_no_socket() {
    use std::os::unix::ffi::OsStrExt as _;
    let dir = PathBuf::from(std::ffi::OsStr::from_bytes(b"/data/\xff\xfe"));
    let err = path::socket_path(&dir, own_uid(), &no_env).unwrap_err();
    assert!(matches!(err, path::NoSocket::NotUtf8), "{err:?}");
    assert_eq!(
        err.pointer(),
        json!({"code": "control_path_unavailable", "params": {"problem": "path_not_utf8"}})
    );
}

// ---- E2b: every queue op over the socket ----

/// A device ID that parses (32 zero bytes).
fn some_peer() -> String {
    "A".repeat(43)
}

/// A value that fits `p`, and one that does not.
fn fitting(p: super::server::Param) -> (Value, Value) {
    use super::server::Param;
    match p {
        Param::Bool => (json!(true), json!("true")),
        Param::Text => (
            json!("t-1"),
            json!("x".repeat(super::server::TEXT_MAX_BYTES + 1)),
        ),
        Param::Peer => (json!(some_peer()), json!("not-a-device")),
        Param::Object => (json!({}), json!(null)),
        Param::ObjectOrNull => (json!(null), json!("pin")),
        Param::ListOrNull => (json!([]), json!({})),
        Param::TextList => (json!(["a", "b"]), json!(["a", 1])),
        Param::Count => (json!(3), json!(-1)),
        Param::Range(lo, hi) => (json!(lo), json!(hi.saturating_add(1))),
        Param::AbsPath => (json!("/home/me/out"), json!("/home/me/../x")),
    }
}

/// The socket's op list is the executor's table without `test.*`, in both
/// directions; each op's kind is the executor's (safety or not), and
/// `test.*` is never served.
#[test]
fn control_socket_ops_are_the_executors() {
    use super::server::{Kind, QUEUE_OPS, READ_OPS, kind_of};
    use std::collections::BTreeSet;
    let table: BTreeSet<&str> = crate::daemon::table_ops()
        .filter(|op| !op.starts_with("test."))
        .collect();
    let mut socket = BTreeSet::new();
    for (op, _) in QUEUE_OPS {
        assert!(socket.insert(*op), "{op} is listed twice");
        assert!(
            table.contains(op),
            "{op} is served and not in the executor's table"
        );
    }
    for op in &table {
        assert!(
            socket.contains(op),
            "{op} is in the executor's table and not served"
        );
    }
    for op in crate::daemon::table_ops() {
        let want = if op.starts_with("test.") {
            None
        } else if crate::daemon::is_safety_op(Some(op)) {
            Some(Kind::Safety)
        } else {
            Some(Kind::Queued)
        };
        assert_eq!(kind_of(op), want, "{op}");
    }
    for op in ["grant.revoke", "task.stop", "sharing.pause", "peer.remove"] {
        assert_eq!(kind_of(op), Some(Kind::Safety), "{op}");
    }
    for (op, _) in READ_OPS {
        assert_eq!(kind_of(op), Some(Kind::Read), "{op}");
        assert!(!table.contains(op), "{op}");
    }
    assert_eq!(kind_of("test.whatever"), None);
}

/// Per op: the full shape it takes is accepted, and an unknown member, a
/// member of the wrong type and a `confirmed` where the op takes none are
/// each refused, naming the member.
#[test]
fn control_params_per_op_take_one_shape_and_refuse_others() {
    use super::server::{Param, QUEUE_OPS, READ_OPS, bad_param};
    use crate::daemon::{Confirm, confirm_of};
    let obj = |v: Value| v.as_object().unwrap().clone();
    for (op, spec) in QUEUE_OPS {
        let dialog = confirm_of(op) == Some(Confirm::Dialog);
        let mut good = serde_json::Map::new();
        for (name, p) in *spec {
            good.insert((*name).to_owned(), fitting(*p).0);
        }
        if dialog {
            good.insert("confirmed".into(), json!(true));
        }
        assert_eq!(bad_param(op, &good), None, "{op}: {good:?}");
        assert_eq!(bad_param(op, &serde_json::Map::new()), None, "{op}");
        for (name, p) in *spec {
            let mut bad = good.clone();
            bad.insert((*name).to_owned(), fitting(*p).1);
            assert_eq!(bad_param(op, &bad), Some(*name), "{op}: {bad:?}");
        }
        let mut extra = good.clone();
        extra.insert("zzz".into(), json!(1));
        assert_eq!(bad_param(op, &extra), Some("zzz"), "{op}");
        let with_op = obj(json!({"op": "grant.revoke"}));
        assert_eq!(bad_param(op, &with_op), Some("op"), "{op}");
        let confirmed = obj(json!({"confirmed": true}));
        if dialog {
            assert_eq!(bad_param(op, &confirmed), None, "{op}");
            let string = obj(json!({"confirmed": "true"}));
            assert_eq!(bad_param(op, &string), Some("confirmed"), "{op}");
        } else {
            assert_eq!(bad_param(op, &confirmed), Some("confirmed"), "{op}");
        }
        // `peer` reaches the ordering key only on an op that names one.
        if !spec.iter().any(|(n, _)| *n == "peer") {
            let peer = obj(json!({"peer": some_peer()}));
            assert_eq!(bad_param(op, &peer), Some("peer"), "{op}");
        }
    }
    // The reads take only their own members (none before G1), from E2b
    // on; G1's take bounded integers.
    for (op, spec) in READ_OPS {
        assert_eq!(bad_param(op, &obj(json!({"x": 1}))), Some("x"), "{op}");
        // Only the two web search writes (C63) take `confirmed`, as a
        // boolean; every other read refuses it.
        let takes_confirmed = ["websearch.key.set", "websearch.key.remove"].contains(op);
        assert_eq!(
            spec.iter()
                .any(|(n, p)| *n == "confirmed" && *p == Param::Bool),
            takes_confirmed,
            "{op}"
        );
        assert_eq!(
            bad_param(op, &obj(json!({"confirmed": true}))),
            (!takes_confirmed).then_some("confirmed"),
            "{op}"
        );
        if takes_confirmed {
            assert_eq!(
                bad_param(op, &obj(json!({"confirmed": "true"}))),
                Some("confirmed"),
                "{op}"
            );
        }
        let mut good = serde_json::Map::new();
        for (name, p) in *spec {
            good.insert((*name).to_owned(), fitting(*p).0);
        }
        assert_eq!(bad_param(op, &good), None, "{op}: {good:?}");
        for (name, p) in *spec {
            let mut bad = good.clone();
            bad.insert((*name).to_owned(), fitting(*p).1);
            assert_eq!(bad_param(op, &bad), Some(*name), "{op}: {bad:?}");
        }
    }
}

/// Over the socket: a refused member is named in `params`, and nothing is
/// queued; a `peer` that is not a device ID is refused before the queue.
#[tokio::test]
async fn control_bad_params_are_refused_before_the_queue() {
    let s = setup(Limits::default());
    let mut c = s.client().await;
    c.hello().await;
    for (op, params, member) in [
        (
            "grant.revoke",
            json!({"peer": "nope", "reason": "r"}),
            "peer",
        ),
        (
            "task.deny",
            json!({"task": "t", "peer": some_peer()}),
            "peer",
        ),
        // #407: the note is a text; and only a decline takes one.
        ("task.deny", json!({"task": "t", "note": 5}), "note"),
        (
            "task.approve",
            json!({"task": "t", "view": "v", "note": "x", "confirmed": true}),
            "note",
        ),
        (
            "instance.export",
            json!({"instance": "i", "out": "rel/out", "confirmed": true}),
            "out",
        ),
        ("task.stop", json!({"task": 5}), "task"),
    ] {
        c.send(&json!({"id": "b", "op": op, "params": params}))
            .await;
        let v = c.recv().await.unwrap();
        assert_refusal(&v, Some("b"), "bad_request");
        assert_eq!(v["params"], json!({"member": member}), "{op}");
    }
    // A long member name is cut to 64 bytes in `params.member`.
    let mut long = serde_json::Map::new();
    long.insert("x".repeat(100), json!(1));
    c.send(&json!({"id": "l", "op": "sharing.pause", "params": long}))
        .await;
    let v = c.recv().await.unwrap();
    assert_refusal(&v, Some("l"), "bad_request");
    assert_eq!(v["params"]["member"], "x".repeat(64));
    assert!(s.fake.bodies().is_empty(), "something was queued");
}

/// Each queue op reaches the queue as its body: `op` plus `params`, as
/// they are.
#[tokio::test]
async fn control_queue_ops_reach_the_queue_as_their_body() {
    let s = setup(Limits {
        in_flight: 64,
        conn_in_flight: 64,
        ..Limits::default()
    });
    let mut c = s.client().await;
    c.hello().await;
    let ops = [
        (
            "grant.issue",
            json!({"peer": some_peer(), "spec": {"agents": ["research"]}, "confirmed": true}),
        ),
        (
            "grant.revoke",
            json!({"peer": some_peer(), "reason": "done"}),
        ),
        (
            "task.approve",
            json!({"task": "t1", "view": "v1", "unseen_ack": true, "confirmed": true}),
        ),
        ("task.deny", json!({"task": "t1"})),
        ("task.deny", json!({"task": "t1", "note": "Not today."})),
        ("task.stop", json!({"task": "t2"})),
        (
            "peer.remove",
            json!({"peer": some_peer(), "pin": null, "confirmed": true}),
        ),
        (
            "instance.purge",
            json!({"instance": "i1", "force": true, "confirmed": true}),
        ),
        (
            "starter.set_budget",
            json!({"daily_budget_usd": "2.00", "confirmed": true}),
        ),
        ("relay.erase.preview", json!({})),
    ];
    for (i, (op, params)) in ops.iter().enumerate() {
        let id = format!("q{i}");
        c.send(&json!({"id": id, "op": op, "params": params})).await;
        let v = c.recv().await.unwrap();
        assert_eq!(v["id"], id, "{v}");
        assert_eq!(v["progress"]["state"], "waiting", "{op}: {v}");
    }
    let mut want = Vec::new();
    for (op, params) in ops {
        let mut b = params;
        b["op"] = json!(op);
        want.push(b);
    }
    assert_eq!(s.fake.bodies(), want);
}

/// Safety ops (revoke, stop, pause, unpair) are apart from the request
/// limits and have their own bound: at the default 16, the 17th is
/// refused `too_many_requests` (the client then uses the file queue) and
/// the first 16 are still answered.
#[tokio::test]
async fn control_the_17th_safety_op_in_flight_is_refused() {
    let s = setup(Limits {
        in_flight: 1,
        conn_in_flight: 1,
        ..Limits::default()
    });
    let mut c = s.client().await;
    c.hello().await;
    let ops = ["task.stop", "grant.revoke", "peer.remove", "sharing.pause"];
    for i in 0..16 {
        let op = ops[i % ops.len()];
        let params = match op {
            "task.stop" => json!({"task": format!("t{i}")}),
            "grant.revoke" => json!({"peer": some_peer(), "reason": ""}),
            "peer.remove" => json!({"peer": some_peer(), "pin": null, "confirmed": true}),
            _ => json!({}),
        };
        c.send(&json!({"id": format!("s{i}"), "op": op, "params": params}))
            .await;
        let v = c.recv().await.unwrap();
        assert_eq!(v["progress"]["state"], "waiting", "{op}: {v}");
    }
    c.send(&json!({"id": "s16", "op": "task.stop", "params": {"task": "t16"}}))
        .await;
    let v = c.recv().await.unwrap();
    assert_refusal(&v, Some("s16"), "too_many_requests");
    assert_eq!(v["params"]["limit"], 16);
    assert!(v["error"].as_str().unwrap().contains("file queue"), "{v}");
    // The rows: 16 sent, the second pause onward joined the first.
    let rows = s.fake.bodies().len();
    assert_eq!(rows, 13, "{:?}", s.fake.bodies());
    for n in 1..=i64::try_from(rows).unwrap() {
        s.fake.finish(n, json!({"ok": true, "n": n}));
    }
    let mut answered = std::collections::BTreeSet::new();
    while answered.len() < 16 {
        let v = c.recv().await.unwrap();
        if v.get("progress").is_some() {
            continue;
        }
        assert_eq!(v["ok"], true, "{v}");
        assert!(answered.insert(v["id"].as_str().unwrap().to_owned()), "{v}");
    }
    // The bound is free again.
    c.send(&json!({"id": "s17", "op": "task.stop", "params": {"task": "t17"}}))
        .await;
    assert_eq!(c.recv().await.unwrap()["progress"]["state"], "waiting");
}

/// The queue's refusals reach the client as they are, one per family.
#[tokio::test]
async fn control_queue_refusals_keep_their_codes() {
    let s = setup(Limits::default());
    let mut c = s.client().await;
    c.hello().await;
    for (i, code) in ["not_confirmed", "lapsed", "queue_full", "unknown_command"]
        .iter()
        .enumerate()
    {
        let id = format!("r{i}");
        c.send(&json!({"id": id, "op": "task.deny", "params": {"task": "t"}}))
            .await;
        let n = c.recv().await.unwrap()["progress"]["command"]
            .as_i64()
            .unwrap();
        s.fake
            .finish(n, crate::daemon::command_refusal(code, "no", json!({})));
        let v = c.recv().await.unwrap();
        assert_refusal(&v, Some(&id), code);
    }
}

/// End to end through the daemon's executor, with the test commands on:
/// `test.*` is still `unknown_command` on the socket (and nothing runs);
/// a deny names a task or is refused; a dialog op without the yes is
/// `not_confirmed`; and an unpairing goes through as a safety op.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn control_daemon_serves_the_queue_ops() {
    use crate::clock::SystemClock;
    use crate::runtime::fake::{FakeAdapter, openclaw_like};
    let d = tempfile::tempdir().unwrap();
    device_dir::DataDir::new(d.path()).ensure_root().unwrap();
    let fake = FakeAdapter::new(openclaw_like(), Arc::new(SystemClock));
    let mut o = crate::daemon::DaemonOptions::new(
        d.path().to_path_buf(),
        vec![crate::daemon::AgentSpec {
            id: "research".into(),
            name: None,
            description: None,
            skills: Vec::new(),
            mode3: None,
        }],
        Arc::new(fake),
    );
    o.tick = Duration::from_secs(3600);
    o.control_socket = true;
    o.test_commands = true;
    let daemon = crate::daemon::Daemon::start(o).unwrap();
    assert!(daemon.wait_ready(Duration::from_secs(30)).await);
    let pointer = read_pointer(d.path());
    let socket = PathBuf::from(pointer["path"].as_str().unwrap());
    let mut c = Client::connect(&socket).await;
    c.hello().await;
    for op in ["test.panic", "test.hold"] {
        let v = c.answer(json!({"id": "t", "op": op})).await;
        assert_refusal(&v, Some("t"), "unknown_command");
    }
    let v = c.answer(json!({"id": "d1", "op": "task.deny"})).await;
    assert_refusal(&v, Some("d1"), "no_task_named");
    let v = c
        .answer(json!({"id": "d2", "op": "task.deny", "params": {"task": "no-such-task"}}))
        .await;
    assert_refusal(&v, Some("d2"), "unknown_task");
    // #407: a note over 500 characters, or with a control character, is
    // refused before the task is looked up; a fitting one gets as far as
    // the lookup.
    for (id, note) in [
        ("n1", "a".repeat(501)),
        ("n2", "a\u{1b}[2Jb".to_owned()),
        ("n3", "a\u{202e}b".to_owned()),
    ] {
        let v = c
            .answer(json!({"id": id, "op": "task.deny", "params": {"task": "no-such-task", "note": note}}))
            .await;
        assert_refusal(&v, Some(id), "bad_request");
        assert_eq!(v["params"], json!({"member": "note"}), "{v}");
    }
    let v = c
        .answer(json!({"id": "n4", "op": "task.deny", "params": {"task": "no-such-task", "note": "Not today.\nFriday?"}}))
        .await;
    assert_refusal(&v, Some("n4"), "unknown_task");
    let v = c
        .answer(
            json!({"id": "g", "op": "grant.issue", "params": {"peer": some_peer(), "spec": {}}}),
        )
        .await;
    assert_refusal(&v, Some("g"), "not_confirmed");
    let v = c
        .answer(
            json!({"id": "u", "op": "peer.remove", "params": {"peer": some_peer(), "pin": null}}),
        )
        .await;
    assert_refusal(&v, Some("u"), "not_confirmed");
    // With the yes, the unpairing of a device that is not paired runs and
    // answers whatever the executor says, through the socket.
    let v = c.answer(json!({"id": "u2", "op": "peer.remove", "params": {"peer": some_peer(), "pin": null, "confirmed": true}}),
    )
    .await;
    assert_eq!(v["id"], "u2", "{v}");
    assert!(v["ok"].is_boolean(), "{v}");
    assert_ne!(v["code"], "not_confirmed", "{v}");
    // A read of the queue (urgent) answers too.
    let v = c
        .answer(json!({"id": "e", "op": "relay.erase.preview"}))
        .await;
    assert_eq!(v["id"], "e", "{v}");
    assert!(v["ok"].is_boolean(), "{v}");
    // The executor ran each as a row: no test command reached it.
    let wire = crate::daemon::wire::WireStore::open(
        &crate::daemon::connector_dir(d.path()).join("wire.sqlite"),
    )
    .unwrap();
    assert_eq!(wire.pending_commands_limited(10).unwrap().len(), 0);
    daemon.shutdown().await;
}

// ---- F1: events.subscribe ----

impl Client {
    /// Subscribe; the answer's `result` (`{boot, seq}`).
    async fn subscribe(&mut self, params: Value) -> Value {
        let v = self
            .answer(json!({"id": "sub", "op": "events.subscribe", "params": params}))
            .await;
        assert_eq!(v["ok"], true, "{v}");
        assert_eq!(v["id"], "sub", "{v}");
        v["result"].clone()
    }

    /// The next event line's event.
    async fn event(&mut self) -> Value {
        let v = self.recv().await.expect("the connection closed");
        assert!(v.get("id").is_none(), "{v}");
        v["event"].clone()
    }

    /// No line comes within `ms`.
    async fn quiet(&mut self, ms: u64) {
        let mut line = String::new();
        let r = tokio::time::timeout(Duration::from_millis(ms), self.rd.read_line(&mut line)).await;
        assert!(r.is_err(), "a line came: {line}");
    }
}

/// Wait until the log has `n` readers (a subscription ends with its
/// connection, off the client's thread).
async fn readers_become(log: &EventLog, n: usize) {
    let until = std::time::Instant::now() + Duration::from_secs(3);
    while log.readers() != n {
        assert!(
            std::time::Instant::now() < until,
            "{} readers, not {n}",
            log.readers()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Replay edges: no `since` is live from now; `since` at the current
/// `seq` replays nothing; below it, exactly the events above it, then
/// live ones; the answer comes first and gives the current `seq`.
#[tokio::test]
async fn control_events_replay_edges() {
    let s = setup(Limits::default());
    let log = &s.fake.events;
    log.test_emit(5);
    let mut live = s.client().await;
    live.hello().await;
    assert_eq!(
        live.subscribe(json!({})).await,
        json!({"boot": "boot-1", "seq": 5})
    );
    live.quiet(200).await;
    let mut at_current = s.client().await;
    at_current.hello().await;
    at_current
        .subscribe(json!({"since": 5, "boot": "boot-1"}))
        .await;
    at_current.quiet(200).await;
    let mut from_two = s.client().await;
    from_two.hello().await;
    assert_eq!(
        from_two
            .subscribe(json!({"since": 2, "boot": "boot-1"}))
            .await["seq"],
        5
    );
    for want in 3..=5 {
        let e = from_two.event().await;
        assert_eq!(e["seq"], want, "{e}");
        assert_eq!(e["type"], "sharing.changed", "{e}");
        assert!(e["at"].is_string(), "{e}");
    }
    let mut from_zero = s.client().await;
    from_zero.hello().await;
    from_zero
        .subscribe(json!({"since": 0, "boot": "boot-1"}))
        .await;
    for want in 1..=5 {
        assert_eq!(from_zero.event().await["seq"], want);
    }
    log.test_emit(1);
    for c in [&mut live, &mut at_current, &mut from_two, &mut from_zero] {
        assert_eq!(c.event().await["seq"], 6);
    }
}

/// `since` older than the oldest kept event: `resync` `too_old`, then
/// live; a replay longer than a reader's queue is one `overflow`.
#[tokio::test]
async fn control_events_too_old_is_a_resync() {
    let s = setup(Limits::default());
    let log = &s.fake.events;
    let total = crate::daemon::events::LOG_LEN + 100;
    log.test_emit(total);
    let total = u64::try_from(total).unwrap();
    let oldest = total - u64::try_from(crate::daemon::events::LOG_LEN).unwrap() + 1;
    let mut c = s.client().await;
    c.hello().await;
    c.subscribe(json!({"since": oldest - 2, "boot": "boot-1"}))
        .await;
    let e = c.event().await;
    assert_eq!(
        e["data"],
        json!({"cause": "too_old", "last_seq": total}),
        "{e}"
    );
    assert_eq!(e["type"], "resync");
    assert!(e.get("seq").is_none(), "{e}");
    log.test_emit(1);
    assert_eq!(c.event().await["seq"], total + 1);
    // Every kept event is still more than one reader's queue.
    let mut c = s.client().await;
    c.hello().await;
    c.subscribe(json!({"since": oldest, "boot": "boot-1"}))
        .await;
    assert_eq!(c.event().await["data"]["cause"], "overflow");
    // A short replay near the end is served.
    let mut c = s.client().await;
    c.hello().await;
    c.subscribe(json!({"since": total - 2, "boot": "boot-1"}))
        .await;
    for want in total - 1..=total + 1 {
        assert_eq!(c.event().await["seq"], want);
    }
    c.quiet(100).await;
}

/// `restarted`: `since` without `boot`, with another `boot`, or above the
/// current `seq`.
#[tokio::test]
async fn control_events_restarted_is_a_resync() {
    let s = setup(Limits::default());
    s.fake.events.test_emit(3);
    for params in [
        json!({"since": 1}),
        json!({"since": 1, "boot": "an-earlier-boot"}),
        json!({"since": 4, "boot": "boot-1"}),
    ] {
        let mut c = s.client().await;
        c.hello().await;
        c.subscribe(params.clone()).await;
        let e = c.event().await;
        assert_eq!(e["type"], "resync", "{params}: {e}");
        assert_eq!(
            e["data"],
            json!({"cause": "restarted", "last_seq": 3}),
            "{params}"
        );
        c.quiet(100).await;
    }
}

/// A reader that stops reading: past 256 waiting lines its backlog is
/// dropped for a `resync` (`overflow`) naming the last `seq` it was given;
/// every gap it sees has a resync in front of it.
#[tokio::test]
async fn control_events_overflow_drops_a_stalled_readers_backlog() {
    let s = setup(Limits::default());
    let log = &s.fake.events;
    let mut c = s.client().await;
    c.hello().await;
    c.subscribe(json!({})).await;
    // The test's own thread emits: the connection's tasks do not run until
    // it is done, so this reader is stalled throughout.
    log.test_emit(2000);
    let mut last = 0_u64;
    let mut resyncs = 0;
    let mut lines = 0;
    while last < 2000 {
        let e = c.event().await;
        lines += 1;
        if e["type"] == "resync" {
            assert_eq!(e["data"]["cause"], "overflow", "{e}");
            assert_eq!(e["data"]["last_seq"], last, "{e}");
            resyncs += 1;
            let next = c.event().await;
            lines += 1;
            last = next["seq"].as_u64().unwrap();
            continue;
        }
        let seq = e["seq"].as_u64().unwrap();
        assert_eq!(seq, last + 1, "a silent gap: {e}");
        last = seq;
    }
    assert!(resyncs >= 1, "no overflow");
    assert!(
        lines <= crate::daemon::events::READER_QUEUE_MAX + 1,
        "{lines} lines waited"
    );
    c.quiet(100).await;
}

/// One subscription per connection: a second is `subscription_exists`,
/// the connection stays and its first subscription goes on.
#[tokio::test]
async fn control_events_one_subscription_per_connection() {
    let s = setup(Limits::default());
    let mut c = s.client().await;
    c.hello().await;
    c.subscribe(json!({})).await;
    let v = c
        .answer(json!({"id": "again", "op": "events.subscribe"}))
        .await;
    assert_refusal(&v, Some("again"), "subscription_exists");
    s.fake.events.test_emit(1);
    assert_eq!(c.event().await["seq"], 1);
    assert_eq!(s.fake.events.readers(), 1);
}

/// `events.subscribe` takes `since` (an integer) and `boot` (a string),
/// nothing else.
#[tokio::test]
async fn control_events_subscribe_params_are_strict() {
    let s = setup(Limits::default());
    let mut c = s.client().await;
    c.hello().await;
    for (params, member) in [
        (json!({"since": "1"}), "since"),
        (json!({"since": -1}), "since"),
        (json!({"since": 1.5}), "since"),
        (json!({"boot": 7}), "boot"),
        (json!({"since": 1, "boot": "b", "x": true}), "x"),
        (json!({"confirmed": true}), "confirmed"),
    ] {
        let v = c
            .answer(json!({"id": "b", "op": "events.subscribe", "params": params}))
            .await;
        assert_refusal(&v, Some("b"), "bad_request");
        assert_eq!(v["params"], json!({"member": member}));
    }
    assert_eq!(s.fake.events.readers(), 0);
}

/// Reads answer with the log's `seq`; a subscribed connection is busy, so
/// it is never closed as idle; a subscription ends with its connection.
#[tokio::test]
async fn control_events_reads_carry_the_seq_and_subscriptions_end_with_the_connection() {
    let s = setup(Limits {
        idle_close: Duration::from_millis(300),
        ..Limits::default()
    });
    s.fake.events.test_emit(3);
    let mut c = s.client().await;
    c.hello().await;
    let v = c.answer(json!({"id": "s", "op": "status.get"})).await;
    assert_eq!(v["result"]["seq"], 3, "{v}");
    let v = c.answer(json!({"id": "a", "op": "approvals.list"})).await;
    assert_eq!(v["result"]["seq"], 3, "{v}");
    c.subscribe(json!({})).await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    s.fake.events.test_emit(1);
    assert_eq!(
        c.event().await["seq"],
        4,
        "the subscribed connection closed"
    );
    drop(c);
    readers_become(&s.fake.events, 0).await;
}

/// At a stop, a subscription ends within the stop's bound and its
/// connection closes.
#[tokio::test]
async fn control_events_subscriptions_end_at_a_stop() {
    let mut s = setup(Limits::default());
    let mut c = s.client().await;
    c.hello().await;
    c.subscribe(json!({})).await;
    let started = std::time::Instant::now();
    s.running.take().unwrap().shutdown().await;
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(c.recv().await, None);
    readers_become(&s.fake.events, 0).await;
}

/// A reader that never reads slows neither the daemon (an emit never
/// waits) nor another reader, which gets every event in order.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn control_events_a_slow_reader_slows_no_one() {
    let s = setup(Limits::default());
    let log = &s.fake.events;
    let mut slow = s.client().await;
    slow.hello().await;
    slow.subscribe(json!({})).await;
    let mut fast = s.client().await;
    fast.hello().await;
    fast.subscribe(json!({})).await;
    let total = 3000_u64;
    let got = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let reading = tokio::spawn({
        let got = Arc::clone(&got);
        async move {
            for want in 1..=total {
                let e = fast.event().await;
                assert_eq!(e["seq"], want, "{e}");
                got.store(want, std::sync::atomic::Ordering::SeqCst);
            }
        }
    });
    let mut emitting = Duration::ZERO;
    for burst in 0..(total / 50) {
        // The fast reader keeps within a burst or two of the emitter, so a
        // loaded machine slows the test and does not overflow its queue
        // (the stalled reader is the one that must).
        let sent = burst * 50;
        let waited = std::time::Instant::now();
        while sent.saturating_sub(got.load(std::sync::atomic::Ordering::SeqCst)) > 100 {
            assert!(
                waited.elapsed() < Duration::from_secs(15),
                "the fast reader fell behind"
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let t = std::time::Instant::now();
        log.test_emit(50);
        emitting += t.elapsed();
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    tokio::time::timeout(Duration::from_secs(20), reading)
        .await
        .expect("the fast reader fell behind")
        .unwrap();
    // 3,000 emits with a stalled reader registered: no emit waited on it.
    assert!(emitting < Duration::from_secs(1), "{emitting:?}");
    // The stalled reader's backlog stayed bounded and was dropped.
    // (What the OS buffers for it comes first.)
    let saw_overflow = loop {
        let e = slow.event().await;
        if e["type"] == "resync" {
            assert_eq!(e["data"]["cause"], "overflow", "{e}");
            break true;
        }
        if e["seq"] == total {
            break false;
        }
    };
    assert!(saw_overflow, "the stalled reader got no overflow");
}

/// On a real daemon: B's pause then resume over the socket give
/// `sharing.changed` twice, in order, to a subscriber on another
/// connection; a task the store commits gives `task.changed`,
/// `approval.waiting`, then `approval.ended` and `task.changed`; reads
/// answer with a `seq` at or above the events they reflect.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::many_single_char_names)] // as the daemon's other tests
async fn control_events_producers_fire_on_a_real_daemon() {
    use crate::clock::SystemClock;
    use crate::runtime::fake::{FakeAdapter, openclaw_like};
    use batonly_core::a2a::TaskState;
    let d = tempfile::tempdir().unwrap();
    device_dir::DataDir::new(d.path()).ensure_root().unwrap();
    let fake = FakeAdapter::new(openclaw_like(), Arc::new(SystemClock));
    let mut o = crate::daemon::DaemonOptions::new(
        d.path().to_path_buf(),
        vec![crate::daemon::AgentSpec {
            id: "research".into(),
            name: None,
            description: None,
            skills: Vec::new(),
            mode3: None,
        }],
        Arc::new(fake),
    );
    o.tick = Duration::from_secs(3600);
    o.control_socket = true;
    let daemon = crate::daemon::Daemon::start(o).unwrap();
    assert!(daemon.wait_ready(Duration::from_secs(30)).await);
    let pointer = read_pointer(d.path());
    let socket = PathBuf::from(pointer["path"].as_str().unwrap());
    let mut events = Client::connect(&socket).await;
    let hello = events.hello().await;
    let sub = events.subscribe(json!({})).await;
    assert_eq!(sub["boot"], hello["result"]["boot"]);
    let mut calls = Client::connect(&socket).await;
    calls.hello().await;
    let v = calls
        .answer(json!({"id": "p", "op": "sharing.pause"}))
        .await;
    assert_eq!(v["ok"], true, "{v}");
    let v = calls
        .answer(json!({"id": "r", "op": "sharing.resume", "params": {"confirmed": true}}))
        .await;
    assert_eq!(v["ok"], true, "{v}");
    let mut sharing = Vec::new();
    let mut last_seq = sub["seq"].as_u64().unwrap();
    while sharing.len() < 2 {
        let e = events.event().await;
        let seq = e["seq"].as_u64().unwrap();
        assert_eq!(seq, last_seq + 1, "{e}");
        last_seq = seq;
        if e["type"] == "sharing.changed" {
            sharing.push(e);
        }
    }
    assert!(
        sharing[0]["data"]["paused_since"].is_string(),
        "{sharing:?}"
    );
    assert_eq!(sharing[1]["data"]["paused_since"], Value::Null);
    let v = calls.answer(json!({"id": "s", "op": "status.get"})).await;
    assert!(v["result"]["seq"].as_u64().unwrap() >= last_seq, "{v}");
    // A task the store commits, waiting for B, then approved.
    let handle = daemon.handle();
    let store = handle.orchestrator().store();
    let mut t = crate::store::tests::record("task-ev", "m-ev", TaskState::AuthRequired);
    t.meta.insert("waiting_on".into(), json!("provider"));
    store.insert_task(&t, &[]).unwrap();
    store
        .update_task("task-ev", |t| {
            t.state = TaskState::Working;
            t.meta.remove("waiting_on");
            Some(Vec::new())
        })
        .unwrap();
    let mut got = Vec::new();
    while got.len() < 4 {
        let e = events.event().await;
        if e.get("task_id").and_then(Value::as_str) == Some("task-ev") {
            got.push(e);
        }
    }
    let types: Vec<&str> = got.iter().map(|e| e["type"].as_str().unwrap()).collect();
    assert_eq!(
        types,
        [
            "task.changed",
            "approval.waiting",
            "approval.ended",
            "task.changed"
        ]
    );
    assert_eq!(got[0]["data"]["state"], "TASK_STATE_AUTH_REQUIRED");
    assert_eq!(got[0]["data"]["waiting_on"], "provider");
    assert_eq!(got[0]["agent_id"], "research");
    assert_eq!(got[1]["data"]["kind"], "task_start");
    assert_eq!(got[2]["data"]["outcome"], "approved");
    assert_eq!(got[3]["data"]["state"], "TASK_STATE_WORKING");
    let started = std::time::Instant::now();
    daemon.shutdown().await;
    assert_eq!(events.recv().await, None);
    assert!(started.elapsed() < Duration::from_secs(15));
}

// ---- F2: the full status.get and its events ----

/// Every string a status answer holds is a code, a number, a time or an
/// ID, and none of the text planted in the daemon's state reached it.
fn assert_codes_only(v: &Value, planted: &[&str]) {
    match v {
        Value::String(s) => {
            assert!(
                s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.:+-".contains(&b)),
                "free text: {s:?}"
            );
            for p in planted {
                assert!(!s.contains(p), "{p:?} reached the answer: {s:?}");
            }
        }
        Value::Array(a) => a.iter().for_each(|x| assert_codes_only(x, planted)),
        Value::Object(m) => m.values().for_each(|x| assert_codes_only(x, planted)),
        _ => {}
    }
}

/// `status.get` over a real socket from a fake daemon state: every member
/// the board, the counts and the stores give, codes only.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one answer, every member checked
async fn control_status_members_from_a_fake_daemon_state() {
    use crate::daemon::status::{
        AgentInfo, Commands, HealthCounts, Live, Observed, RelayState, relay_cause,
    };
    let (dir, lock) = data_dir();
    let board = test_board(Fixed {
        runtime_kind: "hermes".into(),
        agents: vec![
            AgentInfo {
                id: "research".into(),
                modes: vec![1, 2],
                per_requester: false,
            },
            AgentInfo {
                id: "copies".into(),
                modes: vec![2],
                per_requester: true,
            },
        ],
        multiple_requesters: false,
    });
    let planted = ["relay says: no", "/Users/b/hermes said boom"];
    board.set_live(Arc::new(|| Live {
        commands: Commands {
            urgent: 2,
            slow: 1,
            oldest_wait_ms: 40,
        },
        health: HealthCounts {
            restarts: 3,
            down: 1,
            step_panics: 4,
            poisoned: 99,
        },
    }));
    let relay = batonly_relay_client::client::ClientError::Relay {
        code: batonly_relay_client::frames::ErrorCode::ClockSkew,
        message: planted[0].into(),
        retry_after_ms: None,
    };
    board.set_relay(
        RelayState::Retrying,
        Some(Duration::from_secs(10)),
        Some(relay_cause(&relay)),
    );
    board.saw_readiness(&crate::runtime::Readiness::Unavailable(planted[1].into()));
    let w = json!({"code": "starter_key_failed", "params": {"status": 402}});
    board.observe(Observed {
        warnings: Some(vec![w.clone()]),
        ..Observed::default()
    });
    let link = DaemonLink::new(
        dir.path(),
        Arc::new(Notify::new()),
        Arc::new(Notify::new()),
        Arc::new(EventLog::with_boot("boot-1")),
        Arc::clone(&board),
    )
    .unwrap();
    let running = super::start_with(
        &lock,
        Arc::new(link),
        Limits::default(),
        Arc::new(FixedPeer(own_uid())),
        &no_env,
    )
    .unwrap();
    let mut c = Client::connect(running.path()).await;
    c.hello().await;
    let v = c.answer(json!({"id": "s", "op": "status.get"})).await;
    assert_eq!(v["ok"], true, "{v}");
    let r = &v["result"];
    assert_codes_only(r, &planted);
    assert_eq!(r["seq"], 0);
    assert_eq!(r["connector"]["running"], true);
    assert_eq!(r["connector"]["restart_needed"], false);
    assert_eq!(
        r["sharing"],
        json!({"paused_since": null, "multiple_requesters": false})
    );
    assert_eq!(r["relay"]["state"], "retrying");
    assert_eq!(r["relay"]["cause"], "relay.clock_skew");
    assert!(r["relay"]["since"].is_string() && r["relay"]["retry_at"].is_string());
    assert_eq!(r["pairing"], json!({"in_progress": false}));
    let rt = &r["runtimes"];
    assert_eq!(rt.as_array().unwrap().len(), 1);
    assert_eq!(rt[0]["kind"], "hermes");
    assert_eq!(rt[0]["readiness"], "unavailable");
    assert_eq!(rt[0]["code"], "runtime_unavailable");
    assert_eq!(
        r["agents"],
        json!([
            {"agent_id": "research", "runtime": "hermes", "modes": [1, 2],
             "isolation": "shared", "holders": [], "crowded": false},
            {"agent_id": "copies", "runtime": "hermes", "modes": [2],
             "isolation": "per_requester", "instances": {"count": 0, "by_state": {}},
             "crowded": false},
        ])
    );
    assert_eq!(
        r["commands"],
        json!({"urgent": 2, "slow": 1, "oldest_wait_ms": 40})
    );
    // `poisoned` is the store's count (none here), not memory's.
    assert_eq!(
        r["health"],
        json!({"restarts": 3, "down": 1, "step_panics": 4, "poisoned": 0})
    );
    assert_eq!(r["warnings"], json!([w]));
    // A pairing lock held on this data directory is seen at once.
    let guard = device_dir::DataDir::new(dir.path())
        .pairing_guard()
        .unwrap();
    let v = c.answer(json!({"id": "s2", "op": "status.get"})).await;
    assert_eq!(v["result"]["pairing"], json!({"in_progress": true}));
    drop(guard);
    running.shutdown().await;
}

/// A slow store holds up only the read that waits on it: another
/// connection's read is answered meanwhile, and `status.get` counts
/// against the connection's in-flight limit like any read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn control_status_get_does_not_block_under_a_slow_store() {
    let s = setup(Limits {
        conn_in_flight: 2,
        ..Limits::default()
    });
    *s.fake.status_delay.lock().unwrap() = Duration::from_millis(1500);
    s.fake.events.test_emit(2);
    let mut slow = s.client().await;
    slow.hello().await;
    let started = std::time::Instant::now();
    slow.send(&json!({"id": "s1", "op": "status.get"})).await;
    slow.send(&json!({"id": "s2", "op": "status.get"})).await;
    slow.send(&json!({"id": "s3", "op": "status.get"})).await;
    let v = slow.recv().await.unwrap();
    assert_refusal(&v, Some("s3"), "too_many_requests");
    assert_eq!(v["params"]["limit"], 2);
    let mut other = s.client().await;
    other.hello().await;
    let v = other
        .answer(json!({"id": "a", "op": "approvals.list"}))
        .await;
    assert_eq!(v["ok"], true, "{v}");
    assert!(
        started.elapsed() < Duration::from_millis(1000),
        "a read waited on another's slow store: {:?}",
        started.elapsed()
    );
    // The `seq` was taken before the slow read: an event emitted while it
    // reads is above it.
    s.fake.events.test_emit(1);
    for _ in 0..2 {
        let v = slow.recv().await.unwrap();
        assert_eq!(v["ok"], true, "{v}");
        assert_eq!(v["result"]["seq"], 2, "{v}");
    }
}

/// On a real daemon: `status.get` has every member; holding the pairing
/// lock gives `pairing.changed` and the relay's `off_for_pairing` in a
/// `health.changed` with only `relay`; letting go gives them back once;
/// with nothing changing, no `pairing.changed` follows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)] // one daemon, the whole story of its events
async fn control_status_and_its_events_on_a_real_daemon() {
    use crate::clock::SystemClock;
    use crate::runtime::fake::{FakeAdapter, openclaw_like};
    let d = tempfile::tempdir().unwrap();
    device_dir::DataDir::new(d.path()).ensure_root().unwrap();
    let fake = FakeAdapter::new(openclaw_like(), Arc::new(SystemClock));
    let mut o = crate::daemon::DaemonOptions::new(
        d.path().to_path_buf(),
        vec![crate::daemon::AgentSpec {
            id: "research".into(),
            name: None,
            description: None,
            skills: Vec::new(),
            mode3: None,
        }],
        Arc::new(fake),
    );
    o.tick = Duration::from_millis(100);
    o.control_socket = true;
    let daemon = crate::daemon::Daemon::start(o).unwrap();
    assert!(daemon.wait_ready(Duration::from_secs(30)).await);
    let pointer = read_pointer(d.path());
    let socket = PathBuf::from(pointer["path"].as_str().unwrap());
    let mut calls = Client::connect(&socket).await;
    calls.hello().await;
    // Nothing is paired: the relay loop says `no_relay` soon after start.
    let until = std::time::Instant::now() + Duration::from_secs(10);
    let r = loop {
        let v = calls.answer(json!({"id": "s", "op": "status.get"})).await;
        if v["result"]["relay"]["state"] == "no_relay" {
            break v["result"].clone();
        }
        assert!(std::time::Instant::now() < until, "{v}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_codes_only(&r, &[]);
    assert_eq!(r["runtimes"][0]["kind"], "fake", "{r}");
    assert_eq!(r["runtimes"][0]["readiness"], "ready", "{r}");
    assert_eq!(
        r["agents"],
        json!([{"agent_id": "research", "runtime": "fake", "modes": [1],
            "isolation": "shared", "holders": [], "crowded": false}])
    );
    assert_eq!(
        r["health"],
        json!({"restarts": 0, "down": 0, "step_panics": 0, "poisoned": 0})
    );
    assert_eq!(r["pairing"], json!({"in_progress": false}));
    assert_eq!(r["warnings"], json!([]));
    assert_eq!(r["sharing"]["multiple_requesters"], false);
    assert!(r["commands"]["urgent"].is_u64(), "{r}");
    let mut events = Client::connect(&socket).await;
    events.hello().await;
    events.subscribe(json!({})).await;
    // The ticker's first look only primes what it compares (no event): a
    // guard taken before that look is the baseline, and `pairing.changed`
    // for it never comes (#1066: the 60 s silence on a loaded runner).
    // `ticks()` counts after the look, so wait for the first one.
    let first_look = std::time::Instant::now() + Duration::from_secs(30);
    while daemon.handle().ticks() < 1 {
        assert!(
            std::time::Instant::now() < first_look,
            "no first tick in 30 s"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let guard = device_dir::DataDir::new(d.path()).pairing_guard().unwrap();
    let (mut pairing, mut relay_off) = (None, false);
    // What was seen, so a stall says which event never came (#1066: a 60 s
    // silence on a hosted runner used to say only "no line").
    let mut seen: Vec<String> = Vec::new();
    let first = tokio::time::timeout(Duration::from_secs(30), async {
        while pairing.is_none() || !relay_off {
            let e = events.event().await;
            assert_codes_only(&e, &[]);
            seen.push(format!("{} {}", e["type"], e["data"]));
            if e["type"] == "pairing.changed" {
                pairing = Some(e["data"]["in_progress"].clone());
            }
            if e["type"] == "health.changed" && e["data"]["relay"]["state"] == "off_for_pairing" {
                assert_eq!(e["data"].as_object().unwrap().len(), 1, "{e}");
                relay_off = true;
            }
        }
    })
    .await;
    if first.is_err() {
        // The status is a help for the reader: a daemon that does not answer in 5 s is said so, with the events seen.
        let now = tokio::time::timeout(
            Duration::from_secs(5),
            calls.answer(json!({"id": "s", "op": "status.get"})),
        )
        .await
        .unwrap_or_else(|_| json!({"result": {"relay": "no answer", "pairing": "no answer"}}));
        panic!(
            "no pairing/off_for_pairing event within 30 s (pairing {pairing:?}, relay_off {relay_off}); \
             events seen: {seen:?}; status now: relay {} pairing {}",
            now["result"]["relay"], now["result"]["pairing"]
        );
    }
    assert_eq!(pairing, Some(json!(true)));
    drop(guard);
    let second = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let e = events.event().await;
            seen.push(format!("{} {}", e["type"], e["data"]));
            if e["type"] == "pairing.changed" {
                assert_eq!(e["data"]["in_progress"], false, "{e}");
                break;
            }
        }
    })
    .await;
    if second.is_err() {
        // The status is a help for the reader: a daemon that does not answer in 5 s is said so, with the events seen.
        let now = tokio::time::timeout(
            Duration::from_secs(5),
            calls.answer(json!({"id": "s", "op": "status.get"})),
        )
        .await
        .unwrap_or_else(|_| json!({"result": {"relay": "no answer", "pairing": "no answer"}}));
        panic!(
            "no pairing.changed(false) within 30 s after the guard was dropped; events seen: {seen:?}; \
             status now: relay {} pairing {}",
            now["result"]["relay"], now["result"]["pairing"]
        );
    }
    // Several ticks with nothing changing: no further pairing event.
    let quiet_until = std::time::Instant::now() + Duration::from_millis(700);
    while let Ok(line) = tokio::time::timeout(
        quiet_until.saturating_duration_since(std::time::Instant::now()),
        events.recv(),
    )
    .await
    {
        let e = line.unwrap()["event"].clone();
        assert_ne!(e["type"], "pairing.changed", "{e}");
    }
    daemon.shutdown().await;
}

/// #1066, the cause of the flake: the ticker's first look only primes what
/// it compares, so a pairing guard taken before that look is the baseline and
/// no `pairing.changed` follows for it. The events test therefore waits for
/// the first tick before it takes the guard.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pairing_guard_taken_before_the_first_look_gives_no_pairing_event() {
    use crate::clock::SystemClock;
    use crate::daemon::supervise::Faults;
    use crate::runtime::fake::{FakeAdapter, openclaw_like};
    let d = tempfile::tempdir().unwrap();
    device_dir::DataDir::new(d.path()).ensure_root().unwrap();
    let fake = FakeAdapter::new(openclaw_like(), Arc::new(SystemClock));
    let faults = Faults::new();
    faults.hold_ticker(true);
    let mut o =
        crate::daemon::DaemonOptions::new(d.path().to_path_buf(), Vec::new(), Arc::new(fake));
    o.tick = Duration::from_millis(100);
    o.control_socket = true;
    o.faults = Some(faults.clone());
    let daemon = crate::daemon::Daemon::start(o).unwrap();
    assert!(daemon.wait_ready(Duration::from_secs(30)).await);
    let until = std::time::Instant::now() + Duration::from_secs(30);
    while !faults.ticker_parked() {
        assert!(std::time::Instant::now() < until, "the ticker never parked");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let pointer = read_pointer(d.path());
    let socket = PathBuf::from(pointer["path"].as_str().unwrap());
    let mut events = Client::connect(&socket).await;
    events.hello().await;
    events.subscribe(json!({})).await;
    let _guard = device_dir::DataDir::new(d.path()).pairing_guard().unwrap();
    faults.hold_ticker(false);
    let until = std::time::Instant::now() + Duration::from_secs(10);
    while daemon.handle().ticks() < 1 {
        assert!(std::time::Instant::now() < until, "no first tick");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Two more looks, so the quiet below covers looks after the first one, not only the one that primed.
    let until = std::time::Instant::now() + Duration::from_secs(30);
    while daemon.handle().ticks() < 3 {
        assert!(std::time::Instant::now() < until, "no third tick");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The look found the guard and took it as the baseline: no event for it.
    let quiet_until = std::time::Instant::now() + Duration::from_millis(700);
    while let Ok(line) = tokio::time::timeout(
        quiet_until.saturating_duration_since(std::time::Instant::now()),
        events.recv(),
    )
    .await
    {
        let e = line.unwrap()["event"].clone();
        assert_ne!(e["type"], "pairing.changed", "{e}");
    }
    daemon.shutdown().await;
}

// ---- G1: the list reads, command.status, grant.changed, command.done ----

/// A pinned device on B's side, paired at `ms`, from seed `seed`.
fn pin(seed: u16, ms: i64, name: Option<&str>) -> device_dir::StoredPeer {
    let mut s = [7_u8; 32];
    s[..2].copy_from_slice(&seed.to_be_bytes());
    let dk = batonly_core::crypto::DeviceKey::from_seed(&s);
    let at = batonly_core::types::Timestamp::from_unix_millis(ms);
    device_dir::StoredPeer {
        record: batonly_core::pairing::PeerRecord {
            device_id: dk.device_id(),
            name: name.map(str::to_owned),
            enc_key: batonly_core::crypto::EncKeyStatement::sign(&dk, &[9_u8; 32], at),
            relay: "wss://relay.example".into(),
            versions: vec![1],
            features: Vec::new(),
            paired_at: at,
            safety_code: batonly_core::pairing::SafetyCode::from_hash(&[0; 64]),
            safety_code_verified: true,
            safety_code_version: 2,
            safety_code_verified_at: None,
            role: batonly_core::pairing::Role::Inviter,
            own_device: false,
            joined_by_link: false,
        },
        last_seq_sent: 0,
        last_seq_received: 0,
        seen: Vec::new(),
        peer_paired_at_ms: u64::try_from(ms - 5).ok(),
    }
}

/// The connector's stores on `dir`, as a test writes them.
fn stores(dir: &Path) -> (crate::store::TaskStore, crate::daemon::wire::WireStore) {
    let c = crate::daemon::connector_dir(dir);
    (
        crate::store::TaskStore::open(&c.join("tasks.sqlite")).unwrap(),
        crate::daemon::wire::WireStore::open(&c.join("wire.sqlite")).unwrap(),
    )
}

/// An active grant to `peer` on `research`, with no expiry, stored as
/// `peer`'s current grant.
fn store_grant(
    store: &crate::store::TaskStore,
    wire: &crate::daemon::wire::WireStore,
    peer: &batonly_core::types::DeviceId,
) -> batonly_core::grant::Grant {
    let mut g = crate::sharing::tests::grant(
        peer,
        &["research"],
        batonly_core::grant::GrantStatus::Active,
    );
    g.expires_at = None;
    assert!(store.put_grant(&g).unwrap());
    wire.set_meta(&format!("grant/{peer}"), g.grant_id.as_str())
        .unwrap();
    g
}

/// The revoked revision of `g`.
fn revoked(g: &batonly_core::grant::Grant) -> batonly_core::grant::Grant {
    let mut r = g.clone();
    r.revision += 1;
    r.status = batonly_core::grant::GrantStatus::Revoked;
    r
}

/// A socket on a real `DaemonLink` over `dir` (no daemon running).
fn link_socket(dir: &Path, lock: &DaemonLock, events: Arc<EventLog>) -> Running {
    link_socket_with(dir, lock, events, Limits::default())
}

/// [`link_socket`] with `limits` (a test whose own setup between two
/// requests can outlast `idle_close` on a loaded machine).
fn link_socket_with(
    dir: &Path,
    lock: &DaemonLock,
    events: Arc<EventLog>,
    limits: Limits,
) -> Running {
    let link = DaemonLink::new(
        dir,
        Arc::new(Notify::new()),
        Arc::new(Notify::new()),
        events,
        test_board(Fixed::default()),
    )
    .unwrap();
    super::start_with(
        lock,
        Arc::new(link),
        limits,
        Arc::new(FixedPeer(own_uid())),
        &no_env,
    )
    .unwrap()
}

/// `activity.list`, `peers.list` and `grants.list` over a real socket from
/// a fake daemon state (the stores and a peer file on a data directory):
/// each answers the `seq` taken before it read, the rows the CLI's library
/// reads give, and A's text and the device's name only where the contract
/// says (marked untrusted there).
#[tokio::test]
#[allow(clippy::too_many_lines, clippy::many_single_char_names)] // three reads, every member checked
async fn control_lists_from_a_fake_daemon_state() {
    use batonly_core::a2a::{Part, TaskState};
    let (dir, lock) = data_dir();
    let planted = ["SECRET request text", "Alice's MacBook"];
    let p = pin(1, 1_700_000_000_000, Some(planted[1]));
    let peer = p.record.device_id.clone();
    device_dir::DataDir::new(dir.path()).save_peer(&p).unwrap();
    let (store, wire) = stores(dir.path());
    let task = |id: &str, state: TaskState| {
        let mut t = crate::store::tests::record(id, &format!("m-{id}"), state);
        t.requester = peer.clone();
        t
    };
    let mut waiting = task("t-wait", TaskState::AuthRequired);
    waiting.messages[0].parts = vec![Part::text(planted[0])];
    store.insert_task(&waiting, &[]).unwrap();
    store
        .insert_task(&task("t-work", TaskState::Working), &[])
        .unwrap();
    let mut ended = task("t-done", TaskState::Completed);
    ended.terminal_at = Some(batonly_core::types::Timestamp::now());
    store.insert_task(&ended, &[]).unwrap();
    let g = store_grant(&store, &wire, &peer);
    let events = Arc::new(EventLog::with_boot("boot-1"));
    events.test_emit(2);
    let running = link_socket(dir.path(), &lock, Arc::clone(&events));
    let mut c = Client::connect(running.path()).await;
    let hello = c.hello().await;
    assert_eq!(
        hello["result"]["features"],
        json!([
            "queue",
            "events",
            "status",
            "sharer",
            "grant_preview",
            "config_read",
            "config_write",
            "pairing",
            "invites",
            "lookup",
            "web_search",
            "friends"
        ])
    );
    // activity.list: the library's `Activity`, health absent (clean).
    let v = c.answer(json!({"id": "a", "op": "activity.list"})).await;
    assert_eq!(v["ok"], true, "{v}");
    let r = &v["result"];
    assert_eq!(r["seq"], 2);
    assert_eq!(r["connector_running"], true, "{r}");
    assert!(
        r.get("health").is_none() && r.get("omitted").is_none(),
        "{r}"
    );
    assert_eq!(r["waiting"][0]["task_id"], "t-wait");
    assert_eq!(r["waiting"][0]["text"], planted[0]);
    assert!(
        r["waiting"][0]["requester_label"]
            .as_str()
            .unwrap()
            .contains("Alice"),
        "{r}"
    );
    assert_eq!(r["running"][0]["task_id"], "t-work");
    assert_eq!(r["recent"][0]["task_id"], "t-done");
    // `recent_limit: 0`: no ended task.
    let v = c
        .answer(json!({"id": "a0", "op": "activity.list", "params": {"recent_limit": 0, "recent_hours": 720}}))
        .await;
    assert_eq!(v["result"]["recent"], json!([]), "{v}");
    assert_eq!(v["result"]["running"].as_array().unwrap().len(), 1);
    // peers.list: the pin's row; `pin` is what `peer.remove` names.
    let v = c.answer(json!({"id": "p", "op": "peers.list"})).await;
    let r = &v["result"];
    assert_eq!(r["seq"], 2, "{v}");
    assert_eq!(
        r["peers"],
        json!([{
            "peer": peer,
            "name": planted[1],
            "paired_at": p.record.paired_at,
            "safety_code_verified": true,
            "checked_at": p.record.verified_at(),
            "key_invalid": false,
            "own_device": false,
            "pin": crate::daemon::unpair_command(&peer, Some(&p))["pin"],
        }])
    );
    // grants.list: the signed grant and each agent's holder state.
    let v = c.answer(json!({"id": "g", "op": "grants.list"})).await;
    let r = &v["result"];
    assert_eq!(r["seq"], 2, "{v}");
    assert_eq!(
        r["grants"],
        json!([{"peer": peer, "grant": g.to_value(),
            "agents": [{"agent_id": "research", "holder_state": "active"}]}])
    );
    // A revocation begun and not finished: `revoking`; finished:
    // `released`.
    let r1 = revoked(&g);
    store.begin_revocation(&r1, "done").unwrap();
    let v = c.answer(json!({"id": "g2", "op": "grants.list"})).await;
    assert_eq!(
        v["result"]["grants"][0]["agents"][0]["holder_state"], "revoking",
        "{v}"
    );
    store
        .finish_revocation(&g.grant_id, batonly_core::types::Timestamp::now(), &[])
        .unwrap();
    let v = c.answer(json!({"id": "g3", "op": "grants.list"})).await;
    assert_eq!(
        v["result"]["grants"][0]["agents"][0]["holder_state"], "released",
        "{v}"
    );
    assert_eq!(v["result"]["grants"][0]["grant"]["status"], "revoked");
    // A later event is above the `seq` of a read before it.
    events.test_emit(1);
    let v = c.answer(json!({"id": "p2", "op": "peers.list"})).await;
    assert_eq!(v["result"]["seq"], 3, "{v}");
    // The reads wrote nothing: no command row, no meta key beyond the
    // test's.
    assert_eq!(wire.last_command_n().unwrap(), 0);
    running.shutdown().await;
}

/// `config.get` and `config.diff` over a real socket on a real
/// `DaemonLink` (#387 PR H1): `hello` names `config_read`; the read
/// answers its `seq`, shows the shown keys and `{"set": true}` for the
/// starter key's file and variable, whose values never cross the socket;
/// the diff answers a change and refuses a refused key; nothing is queued
/// and the file is as it was.
#[tokio::test]
async fn control_config_reads_over_the_socket() {
    let (dir, lock) = data_dir();
    let text = "[runtime]\nkind = \"fake\"\n[[agents]]\nid = \"research\"\n[mode2]\n[starter]\napi_key_file = '/keys/DISTINCTIVE-starter-file'\napi_key_env = \"DISTINCTIVE_STARTER_VAR\"\n[mode3]\nmax_concurrent = 3\n";
    let path = crate::daemon::config_path(dir.path());
    std::fs::write(&path, text).unwrap();
    let (_, wire) = stores(dir.path());
    let events = Arc::new(EventLog::with_boot("boot-1"));
    events.test_emit(1);
    let running = link_socket(dir.path(), &lock, Arc::clone(&events));
    let mut c = Client::connect(running.path()).await;
    let hello = c.hello().await;
    assert!(
        hello["result"]["features"]
            .as_array()
            .unwrap()
            .contains(&json!("config_read")),
        "{hello}"
    );
    c.send(&json!({"id": "g", "op": "config.get"})).await;
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(5), c.rd.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    assert!(!line.contains("DISTINCTIVE"), "{line}");
    let v: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(v["ok"], true, "{v}");
    let r = &v["result"];
    assert_eq!(r["seq"], 1);
    assert_eq!(r["config"]["starter"]["api_key_file"], json!({"set": true}));
    assert_eq!(r["config"]["starter"]["api_key_env"], json!({"set": true}));
    assert_eq!(r["config"]["mode3"]["max_concurrent"], 3);
    assert_eq!(r["config"]["agents"][0]["id"], "research");
    assert_eq!(r["backups"], json!([]));
    assert_eq!(r["file_hash"].as_str().unwrap().len(), 64);
    let v = c
        .answer(json!({"id": "d", "op": "config.diff", "params": {"patch": {"mode3": {"max_concurrent": 4}}}}))
        .await;
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(
        v["result"]["changes"],
        json!([{"key": "mode3.max_concurrent", "from": 3, "to": 4}])
    );
    assert_eq!(v["result"]["restart_needed"], true);
    assert_eq!(v["result"]["live"], json!([]));
    assert_eq!(v["result"]["seq"], 1);
    let v = c
        .answer(json!({"id": "k", "op": "config.diff", "params": {"patch": {"starter": {"api_key_env": "OTHER"}}}}))
        .await;
    assert_refusal(&v, Some("k"), "config_key_refused");
    assert_eq!(v["params"], json!({"key": "starter.api_key_env"}));
    let v = c
        .answer(json!({"id": "m", "op": "config.diff", "params": {}}))
        .await;
    assert_refusal(&v, Some("m"), "bad_request");
    assert_eq!(v["params"], json!({"member": "patch"}));
    let v = c
        .answer(json!({"id": "x", "op": "config.diff", "params": {"patch": {}, "confirmed": true}}))
        .await;
    assert_refusal(&v, Some("x"), "bad_request");
    assert_eq!(v["params"], json!({"member": "confirmed"}));
    // Read only: nothing queued, the file as it was, no backups folder.
    assert_eq!(wire.last_command_n().unwrap(), 0);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    assert!(
        !crate::daemon::connector_dir(dir.path())
            .join("config-backups")
            .exists()
    );
    running.shutdown().await;
}

/// `command.status` on a real `DaemonLink`: a row waiting, running (the
/// executor's mark), done (the final line its op got, without `id`, for a
/// result and for a refusal), and a number no row has.
#[tokio::test]
async fn control_command_status_reads_a_queued_command() {
    let (dir, lock) = data_dir();
    let (_, wire) = stores(dir.path());
    let now = batonly_core::types::Timestamp::now();
    let a = wire
        .enqueue_command(&json!({"op": "sharing.pause"}), now)
        .unwrap();
    let b = wire
        .enqueue_command(&json!({"op": "task.deny", "task": "t"}), now)
        .unwrap();
    let running = link_socket(dir.path(), &lock, Arc::new(EventLog::with_boot("boot-1")));
    let mut c = Client::connect(running.path()).await;
    c.hello().await;
    let status = |n: i64| json!({"id": "c", "op": "command.status", "params": {"command": n}});
    let v = c.answer(status(a)).await;
    assert_eq!(
        v["result"],
        json!({"seq": 0, "command": a, "state": "waiting"})
    );
    wire.set_meta(&format!("daemon/command_running/{a}"), &a.to_string())
        .unwrap();
    let v = c.answer(status(a)).await;
    assert_eq!(v["result"]["state"], "running", "{v}");
    wire.finish_command(a, &json!({"ok": true, "since": "x"}), now)
        .unwrap();
    let v = c.answer(status(a)).await;
    assert_eq!(
        v["result"],
        json!({"seq": 0, "command": a, "state": "done",
            "answer": {"ok": true, "result": {"since": "x"}}})
    );
    wire.finish_command(
        b,
        &crate::daemon::command_refusal("unknown_task", "no such task", json!({})),
        now,
    )
    .unwrap();
    let v = c.answer(status(b)).await;
    let ans = &v["result"]["answer"];
    assert_refusal(ans, None, "unknown_task");
    let v = c.answer(status(b + 10)).await;
    assert_refusal(&v, Some("c"), "unknown_command_row");
    assert_eq!(v["params"], json!({"command": b + 10}));
    running.shutdown().await;
}

/// Each G1 read takes only its own members, bounded integers checked by
/// value: anything else is `bad_request` naming the member, before any
/// read; `activity.list`'s defaults are the library's (20 and 24 hours).
#[tokio::test]
async fn control_list_params_are_refused() {
    let s = setup(Limits::default());
    let mut c = s.client().await;
    c.hello().await;
    for (op, params, member) in [
        (
            "activity.list",
            json!({"recent_limit": 201}),
            "recent_limit",
        ),
        ("activity.list", json!({"recent_limit": -1}), "recent_limit"),
        (
            "activity.list",
            json!({"recent_limit": "5"}),
            "recent_limit",
        ),
        (
            "activity.list",
            json!({"recent_hours": 721}),
            "recent_hours",
        ),
        (
            "activity.list",
            json!({"recent_hours": 1.5}),
            "recent_hours",
        ),
        ("activity.list", json!({"peer": some_peer()}), "peer"),
        ("peers.list", json!({"x": 1}), "x"),
        ("grants.list", json!({"confirmed": true}), "confirmed"),
        ("command.status", json!({"command": 0}), "command"),
        ("command.status", json!({"command": "1"}), "command"),
        ("command.status", json!({"command": 1, "x": 1}), "x"),
        ("command.status", json!({}), "command"),
    ] {
        let v = c
            .answer(json!({"id": "b", "op": op, "params": params}))
            .await;
        assert_refusal(&v, Some("b"), "bad_request");
        assert_eq!(v["params"], json!({"member": member}), "{op} {params}");
    }
    assert!(s.fake.activity_asked.lock().unwrap().is_none());
    let v = c.answer(json!({"id": "a", "op": "activity.list"})).await;
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(
        s.fake.activity_asked.lock().unwrap().take(),
        Some(crate::daemon::activity::ActivityQuery {
            recent_limit: 20,
            recent_hours: 24
        })
    );
    let v = c
        .answer(json!({"id": "a", "op": "activity.list", "params": {"recent_limit": 200, "recent_hours": 0}}))
        .await;
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(
        s.fake.activity_asked.lock().unwrap().take(),
        Some(crate::daemon::activity::ActivityQuery {
            recent_limit: 200,
            recent_hours: 0
        })
    );
    assert!(s.fake.bodies().is_empty(), "a read queued something");
}

/// The lists are capped, never paged: 200 running tasks of 205, 256 pairs
/// of 258, 256 grants of 258, each cut counted in `omitted`; and the
/// tasks' byte budget cuts a list where the next task would not fit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::many_single_char_names)] // as the daemon's other tests
async fn control_lists_are_bounded() {
    use crate::daemon::lists::{GRANTS_MAX, OPEN_TASKS_MAX, PEERS_MAX, capped};
    use batonly_core::a2a::TaskState;
    let (dir, lock) = data_dir();
    let data = device_dir::DataDir::new(dir.path());
    let (store, wire) = stores(dir.path());
    for i in 0..(OPEN_TASKS_MAX + 5) {
        let id = format!("t{i:04}");
        let t = crate::store::tests::record(&id, &format!("m{i}"), TaskState::Working);
        store.insert_task(&t, &[]).unwrap();
    }
    // Saving 258 peers and signed grants between two requests takes over a
    // minute on a loaded machine: the default `idle_close` (60 s) would close
    // the connection under the test.
    let running = link_socket_with(
        dir.path(),
        &lock,
        Arc::new(EventLog::with_boot("boot-1")),
        Limits {
            idle_close: Duration::from_secs(3600),
            ..Limits::default()
        },
    );
    let mut c = Client::connect(running.path()).await;
    c.hello().await;
    // The tasks first, with no peer file: the library names each task's
    // requester from the peer files, one read of them per task.
    let v = c.answer(json!({"id": "a", "op": "activity.list"})).await;
    let r = &v["result"];
    assert_eq!(
        r["running"].as_array().unwrap().len(),
        OPEN_TASKS_MAX,
        "{}",
        r["omitted"]
    );
    assert_eq!(r["running"][0]["task_id"], "t0000");
    assert_eq!(r["omitted"], json!({"running": 5}));
    for i in 0..(PEERS_MAX + 2) {
        let n = u16::try_from(i).unwrap();
        let p = pin(n, 1_700_000_000_000 + i64::from(n), None);
        data.save_peer(&p).unwrap();
        store_grant(&store, &wire, &p.record.device_id);
    }
    let v = c.answer(json!({"id": "p", "op": "peers.list"})).await;
    assert_eq!(v["result"]["peers"].as_array().unwrap().len(), PEERS_MAX);
    assert_eq!(v["result"]["omitted"], json!({"peers": 2}));
    let v = c.answer(json!({"id": "g", "op": "grants.list"})).await;
    assert_eq!(v["result"]["grants"].as_array().unwrap().len(), GRANTS_MAX);
    assert_eq!(v["result"]["omitted"], json!({"grants": 2}));
    running.shutdown().await;
    // The byte budget: three tasks, room for two.
    let tasks: Vec<_> = (0..3)
        .map(|i| {
            let t = crate::store::tests::record(&format!("b{i}"), "m", TaskState::Working);
            crate::daemon::activity::ActivityTask::from_record(&t, None)
        })
        .collect();
    let one = serde_json::to_value(&tasks[0]).unwrap().to_string().len();
    let mut budget = one * 2 + one / 2;
    let (kept, left) = capped(tasks, usize::MAX, &mut budget).unwrap();
    assert_eq!((kept.len(), left), (2, 1));
    assert!(budget < one, "{budget}");
}

/// On a real daemon: a grant stored, its revocation begun and finished
/// (the task store's commits) each give one `grant.changed` with the
/// grant's revision, status and holder state, soon after the commit; an
/// expiry, which is no write, comes from the ticker's look; with nothing
/// changing, none follows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn control_grant_changed_on_a_real_change_and_none_otherwise() {
    // Long ticks: a write's event is the write's, not the ticker's.
    let (daemon, _d, socket) = socket_daemon(Duration::from_secs(3600)).await;
    let mut events = Client::connect(&socket).await;
    events.hello().await;
    events.subscribe(json!({})).await;
    let handle = daemon.handle();
    let store = handle.orchestrator().store();
    let peer = pin(3, 1_700_000_000_000, None).record.device_id;
    let mut g = crate::sharing::tests::grant(
        &peer,
        &["research"],
        batonly_core::grant::GrantStatus::Active,
    );
    g.expires_at = None;
    assert!(store.put_grant(&g).unwrap());
    let e = next_grant(&mut events).await;
    assert_eq!(e["peer"], peer.as_str(), "{e}");
    assert_eq!(
        e["data"],
        json!({"grant_id": g.grant_id.as_str(), "revision": g.revision,
            "status": "active", "holder_state": "active"})
    );
    let r = revoked(&g);
    store.begin_revocation(&r, "done").unwrap();
    let e = next_grant(&mut events).await;
    assert_eq!(e["data"]["revision"], r.revision, "{e}");
    assert_eq!(e["data"]["status"], "revoked", "{e}");
    assert_eq!(e["data"]["holder_state"], "revoking", "{e}");
    store
        .finish_revocation(&g.grant_id, batonly_core::types::Timestamp::now(), &[])
        .unwrap();
    let e = next_grant(&mut events).await;
    assert_eq!(e["data"]["holder_state"], "released", "{e}");
    // A write that changes nothing the event says (the same revision,
    // stored again: refused as not newer), and a revocation dropped for a
    // grant whose state it does not change, give none.
    assert!(!store.put_grant(&r).unwrap());
    store.drop_pending_revocation(&g.grant_id).unwrap();
    no_grant_event_within(&mut events, 600).await;
    daemon.shutdown().await;
}

/// The next `command.done` on a subscribed connection.
async fn done_event(c: &mut Client) -> Value {
    loop {
        let e = c.event().await;
        if e["type"] == "command.done" {
            return e;
        }
    }
}

/// The next `grant.changed` on a subscribed connection.
async fn next_grant(c: &mut Client) -> Value {
    loop {
        let e = c.event().await;
        if e["type"] == "grant.changed" {
            return e;
        }
    }
}

/// No `grant.changed` within `ms` (other events may come).
async fn no_grant_event_within(c: &mut Client, ms: u64) {
    let until = std::time::Instant::now() + Duration::from_millis(ms);
    while let Ok(line) = tokio::time::timeout(
        until.saturating_duration_since(std::time::Instant::now()),
        c.recv(),
    )
    .await
    {
        let e = line.expect("the connection closed")["event"].clone();
        assert_ne!(e["type"], "grant.changed", "{e}");
    }
}

/// G2: `grant.preview` over the socket on a real daemon: a coded preview
/// with the `seq` it read at, for a new grant and for the live one (no
/// change); the refusals by code; and nothing queued or issued.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::many_single_char_names)] // as the daemon's other tests
async fn control_grant_preview_end_to_end() {
    let (daemon, d, socket) = socket_daemon(Duration::from_secs(3600)).await;
    let mut p = pin(6, 1_700_000_000_000, None);
    p.record.relay = "ws://127.0.0.1:9".into();
    let peer = p.record.device_id.clone();
    device_dir::DataDir::new(d.path()).save_peer(&p).unwrap();
    let wire = crate::daemon::wire::WireStore::open(
        &crate::daemon::connector_dir(d.path()).join("wire.sqlite"),
    )
    .unwrap();
    let mut c = Client::connect(&socket).await;
    let hello = c.hello().await;
    let features = hello["result"]["features"].as_array().unwrap().clone();
    assert!(features.contains(&json!("grant_preview")), "{hello}");
    let ask = |id: &str, params: Value| json!({"id": id, "op": "grant.preview", "params": params});
    let v = c
        .answer(ask(
            "p",
            json!({"peer": peer, "spec": {"expect_new": true}}),
        ))
        .await;
    assert_eq!(v["ok"], true, "{v}");
    let r = &v["result"];
    assert!(r["seq"].is_u64(), "{r}");
    assert!(r.get("base_grant_id").is_none(), "{r}");
    assert_eq!(r["widens"], true);
    assert_eq!(
        r["changes"][0],
        json!({"field": "agent", "agent_id": "research", "from": false, "to": true})
    );
    assert_eq!(r["restarts_runtime"], false);
    assert_eq!(r["warnings"], json!([]));
    // Nothing was issued or queued.
    assert!(daemon.handle().grant_for(&peer).unwrap().is_none());
    assert_eq!(wire.last_command_n().unwrap(), 0);
    // Refusals.
    for (id, params, want) in [
        ("r1", json!({"spec": {}}), "no_peer_named"),
        (
            "r2",
            json!({"peer": some_peer(), "spec": {"expect_new": true}}),
            "no_peer_named",
        ),
        (
            "r3",
            json!({"peer": peer, "spec": {"nope": 1}}),
            "bad_request",
        ),
        (
            "r4",
            json!({"peer": peer, "spec": {}, "confirmed": true}),
            "bad_request",
        ),
        ("r5", json!({"peer": "nope", "spec": {}}), "bad_request"),
        (
            "r6",
            json!({"peer": peer, "spec": {"expect_new": true, "starter": {}}}),
            "starter_needs_a_paid",
        ),
    ] {
        let v = c.answer(ask(id, params)).await;
        assert_refusal(&v, Some(id), want);
    }
    assert_eq!(wire.last_command_n().unwrap(), 0);
    // Over the live grant: its base, and no change for the same spec (the
    // expiry kept as a moment, as a re-issue keeps it: `expires_in_days`
    // would count from now, a later expiry).
    let g = daemon
        .handle()
        .issue_grant(
            &peer,
            &crate::daemon::GrantSpec {
                expect_new: true,
                ..crate::daemon::GrantSpec::default()
            },
        )
        .await
        .unwrap();
    let v = c
        .answer(ask(
            "p2",
            json!({"peer": peer, "spec": {"base_grant_id": g.grant_id, "base_revision": 1, "expires_at": g.expires_at}}),
        ))
        .await;
    let r = &v["result"];
    assert_eq!(r["base_grant_id"], json!(g.grant_id), "{v}");
    assert_eq!(r["base_revision"], 1);
    assert_eq!(r["changes"], json!([]));
    assert_eq!(r["widens"], false);
    assert_eq!(wire.last_command_n().unwrap(), 0);
    daemon.shutdown().await;
}

/// A daemon on a fresh data directory with the control socket on, its
/// ticker every `tick`; the daemon, its data directory and its socket.
async fn socket_daemon(tick: Duration) -> (crate::daemon::Daemon, tempfile::TempDir, PathBuf) {
    use crate::clock::SystemClock;
    use crate::runtime::fake::{FakeAdapter, openclaw_like};
    let d = tempfile::tempdir().unwrap();
    device_dir::DataDir::new(d.path()).ensure_root().unwrap();
    let fake = FakeAdapter::new(openclaw_like(), Arc::new(SystemClock));
    let mut o = crate::daemon::DaemonOptions::new(
        d.path().to_path_buf(),
        vec![crate::daemon::AgentSpec {
            id: "research".into(),
            name: None,
            description: None,
            skills: Vec::new(),
            mode3: None,
        }],
        Arc::new(fake),
    );
    o.tick = tick;
    o.control_socket = true;
    let daemon = crate::daemon::Daemon::start(o).unwrap();
    assert!(daemon.wait_ready(Duration::from_secs(30)).await);
    let socket = PathBuf::from(read_pointer(d.path())["path"].as_str().unwrap());
    (daemon, d, socket)
}

/// On a real daemon: a grant's expiry, which is no write, gives one
/// `grant.changed` with `active_expired` from the ticker's look, and the
/// ticks after it give none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn control_grant_changed_on_expiry_from_the_ticker() {
    let (daemon, _d, socket) = socket_daemon(Duration::from_millis(100)).await;
    let mut events = Client::connect(&socket).await;
    events.hello().await;
    events.subscribe(json!({})).await;
    let handle = daemon.handle();
    let store = handle.orchestrator().store();
    let peer = pin(4, 1_700_000_000_000, None).record.device_id;
    let mut g = crate::sharing::tests::grant(
        &peer,
        &["research"],
        batonly_core::grant::GrantStatus::Active,
    );
    let ends = batonly_core::types::Timestamp::now().unix_millis() + 1_500;
    g.expires_at = Some(batonly_core::types::Timestamp::from_unix_millis(ends));
    // This daemon's own grant: one naming another provider is of an
    // earlier identity, which the ticker sets aside (C17).
    g.provider = handle.device_id();
    assert!(store.put_grant(&g).unwrap());
    let e = next_grant(&mut events).await;
    assert_eq!(e["data"]["holder_state"], "active", "{e}");
    let e = next_grant(&mut events).await;
    assert_eq!(e["data"]["holder_state"], "active_expired", "{e}");
    assert_eq!(e["data"]["revision"], g.revision, "{e}");
    assert!(
        batonly_core::types::Timestamp::now().unix_millis() >= ends,
        "expired early: {e}"
    );
    no_grant_event_within(&mut events, 600).await;
    daemon.shutdown().await;
}

/// End to end on a real daemon: a command queued over the socket gives
/// `command.done` with its row number and `ok` once its result is stored
/// (before the caller's final line or after, never before the result is
/// readable); a refused one gives its code; `command.status` then reads
/// each as done, with the final line its op got.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn control_command_done_for_a_queued_command_end_to_end() {
    let (daemon, _d, socket) = socket_daemon(Duration::from_secs(3600)).await;
    let mut events = Client::connect(&socket).await;
    events.hello().await;
    events.subscribe(json!({})).await;
    let mut calls = Client::connect(&socket).await;
    calls.hello().await;
    calls.send(&json!({"id": "p", "op": "sharing.pause"})).await;
    let n = calls.recv().await.unwrap()["progress"]["command"]
        .as_i64()
        .unwrap();
    let mut last = calls.recv().await.unwrap();
    while last.get("progress").is_some() {
        last = calls.recv().await.unwrap();
    }
    assert_eq!(last["ok"], true, "{last}");
    let e = done_event(&mut events).await;
    assert_eq!(e["data"], json!({"command": n, "ok": true}), "{e}");
    assert!(e.get("peer").is_none() && e.get("task_id").is_none(), "{e}");
    let v = calls
        .answer(json!({"id": "s", "op": "command.status", "params": {"command": n}}))
        .await;
    assert_eq!(v["result"]["state"], "done", "{v}");
    let mut want = last.clone();
    want.as_object_mut().unwrap().remove("id");
    assert_eq!(v["result"]["answer"], want);
    assert!(v["result"]["seq"].as_u64().unwrap() >= e["seq"].as_u64().unwrap());
    // A dialog op without the yes: refused, and its code in the event.
    calls
        .send(&json!({"id": "g", "op": "grant.issue", "params": {"peer": some_peer(), "spec": {}}}))
        .await;
    let m = calls.recv().await.unwrap()["progress"]["command"]
        .as_i64()
        .unwrap();
    let mut last = calls.recv().await.unwrap();
    while last.get("progress").is_some() {
        last = calls.recv().await.unwrap();
    }
    assert_refusal(&last, Some("g"), "not_confirmed");
    let e = done_event(&mut events).await;
    assert_eq!(
        e["data"],
        json!({"command": m, "ok": false, "code": "not_confirmed"}),
        "{e}"
    );
    let v = calls
        .answer(json!({"id": "s2", "op": "command.status", "params": {"command": m}}))
        .await;
    assert_refusal(&v["result"]["answer"], None, "not_confirmed");
    // `sharing.resume` puts the connector back as it was.
    let v = calls
        .answer(json!({"id": "r", "op": "sharing.resume", "params": {"confirmed": true}}))
        .await;
    assert_eq!(v["ok"], true, "{v}");
    daemon.shutdown().await;
}

/// #387 H2 B-01: on a connector started with `--config` naming another file
/// every config op is refused, the reads over the socket and the writes in
/// the executor, and the data directory's stale file is left as it is.
#[tokio::test]
async fn control_config_ops_refused_with_another_config_file() {
    use crate::clock::SystemClock;
    use crate::runtime::fake::{FakeAdapter, openclaw_like};
    let d = tempfile::tempdir().unwrap();
    device_dir::DataDir::new(d.path()).ensure_root().unwrap();
    let toml_file = crate::daemon::config_path(d.path());
    std::fs::create_dir_all(toml_file.parent().unwrap()).unwrap();
    let text =
        "[runtime]\nkind = \"fake\"\n[[agents]]\nid = \"research\"\n[mode3]\nmax_concurrent = 3\n";
    std::fs::write(&toml_file, text).unwrap();
    let fake = FakeAdapter::new(openclaw_like(), Arc::new(SystemClock));
    let mut o = crate::daemon::DaemonOptions::new(
        d.path().to_path_buf(),
        vec![crate::daemon::AgentSpec {
            id: "research".into(),
            name: None,
            description: None,
            skills: Vec::new(),
            mode3: None,
        }],
        Arc::new(fake),
    );
    o.tick = Duration::from_secs(3600);
    o.control_socket = true;
    o.other_config_file = true;
    let daemon = crate::daemon::Daemon::start(o).unwrap();
    assert!(daemon.wait_ready(Duration::from_secs(30)).await);
    let pointer = read_pointer(d.path());
    let socket = PathBuf::from(pointer["path"].as_str().unwrap());
    let mut c = Client::connect(&socket).await;
    c.hello().await;
    let patch = json!({"mode3": {"max_concurrent": 4}});
    for (id, op, params) in [
        ("g", "config.get", json!({})),
        ("d", "config.diff", json!({"patch": patch})),
        (
            "u",
            "config.update",
            json!({"patch": patch, "preview_id": "x", "confirmed": true}),
        ),
        (
            "n",
            "config.undo",
            json!({"backup_id": "x", "confirmed": true}),
        ),
    ] {
        let v = c
            .answer(json!({"id": id, "op": op, "params": params}))
            .await;
        assert_eq!(v["code"], "config_invalid", "{op}: {v}");
        assert_eq!(
            v["params"],
            json!({"problem": "other_config_file"}),
            "{op}: {v}"
        );
    }
    assert_eq!(std::fs::read_to_string(&toml_file).unwrap(), text);
    daemon.shutdown().await;
}

/// #387 H2 SF-3: a start settles what a config write that was cut off left.
#[tokio::test]
async fn control_daemon_start_sweeps_a_cut_off_config_write() {
    use crate::clock::SystemClock;
    use crate::runtime::fake::{FakeAdapter, openclaw_like};
    let d = tempfile::tempdir().unwrap();
    device_dir::DataDir::new(d.path()).ensure_root().unwrap();
    let toml_file = crate::daemon::config_path(d.path());
    let folder = toml_file.parent().unwrap();
    std::fs::create_dir_all(folder).unwrap();
    std::fs::write(
        &toml_file,
        "[runtime]\nkind = \"fake\"\n[[agents]]\nid = \"research\"\n",
    )
    .unwrap();
    let stale = folder.join(".connector.toml.0000000000001-0000abcd.batonly-tmp");
    std::fs::write(&stale, "x").unwrap();
    let fake = FakeAdapter::new(openclaw_like(), Arc::new(SystemClock));
    let mut o =
        crate::daemon::DaemonOptions::new(d.path().to_path_buf(), Vec::new(), Arc::new(fake));
    o.tick = Duration::from_secs(3600);
    let daemon = crate::daemon::Daemon::start(o).unwrap();
    assert!(!stale.exists());
    daemon.shutdown().await;
}

/// C26: the lookup tool's own report (`lookup::report::ControlReport`)
/// reaches the connector over the socket, with every client check, and
/// counts for the one card running on that agent; another agent's page
/// does not count for it, and a report without its agent is refused. C27:
/// a pause is told with its code and marks the running card; one without
/// a known code is refused.
#[tokio::test]
async fn control_lookup_opened_counts_for_the_running_card() {
    use crate::daemon::lookup_count::{LookupCounts, PageCount};
    use crate::lookup::paused::Paused;
    use crate::lookup::report::{ControlReport, Report as _};
    let (dir, lock) = data_dir();
    let counts = Arc::new(LookupCounts::default());
    let link = DaemonLink::new(
        dir.path(),
        Arc::new(Notify::new()),
        Arc::new(Notify::new()),
        Arc::new(EventLog::with_boot("boot-1")),
        test_board(Fixed::default()),
    )
    .unwrap()
    .with_lookup_counts(Arc::clone(&counts));
    let running = super::start_with(
        &lock,
        Arc::new(link),
        Limits::default(),
        Arc::new(FixedPeer(own_uid())),
        &no_env,
    )
    .unwrap();
    let card = counts.begin("rh-req-a");
    let report = ControlReport::new(dir.path().to_path_buf(), "rh-req-a".into());
    report.opened("https://example.com/").await.unwrap();
    report.opened("https://example.com/2").await.unwrap();
    ControlReport::new(dir.path().to_path_buf(), "shared".into())
        .opened("https://example.com/3")
        .await
        .unwrap();
    assert_eq!(counts.finish(card).pages, PageCount::Exact(2));
    // C27: a pause is told with its code and marks the running card.
    let card = counts.begin("rh-req-a");
    report.paused(Paused::Vpn).await.unwrap();
    assert_eq!(counts.finish(card).paused, Some(Paused::Vpn));
    let mut c = Client::connect(running.path()).await;
    c.hello().await;
    let v = c.answer(json!({"id": "l", "op": "lookup.opened"})).await;
    assert_refusal(&v, Some("l"), "bad_request");
    let v = c
        .answer(json!({"id": "m", "op": "lookup.opened", "params": {"agent": "x", "url": "u"}}))
        .await;
    assert_refusal(&v, Some("m"), "bad_request");
    for (id, params) in [
        ("p1", json!({"agent": "x"})),
        ("p2", json!({"agent": "x", "why": "private_route"})),
        ("p3", json!({"why": "vpn"})),
        ("p4", json!({"agent": "x", "why": "vpn", "url": "u"})),
    ] {
        let v = c
            .answer(json!({"id": id, "op": "lookup.paused", "params": params}))
            .await;
        assert_refusal(&v, Some(id), "bad_request");
    }
    // No connector: the report fails, so the tool does not give the page back.
    drop(running);
    assert!(report.opened("https://example.com/4").await.is_err());
}

/// C63: the web search ops over the socket. The key goes in once with
/// `confirmed: true` and is never in an answer; `websearch.state` says
/// only whether one is kept; the lookup tool's own report of a refused
/// search (`ControlReport::searched`) marks the card running on its agent;
/// the key goes out again.
#[tokio::test]
async fn control_web_search_keeps_the_key_out_of_every_answer() {
    use crate::daemon::lookup_count::LookupCounts;
    use crate::daemon::web_search::WebSearch;
    use crate::lookup::report::{ControlReport, Report as _};
    use crate::lookup::search::{KEY_ENTRY, KeyCheck, Outcome};
    use batonly_core::crypto::{KeyStore as _, MemoryKeyStore};
    const KEY: &str = "tvly-dev-0123456789abcdef";
    let (dir, lock) = data_dir();
    std::fs::create_dir_all(crate::daemon::connector_dir(dir.path())).unwrap();
    let counts = Arc::new(LookupCounts::default());
    let keys = Arc::new(MemoryKeyStore::default());
    let web = Arc::new(WebSearch::new(
        dir.path(),
        Arc::clone(&keys) as Arc<dyn batonly_core::crypto::KeyStore>,
        Arc::new(|_| Box::pin(std::future::ready(KeyCheck::Accepted))),
        Arc::clone(&counts),
    ));
    let link = DaemonLink::new(
        dir.path(),
        Arc::new(Notify::new()),
        Arc::new(Notify::new()),
        Arc::new(EventLog::with_boot("boot-1")),
        test_board(Fixed::default()),
    )
    .unwrap()
    .with_lookup_counts(Arc::clone(&counts))
    .with_web_search(web);
    let running = super::start_with(
        &lock,
        Arc::new(link),
        Limits::default(),
        Arc::new(FixedPeer(own_uid())),
        &no_env,
    )
    .unwrap();
    let mut c = Client::connect(running.path()).await;
    c.hello().await;
    let v = c
        .answer(json!({"id": "a", "op": "websearch.key.set", "params": {"key": KEY}}))
        .await;
    assert_refusal(&v, Some("a"), "not_confirmed");
    assert!(!v.to_string().contains("tvly"), "{v}");
    let v = c
        .answer(json!({"id": "b", "op": "websearch.key.set", "params": {"key": KEY, "confirmed": true}}))
        .await;
    assert_eq!(v["result"]["key"], true, "{v}");
    assert!(!v.to_string().contains("tvly"), "{v}");
    assert_eq!(
        keys.get(KEY_ENTRY).unwrap().unwrap().as_slice(),
        KEY.as_bytes()
    );
    let v = c.answer(json!({"id": "c", "op": "websearch.state"})).await;
    assert_eq!(v["result"]["key"], true, "{v}");
    assert!(!v.to_string().contains("tvly"), "{v}");
    // The tool's own report, with every client check.
    let card = counts.begin("rh-req-a");
    ControlReport::new(dir.path().to_path_buf(), "rh-req-a".into())
        .searched(Outcome::UsedUp)
        .await
        .unwrap();
    assert!(counts.finish(card).search_refused);
    let v = c.answer(json!({"id": "d", "op": "websearch.state"})).await;
    assert!(v["result"]["used_up_until"].is_string(), "{v}");
    let v = c
        .answer(json!({"id": "e", "op": "websearch.searched", "params": {"agent": "x", "outcome": "maybe"}}))
        .await;
    assert_refusal(&v, Some("e"), "bad_request");
    let v = c
        .answer(json!({"id": "f", "op": "websearch.key.remove", "params": {"confirmed": true}}))
        .await;
    assert_eq!(v["result"]["key"], false, "{v}");
    assert!(keys.get(KEY_ENTRY).unwrap().is_none());
}

mod friends_check;
mod home;
