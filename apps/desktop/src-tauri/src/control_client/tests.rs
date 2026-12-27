//! The app's control socket client (#387 PR F3a). Every test is named
//! `control_client_*`; none signals a process.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;

use super::*;

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

fn obj(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        other => panic!("not an object: {other}"),
    }
}

/// A data folder whose `connector` folder is private, as the connector
/// makes it.
fn data_folder() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let data = std::path::absolute(dir.path()).unwrap();
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(data.join("connector"))
        .unwrap();
    (dir, data)
}

/// Answers an op: the lines to write back (`None`: the fake's default).
type Script = dyn Fn(&Map<String, Value>) -> Option<Vec<Value>> + Send + Sync;

/// A stand-in connector that speaks the framing: `hello`, `events.subscribe`
/// (then the events the test emits), `status.get`, `approvals.list` and the
/// decisions; every request line is kept.
struct Fake {
    _dir: tempfile::TempDir,
    data: PathBuf,
    socket: PathBuf,
    requests: Arc<Mutex<Vec<Map<String, Value>>>>,
    events: mpsc::Sender<Value>,
    approvals: Arc<Mutex<Vec<Value>>>,
    seq: Arc<AtomicU64>,
    connections: Arc<AtomicU64>,
}

impl Fake {
    fn start(features: &[&str], script: Arc<Script>) -> Self {
        let (dir, data) = data_folder();
        let socket = data.join("connector").join("control.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        std::fs::write(
            socket::pointer_path(&data),
            json!({"path": socket.to_str().unwrap(), "boot": "b1"}).to_string(),
        )
        .unwrap();
        let (tx, rx) = mpsc::channel::<Value>();
        let rx = Arc::new(Mutex::new(rx));
        let fake = Self {
            _dir: dir,
            data,
            socket,
            requests: Arc::new(Mutex::new(Vec::new())),
            events: tx,
            approvals: Arc::new(Mutex::new(Vec::new())),
            seq: Arc::new(AtomicU64::new(10)),
            connections: Arc::new(AtomicU64::new(0)),
        };
        let features: Vec<String> = features.iter().map(|f| (*f).to_owned()).collect();
        let (requests, approvals, seq, connections) = (
            Arc::clone(&fake.requests),
            Arc::clone(&fake.approvals),
            Arc::clone(&fake.seq),
            Arc::clone(&fake.connections),
        );
        std::thread::spawn(move || {
            for s in listener.incoming() {
                let Ok(s) = s else { return };
                connections.fetch_add(1, Ordering::SeqCst);
                let ctx = (
                    features.clone(),
                    Arc::clone(&requests),
                    Arc::clone(&approvals),
                    Arc::clone(&seq),
                    Arc::clone(&rx),
                    Arc::clone(&script),
                );
                std::thread::spawn(move || serve(s, ctx));
            }
        });
        fake
    }

    fn locate(&self) -> Box<Locate> {
        let data = self.data.clone();
        Box::new(move || Ok(Some((data.clone(), true))))
    }

    fn client(&self) -> Arc<Client> {
        Arc::new(Client::new(self.locate()))
    }

    /// Emit an event with the next `seq`.
    fn emit(&self, ty: &str) -> u64 {
        let n = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        self.events.send(json!({"seq": n, "type": ty})).unwrap();
        n
    }

    fn ops(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .map(|r| r["op"].as_str().unwrap().to_owned())
            .collect()
    }
}

type Ctx = (
    Vec<String>,
    Arc<Mutex<Vec<Map<String, Value>>>>,
    Arc<Mutex<Vec<Value>>>,
    Arc<AtomicU64>,
    Arc<Mutex<mpsc::Receiver<Value>>>,
    Arc<Script>,
);

fn serve(s: UnixStream, (features, requests, approvals, seq, events, script): Ctx) {
    let mut out = s.try_clone().unwrap();
    let mut write = |v: &Value| {
        let mut line = serde_json::to_vec(v).unwrap();
        line.push(b'\n');
        out.write_all(&line).is_ok()
    };
    for line in BufReader::new(s).lines() {
        let Ok(line) = line else { return };
        let req = obj(serde_json::from_str(&line).unwrap());
        requests.lock().unwrap().push(req.clone());
        let id = req["id"].clone();
        let op = req["op"].as_str().unwrap_or("");
        let cur = seq.load(Ordering::SeqCst);
        let lines = script(&req).unwrap_or_else(|| match op {
            "hello" => vec![json!({"id": id, "ok": true, "result": {
                "version": 1, "features": features, "connector_version": "0",
                "boot": "b1", "started_at": "2026-12-01T00:00:00Z", "restart_needed": false}})],
            "events.subscribe" => {
                vec![json!({"id": id, "ok": true, "result": {"boot": "b1", "seq": cur}})]
            }
            "status.get" => vec![json!({"id": id, "ok": true,
                "result": {"seq": cur, "sharing": {"paused_since": null}}})],
            "approvals.list" => vec![json!({"id": id, "ok": true,
                "result": {"seq": cur, "items": approvals.lock().unwrap().clone()}})],
            "task.approve" | "task.deny" => vec![
                json!({"id": id, "progress": {"command": 7, "state": "waiting"}}),
                json!({"id": id, "ok": true, "result": {"task": {
                    "task_id": req["params"]["task"],
                    "state": if op == "task.deny" { "TASK_STATE_REJECTED" } else { "TASK_STATE_WORKING" }}}}),
            ],
            _ => vec![json!({"id": id, "ok": false, "code": "unknown_command",
                "params": {}, "error": "no", "reason": "unknown_command"})],
        });
        for l in &lines {
            // The script's way to end the connection without an answer.
            if l.get("close").is_some() {
                return;
            }
            if !write(l) {
                return;
            }
        }
        if op == "events.subscribe" {
            // Forward the test's events on this connection.
            loop {
                let next = events.lock().unwrap().recv();
                let Ok(e) = next else { return };
                if !write(&json!({"event": e})) {
                    return;
                }
            }
        }
    }
}

fn no_script() -> Arc<Script> {
    Arc::new(|_| None)
}

/// Keeps what the client hands on.
#[derive(Default)]
struct Rec {
    status: Mutex<Vec<Value>>,
    approvals: Mutex<Vec<Vec<String>>>,
    notices: Mutex<Vec<(&'static str, u64)>>,
}

impl Sink for Rec {
    fn status(&self, status: &Value) {
        self.status.lock().unwrap().push(status.clone());
    }

    fn approvals(&self, _dir: &Path, items: Vec<PendingApproval>) {
        self.approvals
            .lock()
            .unwrap()
            .push(items.into_iter().map(|a| a.task_id).collect());
    }

    fn notice(&self, event: &'static str, seq: u64) {
        self.notices.lock().unwrap().push((event, seq));
    }
}

/// Wait (at most 20 s) until `f` holds.
async fn until(what: &str, f: impl Fn() -> bool) {
    for _ in 0..400 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

fn follow_in_background(
    rt: &tokio::runtime::Runtime,
    client: &Arc<Client>,
    rec: &Arc<Rec>,
) -> tokio::task::JoinHandle<Followed> {
    let (c, r) = (Arc::clone(client), Arc::clone(rec));
    rt.spawn(async move {
        let mut since = None;
        c.follow(r.as_ref(), &mut since).await
    })
}

fn approval_json(task: &str) -> Value {
    serde_json::to_value(&crate::approvals::tests::view(task, None).request).unwrap()
}

#[test]
fn control_client_backoff_doubles_from_one_second_to_thirty() {
    let secs: Vec<u64> = (0..8).map(|a| backoff(a).as_secs()).collect();
    assert_eq!(secs, [1, 2, 4, 8, 16, 30, 30, 30]);
    assert_eq!(backoff(31), BACKOFF_MAX);
    assert_eq!(backoff(u32::MAX), BACKOFF_MAX);
    // A connector without `events`: the same start, on to 5 minutes.
    let secs: Vec<u64> = (0..12)
        .map(|a| backoff_without_events(a).as_secs())
        .collect();
    assert_eq!(secs, [1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300, 300]);
    assert_eq!(backoff_without_events(31), BACKOFF_WITHOUT_EVENTS_MAX);
    assert_eq!(backoff_without_events(u32::MAX), BACKOFF_WITHOUT_EVENTS_MAX);
}

/// The pointer file is read as a hint: its code is why there is no socket,
/// its path is used only when it is the one the connector's rule gives.
#[test]
fn control_client_the_pointer_is_a_hint_never_a_redirect() {
    let (_d, data) = data_folder();
    let uid = socket::effective_uid();
    let expected = socket::expected_socket(&data, uid, &|_| None).unwrap();
    // The connector's rule for a short path: `<data dir>/connector/control.sock`.
    assert_eq!(expected, data.join("connector").join("control.sock"));
    let pointer = socket::pointer_path(&data);
    assert_eq!(read_pointer(&data), Pointer::Missing);
    std::fs::write(&pointer, json!({"path": expected, "boot": "b"}).to_string()).unwrap();
    assert_eq!(read_pointer(&data), Pointer::Path(expected.clone()));
    std::fs::write(
        &pointer,
        json!({"code": "control_path_unsafe", "params": {"path": "/x", "problem": "link"}})
            .to_string(),
    )
    .unwrap();
    let Pointer::Code(e) = read_pointer(&data) else {
        panic!("a code")
    };
    assert_eq!(
        (e.code.as_str(), &e.params["problem"]),
        ("control_path_unsafe", &json!("link"))
    );
    for garbage in ["", "[]", "{\"code\": \"something_else\"}", "not json"] {
        std::fs::write(&pointer, garbage).unwrap();
        assert_eq!(read_pointer(&data), Pointer::Garbled, "{garbage}");
    }
    // A link in the pointer's place is not followed.
    std::fs::remove_file(&pointer).unwrap();
    let elsewhere = data.join("elsewhere.json");
    std::fs::write(&elsewhere, json!({"path": expected}).to_string()).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &pointer).unwrap();
    assert_eq!(read_pointer(&data), Pointer::Garbled);

    let ok = || Ok(expected.clone());
    assert_eq!(
        target(ok(), Pointer::Path(expected.clone()), || false),
        Ok(expected.clone())
    );
    // Another path: refused, never connected to.
    let Err(Unreached::Unreachable(e)) = target(
        ok(),
        Pointer::Path(PathBuf::from("/tmp/other.sock")),
        || false,
    ) else {
        panic!("refused")
    };
    assert_eq!(e.code, "control_path_unsafe");
    assert_eq!(e.params["problem"], "not_expected_path");
    assert_eq!(e.params["path"], json!(expected.to_string_lossy()));
    // No pointer: a connector from before the socket when its command loop
    // is fresh, else one still starting.
    assert_eq!(
        target(ok(), Pointer::Missing, || true),
        Err(Unreached::NeedsRestart)
    );
    assert_eq!(
        target(ok(), Pointer::Missing, || false),
        Err(Unreached::Starting)
    );
    assert_eq!(
        target(ok(), Pointer::Garbled, || true),
        Err(Unreached::ConnectFailed)
    );
    let code = coded("control_path_unavailable", json!({}));
    assert_eq!(
        target(ok(), Pointer::Code(code.clone()), || true),
        Err(Unreached::Unreachable(code.clone()))
    );
    // The client can't derive a path: the pointer's path is not taken.
    assert_eq!(
        target(Err(code.clone()), Pointer::Path(expected), || true),
        Err(Unreached::Unreachable(code))
    );
    // The states' codes.
    assert_eq!(
        Unreached::NeedsRestart.error().code,
        "control_socket_missing"
    );
    assert_eq!(Unreached::Starting.error().code, "starting");
    assert_eq!(Unreached::ConnectFailed.error().code, "connect_failed");
}

/// A pointer naming another socket: the client never connects there.
#[test]
fn control_client_never_follows_a_pointer_elsewhere() {
    let rt = rt();
    let fake = Fake::start(&["queue", "events", "status"], no_script());
    let (_other_dir, other) = data_folder();
    let other_socket = other.join("connector").join("control.sock");
    let other_listener = UnixListener::bind(&other_socket).unwrap();
    other_listener.set_nonblocking(true).unwrap();
    std::fs::write(
        socket::pointer_path(&fake.data),
        json!({"path": other_socket, "boot": "b1"}).to_string(),
    )
    .unwrap();
    let client = fake.client();
    let rec = Rec::default();
    let r = rt.block_on(async { client.follow(&rec, &mut None).await });
    let Followed::NotUp(Unreached::Unreachable(e)) = r else {
        panic!("{r:?}")
    };
    assert_eq!(e.params["problem"], "not_expected_path");
    assert!(other_listener.accept().is_err(), "connected elsewhere");
    assert_eq!(fake.connections.load(Ordering::SeqCst), 0);
    let e = rt.block_on(client.status()).unwrap_err();
    assert_eq!(e.code, "control_path_unsafe");
}

/// The socket's folder is checked before connecting: not open to others,
/// not a link, this user's.
#[test]
fn control_client_refuses_an_unsafe_folder_before_connecting() {
    let rt = rt();
    let uid = socket::effective_uid();
    let real: Box<PeerCheck> = Box::new(Stream::peer_uid);
    let problem = |socket: &Path, uid: u32| -> String {
        match rt.block_on(connect(socket, uid, &*real)) {
            Err(Unreached::Unreachable(e)) => {
                assert_eq!(e.code, "control_path_unsafe", "{e:?}");
                e.params["problem"].as_str().unwrap().to_owned()
            }
            other => panic!("{other:?}"),
        }
    };
    let (_d, data) = data_folder();
    let folder = data.join("connector");
    let socket = folder.join("control.sock");
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(problem(&socket, uid), "open_to_others");
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700)).unwrap();
    // Another user's folder (as this test can make one: the uid it expects).
    assert_eq!(problem(&socket, uid.wrapping_add(1)), "not_owner");
    // A link to a private folder.
    let (_d2, data2) = data_folder();
    std::fs::remove_dir(data2.join("connector")).unwrap();
    std::os::unix::fs::symlink(&folder, data2.join("connector")).unwrap();
    assert_eq!(
        problem(&data2.join("connector").join("control.sock"), uid),
        "link"
    );
}

/// A socket served by another user is sent nothing at all: the check comes
/// right after connecting, before `hello`.
#[test]
fn control_client_checks_the_servers_user_before_sending_anything() {
    let rt = rt();
    let (_d, data) = data_folder();
    let socket = data.join("connector").join("control.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut got = Vec::new();
        let _ = s.read_to_end(&mut got);
        tx.send(got.len()).unwrap();
    });
    let uid = socket::effective_uid();
    let other: Box<PeerCheck> = Box::new(move |_| Ok(uid.wrapping_add(1)));
    let r = rt.block_on(connect(&socket, uid, &*other));
    let Err(Unreached::Unreachable(e)) = r else {
        panic!("{r:?}")
    };
    assert_eq!(e, coded("server_not_same_user", json!({})));
    assert_eq!(
        rx.recv_timeout(Duration::from_secs(10)).unwrap(),
        0,
        "bytes were sent"
    );
}

/// The client's same-user decision on the server, the one both the socket
/// and the Windows pipe use (#387 PR E2c): only this user passes; another
/// user is `server_not_same_user`; no answer from the OS (on Windows also
/// a server process this user may not open) is `connect_failed`.
#[test]
fn control_client_server_verdict_passes_only_this_user() {
    assert_eq!(server_verdict(501, &Ok(501)), Ok(()));
    assert_eq!(
        server_verdict(501, &Ok(0)),
        Err(Unreached::Unreachable(coded(
            "server_not_same_user",
            json!({})
        )))
    );
    assert_eq!(
        server_verdict(501, &Err(io::Error::from(io::ErrorKind::PermissionDenied))),
        Err(Unreached::ConnectFailed)
    );
}

/// `hello` names version 1 and the client; its `features` are kept; a
/// connector with no version in common is `unreachable`.
#[test]
fn control_client_hello_reads_features_and_an_unknown_version_is_unreachable() {
    let rt = rt();
    let uid = socket::effective_uid();
    let real: Box<PeerCheck> = Box::new(Stream::peer_uid);
    let fake = Fake::start(&["queue", "events"], no_script());
    let conn = rt.block_on(connect(&fake.socket, uid, &*real)).unwrap();
    assert_eq!(conn.hello.features, ["queue", "events"]);
    assert_eq!(conn.hello.boot, "b1");
    assert!(conn.serves("events") && !conn.serves("status"));
    let hello = fake.requests.lock().unwrap()[0].clone();
    assert_eq!(hello["op"], "hello");
    assert_eq!(hello["params"]["versions"], json!([1]));
    assert_eq!(hello["params"]["client"], "desktop");

    let old = Fake::start(
        &[],
        Arc::new(|req| {
            Some(vec![json!({"id": req["id"], "ok": false,
                "code": "api_version_unsupported", "params": {"supported": [2]},
                "error": "no", "reason": "api_version_unsupported"})])
        }),
    );
    let r = rt.block_on(connect(&old.socket, uid, &*real));
    let Err(Unreached::Unreachable(e)) = r else {
        panic!("{r:?}")
    };
    assert_eq!(
        e,
        coded("api_version_unsupported", json!({"supported": [2]}))
    );
    // A connection refused before `hello` answers: `connect_failed`.
    let full = Fake::start(
        &[],
        Arc::new(|_| {
            Some(vec![json!({"ok": false, "code": "too_many_connections",
                "params": {"limit": 8}, "error": "full", "reason": "too_many_connections"})])
        }),
    );
    assert_eq!(
        rt.block_on(connect(&full.socket, uid, &*real)).unwrap_err(),
        Unreached::ConnectFailed
    );
}

/// The window's state probe (#387 G3): a fresh connection with every
/// check and `hello`, its `restart_needed`; or why it can't be used.
#[test]
fn control_client_probe_reads_restart_needed() {
    let rt = rt();
    for needed in [false, true] {
        let fake = Fake::start(
            &["queue"],
            Arc::new(move |req| {
                (req["op"] == "hello").then(|| {
                    vec![json!({"id": req["id"], "ok": true, "result": {
                        "version": 1, "features": ["queue"], "boot": "b1",
                        "restart_needed": needed}})]
                })
            }),
        );
        let client = fake.client();
        assert_eq!(rt.block_on(client.probe()), Ok(needed));
        assert_eq!(fake.ops(), ["hello"], "only hello is sent");
    }
    let client = Client::new(Box::new(|| Ok(None)));
    assert_eq!(rt.block_on(client.probe()), Err(Unreached::NotFound(None)));
    let fake = Fake::start(&[], no_script());
    let data = fake.data.clone();
    let client = Client::new(Box::new(move || Ok(Some((data.clone(), false)))));
    assert_eq!(rt.block_on(client.probe()), Err(Unreached::NotRunning));
}

/// A call reads past other requests' lines, event lines and its progress
/// to its answer; out of time after progress, it says it was queued.
#[test]
fn control_client_a_call_keeps_progress_and_reads_to_its_answer() {
    let rt = rt();
    let uid = socket::effective_uid();
    let real: Box<PeerCheck> = Box::new(Stream::peer_uid);
    let fake = Fake::start(
        &["queue"],
        Arc::new(|req| {
            let id = req["id"].clone();
            match req["op"].as_str()? {
                "sharing.pause" => Some(vec![
                    json!({"id": "other", "ok": true, "result": {"stale": true}}),
                    json!({"event": {"seq": 3, "type": "sharing.changed"}}),
                    json!({"id": id, "progress": {"command": 7, "state": "waiting"}}),
                    json!({"id": id, "progress": {"command": 7, "state": "running"}}),
                    json!({"id": id, "ok": true, "result": {"already_paused": false}}),
                ]),
                "task.stop" => Some(vec![
                    json!({"id": id, "progress": {"command": 9, "state": "waiting"}}),
                ]),
                "task.deny" => Some(vec![json!({"id": id, "ok": false,
                    "code": "unknown_task", "params": {"task": "t"},
                    "error": "English for the CLI", "reason": "unknown_task"})]),
                _ => None,
            }
        }),
    );
    let mut conn = rt.block_on(connect(&fake.socket, uid, &*real)).unwrap();
    let v = rt
        .block_on(conn.call("sharing.pause", Map::new(), READ_WITHIN))
        .unwrap();
    assert_eq!(v, obj(json!({"already_paused": false})));
    let r = rt.block_on(conn.call(
        "task.stop",
        obj(json!({"task": "t"})),
        Duration::from_millis(300),
    ));
    assert!(
        matches!(
            r,
            Err(CallError::Queued {
                command: 9,
                running: false
            })
        ),
        "{r:?}"
    );
    assert_eq!(
        r.unwrap_err().error(),
        coded("queued_waiting", json!({"command": 9}))
    );
    // A refusal: the code and params, never the English `error`.
    let r = rt.block_on(conn.call("task.deny", obj(json!({"task": "t"})), READ_WITHIN));
    let Err(CallError::Refused(e)) = r else {
        panic!("{r:?}")
    };
    assert_eq!(e, coded("unknown_task", json!({"task": "t"})));
    // Request IDs are the client's own, one per request.
    let ids: Vec<String> = fake
        .requests
        .lock()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(ids, ["r1", "r2", "r3", "r4"]);
}

/// Events above what a read holds are applied; a replayed one at or below
/// it is not; a `resync` or a jump reads everything again.
#[test]
fn control_client_events_apply_only_above_the_reads_seq() {
    let ev = |seq: u64, ty: &str| obj(json!({"seq": seq, "type": ty}));
    let mut t = Tracker::new(10);
    t.status_at = 12;
    t.approvals_at = 11;
    // 11 and 12 are already in the reads.
    assert_eq!(t.on_event(&ev(11, "approval.waiting")), Reread::default());
    assert_eq!(t.on_event(&ev(12, "health.changed")), Reread::default());
    assert_eq!(
        t.on_event(&ev(13, "approval.ended")),
        Reread {
            approvals: true,
            ..Reread::default()
        }
    );
    for (seq, ty) in [
        (14, "health.changed"),
        (15, "agents.changed"),
        (16, "sharing.changed"),
        (17, "pairing.changed"),
        (18, "warnings.changed"),
    ] {
        assert_eq!(
            t.on_event(&ev(seq, ty)),
            Reread {
                status: true,
                ..Reread::default()
            },
            "{ty}"
        );
    }
    // `peer.changed` reads the status and tells the window to read the
    // paired devices; `task.changed` and `grant.changed` only tell it.
    assert_eq!(
        t.on_event(&ev(19, "peer.changed")),
        Reread {
            status: true,
            peers: true,
            ..Reread::default()
        }
    );
    assert_eq!(
        t.on_event(&ev(20, "task.changed")),
        Reread {
            activity: true,
            ..Reread::default()
        }
    );
    assert_eq!(
        t.on_event(&ev(21, "grant.changed")),
        Reread {
            grants: true,
            ..Reread::default()
        }
    );
    // Other event types read nothing.
    assert_eq!(t.on_event(&ev(22, "command.done")), Reread::default());
    // C49: `notices.changed` tells the window to read the owner's notices.
    assert_eq!(
        t.on_event(&ev(23, "notices.changed")),
        Reread {
            notices: true,
            ..Reread::default()
        }
    );
    // C49 part 4b: `reverify.changed` tells the person's page to read the
    // check again.
    assert_eq!(
        t.on_event(&ev(24, "reverify.changed")),
        Reread {
            reverify: true,
            ..Reread::default()
        }
    );
    // A jump: everything again.
    assert_eq!(t.on_event(&ev(26, "task.changed")), Reread::ALL);
    assert_eq!(t.given, 26);
    // `resync`: everything again, and its `last_seq` as the last given.
    let resync = obj(json!({"type": "resync", "data": {"cause": "overflow", "last_seq": 40}}));
    assert_eq!(t.on_event(&resync), Reread::ALL);
    assert_eq!(t.given, 40);
    assert_eq!(t.on_event(&ev(41, "starter.changed")), Reread::default());
}

/// Subscribed first, then read; approvals come from `approval.*` events
/// (each read again over the socket), status from the status events, and
/// a decision goes over the socket with `confirmed` from Rust.
#[test]
fn control_client_approvals_and_status_are_fed_from_events() {
    let rt = rt();
    let fake = Fake::start(&["queue", "events", "status"], no_script());
    let client = fake.client();
    let rec = Arc::new(Rec::default());
    let task = follow_in_background(&rt, &client, &rec);
    rt.block_on(until("live", || client.live_dir().is_some()));
    assert_eq!(client.live_dir().as_deref(), Some(fake.data.as_path()));
    assert_eq!(
        fake.ops(),
        [
            "hello",
            "events.subscribe",
            "hello",
            "status.get",
            "approvals.list"
        ]
    );
    assert_eq!(rec.status.lock().unwrap().len(), 1);
    assert_eq!(*rec.approvals.lock().unwrap(), [Vec::<String>::new()]);

    // A task waits: the list is read again and handed on.
    fake.approvals.lock().unwrap().push(approval_json("t1"));
    fake.emit("approval.waiting");
    rt.block_on(until("approvals", || {
        rec.approvals.lock().unwrap().len() == 2
    }));
    assert_eq!(rec.approvals.lock().unwrap()[1], ["t1"]);
    fake.emit("sharing.changed");
    rt.block_on(until("status", || rec.status.lock().unwrap().len() == 2));
    // A jump in `seq`: both again.
    fake.seq.fetch_add(5, Ordering::SeqCst);
    fake.emit("task.changed");
    rt.block_on(until("both", || {
        rec.status.lock().unwrap().len() == 3 && rec.approvals.lock().unwrap().len() == 3
    }));

    // The approvals' own path uses the socket while it is live.
    let approvals = Arc::new(Approvals::with_control(Arc::clone(&client)));
    let st = rt.block_on(approvals.current());
    assert!(st.available && st.running && st.problem.is_none(), "{st:?}");
    assert_eq!(st.items.len(), 1);
    assert_eq!(st.items[0].request.task_id, "t1");
    let view = "0".repeat(64);
    let state = rt
        .block_on(approvals.decide("t1", true, Some(&view), true, None))
        .unwrap();
    assert_eq!(state, "TASK_STATE_WORKING");
    let state = rt
        .block_on(approvals.decide("t1", false, Some(&view), true, Some("Not today.")))
        .unwrap();
    assert_eq!(state, "TASK_STATE_REJECTED");
    let reqs = fake.requests.lock().unwrap().clone();
    let approve = reqs.iter().find(|r| r["op"] == "task.approve").unwrap();
    assert_eq!(
        approve["params"],
        json!({"task": "t1", "view": view, "unseen_ack": true, "confirmed": true})
    );
    // A denial carries neither the view nor a yes, and B's note (#407).
    let deny = reqs.iter().find(|r| r["op"] == "task.deny").unwrap();
    assert_eq!(deny["params"], json!({"task": "t1", "note": "Not today."}));
    drop(reqs);

    // The connector goes away: no longer live, and the follow ends.
    drop(fake);
    let r = rt.block_on(task).unwrap();
    assert_eq!(r, Followed::Ended);
    assert_eq!(client.live_dir(), None);
}

/// A connector without the `events` feature (or none at all): nothing is
/// followed, and approvals stay on the task store and the file queue.
#[test]
fn control_client_without_events_approvals_keep_the_look_and_the_file_queue() {
    let rt = rt();
    let fake = Fake::start(&["queue"], no_script());
    let client = fake.client();
    let rec = Rec::default();
    let r = rt.block_on(async { client.follow(&rec, &mut None).await });
    assert_eq!(r, Followed::NoEvents);
    assert_eq!(client.live_dir(), None);
    let approvals = Arc::new(Approvals::with_control(Arc::clone(&client)));
    // Not live: the look's path (no connector found by it here), and a
    // decision goes to the file queue's path, which finds none.
    assert_eq!(
        rt.block_on(approvals.current()),
        crate::approvals::ApprovalsState::default()
    );
    let e = rt
        .block_on(approvals.decide("t1", false, None, false, None))
        .unwrap_err();
    assert_eq!(e.code, "no_connector");
    assert!(!fake.ops().iter().any(|op| op.starts_with("task.")));
    // `status.get` needs the `status` feature: nothing is sent without it.
    let e = rt.block_on(client.status()).unwrap_err();
    assert_eq!(e, coded("unknown_command", json!({"op": "status.get"})));
    assert!(!fake.ops().contains(&"status.get".to_owned()));

    // No connector at all.
    let none = Client::new(Box::new(|| Ok(None)));
    assert_eq!(
        rt.block_on(async { none.follow(&rec, &mut None).await }),
        Followed::NotUp(Unreached::NotFound(None))
    );
    assert_eq!(rt.block_on(none.status()).unwrap_err().code, "no_connector");
    let stopped = Client::new(Box::new(|| Ok(Some((PathBuf::from("/nowhere"), false)))));
    assert_eq!(
        rt.block_on(stopped.status()).unwrap_err().code,
        "connector_not_running"
    );
}

/// The look waits while the socket is live and runs again once it is not.
#[test]
fn control_client_the_look_waits_while_the_socket_is_live() {
    let client = Arc::new(Client::new(Box::new(|| Ok(None))));
    // Not live: a plain wait of `every`.
    let at = Instant::now();
    assert_eq!(client.wait_look(Duration::from_millis(50)), Look::Scan);
    assert!(at.elapsed() >= Duration::from_millis(50));
    client.set_live(Some(PathBuf::from("/x")));
    let (tx, rx) = mpsc::channel();
    let c = Arc::clone(&client);
    std::thread::spawn(move || {
        tx.send(c.wait_look(Duration::from_millis(10))).unwrap();
    });
    assert!(
        rx.recv_timeout(Duration::from_millis(300)).is_err(),
        "the look ran while live"
    );
    client.set_live(None);
    assert_eq!(
        rx.recv_timeout(Duration::from_secs(10)).unwrap(),
        Look::Scan
    );
}

/// Live and quiet: the look's park is bounded by `CHECK_AFTER`, then one
/// `status.get` on the call connection decides. An answer or a refusal
/// keeps `live`; anything else ends it, and the look scans.
#[test]
fn control_client_a_quiet_live_connection_is_checked_not_trusted() {
    // The rule.
    assert_eq!(CHECK_AFTER, Duration::from_secs(30));
    assert!(answered::<()>(&Ok(())));
    assert!(answered::<()>(&Err(CallError::Refused(coded(
        "busy",
        json!({})
    )))));
    assert!(!answered::<()>(&Err(CallError::Lost)));
    assert!(!answered::<()>(&Err(CallError::TooLarge)));
    assert!(!answered::<()>(&Err(CallError::NotSent(
        Unreached::ConnectFailed
    ))));
    assert!(!answered::<()>(&Err(CallError::Queued {
        command: 1,
        running: false
    })));

    let rt = rt();
    // A connector that answers: the park ends with `Check`, the check
    // passes, `live` holds.
    let fake = Fake::start(&["queue", "events", "status"], no_script());
    let client = Arc::new(Client::new(fake.locate()).checking_after(Duration::from_millis(100)));
    client.set_live(Some(fake.data.clone()));
    let at = Instant::now();
    assert_eq!(client.wait_look(Duration::from_secs(3)), Look::Check);
    assert!(at.elapsed() >= Duration::from_millis(100));
    assert!(rt.block_on(client.confirm_live()));
    assert_eq!(client.live_dir().as_deref(), Some(fake.data.as_path()));
    assert!(fake.ops().contains(&"status.get".to_owned()));

    // No connector answers: `live` ends and the look scans.
    let gone =
        Arc::new(Client::new(Box::new(|| Ok(None))).checking_after(Duration::from_millis(100)));
    gone.set_live(Some(PathBuf::from("/x")));
    assert_eq!(gone.wait_look(Duration::from_secs(3)), Look::Check);
    assert!(!rt.block_on(gone.confirm_live()));
    assert_eq!(gone.live_dir(), None);
    assert_eq!(gone.wait_look(Duration::from_millis(10)), Look::Scan);
}

/// A quiet events connection is kept (silence is not an end), and one
/// whose `live` the look's check ended is dropped so it can be made again.
#[test]
fn control_client_follow_drops_a_connection_the_check_ended() {
    let rt = rt();
    let fake = Fake::start(&["queue", "events", "status"], no_script());
    let client = Arc::new(Client::new(fake.locate()).checking_after(Duration::from_millis(100)));
    let rec = Arc::new(Rec::default());
    let task = follow_in_background(&rt, &client, &rec);
    rt.block_on(until("live", || client.live_dir().is_some()));
    // Several read limits pass with no line: still following.
    std::thread::sleep(Duration::from_millis(400));
    assert!(!task.is_finished());
    assert!(client.live_dir().is_some());
    // An event still arrives on it.
    fake.approvals.lock().unwrap().push(approval_json("t1"));
    fake.emit("approval.waiting");
    rt.block_on(until("the event", || {
        rec.approvals.lock().unwrap().last() == Some(&vec!["t1".to_owned()])
    }));
    // The check ended `live`: the connection is dropped.
    client.set_live(None);
    assert_eq!(rt.block_on(task).unwrap(), Followed::Ended);
    assert_eq!(client.live_dir(), None);
}

/// End to end against a real connector's socket: the path from the data
/// folder, the checks, `hello`, the subscription, the reads, an event
/// after a change, and a refusal with its code.
#[test]
fn control_client_against_a_real_connector() {
    use batonly_connector::clock::SystemClock;
    use batonly_connector::runtime::fake::{FakeAdapter, openclaw_like};
    let rt = rt();
    let tmp = tempfile::tempdir().unwrap();
    let data = std::path::absolute(tmp.path()).unwrap();
    batonly_relay_client::device_dir::DataDir::new(&data)
        .ensure_root()
        .unwrap();
    let fake = FakeAdapter::new(openclaw_like(), Arc::new(SystemClock));
    let mut opts = batonly_connector::daemon::DaemonOptions::new(
        data.clone(),
        vec![batonly_connector::daemon::AgentSpec {
            id: "research".into(),
            name: None,
            description: None,
            skills: Vec::new(),
            mode3: None,
        }],
        Arc::new(fake),
    );
    opts.tick = Duration::from_secs(3600);
    opts.control_socket = true;
    let daemon = rt.block_on(async { batonly_connector::daemon::Daemon::start(opts) });
    let daemon = daemon.unwrap();
    assert!(rt.block_on(daemon.wait_ready(Duration::from_secs(30))));
    let located = data.clone();
    let client = Arc::new(Client::new(Box::new(move || {
        Ok(Some((located.clone(), true)))
    })));
    let rec = Arc::new(Rec::default());
    let task = follow_in_background(&rt, &client, &rec);
    rt.block_on(until("live", || client.live_dir().is_some()));
    let first = rec.status.lock().unwrap()[0].clone();
    assert_eq!(first["connector"]["running"], true, "{first}");
    assert!(first["sharing"]["paused_since"].is_null(), "{first}");
    assert_eq!(*rec.approvals.lock().unwrap(), [Vec::<String>::new()]);
    // A change made over the call connection comes back as an event, and
    // the status is read again.
    let (v, _) = rt
        .block_on(client.call(
            "sharing.pause",
            Map::new(),
            Some("queue"),
            READ_WITHIN,
            false,
        ))
        .unwrap();
    assert_eq!(v["already_paused"], false, "{v:?}");
    rt.block_on(until("paused status", || {
        rec.status
            .lock()
            .unwrap()
            .iter()
            .any(|s| s["sharing"]["paused_since"].is_string())
    }));
    let st = rt.block_on(client.status()).unwrap();
    assert!(st["seq"].as_u64().unwrap() >= 1, "{st}");
    // A decision on a task the connector doesn't have: its code.
    let r = rt.block_on(client.decide(json!({"op": "task.deny", "task": "no-such-task"})));
    let Err(CallError::Refused(e)) = r else {
        panic!("{r:?}")
    };
    assert!(
        ["unknown_task", "no_task_named"].contains(&e.code.as_str()),
        "{e:?}"
    );
    assert!(!e.params.contains_key("message"), "{e:?}");
    rt.block_on(daemon.shutdown());
    assert_eq!(rt.block_on(task).unwrap(), Followed::Ended);
    assert_eq!(client.live_dir(), None);
    // Stopped: no pointer, no lock, so not running.
    let r = rt.block_on(async { client.follow(rec.as_ref(), &mut None).await });
    assert!(matches!(r, Followed::NotUp(_)), "{r:?}");
}

/// errors.md § Control socket client codes lists the codes this client
/// finds itself, no more, no less.
#[test]
fn control_client_the_documented_client_codes_are_the_ones_found() {
    const DOC: &str = include_str!("../../../../../docs/protocol/errors.md");
    let section = DOC
        .split("\n## Control socket client codes (B only)")
        .nth(1)
        .expect("errors.md has the client codes section");
    let section = section.split("\n## ").next().unwrap_or(section);
    let mut documented: Vec<&str> = section
        .lines()
        .filter_map(|l| l.strip_prefix("| `"))
        .filter_map(|l| l.split_once("` |").map(|(c, _)| c))
        .collect();
    documented.sort_unstable();
    let mut found = code::ALL.to_vec();
    found.sort_unstable();
    assert_eq!(documented, found);
    assert!(section.contains("`not_expected_path`"));
}

// ---- #387 PR F3b: the sharing commands' calls (`ops`) and the notices ----

use crate::confirm::{Answer, Question};

/// A device ID (32 zero bytes).
const PEER: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
/// Another one.
const OTHER: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA";

/// `{id, ok: true, result}` for `req`.
fn answer(req: &Map<String, Value>, result: &Value) -> Vec<Value> {
    vec![json!({"id": req["id"], "ok": true, "result": result})]
}

/// A refusal of `req` with `code` and `params`.
fn refuse(req: &Map<String, Value>, code: &str, params: &Value) -> Vec<Value> {
    vec![json!({"id": req["id"], "ok": false, "code": code,
        "params": params, "error": "English for the CLI", "reason": code})]
}

impl Fake {
    /// The params of every request for `op`, in order.
    fn sent(&self, op: &str) -> Vec<Value> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r["op"] == op)
            .map(|r| r["params"].clone())
            .collect()
    }

    /// The commands waiting in the connector's file queue.
    fn file_queue(&self) -> Vec<Value> {
        let wire = batonly_connector::daemon::wire::WireStore::open(
            &self.data.join("connector").join("wire.sqlite"),
        )
        .unwrap();
        wire.pending_commands()
            .unwrap()
            .into_iter()
            .map(|c| c.body)
            .collect()
    }
}

/// A stand-in system dialog: keeps each question and answers `a`.
fn dialog(
    a: Answer,
    asked: &Arc<Mutex<Vec<Question>>>,
) -> impl FnOnce(Question) -> std::future::Ready<Answer> + use<> {
    let asked = Arc::clone(asked);
    move |q| {
        asked.lock().unwrap().push(q);
        std::future::ready(a)
    }
}

/// Every `params` the client sent: none carries `confirmed` but on `ops`.
fn confirmed_only_on(fake: &Fake, ops: &[&str]) {
    for r in fake.requests.lock().unwrap().iter() {
        let has = r["params"].get("confirmed").is_some();
        let op = r["op"].as_str().unwrap();
        assert_eq!(has, ops.contains(&op), "{op}: {r:?}");
        if has {
            assert_eq!(r["params"]["confirmed"], true, "{op}");
        }
    }
}

#[test]
fn control_client_f3b_device_ids_are_device_ids() {
    for id in [PEER, OTHER] {
        assert!(id.parse::<batonly_core::types::DeviceId>().is_ok(), "{id}");
    }
}

/// The list reads need the `sharer` feature (nothing is sent without it);
/// `activity.list` names only the bounds given; answers, untrusted text
/// included, are passed on as the connector gave them.
#[test]
fn control_client_f3b_reads_need_sharer_and_pass_the_answers_on() {
    let rt = rt();
    let fake = Fake::start(
        &["queue", "events", "status", "sharer"],
        Arc::new(|req| {
            let r = match req["op"].as_str()? {
                "activity.list" => json!({"seq": 3, "connector_running": true, "running": [],
                    "waiting": [], "recent": [{"task_id": "t1", "text": "A's \u{202e} words"}]}),
                "peers.list" => json!({"seq": 3, "peers": [{"peer": PEER, "name": "Kim",
                    "pin": {"p": 1}}]}),
                "grants.list" => json!({"seq": 3, "grants": []}),
                _ => return None,
            };
            Some(answer(req, &r))
        }),
    );
    let client = fake.client();
    let v = rt.block_on(ops::activity(&client, Some(5), None)).unwrap();
    assert_eq!(v["recent"][0]["text"], "A's \u{202e} words");
    rt.block_on(ops::activity(&client, None, Some(48))).unwrap();
    rt.block_on(ops::activity(&client, None, None)).unwrap();
    assert_eq!(
        fake.sent("activity.list"),
        [
            json!({"recent_limit": 5}),
            json!({"recent_hours": 48}),
            json!({})
        ]
    );
    let v = rt.block_on(ops::peers(&client)).unwrap();
    assert_eq!(v["peers"][0]["name"], "Kim");
    let v = rt.block_on(ops::grants(&client)).unwrap();
    assert_eq!(v, json!({"seq": 3, "grants": []}));
    assert_eq!(fake.sent("peers.list"), [json!({})]);
    assert_eq!(fake.sent("grants.list"), [json!({})]);
    confirmed_only_on(&fake, &[]);

    // A connector without `sharer`: `unknown_command {op}`, nothing sent.
    let old = Fake::start(&["queue", "events", "status"], no_script());
    let client = old.client();
    for (op, r) in [
        (
            "activity.list",
            rt.block_on(ops::activity(&client, None, None)),
        ),
        ("peers.list", rt.block_on(ops::peers(&client))),
        ("grants.list", rt.block_on(ops::grants(&client))),
    ] {
        assert_eq!(r.unwrap_err(), coded("unknown_command", json!({"op": op})));
        assert!(old.sent(op).is_empty(), "{op} was sent");
    }
}

// ---- #387: `connector_grant_preview` over `grant.preview` (PR G2's op) ----

/// The features of a connector that serves `grant.preview`.
const WITH_PREVIEW: &[&str] = &["queue", "events", "status", "sharer", "grant_preview"];

/// `grant.preview` is sent as `{peer, spec}`, `spec` as given, and its
/// answer is passed on unchanged, members the app does not know included.
#[test]
fn control_client_grant_preview_passes_the_answer_on() {
    let rt = rt();
    let result = json!({"seq": 7, "base_grant_id": "g1", "base_revision": 2,
        "changes": [{"field": "skill_policy", "agent_id": "a", "skill_id": "s",
            "from": "ask", "to": "auto"}, {"field": "caps.turns", "from": 5, "to": null}],
        "widens": true, "restarts_runtime": true, "affected_requesters": [OTHER],
        "running_tasks": 1, "payer_switch": [{"agent_id": "a", "from": "provider", "to": "requester"}],
        "starter_exposure": {"per_person_usd": "1.00", "daily_budget_usd": "5.00"},
        "warnings": [{"code": "mode3_not_own_device", "params": {}}], "later_member": [1]});
    let r = result.clone();
    let fake = Fake::start(
        WITH_PREVIEW,
        Arc::new(move |req| (req["op"] == "grant.preview").then(|| answer(req, &r))),
    );
    let client = fake.client();
    // Members the desktop does not know reach the connector as they are.
    let spec = json!({"agents": ["a"], "skills": {"s": "auto"}, "base_grant_id": "g1",
        "base_revision": 2, "not_a_spec_member": {"x": 1}});
    let v = rt
        .block_on(ops::grant_preview(&client, PEER, spec.clone()))
        .unwrap();
    assert_eq!(v, result);
    assert_eq!(
        fake.sent("grant.preview"),
        [json!({"peer": PEER, "spec": spec})]
    );
    // Not a device ID, or a `spec` that is not an object: refused here,
    // nothing sent.
    let e = rt
        .block_on(ops::grant_preview(&client, "not a device", json!({})))
        .unwrap_err();
    assert_eq!(e, coded("bad_request", json!({"member": "peer"})));
    for spec in [json!(null), json!([]), json!("x")] {
        let e = rt
            .block_on(ops::grant_preview(&client, PEER, spec))
            .unwrap_err();
        assert_eq!(e, coded("bad_request", json!({"member": "spec"})));
    }
    assert_eq!(fake.sent("grant.preview").len(), 1);
    confirmed_only_on(&fake, &[]);
}

/// The connector's refusal reaches the window as `{code, params}`, without
/// its English; a read is never sent again nor queued.
#[test]
fn control_client_grant_preview_refusal_is_coded() {
    let rt = rt();
    let fake = Fake::start(
        WITH_PREVIEW,
        Arc::new(|req| {
            (req["op"] == "grant.preview").then(|| {
                refuse(
                    req,
                    "mode2_model_not_listed",
                    &json!({"agent_id": "a", "model": "m"}),
                )
            })
        }),
    );
    let client = fake.client();
    let e = rt
        .block_on(ops::grant_preview(&client, PEER, json!({"modes": [2]})))
        .unwrap_err();
    assert_eq!(
        e,
        coded(
            "mode2_model_not_listed",
            json!({"agent_id": "a", "model": "m"})
        )
    );
    assert_eq!(fake.sent("grant.preview").len(), 1);
    assert_eq!(fake.file_queue(), Vec::<Value>::new());
}

/// A connector whose `hello` does not list `grant_preview` (G1 and older):
/// `unknown_command {op}`, nothing sent, and no file queue.
#[test]
fn control_client_grant_preview_needs_its_feature() {
    let rt = rt();
    let old = Fake::start(&["queue", "events", "status", "sharer"], no_script());
    let client = old.client();
    let e = rt
        .block_on(ops::grant_preview(&client, PEER, json!({})))
        .unwrap_err();
    assert_eq!(e, coded("unknown_command", json!({"op": "grant.preview"})));
    assert_eq!(old.sent("grant.preview"), Vec::<Value>::new());
    assert_eq!(old.file_queue(), Vec::<Value>::new());
}

// ---- #387: `connector_grant_issue`: a fresh preview, the dialog, the issue ----

/// A connector serving `grant.preview` (answering `preview`), `peers.list`
/// (naming PEER "Kim") and `grant.issue` (answering `issued`).
fn issuing(preview: Value, issued: Value) -> Fake {
    Fake::start(
        WITH_PREVIEW,
        Arc::new(move |req| match req["op"].as_str()? {
            "grant.preview" => Some(answer(req, &preview)),
            "peers.list" => Some(answer(
                req,
                &json!({"seq": 1, "peers": [{"peer": PEER, "name": "Kim", "pin": {}}]}),
            )),
            "grant.issue" => Some(answer(req, &issued)),
            _ => None,
        }),
    )
}

/// The issue asks from a fresh `grant.preview` of the same `spec` (its
/// changes in the question) and sends `{peer, spec, confirmed: true}` only
/// on the yes, `spec` carrying the preview's base revision; its answer is
/// passed on unchanged. A no (or any other answer) sends nothing.
#[test]
fn control_client_grant_issue_asks_from_a_fresh_preview_and_confirms_only_on_yes() {
    let rt = rt();
    let preview = json!({"seq": 7, "base_grant_id": "g1", "base_revision": 2,
        "changes": [{"field": "skill_policy", "agent_id": "a", "skill_id": "s",
            "from": "ask", "to": "auto"}, {"field": "caps.turns", "from": 5, "to": null}],
        "widens": true, "restarts_runtime": true, "affected_requesters": [OTHER],
        "running_tasks": 1, "starter_exposure": {"per_person_usd": "1.00", "daily_budget_usd": "5.00"},
        "warnings": [{"code": "mode3_not_own_device", "params": {}}]});
    let issued = json!({"grant": {"grant_id": "g1", "revision": 3}, "warnings": [],
        "later_member": true});
    let fake = issuing(preview, issued.clone());
    let client = fake.client();
    let asked = Arc::default();
    let spec = json!({"agents": ["a"], "skills": {"s": "auto"}});
    for (a, code) in [
        (Answer::No, "not_confirmed"),
        (Answer::TooFast, "confirm_too_fast"),
        (Answer::Busy, "dialog_open"),
        (Answer::TooSoon, "confirm_wait"),
        (Answer::TimedOut, "confirm_timed_out"),
    ] {
        let e = rt
            .block_on(ops::grant_issue(
                &client,
                PEER,
                spec.clone(),
                dialog(a, &asked),
            ))
            .unwrap_err();
        assert_eq!(e, coded(code, json!({})));
    }
    assert!(fake.sent("grant.issue").is_empty(), "sent without a yes");
    let v = rt
        .block_on(ops::grant_issue(
            &client,
            PEER,
            spec.clone(),
            dialog(Answer::Yes, &asked),
        ))
        .unwrap();
    assert_eq!(Value::Object(v), issued);
    assert_eq!(
        fake.sent("grant.issue"),
        [
            json!({"peer": PEER, "spec": {"agents": ["a"], "skills": {"s": "auto"},
            "base_grant_id": "g1", "base_revision": 2}, "confirmed": true})
        ]
    );
    // Each ask followed its own fresh preview, of the spec as given.
    assert_eq!(fake.sent("grant.preview").len(), 6);
    assert!(
        fake.sent("grant.preview")
            .iter()
            .all(|p| *p == json!({"peer": PEER, "spec": spec}))
    );
    let q = asked.lock().unwrap()[5].clone();
    assert_eq!(q.target, format!("grant_issue:{PEER}"));
    assert_eq!(q.title, "Change what they can do?");
    assert_eq!(q.yes, "Change it");
    for part in [
        "“\u{2068}Kim\u{2069}” will be able to do something different with your agent.",
        "more than they can now",
        "cards your agent is working on stop",
    ] {
        assert!(q.message.contains(part), "{part}: {}", q.message);
    }
    // C48: no setting name, no "ask → auto", no code name, no device code.
    for bad in [
        "it is not one of your own devices",
        "Starter tasks",
        "a day",
        "skill_policy",
        "caps.",
        "→",
        "mode3_not_own_device",
        "Warnings",
        "Device ID",
    ] {
        assert!(!q.message.contains(bad), "{bad}: {}", q.message);
    }
    assert!(!q.message.contains(PEER), "{}", q.message);
    confirmed_only_on(&fake, &["grant.issue"]);
    assert_eq!(fake.file_queue(), Vec::<Value>::new());
}

/// A new grant is issued with `expect_new: true`; a `spec` that names a
/// guard of its own (copied from the page's preview) is sent as it is.
#[test]
fn control_client_grant_issue_sends_the_guards_of_the_preview_shown() {
    let rt = rt();
    let fake = issuing(
        json!({"seq": 1, "changes": [], "widens": false, "restarts_runtime": false,
            "affected_requesters": [], "running_tasks": 0, "warnings": []}),
        json!({"grant": {"grant_id": "g9"}}),
    );
    let client = fake.client();
    let asked = Arc::default();
    rt.block_on(ops::grant_issue(
        &client,
        PEER,
        json!({"agents": ["a"]}),
        dialog(Answer::Yes, &asked),
    ))
    .unwrap();
    let own = json!({"agents": ["a"], "base_grant_id": "g0", "base_revision": 1});
    rt.block_on(ops::grant_issue(
        &client,
        PEER,
        own.clone(),
        dialog(Answer::Yes, &asked),
    ))
    .unwrap();
    assert_eq!(
        fake.sent("grant.issue"),
        [
            json!({"peer": PEER, "spec": {"agents": ["a"], "expect_new": true}, "confirmed": true}),
            json!({"peer": PEER, "spec": own, "confirmed": true}),
        ]
    );
    let q = asked.lock().unwrap()[0].clone();
    assert_eq!(q.title, "Let them in?");
    assert_eq!(
        q.message,
        "“\u{2068}Kim\u{2069}” will be able to use your agent."
    );
}

/// Dee, C48: when nothing changes for an existing grant there is nothing to
/// ask: no question, nothing issued.
#[test]
fn control_client_grant_issue_with_nothing_to_change_asks_and_sends_nothing() {
    let rt = rt();
    let fake = issuing(
        json!({"seq": 1, "base_grant_id": "g1", "base_revision": 2, "changes": [],
            "widens": false, "restarts_runtime": false, "affected_requesters": [],
            "running_tasks": 0, "warnings": []}),
        json!({"grant": {"grant_id": "g1"}}),
    );
    let client = fake.client();
    let asked = Arc::default();
    let e = rt
        .block_on(ops::grant_issue(
            &client,
            PEER,
            json!({"agents": ["a"]}),
            dialog(Answer::Yes, &asked),
        ))
        .unwrap_err();
    assert_eq!(e, coded("nothing_to_change", json!({})));
    assert!(asked.lock().unwrap().is_empty());
    assert_eq!(fake.sent("grant.issue"), Vec::<Value>::new());
}

/// The preview's refusal is passed on with nothing asked; the issue's own
/// refusal (a grant changed since the dialog: `superseded`; or `lapsed`,
/// `not_confirmed`) is `{code, params}`, never sent again nor queued. Not
/// a device ID, or a `spec` that is not an object: refused here.
#[test]
fn control_client_grant_issue_refusals_are_coded() {
    let rt = rt();
    let issue_code: Arc<Mutex<&'static str>> = Arc::new(Mutex::new("superseded"));
    let c = Arc::clone(&issue_code);
    let fake = Fake::start(
        WITH_PREVIEW,
        Arc::new(move |req| match req["op"].as_str()? {
            "grant.preview" if req["params"]["spec"]["refuse"] == true => {
                Some(refuse(req, "no_peer_named", &json!({})))
            }
            "grant.preview" => Some(answer(req, &json!({"seq": 1, "changes": []}))),
            "grant.issue" => Some(refuse(req, *c.lock().unwrap(), &json!({"peer": PEER}))),
            _ => None,
        }),
    );
    let client = fake.client();
    let asked = Arc::default();
    let e = rt
        .block_on(ops::grant_issue(
            &client,
            PEER,
            json!({"refuse": true}),
            dialog(Answer::Yes, &asked),
        ))
        .unwrap_err();
    assert_eq!(e, coded("no_peer_named", json!({})));
    assert!(
        asked.lock().unwrap().is_empty(),
        "asked after a refused preview"
    );
    assert_eq!(fake.sent("grant.issue"), Vec::<Value>::new());
    for code in ["superseded", "lapsed", "not_confirmed"] {
        *issue_code.lock().unwrap() = code;
        let e = rt
            .block_on(ops::grant_issue(
                &client,
                PEER,
                json!({}),
                dialog(Answer::Yes, &asked),
            ))
            .unwrap_err();
        assert_eq!(e, coded(code, json!({"peer": PEER})));
    }
    assert_eq!(fake.sent("grant.issue").len(), 3);
    let e = rt
        .block_on(ops::grant_issue(
            &client,
            "not a device",
            json!({}),
            dialog(Answer::Yes, &asked),
        ))
        .unwrap_err();
    assert_eq!(e, coded("bad_request", json!({"member": "peer"})));
    for spec in [json!(null), json!([]), json!("x")] {
        let e = rt
            .block_on(ops::grant_issue(
                &client,
                PEER,
                spec,
                dialog(Answer::Yes, &asked),
            ))
            .unwrap_err();
        assert_eq!(e, coded("bad_request", json!({"member": "spec"})));
    }
    assert_eq!(fake.sent("grant.preview").len(), 4);
    assert_eq!(asked.lock().unwrap().len(), 3);
    confirmed_only_on(&fake, &["grant.issue"]);
    assert_eq!(fake.file_queue(), Vec::<Value>::new());
}

/// A connector without `grant_preview` (nothing to build the dialog from)
/// or without `queue`: `unknown_command {op}`, nothing asked or issued, and
/// never the file queue.
#[test]
fn control_client_grant_issue_needs_its_features() {
    let rt = rt();
    let asked = Arc::default();
    let old = Fake::start(&["queue", "events", "status", "sharer"], no_script());
    let client = old.client();
    let e = rt
        .block_on(ops::grant_issue(
            &client,
            PEER,
            json!({}),
            dialog(Answer::Yes, &asked),
        ))
        .unwrap_err();
    assert_eq!(e, coded("unknown_command", json!({"op": "grant.preview"})));
    assert!(
        old.requests
            .lock()
            .unwrap()
            .iter()
            .all(|r| r["op"] == "hello")
    );
    assert_eq!(old.file_queue(), Vec::<Value>::new());
    let no_queue = Fake::start(
        &["events", "status", "sharer", "grant_preview"],
        Arc::new(|req| {
            (req["op"] == "grant.preview").then(|| answer(req, &json!({"seq": 1, "changes": []})))
        }),
    );
    let client = no_queue.client();
    let e = rt
        .block_on(ops::grant_issue(
            &client,
            PEER,
            json!({}),
            dialog(Answer::Yes, &asked),
        ))
        .unwrap_err();
    assert_eq!(e, coded("unknown_command", json!({"op": "grant.issue"})));
    assert_eq!(no_queue.sent("grant.issue"), Vec::<Value>::new());
    assert_eq!(no_queue.file_queue(), Vec::<Value>::new());
    assert_eq!(asked.lock().unwrap().len(), 1);
}

// ---- #387 PR H2: `connector_config_update` and `connector_config_undo` ----

const WITH_CONFIG: &[&str] = &[
    "queue",
    "events",
    "status",
    "sharer",
    "config_read",
    "config_write",
];

/// A connector serving `config.diff` (answering `diff`), `config.get`
/// (listing backup `b1`) and the writes (answering `written`).
fn configuring(diff: Value, written: Value) -> Fake {
    Fake::start(
        WITH_CONFIG,
        Arc::new(move |req| match req["op"].as_str()? {
            "config.diff" => Some(answer(req, &diff)),
            "config.get" => Some(answer(
                req,
                &json!({"seq": 1, "config": {}, "file_hash": "h",
                    "backups": [{"backup_id": "b1", "at": "2026-12-04T10:00:00Z"}]}),
            )),
            "config.update" | "config.undo" => Some(answer(req, &written)),
            _ => None,
        }),
    )
}

/// The update asks from a fresh `config.diff` of the same patch (its
/// changes and the restart in the question) and sends `{patch, preview_id,
/// confirmed: true}` only on the yes, the diff's `preview_id`; a no sends
/// nothing. Its answer is passed on unchanged.
#[test]
fn control_client_config_update_asks_from_a_fresh_diff_and_confirms_only_on_yes() {
    let rt = rt();
    let diff = json!({"seq": 3, "preview_id": "p1",
        "changes": [{"key": "mode3.max_concurrent", "from": 3, "to": 4}],
        "restart_needed": true, "live": []});
    let written = json!({"backup_id": "b2", "restart_needed": true, "live": []});
    let fake = configuring(diff, written.clone());
    let client = fake.client();
    let asked = Arc::default();
    let patch = json!({"mode3": {"max_concurrent": 4}});
    for (a, code) in [
        (Answer::No, "not_confirmed"),
        (Answer::TimedOut, "confirm_timed_out"),
    ] {
        let e = rt
            .block_on(ops::config_update(
                &client,
                patch.clone(),
                dialog(a, &asked),
            ))
            .unwrap_err();
        assert_eq!(e, coded(code, json!({})));
    }
    assert!(fake.sent("config.update").is_empty(), "sent without a yes");
    let v = rt
        .block_on(ops::config_update(
            &client,
            patch.clone(),
            dialog(Answer::Yes, &asked),
        ))
        .unwrap();
    assert_eq!(Value::Object(v), written);
    assert_eq!(
        fake.sent("config.update"),
        [json!({"patch": patch, "preview_id": "p1", "confirmed": true})]
    );
    assert_eq!(fake.sent("config.diff").len(), 3);
    assert!(
        fake.sent("config.diff")
            .iter()
            .all(|p| *p == json!({"patch": patch}))
    );
    let q = asked.lock().unwrap()[2].clone();
    assert_eq!(q.target, "config_update");
    assert_eq!(q.yes, "Change settings");
    // C48: no setting name and no change written as "3 → 4".
    for part in [
        "This changes how Batonly shares from this computer.",
        "after sharing restarts",
    ] {
        assert!(q.message.contains(part), "{part}: {}", q.message);
    }
    assert!(
        !q.message.contains("mode3") && !q.message.contains('→'),
        "{}",
        q.message
    );
    confirmed_only_on(&fake, &["config.update"]);
    assert_eq!(fake.file_queue(), Vec::<Value>::new());
    // Not an object: refused here, nothing sent.
    for p in [json!(null), json!([]), json!("x")] {
        let e = rt
            .block_on(ops::config_update(&client, p, dialog(Answer::Yes, &asked)))
            .unwrap_err();
        assert_eq!(e, coded("bad_request", json!({"member": "patch"})));
    }
    assert_eq!(fake.sent("config.diff").len(), 3);
}

/// The diff's refusal is passed on with nothing asked; the update's own
/// refusal (`preview_changed`, a file edited after the dialog) is coded and
/// never sent again nor queued.
#[test]
fn control_client_config_update_refusals_are_coded() {
    let rt = rt();
    let fake = Fake::start(
        WITH_CONFIG,
        Arc::new(|req| match req["op"].as_str()? {
            "config.diff" if req["params"]["patch"]["relay"].is_string() => {
                Some(refuse(req, "config_key_refused", &json!({"key": "relay"})))
            }
            "config.diff" => Some(answer(
                req,
                &json!({"seq": 1, "preview_id": "p", "changes": [], "restart_needed": false, "live": []}),
            )),
            "config.update" => Some(refuse(req, "preview_changed", &json!({}))),
            _ => None,
        }),
    );
    let client = fake.client();
    let asked = Arc::default();
    let e = rt
        .block_on(ops::config_update(
            &client,
            json!({"relay": "wss://x"}),
            dialog(Answer::Yes, &asked),
        ))
        .unwrap_err();
    assert_eq!(e, coded("config_key_refused", json!({"key": "relay"})));
    assert!(asked.lock().unwrap().is_empty());
    let e = rt
        .block_on(ops::config_update(
            &client,
            json!({"mode3": {}}),
            dialog(Answer::Yes, &asked),
        ))
        .unwrap_err();
    assert_eq!(e, coded("preview_changed", json!({})));
    assert_eq!(fake.sent("config.update").len(), 1);
    assert_eq!(fake.file_queue(), Vec::<Value>::new());
}

/// The undo asks only for a `backup_id` a fresh `config.get` lists (else
/// `bad_request {member: "backup_id"}`, nothing asked or sent) and sends
/// `{backup_id, confirmed: true}` only on the yes.
#[test]
fn control_client_config_undo_asks_for_a_listed_backup_only() {
    let rt = rt();
    let written = json!({"backup_id": "b3", "restart_needed": true, "live": []});
    let fake = configuring(json!({}), written.clone());
    let client = fake.client();
    let asked = Arc::default();
    for id in ["nope", "../b1", ""] {
        let e = rt
            .block_on(ops::config_undo(&client, id, dialog(Answer::Yes, &asked)))
            .unwrap_err();
        assert_eq!(e, coded("bad_request", json!({"member": "backup_id"})));
    }
    assert!(asked.lock().unwrap().is_empty());
    let e = rt
        .block_on(ops::config_undo(&client, "b1", dialog(Answer::No, &asked)))
        .unwrap_err();
    assert_eq!(e, coded("not_confirmed", json!({})));
    assert_eq!(fake.sent("config.undo"), Vec::<Value>::new());
    let v = rt
        .block_on(ops::config_undo(&client, "b1", dialog(Answer::Yes, &asked)))
        .unwrap();
    assert_eq!(Value::Object(v), written);
    assert_eq!(
        fake.sent("config.undo"),
        [json!({"backup_id": "b1", "confirmed": true})]
    );
    let q = asked.lock().unwrap()[1].clone();
    assert_eq!(q.target, "config_undo");
    // C48: no date in machine form.
    assert!(!q.message.contains("2026-12-04"), "{}", q.message);
    assert!(
        q.message.contains("Anything you changed since then stays"),
        "{}",
        q.message
    );
    confirmed_only_on(&fake, &["config.undo"]);
    assert_eq!(fake.file_queue(), Vec::<Value>::new());
}

/// A connector without `config_write` (an older one, with or without
/// `config_read`): `unknown_command {op}`, nothing sent but `hello`,
/// nothing asked, never the file queue.
#[test]
fn control_client_config_writes_need_config_write() {
    let rt = rt();
    let asked = Arc::default();
    for features in [
        &["queue", "events", "status", "sharer"][..],
        &["queue", "events", "status", "sharer", "config_read"][..],
    ] {
        let old = Fake::start(features, no_script());
        let client = old.client();
        let e = rt
            .block_on(ops::config_update(
                &client,
                json!({"mode3": {}}),
                dialog(Answer::Yes, &asked),
            ))
            .unwrap_err();
        assert_eq!(e, coded("unknown_command", json!({"op": "config.diff"})));
        let e = rt
            .block_on(ops::config_undo(&client, "b1", dialog(Answer::Yes, &asked)))
            .unwrap_err();
        assert_eq!(e, coded("unknown_command", json!({"op": "config.get"})));
        assert!(
            old.requests
                .lock()
                .unwrap()
                .iter()
                .all(|r| r["op"] == "hello")
        );
        assert_eq!(old.file_queue(), Vec::<Value>::new());
    }
    assert!(asked.lock().unwrap().is_empty());
}

/// Pause, stop and revoke go over the socket with exactly the members the
/// connector's allow-list takes, and never with `confirmed`; a device ID
/// that is not one is refused before anything is sent.
#[test]
fn control_client_f3b_safety_ops_go_over_the_socket_without_confirmed() {
    let rt = rt();
    let fake = Fake::start(
        &["queue", "events", "status", "sharer"],
        Arc::new(|req| {
            let r = match req["op"].as_str()? {
                "sharing.pause" => json!({"since": "2026-12-02T10:00:00Z",
                    "already_paused": false, "canceled": ["t9"]}),
                "task.stop" => json!({"task": {"task_id": req["params"]["task"],
                    "state": "TASK_STATE_CANCELED", "runtime_stopped": true,
                    "runtime_may_continue": false}}),
                "grant.revoke" => json!({"grant": null, "unreadable_grant": "g", "canceled": []}),
                _ => return None,
            };
            Some(answer(req, &r))
        }),
    );
    let client = fake.client();
    let v = rt.block_on(ops::pause(&client)).unwrap();
    assert_eq!(v["canceled"], json!(["t9"]));
    let v = rt.block_on(ops::stop_task(&client, "t1")).unwrap();
    assert_eq!(v["task"]["task_id"], "t1");
    rt.block_on(ops::grant_revoke(&client, PEER, Some("bye")))
        .unwrap();
    rt.block_on(ops::grant_revoke(&client, PEER, None)).unwrap();
    rt.block_on(ops::grant_revoke(&client, PEER, Some("")))
        .unwrap();
    assert_eq!(fake.sent("sharing.pause"), [json!({})]);
    assert_eq!(fake.sent("task.stop"), [json!({"task": "t1"})]);
    assert_eq!(
        fake.sent("grant.revoke"),
        [
            json!({"peer": PEER, "reason": "bye"}),
            json!({"peer": PEER}),
            json!({"peer": PEER})
        ]
    );
    // Not a device ID: refused here, on either road, nothing sent.
    let e = rt
        .block_on(ops::grant_revoke(&client, "not a device", None))
        .unwrap_err();
    assert_eq!(e, coded("bad_request", json!({"member": "peer"})));
    let asked = Arc::default();
    let e = rt
        .block_on(ops::unpair(
            &client,
            "not a device",
            dialog(Answer::Yes, &asked),
        ))
        .unwrap_err();
    assert_eq!(e, coded("bad_request", json!({"member": "peer"})));
    assert!(asked.lock().unwrap().is_empty());
    assert_eq!(fake.sent("grant.revoke").len(), 3);
    assert_eq!(fake.sent("peers.list"), Vec::<Value>::new());
    confirmed_only_on(&fake, &[]);
}

/// Resume is asked from a fresh `status.get` (its time in the question),
/// and sent with `confirmed: true` only on the dialog's yes; with sharing
/// not paused nothing is asked or sent.
#[test]
fn control_client_f3b_resume_asks_from_a_fresh_status_and_confirms_only_on_yes() {
    let rt = rt();
    let paused: Arc<Mutex<Option<&'static str>>> = Arc::new(Mutex::new(None));
    let p = Arc::clone(&paused);
    let fake = Fake::start(
        &["queue", "events", "status", "sharer"],
        Arc::new(move |req| match req["op"].as_str()? {
            "status.get" => Some(answer(
                req,
                &json!({"seq": 4, "sharing": {"paused_since": *p.lock().unwrap()}}),
            )),
            "sharing.resume" => Some(answer(req, &json!({"was_paused": true}))),
            _ => None,
        }),
    );
    let client = fake.client();
    let asked = Arc::default();
    *paused.lock().unwrap() = Some("2026-12-02T10:00:00Z");
    for (a, code) in [
        (Answer::No, "not_confirmed"),
        (Answer::TooFast, "confirm_too_fast"),
        (Answer::Busy, "dialog_open"),
    ] {
        let e = rt
            .block_on(ops::resume(&client, dialog(a, &asked)))
            .unwrap_err();
        assert_eq!(e.code, code);
    }
    assert!(fake.sent("sharing.resume").is_empty(), "sent without a yes");
    let v = rt
        .block_on(ops::resume(&client, dialog(Answer::Yes, &asked)))
        .unwrap();
    assert_eq!(v, obj(json!({"was_paused": true})));
    assert_eq!(fake.sent("sharing.resume"), [json!({"confirmed": true})]);
    // Each ask followed its own fresh read.
    assert_eq!(fake.sent("status.get").len(), 4);
    let qs = asked.lock().unwrap().clone();
    assert_eq!(qs.len(), 4);
    assert_eq!(qs[0].target, "sharing_resume");
    assert_eq!(qs[0].yes, "Resume sharing");
    // C48: no date in machine form.
    assert!(!qs[0].message.contains("2026-12-02"), "{}", qs[0].message);
    // Not paused: nothing to undo.
    *paused.lock().unwrap() = None;
    let v = rt
        .block_on(ops::resume(&client, dialog(Answer::Yes, &asked)))
        .unwrap();
    assert_eq!(v, obj(json!({"was_paused": false})));
    assert_eq!(asked.lock().unwrap().len(), 4);
    assert_eq!(fake.sent("sharing.resume").len(), 1);
    confirmed_only_on(&fake, &["sharing.resume"]);
}

/// Unpairing reads the device's row fresh each time, asks with its name
/// (untrusted: isolated, without its control characters) and ID, and
/// sends that read's `pin` with `confirmed: true` only on a yes. A device
/// not listed is refused with nothing asked.
#[test]
fn control_client_f3b_unpair_names_the_pin_of_a_fresh_read() {
    let rt = rt();
    let reads = Arc::new(AtomicU64::new(0));
    let r = Arc::clone(&reads);
    let fake = Fake::start(
        &["queue", "events", "status", "sharer"],
        Arc::new(move |req| match req["op"].as_str()? {
            "peers.list" => {
                let n = r.fetch_add(1, Ordering::SeqCst) + 1;
                Some(answer(
                    req,
                    &json!({"seq": 5, "peers": [{"peer": PEER, "name": "Kim\u{202e}” x",
                        "paired_at": "2026-12-01T00:00:00Z", "pin": {"read": n}}]}),
                ))
            }
            "peer.remove" => Some(answer(
                req,
                &json!({"outcome": "unpaired", "peer": PEER, "queued": true, "retrying": false,
                    "rotation": false}),
            )),
            _ => None,
        }),
    );
    let client = fake.client();
    let asked = Arc::default();
    let e = rt
        .block_on(ops::unpair(&client, PEER, dialog(Answer::No, &asked)))
        .unwrap_err();
    assert_eq!(e.code, "not_confirmed");
    assert!(fake.sent("peer.remove").is_empty(), "sent without a yes");
    let v = rt
        .block_on(ops::unpair(&client, PEER, dialog(Answer::Yes, &asked)))
        .unwrap();
    assert_eq!(v["outcome"], "unpaired");
    // The second read's pin, not the first's.
    assert_eq!(
        fake.sent("peer.remove"),
        [json!({"peer": PEER, "pin": {"read": 2}, "confirmed": true})]
    );
    let q = asked.lock().unwrap()[1].clone();
    assert_eq!(q.title, "Remove this friend?");
    assert_eq!(q.yes, "Remove");
    assert_eq!(q.target, format!("unpair:{PEER}"));
    assert!(
        q.message.starts_with("Remove “\u{2068}Kim' x\u{2069}”?\n\n“\u{2068}Kim' x\u{2069}”'s cards that are with your agent stop, and “\u{2068}Kim' x\u{2069}” needs a new link to come back."),
        "{}",
        q.message
    );
    assert!(!q.message.contains(PEER), "{}", q.message);
    // The window has no way to revoke a grant here, so none is offered.
    assert!(
        !q.message.contains("revoke its grant instead"),
        "{}",
        q.message
    );
    assert!(!q.message.contains('\u{202e}'));
    // A device the fresh read does not list: nothing asked or sent.
    let e = rt
        .block_on(ops::unpair(&client, OTHER, dialog(Answer::Yes, &asked)))
        .unwrap_err();
    assert_eq!(e, coded("no_peer_named", json!({})));
    assert_eq!(asked.lock().unwrap().len(), 2);
    assert_eq!(fake.sent("peer.remove").len(), 1);
    assert_eq!(reads.load(Ordering::SeqCst), 3);
    confirmed_only_on(&fake, &["peer.remove"]);
}

/// A safety op the socket took, refused, or may have taken (the answer
/// lost) is never sent again through the file queue; one the socket's
/// safety bound refused (`too_many_requests`) goes through it, once.
#[test]
fn control_client_f3b_only_a_refused_for_load_safety_op_takes_the_file_queue() {
    let rt = rt();
    let fake = Fake::start(
        &["queue", "events", "status", "sharer"],
        Arc::new(|req| {
            let busy = || {
                Some(refuse(
                    req,
                    "too_many_requests",
                    &json!({"limit": 16, "retry_after_ms": 50}),
                ))
            };
            match (req["op"].as_str()?, req["params"]["task"].as_str()) {
                ("task.stop", Some("lost")) => Some(vec![json!({"close": true})]),
                ("task.stop", Some("refused")) => Some(refuse(req, "unknown_task", &json!({}))),
                ("task.stop", Some("busy"))
                | ("sharing.pause" | "grant.revoke" | "peers.list", _) => busy(),
                _ => None,
            }
        }),
    );
    // The connector's command store, as a running connector has it.
    drop(
        batonly_connector::daemon::wire::WireStore::open(
            &fake.data.join("connector").join("wire.sqlite"),
        )
        .unwrap(),
    );
    let client = Arc::new(Client::new(fake.locate()).queue_waiting(Duration::ZERO));
    let e = rt.block_on(ops::stop_task(&client, "lost")).unwrap_err();
    assert_eq!(e.code, "connect_failed");
    let e = rt.block_on(ops::stop_task(&client, "refused")).unwrap_err();
    assert_eq!(e, coded("unknown_task", json!({})));
    assert!(fake.file_queue().is_empty(), "queued again");

    // Refused for load: the file queue (no connector runs the stand-in's
    // queue, so it waits there).
    let e = rt.block_on(ops::stop_task(&client, "busy")).unwrap_err();
    assert_eq!(e.code, "queued_not_running");
    let e = rt.block_on(ops::pause(&client)).unwrap_err();
    assert_eq!(e.code, "queued_not_running");
    let e = rt
        .block_on(ops::grant_revoke(&client, PEER, Some("bye")))
        .unwrap_err();
    assert_eq!(e.code, "queued_not_running");
    assert_eq!(
        fake.file_queue(),
        [
            json!({"op": "task.stop", "task": "busy"}),
            json!({"op": "sharing.pause"}),
            json!({"op": "grant.revoke", "peer": PEER, "reason": "bye"}),
        ]
    );
    // Each was sent on the socket once.
    assert_eq!(fake.sent("task.stop").len(), 3);
    assert_eq!(fake.sent("sharing.pause").len(), 1);
    assert_eq!(fake.sent("grant.revoke").len(), 1);
    // The pause is in the store, so the connector starts paused.
    let wire = batonly_connector::daemon::wire::WireStore::open(
        &fake.data.join("connector").join("wire.sqlite"),
    )
    .unwrap();
    assert!(
        wire.meta(batonly_connector::daemon::activity::SHARING_PAUSED_KEY)
            .unwrap()
            .is_some()
    );
    // An unpairing whose fresh read the socket refused for load reads the
    // pair file instead: none here, so nothing is asked.
    let asked = Arc::default();
    let e = rt
        .block_on(ops::unpair(&client, PEER, dialog(Answer::Yes, &asked)))
        .unwrap_err();
    assert_eq!(e, coded("no_peer_named", json!({})));
    assert!(asked.lock().unwrap().is_empty());
    assert_eq!(fake.sent("peer.remove"), Vec::<Value>::new());
    confirmed_only_on(&fake, &[]);
}

/// `task.changed`, `peer.changed` and `grant.changed` tell the window to
/// read the list again (with the event's `seq`); a subscription and a jump
/// tell it all four.
#[test]
fn control_client_f3b_events_tell_the_window_to_read_again() {
    let rt = rt();
    let fake = Fake::start(&["queue", "events", "status"], no_script());
    let client = fake.client();
    let rec = Arc::new(Rec::default());
    let task = follow_in_background(&rt, &client, &rec);
    rt.block_on(until("live", || client.live_dir().is_some()));
    let all = |seq| {
        vec![
            (CONNECTOR_ACTIVITY_EVENT, seq),
            (CONNECTOR_PEERS_EVENT, seq),
            (CONNECTOR_GRANTS_EVENT, seq),
            (CONNECTOR_NOTICES_EVENT, seq),
            (CONNECTOR_REVERIFY_EVENT, seq),
        ]
    };
    assert_eq!(*rec.notices.lock().unwrap(), all(10));
    let seqs = [
        "task.changed",
        "peer.changed",
        "command.done",
        "grant.changed",
        "notices.changed",
        "reverify.changed",
    ]
    .map(|ty| fake.emit(ty));
    assert_eq!(seqs, [11, 12, 13, 14, 15, 16]);
    rt.block_on(until("notices", || rec.notices.lock().unwrap().len() == 10));
    assert_eq!(
        rec.notices.lock().unwrap()[5..],
        [
            (CONNECTOR_ACTIVITY_EVENT, 11),
            (CONNECTOR_PEERS_EVENT, 12),
            (CONNECTOR_GRANTS_EVENT, 14),
            (CONNECTOR_NOTICES_EVENT, 15),
            (CONNECTOR_REVERIFY_EVENT, 16)
        ]
    );
    // `peer.changed` also read the status again.
    rt.block_on(until("status", || rec.status.lock().unwrap().len() == 2));
    // A jump: all four.
    fake.seq.fetch_add(5, Ordering::SeqCst);
    fake.emit("health.changed");
    rt.block_on(until("jump", || rec.notices.lock().unwrap().len() == 15));
    assert_eq!(rec.notices.lock().unwrap()[10..], all(22));
    drop(fake);
    assert_eq!(rt.block_on(task).unwrap(), Followed::Ended);
}

/// A connector daemon as `batonly connector run` starts one, with or
/// without its control socket.
fn real_connector(
    rt: &tokio::runtime::Runtime,
    socket: bool,
) -> (
    tempfile::TempDir,
    PathBuf,
    batonly_connector::daemon::Daemon,
) {
    use batonly_connector::clock::SystemClock;
    use batonly_connector::runtime::fake::{FakeAdapter, openclaw_like};
    let tmp = tempfile::tempdir().unwrap();
    let data = std::path::absolute(tmp.path()).unwrap();
    batonly_relay_client::device_dir::DataDir::new(&data)
        .ensure_root()
        .unwrap();
    let fake = FakeAdapter::new(openclaw_like(), Arc::new(SystemClock));
    let mut opts = batonly_connector::daemon::DaemonOptions::new(
        data.clone(),
        vec![batonly_connector::daemon::AgentSpec {
            id: "research".into(),
            name: None,
            description: None,
            skills: Vec::new(),
            mode3: None,
        }],
        Arc::new(fake),
    );
    opts.tick = Duration::from_secs(3600);
    opts.control_socket = socket;
    let daemon = rt
        .block_on(async { batonly_connector::daemon::Daemon::start(opts) })
        .unwrap();
    assert!(rt.block_on(daemon.wait_ready(Duration::from_secs(30))));
    (tmp, data, daemon)
}

/// Against a real connector's socket: the reads, a bound out of range,
/// pause and resume (its dialog from the fresh status), and the members
/// the connector's allow-lists take for stop and revoke.
#[test]
fn control_client_f3b_against_a_real_connector() {
    let rt = rt();
    let (_tmp, data, daemon) = real_connector(&rt, true);
    let located = data.clone();
    let client = Client::new(Box::new(move || Ok(Some((located.clone(), true)))));
    let v = rt
        .block_on(ops::activity(&client, Some(10), Some(1)))
        .unwrap();
    assert!(v["running"].is_array() && v["recent"].is_array(), "{v}");
    let e = rt
        .block_on(ops::activity(&client, Some(500), None))
        .unwrap_err();
    assert_eq!(e, coded("bad_request", json!({"member": "recent_limit"})));
    let v = rt.block_on(ops::peers(&client)).unwrap();
    assert_eq!(v["peers"], json!([]), "{v}");
    let v = rt.block_on(ops::grants(&client)).unwrap();
    assert_eq!(v["grants"], json!([]), "{v}");

    let v = rt.block_on(ops::pause(&client)).unwrap();
    assert_eq!(v["already_paused"], false, "{v:?}");
    let asked = Arc::default();
    let v = rt
        .block_on(ops::resume(&client, dialog(Answer::Yes, &asked)))
        .unwrap();
    assert_eq!(v["was_paused"], true, "{v:?}");
    assert_eq!(asked.lock().unwrap().len(), 1);
    let v = rt
        .block_on(ops::resume(&client, dialog(Answer::Yes, &asked)))
        .unwrap();
    assert_eq!(v, obj(json!({"was_paused": false})));
    assert_eq!(asked.lock().unwrap().len(), 1);

    // The connector's own refusals, not `bad_request`: the members fit
    // (a task it doesn't have is its `command_failed`).
    let e = rt
        .block_on(ops::stop_task(&client, "no-such-task"))
        .unwrap_err();
    assert_eq!(e, coded("command_failed", json!({})));
    let r = rt.block_on(ops::grant_revoke(&client, PEER, Some("bye")));
    assert!(
        r.as_ref().is_ok() || r.as_ref().is_err_and(|e| e.code != "bad_request"),
        "{r:?}"
    );
    // Not paired: nothing asked.
    let e = rt
        .block_on(ops::unpair(&client, PEER, dialog(Answer::Yes, &asked)))
        .unwrap_err();
    assert_eq!(e, coded("no_peer_named", json!({})));
    assert_eq!(asked.lock().unwrap().len(), 1);
    rt.block_on(daemon.shutdown());
}

/// A running connector without its socket (from before it): the safety
/// ops go through its file queue and it answers them; resume, which needs
/// the fresh status, is refused with the socket's state and asks nothing.
#[test]
fn control_client_f3b_safety_ops_use_the_file_queue_without_a_socket() {
    let rt = rt();
    let (_tmp, data, daemon) = real_connector(&rt, false);
    assert!(!socket::pointer_path(&data).exists());
    let located = data.clone();
    let client = Client::new(Box::new(move || Ok(Some((located.clone(), true)))));
    let v = rt.block_on(ops::pause(&client)).unwrap();
    assert_eq!(v["already_paused"], false, "{v:?}");
    assert!(!v.contains_key("ok"), "{v:?}");
    // The connector's refusal of a task it doesn't have, as the socket
    // would pass it on (no English), once the connector ran it.
    let e = rt
        .block_on(ops::stop_task(&client, "no-such-task"))
        .unwrap_err();
    assert_eq!(e, coded("command_failed", json!({})));
    let wire = batonly_connector::daemon::wire::WireStore::open(
        &data.join("connector").join("wire.sqlite"),
    )
    .unwrap();
    assert_eq!(
        wire.pending_commands().unwrap().len(),
        0,
        "the connector ran both"
    );
    let asked = Arc::default();
    let e = rt
        .block_on(ops::resume(&client, dialog(Answer::Yes, &asked)))
        .unwrap_err();
    assert!(
        ["control_socket_missing", "starting"].contains(&e.code.as_str()),
        "{e:?}"
    );
    // Not paired: the pair file is read instead of `peers.list`; none.
    let e = rt
        .block_on(ops::unpair(&client, PEER, dialog(Answer::Yes, &asked)))
        .unwrap_err();
    assert_eq!(e, coded("no_peer_named", json!({})));
    assert!(asked.lock().unwrap().is_empty());
    rt.block_on(daemon.shutdown());
}

// ---- #407 part 2: "Approve and stop asking" (`ops::approve_and_allow`) ----

use batonly_core::grant::Grant;

/// The live grant of PEER as `grants.list` gives it: agent `a` has
/// `send-email` at `ask` and `summarize` at `auto`, revision 2.
fn live_grant_json() -> Value {
    json!({
        "v": 1, "grant_id": "019a7a3e-4000-7000-8000-000000000001", "revision": 2,
        "status": "active", "provider": OTHER, "requester": PEER,
        "issued_at": "2026-12-01T00:00:00Z", "expires_at": "2099-01-01T00:00:00Z",
        "agents": [{"agent_id": "a", "skills": {"send-email": "ask", "summarize": "auto"},
                    "plain_chat": "auto", "default_skill_policy": "ask",
                    "modes": [1], "default_mode": 1}],
        "caps": {"wall_clock_s": 3600, "turns": 40}, "concurrent_tasks": 3,
        "timeouts": {"approval_s": 7200, "input_s": 3600}, "restart": {"auto_resubmit_max": 1},
        "signatures": [{"protected": "x", "signature": "y"}]
    })
}

/// A task start from PEER waiting for B, naming `skill`.
fn skill_start(task: &str, skill: Option<&str>) -> Value {
    let mut v = approval_json(task);
    v["skill_id"] = json!(skill);
    v
}

/// What the stand-in connector answers for the steps after the reads.
#[derive(Clone)]
struct AllowScript {
    grants: Value,
    issue: Result<Value, &'static str>,
    approve: Option<&'static str>,
}

/// A connector serving the reads, `grant.issue` and `task.approve` as
/// `s` says, with the approval-waiting `items`; and its client, live (so
/// the approval goes over the socket, as the app's own path sends it).
fn allowing(
    rt: &tokio::runtime::Runtime,
    s: AllowScript,
    items: Vec<Value>,
) -> (Fake, Arc<Client>, crate::approvals::Approvals) {
    let preview = json!({"seq": 4, "base_grant_id": "019a7a3e-4000-7000-8000-000000000001",
        "base_revision": 2, "changes": [{"field": "skill_policy", "agent_id": "a",
        "skill_id": "send-email", "from": "ask", "to": "auto"}], "widens": true,
        "restarts_runtime": false, "affected_requesters": [], "running_tasks": 0, "warnings": []});
    let fake = Fake::start(
        WITH_PREVIEW,
        Arc::new(move |req| match req["op"].as_str()? {
            "grants.list" => Some(answer(req, &s.grants)),
            "grant.preview" => Some(answer(req, &preview)),
            "grant.issue" => Some(match &s.issue {
                Ok(v) => answer(req, v),
                Err(code) => refuse(req, code, &json!({})),
            }),
            "task.approve" => s.approve.map(|code| refuse(req, code, &json!({}))),
            _ => None,
        }),
    );
    fake.approvals.lock().unwrap().extend(items);
    let client = fake.client();
    let rec = Arc::new(Rec::default());
    drop(follow_in_background(rt, &client, &rec));
    rt.block_on(until("live", || client.live_dir().is_some()));
    let approvals = crate::approvals::Approvals::with_control(Arc::clone(&client));
    (fake, client, approvals)
}

fn grants_of(grant: &Value) -> Value {
    json!({"seq": 3, "grants": [{"peer": PEER, "grant": grant,
        "agents": [{"agent_id": "a", "holder_state": "active"}]}]})
}

fn ok_script() -> AllowScript {
    AllowScript {
        grants: grants_of(&live_grant_json()),
        issue: Ok(json!({"grant": {"grant_id": "g", "revision": 3}})),
        approve: None,
    }
}

/// The index of the first request for `op`.
fn at(fake: &Fake, op: &str) -> Option<usize> {
    fake.ops().iter().position(|o| o == op)
}

/// The re-issue writes out the live grant with the one skill at `auto`,
/// pinned and tied to its revision; everything else is kept.
#[test]
fn control_client_allow_spec_keeps_the_grant_and_widens_one_skill() {
    let g = Grant::from_value(&live_grant_json()).unwrap();
    let spec = ops::allow_spec(&g, "a", "send-email").unwrap();
    assert_eq!(
        Value::Object(spec.clone()),
        json!({
            "agents": ["a"],
            "skills": {"send-email": "auto", "summarize": "auto"},
            "default_skill_policy": "ask",
            "agent_plain_chat": {"a": "auto"},
            "modes": [1],
            "wall_clock_s": 3600,
            "concurrent_tasks": 3,
            "expires_in_days": null,
            "expires_at": "2099-01-01T00:00:00Z",
            "base_grant_id": "019a7a3e-4000-7000-8000-000000000001",
            "base_revision": 2,
            "wait_s": 3600,
            "turns": 40,
            "auto_resubmit": 1,
            "pinned": true,
            "agent_skills": {"a": {"send-email": "auto", "summarize": "auto"}},
        })
    );
    // The connector's own parser takes it.
    serde_json::from_value::<batonly_connector::daemon::GrantSpec>(Value::Object(spec)).unwrap();
    // Only a skill the agent has at `ask`.
    for (agent, skill, policy) in [("a", "summarize", "auto"), ("b", "send-email", "none")] {
        assert_eq!(
            ops::allow_spec(&g, agent, skill).unwrap_err(),
            coded("skill_not_ask", json!({"policy": policy}))
        );
    }
    // An unlisted skill takes the default (`ask` here): it is listed now.
    let spec = ops::allow_spec(&g, "a", "new-one").unwrap();
    assert_eq!(spec["agent_skills"]["a"]["new-one"], "auto");
    // A default mode the spec can't carry (the connector sets the first mode)
    // is refused, not changed unseen.
    let mut v = live_grant_json();
    v["agents"][0]["modes"] = json!([1, 3]);
    v["agents"][0]["default_mode"] = json!(3);
    let g = Grant::from_value(&v).unwrap();
    assert_eq!(
        ops::allow_spec(&g, "a", "send-email").unwrap_err(),
        coded("grant_modes_differ", json!({}))
    );
    // The same modes with the first as the default are carried over.
    v["agents"][0]["default_mode"] = json!(1);
    let g = Grant::from_value(&v).unwrap();
    assert_eq!(
        ops::allow_spec(&g, "a", "send-email").unwrap()["modes"],
        json!([1, 3])
    );
    // An agent with its own caps can't be carried over.
    let mut v = live_grant_json();
    v["agents"][0]["caps"] = json!({"turns": 5});
    let g = Grant::from_value(&v).unwrap();
    assert_eq!(
        ops::allow_spec(&g, "a", "send-email").unwrap_err(),
        coded("grant_agent_caps", json!({"agent_id": "a"}))
    );
}

/// On the yes: one dialog from the fresh reads, `grant.issue` with
/// `confirmed: true` and the re-issue, then (only then) the approval with
/// the view the dialog described.
#[test]
fn control_client_approve_and_allow_issues_the_grant_then_approves() {
    let rt = rt();
    let (fake, client, approvals) = allowing(
        &rt,
        ok_script(),
        vec![skill_start("t1", Some("send-email"))],
    );
    let asked = Arc::default();
    let view = "0".repeat(64);
    let out = rt
        .block_on(ops::approve_and_allow(
            &approvals,
            &client,
            "t1",
            Some(&view),
            false,
            dialog(Answer::Yes, &asked),
        ))
        .unwrap();
    assert_eq!(
        serde_json::to_value(&out).unwrap(),
        json!({"grant": {"grant": {"grant_id": "g", "revision": 3}},
            "task_state": "TASK_STATE_WORKING"})
    );
    let g = Grant::from_value(&live_grant_json()).unwrap();
    let spec = Value::Object(ops::allow_spec(&g, "a", "send-email").unwrap());
    assert_eq!(
        fake.sent("grant.preview"),
        [json!({"peer": PEER, "spec": spec})]
    );
    assert_eq!(
        fake.sent("grant.issue"),
        [json!({"peer": PEER, "spec": spec, "confirmed": true})]
    );
    assert_eq!(
        fake.sent("task.approve"),
        [json!({"task": "t1", "view": view, "confirmed": true})]
    );
    assert!(at(&fake, "grant.issue") < at(&fake, "task.approve"));
    let asked = asked.lock().unwrap();
    assert_eq!(asked.len(), 1);
    let q = &asked[0];
    assert_eq!(q.target, "approve_allow:t1");
    assert_eq!(q.title, "Approve and stop asking?");
    assert_eq!(q.yes, "Approve and stop asking");
    for part in [
        "A phone or computer passed you a card",
        "The \"send-email\" cards of a phone or computer will now go to your agent without asking you. You can change this on its page.",
        "They will be able to do more than they can now.",
    ] {
        assert!(q.message.contains(part), "{part}: {}", q.message);
    }
    assert!(!q.message.contains("skill_policy") && !q.message.contains('→'));
    assert!(!q.message.contains(PEER), "{}", q.message);
    drop(asked);
    confirmed_only_on(&fake, &["grant.issue", "task.approve"]);
    assert_eq!(fake.file_queue(), Vec::<Value>::new());
}

/// A grant refused at the issue (changed since: `superseded`,
/// `stale_revision`) approves nothing: the task still waits.
#[test]
fn control_client_approve_and_allow_a_refused_grant_approves_nothing() {
    let rt = rt();
    for code in ["superseded", "stale_revision"] {
        let (fake, client, approvals) = allowing(
            &rt,
            AllowScript {
                issue: Err(code),
                ..ok_script()
            },
            vec![skill_start("t1", Some("send-email"))],
        );
        let asked = Arc::default();
        let e = rt
            .block_on(ops::approve_and_allow(
                &approvals,
                &client,
                "t1",
                Some(&"0".repeat(64)),
                false,
                dialog(Answer::Yes, &asked),
            ))
            .unwrap_err();
        assert_eq!(e, coded(code, json!({})));
        assert_eq!(fake.sent("grant.issue").len(), 1);
        assert!(
            !fake.ops().iter().any(|op| op.starts_with("task.")),
            "{code}"
        );
        let (_, _, items) = rt.block_on(client.approvals()).unwrap();
        assert_eq!(items.len(), 1, "the task still waits");
        assert_eq!(fake.file_queue(), Vec::<Value>::new());
    }
}

/// Any answer but yes sends nothing; `confirmed` only on the yes.
#[test]
fn control_client_approve_and_allow_sends_nothing_without_a_yes() {
    let rt = rt();
    let (fake, client, approvals) = allowing(
        &rt,
        ok_script(),
        vec![skill_start("t1", Some("send-email"))],
    );
    let asked = Arc::default();
    for (a, code) in [
        (Answer::No, "not_confirmed"),
        (Answer::TooFast, "confirm_too_fast"),
        (Answer::Busy, "dialog_open"),
        (Answer::TooSoon, "confirm_wait"),
        (Answer::TimedOut, "confirm_timed_out"),
    ] {
        let e = rt
            .block_on(ops::approve_and_allow(
                &approvals,
                &client,
                "t1",
                Some(&"0".repeat(64)),
                false,
                dialog(a, &asked),
            ))
            .unwrap_err();
        assert_eq!(e, coded(code, json!({})));
    }
    assert_eq!(asked.lock().unwrap().len(), 5);
    assert_eq!(fake.sent("grant.issue"), Vec::<Value>::new());
    assert!(!fake.ops().iter().any(|op| op.starts_with("task.")));
    confirmed_only_on(&fake, &[]);
    assert_eq!(fake.file_queue(), Vec::<Value>::new());
}

/// Not a task start, no skill, a skill not at `ask`, no live grant or an
/// unreadable one, the view not the one listed: refused with nothing
/// previewed, asked or sent.
#[test]
fn control_client_approve_and_allow_refuses_what_it_cannot_do() {
    let rt = rt();
    let mut answer_kind = skill_start("t2", Some("send-email"));
    answer_kind["kind"] = json!("answer");
    let mut unseen = skill_start("t5", Some("send-email"));
    unseen["unseen"] = json!([{"part": 0, "reason": "binary"}]);
    let items = vec![
        skill_start("t1", None),
        answer_kind,
        skill_start("t3", Some("summarize")),
        skill_start("t4", Some("send-email")),
        unseen,
    ];
    let view = "0".repeat(64);
    let asked = Arc::default();
    let run = |s: AllowScript, task: &str, page: Option<&str>| {
        let (fake, client, approvals) = allowing(&rt, s, items.clone());
        let e = rt
            .block_on(ops::approve_and_allow(
                &approvals,
                &client,
                task,
                page,
                false,
                dialog(Answer::Yes, &asked),
            ))
            .unwrap_err();
        assert!(fake.sent("grant.preview").is_empty(), "{e:?}");
        assert!(fake.sent("grant.issue").is_empty(), "{e:?}");
        assert!(!fake.ops().iter().any(|op| op.starts_with("task.")));
        e
    };
    assert_eq!(
        run(ok_script(), "t1", Some(&view)),
        coded("no_skill", json!({}))
    );
    assert_eq!(
        run(ok_script(), "t2", Some(&view)),
        coded("not_a_skill_start", json!({"kind": "answer"}))
    );
    assert_eq!(
        run(ok_script(), "t3", Some(&view)),
        coded("skill_not_ask", json!({"policy": "auto"}))
    );
    assert_eq!(
        run(ok_script(), "t5", Some(&view)),
        coded("unseen_not_acknowledged", json!({}))
    );
    assert_eq!(
        run(ok_script(), "t9", Some(&view)),
        coded("unknown_task", json!({}))
    );
    assert_eq!(
        run(ok_script(), "t4", Some(&"1".repeat(64))),
        coded("view_changed", json!({}))
    );
    assert_eq!(
        run(ok_script(), "t4", None),
        coded("view_required", json!({}))
    );
    let none = AllowScript {
        grants: json!({"seq": 3, "grants": []}),
        ..ok_script()
    };
    assert_eq!(run(none, "t4", Some(&view)), coded("no_grant", json!({})));
    let unreadable = AllowScript {
        grants: json!({"seq": 3, "grants": [{"peer": PEER, "grant": null,
            "unreadable_grant": "019a7a3e-4000-7000-8000-000000000001"}]}),
        ..ok_script()
    };
    assert_eq!(
        run(unreadable, "t4", Some(&view)),
        coded("grant_unreadable", json!({}))
    );
    let mut revoked = live_grant_json();
    revoked["status"] = json!("revoked");
    let revoked = AllowScript {
        grants: grants_of(&revoked),
        ..ok_script()
    };
    assert_eq!(
        run(revoked, "t4", Some(&view)),
        coded("no_grant", json!({}))
    );
    let revoking = AllowScript {
        grants: json!({"seq": 3, "grants": [{"peer": PEER, "grant": live_grant_json(),
            "agents": [{"agent_id": "a", "holder_state": "revoking"}]}]}),
        ..ok_script()
    };
    assert_eq!(
        run(revoking, "t4", Some(&view)),
        coded("revocation_in_progress", json!({}))
    );
    assert!(asked.lock().unwrap().is_empty(), "asked");
}

/// The grant went through and the approval was then refused (the task
/// changed meanwhile): the answer carries both, and the task still waits.
#[test]
fn control_client_approve_and_allow_reports_an_approval_refused_after_the_grant() {
    let rt = rt();
    let (fake, client, approvals) = allowing(
        &rt,
        AllowScript {
            approve: Some("view_changed"),
            ..ok_script()
        },
        vec![skill_start("t1", Some("send-email"))],
    );
    let asked = Arc::default();
    let out = rt
        .block_on(ops::approve_and_allow(
            &approvals,
            &client,
            "t1",
            Some(&"0".repeat(64)),
            false,
            dialog(Answer::Yes, &asked),
        ))
        .unwrap();
    assert_eq!(
        serde_json::to_value(&out).unwrap(),
        json!({"grant": {"grant": {"grant_id": "g", "revision": 3}},
            "approval_error": {"code": "view_changed", "params": {}}})
    );
    assert_eq!(fake.sent("grant.issue").len(), 1);
    assert_eq!(fake.sent("task.approve").len(), 1);
}

/// B-02: the question shows every change, however many, with each new value
/// whole.
#[test]
fn control_client_config_update_question_shows_every_change() {
    let rt = rt();
    let long = format!("vendor/{}", "m".repeat(100));
    let mut changes: Vec<Value> = (0..22)
        .map(|n| json!({"key": format!("instances.k{n}"), "from": n, "to": n + 1000}))
        .collect();
    changes.push(json!({"key": "runtime.model.model", "from": "a", "to": long}));
    let fake = configuring(
        json!({"seq": 1, "preview_id": "p", "changes": changes, "restart_needed": true, "live": []}),
        json!({"backup_id": "b", "restart_needed": true, "live": []}),
    );
    let client = fake.client();
    let asked = Arc::default();
    rt.block_on(ops::config_update(
        &client,
        json!({"mode3": {}}),
        dialog(Answer::No, &asked),
    ))
    .unwrap_err();
    let q = asked.lock().unwrap()[0].clone();
    // C48: only what kind of change it is, never the names or the values.
    assert!(
        q.message
            .starts_with("This changes how Batonly shares from this computer."),
        "{}",
        q.message
    );
    assert!(!q.message.contains("instances.k") && !q.message.contains('→'));
}

/// B-02: a new value the question could not show whole and unaltered is
/// refused before anything is asked or sent.
#[test]
fn control_client_config_update_refuses_a_value_it_cannot_show_whole() {
    let rt = rt();
    for to in [
        json!("m".repeat(121)),
        json!("model\u{200b}x"),
        json!("two  spaces"),
        json!("line\nbreak"),
        json!({"set": true}),
    ] {
        let fake = configuring(
            json!({"seq": 1, "preview_id": "p", "restart_needed": true, "live": [],
                "changes": [{"key": "mode2.model", "from": "a", "to": to}]}),
            json!({}),
        );
        let client = fake.client();
        let asked = Arc::default();
        let e = rt
            .block_on(ops::config_update(
                &client,
                json!({"mode2": {}}),
                dialog(Answer::Yes, &asked),
            ))
            .unwrap_err();
        assert_eq!(
            e,
            coded(
                "config_invalid",
                json!({"key": "mode2.model", "problem": "not_shown_whole"})
            ),
            "{to}"
        );
        assert!(asked.lock().unwrap().is_empty(), "{to}");
        assert!(fake.sent("config.update").is_empty(), "{to}");
    }
}

#[path = "tests_reverify.rs"]
mod reverify;
