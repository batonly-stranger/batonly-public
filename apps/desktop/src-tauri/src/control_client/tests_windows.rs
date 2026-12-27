//! The client's Windows path over a real pipe (#387 PR E2c). Windows only:
//! compiled and run on the Windows CI leg, never built on the machine that
//! wrote them (the app does not cross-build), so written to be correct by
//! reading.
//!
//! The stand-in connector serves a real pipe made by the connector's own
//! pipe code (`batonly_winpipe::OwnerOnlyPipe`: the owner-only descriptor,
//! the first instance) and checks each client's user as the connector does
//! (`client_user`, before it reads a byte). The client is the app's: its
//! pointer file read, `connect` (the server process's user, then `hello`)
//! and its calls.
//!
//! Not tested here: a pipe served by another user's process, which one
//! machine with one test user can't make. That refusal is the decision
//! `server_verdict` (tested on every platform in `tests_any`) on what
//! `server_user` reads, and is shown below with a stand-in check that
//! names another user. Every test is named `control_client_*`; none
//! signals a process.

use std::sync::atomic::{AtomicUsize, Ordering};

use batonly_winpipe::{OwnerOnlyPipe, UserSid, client_user, current_user};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::windows::named_pipe::NamedPipeServer;

use super::*;

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

/// A data folder with its `connector` folder, the pipe name the client
/// derives for it, and the pointer file naming that pipe.
fn data_folder() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let data = std::path::absolute(dir.path()).unwrap();
    std::fs::create_dir(data.join("connector")).unwrap();
    let me = socket::current_user().unwrap();
    let name = socket::expected_endpoint(&data, &me, &|_| None).unwrap();
    std::fs::write(
        socket::pointer_path(&data),
        json!({"path": name.to_str().unwrap(), "boot": "b1"}).to_string(),
    )
    .unwrap();
    (dir, data, name)
}

/// The connector's folder, found and running.
fn locate(data: PathBuf) -> Box<Locate> {
    Box::new(move || Ok(Some((data.clone(), true))))
}

/// What the stand-in counted.
#[derive(Default)]
struct Counts {
    /// Clients whose user was this user, served.
    served: AtomicUsize,
    /// Clients whose user could not be read or was another: closed.
    refused: AtomicUsize,
    /// Request lines read.
    lines: AtomicUsize,
    /// Served connections that ended.
    ended: AtomicUsize,
}

/// Start the stand-in connector on the pipe `name` (within the runtime).
/// The first instance is made before this returns, so a client finds it.
fn serve_pipe(name: &Path) -> Arc<Counts> {
    let (pipe, first) = OwnerOnlyPipe::create_first(name.to_str().unwrap()).unwrap();
    let counts = Arc::new(Counts::default());
    let c = Arc::clone(&counts);
    tokio::spawn(async move {
        let me = current_user().unwrap();
        let mut waiting = first;
        loop {
            let connected = waiting.connect().await;
            // The next instance first, as the connector does.
            let next = pipe.create(false).unwrap();
            let server = std::mem::replace(&mut waiting, next);
            if connected.is_err() {
                continue;
            }
            // Before a byte is read: the client process's user.
            if client_user(&server).ok() != Some(me) {
                c.refused.fetch_add(1, Ordering::SeqCst);
                continue;
            }
            c.served.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(serve_one(server, Arc::clone(&c)));
        }
    });
    counts
}

/// Answer `hello` and `status.get`, refuse any other op; count the lines.
async fn serve_one(server: NamedPipeServer, c: Arc<Counts>) {
    let (r, mut w) = tokio::io::split(server);
    let mut lines = BufReader::new(r).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        c.lines.fetch_add(1, Ordering::SeqCst);
        let Ok(Value::Object(req)) = serde_json::from_str::<Value>(&line) else {
            break;
        };
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let answer = match req.get("op").and_then(Value::as_str) {
            Some("hello") => json!({"id": id, "ok": true, "result": {
                "version": 1,
                "features": ["queue", "events", "status", "sharer"],
                "boot": "b1",
            }}),
            Some("status.get") => json!({"id": id, "ok": true, "result": {
                "connector": {"running": true},
                "seq": 11,
            }}),
            _ => json!({"id": id, "ok": false, "code": "unknown_op", "params": {},
                "error": "no such op", "reason": "unknown_op"}),
        };
        let mut out = answer.to_string();
        out.push('\n');
        if w.write_all(out.as_bytes()).await.is_err() {
            break;
        }
    }
    c.ended.fetch_add(1, Ordering::SeqCst);
}

/// Wait (at most 5 s) until `done` holds.
async fn until(done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !done() {
        assert!(Instant::now() < deadline, "timed out");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The app's client finds the pipe through the pointer file, checks the
/// server process is this user, says `hello`, and reads `status.get`,
/// twice on the one call connection.
#[test]
fn control_client_windows_status_over_a_real_pipe() {
    let (_dir, data, name) = data_folder();
    rt().block_on(async {
        let counts = serve_pipe(&name);
        let client = Client::new(locate(data.clone()));
        for _ in 0..2 {
            let status = client.status().await.unwrap();
            assert_eq!(status["connector"]["running"], true, "{status}");
        }
        assert_eq!(counts.served.load(Ordering::SeqCst), 1);
        assert_eq!(counts.refused.load(Ordering::SeqCst), 0);
        // `hello` and two `status.get`.
        assert_eq!(counts.lines.load(Ordering::SeqCst), 3);
    });
}

/// `connect` itself: the server process's user is read through the pipe
/// (`Stream::server_user`, `GetNamedPipeServerProcessId`) and is this
/// user; `hello` tells the features and the boot.
#[test]
fn control_client_windows_connect_checks_the_server_and_says_hello() {
    let (_dir, _data, name) = data_folder();
    rt().block_on(async {
        let _counts = serve_pipe(&name);
        let me = socket::current_user().unwrap();
        let s = Stream::connect(&name, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(s.server_user().unwrap(), me);
        drop(s);
        let conn = connect(&name, me, &Stream::server_user).await.unwrap();
        assert!(conn.serves("status") && conn.serves("sharer"));
        assert_eq!(conn.hello.boot, "b1");
    });
}

/// When the check of the server says another user, or can't say, the
/// client sends nothing and closes: `server_not_same_user`, or
/// `connect_failed`. (The check is a stand-in here: a pipe served by
/// another user can't be made on one machine.)
#[test]
fn control_client_windows_nothing_is_sent_to_a_server_that_fails_the_check() {
    let (_dir, _data, name) = data_folder();
    rt().block_on(async {
        let counts = serve_pipe(&name);
        let me = socket::current_user().unwrap();
        let other =
            UserSid::from_bytes(&[1, 2, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 9, 9, 9, 9]).unwrap();
        assert_ne!(other, me);
        let another = move |_: &Stream| -> io::Result<socket::User> { Ok(other) };
        let Err(Unreached::Unreachable(e)) = connect(&name, me, &another).await else {
            panic!("connected to another user's server");
        };
        assert_eq!(e.code, code::SERVER_NOT_SAME_USER);
        let unread =
            |_: &Stream| -> io::Result<socket::User> { Err(io::Error::from_raw_os_error(5)) };
        assert!(matches!(
            connect(&name, me, &unread).await,
            Err(Unreached::ConnectFailed)
        ));
        // Both connections were served (they are this user's) and ended
        // without a line.
        until(|| counts.ended.load(Ordering::SeqCst) == 2).await;
        assert_eq!(counts.served.load(Ordering::SeqCst), 2);
        assert_eq!(counts.lines.load(Ordering::SeqCst), 0);
    });
}
