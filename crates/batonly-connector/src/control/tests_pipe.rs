//! The Windows pipe's tests (#387 PR E2c). The decisions are plain Rust
//! and run on every platform: the pipe's name from the data folder (the
//! same `<h>` as the Unix fallback), the mapping of a refused first
//! instance to `control_path_unsafe` with `pipe_taken`, and the same-user
//! verdict both transports share. The round trips over a real pipe are
//! Windows only (`windows` below). Nothing here signals a process.

use std::path::Path;

use serde_json::json;

use super::path::{self, NoSocket, PIPE_PREFIX, Problem};
use super::server::peer_verdict;

/// A data folder's absolute path as this platform writes one.
fn abs_data_dir() -> &'static Path {
    if cfg!(windows) {
        Path::new(r"C:\Users\sam\AppData\Roaming\batonly")
    } else {
        Path::new("/srv/batonly-data")
    }
}

/// The name is the prefix and the first 16 hex digits of the SHA-256 of
/// the folder's absolute path, as text (a known answer, computed apart).
#[test]
fn the_pipe_name_is_the_prefix_and_the_folder_hash() {
    let name = path::pipe_name(abs_data_dir()).unwrap();
    let want = if cfg!(windows) {
        "090a7f0d0b207d72"
    } else {
        "0ab866e1dc3de08b"
    };
    assert_eq!(name, format!(r"\\.\pipe\batonly-connector-{want}"));
    assert!(name.starts_with(PIPE_PREFIX));
    assert_eq!(
        name,
        format!("{PIPE_PREFIX}{}", path::data_dir_hash(abs_data_dir()))
    );
    // A relative folder is made absolute first: the same folder, the same
    // name.
    let cwd = std::env::current_dir().unwrap();
    assert_eq!(
        path::pipe_name(Path::new("rel-data")).unwrap(),
        path::pipe_name(&cwd.join("rel-data")).unwrap()
    );
    // Another folder, another name.
    assert_ne!(
        path::pipe_name(&abs_data_dir().join("other")).unwrap(),
        name
    );
}

/// The pipe's `<h>` is the Unix fallback folder's (`batonly-<h>`): one
/// rule for both.
#[cfg(unix)]
#[test]
fn the_pipe_and_the_unix_fallback_share_the_hash() {
    let base = tempfile::Builder::new()
        .prefix(".bcp")
        .tempdir_in(std::env::var_os("HOME").map_or_else(
            || std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")),
            std::path::PathBuf::from,
        ))
        .unwrap();
    std::fs::set_permissions(
        base.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    // A data folder long enough that the socket falls back.
    let data = Path::new("/srv").join("d".repeat(120));
    let uid = rustix::process::geteuid().as_raw();
    let base_text = base.path().as_os_str().to_owned();
    let env = move |_: &str| Some(base_text.clone());
    let (_, folder) = path::socket_path(&data, uid, &env).unwrap();
    let folder = folder.expect("the fallback");
    let h = folder
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .strip_prefix("batonly-")
        .unwrap()
        .to_owned();
    assert_eq!(h.len(), 16);
    assert_eq!(path::pipe_name(&data).unwrap(), format!("{PIPE_PREFIX}{h}"));
}

/// A data folder whose path is not UTF-8 has no pipe, as it has no socket:
/// `control_path_unavailable` with `path_not_utf8`.
#[cfg(unix)]
#[test]
fn a_folder_that_is_not_utf8_has_no_pipe() {
    use std::os::unix::ffi::OsStrExt as _;
    let p = Path::new(std::ffi::OsStr::from_bytes(b"/srv/\xff"));
    let why = path::pipe_name(p).unwrap_err();
    assert!(matches!(why, NoSocket::NotUtf8), "{why:?}");
    assert_eq!(
        why.pointer(),
        json!({"code": "control_path_unavailable", "params": {"problem": "path_not_utf8"}})
    );
}

/// A first instance refused because the name is taken (access denied:
/// what `FILE_FLAG_FIRST_PIPE_INSTANCE` gives) is `control_path_unsafe`
/// with `pipe_taken` and the pipe's name; any other failure, busy (231)
/// included, is `control_path_unavailable`.
#[test]
fn a_taken_pipe_is_unsafe_and_any_other_failure_unavailable() {
    let name = r"\\.\pipe\batonly-connector-0123456789abcdef";
    let why = path::pipe_refused(name, std::io::Error::from_raw_os_error(5));
    assert!(
        matches!(
            why,
            NoSocket::Unsafe {
                problem: Problem::PipeTaken,
                ..
            }
        ),
        "{why:?}"
    );
    assert_eq!(
        why.pointer(),
        json!({"code": "control_path_unsafe", "params": {"path": name, "problem": "pipe_taken"}})
    );
    for other in [
        std::io::Error::from_raw_os_error(2),
        std::io::Error::from_raw_os_error(8),
        std::io::Error::from_raw_os_error(231),
        std::io::Error::other("no raw code"),
    ] {
        let why = path::pipe_refused(name, other);
        assert!(matches!(why, NoSocket::Io(_)), "{why:?}");
        assert_eq!(
            why.pointer(),
            json!({"code": "control_path_unavailable", "params": {}})
        );
    }
}

/// The same-user verdict both transports use: only an answer equal to the
/// connector's own user passes; another user, or no answer, is refused
/// with words for the log (a uid on Unix; never a SID's text on Windows).
#[test]
fn only_the_connectors_own_user_passes() {
    let other = |u: &u32| format!("from uid {u}");
    assert_eq!(peer_verdict(&501, &Ok(501), other), Ok(()));
    assert_eq!(
        peer_verdict(&501, &Ok(0), other),
        Err("from uid 0".to_owned())
    );
    let unread = peer_verdict(&501, &Err(std::io::Error::other("gone")), other).unwrap_err();
    assert!(
        unread.starts_with("whose user could not be read"),
        "{unread}"
    );
}

/// The same decision over SIDs, as the pipe makes it (`batonly-winpipe` is
/// the connector's dependency on Windows only; its own tests cover the SID
/// comparison on every platform).
#[cfg(windows)]
#[test]
fn only_the_connectors_own_sid_passes() {
    let sid = |rid: u8| {
        batonly_winpipe::UserSid::from_bytes(&[1, 2, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, rid, 3, 0, 0])
            .unwrap()
    };
    let words = |_: &batonly_winpipe::UserSid| "from another Windows user".to_owned();
    assert_eq!(peer_verdict(&sid(1), &Ok(sid(1)), words), Ok(()));
    assert_eq!(
        peer_verdict(&sid(1), &Ok(sid(2)), words),
        Err("from another Windows user".to_owned())
    );
    // A client process the connector may not open (access denied: an
    // elevated client, a protected process) is refused, never trusted.
    assert!(
        peer_verdict(&sid(1), &Err(std::io::Error::from_raw_os_error(5)), words)
            .unwrap_err()
            .starts_with("whose user could not be read"),
        "a client process that can't be opened is a refusal"
    );
}

/// Windows only: real round trips over the connector's pipe. Written to
/// be correct by reading; they run on the Windows CI leg.
#[cfg(windows)]
mod windows {
    use std::sync::Arc;
    use std::time::Duration;

    use batonly_relay_client::device_dir;
    use serde_json::{Value, json};
    use tokio::sync::Notify;

    use super::super::path;
    use super::super::server::{Backend, CommandStatus, HelloInfo, Limits};
    use crate::control_client::{self as client, Stream};
    use crate::daemon::DaemonLock;
    use crate::daemon::events::EventLog;

    /// A backend that answers `hello` and nothing else.
    struct Hello {
        done: Notify,
        events: EventLog,
    }

    impl Backend for Hello {
        fn hello(&self) -> HelloInfo {
            HelloInfo {
                connector_version: "0.0.0-test".into(),
                boot: "boot-1".into(),
                started_at: "2026-12-02T00:00:00Z".into(),
                restart_needed: false,
            }
        }
        fn status(&self) -> Result<Value, Value> {
            Ok(json!({"connector": {"running": true}}))
        }
        fn paused(&self) -> Result<bool, Value> {
            Ok(false)
        }
        fn sharing_after(&self, _: i64) -> Result<bool, Value> {
            Ok(false)
        }
        fn approvals(&self) -> Result<Vec<Value>, Value> {
            Ok(Vec::new())
        }
        fn activity(&self, _: crate::daemon::activity::ActivityQuery) -> Result<Value, Value> {
            Ok(json!({}))
        }
        fn peers(&self) -> Result<Value, Value> {
            Ok(json!({"peers": []}))
        }
        fn grants(&self) -> Result<Value, Value> {
            Ok(json!({"grants": []}))
        }
        fn config_get(&self) -> Result<Value, Value> {
            Ok(json!({}))
        }
        fn config_diff(&self, _: &Value) -> Result<Value, Value> {
            Ok(json!({}))
        }
        fn command_status(&self, _: i64) -> Result<CommandStatus, Value> {
            Ok(CommandStatus::Unknown)
        }
        fn enqueue(&self, _: &Value) -> Result<i64, Value> {
            Err(json!({}))
        }
        fn result(&self, _: i64) -> Result<Option<Value>, Value> {
            Ok(None)
        }
        fn started(&self, _: i64) -> bool {
            false
        }
        fn wake(&self) {}
        fn done(&self) -> &Notify {
            &self.done
        }
        fn events(&self) -> &EventLog {
            &self.events
        }
    }

    fn data_dir() -> (tempfile::TempDir, DaemonLock) {
        let d = tempfile::tempdir().unwrap();
        device_dir::private_dir(d.path()).unwrap();
        device_dir::private_dir(&crate::daemon::connector_dir(d.path())).unwrap();
        let lock = DaemonLock::take(d.path()).unwrap().unwrap();
        (d, lock)
    }

    fn backend() -> Arc<dyn Backend> {
        Arc::new(Hello {
            done: Notify::new(),
            events: EventLog::with_boot("boot-1"),
        })
    }

    fn pointer(dir: &std::path::Path) -> Value {
        serde_json::from_slice(&std::fs::read(path::pointer_path(dir)).unwrap()).unwrap()
    }

    /// The connector serves its pipe at the name the client derives; the
    /// pointer file names it; the client finds the server is this user,
    /// and `hello` is answered; a clean stop removes the pointer and the
    /// pipe.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_pipe_serves_hello_to_this_user() {
        let (dir, lock) = data_dir();
        let running = super::super::start(&lock, backend(), Limits::default()).expect("a pipe");
        let me = client::current_user().unwrap();
        let name = client::expected_endpoint(dir.path(), &me, &|_| None).unwrap();
        assert_eq!(
            pointer(dir.path()),
            json!({"path": name.to_str().unwrap(), "boot": "boot-1"})
        );
        assert_eq!(client::check_endpoint(&name, &me), Ok(()));
        let mut s = Stream::connect(&name, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(s.server_user().unwrap(), me);
        s.send(&json!({"id": "h", "op": "hello", "params": {"versions": [1]}}))
            .await
            .unwrap();
        let v = s.recv(Some(Duration::from_secs(5))).await.unwrap();
        assert_eq!(v["id"], "h");
        assert_eq!(v["ok"], true, "{v:?}");
        assert_eq!(v["result"]["version"], 1);
        // A second client at once: the next instance was waiting.
        let mut s2 = Stream::connect(&name, Duration::from_secs(5))
            .await
            .unwrap();
        s2.send(&json!({"id": "h2", "op": "hello", "params": {"versions": [1]}}))
            .await
            .unwrap();
        assert_eq!(
            s2.recv(Some(Duration::from_secs(5))).await.unwrap()["ok"],
            true
        );
        drop((s, s2));
        running.shutdown().await;
        assert!(!path::pointer_path(dir.path()).exists());
        // Gone with its last instance (the connections' tasks end on their
        // own once the clients left; allow them a moment).
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            match batonly_winpipe::open_client(name.to_str().unwrap()) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                other => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "the pipe is still there: {other:?}"
                    );
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    /// The client's user is read from its process (by pid, through the
    /// pipe's handle), never from what it sends: a client that connects and
    /// stays silent is judged and served like any other, and does not hold
    /// up the next client, whose `hello` is answered at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_silent_client_does_not_hold_up_the_next() {
        let (dir, lock) = data_dir();
        let running = super::super::start(&lock, backend(), Limits::default()).expect("a pipe");
        let me = client::current_user().unwrap();
        let name = client::expected_endpoint(dir.path(), &me, &|_| None).unwrap();
        let silent = batonly_winpipe::open_client(name.to_str().unwrap()).unwrap();
        let mut s = Stream::connect(&name, Duration::from_secs(5))
            .await
            .unwrap();
        s.send(&json!({"id": "h", "op": "hello", "params": {"versions": [1]}}))
            .await
            .unwrap();
        let v = s.recv(Some(Duration::from_secs(5))).await.unwrap();
        assert_eq!(v["ok"], true, "{v:?}");
        drop((silent, s));
        running.shutdown().await;
    }

    /// A pipe of the connector's name that another process made first is
    /// refused, never joined: no pipe, and the pointer file says
    /// `control_path_unsafe` with `pipe_taken`.
    #[tokio::test]
    async fn a_pipe_made_first_by_another_is_refused() {
        let (dir, lock) = data_dir();
        let name = path::pipe_name(dir.path()).unwrap();
        // Made first, with the default descriptor (as another process
        // would).
        let _theirs = tokio::net::windows::named_pipe::ServerOptions::new()
            .first_pipe_instance(true)
            .create(&name)
            .unwrap();
        assert!(super::super::start(&lock, backend(), Limits::default()).is_none());
        assert_eq!(
            pointer(dir.path()),
            json!({"code": "control_path_unsafe", "params": {"path": name, "problem": "pipe_taken"}})
        );
    }
}
