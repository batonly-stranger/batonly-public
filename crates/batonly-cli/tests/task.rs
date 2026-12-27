//! The whole flow through the `batonly` binary, on one machine: pair two
//! data directories, run B's connector with the stand-in runtime, grant A,
//! send a task from A and get its result.

#![allow(clippy::similar_names)]

#[cfg(unix)]
mod tty;

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use batonly_core::crypto::DeviceKey;
use batonly_core::pairing::{Confirmation, PairingPayload};
use batonly_core::types::Timestamp;
use batonly_relay::config::Config;
use batonly_relay::mailbox::MemoryMailbox;
use batonly_relay_client::client::{Client, Options as ClientOptions};
use batonly_relay_client::clock::SystemClock;
use batonly_relay_client::device_dir::{DataDir, StoredPeer};
use batonly_relay_client::pairing::{self, Decision, Device, Inviter, Paired, PairingUi};
use serde_json::{Value, json};

/// Matches at once and saves the pair to the data directory.
struct SaveUi(DataDir);

impl PairingUi for SaveUi {
    fn confirm(&self, _c: Confirmation) -> impl Future<Output = Decision> + Send {
        std::future::ready(Decision::Match)
    }

    fn persist(&self, paired: &Paired) -> Result<(), String> {
        self.0
            .save_peer(&StoredPeer::from_paired(paired))
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

/// Pair the device in `b_dir` ("B", inviter) with the one in `a_dir`
/// ("A", joiner) through the relay at `url`.
async fn pair(url: &str, b_dir: &Path, a_dir: &Path) {
    let (b_dd, a_dd) = (DataDir::new(b_dir), DataDir::new(a_dir));
    let (b_id, _) = b_dd.identity(Timestamp::now()).unwrap();
    let (a_id, _) = a_dd.identity(Timestamp::now()).unwrap();
    let opts = pairing::Options::default();
    let connect = |k: &DeviceKey| {
        let k = DeviceKey::from_seed(&k.seed());
        async move {
            Client::connect(url, k.signing_key(), &ClientOptions::default())
                .await
                .unwrap()
                .0
        }
    };
    let (mut bc, mut ac) = (connect(&b_id.device).await, connect(&a_id.device).await);
    let b_dev = Device {
        identity: &b_id,
        name: Some("B"),
        features: &[],
    };
    let a_dev = Device {
        identity: &a_id,
        name: Some("A"),
        features: &[],
    };
    let inviter = Inviter::open(&mut bc, b_dev, url, &opts).await.unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    let (b_ui, a_ui) = (SaveUi(b_dd), SaveUi(a_dd));
    let (bp, ap) = tokio::join!(
        inviter.run(&mut bc, b_dev, &b_ui, &opts),
        pairing::join(payload, &mut ac, a_dev, &a_ui, &opts),
    );
    bp.unwrap();
    ap.unwrap();
    bc.close().await;
    ac.close().await;
}

fn batonly(dir: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_batonly"));
    // Never the login keychain or another OS key store (#285).
    c.env("BATONLY_KEY_STORE", "file");
    c.env("BATONLY_DATA_DIR", dir)
        .env("BATONLY_RESULTS_DIR", dir.join("results"))
        // B's connector runs the fake runtime (#287).
        .env("BATONLY_ALLOW_FAKE_RUNTIME", "1")
        // Never the developer's OpenRouter key or URL.
        .env_remove("BATONLY_OPENROUTER_MGMT_KEY_FILE")
        .env_remove("BATONLY_OPENROUTER_URL")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    c
}

fn wait(mut child: Child, limit: Duration) -> (Option<i32>, String, String) {
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > limit {
            let _ = child.kill();
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let out = child.wait_with_output().unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn run(dir: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    wait(
        batonly(dir).args(args).spawn().unwrap(),
        Duration::from_secs(60),
    )
}

/// Audit CN-06: `grant audit --raw` with standard output on a terminal is
/// refused, prints nothing there, and says where to send it instead.
#[cfg(unix)]
fn raw_to_a_terminal_is_refused(dir: &Path) {
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let name = ptsname(&master, Vec::new()).unwrap();
    let terminal = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(name.to_str().unwrap())
        .unwrap();
    let mut c = batonly(dir);
    c.args(["grant", "audit", "A", "--raw"])
        .stdout(Stdio::from(terminal));
    let child = c.spawn().unwrap();
    // The parent's copy of the terminal goes with `c`.
    drop(c);
    let (code, _, err) = wait(child, Duration::from_secs(60));
    assert_eq!(code, Some(2), "{err}");
    assert!(err.contains("not to the terminal"), "{err}");
    // Nothing reached the terminal.
    let mut screen = std::fs::File::from(master);
    rustix::fs::fcntl_setfl(&screen, rustix::fs::OFlags::NONBLOCK).unwrap();
    let mut buf = [0u8; 256];
    let n = std::io::Read::read(&mut screen, &mut buf).unwrap_or(0);
    assert_eq!(n, 0, "{:?}", String::from_utf8_lossy(&buf[..n]));
}

/// A results folder that can't be used for saving (other users can write
/// to it) is still read: `tasks`, `show` and `task list` work, a command
/// that would save a result stops with the reason, and the folder, which
/// the user chose, is left as it is.
#[cfg(unix)]
#[test]
fn a_refused_results_folder_stops_saving_not_listing() {
    use batonly_client::backend::AppBackend as _;
    use std::os::unix::fs::PermissionsExt as _;
    let d = tempfile::tempdir().unwrap();
    let results = d.path().join("results");
    let tasks = batonly_client::mock::MockBackend::with_demo_tasks(None)
        .tasks()
        .unwrap();
    for (i, t) in (0u64..).zip(&tasks) {
        batonly_client::results::save(t, &results, 1_700_000_000_000 + i).unwrap();
    }
    std::fs::set_permissions(&results, std::fs::Permissions::from_mode(0o777)).unwrap();
    let e = batonly_client::results::save(&tasks[0], &results, 1_700_000_000_000).unwrap_err();
    assert!(e.to_string().contains("other users can write"), "{e}");

    let (code, out, err) = run(d.path(), &["--json", "tasks"]);
    assert_eq!(code, Some(0), "{err}");
    let listed: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(listed.as_array().unwrap().len(), tasks.len(), "{out}");
    let (code, out, err) = run(d.path(), &["show", &tasks[0].local_id]);
    assert_eq!(code, Some(0), "{err}");
    assert_ne!(out, "");
    let (code, out, err) = run(d.path(), &["task", "list"]);
    assert_eq!((code, out.trim()), (Some(0), "No tasks."), "{err}");

    // Starting a task whose result could not be kept is refused.
    for args in [
        &["task", "send", "nobody", "hello"][..],
        &["task", "follow-up", "nothing", "more"],
        &["task", "resubmit", "nothing"],
    ] {
        let (code, out, err) = run(d.path(), args);
        assert_eq!(code, Some(2), "{args:?}: {out}{err}");
        assert!(
            err.contains("error: Results are not saved") && err.contains("other users can write"),
            "{args:?}: {err}"
        );
    }
    // A task that runs can always be followed, answered and stopped: these
    // warn and go on (here as far as looking the task up).
    for args in [
        &["task", "cancel", "nothing"][..],
        &["task", "watch", "nothing"],
        &["task", "answer", "nothing", "yes"],
    ] {
        let (code, out, err) = run(d.path(), args);
        assert_eq!(code, Some(2), "{args:?}: {out}{err}");
        assert!(
            err.contains("warning: Results are not saved") && err.contains("no task matches"),
            "{args:?}: {err}"
        );
    }
    let mode = std::fs::metadata(&results).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o777, "a chosen folder is never changed");
    let left: Vec<_> = std::fs::read_dir(&results)
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.starts_with('.'))
        .collect();
    assert_eq!(left, Vec::<String>::new(), "nothing left in it");
}

/// `pair list` on a data directory that can't be used says why and does
/// not exit 0: A's store, which says how the pairs stand, was not opened.
#[cfg(unix)]
#[test]
fn pair_list_says_why_the_data_directory_cant_be_used() {
    use std::os::unix::fs::PermissionsExt as _;
    let d = tempfile::tempdir().unwrap();
    let above = d.path().join("above");
    let data = above.join("data");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::set_permissions(&above, std::fs::Permissions::from_mode(0o700)).unwrap();
    // A's side has run here before.
    let (code, _, err) = run(&data, &["task", "list"]);
    assert_eq!(code, Some(0), "{err}");
    let (code, _, err) = run(&data, &["pair", "list"]);
    assert_eq!(code, Some(0), "{err}");

    std::fs::set_permissions(&above, std::fs::Permissions::from_mode(0o777)).unwrap();
    let (code, out, err) = run(&data, &["pair", "list"]);
    assert_eq!(code, Some(2), "{out}{err}");
    assert!(
        err.contains("error: whether the pairs are verified is not known")
            && err.contains("the task store could not be opened")
            && err.contains("above\": other users can write to it; run chmod o-w '"),
        "{err}"
    );
    std::fs::set_permissions(&above, std::fs::Permissions::from_mode(0o700)).unwrap();

    // A store that is not Batonly's (or of another version) is a warning,
    // as it was: the pairs are listed, unverified, and the exit is 0.
    let store = batonly_client::requester::store_path(&data);
    let kept = std::fs::read(&store).unwrap();
    for side in ["-wal", "-shm"] {
        let mut name = store.clone().into_os_string();
        name.push(side);
        let _ = std::fs::remove_file(name);
    }
    std::fs::write(&store, b"this is not a SQLite database, just some bytes.").unwrap();
    let (code, out, err) = run(&data, &["pair", "list"]);
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(
        err.contains("warning: whether the pairs are verified is not known")
            && err.contains("the task store could not be opened: "),
        "{err}"
    );
    std::fs::write(&store, kept).unwrap();
}

fn device_id(dir: &Path) -> String {
    let (code, out, err) = run(dir, &["--json", "pair", "list"]);
    assert_eq!(code, Some(0), "{err}");
    let v: Value = serde_json::from_str(&out).unwrap();
    v[0]["device_id"].as_str().unwrap().to_owned()
}

/// Start B's connector and wait until it is running.
fn start_connector(b: &Path) -> Child {
    // The Beta Terms were accepted on this computer (C79).
    batonly_connector::terms::save_in(b, 1).unwrap();
    let mut connector = batonly(b).args(["connector", "run"]).spawn().unwrap();
    let (tx, rx) = mpsc::channel();
    let stderr = connector.stderr.take().unwrap();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let started = Instant::now();
    loop {
        let said = rx
            .recv_timeout(Duration::from_secs(60))
            .expect("connector output");
        if said.contains("running as") {
            break;
        }
        assert!(started.elapsed() < Duration::from_secs(60));
    }
    connector
}

#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::too_many_lines)] // one linear CLI session
async fn pair_grant_and_send_through_the_cli() {
    let mut config = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        relay_id: "127.0.0.1".to_owned(),
        ..Config::default()
    };
    config.blobs.backend = batonly_relay::config::BlobBackend::Memory;
    // Kept, so the relay can be restarted with its mailbox (#160).
    let mailbox = Arc::new(MemoryMailbox::new());
    let relay = batonly_relay::start(config.clone(), mailbox.clone(), Arc::new(SystemClock))
        .await
        .unwrap();
    let url = relay.ws_url();
    config.listen = relay.local_addr();
    let rt = tokio::runtime::Handle::current();
    let (b_tmp, a_tmp) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (b, a) = (b_tmp.path().to_owned(), a_tmp.path().to_owned());

    // Pair B (named "B", the inviter) and A (named "A"), as `pair show` and
    // `pair join` would: those ask a person at a terminal to compare the
    // safety words, which tests/pair.rs drives through a pseudo-terminal.
    pair(&url, &b, &a).await;

    tokio::task::spawn_blocking(move || {
        // Each side's `pair list` names the other.
        // Peers are named, not given by ID: an ID may start with `-`.
        let a_id = device_id(&b);

        // B: a config with the stand-in runtime, then the connector.
        let (code, _, err) = run(
            &b,
            &[
                "connector",
                "init",
                "--runtime",
                "fake",
                "--agent",
                "research",
            ],
        );
        assert_eq!(code, Some(0), "{err}");
        let mut connector = start_connector(&b);

        // B grants A, with plain questions refused (#444; a new grant
        // allows them by default), so A picks the one skill itself.
        let (code, out, err) = run(
            &b,
            &[
                "grant",
                "issue",
                "A",
                "--concurrent",
                "3",
                "--plain-chat",
                "never",
            ],
        );
        assert_eq!(code, Some(0), "{out}\n{err}");
        assert!(
            out.contains("plain chat never, skills general=ask"),
            "{out}"
        );
        assert!(out.contains("revision 1 (active)"), "{out}");
        // Every cap, set or not, and the concurrency (#158).
        let caps =
            "caps per task (grant default): 3600 s wall clock, no spend cap, no model-request cap";
        assert!(out.contains(caps), "{out}");
        assert!(out.contains("at most 3 task(s) at once"), "{out}");
        // #391: the template's one skill is shared `ask`, and B is told
        // what that protects.
        assert!(out.contains("skills general=ask"), "{out}");
        assert!(err.contains("skills are labels"), "{err}");
        let (code, out, _) = run(&b, &["grant", "list"]);
        assert_eq!(code, Some(0));
        // #398: by the pairing's name, the device ID after it.
        assert!(
            out.contains(&format!("(active) for A (device {a_id})")),
            "{out}"
        );
        assert!(out.contains(caps), "{out}");
        assert!(out.contains("at most 3 task(s) at once"), "{out}");
        let (code, out, _) = run(&b, &["--json", "grant", "list"]);
        assert_eq!(code, Some(0));
        let listed: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(listed[0]["name"], "A", "{listed}");

        // #391: under revision 1 A's task names no skill and plain chat is
        // refused: the one `ask` skill is picked, and A is told B approves
        // it before it runs.
        let deadline = Instant::now() + Duration::from_secs(90);
        loop {
            let (_, out, _) = run(&a, &["task", "sync"]);
            if out.contains("granted: research") {
                break;
            }
            assert!(Instant::now() < deadline, "A never got revision 1");
            std::thread::sleep(Duration::from_millis(500));
        }
        let (code, out, err) = run(&a, &["task", "send", "B", "Ask first", "--no-wait"]);
        assert_eq!(code, Some(0), "{out}\n{err}");
        assert!(
            err.contains(
                "Using skill General: B approves each task with this skill before it starts."
            ),
            "{err}"
        );
        let local = err
            .lines()
            .find_map(|l| l.strip_prefix("Sent task "))
            .unwrap()
            .trim()
            .to_owned();
        // A second task waits for B's approval too, and A's results
        // folder stops being usable for saving (other users can write to
        // it): the task is canceled all the same, with a warning.
        let (code, out, err) = run(&a, &["task", "send", "B", "Never mind", "--no-wait"]);
        assert_eq!(code, Some(0), "{out}\n{err}");
        let second = err
            .lines()
            .find_map(|l| l.strip_prefix("Sent task "))
            .unwrap()
            .trim()
            .to_owned();
        #[cfg(unix)]
        let open_results = |mode| {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(a.join("results"), std::fs::Permissions::from_mode(mode))
                .unwrap();
        };
        #[cfg(unix)]
        open_results(0o777);
        let (code, out, err) = run(&a, &["task", "cancel", &second]);
        // Ended without a result (or B's answer is still on its way).
        assert_eq!(code, Some(1), "{out}\n{err}");
        #[cfg(unix)]
        {
            assert!(err.contains("warning: Results are not saved"), "{err}");
            // A new task is not started meanwhile.
            let (code, _, err) = run(&a, &["task", "send", "B", "Not now", "--no-wait"]);
            assert_eq!(code, Some(2), "{err}");
            assert!(err.contains("error: Results are not saved"), "{err}");
            open_results(0o700);
        }
        let deadline = Instant::now() + Duration::from_secs(90);
        loop {
            let _ = run(&a, &["task", "sync"]);
            let (_, out, _) = run(&a, &["--json", "task", "status", &second]);
            let canceled = serde_json::from_str::<Value>(&out)
                .is_ok_and(|t| t["state"] == "TASK_STATE_CANCELED");
            let (_, out, _) = run(&b, &["--json", "connector", "pending"]);
            let waiting = serde_json::from_str::<Value>(&out)
                .ok()
                .and_then(|p| p.as_array().map(Vec::len));
            if canceled && waiting == Some(1) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the second task was never canceled"
            );
            std::thread::sleep(Duration::from_millis(300));
        }

        // B sees it waiting and approves it; it runs.
        let deadline = Instant::now() + Duration::from_secs(90);
        let pending = loop {
            let (code, out, _) = run(&b, &["--json", "connector", "pending"]);
            assert_eq!(code, Some(0));
            let p: Value = serde_json::from_str(&out).unwrap();
            if let (Some(t), Some(v)) = (p[0]["task_id"].as_str(), p[0]["view"].as_str()) {
                assert_eq!(p[0]["skill_id"], "general", "{p}");
                break (t.to_owned(), v.to_owned());
            }
            assert!(Instant::now() < deadline, "B never saw the task to approve");
            std::thread::sleep(Duration::from_millis(300));
        };
        // The approval names the view B was shown.
        let (code, out, err) = run(
            &b,
            &["connector", "approve", &pending.0, "--view", &pending.1],
        );
        assert_eq!(code, Some(0), "{out}\n{err}");
        let (code, out, err) = run(&a, &["task", "watch", &local, "--timeout", "60"]);
        assert_eq!(code, Some(0), "{out}\n{err}");
        assert!(out.contains("ok"), "{out}");

        // #392: re-issuing starts from revision 1 and changes only what is
        // named. Without a terminal it needs --yes, and issues nothing.
        let (code, out, err) = run(&b, &["grant", "issue", "A", "--skill", "general=auto"]);
        assert_eq!(code, Some(2), "{out}\n{err}");
        assert!(err.contains("revision 1 to 2"), "{err}");
        assert!(
            err.contains("  skill general (agent research): ask → auto"),
            "{err}"
        );
        assert!(!err.contains("tasks at once"), "{err}");
        assert!(err.contains("pass --yes"), "{err}");
        let (code, out, err) = run(
            &b,
            &["grant", "issue", "A", "--skill", "general=auto", "--yes"],
        );
        assert_eq!(code, Some(0), "{out}\n{err}");
        assert!(out.contains("revision 2 (active)"), "{out}");
        assert!(out.contains("skills general=auto"), "{out}");
        // Concurrency was not named: still 3, not the default 2.
        assert!(out.contains("at most 3 task(s) at once"), "{out}");
        assert!(out.contains(caps), "{out}");

        // A sees the grant, then sends and gets the stand-in's answer.
        // Until the grant arrives, with a deadline (each sync waits up to
        // 2 s for deliveries).
        let deadline = Instant::now() + Duration::from_secs(90);
        let mut last = String::new();
        loop {
            let (code, out, err) = run(&a, &["task", "sync"]);
            if out.contains("granted: research") {
                break;
            }
            last = format!("exit {code:?}\n{out}\n{err}");
            assert!(
                Instant::now() < deadline,
                "A never got the grant; last sync: {last}"
            );
            std::thread::sleep(Duration::from_millis(500));
        }
        let _ = last;
        let (code, out, err) = run(&a, &["task", "send", "B", "Say hello"]);
        assert_eq!(code, Some(0), "{out}\n{err}");
        assert!(out.contains("ok"), "{out}");
        assert!(err.contains("Done"), "{err}");
        let (code, out, _) = run(&a, &["--json", "task", "list"]);
        assert_eq!(code, Some(0));
        let tasks: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(tasks[0]["state"], "TASK_STATE_COMPLETED");

        // #174: a follow-up continues that task's conversation: a new task,
        // the same context.
        let first = tasks[0]["local_id"].as_str().unwrap().to_owned();
        let context = tasks[0]["context_id"].as_str().unwrap().to_owned();
        let (code, out, err) = run(&a, &["task", "follow-up", &first, "And again"]);
        assert_eq!(code, Some(0), "{out}\n{err}");
        assert!(out.contains("ok"), "{out}");
        let (_, out, _) = run(&a, &["--json", "task", "list"]);
        let tasks: Value = serde_json::from_str(&out).unwrap();
        assert_ne!(tasks[0]["local_id"], first.as_str());
        assert_eq!(tasks[0]["context_id"], context.as_str());
        assert_eq!(tasks[0]["state"], "TASK_STATE_COMPLETED");

        // #388: B sees A's tasks and what A asked; #389: B pauses sharing,
        // A is refused with the reason, B resumes.
        let (code, out, err) = run(&b, &["connector", "activity"]);
        assert_eq!(code, Some(0), "{err}");
        assert!(out.contains("Nothing is running."), "{out}");
        assert!(out.contains("    > Say hello"), "{out}");
        assert!(out.contains("completed  from \"A\""), "{out}");
        let (code, out, _) = run(&b, &["--json", "connector", "activity", "--recent", "1"]);
        assert_eq!(code, Some(0));
        let act: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(act["recent"].as_array().unwrap().len(), 1, "{act}");
        assert_eq!(act["recent"][0]["text"], "And again", "{act}");
        assert_eq!(act["recent"][0]["payer"], "provider", "{act}");
        assert_eq!(act["connector_running"], true, "{act}");
        let (code, _, err) = run(&b, &["connector", "stop", "nope"]);
        assert_eq!(code, Some(2), "{err}");
        assert!(err.contains("no task nope"), "{err}");
        let (code, out, err) = run(&b, &["connector", "pause"]);
        assert_eq!(code, Some(0), "{out}\n{err}");
        assert!(out.contains("Sharing is paused (since "), "{out}");
        assert!(out.contains("No task was running."), "{out}");
        let (code, out, err) = run(&a, &["task", "send", "B", "Paused?"]);
        assert_ne!(code, Some(0), "{out}\n{err}");
        assert!(
            format!("{out}{err}").contains("paused sharing"),
            "{out}\n{err}"
        );
        let (_, out, _) = run(&b, &["connector", "activity"]);
        assert!(out.starts_with("Sharing is PAUSED"), "{out}");
        assert!(out.contains("rejected (sharing_paused)"), "{out}");
        let (code, out, err) = run(&b, &["connector", "resume"]);
        assert_eq!(code, Some(0), "{out}\n{err}");
        assert!(out.contains("Sharing is on again"), "{out}");

        // A file goes through the relay blob store.
        let notes = a.join("notes.txt");
        std::fs::write(&notes, "one, two, three").unwrap();
        let (code, out, err) = run(
            &a,
            &[
                "task",
                "send",
                "B",
                "Read this",
                "--file",
                notes.to_str().unwrap(),
            ],
        );
        assert_eq!(code, Some(0), "{out}\n{err}");
        // A file the agent cannot take is refused before anything is sent.
        let (code, _, err) = run(
            &a,
            &[
                "task",
                "send",
                "B",
                "Read this",
                "--file",
                a.to_str().unwrap(),
            ],
        );
        assert_eq!(code, Some(2), "{err}");
        assert!(err.contains("not a regular file"), "{err}");

        // #160: A keeps following across a dropped connection. With B's
        // connector stopped the task waits; the relay restarts, closing
        // every connection, and A reconnects and gets the answer once B
        // is back.
        let _ = connector.kill();
        let _ = connector.wait();
        let mut follow = batonly(&a)
            .args(["task", "send", "B", "Say hello again", "--timeout", "120"])
            .spawn()
            .unwrap();
        // Once A has sent it and is following.
        let (tx, rx) = mpsc::channel();
        let stderr = follow.stderr.take().unwrap();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                let _ = tx.send(line);
            }
        });
        let mut said = Vec::new();
        loop {
            let l = rx
                .recv_timeout(Duration::from_secs(60))
                .expect("A's output");
            let sent = l.contains("Waiting for the other computer");
            said.push(l);
            if sent {
                break;
            }
        }
        rt.block_on(relay.shutdown()).unwrap();
        let relay = rt
            .block_on(batonly_relay::start(config, mailbox, Arc::new(SystemClock)))
            .unwrap();
        let mut connector = start_connector(&b);
        let (code, out, _) = wait(follow, Duration::from_secs(120));
        said.extend(rx.try_iter());
        let err = said.join("\n");
        assert_eq!(code, Some(0), "{out}\n{err}");
        assert!(err.contains("reconnecting"), "{err}");
        assert!(out.contains("ok"), "{out}");

        // #161: the kill switch on the running connector reports what it
        // did, never "not running".
        let (code, out, err) = run(&b, &["grant", "revoke", "A"]);
        assert_eq!(code, Some(0), "{out}\n{err}");
        assert!(out.contains("(revoked)"), "{out}");
        assert!(out.contains("no running tasks to cancel"), "{out}");
        assert!(!err.contains("not running"), "{err}");

        let _ = connector.kill();
        let _ = connector.wait();
        // Stopped: now it is "not running", and the command stays queued.
        let (code, _, err) = run(&b, &["grant", "revoke", "A"]);
        assert_eq!(code, Some(1), "{err}");
        assert!(err.contains("The connector is not running"), "{err}");

        // `--wall-clock 0` no longer means "no cap": refused before queueing.
        let (code, _, err) = run(&b, &["grant", "issue", "A", "--wall-clock", "0"]);
        assert_eq!(code, Some(2), "{err}");
        assert!(err.contains("--no-wall-clock"), "{err}");

        // The audit log, read with the connector stopped.
        let (code, out, err) = run(&b, &["grant", "audit", "A"]);
        assert_eq!(code, Some(0), "{out}\n{err}");
        assert!(out.contains("grant issued, revision 1"), "{out}");
        assert!(out.contains("admitted"), "{out}");
        assert!(out.contains("grant issued, revision 2"), "{out}");
        assert!(out.contains("revoked (revision 3)"), "{out}");
        assert!(out.contains("Chain verified"), "{out}");
        let (code, raw, err) = run(&b, &["grant", "audit", "A", "--raw"]);
        assert_eq!(code, Some(0), "{err}");
        // The same log, but standard output a terminal: refused.
        #[cfg(unix)]
        raw_to_a_terminal_is_refused(&b);
        let (code, out, _) = run(&b, &["--json", "grant", "audit", "A", "--verify"]);
        assert_eq!(code, Some(0));
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["verified"], true, "{v}");
        assert_eq!(v["verified_records"], raw.lines().count(), "{v}");
        assert!(v.get("records").is_none(), "--verify prints no records");
        let path = v["path"].as_str().unwrap().to_owned();
        // No cap ended a task here.
        let (code, out, _) = run(&b, &["connector", "events"]);
        assert_eq!(code, Some(0));
        assert!(out.contains("No task has been ended by a cap."), "{out}");

        // An edited record: the first broken link is reported, exit 1.
        let text = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<String> = text.lines().map(String::from).collect();
        // The first admission (after the two revisions).
        let k = lines
            .iter()
            .position(|l| l.contains("\"admitted\""))
            .unwrap();
        lines[k] = lines[k].replace("\"admitted\"", "\"rejected\"");
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();
        let (code, out, _) = run(&b, &["grant", "audit", "A"]);
        assert_eq!(code, Some(1), "{out}");
        assert!(out.contains(&format!("BROKEN at line {}", k + 1)), "{out}");
        assert!(
            out.contains(&format!("The {k} record(s) before it verify")),
            "{out}"
        );
        let (code, raw, err) = run(&b, &["grant", "audit", "A", "--raw"]);
        assert_eq!(code, Some(1));
        assert!(raw.is_empty() && err.contains("not exported"), "{err}");
        // `--raw` prints the log's own JSON: not with --json.
        let (code, _, err) = run(&b, &["--json", "grant", "audit", "A", "--raw"]);
        assert_eq!(code, Some(2), "{err}");
        // The whole log deleted: the stored grant says it should be there.
        std::fs::remove_file(&path).unwrap();
        let (code, out, _) = run(&b, &["grant", "audit", "A"]);
        assert_eq!(code, Some(1), "{out}");
        assert!(
            out.contains("INCOMPLETE: the log is missing or empty"),
            "{out}"
        );
        let (code, _, err) = run(&b, &["connector", "events"]);
        assert_eq!(code, Some(0));
        assert!(err.contains("missing or empty"), "{err}");
        let (code, _, _) = run(&b, &["connector", "events", "--limit", "0"]);
        assert_eq!(code, Some(2), "--limit 0 is refused");
        // The connector audit file (B's alone): none yet, and no `--raw`.
        let (code, out, _) = run(&b, &["connector", "audit"]);
        assert_eq!(code, Some(0), "{out}");
        assert!(out.contains("No connector audit file yet"), "{out}");
        let (code, _, _) = run(&b, &["connector", "audit", "--raw"]);
        assert_eq!(code, Some(2), "the connector audit file is not exported");
        connector_audit_cases(&b, Path::new(&path).parent().unwrap().parent().unwrap());
        rt.block_on(relay.shutdown()).unwrap();
    })
    .await
    .unwrap();
}

/// #287: `connector run` refuses the fake runtime without the explicit
/// test opt-in, before it touches anything.
#[test]
fn connector_run_refuses_the_fake_runtime_without_the_opt_in() {
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(dir.path(), &["connector", "init", "--runtime", "fake"]);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("BATONLY_ALLOW_FAKE_RUNTIME=1"), "{out}");
    let child = batonly(dir.path())
        .env_remove("BATONLY_ALLOW_FAKE_RUNTIME")
        .args(["connector", "run"])
        .spawn()
        .unwrap();
    let (code, _, err) = wait(child, Duration::from_secs(60));
    assert_ne!(code, Some(0), "{err}");
    assert!(err.contains("kind = \"fake\""), "{err}");
    assert!(err.contains("BATONLY_ALLOW_FAKE_RUNTIME=1"), "{err}");
}

/// Under umask 022, and with a data directory that already exists open to
/// others, everything the CLI and the connector create or use is owner-only:
/// the directories 0700, the stores (and SQLite's -wal and -shm files), the
/// config and the locks 0600.
#[cfg(unix)]
#[test]
fn stores_are_owner_only_under_umask_022() {
    use std::os::unix::fs::PermissionsExt as _;

    fn umask_022(dir: &Path, args: &[&str]) -> Command {
        let mut c = Command::new("sh");
        c.arg("-c")
            .arg("umask 022; exec \"$0\" \"$@\"")
            .arg(env!("CARGO_BIN_EXE_batonly"))
            .args(args)
            .env("BATONLY_DATA_DIR", dir)
            .env("BATONLY_KEY_STORE", "file")
            .env("BATONLY_ALLOW_FAKE_RUNTIME", "1")
            .env_remove("BATONLY_OPENROUTER_MGMT_KEY_FILE")
            .env_remove("BATONLY_OPENROUTER_URL")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    }
    fn mode(p: &Path) -> u32 {
        std::fs::symlink_metadata(p)
            .unwrap_or_else(|e| panic!("{}: {e}", p.display()))
            .permissions()
            .mode()
            & 0o777
    }

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("data");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();

    let out = umask_022(
        &dir,
        &[
            "connector",
            "init",
            "--runtime",
            "fake",
            "--agent",
            "research",
        ],
    )
    .output()
    .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The Beta Terms were accepted on this computer (C79), in the home
    // folder's default place: a record in the data directory would make it
    // owner-only before the connector does.
    let home = tempfile::tempdir().unwrap();
    batonly_connector::terms::save_in(&home.path().join(".config").join("batonly"), 1).unwrap();
    let mut run = umask_022(&dir, &["connector", "run"])
        .env("HOME", home.path())
        .spawn()
        .unwrap();
    let stderr = run.stderr.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    loop {
        let said = rx
            .recv_timeout(Duration::from_secs(60))
            .expect("connector output");
        if said.contains("running as") {
            break;
        }
    }
    let c = dir.join("connector");
    let mut files = vec![
        c.join("connector.toml"),
        c.join("daemon.lock"),
        c.join("wire.sqlite"),
        c.join("tasks.sqlite"),
    ];
    // SQLite's journal files, while the connector has the stores open.
    for e in std::fs::read_dir(&c).unwrap().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.ends_with("-wal") || name.ends_with("-shm") {
            files.push(e.path());
        }
    }
    assert!(
        files.iter().any(|f| f.to_string_lossy().ends_with("-wal")),
        "WAL files exist while the connector runs"
    );
    for d in [&dir, &c, &c.join("audit"), &dir.join("keys")] {
        assert_eq!(mode(d), 0o700, "{}", d.display());
    }
    for f in &files {
        assert_eq!(mode(f), 0o600, "{}", f.display());
    }
    let _ = run.kill();
    let _ = run.wait();

    let out = umask_022(&dir, &["task", "list"]).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(mode(&dir.join("requester.sqlite")), 0o600);
}

/// The safety words line a `pair verify` printed.
#[cfg(unix)]
fn words_line(out: &str) -> String {
    out.lines()
        .find_map(|l| l.find("Six words: ").map(|i| l[i..].trim_end().to_owned()))
        .unwrap_or_else(|| panic!("no words in: {out}"))
}

/// `batonly` with its input and error output on a pseudo-terminal, as a
/// person at a terminal has.
#[cfg(unix)]
fn on_terminal(dir: &Path, args: &[&str]) -> tty::Tty {
    let mut c = batonly(dir);
    c.args(args);
    tty::spawn(c)
}

/// Re-verifying with B's connector through the CLI: A's user asks with
/// `pair verify`; B's connector only lists the request (`pair list`) until
/// B's user answers at a terminal with `pair verify --respond`; both
/// compare the same fresh words and say yes, and the pair is verified on B
/// (version 2). From a pipe, or with the connector stopped, B's side
/// refuses.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::too_many_lines)] // one linear CLI session
async fn a_re_verification_with_bs_connector_is_answered_at_bs_terminal() {
    use std::io::Write as _;
    let mut config = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        relay_id: "127.0.0.1".to_owned(),
        ..Config::default()
    };
    config.blobs.backend = batonly_relay::config::BlobBackend::Memory;
    let relay = batonly_relay::start(
        config,
        Arc::new(MemoryMailbox::new()),
        Arc::new(SystemClock),
    )
    .await
    .unwrap();
    let url = relay.ws_url();
    let (b_tmp, a_tmp) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (b, a) = (b_tmp.path().to_owned(), a_tmp.path().to_owned());
    pair(&url, &b, &a).await;
    tokio::task::spawn_blocking(move || {
        let a_id = device_id(&b);
        let b_id = device_id(&a);
        let (code, _, err) = run(
            &b,
            &[
                "connector",
                "init",
                "--runtime",
                "fake",
                "--agent",
                "research",
            ],
        );
        assert_eq!(code, Some(0), "{err}");
        // From a pipe: refused, whatever it is fed.
        let mut piped = batonly(&b)
            .args(["pair", "verify", "--respond", &a_id])
            .spawn()
            .unwrap();
        // It may refuse and exit before reading anything (a broken pipe).
        let _ = piped.stdin.as_mut().unwrap().write_all(b"y\ny\n");
        let (code, _, err) = wait(piped, Duration::from_secs(60));
        assert_ne!(code, Some(0));
        assert!(err.contains("person at a terminal"), "{err}");
        // At a terminal, but the connector is not running: refused.
        let (ok, _, screen) =
            on_terminal(&b, &["pair", "verify", "--respond", &a_id]).wait(Duration::from_secs(60));
        assert!(!ok);
        assert!(screen.contains("connector is not running"), "{screen}");
        let mut connector = start_connector(&b);

        // A asks; its CLI waits for B's user.
        let mut a_verify = on_terminal(&a, &["pair", "verify", &b_id]);
        // B lists the request and answers nothing on its own.
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let (_, out, _) = run(&b, &["pair", "list"]);
            if out.contains("PENDING: asks to re-verify") {
                break;
            }
            assert!(Instant::now() < deadline, "never listed: {out}");
            std::thread::sleep(Duration::from_millis(300));
        }
        // B's user: present, and the words match.
        let mut b_verify = on_terminal(&b, &["pair", "verify", "--respond", &a_id]);
        let t = Duration::from_secs(60);
        assert!(b_verify.wait_for("with you", t), "{}", b_verify.screen());
        b_verify.send(b"y\n");
        assert!(
            b_verify.wait_for("the same on both screens?", t),
            "{}",
            b_verify.screen()
        );
        assert!(
            a_verify.wait_for("the same on both screens?", t),
            "{}",
            a_verify.screen()
        );
        assert_eq!(
            words_line(&b_verify.screen()),
            words_line(&a_verify.screen()),
            "the same words"
        );
        b_verify.send(b"y\n");
        a_verify.send(b"y\n");
        let (b_ok, b_out, b_screen) = b_verify.wait(Duration::from_secs(120));
        let (a_ok, a_out, a_screen) = a_verify.wait(Duration::from_secs(120));
        assert!(b_ok, "{b_out}\n{b_screen}");
        assert!(a_ok, "{a_out}\n{a_screen}");
        assert!(
            b_out.contains("is checked. You said the six words were the same."),
            "{b_out}"
        );
        let (_, out, _) = run(&b, &["--json", "pair", "list"]);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v[0]["safety_code_verified"], true);
        assert_eq!(v[0]["safety_code_version"], 2);
        let _ = connector.kill();
        let _ = connector.wait();
    })
    .await
    .unwrap();
}

/// Audit M2-12: the management key is not sent to an address that is
/// neither OpenRouter's nor a loopback one: `task billing` refuses before
/// any call, and the other commands start without Mode 2 keys.
#[test]
fn the_management_key_is_not_aimed_at_another_host() {
    let d = tempfile::tempdir().unwrap();
    let run_with = |url: &str, args: &[&str]| {
        wait(
            batonly(d.path())
                .env("BATONLY_OPENROUTER_URL", url)
                .args(args)
                .spawn()
                .unwrap(),
            Duration::from_secs(60),
        )
    };
    let (code, out, err) = run_with("https://example.test/api/v1", &["task", "billing"]);
    assert_ne!(code, Some(0), "{out}{err}");
    assert!(err.contains("OpenRouter's own address"), "{err}");
    assert!(
        !err.contains("was not confirmed"),
        "nothing was sent: {err}"
    );
    // The same address on a command that opens the store.
    let (_, out, err) = run_with("https://example.test/api/v1", &["task", "sync"]);
    assert!(
        err.contains("warning: Mode 2 keys unavailable: BATONLY_OPENROUTER_URL must"),
        "{out}{err}"
    );
    // A loopback address is taken: no such warning.
    let (_, out, err) = run_with("http://127.0.0.1:9/api/v1", &["task", "sync"]);
    assert!(!err.contains("Mode 2 keys unavailable"), "{out}{err}");
}

/// `batonly connector audit` after what can happen to its file: a deleted
/// file with a stored head, a good one, a broken one, a restarted one and a
/// reset request with no result. `cdir` is B's connector directory.
#[allow(clippy::too_many_lines)] // one case after another
fn connector_audit_cases(b: &Path, cdir: &Path) {
    use batonly_connector::audit::{
        AuditEvent, AuditLog, CONNECTOR_LOG_FILE, CONNECTOR_LOG_ID, RestartCause,
    };
    let id: batonly_core::types::Uuid7 = CONNECTOR_LOG_ID.parse().unwrap();
    let file = cdir.join(CONNECTOR_LOG_FILE);
    let db = rusqlite::Connection::open(cdir.join("tasks.sqlite")).unwrap();
    let set_head = |seq: u64, hash: &str| {
        db.execute(
            "INSERT OR REPLACE INTO audit_heads (grant_id, seq, hash) VALUES (?1, ?2, ?3)",
            rusqlite::params![id.as_str(), i64::try_from(seq).unwrap(), hash],
        )
        .unwrap();
    };
    let control = |op: &str| AuditEvent::StarterControl {
        op: op.to_owned(),
        old_budget_usd: None,
        new_budget_usd: None,
        key_failed_cleared: false,
    };
    let write = |events: Vec<AuditEvent>| {
        let _ = std::fs::remove_file(&file);
        let mut log = AuditLog::open(&file, &id, None).unwrap();
        events
            .into_iter()
            .map(|e| log.append(Timestamp::now(), e).unwrap())
            .collect::<Vec<_>>()
    };

    // The file written, then deleted, with its head stored: not verified.
    let heads = write(vec![control("pause"), control("resume")]);
    set_head(heads[1].seq, &heads[1].hash);
    std::fs::remove_file(&file).unwrap();
    let (code, out, _) = run(b, &["connector", "audit", "--verify"]);
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("INCOMPLETE") && out.contains("deleted or emptied"),
        "{out}"
    );
    let (code, out, _) = run(b, &["--json", "connector", "audit"]);
    assert_eq!(code, Some(1), "{out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        (v["verified"].clone(), v["exists"].clone()),
        (json!(false), json!(false)),
        "{v}"
    );

    // The good file: records, verified; a stored head behind it is checked
    // at its own seq.
    let heads = write(vec![control("pause"), control("resume")]);
    set_head(heads[1].seq, &heads[1].hash);
    let (code, out, _) = run(b, &["connector", "audit"]);
    assert_eq!(code, Some(0), "{out}");
    assert!(
        out.contains("starter pause") && out.contains("Chain verified: 2 record(s)"),
        "{out}"
    );
    set_head(1, &heads[0].hash);
    let (code, out, _) = run(b, &["connector", "audit", "--verify"]);
    assert_eq!(code, Some(0), "{out}");
    // A stored head the longer file does not hold at that seq: rewritten.
    set_head(1, &"a".repeat(64));
    let (code, out, _) = run(b, &["connector", "audit", "--verify"]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("was rewritten from there on"), "{out}");
    set_head(heads[1].seq, &heads[1].hash);

    // A broken file.
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, text.replacen("\"pause\"", "\"resume\"", 1)).unwrap();
    let (code, out, _) = run(b, &["connector", "audit"]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("BROKEN at line"), "{out}");

    // A restarted file: the restart is said in every mode, with the
    // set-aside file looked up.
    let aside = format!("{CONNECTOR_LOG_FILE}.set-aside-1700000000000");
    std::fs::write(cdir.join(&aside), b"old").unwrap();
    let sha = batonly_connector::audit::file_sha256(&cdir.join(&aside));
    let restart = AuditEvent::LogRestarted {
        set_aside: Some(aside.clone()),
        failed_attempts: 1,
        cause: RestartCause::ChainMismatch,
        prior_head: None,
        set_aside_sha256: sha,
    };
    let heads = write(vec![
        restart,
        AuditEvent::StarterReset {
            requester_id: "rq-x".to_owned(),
            agent_id: "research".to_owned(),
            counted_before: 1,
            reset_gen: 1,
        },
    ]);
    set_head(heads[1].seq, &heads[1].hash);
    for flags in [
        &["connector", "audit"][..],
        &["connector", "audit", "--verify"][..],
    ] {
        let (code, out, _) = run(b, flags);
        assert_eq!(code, Some(0), "{out}");
        assert!(
            out.contains("started again") && out.contains("exists, as it was set aside"),
            "{out}"
        );
        assert!(
            out.contains("outcome not recorded"),
            "a lone request: {out}"
        );
    }
    let (_, out, _) = run(b, &["--json", "connector", "audit", "--verify"]);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["restarted"], true, "{v}");
    assert_eq!(v["restarts"][0]["set_aside_unchanged"], true, "{v}");
    assert_eq!(v["unclosed_resets"], json!([2]), "{v}");
    std::fs::write(cdir.join(&aside), b"changed").unwrap();
    let (_, out, _) = run(b, &["connector", "audit", "--verify"]);
    assert!(out.contains("CHANGED"), "{out}");
    let _ = std::fs::remove_file(&file);
    db.execute("DELETE FROM audit_heads WHERE grant_id = ?1", [id.as_str()])
        .unwrap();
}
