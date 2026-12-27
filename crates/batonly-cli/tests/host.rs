//! `batonly task host` end to end on one machine: an in-process relay, B's
//! connector in process with the stand-in runtime, and A's side hosted by
//! the `batonly` binary and driven only through its lines of JSON.
//!
//! The host is stopped the way a script stops it (`quit`, or the end of its
//! input), never by a signal. No sandbox runs: `BATONLY_MSB` names a file
//! that is not there, so the Mode 3 orchestrator stays off.

#![allow(clippy::too_many_lines, clippy::similar_names)]

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use batonly_connector::daemon::{
    AgentSpec, CommandOutcome, Daemon, DaemonOptions, GrantSpec, SkillSpec, submit_command,
};
use batonly_connector::runtime::fake::{Behaviour, FakeAdapter, openclaw_like};
use batonly_connector::runtime::{AdapterCapabilities, CancelSupport};
use batonly_core::pairing::{Confirmation, PairingPayload};
use batonly_core::types::{DeviceId, Timestamp};
use batonly_relay::mailbox::MemoryMailbox;
use batonly_relay_client::client::{Client, Options as ClientOptions};
use batonly_relay_client::clock::SystemClock;
use batonly_relay_client::device_dir::{DataDir, StoredPeer};
use batonly_relay_client::pairing::{self, Decision, Device, Inviter, Paired, PairingUi};
use serde_json::{Value, json};

/// The backstop for one wait: only a hang reaches it.
const T: Duration = Duration::from_secs(90);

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

/// Pair B (inviter, named "B") and A (joiner, named "A") through the relay
/// at `url`. Returns (B's, A's) device IDs.
async fn pair(url: &str, b_dir: &Path, a_dir: &Path) -> (DeviceId, DeviceId) {
    let (b_dd, a_dd) = (DataDir::new(b_dir), DataDir::new(a_dir));
    let (b_id, _) = b_dd.identity(Timestamp::now()).unwrap();
    let (a_id, _) = a_dd.identity(Timestamp::now()).unwrap();
    let opts = pairing::Options::default();
    let mut bc = Client::connect(url, b_id.device.signing_key(), &ClientOptions::default())
        .await
        .unwrap()
        .0;
    let mut ac = Client::connect(url, a_id.device.signing_key(), &ClientOptions::default())
        .await
        .unwrap()
        .0;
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
    (b_id.device.device_id(), a_id.device.device_id())
}

/// B's connector in process: one agent with one skill, on the stand-in
/// runtime `fake`, and a grant for `a` with that skill `auto`.
async fn start_b(b_dir: &Path, fake: &FakeAdapter, a: &DeviceId) -> Daemon {
    let agents = vec![AgentSpec {
        id: "research".into(),
        name: Some("Research assistant".into()),
        description: Some("Summarises things.".into()),
        skills: vec![SkillSpec {
            id: "summarise".into(),
            name: Some("Summarise".into()),
            description: Some("Summarise a text".into()),
            tags: vec![],
        }],
        mode3: None,
    }];
    let mut o = DaemonOptions::new(b_dir.to_path_buf(), agents, Arc::new(fake.clone()));
    o.tick = Duration::from_millis(100);
    o.orchestrator.ready_poll = Duration::from_millis(10);
    let d = Daemon::start(o).unwrap();
    assert!(d.wait_ready(T).await, "daemon reconciled");
    assert!(d.wait_connected(T).await, "daemon connected");
    let spec = GrantSpec {
        skills: [(
            "summarise".to_owned(),
            batonly_core::grant::SkillPolicy::Auto,
        )]
        .into(),
        expect_new: true,
        ..GrantSpec::default()
    };
    let out = submit_command(
        b_dir,
        // As `batonly grant issue` queues it: with the person's yes.
        &batonly_connector::daemon::with_user_confirmation(
            &json!({"op": "grant.issue", "peer": a, "spec": spec}),
        ),
        T,
    )
    .await
    .unwrap();
    let CommandOutcome::Done(v) = out else {
        panic!("the daemon did not run the command")
    };
    assert_eq!(v["ok"], true, "{v}");
    d
}

fn batonly(dir: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_batonly"));
    // Never the login keychain or another OS key store (#285).
    c.env("BATONLY_KEY_STORE", "file")
        .env("BATONLY_DATA_DIR", dir)
        .env("BATONLY_RESULTS_DIR", dir.join("results"))
        // Never the developer's OpenRouter key or URL, and never a sandbox.
        .env_remove("BATONLY_OPENROUTER_MGMT_KEY_FILE")
        .env_remove("BATONLY_OPENROUTER_URL")
        .env("BATONLY_MSB", dir.join("no-msb-here"));
    c
}

/// A running `batonly task host`, and what it has written.
struct Host {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: mpsc::Receiver<Value>,
    /// The events read so far, oldest first.
    events: Vec<Value>,
    next_id: u64,
    log: PathBuf,
}

impl Host {
    /// Start it on `dir` and wait for its `ready` line.
    fn start(dir: &Path, extra: &[&str]) -> Self {
        let log = dir.join("host-stderr.log");
        let mut child = batonly(dir)
            .args(["task", "host"])
            .args(extra)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(std::fs::File::create(&log).unwrap())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                // Every line is one JSON value, in ASCII.
                assert!(line.is_ascii(), "{line}");
                // Where the model key is kept is never written.
                assert!(!line.contains("openrouter-mgmt"), "{line}");
                let v: Value = serde_json::from_str(&line)
                    .unwrap_or_else(|e| panic!("not a JSON line ({e}): {line}"));
                if tx.send(v).is_err() {
                    break;
                }
            }
        });
        let mut me = Self {
            stdin: child.stdin.take(),
            child,
            lines,
            events: Vec::new(),
            next_id: 0,
            log,
        };
        let first = me.next("the ready line");
        assert_eq!(
            first,
            json!({"event": "ready", "version": env!("CARGO_PKG_VERSION")})
        );
        me
    }

    fn said(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    fn next(&mut self, what: &str) -> Value {
        self.lines
            .recv_timeout(T)
            .unwrap_or_else(|e| panic!("waiting for {what}: {e}; stderr: {}", self.said()))
    }

    fn write(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().unwrap();
        stdin.write_all(line.as_bytes()).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
    }

    /// Send `cmd` with a fresh ID and return its answer; events that come
    /// first are kept.
    fn ask(&mut self, mut cmd: Value) -> Value {
        self.next_id += 1;
        let id = self.next_id;
        cmd["id"] = id.into();
        self.write(&cmd.to_string());
        let line = self.answer(&format!("the answer to {cmd}"));
        assert_eq!(line["id"], id, "{line}");
        line
    }

    /// The next answer line; events that come first are kept.
    fn answer(&mut self, what: &str) -> Value {
        loop {
            let line = self.next(what);
            if line.get("event").is_some() {
                self.events.push(line);
            } else {
                return line;
            }
        }
    }

    /// The result of `cmd`, which must succeed.
    fn ok(&mut self, cmd: Value) -> Value {
        let shown = cmd.to_string();
        let a = self.ask(cmd);
        assert_eq!(a["ok"], true, "{shown}: {a}; stderr: {}", self.said());
        a["result"].clone()
    }

    /// The first event, read already or still to come, that `is` holds for.
    fn event(&mut self, what: &str, is: impl Fn(&Value) -> bool) -> Value {
        if let Some(e) = self.events.iter().find(|e| is(e)) {
            return e.clone();
        }
        loop {
            let line = self.next(what);
            assert!(
                line.get("event").is_some(),
                "an answer nobody asked for: {line}"
            );
            self.events.push(line.clone());
            if is(&line) {
                return line;
            }
        }
    }

    /// The `task-updated` event that shows task `local_id` in `state`.
    fn task_in(&mut self, local_id: &str, state: &str) -> Value {
        let e = self.event(&format!("{local_id} {state}"), |e| {
            e["event"] == "task-updated"
                && e["task"]["local_id"] == local_id
                && e["task"]["state"] == state
        });
        e["task"].clone()
    }

    /// Close its input and wait for it to stop by itself: its exit code,
    /// and the lines it wrote after the last one read.
    fn end(mut self) -> (Option<i32>, Vec<Value>) {
        drop(self.stdin.take());
        let code = self.wait();
        let mut rest = Vec::new();
        while let Ok(line) = self.lines.recv_timeout(Duration::from_secs(5)) {
            rest.push(line);
        }
        (code, rest)
    }

    /// Wait for the process to end; it is never killed.
    fn wait(&mut self) -> Option<i32> {
        let start = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status.code();
            }
            assert!(
                start.elapsed() < T,
                "the host did not stop; stderr: {}",
                self.said()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Host {
    /// A test that failed half way: the end of its input stops the host.
    fn drop(&mut self) {
        drop(self.stdin.take());
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(20) {
            if !matches!(self.child.try_wait(), Ok(None)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// What a host that was stopped wrote after the last line read: events
/// at most, then `stopped` as the very last line.
fn assert_stopped_last(rest: &[Value], reason: &str) {
    let (last, before) = rest.split_last().expect("a last line");
    assert_eq!(
        *last,
        json!({"event": "stopped", "clean": true, "reason": reason}),
        "{rest:?}"
    );
    for line in before {
        assert!(
            line["event"].is_string() && line["event"] != "stopped",
            "{rest:?}"
        );
    }
}

fn run(dir: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    let out = batonly(dir)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_task_is_sent_completed_and_canceled_through_the_host() {
    let mut config = batonly_relay::config::Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        relay_id: "127.0.0.1".to_owned(),
        ..batonly_relay::config::Config::default()
    };
    config.blobs.backend = batonly_relay::config::BlobBackend::Memory;
    let relay = batonly_relay::start(
        config,
        Arc::new(MemoryMailbox::new()),
        Arc::new(SystemClock),
    )
    .await
    .unwrap();
    let (b_tmp, a_tmp) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (b, a) = (b_tmp.path().to_owned(), a_tmp.path().to_owned());
    let (b_id, a_id) = pair(&relay.ws_url(), &b, &a).await;
    let fake = FakeAdapter::new(
        AdapterCapabilities {
            cancel: CancelSupport::Stops,
            poll_interval: Duration::from_millis(5),
            ..openclaw_like()
        },
        Arc::new(batonly_connector::clock::SystemClock),
    );
    fake.set_default(Behaviour::complete_text("Five bullet points."));
    let daemon = start_b(&b, &fake, &a_id).await;

    let runtime = fake.clone();
    tokio::task::spawn_blocking(move || {
        let fake = runtime;
        let mut host = Host::start(&a, &[]);

        // The agent arrives as it does in the app: by an event, then asked for.
        host.event("the agents", |e| e["event"] == "agents-updated");
        let deadline = Instant::now() + T;
        let agent = loop {
            let agents = host.ok(json!({"cmd": "list_agents"}));
            if let Some(agent) = agents.as_array().and_then(|a| a.first()) {
                break agent.clone();
            }
            assert!(Instant::now() < deadline, "no agent arrived");
            std::thread::sleep(Duration::from_millis(100));
        };
        assert_eq!(agent["key"], format!("{b_id}/research"));
        assert_eq!(agent["peer_name"], "B");
        assert_eq!(agent["modes"], json!([1]));

        // It holds A's side of the data directory as the app does: another
        // command is refused, and told what to stop.
        let (code, _, err) = run(&a, &["task", "sync"]);
        assert_eq!(code, Some(2), "{err}");
        assert!(
            err.contains("`batonly task host` is using this data directory; stop it first (its `quit` command, or close its input)"),
            "{err}"
        );
        // What only reads the store works beside it.
        let (code, out, err) = run(&a, &["task", "list"]);
        assert_eq!((code, out.trim()), (Some(0), "No tasks."), "{err}");
        // A second host on it is refused before it reads a command.
        let (code, out, err) = run(&a, &["task", "host"]);
        assert_eq!((code, out.as_str()), (Some(2), ""), "{err}");
        assert!(
            err.contains("another `batonly` command is using") && err.contains("Quit it first"),
            "{err}"
        );

        // No key for the modes A pays for; where one would be is not said.
        let status = host.ok(json!({"cmd": "status"}));
        assert_eq!(status["model_key_missing"], true, "{status}");
        assert_eq!(status["relay"], json!({"clock_off": false}));
        assert_eq!(
            host.ok(json!({"cmd": "power_status"}))["running_turns"],
            0
        );
        assert_eq!(host.ok(json!({"cmd": "list_tasks"})), json!([]));

        // Send, by the device's name, and follow it to its result.
        let sent = host.ok(json!({
            "cmd": "send", "peer": "B", "agent": "research", "skill": "summarise",
            "text": "Summarise the report.", "mode": 1,
        }));
        let first = sent["local_id"].as_str().unwrap().to_owned();
        assert_eq!(sent["state"], Value::Null, "sending, not yet accepted");
        assert_eq!(sent["prompt"], "Summarise the report.");
        let done = host.task_in(&first, "TASK_STATE_COMPLETED");
        assert_eq!(done["artifacts"][0]["text"], "Five bullet points.");
        let stored = host.ok(json!({"cmd": "get_task", "local_id": first}));
        assert_eq!(stored["state"], "TASK_STATE_COMPLETED");
        assert_eq!(fake.submissions().len(), 1);

        // A task that keeps running is canceled.
        fake.set_default(Behaviour::Block);
        let sent = host.ok(json!({
            "cmd": "send", "agent_key": agent["key"], "skill": "summarise",
            "text": "Take your time", "mode": 1,
        }));
        let second = sent["local_id"].as_str().unwrap().to_owned();
        host.task_in(&second, "TASK_STATE_WORKING");
        let canceling = host.ok(json!({"cmd": "cancel", "local_id": second}));
        assert_eq!(canceling["local_id"], second.as_str());
        host.task_in(&second, "TASK_STATE_CANCELED");
        assert_eq!(fake.cancel_calls().len(), 1);

        // What the app refuses is refused, with nothing sent: a mode the
        // agent doesn't offer, a mode A pays for without a spend cap, an
        // ended task canceled again, a task or command that isn't there.
        for (refused, code, message) in [
            (
                json!({"cmd": "send", "peer": "B", "skill": "summarise", "text": "x", "mode": 3, "spend": "0.10", "keep_s": 120}),
                "internal",
                "Research assistant doesn't allow mode 3: choose a mode it lists",
            ),
            (
                json!({"cmd": "send", "peer": "B", "skill": "summarise", "text": "x", "mode": 2}),
                "spend_cap_missing",
                r#"spend_cap_missing {"field":"caps.spend_usd","mode":2}"#,
            ),
            (
                json!({"cmd": "cancel", "local_id": second}),
                "internal",
                "this task can't be canceled now: it is Canceled",
            ),
            (
                json!({"cmd": "resubmit", "local_id": first}),
                "internal",
                "B did not mark this task as one to resubmit",
            ),
        ] {
            let ans = host.ask(refused.clone());
            assert_eq!(ans["ok"], false, "{refused}: {ans}");
            assert_eq!(ans["error"]["code"], code, "{refused}: {ans}");
            assert_eq!(ans["error"]["message"], message, "{refused}: {ans}");
        }
        let ans = host.ask(json!({"cmd": "send", "peer": "B", "skill": "summarise", "text": "x", "mode": 2}));
        assert_eq!(
            ans["error"]["params"],
            json!({"field": "caps.spend_usd", "mode": 2})
        );
        let ans = host.ask(json!({"cmd": "send", "peer": "B", "text": "x", "mode": 1, "files": ["notes.txt"]}));
        assert_eq!(ans["error"]["code"], "bad_request", "{ans}");
        let ans = host.ask(json!({"cmd": "cancel", "local_id": "nope"}));
        assert_eq!(
            ans["error"],
            json!({"code": "internal", "message": "no such task: nope", "params": {"message": "no such task: nope"}})
        );
        let ans = host.ask(json!({"cmd": "mark_own_device", "device_id": b_id}));
        assert_eq!(ans["error"]["code"], "unknown_command");
        host.write("this is not JSON");
        let bad = host.answer("the bad line's answer");
        assert_eq!(bad.get("id"), None, "{bad}");
        assert_eq!(bad["error"]["code"], "bad_json", "{bad}");
        // Withdrawing a mark that was never set is allowed, as in the app.
        let ans = host.ask(json!({"cmd": "unmark_own_device", "device_id": b_id}));
        assert_eq!(ans["ok"], true, "{ans}");
        let tasks = host.ok(json!({"cmd": "list_tasks"}));
        let ids: Vec<&str> = tasks
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["local_id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, [second.as_str(), first.as_str()], "newest first");
        assert_eq!(fake.submissions().len(), 2);

        // `quit` is answered, then the backend stops and the process ends.
        let ans = host.ask(json!({"cmd": "quit"}));
        assert_eq!(ans["ok"], true);
        let stopped = host.event("stopped", |e| e["event"] == "stopped");
        assert_eq!(
            stopped,
            json!({"event": "stopped", "clean": true, "reason": "quit"})
        );
        assert_eq!(host.wait(), Some(0), "{}", host.said());
        let (code, rest) = host.end();
        assert_eq!((code, rest), (Some(0), Vec::new()));

        // The data directory is free again, and a new host has the tasks.
        // The end of its input stops it the same way.
        let mut host = Host::start(&a, &[]);
        let tasks = host.ok(json!({"cmd": "list_tasks"}));
        assert_eq!(tasks.as_array().unwrap().len(), 2);
        assert_eq!(
            host.ok(json!({"cmd": "get_task", "local_id": first}))["state"],
            "TASK_STATE_COMPLETED"
        );
        let (code, rest) = host.end();
        assert_eq!(code, Some(0));
        assert_stopped_last(&rest, "input_ended");
        let (code, _, err) = run(&a, &["task", "list"]);
        assert_eq!(code, Some(0), "{err}");
    })
    .await
    .unwrap();
    daemon.shutdown().await;
}

/// Started on a data directory it can't use, or with a model key address
/// that isn't allowed, it says why and hosts nothing.
#[test]
fn a_host_that_cannot_start_says_why() {
    let d = tempfile::tempdir().unwrap();
    let out = batonly(d.path())
        .args([
            "task",
            "host",
            "--openrouter-url",
            "https://example.com/api/v1",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("error: BATONLY_OPENROUTER_URL must be OpenRouter's own address"),
        "{err}"
    );
    // Nothing was opened there.
    assert!(!d.path().join("requester.sqlite").exists());

    // A fresh directory with no pair: it starts, answers and stops at the
    // end of its input.
    let mut host = Host::start(d.path(), &[]);
    assert_eq!(host.ok(json!({"cmd": "list_agents"})), json!([]));
    let a = host.ask(json!({"cmd": "send", "peer": "B", "text": "x", "mode": 1}));
    assert_eq!(
        a["error"],
        json!({"code": "internal", "message": "no such agent: B", "params": {"message": "no such agent: B"}})
    );
    let (code, rest) = host.end();
    assert_eq!(code, Some(0));
    assert_stopped_last(&rest, "input_ended");

    // It is hidden: not in the help, and still a command.
    let (code, out, _) = run(d.path(), &["task", "--help"]);
    assert_eq!(code, Some(0));
    // The subcommands the help lists, by name: `host` is not one of them.
    let listed: Vec<&str> = out
        .lines()
        .skip_while(|l| l.trim() != "Commands:")
        .skip(1)
        .take_while(|l| !l.trim().is_empty())
        .filter(|l| l.starts_with("  ") && !l.starts_with("   "))
        .filter_map(|l| l.split_whitespace().next())
        .collect();
    assert!(
        listed.contains(&"send") && listed.contains(&"cancel"),
        "{out}"
    );
    assert!(!listed.contains(&"host"), "{listed:?}");
    let (code, out, _) = run(d.path(), &["task", "host", "--help"]);
    assert_eq!(code, Some(0));
    assert!(out.contains("Host A's side"), "{out}");
}

/// The free-task commands over the real host: `ready` is still first, the
/// setting is off until set and persists across the host's restart, "send
/// again, you pay" for a task that does not exist is refused with nothing
/// minted, and a free send names no key.
#[test]
fn the_host_sets_and_shows_auto_pay_and_refuses_a_send_again_for_nothing() {
    let d = tempfile::tempdir().unwrap();
    let mut host = Host::start(d.path(), &[]);
    assert_eq!(
        host.ok(json!({"cmd": "auto_pay"})),
        json!({"provider": "openrouter", "enabled": false})
    );
    // Over the user's own ceiling, or a total below the cap: refused, and
    // still off.
    for bad in [
        json!({"cmd": "set_auto_pay", "spend": "0"}),
        json!({"cmd": "set_auto_pay", "spend": "10000"}),
        json!({"cmd": "set_auto_pay", "spend": "1", "daily": "0.5"}),
    ] {
        let a = host.ask(bad.clone());
        assert_eq!(a["ok"], false, "{bad}: {a}");
    }
    assert_eq!(host.ok(json!({"cmd": "auto_pay"}))["enabled"], false);
    let on = host.ok(json!({"cmd": "set_auto_pay", "spend": "0.25", "daily": "1.00"}));
    assert_eq!(on["enabled"], true, "{on}");
    assert_eq!(on["spend_usd"], "0.25");
    assert_eq!(on["daily_usd"], "1.00");
    // No task, no key: refused before any mint.
    let a = host.ask(json!({"cmd": "send_again_you_pay", "local_id": "nope", "spend": "0.25"}));
    assert_eq!(a["ok"], false, "{a}");
    let msg = a["error"]["message"].as_str().unwrap();
    assert!(!msg.contains("openrouter-mgmt"), "{msg}");
    // A free send to nobody: no key named, no mode needed.
    let a = host.ask(json!({"cmd": "send", "peer": "B", "text": "x", "payer": "them"}));
    assert_eq!(a["error"]["code"], "internal", "{a}");
    let (code, rest) = host.end();
    assert_eq!(code, Some(0));
    assert_stopped_last(&rest, "input_ended");

    // A new host on the same directory: still on, from the store.
    let mut host = Host::start(d.path(), &[]);
    assert_eq!(host.ok(json!({"cmd": "auto_pay"}))["spend_usd"], "0.25");
    let off = host.ok(json!({"cmd": "set_auto_pay", "spend": null}));
    assert_eq!(off, json!({"provider": "openrouter", "enabled": false}));
    let (code, rest) = host.end();
    assert_eq!(code, Some(0));
    assert_stopped_last(&rest, "input_ended");
}
