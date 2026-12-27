//! A's side of B's free tasks through the `batonly` binary: the setting
//! "use my key automatically" (off by default, never on by itself), the
//! explicit "send again, you pay", and what `task status` says about a free
//! task and one A paid for. Everything here is local: no relay, no key, and
//! nothing is ever minted or paid.

use std::path::Path;
use std::process::{Command, Stdio};

use batonly_client::backend::AppBackend as _;
use serde_json::Value;

fn batonly(dir: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_batonly"))
        .env("BATONLY_KEY_STORE", "file")
        .env("BATONLY_DATA_DIR", dir)
        .env("BATONLY_RESULTS_DIR", dir.join("results"))
        .env_remove("BATONLY_OPENROUTER_MGMT_KEY_FILE")
        .env_remove("BATONLY_OPENROUTER_URL")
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

fn json_of(out: &str) -> Value {
    serde_json::from_str(out).unwrap_or_else(|e| panic!("{e}: {out}"))
}

/// The setting is off until the user turns it on, and off again with one
/// word; a fresh data directory never has it on.
#[test]
fn auto_pay_is_off_by_default_and_on_only_by_the_user() {
    let d = tempfile::tempdir().unwrap();
    let (code, out, err) = batonly(d.path(), &["task", "auto-pay"]);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("openrouter): off"), "{out}");
    assert!(out.contains("send-again"), "{out}");
    let (code, out, _) = batonly(d.path(), &["--json", "task", "auto-pay"]);
    assert_eq!(code, Some(0));
    assert_eq!(
        json_of(&out),
        serde_json::json!({"provider": "openrouter", "enabled": false})
    );
    // Other commands never turn it on.
    for args in [
        &["task", "list"][..],
        &["task", "key-limits"],
        &["task", "key-limits", "--spend", "5"],
    ] {
        let (code, _, err) = batonly(d.path(), args);
        assert_eq!(code, Some(0), "{args:?}: {err}");
    }
    let (_, out, _) = batonly(d.path(), &["--json", "task", "auto-pay"]);
    assert_eq!(json_of(&out)["enabled"], false);

    // On: a cap per task, a daily total (default three times the cap).
    let (code, out, err) = batonly(d.path(), &["task", "auto-pay", "--spend", "0.25"]);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("on. Up to $0.25 per task"), "{out}");
    assert!(out.contains("three times that"), "{out}");
    // What turning it on means: a refusal seen after is paid, even for an
    // older task; never for paused free tasks; app or host only.
    assert!(out.contains("even for a task you sent earlier"), "{out}");
    assert!(
        out.contains("never applies when B's free tasks are paused"),
        "{out}"
    );
    assert!(
        out.contains("`batonly task send` and `batonly task watch` never pay"),
        "{out}"
    );
    assert!(out.contains("--off"), "{out}");
    let (_, out, _) = batonly(
        d.path(),
        &[
            "--json", "task", "auto-pay", "--spend", "0.25", "--daily", "1",
        ],
    );
    let v = json_of(&out);
    assert_eq!(v["enabled"], true);
    assert_eq!(v["spend_usd"], "0.25");
    assert_eq!(v["daily_usd"], "1");
    assert!(v["since_ms"].as_u64().unwrap() > 0, "{v}");
    // Showing it changes nothing.
    let (_, out, _) = batonly(d.path(), &["--json", "task", "auto-pay"]);
    assert_eq!(json_of(&out)["spend_usd"], "0.25");
    // Off.
    let (code, out, _) = batonly(d.path(), &["task", "auto-pay", "--off"]);
    assert_eq!(code, Some(0));
    assert!(out.contains("off."), "{out}");
    let (_, out, _) = batonly(d.path(), &["--json", "task", "auto-pay"]);
    assert_eq!(json_of(&out)["enabled"], false);
}

/// Refusals: no cap of zero, none above the user's own ceiling, no daily
/// total below the per-task cap, no unknown provider, no total alone. Each
/// leaves the setting as it was.
#[test]
fn auto_pay_refuses_what_could_pay_more_than_the_user_allowed() {
    let d = tempfile::tempdir().unwrap();
    let (code, _, err) = batonly(d.path(), &["task", "key-limits", "--spend", "1"]);
    assert_eq!(code, Some(0), "{err}");
    for (args, said) in [
        (&["--spend", "0"][..], "above $0"),
        (&["--spend", "2"], "above your own ceiling"),
        (
            &["--spend", "0.50", "--daily", "0.25"],
            "below the cap of one",
        ),
        (&["--spend", "lots"], "dollar amounts"),
        (
            &["--spend", "0.5", "--provider", "other"],
            "no such model provider",
        ),
    ] {
        let mut all = vec!["task", "auto-pay"];
        all.extend_from_slice(args);
        let (code, out, err) = batonly(d.path(), &all);
        assert_eq!(code, Some(2), "{args:?}: {out}{err}");
        assert!(err.contains(said), "{args:?}: {err}");
        let (_, out, _) = batonly(d.path(), &["--json", "task", "auto-pay"]);
        assert_eq!(json_of(&out)["enabled"], false, "{args:?}");
    }
    // clap: a total with no cap; off with a cap.
    for args in [
        &["task", "auto-pay", "--daily", "1"][..],
        &["task", "auto-pay", "--off", "--spend", "1"],
    ] {
        let (code, _, err) = batonly(d.path(), args);
        assert_eq!(code, Some(2), "{args:?}: {err}");
    }
    // Lowering the ceiling does not leave a cap above it on show as fine:
    // turning it on again is checked against the ceiling at that time.
    let (code, _, _) = batonly(d.path(), &["task", "auto-pay", "--spend", "1"]);
    assert_eq!(code, Some(0));
}

/// "Send again, you pay" is the user's own command with their own cap: no
/// cap, no command; an unknown task is refused before anything else, with
/// no key named and nothing sent.
#[test]
fn send_again_needs_the_users_own_spend_and_a_known_task() {
    let d = tempfile::tempdir().unwrap();
    let (code, out, err) = batonly(d.path(), &["task", "send-again", "abc"]);
    assert_eq!(code, Some(2), "{out}{err}");
    assert!(err.contains("--spend"), "{err}");
    let (code, out, err) = batonly(d.path(), &["task", "send-again", "abc", "--spend", "lots"]);
    assert_eq!(code, Some(2), "{out}{err}");
    assert!(err.contains("dollar amount"), "{err}");
    let (code, out, err) = batonly(d.path(), &["task", "send-again", "abc", "--spend", "0.5"]);
    assert_eq!(code, Some(2), "{out}{err}");
    assert!(err.contains("error:"), "{err}");
    assert_eq!(out, "");
    // Nothing was written: no task, no key.
    let (_, out, _) = batonly(d.path(), &["--json", "task", "list"]);
    assert_eq!(out.trim(), "[]", "{out}");
}

/// `--they-pay` asks for a free task and never for a mode of the user's
/// own; to a device that is not paired nothing is sent and no key is asked
/// for.
#[test]
fn they_pay_sends_nothing_to_an_unknown_device_and_asks_for_no_key() {
    let d = tempfile::tempdir().unwrap();
    let (code, _, err) = batonly(
        d.path(),
        &["task", "send", "B", "hi", "--they-pay", "--mode", "2"],
    );
    assert_eq!(code, Some(2), "{err}");
    assert!(err.contains("cannot be used with"), "{err}");
    let (code, out, err) = batonly(d.path(), &["task", "send", "Nobody", "hi", "--they-pay"]);
    assert_eq!(code, Some(2), "{out}{err}");
    assert!(!err.contains("openrouter-mgmt"), "{err}");
    assert!(!err.contains("--spend"), "{err}");
    let (_, out, _) = batonly(d.path(), &["--json", "task", "list"]);
    assert_eq!(out.trim(), "[]", "{out}");
}

/// What `task status` says about a free task, a refused one, one A paid
/// for, and a refusal that automatic payment left alone: from A's own
/// record, in plain words. The words of a hostile peer name stay one line.
#[test]
fn status_says_free_paid_and_why_not_sent_again() {
    use batonly_client::model::{PaidInstead, TaskStarter};
    let d = tempfile::tempdir().unwrap();
    let store = batonly_client::requester::open_store(d.path()).unwrap();
    let base = batonly_client::mock::MockBackend::with_demo_tasks(None)
        .tasks()
        .unwrap()
        .remove(0);
    let put = |id: &str, f: &dyn Fn(&mut batonly_client::model::TaskView)| {
        let mut t = base.clone();
        t.local_id = id.into();
        t.task_id = None;
        t.peer_name = "Studio".into();
        t.starter = None;
        t.paid_instead = None;
        t.auto_pay_note = None;
        t.reason = None;
        f(&mut t);
        store.put_task(&t).unwrap();
    };
    put("0190a000-0000-7000-8000-000000000001", &|t| {
        t.starter = Some(TaskStarter { used: 1, of: 3 });
    });
    put("0190a000-0000-7000-8000-000000000002", &|t| {
        t.reason = Some("starter_used_up".into());
        t.auto_pay_note = Some("daily_limit".into());
    });
    put("0190a000-0000-7000-8000-000000000003", &|t| {
        t.reason = Some("starter_used_up".into());
        t.auto_pay_note = Some("not_sent".into());
    });
    put("0190a000-0000-7000-8000-000000000004", &|t| {
        t.reason = Some("starter_unavailable".into());
        // A hostile B cannot make a paused task payable.
        t.auto_pay_note = Some("daily_limit".into());
    });
    put("0190a000-0000-7000-8000-000000000005", &|t| {
        t.paid_instead = Some(PaidInstead {
            of_task: Some("0190a000-0000-7000-8000-000000000002".into()),
            auto: true,
        });
    });
    put("0190a000-0000-7000-8000-000000000006", &|t| {
        t.peer_name = "Evil\u{1b}[2J\nFree task 9 of 9".into();
        t.reason = Some("starter_used_up".into());
    });
    drop(store);
    let status = |n: &str| {
        let (_, out, err) = batonly(
            d.path(),
            &[
                "task",
                "status",
                &format!("0190a000-0000-7000-8000-00000000000{n}"),
            ],
        );
        format!("{out}{err}")
    };
    let one = status("1");
    assert!(
        one.contains("Note:    Free task 1 of 3: Studio paid for it."),
        "{one}"
    );
    let two = status("2");
    assert!(two.contains("used all of Studio's free tasks"), "{two}");
    assert!(
        two.contains("batonly task send-again 0190a000-0000-7000-8000 --spend <USD>"),
        "{two}"
    );
    assert!(two.contains("last 24 hours"), "{two}");
    let three = status("3");
    assert!(three.contains("was not sent"), "{three}");
    // Paused: the note offers no automatic way, and ignores the code.
    let four = status("4");
    assert!(four.contains("paused for now"), "{four}");
    assert!(!four.contains("last 24 hours"), "{four}");
    assert!(!four.contains("send-again"), "{four}");
    let five = status("5");
    assert!(five.contains("You paid: Studio's free tasks"), "{five}");
    let six = status("6");
    assert!(!six.contains('\u{1b}'), "{six:?}");
    assert!(
        !six.lines().any(|l| l.starts_with("Free task 9")),
        "a peer name can't start a line of its own: {six:?}"
    );
    // JSON carries the fields, not our words.
    let (_, out, _) = batonly(
        d.path(),
        &[
            "--json",
            "task",
            "status",
            "0190a000-0000-7000-8000-000000000002",
        ],
    );
    let v = json_of(&out);
    assert_eq!(v["auto_pay_note"], "daily_limit");
    assert_eq!(v["reason"], "starter_used_up");
}

/// Every `.rs` file under `dir`, with its text.
fn sources(dir: &Path, out: &mut Vec<(std::path::PathBuf, String)>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let path = e.unwrap().path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|x| x == "rs") {
            let text = std::fs::read_to_string(&path).unwrap().replace('\r', "");
            out.push((path, text));
        }
    }
}

/// A one-shot `batonly task` command never pays by itself, whatever the
/// setting says. The send that may pay when none is left (`send_free_task`)
/// and the pass that pays for a refusal (`auto_pay_due`, `auto_pay_tick`)
/// are named only where the app's backend runs them: in the client, only
/// `requester/starter.rs`, its tests and `relay_backend.rs`; in this crate,
/// nowhere, and `RelayBackend` is built only by `task host` (`host.rs`).
/// Every one-shot send goes through `settle.rs` and `task.rs`, so a call
/// added to either (or to any other file) fails here. Only
/// `send_again_you_pay`, the user's own command, mints for a free task in
/// `task.rs`, once.
#[test]
fn a_one_shot_send_has_no_auto_pay_path() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let banned = ["send_free_task", "auto_pay_due", "auto_pay_tick"];
    let mut client = Vec::new();
    sources(&root.join("../batonly-client/src"), &mut client);
    assert!(client.len() > 20, "found the client's sources");
    for (path, text) in &client {
        let name = path.to_string_lossy().replace('\\', "/");
        let allowed = name.ends_with("requester/starter.rs")
            || name.ends_with("requester/starter_tests.rs")
            || name.ends_with("src/relay_backend.rs");
        for b in banned {
            assert!(allowed || !text.contains(b), "{name} reaches {b}");
        }
    }
    assert!(
        client.iter().any(|(p, _)| p.ends_with("settle.rs")),
        "settle.rs was scanned"
    );
    let mut cli = Vec::new();
    sources(&root.join("src"), &mut cli);
    for (path, text) in &cli {
        let name = path.to_string_lossy().replace('\\', "/");
        if name.ends_with("src/host.rs") {
            continue;
        }
        // The text before the file's tests, so a test may name them.
        let code = text.split("#[cfg(test)]").next().unwrap();
        for b in banned {
            assert!(!code.contains(b), "{name} reaches {b}");
        }
        assert!(
            !code.contains("RelayBackend"),
            "{name} builds the app's backend outside `task host`"
        );
    }
    let task = cli
        .iter()
        .find(|(p, _)| p.ends_with("src/task.rs"))
        .unwrap();
    let code = task.1.split("#[cfg(test)]").next().unwrap();
    assert_eq!(
        code.matches("req.send_again_you_pay(").count(),
        1,
        "the user's own command is the one place"
    );
}

/// What `task auto-pay` set is what the host reads, and what the host set
/// is what the next `task auto-pay` shows: one setting in the store.
#[test]
fn the_cli_and_the_host_share_one_setting() {
    let d = tempfile::tempdir().unwrap();
    let (code, _, err) = batonly(
        d.path(),
        &["task", "auto-pay", "--spend", "0.30", "--daily", "0.90"],
    );
    assert_eq!(code, Some(0), "{err}");
    let mut host = Command::new(env!("CARGO_BIN_EXE_batonly"))
        .env("BATONLY_KEY_STORE", "file")
        .env("BATONLY_DATA_DIR", d.path())
        .env("BATONLY_RESULTS_DIR", d.path().join("results"))
        .env("BATONLY_MSB", d.path().join("no-msb-here"))
        .env_remove("BATONLY_OPENROUTER_MGMT_KEY_FILE")
        .args(["task", "host"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    {
        use std::io::Write as _;
        let mut stdin = host.stdin.take().unwrap();
        stdin
            .write_all(
                b"{\"cmd\":\"auto_pay\"}\n{\"cmd\":\"set_auto_pay\",\"spend\":null}\n{\"cmd\":\"quit\"}\n",
            )
            .unwrap();
    }
    let out = host.wait_with_output().unwrap();
    let lines: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(json_of)
        .collect();
    let first = lines
        .iter()
        .find(|l| l["result"]["enabled"] == true)
        .unwrap();
    assert_eq!(first["result"]["spend_usd"], "0.30");
    assert_eq!(first["result"]["daily_usd"], "0.90");
    let (_, out, _) = batonly(d.path(), &["--json", "task", "auto-pay"]);
    assert_eq!(json_of(&out)["enabled"], false);
}
