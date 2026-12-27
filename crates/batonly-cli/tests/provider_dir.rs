//! Which data directory each command uses when none is given (#395/#396,
//! B half). Every test runs the real binary with a temporary `HOME` and
//! `BATONLY_DATA_DIR` removed, so only the shared resolver decides.

#![allow(clippy::many_single_char_names)]

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;

struct Out {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

fn run(home: &Path, env: Option<&Path>, stdin: Option<&str>, args: &[&str]) -> Out {
    let mut c = Command::new(env!("CARGO_BIN_EXE_batonly"));
    c.env("BATONLY_KEY_STORE", "file")
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env_remove("BATONLY_DATA_DIR")
        .env_remove("XDG_CONFIG_HOME")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    if let Some(e) = env {
        c.env("BATONLY_DATA_DIR", e);
    }
    let mut child = c.spawn().unwrap();
    if let Some(s) = stdin {
        child.stdin.take().unwrap().write_all(s.as_bytes()).unwrap();
    }
    let o = child.wait_with_output().unwrap();
    Out {
        code: o.status.code(),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        // The CLI's progress notices depend on timing.
        stderr: String::from_utf8_lossy(&o.stderr)
            .lines()
            .filter(|l| !l.ends_with("Waiting..."))
            .collect::<Vec<_>>()
            .join("\n"),
    }
}

fn home() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

fn old(h: &Path) -> PathBuf {
    h.join(".config").join("batonly")
}

fn new(h: &Path) -> PathBuf {
    h.join(".config").join("batonly-provider")
}

fn config(root: &Path) -> PathBuf {
    root.join("connector").join("connector.toml")
}

fn init(h: &Path, env: Option<&Path>) {
    let o = run(
        h,
        env,
        None,
        &[
            "connector",
            "init",
            "--runtime",
            "fake",
            "--agent",
            "research",
        ],
    );
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
}

fn doctor(h: &Path, env: Option<&Path>) -> (Out, Value) {
    let o = run(h, env, None, &["--json", "connector", "doctor"]);
    let v = serde_json::from_str(&o.stdout).unwrap_or(Value::Null);
    (o, v)
}

#[test]
fn a_fresh_install_sets_the_connector_up_in_batonly_provider() {
    let h = home();
    init(h.path(), None);
    assert!(config(&new(h.path())).is_file());
    // Never in, or beside the requester's folder.
    assert!(!old(h.path()).exists());
    let (_, v) = doctor(h.path(), None);
    assert_eq!(v["data_dir"]["source"], "provider");
    assert_eq!(
        Path::new(v["data_dir"]["path"].as_str().unwrap())
            .canonicalize()
            .unwrap(),
        new(h.path()).canonicalize().unwrap()
    );
    assert!(v["data_dir"]["notice"].is_null());
}

#[test]
fn an_old_connector_keeps_its_folder_after_an_empty_provider_folder_appears() {
    let h = home();
    let o = old(h.path());
    init(h.path(), Some(&o));
    let before = std::fs::read(config(&o)).unwrap();
    std::fs::create_dir_all(new(h.path()).join("connector")).unwrap();
    let (out, v) = doctor(h.path(), None);
    assert_eq!(v["data_dir"]["source"], "legacy", "{}", out.stdout);
    let notice = v["data_dir"]["notice"].as_str().unwrap();
    assert!(notice.contains("Nothing was moved"), "{notice}");
    // Text form: the folder, why, and the notice, once, on standard output.
    let t = run(h.path(), None, None, &["connector", "doctor"]);
    assert!(t.stdout.contains("Data directory:"), "{}", t.stdout);
    assert!(t.stdout.contains("kept from before"), "{}", t.stdout);
    assert_eq!(t.stdout.matches("Nothing was moved").count(), 1);
    assert!(!t.stderr.contains("Nothing was moved"), "{}", t.stderr);
    // Another command prints the notice once, on standard error.
    let p = run(h.path(), None, None, &["connector", "pending"]);
    assert_eq!(
        p.stderr.matches("Nothing was moved").count(),
        1,
        "{}",
        p.stderr
    );
    // The old config was never touched or moved, and nothing was written
    // into the empty new folder.
    assert_eq!(std::fs::read(config(&o)).unwrap(), before);
    assert!(!config(&new(h.path())).exists());
}

#[test]
fn both_folders_holding_a_connector_is_an_error_for_every_provider_command() {
    let h = home();
    init(h.path(), Some(&old(h.path())));
    init(h.path(), Some(&new(h.path())));
    for args in [
        &["connector", "pending"][..],
        &["connector", "doctor"][..],
        &["grant", "list"][..],
        &["starter", "key", "status"][..],
        &["pair", "list"][..],
    ] {
        let o = run(h.path(), None, None, args);
        assert_ne!(o.code, Some(0), "{args:?}");
        assert!(
            o.stderr.contains("won't pick one"),
            "{args:?}: {}{}",
            o.stdout,
            o.stderr
        );
    }
    // A flag or the environment still decides.
    let (_, v) = doctor(h.path(), Some(&new(h.path())));
    assert_eq!(v["data_dir"]["source"], "override");
}

#[test]
fn the_environment_override_is_used_for_both_roles() {
    let h = home();
    let e = h.path().join("elsewhere");
    init(h.path(), Some(&e));
    assert!(config(&e).is_file());
    assert!(!new(h.path()).exists() && !old(h.path()).exists());
    let (_, v) = doctor(h.path(), Some(&e));
    assert_eq!(v["data_dir"]["source"], "override");
}

#[test]
fn the_data_dir_flag_beats_everything() {
    let h = home();
    let d = h.path().join("flagged");
    let o = run(
        h.path(),
        None,
        None,
        &[
            "connector",
            "--data-dir",
            d.to_str().unwrap(),
            "init",
            "--runtime",
            "fake",
            "--agent",
            "research",
        ],
    );
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(config(&d).is_file() && !new(h.path()).exists());
    let o = run(
        h.path(),
        None,
        None,
        &[
            "--json",
            "connector",
            "--data-dir",
            d.to_str().unwrap(),
            "doctor",
        ],
    );
    let v: Value = serde_json::from_str(&o.stdout).unwrap();
    assert_eq!(v["data_dir"]["source"], "flag");
}

#[test]
fn starter_key_set_writes_in_the_providers_folder() {
    let h = home();
    // Fresh: the key file goes under batonly-provider, nothing under the old root.
    let o = run(
        h.path(),
        None,
        Some("sk-or-v1-not-a-real-key-for-a-test\n"),
        &["starter", "key", "set"],
    );
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    let in_new = new(h.path()).join("connector").join("starter-key");
    assert!(in_new.is_file());
    assert!(!old(h.path()).exists());
    // A legacy connector: its folder, with the notice.
    let h2 = home();
    init(h2.path(), Some(&old(h2.path())));
    let s = run(h2.path(), None, None, &["starter", "key", "status"]);
    assert!(s.stderr.contains("Nothing was moved"), "{}", s.stderr);
    assert!(!new(h2.path()).exists());
}

/// The refusal of `batonly relay erase` on a computer that shares an agent (Dee's words, 16 Dec 2026, K4): no letter
/// for a person, so the old "B's computer" and "A's account" must be absent.
fn says_b_computer(o: &Out) -> bool {
    let all = format!("{}{}", o.stdout, o.stderr);
    assert!(
        !all.contains("B's computer") && !all.contains("A's account"),
        "{all}"
    );
    all.contains(
        "this computer shares an agent; for the sharing side use `batonly connector relay erase`",
    )
}

#[test]
fn one_test_decides_the_folder_and_every_b_computer_refusal() {
    // No connector anywhere: A's commands run on A's folder and the
    // requester's `identity` is not refused.
    let h = home();
    let a = run(h.path(), None, None, &["identity", "rotation"]);
    assert!(!says_b_computer(&a), "{}{}", a.stdout, a.stderr);
    assert!(!new(h.path()).exists());

    // After `connector init`, before the first run: config only.
    let h = home();
    init(h.path(), None);
    let args = &["relay", "erase", "--yes"][..];
    let o = run(h.path(), None, None, args);
    assert!(says_b_computer(&o), "{args:?}: {}{}", o.stdout, o.stderr);
    assert!(
        o.stderr.contains("--data-dir \"") && !o.stderr.contains("--data-dir ~"),
        "{}",
        o.stderr
    );
    // `identity` takes B's path there: it needs the connector (#279, PR 4).
    let o = run(h.path(), None, None, &["identity", "rotation"]);
    assert!(
        o.stderr.contains("the connector is not running"),
        "{}{}",
        o.stdout,
        o.stderr
    );

    // A connector run with --config elsewhere: only tasks.sqlite there.
    let h = home();
    let c = new(h.path()).join("connector");
    std::fs::create_dir_all(&c).unwrap();
    std::fs::write(c.join("tasks.sqlite"), b"").unwrap();
    let args = &["relay", "erase", "--yes"][..];
    let o = run(h.path(), None, None, args);
    assert!(says_b_computer(&o), "{args:?}: {}{}", o.stdout, o.stderr);
    let o = run(h.path(), None, None, &["identity", "rotation"]);
    assert!(
        o.stderr.contains("the connector is not running"),
        "{}{}",
        o.stdout,
        o.stderr
    );
    // Nothing of A's was created in the connector's folder.
    assert!(!new(h.path()).join("requester.sqlite").exists());
    assert!(!new(h.path()).join("keys").exists());
}

#[test]
fn init_says_when_the_old_folder_holds_pairs_that_are_not_carried_over() {
    let h = home();
    let peers = old(h.path()).join("peers");
    std::fs::create_dir_all(&peers).unwrap();
    std::fs::write(peers.join("someone.json"), b"{}").unwrap();
    let o = run(
        h.path(),
        None,
        None,
        &[
            "connector",
            "init",
            "--runtime",
            "fake",
            "--agent",
            "research",
        ],
    );
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(o.stderr.contains("nothing was moved"), "{}", o.stderr);
    // Nothing was moved or removed.
    assert!(peers.join("someone.json").is_file());
    assert!(config(&new(h.path())).is_file());
}

fn walk(p: &Path) -> Vec<(PathBuf, u64)> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(p).into_iter().flatten().flatten() {
        let m = e.metadata().unwrap();
        if m.is_dir() {
            out.extend(walk(&e.path()));
        } else {
            out.push((e.path(), m.len()));
        }
    }
    out
}

#[test]
fn a_requester_command_never_touches_the_providers_folder() {
    let h = home();
    init(h.path(), None);
    let snapshot = |p: &Path| {
        let mut v: Vec<_> = walk(p);
        v.sort();
        v
    };
    let before = snapshot(&new(h.path()));
    let results = h.path().join("results");
    let o = run(
        h.path(),
        None,
        None,
        &["--results-dir", results.to_str().unwrap(), "tasks"],
    );
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert_eq!(snapshot(&new(h.path())), before);
}
