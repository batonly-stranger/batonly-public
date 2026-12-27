//! C79 (#1692): sharing cannot turn on from the terminal without the Beta
//! Terms record. `batonly connector run` asks once at a terminal; where
//! nobody can answer it refuses with the line that says how to accept.
//! The record is the app's (`<home>/.config/batonly/desktop-settings.json`
//! here, a temporary home).

#![cfg(unix)]

mod tty;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use batonly_connector::terms::{NOT_AGREED, Standing, VERSION, standing_in};

const LIMIT: Duration = Duration::from_secs(60);
const QUESTION: &str = "Do you agree to the Beta Terms? Type yes or no, then press Enter:";

struct Setup {
    _t: tempfile::TempDir,
    home: PathBuf,
    data: PathBuf,
}

impl Setup {
    /// A connector set up on the fake runtime, in a home of its own.
    fn new() -> Self {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        let data = t.path().join("data");
        std::fs::create_dir_all(&home).unwrap();
        let o = cmd(&home, &data, &["init", "--runtime", "fake"], true)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", text(&o));
        Self { _t: t, home, data }
    }

    fn record(&self) -> Vec<PathBuf> {
        vec![self.home.join(".config").join("batonly")]
    }
}

/// `batonly connector --data-dir <data> <args>` in `home`, with the fake
/// runtime's test opt-in when `fake`.
fn cmd(home: &Path, data: &Path, args: &[&str], fake: bool) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_batonly"));
    c.env_clear()
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin")
        .env("BATONLY_KEY_STORE", "file")
        .args(["connector", "--data-dir"])
        .arg(data)
        .args(args);
    if fake {
        c.env("BATONLY_ALLOW_FAKE_RUNTIME", "1");
    }
    c
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// Every path under `root`, sorted.
fn files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut todo = vec![root.to_path_buf()];
    while let Some(dir) = todo.pop() {
        for e in std::fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                todo.push(p.clone());
            }
            out.push(p.strip_prefix(root).unwrap().to_path_buf());
        }
    }
    out.sort();
    out
}

/// Where nobody can answer (no terminal: a service at sign-in, a script),
/// no question is shown, sharing does not start and nothing is set up; the
/// line says how to accept. `service install` refuses the same way and
/// writes no unit.
#[test]
fn nobody_to_answer_means_sharing_does_not_start() {
    let s = Setup::new();
    let before = files(&s.data);
    let o = cmd(&s.home, &s.data, &["run"], true)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.lines().any(|l| l == NOT_AGREED), "{err}");
    assert!(!err.contains(QUESTION), "{err}");
    // Nothing set up: only the time the refusal was written, so a
    // service started again every 30 seconds writes it once an hour.
    let mut kept = before.clone();
    kept.push(PathBuf::from("connector").join("terms-refused-at"));
    kept.sort();
    assert_eq!(files(&s.data), kept, "nothing set up");
    assert_eq!(standing_in(&s.record()), Standing::Never);
    // Refused again at once (a restart): the same exit, no second line.
    let o = cmd(&s.home, &s.data, &["run"], true)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(!text(&o).contains(NOT_AGREED), "{}", text(&o));

    let o = cmd(
        &s.home,
        &s.data,
        &["service", "install", "--no-start"],
        true,
    )
    .stdin(Stdio::null())
    .output()
    .unwrap();
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(
        String::from_utf8_lossy(&o.stderr)
            .lines()
            .any(|l| l == NOT_AGREED),
        "{}",
        text(&o)
    );
    assert_eq!(files(&s.home), Vec::<PathBuf>::new(), "no unit, no record");
}

/// At a terminal: Enter alone is not a yes, "no" leaves sharing off and
/// changes nothing.
#[test]
fn no_at_the_terminal_changes_nothing() {
    let s = Setup::new();
    let before = files(&s.data);
    let mut t = tty::spawn(cmd(&s.home, &s.data, &["run"], true));
    assert!(t.wait_for(QUESTION, LIMIT), "{}", t.screen());
    t.send(b"\n");
    assert!(
        t.wait_for("Please type yes or no.", LIMIT),
        "{}",
        t.screen()
    );
    t.send(b"no\n");
    let (ok, _, screen) = t.wait(LIMIT);
    assert!(!ok, "{screen}");
    assert!(screen.contains("https://batonly.ai/beta-terms"), "{screen}");
    assert!(screen.contains("https://batonly.ai/privacy"), "{screen}");
    assert!(
        screen.contains("Sharing stays off, and nothing was changed."),
        "{screen}"
    );
    assert_eq!(standing_in(&s.record()), Standing::Never);
    assert!(!s.home.join(".config").exists(), "nothing written");
    assert_eq!(files(&s.data), before, "nothing set up");
}

/// "yes" saves the app's record of the current version and the command
/// carries on (here to the fake runtime's refusal, the opt-in being off);
/// after that nobody is asked again, at a terminal or not.
#[test]
fn yes_saves_the_record_once() {
    let s = Setup::new();
    let mut t = tty::spawn(cmd(&s.home, &s.data, &["run"], false));
    assert!(t.wait_for(QUESTION, LIMIT), "{}", t.screen());
    t.send(b"yes\n");
    let (ok, _, screen) = t.wait(LIMIT);
    assert!(!ok, "{screen}");
    assert!(
        screen.contains("You agreed to the Beta Terms on "),
        "{screen}"
    );
    assert!(screen.contains("BATONLY_ALLOW_FAKE_RUNTIME=1"), "{screen}");
    assert_eq!(standing_in(&s.record()), Standing::Agreed);
    let saved: serde_json::Value = serde_json::from_slice(
        &std::fs::read(s.record()[0].join("desktop-settings.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(saved["terms"]["version"], VERSION);

    let t = tty::spawn(cmd(&s.home, &s.data, &["run"], false));
    let (_, _, screen) = t.wait(LIMIT);
    assert!(!screen.contains(QUESTION), "{screen}");
    assert!(screen.contains("BATONLY_ALLOW_FAKE_RUNTIME=1"), "{screen}");
    let o = cmd(&s.home, &s.data, &["run"], false)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!text(&o).contains(NOT_AGREED), "{}", text(&o));
}

/// A record of another version (the terms changed) asks again, saying
/// when the earlier one was agreed to.
#[test]
fn changed_terms_ask_again() {
    let s = Setup::new();
    let dir = &s.record()[0];
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(
        dir.join("desktop-settings.json"),
        r#"{"terms":{"version":"2026-11-24","accepted_at":1797294600}}"#,
    )
    .unwrap();
    let o = cmd(&s.home, &s.data, &["run"], true)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(text(&o).contains(NOT_AGREED), "{}", text(&o));
    let mut t = tty::spawn(cmd(&s.home, &s.data, &["run"], true));
    assert!(t.wait_for(QUESTION, LIMIT), "{}", t.screen());
    t.send(b"no\n");
    let (_, _, screen) = t.wait(LIMIT);
    assert!(
        screen.contains("The Beta Terms have changed since you agreed to them on "),
        "{screen}"
    );
    assert_eq!(
        standing_in(&s.record()),
        Standing::Changed {
            accepted_at: 1_797_294_600
        }
    );
}

/// The command the refusal names, `batonly connector service restart`, with
/// no sign-in service installed: after "yes" the answer is saved, and that
/// is said, not a failure. The service tools point at an empty folder, so
/// nothing of this computer's service manager is touched.
#[test]
fn restart_with_no_service_saves_the_answer_and_says_so() {
    let s = Setup::new();
    let tools = s.home.parent().unwrap().join("no-tools");
    std::fs::create_dir_all(&tools).unwrap();
    let mut c = cmd(&s.home, &s.data, &["service", "restart"], true);
    c.env("BATONLY_TEST_SERVICE_TOOL_DIR", &tools)
        .env("PATH", &tools);
    let mut t = tty::spawn(c);
    assert!(t.wait_for(QUESTION, LIMIT), "{}", t.screen());
    t.send(b"yes\n");
    let (ok, out, screen) = t.wait(LIMIT);
    assert!(ok, "{out}\n{screen}");
    assert!(
        out.contains(batonly_connector::terms::SAVED_NO_SERVICE),
        "{out}\n{screen}"
    );
    assert_eq!(standing_in(&s.record()), Standing::Agreed);
}
