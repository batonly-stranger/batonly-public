//! `batonly connector own`: the own-device mark on B's computer (Mode 3A).
//! Marking asks a person at a terminal (a pseudo-terminal here, Unix
//! only) and goes through the running connector; nothing skips the
//! question, and a pipe is refused. Withdrawing needs neither.

#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

#[cfg(unix)]
mod tty;

use std::io::Write;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use batonly_core::types::DeviceId;
use serde_json::Value;

/// `batonly connector --data-dir <dir> <args>`, not yet spawned.
fn connector_cmd(dir: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_batonly"));
    c.env("BATONLY_KEY_STORE", "file")
        .arg("connector")
        .arg("--data-dir")
        .arg(dir)
        .args(args);
    c
}

/// `batonly connector --data-dir <dir> <args>` on a terminal.
#[cfg(unix)]
fn tty(dir: &Path, args: &[&str]) -> tty::Tty {
    tty::spawn(connector_cmd(dir, args))
}

/// [`tty`], with `typed` typed at the terminal before the command starts.
#[cfg(unix)]
fn tty_typed(dir: &Path, args: &[&str], typed: &[u8]) -> tty::Tty {
    tty::spawn_typed(connector_cmd(dir, args), typed)
}

/// `batonly <group> --data-dir <dir> <args>`, with pipes for its input and
/// output.
fn batonly_in(group: &str, dir: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_batonly"));
    // Never the login keychain or another OS key store (#285).
    c.env("BATONLY_KEY_STORE", "file");
    c.arg(group)
        .arg("--data-dir")
        .arg(dir)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    c
}

fn batonly(dir: &Path, args: &[&str]) -> Command {
    batonly_in("connector", dir, args)
}

/// Wait for a child, killing it after `limit`.
fn wait(mut child: Child, limit: Duration) -> (bool, String, String) {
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
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// `batonly --json pair list` on `dir`.
fn list(dir: &Path) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_batonly"))
        .env("BATONLY_KEY_STORE", "file")
        .args(["--json", "pair", "--data-dir"])
        .arg(dir)
        .arg("list")
        .output()
        .unwrap();
    assert!(out.status.success());
    serde_json::from_slice(&out.stdout).unwrap()
}

/// `batonly pair list` on `dir`, as text.
fn list_text(dir: &Path) -> String {
    let out = batonly_in("pair", dir, &["list"]).output().unwrap();
    assert!(out.status.success());
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// B's data dir with the connector set up (fake runtime, agent
/// `research`) and Ann paired, verified with the current code: B's dir
/// and Ann's ID.
fn b_with_ann() -> (tempfile::TempDir, DeviceId) {
    use batonly_core::crypto::{DeviceKey, EncKeyStatement, EncryptionSecret};
    use batonly_core::pairing::{PeerRecord, Role, SafetyCode};
    use batonly_core::types::Timestamp;
    let b = tempfile::tempdir().unwrap();
    let init = Command::new(env!("CARGO_BIN_EXE_batonly"))
        .env("BATONLY_KEY_STORE", "file")
        .args(["connector", "--data-dir"])
        .arg(b.path())
        .args(["init", "--runtime", "fake", "--agent", "research"])
        .output()
        .unwrap();
    assert!(init.status.success());
    let key = DeviceKey::from_seed(&[9; 32]);
    let at = Timestamp::from_unix_seconds(1_800_000_009);
    let ann = batonly_relay_client::device_dir::StoredPeer {
        record: PeerRecord {
            device_id: key.device_id(),
            name: Some("Ann".to_owned()),
            enc_key: EncKeyStatement::sign(
                &key,
                &EncryptionSecret::from_bytes([5; 32]).public_key(),
                at,
            ),
            relay: "wss://relay.example/v1/ws".into(),
            versions: vec![1],
            features: Vec::new(),
            paired_at: at,
            safety_code: SafetyCode::from_hash(&[0; 64]),
            safety_code_verified: true,
            safety_code_version: 2,
            safety_code_verified_at: None,
            role: Role::Inviter,
            own_device: false,
            joined_by_link: false,
        },
        last_seq_sent: 0,
        last_seq_received: 0,
        seen: Vec::new(),
        peer_paired_at_ms: None,
    };
    batonly_relay_client::device_dir::DataDir::new(b.path())
        .save_peer(&ann)
        .unwrap();
    (b, ann.record.device_id)
}

/// B's record of the peer `id`, as its file has it.
fn record_of(dir: &Path, id: &batonly_core::types::DeviceId) -> batonly_core::pairing::PeerRecord {
    batonly_relay_client::device_dir::DataDir::new(dir)
        .load_peer(id)
        .unwrap()
        .unwrap()
        .record
}

/// Change B's record of the peer `id`.
fn change_record(
    dir: &Path,
    id: &batonly_core::types::DeviceId,
    change: impl FnOnce(&mut batonly_core::pairing::PeerRecord),
) {
    let dd = batonly_relay_client::device_dir::DataDir::new(dir);
    let mut stored = dd.load_peer(id).unwrap().unwrap();
    change(&mut stored.record);
    dd.save_peer(&stored).unwrap();
}

/// A connector on `dir`, in this process, with the fake runtime.
#[cfg(unix)]
async fn start_connector(dir: &Path) -> batonly_connector::daemon::Daemon {
    use batonly_connector::daemon::{AgentSpec, Daemon, DaemonOptions};
    use batonly_connector::runtime::fake::{FakeAdapter, openclaw_like};
    let fake = FakeAdapter::new(
        openclaw_like(),
        Arc::new(batonly_connector::clock::SystemClock),
    );
    let agents = vec![AgentSpec {
        id: "research".into(),
        name: None,
        description: None,
        skills: Vec::new(),
        mode3: None,
    }];
    let mut o = DaemonOptions::new(dir.to_path_buf(), agents, Arc::new(fake));
    o.tick = Duration::from_millis(100);
    let d = Daemon::start(o).unwrap();
    assert!(
        d.wait_ready(Duration::from_secs(60)).await,
        "connector ready"
    );
    d
}

/// `connector own` shows what the mark allows and asks at the terminal.
/// Only a yes typed after the question is on screen marks the pair,
/// through the running connector; `pair list` then shows the mark and how
/// to withdraw it, and `--clear` withdraws it without asking.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn connector_own_asks_at_a_terminal_and_only_a_yes_marks() {
    let (b, ann) = b_with_ann();
    let daemon = start_connector(b.path()).await;
    let (dir, id) = (b.path().to_owned(), ann.clone());
    tokio::task::spawn_blocking(move || {
        let limit = Duration::from_secs(90);
        // A no: nothing is marked.
        let mut t = tty(&dir, &["own", "Ann"]);
        assert!(t.wait_for("[y/N]", limit), "{}", t.screen());
        t.send(b"n\n");
        let (ok, _, screen) = t.wait(limit);
        assert!(!ok, "{screen}");
        assert!(screen.contains("Not marked. Nothing changed."), "{screen}");
        // What it showed before asking.
        for part in [
            "Mark this device as your own device?",
            "Device:     Ann",
            id.as_str(),
            "Safety words last compared: ",
            "1. Whose device.",
            "2. What it allows.",
            "3. Why it matters.",
            "4. Both devices, separately.",
            "5. Undoing it.",
            "Is this device yours, and do you want to mark it as your own?",
        ] {
            assert!(screen.contains(part), "missing {part:?} in:\n{screen}");
        }
        assert!(!record_of(&dir, &id).own_device);

        // The end of input is not a yes either.
        let mut t = tty(&dir, &["own", "Ann"]);
        assert!(t.wait_for("[y/N]", limit), "{}", t.screen());
        t.send(b"\x04");
        let (ok, _, screen) = t.wait(limit);
        assert!(!ok && screen.contains("Not marked."), "{screen}");
        assert!(!record_of(&dir, &id).own_device);

        // A yes typed before the question is on screen answers nothing:
        // it is discarded, and the answer typed afterwards counts. It is
        // typed before the command starts, so it is surely there when the
        // command discards what was typed ahead.
        let mut t = tty_typed(&dir, &["own", "Ann"], b"y\n");
        assert!(t.wait_for("[y/N]", limit), "{}", t.screen());
        t.send(b"n\n");
        let (ok, _, screen) = t.wait(limit);
        assert!(!ok && screen.contains("Not marked."), "{screen}");
        assert!(!record_of(&dir, &id).own_device);

        let mut t = tty(&dir, &["own", "Ann"]);
        assert!(t.wait_for("[y/N]", limit), "{}", t.screen());
        t.send(b"y\n");
        let (ok, out, screen) = t.wait(limit);
        assert!(ok, "{out}\n{screen}");
        assert!(out.contains("is now marked as your own device"), "{out}");
        assert!(record_of(&dir, &id).own_device);

        let text = list_text(&dir);
        assert!(
            text.contains("OWN DEVICE: marked as your own device"),
            "{text}"
        );
        assert!(
            text.contains(&format!("batonly connector own {id} --clear")),
            "{text}"
        );
        assert_eq!(list(&dir)[0]["own_device"], true);

        // Withdrawing asks nothing and needs no terminal.
        let cleared = batonly(&dir, &["own", id.as_str(), "--clear"])
            .output()
            .unwrap();
        let out = String::from_utf8_lossy(&cleared.stdout).into_owned();
        assert!(cleared.status.success(), "{out}");
        assert!(out.contains("no longer marked as your own device"), "{out}");
        assert!(!record_of(&dir, &id).own_device);
        assert_ne!(list(&dir)[0]["own_device"], true);
        assert!(!list_text(&dir).contains("OWN DEVICE"));
    })
    .await
    .unwrap();
    daemon.shutdown().await;
}

/// Marking needs a person at a terminal. A pipe that answers "yes" is
/// refused before anything is asked, whatever the environment says, and
/// no option answers the confirmation.
#[test]
fn connector_own_refuses_without_a_terminal_and_nothing_skips_the_confirmation() {
    let (b, ann) = b_with_ann();
    let skips: [&[(&str, &str)]; 2] = [
        &[],
        &[
            ("BATONLY_YES", "1"),
            ("BATONLY_ASSUME_YES", "1"),
            ("BATONLY_OWN_DEVICE", "1"),
            ("BATONLY_NONINTERACTIVE", "1"),
            ("CI", "true"),
        ],
    ];
    for env in skips {
        let mut c = batonly(b.path(), &["own", "Ann"]);
        c.envs(env.iter().copied());
        let mut child = c.spawn().unwrap();
        let _ = child.stdin.as_mut().unwrap().write_all(b"y\nyes\ny\n");
        let (ok, out, err) = wait(child, Duration::from_secs(30));
        assert!(!ok, "{env:?}: {out}");
        assert!(
            err.contains("marking a device as your own needs a person at a terminal"),
            "{env:?}: {err}"
        );
        assert!(err.contains("own_device_needs_terminal"), "{err}");
        assert!(!err.contains("[y/N]"), "asked without a terminal: {err}");
    }
    for flag in ["--yes", "-y", "--force", "--assume-yes", "--no-confirm"] {
        let out = batonly(b.path(), &["own", "Ann", flag]).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{flag}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("unexpected argument"),
            "{flag}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert!(!record_of(b.path(), &ann).own_device);
    assert_ne!(list(b.path())[0]["own_device"], true);
}

/// `batonly --json pair own` refuses with one JSON object on standard
/// output: `ok` false, the stable `code`, and `reason` mirroring it for
/// one release (#399). Without a terminal and for a device not paired.
#[test]
fn pair_own_json_refusals_carry_code_and_the_reason_mirror() {
    let (b, ann) = b_with_ann();
    for (peer, code) in [
        ("Ann", "own_device_needs_terminal"),
        ("Nobody", "own_device_not_paired"),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_batonly"))
            .env("BATONLY_KEY_STORE", "file")
            .args(["--json", "pair", "--data-dir"])
            .arg(b.path())
            .args(["own", peer])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{peer}");
        let v: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "{peer}: not one JSON object ({e}): {}",
                String::from_utf8_lossy(&out.stdout)
            )
        });
        assert_eq!(v["ok"], false, "{peer}: {v}");
        assert_eq!(v["code"], code, "{peer}: {v}");
        assert_eq!(v["reason"], v["code"], "{peer}: the mirror: {v}");
        assert!(v["error"].as_str().is_some_and(|e| !e.is_empty()), "{v}");
        assert_eq!(v["params"], serde_json::json!({}), "{peer}: {v}");
    }
    assert!(!record_of(b.path(), &ann).own_device);
}

/// Both standard input and standard error must be a terminal: with only
/// one of them on a terminal (the other a pipe), marking is refused before
/// anything is asked, a "y" waiting on either notwithstanding.
#[cfg(unix)]
#[test]
fn connector_own_refuses_when_only_one_of_input_and_error_output_is_a_terminal() {
    use std::io::Read as _;
    let (b, ann) = b_with_ann();
    for stdin_on_terminal in [true, false] {
        let (mut master, slave) = tty::open();
        let mut c = connector_cmd(b.path(), &["own", "Ann"]);
        c.stdout(Stdio::piped());
        if stdin_on_terminal {
            c.stdin(Stdio::from(slave)).stderr(Stdio::piped());
        } else {
            c.stdin(Stdio::piped()).stderr(Stdio::from(slave));
        }
        let mut child = c.spawn().unwrap();
        // The parent's end of the terminal goes with `c`.
        drop(c);
        if stdin_on_terminal {
            master.write_all(b"y\n").unwrap();
        } else {
            let _ = child.stdin.as_mut().unwrap().write_all(b"y\n");
        }
        // What the terminal shows, read until the child closes it.
        let (tx, rx) = std::sync::mpsc::channel();
        let mut reader = master.try_clone().unwrap();
        std::thread::spawn(move || {
            let mut screen = Vec::new();
            let mut buf = [0u8; 4096];
            while let Ok(n) = reader.read(&mut buf) {
                if n == 0 {
                    break;
                }
                screen.extend_from_slice(&buf[..n]);
            }
            let _ = tx.send(screen);
        });
        let (ok, out, err) = wait(child, Duration::from_secs(30));
        let screen = rx
            .recv_timeout(Duration::from_secs(30))
            .map(|s| String::from_utf8_lossy(&s).into_owned())
            .unwrap_or_default();
        let shown = format!("{err}{screen}");
        assert!(!ok, "stdin on a terminal: {stdin_on_terminal}: {out}");
        assert!(
            shown.contains("own_device_needs_terminal"),
            "stdin on a terminal: {stdin_on_terminal}: {shown}"
        );
        assert!(!shown.contains("[y/N]"), "asked: {shown}");
        assert!(!record_of(b.path(), &ann).own_device);
    }
}

/// With a connector running, `connector own <full device ID> --clear`
/// withdraws the mark also when the pair's record can't be read: the
/// connector ends the hold and saves the record once it can.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn connector_own_clear_by_full_id_works_while_the_record_cant_be_read() {
    let (b, ann) = b_with_ann();
    let daemon = start_connector(b.path()).await;
    let h = daemon.handle();
    let rec = record_of(b.path(), &ann);
    assert_eq!(
        h.set_own_device(
            &ann,
            &batonly_connector::daemon::own_device::Shown::of(&rec)
        )
        .await,
        Ok(false)
    );
    assert!(h.holds_own_device(&ann));
    let path = b.path().join("peers").join(format!("{ann}.json"));
    let good = std::fs::read(&path).unwrap();
    std::fs::write(&path, b"{").unwrap();
    let (dir, id) = (b.path().to_owned(), ann.clone());
    let out = tokio::task::spawn_blocking(move || {
        batonly(&dir, &["own", id.as_str(), "--clear"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "{text}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        text.contains("is no longer marked as your own device"),
        "{text}"
    );
    assert!(!h.holds_own_device(&ann));
    assert_eq!(
        h.wire()
            .meta(&format!("own_device_confirmed/{ann}"))
            .unwrap(),
        None
    );
    // Readable again (still marked in the file): saved without the mark.
    std::fs::write(&path, &good).unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    while record_of(b.path(), &ann).own_device {
        assert!(Instant::now() < deadline, "saved without the mark");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!h.holds_own_device(&ann));
    daemon.shutdown().await;
}

/// With no connector running, a withdrawal whose confirmation can't be
/// removed from the connector's store (here the store can't be opened) is
/// not reported as done: the record is saved without the mark, and the
/// command says what is left and exits non-zero.
#[test]
fn connector_own_clear_says_so_when_the_store_cant_be_updated() {
    let (b, ann) = b_with_ann();
    change_record(b.path(), &ann, |r| r.own_device = true);
    let store = batonly_connector::daemon::connector_dir(b.path()).join("wire.sqlite");
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", store.display()));
    }
    std::fs::create_dir_all(&store).unwrap();
    let out = batonly(b.path(), &["own", "Ann", "--clear"])
        .output()
        .unwrap();
    let (stdout, err) = (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    );
    assert_eq!(out.status.code(), Some(1), "{stdout}{err}");
    assert!(err.contains("the withdrawal is not complete"), "{err}");
    assert!(!stdout.contains("no longer marked"), "{stdout}");
    assert!(
        !record_of(b.path(), &ann).own_device,
        "the record is saved without the mark"
    );
}

/// When a key change or *Doesn't match* cleared the mark, `pair list`
/// says so under the pair (and `--json` gives the code) until B's user
/// marks it again or dismisses it with `--clear`.
#[test]
fn pair_list_tells_when_a_key_change_cleared_the_mark() {
    let (b, ann) = b_with_ann();
    let note = format!("own_device_cleared_by/{ann}");
    wire(b.path()).set_meta(&note, "key_change").unwrap();
    let text = list_text(b.path());
    assert!(
        text.contains(
            "own-device mark cleared by a key change; compare the safety words, then mark it again if it is yours"
        ),
        "{text}"
    );
    assert!(
        text.contains(&format!("batonly connector own {ann} --clear")),
        "{text}"
    );
    assert_eq!(list(b.path())[0]["own_device_cleared_by"], "key_change");
    wire(b.path()).set_meta(&note, "doesnt_match").unwrap();
    assert_eq!(list(b.path())[0]["own_device_cleared_by"], "doesnt_match");
    assert!(list_text(b.path()).contains("safety words don't match"));

    // Dismissed.
    let out = batonly(b.path(), &["own", "Ann", "--clear"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(wire(b.path()).meta(&note).unwrap(), None);
    assert!(!list_text(b.path()).contains("own-device mark cleared"));
    assert!(list(b.path())[0].get("own_device_cleared_by").is_none());
}

/// The confirmation is not offered for a pair that is unverified or
/// verified with the old code, nor while the connector, which alone knows
/// whether the pair is verified, is not running. Nothing is asked and
/// nothing is marked.
#[cfg(unix)]
#[test]
fn connector_own_is_not_offered_for_a_pair_that_is_not_verified_with_the_current_code() {
    let (b, ann) = b_with_ann();
    let run = |want: &str| {
        let (ok, out, screen) = tty(b.path(), &["own", "Ann"]).wait(Duration::from_secs(30));
        assert!(!ok, "{out}");
        assert!(screen.contains(want), "{want}: {screen}");
        assert!(!screen.contains("[y/N]"), "{screen}");
        assert!(!record_of(b.path(), &ann).own_device);
    };
    // Verified with the current code, but no connector runs.
    run("connector_not_running");
    change_record(b.path(), &ann, |r| r.safety_code_version = 1);
    run("own_device_old_safety_code");
    change_record(b.path(), &ann, |r| {
        r.safety_code_version = 2;
        r.safety_code_verified = false;
    });
    run("own_device_pair_unverified");
}

/// B's connector store on `dir`.
fn wire(dir: &Path) -> batonly_connector::daemon::wire::WireStore {
    batonly_connector::daemon::wire::WireStore::open(
        &batonly_connector::daemon::connector_dir(dir).join("wire.sqlite"),
    )
    .unwrap()
}

/// With no connector running, `connector own --clear` saves the record without
/// the mark itself (and leaves a note for the connector's log). A record
/// that can't be read is refused for a name or a partial ID, with the
/// reason shown; given the full device ID, the mark's confirmation is
/// removed from the connector's store all the same, which is what ends
/// the hold, and the command says the record itself is not saved.
#[test]
fn connector_own_clear_works_with_no_connector_running() {
    let (b, ann) = b_with_ann();
    change_record(b.path(), &ann, |r| r.own_device = true);
    assert!(list_text(b.path()).contains("OWN DEVICE"));

    let clear = || {
        let out = batonly(b.path(), &["own", "Ann", "--clear"])
            .output()
            .unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let (ok, out, err) = clear();
    assert!(ok, "{out}\n{err}");
    assert!(out.contains("no longer marked as your own device"), "{out}");
    assert!(!record_of(b.path(), &ann).own_device);
    let note = batonly_connector::daemon::wire::WireStore::open(
        &batonly_connector::daemon::connector_dir(b.path()).join("wire.sqlite"),
    )
    .unwrap()
    .meta(&format!("own_device_cleared_offline/{ann}"))
    .unwrap();
    assert!(note.is_some(), "noted for the connector's log");
    let (ok, out, _) = clear();
    assert!(
        ok && out.contains("was not marked as your own device"),
        "{out}"
    );

    // An unreadable record: refused, for marking and for withdrawing by
    // a name or a part of the ID.
    let confirmed = format!("own_device_confirmed/{ann}");
    wire(b.path()).set_meta(&confirmed, "{}").unwrap();
    let path = b.path().join("peers").join(format!("{ann}.json"));
    std::fs::write(&path, b"{").unwrap();
    let part = &ann.as_str()[..8];
    for args in [
        vec!["own", "Ann"],
        vec!["own", "Ann", "--clear"],
        vec!["own", part, "--clear"],
    ] {
        let out = batonly(b.path(), &args).output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(2), "{args:?}: {err}");
        assert!(err.contains("could not"), "{args:?}: {err}");
    }
    assert!(wire(b.path()).meta(&confirmed).unwrap().is_some());
    // By its full ID: the withdrawal is applied in the store.
    let out = batonly(b.path(), &["own", ann.as_str(), "--clear"])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(
        err.contains("the mark's confirmation is removed from the connector's store"),
        "{err}"
    );
    assert_eq!(wire(b.path()).meta(&confirmed).unwrap(), None);

    // A data directory with no connector set up: nothing to mark here.
    let a = tempfile::tempdir().unwrap();
    let out = batonly(a.path(), &["own", "Ann"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("no connector is set up"));
}
