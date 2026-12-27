//! `batonly identity`: this computer replacing its own device key (#220)
//! through the binary, against an in-process relay. Starting a rotation
//! and stopping to wait for a device need a person at a terminal (a
//! pseudo-terminal here, Unix only), who types back the code shown.

// A, its peers b and c, a view v: short names read best.
#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::similar_names
)]
#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

#[cfg(unix)]
mod tty;

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use batonly_client::requester::Requester;
use batonly_core::crypto::{DeviceIdentity, DeviceKey};
use batonly_core::pairing::{Confirmation, PairingPayload};
use batonly_core::types::{DeviceId, Timestamp};
use batonly_relay::config::Config;
use batonly_relay::mailbox::MemoryMailbox;
use batonly_relay_client::client::{Client, Options};
use batonly_relay_client::clock::SystemClock;
use batonly_relay_client::device_dir::{DataDir, StoredPeer};
use batonly_relay_client::pairing::{self, Decision, Device, Inviter, Paired, PairingUi};
use serde_json::Value;

/// Longer than one run of the command may take (its resume stops after
/// 120 s): a run still going after this has hung, and the test says so.
const LIMIT: Duration = Duration::from_secs(180);

fn cmd(dir: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_batonly"));
    // Never the login keychain or another OS key store (#285).
    c.env("BATONLY_KEY_STORE", "file")
        .env("BATONLY_RESULTS_DIR", dir.join("results"))
        .env_remove("BATONLY_DATA_DIR")
        .env_remove("BATONLY_OPENROUTER_MGMT_KEY_FILE")
        .env_remove("BATONLY_OPENROUTER_URL")
        .arg("identity")
        .arg("--data-dir")
        .arg(dir)
        .args(args);
    c
}

/// `batonly identity --data-dir <dir> <args>` without a terminal (pipes),
/// failed clearly if it runs longer than [`LIMIT`].
fn run(dir: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    use std::process::Stdio;
    let child = cmd(dir, args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    finish(child, args)
}

/// Wait for `child` (running `args`), failing clearly after [`LIMIT`]: its
/// exit code, and what it wrote to standard output and standard error
/// (where they are pipes).
fn finish(mut child: std::process::Child, args: &[&str]) -> (Option<i32>, String, String) {
    // Read the pipes while it runs, so a full pipe can't stall it.
    fn drain(pipe: Option<impl std::io::Read + Send + 'static>) -> std::thread::JoinHandle<String> {
        std::thread::spawn(move || {
            let mut s = String::new();
            if let Some(mut p) = pipe {
                let _ = p.read_to_string(&mut s);
            }
            s
        })
    }
    let out = drain(child.stdout.take());
    let err = drain(child.stderr.take());
    let start = std::time::Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if start.elapsed() > LIMIT {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "`batonly identity {args:?}` hung for {LIMIT:?}: {}",
                err.join().unwrap()
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    (status.code(), out.join().unwrap(), err.join().unwrap())
}

/// Secret key material as it could be printed: a seed in hex (either
/// case), base64 and base64url, padded or not.
fn secret_forms(seed: &[u8]) -> Vec<String> {
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    let hex = seed.iter().fold(String::new(), |mut h, b| {
        use std::fmt::Write as _;
        let _ = write!(h, "{b:02x}");
        h
    });
    vec![
        hex.to_uppercase(),
        hex,
        STANDARD.encode(seed),
        STANDARD_NO_PAD.encode(seed),
        URL_SAFE.encode(seed),
        URL_SAFE_NO_PAD.encode(seed),
    ]
}

/// None of `seeds` appears in any of `texts`, in any of [`secret_forms`].
fn assert_no_secret(seeds: &[Vec<u8>], texts: &[&str]) {
    for seed in seeds {
        for form in secret_forms(seed) {
            for t in texts {
                assert!(!t.contains(&form), "key material was printed");
            }
        }
    }
}

/// The command with standard input on a terminal and standard error not,
/// or the reverse: its exit code and standard output.
#[cfg(unix)]
fn half_terminal(
    dir: &Path,
    args: &[&str],
    stdin_tty: bool,
    stderr_tty: bool,
) -> (Option<i32>, String) {
    use std::process::Stdio;
    let (_master, slave) = tty::open();
    let mut c = cmd(dir, args);
    c.stdin(if stdin_tty {
        Stdio::from(slave.try_clone().unwrap())
    } else {
        Stdio::null()
    })
    .stderr(if stderr_tty {
        Stdio::from(slave)
    } else {
        Stdio::piped()
    })
    .stdout(Stdio::piped());
    let (code, out, _) = finish(c.spawn().unwrap(), args);
    (code, out)
}

/// A relay URL that is not the test's relay (nothing listens there).
const FOREIGN: &str = "ws://127.0.0.1:9/v1/ws";

/// [`run`] with `--json`, parsed.
fn run_json(dir: &Path, args: &[&str]) -> (Option<i32>, Value, String) {
    let mut all = vec!["--json"];
    all.extend_from_slice(args);
    let (code, out, err) = run(dir, &all);
    let v = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out:?} / {err}"));
    (code, v, err)
}

/// On a terminal.
#[cfg(unix)]
fn tty(dir: &Path, args: &[&str]) -> tty::Tty {
    tty::spawn(cmd(dir, args))
}

/// The four-digit code a confirmation shows.
#[cfg(unix)]
fn shown_code(screen: &str) -> String {
    let at = screen.rfind("Type ").expect("the code is shown") + "Type ".len();
    let code: String = screen[at..].chars().take(4).collect();
    assert!(
        code.len() == 4 && code.bytes().all(|b| b.is_ascii_digit()),
        "{code:?}"
    );
    code
}

/// Run `args` at a terminal and type back the code it shows. Whether it
/// succeeded, its standard output, and the terminal.
#[cfg(unix)]
fn confirmed(dir: &Path, args: &[&str]) -> (bool, String, String) {
    let mut t = tty(dir, args);
    assert!(
        t.wait_for("to confirm, anything else to cancel:", LIMIT),
        "{}",
        t.screen()
    );
    let code = shown_code(&t.screen());
    t.send(format!("{code}\n").as_bytes());
    t.wait(LIMIT)
}

async fn start_relay() -> batonly_relay::Running {
    let config = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        relay_id: "127.0.0.1".to_owned(),
        ..Config::default()
    };
    batonly_relay::start(
        config,
        Arc::new(MemoryMailbox::new()),
        Arc::new(SystemClock),
    )
    .await
    .unwrap()
}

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

/// When every device here was made: the clock read once for the whole test
/// process, an hour back. A rotation starts later by the connector's or the
/// CLI's own clock, or at a time given as an offset from this one, so no test
/// depends on how far apart two clock reads are (#1119). An hour is well
/// inside the 30 days after which a key would be rotated by routine.
fn born() -> Timestamp {
    static BORN: std::sync::OnceLock<Timestamp> = std::sync::OnceLock::new();
    *BORN.get_or_init(|| Timestamp::now().plus_seconds(-3600))
}

fn device_key(dir: &Path) -> DeviceKey {
    let (id, _) = DataDir::new(dir).identity(born()).unwrap();
    DeviceKey::from_seed(&id.device.seed())
}

fn device_id(dir: &Path) -> DeviceId {
    device_key(dir).device_id()
}

/// Pair the device in `peer_dir` (named `peer_name`, the inviter) with A
/// in `a_dir`. Returns the peer's device ID.
async fn pair(url: &str, peer_dir: &Path, peer_name: &str, a_dir: &Path) -> DeviceId {
    let (p_dd, a_dd) = (DataDir::new(peer_dir), DataDir::new(a_dir));
    let (p_id, _) = p_dd.identity(born()).unwrap();
    let (a_id, _) = a_dd.identity(born()).unwrap();
    let opts = pairing::Options::default();
    let connect = |k: &DeviceKey| {
        let k = DeviceKey::from_seed(&k.seed());
        async move {
            Client::connect(url, k.signing_key(), &Options::default())
                .await
                .unwrap()
                .0
        }
    };
    let (mut pc, mut ac) = (connect(&p_id.device).await, connect(&a_id.device).await);
    let p_dev = Device {
        identity: &p_id,
        name: Some(peer_name),
        features: &[],
    };
    let a_dev = Device {
        identity: &a_id,
        name: Some("Alex's laptop"),
        features: &[],
    };
    let inviter = Inviter::open(&mut pc, p_dev, url, &opts).await.unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    let (p_ui, a_ui) = (SaveUi(p_dd), SaveUi(a_dd));
    let (pp, ap) = tokio::join!(
        inviter.run(&mut pc, p_dev, &p_ui, &opts),
        pairing::join(payload, &mut ac, a_dev, &a_ui, &opts),
    );
    pp.unwrap();
    ap.unwrap();
    pc.close().await;
    ac.close().await;
    p_id.device.device_id()
}

/// The device in `peer_dir` takes A (`a`) off its relay allowlist, as one
/// that unpaired it or is gone would: the relay then refuses what A's old
/// ID pushes to it.
async fn refuse_a(url: &str, peer_dir: &Path, a: &DeviceId) {
    let mut c = Client::connect(url, device_key(peer_dir).signing_key(), &Options::default())
        .await
        .unwrap()
        .0;
    c.peers_remove(a).await.unwrap();
    c.close().await;
}

/// The rotation's peer `id` in a `--json` view.
fn peer<'a>(v: &'a Value, id: &DeviceId) -> &'a Value {
    v["peers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["device_id"] == id.as_str())
        .unwrap_or_else(|| panic!("{id} not in {v}"))
}

fn keys(v: &Value) -> BTreeSet<String> {
    v.as_object().unwrap().keys().cloned().collect()
}

fn set(of: &[&str]) -> BTreeSet<String> {
    of.iter().map(|s| (*s).to_owned()).collect()
}

/// Starting a rotation needs a person who types back the code shown; then
/// it runs to the switch in one go, says what the paired devices must do,
/// and the paired device takes the new key. A finished rotation can't be
/// discarded.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn rotate_needs_a_person_and_runs_to_the_switch() {
    let relay = start_relay().await;
    let url = relay.ws_url();
    let (b_dir, a_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let b = Box::pin(pair(&url, b_dir.path(), "Sam's MacBook", a_dir.path())).await;
    let a = a_dir.path().to_owned();
    let old = device_id(&a);
    let old_seed = device_key(&a).seed().to_vec();

    let (a2, b2, old2, url2) = (a.clone(), b.clone(), old.clone(), url.clone());
    let (new, seeds) = tokio::task::spawn_blocking(move || {
        let (a, b, old, url) = (a2, b2, old2, url2);
        // Standard input a terminal and standard error not, or the reverse:
        // refused, with nothing made.
        for (stdin_tty, stderr_tty) in [(true, false), (false, true)] {
            let (code, out) = half_terminal(&a, &["--json", "rotate"], stdin_tty, stderr_tty);
            assert_eq!(code, Some(2), "{out}");
            let v: Value = serde_json::from_str(&out).unwrap();
            assert_eq!(v["code"], "needs_terminal", "{v}");
        }
        let (_, v, _) = run_json(&a, &["rotation"]);
        assert_eq!(v["rotation"], Value::Null, "{v}");

        // A "y", an Enter or a wrong code changes nothing.
        for answer in [&b"y\n"[..], b"\n", b"0000\n"] {
            let mut t = tty(&a, &["rotate"]);
            assert!(t.wait_for("to confirm", LIMIT), "{}", t.screen());
            t.send(answer);
            let (ok, _, screen) = t.wait(LIMIT);
            assert!(
                !ok && screen.contains("Not rotated. Nothing changed."),
                "{screen}"
            );
        }
        let (_, v, _) = run_json(&a, &["rotation"]);
        assert_eq!(v["rotation"], Value::Null, "{v}");
        assert_eq!(device_id(&a), old);

        let mut t = tty(&a, &["rotate"]);
        assert!(t.wait_for("to confirm", LIMIT), "{}", t.screen());
        let screen = t.screen();
        for said in [
            "Replace this computer's device key?",
            old.as_str(),
            "think this computer's device key was copied",
            "re-checks the safety code",
            "Tasks waiting to be sent",
            "may still trust the old key",
            "can't be undone",
            "\"Sam's MacBook\"",
            b.as_str(),
        ] {
            assert!(screen.contains(said), "{said:?} in {screen}");
        }
        t.send(format!("{}\n", shown_code(&screen)).as_bytes());
        let (ok, out, screen) = t.wait(LIMIT);
        assert!(ok, "{out}\n{screen}");
        let new = device_id(&a);
        assert_ne!(new, old);
        for said in [
            "Device key rotation: done",
            &format!("its device ID is now {new} (it was {old})"),
            "must re-check the safety code with this computer before it trusts it again",
            &format!("batonly pair confirm {new}"),
            "send them again after the re-check",
        ] {
            assert!(out.contains(said), "{said:?} in {out}");
        }
        // No key material of the old or the new key, in any form.
        let seeds = vec![old_seed, device_key(&a).seed().to_vec()];
        assert_no_secret(&seeds, &[&out, &screen]);

        // The status: done, the paired device sent the change.
        let (code, v, _) = run_json(&a, &["rotation"]);
        assert_eq!(code, Some(0));
        assert_no_secret(&seeds, &[&v.to_string()]);
        assert_eq!(
            keys(&v),
            set(&["rotation", "notices", "notices_unreadable"])
        );
        assert_eq!(v["notices_unreadable"], false);
        let r = &v["rotation"];
        assert_eq!(
            keys(r),
            set(&[
                "old_device_id",
                "new_device_id",
                "at",
                "step",
                "peers",
                "discardable",
                "reconnect",
                "relay"
            ])
        );
        assert_eq!(r["relay"], url.as_str());
        assert_eq!(r["step"], "done");
        assert_eq!(r["old_device_id"], old.as_str());
        assert_eq!(r["new_device_id"], new.as_str());
        assert_eq!(r["discardable"], false);
        let p = peer(r, &b);
        assert_eq!(p["status"], "accepted", "{p}");
        assert_eq!(p["name"], "Sam's MacBook");
        assert_eq!(p["rechecked"], false);
        assert_eq!(p["still_trusts_old_key"], false);
        assert!(p.get("stop_waiting").is_none(), "{p}");
        assert_eq!(v["notices"], Value::Array(Vec::new()));

        // Finished: not thrown away, and --resume needs no terminal.
        let (code, v, _) = run_json(&a, &["discard"]);
        assert_eq!(
            (code, v["code"].as_str()),
            (Some(2), Some("not_discardable"))
        );
        let (code, v, err) = run_json(&a, &["rotate", "--resume"]);
        assert_eq!(code, Some(0), "{v} {err}");
        assert_eq!(v["started"], false);
        assert_eq!(v["rotation"]["step"], "done");
        assert!(v.get("warning").is_none(), "{v}");
        assert_no_secret(&seeds, &[&v.to_string(), &err]);
        // What to do after the switch is said by the run that made it, not
        // again; nor is another relay taken after the switch.
        let (code, out, _) = run(&a, &["rotate", "--resume"]);
        assert_eq!(code, Some(0));
        assert!(!out.contains("must re-check"), "{out}");
        let (code, v, _) = run_json(&a, &["rotate", "--resume", "--relay", FOREIGN]);
        assert_eq!(
            (code, v["code"].as_str()),
            (Some(2), Some("rotation_other_relay")),
            "{v}"
        );
        (new, seeds)
    })
    .await
    .unwrap();

    // The paired device takes the change and waits for its user's re-check.
    let mut breq = Requester::open(b_dir.path()).unwrap();
    let mut bc = breq.connect(&url).await.unwrap();
    breq.sync(&mut bc, Duration::from_secs(2), |_| false, |_| {})
        .await
        .unwrap();
    bc.close().await;
    let pending = batonly_client::requester::pending_rotations(breq.store()).unwrap();
    assert!(pending.iter().any(|r| r.new == new), "{pending:?}");
    drop(breq);

    // The relay gone: a later --resume warns and still says done (exit 0),
    // as the run that made the switch does.
    relay.shutdown().await.unwrap();
    let a = a_dir.path().to_owned();
    tokio::task::spawn_blocking(move || {
        let (code, v, err) = run_json(&a, &["rotate", "--resume"]);
        assert_eq!(code, Some(0), "{v} {err}");
        assert_eq!(v["rotation"]["step"], "done");
        assert_eq!(v["warning"]["code"], "relay_unreachable", "{v}");
        assert!(err.contains("warning:"), "{err}");
        assert_no_secret(&seeds, &[&v.to_string(), &err]);
    })
    .await
    .unwrap();
}

/// A paired device whose relay refuses what A's old ID pushes holds the
/// rotation: a second `rotate` carries it on without a question, it can't
/// be thrown away once sent, and the user goes on by rotating without that
/// device (a confirmation that says what that means) or by unpairing it.
/// The excluded and the unpaired devices are noted as possibly still
/// trusting the old key, until dismissed.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_waiting_device_is_excluded_or_unpaired_by_the_user() {
    let relay = start_relay().await;
    let url = relay.ws_url();
    let (b_dir, c_dir, a_dir) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let b = Box::pin(pair(&url, b_dir.path(), "Sam's MacBook", a_dir.path())).await;
    let c = Box::pin(pair(&url, c_dir.path(), "Kim's PC", a_dir.path())).await;
    let a = a_dir.path().to_owned();
    let old = device_id(&a);
    refuse_a(&url, b_dir.path(), &old).await;
    refuse_a(&url, c_dir.path(), &old).await;

    tokio::task::spawn_blocking(move || {
        let (ok, out, screen) = confirmed(&a, &["rotate"]);
        assert!(!ok, "under way, not finished: exit 1\n{out}\n{screen}");
        assert!(out.contains("Device key rotation: waiting"), "{out}");
        assert!(out.contains("not known to be a failure"), "{out}");
        assert!(
            out.contains(&format!("batonly identity exclude {b}")),
            "{out}"
        );
        assert!(out.contains(&format!("batonly pair remove {b}")), "{out}");
        assert_eq!(device_id(&a), old, "not switched");

        // A second `rotate` carries it on, with no terminal and no question.
        let (code, v, err) = run_json(&a, &["rotate"]);
        assert_eq!(code, Some(1), "{v} {err}");
        assert_eq!(v["started"], false);
        let r = &v["rotation"];
        assert_eq!(r["step"], "waiting");
        for id in [&b, &c] {
            let p = peer(r, id);
            assert_eq!(p["status"], "waiting_for_relay", "{p}");
            assert_eq!(p["old_id_refused_unknown"], true, "{p}");
            assert_eq!(p["stop_waiting"], "cuts_off", "{p}");
            assert_eq!(p["applied"], false);
        }
        let relay_of_rotation = r["relay"].clone();
        assert_eq!(relay_of_rotation, url.as_str());
        // Carrying it on never moves to another relay than its own: refused
        // before anything is sent, and nothing changes.
        for args in [
            &["rotate", "--relay", FOREIGN][..],
            &["rotate", "--resume", "--relay", FOREIGN],
        ] {
            let (code, v, _) = run_json(&a, args);
            assert_eq!(
                (code, v["code"].as_str()),
                (Some(2), Some("rotation_other_relay")),
                "{v}"
            );
            assert_eq!(v["params"]["relay"], relay_of_rotation);
        }
        let (_, v, _) = run_json(&a, &["rotation"]);
        assert_eq!(v["rotation"]["step"], "waiting");
        for id in [&b, &c] {
            assert_eq!(peer(&v["rotation"], id)["status"], "waiting_for_relay");
        }
        assert_eq!(device_id(&a), old);
        // Its own relay named: carried on.
        let (code, v, _) = run_json(&a, &["rotate", "--relay", &url]);
        assert_eq!(
            (code, v["started"].as_bool()),
            (Some(1), Some(false)),
            "{v}"
        );
        // Sent: it only goes forward.
        let (code, v, _) = run_json(&a, &["discard"]);
        assert_eq!(
            (code, v["code"].as_str()),
            (Some(2), Some("not_discardable"))
        );
        assert!(v["message"].as_str().unwrap().contains("only goes forward"));

        // Rotating without a device needs a person too.
        let (code, v, _) = run_json(&a, &["exclude", b.as_str()]);
        assert_eq!(
            (code, v["code"].as_str()),
            (Some(2), Some("needs_terminal"))
        );
        for (stdin_tty, stderr_tty) in [(true, false), (false, true)] {
            let (code, out) = half_terminal(
                &a,
                &["--json", "exclude", b.as_str()],
                stdin_tty,
                stderr_tty,
            );
            assert_eq!(code, Some(2), "{out}");
            assert!(out.contains("needs_terminal"), "{out}");
        }
        // By its name: refused.
        let (ok, _, screen) = tty(&a, &["exclude", "Sam's MacBook"]).wait(LIMIT);
        assert!(!ok && screen.contains("not by its name"), "{screen}");

        // The confirmation says what it means; a wrong answer changes nothing.
        let mut t = tty(&a, &["exclude", b.as_str()]);
        assert!(t.wait_for("to confirm", LIMIT), "{}", t.screen());
        let screen = t.screen();
        for said in [
            "Stop waiting for \"Sam's MacBook\"",
            "not known to have taken this computer's new key",
            "may be cut off",
            "pair again",
            "may still trust this computer's old key",
            "Remove this computer on",
            &format!("batonly pair remove {b}"),
        ] {
            assert!(screen.contains(said), "{said:?} in {screen}");
        }
        t.send(b"y\n");
        let (ok, _, screen) = t.wait(LIMIT);
        assert!(
            !ok && screen.contains("The rotation still waits for it"),
            "{screen}"
        );
        let (_, v, _) = run_json(&a, &["rotation"]);
        assert_eq!(peer(&v["rotation"], &b)["status"], "waiting_for_relay");

        let (ok, out, screen) = confirmed(&a, &["exclude", &b.as_str()[..8]]);
        assert!(ok, "{out}\n{screen}");
        assert!(
            out.contains("no longer waits for \"Sam's MacBook\""),
            "{out}"
        );
        assert!(
            out.contains(
                "is not known to have taken this computer's new key and may still trust the old one"
            ),
            "{out}"
        );

        // The other one is unpaired, through the usual unpairing.
        let out = Command::new(env!("CARGO_BIN_EXE_batonly"))
            .env("BATONLY_KEY_STORE", "file")
            .env("BATONLY_RESULTS_DIR", a.join("results"))
            .env("BATONLY_DATA_DIR", &a)
            .args(["--json", "pair", "remove", c.as_str()])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let (_, v, _) = run_json(&a, &["rotation"]);
        let r = &v["rotation"];
        assert_eq!(peer(r, &b)["status"], "excluded");
        assert_eq!(peer(r, &b)["still_trusts_old_key"], true);
        assert!(peer(r, &b).get("stop_waiting").is_none());
        assert_eq!(peer(r, &c)["status"], "unpaired");
        // Not waited for any more: nothing to stop waiting for.
        let (ok, _, screen) = tty(&a, &["exclude", c.as_str()]).wait(LIMIT);
        assert!(!ok && screen.contains("does not wait for"), "{screen}");

        // Nothing holds it now: the switch.
        let (code, v, err) = run_json(&a, &["rotate"]);
        assert_eq!(code, Some(0), "{v} {err}");
        assert_eq!(v["rotation"]["step"], "done");
        assert_ne!(device_id(&a), old);
        let notices = v["notices"].as_array().unwrap();
        assert_eq!(notices.len(), 2, "{v}");
        let notice = |id: &DeviceId| {
            notices
                .iter()
                .find(|n| n["device_id"] == id.as_str())
                .unwrap_or_else(|| panic!("{id} in {v}"))
                .clone()
        };
        assert_eq!(notice(&b)["why"], "excluded");
        assert_eq!(notice(&b)["name"], "Sam's MacBook");
        assert_eq!(notice(&c)["why"], "unpaired");
        assert_eq!(keys(&notice(&b)), set(&["device_id", "name", "why", "at"]));

        // Listed, in words, until dismissed.
        let (code, out, _) = run(&a, &["notices"]);
        assert_eq!(code, Some(0));
        assert!(out.contains("may still trust the old one"), "{out}");
        assert!(
            out.contains("was unpaired while this computer changed its device key"),
            "{out}"
        );
        assert!(
            out.contains(&format!("batonly identity notices --dismiss {b}")),
            "{out}"
        );
        let (code, v, _) = run_json(&a, &["notices", "--dismiss", b.as_str()]);
        assert_eq!(code, Some(0), "{v}");
        assert_eq!(v["dismissed"], b.as_str());
        assert_eq!(v["device_unchanged"], true);
        assert_eq!(v["notices_unreadable"], false);
        assert_eq!(v["notices"].as_array().unwrap().len(), 1);
        assert_eq!(v["notices"][0]["device_id"], c.as_str());
        // Again, or by a prefix: no such notice.
        let (code, v, _) = run_json(&a, &["notices", "--dismiss", b.as_str()]);
        assert_eq!((code, v["code"].as_str()), (Some(2), Some("no_notice")));
        let (code, v, _) = run_json(&a, &["notices", "--dismiss", &c.as_str()[..8]]);
        assert_eq!((code, v["code"].as_str()), (Some(2), Some("no_notice")));
        let (_, v, _) = run_json(&a, &["notices"]);
        assert_eq!(v["notices"].as_array().unwrap().len(), 1);
    })
    .await
    .unwrap();
}

/// A rotation that was not sent to anyone (here, a pending key left by a
/// run that stopped right after making it) can be thrown away; with none
/// there is nothing to throw away.
#[tokio::test(flavor = "multi_thread")]
async fn only_a_rotation_never_sent_is_discarded() {
    let relay = start_relay().await;
    let url = relay.ws_url();
    let (b_dir, a_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let _b = Box::pin(pair(&url, b_dir.path(), "Sam's MacBook", a_dir.path())).await;
    let a = a_dir.path().to_owned();
    let old = device_id(&a);
    tokio::task::spawn_blocking(move || {
        let (code, v, _) = run_json(&a, &["discard"]);
        assert_eq!((code, v["code"].as_str()), (Some(2), Some("no_rotation")));
        // A --relay other than the paired devices' is refused before
        // anything is asked; their own is taken (then the terminal check).
        let (code, v, _) = run_json(&a, &["rotate", "--relay", FOREIGN]);
        assert_eq!(
            (code, v["code"].as_str()),
            (Some(2), Some("rotation_other_relay")),
            "{v}"
        );
        assert_eq!(v["params"]["relay"], url.as_str());
        let (code, v, _) = run_json(&a, &["rotate", "--relay", &url]);
        assert_eq!(
            (code, v["code"].as_str()),
            (Some(2), Some("needs_terminal")),
            "{v}"
        );

        let ks = DataDir::new(&a).key_store().unwrap();
        // After the keys' time by a fixed step, not by the clock.
        let now = born().plus_seconds(60);
        let pending = DeviceIdentity::begin_rotation(&ks, now, now).unwrap();
        let (_, v, _) = run_json(&a, &["rotation"]);
        let r = &v["rotation"];
        assert_eq!(r["step"], "register", "{v}");
        assert_eq!(r["discardable"], true);
        assert_eq!(r["new_device_id"], pending.new_id().as_str());
        assert_eq!(r["relay"], url.as_str());
        // Under way: carried on only over its own relay.
        let (code, v, _) = run_json(&a, &["rotate", "--relay", FOREIGN]);
        assert_eq!(
            (code, v["code"].as_str()),
            (Some(2), Some("rotation_other_relay")),
            "{v}"
        );
        let (code, out, _) = run(&a, &["rotation"]);
        assert_eq!(code, Some(0));
        assert!(out.contains("batonly identity discard"), "{out}");

        let (code, v, err) = run_json(&a, &["discard"]);
        assert_eq!(code, Some(0), "{v} {err}");
        assert_eq!(v["discarded"], true);
        assert!(DeviceIdentity::pending_rotation(&ks).unwrap().is_none());
        let (_, v, _) = run_json(&a, &["rotation"]);
        assert_eq!(v["rotation"], Value::Null);
        assert_eq!(device_id(&a), old);
        // --resume never starts one.
        let (code, v, _) = run_json(&a, &["rotate", "--resume"]);
        assert_eq!((code, v["code"].as_str()), (Some(2), Some("no_rotation")));
    })
    .await
    .unwrap();
}

/// A clock not after the newest time in this computer's encryption keys
/// refuses the rotation, saying until when, in text and as JSON
/// (`rotation_clock_behind`, `params.until`); nothing is made.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_clock_behind_the_keys_says_until_when() {
    let relay = start_relay().await;
    let url = relay.ws_url();
    let a_dir = tempfile::tempdir().unwrap();
    let a = a_dir.path().to_owned();
    // Keys made two days after the others here: ahead of this clock.
    let ahead = born().plus_seconds(2 * 86_400);
    let (id, _) = DataDir::new(&a).identity(ahead).unwrap();
    let until = id.enc_keys.newest_time().to_string();
    tokio::task::spawn_blocking(move || {
        let (ok, out, screen) = confirmed(&a, &["--json", "rotate", "--relay", &url]);
        assert!(!ok, "{out}\n{screen}");
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["code"], "rotation_clock_behind", "{v}");
        assert_eq!(v["params"]["until"], until.as_str(), "{v}");
        assert!(v["message"].as_str().unwrap().contains(&until), "{v}");

        let (ok, out, screen) = confirmed(&a, &["rotate", "--relay", &url]);
        assert!(!ok && out.is_empty(), "{out}");
        assert!(
            screen.contains(&format!(
                "error: this computer's clock is not after {until}"
            )),
            "{screen}"
        );
        let (_, v, _) = run_json(&a, &["rotation"]);
        assert_eq!(v["rotation"], Value::Null, "{v}");
    })
    .await
    .unwrap();
}

/// B's computer (a connector set up) goes through its running connector
/// (#279, PR 4): with none running, nothing is asked or changed, and the
/// answer says so; the steps that need a person are refused without one
/// first. A's `--relay` and `--dismiss` are refused on B.
#[test]
fn b_computer_goes_through_its_connector() {
    let d = tempfile::tempdir().unwrap();
    let conf = d.path().join("connector").join("connector.toml");
    std::fs::create_dir_all(conf.parent().unwrap()).unwrap();
    std::fs::write(&conf, "").unwrap();
    let id = "X0yH8EPS0japc8EkY2J8q_nelaPnf5JH13IR5IaKkWg";
    for (args, want) in [
        (&["rotate"][..], "connector_not_running"),
        (&["rotate", "--resume"], "connector_not_running"),
        (&["rotation"], "connector_not_running"),
        (&["exclude", id], "needs_terminal"),
        (&["discard"], "connector_not_running"),
        (&["notices"], "connector_not_running"),
        (&["notices", "--dismiss", id], "error"),
        (&["rotate", "--relay", FOREIGN], "error"),
    ] {
        let (code, v, _) = run_json(d.path(), args);
        assert_eq!(
            (code, v["code"].as_str()),
            (Some(2), Some(want)),
            "{args:?}"
        );
    }
    // Nothing of A's was made in the connector's folder.
    assert!(!d.path().join("requester.sqlite").exists());
}

/// Without a terminal, starting a rotation and rotating without a device
/// are refused, on every platform, and nothing is made. With no paired
/// device and no `--relay`, which relay to use is unknown.
#[test]
fn the_dangerous_steps_need_a_terminal() {
    let d = tempfile::tempdir().unwrap();
    let (code, out, err) = run(d.path(), &["rotate", "--relay", FOREIGN]);
    assert_eq!(code, Some(2), "{out} {err}");
    assert!(err.contains("needs a person at a terminal"), "{err}");
    let (code, v, _) = run_json(d.path(), &["rotate", "--relay", FOREIGN]);
    assert_eq!(
        (code, v["code"].as_str()),
        (Some(2), Some("needs_terminal"))
    );
    let (code, v, _) = run_json(d.path(), &["exclude", "abcd"]);
    assert_eq!(
        (code, v["code"].as_str()),
        (Some(2), Some("needs_terminal"))
    );
    let (_, v, _) = run_json(d.path(), &["rotation"]);
    assert_eq!(v["rotation"], Value::Null, "{v}");
    let (code, v, _) = run_json(d.path(), &["rotate"]);
    assert_eq!((code, v["code"].as_str()), (Some(2), Some("relay_unknown")));
}

/// A pairing session on this computer keeps a rotation from starting
/// (`rotation_pairing_running`), after the code was typed; nothing is made.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_pairing_session_keeps_a_rotation_from_starting() {
    let relay = start_relay().await;
    let url = relay.ws_url();
    let d = tempfile::tempdir().unwrap();
    let a = d.path().to_owned();
    let _ = DataDir::new(&a).identity(born()).unwrap();
    let guard = DataDir::new(&a).pairing_guard().unwrap();
    tokio::task::spawn_blocking(move || {
        let (ok, out, screen) = confirmed(&a, &["--json", "rotate", "--relay", &url]);
        assert!(!ok, "{out}\n{screen}");
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["code"], "rotation_pairing_running", "{v}");
        let (_, v, _) = run_json(&a, &["rotation"]);
        assert_eq!(v["rotation"], Value::Null, "{v}");
    })
    .await
    .unwrap();
    drop(guard);
}

/// With no paired device, `--relay` names the relay; the rotation stores
/// it and goes to the switch. A later `--resume` uses the stored relay
/// without being told, and refuses any other.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn with_no_paired_device_the_relay_named_is_stored() {
    let relay = start_relay().await;
    let url = relay.ws_url();
    let d = tempfile::tempdir().unwrap();
    let a = d.path().to_owned();
    let old = DataDir::new(&a)
        .identity(born())
        .unwrap()
        .0
        .device
        .device_id();
    tokio::task::spawn_blocking(move || {
        let (ok, out, screen) = confirmed(&a, &["rotate", "--relay", &url]);
        assert!(ok, "{out}\n{screen}");
        assert!(screen.contains("none is paired"), "{screen}");
        assert!(out.contains("No paired device was part of it"), "{out}");
        assert!(!out.contains("must re-check"), "{out}");
        assert_ne!(device_id(&a), old);

        let (code, v, err) = run_json(&a, &["rotate", "--resume"]);
        assert_eq!(code, Some(0), "{v} {err}");
        assert_eq!(v["rotation"]["relay"], url.as_str());
        assert_eq!(v["rotation"]["step"], "done");
        assert!(v.get("warning").is_none(), "{v}");
        let (code, v, _) = run_json(&a, &["rotate", "--resume", "--relay", FOREIGN]);
        assert_eq!(
            (code, v["code"].as_str()),
            (Some(2), Some("rotation_other_relay")),
            "{v}"
        );
        assert_eq!(v["params"]["relay"], url.as_str());
    })
    .await
    .unwrap();
}

/// Another program holding A's side of this data directory (the desktop
/// app, a `batonly task`): every identity command says so (`busy`).
#[test]
fn a_held_data_directory_is_busy() {
    let d = tempfile::tempdir().unwrap();
    let held = Requester::open(d.path()).unwrap();
    for args in [&["rotation"][..], &["rotate", "--resume"], &["notices"]] {
        let (code, v, _) = run_json(d.path(), args);
        assert_eq!(
            (code, v["code"].as_str()),
            (Some(2), Some("busy")),
            "{args:?}: {v}"
        );
        assert!(
            v["message"]
                .as_str()
                .unwrap()
                .contains("is using this data directory"),
            "{v}"
        );
    }
    drop(held);
    let (code, v, _) = run_json(d.path(), &["rotation"]);
    assert_eq!(code, Some(0), "{v}");
}
