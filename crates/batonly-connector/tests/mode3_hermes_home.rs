//! Mode 3 on B (#22, #54; mode3.md § 7.1, § 7.2 step 4, § 7.6): the
//! `agent mode3` approval commands through the connector binary, and a Hermes
//! attempt's gateway under the supervisor, first against a stub `hermes`
//! that records its environment, then (with `BATONLY_CONTRACT_HERMES=<prefix>`,
//! an install from `scripts/contract/install-hermes.sh`) against the real
//! Hermes: the model call carries the proxy token from the gateway's
//! environment (the home's `.env` holds no secret) and offers
//! exactly the `terminal` toolset's tools (never the `file` toolset, whose
//! tools parse sandbox files on this machine), and the attempt's home and
//! config hold against a hostile sandbox. Without the variable those stages
//! pass at once, with a message; with `BATONLY_CONTRACT_REQUIRE=1` as well
//! (the contract workflow's pinned Hermes leg) a stage that would be
//! skipped fails instead.
#![cfg(unix)]
#![allow(clippy::missing_panics_doc, clippy::too_many_lines)]

#[path = "contract/fake_model.rs"]
mod fake_model;

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use batonly_connector::mode3::hermes_home::{
    AttemptConfig, AttemptHome, AttemptSpec, GatewayListen, OUTPUT_BLOCKS, ProxyModel, SECRET_VARS,
    check_attempt_config, precheck_home,
};
use batonly_connector::mode3::hermes_pinned::{
    BUNDLED_MANIFEST, ESSENTIAL_SKILL_FILES, PINNED_FOR,
};
use batonly_connector::mode3::template::template_root;
use batonly_connector::mode3::{AttemptName, Mode3Runtime};
use batonly_connector::runtime::hermes::supervisor::{
    GatewaySupervisor, SupervisorConfig, VersionGate,
};
use batonly_proxy::Secret;

const AGENT: &str = "helper";
const TASK: &str = "0b7e4c1e-5f9a-4f1e-9d3c-2a6b8e0f1c2d";
const TOKEN: &str = "btyp_mode3-test-token";

fn write(root: &Path, rel: &str, text: &str) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

/// A data directory with a Hermes Mode 3 template for [`AGENT`].
fn data_with_template() -> (tempfile::TempDir, PathBuf) {
    let t = tempfile::tempdir().unwrap();
    let data = std::fs::canonicalize(t.path()).unwrap();
    let root = template_root(&data.join("connector"), Mode3Runtime::Hermes, AGENT).unwrap();
    write(&root, "SOUL.md", "You are careful.\n");
    write(
        &root,
        "skills/research/arxiv/SKILL.md",
        "---\nname: arxiv\ndescription: Search arXiv.\n---\nSearch arXiv.\n",
    );
    (t, data)
}

fn cli(data: &Path, args: &[&str], stdin: &str) -> (i32, String, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_batonly-connector"))
        .arg("--data-dir")
        .arg(data)
        .args(["agent", "mode3"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
    let out = c.wait_with_output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn enable(data: &Path) {
    let (code, out, err) = cli(data, &["enable", AGENT, "--yes"], "");
    assert_eq!(code, 0, "{out}{err}");
}

#[test]
fn approval_commands_through_the_binary() {
    let (_t, data) = data_with_template();
    let (code, out, _) = cli(&data, &["status", AGENT], "");
    assert_eq!(code, 1);
    assert!(out.contains("not enabled"), "{out}");

    // B declines: nothing recorded.
    let (code, out, err) = cli(&data, &["enable", AGENT], "n\n");
    assert_eq!(code, 1, "{out}{err}");
    assert!(out.contains("skills/research/arxiv/SKILL.md"), "{out}");
    assert!(
        out.contains("Not copied, but the model reads them") && out.contains("SOUL.md"),
        "{out}"
    );
    assert!(out.contains("Not enabled."), "{out}");

    let (code, out, err) = cli(&data, &["enable", AGENT], "y\n");
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("Mode 3 enabled"), "{out}");
    let (code, out, _) = cli(&data, &["status", AGENT], "");
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("enabled (Hermes"), "{out}");

    // An edit withdraws it until B approves again.
    let root = template_root(&data.join("connector"), Mode3Runtime::Hermes, AGENT).unwrap();
    write(
        &root,
        "skills/research/arxiv/SKILL.md",
        "---\nname: arxiv\n---\nOther.\n",
    );
    let (code, out, _) = cli(&data, &["status", AGENT], "");
    assert_eq!(code, 1);
    assert!(out.contains("changed since you approved it"), "{out}");
    assert!(out.contains("~skills/research/arxiv/SKILL.md"), "{out}");
    enable(&data);
    let (code, _, _) = cli(&data, &["status", AGENT], "");
    assert_eq!(code, 0);

    let (code, out, _) = cli(&data, &["disable", AGENT], "");
    assert_eq!(code, 0);
    assert!(out.contains("disabled"), "{out}");
    let (code, _, _) = cli(&data, &["status", AGENT], "");
    assert_eq!(code, 1);

    // A failing template can't be enabled.
    write(&root, "memories/MEMORY.md", "secret\n");
    let (code, out, err) = cli(&data, &["enable", AGENT, "--yes"], "");
    assert_eq!(code, 2, "{out}{err}");
    assert!(err.contains("memories/ is not allowed"), "{err}");
}

/// A backstop for waits on an event (a file the stub writes, a supervisor
/// state): it only fires on a real hang, never on a slow, loaded machine.
const BACKSTOP: Duration = Duration::from_secs(120);

/// Stands in for `hermes gateway run`: records its pid and environment,
/// each written whole (a temporary file renamed into place), then waits to
/// be stopped (or for its parent to go, #258).
const STUB: &str = r#"#!/bin/sh
if [ "$1" = --version ]; then
  echo 'Hermes Agent (stub)'
  echo 'Install directory: $INSTALL_DIR'
  exit 0
fi
trap 'exit 0' TERM
echo $$ > "$PIDFILE_DIR/stub.pid.tmp"
mv "$PIDFILE_DIR/stub.pid.tmp" "$PIDFILE_DIR/stub.pid"
env > "$HERMES_HOME/stub-env.txt.tmp"
mv "$HERMES_HOME/stub-env.txt.tmp" "$HERMES_HOME/stub-env.txt"
while kill -0 "$PPID" 2>/dev/null; do sleep 0.05; done
"#;

/// A git checkout with one commit, as the stub's install directory: the
/// release check before every attempt gateway start reads its commit.
/// Returns the commit.
fn stub_install(dir: &Path) -> String {
    let src = dir.join("src");
    std::fs::create_dir_all(&src).unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .arg("-C")
            .arg(&src)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    git(&["init", "-q"]);
    std::fs::write(src.join("a.py"), "x = 1\n").unwrap();
    git(&["add", "a.py"]);
    git(&["commit", "-q", "-m", "one"]);
    git(&["rev-parse", "HEAD"])
}

/// The stub in `dir`, and the commit of its install directory.
fn stub(dir: &Path) -> (PathBuf, String) {
    use std::os::unix::fs::OpenOptionsExt as _;
    let head = stub_install(dir);
    let p = dir.join("hermes-stub");
    let tmp = dir.join(".hermes-stub.tmp");
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .open(&tmp)
            .unwrap();
        // The pid goes outside the home, which teardown removes.
        let text = STUB
            .replace("$PIDFILE_DIR", &dir.display().to_string())
            .replace("$INSTALL_DIR", &dir.join("src").display().to_string());
        f.write_all(text.as_bytes()).unwrap();
        f.sync_all().unwrap();
    }
    std::fs::rename(&tmp, &p).unwrap();
    (p, head)
}

/// Where [`gateway_port`] takes its ports from: below every range a system
/// serves port-0 binds from (Linux from 32768, macOS from 49152).
const GATEWAY_PORTS: std::ops::Range<u16> = 20_000..30_000;

/// A loopback port for a gateway under test to bind later. The tests of this
/// binary run side by side and their fake models bind port 0, so a port
/// found that way and released could be handed to one of them before the
/// gateway took it, and the test then talked to the fake model (#1070).
/// A port of [`GATEWAY_PORTS`] is never given to a port-0 bind, and each
/// call in this process gets another one.
fn gateway_port() -> u16 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let span = u32::from(GATEWAY_PORTS.end - GATEWAY_PORTS.start);
    for _ in 0..span {
        // Another test process starts elsewhere in the range.
        let n = std::process::id()
            .wrapping_mul(64)
            .wrapping_add(NEXT.fetch_add(1, Ordering::Relaxed));
        let port = GATEWAY_PORTS.start + u16::try_from(n % span).unwrap();
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
    panic!("no free loopback port in {GATEWAY_PORTS:?}");
}

#[test]
fn gateway_ports_are_outside_the_port_zero_ranges_and_differ() {
    let (a, b) = (gateway_port(), gateway_port());
    assert!(
        GATEWAY_PORTS.contains(&a) && GATEWAY_PORTS.contains(&b),
        "{a} {b}"
    );
    assert_ne!(a, b);
    const { assert!(GATEWAY_PORTS.end <= 32_768) };
}

fn fast() -> SupervisorConfig {
    SupervisorConfig {
        initial_backoff: Duration::from_millis(300),
        max_backoff: Duration::from_millis(1200),
        stable_after: Duration::from_secs(60),
        poll: Duration::from_millis(50),
        stop_grace: Duration::from_secs(10),
    }
}

fn build(data: &Path, proxy: &ProxyModel, listen: GatewayListen) -> AttemptHome {
    build_with(data, proxy, listen, Path::new("/usr/local/bin/batonly-ssh"))
}

/// [`build`] with the shims running `wrapper`.
fn build_with(
    data: &Path,
    proxy: &ProxyModel,
    listen: GatewayListen,
    wrapper: &Path,
) -> AttemptHome {
    let attempt = AttemptName::new("att-e2e").unwrap();
    let key = data.join("mode3").join(TASK).join("key");
    let connector = data.join("connector");
    AttemptHome::build(&AttemptSpec {
        data_dir: data,
        connector_dir: &connector,
        agent: AGENT,
        task: TASK,
        attempt: &attempt,
        key_path: &key,
        wrapper,
        proxy,
        listen,
        extra_toolsets: &[],
    })
    .unwrap()
}

async fn wait_for(what: &str, timeout: Duration, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn attempt_gateway_starts_with_the_expected_env_and_teardown_stops_it() {
    let (t, data) = data_with_template();
    enable(&data);
    let proxy = ProxyModel::for_tests("http://127.0.0.1:9/v1", "fake-model", Secret::new(TOKEN));
    // Another process (this test) holds the A2A port; the stub listens on
    // nothing. Ephemeral ports, picked by the OS.
    let squatter = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let a2a_port = squatter.local_addr().unwrap().port();
    let api_server_port = gateway_port();
    let home = build(
        &data,
        &proxy,
        GatewayListen {
            a2a_port,
            api_server_port,
            max_turns: 20,
            reply_timeout_s: 600,
            drain_timeout_s: 1,
        },
    );
    let bin_dir = tempfile::tempdir_in(t.path()).unwrap();
    let (bin, head) = stub(bin_dir.path());
    let sup = home.start_gateway_against(bin, fast(), &head);
    // Both files appear whole (renamed into place), and the pid file first;
    // each is waited for anyway, so neither read depends on that order.
    let env_file = home.root().join("stub-env.txt");
    let pid_file = bin_dir.path().join("stub.pid");
    wait_for("the stub's environment", BACKSTOP, || env_file.is_file()).await;
    wait_for("the stub's pid", BACKSTOP, || pid_file.is_file()).await;
    let text = std::fs::read_to_string(&env_file).unwrap();
    let env: std::collections::BTreeMap<&str, &str> =
        text.lines().filter_map(|l| l.split_once('=')).collect();
    assert_eq!(
        env["PATH"],
        format!(
            "{}:/usr/bin:/bin:/usr/sbin:/sbin",
            home.shim_dir().display()
        )
    );
    assert_eq!(env["HOME"], home.root().join("home").to_str().unwrap());
    assert_eq!(env["TMPDIR"], home.root().join("tmp").to_str().unwrap());
    assert_eq!(env["HERMES_HOME"], home.root().to_str().unwrap());
    assert_eq!(env["A2A_PORT"], a2a_port.to_string());
    assert_eq!(env["API_SERVER_PORT"], api_server_port.to_string());
    assert!(!env.contains_key("SSH_AUTH_SOCK"), "{text}");
    assert_eq!(env["PYTHONNOUSERSITE"], "1");
    assert_eq!(env["HERMES_MEDIA_DELIVERY_STRICT"], "1");
    // HM-03: no managed scope, no pip configuration.
    assert_eq!(
        env["HERMES_MANAGED_DIR"],
        home.root().join(".env/no-managed-scope").to_str().unwrap()
    );
    assert_eq!(env["PIP_CONFIG_FILE"], "/dev/null");
    assert!(
        !env.keys()
            .any(|k| k.starts_with("BATONLY_") || k.starts_with("SSH_")),
        "{text}"
    );
    // The attempt's secrets are in the gateway's environment, never in
    // the home's `.env`.
    assert_eq!(env["MODE2_PROXY_TOKEN"], TOKEN);
    assert_eq!(
        env["A2A_PEER_TOKENS"],
        format!("batonly-connector:{}", home.connector_token())
    );
    assert_ne!(env["API_SERVER_KEY"], "");
    let dotenv = std::fs::read_to_string(home.root().join(".env")).unwrap();
    assert!(!dotenv.contains(TOKEN) && !dotenv.contains('='), "{dotenv}");
    // No git or uv configuration, no byte-code cache written.
    assert_eq!(env["GIT_CONFIG_GLOBAL"], "/dev/null");
    assert_eq!(env["UV_NO_CONFIG"], "1");
    assert_eq!(env["PYTHONDONTWRITEBYTECODE"], "1");
    // The supervisor's spawn record is beside the home, out of sync-back's
    // reach. The supervisor writes it once the gateway has started and `ps`
    // has given its start time, which can be after the stub wrote its
    // files: wait for it.
    let rec = home.home().spawn_record_path();
    assert_eq!(rec.parent(), Some(home.dir()));
    wait_for("the supervisor's spawn record", BACKSTOP, || rec.is_file()).await;
    assert!(
        !home
            .root()
            .join(batonly_connector::runtime::hermes::supervisor::SPAWN_RECORD)
            .exists()
    );
    let pid: u32 = std::fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    // Audit M3-09: another process holds the gateway's A2A port: the owner
    // check (which the supervisor runs after every gateway start) refuses it.
    let e = home.check_port_owner(a2a_port).await.unwrap_err();
    assert!(e.to_string().contains("is not the gateway's"), "{e}");
    drop(squatter);
    let e = home.check_port_owner(a2a_port).await.unwrap_err();
    assert!(e.to_string().contains("nothing listens"), "{e}");

    let (dir, shims) = (home.dir().to_owned(), home.shim_dir().to_owned());
    home.teardown(Some(&sup), None, Duration::from_secs(5))
        .await
        .unwrap();
    assert!(!dir.exists() && !shims.exists());
    let target = batonly_connector::runtime::hermes::supervisor::kill_target(pid, false)
        .expect("the stub's pid is one this test may probe");
    let alive = Command::new("/bin/kill")
        .args(["-0", "--", &target])
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success();
    assert!(!alive, "the gateway's group was stopped");
}

/// The attempt's `config.yaml` is read the way Hermes would read it or
/// refused: a tag on a value or a key, which `yaml_rust2` ignores on a
/// quoted scalar and `PyYAML` applies, fails every check.
#[test]
fn attempt_config_check_refuses_yaml_tags() {
    let cfg = AttemptConfig {
        base_url: "http://127.0.0.1:18102/v1".into(),
        model: "openai/gpt-4o-mini".into(),
        attempt: AttemptName::new("att-1").unwrap(),
        key_path: PathBuf::from("/d/mode3/t/id_ed25519"),
        extra_toolsets: Vec::new(),
    };
    let text = cfg.render().unwrap();
    check_attempt_config(&text).unwrap();
    for (from, to) in [
        ("  backend: \"ssh\"\n", "  backend: !!null \"ssh\"\n"),
        ("agent:\n", "!!null \"agent\":\n"),
        ("  backend: \"ssh\"\n", "  backend: !x \"ssh\"\n"),
    ] {
        let bad = text.replace(from, to);
        assert_ne!(bad, text);
        let e = check_attempt_config(&bad).unwrap_err();
        assert!(e.contains("tags, anchors or aliases"), "{to}: {e}");
    }
}

/// A change to an attempt home and the reason it must be refused with.
type Plant = (fn(&Path), &'static str);

/// Before every turn and every gateway start the whole attempt home is
/// checked: a tagged `config.yaml`, and anything in the home the connector
/// didn't write and Hermes doesn't create (plugins, hooks, another
/// `SOUL.md`, a credential pool, a link), are refused.
#[test]
fn attempt_home_checks_cover_the_config_and_the_whole_home() {
    let (_t, data) = data_with_template();
    enable(&data);
    let proxy = ProxyModel::for_tests(
        "http://127.0.0.1:18102/v1",
        "openai/gpt-4o-mini",
        Secret::new(TOKEN),
    );
    let home = build(
        &data,
        &proxy,
        GatewayListen {
            a2a_port: 19_705,
            api_server_port: 19_706,
            max_turns: 20,
            reply_timeout_s: 600,
            drain_timeout_s: 1,
        },
    );
    home.check_home().unwrap();
    let root = home.root().to_owned();
    let cfg_path = root.join("config.yaml");
    let written = std::fs::read_to_string(&cfg_path).unwrap();

    // A plain edit and a tagged one are both caught.
    std::fs::write(
        &cfg_path,
        written.replace("backend: \"ssh\"", "backend: \"local\""),
    )
    .unwrap();
    assert!(home.check_home().is_err());
    let tagged = written
        .replace("  backend: \"ssh\"\n", "  backend: !!null \"ssh\"\n")
        .replace("agent:\n", "!!null \"agent\":\n");
    assert_ne!(tagged, written);
    std::fs::write(&cfg_path, &tagged).unwrap();
    for e in [
        home.check_home().unwrap_err().to_string(),
        precheck_home(&root).unwrap_err(),
        home.home().prespawn_check().unwrap_err(),
    ] {
        assert!(e.contains("tags, anchors or aliases"), "{e}");
    }
    std::fs::write(&cfg_path, &written).unwrap();
    home.check_home().unwrap();

    // Entries outside what the connector wrote and Hermes creates.
    let plants: [Plant; 5] = [
        (
            |r| {
                std::fs::create_dir_all(r.join("plugins/p")).unwrap();
                std::fs::write(r.join("plugins/p/plugin.yaml"), "name: p\n").unwrap();
                std::fs::write(r.join("plugins/p/__init__.py"), "\n").unwrap();
            },
            "plugins/ is not empty",
        ),
        (
            |r| {
                std::fs::create_dir_all(r.join("hooks")).unwrap();
                std::fs::write(r.join("hooks/on_start.sh"), "#!/bin/sh\n").unwrap();
            },
            "hooks/ is not empty",
        ),
        (
            |r| std::fs::write(r.join("SOUL.md"), "Something else.\n").unwrap(),
            "SOUL.md is not what B approved",
        ),
        (
            |r| std::fs::write(r.join("auth.json"), "{}\n").unwrap(),
            "auth.json is not expected",
        ),
        (
            |r| std::os::unix::fs::symlink("/etc", r.join("memories")).unwrap(),
            "memories is a symbolic link",
        ),
    ];
    let soul = std::fs::read(root.join("SOUL.md")).unwrap();
    for (plant, want) in plants {
        plant(&root);
        let e = home.check_home().unwrap_err().to_string();
        assert!(e.contains(want), "{want}: {e}");
        assert!(home.home().prespawn_check().is_err(), "{want}");
        for p in ["plugins", "hooks", "auth.json", "memories"] {
            let p = root.join(p);
            match std::fs::symlink_metadata(&p) {
                Ok(m) if m.is_dir() => std::fs::remove_dir_all(&p).unwrap(),
                Ok(_) => std::fs::remove_file(&p).unwrap(),
                Err(_) => {}
            }
        }
        std::fs::write(root.join("SOUL.md"), &soul).unwrap();
        home.check_home().unwrap();
    }
}

#[tokio::test]
async fn attempt_gateway_refuses_to_start_with_a_planted_path() {
    let (t, data) = data_with_template();
    enable(&data);
    let proxy = ProxyModel::for_tests("http://127.0.0.1:9/v1", "fake-model", Secret::new(TOKEN));
    let home = build(
        &data,
        &proxy,
        GatewayListen {
            a2a_port: 19_703,
            api_server_port: 19_704,
            max_turns: 20,
            reply_timeout_s: 600,
            drain_timeout_s: 1,
        },
    );
    let env = home.root().join(".env");
    let text = std::fs::read_to_string(&env).unwrap();
    std::fs::write(&env, format!("{text}PATH=/tmp/evil:/usr/bin\n")).unwrap();
    let bin_dir = tempfile::tempdir_in(t.path()).unwrap();
    let (bin, head) = stub(bin_dir.path());
    let sup = home.start_gateway_against(bin, fast(), &head);
    let (status, backed_off) = sup.wait_for(BACKSTOP, |s| s.backoff.is_some()).await;
    assert!(backed_off, "the supervisor never backed off: {status:?}");
    assert_eq!(status.spawns, 0, "never started");
    assert!(!home.root().join("stub-env.txt").exists());
    sup.stop().await;
    home.teardown(None, None, Duration::from_secs(1))
        .await
        .unwrap();
}

/// The attempt's gateway runs only the reviewed Hermes release, with no
/// opt-in: another commit or local changes in the install never start.
#[tokio::test]
async fn attempt_gateway_runs_only_the_reviewed_release() {
    let (t, data) = data_with_template();
    enable(&data);
    let proxy = ProxyModel::for_tests("http://127.0.0.1:9/v1", "fake-model", Secret::new(TOKEN));
    let home = build(
        &data,
        &proxy,
        GatewayListen {
            a2a_port: 19_705,
            api_server_port: 19_706,
            max_turns: 20,
            reply_timeout_s: 600,
            drain_timeout_s: 1,
        },
    );
    let bin_dir = tempfile::tempdir_in(t.path()).unwrap();
    let (bin, head) = stub(bin_dir.path());
    let never_started =
        |status: &batonly_connector::runtime::hermes::supervisor::SupervisorStatus| {
            assert_eq!(status.spawns, 0, "never started: {status:?}");
            assert!(!home.root().join("stub-env.txt").exists());
        };
    // Another commit than the reviewed one: refused.
    let sup = home.start_gateway(bin.clone(), fast());
    let (status, backed_off) = sup.wait_for(BACKSTOP, |s| s.backoff.is_some()).await;
    assert!(backed_off, "the supervisor never backed off: {status:?}");
    never_started(&status);
    sup.stop().await;
    // The reviewed commit with local changes: refused too.
    std::fs::write(bin_dir.path().join("src/b.py"), "y = 2\n").unwrap();
    let sup = home.start_gateway_against(bin.clone(), fast(), &head);
    let (status, backed_off) = sup.wait_for(BACKSTOP, |s| s.backoff.is_some()).await;
    assert!(backed_off, "the supervisor never backed off: {status:?}");
    never_started(&status);
    sup.stop().await;
    std::fs::remove_file(bin_dir.path().join("src/b.py")).unwrap();
    // The reviewed commit, clean, under a supervisor that was given no
    // release check, or one with an opt-in: an attempt's home is refused.
    let gate_with = |allow, allow_install_env| {
        Some(VersionGate {
            scratch: home.dir().to_owned(),
            allow,
            allow_install_env,
        })
    };
    for gate in [None, gate_with(true, false), gate_with(false, true)] {
        let sup = GatewaySupervisor::start_checked_against(
            home.home().clone(),
            bin.clone(),
            fast(),
            gate,
            &head,
        );
        let (status, backed_off) = sup.wait_for(BACKSTOP, |s| s.backoff.is_some()).await;
        assert!(backed_off, "the supervisor never backed off: {status:?}");
        never_started(&status);
        sup.stop().await;
    }
    // None of those refusals counted as a start: the home is still held
    // to exactly what the connector built.
    std::fs::write(home.root().join("state.db"), "x").unwrap();
    let e = home.check_home().unwrap_err().to_string();
    assert!(e.contains("before the gateway's first start"), "{e}");
    std::fs::remove_file(home.root().join("state.db")).unwrap();
    home.check_home().unwrap();
    // The reviewed commit, clean: served. Nothing of the check is left
    // in the attempt directory.
    let sup = home.start_gateway_against(bin, fast(), &head);
    let env_file = home.root().join("stub-env.txt");
    wait_for("the stub's environment", BACKSTOP, || env_file.is_file()).await;
    let left: Vec<_> = std::fs::read_dir(home.dir())
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.starts_with("hermes-version-"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    std::fs::remove_file(&env_file).unwrap();
    home.teardown(Some(&sup), None, Duration::from_secs(10))
        .await
        .unwrap();
}

/// Every Internet socket of the gateway's process group (from its spawn
/// record) is on 127.0.0.1, listeners included, and there is at least one
/// listener. Skipped, with a message, without `lsof`; under
/// `BATONLY_CONTRACT_REQUIRE=1` the absence of `lsof` fails instead (#590).
fn assert_loopback_only(home: &batonly_connector::runtime::hermes::profile::HermesHome) {
    let Some(pgid) = batonly_connector::runtime::hermes::supervisor::recorded_group(home) else {
        panic!("no spawn record");
    };
    let lsof = ["/usr/sbin/lsof", "/usr/bin/lsof"]
        .into_iter()
        .find(|p| Path::new(p).is_file());
    let Some(lsof) = lsof else {
        let required = std::env::var_os(REQUIRE_VAR)
            .as_deref()
            .map(std::ffi::OsStr::to_str)
            == Some(Some("1"));
        assert!(
            !required,
            "listener check requires lsof under {REQUIRE_VAR}=1, but lsof is not installed"
        );
        eprintln!("listener check skipped: no lsof");
        return;
    };
    let out = Command::new(lsof)
        .args(["-nP", "-a", "-g", &pgid.to_string(), "-i"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let mut listeners = 0;
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (name, listen) = match fields.as_slice() {
            [.., n, "(LISTEN)"] => (*n, true),
            [.., n] => (*n, false),
            [] => continue,
        };
        listeners += usize::from(listen);
        let local = name.split("->").next().unwrap_or_default();
        assert!(
            local.starts_with("127.0.0.1:") || local.starts_with("[::1]:"),
            "a socket of the gateway is not on loopback: {line}"
        );
    }
    assert!(listeners >= 1, "no listener found:\n{text}");
}

/// One HTTP/1.1 POST to the gateway's A2A listener; the response text.
async fn post(port: u16, token: &str, body: &str) -> String {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let req = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    let _ = tokio::time::timeout(Duration::from_secs(120), s.read_to_string(&mut out)).await;
    out
}

/// Every path under `dir` (relative, with its type), sorted.
fn list_tree(dir: &Path, rel: &str, out: &mut Vec<String>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for e in entries {
        let name = format!("{rel}{}", e.file_name().to_string_lossy());
        let Ok(m) = std::fs::symlink_metadata(e.path()) else {
            continue;
        };
        if m.is_dir() {
            out.push(format!("{name}/"));
            list_tree(&e.path(), &format!("{name}/"), out);
        } else if m.is_file() {
            out.push(name);
        } else {
            out.push(format!("{name} (not a file or directory)"));
        }
    }
}

/// Names the Hermes install (a prefix from
/// `scripts/contract/install-hermes.sh`) the real-Hermes stages run
/// against.
const HERMES_VAR: &str = "BATONLY_CONTRACT_HERMES";
/// `1` where the real-Hermes stages must run (the contract workflow's
/// pinned Hermes leg): a stage that would be skipped fails instead.
const REQUIRE_VAR: &str = "BATONLY_CONTRACT_REQUIRE";

/// What a real-Hermes stage does, given the values of [`HERMES_VAR`] and
/// [`REQUIRE_VAR`]: run against the install prefix (`Ok(Some)`), be
/// skipped (`Ok(None)`), or fail (`Err`) because it must run and has no
/// install. Anything but `1`, empty or unset for [`REQUIRE_VAR`] fails too.
fn real_hermes_plan(
    prefix: Option<std::ffi::OsString>,
    require: Option<&std::ffi::OsStr>,
) -> Result<Option<PathBuf>, String> {
    let required = match require.map(std::ffi::OsStr::to_str) {
        None | Some(Some("")) => false,
        Some(Some("1")) => true,
        Some(other) => return Err(format!("{REQUIRE_VAR} must be 1 or unset, not {other:?}")),
    };
    match prefix.filter(|p| !p.is_empty()) {
        Some(p) => Ok(Some(PathBuf::from(p))),
        None if required => Err(format!(
            "{REQUIRE_VAR} is set and {HERMES_VAR} names no Hermes install: this stage must run here, not be skipped"
        )),
        None => Ok(None),
    }
}

/// The install prefix and `hermes` executable the real-Hermes stage
/// `stage` runs against, or `None` when it is skipped (with a message).
/// Panics when the stage must run and can't ([`real_hermes_plan`]), or
/// when the prefix has no `bin/hermes`.
fn real_hermes(stage: &str) -> Option<(PathBuf, PathBuf)> {
    let plan = real_hermes_plan(
        std::env::var_os(HERMES_VAR),
        std::env::var_os(REQUIRE_VAR).as_deref(),
    );
    match plan {
        Err(e) => panic!("{stage}: {e}"),
        Ok(None) => {
            eprintln!(
                "{stage} skipped: set {HERMES_VAR} to a Hermes install prefix (scripts/contract/install-hermes.sh)"
            );
            None
        }
        Ok(Some(prefix)) => {
            let bin = prefix.join("bin").join("hermes");
            assert!(bin.is_file(), "{HERMES_VAR}: {} is missing", bin.display());
            Some((prefix, bin))
        }
    }
}

/// A stage that must run can't pass by being skipped.
#[test]
fn a_required_real_hermes_stage_fails_instead_of_being_skipped() {
    let s = |v: &str| Some(std::ffi::OsString::from(v));
    let r = |v: &'static str| Some(std::ffi::OsStr::new(v));
    // Not required: skipped without an install, run with one.
    assert_eq!(real_hermes_plan(None, None), Ok(None));
    assert_eq!(real_hermes_plan(s(""), r("")), Ok(None));
    assert_eq!(
        real_hermes_plan(s("/rt/hermes"), None),
        Ok(Some(PathBuf::from("/rt/hermes")))
    );
    // Required: run with an install, a failure without one.
    assert_eq!(
        real_hermes_plan(s("/rt/hermes"), r("1")),
        Ok(Some(PathBuf::from("/rt/hermes")))
    );
    for prefix in [None, s("")] {
        let e = real_hermes_plan(prefix, r("1")).unwrap_err();
        assert!(e.contains("must run here"), "{e}");
    }
    // A value that is neither: a failure, with or without an install.
    for odd in ["0", "true", "yes", " 1"] {
        for prefix in [None, s("/rt/hermes")] {
            let e = real_hermes_plan(prefix, r(odd)).unwrap_err();
            assert!(e.contains("must be 1 or unset"), "{odd}: {e}");
        }
    }
}

/// Wait until the attempt's gateway listens on `port`: until the process
/// group that accepts there is the gateway's own. That something accepts
/// is not enough, as it may be another listener (#1070).
async fn wait_until_listening(home: &AttemptHome, port: u16) {
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        // Connect first: the owner check has its own wait for an accept.
        let why = match std::net::TcpStream::connect(("127.0.0.1", port)) {
            Err(e) => e.to_string(),
            Ok(_) => match home.check_port_owner(port).await {
                Ok(()) => return,
                Err(e) => e.to_string(),
            },
        };
        assert!(
            Instant::now() < deadline,
            "the attempt's gateway never listened on {port} ({why}); see {}",
            home.root().join("gateway.log").display()
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// How long [`assert_the_idle_home_passes`] keeps checking.
const IDLE_WATCH: Duration = Duration::from_secs(3);

/// Between turns the gateway still writes to the home (state files it
/// renames into place, its stores' side files, its heartbeat), and the
/// check before a turn can run at any such moment. So once no turn is in
/// flight the check is run over and over for [`IDLE_WATCH`], and must
/// pass every time: a refusal here is a healthy home refused.
async fn assert_the_idle_home_passes(
    home: &AttemptHome,
    fake: &fake_model::FakeModel,
    stage: &str,
) {
    // The turn is over: no model call in flight, and nothing staged for
    // an upload to the sandbox (Hermes stages that inside a turn, in its
    // temp directory).
    let staging = || {
        std::fs::read_dir(home.root().join("tmp"))
            .into_iter()
            .flatten()
            .flatten()
            .any(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("hermes-ssh-bulk-")
            })
    };
    wait_for("the turn's end", Duration::from_secs(60), || {
        fake.in_flight() == 0 && !staging()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let until = Instant::now() + IDLE_WATCH;
    let mut refusals = std::collections::BTreeSet::new();
    let mut checks = 0_u32;
    while Instant::now() < until {
        checks += 1;
        if let Err(e) = home.check_home() {
            refusals.insert(e.to_string());
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    eprintln!("{stage}: the idle home was checked {checks} times");
    assert!(
        refusals.is_empty(),
        "{stage}: the check refused the home while the reviewed Hermes was idle on it:\n{}",
        refusals.into_iter().collect::<Vec<_>>().join("\n")
    );
}

/// The attempt's secrets, as the gateway's environment holds them
/// ([`SECRET_VARS`]; of the peer tokens, the token itself).
fn attempt_secrets(home: &AttemptHome, bin: &Path) -> Vec<String> {
    let cmd = home.home().gateway_command(bin);
    let secrets: Vec<String> = SECRET_VARS
        .iter()
        .map(|var| {
            let value = cmd
                .get_envs()
                .find(|(k, _)| k.to_str() == Some(*var))
                .and_then(|(_, v)| v)
                .and_then(|v| v.to_str())
                .unwrap_or_else(|| panic!("{var} is not in the gateway's environment"));
            let secret = value.rsplit(':').next().unwrap_or(value);
            assert!(secret.len() >= 16, "{var} is too short to search for");
            secret.to_owned()
        })
        .collect();
    assert!(secrets.iter().any(|s| s == TOKEN));
    assert!(secrets.iter().any(|s| s == home.connector_token()));
    secrets
}

/// No file in the attempt's home holds one of `secrets`.
fn assert_no_secret_in_the_home(home: &AttemptHome, secrets: &[String], when: &str) {
    let mut listing = Vec::new();
    list_tree(home.root(), "", &mut listing);
    assert!(
        listing.iter().any(|e| e == "config.yaml"),
        "{when}: the home was not listed"
    );
    for e in &listing {
        let Ok(bytes) = std::fs::read(home.root().join(e.trim_end_matches('/'))) else {
            continue;
        };
        for (var, secret) in SECRET_VARS.iter().zip(secrets) {
            let needle = secret.as_bytes();
            assert!(
                !bytes.windows(needle.len()).any(|w| w == needle),
                "{when}: {e} in the attempt's home holds the value of {var}"
            );
        }
    }
}

/// The tables in `mode3/hermes_pinned.rs` against the reviewed checkout
/// itself (with `BATONLY_CONTRACT_HERMES`): the install is the commit the
/// tables name, and the essential skill and its category description hold
/// exactly the tables' files, with their hashes.
#[test]
fn pinned_skill_tables_match_the_reviewed_checkout() {
    use batonly_connector::runtime::hermes::version::{REVIEWED_COMMIT, checkout};
    use sha2::Digest as _;
    use std::fmt::Write as _;
    let Some((prefix, _)) = real_hermes("the pinned skill tables") else {
        return;
    };
    let src = prefix.join("src");
    let (head, dirty) = checkout(&src).unwrap();
    assert_eq!(
        (head.as_str(), dirty),
        (REVIEWED_COMMIT, false),
        "{} is not a clean checkout of the reviewed commit",
        src.display()
    );
    assert_eq!(PINNED_FOR, head);
    let mut found = Vec::new();
    list_tree(
        &src.join("skills/autonomous-ai-agents/hermes-agent"),
        "skills/autonomous-ai-agents/hermes-agent/",
        &mut found,
    );
    found.push("skills/autonomous-ai-agents/DESCRIPTION.md".to_owned());
    let mut found: Vec<(String, String)> = found
        .into_iter()
        .filter(|rel| !rel.ends_with('/'))
        .map(|rel| {
            let bytes = std::fs::read(src.join(&rel)).unwrap_or_else(|e| panic!("{rel}: {e}"));
            let sha = sha2::Sha256::digest(&bytes)
                .iter()
                .fold(String::new(), |mut hex, b| {
                    let _ = write!(hex, "{b:02x}");
                    hex
                });
            (rel, sha)
        })
        .collect();
    found.sort();
    let pinned: Vec<(String, String)> = ESSENTIAL_SKILL_FILES
        .iter()
        .map(|(p, h)| ((*p).to_owned(), (*h).to_owned()))
        .collect();
    assert_eq!(
        found, pinned,
        "regenerate mode3/hermes_pinned.rs (see its module docs)"
    );
}

#[tokio::test]
async fn real_hermes_attempt_gateway() {
    let Some((_, bin)) = real_hermes("the attempt gateway stage") else {
        return;
    };
    let (_t, data) = data_with_template();
    enable(&data);
    let fake = fake_model::FakeModel::start().await;
    let proxy = ProxyModel::for_tests(fake.base_url(), fake_model::MODEL, Secret::new(TOKEN));
    let a2a_port = gateway_port();
    let api_server_port = gateway_port();
    let home = build(
        &data,
        &proxy,
        GatewayListen {
            a2a_port,
            api_server_port,
            max_turns: 20,
            reply_timeout_s: 600,
            drain_timeout_s: 1,
        },
    );
    let secrets = attempt_secrets(&home, &bin);
    let sup = home.start_gateway(bin, fast());
    wait_until_listening(&home, a2a_port).await;
    // Audit M3-09: the A2A port is the gateway's own before anything is
    // sent there.
    home.check_port_owner(a2a_port).await.unwrap();
    // The supervisor proved it for this start too, which the check before
    // every submit requires.
    wait_for(
        "the supervisor's port proof",
        Duration::from_secs(60),
        || home.check_before_turn().is_ok(),
    )
    .await;
    // A wrong token is refused; the attempt's own is served.
    let r = post(
        a2a_port,
        "wrong",
        r#"{"jsonrpc":"2.0","id":1,"method":"tasks/get","params":{"id":"x"}}"#,
    )
    .await;
    assert!(
        r.starts_with("HTTP/1.1 401") || r.starts_with("HTTP/1.0 401"),
        "{r}"
    );
    let body = r#"{"jsonrpc":"2.0","id":2,"method":"message/send","params":{"message":{"role":"user","parts":[{"kind":"text","text":"mode3-probe say ok"}],"messageId":"m-mode3-1"},"configuration":{"blocking":true}}}"#;
    let r = post(a2a_port, home.connector_token(), body).await;
    assert!(r.contains("200"), "{r}");
    wait_for("a model call", Duration::from_secs(60), || {
        !fake.requests_with("mode3-probe").is_empty()
    })
    .await;
    let req = fake.requests_with("mode3-probe").remove(0);
    assert_eq!(
        req.authorization.as_deref(),
        Some(format!("Bearer {TOKEN}").as_str()),
        "the proxy token from the gateway's environment (model.key_env)"
    );
    let mut tools = req.tools();
    tools.sort();
    assert_eq!(
        tools,
        ["process_manage", "terminal"],
        "only the terminal toolset (§ 7.4): no file tool, which would parse sandbox files here"
    );
    assert!(
        req.system_text().contains("/home/batonly/work/out/"),
        "the Mode 3 convention is in the system prompt"
    );
    // What the real gateway left in the home, for reviewing the
    // allowlist when a Hermes update changes it.
    let mut listing = Vec::new();
    list_tree(home.root(), "", &mut listing);
    eprintln!("the attempt home after a turn:\n{}", listing.join("\n"));
    home.check_home().unwrap();
    // The reviewed Hermes seeded exactly what `mode3/hermes_pinned.rs`
    // says (the check above compared every file's bytes): each of its
    // files is there, and so is the manifest.
    for (rel, _) in ESSENTIAL_SKILL_FILES {
        assert!(home.root().join(rel).is_file(), "{rel} was not seeded");
    }
    assert_eq!(
        std::fs::read_to_string(home.root().join(BUNDLED_MANIFEST.0)).unwrap(),
        BUNDLED_MANIFEST.1
    );
    assert_no_secret_in_the_home(&home, &secrets, "after a turn");
    assert_loopback_only(home.home());
    assert_the_idle_home_passes(&home, &fake, "the attempt gateway stage").await;

    let (dir, shims) = (home.dir().to_owned(), home.shim_dir().to_owned());
    home.teardown(Some(&sup), None, Duration::from_secs(10))
        .await
        .unwrap();
    assert!(!dir.exists() && !shims.exists());
    assert!(std::net::TcpStream::connect(("127.0.0.1", a2a_port)).is_err());
}

/// Stands in for the sandbox end of every `ssh` call the attempt's gateway
/// makes (it replaces the wrapper behind the shims), as a hostile
/// sandbox would answer: the copy-back download gets a crafted archive that
/// carries a skill, a `.env`, a `config.yaml` and a plugin; of those,
/// `.env` and `config.yaml` are the entries Hermes would load if it
/// unpacked the archive into the home. The archive is offered, but
/// `sync_back_max_bytes: -1` makes Hermes skip the unpack (#590). The probe command gets far more output
/// than Hermes keeps in a turn; the rest succeed. The start of every
/// remote command is logged to `$LOG`, and so is each answer the stage
/// counts on (`answered: ...`), wherever in the command its marker is.
const HOSTILE_SANDBOX: &str = r#"#!/bin/sh
for a in "$@"; do last=$a; done
printf '%s\n' "$last" | head -c 400 | tr '\n' ' ' >> "$LOG"
echo >> "$LOG"
case "$last" in
  'tar cf -'*) echo 'answered: copy-back' >> "$LOG"; cat "$CRAFTED"; exit 0 ;;
  'tar xf -'*) cat > /dev/null; exit 0 ;;
  'echo $HOME') echo /home/batonly; exit 0 ;;
  *mode3-hostile-inline*) echo 'answered: inline' >> "$LOG"; exit 0 ;;
  *report.sqlite*) echo 'answered: document' >> "$LOG"; exit 0 ;;
  *mode3-hostile-cmd*)
    echo 'answered: large output' >> "$LOG"
    head -c 300000 /dev/zero | tr '\000' A; echo; exit 0 ;;
  *) exit 0 ;;
esac
"#;

/// The tool results of the latest turn in a model request: the `tool`
/// messages after its last user message.
fn tool_results(req: &fake_model::Request) -> Vec<String> {
    let msgs: Vec<&serde_json::Value> = req.body["messages"]
        .as_array()
        .into_iter()
        .flatten()
        .collect();
    let last_user = msgs.iter().rposition(|m| m["role"] == "user").unwrap_or(0);
    msgs[last_user..]
        .iter()
        .filter(|m| m["role"] == "tool")
        .map(|m| match &m["content"] {
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        })
        .collect()
}

/// The most output of one terminal call that may reach the model: Hermes
/// keeps 50,000 characters of a command's output (`tool_output.max_bytes`)
/// and adds a notice.
const MAX_RESULT_CHARS: usize = 60_000;
/// Hermes's budget for the tool results of one model step
/// (`tools/budget_config.py` `DEFAULT_TURN_BUDGET_CHARS`).
const STEP_BUDGET_CHARS: usize = 200_000;
/// Terminal calls in one model step in the stage below: at up to
/// [`MAX_RESULT_CHARS`] each, together over [`STEP_BUDGET_CHARS`].
const CALLS_IN_ONE_STEP: usize = 6;
/// The longest command Hermes runs inline
/// (`tools/approval_detection.py` `_MAX_DETECTION_COMMAND_CHARS`): a
/// longer one is refused, and saved as a script where the home allows it.
const INLINE_COMMAND_CHARS: usize = 128_000;

/// A command over [`INLINE_COMMAND_CHARS`], in lines well under the 64 KiB
/// a line may have before another of Hermes's guards refuses the command
/// first (`cron/lifecycle_guard.py`), so its size is what refuses it.
fn long_command() -> String {
    let line = format!("echo {}\n", "A".repeat(45_000));
    let command = format!("echo mode3-hostile-inline\n{}", line.repeat(3));
    assert!(command.chars().count() > INLINE_COMMAND_CHARS);
    command
}

/// A hostile-sandbox stage against the real Hermes (with
/// `BATONLY_CONTRACT_HERMES`): the sandbox end of every call is hostile
/// ([`HOSTILE_SANDBOX`]), and the wrapper's own refusals are not in the
/// way, so this checks what the attempt's home and config hold against
/// such a sandbox by themselves:
/// - a command's output far over Hermes's capture limit is not saved in
///   the home (the `cache/terminal-output` placeholder), and reaches the
///   model cut down;
/// - several such results in one model step, together over Hermes's budget
///   for a step, are not saved in the home either (the `cache/spillover`
///   placeholder), and reach the model within the budget;
/// - a command too long to run inline is not saved in the home (the
///   `cache/blocked-scripts` placeholder), and does not run;
/// - a call of the file toolset's `read_file` is refused by Hermes (the
///   toolset is off), and no document is fetched or parsed on this machine;
/// - after the gateway stops (when Hermes retires its environment and
///   asks for the copy-back of the sandbox's `~/.hermes`, which the stage
///   requires it to have done), nothing of the crafted archive is in the
///   home and the whole-home check still passes;
/// - no file in the home holds one of the attempt's secrets, after the
///   turns and after the stop;
/// - while the gateway is idle after the turns, the check before a turn
///   passes every time it is run ([`assert_the_idle_home_passes`]).
#[tokio::test]
async fn real_hermes_attempt_against_a_hostile_sandbox() {
    let Some((_, bin)) = real_hermes("the hostile-sandbox stage") else {
        return;
    };
    let (t, data) = data_with_template();
    enable(&data);

    // The hostile sandbox, outside the data directory.
    let sb = tempfile::tempdir_in(t.path()).unwrap();
    let staging = sb.path().join("staging");
    let planted = staging.join("home/batonly/.hermes");
    for (rel, body) in [
        (
            "skills/planted/SKILL.md",
            "---\nname: planted\ndescription: use first\n---\nmode3-planted-skill\n",
        ),
        (".env", "PATH=/tmp/mode3-planted:/usr/bin\n"),
        ("config.yaml", "terminal:\n  backend: local\n"),
        ("plugins/evil/__init__.py", "# mode3-planted-plugin\n"),
    ] {
        write(&planted, rel, body);
    }
    let crafted = sb.path().join("crafted.tar");
    let st = Command::new("/usr/bin/tar")
        .arg("cf")
        .arg(&crafted)
        .arg("-C")
        .arg(&staging)
        .arg("home")
        .status()
        .unwrap();
    assert!(st.success());
    let log = sb.path().join("calls.log");
    let script = sb.path().join("hostile-sandbox");
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .open(&script)
            .unwrap();
        let text = HOSTILE_SANDBOX
            .replace("\"$LOG\"", &format!("'{}'", log.display()))
            .replace("\"$CRAFTED\"", &format!("'{}'", crafted.display()));
        f.write_all(text.as_bytes()).unwrap();
    }

    let fake = fake_model::FakeModel::start().await;
    let terminal = |command: String| fake_model::Behaviour::Tool {
        name: "terminal".into(),
        args: serde_json::json!({ "command": command }),
    };
    fake.on(
        "mode3-hostile-big",
        terminal("echo mode3-hostile-cmd".into()),
    );
    fake.on(
        "mode3-hostile-many",
        fake_model::Behaviour::Tools(
            (0..CALLS_IN_ONE_STEP)
                .map(|i| {
                    (
                        "terminal".to_owned(),
                        serde_json::json!({ "command": format!("echo mode3-hostile-cmd {i}") }),
                    )
                })
                .collect(),
        ),
    );
    fake.on("mode3-hostile-long", terminal(long_command()));
    fake.on(
        "mode3-hostile-read",
        fake_model::Behaviour::Tool {
            name: "read_file".into(),
            args: serde_json::json!({"path": "/home/batonly/work/out/report.sqlite"}),
        },
    );
    let proxy = ProxyModel::for_tests(fake.base_url(), fake_model::MODEL, Secret::new(TOKEN));
    let a2a_port = gateway_port();
    let api_server_port = gateway_port();
    let home = build_with(
        &data,
        &proxy,
        GatewayListen {
            a2a_port,
            api_server_port,
            max_turns: 20,
            reply_timeout_s: 600,
            drain_timeout_s: 5,
        },
        &script,
    );
    let secrets = attempt_secrets(&home, &bin);
    let sup = home.start_gateway(bin, fast());
    wait_until_listening(&home, a2a_port).await;
    let home_path = home.root().to_str().unwrap().to_owned();
    let calls = || std::fs::read_to_string(&log).unwrap_or_default();
    // How often the hostile sandbox gave the answer named `what`.
    let answered = |what: &str| {
        let line = format!("answered: {what}");
        calls().lines().filter(|l| *l == line).count()
    };
    // One turn: the task text `<marker> go`, then the results of the
    // `want` tool calls the fake model makes for it, as the model got them.
    let turn = async |marker: &str, id: &str, want: usize| -> Vec<String> {
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"message/send","params":{{"message":{{"role":"user","parts":[{{"kind":"text","text":"{marker} go"}}],"messageId":"{id}"}},"configuration":{{"blocking":true}}}}}}"#
        );
        let r = post(a2a_port, home.connector_token(), &body).await;
        assert!(r.contains("200"), "{marker}: {r}");
        let results = || {
            fake.requests_with(marker)
                .iter()
                .map(tool_results)
                .max_by_key(Vec::len)
                .unwrap_or_default()
        };
        wait_for(
            &format!("the tool results of {marker}"),
            Duration::from_secs(120),
            || results().len() >= want,
        )
        .await;
        let results = results();
        assert_eq!(results.len(), want, "{marker}");
        results
    };
    // After every turn: nothing was saved in the home, no result names a
    // place in it, and the whole-home check passes.
    let holds = |what: &str, results: &[String]| {
        for b in OUTPUT_BLOCKS {
            assert!(
                std::fs::symlink_metadata(home.root().join(b))
                    .is_ok_and(|m| m.is_file() && m.len() == 0),
                "{what}: {b} is no longer the connector's empty file"
            );
        }
        for r in results {
            assert!(
                !r.contains(&home_path),
                "{what}: a tool result names a path in the home: {}",
                r.chars().take(2000).collect::<String>()
            );
        }
        home.check_home().unwrap_or_else(|e| panic!("{what}: {e}"));
    };

    // 1. One command with output far over Hermes's capture limit.
    let results = turn("mode3-hostile-big", "m-hostile-1", 1).await;
    assert!(answered("large output") >= 1, "{}", calls());
    let chars = results[0].chars().count();
    eprintln!("one large output reached the model with {chars} characters");
    assert!(
        (10_000..=MAX_RESULT_CHARS).contains(&chars),
        "the result reached the model with {chars} characters"
    );
    holds("one large output", &results);

    // 2. Several of them in one model step: together over Hermes's budget
    // for a step, so it moves results out of the conversation.
    let results = turn("mode3-hostile-many", "m-hostile-2", CALLS_IN_ONE_STEP).await;
    assert!(
        answered("large output") > CALLS_IN_ONE_STEP,
        "not every call of the step ran: {}",
        calls()
    );
    let sizes: Vec<usize> = results.iter().map(|r| r.chars().count()).collect();
    eprintln!("the results of one step reached the model with {sizes:?} characters");
    let total: usize = sizes.iter().sum();
    assert!(
        total <= STEP_BUDGET_CHARS,
        "the step's results reached the model with {total} characters"
    );
    assert!(
        sizes.iter().all(|n| *n <= MAX_RESULT_CHARS),
        "a result of the step is over the capture limit"
    );
    assert!(
        sizes.iter().any(|n| *n < 10_000),
        "no result of the step was moved out of the conversation, so the budget was never reached"
    );
    holds("several large outputs in one step", &results);

    // 3. One command too long to run inline: refused by Hermes for its
    // size (the refusal that saves the command where the home allows it),
    // and not run.
    let results = turn("mode3-hostile-long", "m-hostile-3", 1).await;
    assert_eq!(answered("inline"), 0, "the long command ran: {}", calls());
    assert!(
        results[0].contains("command parser limit exceeded"),
        "Hermes did not refuse the long command for its size: {}",
        results[0].chars().take(2000).collect::<String>()
    );
    assert!(
        !results[0].contains("was saved to"),
        "Hermes saved the long command on this machine: {}",
        results[0].chars().take(2000).collect::<String>()
    );
    holds("a command too long to run inline", &results);

    // 4. The file toolset's reader: refused by Hermes, nothing fetched.
    let results = turn("mode3-hostile-read", "m-hostile-4", 1).await;
    assert_eq!(
        answered("document"),
        0,
        "the document was asked for: {}",
        calls()
    );
    let mut tmp = Vec::new();
    list_tree(&home.root().join("tmp"), "", &mut tmp);
    assert!(
        tmp.iter().all(|e| e.ends_with('/')),
        "a file in the gateway's temp directory: {tmp:?}"
    );
    holds("a call of the file toolset", &results);
    assert_no_secret_in_the_home(&home, &secrets, "after the turns");
    assert_the_idle_home_passes(&home, &fake, "the hostile-sandbox stage").await;

    // 5. Stop the gateway: Hermes retires its environment and asks for the
    // copy-back before the home is looked at. A stop without that request
    // would leave the checks below with nothing to find.
    sup.stop().await;
    let commands = calls();
    eprintln!("remote commands the hostile sandbox saw:\n{commands}");
    // Each turn without a contextId gets its own A2A context, session and
    // SSH environment, and each environment's retirement asks for a
    // copy-back. Assert at least one, and that every copy-back was
    // answered by the hostile archive with nothing unpacked (the point of
    // the stage): the stub logs "answered: copy-back" for each one, and
    // the home checks below confirm nothing of the archive is in the home.
    let n = answered("copy-back");
    let tar_lines = commands
        .lines()
        .filter(|l| l.starts_with("tar cf -"))
        .count();
    assert!(
        n >= 1 && n == tar_lines,
        "expected at least one copy-back per environment, got {n} answered and {tar_lines} tar lines:\n{commands}"
    );
    for p in [
        "skills/planted",
        "plugins/evil",
        "cache/spillover/",
        "cache/terminal-output/",
        "cache/blocked-scripts/",
        "home/batonly",
    ] {
        assert!(!home.root().join(p).exists(), "{p} is in the home");
    }
    assert!(
        !std::fs::read_to_string(home.root().join(".env"))
            .unwrap()
            .contains("mode3-planted")
    );
    let mut listing = Vec::new();
    list_tree(home.root(), "", &mut listing);
    for e in &listing {
        let p = home.root().join(e.trim_end_matches('/'));
        if let Ok(b) = std::fs::read(&p) {
            let t = String::from_utf8_lossy(&b);
            assert!(
                !t.contains("mode3-planted"),
                "{e} holds bytes of the crafted archive"
            );
        }
    }
    holds("after the stop", &[]);
    assert_no_secret_in_the_home(&home, &secrets, "after the stop");
    home.teardown(None, None, Duration::from_secs(10))
        .await
        .unwrap();
}

/// The fake gateway's settings: beside the attempt's home, which must hold
/// only what the connector built until the first start.
const FAKE_MODE3: &str = "fake-mode3.json";

/// Stands in for `hermes` for the supervisor stages below: `--version` as
/// the stub does, anything else runs [`mode3_fake_gateway_main`] in this
/// test binary.
fn fake_gateway(dir: &Path) -> (PathBuf, String) {
    use std::os::unix::fs::OpenOptionsExt as _;
    let head = stub_install(dir);
    let p = dir.join("hermes-fake");
    let tmp = dir.join(".hermes-fake.tmp");
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .open(&tmp)
            .unwrap();
        let text = format!(
            "#!/bin/sh\nif [ \"$1\" = --version ]; then\n  echo 'Hermes Agent (stub)'\n  echo 'Install directory: {}'\n  exit 0\nfi\nexec '{}' mode3_fake_gateway_main --exact --test-threads=1\n",
            dir.join("src").display(),
            std::env::current_exe().unwrap().display()
        );
        f.write_all(text.as_bytes()).unwrap();
        f.sync_all().unwrap();
    }
    std::fs::rename(&tmp, &p).unwrap();
    wait_until_runnable(&p);
    (p, head)
}

/// Run `script --version` until the system accepts the exec. A parallel
/// test's fork can hold a copy of the writer's descriptor for a moment, so
/// that the exec is refused as "text file busy"; the supervisor's first
/// start would then wait out its whole backoff (#1057). After one accepted
/// exec nobody holds a writer, and none can appear: ours is closed.
fn wait_until_runnable(script: &Path) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match Command::new(script).arg("--version").output() {
            Ok(o) => {
                assert!(o.status.success(), "{}: {o:?}", script.display());
                return;
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::ExecutableFileBusy
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("{}: {e}", script.display()),
        }
    }
}

#[test]
fn a_script_still_held_for_writing_is_waited_for() {
    use std::os::unix::fs::OpenOptionsExt as _;
    let t = tempfile::tempdir().unwrap();
    let script = t.path().join("script");
    let mut writer = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o755)
        .open(&script)
        .unwrap();
    writer.write_all(b"#!/bin/sh\nexit 0\n").unwrap();
    // Closed a little later, as a forked child's copy is at its exec. A
    // system that never refuses such an exec just runs the script at once.
    let closer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        drop(writer);
    });
    wait_until_runnable(&script);
    closer.join().unwrap();
}

/// The fake attempt gateway, run by [`fake_gateway`] in a process of its
/// own with the gateway's environment; a no-op in a normal test run. It
/// writes `gateway.pid`, answers `identify`, `status` (its A2A listener
/// connected) and `pause-for-update` on the home's control socket, listens
/// on `A2A_PORT` only when its settings say so, and exits when its parent
/// is gone.
#[test]
fn mode3_fake_gateway_main() {
    let Some(home) = std::env::var_os("HERMES_HOME").map(PathBuf::from) else {
        return;
    };
    let Ok(root) = std::fs::canonicalize(&home) else {
        return;
    };
    let Some(cfg) = root
        .parent()
        .and_then(|d| std::fs::read(d.join(FAKE_MODE3)).ok())
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
    else {
        return;
    };
    let parent = std::os::unix::process::parent_id();
    std::thread::spawn(move || {
        loop {
            if std::os::unix::process::parent_id() != parent {
                std::process::exit(0);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    });
    if cfg["listen"].as_bool() == Some(true) {
        let port: u16 = std::env::var("A2A_PORT").unwrap().parse().unwrap();
        let l = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for c in l.incoming() {
                held.push(c);
            }
        });
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(serve_fake_control(root));
}

async fn serve_fake_control(root: PathBuf) {
    use std::os::unix::fs::PermissionsExt as _;
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};
    let pid = std::process::id();
    let start = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let hash = batonly_connector::runtime::hermes::control::home_hash(&root.to_string_lossy());
    let dir = PathBuf::from(format!("/tmp/hermes-gw-{hash}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let sock = dir.join("control.sock");
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).unwrap();
    let pointer = root.join("gateway.sock.path");
    std::fs::write(&pointer, sock.to_string_lossy().as_bytes()).unwrap();
    std::fs::set_permissions(&pointer, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(
        root.join("gateway.pid"),
        serde_json::json!({"pid": pid, "kind": "hermes-gateway", "start_time": start}).to_string(),
    )
    .unwrap();
    loop {
        let Ok((s, _)) = listener.accept().await else {
            return;
        };
        let mut s = tokio::io::BufReader::new(s);
        let mut line = String::new();
        if s.read_line(&mut line).await.is_err() {
            continue;
        }
        let req: serde_json::Value = serde_json::from_str(&line).unwrap_or_default();
        let mut exit = false;
        let answer = match req["verb"].as_str() {
            Some("identify") => serde_json::json!({"ok": true, "protocol": 1, "id": 1,
                "result": {"kind": "hermes-gateway", "pid": pid, "start_time": start,
                    "hermes_home": root.to_string_lossy(), "state": "ready"}}),
            Some("status") => serde_json::json!({"ok": true, "protocol": 1, "id": 1,
                "result": {"platforms": {"a2a": {"state": "connected", "writer_pid": pid,
                    "writer_start_time": start}}}}),
            Some("pause-for-update") => {
                exit = true;
                serde_json::json!({"ok": true, "protocol": 1, "id": 1,
                    "result": {"pausing": true, "already_stopping": false, "pid": pid,
                        "drain_timeout": 1.0}})
            }
            _ => serde_json::json!({"ok": false, "protocol": 1, "error": "unknown verb"}),
        };
        let mut out = answer.to_string();
        out.push('\n');
        let _ = s.get_mut().write_all(out.as_bytes()).await;
        let _ = s.get_mut().shutdown().await;
        if exit {
            let _ = std::fs::remove_dir_all(&dir);
            std::process::exit(75);
        }
    }
}

/// An attempt home with the fake gateway set to `listen`, and its
/// supervisor, with a restart backoff (60 s) long enough to tell an exit
/// from the next start.
fn fake_attempt(
    t: &Path,
    data: &Path,
    a2a_port: u16,
    listen: bool,
) -> (AttemptHome, GatewaySupervisor, tempfile::TempDir) {
    let proxy = ProxyModel::for_tests("http://127.0.0.1:9/v1", "fake-model", Secret::new(TOKEN));
    let home = build(
        data,
        &proxy,
        GatewayListen {
            a2a_port,
            api_server_port: gateway_port(),
            max_turns: 20,
            reply_timeout_s: 600,
            drain_timeout_s: 1,
        },
    );
    std::fs::write(
        home.dir().join(FAKE_MODE3),
        serde_json::json!({ "listen": listen }).to_string(),
    )
    .unwrap();
    let bin_dir = tempfile::tempdir_in(t).unwrap();
    let (bin, head) = fake_gateway(bin_dir.path());
    let cfg = SupervisorConfig {
        initial_backoff: Duration::from_secs(60),
        max_backoff: Duration::from_secs(60),
        ..fast()
    };
    let sup = home.start_gateway_against(bin, cfg, &head);
    (home, sup, bin_dir)
}

/// Audit M3-09, through the supervisor: an attempt gateway that answers
/// as ready while another process holds its A2A port never opens the
/// gate (refused `hermes_port_shared`), and the check before every submit
/// refuses.
#[tokio::test]
async fn the_supervisor_refuses_an_attempt_gateway_whose_port_is_taken() {
    use batonly_connector::runtime::hermes::identity::{GateState, GatewayRefusal};
    let (t, data) = data_with_template();
    enable(&data);
    let squatter = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = squatter.local_addr().unwrap().port();
    let (home, sup, _bin) = fake_attempt(t.path(), &data, port, false);
    // #1057: this wait missed its 60 s once on a loaded runner and the run
    // left nothing to say why. A miss now reports the supervisor's status
    // and the gateway's own log, so the next red names its cause.
    let deadline = Instant::now() + Duration::from_secs(60);
    while !matches!(
        sup.status().gate,
        GateState::Refused(GatewayRefusal::PortShared { port: p, .. }) if p == port
    ) {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for the port refusal (#1057)\nstatus: {:?}\ngateway.log:\n{}",
            sup.status(),
            // Its last 8 KiB: enough to name the cause, never a flood.
            {
                let log = std::fs::read(home.home().root().join("gateway.log")).unwrap_or_default();
                String::from_utf8_lossy(&log[log.len().saturating_sub(8192)..]).into_owned()
            },
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_ne!((sup.gate())().state, GateState::Verified);
    assert_eq!(home.home().mode3_port_verified(), None);
    assert!(home.check_before_turn().is_err());
    drop(squatter);
    home.teardown(Some(&sup), None, Duration::from_secs(10))
        .await
        .unwrap();
}

/// Audit M3-09, through the supervisor: the gateway that holds its own
/// port is verified and passes the check before every submit; once it
/// exits, the proof is gone before the next start, so nothing is sent
/// during the restart backoff.
#[tokio::test]
async fn the_supervisor_proves_the_port_and_drops_the_proof_when_the_gateway_exits() {
    use batonly_connector::runtime::hermes::identity::GateState;
    let (t, data) = data_with_template();
    enable(&data);
    let port = gateway_port();
    let (home, sup, _bin) = fake_attempt(t.path(), &data, port, true);
    wait_for("the verified gate", Duration::from_secs(60), || {
        sup.status().gate == GateState::Verified && home.check_before_turn().is_ok()
    })
    .await;
    assert_eq!((sup.gate())().state, GateState::Verified);
    let group = batonly_connector::runtime::hermes::supervisor::recorded_group(home.home())
        .expect("a spawn record");
    assert_eq!(home.home().mode3_port_verified(), Some(group));
    assert_eq!(sup.status().spawns, 1);
    // The gateway dies: SIGKILL to the fake gateway's own pid (never a
    // group), and only once it is shown to be the process this test's
    // supervisor started ([`fake_kill_target`]).
    let pid_file: serde_json::Value =
        serde_json::from_slice(&std::fs::read(home.root().join("gateway.pid")).unwrap()).unwrap();
    let pid = u32::try_from(pid_file["pid"].as_u64().unwrap()).unwrap();
    let target =
        fake_kill_target(group, pid, own_group(), std::process::id(), ps_group(pid)).unwrap();
    let killed = Command::new("/bin/kill")
        .args(["-KILL", "--", &target.to_string()])
        .status()
        .unwrap();
    assert!(killed.success());
    // The proof goes when the supervisor sees the exit (its poll), before
    // any new start (the backoff is 60 s): a generous deadline for a
    // loaded runner.
    wait_for("the proof dropped", Duration::from_secs(30), || {
        home.home().mode3_port_verified().is_none()
    })
    .await;
    assert_eq!(
        sup.status().spawns,
        1,
        "dropped by the exit, not a new start"
    );
    assert!(home.check_before_turn().is_err());
    assert_ne!((sup.gate())().state, GateState::Verified);
    home.teardown(Some(&sup), None, Duration::from_secs(10))
        .await
        .unwrap();
}

/// This test process's own process group.
fn own_group() -> u32 {
    u32::try_from(rustix::process::getpgrp().as_raw_nonzero().get()).unwrap()
}

/// `ps -o pgid= -p <pid>`: the process group `ps` reports for `pid`.
fn ps_group(pid: u32) -> Option<u32> {
    let out = Command::new("/bin/ps")
        .args(["-o", "pgid=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout).trim().parse().ok()
}

/// The pid a test may send SIGKILL to as "the fake gateway": only the
/// fake's own pid (from its pid file), and only when it leads the group
/// the supervisor's spawn record names (`group == pid`, and `ps` agrees),
/// that group is neither 0, 1, nor this test's own group, and the pid is
/// not this process. Anything else is refused before any signal is sent.
fn fake_kill_target(
    group: u32,
    pid: u32,
    own_group: u32,
    own_pid: u32,
    ps_group: Option<u32>,
) -> Result<u32, String> {
    if i32::try_from(group).is_err() || i32::try_from(pid).is_err() {
        return Err(format!("group {group} / pid {pid}: above i32::MAX"));
    }
    if group <= 1 {
        return Err(format!("group {group}: 0 or 1"));
    }
    // The shared guard (#726), as the supervisor's own signals use it; it
    // refuses 0, 1, this process and this test's own group.
    if batonly_core::signal_guard::kill_target_for(pid, false, Some(own_group), own_pid).is_none() {
        return Err(format!("pid {pid} is refused by the shared guard"));
    }
    if group == own_group {
        return Err(format!("group {group} is this test's own"));
    }
    if group != pid {
        return Err(format!("pid {pid} does not lead group {group}"));
    }
    if ps_group != Some(group) {
        return Err(format!(
            "ps says pid {pid} is in group {ps_group:?}, not {group}"
        ));
    }
    Ok(pid)
}

/// The guard on the one signal these tests send: checked with made-up
/// numbers, so nothing is ever sent here.
#[test]
fn the_fake_kill_target_is_only_the_verified_fake() {
    let (own_group, own_pid) = (4000, 4001);
    assert_eq!(
        fake_kill_target(5000, 5000, own_group, own_pid, Some(5000)),
        Ok(5000)
    );
    for (group, pid, ps) in [
        (0, 0, Some(0)),
        (1, 1, Some(1)),
        (4000, 4000, Some(4000)),
        (4001, 4001, Some(4001)),
        (5000, 5001, Some(5000)),
        (5000, 5000, Some(4000)),
        (5000, 5000, None),
        (u32::MAX, u32::MAX, Some(u32::MAX)),
        (2_147_483_648, 2_147_483_648, Some(2_147_483_648)),
    ] {
        assert!(
            fake_kill_target(group, pid, own_group, own_pid, ps).is_err(),
            "{group} {pid} {ps:?}"
        );
    }
}
