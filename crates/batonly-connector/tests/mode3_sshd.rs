//! Mode 3's connector-owned SSH client (#22, mode3.md § 7.3, § 7.5, § 7.7)
//! end to end against a real, unprivileged `sshd` on a loopback port: the
//! master through `tunnel attach` and the development TCP transport, the
//! `batonly-ssh` wrapper and its `scp` shim, one TCP connection for many
//! calls, fail-closed without a master, restarts as `conn + 1`, and the
//! per-call limits.
//!
//! Skipped, with a message, when `/usr/sbin/sshd`, `ssh` or `ssh-keygen` is
//! missing (the arm64 self-hosted Linux runners have no sshd; the `x86_64`
//! VMs and hosted Ubuntu do) or when sshd won't run unprivileged.
#![cfg(unix)]

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine as _;
use batonly_connector::mode3::master::{ConnHook, MasterSpec, SupervisorError, supervise};
use batonly_connector::mode3::policy::RestartPolicy;
use batonly_connector::mode3::registry::{FileRegistry, LiveAttempt, SlotRecord, SlotRecordState};
use batonly_connector::mode3::sockdir::SocketDir;
use batonly_connector::mode3::tunnel::{
    AttachServer, REFUSE_MESSAGE, TcpDevTransport, TunnelStream, TunnelTransport,
};
use batonly_connector::mode3::wrapper::write_hermes_shims;
use batonly_connector::mode3::{AttemptName, CallLimits, Mode3Runtime, sshconf};
use tokio::net::TcpListener;

const SSHD: &str = "/usr/sbin/sshd";
const WRAPPER: &str = env!("CARGO_BIN_EXE_batonly-ssh");
const CONNECTOR: &str = env!("CARGO_BIN_EXE_batonly-connector");

fn missing_tools() -> Option<String> {
    for p in [SSHD, "/usr/bin/ssh", "/usr/bin/ssh-keygen"] {
        if !Path::new(p).exists() {
            return Some(format!("{p} not found"));
        }
    }
    None
}

fn keygen(path: &Path) {
    let st = std::process::Command::new("/usr/bin/ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "", "-f"])
        .arg(path)
        .status()
        .unwrap();
    assert!(st.success());
}

/// The raw 32-byte Ed25519 key of an OpenSSH `.pub` file.
fn raw_ed25519(pub_path: &Path) -> [u8; 32] {
    let text = std::fs::read_to_string(pub_path).unwrap();
    let b64 = text.split_whitespace().nth(1).unwrap();
    let blob = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .unwrap();
    blob[blob.len() - 32..].try_into().unwrap()
}

struct Sshd {
    child: std::process::Child,
    addr: SocketAddr,
    host_key: [u8; 32],
    client_key: PathBuf,
    log: PathBuf,
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Whether the server at `addr` is serving SSH: it connects and reads the
/// `SSH-` banner sshd sends first. A bare TCP connect can succeed before
/// sshd is serving, and dropping it unread makes sshd log
/// `kex_exchange_identification: Connection closed` (#1514).
fn sshd_speaks_ssh(addr: SocketAddr) -> bool {
    use std::io::Read as _;
    let Ok(mut s) = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2)) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    let mut banner = [0u8; 4];
    s.read_exact(&mut banner).is_ok() && &banner == b"SSH-"
}

/// An unprivileged sshd on a free loopback port, with a temp host key and
/// one authorized client key. `None` when it doesn't come up.
fn start_sshd(dir: &Path) -> Option<Sshd> {
    let host = dir.join("host_key");
    let client = dir.join("id_ed25519");
    keygen(&host);
    keygen(&client);
    std::fs::copy(dir.join("id_ed25519.pub"), dir.join("authorized_keys")).unwrap();
    let log = dir.join("sshd.log");
    for _ in 0..3 {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let cfg = dir.join("sshd_config");
        std::fs::write(
            &cfg,
            format!(
                "Port {port}\nListenAddress 127.0.0.1\nHostKey {}\nAuthorizedKeysFile {}\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM no\nStrictModes no\nPidFile none\nMaxSessions 32\n",
                host.display(),
                dir.join("authorized_keys").display()
            ),
        )
        .unwrap();
        let child = std::process::Command::new(SSHD)
            .arg("-D")
            .arg("-e")
            .arg("-f")
            .arg(&cfg)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&log).unwrap())
            .spawn()
            .ok()?;
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let mut sshd = Sshd {
            child,
            addr,
            host_key: raw_ed25519(&dir.join("host_key.pub")),
            client_key: client.clone(),
            log: log.clone(),
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = sshd.child.try_wait() {
                break;
            }
            // The banner must come from our own sshd: if another process took
            // the port between the pick and sshd's bind, sshd has exited (or
            // the banner is not SSH) and the next round picks a fresh port.
            if sshd_speaks_ssh(addr) && matches!(sshd.child.try_wait(), Ok(None)) {
                return Some(sshd);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = sshd.child.kill();
    }
    eprintln!(
        "sshd log:\n{}",
        std::fs::read_to_string(&log).unwrap_or_default()
    );
    None
}

/// A TCP forwarder in front of sshd that counts the connections reaching it.
async fn counting_forwarder(to: SocketAddr) -> (SocketAddr, Arc<AtomicU32>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let count = Arc::new(AtomicU32::new(0));
    let c = count.clone();
    tokio::spawn(async move {
        while let Ok((mut a, _)) = l.accept().await {
            c.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                if let Ok(mut b) = tokio::net::TcpStream::connect(to).await {
                    let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
                }
            });
        }
    });
    (addr, count)
}

#[derive(Default)]
struct Conns(Mutex<Vec<u32>>);

#[async_trait]
impl ConnHook for Conns {
    async fn advance_conn(&self, _a: &AttemptName, conn: u32) -> io::Result<()> {
        self.0.lock().unwrap().push(conn);
        Ok(())
    }
}

impl Conns {
    fn get(&self) -> Vec<u32> {
        self.0.lock().unwrap().clone()
    }
}

fn whoami() -> String {
    let out = std::process::Command::new("/usr/bin/id")
        .arg("-un")
        .output()
        .unwrap();
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

struct Attempt {
    data: tempfile::TempDir,
    registry: FileRegistry,
    live: LiveAttempt,
    spec: MasterSpec,
    shims: PathBuf,
}

fn attempt(name: &str, key: &Path, host_key: &[u8; 32], limits: CallLimits) -> Attempt {
    let data = tempfile::tempdir().unwrap();
    let attempt = AttemptName::new(name).unwrap();
    let adir = data.path().join("mode3").join(name);
    std::fs::create_dir_all(&adir).unwrap();
    let kh = adir.join("known_hosts");
    std::fs::write(&kh, sshconf::known_hosts_line(&attempt, host_key)).unwrap();
    // The attempt's key lives in its data directory (the wrapper checks).
    let key = {
        use std::os::unix::fs::PermissionsExt as _;
        let k = adir.join("id_ed25519");
        std::fs::copy(key, &k).unwrap();
        std::fs::set_permissions(&k, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&kh, std::fs::Permissions::from_mode(0o600)).unwrap();
        k
    };
    let key = key.as_path();
    // The Hermes gateway's shims (ssh and scp bound to this attempt and data
    // directory), outside the attempt directory; and its home.
    let shims = write_hermes_shims(data.path(), Path::new(WRAPPER), &attempt).unwrap();
    let hermes_home = adir.join("hermes");
    std::fs::create_dir(&hermes_home).unwrap();
    let sock = SocketDir::create().unwrap();
    let live = LiveAttempt {
        attempt: attempt.clone(),
        runtime: Mode3Runtime::Hermes,
        key_path: key.to_owned(),
        known_hosts_path: kh.clone(),
        socket_dir: sock.path().to_owned(),
        limits,
        local_root: Some(hermes_home),
    };
    let registry = FileRegistry::in_data_dir(data.path());
    registry.publish(&live).unwrap();
    let spec = MasterSpec::new(
        attempt,
        adir.join("ssh_config"),
        key.to_owned(),
        kh,
        sock,
        CONNECTOR.into(),
        data.path().to_owned(),
    )
    .with_test_user(&whoami());
    Attempt {
        data,
        registry,
        live,
        spec,
        shims,
    }
}

/// A runtime call through the wrapper (`argv0` picks `ssh` or `scp`).
async fn call(a: &Attempt, argv0: &Path, args: &[&str]) -> Output {
    tokio::process::Command::new(argv0)
        .args(args)
        .env("BATONLY_DATA_DIR", a.data.path())
        .stdin(Stdio::null())
        .output()
        .await
        .unwrap()
}

/// Hermes's real call shape.
fn hermes_args<'a>(a: &'a Attempt, host: &'a str, cmd: &'a str) -> Vec<&'a str> {
    vec![
        "-o",
        "ControlPath=/tmp/hermes-ssh/0123456789abcdef.sock",
        "-o",
        "ControlMaster=auto",
        "-o",
        "ControlPersist=300",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        "ConnectTimeout=10",
        "-i",
        a.live.key_path.to_str().unwrap(),
        host,
        cmd,
    ]
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[allow(clippy::too_many_lines)] // one scenario, step by step
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_master_carries_every_call_and_fails_closed() {
    if let Some(why) = missing_tools() {
        eprintln!("skipping: {why}");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let Some(sshd) = start_sshd(dir.path()) else {
        eprintln!("skipping: sshd did not start unprivileged");
        return;
    };
    let (fwd, reached_sshd) = counting_forwarder(sshd.addr).await;
    // A generous limit for every ordinary call, so a loaded machine never
    // stops one (#540); the stop case below sets a small one for itself.
    let limits = CallLimits {
        call_timeout_s: 30,
        call_output_bytes: 1024 * 1024,
    };
    let a = attempt("it1", &sshd.client_key, &sshd.host_key, limits);
    let host = a.live.attempt.host();
    let user_host = format!("batonly@{host}");
    // Hermes calls go through the attempt's shim; OpenClaw calls the
    // wrapper directly.
    let shim_ssh = a.shims.join("ssh");
    let wrapper = shim_ssh.as_path();

    let transport: Arc<dyn TunnelTransport> = Arc::new(TcpDevTransport::new(fwd));
    // Every end counts as quick, so a restart waits 3 s: long enough to
    // observe the call that fails while the master is down.
    let policy = RestartPolicy {
        quick_window: Duration::from_secs(3600),
        max_quick_failures: 5,
        backoff: vec![Duration::from_secs(3)],
    };
    // A shared runner can lose the first master to a startup race (#1514:
    // "master did not start; master.log: (empty)"). Start from scratch, at
    // most three times, each given 30 s; the assertions below stay strict.
    let mut started = None;
    let mut last_failure = String::new();
    for round in 1..=3 {
        let sock = a.spec.socket_dir.attach_socket();
        let _ = std::fs::remove_file(&sock);
        reached_sshd.store(0, Ordering::SeqCst);
        let (server, events) =
            AttachServer::bind(&sock, a.live.attempt.clone(), transport.clone()).unwrap();
        let server = Arc::new(server);
        let conns = Arc::new(Conns::default());
        let sup = supervise(
            Arc::new(a.spec.clone()),
            server.clone(),
            events,
            conns.clone(),
            policy.clone(),
            0,
        );
        let up = sup.wait_running(Duration::from_secs(30)).await;
        if up == Some(0) {
            started = Some((server, conns, sup));
            break;
        }
        last_failure = format!(
            "round {round}: running conn {up:?}; master.log: {}; sshd.log: {}",
            std::fs::read_to_string(a.spec.socket_dir.path().join("master.log"))
                .unwrap_or_default(),
            std::fs::read_to_string(&sshd.log).unwrap_or_default()
        );
        eprintln!("master did not start, retrying: {last_failure}");
        let _ = sup.stop().await;
        drop(server);
        a.spec.stop().await;
    }
    let Some((server, conns, sup)) = started else {
        panic!("master did not start in 3 rounds; last: {last_failure}");
    };
    assert_eq!(conns.get(), [0]);
    assert!(a.spec.check().await);
    assert_eq!(reached_sshd.load(Ordering::SeqCst), 1);

    // Several calls at once, all sessions on the one master.
    let calls: Vec<_> = (0..6)
        .map(|i| {
            let cmd = format!("echo hi-{i}");
            let args: Vec<String> = hermes_args(&a, &user_host, &cmd)
                .iter()
                .map(|s| (*s).to_owned())
                .collect();
            let data = a.data.path().to_owned();
            let shim = shim_ssh.clone();
            tokio::spawn(async move {
                tokio::process::Command::new(shim)
                    .args(&args)
                    .env("BATONLY_DATA_DIR", data)
                    .stdin(Stdio::null())
                    .output()
                    .await
                    .unwrap()
            })
        })
        .collect();
    for (i, c) in calls.into_iter().enumerate() {
        let out = c.await.unwrap();
        assert!(out.status.success(), "call {i}: {}", text(&out.stderr));
        assert_eq!(text(&out.stdout), format!("hi-{i}\n"));
    }
    assert_eq!(
        reached_sshd.load(Ordering::SeqCst),
        1,
        "one TCP connection for every call"
    );

    // OpenClaw's shape, with its -F file, rides the same master, once the
    // attempt is its slot's current one (the slot binding).
    let mut oc_live = a.live.clone();
    oc_live.runtime = Mode3Runtime::OpenClaw;
    a.registry.publish(&oc_live).unwrap();
    a.registry
        .write_slot(&SlotRecord {
            slot: "rh-slot-0".into(),
            attempt: oc_live.attempt.clone(),
            context_id: "ctx".into(),
            state: SlotRecordState::Bound,
            turn_submitted: false,
            session_deleted: false,
        })
        .unwrap();
    let oc_cfg = dir.path().join("oc_config");
    std::fs::write(
        &oc_cfg,
        format!("Host openclaw-sandbox\n  HostName {host}\n  Port 22\n  BatchMode yes\n  ConnectTimeout 5\n  ServerAliveInterval 15\n  ServerAliveCountMax 3\n  StrictHostKeyChecking yes\n  UpdateHostKeys no\n  User batonly\n"),
    )
    .unwrap();
    let out = call(
        &a,
        Path::new(WRAPPER),
        &[
            "-F",
            oc_cfg.to_str().unwrap(),
            "-T",
            "-o",
            "RequestTTY=no",
            "openclaw-sandbox",
            "echo oc",
        ],
    )
    .await;
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout), "oc\n");
    a.registry.remove_slot("rh-slot-0").unwrap();
    a.registry.publish(&a.live).unwrap();

    // The test sshd has no sftp subsystem (like Microsandbox's server for our
    // purposes: SFTP is unusable there), so this copy only works because the
    // shim forces the legacy protocol, `scp -O` (mode3.md § 7.3).
    // The scp shim: `scp` runs /usr/bin/scp -S <wrapper>, and its ssh is the
    // wrapper's session on the master.
    // Local operands only inside the attempt's Hermes home.
    let home = a.live.local_root.clone().unwrap();
    let src = home.join("upload.txt");
    std::fs::write(&src, "payload\n").unwrap();
    let dst = dir.path().join("uploaded.txt");
    let out = call(
        &a,
        &a.shims.join("scp"),
        &[
            "-o",
            "ControlPath=/tmp/hermes-ssh/0123456789abcdef.sock",
            "-i",
            a.live.key_path.to_str().unwrap(),
            src.to_str().unwrap(),
            &format!("{user_host}:{}", dst.display()),
        ],
    )
    .await;
    assert!(out.status.success(), "scp: {}", text(&out.stderr));
    assert_eq!(std::fs::read_to_string(&dst).unwrap(), "payload\n");
    // A download (here, to a path outside the home) is refused before scp
    // runs: scp only uploads (§ 7.3).
    let out = call(
        &a,
        &a.shims.join("scp"),
        &[
            &format!("{user_host}:{}", dst.display()),
            dir.path().join("stolen").to_str().unwrap(),
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(255), "{}", text(&out.stderr));
    assert!(!dir.path().join("stolen").exists());

    // A runtime's `-O exit` succeeds and never reaches the master.
    let out = call(
        &a,
        wrapper,
        &[
            "-o",
            "ControlPath=/tmp/hermes-ssh/x.sock",
            "-O",
            "exit",
            &user_host,
        ],
    )
    .await;
    assert!(out.status.success());
    assert!(
        a.spec.check().await,
        "-O exit from a runtime stopped the master"
    );

    // Refused calls never reach anything.
    for bad in [
        vec!["-M", &user_host, "true"],
        vec!["-o", "ProxyCommand=nc 127.0.0.1 22", &user_host, "true"],
        vec!["-S", "/tmp/x", &user_host, "true"],
        vec!["-i", "/etc/ssh/ssh_host_ed25519_key", &user_host, "true"],
        vec!["batonly@rh-not-live", "true"],
    ] {
        let out = call(&a, wrapper, &bad).await;
        assert_eq!(out.status.code(), Some(255), "{bad:?}");
        assert!(
            text(&out.stderr).contains("refused"),
            "{bad:?}: {}",
            text(&out.stderr)
        );
    }
    // A Hermes call not through its shim, or bound to another attempt.
    for (bound, why) in [(None, "shim"), (Some("other"), "bound")] {
        let mut c = tokio::process::Command::new(WRAPPER);
        c.args(hermes_args(&a, &user_host, "true"))
            .env("BATONLY_DATA_DIR", a.data.path())
            .env_remove("BATONLY_MODE3_ATTEMPT")
            .stdin(Stdio::null());
        if let Some(b) = bound {
            c.env("BATONLY_MODE3_ATTEMPT", b);
        }
        let out = c.output().await.unwrap();
        assert_eq!(out.status.code(), Some(255));
        assert!(text(&out.stderr).contains(why), "{}", text(&out.stderr));
    }

    // Per-call limits: a call past call_timeout_s or call_output_bytes is
    // killed and fails; the master is unaffected. The wrapper reads the
    // limits from the attempt's record on each call: for this call only, a
    // 2 s limit, and a command that would run ten times as long.
    let mut short = a.live.clone();
    short.limits.call_timeout_s = 2;
    a.registry.publish(&short).unwrap();
    let t = Instant::now();
    let out = call(&a, wrapper, &hermes_args(&a, &user_host, "sleep 120")).await;
    let took = t.elapsed();
    a.registry.publish(&a.live).unwrap();
    assert_eq!(out.status.code(), Some(255));
    assert!(
        text(&out.stderr).contains("ran past 2 s ([mode3] call_timeout_s)"),
        "{}",
        text(&out.stderr)
    );
    // Stopped by the limit, well before the command would have ended.
    assert!(took >= Duration::from_secs(2), "{took:?}");
    assert!(took < Duration::from_secs(60), "{took:?}");
    let out = call(
        &a,
        wrapper,
        &hermes_args(&a, &user_host, "head -c 5000000 /dev/zero"),
    )
    .await;
    assert_eq!(out.status.code(), Some(255));
    assert!(out.stdout.len() <= 1024 * 1024);
    assert!(
        text(&out.stderr).contains("call_output_bytes"),
        "{}",
        text(&out.stderr)
    );
    let out = call(&a, wrapper, &hermes_args(&a, &user_host, "echo still-up")).await;
    assert_eq!(text(&out.stdout), "still-up\n", "{}", text(&out.stderr));
    assert_eq!(reached_sshd.load(Ordering::SeqCst), 1);

    // Kill the master: the next call fails through the refusing ProxyCommand instead of
    // connecting on its own.
    let pid = a.spec.pid().await.expect("master pid");
    // The shared guard (#726) refuses 0, 1, this test's own pid and group.
    let target = batonly_core::signal_guard::signalable(pid, false)
        .expect("the master's pid is one this test may signal");
    rustix::process::kill_process(target, rustix::process::Signal::KILL).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let out = call(
        &a,
        wrapper,
        &hermes_args(&a, &user_host, "echo should-not-run"),
    )
    .await;
    assert_ne!(out.status.code(), Some(0));
    assert_eq!(text(&out.stdout), "");
    assert!(
        text(&out.stderr).contains(REFUSE_MESSAGE),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(
        reached_sshd.load(Ordering::SeqCst),
        1,
        "a call without a master opened a connection"
    );

    // The supervisor restarts the master as conn + 1.
    let next = sup.wait_running_after(0, Duration::from_secs(60)).await;
    assert_eq!(next, Some(1));
    assert_eq!(conns.get(), [0, 1]);
    let out = call(&a, wrapper, &hermes_args(&a, &user_host, "echo back")).await;
    assert_eq!(text(&out.stdout), "back\n", "{}", text(&out.stderr));
    assert_eq!(reached_sshd.load(Ordering::SeqCst), 2);

    // Teardown: the connector stops the master.
    sup.stop().await.unwrap();
    assert!(!a.spec.check().await);
    let out = call(&a, wrapper, &hermes_args(&a, &user_host, "echo gone")).await;
    assert_ne!(out.status.code(), Some(0));
    assert_eq!(reached_sshd.load(Ordering::SeqCst), 2);
    drop(server);
    a.registry.withdraw(&a.live.attempt).unwrap();
    a.spec.socket_dir.remove().unwrap();
}

/// A transport whose stream never opens.
struct Refusing(AtomicU32);

#[async_trait]
impl TunnelTransport for Refusing {
    async fn connect(&self, _a: &AttemptName, _conn: u32) -> io::Result<Box<dyn TunnelStream>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "no stream",
        ))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gives_up_after_more_than_five_quick_failures() {
    if !Path::new("/usr/bin/ssh").exists() || !Path::new("/usr/bin/ssh-keygen").exists() {
        eprintln!("skipping: ssh or ssh-keygen not found");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("id_ed25519");
    keygen(&key);
    let a = attempt("it2", &key, &[9; 32], CallLimits::DEFAULT);
    let refusing = Arc::new(Refusing(AtomicU32::new(0)));
    let (server, events) = AttachServer::bind(
        &a.spec.socket_dir.attach_socket(),
        a.live.attempt.clone(),
        refusing.clone(),
    )
    .unwrap();
    let conns = Arc::new(Conns::default());
    let policy = RestartPolicy {
        backoff: vec![Duration::from_millis(10)],
        ..RestartPolicy::default()
    };
    let sup = supervise(
        Arc::new(a.spec.clone()),
        Arc::new(server),
        events,
        conns.clone(),
        policy,
        4,
    );
    let end = tokio::time::timeout(Duration::from_secs(120), sup.finished())
        .await
        .expect("supervisor did not give up");
    match end {
        Err(SupervisorError::GaveUp { quick_failures, .. }) => assert_eq!(quick_failures, 6),
        other => panic!("{other:?}"),
    }
    // Six masters, conn 4..=9, each persisted first, none skipped.
    assert_eq!(conns.get(), [4, 5, 6, 7, 8, 9]);
    assert_eq!(refusing.0.load(Ordering::SeqCst), 6);
    a.spec.socket_dir.remove().unwrap();
}
