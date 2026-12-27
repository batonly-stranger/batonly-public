use std::collections::VecDeque;
use std::sync::Mutex;

use super::*;
use crate::{EgressEntry, ImageRef, Resources};

const D: &str = "1829893486be257df5049ab3b7fc95afbd0fc09d89803cbc580bda1ba5386b29";

type PullHook = Box<
    dyn FnOnce(Vec<(String, String)>) -> std::pin::Pin<Box<dyn Future<Output = ExecOutput> + Send>>
        + Send,
>;

/// Records every call and answers from a script, in order. A pull runs
/// `pull_hook` if set (standing in for msb's registry client).
#[derive(Default)]
struct Fake {
    calls: Mutex<Vec<Vec<String>>>,
    answers: Mutex<VecDeque<ExecOutput>>,
    envs: Mutex<Vec<Vec<(String, String)>>>,
    pull_hooks: Mutex<VecDeque<PullHook>>,
}

impl Fake {
    fn answer(self, code: i32, stdout: &str, stderr: &str) -> Self {
        self.answers.lock().unwrap().push_back(ExecOutput {
            code: Some(code),
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
        });
        self
    }
    fn calls(&self) -> Vec<Vec<String>> {
        self.calls.lock().unwrap().clone()
    }
    fn on_pull<F>(self, f: impl FnOnce(Vec<(String, String)>) -> F + Send + 'static) -> Self
    where
        F: Future<Output = ExecOutput> + Send + 'static,
    {
        self.pull_hooks
            .lock()
            .unwrap()
            .push_back(Box::new(move |env| Box::pin(f(env))));
        self
    }
}

#[async_trait]
impl MsbRunner for &Fake {
    async fn run(
        &self,
        _op: &'static str,
        args: &[String],
        _t: Duration,
    ) -> Result<ExecOutput, SandboxError> {
        self.calls.lock().unwrap().push(args.to_vec());
        Ok(self
            .answers
            .lock()
            .unwrap()
            .pop_front()
            .expect("unscripted msb call"))
    }

    async fn run_to(
        &self,
        _op: &'static str,
        args: &[String],
        _t: Duration,
        sink: &mut (dyn tokio::io::AsyncWrite + Unpin + Send),
        cap: u64,
    ) -> Result<StreamOutcome, SandboxError> {
        use tokio::io::AsyncWriteExt;
        self.calls.lock().unwrap().push(args.to_vec());
        let a = self
            .answers
            .lock()
            .unwrap()
            .pop_front()
            .expect("unscripted msb call");
        let cap = usize::try_from(cap).unwrap();
        let take = a.stdout.len().min(cap);
        sink.write_all(&a.stdout[..take]).await.unwrap();
        let over_cap = a.stdout.len() > cap;
        Ok(StreamOutcome {
            code: if over_cap { None } else { a.code },
            written: take as u64,
            over_cap,
            stderr: a.stderr,
        })
    }

    async fn run_env(
        &self,
        op: &'static str,
        args: &[String],
        env: &[(String, String)],
        t: Duration,
        stop: Stop<'_>,
        exited: ExitToken,
    ) -> Result<Option<ExecOutput>, SandboxError> {
        // No process: "exited" whenever this returns or is dropped.
        let _exited = exited;
        self.envs.lock().unwrap().push(env.to_vec());
        let hook = self.pull_hooks.lock().unwrap().pop_front();
        match hook {
            Some(h) => {
                self.calls.lock().unwrap().push(args.to_vec());
                tokio::select! {
                    o = h(env.to_vec()) => Ok(Some(o)),
                    () = stop => Ok(None),
                }
            }
            None => self.run(op, args, t).await.map(Some),
        }
    }
}

fn name() -> SandboxName {
    SandboxName::parse("bt-0123abcd").unwrap()
}

fn spec() -> SandboxSpec {
    SandboxSpec {
        name: name(),
        image: format!("alpine@sha256:{D}").parse::<ImageRef>().unwrap(),
        resources: Resources {
            vcpus: 1,
            memory_mib: 512,
        },
        egress: vec![
            "api.github.com:443".parse::<EgressEntry>().unwrap(),
            "pypi.org:443".parse::<EgressEntry>().unwrap(),
        ],
        max_lifetime: Duration::from_secs(7200),
        disk_mib: None,
    }
}

fn running() -> String {
    r#"{"name":"bt-0123abcd","status":"Running","cpus":1}"#.into()
}

fn arg_after<'a>(args: &'a [String], flag: &str) -> Vec<&'a str> {
    args.windows(2)
        .filter(|w| w[0] == flag)
        .map(|w| w[1].as_str())
        .collect()
}

#[test]
fn create_denies_egress_before_allowing_hosts() {
    let a = create_args(&spec(), EgressProfile::Strict, None);
    assert_eq!(&a[..2], ["create", &format!("alpine@sha256:{D}")]);
    assert_eq!(arg_after(&a, "--pull"), ["never"], "create never pulls");
    let deny = a.iter().position(|x| x == "--net-default-egress").unwrap();
    assert_eq!(a[deny + 1], "deny");
    let first_rule = a.iter().position(|x| x == "--net-rule").unwrap();
    assert!(deny < first_rule, "deny must come with every allow rule");
    assert_eq!(
        arg_after(&a, "--net-rule"),
        ["allow@api.github.com:tcp:443", "allow@pypi.org:tcp:443"]
    );
    assert!(a.contains(&"--tls-intercept".to_owned()));
    assert!(!a.iter().any(|x| x.starts_with("--net-strict")));
    assert!(
        !a.iter()
            .any(|x| x == "allow@dns" || x.contains("allow@dns")),
        "no general DNS rule"
    );
    assert_eq!(
        arg_after(&a, "--label"),
        [OWNER_LABEL, "batonly.instance=default"]
    );
    assert_eq!(arg_after(&a, "--max-duration"), ["7200s"]);
    assert_eq!(arg_after(&a, "--memory"), ["512M"]);
    assert!(
        !a.iter().any(|x| x == "--secret"),
        "no secrets in a Mode 3 sandbox"
    );
}

/// An egress proxy that never reaches the network.
async fn test_proxy() -> std::sync::Arc<EgressProxy> {
    std::sync::Arc::new(
        EgressProxy::start_with(
            None,
            crate::pull::tests::net(&[], 0).await,
            Some(LocalNets::default()),
            crate::egress::Limits::default(),
        )
        .await
        .unwrap(),
    )
}

#[test]
fn create_sends_egress_through_the_proxy() {
    let a = create_args(
        &spec(),
        EgressProfile::Strict,
        Some("http://127.0.0.1:40123"),
    );
    assert_eq!(arg_after(&a, "--proxy"), ["http://127.0.0.1:40123"]);
    assert!(
        !a.iter().any(|x| x.contains("dns-rebind")),
        "msb's DNS rebinding protection stays on"
    );
    let r = create_args(
        &spec(),
        EgressProfile::Relaxed,
        Some("http://127.0.0.1:40123"),
    );
    assert_eq!(arg_after(&r, "--proxy"), ["http://127.0.0.1:40123"]);
}

#[tokio::test]
async fn create_passes_the_providers_proxy() {
    let fake = Fake::default()
        .answer(0, "", "")
        .answer(0, &running(), "")
        .answer(0, "", "");
    let proxy = test_proxy().await;
    let url = proxy.url();
    let p =
        MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict).with_egress_proxy(proxy);
    p.create(&spec()).await.unwrap();
    assert_eq!(arg_after(&fake.calls()[0], "--proxy"), [url.as_str()]);
}

#[tokio::test]
async fn egress_without_a_proxy_is_refused_before_msb() {
    let fake = Fake::default();
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    assert!(matches!(
        p.create(&spec()).await,
        Err(SandboxError::Unavailable(_))
    ));
    assert!(fake.calls().is_empty(), "nothing reaches msb");
    // No egress needs no proxy.
    let fake = Fake::default()
        .answer(0, "", "")
        .answer(0, &running(), "")
        .answer(0, "", "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    let mut s = spec();
    s.egress.clear();
    p.create(&s).await.unwrap();
    assert!(
        arg_after(&fake.calls()[0], "--proxy").is_empty(),
        "no proxy flag"
    );
}

#[test]
fn msb_versions_parse_only_in_their_exact_form() {
    assert_eq!(parse_msb_version(b"msb 0.7.14\n"), Some("0.7.14"));
    assert_eq!(parse_msb_version(b"msb 10.0.1"), Some("10.0.1"));
    for bad in [
        &b"msb 0.7"[..],
        b"msb 0.7.14-rc1",
        b"msb v0.7.14",
        b"0.7.14",
        b"msb 0.7.14 extra",
        b"msb 0..14",
        b"",
        b"\xff",
    ] {
        assert_eq!(parse_msb_version(bad), None, "{bad:?}");
    }
}

#[tokio::test]
async fn only_tested_msb_versions_are_accepted() {
    let fake = Fake::default().answer(0, "msb 0.7.14\n", "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    assert_eq!(p.check_version().await.unwrap(), "0.7.14");
    assert_eq!(fake.calls(), [["--version"]]);
    // 0.7.15 is tested too (the Windows live leg runs on it)
    let fake = Fake::default().answer(0, "msb 0.7.15\n", "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    assert_eq!(p.check_version().await.unwrap(), "0.7.15");
    for (code, out) in [
        (0, "msb 0.7.16\n"),
        (0, "msb 0.8.0\n"),
        (0, "msb 0.7.13\n"),
        (0, "something else\n"),
        (1, "msb 0.7.14\n"),
    ] {
        let fake = Fake::default().answer(code, out, "");
        let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
        match p.check_version().await {
            Err(SandboxError::Unavailable(m)) => assert!(m.contains("0.7.14"), "{m}"),
            other => panic!("{out}: {other:?}"),
        }
    }
}

#[test]
fn ci_tests_a_version_the_app_accepts() {
    let ci = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../.github/workflows/ci.yml"
    ))
    .unwrap();
    let versions: Vec<&str> = ci
        .lines()
        .filter_map(|l| l.trim().strip_prefix("MSB_VERSION:"))
        .map(|v| v.trim().trim_matches('"'))
        .collect();
    // The live sandbox jobs, which pinned MSB_VERSION, run from the ops repo now;
    // a pin that comes back here must still be one the app accepts.
    for v in versions {
        assert!(TESTED_MSB_VERSIONS.contains(&v), "CI's msb {v}");
    }
}

#[test]
fn windows_uses_the_relaxed_profile() {
    let a = create_args(&spec(), EgressProfile::Relaxed, None);
    assert!(a.contains(&"--net-strict=false".to_owned()));
    assert!(!a.contains(&"--tls-intercept".to_owned()));
    assert_eq!(arg_after(&a, "--net-default-egress"), ["deny"]);
}

#[test]
fn no_egress_still_denies() {
    let mut s = spec();
    s.egress.clear();
    let a = create_args(&s, EgressProfile::Strict, None);
    assert_eq!(arg_after(&a, "--net-default-egress"), ["deny"]);
    assert_eq!(arg_after(&a, "--net-rule").len(), 0);
}

#[test]
fn exec_args_keep_the_command_after_the_separator() {
    let req = ExecRequest {
        argv: vec!["sh".into(), "-c".into(), "--name; rm -rf /".into()],
        user: Some("batonly".into()),
        timeout: Duration::from_secs(30),
    };
    let a = exec_args(&name(), &req);
    let sep = a.iter().position(|x| x == "--").unwrap();
    assert_eq!(&a[sep + 1..], ["sh", "-c", "--name; rm -rf /"]);
    assert_eq!(arg_after(&a[..sep], "--user"), ["batonly"]);
    assert_eq!(arg_after(&a[..sep], "--timeout"), ["30"]);
}

#[test]
fn exec_streams_output_and_never_forwards_stdin() {
    // Both are msb's own flags, so they come before the separator: output
    // is passed through as it is produced, and msb gives the command EOF
    // itself instead of forwarding its stdin (on msb 0.7.14 that forwarding
    // can replace a quick command's exit code with msb's own exit 1).
    for user in [None, Some("root".to_owned())] {
        let req = ExecRequest {
            argv: vec!["true".into()],
            user,
            timeout: Duration::from_secs(30),
        };
        let a = exec_args(&name(), &req);
        let sep = a.iter().position(|x| x == "--").unwrap();
        for flag in ["--stream", "--no-stdin"] {
            assert_eq!(
                a[..sep].iter().filter(|x| *x == flag).count(),
                1,
                "{flag} in {a:?}"
            );
        }
        assert!(!a[..sep].iter().any(|x| x == "--tty" || x == "-t"));
    }
}

#[tokio::test]
async fn create_checks_the_spec_first() {
    let fake = Fake::default();
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    let mut s = spec();
    s.max_lifetime = Duration::ZERO;
    assert!(matches!(p.create(&s).await, Err(SandboxError::Invalid(_))));
    assert_eq!(fake.calls().len(), 0, "nothing reaches msb");
}

#[tokio::test]
async fn exec_refuses_a_stopped_sandbox() {
    // msb would boot a stopped sandbox for the call; a sandbox past its
    // deadline must stay dead.
    let fake = Fake::default().answer(0, r#"{"name":"bt-0123abcd","status":"Stopped"}"#, "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    let req = ExecRequest {
        argv: vec!["true".into()],
        user: None,
        timeout: Duration::from_secs(5),
    };
    assert!(matches!(
        p.exec(&name(), &req).await,
        Err(SandboxError::Backend { op: "exec", .. })
    ));
    assert_eq!(fake.calls().len(), 1, "only the status check ran");
}

#[tokio::test]
async fn exec_returns_the_commands_own_exit_code() {
    let fake = Fake::default()
        .answer(0, &running(), "")
        .answer(7, "out", "err")
        .answer(0, &running(), "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    let req = ExecRequest {
        argv: vec!["false".into()],
        user: None,
        timeout: Duration::from_secs(5),
    };
    let out = p.exec(&name(), &req).await.unwrap();
    assert_eq!(out.code, Some(7));
    assert_eq!(out.stdout, b"out");
}

#[tokio::test]
async fn write_file_refuses_relative_and_dotdot_paths() {
    let fake = Fake::default();
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    for bad in ["in/x", "/home/batonly/work/../../etc/passwd", "/a\0b"] {
        assert!(matches!(
            p.write_file(&name(), bad, b"x").await,
            Err(SandboxError::Invalid(_))
        ));
    }
    assert_eq!(fake.calls().len(), 0);
}

#[tokio::test]
async fn write_file_copies_into_the_named_sandbox() {
    let fake = Fake::default().answer(0, &running(), "").answer(0, "", "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    p.write_file(&name(), "/home/batonly/work/in/a.txt", b"hello")
        .await
        .unwrap();
    let calls = fake.calls();
    let copy = &calls[1];
    assert_eq!(copy[0], "copy");
    assert_eq!(
        copy.last().unwrap(),
        "bt-0123abcd:/home/batonly/work/in/a.txt"
    );
}

#[tokio::test]
async fn exec_reports_a_sandbox_that_stopped_mid_command() {
    // msb exits 1 for its own failures too; the state check tells them apart.
    let fake = Fake::default()
        .answer(0, &running(), "")
        .answer(1, "", "error: sandbox not running")
        .answer(0, r#"{"name":"bt-0123abcd","status":"Stopped"}"#, "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    let req = ExecRequest {
        argv: vec!["sleep".into(), "1".into()],
        user: None,
        timeout: Duration::from_secs(5),
    };
    assert!(matches!(
        p.exec(&name(), &req).await,
        Err(SandboxError::Backend { op: "exec", .. })
    ));
}

#[tokio::test]
async fn other_not_found_errors_are_failures() {
    let fake = Fake::default().answer(1, "", "Error: libkrunfw not found");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    assert!(matches!(
        p.state(&name()).await,
        Err(SandboxError::Backend { .. })
    ));
    let fake = Fake::default().answer(1, "", "Error: libkrunfw not found");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    assert!(
        p.destroy(&name()).await.is_err(),
        "destroy must not report success"
    );
}

#[tokio::test]
async fn write_file_refuses_directory_targets() {
    let fake = Fake::default();
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    for bad in ["/home/batonly/work/in/", "/home/batonly/work/./in/a"] {
        assert!(matches!(
            p.write_file(&name(), bad, b"x").await,
            Err(SandboxError::Invalid(_))
        ));
    }
}

#[tokio::test]
async fn a_failed_create_cleans_up() {
    let fake = Fake::default()
        .answer(1, "", "Error: pull failed")
        .answer(0, &running(), "")
        .answer(0, "", "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict)
        .with_egress_proxy(test_proxy().await);
    assert!(p.create(&spec()).await.is_err());
    let calls = fake.calls();
    assert_eq!(calls[2][0], "remove");
}

#[tokio::test]
async fn create_sets_up_the_guest_user_as_root() {
    let fake = Fake::default()
        .answer(0, "", "")
        .answer(0, &running(), "")
        .answer(0, "", "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict)
        .with_egress_proxy(test_proxy().await);
    p.create(&spec()).await.unwrap();
    let calls = fake.calls();
    assert_eq!(calls[0][0], "create");
    let setup = &calls[2];
    assert_eq!(setup[0], "exec");
    assert_eq!(arg_after(setup, "--user"), ["root"]);
    let script = setup.last().unwrap();
    assert!(
        script.contains("id batonly"),
        "refuses an image that has the user"
    );
    assert!(script.contains("/home/batonly/work/out"));
}

#[tokio::test]
async fn a_failed_guest_setup_destroys_the_sandbox() {
    let fake = Fake::default()
        .answer(0, "", "")
        .answer(0, &running(), "")
        .answer(3, "", "image already has a batonly user")
        .answer(0, &running(), "")
        .answer(0, &running(), "")
        .answer(0, "", "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict)
        .with_egress_proxy(test_proxy().await);
    match p.create(&spec()).await {
        Err(SandboxError::Backend {
            op: "setup",
            detail,
        }) => {
            assert!(detail.contains("already has"));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(fake.calls().last().unwrap()[0], "remove");
}

#[tokio::test]
async fn stopping_guest_processes_runs_as_root() {
    let fake = Fake::default().answer(0, &running(), "").answer(0, "", "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    p.stop_guest_processes(&name()).await.unwrap();
    let exec = &fake.calls()[1];
    assert_eq!(arg_after(exec, "--user"), ["root"]);
    assert!(exec.last().unwrap().contains("kill -9 -1"));
}

#[tokio::test]
async fn stopping_without_a_shell_is_a_failure() {
    let fake = Fake::default()
        .answer(0, &running(), "")
        .answer(127, "", "sh: not found")
        .answer(0, &running(), "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    assert!(matches!(
        p.stop_guest_processes(&name()).await,
        Err(SandboxError::Backend {
            op: "stop_guest_processes",
            ..
        })
    ));
}

#[test]
fn listings_keep_only_checked_paths_under_out() {
    let raw = b"/home/batonly/work/out/b.txt\0/home/batonly/work/out/a/c.md\0/etc/passwd\0/home/batonly/work/out/../x\0/home/batonly/work/out/n\nl\0/home/batonly/work/out/b.txt\0/home/batonly/work/out/cut-of";
    let l = parse_listing(raw);
    assert_eq!(l.paths, ["a/c.md", "b.txt"]);
    // /etc/passwd, ../x, the newline name and the cut-off last entry.
    assert_eq!(l.dropped, 4);
    let many: Vec<u8> = (0..300)
        .flat_map(|i| format!("/home/batonly/work/out/f{i:03}\0").into_bytes())
        .collect();
    let l = parse_listing(&many);
    assert_eq!(l.paths.len(), crate::MAX_OUTPUTS);
    assert_eq!(l.dropped, 300 - crate::MAX_OUTPUTS);
    assert_eq!(parse_listing(b""), crate::Listing::default());
}

#[test]
fn output_paths_are_relative_and_clean() {
    for ok in ["a.txt", "dir/a.txt", "a b.txt"] {
        assert!(crate::valid_output_path(ok), "{ok}");
    }
    let long = "x".repeat(256);
    for bad in [
        "",
        "/a",
        "a/../b",
        "./a",
        "a//b",
        "a/",
        "a\nb",
        long.as_str(),
    ] {
        assert!(!crate::valid_output_path(bad), "{bad}");
    }
}

#[tokio::test]
async fn read_output_streams_the_file_as_root() {
    let fake = Fake::default()
        .answer(0, &running(), "")
        .answer(0, "hello", "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    let mut sink = Vec::new();
    let o = p
        .read_output(&name(), "a/b.txt", &mut sink, 100, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(sink, b"hello");
    assert!(o.complete);
    let read = &fake.calls()[1];
    assert_eq!(arg_after(read, "--user"), ["root"]);
    let sep = read.iter().position(|x| x == "--").unwrap();
    assert_eq!(
        &read[sep + 1..],
        ["cat", "--", "/home/batonly/work/out/a/b.txt"]
    );
}

#[tokio::test]
async fn read_output_over_the_cap_is_incomplete() {
    let fake = Fake::default()
        .answer(0, &running(), "")
        .answer(0, "0123456789", "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    let mut sink = Vec::new();
    let o = p
        .read_output(&name(), "big", &mut sink, 4, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(sink, b"0123");
    assert!(!o.complete);
}

#[tokio::test]
async fn read_output_refuses_bad_paths_before_msb() {
    let fake = Fake::default();
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    let mut sink = Vec::new();
    for bad in ["../x", "/etc/passwd", ""] {
        assert!(matches!(
            p.read_output(&name(), bad, &mut sink, 4, Duration::from_secs(5))
                .await,
            Err(SandboxError::Invalid(_))
        ));
    }
    assert_eq!(fake.calls().len(), 0);
}

#[tokio::test]
async fn state_maps_not_found_to_none() {
    let fake = Fake::default().answer(1, "", "Error: sandbox not found: bt-0123abcd");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    assert_eq!(p.state(&name()).await.unwrap(), None);
}

#[tokio::test]
async fn state_rejects_an_answer_about_another_sandbox() {
    let fake = Fake::default().answer(0, r#"{"name":"bt-ffffffff","status":"Running"}"#, "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    assert!(matches!(
        p.state(&name()).await,
        Err(SandboxError::Protocol { .. })
    ));
}

#[tokio::test]
async fn destroy_of_a_missing_sandbox_succeeds_without_remove() {
    let fake = Fake::default().answer(1, "", "Error: sandbox not found: bt-0123abcd");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    p.destroy(&name()).await.unwrap();
    assert_eq!(fake.calls().len(), 1);
}

#[tokio::test]
async fn list_own_filters_by_label_and_prefix() {
    let fake = Fake::default().answer(
        0,
        r#"[{"name":"bt-0123abcd","status":"Running"},{"name":"handmade","status":"Running"}]"#,
        "",
    );
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    let own = p.list_own().await.unwrap();
    assert_eq!(own, vec![name()]);
    assert_eq!(
        arg_after(&fake.calls()[0], "--label"),
        [OWNER_LABEL, "batonly.instance=default"],
        "never the owner label alone: that would list every instance's sandboxes"
    );
}

#[tokio::test]
async fn a_legacy_provider_beside_instance_providers_asks_for_its_own_label() {
    let legacy = Fake::default().answer(0, "[]", "");
    let inst = Fake::default().answer(0, "[]", "");
    let pl = MsbProvider::with_runner_unchecked(&legacy, EgressProfile::Strict);
    let pi = MsbProvider::with_runner_unchecked(&inst, EgressProfile::Strict).with_instance("ab12");
    pl.list_own().await.unwrap();
    pi.list_own().await.unwrap();
    let l = &legacy.calls()[0];
    let i = &inst.calls()[0];
    assert!(arg_after(l, "--label").contains(&"batonly.instance=default"));
    assert!(!arg_after(l, "--label").contains(&"batonly.instance=ab12"));
    assert!(arg_after(i, "--label").contains(&"batonly.instance=ab12"));
    assert!(!arg_after(i, "--label").contains(&"batonly.instance=default"));
    // What the legacy provider creates carries the same label it lists by.
    let a = create_args(&spec(), EgressProfile::Strict, None);
    assert_eq!(
        arg_after(&a, "--label"),
        [OWNER_LABEL, "batonly.instance=default"]
    );
}

#[tokio::test]
async fn an_instance_labels_its_sandboxes_and_lists_only_them() {
    let fake = Fake::default().answer(0, "[]", "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict).with_instance("ab12");
    p.list_own().await.unwrap();
    assert_eq!(
        arg_after(&fake.calls()[0], "--label"),
        [OWNER_LABEL, "batonly.instance=ab12"],
        "AND-matched: only this instance's"
    );
    let a = create_args_for(&spec(), EgressProfile::Strict, None, Some("ab12"));
    assert_eq!(
        arg_after(&a, "--label"),
        [OWNER_LABEL, "batonly.instance=ab12"]
    );
}

#[cfg(unix)]
#[test]
fn instances_register_and_show_whether_they_run() {
    let base = tempfile::Builder::new()
        .prefix("bt")
        .tempdir_in("/tmp")
        .unwrap();
    let home = MsbHome::at(base.path().join("h")).unwrap();
    let a = register_instance(&home, "aaaa", Path::new("/data/a")).unwrap();
    assert!(
        matches!(
            register_instance(&home, "aaaa", Path::new("/data/a")),
            Err(SandboxError::Busy(_))
        ),
        "one process per instance"
    );
    let b = register_instance(&home, "bbbb", Path::new("/data/b")).unwrap();
    drop(b);
    // A parallel test's fork may hold a copy of the released lock until its
    // exec: wait for it to go.
    let mut others = Vec::new();
    for _ in 0..40 {
        others = other_instances(&home, "aaaa").unwrap();
        if others.iter().all(|o| !o.2) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    others.sort();
    assert_eq!(
        others,
        vec![("bbbb".into(), PathBuf::from("/data/b"), false)]
    );
    let seen_by_b = other_instances(&home, "bbbb").unwrap();
    assert_eq!(
        seen_by_b,
        vec![("aaaa".into(), PathBuf::from("/data/a"), true)]
    );
    drop(a);
    assert!(register_instance(&home, "../x", Path::new("/x")).is_err());
    assert!(
        register_instance(&home, "default", Path::new("/x")).is_err(),
        "default belongs to the single-owner path"
    );
}

#[test]
fn an_unreadable_registry_is_an_error_not_an_empty_list() {
    let home = short_home();
    drop(register_instance(&home, "aaaa", Path::new("/data/a")).unwrap());
    // No registry at all is empty; a registration that can't be read is not.
    assert_eq!(other_instances(&short_home(), "x").unwrap().len(), 0);
    std::fs::write(home.path().join("instances/bbbb"), [0xff, 0xfe, 0x00]).unwrap();
    assert!(other_instances(&home, "zzzz").is_err());
}

fn short_home() -> MsbHome {
    // Short: the home must fit the socket-path budget.
    let base = tempfile::Builder::new()
        .prefix("bt")
        .tempdir_in(if cfg!(unix) {
            "/tmp".into()
        } else {
            std::env::temp_dir()
        })
        .unwrap();
    let home = MsbHome::at(base.path().join("h")).unwrap();
    std::mem::forget(base);
    home
}

/// Runs a script just written until the system lets it: a fork in a parallel
/// test may hold the write handle until its exec ("Text file busy", #1306).
/// One run proves none is left, and nothing writes the file again.
#[cfg(unix)]
fn runnable(script: &Path) {
    for _ in 0..200 {
        match std::process::Command::new(script).output() {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(Duration::from_millis(10));
            }
            done => {
                done.unwrap();
                return;
            }
        }
    }
    panic!("{} stayed busy", script.display());
}

/// A stand-in msb (shell script, so unix only): logs each call; `status`
/// lists one sandbox; `inspect` shows it labelled for `bbbb` unless the
/// `nolabel` file exists; `remove` fails when the `fail` file exists.
#[cfg(unix)]
fn fake_msb(dir: &Path) -> (PathBuf, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let log = dir.join("log");
    let msb = dir.join("msb");
    std::fs::write(
        &msb,
        format!(
            "#!/bin/sh\necho \"$@\" >> {log}\nif [ \"$1\" = status ]; then echo '[{{\"name\":\"bt-0123abcd\",\"status\":\"Running\"}}]'; fi\nif [ \"$1\" = inspect ] && [ -e {inspectfail} ]; then exit 1; fi\nif [ \"$1\" = inspect ]; then if [ -e {nolabel} ]; then echo '{{\"name\":\"bt-0123abcd\",\"labels\":[]}}'; else echo '{{\"name\":\"bt-0123abcd\",\"labels\":[\"batonly.instance=bbbb\"]}}'; fi; fi\nif [ \"$1\" = remove ] && [ -e {fail} ]; then exit 1; fi\n",
            log = log.display(),
            fail = dir.join("fail").display(),
            nolabel = dir.join("nolabel").display(),
            inspectfail = dir.join("inspectfail").display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&msb, std::fs::Permissions::from_mode(0o700)).unwrap();
    runnable(&msb);
    // That run is not one of the test's calls.
    std::fs::remove_file(&log).unwrap();
    (msb, log)
}

/// `forget_instance`, tried again while it says Busy: a fork in a parallel
/// test may hold a copy of the registration lock until its exec.
#[cfg(unix)]
async fn forget_retry(
    p: &MsbProvider<MsbCommand>,
    instance: &str,
    data_dir: &str,
) -> Result<(), SandboxError> {
    for _ in 0..40 {
        match p.forget_instance(instance, Path::new(data_dir)).await {
            Err(SandboxError::Busy(_)) => tokio::time::sleep(Duration::from_millis(50)).await,
            r => return r,
        }
    }
    p.forget_instance(instance, Path::new(data_dir)).await
}

/// `register_instance`, tried again while it says Busy: a fork in a parallel
/// test may hold a copy of the registration lock until its exec.
#[cfg(unix)]
async fn register_retry(
    home: &MsbHome,
    instance: &str,
    data_dir: &str,
) -> Result<Registration, SandboxError> {
    for _ in 0..40 {
        match register_instance(home, instance, Path::new(data_dir)) {
            Err(SandboxError::Busy(_)) => tokio::time::sleep(Duration::from_millis(50)).await,
            r => return r,
        }
    }
    register_instance(home, instance, Path::new(data_dir))
}

#[cfg(unix)]
fn key_for(label: &str) -> crate::ssh::AuthorizedKey {
    crate::ssh::AuthorizedKey {
        key: {
            // The Ed25519 base point: a valid, non-weak key.
            let mut b = [0x66u8; 32];
            b[0] = 0x58;
            batonly_core::mode3::Ed25519PublicKey::from_bytes(b).unwrap()
        },
        label: label.into(),
    }
}

#[cfg(unix)]
#[tokio::test]
async fn forget_instance_refuses_a_running_instance_and_default() {
    let dir = tempfile::Builder::new()
        .prefix("bt-")
        .tempdir_in("/tmp")
        .unwrap();
    let (msb, log) = fake_msb(dir.path());
    let home = MsbHome::at(dir.path().join("h")).unwrap();
    let p = MsbProvider::with_runner_unchecked(
        MsbCommand::new(msb, MsbHome::at(dir.path().join("h")).unwrap()),
        EgressProfile::Strict,
    );
    crate::ssh::write_authorized_keys_for(&home, "bbbb", &[key_for("attempt-b")]).unwrap();
    let running = register_instance(&home, "bbbb", Path::new("/data/b")).unwrap();
    assert!(matches!(
        p.forget_instance("bbbb", Path::new("/data/b")).await,
        Err(SandboxError::Busy(_))
    ));
    assert!(
        !log.exists(),
        "no msb call and no key dropped while it runs"
    );
    let keys = std::fs::read_to_string(home.path().join("ssh/authorized_keys")).unwrap();
    assert!(keys.contains("attempt-b"));
    assert!(matches!(
        p.forget_instance("default", Path::new("/data/b")).await,
        Err(SandboxError::Invalid(_))
    ));
    drop(running);
    forget_retry(&p, "bbbb", "/data/b")
        .await
        .unwrap_or_else(|e| panic!("{e:?}"));
    assert!(!home.path().join("instances/bbbb").exists());
    let keys = std::fs::read_to_string(home.path().join("ssh/authorized_keys")).unwrap();
    assert!(!keys.contains("attempt-b"));
    let calls = std::fs::read_to_string(&log).unwrap();
    assert!(calls.contains("remove --force bt-0123abcd"), "{calls}");
    // Once forgotten, the instance can register again (the lock file stays).
    drop(register_retry(&home, "bbbb", "/data/b").await.unwrap());
}

#[cfg(unix)]
#[tokio::test]
async fn forget_instance_drops_the_keys_first_even_when_a_removal_fails() {
    let dir = tempfile::Builder::new()
        .prefix("bt-")
        .tempdir_in("/tmp")
        .unwrap();
    let (msb, _log) = fake_msb(dir.path());
    std::fs::write(dir.path().join("fail"), "").unwrap();
    let home = MsbHome::at(dir.path().join("h")).unwrap();
    let p = MsbProvider::with_runner_unchecked(
        MsbCommand::new(msb, MsbHome::at(dir.path().join("h")).unwrap()),
        EgressProfile::Strict,
    );
    crate::ssh::write_authorized_keys_for(&home, "bbbb", &[key_for("attempt-b")]).unwrap();
    drop(register_instance(&home, "bbbb", Path::new("/data/b")).unwrap());
    let r = forget_retry(&p, "bbbb", "/data/b").await;
    assert!(
        matches!(r, Err(SandboxError::Backend { op: "remove", .. })),
        "{r:?}"
    );
    let keys = std::fs::read_to_string(home.path().join("ssh/authorized_keys")).unwrap();
    assert!(
        !keys.contains("attempt-b"),
        "no key outlives a failed forget"
    );
    assert!(
        home.path().join("instances/bbbb").exists(),
        "registered still: a later try finishes it"
    );
}

#[test]
fn the_disk_is_capped_in_whole_gib_rounded_down() {
    let disk = |d: Option<u64>| {
        let mut s = spec();
        s.disk_mib = d;
        arg_after(&create_args(&s, EgressProfile::Strict, None), "--root-disk")[0].to_owned()
    };
    assert_eq!(disk(Some(1500)), "1G", "down, not up");
    assert_eq!(disk(Some(1024)), "1G");
    assert_eq!(disk(Some(2047)), "1G");
    assert_eq!(disk(Some(2048)), "2G");
    assert_eq!(disk(None), "8G", "A's default, never the backend's");
    assert_eq!(disk(Some(SandboxSpec::MAX_DISK_MIB)), "1024G");
    // The builder bounds too, whoever calls it.
    assert_eq!(disk(Some(0)), "1G", "never 0G");
    assert_eq!(disk(Some(u64::MAX)), "1024G");
}

#[test]
fn disk_bounds_are_checked() {
    for (d, ok) in [
        (0, false),
        (127, false),
        (128, false),
        (1023, false),
        (1024, true),
        (SandboxSpec::MAX_DISK_MIB, true),
        (SandboxSpec::MAX_DISK_MIB + 1, false),
    ] {
        let mut s = spec();
        s.disk_mib = Some(d);
        assert_eq!(s.check().is_ok(), ok, "{d}");
    }
}

#[tokio::test]
async fn create_refuses_a_disk_out_of_bounds_before_any_call() {
    for d in [0, 127, 128, 1023, SandboxSpec::MAX_DISK_MIB + 1] {
        let fake = Fake::default();
        let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
        let mut s = spec();
        s.egress.clear();
        s.disk_mib = Some(d);
        assert!(
            matches!(p.create(&s).await, Err(SandboxError::Invalid(_))),
            "{d}"
        );
        assert!(fake.calls().is_empty(), "{d}");
    }
    for (d, want) in [(1024, "1G"), (SandboxSpec::MAX_DISK_MIB, "1024G")] {
        // The guest setup fails (as in the test above): only the first call,
        // `create`, matters here.
        let fake = Fake::default()
            .answer(0, "", "")
            .answer(0, &running(), "")
            .answer(3, "", "x")
            .answer(0, &running(), "")
            .answer(0, &running(), "")
            .answer(0, "", "");
        let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
        let mut s = spec();
        s.egress.clear();
        s.disk_mib = Some(d);
        let _ = p.create(&s).await;
        assert_eq!(arg_after(&fake.calls()[0], "--root-disk"), [want], "{d}");
    }
}

#[tokio::test]
async fn backend_errors_carry_bounded_detail() {
    let long = "x".repeat(10_000);
    let fake = Fake::default().answer(1, "", &long);
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    match p.pause(&name()).await {
        Err(SandboxError::Backend {
            op: "pause",
            detail,
        }) => assert_eq!(detail.len(), DETAIL_MAX),
        other => panic!("{other:?}"),
    }
}

#[cfg(unix)]
#[test]
fn msb_home_must_be_short_private_and_not_a_link() {
    use std::os::unix::fs::PermissionsExt;
    let base = tempfile::Builder::new()
        .prefix("bt")
        .tempdir_in("/tmp")
        .unwrap();
    let ok = base.path().join("h");
    let home = MsbHome::at(&ok).unwrap();
    assert_eq!(
        std::fs::metadata(home.path()).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(MsbHome::at("relative").is_err());
    assert!(
        MsbHome::at(format!("/tmp/{}", "a".repeat(40))).is_err(),
        "too long"
    );
    let open = base.path().join("o");
    std::fs::create_dir(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(MsbHome::at(&open).is_err(), "open to others");
    let link = base.path().join("l");
    std::os::unix::fs::symlink(&ok, &link).unwrap();
    assert!(MsbHome::at(&link).is_err(), "symbolic link");
}

/// Every `msb` process gets a clean environment: only `PATH`, `HOME` and our
/// `MSB_HOME`, whatever A's own environment holds (cargo sets many variables
/// for this test process, none of which may come through).
#[cfg(unix)]
#[tokio::test]
async fn msb_runs_with_only_path_home_and_msb_home() {
    use std::os::unix::fs::PermissionsExt;
    let base = tempfile::Builder::new()
        .prefix("bt")
        .tempdir_in("/tmp")
        .unwrap();
    let home = MsbHome::at(base.path().join("h")).unwrap();
    // A stand-in `msb` that prints its environment, NUL-separated.
    let fake = base.path().join("msb");
    std::fs::write(&fake, "#!/bin/sh\nexec /usr/bin/env -0\n").unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    runnable(&fake);
    assert!(
        std::env::vars_os().any(|(k, _)| k.to_string_lossy().starts_with("CARGO")),
        "the test process has variables that must not pass"
    );
    let names = |out: &[u8]| -> Vec<String> {
        let mut v: Vec<String> = out
            .split(|b| *b == 0)
            .filter(|e| !e.is_empty())
            .map(|e| {
                let e = String::from_utf8_lossy(e);
                e.split('=').next().unwrap().to_owned()
            })
            // What /bin/sh itself adds.
            .filter(|k| !matches!(k.as_str(), "PWD" | "OLDPWD" | "SHLVL" | "_"))
            .collect();
        v.sort();
        v
    };
    let mut expected: Vec<String> = ["MSB_HOME", "PATH", "HOME"]
        .into_iter()
        .filter(|k| *k == "MSB_HOME" || std::env::var_os(k).is_some())
        .map(str::to_owned)
        .collect();
    expected.sort();

    let out = MsbCommand::new(fake.clone(), home.clone())
        .run("status", &["status".into()], Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(names(&out.stdout), expected, "msb calls");
    assert!(
        String::from_utf8_lossy(&out.stdout)
            .contains(&format!("MSB_HOME={}", home.path().display())),
        "MSB_HOME is ours"
    );

    let name = SandboxName::parse("bt-0123abcd").unwrap();
    let out = crate::ssh::serve_command(&fake, &home, &name)
        .stdout(Stdio::piped())
        .output()
        .await
        .unwrap();
    assert_eq!(names(&out.stdout), expected, "msb ssh serve");
}

#[tokio::test]
async fn run_state_reads_status_and_boot_identity_from_inspect() {
    let fake = Fake::default()
        .answer(
            0,
            r#"{"name":"bt-0123abcd","status":"Running","updated_at":"2026-11-18T12:10:23.958264+00:00","config":{}}"#,
            "",
        )
        .answer(1, "", "Error: sandbox not found: bt-0123abcd")
        .answer(
            0,
            r#"{"name":"bt-ffffffff","status":"Running","updated_at":"x"}"#,
            "",
        );
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    assert_eq!(
        p.run_state(&name()).await.unwrap(),
        Some(RunState {
            state: SandboxState::Running,
            boot: Some("2026-11-18T12:10:23.958264+00:00".into()),
        })
    );
    assert_eq!(
        fake.calls()[0],
        ["inspect", "bt-0123abcd", "--format", "json"]
    );
    assert_eq!(p.run_state(&name()).await.unwrap(), None);
    assert!(matches!(
        p.run_state(&name()).await,
        Err(SandboxError::Protocol { .. })
    ));
}

// ---- Image pulls (spec § 4.2) ----

fn image() -> ImageRef {
    format!("alpine@sha256:{D}").parse().unwrap()
}

fn ok_out() -> ExecOutput {
    ExecOutput {
        code: Some(0),
        stdout: Vec::new(),
        stderr: Vec::new(),
    }
}

fn failed(msg: &str) -> ExecOutput {
    ExecOutput {
        code: Some(1),
        stdout: Vec::new(),
        stderr: msg.as_bytes().to_vec(),
    }
}

/// `msb df --format json`, cut down to what the provider reads.
fn df_json(cache: &Path) -> String {
    serde_json::json!({"images": {"items": [
        {"name": "layers", "path": cache.join("layers")},
        {"name": "tmp", "path": cache.join("tmp")},
    ]}})
    .to_string()
}

/// A fake for one pull of an image not yet cached, with its cache in a
/// temporary directory that already holds one file of an earlier image.
fn pulling() -> (Fake, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("layers")).unwrap();
    std::fs::write(dir.path().join("layers/earlier.erofs"), [7u8; 5000]).unwrap();
    let fake = Fake::default()
        .answer(1, "", "error: image not found: alpine")
        .answer(0, &df_json(dir.path()), "");
    (fake, dir)
}

/// The files under `dir`, relative, sorted.
fn files(dir: &Path) -> Vec<String> {
    let mut out: Vec<String> = snapshot(dir)
        .unwrap()
        .entries
        .iter()
        .filter(|p| p.is_file())
        .map(|p| {
            p.strip_prefix(dir)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();
    out.sort();
    out
}

/// What msb's client does with the proxy variables: opens a tunnel through
/// the proxy, sends `send`, and reads what comes back until it ends (or,
/// for `ping`, the echo).
async fn through_proxy(env: &[(String, String)], target: &str, send: &[u8]) -> (u16, usize) {
    use base64::Engine;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let url = &env.iter().find(|(k, _)| k == "HTTPS_PROXY").unwrap().1;
    let (cred, addr) = url
        .strip_prefix("http://")
        .unwrap()
        .rsplit_once('@')
        .unwrap();
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let head = format!(
        "CONNECT {target} HTTP/1.1\r\nProxy-Authorization: Basic {}\r\n\r\n",
        base64::engine::general_purpose::STANDARD.encode(cred)
    );
    s.write_all(head.as_bytes()).await.unwrap();
    let mut got = Vec::new();
    let mut b = [0u8; 1];
    while !got.ends_with(b"\r\n\r\n") && s.read(&mut b).await.unwrap_or(0) == 1 {
        got.push(b[0]);
    }
    let code: u16 = String::from_utf8_lossy(&got)
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    if code != 200 {
        return (code, 0);
    }
    s.write_all(send).await.unwrap();
    if send == b"ping" {
        let mut back = [0u8; 4];
        s.read_exact(&mut back).await.unwrap();
        return (code, 4);
    }
    let mut total = 0;
    let mut buf = vec![0u8; 65536];
    while let Ok(k) = s.read(&mut buf).await {
        if k == 0 {
            break;
        }
        total += k;
    }
    (code, total)
}

async fn public_net() -> std::sync::Arc<crate::pull::tests::TestNet> {
    crate::pull::tests::net(&[("registry.test", &["8.8.8.8"])], 64 << 20).await
}

fn limit(mib: u64) -> PullLimit {
    PullLimit::new(mib, 8192).unwrap()
}

#[test]
fn pull_args_are_by_digest_over_https() {
    let a = pull_args(&image());
    assert_eq!(a, ["pull", &format!("alpine@sha256:{D}"), "--quiet"]);
    assert!(!a.iter().any(|x| x == "--insecure" || x == "--force"));
}

#[tokio::test]
async fn a_cached_image_needs_no_request() {
    let fake = Fake::default().answer(0, "{}", "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    let r = p.pull(&image(), limit(64)).await.unwrap();
    assert_eq!(r.downloaded, 0);
    assert_eq!(fake.calls().len(), 1, "only the inspect");
    assert_eq!(fake.calls()[0][..2], ["image", "inspect"]);
}

#[tokio::test]
async fn a_pull_runs_msb_through_the_policy_proxy() {
    let (fake, dir) = pulling();
    let layers = dir.path().join("layers");
    let fake = fake.on_pull(move |env| async move {
        assert_eq!(
            through_proxy(&env, "registry.test:443", b"ping").await.0,
            200
        );
        std::fs::write(layers.join("new.erofs"), [1u8; 9000]).unwrap();
        ok_out()
    });
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict)
        .with_net(public_net().await);
    let r = p.pull(&image(), limit(64)).await.unwrap();
    assert_eq!(r.downloaded, 4);
    assert!(r.cache_growth >= 9000, "{r:?}");
    assert_eq!(fake.calls()[2], pull_args(&image()));
    let env = fake.envs.lock().unwrap()[0].clone();
    for k in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        let v = &env.iter().find(|(n, _)| n == k).unwrap().1;
        assert!(v.starts_with("http://batonly:"), "{k}={v}");
        assert!(v.contains("@127.0.0.1:"), "{k}={v}");
    }
    assert_eq!(
        files(dir.path()),
        ["layers/earlier.erofs", "layers/new.erofs"]
    );
}

#[tokio::test]
async fn a_success_that_skipped_the_proxy_fails_and_is_cleaned_up() {
    let (fake, dir) = pulling();
    let layers = dir.path().join("layers");
    let fake = fake
        .on_pull(move |_env| async move {
            std::fs::write(layers.join("new.erofs"), [1u8; 9000]).unwrap();
            ok_out()
        })
        .answer(0, "", "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    let r = p.pull(&image(), limit(64)).await;
    assert!(
        matches!(&r, Err(SandboxError::Protocol { op: "pull", .. })),
        "{r:?}"
    );
    assert_eq!(fake.calls()[3][..2], ["image", "remove"]);
    assert_eq!(files(dir.path()), ["layers/earlier.erofs"]);
}

#[tokio::test]
async fn a_success_without_cache_growth_fails() {
    // msb wrote somewhere other than the cache it reported.
    let (fake, _dir) = pulling();
    let fake = fake.on_pull(|env| async move {
        assert_eq!(
            through_proxy(&env, "registry.test:443", b"ping").await.0,
            200
        );
        ok_out()
    });
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict)
        .with_net(public_net().await);
    let r = p.pull(&image(), limit(64)).await;
    assert!(
        matches!(&r, Err(SandboxError::Protocol { detail, .. }) if detail.contains("grew by 0")),
        "{r:?}"
    );
    assert_eq!(fake.calls().len(), 3, "nothing written, so no image remove");
}

#[tokio::test]
async fn a_failed_pull_leaves_no_partial_download() {
    let (fake, dir) = pulling();
    let cache = dir.path().to_path_buf();
    let fake = fake
        .on_pull(move |_env| async move {
            std::fs::create_dir_all(cache.join("tmp")).unwrap();
            std::fs::write(cache.join("tmp/sha256_ab.part"), vec![1u8; 70_000]).unwrap();
            std::fs::write(cache.join("tmp/sha256_ab.download.lock"), b"").unwrap();
            failed("error: registry error: 404")
        })
        .answer(1, "", "error: image not found");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    let r = p.pull(&image(), limit(64)).await;
    assert!(
        matches!(&r, Err(SandboxError::Backend { op: "pull", detail }) if detail.contains("404")),
        "{r:?}"
    );
    assert_eq!(fake.calls()[3][..2], ["image", "remove"]);
    assert_eq!(
        files(dir.path()),
        ["layers/earlier.erofs"],
        "only what was there before"
    );
    assert!(!dir.path().join("tmp").exists(), "new directories go too");
}

#[tokio::test]
async fn a_registry_on_a_private_address_fails_the_pull_as_policy() {
    let net = crate::pull::tests::net(&[("registry.test", &["10.1.2.3"])], 0).await;
    let (fake, dir) = pulling();
    let fake = fake
        .on_pull(|env| async move {
            let (code, _) = through_proxy(&env, "registry.test:443", b"x").await;
            assert_eq!(code, 403);
            failed("error: registry error: error sending request")
        })
        .answer(1, "", "error: image not found");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict).with_net(net);
    let r = p.pull(&image(), limit(64)).await;
    assert!(
        matches!(&r, Err(SandboxError::Policy(m)) if m.contains("10.1.2.3") && m.contains("private")),
        "{r:?}"
    );
    assert_eq!(files(dir.path()), ["layers/earlier.erofs"]);
}

#[tokio::test]
async fn a_download_past_the_limit_stops_msb_and_cleans_up() {
    let (fake, dir) = pulling();
    let part = dir.path().join("layers/sha256_cd.part");
    let fake = fake
        .on_pull(move |env| async move {
            std::fs::write(&part, vec![1u8; 50_000]).unwrap();
            let (code, got) = through_proxy(&env, "registry.test:443", b"big\n").await;
            assert_eq!(code, 200);
            assert!(got < 8 << 20, "cut near the budget: {got}");
            // msb would retry or hang; the provider must not wait for it.
            std::future::pending::<()>().await;
            unreachable!()
        })
        .answer(0, "", "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict)
        .with_net(public_net().await);
    let r = tokio::time::timeout(HANG_BACKSTOP, p.pull(&image(), limit(2)))
        .await
        .expect("stopped without waiting for msb");
    assert!(
        matches!(&r, Err(SandboxError::Policy(m)) if m.contains("download")),
        "{r:?}"
    );
    let calls = fake.calls();
    assert_eq!(calls[3][..2], ["image", "remove"]);
    assert_eq!(calls[3][2], format!("alpine@sha256:{D}"));
    assert_eq!(files(dir.path()), ["layers/earlier.erofs"]);
}

/// Only a backstop so a regression that waits for msb fails instead of
/// hanging the suite: the tests assert on state, not on this being short. A
/// regression fails within 90 s, and a loaded runner still has 90 s for the
/// state-driven path (a few hundred ms of work).
const HANG_BACKSTOP: Duration = Duration::from_secs(90);

#[tokio::test]
async fn cache_growth_past_the_limit_stops_the_pull() {
    // A small download that expands on disk: the cache is watched too.
    let (fake, dir) = pulling();
    let layers = dir.path().join("layers");
    let (grown, grown_rx) = tokio::sync::oneshot::channel::<()>();
    let (running, still_running) = tokio::sync::oneshot::channel::<()>();
    let fake = fake
        .on_pull(move |_env| async move {
            // 1 MiB limit: the disk budget is 1.25 MiB + 64 MiB. Written slowly,
            // in chunks, to a file outside the watched cache and closed, then
            // renamed in as the last step so it appears all at once: the
            // watcher can never see (or stop on) a half-written file, and no
            // writer still holds it when the cleanup removes it. `grown` is
            // sent from the blocking task right after the rename, so the stop
            // can't drop the hook before it.
            let outside = tempfile::tempdir().unwrap();
            let staging = outside.path().join("bomb");
            tokio::task::spawn_blocking(move || {
                use std::io::Write;
                let _outside = outside; // lives until the rename is done
                let mut f = std::fs::File::create(&staging).unwrap();
                for _ in 0..80 {
                    f.write_all(&vec![1u8; 1 << 20]).unwrap();
                    std::thread::sleep(Duration::from_millis(5));
                }
                f.sync_all().unwrap();
                drop(f);
                std::fs::rename(&staging, layers.join("bomb")).unwrap();
                let _ = grown.send(());
            })
            .await
            .unwrap();
            // msb never exits by itself; the provider must not wait for it.
            // Dropping `running` (when this future is dropped by the stop)
            // shows it was still pending when the pull returned.
            let _running = running;
            std::future::pending::<()>().await;
            unreachable!()
        })
        .answer(0, "", "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    let r = tokio::time::timeout(HANG_BACKSTOP, p.pull(&image(), limit(1)))
        .await
        .expect("stopped without waiting for msb");
    assert!(grown_rx.await.is_ok(), "the cache never grew");
    assert!(
        still_running.await.is_err(),
        "msb's future must be dropped by the stop, never completed"
    );
    assert!(
        matches!(&r, Err(SandboxError::Policy(m)) if m.contains("cache")),
        "{r:?}"
    );
    assert_eq!(fake.calls()[3][..2], ["image", "remove"]);
    assert_eq!(files(dir.path()), ["layers/earlier.erofs"]);
}

#[tokio::test]
async fn cache_growth_is_checked_after_a_quick_pull_too() {
    let (fake, dir) = pulling();
    let layers = dir.path().join("layers");
    let fake = fake
        .on_pull(move |env| async move {
            assert_eq!(
                through_proxy(&env, "registry.test:443", b"ping").await.0,
                200
            );
            std::fs::write(layers.join("bomb"), vec![1u8; 80 << 20]).unwrap();
            ok_out()
        })
        .answer(0, "", "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict)
        .with_net(public_net().await);
    let r = p.pull(&image(), limit(1)).await;
    assert!(matches!(&r, Err(SandboxError::Policy(_))), "{r:?}");
    assert_eq!(fake.calls()[3][..2], ["image", "remove"]);
    assert_eq!(files(dir.path()), ["layers/earlier.erofs"]);
}

#[cfg(unix)]
#[tokio::test]
async fn a_cache_that_cant_be_measured_stops_the_pull() {
    use std::os::unix::fs::PermissionsExt;
    let (fake, dir) = pulling();
    let layers = dir.path().join("layers");
    let fake = fake
        .on_pull(move |_env| async move {
            std::fs::set_permissions(&layers, std::fs::Permissions::from_mode(0o000)).unwrap();
            std::future::pending::<()>().await;
            unreachable!()
        })
        .answer(0, "", "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    let r = tokio::time::timeout(Duration::from_secs(20), p.pull(&image(), limit(64)))
        .await
        .expect("stopped");
    std::fs::set_permissions(
        dir.path().join("layers"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    assert!(matches!(&r, Err(SandboxError::Io(_))), "{r:?}");
}

#[tokio::test]
async fn an_unclear_cache_location_fails_before_any_request() {
    for items in [
        serde_json::json!([]),
        serde_json::json!([{"name": "layers", "path": "/a/cache/layers"}]),
        serde_json::json!([
            {"name": "layers", "path": "/a/cache/layers"},
            {"name": "tmp", "path": "/b/cache/tmp"},
        ]),
        serde_json::json!([
            {"name": "layers", "path": "cache/layers"},
            {"name": "tmp", "path": "cache/tmp"},
        ]),
    ] {
        let df = serde_json::json!({"images": {"items": items}}).to_string();
        let fake = Fake::default()
            .answer(1, "", "not found")
            .answer(0, &df, "");
        let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
        let r = p.pull(&image(), limit(64)).await;
        assert!(
            matches!(&r, Err(SandboxError::Protocol { op: "df", .. })),
            "{items}: {r:?}"
        );
        assert_eq!(fake.calls().len(), 2, "no pull: {items}");
    }
}

#[tokio::test]
async fn pulls_run_one_at_a_time() {
    let dir = tempfile::tempdir().unwrap();
    let df = df_json(dir.path());
    let spans: std::sync::Arc<Mutex<Vec<(tokio::time::Instant, tokio::time::Instant)>>> =
        std::sync::Arc::default();
    let mut fake = Fake::default();
    for i in 0..2 {
        let spans = spans.clone();
        let file = dir.path().join(format!("layers/{i}"));
        fake = fake
            .answer(1, "", "not found")
            .answer(0, &df, "")
            .on_pull(move |env| async move {
                let start = tokio::time::Instant::now();
                assert_eq!(
                    through_proxy(&env, "registry.test:443", b"ping").await.0,
                    200
                );
                std::fs::create_dir_all(file.parent().unwrap()).unwrap();
                std::fs::write(&file, [1u8; 9000]).unwrap();
                tokio::time::sleep(Duration::from_millis(200)).await;
                spans
                    .lock()
                    .unwrap()
                    .push((start, tokio::time::Instant::now()));
                ok_out()
            });
    }
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict)
        .with_net(public_net().await);
    let img = image();
    let (a, b) = tokio::join!(p.pull(&img, limit(64)), p.pull(&img, limit(64)));
    a.unwrap();
    b.unwrap();
    let s = spans.lock().unwrap();
    assert!(s[0].1 <= s[1].0, "the second started after the first ended");
}

#[tokio::test]
async fn a_runner_without_pull_support_refuses() {
    struct NoPull(PathBuf);
    #[async_trait]
    impl MsbRunner for NoPull {
        async fn run(
            &self,
            _op: &'static str,
            args: &[String],
            _t: Duration,
        ) -> Result<ExecOutput, SandboxError> {
            Ok(match args[0].as_str() {
                "df" => ExecOutput {
                    code: Some(0),
                    stdout: df_json(&self.0).into_bytes(),
                    stderr: Vec::new(),
                },
                _ => failed("not found"),
            })
        }
        async fn run_to(
            &self,
            _op: &'static str,
            _args: &[String],
            _t: Duration,
            _sink: &mut (dyn tokio::io::AsyncWrite + Unpin + Send),
            _cap: u64,
        ) -> Result<StreamOutcome, SandboxError> {
            panic!("not used")
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let p =
        MsbProvider::with_runner_unchecked(NoPull(dir.path().to_path_buf()), EgressProfile::Strict)
            .with_net(public_net().await);
    let r = p.pull(&image(), limit(64)).await;
    assert!(matches!(r, Err(SandboxError::Unavailable(_))), "{r:?}");
}

#[cfg(unix)]
#[tokio::test]
async fn the_real_runner_passes_only_the_policy_proxy_and_reaps_on_stop() {
    // A stand-in msb that prints its environment.
    use std::os::unix::fs::PermissionsExt;
    // Short: MSB_HOME must fit the socket-path budget.
    let dir = tempfile::Builder::new()
        .prefix("bt-")
        .tempdir_in("/tmp")
        .unwrap();
    let fake_msb = dir.path().join("msb");
    std::fs::write(
        &fake_msb,
        "#!/bin/sh\nif [ \"$1\" = wait ]; then echo $$ > \"$2\"; exec sleep 30; fi\nenv\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake_msb, std::fs::Permissions::from_mode(0o700)).unwrap();
    runnable(&fake_msb);
    let home = dir.path().join("h");
    let runner = MsbCommand::new(fake_msb, MsbHome::at(&home).unwrap());
    let env = vec![(
        "HTTPS_PROXY".to_owned(),
        "http://x:y@127.0.0.1:1".to_owned(),
    )];
    let out = runner
        .run_env(
            "pull",
            &[],
            &env,
            Duration::from_secs(10),
            Box::pin(std::future::pending()),
            tokio::sync::oneshot::channel().0,
        )
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let proxies: Vec<&str> = text
        .lines()
        .filter(|l| crate::pull::is_proxy_var(l.split('=').next().unwrap_or("")))
        .collect();
    assert_eq!(proxies, ["HTTPS_PROXY=http://x:y@127.0.0.1:1"]);
    assert!(text.contains(&format!("MSB_HOME={}", home.display())));

    // Stopped: the process is gone when run_env returns.
    let pid_file = dir.path().join("pid");
    let args = ["wait".to_owned(), pid_file.to_string_lossy().into_owned()];
    let pf = pid_file.clone();
    let stop = Box::pin(async move {
        while !pf.exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    let (token, exited) = tokio::sync::oneshot::channel::<()>();
    let r = runner
        .run_env("pull", &args, &env, Duration::from_secs(20), stop, token)
        .await
        .unwrap();
    assert!(r.is_none());
    assert!(exited.await.is_err(), "the exit token is dropped");
    let pid = std::fs::read_to_string(&pid_file).unwrap();
    let alive = std::process::Command::new("kill")
        .args(["-0", pid.trim()])
        .status()
        .unwrap()
        .success();
    assert!(!alive, "killed and reaped");

    // Dropped mid-run: killed and reaped in the background, then the exit
    // token goes.
    std::fs::remove_file(&pid_file).unwrap();
    let (token, exited) = tokio::sync::oneshot::channel::<()>();
    let run = runner.run_env(
        "pull",
        &args,
        &env,
        Duration::from_secs(20),
        Box::pin(std::future::pending()),
        token,
    );
    let pf = pid_file.clone();
    let wait_pid = async move {
        while !pf.exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::select! {
        _ = run => panic!("runs until dropped"),
        () = wait_pid => {}
    }
    let r = tokio::time::timeout(Duration::from_secs(5), exited).await;
    assert!(matches!(r, Ok(Err(_))), "token dropped after the kill");
    let pid = std::fs::read_to_string(&pid_file).unwrap();
    let alive = std::process::Command::new("kill")
        .args(["-0", pid.trim()])
        .status()
        .unwrap()
        .success();
    assert!(!alive, "killed and reaped after the drop");
}

#[tokio::test]
async fn a_dropped_pull_still_cleans_up() {
    let (fake, dir) = pulling();
    let cache = dir.path().to_path_buf();
    let fake = fake
        .on_pull(move |_env| async move {
            std::fs::create_dir_all(cache.join("tmp")).unwrap();
            std::fs::write(cache.join("tmp/sha256_ef.part"), vec![1u8; 70_000]).unwrap();
            std::fs::write(cache.join("tmp/sha256_ef.download.lock"), b"").unwrap();
            std::future::pending::<()>().await;
            unreachable!()
        })
        // The next pull first removes the image the dropped one may have
        // registered, then finds the image cached.
        .answer(0, "", "")
        .answer(0, "{}", "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    // The caller gives up mid-pull: the future is dropped.
    let r = tokio::time::timeout(Duration::from_millis(500), p.pull(&image(), limit(64))).await;
    assert!(r.is_err(), "still running when dropped");
    let mut cleaned = false;
    for _ in 0..100 {
        if files(dir.path()) == ["layers/earlier.erofs"] {
            cleaned = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(cleaned, "left: {:?}", files(dir.path()));
    p.pull(&image(), limit(64)).await.unwrap();
    let calls = fake.calls();
    assert_eq!(calls[3][..2], ["image", "remove"], "{calls:?}");
    assert_eq!(calls[4][..2], ["image", "inspect"], "{calls:?}");
}

#[tokio::test]
async fn create_waits_for_a_pull_only_so_long() {
    let (fake, _dir) = pulling();
    let fake = fake.on_pull(|_env| async {
        std::future::pending::<()>().await;
        unreachable!()
    });
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict)
        .with_busy_wait(Duration::from_millis(300))
        .with_egress_proxy(test_proxy().await);
    let img = image();
    let pull = p.pull(&img, limit(64));
    let create = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        p.create(&spec()).await
    };
    let r = tokio::select! {
        r = create => r,
        _ = pull => panic!("the pull never ends"),
    };
    assert!(
        matches!(&r, Err(SandboxError::Busy(m)) if m.starts_with("create:")),
        "{r:?}"
    );
}

#[tokio::test]
async fn a_success_that_wrote_nothing_keeps_an_image_that_was_there() {
    // msb found everything already cached (deduplicated): the pull is still
    // an error (nothing came through the policy), but the image isn't
    // removed, and nothing is deleted.
    let (fake, dir) = pulling();
    let fake = fake.on_pull(|_env| async { ok_out() });
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict);
    let r = p.pull(&image(), limit(64)).await;
    assert!(matches!(&r, Err(SandboxError::Protocol { .. })), "{r:?}");
    assert_eq!(fake.calls().len(), 3, "no image remove: {:?}", fake.calls());
    assert_eq!(files(dir.path()), ["layers/earlier.erofs"]);
}

#[test]
fn the_home_lock_is_the_same_for_every_spelling_of_the_path() {
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("h");
    std::fs::create_dir(&plain).unwrap();
    let dotted = dir.path().join(".").join("h");
    assert!(std::sync::Arc::ptr_eq(
        &home_lock(&plain),
        &home_lock(&dotted)
    ));
    #[cfg(unix)]
    {
        let link = dir.path().join("l");
        std::os::unix::fs::symlink(&plain, &link).unwrap();
        assert!(std::sync::Arc::ptr_eq(
            &home_lock(&plain),
            &home_lock(&link)
        ));
    }
}

fn inspect_json(rules: usize, proxy: Option<(&str, &str)>) -> String {
    let rules: Vec<serde_json::Value> = (0..rules).map(|_| serde_json::json!({})).collect();
    let mut net = serde_json::json!({"policy": {"rules": rules}});
    if let Some((addr, user)) = proxy {
        net["outbound_proxy"] = serde_json::json!({
            "address": addr,
            "credentials": {"username": user, "password": {"kind": "env", "var": EGRESS_TOKEN_ENV}},
        });
    }
    serde_json::json!({
        "name": "bt-0123abcd",
        "status": "Running",
        "updated_at": "t",
        "config": {"network": net},
    })
    .to_string()
}

#[tokio::test]
async fn a_sandbox_whose_proxy_isnt_the_running_one_is_stopped_and_refused() {
    let proxy = test_proxy().await;
    proxy.register("bt-0123abcd", "a".repeat(48));
    let fake = Fake::default()
        .answer(0, &running(), "")
        .answer(
            0,
            &inspect_json(1, Some(("127.0.0.1:1", "bt-0123abcd"))),
            "",
        )
        .answer(0, "", "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict)
        .with_egress_proxy(proxy)
        .with_checks(None);
    let req = ExecRequest {
        argv: vec!["true".into()],
        user: None,
        timeout: Duration::from_secs(5),
    };
    match p.exec(&name(), &req).await {
        Err(SandboxError::Policy(m)) => {
            assert!(m.contains("127.0.0.1:1") && m.contains("stopped"), "{m}");
        }
        other => panic!("{other:?}"),
    }
    let calls = fake.calls();
    assert_eq!(calls[2][0], "stop", "{calls:?}");
    assert_eq!(calls.len(), 3, "the command never ran");
}

#[tokio::test]
async fn egress_checks_cover_credential_missing_proxy_and_no_egress() {
    let proxy = test_proxy().await;
    let ours = proxy.address();
    for (json, ok) in [
        // Ours, but no credential registered.
        (inspect_json(1, Some((&ours, "bt-0123abcd"))), false),
        // Another sandbox's user name.
        (inspect_json(1, Some((&ours, "bt-other"))), false),
        // Egress without any proxy.
        (inspect_json(1, None), false),
        // No egress at all: nothing to check.
        (inspect_json(0, None), true),
    ] {
        let mut fake = Fake::default().answer(0, &json, "");
        if !ok {
            fake = fake.answer(0, "", "");
        }
        let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict)
            .with_egress_proxy(proxy.clone())
            .with_checks(None);
        let r = p.verify_egress(&name()).await;
        assert_eq!(r.is_ok(), ok, "{json}: {r:?}");
        if !ok {
            assert_eq!(fake.calls()[1][0], "stop");
        }
    }
    // Registered and matching: passes once, then without asking msb again.
    proxy.register("bt-0123abcd", "a".repeat(48));
    let fake = Fake::default().answer(0, &inspect_json(1, Some((&ours, "bt-0123abcd"))), "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict)
        .with_egress_proxy(proxy)
        .with_checks(None);
    p.verify_egress(&name()).await.unwrap();
    p.verify_egress(&name()).await.unwrap();
    assert_eq!(fake.calls().len(), 1, "checked once");
}

#[tokio::test]
async fn a_provider_without_a_proxy_refuses_but_doesnt_stop_a_sandbox_with_egress() {
    let fake = Fake::default().answer(
        0,
        &inspect_json(1, Some(("127.0.0.1:1", "bt-0123abcd"))),
        "",
    );
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict).with_checks(None);
    assert!(matches!(
        p.verify_egress(&name()).await,
        Err(SandboxError::Policy(_))
    ));
    assert_eq!(fake.calls().len(), 1, "not stopped");
}

#[tokio::test]
async fn create_with_egress_gives_the_sandbox_its_own_credential() {
    let dir = tempfile::tempdir().unwrap();
    let proxy = test_proxy().await;
    let fake = Fake::default()
        .answer(0, "msb 0.7.14\n", "")
        .answer(0, "", "")
        .answer(0, &running(), "")
        .answer(
            0,
            &inspect_json(1, Some((&proxy.address(), "bt-0123abcd"))),
            "",
        )
        .answer(0, "", "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict)
        .with_egress_proxy(proxy.clone())
        .with_checks(Some(dir.path().to_path_buf()));
    p.create(&spec()).await.unwrap();
    let calls = fake.calls();
    assert_eq!(calls[0], ["--version"], "version checked again");
    assert_eq!(calls[1][0], "create");
    assert_eq!(
        arg_after(&calls[1], "--http-connect-username"),
        ["bt-0123abcd"]
    );
    assert_eq!(
        arg_after(&calls[1], "--http-connect-password-env"),
        [EGRESS_TOKEN_ENV]
    );
    let env = fake.envs.lock().unwrap().clone();
    let token = std::fs::read_to_string(dir.path().join("bt-0123abcd")).unwrap();
    assert_eq!(token.len(), 48);
    assert_eq!(env, [vec![(EGRESS_TOKEN_ENV.to_owned(), token.clone())]]);
    assert!(
        !calls[1].iter().any(|a| a.contains(&token)),
        "the credential never appears in the arguments"
    );
    assert!(proxy.is_registered("bt-0123abcd"));
    // Destroying forgets it.
    let fake = Fake::default().answer(0, &running(), "").answer(0, "", "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict)
        .with_egress_proxy(proxy.clone())
        .with_checks(Some(dir.path().to_path_buf()));
    p.destroy(&name()).await.unwrap();
    assert!(!proxy.is_registered("bt-0123abcd"));
    assert!(!dir.path().join("bt-0123abcd").exists());
}

#[tokio::test]
async fn the_relaxed_profile_gets_no_egress_yet() {
    let fake = Fake::default();
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Relaxed)
        .with_egress_proxy(test_proxy().await);
    match p.create(&spec()).await {
        Err(SandboxError::Unavailable(m)) => assert!(m.contains("relaxed"), "{m}"),
        other => panic!("{other:?}"),
    }
    assert!(fake.calls().is_empty(), "nothing reaches msb");
}

#[tokio::test]
async fn ready_checks_the_version_again() {
    let fake = Fake::default().answer(0, "msb 0.7.16\n", "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict).with_checks(None);
    assert!(matches!(
        p.ready(&name()).await,
        Err(SandboxError::Unavailable(_))
    ));
}

#[tokio::test]
async fn a_failed_stop_falls_back_to_removing_and_says_so_if_that_fails_too() {
    let mismatch = inspect_json(1, Some(("127.0.0.1:1", "bt-0123abcd")));
    // stop fails, remove works.
    let fake = Fake::default()
        .answer(0, &mismatch, "")
        .answer(1, "", "Error: stop failed")
        .answer(0, &running(), "")
        .answer(0, "", "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict)
        .with_egress_proxy(test_proxy().await)
        .with_checks(None);
    match p.verify_egress(&name()).await {
        Err(SandboxError::Policy(m)) => assert!(m.contains("removed"), "{m}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(fake.calls().last().unwrap()[0], "remove");
    // Both fail: the message says it may still run.
    let fake = Fake::default()
        .answer(0, &mismatch, "")
        .answer(1, "", "Error: stop failed")
        .answer(0, &running(), "")
        .answer(1, "", "Error: remove failed");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict)
        .with_egress_proxy(test_proxy().await)
        .with_checks(None);
    match p.verify_egress(&name()).await {
        Err(SandboxError::Policy(m)) => assert!(m.contains("may still be running"), "{m}"),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn an_unreadable_network_policy_is_refused() {
    let json = serde_json::json!({
        "name": "bt-0123abcd",
        "config": {"network": {}},
    })
    .to_string();
    let fake = Fake::default().answer(0, &json, "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Strict)
        .with_egress_proxy(test_proxy().await)
        .with_checks(None);
    assert!(matches!(
        p.verify_egress(&name()).await,
        Err(SandboxError::Protocol { .. })
    ));
}

#[test]
fn only_a_labelled_inspect_document_counts() {
    use serde_json::json;
    assert!(json_has_label(
        &json!({"labels": ["batonly.instance=bbbb"]}),
        "bbbb"
    ));
    assert!(json_has_label(
        &json!({"config": {"labels": {"batonly.instance": "bbbb"}}}),
        "bbbb"
    ));
    assert!(!json_has_label(
        &json!({"labels": ["batonly.instance=aaaa"]}),
        "bbbb"
    ));
    assert!(!json_has_label(
        &json!({"labels": ["batonly.instance=bbbbb"]}),
        "bbbb"
    ));
    assert!(!json_has_label(&json!({"name": "bt-0123abcd"}), "bbbb"));
    // Only the labels field counts, not the string anywhere else.
    assert!(!json_has_label(
        &json!({"name": "batonly.instance=bbbb"}),
        "bbbb"
    ));
    assert!(!json_has_label(
        &json!({"env": ["batonly.instance=bbbb"]}),
        "bbbb"
    ));
    assert!(!json_has_label(
        &json!({"labels": "batonly.instance=bbbb"}),
        "bbbb"
    ));
}

#[tokio::test]
async fn start_for_refuses_default_and_bad_ids() {
    let home = short_home();
    for bad in ["default", "A", "", "a/b", &"a".repeat(33)] {
        let r = MsbProvider::start_for(PathBuf::from("/nonexistent/msb"), home.clone(), Some(bad))
            .await;
        assert!(matches!(r, Err(SandboxError::Invalid(_))), "{bad}");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn forget_instance_leaves_a_sandbox_without_the_label_and_a_changed_registration() {
    let dir = tempfile::Builder::new()
        .prefix("bt-")
        .tempdir_in("/tmp")
        .unwrap();
    let (msb, log) = fake_msb(dir.path());
    std::fs::write(dir.path().join("nolabel"), "").unwrap();
    let home = MsbHome::at(dir.path().join("h")).unwrap();
    let p = MsbProvider::with_runner_unchecked(
        MsbCommand::new(msb, MsbHome::at(dir.path().join("h")).unwrap()),
        EgressProfile::Strict,
    );
    drop(register_instance(&home, "bbbb", Path::new("/data/b")).unwrap());
    // Registered for another data directory now: nothing is touched.
    assert!(matches!(
        p.forget_instance("bbbb", Path::new("/data/other")).await,
        Err(SandboxError::Busy(_))
    ));
    assert!(!log.exists());
    // The status filter named a sandbox that inspect does not show labelled.
    let r = forget_retry(&p, "bbbb", "/data/b").await;
    assert!(
        matches!(r, Err(SandboxError::Incomplete { left: 1, .. })),
        "{r:?}"
    );
    let calls = std::fs::read_to_string(&log).unwrap();
    assert!(
        calls.contains("inspect") && !calls.contains("remove"),
        "{calls}"
    );
    assert!(
        home.path().join("instances/bbbb").exists(),
        "kept for a retry"
    );
    // Inspect failing outright is the same.
    std::fs::remove_file(dir.path().join("nolabel")).unwrap();
    std::fs::write(dir.path().join("inspectfail"), "").unwrap();
    let r = forget_retry(&p, "bbbb", "/data/b").await;
    assert!(
        matches!(r, Err(SandboxError::Incomplete { left: 1, .. })),
        "{r:?}"
    );
    assert!(home.path().join("instances/bbbb").exists());
}

/// Dropping an instance's keys takes its instance lock: an instance that
/// runs is Busy and keeps its keys; one that doesn't loses them (N5).
#[cfg(unix)]
#[test]
fn idle_instance_keys_are_dropped_only_under_the_instance_lock() {
    let home = short_home();
    let running = register_instance(&home, "aaaa", Path::new("/data/a")).unwrap();
    crate::ssh::write_authorized_keys_for(&home, "aaaa", &[key_for("attempt-a")]).unwrap();
    assert!(matches!(
        forget_idle_instance_keys(&home, "aaaa"),
        Err(SandboxError::Busy(_))
    ));
    let part = home.path().join("ssh").join("keys.d").join("aaaa");
    assert!(part.exists(), "a running instance keeps its keys");
    drop(running);
    // A parallel test's fork may hold a copy of the released lock for a
    // moment.
    let mut done = false;
    for _ in 0..40 {
        if forget_idle_instance_keys(&home, "aaaa").is_ok() {
            done = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(done && !part.exists());
    assert!(matches!(
        forget_idle_instance_keys(&home, "not valid"),
        Err(SandboxError::Invalid(_))
    ));
}

#[cfg(windows)]
#[test]
fn msb_home_on_windows_is_a_real_directory_of_any_length() {
    let base = tempfile::tempdir().unwrap();
    // No socket-path budget on Windows.
    let long = base.path().join("a".repeat(60)).join("msb");
    std::fs::create_dir(long.parent().unwrap()).unwrap();
    let home = MsbHome::at(&long).unwrap();
    assert!(home.path().is_dir());
    assert!(MsbHome::at(r"relative\msb").is_err());
    let file = base.path().join("f");
    std::fs::write(&file, b"x").unwrap();
    assert!(MsbHome::at(&file).is_err(), "a file");
    // A junction needs no privilege to create, unlike a symbolic link.
    let junction = base.path().join("j");
    let st = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&long)
        .output()
        .unwrap();
    assert!(st.status.success(), "{st:?}");
    assert!(MsbHome::at(&junction).is_err(), "a junction");
}

#[test]
fn host_file_names_are_plain_on_every_host() {
    for (guest, host) in [
        ("/home/batonly/work/in/a.txt", "a.txt"),
        ("/home/batonly/work/in/My_File-2.tar.gz", "My_File-2.tar.gz"),
        ("/home/batonly/work/in/COM10", "COM10"),
        ("/home/batonly/work/in/console", "console"),
        // Windows devices, with or without an extension, in any case.
        ("/home/batonly/work/in/CON", "input"),
        ("/home/batonly/work/in/nul.txt", "input"),
        ("/home/batonly/work/in/Com1", "input"),
        ("/home/batonly/work/in/lpt9.log", "input"),
        // NTFS streams, characters Windows refuses, names it would change.
        ("/home/batonly/work/in/a:b", "input"),
        ("/home/batonly/work/in/a*b?", "input"),
        ("/home/batonly/work/in/a\\b", "input"),
        ("/home/batonly/work/in/x.", "input"),
        ("/home/batonly/work/in/x ", "input"),
        ("/home/batonly/work/in/.env", "input"),
        ("/home/batonly/work/in/résumé.pdf", "input"),
        ("/home/batonly/work/in/ab€c", "input"),
    ] {
        assert_eq!(host_file_name(guest), host, "{guest}");
    }
    let at_cap = "a".repeat(100);
    assert_eq!(host_file_name(&format!("/in/{at_cap}")), at_cap);
    assert_eq!(host_file_name(&format!("/in/{}", "a".repeat(101))), "input");
    assert_eq!(host_file_name("/in/a b.txt"), "input", "a space");
}

#[tokio::test]
async fn write_file_copies_from_an_absolute_host_path() {
    let fake = Fake::default().answer(0, &running(), "").answer(0, "", "");
    let p = MsbProvider::with_runner_unchecked(&fake, EgressProfile::Relaxed);
    p.write_file(&name(), "/home/batonly/work/in/CON", b"x")
        .await
        .unwrap();
    let calls = fake.calls();
    let host = PathBuf::from(&calls[1][2]);
    assert!(host.is_absolute(), "{host:?}");
    assert_eq!(host.file_name().unwrap(), "input");
    assert_eq!(calls[1][3], "bt-0123abcd:/home/batonly/work/in/CON");
}

#[test]
fn access_denied_on_windows_create_says_why() {
    let e = explain_create_error(SandboxError::Backend {
        op: "create",
        detail: "error: io error: Access is denied. (os error 5)".into(),
    });
    let SandboxError::Backend { detail, .. } = e else {
        panic!("{e:?}")
    };
    assert_eq!(detail.contains("job object"), cfg!(windows), "{detail}");
}

#[test]
fn the_host_copy_path_is_absolute_and_exact() {
    assert!(host_copy_arg(Path::new("rel/a:b")).is_err(), "relative");
    let abs = std::env::temp_dir().join("bt-in-x").join("input");
    assert_eq!(host_copy_arg(&abs).unwrap(), abs.to_str().unwrap());
    // A path that is not UTF-8 is refused: a lossy conversion could name
    // another file.
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let bad = Path::new(std::ffi::OsStr::from_bytes(b"/tmp/bt-in-x/\xff"));
        assert!(host_copy_arg(bad).is_err(), "not UTF-8");
    }
}
