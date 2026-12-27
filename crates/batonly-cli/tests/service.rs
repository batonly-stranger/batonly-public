//! `batonly connector service install --no-start` against a temporary
//! `HOME`: it writes the unit and runs no `launchctl` or `systemctl`. The
//! loading and starting paths are unit-tested with a fake runner
//! (`batonly-connector/src/service/tests.rs`); nothing here touches this machine's service manager.
//!
//! Every run here also points the service-manager tools at stubs (`PATH`,
//! and the debug-build-only `BATONLY_TEST_SERVICE_TOOL_DIR`, which replaces
//! the tools' absolute paths): a stub only records that it ran and exits
//! 99, and each test checks that none ran.

use std::path::Path;
use std::process::{Command, Output};

fn batonly(home: &Path, data: &Path, args: &[&str]) -> Output {
    batonly_env(home, data, args, &[])
}

fn batonly_env(home: &Path, data: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    require_debug_build();
    // The Beta Terms were accepted on this computer (C79): `install`,
    // `start` and `restart` refuse without that where nobody can answer.
    batonly_connector::terms::save_in(&home.join(".config").join("batonly"), 1).unwrap();
    let stubs = stubs(home);
    let path = format!("{}:/usr/bin:/bin", stubs.display());
    Command::new(env!("CARGO_BIN_EXE_batonly"))
        .env_clear()
        .env("HOME", home)
        .env("PATH", path)
        .env("BATONLY_TEST_SERVICE_TOOL_DIR", &stubs)
        .envs(env.iter().copied())
        .args(["connector", "--data-dir"])
        .arg(data)
        .args(args)
        .output()
        .unwrap()
}

/// The fake runtime's test opt-in, passed on to the service (#287). Only the
/// macOS and Linux tests use these; on Windows they'd be dead code, which
/// clippy's `-D warnings` denies.
#[cfg(any(target_os = "macos", target_os = "linux"))]
const ALLOW_FAKE: &[(&str, &str)] = &[("BATONLY_ALLOW_FAKE_RUNTIME", "1")];
#[cfg(any(target_os = "macos", target_os = "linux"))]
const INSTALL_FAKE: &[&str] = &[
    "service",
    "install",
    "--no-start",
    "--env",
    "BATONLY_ALLOW_FAKE_RUNTIME",
];

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn unit(home: &Path) -> std::path::PathBuf {
    if cfg!(target_os = "macos") {
        home.join("Library/LaunchAgents/ai.batonly.connector.plist")
    } else {
        home.join(".config/systemd/user/batonly-connector.service")
    }
}

/// The stub folder only takes effect in a debug build (a release build
/// never reads `BATONLY_TEST_SERVICE_TOOL_DIR` and runs the real tools):
/// these tests refuse to run otherwise.
fn require_debug_build() {
    // `black_box`: the build profile decides, not the compiler.
    assert!(
        std::hint::black_box(cfg!(debug_assertions)),
        "the service CLI tests must run in a debug build (`cargo test`, not `--release`): only there do the service-manager tools go to stubs"
    );
}

/// `<home>/.stubs`, holding `launchctl`, `systemctl`, `loginctl` and `id`
/// stubs that append to `<home>/.stubs/ran` and exit 99.
fn stubs(home: &Path) -> std::path::PathBuf {
    let dir = home.join(".stubs");
    if !dir.is_dir() {
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        for name in ["launchctl", "systemctl", "loginctl", "id"] {
            use std::os::unix::fs::PermissionsExt as _;
            let stub = dir.join(name);
            std::fs::write(
                &stub,
                format!(
                    "#!/bin/sh\necho \"$0 $*\" >> '{}'\nexit 99\n",
                    dir.join("ran").display()
                ),
            )
            .unwrap();
            std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
    dir
}

/// Fails if a service-manager stub ran.
#[track_caller]
fn assert_no_tool_ran(home: &Path) {
    let ran = home.join(".stubs").join("ran");
    assert!(
        !ran.exists(),
        "a service-manager tool ran: {}",
        std::fs::read_to_string(&ran).unwrap_or_default()
    );
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn install_no_start_writes_the_unit_once_and_refuses_foreign_ones() {
    require_debug_build();
    let home = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();

    // No connector.toml yet: refused, nothing written.
    let o = batonly(
        home.path(),
        data.path(),
        &["service", "install", "--no-start"],
    );
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("connector init"), "{}", text(&o));
    assert!(!unit(home.path()).exists());

    let o = batonly(home.path(), data.path(), &["init", "--runtime", "fake"]);
    assert!(o.status.success(), "{}", text(&o));

    // The fake runtime without the opt-in for the service: refused, since
    // its connector would exit at every start (#287). Set in the shell but
    // not passed with --env is not enough either.
    for (args, env) in [
        (&["service", "install", "--no-start"][..], &[][..]),
        (&["service", "install", "--no-start"][..], ALLOW_FAKE),
        (INSTALL_FAKE, &[("BATONLY_ALLOW_FAKE_RUNTIME", "0")][..]),
    ] {
        let o = batonly_env(home.path(), data.path(), args, env);
        assert_eq!(o.status.code(), Some(2), "{}", text(&o));
        assert!(
            text(&o).contains("--env BATONLY_ALLOW_FAKE_RUNTIME"),
            "{}",
            text(&o)
        );
        assert!(!unit(home.path()).exists());
    }

    let o = batonly_env(home.path(), data.path(), INSTALL_FAKE, ALLOW_FAKE);
    assert!(o.status.success(), "{}", text(&o));
    let out = text(&o);
    assert!(out.contains("Wrote "), "{out}");
    assert!(out.contains("Not started"), "{out}");
    let written = std::fs::read_to_string(unit(home.path())).unwrap();
    assert!(written.contains("batonly-connector-service v1"));
    assert!(
        written.contains(
            &data
                .path()
                .canonicalize()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        ) || written.contains(&data.path().to_string_lossy().into_owned())
    );
    assert!(
        data.path().join("connector/logs/connector.log").is_file(),
        "log file pre-created"
    );

    // Again: unchanged.
    let o = batonly_env(home.path(), data.path(), INSTALL_FAKE, ALLOW_FAKE);
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("is up to date"), "{}", text(&o));
    assert_eq!(std::fs::read_to_string(unit(home.path())).unwrap(), written);

    // A unit someone else wrote is left alone.
    std::fs::write(unit(home.path()), "mine\n").unwrap();
    let o = batonly_env(home.path(), data.path(), INSTALL_FAKE, ALLOW_FAKE);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("not written by batonly"), "{}", text(&o));
    let o = batonly(home.path(), data.path(), &["service", "uninstall"]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert_eq!(
        std::fs::read_to_string(unit(home.path())).unwrap(),
        "mine\n"
    );

    // A model key variable connector.toml reads must be passed on.
    std::fs::remove_file(unit(home.path())).unwrap();
    std::fs::write(
        data.path().join("connector/connector.toml"),
        "[runtime]\nkind = \"hermes\"\n[runtime.model]\nprovider = \"openrouter\"\nmodel = \"m\"\napi_key_env = \"MY_TEST_KEY\"\n[[agents]]\nid = \"a\"\n",
    )
    .unwrap();
    let o = batonly(
        home.path(),
        data.path(),
        &["service", "install", "--no-start"],
    );
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("--env MY_TEST_KEY"), "{}", text(&o));
    assert!(!unit(home.path()).exists());
    assert_no_tool_ran(home.path());
}

#[cfg(target_os = "macos")]
#[test]
fn the_plist_passes_plutil() {
    require_debug_build();
    let home = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let o = batonly(home.path(), data.path(), &["init", "--runtime", "fake"]);
    assert!(o.status.success(), "{}", text(&o));
    let o = batonly_env(home.path(), data.path(), INSTALL_FAKE, ALLOW_FAKE);
    assert!(o.status.success(), "{}", text(&o));
    let lint = Command::new("/usr/bin/plutil")
        .arg("-lint")
        .arg(unit(home.path()))
        .output()
        .unwrap();
    assert!(lint.status.success(), "{}", text(&lint));
    assert_no_tool_ran(home.path());
}

/// Windows asks its Task Scheduler, from the stub folder here: there is no
/// `schtasks` in it, so this computer's own tasks are never read.
#[cfg(windows)]
#[test]
fn windows_asks_the_task_scheduler_for_the_status() {
    require_debug_build();
    let home = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let o = batonly(home.path(), data.path(), &["service", "status"]);
    assert!(!o.status.success());
    assert!(text(&o).contains("could not run schtasks"), "{}", text(&o));
    assert_no_tool_ran(home.path());
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
#[test]
fn other_platforms_are_told_it_is_not_supported() {
    require_debug_build();
    let home = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let o = batonly(home.path(), data.path(), &["service", "status"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(text(&o).contains("not supported"), "{}", text(&o));
    assert_no_tool_ran(home.path());
}

/// 12Q-B-02: with `[starter] api_key_file` the service needs no `--env` and
/// its unit holds no key (the connector reads the file at start); with only
/// `api_key_env` the install still refuses without `--env NAME`.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn a_starter_key_file_needs_no_env_and_nothing_of_it_is_in_the_unit() {
    const KEY: &str = "sk-or-v1-FAKESERVICEKEY-0123456789-DISTINCTIVE";
    require_debug_build();
    let home = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let o = batonly(home.path(), data.path(), &["init", "--runtime", "fake"]);
    assert!(o.status.success(), "{}", text(&o));
    let cfg = data.path().join("connector/connector.toml");
    let key_file = data.path().join("starter-key");
    let write_cfg = |starter: &str| {
        std::fs::write(
            &cfg,
            format!("[runtime]\nkind = \"hermes\"\n[mode2]\nport = 18791\nmodel = \"openai/gpt-4o-mini\"\n[starter]\n{starter}[[agents]]\nid = \"a\"\n"),
        )
        .unwrap();
    };
    // Variable only: refused, naming the file as the better way.
    write_cfg("api_key_env = \"MY_STARTER_VAR\"\n");
    let o = batonly(
        home.path(),
        data.path(),
        &["service", "install", "--no-start"],
    );
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("--env MY_STARTER_VAR"), "{}", text(&o));
    assert!(text(&o).contains("api_key_file"), "{}", text(&o));
    assert!(!unit(home.path()).exists());
    // A file (the variable also named, not set, not passed): installs.
    std::fs::write(&key_file, format!("{KEY}\n")).unwrap();
    write_cfg(&format!(
        "api_key_file = '{}'\napi_key_env = \"MY_STARTER_VAR\"\n",
        key_file.display()
    ));
    let o = batonly_env(
        home.path(),
        data.path(),
        &["service", "install", "--no-start"],
        &[("MY_STARTER_VAR", KEY)],
    );
    assert!(o.status.success(), "{}", text(&o));
    let written = std::fs::read_to_string(unit(home.path())).unwrap();
    assert!(!written.contains("FAKESERVICEKEY"), "{written}");
    assert!(!written.contains("MY_STARTER_VAR"), "{written}");
    assert!(!text(&o).contains("FAKESERVICEKEY"), "{}", text(&o));
    // 826-10: `--env` for the starter variable with a file source still
    // copies the key into the unit, and says so.
    let o = batonly_env(
        home.path(),
        data.path(),
        &[
            "service",
            "install",
            "--no-start",
            "--env",
            "MY_STARTER_VAR",
        ],
        &[("MY_STARTER_VAR", KEY)],
    );
    assert!(o.status.success(), "{}", text(&o));
    assert!(
        text(&o).contains("leave --env MY_STARTER_VAR out"),
        "{}",
        text(&o)
    );
    assert!(!text(&o).contains("FAKESERVICEKEY"), "{}", text(&o));
    assert_no_tool_ran(home.path());
}

/// `start`, `stop` and `restart` check the unit before any service-manager
/// command: with no unit, or one batonly did not write, they refuse and
/// run nothing (#387).
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn start_stop_restart_refuse_without_our_unit() {
    require_debug_build();
    let home = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    for verb in ["start", "stop", "restart"] {
        let o = batonly(home.path(), data.path(), &["service", verb]);
        assert_eq!(o.status.code(), Some(2), "{verb}: {}", text(&o));
        assert!(
            text(&o).contains("install the service first"),
            "{verb}: {}",
            text(&o)
        );
    }
    std::fs::create_dir_all(unit(home.path()).parent().unwrap()).unwrap();
    std::fs::write(unit(home.path()), "mine\n").unwrap();
    for verb in ["start", "stop", "restart"] {
        let o = batonly(home.path(), data.path(), &["service", verb, "--json"]);
        assert_eq!(o.status.code(), Some(2), "{verb}: {}", text(&o));
        assert!(
            text(&o).contains("not written by batonly"),
            "{verb}: {}",
            text(&o)
        );
    }
    assert_eq!(
        std::fs::read_to_string(unit(home.path())).unwrap(),
        "mine\n"
    );
    assert_no_tool_ran(home.path());
}

/// `service log` reads the log file only: no file, no lines; lines come
/// back escaped and bounded by `--lines`.
#[test]
fn service_log_prints_the_escaped_tail() {
    require_debug_build();
    let home = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let o = batonly(home.path(), data.path(), &["service", "log"]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("No log lines yet"), "{}", text(&o));
    let o = batonly(home.path(), data.path(), &["service", "log", "--json"]);
    assert!(o.status.success(), "{}", text(&o));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["lines"], serde_json::json!([]));

    let log = data
        .path()
        .join("connector")
        .join("logs")
        .join("connector.log");
    std::fs::create_dir_all(log.parent().unwrap()).unwrap();
    std::fs::write(&log, "one\ntwo \x1b[31mred\nthree\n").unwrap();
    let o = batonly(
        home.path(),
        data.path(),
        &["service", "log", "--lines", "2"],
    );
    assert!(o.status.success(), "{}", text(&o));
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    assert_eq!(out, "two \\u{1b}[31mred\nthree\n");
    let o = batonly(
        home.path(),
        data.path(),
        &["service", "log", "--json", "--lines", "1"],
    );
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["lines"], serde_json::json!(["three"]));

    // Not a number of lines: a usage error, nothing read.
    for bad in ["0", "x", "10001"] {
        let o = batonly(
            home.path(),
            data.path(),
            &["service", "log", "--lines", bad],
        );
        assert_eq!(o.status.code(), Some(2), "{bad}: {}", text(&o));
    }
    assert_no_tool_ran(home.path());
}
