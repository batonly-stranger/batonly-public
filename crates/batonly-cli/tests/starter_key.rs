//! `batonly starter key set|status` (12Q-B-02): the starter key goes from
//! standard input into an owner-only key file, in one step, and nothing
//! prints it. No connector runs; no provider is called.

#[cfg(unix)]
mod tty;

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};

/// A distinctive fake: a leak is found by searching for it.
const KEY: &str = "sk-or-v1-FAKECLIKEY-0123456789abcdef-DISTINCTIVE";

fn run(data: &Path, args: &[&str], stdin: Option<&str>, env: &[(&str, &str)]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_batonly"));
    c.env_clear()
        .env("HOME", data)
        .env("PATH", "/usr/bin:/bin")
        .envs(env.iter().copied())
        .args(["starter", "--data-dir"])
        .arg(data)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = c.spawn().unwrap();
    {
        let mut sin = child.stdin.take().unwrap();
        if let Some(t) = stdin {
            sin.write_all(t.as_bytes()).unwrap();
        }
    }
    child.wait_with_output().unwrap()
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn config(data: &Path, starter: &str) {
    let dir = data.join("connector");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("connector.toml"),
        format!(
            "relay = \"ws://127.0.0.1:9/v1/ws\"\n[runtime]\nkind = \"fake\"\n[[agents]]\nid = \"a\"\nname = \"A\"\nskills = [{{ id = \"s\" }}]\n[mode2]\n[starter]\n{starter}"
        ),
    )
    .unwrap();
}

#[test]
fn set_writes_an_owner_only_file_from_stdin_and_status_shows_no_key() {
    let d = tempfile::tempdir().unwrap();
    let file = d.path().join("keys").join("starter");
    // No [starter] yet: status says so.
    let o = run(d.path(), &["key", "status"], None, &[]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(text(&o).contains("No starter key"), "{}", text(&o));

    // Set it (with a trailing newline, as `pbpaste` or a file gives).
    let o = run(
        d.path(),
        &["key", "set", "--file", file.to_str().unwrap()],
        Some(&format!("{KEY}\n")),
        &[],
    );
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("api_key_file"), "{}", text(&o));
    assert!(!text(&o).contains("FAKECLIKEY"), "{}", text(&o));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), format!("{KEY}\n"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // Replaced atomically, nothing else left in the folder.
    let o = run(
        d.path(),
        &["key", "set", "--file", file.to_str().unwrap()],
        Some("sk-or-v1-FAKECLIKEY-SECOND\n"),
        &[],
    );
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(
        std::fs::read_dir(file.parent().unwrap()).unwrap().count(),
        1
    );

    // Status with the file configured (and a variable also named).
    config(
        d.path(),
        &format!(
            "api_key_file = '{}'\napi_key_env = \"SOME_VAR\"\n",
            file.display()
        ),
    );
    let o = run(d.path(), &["key", "status"], None, &[("SOME_VAR", KEY)]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("key file"), "{}", text(&o));
    assert!(text(&o).contains("the file wins"), "{}", text(&o));
    let o = run(
        d.path(),
        &["--json", "key", "status"],
        None,
        &[("SOME_VAR", KEY)],
    );
    assert!(o.status.success(), "{}", text(&o));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["source"], "file");
    assert_eq!(v["usable"], true);
    assert!(!text(&o).contains("FAKECLIKEY"), "{}", text(&o));

    // `set` with no --file writes the file connector.toml names.
    let o = run(d.path(), &["key", "set"], Some(&format!("{KEY}\n")), &[]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("restart the connector"), "{}", text(&o));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), format!("{KEY}\n"));

    // A loose mode shows in status and exits non-zero.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let o = run(d.path(), &["key", "status"], None, &[]);
        assert_eq!(o.status.code(), Some(1), "{}", text(&o));
        assert!(text(&o).contains("other users"), "{}", text(&o));
        assert!(!text(&o).contains("FAKECLIKEY"), "{}", text(&o));
    }
}

#[test]
fn a_wrong_key_is_refused_and_never_echoed_and_the_old_file_stays() {
    let d = tempfile::tempdir().unwrap();
    let file = d.path().join("starter");
    let f = file.to_str().unwrap();
    let o = run(
        d.path(),
        &["key", "set", "--file", f],
        Some(&format!("{KEY}\n")),
        &[],
    );
    assert!(o.status.success(), "{}", text(&o));
    for bad in [
        "",
        "\n",
        "not-an-openrouter-key-WRONGSHAPELEAK\n",
        "sk-or-v1-two words-WRONGSHAPELEAK\n",
    ] {
        let o = run(d.path(), &["key", "set", "--file", f], Some(bad), &[]);
        assert_eq!(o.status.code(), Some(2), "{bad:?}: {}", text(&o));
        assert!(!text(&o).contains("WRONGSHAPELEAK"), "{}", text(&o));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), format!("{KEY}\n"));
    }
}

#[test]
fn a_variable_source_is_reported_without_its_value() {
    let d = tempfile::tempdir().unwrap();
    config(d.path(), "api_key_env = \"MY_STARTER_VAR\"\n");
    let o = run(
        d.path(),
        &["key", "status"],
        None,
        &[("MY_STARTER_VAR", KEY)],
    );
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("MY_STARTER_VAR"), "{}", text(&o));
    assert!(!text(&o).contains("FAKECLIKEY"), "{}", text(&o));
    let o = run(d.path(), &["key", "status"], None, &[]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(text(&o).contains("not set"), "{}", text(&o));
}

/// 826-08: `key set` refuses a terminal (the key would be typed, shown, or
/// left in the scrollback).
#[cfg(unix)]
#[test]
fn key_set_refuses_a_terminal() {
    let d = tempfile::tempdir().unwrap();
    let (_master, slave) = tty::open();
    let file = d.path().join("starter");
    let o = Command::new(env!("CARGO_BIN_EXE_batonly"))
        .env_clear()
        .env("HOME", d.path())
        .env("PATH", "/usr/bin:/bin")
        .args(["starter", "--data-dir"])
        .arg(d.path())
        .args(["key", "set", "--file"])
        .arg(&file)
        .stdin(Stdio::from(slave))
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("standard input"), "{}", text(&o));
    assert!(!file.exists());
}

/// 826-01: a config that does not load never repeats a pasted starter key
/// (syntax and typed steps: other sections' validation errors still repeat
/// their own non-key values, such as an agent ID), in what `connector run`, `doctor` and
/// `service install` print.
#[test]
fn a_config_that_does_not_load_never_repeats_a_pasted_key() {
    let d = tempfile::tempdir().unwrap();
    let base = "relay = \"ws://127.0.0.1:9/v1/ws\"\n";
    let tail = "[runtime]\nkind = \"fake\"\n[[agents]]\nid = \"a\"\nname = \"A\"\nskills = [{ id = \"s\" }]\n";
    let shapes = [
        // A string where a table is expected.
        format!("{base}starter = \"{KEY}\"\n{tail}"),
        // A string where a number or a table is expected.
        format!("{base}{tail}[mode2]\nport = \"{KEY}\"\n"),
        // An unknown setting, and an unknown table.
        format!("{base}{KEY} = 1\n{tail}"),
        format!("{base}{tail}[mode2]\n[starter]\n{KEY} = \"x\"\n"),
        format!("{base}{tail}[mode2]\n[starter.{KEY}]\nx = 1\n"),
        // A malformed amount, and a key where a path is expected.
        format!(
            "{base}{tail}[mode2]\n[starter]\napi_key_env = \"K\"\ndaily_budget_usd = \"{KEY}\"\n"
        ),
        format!("{base}{tail}[mode2]\n[starter]\napi_key_file = \"{KEY}\"\n"),
        // Not TOML at all.
        format!("{base}{tail}[mode2]\n[starter]\napi_key_file = {KEY}\n"),
    ];
    // The Beta Terms were accepted on this computer (C79), so `run` and
    // `service install` read the config.
    batonly_connector::terms::save_in(&d.path().join(".config").join("batonly"), 1).unwrap();
    for (i, cfg) in shapes.iter().enumerate() {
        let dir = d.path().join("connector");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("connector.toml"), cfg).unwrap();
        let mut runs: Vec<Vec<&str>> = vec![
            vec!["connector", "--data-dir", "D", "doctor"],
            vec!["connector", "--data-dir", "D", "run"],
            vec!["starter", "--data-dir", "D", "key", "status"],
        ];
        if cfg!(any(target_os = "macos", target_os = "linux")) {
            runs.push(vec![
                "connector",
                "--data-dir",
                "D",
                "service",
                "install",
                "--no-start",
            ]);
        }
        for args in runs {
            let args: Vec<String> = args
                .iter()
                .map(|a| {
                    if *a == "D" {
                        d.path().display().to_string()
                    } else {
                        (*a).to_owned()
                    }
                })
                .collect();
            let o = Command::new(env!("CARGO_BIN_EXE_batonly"))
                .env_clear()
                .env("HOME", d.path())
                .env("PATH", "/usr/bin:/bin")
                .args(&args)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert!(
                !text(&o).contains("FAKECLIKEY"),
                "shape {i}, {args:?}: {}",
                text(&o)
            );
        }
    }
}
