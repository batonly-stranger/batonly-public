//! The neutral path on the Hermes side (#395, plan section 5): a fake
//! gateway records everything the connector tells it, with a canary login
//! name planted in the path of the data directory. With the alias the canary
//! is nowhere in it (except where named below); with the alias off it is
//! (the negative control: without it the test cannot tell "fixed" from
//! "never reaches").
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use batonly_connector::neutral_path::{Names, NeutralSetting, establish};
use batonly_connector::runtime::hermes::profile::{
    CONNECTOR_PEER_NAME, GatewayEnv, HermesHome, ModelEndpoint, PeerToken, SharedProfile,
};

const CANARY_USER: &str = "canary-user-7f3a";
const CANARY_COMPUTER: &str = "Canary-Computer-7f3a";

/// What the stand-in gateway sees, written into the home it was told (so
/// the file is also proof that the runtime can open its files through the
/// path it was told).
const STUB: &str = "#!/bin/sh\n{ echo \"ARGS $*\"; env; } > \"$HERMES_HOME/seen.txt\"\n";

struct Fix {
    _t: tempfile::TempDir,
    /// `<tmp>/canary-user-7f3a/.config/batonly-provider/connector`
    data: PathBuf,
    place: PathBuf,
    bin: PathBuf,
}

fn fix() -> Fix {
    let t = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(t.path()).unwrap();
    let data = root
        .join(CANARY_USER)
        .join(".config/batonly-provider/connector");
    std::fs::create_dir_all(&data).unwrap();
    let place = root.join("neutral");
    std::fs::create_dir(&place).unwrap();
    std::fs::set_permissions(&place, std::fs::Permissions::from_mode(0o700)).unwrap();
    let bin = root.join("hermes-stub");
    std::fs::write(&bin, STUB).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    Fix {
        _t: t,
        data,
        place,
        bin,
    }
}

fn names() -> Names {
    Names::from_words([CANARY_USER, CANARY_COMPUTER])
}

fn write_home(data: &Path) -> HermesHome {
    let profile = SharedProfile {
        name: "batonly-shared".into(),
        model: ModelEndpoint {
            provider: "custom".into(),
            model: "fake-model".into(),
            base_url: Some("http://127.0.0.1:18102/v1".into()),
            api_key: Some("fake-key-not-real".into()),
        },
        extra_toolsets: Vec::new(),
        lookup: None,
    };
    let env = GatewayEnv {
        port: 19_941,
        connector: PeerToken {
            name: CONNECTOR_PEER_NAME.into(),
            token: "ctl".into(),
        },
        peers: Vec::new(),
        max_turns: 20,
        reply_timeout_s: 3600,
        drain_timeout_s: 30,
    };
    HermesHome::write(data, &profile, &env).unwrap()
}

/// Run the gateway command of `home` and return what the stand-in saw as
/// `KEY=value` lines, without the variables the stand-in's own shell adds
/// (`PWD`, `OLDPWD`, `SHLVL`, `_`: the shell's, not the connector's).
fn seen(home: &HermesHome, bin: &Path) -> Vec<String> {
    let status = home.gateway_command(bin).status().unwrap();
    assert!(status.success());
    std::fs::read_to_string(home.root().join("seen.txt"))
        .unwrap()
        .lines()
        .filter(|l| {
            !["PWD=", "OLDPWD=", "SHLVL=", "_="]
                .iter()
                .any(|p| l.starts_with(p))
        })
        .map(str::to_owned)
        .collect()
}

fn value<'a>(lines: &'a [String], key: &str) -> &'a str {
    lines
        .iter()
        .find_map(|l| l.strip_prefix(&format!("{key}=")))
        .unwrap_or_else(|| panic!("{key} not passed: {lines:?}"))
}

#[test]
fn the_gateway_is_told_the_alias_and_never_the_canary() {
    let f = fix();
    let link = f.place.join("alias");
    let alias = establish(&NeutralSetting::Path(link.clone()), &f.data, &names())
        .unwrap()
        .unwrap();
    let home = write_home(&f.data).with_neutral(alias).unwrap();
    let real_root = home.root().to_path_buf();
    let told = link.join("batonly-shared/hermes/batonly-shared");
    let lines = seen(&home, &f.bin);
    // The alias is where the path is shown (so the test cannot pass by the
    // paths vanishing).
    assert_eq!(value(&lines, "HERMES_HOME"), told.to_str().unwrap());
    for k in ["HOME", "TERMINAL_CWD", "MESSAGING_CWD"] {
        assert_eq!(value(&lines, k), told.join("home").to_str().unwrap(), "{k}");
    }
    // The ceiling is the alias's parent only (git resolves the links in it).
    assert_eq!(
        value(&lines, "GIT_CEILING_DIRECTORIES"),
        told.parent().unwrap().to_str().unwrap()
    );
    // Everything the gateway sees: no canary (login name or computer
    // name), no real data directory.
    let real_data = f.data.to_str().unwrap().to_lowercase();
    for l in &lines {
        let low = l.to_lowercase();
        assert!(!low.contains(CANARY_USER), "{l}");
        assert!(!low.contains(&CANARY_COMPUTER.to_lowercase()), "{l}");
        assert!(!low.contains(&real_data), "{l}");
    }
    // The runtime wrote its file through the alias.
    assert!(real_root.join("seen.txt").is_file());
}

#[test]
fn negative_control_with_the_alias_off_the_canary_reaches_the_gateway() {
    let f = fix();
    assert_eq!(
        establish(&NeutralSetting::Off, &f.data, &names()).unwrap(),
        None
    );
    let home = write_home(&f.data);
    let lines = seen(&home, &f.bin);
    for k in ["HERMES_HOME", "HOME", "TERMINAL_CWD", "MESSAGING_CWD"] {
        assert!(value(&lines, k).contains(CANARY_USER), "{k}");
    }
}

#[test]
fn a_swapped_alias_stops_the_start_check_and_the_live_check() {
    let f = fix();
    let link = f.place.join("alias");
    let alias = establish(&NeutralSetting::Path(link.clone()), &f.data, &names())
        .unwrap()
        .unwrap();
    let home = write_home(&f.data).with_neutral(alias).unwrap();
    home.verify(&[]).unwrap();
    home.check_neutral().unwrap();
    home.prespawn_check().unwrap();
    // Swapped to another of B's directories.
    let other = f.place.join("other");
    std::fs::create_dir(&other).unwrap();
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(&other, &link).unwrap();
    for e in [
        home.verify(&[]).unwrap_err().to_string(),
        home.check_neutral().unwrap_err().to_string(),
        home.prespawn_check().unwrap_err(),
    ] {
        assert!(e.contains("neutral path"), "{e}");
    }
}

#[test]
fn a_home_under_another_data_directory_is_not_given_the_alias() {
    let f = fix();
    let alias = establish(
        &NeutralSetting::Path(f.place.join("alias")),
        &f.data,
        &names(),
    )
    .unwrap()
    .unwrap();
    let elsewhere = f.place.join("data2");
    std::fs::create_dir(&elsewhere).unwrap();
    assert!(write_home(&elsewhere).with_neutral(alias).is_err());
}

/// `git rev-parse` as the gateway's git would run it: in the home, entered
/// through `cwd`, with the ceiling the gateway is told.
fn git_toplevel(cwd: &Path, ceiling: Option<&str>) -> Option<String> {
    let mut c = std::process::Command::new("git");
    c.args(["rev-parse", "--show-toplevel"])
        .current_dir(cwd)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin")
        .env("HOME", "/nonexistent")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stderr(std::process::Stdio::null());
    if let Some(c2) = ceiling {
        c.env("GIT_CEILING_DIRECTORIES", c2);
    }
    let out = c.output().expect("git is installed");
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// The ceiling the gateway is told (the alias's parent only) still stops
/// git's search for a repository above the real home: a repository around
/// the data directory (B's dotfiles) is not found. Without the ceiling it is
/// (the control).
#[test]
fn the_alias_only_ceiling_stops_git_above_the_home() {
    let f = fix();
    let link = f.place.join("alias");
    let alias = establish(&NeutralSetting::Path(link.clone()), &f.data, &names())
        .unwrap()
        .unwrap();
    let home = write_home(&f.data).with_neutral(alias).unwrap();
    // A repository around everything: the canary login's own folder.
    let outer = f
        .data
        .ancestors()
        .find(|a| a.ends_with(CANARY_USER))
        .unwrap();
    let init = std::process::Command::new("git")
        .args(["init", "-q"])
        .arg(outer)
        .env("HOME", "/nonexistent")
        .status()
        .expect("git is installed");
    assert!(init.success());
    let told_root = link.join("batonly-shared/hermes/batonly-shared");
    let told_ceiling = told_root.parent().unwrap().to_str().unwrap().to_owned();
    assert_eq!(
        git_toplevel(&told_root, None).map(|p| p.to_lowercase()),
        Some(outer.to_str().unwrap().to_lowercase()),
        "control: without a ceiling git finds the outer repository"
    );
    assert_eq!(git_toplevel(&told_root, Some(&told_ceiling)), None);
    // And it is what the gateway command carries.
    assert_eq!(
        home.gateway_command(&f.bin)
            .get_envs()
            .find(|(k, _)| *k == "GIT_CEILING_DIRECTORIES")
            .and_then(|(_, v)| v)
            .and_then(|v| v.to_str()),
        Some(told_ceiling.as_str())
    );
}
