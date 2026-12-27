//! B's model key from a file (`[runtime.model] api_key_file`, Phase 2B G3):
//! the file wins over the variable, each refusal has its stable code, and
//! the key never appears in an error, a doctor line or a `Debug` text.
//!
//! The keys here are distinctive fakes; a leak is found by searching for one.

use std::path::{Path, PathBuf};

use crate::daemon::config::HermesModel;

/// Not an OpenRouter key: a `custom` endpoint's key is whatever it issues.
const FAKE: &str = "custom-endpoint-FAKEKEY-0123456789-DISTINCTIVE";

fn put(dir: &Path, name: &str, text: &str, mode: u32) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    let _ = mode;
    p
}

fn custom(file: Option<PathBuf>, env: Option<&str>) -> HermesModel {
    HermesModel {
        provider: "custom".into(),
        model: "m".into(),
        base_url: Some("http://127.0.0.1:9/v1".into()),
        api_key_env: env.map(str::to_owned),
        api_key_file: file,
        friends: false,
    }
}

/// The refusal of `path`: its text, which must name the file and the code
/// and never the key.
fn refused(path: &Path) -> String {
    let e = super::mode1_upstream(&custom(Some(path.to_owned()), None)).unwrap_err();
    assert!(e.contains("[runtime.model] api_key_file"), "{e}");
    assert!(!e.contains("DISTINCTIVE"), "the key is in the error: {e}");
    e
}

#[test]
fn a_private_file_is_the_key_for_any_provider_and_the_newline_is_trimmed() {
    let d = tempfile::tempdir().unwrap();
    for text in [format!("{FAKE}\n"), format!("{FAKE}\r\n"), FAKE.to_owned()] {
        let p = put(d.path(), "k", &text, 0o600);
        let (base, key) = super::mode1_upstream(&custom(Some(p), None)).unwrap();
        assert_eq!(base, "http://127.0.0.1:9/v1");
        assert_eq!(key.unwrap().expose(), FAKE);
    }
}

/// The file wins and the variable is not read: a variable that is not set
/// would otherwise refuse.
#[test]
fn the_file_wins_over_the_variable() {
    let d = tempfile::tempdir().unwrap();
    let p = put(d.path(), "k", FAKE, 0o600);
    let m = custom(Some(p), Some("BATONLY_TEST_G3_NEVER_SET"));
    let (_, key) = super::mode1_upstream(&m).unwrap();
    assert_eq!(key.unwrap().expose(), FAKE);
    // Without the file, that variable refuses.
    let m = custom(None, Some("BATONLY_TEST_G3_NEVER_SET"));
    assert!(super::mode1_upstream(&m).is_err());
}

#[test]
fn a_missing_empty_oversized_or_odd_file_is_refused_with_its_code() {
    let d = tempfile::tempdir().unwrap();
    assert!(refused(&d.path().join("none")).contains("(missing)"));
    for blank in ["", "\n", "  \n"] {
        let p = put(d.path(), "e", blank, 0o600);
        assert!(refused(&p).contains("(empty)"));
    }
    let p = put(d.path(), "big", &"x".repeat(4097), 0o600);
    assert!(refused(&p).contains("(too_large)"));
    let p = put(d.path(), "two", &format!("{FAKE}\nsecond line\n"), 0o600);
    assert!(refused(&p).contains("(bad_format)"));
    let p = put(d.path(), "long", &"k".repeat(513), 0o600);
    assert!(refused(&p).contains("(bad_format)"));
    assert!(refused(d.path()).contains("(not_regular_file)"));
}

#[cfg(unix)]
#[test]
fn a_link_a_loose_mode_and_a_second_name_are_refused() {
    let d = tempfile::tempdir().unwrap();
    for mode in [0o644, 0o640, 0o604, 0o660] {
        let p = put(d.path(), "loose", FAKE, mode);
        let e = refused(&p);
        assert!(e.contains("(loose_permissions)"), "{mode:o}: {e}");
    }
    let real = put(d.path(), "real", FAKE, 0o600);
    let link = d.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(refused(&link).contains("(symlink)"));
    let hard = d.path().join("hard");
    std::fs::hard_link(&real, &hard).unwrap();
    assert!(refused(&hard).contains("(hard_linked)"));
}

/// Another user's file needs root to make: skipped for a normal run (the
/// starter key file's test does the same).
#[cfg(unix)]
#[test]
fn a_file_of_another_user_is_refused() {
    if !rustix::process::geteuid().is_root() {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let p = put(d.path(), "k", FAKE, 0o600);
    std::os::unix::fs::chown(&p, Some(4242), None).unwrap();
    assert!(refused(&p).contains("(wrong_owner)"));
}

/// What the doctor and a `Debug` print never hold the key.
#[test]
fn the_doctor_check_and_debug_text_never_hold_the_key() {
    let d = tempfile::tempdir().unwrap();
    let p = put(d.path(), "k", FAKE, 0o600);
    super::check_model_key_file(&p).unwrap();
    let bad = put(d.path(), "bad", &format!("{FAKE} and more\n"), 0o600);
    let why = super::check_model_key_file(&bad).unwrap_err();
    assert!(!why.contains("DISTINCTIVE"), "{why}");
    let (_, key) = super::mode1_upstream(&custom(Some(p), None)).unwrap();
    let shown = format!("{key:?}");
    assert!(!shown.contains("DISTINCTIVE"), "{shown}");
    let m = custom(Some(bad), None);
    assert!(!format!("{m:?}").contains("DISTINCTIVE"));
}

/// The config: a key file stands in for the variable (also for
/// `openrouter`), it must be an absolute path, and one of the two is needed.
#[test]
fn the_config_takes_a_key_file_in_place_of_the_variable() {
    use crate::daemon::ConnectorConfig;
    let load = |model: &str| {
        ConnectorConfig::parse(&format!(
            "[runtime]\nkind = \"hermes\"\n[runtime.model]\n{model}\n[[agents]]\nid = \"a\"\n"
        ))
    };
    let abs = if cfg!(windows) {
        "C:\\\\k\\\\key"
    } else {
        "/k/key"
    };
    let ok = load(&format!(
        "provider = \"openrouter\"\nmodel = \"m\"\napi_key_file = '{abs}'"
    ));
    assert!(ok.is_ok(), "{:?}", ok.err());
    for bad in [
        "provider = \"openrouter\"\nmodel = \"m\"",
        "provider = \"openrouter\"\nmodel = \"m\"\napi_key_file = 'relative/key'",
        "provider = \"openrouter\"\nmodel = \"m\"\napi_key_file = \"\"",
    ] {
        let e = load(bad).expect_err(bad).to_string();
        assert!(e.contains("[runtime.model]"), "{e}");
    }
}

/// The log: the one line the connector prints for a model key file names
/// the file and never the key, and the code that reads the key (`mode1_upstream`,
/// `read_model_key_file`, `model_key_source_line`) hands its text to no log
/// macro (a check of the source, beside the line's own test: it fails when a
/// line that prints the key is added there).
#[test]
fn the_log_line_names_the_file_never_the_key() {
    let d = tempfile::tempdir().unwrap();
    let p = put(d.path(), "k", FAKE, 0o600);
    let m = custom(Some(p.clone()), None);
    let line = super::model_key_source_line(&m).expect("a file is set");
    assert!(line.contains(&p.display().to_string()), "{line}");
    assert!(!line.contains("DISTINCTIVE"), "{line}");
    assert!(super::model_key_source_line(&custom(None, Some("K"))).is_none());
    let source = include_str!("../mode2.rs");
    let production = source.split("#[cfg(test)]").next().unwrap();
    let start = production.find("pub fn mode1_upstream(").unwrap();
    let end = production[start..].find("pub fn mode1_prices(").unwrap();
    let region = &production[start..start + end];
    for macro_call in ["elog!", "tracing::", "println!", "eprintln!", "log::"] {
        assert!(
            !region.contains(macro_call),
            "{macro_call} in the model key's read path"
        );
    }
}

/// The doctor's own line (`doctor::hermes`, the "Hermes model" check): a pass
/// with the key file named as the source, a failure with its fix for a
/// refused file, and the file arm wins when the variable is set too (G3).
#[cfg(unix)]
#[test]
fn the_doctor_line_reads_the_file_and_the_file_wins() {
    use crate::daemon::doctor::{Check, Status, hermes_checks_for_test};
    let d = tempfile::tempdir().unwrap();
    let good = put(d.path(), "good", FAKE, 0o600);
    let loose = put(d.path(), "loose", FAKE, 0o644);
    let line = |m: &HermesModel| -> Check {
        let mut v = hermes_checks_for_test(d.path(), m);
        v.retain(|c| c.name == "Hermes model");
        assert_eq!(v.len(), 1, "{v:?}");
        v.remove(0)
    };
    let c = line(&custom(Some(good.clone()), None));
    assert_eq!(c.status, Status::Pass, "{}", c.detail);
    assert!(c.detail.contains("key from its key file"), "{}", c.detail);
    // The variable is not set, yet the file arm decides.
    let c = line(&custom(Some(good), Some("BATONLY_TEST_G3_NEVER_SET")));
    assert_eq!(c.status, Status::Pass, "{}", c.detail);
    let c = line(&custom(Some(loose), None));
    assert_eq!(c.status, Status::Fail);
    assert!(c.detail.contains("(loose_permissions)"), "{}", c.detail);
    assert!(c.fix.contains("chmod 600"), "{}", c.fix);
    assert!(!format!("{c:?}").contains("DISTINCTIVE"));
}

/// G24: the doctor's line for a key that is missing or unusable carries a
/// code (the app words it and offers the key screen), never the file's text:
/// a variable that is not set is `model_key_not_set` (a warning here), a file
/// that cannot be used is `model_key_file_unusable` (a failure), and a good
/// key file has none.
#[cfg(unix)]
#[test]
fn a_missing_or_unusable_key_has_a_code_and_a_good_one_has_none() {
    use crate::daemon::doctor::{Status, hermes_checks_for_test};
    let d = tempfile::tempdir().unwrap();
    let good = put(d.path(), "good", FAKE, 0o600);
    let loose = put(d.path(), "loose", FAKE, 0o644);
    let gone = d.path().join("never-written");
    let line = |m: &HermesModel| {
        let mut v = hermes_checks_for_test(d.path(), m);
        v.retain(|c| c.name == "Hermes model");
        v.remove(0)
    };
    let code = |c: &crate::daemon::doctor::Check| c.code.as_ref().map(|k| (k.code, k.params.len()));
    let c = line(&custom(None, Some("BATONLY_TEST_G24_NEVER_SET")));
    assert_eq!(c.status, Status::Warn);
    assert_eq!(code(&c), Some(("model_key_not_set", 0)));
    for f in [loose, gone] {
        let c = line(&custom(Some(f), None));
        assert_eq!(c.status, Status::Fail);
        assert_eq!(code(&c), Some(("model_key_file_unusable", 0)));
        assert!(!format!("{c:?}").contains("DISTINCTIVE"));
    }
    let c = line(&custom(Some(good), None));
    assert_eq!(c.status, Status::Pass);
    assert_eq!(code(&c), None);
}

/// G24-S1: the app's setup check (`service_env`) decides the missing-key line
/// from the config, not from the app's own environment: a variable that IS set
/// here (PATH always is) still fails the line, since the service never has it;
/// run by hand (no `service_env`) the set variable passes.
#[cfg(unix)]
#[test]
fn the_setup_check_ignores_the_apps_own_environment() {
    use crate::daemon::doctor::{Status, hermes_checks_with_env_for_test};
    let d = tempfile::tempdir().unwrap();
    let line = |service: bool| {
        let mut v = hermes_checks_with_env_for_test(d.path(), &custom(None, Some("PATH")), service);
        v.retain(|c| c.name == "Hermes model");
        v.remove(0)
    };
    let c = line(true);
    assert_eq!(c.status, Status::Warn);
    assert_eq!(c.code.as_ref().map(|k| k.code), Some("model_key_not_set"));
    assert!(!c.detail.contains("shell"), "{}", c.detail);
    assert_eq!(line(false).status, Status::Pass);
    // With its key file the same config passes in both.
    let good = put(d.path(), "good", FAKE, 0o600);
    let mut v = hermes_checks_with_env_for_test(d.path(), &custom(Some(good), Some("PATH")), true);
    v.retain(|c| c.name == "Hermes model");
    assert_eq!(v[0].status, Status::Pass);
}

/// G3b: the owner rule without root: a file of another user is
/// `wrong_owner`, the mode and the second name come after it.
#[cfg(unix)]
#[test]
fn the_owner_mode_and_link_rules_without_a_real_second_user() {
    use crate::starter_key::{Problem, check_unix_file};
    assert_eq!(check_unix_file(501, 501, 0o100_600, 1), Ok(()));
    assert_eq!(
        check_unix_file(0, 501, 0o100_600, 1),
        Err(Problem::WrongOwner)
    );
    assert_eq!(
        check_unix_file(501, 501, 0o100_640, 1),
        Err(Problem::LoosePermissions { mode: 0o640 })
    );
    assert_eq!(
        check_unix_file(501, 501, 0o100_600, 2),
        Err(Problem::HardLinked)
    );
    // The owner is looked at first.
    assert_eq!(
        check_unix_file(0, 501, 0o100_644, 3),
        Err(Problem::WrongOwner)
    );
}

/// G3b: a file that is not UTF-8 (a UTF-16 file saved by a Windows editor,
/// BOM and all) is refused as `bad_format`, with no text of it in the error.
#[test]
fn a_file_that_is_not_utf8_is_refused_without_its_text() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("utf16");
    let mut bytes = vec![0xFF, 0xFE];
    for u in FAKE.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    std::fs::write(&p, &bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let e = refused(&p);
    assert!(e.contains("(bad_format)"), "{e}");
}

/// G3b: the real log call site. Where the connector logs for a model key
/// file (`bind_mode1_proxy`) it prints only `model_key_source_line`'s line,
/// and nothing in that function formats the key into a log call.
#[test]
fn the_log_call_site_prints_only_the_source_line() {
    let source = include_str!("../daemon/mod.rs");
    let at = source
        .find("async fn bind_mode1_proxy(")
        .expect("the call site");
    let rest = &source[at..];
    let body = &rest[..rest.find("\n}\n").expect("its end")];
    assert!(
        body.contains("model_key_source_line(m)") && body.contains("elog!(\"{line}\")"),
        "the call site changed: {body}"
    );
    // Statement by statement (a log call split over several lines is one
    // statement): none that logs mentions a key beyond the source line.
    for (n, st) in body.split(';').enumerate() {
        // The one allowed call, compared exactly, is taken out first.
        let flat: String = st.split_whitespace().collect();
        let rest = flat.replace(r#"elog!("{line}")"#, "");
        let logs = [
            "elog!",
            "tracing::",
            "println!",
            "eprintln!",
            "dlog!",
            "log::",
        ]
        .iter()
        .any(|m| rest.contains(m));
        assert!(
            !(logs && (rest.contains("key") || rest.contains("expose"))),
            "statement {n} logs a key: {st}"
        );
    }
}

/// G3b (CN-15): on Windows (given here as `true`, so it runs everywhere) a
/// usable key file outside the data folder is a warning, inside it a pass; a
/// refused file is a failure either way; on other systems it stays a pass.
#[test]
fn the_doctor_warns_on_windows_for_a_key_file_outside_the_data_folder() {
    use crate::daemon::doctor::{Status, model_key_file_line};
    let d = tempfile::tempdir().unwrap();
    let data = d.path().join("data");
    let cdir = data.join("connector");
    std::fs::create_dir_all(&cdir).unwrap();
    let inside = put(&cdir, "model-key", FAKE, 0o600);
    let outside = put(d.path(), "elsewhere", FAKE, 0o600);
    let m = custom(None, None);
    assert_eq!(
        model_key_file_line(&m, &inside, &cdir, true).status,
        Status::Pass
    );
    let w = model_key_file_line(&m, &outside, &cdir, true);
    assert_eq!(w.status, Status::Warn, "{}", w.detail);
    assert!(
        w.detail.contains("outside Batonly's data folder"),
        "{}",
        w.detail
    );
    assert_eq!(
        w.code.as_ref().map(|c| c.code),
        Some("model_key_file_outside_data_folder")
    );
    // A `..` that climbs out of the data folder is outside it, though the text
    // starts inside.
    let climbing = data
        .join("connector")
        .join("..")
        .join("..")
        .join("elsewhere");
    assert_eq!(
        model_key_file_line(&m, &climbing, &cdir, true).status,
        Status::Warn
    );
    // OpenClaw copies read the same key and get the same line.
    let oc =
        crate::daemon::doctor::model_key_file_check("OpenClaw model", &m, &outside, &cdir, true);
    assert_eq!((oc.name, oc.status), ("OpenClaw model", Status::Warn));
    assert_eq!(
        model_key_file_line(&m, &outside, &cdir, false).status,
        Status::Pass
    );
    let missing = d.path().join("none");
    assert_eq!(
        model_key_file_line(&m, &missing, &cdir, true).status,
        Status::Fail
    );
    assert!(!format!("{w:?}").contains("DISTINCTIVE"));
}

/// N-2: the doctor's "Service file" line, with the service file's place
/// given: a warning (with its code) when the unit of this folder still sets a
/// model key variable although the key is in a file, none otherwise.
#[cfg(unix)]
#[tokio::test]
async fn doctor_warns_when_the_service_file_holds_the_model_key() {
    use crate::daemon::doctor::{DoctorOptions, SERVICE_HOLDS_MODEL_KEY, Status};
    use crate::service::{Platform, ServiceSpec, unit_path};
    let data = tempfile::tempdir().unwrap();
    let svc = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(data.path().join("connector")).unwrap();
    std::fs::write(
        crate::daemon::config_path(data.path()),
        "[runtime]\nkind = \"hermes\"\n[runtime.model]\nprovider = \"openrouter\"\nmodel = \"m\"\napi_key_env = \"MY_LLM_KEY\"\napi_key_file = \"/k/key\"\n[[agents]]\nid = \"a\"\n",
    )
    .unwrap();
    let cfg =
        crate::daemon::ConnectorConfig::load(&crate::daemon::config_path(data.path())).unwrap();
    let o = DoctorOptions::new(data.path());
    let put = |vars: Vec<(String, String)>| {
        let spec = ServiceSpec::new("/b/batonly".into(), data.path().to_owned(), vars).unwrap();
        let path = unit_path(Platform::Launchd, svc.path(), None);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, spec.render(Platform::Launchd)).unwrap();
    };
    let run = || {
        let mut out = Vec::new();
        crate::daemon::doctor::service_file_check_at(
            &mut out,
            &cfg,
            &o,
            Platform::Launchd,
            svc.path(),
            None,
        );
        out
    };
    assert_eq!(run().len(), 0, "no service file");
    put(vec![("MY_LLM_KEY".into(), "secret-value".into())]);
    let out = run();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].status, Status::Warn);
    assert_eq!(
        out[0].code.as_ref().map(|c| c.code),
        Some(SERVICE_HOLDS_MODEL_KEY)
    );
    assert!(!format!("{out:?}").contains("secret-value"));
    put(vec![]);
    assert_eq!(run().len(), 0, "a clean unit");
}
