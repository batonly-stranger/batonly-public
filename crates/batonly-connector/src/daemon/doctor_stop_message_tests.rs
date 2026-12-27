//! Tess's real Windows 11 run (train 211): the doctor's `Connector config`
//! line for the two stop messages is exactly Dee's cause text, with no
//! `[agent <id>]` and no file path, and her fix sentence, not the generic
//! one. The load puts the file's path before the message, which is what the
//! first version of `stop_message` did not allow for.

use std::path::Path;

use super::super::config::{
    PER_REQUESTER_WINDOWS_DOCTOR_CODE, PER_REQUESTER_WINDOWS_FIX, PER_REQUESTER_WINDOWS_STOP,
    SHARED_OPENCLAW_MODEL_DOCTOR_CODE, SHARED_OPENCLAW_MODEL_FIX, SHARED_OPENCLAW_MODEL_STOP,
};
use super::super::{ConnectorConfig, doctor};
use super::{Check, Status, config_load_failure};

fn exact(c: &Check, text: &str, fix: &str, code: &str) {
    assert_eq!(c.name, "Connector config");
    assert_eq!(c.status, Status::Fail);
    assert_eq!(c.detail, text, "the cause text, nothing else");
    assert!(!c.detail.contains("[agent"), "{}", c.detail);
    assert_eq!(c.fix, fix);
    assert!(!c.fix.contains("--help"), "{}", c.fix);
    assert_eq!(c.code.as_ref().map(|k| k.code), Some(code));
    assert!(doctor::CODES.contains(&code));
}

/// The error as `ConnectorConfig::load` makes it: the file's path, then the
/// message, then (Windows) the agent's id in brackets.
fn as_loaded(path: &Path, message: &str, agent: Option<&str>) -> String {
    match agent {
        Some(a) => format!("{}: {message} [agent {a}]", path.display()),
        None => format!("{}: {message}", path.display()),
    }
}

#[test]
fn per_requester_on_windows_as_the_load_words_it() {
    let path = Path::new("C:\\Users\\tess\\connector.toml");
    let e = as_loaded(path, PER_REQUESTER_WINDOWS_STOP, Some("shared"));
    exact(
        &config_load_failure(&e, path),
        PER_REQUESTER_WINDOWS_STOP,
        PER_REQUESTER_WINDOWS_FIX,
        PER_REQUESTER_WINDOWS_DOCTOR_CODE,
    );
}

#[test]
fn a_model_on_a_shared_openclaw_agent_as_the_load_words_it() {
    let path = Path::new("/home/tess/connector.toml");
    let e = as_loaded(path, SHARED_OPENCLAW_MODEL_STOP, None);
    exact(
        &config_load_failure(&e, path),
        SHARED_OPENCLAW_MODEL_STOP,
        SHARED_OPENCLAW_MODEL_FIX,
        SHARED_OPENCLAW_MODEL_DOCTOR_CODE,
    );
}

/// The real load, end to end: a file on disk, `ConnectorConfig::load`, then
/// the doctor's line. The model case runs on every system.
#[test]
fn a_real_file_with_a_model_on_a_shared_openclaw_agent() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("connector.toml");
    std::fs::write(
        &path,
        "relay = \"ws://127.0.0.1:9/v1/ws\"\n[runtime]\nkind = \"openclaw\"\ngateway_url = \"http://127.0.0.1:18789\"\nconfig_path = \"/x/openclaw.json\"\n[runtime.model]\nprovider = \"openrouter\"\nmodel = \"m\"\nbase_url = \"https://models.example/v1\"\napi_key_env = \"OPENROUTER_API_KEY\"\n[[agents]]\nid = \"shared\"\nname = \"A\"\n",
    )
    .unwrap();
    let e = ConnectorConfig::load(&path).unwrap_err().to_string();
    assert!(e.contains(&path.display().to_string()), "{e}");
    exact(
        &config_load_failure(&e, &path),
        SHARED_OPENCLAW_MODEL_STOP,
        SHARED_OPENCLAW_MODEL_FIX,
        SHARED_OPENCLAW_MODEL_DOCTOR_CODE,
    );
}

/// Windows only (the refusal exists only there): a real file with
/// `isolation = "per_requester"`, the load error with its path and
/// `[agent shared]`, and the doctor's line without either.
#[cfg(windows)]
#[test]
fn a_real_file_with_per_requester_on_windows() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("connector.toml");
    std::fs::write(
        &path,
        "relay = \"ws://127.0.0.1:9/v1/ws\"\n[runtime]\nkind = \"fake\"\nreply = \"hello\"\n[[agents]]\nid = \"shared\"\nname = \"A\"\nisolation = \"per_requester\"\n",
    )
    .unwrap();
    let e = ConnectorConfig::load(&path).unwrap_err().to_string();
    assert!(e.ends_with("[agent shared]"), "{e}");
    exact(
        &config_load_failure(&e, &path),
        PER_REQUESTER_WINDOWS_STOP,
        PER_REQUESTER_WINDOWS_FIX,
        PER_REQUESTER_WINDOWS_DOCTOR_CODE,
    );
}
