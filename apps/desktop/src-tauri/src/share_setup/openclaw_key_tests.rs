//! C16 part 3 (#1417): an OpenClaw setup that can't switch its copies on is
//! refused before the key is sent anywhere (`can_take_key`, which
//! `key_save` runs before the OpenRouter check).

use std::path::Path;

use super::{KEY_FILE, can_take_key, code};
use batonly_connector::daemon;

fn code_of(r: Result<(), crate::billing::IpcError>) -> String {
    serde_json::to_value(r.unwrap_err()).unwrap()["code"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// A loadable OpenClaw setup in `dir`, with `extra` appended.
fn openclaw(dir: &Path, extra: &str) {
    let oc = dir.join("openclaw.json");
    std::fs::write(&oc, "{}\n").unwrap();
    let c = daemon::config_path(dir);
    std::fs::create_dir_all(c.parent().unwrap()).unwrap();
    std::fs::write(
        &c,
        format!(
            "[runtime]\nkind = \"openclaw\"\ngateway_url = \"http://127.0.0.1:1\"\nconfig_path = {oc:?}\nopenclaw_bin = {:?}\n{extra}",
            dir.join("no-openclaw")
        ),
    )
    .unwrap();
}

#[test]
fn an_openclaw_setup_is_checked_before_the_key_is_sent() {
    let agents = "[[agents]]\nid = \"main\"\n";
    let d = tempfile::tempdir().unwrap();
    openclaw(d.path(), agents);
    let plain = can_take_key(d.path());
    if cfg!(windows) {
        assert_eq!(code_of(plain), code::AI_KEY_NO_COPIES);
        return;
    }
    plain.unwrap();
    for (why, extra) in [
        (
            "mode2",
            format!("{agents}[mode2]\nport = 18791\nmodel = \"anthropic/claude-haiku-5.5\"\n"),
        ),
        (
            "multiple_requesters",
            format!("{agents}[sharing]\nmultiple_requesters = true\n"),
        ),
        (
            "another key file",
            "[runtime.model]\nprovider = \"openrouter\"\nmodel = \"openai/gpt-4o-mini\"\napi_key_file = \"/elsewhere/key\"\n[[agents]]\nid = \"main\"\nisolation = \"per_requester\"\n".to_owned(),
        ),
    ] {
        let d = tempfile::tempdir().unwrap();
        openclaw(d.path(), &extra);
        daemon::ConnectorConfig::load(&daemon::config_path(d.path()))
            .unwrap_or_else(|e| panic!("{why}: {e}"));
        assert_eq!(code_of(can_take_key(d.path())), code::CONFIG_CHANGED, "{why}");
    }
    // Copies already on with this key file: a change of key is taken.
    let d = tempfile::tempdir().unwrap();
    let ours = daemon::connector_dir(d.path()).join(KEY_FILE);
    openclaw(
        d.path(),
        &format!(
            "[runtime.model]\nprovider = \"openrouter\"\nmodel = \"openai/gpt-4o-mini\"\napi_key_file = {ours:?}\n[[agents]]\nid = \"main\"\nisolation = \"per_requester\"\n"
        ),
    );
    can_take_key(d.path()).unwrap();
}
