//! C16 part 3 (#1417): an OpenClaw setup's copies switched on by the AI
//! key box (`set_friends_copies`).

use std::path::PathBuf;

use super::{FriendsKeyError, set_friends_copies};
// Only the tests off Windows read the written config or put it back.
#[cfg(not(windows))]
use super::put_back_friends_key;
#[cfg(not(windows))]
use crate::daemon::config::{ConnectorConfig, RuntimeConfig};

const OPENCLAW: &str = "# my notes stay\n[runtime]\nkind = \"openclaw\"\ngateway_url = \"http://127.0.0.1:18789\"   # found\nconfig_path = \"/x/openclaw.json\"\n\n[[agents]]\nid = \"research\"\nname = \"research\"\ndescription = \"\"\nskills = [{ id = \"general\", name = \"General\", description = \"Any task\" }]\n";

fn data(text: &str) -> (tempfile::TempDir, PathBuf, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let c = crate::daemon::connector_dir(d.path());
    std::fs::create_dir_all(&c).unwrap();
    let p = c.join("connector.toml");
    std::fs::write(&p, text).unwrap();
    let key = c.join("model-key");
    (d, p, key)
}

#[cfg(not(windows))]
#[test]
fn it_switches_every_agent_to_copies_paid_with_the_key_and_keeps_the_rest() {
    let (d, p, key) = data(OPENCLAW);
    let w = set_friends_copies(d.path(), &key).unwrap().unwrap();
    let text = std::fs::read_to_string(&p).unwrap();
    assert!(text.starts_with("# my notes stay\n"), "{text}");
    assert!(text.contains("# found"), "{text}");
    let cfg = ConnectorConfig::parse(&text).unwrap();
    assert_eq!(cfg.per_requester_agents(), ["research"]);
    let RuntimeConfig::Openclaw { model: Some(m), .. } = &cfg.runtime else {
        panic!("no model: {text}");
    };
    assert_eq!(m.provider, "openrouter");
    assert!(m.friends);
    assert_eq!(m.model, batonly_proxy::friends::FRIENDS_MODELS[0]);
    assert_eq!(m.api_key_file.as_deref(), Some(key.as_path()));
    assert_eq!(m.api_key_env, None);
    // The same again writes nothing.
    assert_eq!(set_friends_copies(d.path(), &key).unwrap(), None);
    put_back_friends_key(d.path(), &w).unwrap();
    assert_eq!(std::fs::read_to_string(&p).unwrap(), OPENCLAW);
}

#[cfg(not(windows))]
#[test]
fn a_setup_edited_by_hand_writes_nothing() {
    for (why, text, want) in [
        (
            "mode2",
            format!("{OPENCLAW}[mode2]\nport = 18791\nmodel = \"anthropic/claude-haiku-5.5\"\n"),
            FriendsKeyError::NotEditable,
        ),
        (
            "multiple_requesters",
            format!("{OPENCLAW}[sharing]\nmultiple_requesters = true\n"),
            FriendsKeyError::NotEditable,
        ),
        (
            "another key file",
            OPENCLAW.replace(
                "[[agents]]",
                "[runtime.model]\nprovider = \"openrouter\"\nmodel = \"openai/gpt-4o-mini\"\napi_key_file = \"/elsewhere/key\"\n[[agents]]\nisolation = \"per_requester\"\n",
            ),
            FriendsKeyError::NotEditable,
        ),
        (
            "not OpenRouter",
            OPENCLAW.replace(
                "[[agents]]",
                "[runtime.model]\nprovider = \"custom\"\nbase_url = \"https://models.example/v1\"\nmodel = \"m\"\napi_key_env = \"K\"\n[[agents]]\nisolation = \"per_requester\"\n",
            ),
            // Since Sam's decision of 16 Dec, friends' copies on a key that
            // is not OpenRouter's do not load at all (`copies_need_openrouter`).
            FriendsKeyError::Unreadable,
        ),
        (
            "hermes",
            "[runtime]\nkind = \"hermes\"\n[runtime.model]\nprovider = \"openrouter\"\nmodel = \"openai/gpt-4o-mini\"\napi_key_env = \"OPENROUTER_API_KEY\"\n[[agents]]\nid = \"research\"\n".to_owned(),
            FriendsKeyError::NotHermes,
        ),
    ] {
        let (d, p, key) = data(&text);
        assert_eq!(set_friends_copies(d.path(), &key), Err(want), "{why}");
        assert_eq!(std::fs::read_to_string(&p).unwrap(), text, "{why}");
    }
}

#[cfg(windows)]
#[test]
fn copies_are_not_switched_on_on_windows() {
    let (d, p, key) = data(OPENCLAW);
    assert_eq!(
        set_friends_copies(d.path(), &key),
        Err(FriendsKeyError::NoCopies)
    );
    assert_eq!(std::fs::read_to_string(&p).unwrap(), OPENCLAW);
}
