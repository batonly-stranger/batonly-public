//! `skill.list`'s `subscriptions` (C28).

use std::path::Path;

use serde_json::{Value, json};

use super::{field_of, subscriptions};
use crate::runtime::subscription::{Detection, SubscriptionLogin, SubscriptionProvider};

fn login(p: SubscriptionProvider) -> SubscriptionLogin {
    SubscriptionLogin {
        provider: p,
        runtime_provider: "x".into(),
        evidence: "the auth profile is type oauth".into(),
    }
}

/// Writes `connector.toml` with `runtime` and the agent `research`.
fn config(dir: &Path, runtime: &str) -> std::path::PathBuf {
    let path = super::super::super::config_path(dir);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(
        &path,
        format!("{runtime}\n[[agents]]\nid = \"research\"\nname = \"Research\"\n"),
    )
    .unwrap();
    path
}

/// Logins: their codes, sorted, each once, with nothing of the evidence;
/// a login found beside something unread is still said.
#[test]
fn logins_are_named_by_code_only() {
    let d = Detection {
        logins: vec![
            login(SubscriptionProvider::OpenaiCodex),
            login(SubscriptionProvider::AnthropicClaude),
        ],
        not_checked: vec!["/x could not be read".into()],
        limits: Vec::new(),
    };
    let v = field_of(&d);
    assert_eq!(v, json!(["anthropic_claude", "openai_codex"]));
    assert!(!v.to_string().contains("oauth"), "{v}");
}

/// None found: `[]`; nothing found and something unread: `null`.
#[test]
fn none_found_and_not_known_differ() {
    assert_eq!(field_of(&Detection::default()), json!([]));
    assert_eq!(field_of(&Detection::not_checked("no home")), Value::Null);
}

/// The shared Hermes home on a Codex login, read from `connector.toml`:
/// named. Not on copies; with no file to read, or another config file:
/// `null`.
#[tokio::test]
async fn the_shared_agents_login_is_read_from_the_config() {
    let d = tempfile::tempdir().unwrap();
    let path = config(d.path(), "[runtime]\nkind = \"hermes\"");
    let read = || subscriptions(d.path().to_path_buf(), Some(path.clone()), false);
    // The home is not written yet: not known.
    assert_eq!(read().await, Value::Null);
    let home = crate::runtime::hermes::profile::HermesHome::root_for(
        &super::super::super::connector_dir(d.path()),
        "research",
    )
    .unwrap();
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(
        home.join("config.yaml"),
        "model:\n  provider: openai-codex\n  default: gpt-5.5\n",
    )
    .unwrap();
    assert_eq!(read().await, json!(["openai_codex"]));
    // An API key: none.
    std::fs::write(
        home.join("config.yaml"),
        "model:\n  provider: openrouter\n  default: x\n",
    )
    .unwrap();
    assert_eq!(read().await, json!([]));
    // Served with a copy per friend: none, whatever the shared home has.
    assert_eq!(
        subscriptions(d.path().to_path_buf(), Some(path.clone()), true).await,
        json!([])
    );
    // Another config file, or none to read: not known.
    assert_eq!(
        subscriptions(d.path().to_path_buf(), None, false).await,
        Value::Null
    );
    std::fs::remove_file(&path).unwrap();
    assert_eq!(read().await, Value::Null);
}

/// The fake runtime (and so Mode 2's loopback model): none.
#[tokio::test]
async fn a_runtime_with_no_login_has_none() {
    let d = tempfile::tempdir().unwrap();
    let path = config(
        d.path(),
        "relay = \"ws://127.0.0.1:9/v1/ws\"\n[runtime]\nkind = \"fake\"",
    );
    assert_eq!(
        subscriptions(d.path().to_path_buf(), Some(path), false).await,
        json!([])
    );
}
