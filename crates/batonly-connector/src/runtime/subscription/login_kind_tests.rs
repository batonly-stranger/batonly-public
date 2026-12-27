//! C85 (#1761): what kind of login the shared OpenClaw agent's model is
//! paid with, found read-only. An API-key profile, a subscription sign-in,
//! and neither; "not found for certain" is never an API key.

use std::path::{Path, PathBuf};

use super::{LoginKind, OpenClawScope, openclaw_login_kind};

/// A fake key in every fixture.
const SECRET: &str = "sk-SECRETVALUE-0123456789";

struct Home {
    dir: tempfile::TempDir,
}

impl Home {
    fn new(config: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("openclaw.json"), config).unwrap();
        Self { dir }
    }

    fn state(&self) -> PathBuf {
        self.dir.path().join("state-dir")
    }

    fn agent_dir(&self, agent: &str) -> PathBuf {
        self.state().join("agents").join(agent).join("agent")
    }

    /// A legacy `auth-profiles.json` in the agent's own folder.
    fn store(&self, agent: &str, profiles: &[String]) {
        let dir = self.agent_dir(agent);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("auth-profiles.json"),
            format!(r#"{{"version":1,"profiles":{{{}}}}}"#, profiles.join(",")),
        )
        .unwrap();
    }

    fn scope(&self, agent: &str) -> OpenClawScope {
        OpenClawScope {
            config_path: self.dir.path().join("openclaw.json"),
            state_dir: self.state(),
            agent_id: agent.to_owned(),
            home: Some(self.dir.path().join("home")),
            agent_dir_env: None,
            state_dir_env_set: false,
        }
    }

    fn kind(&self, agent: &str) -> LoginKind {
        openclaw_login_kind(&self.scope(agent))
    }
}

fn profile(id: &str, provider: &str, kind: &str) -> String {
    let secret = match kind {
        "api_key" => format!(r#""key":"{SECRET}""#),
        "token" => format!(r#""token":"{SECRET}""#),
        _ => format!(r#""access":"{SECRET}","refresh":"{SECRET}""#),
    };
    format!(r#""{id}":{{"type":"{kind}","provider":"{provider}",{secret}}}"#)
}

fn model(primary: &str) -> String {
    format!(
        r#"{{agents: {{defaults: {{model: {{primary: "{primary}"}}}}, entries: {{research: {{workspace: "/w"}}}}}}}}"#
    )
}

/// Tess's real onboard with an OpenRouter key (`openclaw onboard
/// --auth-choice openrouter-api-key`, the shapes C84 accepts: the auth
/// profile, `plugins.entries.openrouter`, `agents.defaults.models` alias
/// only), with its `agentDir` moved into the test's folder.
fn onboard(h_dir: &Path) -> String {
    let raw = include_str!("../../../tests/fixtures/openclaw-onboard-openrouter.json");
    let dir = h_dir
        .join("state-dir")
        .join("agents")
        .join("main")
        .join("agent");
    raw.replace(
        "\"/home/b/.openclaw/agents/main/agent\"",
        &serde_json::to_string(&dir.display().to_string()).unwrap(),
    )
}

#[test]
fn an_openrouter_onboard_is_the_owner_s_openrouter_key() {
    let h = Home::new("{}");
    std::fs::write(h.dir.path().join("openclaw.json"), onboard(h.dir.path())).unwrap();
    h.store(
        "main",
        &[profile("openrouter:default", "openrouter", "api_key")],
    );
    assert_eq!(h.kind("main"), LoginKind::OpenrouterKey);
    assert!(h.kind("main").is_owner_api_key());
}

#[test]
fn an_api_key_profile_is_the_owner_s_api_key() {
    let h = Home::new(&model("anthropic/claude-sonnet-5"));
    h.store(
        "research",
        &[profile("anthropic:default", "anthropic", "api_key")],
    );
    assert_eq!(h.kind("research"), LoginKind::ApiKey);
    assert!(h.kind("research").is_owner_api_key());
}

#[test]
fn a_subscription_sign_in_is_a_subscription_never_a_key() {
    for (primary, prof) in [
        ("openai/gpt-5.5", profile("openai:me", "openai", "oauth")),
        (
            "anthropic/claude-sonnet-5",
            profile("anthropic:default", "anthropic", "token"),
        ),
    ] {
        let h = Home::new(&model(primary));
        h.store("research", &[prof]);
        assert_eq!(h.kind("research"), LoginKind::Subscription, "{primary}");
        assert!(!h.kind("research").is_owner_api_key());
    }
}

/// One warning at most: an API key on the primary with a subscription on a
/// fallback gets C44's warning, not this line too.
#[test]
fn a_subscription_on_a_fallback_wins_over_the_primary_s_key() {
    let h = Home::new(
        r#"{agents: {defaults: {model: {primary: "openrouter/auto", fallbacks: ["openai/gpt-5.5"]}}, entries: {research: {}}}}"#,
    );
    h.store(
        "research",
        &[
            profile("openrouter:default", "openrouter", "api_key"),
            profile("openai:me", "openai", "oauth"),
        ],
    );
    assert_eq!(h.kind("research"), LoginKind::Subscription);
}

#[test]
fn neither_is_not_known() {
    // No store at all.
    let h = Home::new(&model("openrouter/auto"));
    assert_eq!(h.kind("research"), LoginKind::NotKnown);
    // A store with nothing for the model's provider.
    h.store(
        "research",
        &[profile("anthropic:default", "anthropic", "api_key")],
    );
    assert_eq!(h.kind("research"), LoginKind::NotKnown);
    // A key profile with no key in it is not usable.
    h.store(
        "research",
        &[r#""openrouter:default":{"type":"api_key","provider":"openrouter"}"#.to_owned()],
    );
    assert_eq!(h.kind("research"), LoginKind::NotKnown);
}

/// "For certain" (Dee, 16 Dec): what this check can't see through is never
/// an API key.
#[test]
fn what_is_not_certain_is_not_known() {
    // A config that doesn't parse.
    let h = Home::new("{not json5");
    assert_eq!(h.kind("research"), LoginKind::NotKnown);
    // No config at all.
    std::fs::remove_file(h.dir.path().join("openclaw.json")).unwrap();
    assert_eq!(h.kind("research"), LoginKind::NotKnown);
    // A key in `models.providers` (not a shape C84 accepts).
    let h = Home::new(&format!(
        r#"{{models: {{providers: {{anthropic: {{apiKey: "{SECRET}", models: []}}}}}}, agents: {{defaults: {{model: "anthropic/claude-sonnet-5"}}, entries: {{research: {{}}}}}}}}"#
    ));
    h.store(
        "research",
        &[profile("anthropic:default", "anthropic", "api_key")],
    );
    assert_eq!(h.kind("research"), LoginKind::NotKnown);
    // The Mode 2 proxy: friends' payer, never the owner's key.
    let h = Home::new(&model("batonly-mode2/m"));
    h.store(
        "research",
        &[profile("batonly-mode2:x", "batonly-mode2", "api_key")],
    );
    assert_eq!(h.kind("research"), LoginKind::NotKnown);
    // A runtime with its own login.
    let h = Home::new(&model("google-gemini-cli/gemini-3"));
    h.store(
        "research",
        &[profile("google:default", "google", "api_key")],
    );
    assert_ne!(h.kind("research"), LoginKind::ApiKey);
    // An unreadable store file.
    let h = Home::new(&model("openrouter/auto"));
    std::fs::create_dir_all(h.agent_dir("research")).unwrap();
    std::fs::write(
        h.agent_dir("research").join("auth-profiles.json"),
        "{not json",
    )
    .unwrap();
    assert_eq!(h.kind("research"), LoginKind::NotKnown);
}

/// The first profile OpenClaw tries decides: an order that puts a pasted
/// token first is not an API key, and a pin to the key profile is.
#[test]
fn the_first_profile_in_the_order_decides() {
    let profiles = [
        profile("openrouter:token", "openrouter", "token"),
        profile("openrouter:key", "openrouter", "api_key"),
    ];
    let h = Home::new(
        r#"{auth: {order: {openrouter: ["openrouter:token", "openrouter:key"]}}, agents: {defaults: {model: "openrouter/auto"}, entries: {research: {}}}}"#,
    );
    h.store("research", &profiles);
    assert_eq!(h.kind("research"), LoginKind::NotKnown);
    let h = Home::new(
        r#"{auth: {order: {openrouter: ["openrouter:token", "openrouter:key"]}}, agents: {defaults: {model: "openrouter/auto@openrouter:key"}, entries: {research: {}}}}"#,
    );
    h.store("research", &profiles);
    assert_eq!(h.kind("research"), LoginKind::OpenrouterKey);
}

/// Read-only: nothing in OpenClaw's files changes.
#[test]
fn nothing_is_changed() {
    let h = Home::new(&model("anthropic/claude-sonnet-5"));
    h.store(
        "research",
        &[profile("anthropic:default", "anthropic", "api_key")],
    );
    let files = [
        h.dir.path().join("openclaw.json"),
        h.agent_dir("research").join("auth-profiles.json"),
    ];
    let before: Vec<_> = files
        .iter()
        .map(|f| {
            (
                std::fs::read(f).unwrap(),
                std::fs::metadata(f).unwrap().modified().unwrap(),
            )
        })
        .collect();
    assert_eq!(h.kind("research"), LoginKind::ApiKey);
    let after: Vec<_> = files
        .iter()
        .map(|f| {
            (
                std::fs::read(f).unwrap(),
                std::fs::metadata(f).unwrap().modified().unwrap(),
            )
        })
        .collect();
    assert_eq!(before, after);
    let mut names: Vec<_> = std::fs::read_dir(h.agent_dir("research"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    names.sort();
    assert_eq!(names, ["auth-profiles.json"]);
}
