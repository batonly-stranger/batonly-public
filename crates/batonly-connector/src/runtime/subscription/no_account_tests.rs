//! Item 1039: `openclaw_has_no_account` is true only when it is certain that
//! OpenClaw has no AI account for the shared agent. Every doubt is false.

use std::path::PathBuf;

use super::{OpenClawScope, detect_openclaw, openclaw_has_no_account};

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

    fn store(&self, profiles: &str) {
        let dir = self.state().join("agents").join("research").join("agent");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("auth-profiles.json"),
            format!(r#"{{"version":1,"profiles":{{{profiles}}}}}"#),
        )
        .unwrap();
    }

    fn none(&self) -> bool {
        openclaw_has_no_account(&self.scope())
    }

    fn scope(&self) -> OpenClawScope {
        OpenClawScope {
            config_path: self.dir.path().join("openclaw.json"),
            state_dir: self.state(),
            agent_id: "research".to_owned(),
            home: Some(self.dir.path().join("home")),
            agent_dir_env: None,
            state_dir_env_set: false,
        }
    }
}

fn model(primary: &str) -> String {
    format!(
        r#"{{agents: {{defaults: {{model: {{primary: "{primary}"}}}}, entries: {{research: {{workspace: "/w"}}}}}}}}"#
    )
}

fn api_key_profile() -> String {
    format!(r#""openrouter:default":{{"type":"api_key","provider":"openrouter","key":"{SECRET}"}}"#)
}

#[test]
fn a_config_with_no_profile_anywhere_has_no_account() {
    assert!(Home::new(&model("openrouter/some-model")).none());
}

#[test]
fn any_profile_in_a_store_is_an_account() {
    let h = Home::new(&model("openrouter/some-model"));
    h.store(&api_key_profile());
    assert!(!h.none());
}

#[test]
fn a_subscription_profile_is_an_account() {
    let h = Home::new(&model("openai/gpt-5.5"));
    h.store(&format!(
        r#""openai:me":{{"type":"oauth","provider":"openai","access":"{SECRET}","refresh":"{SECRET}"}}"#
    ));
    assert!(!h.none());
}

#[test]
fn a_profile_named_in_the_config_is_an_account() {
    let h = Home::new(
        r#"{auth: {profiles: {"openrouter:default": {provider: "openrouter", mode: "api_key"}}}}"#,
    );
    assert!(!h.none());
}

#[test]
fn a_key_on_a_provider_or_in_the_env_is_an_account() {
    assert!(!Home::new(r#"{models: {providers: {acme: {apiKey: "sk-x", models: []}}}}"#).none());
    assert!(!Home::new(r#"{env: {ACME_API_KEY: "x"}}"#).none());
    let h = Home::new("{}");
    std::fs::create_dir_all(h.state()).unwrap();
    std::fs::write(h.state().join(".env"), "ACME_API_TOKEN=x\n").unwrap();
    assert!(!h.none());
}

#[test]
fn what_cannot_be_read_is_not_no_account() {
    assert!(!Home::new("{ this is not json5").none());
    let h = Home::new("{}");
    std::fs::remove_file(h.dir.path().join("openclaw.json")).unwrap();
    assert!(!h.none());
    let h = Home::new(&model("openrouter/some-model"));
    let dir = h.state().join("agents").join("research").join("agent");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("auth-profiles.json"), "not json").unwrap();
    assert!(!h.none());
}

#[test]
fn a_runtime_with_a_login_of_its_own_is_not_no_account() {
    assert!(!Home::new(&model("claude-cli/claude-sonnet-5")).none());
    assert!(!Home::new(&model("google-gemini-cli/gemini-3")).none());
}

#[test]
fn a_local_model_or_a_cloud_login_is_not_no_account() {
    for primary in [
        "ollama/llama4",
        "lmstudio/m",
        "amazon-bedrock/claude",
        "google-vertex/gemini",
    ] {
        assert!(!Home::new(&model(primary)).none(), "{primary}");
    }
    // A provider entry of the config (an address, say) for the primary's provider.
    let h = Home::new(
        r#"{agents: {defaults: {model: {primary: "openrouter/m"}}}, models: {providers: {openrouter: {baseUrl: "http://x"}}}}"#,
    );
    assert!(!h.none());
    // Any variable in the env files is a doubt.
    let h = Home::new(&model("openrouter/m"));
    std::fs::create_dir_all(h.state()).unwrap();
    std::fs::write(h.state().join(".env"), "AWS_PROFILE=x\n").unwrap();
    assert!(!h.none());
}

/// Randy's review of 1583d6a7: a token set only in the gateway's own process
/// environment is a limit of the detection, and a limit is doubt.
#[test]
fn a_limit_of_the_detection_is_doubt_for_each_provider_that_has_one() {
    for primary in [
        "anthropic/claude-sonnet-5",
        "github-copilot/gpt-5",
        "minimax-portal/m",
        "chutes/m",
    ] {
        let h = Home::new(&model(primary));
        assert!(
            !detect_openclaw(&h.scope()).limits.is_empty(),
            "{primary}: the detection records a limit"
        );
        assert!(!h.none(), "{primary}: a limit makes it false");
    }
}

#[test]
fn a_limit_with_an_otherwise_empty_config_is_false_and_no_limit_is_true() {
    // Anthropic is a hosted provider that needs an account: only the limit
    // keeps this false.
    let h = Home::new(&model("anthropic/claude-sonnet-5"));
    assert!(!h.none());
    // No limit (the provider reads no token from the gateway's environment):
    // the no-account case is still true.
    let h = Home::new(&model("openrouter/some-model"));
    assert_eq!(detect_openclaw(&h.scope()).limits, Vec::<String>::new());
    assert!(h.none());
}
