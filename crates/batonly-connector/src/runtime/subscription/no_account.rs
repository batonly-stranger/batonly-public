//! Item 1039 (Windows, Dee's case (a)): is it certain that OpenClaw has no AI
//! account at all for the shared agent? Read-only, like C85's
//! `openclaw_login_kind`: it reads the config and the auth stores' shapes,
//! never a key. Anything not certain is "no", so the doctor
//! says nothing (Dee's case (c)).

use std::collections::BTreeMap;

use zeroize::Zeroize as _;

use super::{
    Detection, Oc, OcAgentEntry, OcConfig, OpenClawScope, detect_openclaw, oc_auth_provider,
    oc_env_candidates, oc_roster, read_small,
};

/// `true` only when nothing in OpenClaw's settings or stores gives the shared
/// agent's primary model an account: no personal subscription found, nothing
/// that could not be checked and no limit of what the check can see (any
/// entry of `Detection::limits`: the gateway's own process environment), no auth profile in the config (`auth.profiles`)
/// or in any store the agent reads, no `apiKey` or `auth` on a provider in
/// the config for the primary model's provider, no variable at all in
/// OpenClaw's `.env` files or `env` (a cloud login or a local model's
/// address can hide there), no variable of this process that OpenClaw reads
/// for the provider, and a primary model on a hosted provider that needs an
/// account (`NEEDS_ACCOUNT`): not the Mode 2 proxy, not a runtime with a
/// login of its own, not a local model.
///
/// It can't see the gateway's own process environment, and says so by a
/// limit of [`detect_openclaw`] for the providers that read a token from
/// it (Anthropic, `GitHub` Copilot, `MiniMax`, Chutes): any such limit makes the
/// answer `false`. For another provider a key set only there is not found,
/// and that is the one gap left.
#[must_use]
pub fn openclaw_has_no_account(scope: &OpenClawScope) -> bool {
    let d = detect_openclaw(scope);
    // A limit is doubt too: a token set only in the gateway's own process
    // environment (ANTHROPIC_OAUTH_TOKEN, COPILOT_GITHUB_TOKEN, ...) is
    // recorded as one and is an account this check can't see.
    if !d.logins.is_empty() || !d.not_checked.is_empty() || !d.limits.is_empty() {
        return false;
    }
    let mut d = Detection::default();
    let Some(mut text) = read_small(&scope.config_path, &mut d) else {
        return false;
    };
    let parsed = json5::from_str::<OcConfig>(&text);
    text.zeroize();
    let Ok(cfg) = parsed else { return false };
    let want = crate::lockdown::openclaw_agent_id(&scope.agent_id);
    let entry = oc_roster(cfg.agents.get())
        .unwrap_or_default()
        .into_iter()
        .find(|(k, _)| crate::lockdown::openclaw_agent_id(k) == want)
        .map_or_else(OcAgentEntry::default, |(_, e)| e.clone());
    let mut oc = Oc {
        scope,
        cfg,
        entry,
        store: None,
        env: None,
    };
    let m = oc.primary();
    if m.provider == crate::runtime::openclaw::shared_config::PROXY_PROVIDER
        || matches!(m.provider.as_str(), "claude-cli" | "google-gemini-cli")
        || matches!(
            oc.runtime(&m.provider, &m.model).as_deref(),
            Some("claude-cli" | "google-gemini-cli" | "codex")
        )
    {
        return false;
    }
    // Profiles named in the config, or a provider carrying its own key or
    // auth mode.
    if oc
        .cfg
        .auth
        .get()
        .and_then(|a| a.profiles.get())
        .is_some_and(|p| !p.0.is_empty())
    {
        return false;
    }
    if oc
        .cfg
        .models
        .as_ref()
        .and_then(|m| m.providers.as_ref())
        .is_some_and(|ps| {
            ps.0.iter()
                .any(|(_, p)| p.api_key.any() || p.auth.get().is_some())
        })
    {
        return false;
    }
    let provider = oc_auth_provider(&m.provider);
    // Only a hosted provider that always needs an account: a local model
    // (ollama, lmstudio) or a cloud login with no key (Bedrock, Vertex) is
    // not "no account".
    if !NEEDS_ACCOUNT.contains(&provider.as_str()) || oc.provider_cfg(&provider).is_some() {
        return false;
    }
    if oc_env_candidates(&provider)
        .iter()
        .any(|k| std::env::var_os(k).is_some())
    {
        return false;
    }
    oc.load_store(&mut d);
    oc.load_env(&mut d);
    if !d.not_checked.is_empty() || !oc.store().profiles.is_empty() {
        return false;
    }
    oc.env.as_ref().is_none_or(BTreeMap::is_empty)
}

/// Hosted providers whose models run only on the owner's account or key.
const NEEDS_ACCOUNT: &[&str] = &[
    "openrouter",
    "anthropic",
    "openai",
    "google",
    "xai",
    "mistral",
    "deepseek",
    "groq",
    "together",
    "fireworks",
    "perplexity",
    "cerebras",
];
