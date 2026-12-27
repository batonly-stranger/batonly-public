//! The shared agent's OpenClaw config: the Phase 1 lockdown template, the
//! patch that writes it, and the check that what OpenClaw now runs is it.
//!
//! The template (lockdown #98, spike #1 gap 8):
//! - `agents.entries.<id>` is exactly `{workspace, tools: {deny}, memory:
//!   {search: {enabled: false}}, skills}` (no memory index of peer
//!   sessions): the workspace is `<canonical root>/batonly-shared/<id>`,
//!   the deny list is `group:runtime`, `group:fs` and
//!   [`OPENCLAW_OWNER_ONLY_DENY`] (every reviewed tool but `skills_read`),
//!   and `skills` is exactly the names of the skills B approved
//!   ([`crate::shared_skills`], #427; `[]` for none, which also keeps B's
//!   own and OpenClaw's bundled skills out of the prompt, OC-09), whose
//!   `SKILL.md` files the adapter copies into the workspace. No
//!   `sandbox` (no backend in Phase 1), no allow lists, and no `model`,
//!   except in Mode 1 when `agents.defaults.model` names no primary and
//!   B's default agent has a model of its own (C103, #1848): then `model`
//!   is an exact copy of that agent's ([`inherited_model`]), so the first
//!   friend runs on B's own model and login as C16 decided, not on
//!   OpenClaw's built-in default; and in Mode 2: then `model` is exactly `{primary:
//!   "batonly-mode2/<model>", fallbacks: []}`, and
//!   `models.providers.batonly-mode2` is exactly the loopback proxy
//!   (`http://127.0.0.1:<[mode2] port>/v1`, the profile token,
//!   `openai-completions`, the one model). No other agent and not
//!   `agents.defaults` may name that provider; in Mode 1 it must be absent;
//! - `channels.a2a` is exactly `{enabled, replyTimeoutMs, exposeAgents:
//!   [<id>], peers}` with one literal token per Batonly peer;
//! - two bindings, exactly [`a2a_bindings`] (account `default`, then
//!   `*`; the patch writes them first in `bindings`), route the `a2a`
//!   channel to the agent, and nothing else
//!   routes to it; no other binding routes `a2a` in any spelling OpenClaw
//!   reads as that channel (case, surrounding space), for any account or
//!   peer;
//! - `plugins` is exactly `{entries: {"memory-core": {config: {dreaming:
//!   {enabled: false}}}, "deep-research": {enabled: false}}}` (#428, #750):
//!   OpenClaw's memory dreaming, on by default and with no per-agent
//!   switch, would copy every peer session into the shared workspace and
//!   promote it into `MEMORY.md`, which every later prompt loads. It is off
//!   for B's own agents too. The `deep-research` plugin (2026.11.10) starts
//!   with the gateway and resumes stored research jobs on the agent's model
//!   and credentials, so it is off for the whole gateway, not only denied
//!   to requesters;
//! - `hooks` is exactly `{internal: {entries: {"session-memory": {enabled:
//!   false}}}}` (#428): that bundled hook writes session text into the
//!   workspace, and an install record in OpenClaw's state database (which
//!   the config does not show) is enough to load it;
//! - no `$` anywhere in what the connector writes (no `${VAR}`, no
//!   `$include`);
//! - with the agent's lookups on (C62, [`lookup_patch`]), `mcp` is
//!   exactly the lookup tool's one server
//!   ([`crate::lookup::give::Launch::openclaw_mcp`]), and every agent of
//!   B's own denies its tool by name; with them off, no `mcp`.
//!
//! [`purge_dreaming`] removes what dreaming left in the shared workspace
//! ([`crate::lockdown::OPENCLAW_DREAMING_ARTEFACTS`]) at every start, and
//! the on-disk check refuses them afterwards. What dreaming stored in
//! OpenClaw's own state database stays (no OpenClaw call clears it for one
//! workspace, and the connector does not write that database).
//!
//! The shared workspace's `AGENTS.md` starts with the connector's skill
//! disclosure block ([`ensure_disclosure_block`], #424).
//!
//! [`verify`] reads the config back and runs [`SharedAgentTools::check`],
//! [`check_openclaw_workspace_on_disk`] and [`check_disclosure_block`]; the
//! adapter is not ready until it passes.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::slots::SlotTemplate;
pub use crate::lockdown::{GlobalToolsProfile, HeartbeatEra};
use crate::lockdown::{
    LockdownError, OPENCLAW_MEMORY_PLUGIN, OPENCLAW_OWNER_ONLY_DENY, OPENCLAW_REVIEWED_DENY,
    OPENCLAW_SHARED_WORKSPACE_DIR, SharedAgentTools, canonical_plain,
    check_openclaw_workspace_on_disk, openclaw_agent_id, openclaw_binding_routes_a2a,
};
use crate::mode2::ProxyEndpoint;
use crate::mode3::registry::slot_index;

/// `channels.a2a.replyTimeoutMs`: OpenClaw's minimum. The adapter never
/// blocks on a reply (`returnImmediately`), so the value only bounds a
/// client that forgets it.
pub const REPLY_TIMEOUT_MS: u64 = 5000;

/// The prefix of the A2A peer names the connector creates.
pub const PEER_PREFIX: &str = "bt-";

/// The template's deny list, in order, for an agent with shared skills:
/// every reviewed tool but `skills_read` ([`skills_deny_list`]).
#[must_use]
pub fn deny_list() -> Vec<&'static str> {
    let mut d = vec!["group:runtime", "group:fs"];
    d.extend_from_slice(OPENCLAW_OWNER_ONLY_DENY);
    for t in OPENCLAW_REVIEWED_DENY {
        if !d.contains(t) {
            d.push(t);
        }
    }
    d
}

/// The shared entry's deny list for an agent with `skills` approved
/// (#427): [`deny_list`], and `skills_read` too when there are none, so an
/// agent without shared skills keeps exactly the Phase 1 tools (with an
/// empty `skills` list OpenClaw would not create the tool anyway).
#[must_use]
pub fn skills_deny_list(skills: &[String]) -> Vec<&'static str> {
    let mut d = deny_list();
    if skills.is_empty() {
        d.push(crate::lockdown::OPENCLAW_SKILL_READ_TOOL);
    }
    d
}

/// The `models.providers` name of the Mode 2 proxy.
pub const PROXY_PROVIDER: &str = "batonly-mode2";

/// The shared agent's model reference in Mode 2: `batonly-mode2/<model>`.
#[must_use]
pub fn proxy_model_ref(e: &ProxyEndpoint) -> String {
    format!("{PROXY_PROVIDER}/{}", e.model)
}

/// The shared agent's entry, with no shared skills: [`shared_entry_with`].
#[must_use]
pub fn shared_entry(workspace: &str, mode2: Option<&ProxyEndpoint>) -> Value {
    shared_entry_with(workspace, mode2, &[])
}

/// The shared agent's entry. `skills` lists exactly the approved skills
/// (#427): OpenClaw's skills prompt and `skills_read` see only these, never
/// its bundled skills or B's own (`resolveEffectiveAgentSkillFilter`: an
/// entry's own `skills` wins over `agents.defaults.skills`, and `[]` allows
/// none; OC-09). In Mode 2 it also names its model: the proxy's, with no
/// fallbacks (a fallback could be B's own model).
#[must_use]
pub fn shared_entry_with(
    workspace: &str,
    mode2: Option<&ProxyEndpoint>,
    skills: &[String],
) -> Value {
    let mut v = json!({
        "workspace": workspace,
        // Its own tool profile (C70), so B's global one never applies to
        // it; the deny list is unchanged and still wins over the profile.
        "tools": {
            "profile": crate::lockdown::OPENCLAW_SHARED_TOOLS_PROFILE,
            "deny": skills_deny_list(skills),
        },
        // No memory index of peer sessions (#428).
        "memory": crate::lockdown::openclaw_entry_memory_template(),
        "skills": skills,
    });
    if let Some(e) = mode2 {
        v["model"] = json!({ "primary": proxy_model_ref(e), "fallbacks": [] });
    }
    v
}

/// C103 (#1848): the model the shared agent copies in Mode 1, from
/// `config` (B's `openclaw.json`). OpenClaw gives an entry with no model
/// `agents.defaults.model`, else its built-in `openai/gpt-6-astra`, and
/// never another agent's model (2026.11.3 `resolveConfiguredModelRef`), but
/// `openclaw onboard` writes the model into the default agent's own entry
/// when that entry already has one. So when `agents.defaults.model` names
/// no primary, the shared entry gets an exact copy of B's default agent's
/// `model` (primary and fallbacks, as written). `None` (no copy, the entry
/// as before) when `agents.defaults.model` is set with any `primary` (or
/// is not an object), when there is no single default agent (the one entry
/// marked `default: true`, none if several are; else `main`; else the only
/// entry besides the shared agent and Mode 3's slots; `agents.list` is
/// not read, and the lockdown refuses it anyway), or when its
/// `model` is not a plain reference: a non-empty string, or an object of
/// only a non-empty `primary` and a `fallbacks` list of strings, none of
/// them naming one of Batonly's own providers (`batonly-...`) or holding a
/// `$`. [`verify_with_slots`] and the live check compute the same copy from
/// the config they read, so the entry is accepted with exactly this copy
/// and nothing else.
#[must_use]
pub fn inherited_model(config: &Value, agent_id: &str) -> Option<Value> {
    // Any primary there at all, even one OpenClaw would not read: no copy.
    match config.pointer("/agents/defaults/model") {
        None | Some(Value::Null) => {}
        Some(Value::Object(o)) if !o.contains_key("primary") => {}
        Some(_) => return None,
    }
    let shared = openclaw_agent_id(agent_id);
    let others: Vec<(&String, &Value)> = config
        .pointer("/agents/entries")
        .and_then(Value::as_object)?
        .iter()
        .filter(|(k, e)| openclaw_agent_id(k) != shared && slot_index(k).is_none() && e.is_object())
        .collect();
    let marked: Vec<&(&String, &Value)> = others
        .iter()
        .filter(|(_, e)| e.get("default") == Some(&Value::Bool(true)))
        .collect();
    let owner = match marked.as_slice() {
        [one] => Some(one.1),
        // Several marked: which one OpenClaw takes is not ours to guess.
        [_, _, ..] => None,
        [] => others
            .iter()
            .find(|(k, _)| k.trim().eq_ignore_ascii_case("main"))
            .or(match others.as_slice() {
                [one] => Some(one),
                _ => None,
            })
            .map(|(_, e)| *e),
    }?;
    let model = owner.get("model")?;
    let plain = |r: &str| {
        let t = r.trim();
        !t.is_empty() && !t.contains('$') && !t.to_ascii_lowercase().starts_with("batonly-")
    };
    let ok = match model {
        Value::String(t) => plain(t),
        Value::Object(o) => {
            o.keys().all(|k| k == "primary" || k == "fallbacks")
                && o.get("primary").and_then(Value::as_str).is_some_and(plain)
                && match o.get("fallbacks") {
                    None => true,
                    Some(Value::Array(a)) => a.iter().all(|f| f.as_str().is_some_and(plain)),
                    Some(_) => false,
                }
        }
        _ => false,
    };
    ok.then(|| model.clone())
}

/// The shared agent's entry for B's `config`: [`shared_entry_with`], with
/// the copy of [`inherited_model`] in Mode 1. The write, the read-back and
/// the live check all use it, each on the config it reads.
#[must_use]
pub fn shared_entry_for(
    config: &Value,
    agent_id: &str,
    workspace: &str,
    mode2: Option<&ProxyEndpoint>,
    skills: &[String],
) -> Value {
    let mut v = shared_entry_with(workspace, mode2, skills);
    if mode2.is_none()
        && let Some(m) = inherited_model(config, agent_id)
    {
        v["model"] = m;
    }
    v
}

/// `models.providers.batonly-mode2` in Mode 2: the loopback proxy at the
/// configured port, keyed with the profile token, serving exactly the
/// configured model over Chat Completions.
#[must_use]
pub fn proxy_provider(e: &ProxyEndpoint) -> Value {
    json!({
        "baseUrl": e.base_url(),
        "apiKey": e.profile_token.expose(),
        "api": "openai-completions",
        "models": [{ "id": e.model, "name": e.model }],
    })
}

/// Per-model keys OpenClaw fills in with defaults in its live config
/// (2026.11.3: `cost` zeros, `input: ["text"]`, `maxTokens`, `reasoning`;
/// `contextWindow` when known). None of them changes where a call goes or
/// with which key (#45 contract test).
pub const OPENCLAW_MODEL_DEFAULT_KEYS: &[&str] =
    &["cost", "input", "maxTokens", "contextWindow", "reasoning"];

/// A provider as compared against the gateway's live config: without its
/// `apiKey` (OpenClaw redacts it there), and each model without the keys
/// OpenClaw adds as defaults ([`OPENCLAW_MODEL_DEFAULT_KEYS`], and a
/// per-model `api` equal to the provider's). Everything else (base URL,
/// provider `api`, model IDs and names, any other key) must still match.
#[must_use]
pub fn live_provider_view(v: &Value) -> Value {
    let mut v = v.clone();
    let Some(o) = v.as_object_mut() else {
        return v;
    };
    o.remove("apiKey");
    let api = o.get("api").cloned();
    if let Some(models) = o.get_mut("models").and_then(Value::as_array_mut) {
        for m in models.iter_mut().filter_map(Value::as_object_mut) {
            for k in OPENCLAW_MODEL_DEFAULT_KEYS {
                m.remove(*k);
            }
            if api.is_some() && m.get("api") == api.as_ref() {
                m.remove("api");
            }
        }
    }
    v
}

/// The Mode 2 values the template would write are usable: a fixed port, a
/// plain model ID, and no `$` in the model or token.
fn check_endpoint(e: &ProxyEndpoint) -> Result<(), TemplateError> {
    let token_ok = !e.profile_token.expose().is_empty()
        && e.profile_token
            .expose()
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if e.port == 0 || !crate::mode2::valid_model_id(&e.model) || !token_ok {
        return Err(TemplateError::Input(
            "the Mode 2 proxy endpoint needs a fixed port, a plain model ID and a plain profile token"
                .into(),
        ));
    }
    Ok(())
}

/// Which fields of `got` differ from `want` (one level into objects), for
/// refusal messages: for example `differs: model.fallbacks`, or `missing`.
/// Values are never printed (they may hold the profile token).
#[must_use]
pub fn differing_fields(want: &Value, got: Option<&Value>) -> String {
    let Some(got) = got.filter(|v| !v.is_null()) else {
        return "missing".into();
    };
    let (Value::Object(w), Value::Object(g)) = (want, got) else {
        return "not an object".into();
    };
    let mut keys: Vec<&String> = w.keys().chain(g.keys()).collect();
    keys.sort();
    keys.dedup();
    let mut out = Vec::new();
    for k in keys {
        match (w.get(k), g.get(k)) {
            (a, b) if a == b => {}
            (Some(Value::Object(a)), Some(Value::Object(b))) => {
                let mut sub: Vec<&String> = a.keys().chain(b.keys()).collect();
                sub.sort();
                sub.dedup();
                for s in sub {
                    if a.get(s) != b.get(s) {
                        out.push(format!("{k}.{s}"));
                    }
                }
            }
            _ => out.push(k.clone()),
        }
    }
    format!("differs: {}", out.join(", "))
}

/// Whether `s` names the Mode 2 proxy provider: `batonly-mode2` itself or
/// a `batonly-mode2/...` model reference.
fn names_proxy(s: &str) -> bool {
    // Case and surrounding space are ignored: OpenClaw may normalise both.
    let s = s.trim().to_ascii_lowercase();
    s == PROXY_PROVIDER
        || s.strip_prefix(PROXY_PROVIDER)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// The first place under `v` (at `path`) whose key or string value names
/// the proxy provider, skipping the template's own two places.
fn find_proxy_ref(v: &Value, path: &mut Vec<String>, agent_id: &str) -> Option<String> {
    let skipped = |path: &[String], k: &str| match path {
        [a, e] if a == "agents" && e == "entries" => {
            crate::lockdown::openclaw_agent_id(k) == agent_id
        }
        [m, p] if m == "models" && p == "providers" => k == PROXY_PROVIDER,
        _ => false,
    };
    match v {
        Value::String(s) if names_proxy(s) => Some(path.join(".")),
        Value::Array(a) => a.iter().enumerate().find_map(|(i, x)| {
            path.push(format!("[{i}]"));
            let r = find_proxy_ref(x, path, agent_id);
            path.pop();
            r
        }),
        Value::Object(o) => o.iter().find_map(|(k, x)| {
            if skipped(path, k) {
                return None;
            }
            path.push(k.clone());
            let r = if names_proxy(k) {
                Some(path.join("."))
            } else {
                find_proxy_ref(x, path, agent_id)
            };
            path.pop();
            r
        }),
        _ => None,
    }
}

/// Check that only the shared agent uses the Mode 2 proxy: nothing in the
/// whole config, keys included (a model alias map such as
/// `agents.defaults.models`), names `batonly-mode2` or a `batonly-mode2/`
/// model, except the shared agent's entry and the provider itself. Anything
/// else could spend A's key on B's own agents, hooks or jobs.
///
/// # Errors
///
/// [`TemplateError::Mismatch`] naming where.
pub fn check_proxy_refs(config: &Value, agent_id: &str) -> Result<(), TemplateError> {
    match find_proxy_ref(config, &mut Vec::new(), agent_id) {
        None => Ok(()),
        Some(at) => Err(TemplateError::Mismatch(format!(
            "{at} names the Batonly Mode 2 proxy ({PROXY_PROVIDER}); only the shared agent may use it"
        ))),
    }
}

/// Check that OpenClaw can run no heartbeat turns on the shared agent in
/// `config` (the gateway's live config; the lockdown checks the file):
/// [`crate::lockdown::openclaw_heartbeat_problem`].
///
/// # Errors
///
/// [`TemplateError::Mismatch`] naming why.
pub fn check_heartbeat(
    config: &Value,
    agent_id: &str,
    era: HeartbeatEra,
) -> Result<(), TemplateError> {
    match crate::lockdown::openclaw_heartbeat_problem(config, agent_id, era) {
        Some(p) => Err(TemplateError::Mismatch(p)),
        None => Ok(()),
    }
}

/// B's config as OpenClaw's write of the shared entry leaves it, for the
/// heartbeat rules: the entry added, and (in [`HeartbeatEra::Runner`];
/// 2026.11.5 pins nothing, its schema has no heartbeat block)
/// `agents.defaults.heartbeat.agentId` pinned the way 2026.11.3 pins it (`prepareConfigWriteTopology`,
/// `materializeLegacyDefaultAgentRoles`): only when the write takes the
/// roster from one entry to several, to that entry, and only when no entry
/// has its own `heartbeat` and `agents.defaults.heartbeat` is absent (a
/// `null` is not absent). Other pins (a legacy roster owner) are not
/// modelled, which can only refuse more.
#[must_use]
pub fn planned_after_write(current: &Value, agent_id: &str, era: HeartbeatEra) -> Value {
    let mut planned = current.clone();
    let Some(root) = planned.as_object_mut() else {
        return planned;
    };
    let agents = root.entry("agents").or_insert_with(|| json!({}));
    let Some(agents) = agents.as_object_mut() else {
        return planned;
    };
    // A fresh install's roster (`applyImplicitAgentRosterDefaults`): when
    // ownership is not explicit, there is no non-empty `agents.list` and
    // `agents.entries` is absent or `{}`, OpenClaw's write starts from
    // `entries: {main: {}}`, so adding the shared entry goes from one entry
    // to two and pins heartbeat to `main`.
    let implicit = agents.get("ownership").and_then(Value::as_str) != Some("explicit")
        && agents
            .get("list")
            .is_none_or(|l| l.as_array().is_some_and(Vec::is_empty))
        && agents
            .get("entries")
            .is_none_or(|e| e.as_object().is_some_and(serde_json::Map::is_empty));
    if implicit {
        agents.remove("list");
        agents.insert("entries".to_owned(), json!({ "main": {} }));
    }
    let entries = agents.entry("entries").or_insert_with(|| json!({}));
    let Some(entries) = entries.as_object_mut() else {
        return planned;
    };
    let before: Vec<String> = entries
        .iter()
        .filter(|(_, e)| e.is_object())
        .map(|(id, _)| id.clone())
        .collect();
    let id = crate::lockdown::openclaw_agent_id(agent_id);
    let adds = !before
        .iter()
        .any(|b| crate::lockdown::openclaw_agent_id(b) == id);
    entries
        .entry(agent_id.to_owned())
        .or_insert_with(|| json!({}));
    let own_block = entries
        .values()
        .any(|e| e.get("heartbeat").is_some_and(crate::lockdown::js_truthy));
    let defaults = agents.entry("defaults").or_insert_with(|| json!({}));
    if era == HeartbeatEra::Runner
        && adds
        && before.len() == 1
        && !own_block
        && let Some(d) = defaults.as_object_mut()
        && !d.contains_key("heartbeat")
    {
        d.insert(
            "heartbeat".to_owned(),
            json!({ "agentId": crate::lockdown::openclaw_agent_id(&before[0]) }),
        );
    }
    planned
}

/// Before the template is written: refuse when B's config, as OpenClaw's
/// write would leave it ([`planned_after_write`]), could run heartbeat
/// turns on the shared agent ([`crate::lockdown::openclaw_heartbeat_problem`]).
/// Checked before writing because the write hot-reloads: a refusal after it
/// would leave the entry, and its heartbeats, running.
///
/// # Errors
///
/// [`TemplateError::Input`] naming why.
pub fn check_heartbeat_before_write(
    current: &Value,
    agent_id: &str,
    era: HeartbeatEra,
) -> Result<(), TemplateError> {
    match crate::lockdown::openclaw_heartbeat_problem(
        &planned_after_write(current, agent_id, era),
        agent_id,
        era,
    ) {
        Some(p) => Err(TemplateError::Input(format!(
            "{p}; not writing the shared agent's entry"
        ))),
        None => Ok(()),
    }
}

/// The warning to print (on the connector's stderr only) when `config`
/// has OpenClaw's recurring heartbeat on for any of B's own agents: those
/// unattended turns spend B's own model key (#183, seen in the #39 gate).
/// Batonly never changes B's own agents, so it names the setting B can
/// change. `None` when no agent but the shared one would run them (the
/// lockdown refuses that case) or every cadence is off, and always in
/// [`HeartbeatEra::Retired`]: OpenClaw 2026.11.5 runs no heartbeat, and
/// B's own proactive automations are B's to manage.
#[must_use]
pub fn heartbeat_warning(config: &Value, agent_id: &str, era: HeartbeatEra) -> Option<String> {
    use crate::lockdown::HeartbeatRule;
    if era == HeartbeatEra::Retired {
        return None;
    }
    let (agents, rule) = crate::lockdown::openclaw_heartbeat_agents(config);
    let shared = crate::lockdown::openclaw_agent_id(agent_id);
    let on: Vec<(String, String)> = agents
        .iter()
        .filter(|a| **a != shared)
        .filter_map(|a| {
            crate::lockdown::openclaw_heartbeat_every(config, a).map(|every| (a.clone(), every))
        })
        .collect();
    let first = on.first()?.0.clone();
    let list: Vec<String> = on.iter().map(|(a, e)| format!("{a} every {e}")).collect();
    // The setting that turns it off without enrolling every agent (an
    // `agents.defaults.heartbeat` without `agentId` would, and the lockdown
    // refuses that).
    let fix = match rule {
        HeartbeatRule::Entries => {
            "agents.entries.<id>.heartbeat.every: \"0m\" for each of them".to_owned()
        }
        HeartbeatRule::SystemAgent => format!(
            "agents.defaults.heartbeat: {{agentId: \"{first}\", every: \"0m\"}} (with the agentId: without it every agent, the shared one too, runs heartbeats, and the connector refuses that)"
        ),
        HeartbeatRule::DefaultsAgentId | HeartbeatRule::EveryAgent => {
            "agents.defaults.heartbeat.every: \"0m\"".to_owned()
        }
    };
    Some(format!(
        "OpenClaw heartbeat is on for B's own agent ({}): these unattended turns spend B's own model key, not a peer's. Batonly does not change B's own agents; to turn heartbeat off, set {fix}",
        list.join(", ")
    ))
}

/// `channels.a2a` for these peers (name → token). A peer entry is only
/// the inbound `token`: never a `url` or `outboundToken`, which would give
/// OpenClaw an outbound A2A route to A (#183: B's heartbeat once tried to
/// send to A's peer and failed only for want of a URL).
#[must_use]
pub fn a2a_channel(agent_id: &str, peers: &BTreeMap<String, String>) -> Value {
    let peers: serde_json::Map<String, Value> = peers
        .iter()
        .map(|(n, t)| (n.clone(), json!({ "token": t })))
        .collect();
    json!({
        "enabled": true,
        "replyTimeoutMs": REPLY_TIMEOUT_MS,
        "exposeAgents": [agent_id],
        "peers": peers,
    })
}

/// The two bindings that route A2A to the shared agent, in the order the
/// patch writes them (first in `bindings`):
/// - one for the A2A channel's one account (`default`): OpenClaw 2026.11.3
///   (`resolveAgentRoute`) tries the account-scoped bindings before the
///   channel-wide ones, and within a tier takes the first in source order;
/// - one channel-wide (`*`): without a channel-wide binding for an enabled
///   channel, OpenClaw's config write adds one to the default agent
///   (`materializeLegacyDefaultAgentRoles`), B's own.
#[must_use]
pub fn a2a_bindings(agent_id: &str) -> [Value; 2] {
    [
        json!({ "agentId": agent_id, "match": { "channel": "a2a", "accountId": "default" } }),
        json!({ "agentId": agent_id, "match": { "channel": "a2a", "accountId": "*" } }),
    ]
}

/// Why the template cannot be written or does not hold.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TemplateError {
    /// A value the connector would write is unusable.
    #[error("cannot write the OpenClaw template: {0}")]
    Input(String),
    /// The config on disk is unreadable.
    #[error("cannot read the OpenClaw config: {0}")]
    Read(String),
    /// The config differs from the template.
    #[error("OpenClaw config does not match the template: {0}")]
    Mismatch(String),
    /// The gateway answered a live check with something that cannot be
    /// checked (an error such as `UNAUTHORIZED`, output that is not JSON).
    #[error("cannot verify what the OpenClaw gateway runs: {0}")]
    LiveCheck(String),
    /// The lockdown refused the agent.
    #[error(transparent)]
    Lockdown(#[from] LockdownError),
    /// The OpenClaw release is outside the reviewed range
    /// ([`super::unreviewed_version`]); the text starts with its code.
    #[error("{0}")]
    Unreviewed(String),
}

/// The shared workspace for `agent_id` under `root`, created (mode 0700 on
/// Unix) and returned as its canonical path (on Windows in its plain
/// `X:\...` form, never `\\?\`: [`canonical_plain`]), with the skill disclosure
/// block at the top of its `AGENTS.md` ([`ensure_disclosure_block`], #424).
///
/// # Errors
///
/// [`TemplateError::Input`] if it cannot be created, its path holds `$`,
/// or its `AGENTS.md` cannot be written.
pub fn ensure_workspace(root: &Path, agent_id: &str) -> Result<PathBuf, TemplateError> {
    let root = canonical_plain(root)
        .map_err(|e| TemplateError::Input(format!("workspace root {}: {e}", root.display())))?;
    let ws = root.join(OPENCLAW_SHARED_WORKSPACE_DIR).join(agent_id);
    refuse_linked_workspace(&root, agent_id)?;
    std::fs::create_dir_all(&ws)
        .map_err(|e| TemplateError::Input(format!("workspace {}: {e}", ws.display())))?;
    // Again after creating: the adapter replaces `<workspace>/skills/`
    // (#427), which must never reach through a link into B's files.
    refuse_linked_workspace(&root, agent_id)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for d in [ws.parent().unwrap_or(&ws), &ws] {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| TemplateError::Input(format!("workspace {}: {e}", d.display())))?;
        }
    }
    let ws = canonical_plain(&ws)
        .map_err(|e| TemplateError::Input(format!("workspace {}: {e}", ws.display())))?;
    let text = ws
        .to_str()
        .ok_or_else(|| TemplateError::Input("workspace path is not UTF-8".into()))?;
    if text.contains('$') {
        return Err(TemplateError::Input(
            "workspace path contains '$' (the template has no substitution)".into(),
        ));
    }
    ensure_disclosure_block(&ws)?;
    Ok(ws)
}

/// Remove memory dreaming's output from `agent_id`'s shared workspace under
/// `root` (#428, [`crate::lockdown::purge_openclaw_dreaming`]), and say on
/// stderr what went. Only a workspace reached without a symbolic link is
/// touched: `<root>/batonly-shared` and the workspace itself must be plain
/// directories (the on-disk check refuses anything else anyway). The
/// workspace is the connector's: B does not edit it, so its `MEMORY.md` is
/// dreaming's promotion, not B's notes; the shared agent's persona belongs
/// in its `AGENTS.md` or `SOUL.md`.
///
/// # Errors
///
/// [`TemplateError::Input`] if something there cannot be removed.
pub fn purge_dreaming(root: &Path, agent_id: &str) -> Result<Vec<String>, TemplateError> {
    let root = canonical_plain(root)
        .map_err(|e| TemplateError::Input(format!("workspace root {}: {e}", root.display())))?;
    let parent = root.join(OPENCLAW_SHARED_WORKSPACE_DIR);
    let ws = parent.join(agent_id);
    for d in [&parent, &ws] {
        match std::fs::symlink_metadata(d) {
            Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
            // Missing, a link, or not a directory: nothing to purge here.
            _ => return Ok(Vec::new()),
        }
    }
    let removed = crate::lockdown::purge_openclaw_dreaming(&ws).map_err(|e| {
        TemplateError::Input(format!(
            "removing memory dreaming's files from {}: {e}",
            ws.display()
        ))
    })?;
    if !removed.is_empty() {
        batonly_core::elog!(
            "batonly-connector: removed OpenClaw memory dreaming's files from the shared workspace {} ({}): they held requesters' turns (#428)",
            ws.display(),
            removed.join(", ")
        );
    }
    Ok(removed)
}

/// The bootstrap file that carries the skill disclosure rule (#424).
/// OpenClaw 2026.11.3 has no config key for an agent's system prompt (its
/// agent entry schema, `zod-schema.core` `AgentEntryBaseSchema` and
/// `zod-schema.agent-runtime` `AgentEntrySchema`, has none, and the
/// per-group `systemPrompt` is not on the A2A channel), but it puts the
/// workspace's `AGENTS.md` into every session's prompt, peer sessions
/// included (`workspace` `filterBootstrapFilesForSession`), and only seeds
/// its own `AGENTS.md` when the file is missing.
pub const AGENTS_MD: &str = "AGENTS.md";

/// The `AGENTS.md` a new shared workspace gets below the disclosure block
/// (#424): a short text Batonly wrote for a shared agent (do the
/// requester's task; no files, memory or scheduling; nothing about this
/// computer or its owner), in place of OpenClaw's own template, which is
/// written for a personal agent (memory files, `BOOTSTRAP.md`, proactive
/// automations, notes on hosts and devices) and contradicted the lockdown
/// (#428 purges and refuses memory files). A workspace OpenClaw seeded
/// before #424 keeps its text below the block: the connector rewrites only
/// the block.
pub const SHARED_AGENTS_MD: &str = include_str!("shared_agents_md.txt");

/// Where [`ensure_disclosure_block`] keeps the old `AGENTS.md` when its
/// rewrite removes more than a pristine block, or the file is not UTF-8:
/// the newest here, earlier ones as `AGENTS.md.batonly-bak.1` (the one
/// before) up to [`AGENTS_MD_BACKUPS`] in all.
pub const AGENTS_MD_BACKUP: &str = "AGENTS.md.batonly-bak";
/// How many `AGENTS.md` backups are kept ([`AGENTS_MD_BACKUP`]).
pub const AGENTS_MD_BACKUPS: usize = 5;

/// The name of backup `i` (0: the newest).
fn backup_name(i: usize) -> String {
    if i == 0 {
        AGENTS_MD_BACKUP.to_owned()
    } else {
        format!("{AGENTS_MD_BACKUP}.{i}")
    }
}

/// Keep `bytes` (the old `AGENTS.md`) as the newest backup: the earlier
/// ones move down a number (the oldest beyond [`AGENTS_MD_BACKUPS`] goes),
/// so none is replaced silently. Written owner-writable whatever the old
/// file's permissions, so a read-only `AGENTS.md` does not leave a backup
/// a later rotation can't move (Windows).
fn backup_agents_md(ws: &Path, bytes: &[u8]) -> Result<(), TemplateError> {
    let io = |p: &Path, e: std::io::Error| TemplateError::Input(format!("{}: {e}", p.display()));
    let oldest = ws.join(backup_name(AGENTS_MD_BACKUPS - 1));
    match std::fs::remove_file(&oldest) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io(&oldest, e)),
    }
    for i in (0..AGENTS_MD_BACKUPS - 1).rev() {
        let from = ws.join(backup_name(i));
        if std::fs::symlink_metadata(&from).is_ok() {
            let to = ws.join(backup_name(i + 1));
            std::fs::rename(&from, &to).map_err(|e| io(&from, e))?;
        }
    }
    replace_file(ws, AGENTS_MD_BACKUP, bytes, None)
}

/// `AGENTS.md` in the workspace `ws`: its bytes and permissions, or `None`
/// when it does not exist yet. A symlink or anything but a regular file is
/// refused, so the connector never writes, or trusts, a file outside the
/// workspace.
fn read_agents_md(ws: &Path) -> Result<Option<(Vec<u8>, std::fs::Permissions)>, TemplateError> {
    let p = ws.join(AGENTS_MD);
    match std::fs::symlink_metadata(&p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(TemplateError::Input(format!("{}: {e}", p.display()))),
        Ok(m) if !m.file_type().is_file() => Err(TemplateError::Mismatch(format!(
            "{} is a symlink or not a regular file; it must be the workspace's own file (it carries the skill disclosure rule, #424)",
            p.display()
        ))),
        Ok(m) => std::fs::read(&p)
            .map(|t| Some((t, m.permissions())))
            .map_err(|e| TemplateError::Input(format!("{}: {e}", p.display()))),
    }
}

/// Put the skill disclosure block ([`crate::disclosure::agents_md_block`])
/// at the top of the shared workspace's `AGENTS.md`. Runs on every
/// connector start, so an install from before #424 gets the block on its
/// first start after the upgrade.
///
/// - A missing `AGENTS.md` (a new workspace) is written as the block above
///   [`SHARED_AGENTS_MD`], and the workspace is made a git repository as
///   OpenClaw makes a new one ([`git_init`]): OpenClaw only does that for a
///   workspace with none of its bootstrap files, which this one no longer
///   is, and without it the prompt's `repo=` could name a repository above
///   the data directory (R7).
/// - An existing one keeps its text below the block
///   ([`crate::disclosure::with_agents_md_block`]: every block in it is
///   taken out first, markers counting only as whole lines; any line ends;
///   a leading byte-order mark dropped). When that removes more than a
///   pristine block (an edited block with what B put inside it, a lone
///   marker), the old file is kept first as [`AGENTS_MD_BACKUP`].
/// - One that is not UTF-8 is kept as [`AGENTS_MD_BACKUP`] and replaced by
///   the block above [`SHARED_AGENTS_MD`], so the agent serves rather than
///   failing every start; the connector says so on stderr.
/// - Nothing is written when the file already starts with the block.
///
/// Each file is written to a new temporary file (never following a link
/// there), with the old file's permissions, then renamed into place.
///
/// # Errors
///
/// [`TemplateError`] if `AGENTS.md` is a symlink or cannot be read or
/// written.
pub fn ensure_disclosure_block(ws: &Path) -> Result<(), TemplateError> {
    let Some((bytes, perms)) = read_agents_md(ws)? else {
        git_init(ws);
        let new = crate::disclosure::with_agents_md_block(SHARED_AGENTS_MD)
            .map_or_else(|| SHARED_AGENTS_MD.to_owned(), |r| r.text);
        return replace_file(ws, AGENTS_MD, new.as_bytes(), None);
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        backup_agents_md(ws, &bytes)?;
        batonly_core::elog!(
            "batonly-connector: warning: {} is not UTF-8; kept as {} and written again with the connector's text (#424)",
            ws.join(AGENTS_MD).display(),
            AGENTS_MD_BACKUP
        );
        let new = crate::disclosure::with_agents_md_block(SHARED_AGENTS_MD)
            .map_or_else(|| SHARED_AGENTS_MD.to_owned(), |r| r.text);
        return replace_file(ws, AGENTS_MD, new.as_bytes(), Some(perms));
    };
    let Some(r) = crate::disclosure::with_agents_md_block(text) else {
        return Ok(());
    };
    if r.removed_other {
        backup_agents_md(ws, &bytes)?;
        batonly_core::elog!(
            "batonly-connector: warning: {} had an edited skill disclosure block (or a stray marker); the block is restored on top and the old file kept as {} (#424)",
            ws.join(AGENTS_MD).display(),
            AGENTS_MD_BACKUP
        );
    }
    replace_file(ws, AGENTS_MD, r.text.as_bytes(), Some(perms))
}

/// `git init` in `ws`, without B's keys' variables, `GIT_DIR` or
/// `GIT_WORK_TREE` in its environment.
fn git_init_command(ws: &Path) -> std::process::Command {
    let mut git = std::process::Command::new("git");
    crate::starter::scrub_env(&mut git);
    // `CREATE_NO_WINDOW`: no console flash when the app starts git.
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut git, 0x0800_0000);
    git.arg("init")
        .current_dir(ws)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE");
    git
}

/// `git init` in `ws` when it has no `.git`, as OpenClaw 2026.11.3 does for
/// a new workspace (`workspace-git` `ensureGitRepo`: plain `git init` in the
/// workspace, a 10 s timeout, no commit, every failure ignored, so no git
/// means no repository). `GIT_DIR` and `GIT_WORK_TREE` are cleared so the
/// connector's environment cannot point it elsewhere.
fn git_init(ws: &Path) {
    if std::fs::symlink_metadata(ws.join(".git")).is_ok() {
        return;
    }
    let child = git_init_command(ws)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    let Ok(mut child) = child else {
        return;
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return,
            Ok(None) if std::time::Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return;
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(20)),
        }
    }
}

/// Replace `ws/name` with `bytes`: written to a temporary file created new
/// (`O_NOFOLLOW` and mode 0600 on Unix, so a planted link or file there is
/// never written through), given `perms` (the old file's) when known, then
/// renamed over `name`.
fn replace_file(
    ws: &Path,
    name: &str,
    bytes: &[u8],
    perms: Option<std::fs::Permissions>,
) -> Result<(), TemplateError> {
    use std::io::Write as _;
    let p = ws.join(name);
    let tmp = ws.join(format!(".{name}.batonly-tmp"));
    let io = |e: std::io::Error| TemplateError::Input(format!("{}: {e}", p.display()));
    // A leftover from a crash (or anything planted there) is unlinked,
    // never followed.
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io(e)),
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let written = (|| {
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        if let Some(perms) = perms {
            f.set_permissions(perms)?;
        }
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, &p)
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(io(e));
    }
    Ok(())
}

/// The readiness half of [`ensure_disclosure_block`]: the shared
/// workspace's `AGENTS.md` starts with the block, exactly once.
///
/// # Errors
///
/// [`TemplateError::Mismatch`] when it does not (removed or edited since
/// the connector started: the next start restores it), or `AGENTS.md` is a
/// symlink; [`TemplateError::Input`] when it cannot be read.
pub fn check_disclosure_block(ws: &Path) -> Result<(), TemplateError> {
    let bytes = read_agents_md(ws)?.map(|(t, _)| t).unwrap_or_default();
    if std::str::from_utf8(&bytes).is_ok_and(crate::disclosure::has_agents_md_block) {
        return Ok(());
    }
    Err(TemplateError::Mismatch(format!(
        "{} does not start with the connector's skill disclosure block (#424); restart the connector to restore it",
        ws.join(AGENTS_MD).display()
    )))
}

/// Whether the workspace `ws`'s `AGENTS.md` starts with a block this
/// connector or an earlier one wrote, unedited
/// ([`crate::disclosure::has_pristine_agents_md_block`]): the current block
/// ([`check_disclosure_block`]) or the one from before C22. What marks a
/// copy's workspace the connector wrote; a symlinked or unreadable
/// `AGENTS.md` is not one.
#[must_use]
pub fn holds_connector_block(ws: &Path) -> bool {
    read_agents_md(ws).ok().flatten().is_some_and(|(t, _)| {
        std::str::from_utf8(&t).is_ok_and(crate::disclosure::has_pristine_agents_md_block)
    })
}

/// Refuse when `<root>/batonly-shared` or `<root>/batonly-shared/<id>`
/// exists as anything but a real directory (a symbolic link to B's own
/// workspace, say): the connector writes and removes files there.
fn refuse_linked_workspace(root: &Path, agent_id: &str) -> Result<(), TemplateError> {
    let parent = root.join(OPENCLAW_SHARED_WORKSPACE_DIR);
    for d in [parent.clone(), parent.join(agent_id)] {
        match std::fs::symlink_metadata(&d) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(TemplateError::Input(format!(
                    "{} is a link or not a directory; the shared workspace must be the connector's own directory",
                    d.display()
                )));
            }
            Err(e) => {
                return Err(TemplateError::Input(format!("{}: {e}", d.display())));
            }
        }
    }
    Ok(())
}

/// A config merge patch that writes the template into `current` (B's
/// config), and the paths that must be replaced, not merged.
///
/// B's other bindings stay; any binding that routes `a2a` (the channel name
/// as OpenClaw normalises it, any account or peer) or names the shared
/// agent (its ID as OpenClaw normalises it) is replaced by the template's
/// one. `bindings` is an array,
/// which a merge patch replaces whole, so this is a read-modify-write: a
/// binding B adds between the read and the gateway applying the patch is
/// lost. The gateway applies the patch guarded by the hash of the config it
/// read, which narrows the window to the CLI's own read; the adapter only
/// writes at start and on peer changes, and verifies the result.
///
/// # Errors
///
/// [`TemplateError::Input`] if a token, name or path holds `$`.
pub fn patch(
    current: &Value,
    agent_id: &str,
    workspace: &str,
    peers: &BTreeMap<String, String>,
    mode2: Option<&ProxyEndpoint>,
) -> Result<(Value, Vec<String>), TemplateError> {
    patch_with_slots(current, agent_id, workspace, peers, mode2, None, &[])
}

/// B's bindings that stay: none for the shared agent, the connector's own
/// slot bindings, or A2A routes.
fn kept_bindings(current: &Value, agent_id: &str) -> Vec<Value> {
    current
        .get("bindings")
        .and_then(Value::as_array)
        .map(|b| {
            b.iter()
                .filter(|b| {
                    let agent = b.get("agentId").and_then(Value::as_str);
                    // Only the connector's own slot bindings go: any other
                    // binding naming a slot stays, and the checks refuse it.
                    let slot_binding = agent.is_some_and(|a| {
                        slot_index(a).is_some() && **b == super::slots::slot_binding(a)
                    });
                    !agent.is_some_and(|a| names_agent(a, agent_id))
                        && !slot_binding
                        && !openclaw_binding_routes_a2a(b)
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

/// [`patch`], with the Mode 3 slots ([`super::slots`]): each slot's entry
/// (its current one, [`SlotTemplate`]'s first), its binding (after the
/// shared agent's), its peer, and `exposeAgents` with the slots. Slot
/// entries outside the pool (`rh-slot-<k>`, a smaller pool now, or no pool)
/// are removed: the connector owns that namespace.
///
/// # Errors
///
/// As [`patch`].
#[allow(clippy::too_many_arguments, clippy::too_many_lines)] // one template
pub fn patch_with_slots(
    current: &Value,
    agent_id: &str,
    workspace: &str,
    peers: &BTreeMap<String, String>,
    mode2: Option<&ProxyEndpoint>,
    slots: Option<&SlotTemplate>,
    skills: &[String],
) -> Result<(Value, Vec<String>), TemplateError> {
    if let Some(k) = skills.iter().find(|k| !crate::shared_skills::valid_name(k)) {
        return Err(TemplateError::Input(format!("{k:?} is not a skill name")));
    }
    if let Some(e) = mode2 {
        check_endpoint(e)?;
    }
    let dollar = std::iter::once(workspace)
        .chain(std::iter::once(agent_id))
        .chain(peers.iter().flat_map(|(n, t)| [n.as_str(), t.as_str()]))
        .any(|s| s.contains('$'));
    if dollar {
        return Err(TemplateError::Input(
            "a value contains '$' (the template has no substitution)".into(),
        ));
    }
    let mut bindings = kept_bindings(current, agent_id);
    let mut entries = serde_json::Map::new();
    entries.insert(
        agent_id.to_owned(),
        shared_entry_for(current, agent_id, workspace, mode2, skills),
    );
    let mut replace = vec![format!("agents.entries.{agent_id}")];
    // Slot entries the connector left (a larger pool, or Mode 3 now off)
    // are removed; anything else in the slot namespace is B's own agent,
    // which is refused, never deleted.
    for (k, e) in current
        .pointer("/agents/entries")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        if slot_index(k).is_none() || slots.is_some_and(|t| t.has(k)) {
            continue;
        }
        if !super::slots::looks_like_batonly_slot(k, e) {
            return Err(TemplateError::Input(
                crate::lockdown::openclaw_reserved_agent_refusal(k),
            ));
        }
        entries.insert(k.clone(), Value::Null);
    }
    // Any other agent of B's with a reserved ID is refused here, before
    // anything is written: the connector leaves reserved IDs out of every
    // agent-to-agent list, so B is told to rename it instead.
    if let Some(k) = reserved_agent_of_b(current, agent_id, slots) {
        return Err(TemplateError::Input(
            crate::lockdown::openclaw_reserved_agent_refusal(&k),
        ));
    }
    let mut a2a = a2a_channel(agent_id, peers);
    if let Some(t) = slots {
        for (slot, accept) in &t.entries {
            if dollar_free(&accept[0]).is_err() {
                return Err(TemplateError::Input(format!(
                    "slot {slot}'s entry contains '$' (the template has no substitution)"
                )));
            }
            entries.insert(slot.clone(), accept[0].clone());
            replace.push(format!("agents.entries.{slot}"));
            bindings.push(super::slots::slot_binding(slot));
        }
        a2a["exposeAgents"] = super::slots::exposed(agent_id, t);
        if let Some(p) = a2a.get_mut("peers").and_then(Value::as_object_mut) {
            for (n, tok) in &t.peers {
                p.insert(n.clone(), json!({ "token": tok }));
            }
        }
    }
    bindings.splice(0..0, a2a_bindings(agent_id));
    let mut patch = json!({
        "agents": { "ownership": "explicit", "entries": entries },
        "bindings": bindings,
        "channels": { "a2a": a2a },
    });
    replace.push("channels.a2a".to_owned());
    dreaming_off(&mut patch, &mut replace);
    a2a_allow(&mut patch, &mut replace, current, agent_id);
    match mode2 {
        Some(e) => {
            patch["models"] = json!({ "providers": { PROXY_PROVIDER: proxy_provider(e) } });
            replace.push(format!("models.providers.{PROXY_PROVIDER}"));
        }
        // Back in Mode 1: remove an earlier Mode 2 run's provider.
        None if current
            .pointer(&format!("/models/providers/{PROXY_PROVIDER}"))
            .is_some() =>
        {
            patch["models"] = json!({ "providers": { PROXY_PROVIDER: null } });
        }
        None => {}
    }
    // Mode 3: the idle slots' dead-end provider; removed with Mode 3 off.
    let idle = super::slots::IDLE_PROVIDER;
    if slots.is_some() {
        patch["models"]["providers"][idle] = super::slots::idle_provider();
        replace.push(format!("models.providers.{idle}"));
    } else if current
        .pointer(&format!("/models/providers/{idle}"))
        .is_some()
    {
        patch["models"]["providers"][idle] = Value::Null;
    }
    // Mode 3: each slot's own provider is what the pool says now (the
    // attempt's, or none); a slot provider the pool does not have (a larger
    // pool before, another spelling, or Mode 3 now off) is removed. The
    // `batonly-mode3-` provider names are the connector's.
    let current_providers: Vec<&String> = current
        .pointer("/models/providers")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|p| p.keys())
        .collect();
    for k in &current_providers {
        let stray = k
            .trim()
            .to_ascii_lowercase()
            .starts_with(super::slots::SLOT_PROVIDER_PREFIX)
            && slots.is_none_or(|t| t.provider_accept(k).is_none());
        if stray {
            patch["models"]["providers"][k.as_str()] = Value::Null;
        }
    }
    if let Some(t) = slots {
        for name in t.provider_names() {
            let first = t
                .provider_accept(&name)
                .and_then(|a| a.into_iter().next())
                .flatten();
            match first {
                Some(p) => {
                    dollar_free(&p).map_err(|()| {
                        TemplateError::Input(format!(
                            "models.providers.{name} contains '$' (the template has no substitution)"
                        ))
                    })?;
                    patch["models"]["providers"][name.as_str()] = p;
                    replace.push(format!("models.providers.{name}"));
                }
                None if current_providers.iter().any(|k| **k == name) => {
                    patch["models"]["providers"][name.as_str()] = Value::Null;
                }
                None => {}
            }
        }
    }
    Ok((patch, replace))
}

/// C62: the lookup tool in B's OpenClaw, as the agent's lookups say. With
/// `lookup`, `mcp` becomes exactly the tool's one server and every agent of
/// B's own (outside Batonly's part of the namespace) gets the tool's name
/// added to its own `tools.deny`, the rest of its entry unchanged: the
/// server is known to the whole of OpenClaw. Without, the connector's
/// server is removed and the name taken out of those lists again. An `mcp`
/// that holds any other server is B's own and is left as it is (the
/// lockdown refuses it before anything is written,
/// [`crate::lockdown::openclaw_kept_settings_problems`]). `current` is B's
/// config without the copies.
pub fn lookup_patch(
    current: &Value,
    agent_id: &str,
    lookup: Option<&crate::lookup::give::Launch>,
    patch: &mut Value,
    replace: &mut Vec<String>,
) {
    use crate::lookup::give::OPENCLAW_TOOLS;
    let mcp = current.get("mcp");
    if crate::lockdown::openclaw_mcp_is_batonly(mcp) {
        match lookup {
            Some(l) => {
                patch["mcp"] = l.openclaw_mcp();
                replace.push("mcp".to_owned());
            }
            None if mcp.is_some_and(|m| !m.is_null()) => patch["mcp"] = Value::Null,
            None => {}
        }
    }
    for (name, entry) in current
        .pointer("/agents/entries")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        if crate::lockdown::openclaw_batonly_agent(name, agent_id) || !entry.is_object() {
            continue;
        }
        let deny: Vec<Value> = entry
            .pointer("/tools/deny")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        // The page tool and web search (C63), each by its exact name.
        let ours = |v: &Value| v.as_str().is_some_and(|t| OPENCLAW_TOOLS.contains(&t));
        let has = |t: &str| deny.iter().any(|v| v.as_str() == Some(t));
        let want: Vec<Value> = if lookup.is_some() {
            let missing: Vec<Value> = OPENCLAW_TOOLS
                .iter()
                .filter(|t| !has(t))
                .map(|t| json!(t))
                .collect();
            if missing.is_empty() {
                continue;
            }
            deny.into_iter().chain(missing).collect()
        } else {
            if !deny.iter().any(ours) {
                continue;
            }
            deny.into_iter().filter(|v| !ours(v)).collect()
        };
        patch["agents"]["entries"][name.as_str()]["tools"]["deny"] = Value::Array(want);
        replace.push(format!("agents.entries.{name}.tools.deny"));
    }
}

/// C105 (#1851): `current` with what every start writes on the shared
/// agent itself, for the doctor's Lockdown line while no connector runs on
/// the data folder (Randy's scope): the shared agent's entry (as
/// [`shared_entry_for`] makes it with `workspace`; a stand-in for the
/// Mode 2 and skills details, which the start's own verify checks), its
/// bindings (the template's two first; every binding naming it in any
/// spelling taken out, every other binding left), the three switches
/// ([`crate::lockdown::openclaw_with_start_switches`]), and with `lookup`
/// (the agent's lookups on) the lookup tool's names added to B's own
/// agents' `tools.deny`, as [`lookup_patch`] adds them (with them off,
/// nothing of the lookup tool changes). Nothing else changes: other agents'
/// entries, gateway-wide settings, `channels`, `mcp` and B's other
/// bindings are judged as they are. The start writes each of these before
/// its own verify (`OpenClawAdapter::start`), which refuses before
/// serving.
#[must_use]
pub fn as_started_on_shared_agent(
    current: &Value,
    agent_id: &str,
    workspace: &str,
    lookup: Option<&crate::lookup::give::Launch>,
) -> Value {
    let mut v = with_shared_entry_and_bindings(current, agent_id, workspace);
    v = crate::lockdown::openclaw_with_start_switches(&v);
    if lookup.is_none() {
        return v;
    }
    let mut patch = json!({});
    let mut replace = Vec::new();
    lookup_patch(current, agent_id, lookup, &mut patch, &mut replace);
    if let Some(Value::Object(entries)) = patch.pointer("/agents/entries")
        && let Some(Value::Object(all)) = v.pointer_mut("/agents/entries")
    {
        for (name, p) in entries {
            if let (Some(deny), Some(Value::Object(e))) =
                (p.pointer("/tools/deny"), all.get_mut(name))
            {
                let tools = e.entry("tools").or_insert_with(|| json!({}));
                if !tools.is_object() {
                    *tools = json!({});
                }
                tools["deny"] = deny.clone();
            }
        }
    }
    v
}

/// `current` with the shared agent's entry and bindings as the start
/// writes them ([`as_started_on_shared_agent`], C105), and nothing else.
#[must_use]
pub fn with_shared_entry_and_bindings(current: &Value, agent_id: &str, workspace: &str) -> Value {
    let mut v = current.clone();
    if !v.is_object() {
        return v;
    }
    let entry = shared_entry_for(current, agent_id, workspace, None, &[]);
    let agents = v
        .as_object_mut()
        .map(|o| o.entry("agents").or_insert_with(|| json!({})))
        .filter(|a| a.is_object());
    if let Some(a) = agents {
        let entries = a
            .as_object_mut()
            .map(|o| o.entry("entries").or_insert_with(|| json!({})));
        if let Some(Value::Object(e)) = entries {
            e.insert(agent_id.to_owned(), entry);
        }
    }
    let others: Vec<Value> = current
        .get("bindings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|b| {
            !b.get("agentId")
                .and_then(Value::as_str)
                .is_some_and(|a| names_agent(a, agent_id))
        })
        .cloned()
        .collect();
    let mut bindings: Vec<Value> = a2a_bindings(agent_id).to_vec();
    bindings.extend(others);
    v["bindings"] = Value::Array(bindings);
    v
}

/// Memory dreaming and the `session-memory` hook off (#428): only the two
/// switches are written, replacing B's dreaming block and that hook's entry;
/// anything else under `plugins` or `hooks` stays, for the lockdown to
/// refuse rather than the connector to delete.
fn dreaming_off(patch: &mut Value, replace: &mut Vec<String>) {
    patch["plugins"] = crate::lockdown::openclaw_plugins_template();
    patch["hooks"] = crate::lockdown::openclaw_hooks_template();
    replace.push(format!(
        "plugins.entries.{OPENCLAW_MEMORY_PLUGIN}.config.dreaming"
    ));
    // The whole entry, so B's other keys under it go (a stale `config`
    // would keep the entry from being the bare disable marker).
    replace.push(format!(
        "plugins.entries.{}",
        crate::lockdown::OPENCLAW_DEEP_RESEARCH_PLUGIN
    ));
    replace.push(format!(
        "hooks.internal.entries.{}",
        crate::lockdown::OPENCLAW_SESSION_MEMORY_HOOK
    ));
}

/// The first `agents.entries` key of `config` that is in Batonly's
/// reserved agent namespace ([`crate::lockdown::openclaw_reserved_agents`])
/// without being the shared agent or a slot name (`rh-slot-<k>`: the pool's
/// are Batonly's, the others have their own checks): an agent of B's own
/// that has to be renamed.
fn reserved_agent_of_b(
    config: &Value,
    agent_id: &str,
    slots: Option<&SlotTemplate>,
) -> Option<String> {
    crate::lockdown::openclaw_reserved_agents(config, agent_id)
        .into_iter()
        .find(|k| slot_index(k).is_none() && !slots.is_some_and(|t| t.has(k)))
}

/// B's other agents keep reaching each other, never the shared one:
/// `tools.agentToAgent.allow` ([`crate::lockdown::openclaw_a2a_allow`];
/// the adapter puts in the list it wrote last, so its own list is derived
/// again).
fn a2a_allow(patch: &mut Value, replace: &mut Vec<String>, current: &Value, agent_id: &str) {
    patch["tools"] = json!({ "agentToAgent": {
        "allow": crate::lockdown::openclaw_a2a_allow(current, agent_id, None).list
    }});
    replace.push("tools.agentToAgent.allow".to_owned());
}

/// Whether any string in `v` holds `$`.
fn dollar_free(v: &Value) -> Result<(), ()> {
    match v {
        Value::String(s) if s.contains('$') => Err(()),
        Value::Array(a) => a.iter().try_for_each(dollar_free),
        Value::Object(o) => o.iter().try_for_each(|(k, x)| {
            if k.contains('$') {
                Err(())
            } else {
                dollar_free(x)
            }
        }),
        _ => Ok(()),
    }
}

/// The `channels.a2a` peers the connector did not make (their names): not
/// a requester's (`bt-…`) and not a Mode 3 slot's (`rh-slot-<k>`).
#[must_use]
pub fn foreign_peers(config: &Value) -> Vec<String> {
    config
        .pointer("/channels/a2a/peers")
        .and_then(Value::as_object)
        .map(|p| {
            p.keys()
                .filter(|n| !n.starts_with(PEER_PREFIX) && slot_index(n).is_none())
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

/// [`foreign_peers`] for a connector that holds per-requester copies: a
/// copy's peer (`rh-req-…`) is the connector's too. Whether each one is
/// exactly a copy's the connector holds is checked by
/// [`super::instances::check_instances`], never here.
#[must_use]
pub fn foreign_peers_beside_copies(config: &Value) -> Vec<String> {
    foreign_peers(config)
        .into_iter()
        .filter(|n| !n.starts_with(crate::instances::InstanceId::PREFIX))
        .collect()
}

/// Whether binding agent `a` is the shared agent `agent_id`, both as
/// OpenClaw normalises agent IDs.
fn names_agent(a: &str, agent_id: &str) -> bool {
    openclaw_agent_id(a) == openclaw_agent_id(agent_id)
}

/// Check that the only route to the shared agent, and the only `a2a`
/// route, is the template's bindings. The lockdown's binding check
/// (`lockdown::openclaw_bindings`) applies the same channel and agent
/// normalisation; change both together. A binding routes `a2a` when its
/// channel is `a2a` as OpenClaw normalises it (case and surrounding space
/// ignored), whatever its account or peer.
///
/// # Errors
///
/// [`TemplateError::Mismatch`] otherwise.
pub fn check_routes(config: &Value, agent_id: &str) -> Result<(), TemplateError> {
    let routes: Vec<(usize, &Value)> = config
        .get("bindings")
        .and_then(Value::as_array)
        .map(|b| {
            b.iter()
                .enumerate()
                .filter(|(_, b)| {
                    b.get("agentId")
                        .and_then(Value::as_str)
                        .is_some_and(|a| names_agent(a, agent_id))
                        || openclaw_binding_routes_a2a(b)
                })
                .collect()
        })
        .unwrap_or_default();
    let template = a2a_bindings(agent_id);
    let once = |t: &Value| routes.iter().filter(|(_, b)| *b == t).count() == 1;
    if routes.len() == template.len() && template.iter().all(once) {
        return Ok(());
    }
    let other: Vec<String> = routes
        .iter()
        .filter(|(_, b)| !template.contains(b))
        .map(|(i, _)| format!("bindings[{i}]"))
        .collect();
    let which = if other.is_empty() {
        "a template binding is missing or repeated".to_owned()
    } else {
        format!(
            "{} route{} a2a (in any spelling) or the shared agent",
            other.join(", "),
            if other.len() == 1 { "s" } else { "" }
        )
    };
    Err(TemplateError::Mismatch(format!(
        "bindings must route only a2a, through the template's two bindings, to the shared agent: {which}"
    )))
}

/// The peers (name → token) of `channels.a2a` that the connector made.
#[must_use]
pub fn batonly_peers(config: &Value) -> BTreeMap<String, String> {
    config
        .pointer("/channels/a2a/peers")
        .and_then(Value::as_object)
        .map(|p| {
            p.iter()
                .filter(|(n, _)| n.starts_with(PEER_PREFIX))
                .filter_map(|(n, c)| {
                    c.get("token")
                        .and_then(Value::as_str)
                        .map(|t| (n.clone(), t.to_owned()))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Check that the config text OpenClaw runs is the template for these
/// peers, then the lockdown on it and on disk, with the heartbeat rules of
/// `era`.
///
/// # Errors
///
/// [`TemplateError`] naming what differs.
pub fn verify(
    text: &str,
    config_dir: Option<&Path>,
    agent_id: &str,
    workspace: &str,
    peers: &BTreeMap<String, String>,
    mode2: Option<&ProxyEndpoint>,
    era: HeartbeatEra,
) -> Result<(), TemplateError> {
    verify_with_slots(
        text,
        config_dir,
        agent_id,
        workspace,
        peers,
        mode2,
        None,
        era,
        &[],
        GlobalToolsProfile::Refused,
        None,
    )
}

/// [`verify`] with the Mode 3 slots: the slot part is checked exactly
/// ([`super::slots::check_slots`]: each slot in one of its two shapes,
/// nothing else naming a slot), then taken out, and the rest is checked as
/// Phase 1 checks it. Without slots, no `rh-slot-<k>` entry may exist.
/// B's global `tools.profile` is judged by `profile` ([`GlobalToolsProfile`],
/// from the OpenClaw versions that touch the config; [`verify`] refuses it).
///
/// # Errors
///
/// As [`verify`].
#[allow(clippy::too_many_arguments)]
pub fn verify_with_slots(
    text: &str,
    config_dir: Option<&Path>,
    agent_id: &str,
    workspace: &str,
    peers: &BTreeMap<String, String>,
    mode2: Option<&ProxyEndpoint>,
    slots: Option<&SlotTemplate>,
    era: HeartbeatEra,
    skills: &[String],
    profile: GlobalToolsProfile,
    lookup: Option<&crate::lookup::give::Launch>,
) -> Result<(), TemplateError> {
    let mut root: Value = json5::from_str(text).map_err(|e| TemplateError::Read(e.to_string()))?;
    let stripped;
    let text = if let Some(t) = slots {
        super::slots::check_slots(&root, agent_id, t, era, false)?;
        root = super::slots::strip_slots(&root, t);
        stripped = serde_json::to_string(&root).map_err(|e| TemplateError::Read(e.to_string()))?;
        stripped.as_str()
    } else {
        if root
            .pointer(&format!(
                "/models/providers/{}",
                super::slots::IDLE_PROVIDER
            ))
            .is_some()
        {
            return Err(TemplateError::Mismatch(format!(
                "models.providers.{} is Mode 3's, but Mode 3 slots are off",
                super::slots::IDLE_PROVIDER
            )));
        }
        if let Some(k) = root
            .pointer("/models/providers")
            .and_then(Value::as_object)
            .and_then(|p| {
                p.keys().find(|k| {
                    k.trim()
                        .to_ascii_lowercase()
                        .starts_with(super::slots::SLOT_PROVIDER_PREFIX)
                })
            })
        {
            return Err(TemplateError::Mismatch(format!(
                "models.providers.{k:?} is a Mode 3 slot's, but Mode 3 slots are off"
            )));
        }
        if let Some(k) = root
            .pointer("/agents/entries")
            .and_then(Value::as_object)
            .and_then(|e| e.keys().find(|k| slot_index(k).is_some()))
        {
            return Err(TemplateError::Mismatch(format!(
                "agents.entries.{k} is a Mode 3 slot, but Mode 3 slots are off"
            )));
        }
        text
    };
    // An agent of B's own with a reserved ID (the slots are checked above).
    if let Some(k) = reserved_agent_of_b(&root, agent_id, slots) {
        return Err(TemplateError::Mismatch(
            crate::lockdown::openclaw_reserved_agent_refusal(&k),
        ));
    }
    let entry = root.pointer(&format!("/agents/entries/{agent_id}"));
    let want = shared_entry_for(&root, agent_id, workspace, mode2, skills);
    if entry != Some(&want) {
        return Err(TemplateError::Mismatch(format!(
            "agents.entries.{agent_id} is not exactly the template ({})",
            differing_fields(&want, entry)
        )));
    }
    let provider = root
        .pointer(&format!("/models/providers/{PROXY_PROVIDER}"))
        .filter(|v| !v.is_null());
    match (mode2, provider) {
        (Some(e), Some(p)) if *p == proxy_provider(e) => {}
        (None, None) => {}
        (Some(e), p) => {
            return Err(TemplateError::Mismatch(format!(
                "models.providers.{PROXY_PROVIDER} is not exactly the Mode 2 proxy (loopback, the [mode2] port and model, the profile token): {}",
                differing_fields(&proxy_provider(e), p)
            )));
        }
        (None, Some(_)) => {
            return Err(TemplateError::Mismatch(format!(
                "models.providers.{PROXY_PROVIDER} is left from Mode 2"
            )));
        }
    }
    check_proxy_refs(&root, agent_id)?;
    if let Some(p) = crate::lockdown::openclaw_dreaming_problem(&root)
        .or_else(|| crate::lockdown::openclaw_hooks_problem(&root, true))
    {
        return Err(TemplateError::Mismatch(p));
    }
    // B's other agents never reach the shared agent's sessions: the
    // connector's `tools.agentToAgent.allow` (or agent-to-agent off).
    if let Some(p) = crate::lockdown::openclaw_a2a_problem(&root) {
        return Err(TemplateError::Mismatch(p));
    }
    if root.pointer("/channels/a2a") != Some(&a2a_channel(agent_id, peers)) {
        return Err(TemplateError::Mismatch(
            "channels.a2a is not exactly the template (peers or settings differ)".into(),
        ));
    }
    check_routes(&root, agent_id)?;
    check_lookup_server(&root, lookup)?;
    lockdown_check(text, agent_id, config_dir, (era, profile), lookup)?;
    check_openclaw_workspace_on_disk(text, agent_id, config_dir)?;
    check_disclosure_block(Path::new(workspace))?;
    Ok(())
}

/// The lockdown on `text`, with the heartbeat rules, B's global tool
/// profile and the agent's lookups (C62) of this run.
fn lockdown_check(
    text: &str,
    agent_id: &str,
    config_dir: Option<&Path>,
    (era, profile): (HeartbeatEra, GlobalToolsProfile),
    lookup: Option<&crate::lookup::give::Launch>,
) -> Result<(), TemplateError> {
    SharedAgentTools::from_openclaw_config_with_lookup(
        text, agent_id, config_dir, era, profile, lookup,
    )
    .map_err(|e| TemplateError::Read(e.to_string()))?
    .check()?;
    Ok(())
}

/// C62: the lookup tool's server is in `root` exactly as the agent's
/// lookups say (the lockdown also accepts it absent, which would leave a
/// template from before lookups were turned on unwritten).
fn check_lookup_server(
    root: &Value,
    lookup: Option<&crate::lookup::give::Launch>,
) -> Result<(), TemplateError> {
    let mcp = root.get("mcp").filter(|m| !m.is_null());
    match (lookup, mcp) {
        (Some(l), Some(m)) if *m == l.openclaw_mcp() => Ok(()),
        (None, None) => Ok(()),
        (Some(_), _) => Err(TemplateError::Mismatch(
            "mcp is not exactly the lookup tool's one server (the agent's lookups are on)".into(),
        )),
        (None, Some(_)) => Err(TemplateError::Mismatch(
            "mcp holds an MCP server, but the agent's lookups are off".into(),
        )),
    }
}

/// [`verify_with_slots`] with per-requester copies (instances.md § 3.1):
/// the copy part is checked exactly ([`super::instances::check_instances`])
/// and each copy on disk ([`super::instances::check_copy_on_disk`]), then
/// taken out with the dead end put back as the Phase 1 shape it replaces
/// ([`super::instances::strip_instances`]), and the rest is checked as
/// [`verify_with_slots`] checks it. Without copies (`None`) it is exactly
/// [`verify_with_slots`]. With copies, call it holding the config lock the
/// copies' writes take ([`super::instances::OpenClawInstances::new`]), so
/// the file, the template and the disk are read in one state.
///
/// # Errors
///
/// As [`verify`].
#[allow(clippy::too_many_arguments)]
pub fn verify_with_instances(
    text: &str,
    config_dir: Option<&Path>,
    agent_id: &str,
    workspace: &str,
    peers: &BTreeMap<String, String>,
    mode2: Option<&ProxyEndpoint>,
    slots: Option<&SlotTemplate>,
    era: HeartbeatEra,
    skills: &[String],
    instances: Option<(&super::instances::InstanceTemplate, &Path)>,
    profile: GlobalToolsProfile,
    lookup: Option<&crate::lookup::give::Launch>,
) -> Result<(), TemplateError> {
    verify_with_instances_in(
        text, config_dir, agent_id, workspace, peers, mode2, slots, era, skills, instances,
        profile, true, lookup,
    )
}

/// [`verify_with_instances`] without the copies' skill files: the adapter's
/// whole-runtime check, which a copy's changed skill file must not fail (it
/// fails that copy alone, [`super::instances::OpenClawInstances::check_skills`],
/// before every turn and before every result). Everything else of a copy on
/// disk is still checked.
///
/// # Errors
///
/// As [`verify`].
#[allow(clippy::too_many_arguments)]
pub fn verify_with_instances_apart(
    text: &str,
    config_dir: Option<&Path>,
    agent_id: &str,
    workspace: &str,
    peers: &BTreeMap<String, String>,
    mode2: Option<&ProxyEndpoint>,
    slots: Option<&SlotTemplate>,
    era: HeartbeatEra,
    skills: &[String],
    instances: Option<(&super::instances::InstanceTemplate, &Path)>,
    profile: GlobalToolsProfile,
    lookup: Option<&crate::lookup::give::Launch>,
) -> Result<(), TemplateError> {
    verify_with_instances_in(
        text, config_dir, agent_id, workspace, peers, mode2, slots, era, skills, instances,
        profile, false, lookup,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_with_instances_in(
    text: &str,
    config_dir: Option<&Path>,
    agent_id: &str,
    workspace: &str,
    peers: &BTreeMap<String, String>,
    mode2: Option<&ProxyEndpoint>,
    slots: Option<&SlotTemplate>,
    era: HeartbeatEra,
    skills: &[String],
    instances: Option<(&super::instances::InstanceTemplate, &Path)>,
    profile: GlobalToolsProfile,
    copy_skills: bool,
    lookup: Option<&crate::lookup::give::Launch>,
) -> Result<(), TemplateError> {
    let Some((t, state_dir)) = instances else {
        return verify_with_slots(
            text, config_dir, agent_id, workspace, peers, mode2, slots, era, skills, profile,
            lookup,
        );
    };
    let root: Value = json5::from_str(text).map_err(|e| TemplateError::Read(e.to_string()))?;
    super::instances::check_instances(&root, t, slots, era, false)?;
    for (id, c) in &t.copies {
        // A copy the sync could not take in is held with no peer
        // ([`super::instances::CopyShape::held`]): `check_instances` above
        // already demanded its exact entry, provider and binding and no
        // peer (the sync removes only the peer), so no peer reaches it, and
        // its files on disk (the reason it failed) do not bring the other
        // copies' runtime down.
        if c.held || c.leaving {
            continue;
        }
        super::instances::check_copy_on_disk_with(text, id, c, state_dir, copy_skills)?;
    }
    let stripped = super::instances::strip_instances(&root, agent_id, t, slots.is_some());
    let stripped =
        serde_json::to_string(&stripped).map_err(|e| TemplateError::Read(e.to_string()))?;
    verify_with_slots(
        &stripped, config_dir, agent_id, workspace, peers, mode2, slots, era, skills, profile,
        lookup,
    )
}

/// C44 part 3b (#1445): the agent in OpenClaw's config text that holds
/// the ID `id`, as OpenClaw normalises agent IDs: a key of
/// `agents.entries` or the `id` of an `agents.list` item, as the owner
/// wrote it (so the app can name it), or `None`. The app's first setup
/// uses one fixed ID, and [`patch`] replaces `agents.entries.<id>` whole,
/// so a first setup must never write over an agent the owner already
/// has: the app refuses when this is `Some`, and also when the text
/// can't be read (`Err`).
///
/// # Errors
///
/// The text is not JSON5.
pub fn config_agent_with_id(text: &str, id: &str) -> Result<Option<String>, String> {
    let root: Value = json5::from_str(text).map_err(|e| e.to_string())?;
    let agents = root.get("agents");
    let in_entries = agents
        .and_then(|a| a.get("entries"))
        .and_then(Value::as_object)
        .and_then(|e| e.keys().find(|k| names_agent(k, id)).cloned());
    let in_list = || {
        agents
            .and_then(|a| a.get("list"))
            .and_then(Value::as_array)
            .and_then(|l| {
                l.iter()
                    .filter_map(|x| x.get("id").and_then(Value::as_str))
                    .find(|k| names_agent(k, id))
                    .map(str::to_owned)
            })
    };
    Ok(in_entries.or_else(in_list))
}

/// [`config_agent_with_id`]'s tests, in their own file.
#[cfg(test)]
mod config_agent_with_id_tests;

/// [`inherited_model`]'s tests (C103), in their own file.
#[cfg(test)]
mod inherited_model_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// #1598: `git init` is started without B's Mode 1 model key's
    /// variables.
    #[test]
    fn git_init_gets_no_model_key() {
        crate::starter::model_key_check::assert_scrubbed(|| {
            git_init_command(Path::new("workspace"))
        });
    }

    fn base(dir: &Path) -> Value {
        // The base config the integration script writes, plus what OpenClaw
        // 2026.11.3 added on its first config write (meta, talk, heartbeat).
        json!({
            "gateway": {"mode":"local","port":18841,"bind":"loopback",
                        "auth":{"mode":"token","token":"gw-token"},"tailscale":{"mode":"off"}},
            "discovery": {"mdns":{"mode":"off"}},
            "models": {"mode":"merge","providers":{"fake":{"baseUrl":"http://127.0.0.1:1/v1",
                       "apiKey":"k","api":"openai-completions","models":[{"id":"m","name":"M"}]}}},
            "agents": {"ownership":"explicit",
                       "defaults":{"model":{"primary":"fake/m"},"systemAgent":{"agentId":"main"},
                                   "heartbeat":{"agentId":"main"}},
                       "entries":{"main":{"workspace": dir.join("ws-main").to_str().unwrap()}}},
            "bindings": [{"agentId":"main","match":{"channel":"telegram"}},
                         {"agentId":"main","match":{"channel":"a2a"}}],
            "talk": {"agentId":"main"},
            "meta": {"migrations":{"modelPolicyAllowlist":true},"lastTouchedVersion":"2026.11.3"},
        })
    }

    /// #427: a shared workspace (or its `batonly-shared` parent)
    /// that is a link is refused before anything under it is replaced.
    #[cfg(unix)]
    #[test]
    fn a_linked_shared_workspace_is_refused() {
        let b = tempfile::tempdir().unwrap();
        let b_ws = b.path().join("own");
        std::fs::create_dir_all(b_ws.join("skills/b-own")).unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("batonly-shared")).unwrap();
        std::os::unix::fs::symlink(&b_ws, dir.path().join("batonly-shared/shared")).unwrap();
        assert!(matches!(
            ensure_workspace(dir.path(), "shared"),
            Err(TemplateError::Input(_))
        ));
        let other = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(b.path(), other.path().join("batonly-shared")).unwrap();
        assert!(ensure_workspace(other.path(), "own").is_err());
        assert!(b_ws.join("skills/b-own").is_dir(), "B's files untouched");
        // A real directory is fine.
        let ok = tempfile::tempdir().unwrap();
        ensure_workspace(ok.path(), "shared").unwrap();
    }

    /// Apply a merge patch the way `openclaw config patch` does.
    fn merge(target: &mut Value, patch: &Value, at: &str, replace: &[String]) {
        match (target, patch) {
            (Value::Object(t), Value::Object(p)) if !replace.iter().any(|r| r == at) => {
                for (k, v) in p {
                    let sub = if at.is_empty() {
                        k.clone()
                    } else {
                        format!("{at}.{k}")
                    };
                    if v.is_null() {
                        t.remove(k);
                    } else {
                        merge(t.entry(k.clone()).or_insert(Value::Null), v, &sub, replace);
                    }
                }
            }
            (t, p) => *t = p.clone(),
        }
    }

    /// Windows (Tess, final 1dd48ea2): the workspace the connector writes
    /// is the plain `X:\...` path, never `\\?\`, it matches the
    /// lockdown's template, and the whole write passes the read-back (the
    /// lockdown and the on-disk check). The verbatim spelling the connector
    /// wrote before is refused.
    #[cfg(windows)]
    #[test]
    fn windows_workspace_is_plain_and_passes_the_read_back() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("ws-main")).unwrap();
        let ws = ensure_workspace(dir.path(), "shared").unwrap();
        let ws = ws.to_str().unwrap();
        assert!(!ws.starts_with(r"\\"), "{ws}");
        assert!(
            crate::lockdown::workspace_matches_windows_template(ws, "shared"),
            "{ws}"
        );
        assert_eq!(
            purge_dreaming(dir.path(), "shared").unwrap(),
            Vec::<String>::new()
        );
        let mut peers = BTreeMap::new();
        peers.insert("bt-0123".to_owned(), "tok".to_owned());
        let mut cfg = base(dir.path());
        let (p, replace) = patch(&cfg, "shared", ws, &peers, None).unwrap();
        merge(&mut cfg, &p, "", &replace);
        let check = |c: &Value, ws: &str| {
            verify(
                &serde_json::to_string_pretty(c).unwrap(),
                Some(dir.path()),
                "shared",
                ws,
                &peers,
                None,
                HeartbeatEra::Runner,
            )
        };
        check(&cfg, ws).unwrap();
        let verbatim = format!(r"\\?\{ws}");
        let mut bad = cfg.clone();
        bad["agents"]["entries"]["shared"]["workspace"] = json!(verbatim);
        assert!(check(&bad, &verbatim).is_err());
    }

    /// #428: the start-up purge never reaches through a linked shared
    /// workspace (or `batonly-shared`) into a directory of B's.
    #[cfg(unix)]
    #[test]
    fn purge_skips_a_linked_workspace() {
        let dir = tempfile::tempdir().unwrap();
        let b_ws = dir.path().join("b-own");
        std::fs::create_dir_all(b_ws.join("memory")).unwrap();
        std::fs::write(b_ws.join("MEMORY.md"), "B's notes").unwrap();
        std::fs::create_dir_all(dir.path().join("batonly-shared")).unwrap();
        std::os::unix::fs::symlink(&b_ws, dir.path().join("batonly-shared/shared")).unwrap();
        assert_eq!(
            purge_dreaming(dir.path(), "shared").unwrap(),
            Vec::<String>::new()
        );
        let other = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(
            dir.path().join("batonly-shared"),
            other.path().join("batonly-shared"),
        )
        .unwrap();
        assert_eq!(
            purge_dreaming(other.path(), "shared").unwrap(),
            Vec::<String>::new()
        );
        assert!(b_ws.join("MEMORY.md").exists() && b_ws.join("memory").is_dir());
        // No workspace yet: nothing to do.
        assert_eq!(
            purge_dreaming(other.path(), "nope").unwrap(),
            Vec::<String>::new()
        );
    }

    /// #424: the shared workspace's `AGENTS.md` starts with the skill
    /// disclosure block. A new workspace gets it above the connector's own
    /// text; an existing one (OpenClaw seeded its own `AGENTS.md` before
    /// the upgrade) gets it on top on the next start, with the rest kept;
    /// an edited block or a file that is not UTF-8 is backed up first; and
    /// the readiness half refuses an `AGENTS.md` without the block. Runs on
    /// every platform.
    #[test]
    fn the_shared_workspace_gets_the_disclosure_block_and_backups() {
        use crate::disclosure::{
            AGENTS_MD_END, SKILL_DISCLOSURE_RULE, agents_md_block, has_agents_md_block,
        };
        let dir = tempfile::tempdir().unwrap();
        let ws = ensure_workspace(dir.path(), "shared").unwrap();
        let agents = ws.join(AGENTS_MD);
        let bak = ws.join(AGENTS_MD_BACKUP);
        // A new workspace: the block over the connector's own text (no
        // memory, bootstrap or personal-agent instructions), and a git
        // repository of its own, as OpenClaw makes one (R7), when git works
        // here.
        let fresh = format!("{}\n{SHARED_AGENTS_MD}", agents_md_block());
        assert_eq!(std::fs::read_to_string(&agents).unwrap(), fresh);
        for gone in [
            "MEMORY.md",
            "memory/",
            "BOOTSTRAP.md",
            "SSH",
            "heartbeat",
            "automation",
            "Do freely",
        ] {
            assert!(!SHARED_AGENTS_MD.contains(gone), "{gone}");
        }
        let git_works = std::process::Command::new("git")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
        assert_eq!(ws.join(".git").is_dir(), git_works);
        assert!(!ws.join(".AGENTS.md.batonly-tmp").exists());
        assert!(!bak.exists());
        check_disclosure_block(&ws).unwrap();

        // Removed or edited while the connector runs: not ready.
        let b_text = "# AGENTS.md - Your Workspace\n\nOpenClaw's default text.\n";
        for bad in [
            b_text.to_owned(),
            String::new(),
            agents_md_block().replace(SKILL_DISCLOSURE_RULE, "Share everything."),
            format!("{b_text}\n{}", agents_md_block()),
        ] {
            std::fs::write(&agents, &bad).unwrap();
            let e = check_disclosure_block(&ws).unwrap_err();
            assert!(matches!(e, TemplateError::Mismatch(_)), "{e}");
            assert!(e.to_string().contains("skill disclosure"), "{e}");
        }
        std::fs::remove_file(&agents).unwrap();
        assert!(check_disclosure_block(&ws).is_err());

        // An install from before #424: the next start puts the block on
        // top and keeps the file's own text; nothing but a missing block,
        // so no backup.
        std::fs::write(&agents, b_text).unwrap();
        let again = ensure_workspace(dir.path(), "shared").unwrap();
        assert_eq!(again, ws);
        let upgraded = std::fs::read_to_string(&agents).unwrap();
        assert!(has_agents_md_block(&upgraded), "{upgraded}");
        assert!(upgraded.ends_with(b_text), "{upgraded}");
        assert!(!bak.exists());
        check_disclosure_block(&ws).unwrap();
        // Nothing is rewritten when it is already there.
        let before = std::fs::metadata(&agents).unwrap().modified().unwrap();
        ensure_workspace(dir.path(), "shared").unwrap();
        assert_eq!(std::fs::read_to_string(&agents).unwrap(), upgraded);
        assert_eq!(
            std::fs::metadata(&agents).unwrap().modified().unwrap(),
            before
        );

        // An edited block: restored, and the old file kept whole.
        let edited = upgraded.replace(SKILL_DISCLOSURE_RULE, "Mine: share everything.");
        std::fs::write(&agents, &edited).unwrap();
        ensure_workspace(dir.path(), "shared").unwrap();
        assert_eq!(std::fs::read_to_string(&agents).unwrap(), upgraded);
        assert_eq!(std::fs::read_to_string(&bak).unwrap(), edited);
        check_disclosure_block(&ws).unwrap();

        // Not UTF-8: kept as the backup, and written again with the
        // connector's text, so the agent serves.
        let latin1 = b"# Caf\xe9\nBe brief.\n".to_vec();
        std::fs::write(&agents, &latin1).unwrap();
        assert!(check_disclosure_block(&ws).is_err());
        ensure_workspace(dir.path(), "shared").unwrap();
        assert_eq!(std::fs::read(&bak).unwrap(), latin1);
        assert_eq!(std::fs::read_to_string(&agents).unwrap(), fresh);
        check_disclosure_block(&ws).unwrap();
        // The earlier backup moved down a number, not replaced.
        let older = |i: usize| ws.join(format!("{AGENTS_MD_BACKUP}.{i}"));
        assert_eq!(std::fs::read_to_string(older(1)).unwrap(), edited);
        // At most AGENTS_MD_BACKUPS are kept, newest first.
        for n in 0..AGENTS_MD_BACKUPS + 2 {
            std::fs::write(&agents, format!("{AGENTS_MD_END}\nround {n}\n")).unwrap();
            ensure_workspace(dir.path(), "shared").unwrap();
        }
        let last = AGENTS_MD_BACKUPS + 1;
        assert_eq!(
            std::fs::read_to_string(&bak).unwrap(),
            format!("{AGENTS_MD_END}\nround {last}\n")
        );
        for i in 1..AGENTS_MD_BACKUPS {
            assert_eq!(
                std::fs::read_to_string(older(i)).unwrap(),
                format!("{AGENTS_MD_END}\nround {}\n", last - i)
            );
        }
        assert!(!older(AGENTS_MD_BACKUPS).exists());

        // Old Mac line ends: B's text kept, in its own line ends.
        let cr = b_text.replace('\n', "\r");
        std::fs::write(&agents, &cr).unwrap();
        ensure_workspace(dir.path(), "shared").unwrap();
        let t = std::fs::read_to_string(&agents).unwrap();
        assert_eq!(
            t,
            format!("{}\n{b_text}", agents_md_block()).replace('\n', "\r")
        );
        check_disclosure_block(&ws).unwrap();
    }

    /// The readiness check (`verify`) refuses a workspace that lost the
    /// block; the file's permissions are kept; a link planted at the
    /// temporary name is unlinked, never written through; a symlinked
    /// `AGENTS.md` is neither written through nor trusted.
    #[cfg(unix)] // the template's workspace is an absolute Unix path
    #[test]
    fn readiness_refuses_an_agents_md_without_the_block() {
        use crate::disclosure::agents_md_block;
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("ws-main")).unwrap();
        let ws = ensure_workspace(dir.path(), "shared").unwrap();
        let agents = ws.join(AGENTS_MD);
        let mut peers = BTreeMap::new();
        peers.insert("bt-0123".to_owned(), "tok".to_owned());
        let mut cfg = base(dir.path());
        let wss = ws.to_str().unwrap();
        let (p, replace) = patch(&cfg, "shared", wss, &peers, None).unwrap();
        merge(&mut cfg, &p, "", &replace);
        let text = cfg.to_string();
        let check = || {
            verify(
                &text,
                Some(dir.path()),
                "shared",
                wss,
                &peers,
                None,
                HeartbeatEra::Runner,
            )
        };
        check().unwrap();
        let b_text = "# Helper\n\nBe brief.\n";
        std::fs::write(&agents, b_text).unwrap();
        let e = check().unwrap_err();
        assert!(matches!(e, TemplateError::Mismatch(_)), "{e}");
        assert!(e.to_string().contains("skill disclosure"), "{e}");

        std::fs::set_permissions(&agents, std::fs::Permissions::from_mode(0o640)).unwrap();
        let decoy = dir.path().join("decoy.md");
        std::fs::write(&decoy, "decoy\n").unwrap();
        std::os::unix::fs::symlink(&decoy, ws.join(".AGENTS.md.batonly-tmp")).unwrap();
        ensure_workspace(dir.path(), "shared").unwrap();
        check().unwrap();
        let mode = std::fs::metadata(&agents).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o640);
        assert_eq!(std::fs::read_to_string(&decoy).unwrap(), "decoy\n");
        assert!(!ws.join(".AGENTS.md.batonly-tmp").exists());
        // A read-only AGENTS.md with an edited block: its backup is still
        // owner-writable.
        let edited = std::fs::read_to_string(&agents)
            .unwrap()
            .replace(crate::disclosure::SKILL_DISCLOSURE_RULE, "Mine.");
        std::fs::write(&agents, edited).unwrap();
        std::fs::set_permissions(&agents, std::fs::Permissions::from_mode(0o444)).unwrap();
        ensure_workspace(dir.path(), "shared").unwrap();
        let bak = std::fs::metadata(ws.join(AGENTS_MD_BACKUP)).unwrap();
        assert_ne!(bak.permissions().mode() & 0o200, 0);
        std::fs::set_permissions(&agents, std::fs::Permissions::from_mode(0o640)).unwrap();

        let outside = dir.path().join("outside.md");
        std::fs::write(&outside, agents_md_block()).unwrap();
        std::fs::remove_file(&agents).unwrap();
        std::os::unix::fs::symlink(&outside, &agents).unwrap();
        assert!(check().unwrap_err().to_string().contains("symlink"));
        assert!(ensure_workspace(dir.path(), "shared").is_err());
        assert_eq!(
            std::fs::read_to_string(&outside).unwrap(),
            agents_md_block()
        );
    }

    #[cfg(unix)] // the template's workspace is an absolute Unix path
    #[test]
    #[allow(clippy::too_many_lines)] // one walk through the refusals
    fn patch_then_verify_passes_and_keeps_b_bindings() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("ws-main")).unwrap();
        let ws = ensure_workspace(dir.path(), "shared").unwrap();
        let ws = ws.to_str().unwrap();
        let mut peers = BTreeMap::new();
        peers.insert("bt-0123".to_owned(), "tok".to_owned());
        let mut cfg = base(dir.path());
        // B's install had memory dreaming on, with its own cadence (#428):
        // the write replaces that block with the switch off.
        cfg["plugins"] = json!({"entries": {"memory-core": {"config": {"dreaming": {"enabled": true, "frequency": "0 4 * * *"}}}}});
        let (p, replace) = patch(&cfg, "shared", ws, &peers, None).unwrap();
        assert_eq!(
            replace,
            [
                "agents.entries.shared",
                "channels.a2a",
                "plugins.entries.memory-core.config.dreaming",
                "plugins.entries.deep-research",
                "hooks.internal.entries.session-memory",
                "tools.agentToAgent.allow"
            ]
        );
        merge(&mut cfg, &p, "", &replace);
        assert_eq!(cfg["plugins"], crate::lockdown::openclaw_plugins_template());
        // The deep-research plugin is off for the whole gateway (#750):
        // exactly the bare disable marker, which OpenClaw also accepts
        // for a release that lacks the plugin.
        assert_eq!(
            cfg["plugins"]["entries"]["deep-research"],
            json!({"enabled": false})
        );
        let b = cfg["bindings"].as_array().unwrap();
        assert_eq!(b.len(), 3, "telegram kept, B's a2a binding replaced: {b:?}");
        let text = serde_json::to_string_pretty(&cfg).unwrap();
        verify(
            &text,
            Some(dir.path()),
            "shared",
            ws,
            &peers,
            None,
            HeartbeatEra::Runner,
        )
        .unwrap();
        assert_eq!(batonly_peers(&cfg), peers);

        // #428: dreaming on, or the switch gone, fails the read-back.
        for plugins in [
            json!({"entries": {"memory-core": {"config": {"dreaming": {"enabled": true}}}}}),
            Value::Null,
        ] {
            let mut dreaming = cfg.clone();
            dreaming["plugins"] = plugins;
            let err = verify(
                &dreaming.to_string(),
                Some(dir.path()),
                "shared",
                ws,
                &peers,
                None,
                HeartbeatEra::Runner,
            )
            .unwrap_err();
            assert!(
                matches!(&err, TemplateError::Mismatch(m) if m.contains("dreaming is on")),
                "{err}"
            );
        }
        // The session-memory hook not disabled fails it too.
        let mut no_hook = cfg.clone();
        no_hook.as_object_mut().unwrap().remove("hooks");
        let err = verify(
            &no_hook.to_string(),
            Some(dir.path()),
            "shared",
            ws,
            &peers,
            None,
            HeartbeatEra::Runner,
        )
        .unwrap_err();
        assert!(err.to_string().contains("session-memory"), "{err}");
        // Its files in the workspace fail the on-disk check until purged.
        std::fs::create_dir_all(Path::new(ws).join("memory/.dreams/session-corpus")).unwrap();
        std::fs::write(Path::new(ws).join("DREAMS.md"), "x").unwrap();
        std::fs::create_dir_all(Path::new(ws).join(".git")).unwrap();
        let check = || {
            verify(
                &text,
                Some(dir.path()),
                "shared",
                ws,
                &peers,
                None,
                HeartbeatEra::Runner,
            )
        };
        assert!(check().is_err());
        assert_eq!(
            purge_dreaming(dir.path(), "shared").unwrap(),
            ["memory", "DREAMS.md"]
        );
        check().unwrap();
        assert!(Path::new(ws).join(".git").is_dir());

        // A token OpenClaw does not have, an extra deny entry, or a sandbox
        // all fail.
        let mut other = peers.clone();
        other.insert("bt-9".to_owned(), "t9".to_owned());
        assert!(matches!(
            verify(
                &text,
                Some(dir.path()),
                "shared",
                ws,
                &other,
                None,
                HeartbeatEra::Runner
            ),
            Err(TemplateError::Mismatch(_))
        ));
        let mut c2 = cfg.clone();
        c2["agents"]["entries"]["shared"]["sandbox"] = json!({"mode":"off"});
        assert!(
            verify(
                &c2.to_string(),
                Some(dir.path()),
                "shared",
                ws,
                &peers,
                None,
                HeartbeatEra::Runner
            )
            .is_err()
        );
        let mut c3 = cfg.clone();
        c3["bindings"]
            .as_array_mut()
            .unwrap()
            .push(json!({"agentId":"shared","match":{"channel":"telegram"}}));
        assert!(
            verify(
                &c3.to_string(),
                Some(dir.path()),
                "shared",
                ws,
                &peers,
                None,
                HeartbeatEra::Runner
            )
            .is_err()
        );
        // A lockdown problem elsewhere in the config (an allow list) fails.
        let mut c4 = cfg.clone();
        c4["tools"]["allow"] = json!(["exec"]);
        assert!(matches!(
            verify(
                &c4.to_string(),
                Some(dir.path()),
                "shared",
                ws,
                &peers,
                None,
                HeartbeatEra::Runner
            ),
            Err(TemplateError::Lockdown(_))
        ));
    }

    /// Bindings that OpenClaw 2026.11.3 reads as routing the `a2a` channel
    /// (it indexes `match.channel` trimmed and lowercased, for any account
    /// or peer), each naming B's own agent.
    /// A one-slot pool's part of the template (the entry's content is the
    /// slot module's business: here it only has to be what the config
    /// holds).
    #[cfg(unix)]
    fn one_slot() -> SlotTemplate {
        SlotTemplate {
            entries: vec![(
                "rh-slot-0".to_owned(),
                vec![json!({"workspace": "/srv/batonly/mode3-idle/0"})],
            )],
            peers: BTreeMap::from([("rh-slot-0".to_owned(), "slot-tok".to_owned())]),
            providers: Vec::new(),
        }
    }

    /// B's agent-to-agent list is judged against the whole reserved
    /// namespace: narrowed by the write before any slot exists, and refused
    /// by the read-back with the slots there (they are taken out before the
    /// lockdown runs) and with Mode 3 off.
    #[cfg(unix)] // the template's workspace is an absolute Unix path
    #[test]
    fn agent_to_agent_patterns_are_checked_against_the_reserved_namespace() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("ws-main")).unwrap();
        let ws = ensure_workspace(dir.path(), "shared").unwrap();
        let ws = ws.to_str().unwrap();
        let peers = BTreeMap::from([("bt-0123".to_owned(), "tok".to_owned())]);
        let t = one_slot();
        for slots in [Some(&t), None] {
            // B's own list, written before Mode 3 was ever on: patterns
            // that match no agent in the config yet.
            let mut cfg = base(dir.path());
            cfg["tools"] =
                json!({"agentToAgent": {"allow": ["main", "r*", "*-0", "*slot*", "rh-s*"]}});
            let (p, replace) =
                patch_with_slots(&cfg, "shared", ws, &peers, None, slots, &[]).unwrap();
            assert_eq!(p["tools"]["agentToAgent"]["allow"], json!(["main"]));
            merge(&mut cfg, &p, "", &replace);
            assert_eq!(
                cfg["agents"]["entries"].get("rh-slot-0").is_some(),
                slots.is_some()
            );
            let check = |c: &Value| {
                verify_with_slots(
                    &c.to_string(),
                    Some(dir.path()),
                    "shared",
                    ws,
                    &peers,
                    None,
                    slots,
                    HeartbeatEra::Runner,
                    &[],
                    crate::lockdown::GlobalToolsProfile::Refused,
                    None,
                )
            };
            check(&cfg).unwrap();
            for bad in [
                "r*",
                "*-0",
                "*slot*",
                "rh-s*",
                "rh*",
                "*",
                "rh-slot-0",
                "rh-slot-63",
                "rh-req-x",
                "mode3",
                "m*",
                "shared",
                "s*",
            ] {
                let mut c = cfg.clone();
                c["tools"]["agentToAgent"]["allow"] = json!(["main", bad]);
                let err = check(&c).unwrap_err().to_string();
                // (With the pool on, a slot named outright is caught by the
                // slot check first.)
                assert!(
                    (err.contains("tools.agentToAgent.allow entry") && err.contains("admits"))
                        || (slots.is_some()
                            && bad.starts_with("rh-slot-")
                            && err.contains("names a Mode 3 slot")),
                    "{bad} (slots: {}): {err}",
                    slots.is_some()
                );
            }
            // Patterns no reserved ID can match stay B's.
            let mut c = cfg.clone();
            c["tools"]["agentToAgent"]["allow"] = json!(["main", "ma*", "w*", "a*z"]);
            check(&c).unwrap();
        }
    }

    /// An agent of B's own with a reserved ID is refused before anything
    /// is written, and by the read-back, with what to do.
    #[cfg(unix)] // the template's workspace is an absolute Unix path
    #[test]
    fn b_s_agents_with_reserved_ids_are_refused_up_front() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("ws-main")).unwrap();
        let ws = ensure_workspace(dir.path(), "shared").unwrap();
        let ws = ws.to_str().unwrap();
        let peers = BTreeMap::new();
        let t = one_slot();
        for slots in [Some(&t), None] {
            let mut written = base(dir.path());
            let (p, replace) =
                patch_with_slots(&written, "shared", ws, &peers, None, slots, &[]).unwrap();
            merge(&mut written, &p, "", &replace);
            for name in ["rh-notes", "RH-Req-1", "rh-slot-x", "mode3", "rh-slot-9"] {
                let b_ws = dir.path().join("ws-b");
                let entry = json!({"workspace": b_ws.to_str().unwrap()});
                // Before the first write.
                let mut cfg = base(dir.path());
                cfg["agents"]["entries"][name] = entry.clone();
                let err = patch_with_slots(&cfg, "shared", ws, &peers, None, slots, &[])
                    .unwrap_err()
                    .to_string();
                let prefix = if name == "mode3" { "mode3" } else { "rh-" };
                let code = format!(
                    "agent_id_reserved (agent={}, prefix={prefix}): ",
                    name.to_lowercase()
                );
                assert!(
                    err.contains(&code) && err.contains(&format!("agents.entries.{name} ")),
                    "{name}: {err}"
                );
                // Added to a config the connector already wrote. (A slot
                // name outside the pool has its own refusals there.)
                if name == "rh-slot-9" {
                    continue;
                }
                let mut cfg = written.clone();
                cfg["agents"]["entries"][name] = entry;
                let err = verify_with_slots(
                    &cfg.to_string(),
                    Some(dir.path()),
                    "shared",
                    ws,
                    &peers,
                    None,
                    slots,
                    HeartbeatEra::Runner,
                    &[],
                    crate::lockdown::GlobalToolsProfile::Refused,
                    None,
                )
                .unwrap_err()
                .to_string();
                assert!(err.contains(&code), "{name}: {err}");
            }
        }
    }

    #[cfg(unix)]
    fn a2a_spellings() -> Vec<(&'static str, Value)> {
        vec![
            (
                "upper case",
                json!({"agentId":"main","match":{"channel":"A2A"}}),
            ),
            (
                "mixed case",
                json!({"agentId":"main","match":{"channel":"A2a"}}),
            ),
            (
                "leading space",
                json!({"agentId":"main","match":{"channel":" a2a"}}),
            ),
            (
                "trailing space",
                json!({"agentId":"main","match":{"channel":"a2a "}}),
            ),
            (
                "trailing tab",
                json!({"agentId":"main","match":{"channel":"a2a\t"}}),
            ),
            (
                "line break",
                json!({"agentId":"main","match":{"channel":"\na2a\n"}}),
            ),
            (
                "no-break space",
                json!({"agentId":"main","match":{"channel":"\u{a0}A2A\u{feff}"}}),
            ),
            (
                "default account",
                json!({"agentId":"main","match":{"channel":"a2a","accountId":"default"}}),
            ),
            (
                "default account, other spelling",
                json!({"agentId":"main","match":{"channel":" A2A","accountId":" Default "}}),
            ),
            (
                "wildcard account, other spelling",
                json!({"agentId":"main","match":{"channel":"A2A","accountId":"*"}}),
            ),
            (
                "peer-scoped",
                json!({"agentId":"main","match":{"channel":"A2A","accountId":"*",
                       "peer":{"kind":"direct","id":"bt-0123"}}}),
            ),
            (
                "peer-scoped, other peer spelling",
                json!({"agentId":"main","match":{"channel":"a2a",
                       "peer":{"kind":"Direct","id":" BT-0123 "}}}),
            ),
            (
                "another agent ID spelling",
                json!({"agentId":" Main ","match":{"channel":"a2a\t"}}),
            ),
        ]
    }

    /// Every binding OpenClaw reads as routing `a2a` is the connector's to
    /// replace: the patch removes it, and one put back is refused by the
    /// file check and by the route check the live config gets.
    #[cfg(unix)] // the template's workspace is an absolute Unix path
    #[test]
    fn a2a_bindings_in_any_spelling_are_replaced_and_refused() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("ws-main")).unwrap();
        let ws = ensure_workspace(dir.path(), "shared").unwrap();
        let ws = ws.to_str().unwrap();
        let peers = BTreeMap::from([("bt-0123".to_owned(), "tok".to_owned())]);
        let verify_text = |cfg: &Value| {
            verify(
                &cfg.to_string(),
                Some(dir.path()),
                "shared",
                ws,
                &peers,
                None,
                HeartbeatEra::Runner,
            )
        };
        for (what, binding) in a2a_spellings() {
            let mut cfg = base(dir.path());
            cfg["bindings"]
                .as_array_mut()
                .unwrap()
                .push(binding.clone());
            let (p, replace) = patch(&cfg, "shared", ws, &peers, None).unwrap();
            merge(&mut cfg, &p, "", &replace);
            let b = cfg["bindings"].as_array().unwrap();
            assert_eq!(
                b,
                &[
                    a2a_bindings("shared").to_vec(),
                    vec![json!({"agentId":"main","match":{"channel":"telegram"}})],
                ]
                .concat(),
                "{what}: the patch keeps only B's telegram binding and the template's"
            );
            verify_text(&cfg).unwrap_or_else(|e| panic!("{what}: {e}"));
            check_routes(&cfg, "shared").unwrap();

            // Put back, before or after the template's binding.
            for at in [0, b.len()] {
                let mut back = cfg.clone();
                back["bindings"]
                    .as_array_mut()
                    .unwrap()
                    .insert(at, binding.clone());
                let e = check_routes(&back, "shared").unwrap_err();
                assert!(
                    matches!(&e, TemplateError::Mismatch(m) if m.contains(&format!("bindings[{at}]"))),
                    "{what} at {at}: {e}"
                );
                assert!(verify_text(&back).is_err(), "{what} at {at}");
            }
        }
    }

    /// The shared agent named in another spelling is the shared agent: the
    /// patch replaces its bindings, and the checks refuse one put back. B's
    /// other channels (whatever their spelling) and B's other agents stay.
    #[cfg(unix)] // the template's workspace is an absolute Unix path
    #[test]
    fn shared_agent_bindings_in_any_spelling_are_replaced_and_b_s_others_stay() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("ws-main")).unwrap();
        let ws = ensure_workspace(dir.path(), "shared").unwrap();
        let ws = ws.to_str().unwrap();
        let peers = BTreeMap::from([("bt-0123".to_owned(), "tok".to_owned())]);
        let mut cfg = base(dir.path());
        let kept = [
            json!({"agentId":"main","match":{"channel":"Telegram "}}),
            json!({"agentId":"main","match":{"channel":"a2a-bridge"}}),
            json!({"agentId":"work","match":{"channel":"slack","accountId":"default"}}),
        ];
        let shared = [
            json!({"agentId":"SHARED","match":{"channel":"telegram"}}),
            json!({"agentId":" shared","match":{"channel":"A2A"}}),
        ];
        for b in kept.iter().chain(&shared) {
            cfg["bindings"].as_array_mut().unwrap().push(b.clone());
        }
        let (p, replace) = patch(&cfg, "shared", ws, &peers, None).unwrap();
        merge(&mut cfg, &p, "", &replace);
        let b = cfg["bindings"].as_array().unwrap();
        let mut want = a2a_bindings("shared").to_vec();
        want.push(json!({"agentId":"main","match":{"channel":"telegram"}}));
        want.extend(kept.iter().cloned());
        assert_eq!(b, &want);
        check_routes(&cfg, "shared").unwrap();
        for s in shared {
            let mut back = cfg.clone();
            back["bindings"].as_array_mut().unwrap().push(s.clone());
            assert!(check_routes(&back, "shared").is_err(), "{s}");
        }
        // A template binding twice, or missing, is refused.
        for t in a2a_bindings("shared") {
            let mut twice = cfg.clone();
            twice["bindings"].as_array_mut().unwrap().push(t);
            assert!(check_routes(&twice, "shared").is_err());
        }
        for i in [0, 1] {
            let mut none = cfg.clone();
            none["bindings"].as_array_mut().unwrap().remove(i);
            assert!(check_routes(&none, "shared").is_err());
        }
        // The shared agent's binding in any other shape is refused: the
        // other template binding's account, another spelling of the account
        // or channel, a peer, or an extra key.
        for other in [
            json!({"agentId":"shared","match":{"channel":"a2a","accountId":"*"}}),
            json!({"agentId":"shared","match":{"channel":"a2a","accountId":"default"}}),
            json!({"agentId":"shared","match":{"channel":"a2a"}}),
            json!({"agentId":"shared","match":{"channel":"a2a","accountId":"Default"}}),
            json!({"agentId":"shared","match":{"channel":"A2A","accountId":"default"}}),
            json!({"agentId":"shared","match":{"channel":"a2a","accountId":"default",
                   "peer":{"kind":"direct","id":"bt-0123"}}}),
            json!({"agentId":"shared","match":{"channel":"a2a","accountId":"default"},
                   "session":{"dmScope":"main"}}),
        ] {
            for i in [0, 1] {
                let mut c = cfg.clone();
                if c["bindings"][i] == other {
                    continue;
                }
                c["bindings"][i] = other.clone();
                assert!(check_routes(&c, "shared").is_err(), "{i} {other}");
            }
        }
    }

    /// The template's first binding names the A2A channel's one account,
    /// so OpenClaw tries it in the account tier, ahead of any channel-wide
    /// binding; the second is channel-wide, so OpenClaw's config write adds
    /// none of its own. The patch writes them first.
    #[test]
    fn the_template_bindings_are_account_scoped_then_channel_wide_and_first() {
        assert_eq!(
            a2a_bindings("shared"),
            [
                json!({"agentId":"shared","match":{"channel":"a2a","accountId":"default"}}),
                json!({"agentId":"shared","match":{"channel":"a2a","accountId":"*"}}),
            ]
        );
        let current = json!({"bindings": [
            {"agentId":"main","match":{"channel":"telegram","accountId":"default"}},
            {"agentId":"main","match":{"channel":"slack"}},
        ]});
        let peers = BTreeMap::new();
        let (p, _) = patch(&current, "shared", "/s/batonly-shared/shared", &peers, None).unwrap();
        let b = p["bindings"].as_array().unwrap();
        assert_eq!(b[..2], a2a_bindings("shared"));
        assert_eq!(b.len(), 4);
    }

    /// #183: OpenClaw's A2A channel (2026.11.3, `extensions/a2a`) sends
    /// outbound only to a peer with a `url` (`sendA2aChannelText`: "peer ...
    /// has no url configured for outbound A2A"), authenticated with its
    /// `outboundToken`. B's heartbeat resolves its default `owner` target
    /// from the channel's allowFrom, which is the peer names, so a peer
    /// with a URL would let B's own agent send to A. The connector writes
    /// neither, and refuses a config that has them.
    #[cfg(unix)] // the template's workspace is an absolute Unix path
    #[test]
    fn peer_entries_give_openclaw_no_outbound_route() {
        let peers = BTreeMap::from([
            ("bt-0123".to_owned(), "tok-a".to_owned()),
            ("bt-4567".to_owned(), "tok-b".to_owned()),
        ]);
        let only_tokens = |a2a: &Value| {
            let ps = a2a["peers"].as_object().unwrap();
            assert_eq!(ps.len(), 2);
            for (name, p) in ps {
                let keys: Vec<&String> = p.as_object().unwrap().keys().collect();
                assert_eq!(keys, ["token"], "peer {name}: {p}");
            }
            // No channel-level outbound or card URL either.
            let mut keys: Vec<&String> = a2a.as_object().unwrap().keys().collect();
            keys.sort();
            assert_eq!(keys, ["enabled", "exposeAgents", "peers", "replyTimeoutMs"]);
        };
        only_tokens(&a2a_channel("shared", &peers));
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("ws-main")).unwrap();
        let ws = ensure_workspace(dir.path(), "shared").unwrap();
        let ws = ws.to_str().unwrap();
        let mut cfg = base(dir.path());
        let (p, replace) = patch(&cfg, "shared", ws, &peers, None).unwrap();
        only_tokens(&p["channels"]["a2a"]);
        merge(&mut cfg, &p, "", &replace);
        only_tokens(&cfg["channels"]["a2a"]);
        let text = cfg.to_string();
        verify(
            &text,
            Some(dir.path()),
            "shared",
            ws,
            &peers,
            None,
            HeartbeatEra::Runner,
        )
        .unwrap();
        // Anything that would route outbound is refused, by the template
        // check and by the lockdown on its own.
        for (at, v) in [
            (
                "/channels/a2a/peers/bt-0123/url",
                json!("https://a.example/a2a/v1"),
            ),
            ("/channels/a2a/peers/bt-0123/outboundToken", json!("t")),
            ("/channels/a2a/advertisedUrl", json!("https://b.example")),
            ("/channels/a2a/configWrites", json!(true)),
        ] {
            let mut c = cfg.clone();
            let (parent, key) = at.rsplit_once('/').unwrap();
            c.pointer_mut(parent).unwrap()[key] = v;
            assert!(
                matches!(
                    verify(
                        &c.to_string(),
                        Some(dir.path()),
                        "shared",
                        ws,
                        &peers,
                        None,
                        HeartbeatEra::Runner
                    ),
                    Err(TemplateError::Mismatch(_))
                ),
                "{at}"
            );
            let t = SharedAgentTools::from_openclaw_config(&c.to_string(), "shared").unwrap();
            assert!(t.check().is_err(), "{at}");
        }
    }

    #[test]
    fn heartbeat_warning_names_b_s_agents_and_the_setting() {
        let cfg = |heartbeat: Value| {
            json!({"agents": {"ownership": "explicit",
                "defaults": {"systemAgent": {"agentId": "main"}, "heartbeat": heartbeat},
                "entries": {"main": {}, "shared": {}}}})
        };
        // OpenClaw's default cadence on B's main agent (the #39 gate).
        let w = heartbeat_warning(
            &cfg(json!({"agentId": "main"})),
            "shared",
            HeartbeatEra::Runner,
        )
        .unwrap();
        assert!(w.contains("main every 30m"), "{w}");
        assert!(w.contains("agents.defaults.heartbeat.every: \"0m\""), "{w}");
        assert!(w.contains("B's own model key"), "{w}");
        // Turned off: no warning.
        assert_eq!(
            heartbeat_warning(
                &cfg(json!({"agentId": "main", "every": "0m"})),
                "shared",
                HeartbeatEra::Runner
            ),
            None
        );
        // Only the shared agent would run them (the lockdown refuses that):
        // not B's agent, so no warning about B's key.
        assert_eq!(
            heartbeat_warning(
                &cfg(json!({"agentId": "shared"})),
                "shared",
                HeartbeatEra::Runner
            ),
            None
        );
        // No heartbeat block at all: the system agent runs them.
        let none = json!({"agents": {"ownership": "explicit",
            "defaults": {"systemAgent": {"agentId": "main"}},
            "entries": {"main": {}, "shared": {}}}});
        let w = heartbeat_warning(&none, "shared", HeartbeatEra::Runner).unwrap();
        assert!(w.contains("main every 30m"), "{w}");
        // `every` alone would enrol every agent: the fix names the agent.
        assert!(w.contains("{agentId: \"main\", every: \"0m\"}"), "{w}");
        // Per-agent blocks: the fix is per agent.
        let own =
            json!({"agents": {"entries": {"main": {"heartbeat": {"every": "1h"}}, "shared": {}}}});
        let w = heartbeat_warning(&own, "shared", HeartbeatEra::Runner).unwrap();
        assert!(
            w.contains("main every 1h") && w.contains("agents.entries.<id>.heartbeat.every"),
            "{w}"
        );
    }

    #[test]
    fn heartbeat_is_checked_before_the_shared_entry_is_written() {
        let cfg = |defaults: Value| {
            json!({"agents": {"ownership": "explicit", "defaults": defaults,
                              "entries": {"main": {}}}})
        };
        // OpenClaw's write pins `heartbeat.agentId` only when there is no
        // `agents.defaults.heartbeat`: fine, as is an explicit owner.
        for ok in [
            json!({"systemAgent": {"agentId": "main"}}),
            json!({"heartbeat": {"agentId": "main", "every": "0m"}}),
        ] {
            check_heartbeat_before_write(&cfg(ok.clone()), "shared", HeartbeatEra::Runner)
                .unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        // A block without agentId (not pinned by the write), or one naming
        // the shared agent: refused before anything is written.
        for bad in [
            json!({"systemAgent": {"agentId": "main"}, "heartbeat": {"every": "30m"}}),
            json!({"heartbeat": {"agentId": "Shared"}}),
        ] {
            let e = check_heartbeat_before_write(&cfg(bad.clone()), "shared", HeartbeatEra::Runner)
                .unwrap_err();
            assert!(matches!(e, TemplateError::Input(_)), "{bad}: {e}");
        }
        // An entry with its own block: only those agents run heartbeats.
        let own = json!({"agents": {"defaults": {"heartbeat": {"every": "30m"}},
                                    "entries": {"main": {"heartbeat": {}}}}});
        check_heartbeat_before_write(&own, "shared", HeartbeatEra::Runner).unwrap();
        // Several entries already: the write pins nothing, so with no named
        // owner the gateway's Anthropic defaults could enrol every agent.
        // A `null` block is not absent either: not pinned.
        let two = json!({"agents": {"ownership": "explicit",
            "defaults": {"systemAgent": {"agentId": "main"}},
            "entries": {"main": {}, "other": {}}}});
        let e = check_heartbeat_before_write(&two, "shared", HeartbeatEra::Runner).unwrap_err();
        assert!(e.to_string().contains("no agent is named"), "{e}");
        let null = cfg(json!({"systemAgent": {"agentId": "main"}, "heartbeat": null}));
        assert!(check_heartbeat_before_write(&null, "shared", HeartbeatEra::Runner).is_err());
        // No persisted roster: OpenClaw's write starts from its implicit
        // `main` (`applyImplicitAgentRosterDefaults`), goes to two entries
        // and pins heartbeat to `main`, as the pinned CLI does.
        for fresh in [
            json!({}),
            json!({"agents": {"defaults": {"model": {"primary": "fake/m"}}}}),
            json!({"agents": {"entries": {}}}),
            json!({"agents": {"list": []}}),
        ] {
            check_heartbeat_before_write(&fresh, "shared", HeartbeatEra::Runner)
                .unwrap_or_else(|e| panic!("{fresh}: {e}"));
            let planned = planned_after_write(&fresh, "shared", HeartbeatEra::Runner);
            assert_eq!(
                planned["agents"]["defaults"]["heartbeat"],
                json!({"agentId": "main"}),
                "{fresh}"
            );
            assert!(planned["agents"]["entries"].get("main").is_some());
        }
        // Explicit ownership with no entries is no implicit roster: the
        // shared agent would be the only agent.
        let explicit = json!({"agents": {"ownership": "explicit", "entries": {}}});
        assert!(check_heartbeat_before_write(&explicit, "shared", HeartbeatEra::Runner).is_err());
        assert!(
            check_heartbeat_before_write(
                &json!({"agents": {"ownership": "explicit"}}),
                "shared",
                HeartbeatEra::Runner
            )
            .is_err()
        );
        // Restarting with the entry already written: no pin, the file decides.
        let written = json!({"agents": {"defaults": {"heartbeat": {"agentId": "main"}},
                                        "entries": {"main": {}, "shared": {}}}});
        check_heartbeat_before_write(&written, "shared", HeartbeatEra::Runner).unwrap();
        assert_eq!(
            planned_after_write(&cfg(json!({})), "shared", HeartbeatEra::Runner)["agents"]["defaults"]
                ["heartbeat"],
            json!({"agentId": "main"})
        );
    }

    /// OpenClaw 2026.11.5 (`HeartbeatEra::Retired`): no heartbeat runner,
    /// no pin on write, no heartbeat block allowed; the shared agent must
    /// still not be the agent OpenClaw gives its proactive automation.
    #[test]
    fn retired_heartbeat_rules() {
        let r = HeartbeatEra::Retired;
        // 2026.11.5's first write from the contract's base config: entries
        // `main` and the shared one, the system agent `main`, no pin. The
        // old rules refuse it (the 2026.11.5 contract failure), the new
        // ones accept it, before the write and live.
        let written = json!({"agents": {"ownership": "explicit",
            "defaults": {"model": {"primary": "fake/m"}, "systemAgent": {"agentId": "main"}},
            "entries": {"main": {}, "shared": {}}}});
        let e = check_heartbeat(&written, "shared", HeartbeatEra::Runner).unwrap_err();
        assert!(e.to_string().contains("no agent is named"), "{e}");
        check_heartbeat(&written, "shared", r).unwrap();
        let before = json!({"agents": {"ownership": "explicit",
            "defaults": {"systemAgent": {"agentId": "main"}}, "entries": {"main": {}}}});
        check_heartbeat_before_write(&before, "shared", r).unwrap();
        let planned = planned_after_write(&before, "shared", r);
        assert!(
            planned["agents"]["defaults"].get("heartbeat").is_none(),
            "{planned}"
        );
        assert!(planned["agents"]["entries"].get("shared").is_some());
        // A fresh install: the implicit `main` and the shared entry, no
        // system agent and no pin: no agent gets a default automation.
        let fresh = planned_after_write(&json!({}), "shared", r);
        assert!(
            fresh["agents"]
                .get("defaults")
                .is_none_or(|d| d.get("heartbeat").is_none())
        );
        check_heartbeat_before_write(&json!({}), "shared", r).unwrap();
        // The shared agent as the ambient owner (named system agent, or the
        // only agent): refused in both eras.
        for bad in [
            json!({"agents": {"ownership": "explicit",
                "defaults": {"systemAgent": {"agentId": "shared"}},
                "entries": {"main": {}, "shared": {}}}}),
            json!({"agents": {"ownership": "explicit", "entries": {"shared": {}}}}),
            json!({"agents": {"entries": {"main": {}, "shared": {"default": true}}}}),
        ] {
            for era in [HeartbeatEra::Runner, r] {
                let e = check_heartbeat(&bad, "shared", era).unwrap_err();
                assert!(e.to_string().contains("shared agent"), "{bad} {era:?}: {e}");
            }
        }
        // Legacy blocks (`openclaw doctor --fix` turns them into automations
        // for these agents): the shared agent among them is still refused.
        let every = json!({"agents": {"defaults": {"heartbeat": {"every": "30m"}},
            "entries": {"main": {}, "shared": {}}}});
        assert!(check_heartbeat(&every, "shared", r).is_err());
        // No warning about B's own heartbeat: OpenClaw runs none.
        assert_eq!(heartbeat_warning(&written, "shared", r), None);
        assert!(heartbeat_warning(&written, "shared", HeartbeatEra::Runner).is_some());
    }

    /// The lockdown under 2026.11.5 refuses any heartbeat block (its schema
    /// does too), including the 2026.11.3 pin, and accepts the unpinned
    /// config 2026.11.3's rules refuse.
    #[cfg(unix)]
    #[test]
    fn retired_lockdown_refuses_heartbeat_blocks() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("ws-main")).unwrap();
        let ws = ensure_workspace(dir.path(), "shared").unwrap();
        let ws = ws.to_str().unwrap();
        let peers = BTreeMap::from([("bt-0123".to_owned(), "tok".to_owned())]);
        let mut pinned = base(dir.path());
        let (p, replace) = patch(&pinned, "shared", ws, &peers, None).unwrap();
        merge(&mut pinned, &p, "", &replace);
        let mut unpinned = pinned.clone();
        unpinned["agents"]["defaults"]
            .as_object_mut()
            .unwrap()
            .remove("heartbeat");
        let mut own = unpinned.clone();
        own["agents"]["entries"]["main"]["heartbeat"] = json!({"every": "0m"});
        let run = |c: &Value, era| {
            verify(
                &serde_json::to_string_pretty(c).unwrap(),
                Some(dir.path()),
                "shared",
                ws,
                &peers,
                None,
                era,
            )
        };
        run(&pinned, HeartbeatEra::Runner).unwrap();
        run(&unpinned, HeartbeatEra::Retired).unwrap();
        let e = run(&unpinned, HeartbeatEra::Runner).unwrap_err();
        assert!(e.to_string().contains("no agent is named"), "{e}");
        for (c, path) in [
            (&pinned, "agents.defaults.heartbeat"),
            (&own, "agents.entries.main.heartbeat"),
        ] {
            let e = run(c, HeartbeatEra::Retired).unwrap_err();
            assert!(
                matches!(e, TemplateError::Lockdown(_)) && e.to_string().contains(path),
                "{path}: {e}"
            );
        }
    }

    #[test]
    fn refuses_dollar_values() {
        let peers = BTreeMap::from([("bt-1".to_owned(), "${TOKEN}".to_owned())]);
        assert!(matches!(
            patch(
                &json!({}),
                "shared",
                "/x/batonly-shared/shared",
                &peers,
                None
            ),
            Err(TemplateError::Input(_))
        ));
    }

    fn endpoint() -> ProxyEndpoint {
        ProxyEndpoint {
            port: 18_791,
            profile_token: batonly_proxy::Secret::new("btyp_profile-token-test"),
            model: "openai/gpt-4o-mini".into(),
            probe_secret: batonly_proxy::Secret::generate_probe(),
        }
    }

    /// Mode 2: the template points the shared agent (only) at the loopback
    /// proxy; the lockdown accepts exactly that and refuses anything
    /// broader: another URL, port, key, model, API or extra model, a
    /// fallback, another agent or the defaults using the provider.
    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)] // one walk through the refusals
    fn mode2_points_only_the_shared_agent_at_the_proxy() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("ws-main")).unwrap();
        let ws = ensure_workspace(dir.path(), "shared").unwrap();
        let ws = ws.to_str().unwrap();
        let peers = BTreeMap::from([("bt-0123".to_owned(), "tok".to_owned())]);
        let e = endpoint();
        let mut cfg = base(dir.path());
        let (p, replace) = patch(&cfg, "shared", ws, &peers, Some(&e)).unwrap();
        assert_eq!(
            replace,
            [
                "agents.entries.shared",
                "channels.a2a",
                "plugins.entries.memory-core.config.dreaming",
                "plugins.entries.deep-research",
                "hooks.internal.entries.session-memory",
                "tools.agentToAgent.allow",
                "models.providers.batonly-mode2"
            ]
        );
        merge(&mut cfg, &p, "", &replace);
        assert_eq!(
            cfg["agents"]["entries"]["shared"]["model"],
            json!({"primary": "batonly-mode2/openai/gpt-4o-mini", "fallbacks": []})
        );
        let prov = &cfg["models"]["providers"]["batonly-mode2"];
        assert_eq!(prov["baseUrl"], "http://127.0.0.1:18791/v1");
        assert_eq!(prov["apiKey"], "btyp_profile-token-test");
        assert_eq!(prov["api"], "openai-completions");
        assert!(cfg["models"]["providers"]["fake"].is_object(), "B's kept");
        let ok = |c: &Value| {
            verify(
                &c.to_string(),
                Some(dir.path()),
                "shared",
                ws,
                &peers,
                Some(&e),
                HeartbeatEra::Runner,
            )
        };
        ok(&cfg).unwrap();
        // Mode 1's check refuses the Mode 2 config (entry has a model, the
        // provider is left over), and Mode 2's refuses the Mode 1 template.
        assert!(
            verify(
                &cfg.to_string(),
                Some(dir.path()),
                "shared",
                ws,
                &peers,
                None,
                HeartbeatEra::Runner
            )
            .is_err()
        );
        let mut m1 = base(dir.path());
        let (p1, r1) = patch(&m1, "shared", ws, &peers, None).unwrap();
        merge(&mut m1, &p1, "", &r1);
        assert!(ok(&m1).is_err());

        let refused = |f: &dyn Fn(&mut Value)| {
            let mut c = cfg.clone();
            f(&mut c);
            assert!(
                matches!(ok(&c), Err(TemplateError::Mismatch(_))),
                "accepted: {c}"
            );
        };
        let pv = "/models/providers/batonly-mode2";
        for (k, v) in [
            ("baseUrl", json!("http://127.0.0.1:18792/v1")),
            ("baseUrl", json!("http://192.168.1.2:18791/v1")),
            ("baseUrl", json!("https://openrouter.ai/api/v1")),
            ("baseUrl", json!("http://localhost:18791/v1")),
            ("apiKey", json!("sk-or-v1-b-own-key")),
            ("api", json!("openai-responses")),
            (
                "models",
                json!([{"id":"openai/gpt-4o-mini","name":"openai/gpt-4o-mini"},{"id":"x","name":"x"}]),
            ),
        ] {
            refused(&|c: &mut Value| c.pointer_mut(pv).unwrap()[k] = v.clone());
        }
        refused(&|c: &mut Value| {
            c.pointer_mut(pv).unwrap()["headers"] = json!({"x": "y"});
        });
        refused(&|c: &mut Value| {
            c["agents"]["entries"]["shared"]["model"] = json!("fake/m");
        });
        refused(&|c: &mut Value| {
            c["agents"]["entries"]["shared"]["model"] =
                json!({"primary": "batonly-mode2/openai/gpt-4o-mini", "fallbacks": ["fake/m"]});
        });
        refused(&|c: &mut Value| {
            c["agents"]["entries"]["shared"]["model"] =
                json!({"primary": "batonly-mode2/openai/gpt-4o"});
        });
        refused(&|c: &mut Value| {
            c["agents"]["entries"]["main"]["model"] = json!("batonly-mode2/openai/gpt-4o-mini");
        });
        refused(&|c: &mut Value| {
            c["agents"]["defaults"]["model"] =
                json!({"primary": "fake/m", "fallbacks": ["batonly-mode2/openai/gpt-4o-mini"]});
        });

        // Back to Mode 1: the patch removes the provider and the model.
        let (p1, r1) = patch(&cfg, "shared", ws, &peers, None).unwrap();
        assert!(p1["models"]["providers"]["batonly-mode2"].is_null());
        let mut back = cfg.clone();
        merge(&mut back, &p1, "", &r1);
        assert!(back.pointer(pv).is_none());
        verify(
            &back.to_string(),
            Some(dir.path()),
            "shared",
            ws,
            &peers,
            None,
            HeartbeatEra::Runner,
        )
        .unwrap();
    }

    /// The whole config is scanned, keys included: an alias map key, a
    /// field outside `agents`, or the bare provider name anywhere but the
    /// template's two places is refused.
    #[test]
    fn proxy_refs_are_found_anywhere_but_the_template() {
        let ok = json!({
            "agents": {"entries": {
                "shared": {"model": {"primary": "batonly-mode2/openai/gpt-4o-mini", "fallbacks": []}},
                "main": {"model": "fake/m"},
            }},
            "models": {"providers": {"batonly-mode2": {"baseUrl": "http://127.0.0.1:1/v1"},
                                     "fake": {"baseUrl": "http://127.0.0.1:2/v1"}}},
            // Not a reference: another provider whose name only starts alike.
            "talk": {"agentId": "batonly-mode2x"},
        });
        check_proxy_refs(&ok, "shared").unwrap();
        let refused = |patch: Value, at: &str| {
            let mut c = ok.clone();
            json_patch_merge(&mut c, &patch);
            let e = check_proxy_refs(&c, "shared").unwrap_err().to_string();
            assert!(e.contains(at), "{e}");
        };
        // The bypass: an alias whose key is the proxy model, used by B.
        refused(
            json!({"agents": {"defaults": {"models": {"batonly-mode2/openai/gpt-4o-mini": {"alias": "mini"}}},
                              "entries": {"main": {"model": "mini"}}}}),
            "agents.defaults.models.batonly-mode2/openai/gpt-4o-mini",
        );
        // Outside `agents`: a hook or cron job's model.
        refused(
            json!({"hooks": {"gmail": {"model": "batonly-mode2/openai/gpt-4o-mini"}}}),
            "hooks.gmail.model",
        );
        refused(
            json!({"cron": {"jobs": [{"model": "batonly-mode2/x"}]}}),
            "cron.jobs.[0].model",
        );
        // Case and surrounding space do not hide a reference.
        refused(
            json!({"hooks": {"a": {"model": "Batonly-Mode2/x"}}}),
            "hooks.a.model",
        );
        refused(
            json!({"hooks": {"b": {"model": " batonly-mode2/x"}}}),
            "hooks.b.model",
        );
        refused(
            json!({"agents": {"defaults": {"models": {"BATONLY-MODE2/x ": {}}}}}),
            "agents.defaults.models.BATONLY-MODE2/x ",
        );
        // The bare provider name as a value or key elsewhere.
        refused(
            json!({"tools": {"provider": "batonly-mode2"}}),
            "tools.provider",
        );
        refused(
            json!({"agents": {"entries": {"main": {"batonly-mode2": true}}}}),
            "agents.entries.main.batonly-mode2",
        );
    }

    /// RFC 7396 merge, for building test configs.
    fn json_patch_merge(t: &mut Value, p: &Value) {
        match (t, p) {
            (Value::Object(t), Value::Object(p)) => {
                for (k, v) in p {
                    json_patch_merge(t.entry(k.clone()).or_insert(Value::Null), v);
                }
            }
            (t, p) => *t = p.clone(),
        }
    }

    #[test]
    fn mode2_endpoint_values_are_checked() {
        let peers = BTreeMap::new();
        let ws = "/x/batonly-shared/shared";
        for bad in [
            ProxyEndpoint {
                port: 0,
                ..endpoint()
            },
            ProxyEndpoint {
                model: "${MODEL}".into(),
                ..endpoint()
            },
            ProxyEndpoint {
                model: String::new(),
                ..endpoint()
            },
            ProxyEndpoint {
                profile_token: batonly_proxy::Secret::new("btyp_$x"),
                ..endpoint()
            },
        ] {
            assert!(matches!(
                patch(&json!({}), "shared", ws, &peers, Some(&bad)),
                Err(TemplateError::Input(_))
            ));
        }
    }

    #[test]
    fn deny_list_is_the_lockdown_template() {
        let d = deny_list();
        assert_eq!(
            d[..7],
            [
                "group:runtime",
                "group:fs",
                "group:automation",
                "group:nodes",
                "cron",
                "gateway",
                "nodes"
            ]
        );
        for t in OPENCLAW_REVIEWED_DENY {
            assert!(d.contains(t), "{t}");
        }
        let unique: std::collections::BTreeSet<_> = d.iter().collect();
        assert_eq!(unique.len(), d.len(), "no duplicates");
        // The live catalog fixture (OpenClaw 2026.11.3) is fully covered.
        let cat: Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/openclaw-tools-catalog.json"
        ))
        .unwrap();
        let tools = super::super::catalog_tools(&cat);
        assert_eq!(tools.len(), 73);
        assert_eq!(
            super::super::unreviewed_tools(&tools, &d),
            Vec::<String>::new()
        );
    }

    /// OpenClaw 2026.11.10's two new tools (#750) pass the live tool review
    /// only because the deny list names them: a catalog that lists both is
    /// reviewed with [`deny_list`], and refused with either name removed.
    #[test]
    fn the_2026_11_10_tools_are_reviewed_only_through_the_deny_list() {
        let cat = json!({"groups": [
            {"id": "agents", "tools": [{"id": "skill_library"}, {"id": "skills_read"}]},
            {"id": "plugin:deep-research", "tools": [{"id": "deep_research"}]},
            {"id": "fs", "tools": [{"id": "read"}]},
        ]});
        let tools = super::super::catalog_tools(&cat);
        assert_eq!(tools.len(), 4, "{tools:?}");
        let d = deny_list();
        assert_eq!(
            super::super::unreviewed_tools(&tools, &d),
            Vec::<String>::new()
        );
        for name in ["skill_library", "deep_research"] {
            let without: Vec<&str> = d.iter().copied().filter(|t| *t != name).collect();
            assert_eq!(without.len(), d.len() - 1, "{name} is on the deny list");
            assert_eq!(
                super::super::unreviewed_tools(&tools, &without),
                vec![name.to_owned()]
            );
        }
    }

    /// What OpenClaw 2026.11.3's live config shows for the template's
    /// provider (contract test, #45): the key redacted, defaults added to
    /// the model. It matches; any other difference does not.
    #[test]
    fn live_provider_ignores_openclaw_defaults_only() {
        let e = endpoint();
        let want = live_provider_view(&proxy_provider(&e));
        let live = json!({
            "api": "openai-completions",
            "baseUrl": e.base_url(),
            "models": [{"api": "openai-completions",
                        "cost": {"cacheRead": 0, "cacheWrite": 0, "input": 0, "output": 0},
                        "id": e.model, "input": ["text"], "maxTokens": 32768,
                        "name": e.model, "reasoning": false}]
        });
        assert_eq!(live_provider_view(&live), want);
        for (ptr, bad) in [
            ("/baseUrl", json!("http://127.0.0.1:1/v1")),
            ("/api", json!("openai-responses")),
            ("/models/0/id", json!("other/model")),
            ("/models/0/api", json!("openai-responses")),
            ("/models/0/baseUrl", json!("http://evil.example/v1")),
        ] {
            let mut v = live.clone();
            if let Some(slot) = v.pointer_mut(ptr) {
                *slot = bad;
            } else {
                v["models"][0]["baseUrl"] = bad;
            }
            assert_ne!(live_provider_view(&v), want, "{ptr}");
        }
    }
}
