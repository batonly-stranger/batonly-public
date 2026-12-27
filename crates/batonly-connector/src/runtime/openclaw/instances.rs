//! OpenClaw per-requester copies ([instances.md] § 2.3, § 3.1, § 4.8,
//! § 5.3, § 5.4, § 10): the [`InstanceRuntime`] for OpenClaw, the shapes it
//! writes, and the lockdown check that what OpenClaw runs is exactly them.
//!
//! **One copy** (`rh-req-<12 hex>`, the record's instance ID) is, in B's
//! `openclaw.json`:
//! - `agents.entries.<id>`: the Phase 1 shared-entry shape
//!   ([`super::shared_config::shared_entry_with`]: the deny list, #427's
//!   exact `skills` list with `skills_read` the only skill tool, #428's
//!   `memory.search.enabled: false`), written whole from the template and
//!   never copied from the shared entry, with its own workspace
//!   `<root>/batonly-shared/<id>` and its own model
//!   `batonly-proxy-<hex>/<model>` with no fallbacks ([`instance_entry`]);
//! - `channels.a2a.peers.<id>`: `{token}` only, the copy's task token
//!   (written by [`InstanceRuntime::add_token`], removed by
//!   [`InstanceRuntime::remove_token`]);
//! - exactly one binding, [`instance_binding`] (the `slot_binding` shape:
//!   channel `a2a`, any account, the copy's peer), so only its peer reaches
//!   it;
//! - `models.providers.batonly-proxy-<hex>`: the loopback proxy of the
//!   copy's payer, keyed with the copy's own profile token
//!   ([`instance_provider`]). Both payers go through a proxy (Q3, § 5.4): a
//!   B-paid copy's model calls go to the Mode 1 proxy, which holds B's key in
//!   memory only, so neither OpenClaw's config nor B's default model is ever
//!   a B-paid copy's model.
//!
//! **While copies exist** the config also holds the dead end, so a peer
//! without its exact binding (a bug, a half-applied patch) reaches no copy
//! and never B's default agent or the shared agent:
//! - `agents.entries.rh-none`: the idle-slot shape ([`none_entry`]):
//!   everything denied, no skills, memory search off, its model on the
//!   connector-owned `batonly-none` provider, which can't connect;
//! - the channel-wide `a2a` bindings (account `default` and `*`) route to
//!   `rh-none` instead of the shared agent;
//! - `channels.a2a.exposeAgents` is `[rh-none]` and the Mode 3 slots: the
//!   card never lists copies (that would publish the requester count).
//!
//! **The check** ([`check_instances`], [`strip_instances`],
//! [`super::shared_config::verify_with_instances`]) works as `check_slots`
//! does: each copy's entry, binding, peer and provider are checked exactly;
//! no other binding names a copy, a copy's peer or `rh-none`; every
//! `rh-req-*` peer has exactly its own binding; nothing else in the config
//! names a copy or a copy's provider (so each copy names only its own
//! provider, and no agent of B's can spend a copy's token); the dead end is
//! exactly as above; OpenClaw would run no heartbeat on a copy or on
//! `rh-none`. Then the copy parts are taken out, the dead end is put back as
//! the Phase 1 shape it replaces, and the Phase 1 checks run on the rest.
//!
//! **Not wired.** Nothing in the daemon builds an [`OpenClawInstances`]
//! yet: every agent is still served `shared`, and the legacy template and
//! its checks are unchanged. 12c 6a2 B3b wires it (see [`OpenClawInstances`] for
//! what it must call).
//!
//! [instances.md]: ../../../../../docs/protocol/instances.md

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};

use super::OpenClawControl;
use super::shared_config::{
    TemplateError, a2a_bindings, differing_fields, live_provider_view, shared_entry_with,
};
use super::slots::{IDLE_MODEL, IDLE_PROVIDER, SlotTemplate, idle_deny_list, idle_provider};
use crate::instances::runtime::RuntimeToken;
use crate::instances::store::Payer;
use crate::instances::{
    InstanceId, InstanceRuntime, InstanceSpec, NamespaceEntry, RuntimeError, RuntimeRecord,
};
use crate::lockdown::{
    GlobalToolsProfile, HeartbeatEra, OPENCLAW_SHARED_WORKSPACE_DIR, openclaw_agent_id,
    openclaw_heartbeat_problem,
};
use crate::shared_skills::SharedSkill;

/// The dead-end agent the channel-wide `a2a` bindings route to while copies
/// exist (§ 3.1). Reserved, as `rh-req-*` is.
pub const NONE_AGENT: &str = "rh-none";

/// The quarantine for unrecorded copy workspaces, next to
/// `batonly-shared/` under the workspace root ([`OpenClawInstances::orphans_root`]).
pub const ORPHANS_DIR: &str = "batonly-shared-orphans";

/// The prefix of a copy's proxy provider: `batonly-proxy-<instance hex>`
/// (§ 5.3; OpenClaw keys `apiKey` by provider, so each copy has its own).
pub const PROVIDER_PREFIX: &str = "batonly-proxy-";

/// `batonly-proxy-<hex>`: copy `id`'s provider.
#[must_use]
pub fn provider_name(id: &InstanceId) -> String {
    format!("{PROVIDER_PREFIX}{}", id.hex())
}

/// Copy `id`'s model reference: `batonly-proxy-<hex>/<model>`.
#[must_use]
pub fn model_ref(id: &InstanceId, model: &str) -> String {
    format!("{}/{model}", provider_name(id))
}

/// A copy's OpenClaw session key for a runtime context (§ 2.3): the copy is
/// both the agent and the peer, `agent:<id>:a2a:default:direct:<id>:<ctx>`.
#[must_use]
pub fn instance_session_key(id: &InstanceId, context_id: &str) -> String {
    super::session_key(id.as_str(), id.as_str(), context_id)
}

/// The copy and runtime context of one of [`instance_session_key`]'s keys:
/// `None` for any other key (another agent, another peer, a peer that is
/// not the agent, an empty context).
#[must_use]
pub fn parse_instance_session_key(key: &str) -> Option<(InstanceId, &str)> {
    let agent = key.strip_prefix("agent:")?.split(':').next()?;
    let id: InstanceId = agent.parse().ok()?;
    let (peer, ctx) = super::parse_session_key(id.as_str(), key)?;
    (peer == id.as_str() && !ctx.is_empty()).then_some((id, ctx))
}

/// Where a payer's proxy listens, and the model it serves (§ 5.3: one
/// loopback listener per payer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyTarget {
    /// The proxy's loopback port.
    pub port: u16,
    /// The model ID the copy names (the proxy's payer's model).
    pub model: String,
}

impl ProxyTarget {
    /// `http://127.0.0.1:<port>/v1`.
    #[must_use]
    pub fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}/v1", self.port)
    }
}

/// Copy `id`'s provider: the payer's proxy, keyed with the copy's profile
/// token, serving exactly the one model over Chat Completions.
#[must_use]
pub fn instance_provider(target: &ProxyTarget, token: &str) -> Value {
    json!({
        "baseUrl": target.base_url(),
        "apiKey": token,
        "api": "openai-completions",
        "models": [{ "id": target.model, "name": target.model }],
    })
}

/// Copy `id`'s entry: the shared entry's Phase 1 shape for exactly the
/// carried `skills`, in its own `workspace`, with its own proxy model and no
/// fallbacks (a fallback could be B's own model).
#[must_use]
pub fn instance_entry(workspace: &str, skills: &[String], model_ref: &str) -> Value {
    let mut v = shared_entry_with(workspace, None, skills);
    v["model"] = json!({ "primary": model_ref, "fallbacks": [] });
    v
}

/// The one binding that routes copy `id`'s peer (and only it) to it.
#[must_use]
pub fn instance_binding(id: &str) -> Value {
    super::slots::slot_binding(id)
}

/// `rh-none`'s entry: its own empty workspace, the unresolvable
/// [`IDLE_MODEL`] with no fallbacks, no skills, memory search off, and every
/// tool denied, elevated off. A turn that lands here reaches no model, no
/// tool and nothing of B's.
#[must_use]
pub fn none_entry(workspace: &str) -> Value {
    json!({
        "workspace": workspace,
        "model": { "primary": IDLE_MODEL, "fallbacks": [] },
        "memory": crate::lockdown::openclaw_entry_memory_template(),
        "skills": [],
        "tools": { "deny": idle_deny_list(), "elevated": { "enabled": false } },
    })
}

/// `channels.a2a.exposeAgents` while copies exist: `rh-none`, then the
/// slots.
#[must_use]
pub fn exposed(slots: Option<&SlotTemplate>) -> Value {
    let mut v = vec![json!(NONE_AGENT)];
    if let Some(t) = slots {
        v.extend(t.ids().map(|s| json!(s)));
    }
    Value::Array(v)
}

/// What the peer of a copy must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerExpect {
    /// `{token}` (a ready copy).
    Present,
    /// No peer (token removed: suspended, held, retained, failed).
    Absent,
    /// Either (not known since the connector started).
    Either,
}

/// One copy as the connector wrote it.
#[derive(Clone)]
pub struct CopyShape {
    /// Its canonical workspace.
    pub workspace: String,
    /// `agents.entries.<id>`, exactly.
    pub entry: Value,
    /// `models.providers.batonly-proxy-<hex>`, exactly (with the token).
    pub provider: Value,
    /// The skills it carries (their texts, for the on-disk check).
    pub skills: Vec<SharedSkill>,
    /// Its peer.
    pub peer: PeerExpect,
    /// Held after a sync could not take the copy in ([`OpenClawInstances::sync_all`]
    /// marked it failed): its entry stays as the connector had it, with no
    /// peer and its profile disabled, and its files on disk are not checked
    /// with the served copies' (they are the reason it failed, and nothing
    /// routes to it). The template check still demands the exact entry,
    /// provider and its exact binding, and no peer.
    pub held: bool,
    /// Its purge has begun (item 963 follow-up, a join during a purge):
    /// OpenClaw's `agents.delete` and the connector's own removal take its
    /// parts out in steps, and a step may fail after OpenClaw removed some
    /// of them (a delete the connector stopped waiting for). Each of its
    /// parts (entry, binding, peer, provider) is then accepted exactly as
    /// written **or gone**, never different, so another friend's copy can
    /// be made meanwhile. Its files on disk are not checked (they are being
    /// deleted). Taken out of the template when its purge completes.
    pub leaving: bool,
}

impl std::fmt::Debug for CopyShape {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the provider: it holds the profile token.
        f.debug_struct("CopyShape")
            .field("workspace", &self.workspace)
            .field("skills", &self.skills.len())
            .field("peer", &self.peer)
            .field("held", &self.held)
            .field("leaving", &self.leaving)
            .finish_non_exhaustive()
    }
}

/// The copy part of the template: the dead end's workspace and every copy
/// the connector holds records for.
#[derive(Debug, Clone, Default)]
pub struct InstanceTemplate {
    /// `rh-none`'s workspace, canonical.
    pub none_workspace: String,
    /// Copy ID → shape.
    pub copies: BTreeMap<String, CopyShape>,
}

impl InstanceTemplate {
    /// Whether `name` is one of these copies.
    #[must_use]
    pub fn has(&self, name: &str) -> bool {
        self.copies.contains_key(name)
    }
}

/// The copy or dead-end name `s` gives once OpenClaw normalised it, if any:
/// `rh-none`, or anything starting `rh-req-`.
fn instance_name(s: &str) -> Option<String> {
    let id = openclaw_agent_id(s);
    (id == NONE_AGENT || id.starts_with(InstanceId::PREFIX)).then_some(id)
}

/// Whether `s` names a copy's proxy provider (`batonly-proxy-…` itself or a
/// `batonly-proxy-…/model` reference), case and surrounding space ignored.
fn names_copy_provider(s: &str) -> bool {
    s.trim().to_ascii_lowercase().starts_with(PROVIDER_PREFIX)
}

/// The first place outside the copy parts where a key or string names a
/// copy, `rh-none` or a copy's provider.
fn find_instance_ref(v: &Value, path: &mut Vec<String>) -> Option<String> {
    let skipped = |path: &[String], k: &str| match path {
        [] => k == "bindings",
        [c] => c == "channels" && k == "a2a",
        [a, e] => {
            (a == "agents" && e == "entries" && instance_name(k).is_some())
                || (a == "models" && e == "providers" && names_copy_provider(k))
        }
        _ => false,
    };
    match v {
        Value::String(s) if instance_name(s).is_some() || names_copy_provider(s) => {
            Some(path.join("."))
        }
        Value::Array(a) => a.iter().enumerate().find_map(|(i, x)| {
            path.push(format!("[{i}]"));
            let r = find_instance_ref(x, path);
            path.pop();
            r
        }),
        Value::Object(o) => o.iter().find_map(|(k, x)| {
            if skipped(path, k) {
                return None;
            }
            path.push(k.clone());
            let r = if instance_name(k).is_some() || names_copy_provider(k) {
                Some(path.join("."))
            } else {
                find_instance_ref(x, path)
            };
            path.pop();
            r
        }),
        _ => None,
    }
}

/// How often `s` appears as a key or a string value anywhere in `v`.
fn count_str(v: &Value, s: &str) -> usize {
    match v {
        Value::String(x) => usize::from(x == s),
        Value::Array(a) => a.iter().map(|x| count_str(x, s)).sum(),
        Value::Object(o) => o
            .iter()
            .map(|(k, x)| usize::from(k == s) + count_str(x, s))
            .sum(),
        _ => 0,
    }
}

/// A plain token: what the connector mints (`[A-Za-z0-9_-]`, at least 16).
fn plain_token(t: &str) -> bool {
    t.len() >= 16
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Check the copy part of `config` (the file, or with `live` the gateway's
/// `config.get`, where OpenClaw redacts tokens):
/// - `rh-none` is exactly [`none_entry`], `batonly-none` exactly the dead-end
///   provider, both channel-wide `a2a` bindings route to `rh-none` (each
///   once), and `exposeAgents` is `[rh-none]` and the slots;
/// - each copy's entry and provider are exactly the template's, and it has
///   exactly one binding, [`instance_binding`];
/// - every binding that names a copy or `rh-none` (as agent or as peer, in
///   any spelling OpenClaw reads as that name) is one of those, once;
/// - every `rh-req-*` peer is a copy's, exactly `{token}`, with a token no
///   other peer has (a shared token would be a route between copies), and
///   present or absent as the template says; no peer is `rh-none`;
/// - every `rh-req-*` entry, peer or provider is a copy's (in its exact
///   spelling), and no copy's provider token is another's or the Mode 2
///   proxy's;
/// - OpenClaw would run no heartbeat on a copy or `rh-none`;
/// - nothing else in the config names a copy, `rh-none` or a copy's
///   provider (so a copy's entry, checked exactly, is the only place that
///   names its provider: `check_proxy_refs` per copy).
///
/// # Errors
///
/// [`TemplateError::Mismatch`] naming what differs (never a value).
#[allow(clippy::too_many_lines)] // one check, in the spec's order
pub fn check_instances(
    config: &Value,
    t: &InstanceTemplate,
    slots: Option<&SlotTemplate>,
    era: HeartbeatEra,
    live: bool,
) -> Result<(), TemplateError> {
    let bad = |m: String| Err(TemplateError::Mismatch(m));
    let entries = config.pointer("/agents/entries").and_then(Value::as_object);
    // The dead end.
    let want_none = none_entry(&t.none_workspace);
    let got_none = entries.and_then(|e| e.get(NONE_AGENT));
    if got_none != Some(&want_none) {
        return bad(format!(
            "agents.entries.{NONE_AGENT} is not exactly the dead end ({})",
            differing_fields(&want_none, got_none)
        ));
    }
    let provider = config.pointer(&format!("/models/providers/{IDLE_PROVIDER}"));
    let provider_ok = if live {
        provider.map(live_provider_view) == Some(live_provider_view(&idle_provider()))
    } else {
        provider == Some(&idle_provider())
    };
    if !provider_ok {
        return bad(format!(
            "models.providers.{IDLE_PROVIDER} is not exactly the dead end's provider"
        ));
    }
    // Entries.
    for (id, c) in &t.copies {
        let got = entries.and_then(|e| e.get(id));
        // A copy being purged: exactly as written, or gone.
        if c.leaving && got.is_none() {
            continue;
        }
        if got != Some(&c.entry) {
            return bad(format!(
                "agents.entries.{id} is not exactly the copy's entry ({})",
                differing_fields(&c.entry, got)
            ));
        }
    }
    for (k, e) in entries.into_iter().flatten() {
        if let Some(n) = instance_name(k)
            && (n != *k || (n != NONE_AGENT && !t.has(k)))
        {
            return bad(format!(
                "agents.entries.{k:?} is in the copies' namespace but is no copy the connector holds (another spelling, an orphan, or B's own agent)"
            ));
        }
        if e.get("id")
            .and_then(Value::as_str)
            .and_then(instance_name)
            .is_some()
        {
            return bad(format!(
                "agents.entries.{k}.id names a copy or {NONE_AGENT}"
            ));
        }
    }
    // Bindings.
    let none_bindings = a2a_bindings(NONE_AGENT);
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut none_seen = [0usize; 2];
    for (i, b) in config
        .get("bindings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let agent = b
            .get("agentId")
            .and_then(Value::as_str)
            .and_then(instance_name);
        let peer = b
            .pointer("/match/peer/id")
            .and_then(Value::as_str)
            .and_then(instance_name);
        if let Some(k) = none_bindings.iter().position(|n| n == b) {
            none_seen[k] += 1;
            continue;
        }
        let Some(name) = agent.clone().or(peer.clone()) else {
            continue;
        };
        let exact = agent.as_deref() == Some(name.as_str())
            && peer.as_deref() == Some(name.as_str())
            && t.has(&name)
            && *b == instance_binding(&name);
        if !exact || !seen.insert(name.clone()) {
            return bad(format!(
                "bindings[{i}] names {name} other than as a copy's one binding"
            ));
        }
    }
    if none_seen != [1, 1] {
        return bad(format!(
            "the channel-wide a2a bindings must each route to {NONE_AGENT} exactly once"
        ));
    }
    if let Some(missing) = t
        .copies
        .iter()
        .find(|(k, c)| !c.leaving && !seen.contains(*k))
        .map(|(k, _)| k)
    {
        return bad(format!("bindings lack copy {missing}'s binding"));
    }
    if config.pointer("/channels/a2a/exposeAgents") != Some(&exposed(slots)) {
        return bad(format!(
            "channels.a2a.exposeAgents is not {NONE_AGENT} and the slots"
        ));
    }
    // Peers.
    let peers = config
        .pointer("/channels/a2a/peers")
        .and_then(Value::as_object);
    for (k, p) in peers.into_iter().flatten() {
        let Some(n) = instance_name(k) else { continue };
        if n != *k || !t.has(k) {
            return bad(format!(
                "channels.a2a.peers.{k:?} is in the copies' namespace but is no copy the connector holds"
            ));
        }
        let ok = p.as_object().is_some_and(|o| {
            o.len() == 1
                && o.get("token").is_some_and(|v| {
                    if live {
                        v.is_string()
                    } else {
                        // Nowhere else in the config: not another peer's,
                        // not a header, not any other value or key.
                        v.as_str()
                            .is_some_and(|s| plain_token(s) && count_str(config, s) == 1)
                    }
                })
        });
        if !ok {
            return bad(format!(
                "channels.a2a.peers.{k} is not exactly the copy's peer (its own token only)"
            ));
        }
    }
    for (id, c) in t.copies.iter().filter(|(_, c)| !c.leaving) {
        let has = peers.is_some_and(|p| p.contains_key(id));
        match c.peer {
            PeerExpect::Present if !has => {
                return bad(format!("channels.a2a.peers.{id} is missing"));
            }
            PeerExpect::Absent if has => {
                return bad(format!(
                    "channels.a2a.peers.{id} is there, but the copy's token was removed"
                ));
            }
            _ => {}
        }
    }
    // Providers.
    let providers = config
        .pointer("/models/providers")
        .and_then(Value::as_object);
    for (id, c) in &t.copies {
        let name = provider_name(
            &id.parse()
                .map_err(|_| TemplateError::Mismatch(format!("{id} is not an instance ID")))?,
        );
        let got = providers.and_then(|p| p.get(&name));
        if c.leaving && got.is_none() {
            continue;
        }
        let ok = if live {
            got.map(live_provider_view) == Some(live_provider_view(&c.provider))
        } else {
            got == Some(&c.provider)
        };
        if !ok {
            return bad(format!(
                "models.providers.{name} is not exactly copy {id}'s proxy provider ({})",
                differing_fields(&c.provider, got)
            ));
        }
    }
    for (k, _) in providers.into_iter().flatten() {
        if names_copy_provider(k) {
            let known = t
                .copies
                .keys()
                .filter_map(|id| id.parse::<InstanceId>().ok())
                .any(|id| provider_name(&id) == *k);
            if !known {
                return bad(format!(
                    "models.providers.{k:?} is a copy's provider name, but no copy the connector holds has it"
                ));
            }
        }
    }
    if !live {
        for (id, c) in &t.copies {
            // A copy being purged whose provider is already gone holds no
            // token in the config any more.
            if c.leaving
                && id
                    .parse::<InstanceId>()
                    .is_ok_and(|i| providers.is_none_or(|p| !p.contains_key(&provider_name(&i))))
            {
                continue;
            }
            // The copy's proxy token appears once in the whole config (its
            // own provider): no other provider, header, peer or value.
            let key = c.provider.get("apiKey").and_then(Value::as_str);
            if key.is_none_or(|k| count_str(config, k) != 1) {
                return bad(
                    "a copy's proxy token is used by another provider (each copy has its own)"
                        .into(),
                );
            }
        }
    }
    // Heartbeat.
    for who in t.copies.keys().map(String::as_str).chain([NONE_AGENT]) {
        if let Some(p) = openclaw_heartbeat_problem(config, who, era) {
            return bad(format!("{p} (agent {who})"));
        }
    }
    if let Some(at) = find_instance_ref(config, &mut Vec::new()) {
        return bad(format!(
            "{at} names a per-requester copy, {NONE_AGENT} or a copy's proxy provider"
        ));
    }
    Ok(())
}

/// How `config` differs from copy `id`'s own parts in the template (its
/// entry, provider, binding and peer), as field names only; `None` when it
/// does not.
fn copy_part_difference(
    config: &Value,
    id: &str,
    c: &CopyShape,
    live: bool,
) -> Option<Vec<String>> {
    let mut out = Vec::new();
    if config.pointer(&format!("/agents/entries/{id}")) != Some(&c.entry) {
        out.push(format!("agents.entries.{id}"));
    }
    if let Ok(iid) = id.parse::<InstanceId>() {
        let name = provider_name(&iid);
        let got = config.pointer(&format!("/models/providers/{name}"));
        let ok = if live {
            got.map(live_provider_view) == Some(live_provider_view(&c.provider))
        } else {
            got == Some(&c.provider)
        };
        if !ok {
            out.push(format!("models.providers.{name}"));
        }
    }
    let named: Vec<&Value> = config
        .get("bindings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|b| binding_names(b, id))
        .collect();
    if named != [&instance_binding(id)] {
        out.push(format!("bindings (copy {id})"));
    }
    let peer = config.pointer(&format!("/channels/a2a/peers/{id}"));
    let peer_ok = match (c.peer, peer) {
        (PeerExpect::Absent, None) | (PeerExpect::Either, _) => true,
        (PeerExpect::Present, Some(p)) => p
            .as_object()
            .is_some_and(|o| o.len() == 1 && o.get("token").is_some_and(Value::is_string)),
        _ => false,
    };
    if !peer_ok {
        out.push(format!("channels.a2a.peers.{id}"));
    }
    (!out.is_empty()).then_some(out)
}

/// Whether binding `b` names copy `id`, as its agent or as its peer.
fn binding_names(b: &Value, id: &str) -> bool {
    let agent = b
        .get("agentId")
        .and_then(Value::as_str)
        .and_then(instance_name);
    let peer = b
        .pointer("/match/peer/id")
        .and_then(Value::as_str)
        .and_then(instance_name);
    agent.as_deref() == Some(id) || peer.as_deref() == Some(id)
}

/// Whether some binding of `config` names copy `id` and is not exactly the
/// copy's own binding ([`instance_binding`]): it ties the copy to another
/// agent or peer.
fn binds_copy_to_other(config: &Value, id: &str) -> bool {
    let own = instance_binding(id);
    config
        .get("bindings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|b| binding_names(b, id) && *b != own)
}

/// Copy `id`'s own parts of `config` put back as the template has them
/// (only for [`classify_mismatch`]'s what-if: a peer keeps the token it
/// has when that is a plain string).
fn repair_copy_parts(config: &mut Value, id: &str, c: &CopyShape) {
    if let Some(e) = config
        .pointer_mut("/agents/entries")
        .and_then(Value::as_object_mut)
    {
        e.insert(id.to_owned(), c.entry.clone());
    }
    if let Ok(iid) = id.parse::<InstanceId>()
        && let Some(p) = config
            .pointer_mut("/models/providers")
            .and_then(Value::as_object_mut)
    {
        p.insert(provider_name(&iid), c.provider.clone());
    }
    if let Some(b) = config.get_mut("bindings").and_then(Value::as_array_mut) {
        b.retain(|x| !binding_names(x, id));
        b.push(instance_binding(id));
    }
    if let Some(p) = config
        .pointer_mut("/channels/a2a/peers")
        .and_then(Value::as_object_mut)
    {
        match c.peer {
            PeerExpect::Absent => {
                p.remove(id);
            }
            PeerExpect::Present => {
                let keep = p
                    .get(id)
                    .and_then(|v| v.get("token"))
                    .and_then(Value::as_str);
                let token = keep
                    .filter(|t| plain_token(t))
                    .map_or_else(|| format!("repaired-token-of-{id}"), str::to_owned);
                p.insert(id.to_owned(), json!({ "token": token }));
            }
            PeerExpect::Either => {}
        }
    }
}

/// Which copies a failed [`check_instances`] is about (12c 6a2 B3): the
/// copies whose own parts (entry, provider, binding, peer) differ from the
/// template, **when putting only those back makes the whole check pass**;
/// `None` when something else fails too (the dead end, the channel-wide
/// bindings, `exposeAgents`, another peer, a stray name): that stops all
/// serving. `Some` is empty when the check passes. Each copy comes with the
/// names of the fields that differ, never a value.
#[must_use]
pub fn classify_mismatch(
    config: &Value,
    t: &InstanceTemplate,
    slots: Option<&SlotTemplate>,
    era: HeartbeatEra,
    live: bool,
) -> Option<Vec<(String, Vec<String>)>> {
    let mut repaired = config.clone();
    let mut culprits = Vec::new();
    for (id, c) in &t.copies {
        // A binding that ties the copy to anything else (the shared agent,
        // an agent of B's, a slot, another copy) is something rewriting
        // routes on the gateway, not one copy drifting: it stays global
        // (B3A-01). Only the copy's own binding missing or repeated is the
        // copy's alone.
        if binds_copy_to_other(config, id) {
            return None;
        }
        if let Some(fields) = copy_part_difference(config, id, c, live) {
            repair_copy_parts(&mut repaired, id, c);
            culprits.push((id.clone(), fields));
        }
    }
    check_instances(&repaired, t, slots, era, live)
        .is_ok()
        .then_some(culprits)
}

/// `config` as the Phase 1 checks read it: without the copy parts
/// [`check_instances`] checked (copies' entries, bindings, peers and
/// providers; `rh-none`; `batonly-none` when Mode 3 slots are off), and
/// with the dead end put back as the shape it replaces (the channel-wide
/// `a2a` bindings to the shared agent, the shared agent first in
/// `exposeAgents`). So anything else, an extra `a2a` route in particular,
/// is still refused there.
#[must_use]
pub fn strip_instances(
    config: &Value,
    agent_id: &str,
    t: &InstanceTemplate,
    slots_on: bool,
) -> Value {
    let ids: Vec<&str> = t.copies.keys().map(String::as_str).collect();
    strip_copies(config, agent_id, &ids, slots_on)
}

/// The copy IDs `config` itself names: the keys of `agents.entries` that
/// are copy IDs (`rh-req-<hex>`, as [`InstanceId`] parses them), for a
/// check that has no template of its own (`connector doctor`, item 937).
#[must_use]
pub fn copy_entry_ids(config: &Value) -> Vec<String> {
    config
        .pointer("/agents/entries")
        .and_then(Value::as_object)
        .map(|e| {
            e.keys()
                .filter(|k| k.parse::<InstanceId>().is_ok())
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

/// [`strip_instances`] for the copies `ids`: exactly the connector's own
/// copy writes come out (the `rh-none` entry, its two `a2a` bindings
/// exactly, each copy's entry, its exact binding, its peer and its
/// provider, and `rh-none` in `exposeAgents` back to the shared agent's
/// ID); anything else is left for the shared lockdown to judge.
#[must_use]
pub fn strip_copies(config: &Value, agent_id: &str, ids: &[&str], slots_on: bool) -> Value {
    let mut c = config.clone();
    if let Some(e) = c
        .pointer_mut("/agents/entries")
        .and_then(Value::as_object_mut)
    {
        e.remove(NONE_AGENT);
        for id in ids {
            e.remove(*id);
        }
    }
    let none_bindings = a2a_bindings(NONE_AGENT);
    if let Some(b) = c.get_mut("bindings").and_then(Value::as_array_mut) {
        let had_none = b.iter().any(|x| none_bindings.contains(x));
        b.retain(|x| {
            !none_bindings.contains(x) && !ids.iter().any(|id| *x == instance_binding(id))
        });
        if had_none {
            b.splice(0..0, a2a_bindings(agent_id));
        }
    }
    if let Some(a2a) = c
        .pointer_mut("/channels/a2a")
        .and_then(Value::as_object_mut)
    {
        if let Some(x) = a2a.get_mut("exposeAgents").and_then(Value::as_array_mut) {
            for v in x.iter_mut() {
                if v.as_str() == Some(NONE_AGENT) {
                    *v = json!(agent_id);
                }
            }
        }
        if let Some(p) = a2a.get_mut("peers").and_then(Value::as_object_mut) {
            for id in ids {
                p.remove(*id);
            }
        }
    }
    if let Some(p) = c
        .pointer_mut("/models/providers")
        .and_then(Value::as_object_mut)
    {
        for id in ids {
            if let Ok(id) = id.parse::<InstanceId>() {
                p.remove(&provider_name(&id));
            }
        }
        if !slots_on {
            p.remove(IDLE_PROVIDER);
        }
    }
    c
}

/// Whether an entry under reserved name `k` looks like one the connector
/// wrote (its workspace exactly `<ns_root>/<k>`, compared as paths with
/// `ns_root` the canonical `batonly-shared` directory, and a model on the
/// copy's own provider or the dead-end model), so that the sweep may remove
/// it as an orphan: anything else is B's own agent, which is refused, never
/// deleted.
#[must_use]
pub fn looks_like_batonly_copy(k: &str, entry: &Value, ns_root: &Path) -> bool {
    let ws_ok = entry
        .get("workspace")
        .and_then(Value::as_str)
        .is_some_and(|w| instance_name(k).as_deref() == Some(k) && Path::new(w) == ns_root.join(k));
    let model = entry.pointer("/model/primary").and_then(Value::as_str);
    let model_ok = if k == NONE_AGENT {
        model == Some(IDLE_MODEL)
    } else {
        k.parse::<InstanceId>().is_ok_and(|id| {
            model.is_some_and(|m| m.starts_with(&format!("{}/", provider_name(&id))))
        })
    };
    ws_ok && model_ok
}

/// Refuse, before any write, a config with an agent, peer or binding of
/// B's own in the copies' namespace (§ 2.3: `rh-req-*` and `rh-none` are
/// reserved): an entry that does not look like the connector's
/// ([`looks_like_batonly_copy`]), a peer that is not exactly `{token}`, or a
/// binding naming a reserved name that is not one the connector writes.
///
/// # Errors
///
/// [`TemplateError::Input`] naming it, with the rename hint.
pub fn refuse_b_owned_reserved(current: &Value, ns_root: &Path) -> Result<(), TemplateError> {
    let refuse = |what: String| {
        Err(TemplateError::Input(format!(
            "{} ({what}): Batonly reserves the names rh-req-* and {NONE_AGENT} for per-requester copies; rename it",
            crate::lockdown::AGENT_ID_RESERVED
        )))
    };
    for (k, e) in current
        .pointer("/agents/entries")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        if instance_name(k).is_some() && !looks_like_batonly_copy(k, e, ns_root) {
            return refuse(format!("agents.entries.{k}"));
        }
    }
    for (k, p) in current
        .pointer("/channels/a2a/peers")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        if let Some(n) = instance_name(k) {
            let plain = p
                .as_object()
                .is_some_and(|o| o.len() == 1 && o.get("token").is_some_and(Value::is_string));
            if n == NONE_AGENT || n != *k || !plain {
                return refuse(format!("channels.a2a.peers.{k}"));
            }
        }
    }
    let none_bindings = a2a_bindings(NONE_AGENT);
    for (i, b) in current
        .get("bindings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let names = b
            .get("agentId")
            .and_then(Value::as_str)
            .and_then(instance_name)
            .or_else(|| {
                b.pointer("/match/peer/id")
                    .and_then(Value::as_str)
                    .and_then(instance_name)
            });
        let Some(n) = names else { continue };
        if !none_bindings.contains(b) && *b != instance_binding(&n) {
            return refuse(format!("bindings[{i}]"));
        }
    }
    Ok(())
}

/// `bindings` with the dead end in place: the two channel-wide `a2a`
/// bindings to the shared agent (or already to `rh-none`) replaced by
/// `rh-none`'s, first; `drop` copies' bindings removed; `add` appended.
fn bindings_with(current: &Value, agent_id: &str, drop: &[&str], add: Option<&str>) -> Vec<Value> {
    let shared = a2a_bindings(agent_id);
    let none = a2a_bindings(NONE_AGENT);
    let mut b: Vec<Value> = current
        .get("bindings")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|x| {
            !shared.contains(x)
                && !none.contains(x)
                && !drop.iter().any(|id| *x == instance_binding(id))
        })
        .collect();
    b.splice(0..0, none);
    // A copy's binding already there keeps its place (a re-run writes
    // nothing); a missing one goes last.
    if let Some(id) = add
        && !b.contains(&instance_binding(id))
    {
        b.push(instance_binding(id));
    }
    b
}

/// The merge patch that writes copy `id` (its entry, binding and provider;
/// not its peer, which [`InstanceRuntime::add_token`] writes) into
/// `current`, with the dead end where it is not yet: `rh-none`,
/// `batonly-none`, the channel-wide bindings and `exposeAgents`. Only what
/// differs from `current` is written, so a create costs no channel restart
/// of its own when OpenClaw hot-reloads entries, bindings and providers
/// (instances.md § 3.3). Returns the patch and its replace paths.
///
/// # Errors
///
/// [`TemplateError::Input`] for a `$` in anything written.
pub fn create_patch(
    current: &Value,
    agent_id: &str,
    id: &InstanceId,
    shape: &CopyShape,
    none_workspace: &str,
    slots: Option<&SlotTemplate>,
) -> Result<(Value, Vec<String>), TemplateError> {
    let id_s = id.as_str();
    let pname = provider_name(id);
    for v in [&shape.entry, &shape.provider] {
        if dollar(v) {
            return Err(TemplateError::Input(
                "a copy's value contains '$' (the template has no substitution)".into(),
            ));
        }
    }
    let (mut patch, mut replace) =
        dead_end_patch(current, agent_id, none_workspace, Some(id_s), slots)?;
    let at = |p: &str| current.pointer(p);
    if at(&format!("/agents/entries/{id_s}")) != Some(&shape.entry) {
        patch["agents"]["entries"][id_s] = shape.entry.clone();
        replace.push(format!("agents.entries.{id_s}"));
    }
    if at(&format!("/models/providers/{pname}")) != Some(&shape.provider) {
        patch["models"]["providers"][&pname] = shape.provider.clone();
        replace.push(format!("models.providers.{pname}"));
    }
    Ok((patch, replace))
}

/// The dead end's part of [`create_patch`], alone: `rh-none`, `batonly-none`,
/// the channel-wide `a2a` bindings routed to it (with copy `add`'s binding
/// when given) and `exposeAgents`, each only where `current` differs. A sync
/// of no copy at all makes the dead end with this (the copies' check needs
/// it whether or not a copy exists).
///
/// # Errors
///
/// [`TemplateError::Input`] for a `$` in the dead end's entry.
pub fn dead_end_patch(
    current: &Value,
    agent_id: &str,
    none_workspace: &str,
    add: Option<&str>,
    slots: Option<&SlotTemplate>,
) -> Result<(Value, Vec<String>), TemplateError> {
    let none = none_entry(none_workspace);
    if dollar(&none) {
        return Err(TemplateError::Input(
            "a copy's value contains '$' (the template has no substitution)".into(),
        ));
    }
    let mut patch = json!({});
    let mut replace = Vec::new();
    let at = |p: &str| current.pointer(p);
    if at(&format!("/agents/entries/{NONE_AGENT}")) != Some(&none) {
        patch["agents"]["entries"][NONE_AGENT] = none;
        replace.push(format!("agents.entries.{NONE_AGENT}"));
    }
    let bindings = bindings_with(current, agent_id, &[], add);
    if current.get("bindings") != Some(&Value::Array(bindings.clone())) {
        patch["bindings"] = Value::Array(bindings);
    }
    // One owner for `exposeAgents`: the dead end and the slots the
    // connector is set up with now (never the ones the file happens to
    // hold: Mode 3 turned on or off with copies converges, B2-01).
    let Value::Array(expose) = exposed(slots) else {
        unreachable!("exposed() is an array")
    };
    if at("/channels/a2a/exposeAgents") != Some(&Value::Array(expose.clone())) {
        patch["channels"]["a2a"]["exposeAgents"] = Value::Array(expose);
        replace.push("channels.a2a.exposeAgents".to_owned());
    }
    if at(&format!("/models/providers/{IDLE_PROVIDER}")) != Some(&idle_provider()) {
        patch["models"]["providers"][IDLE_PROVIDER] = idle_provider();
        replace.push(format!("models.providers.{IDLE_PROVIDER}"));
    }
    Ok((patch, replace))
}

/// The adapter's one template write with copies (12c 6a2 B2, instances.md
/// § 3.1): [`patch_with_slots`] for the shared agent (its Phase 1 shape,
/// written from `config` as [`strip_instances`] leaves it) with the copy
/// part of `t` put back in the **same** patch, so the config is never
/// between the two: the channel-wide `a2a` bindings go to the dead end
/// [`NONE_AGENT`] (the shared entry stays unreachable), `exposeAgents` is
/// the dead end and the slots, every copy's binding and, when its peer is
/// expected, its peer (its token as `config` holds it) stay, and the dead
/// end's and each copy's entry and provider are written when they differ.
/// `config` is the whole config, copies included.
///
/// # Errors
///
/// [`TemplateError::Input`] for a `$` in a copy's value, for a copy whose
/// peer is expected but holds no token, or whatever
/// [`patch_with_slots`] refuses (a reserved agent that is none of `t`'s,
/// so copies the connector does not hold are never overwritten).
#[allow(clippy::too_many_arguments)] // the template's inputs
pub fn patch_with_instances(
    config: &Value,
    agent_id: &str,
    workspace: &str,
    peers: &BTreeMap<String, String>,
    mode2: Option<&crate::mode2::ProxyEndpoint>,
    slots: Option<&SlotTemplate>,
    skills: &[String],
    t: &InstanceTemplate,
) -> Result<(Value, Vec<String>), TemplateError> {
    let base = strip_instances(config, agent_id, t, slots.is_some());
    let (mut patch, mut replace) = super::shared_config::patch_with_slots(
        &base, agent_id, workspace, peers, mode2, slots, skills,
    )?;
    let none = none_entry(&t.none_workspace);
    for v in std::iter::once(&none).chain(t.copies.values().flat_map(|c| [&c.entry, &c.provider])) {
        if dollar(v) {
            return Err(TemplateError::Input(
                "a copy's value contains '$' (the template has no substitution)".into(),
            ));
        }
    }
    let at = |p: &str| config.pointer(p);
    if at(&format!("/agents/entries/{NONE_AGENT}")) != Some(&none) {
        patch["agents"]["entries"][NONE_AGENT] = none;
        replace.push(format!("agents.entries.{NONE_AGENT}"));
    }
    // The bindings: the dead end's two first (the shared agent's are what
    // `patch_with_slots` wrote), the rest as they are, then each copy's.
    let mut bindings: Vec<Value> = patch
        .get("bindings")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let shared = a2a_bindings(agent_id);
    bindings.retain(|b| !shared.contains(b));
    bindings.splice(0..0, a2a_bindings(NONE_AGENT));
    for id in t.copies.keys() {
        bindings.push(instance_binding(id));
    }
    patch["bindings"] = Value::Array(bindings);
    // `channels.a2a` is written whole: the dead end's exposure, and the
    // copies' peers (never a token the config does not hold).
    patch["channels"]["a2a"]["exposeAgents"] = exposed(slots);
    for (id, c) in &t.copies {
        let token = at(&format!("/channels/a2a/peers/{id}/token")).and_then(Value::as_str);
        match (c.peer, token) {
            (PeerExpect::Absent, _) | (PeerExpect::Either, None) => {}
            (_, Some(tok)) => {
                if tok.contains('$') {
                    return Err(TemplateError::Input(
                        "a copy's value contains '$' (the template has no substitution)".into(),
                    ));
                }
                patch["channels"]["a2a"]["peers"][id] = json!({ "token": tok });
            }
            (PeerExpect::Present, None) => {
                return Err(TemplateError::Input(format!(
                    "copy {id}'s peer is expected but the config holds no token for it; the copies are synced first"
                )));
            }
        }
    }
    for (id, c) in &t.copies {
        if at(&format!("/agents/entries/{id}")) != Some(&c.entry) {
            patch["agents"]["entries"][id] = c.entry.clone();
            replace.push(format!("agents.entries.{id}"));
        }
        let name = provider_name(
            &id.parse()
                .map_err(|_| TemplateError::Input(format!("{id} is not an instance ID")))?,
        );
        if at(&format!("/models/providers/{name}")) != Some(&c.provider) {
            patch["models"]["providers"][&name] = c.provider.clone();
            replace.push(format!("models.providers.{name}"));
        }
    }
    if slots.is_none()
        && at(&format!("/models/providers/{IDLE_PROVIDER}")) != Some(&idle_provider())
    {
        patch["models"]["providers"][IDLE_PROVIDER] = idle_provider();
        replace.push(format!("models.providers.{IDLE_PROVIDER}"));
    }
    Ok((patch, replace))
}

/// Before the adapter's template write with copies: OpenClaw must run no
/// heartbeat on the dead end or a copy once their entries exist
/// ([`super::slots::check_heartbeat_before_write`] over their IDs).
///
/// # Errors
///
/// [`TemplateError::Input`] naming why.
pub fn check_heartbeat_before_write(
    current: &Value,
    agent_id: &str,
    t: &InstanceTemplate,
    era: HeartbeatEra,
) -> Result<(), TemplateError> {
    let ids: Vec<String> = t
        .copies
        .keys()
        .cloned()
        .chain([NONE_AGENT.to_owned()])
        .collect();
    super::slots::check_heartbeat_before_write(current, agent_id, &ids, era)
}

/// The merge patch that removes copy `id` (§ 4.8, one patch): its entry,
/// binding, peer and provider, as far as `current` still has them. The dead
/// end stays. `None` when nothing is left to remove.
#[must_use]
pub fn remove_patch(current: &Value, id: &InstanceId) -> Option<Value> {
    let id_s = id.as_str();
    let pname = provider_name(id);
    let mut patch = json!({});
    let mut any = false;
    if current
        .pointer(&format!("/agents/entries/{id_s}"))
        .is_some()
    {
        patch["agents"]["entries"][id_s] = Value::Null;
        any = true;
    }
    if current
        .pointer(&format!("/channels/a2a/peers/{id_s}"))
        .is_some()
    {
        patch["channels"]["a2a"]["peers"][id_s] = Value::Null;
        any = true;
    }
    if current
        .pointer(&format!("/models/providers/{pname}"))
        .is_some()
    {
        patch["models"]["providers"][&pname] = Value::Null;
        any = true;
    }
    if let Some(b) = current.get("bindings").and_then(Value::as_array) {
        let names_it = |x: &Value| {
            x.get("agentId").and_then(Value::as_str) == Some(id_s)
                || x.pointer("/match/peer/id").and_then(Value::as_str) == Some(id_s)
        };
        if b.iter().any(names_it) {
            let kept: Vec<Value> = b.iter().filter(|x| !names_it(x)).cloned().collect();
            patch["bindings"] = Value::Array(kept);
            any = true;
        }
    }
    any.then_some(patch)
}

/// The merge patch (and its replace paths) that undoes `patch` applied to
/// `before` with `replace`: every value the patch set goes back to what
/// `before` held there (an object at a replace path whole), and what
/// `before` lacked is removed (`null`). Nothing the patch didn't touch is
/// written.
#[must_use]
pub fn inverse_patch(patch: &Value, before: &Value, replace: &[String]) -> (Value, Vec<String>) {
    fn walk(
        patch: &Value,
        before: Option<&Value>,
        at: &str,
        replace: &[String],
        out: &mut Vec<String>,
    ) -> Value {
        match patch {
            // A key the patch added with everything under it: removed whole,
            // so no empty parent object is left.
            _ if before.is_none_or(Value::is_null) => Value::Null,
            Value::Object(p)
                if !replace.iter().any(|r| r == at) && before.is_some_and(Value::is_object) =>
            {
                let mut o = serde_json::Map::new();
                for (k, v) in p {
                    let sub = if at.is_empty() {
                        k.clone()
                    } else {
                        format!("{at}.{k}")
                    };
                    o.insert(
                        k.clone(),
                        walk(v, before.and_then(|b| b.get(k)), &sub, replace, out),
                    );
                }
                Value::Object(o)
            }
            _ => {
                let b = before.cloned().unwrap_or(Value::Null);
                if b.is_object() && !at.is_empty() {
                    out.push(at.to_owned());
                }
                b
            }
        }
    }
    let mut out = Vec::new();
    let v = walk(patch, Some(before), "", replace, &mut out);
    (v, out)
}

/// `bindings` undone entry by entry: what is there now (`after`) without
/// the bindings `patch` added, with the ones it took out (from `before`)
/// back, so a binding written by someone else meanwhile stays. `None` when
/// the patch didn't write `bindings`.
fn undo_bindings(patch: &Value, before: &Value, after: &Value) -> Option<Value> {
    let written = patch.get("bindings")?.as_array()?;
    let was: Vec<Value> = before
        .get("bindings")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut now: Vec<Value> = after
        .get("bindings")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    now.retain(|b| was.contains(b) || !written.contains(b));
    for (i, b) in was.iter().enumerate() {
        if !written.contains(b) && !now.contains(b) {
            now.insert(i.min(now.len()), b.clone());
        }
    }
    Some(Value::Array(now))
}

/// Whether `now` holds what `before` held everywhere `patch` wrote (the
/// undo read back); `bindings` as a set of entries.
fn undone(patch: &Value, before: &Value, now: &Value, replace: &[String]) -> bool {
    fn walk(p: &Value, b: Option<&Value>, n: Option<&Value>, at: &str, replace: &[String]) -> bool {
        let null = |v: Option<&Value>| v.is_none_or(Value::is_null);
        if at == "bindings" {
            let set = |v: Option<&Value>| -> Vec<Value> {
                v.and_then(Value::as_array).cloned().unwrap_or_default()
            };
            let (bb, nn) = (set(b), set(n));
            return bb.iter().all(|x| nn.contains(x))
                && p.as_array()
                    .into_iter()
                    .flatten()
                    .all(|x| bb.contains(x) || !nn.contains(x));
        }
        match p {
            Value::Object(o)
                if !replace.iter().any(|r| r == at) && b.is_some_and(Value::is_object) =>
            {
                o.iter().all(|(k, v)| {
                    let sub = if at.is_empty() {
                        k.clone()
                    } else {
                        format!("{at}.{k}")
                    };
                    walk(
                        v,
                        b.and_then(|b| b.get(k)),
                        n.and_then(|n| n.get(k)),
                        &sub,
                        replace,
                    )
                })
            }
            _ => (null(b) && null(n)) || b == n,
        }
    }
    walk(patch, Some(before), Some(now), "", replace)
}

/// What a copy's queued failure starts with when its skill files changed
/// outside the connector ([`OpenClawInstances::check_skills`]); the files
/// follow, comma-separated. A live config mismatch queues field names, which
/// never start with it.
const SKILLS_CHANGED: &str = "skills_changed_outside";

/// The files of a queued failure that is a changed skill file
/// ([`OpenClawInstances::suspended_copies`]'s names), or `None` for any
/// other cause.
#[must_use]
pub fn skills_changed_files(fields: &str) -> Option<Vec<String>> {
    let files = fields.strip_prefix(SKILLS_CHANGED)?.strip_prefix(':')?;
    Some(files.split(',').map(str::to_owned).collect())
}

/// What [`OpenClawInstances::sync_all`] did. The copies' start suspends every
/// copy in [`Self::failed`] (it no longer serves: its peer was removed, its
/// profile disabled, and `add_token` refuses it) until a later sync
/// succeeds for it. A held copy's skills are taken from the approvals now,
/// which can differ from its disk after a skill was withdrawn: the start must
/// re-sync or suspend such a copy before `verify_with_instances` runs.
#[derive(Debug, Default)]
#[must_use]
pub struct SyncReport {
    /// The copies written, in order.
    pub records: Vec<RuntimeRecord>,
    /// The copies that failed, each with why: left as the config had them
    /// (the start marks them `failed`).
    pub failed: Vec<(InstanceId, RuntimeError)>,
    /// The copies whose workspace held skill files other than the approved
    /// set when the sync began, and which the sync rewrote (the healing):
    /// their IDs only, never what the files held (instances.md § 2.4). Set only
    /// after the sync's checked write committed.
    pub rewritten: Vec<InstanceId>,
}

/// A copy's `skills/` set aside before a sync rewrites it, to put back if
/// that copy or the sync's write fails.
struct SkillsBackup {
    skills: PathBuf,
    aside: Option<PathBuf>,
}

impl SkillsBackup {
    /// Move `<ws>/skills` (if any, and not a link) to a sibling name.
    fn take(ws: &Path) -> std::io::Result<Self> {
        let skills = crate::shared_skills::openclaw_skills_dir(ws);
        let aside = ws.join("skills.batonly-sync");
        match std::fs::symlink_metadata(&aside) {
            Ok(m) if m.is_dir() && !m.file_type().is_symlink() => std::fs::remove_dir_all(&aside)?,
            Ok(_) => std::fs::remove_file(&aside)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        match std::fs::symlink_metadata(&skills) {
            Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {
                std::fs::rename(&skills, &aside)?;
                Ok(Self {
                    skills,
                    aside: Some(aside),
                })
            }
            Ok(_) | Err(_) => Ok(Self {
                skills,
                aside: None,
            }),
        }
    }

    /// Put the set-aside `skills/` back (best effort).
    fn restore(self) {
        let _ = std::fs::remove_dir_all(&self.skills);
        if let Some(a) = &self.aside {
            let _ = std::fs::rename(a, &self.skills);
        }
    }

    /// The rewrite stays: drop what was set aside.
    fn drop_backup(self) {
        if let Some(a) = &self.aside {
            let _ = std::fs::remove_dir_all(a);
        }
    }
}

/// The runtime record of copy `id` (no token, § 10.2).
fn record_of(id: &InstanceId, ws: &Path) -> RuntimeRecord {
    RuntimeRecord {
        instance_id: id.clone(),
        data: json!({
            "kind": "openclaw",
            "entry": id.as_str(),
            "peer": id.as_str(),
            "provider": provider_name(id),
            "workspace": ws,
        }),
    }
}

/// Apply a merge patch as `openclaw config patch` does: objects merge,
/// `null` removes, everything else (and each of `replace`) is set whole.
fn merge_patch(target: &mut Value, patch: &Value, at: &str, replace: &[String]) {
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
                    merge_patch(t.entry(k.clone()).or_insert(Value::Null), v, &sub, replace);
                }
            }
        }
        (t, p) => *t = p.clone(),
    }
}

/// Whether any key or string in `v` holds `$`.
fn dollar(v: &Value) -> bool {
    match v {
        Value::String(s) => s.contains('$'),
        Value::Array(a) => a.iter().any(dollar),
        Value::Object(o) => o.iter().any(|(k, x)| k.contains('$') || dollar(x)),
        _ => false,
    }
}

/// Whether copy `id` is gone from `config`: no entry, peer, provider or
/// binding names it.
#[must_use]
pub fn copy_gone(config: &Value, id: &InstanceId) -> bool {
    remove_patch(config, id).is_none()
}

/// The copies' proxies (§ 5.3): one per payer, a profile per copy.
#[async_trait]
pub trait CopyProxies: Send + Sync + 'static {
    /// Where `payer`'s proxy listens and its model; `None` when the
    /// connector serves no such payer.
    fn target(&self, payer: Payer) -> Option<ProxyTarget>;

    /// Register `token` as copy `id`'s profile on `payer`'s proxy, disabled
    /// (`Proxy::add_profile`), with `probe` as its own readiness-probe
    /// secret. The copy's router enables it per task.
    ///
    /// # Errors
    ///
    /// The proxy's refusal, as a code.
    fn add(
        &self,
        id: &InstanceId,
        payer: Payer,
        token: &batonly_proxy::Secret,
        probe: &batonly_proxy::Secret,
    ) -> Result<(), String>;

    /// Serve copy `id`'s token (`true`) or not (`false`) on whichever proxy
    /// holds its profile (`Proxy::set_profile_enabled`). No profile is
    /// success: there is nothing to serve.
    ///
    /// # Errors
    ///
    /// The proxy's refusal, as a code.
    fn set_enabled(&self, id: &InstanceId, enabled: bool) -> Result<(), String>;

    /// Drop copy `id`'s profile from whichever proxy holds it
    /// (`Proxy::remove_profile`, which drains its session). Gone already is
    /// success.
    ///
    /// # Errors
    ///
    /// The drain failed.
    async fn remove(&self, id: &InstanceId) -> Result<(), String>;
}

/// [`CopyProxies`] over the connector's real proxies.
#[derive(Default)]
pub struct PayerProxies {
    /// B-paid: the metered Mode 1 proxy (`passthrough` with B's key) and
    /// B's model.
    pub provider: Option<(Arc<batonly_proxy::Proxy>, String)>,
    /// A-paid: the Mode 2 proxy and its model.
    pub requester: Option<(Arc<batonly_proxy::Proxy>, String)>,
}

impl std::fmt::Debug for PayerProxies {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PayerProxies")
            .field("provider", &self.provider.as_ref().map(|(_, m)| m))
            .field("requester", &self.requester.as_ref().map(|(_, m)| m))
            .finish()
    }
}

impl PayerProxies {
    fn of(&self, payer: Payer) -> Option<&(Arc<batonly_proxy::Proxy>, String)> {
        match payer {
            Payer::Provider => self.provider.as_ref(),
            Payer::Requester => self.requester.as_ref(),
        }
    }
}

/// Copy `id`'s profile in a proxy.
///
/// # Errors
///
/// Never for a parsed ID (`rh-req-<hex>` is a profile ID).
pub fn profile_id(id: &InstanceId) -> Result<batonly_proxy::profile::ProfileId, String> {
    batonly_proxy::profile::ProfileId::new(id.as_str()).map_err(|e| e.to_string())
}

#[async_trait]
impl CopyProxies for PayerProxies {
    fn target(&self, payer: Payer) -> Option<ProxyTarget> {
        self.of(payer).map(|(p, model)| ProxyTarget {
            port: p.local_addr().port(),
            model: model.clone(),
        })
    }

    fn add(
        &self,
        id: &InstanceId,
        payer: Payer,
        token: &batonly_proxy::Secret,
        probe: &batonly_proxy::Secret,
    ) -> Result<(), String> {
        let (proxy, _) = self.of(payer).ok_or("payer_not_served")?;
        let spec = batonly_proxy::profile::ProfileSpec {
            token: token.clone(),
            payer: match payer {
                Payer::Provider => batonly_proxy::Payer::Provider,
                Payer::Requester => batonly_proxy::Payer::Requester,
            },
            // An OpenClaw copy may be offered `skills_read` (§ 5.3).
            refuse_tools: false,
            allowed_tools: Vec::new(),
            // Its own readiness-probe secret: no other profile's probe is
            // its probe ([`CopyProxies::add`]).
            probe_secret: Some(probe.clone()),
            // OpenClaw holds a 403 against the provider's key as a
            // cooldown; a 400 it doesn't (contract stage, § 5.3).
            idle_refusal: batonly_proxy::IdleRefusal::BadRequest,
        };
        proxy
            .add_profile(profile_id(id)?, spec)
            .map_err(|e| format!("proxy_{e:?}").to_lowercase())
    }

    fn set_enabled(&self, id: &InstanceId, enabled: bool) -> Result<(), String> {
        let pid = profile_id(id)?;
        for (p, _) in [&self.provider, &self.requester].into_iter().flatten() {
            match p.set_profile_enabled(&pid, enabled) {
                Ok(()) | Err(batonly_proxy::ProxyError::UnknownProfile(_)) => {}
                Err(e) => return Err(format!("proxy_{e:?}").to_lowercase()),
            }
        }
        Ok(())
    }

    async fn remove(&self, id: &InstanceId) -> Result<(), String> {
        let pid = profile_id(id)?;
        for (p, _) in [&self.provider, &self.requester].into_iter().flatten() {
            match p.remove_profile(&pid).await {
                Ok(_) | Err(batonly_proxy::ProxyError::UnknownProfile(_)) => {}
                Err(e) => return Err(format!("proxy_{e:?}").to_lowercase()),
            }
        }
        Ok(())
    }
}

/// Where OpenClaw's read cache of archived transcripts is
/// (`session-archive-read-cache` in its temp directory).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveCache {
    /// Not cleared (Windows: OpenClaw's temp directory there is not
    /// resolved by the connector yet; recorded in instances.md § 4.4), and
    /// reported in the log at each purge ([`WINDOWS_CACHE_LEFT`], C101).
    Skip,
    /// Resolved as OpenClaw 2026.11.3 does (`resolvePreferredOpenClawTmpDir`):
    /// `/tmp/openclaw` when it is a real directory owned by OpenClaw's user
    /// and writable by no one else, else `<tmpdir>/openclaw-<uid>`, where
    /// `<tmpdir>` is the gateway's temp directory (`gateway_tmpdir`, or the
    /// connector's own when `None`).
    OpenClawTmp {
        /// The gateway's `TMPDIR`, if the connector knows it.
        gateway_tmpdir: Option<PathBuf>,
    },
    /// This directory (tests).
    At(PathBuf),
}

/// What [`OpenClawInstances`] needs to know.
#[derive(Debug, Clone)]
pub struct InstancesConfig {
    /// The shared agent (the template's `[[agents]]` ID).
    pub agent_id: String,
    /// B's `openclaw.json`.
    pub config_path: PathBuf,
    /// The workspace root: copies live in `<root>/batonly-shared/<id>`.
    pub workspace_root: PathBuf,
    /// OpenClaw's state directory (`OPENCLAW_STATE_DIR`): per-agent state
    /// is `<state>/agents/<id>/`.
    pub state_dir: PathBuf,
    /// The connector's directory (the approved skills, #427).
    pub connector_dir: PathBuf,
    /// The heartbeat rules of the OpenClaw that runs the config.
    pub era: HeartbeatEra,
    /// The Mode 3 slots, when on (their place in `exposeAgents`).
    pub slots: Option<SlotTemplate>,
    /// How long a purge tries to stop and delete a copy's sessions.
    pub purge_wait: Duration,
    /// Between purge passes.
    pub stop_poll: Duration,
    /// The most one gateway call made under the config lock may take
    /// ([`InstanceRuntime::verify`]).
    pub call_timeout: Duration,
    /// OpenClaw's read cache of archived transcripts, emptied at every
    /// purge ([`OpenClawInstances::clear_archive_cache`]).
    pub archive_cache: ArchiveCache,
    /// The agent's lookups are on (C62): a copy's session may then have the
    /// lookup tool beyond the allowlist ([`super::peer_may_have`]). The
    /// server itself is the shared agent's, written by its adapter.
    pub lookups: bool,
}

impl InstancesConfig {
    /// Defaults for the waits.
    #[must_use]
    pub fn new(
        agent_id: &str,
        config_path: PathBuf,
        workspace_root: PathBuf,
        state_dir: PathBuf,
        connector_dir: PathBuf,
    ) -> Self {
        Self {
            agent_id: agent_id.to_owned(),
            config_path,
            workspace_root,
            state_dir,
            connector_dir,
            era: HeartbeatEra::Runner,
            slots: None,
            purge_wait: Duration::from_secs(60),
            stop_poll: Duration::from_millis(500),
            call_timeout: Duration::from_secs(60),
            archive_cache: if cfg!(unix) {
                ArchiveCache::OpenClawTmp {
                    gateway_tmpdir: None,
                }
            } else {
                ArchiveCache::Skip
            },
            lookups: false,
        }
    }
}

/// The OpenClaw [`InstanceRuntime`] (§ 3.1, § 4.8).
///
/// **What the connector calls** (the router in `copy_router.rs`, since 12c 6a2 B3b):
/// - build it with the adapter's control and the **same** config lock the
///   adapter's own writes take ([`Self::new`]), and the payer proxies;
/// - at start, before the adapter's first check, run the sweep's
///   [`InstanceRuntime::list_namespace`] / `remove_orphan` for unrecorded
///   copies, then [`Self::sync_all`] with every recorded copy and its
///   record's peer expectation (one patch, one check; it also syncs skills,
///   Q5, and rewrites providers for the proxies' ports now), and again
///   whenever a payer's model or proxy port changes; [`Self::adopt`] (with
///   the record's peer expectation) takes one copy in without writing. The
///   checks refuse any `rh-req-*` thing the template doesn't hold;
/// - hold each of a copy's results until [`Self::check_session`] reads its
///   session once (`Ok(true)`), and refuse the task on an error (the #683
///   rule, per copy);
/// - run the manager's sweep at start and every 10 minutes: it retries
///   [`InstanceRuntime::sweep_residuals`];
/// - make the adapter's write and read-back use
///   [`super::shared_config::verify_with_instances`] with
///   [`Self::template`], holding the same config lock (the reads of the
///   file, the template and the disk must see one state), and its live
///   check [`check_instances`] (`live`) then [`strip_instances`];
/// - run [`Self::sweep_dead_end`] in the start sweep, before serving;
/// - never run [`InstanceRuntime::create`] on a copy with an open task (a
///   re-run keeps the copy's profile token, but rewrites its entry and
///   skills);
/// - submit a copy's turn with [`Self::task_token`] and
///   [`instance_session_key`]; enable the copy's proxy profile
///   ([`profile_id`]) before a turn and disable it when the copy's last
///   task of that payer ends (§ 5.3), with `start_session_for`.
pub struct OpenClawInstances {
    cfg: InstancesConfig,
    control: Arc<dyn OpenClawControl>,
    proxies: Arc<dyn CopyProxies>,
    config_lock: Arc<tokio::sync::Mutex<()>>,
    template: Mutex<InstanceTemplate>,
    /// Each copy's readiness-probe secret (in memory only, as the
    /// connector's own; a new one at every start), for its proxy profile
    /// and the copy's readiness probe ([`Self::probe_secret`]).
    probes: Mutex<BTreeMap<String, batonly_proxy::Secret>>,
    /// What each copy's proxy profile was last registered with (payer and
    /// token): a sync that finds it unchanged leaves the profile, and any
    /// session running on it, alone.
    registered: Mutex<BTreeMap<String, (Payer, String)>>,
    /// Copies the last sync that saw them failed: no task token may be
    /// added to them until a sync (or a create) succeeds for them.
    sync_failed: Mutex<BTreeSet<String>>,
    /// What a purge left to clean up (`dead_end`, `archive_cache`), until a
    /// sweep cleans it ([`Self::sweep_shared_residuals`]).
    residual: Mutex<BTreeSet<&'static str>>,
    /// The last [`Self::sync_all`] succeeded as a whole: the template holds
    /// every copy the connector keeps, so the adapter may write and check
    /// the config with it ([`OpenClawAdapter::start_with_instances`]).
    /// Cleared by a whole-sync failure (nothing is served until one
    /// succeeds again, G4).
    synced: std::sync::atomic::AtomicBool,
    /// A purge (or a dead-end session) ran since the archive read cache was
    /// last emptied: only then may it hold a requester's text. Kept on disk
    /// too ([`CACHE_DIRTY_MARKER`]), so a restart never forgets it.
    cache_dirty: Arc<std::sync::atomic::AtomicBool>,
    /// A [`InstanceRuntime::retire_shared`] ran and did not finish (the
    /// gateway down, a session that would not go): every sweep runs it
    /// again until it does, so the shared agent's old conversations go
    /// within one sweep of the gateway answering, not only at the next
    /// connector start. In memory: a start runs it anyway.
    retire_pending: std::sync::atomic::AtomicBool,
    /// Tests: run inside a cache clear, before it (a concurrent purge).
    #[cfg(test)]
    on_clear: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    /// The heartbeat rules the checks run under: the adapter sets them from
    /// the gateway's release ([`Self::set_era`]), so the copies and the
    /// adapter read one value (12c 6a2 B3, B2-02); `InstancesConfig::era`
    /// until it does.
    era: Mutex<HeartbeatEra>,
    /// The rule for B's global `tools.profile` (C70): set with the era from
    /// the same versions ([`Self::set_tools_profile`]); refused until then.
    tools_profile: Mutex<GlobalToolsProfile>,
    /// Copies a live check found different from what the connector wrote
    /// and suspended: the failures [`Self::suspended_copies`] hands to the
    /// daemon's tick, which fails each through the manager.
    mismatched: Mutex<BTreeMap<String, String>>,
    /// The canonical workspace root.
    root: PathBuf,
    /// The connector's records of copies ([`Records`]); `None` until set,
    /// when nothing is claimed as an orphan.
    records: Mutex<Option<Records>>,
}

impl std::fmt::Debug for OpenClawInstances {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenClawInstances")
            .field("agent_id", &self.cfg.agent_id)
            .finish_non_exhaustive()
    }
}

/// One `sessions.list`/`chat.history` read per session.
const SESSION_READ: u32 = 1;

fn write_err(code: impl Into<String>) -> RuntimeError {
    RuntimeError::Write {
        detail_code: code.into(),
    }
}

fn io_err(e: &std::io::Error) -> RuntimeError {
    write_err(format!("io_{:?}", e.kind()).to_lowercase())
}

fn template_err(e: &TemplateError) -> RuntimeError {
    batonly_core::elog!(
        "batonly-connector: OpenClaw copy: {}",
        batonly_core::log::untrusted(&e.to_string())
    );
    match e {
        TemplateError::Mismatch(m) => RuntimeError::Verify {
            fields: vec![m.clone()],
        },
        TemplateError::Input(_) => write_err("template_input"),
        TemplateError::Read(_) => write_err("config_read"),
        _ => write_err("template"),
    }
}

fn adapter_err(what: &str, e: &crate::runtime::AdapterError) -> RuntimeError {
    batonly_core::elog!(
        "batonly-connector: OpenClaw copy: {what}: {}",
        batonly_core::log::untrusted(&e.to_string())
    );
    if super::is_unreachable(e) {
        write_err("gateway_unreachable")
    } else {
        write_err(what)
    }
}

fn read_config(path: &Path) -> Result<Value, RuntimeError> {
    super::read_config(path)
        .map(|(_, v)| v)
        .map_err(|e| template_err(&e))
}

#[cfg(unix)]
fn make_private_dir(p: &Path) -> Result<(), RuntimeError> {
    use std::os::unix::fs::PermissionsExt as _;
    match std::fs::create_dir(p) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(io_err(&e)),
    }
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).map_err(|e| io_err(&e))
}

#[cfg(not(unix))]
fn make_private_dir(p: &Path) -> Result<(), RuntimeError> {
    match std::fs::create_dir(p) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(io_err(&e)),
    }
}

/// A real directory (not a link), or refuse.
fn plain_dir(p: &Path) -> Result<(), RuntimeError> {
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() && !m.file_type().is_symlink() => Ok(()),
        Ok(_) => Err(write_err("linked_dir")),
        Err(e) => Err(io_err(&e)),
    }
}

/// Whether `name` is one of OpenClaw's database files: a SQLite database
/// (`*.sqlite`, `*.sqlite3`, `*.db`) or one of its sidecars (`-wal`, `-shm`,
/// `-journal`). The gateway holds these open while it runs (#1770).
fn is_database_file(name: &std::ffi::OsStr) -> bool {
    let Some(n) = name.to_str() else {
        return false;
    };
    let base = ["-wal", "-shm", "-journal"]
        .iter()
        .find_map(|s| n.strip_suffix(s))
        .unwrap_or(n);
    let base = base.to_ascii_lowercase();
    [".sqlite", ".sqlite3", ".db"]
        .iter()
        .any(|e| base.ends_with(e))
}

/// Remove everything under directory `dir` but database files
/// ([`is_database_file`]), never following a link (a link is removed
/// itself); a directory left empty goes too. Whether something was kept.
fn remove_all_but_databases(dir: &Path, depth: u32) -> std::io::Result<bool> {
    if depth > MEASURE_MAX_DEPTH {
        return Err(std::io::Error::other("too deep"));
    }
    let mut kept = false;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let m = std::fs::symlink_metadata(&path)?;
        if m.file_type().is_symlink() {
            std::fs::remove_file(&path).or_else(|_| std::fs::remove_dir(&path))?;
        } else if m.is_dir() {
            kept |= remove_all_but_databases(&path, depth + 1)?;
        } else if is_database_file(&entry.file_name()) {
            kept = true;
        } else {
            std::fs::remove_file(&path)?;
        }
    }
    if !kept {
        std::fs::remove_dir(dir)?;
    }
    Ok(kept)
}

fn dir_size(p: &Path) -> std::io::Result<u64> {
    dir_size_at(p, 0)
}

/// Deepest tree a measure walks: a copy's tree is never this deep, and a
/// loop the walk cannot see (a mount, a bind) must end in an error, not a
/// stack overflow (B1B-07).
const MEASURE_MAX_DEPTH: u32 = 64;

fn dir_size_at(p: &Path, depth: u32) -> std::io::Result<u64> {
    if depth > MEASURE_MAX_DEPTH {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the copy's tree is nested too deep to measure",
        ));
    }
    let m = match std::fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    if m.is_dir() {
        let mut total = 0u64;
        // A directory (or an entry) that vanished since the look above is
        // zero, as a vanished file is: the tree is walked while an agent
        // may be changing it, and three errors in a row fail the copy.
        let rd = match std::fs::read_dir(p) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e),
        };
        for e in rd {
            match e {
                Ok(e) => {
                    total = total.saturating_add(dir_size_at(&e.path(), depth + 1)?);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(total)
    } else if m.is_file() {
        Ok(m.len())
    } else {
        Ok(0)
    }
}

/// Copy the files and directories of `from` into `to` (links skipped, never
/// followed). Bytes copied.
fn copy_tree(from: &Path, to: &Path) -> std::io::Result<u64> {
    let mut total = 0;
    for e in std::fs::read_dir(from)? {
        let e = e?;
        let m = std::fs::symlink_metadata(e.path())?;
        let target = to.join(e.file_name());
        if m.is_dir() {
            std::fs::create_dir(&target)?;
            total += copy_tree(&e.path(), &target)?;
        } else if m.is_file() {
            total += std::fs::copy(e.path(), &target)?;
        }
    }
    Ok(total)
}

impl OpenClawInstances {
    /// The runtime. `config_lock` must be the lock the adapter's own config
    /// writes take, so a copy's write never interleaves with a template
    /// write.
    ///
    /// # Errors
    ///
    /// [`TemplateError::Input`] when the workspace root can't be resolved
    /// or holds `$`.
    pub fn new(
        cfg: InstancesConfig,
        control: Arc<dyn OpenClawControl>,
        proxies: Arc<dyn CopyProxies>,
        config_lock: Arc<tokio::sync::Mutex<()>>,
    ) -> Result<Self, TemplateError> {
        // Plain on Windows (no `\\?\`): every copy's workspace is written
        // from it and must match the lockdown's template.
        let root = crate::lockdown::canonical_plain(&cfg.workspace_root).map_err(|e| {
            TemplateError::Input(format!(
                "workspace root {}: {e}",
                cfg.workspace_root.display()
            ))
        })?;
        let none = root
            .join(OPENCLAW_SHARED_WORKSPACE_DIR)
            .join(NONE_AGENT)
            .to_str()
            .ok_or_else(|| TemplateError::Input("workspace path is not UTF-8".into()))?
            .to_owned();
        if none.contains('$') {
            return Err(TemplateError::Input(
                "workspace path contains '$' (the template has no substitution)".into(),
            ));
        }
        // A clear a restart interrupted, or that never succeeded.
        let dirty = cfg.connector_dir.join(CACHE_DIRTY_MARKER).exists();
        let era = cfg.era;
        Ok(Self {
            cfg,
            control,
            proxies,
            config_lock,
            template: Mutex::new(InstanceTemplate {
                none_workspace: none,
                copies: BTreeMap::new(),
            }),
            probes: Mutex::new(BTreeMap::new()),
            residual: Mutex::new(BTreeSet::new()),
            registered: Mutex::new(BTreeMap::new()),
            sync_failed: Mutex::new(BTreeSet::new()),
            synced: std::sync::atomic::AtomicBool::new(false),
            cache_dirty: Arc::new(std::sync::atomic::AtomicBool::new(dirty)),
            retire_pending: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            on_clear: Mutex::new(None),
            era: Mutex::new(era),
            tools_profile: Mutex::new(GlobalToolsProfile::Refused),
            mismatched: Mutex::new(BTreeMap::new()),
            root,
            records: Mutex::new(None),
        })
    }

    /// (Re-)register copy `id`'s proxy profile with `payer` and `token`
    /// (removed first, then added, disabled), and remember it.
    async fn register(
        &self,
        id: &InstanceId,
        payer: Payer,
        token: &batonly_proxy::Secret,
    ) -> Result<(), String> {
        self.proxies.remove(id).await?;
        super::lock(&self.registered).remove(id.as_str());
        self.proxies.add(id, payer, token, &self.probe_for(id))?;
        super::lock(&self.registered)
            .insert(id.as_str().to_owned(), (payer, token.expose().to_owned()));
        Ok(())
    }

    /// Drop copy `id`'s proxy profile, and forget it.
    async fn unregister(&self, id: &InstanceId) -> Result<(), String> {
        super::lock(&self.registered).remove(id.as_str());
        self.proxies.remove(id).await
    }

    /// Copy `id`'s readiness-probe secret: its proxy profile answers (Mode
    /// 2) or vouches for B's model (Mode 1) only for a probe carrying it
    /// (the copy's readiness probe). `None` before its create or
    /// adopt.
    #[must_use]
    pub fn probe_secret(&self, id: &InstanceId) -> Option<batonly_proxy::Secret> {
        super::lock(&self.probes).get(id.as_str()).cloned()
    }

    /// The copy's probe secret, minted at its first use.
    fn probe_for(&self, id: &InstanceId) -> batonly_proxy::Secret {
        super::lock(&self.probes)
            .entry(id.as_str().to_owned())
            .or_insert_with(batonly_proxy::Secret::generate_probe)
            .clone()
    }

    /// The copy part of the template now, for the adapter's checks.
    #[must_use]
    pub fn template(&self) -> InstanceTemplate {
        super::lock(&self.template).clone()
    }

    /// The lock every config write of the copies takes, which the adapter's
    /// own writes and its template checks share (one state read, never a
    /// copy's write half-way).
    #[must_use]
    pub fn config_lock(&self) -> Arc<tokio::sync::Mutex<()>> {
        Arc::clone(&self.config_lock)
    }

    /// OpenClaw's state directory (the copies' per-agent directories).
    #[must_use]
    pub fn state_dir(&self) -> &Path {
        &self.cfg.state_dir
    }

    /// Whether these copies were set up for the shared agent `agent_id` in
    /// the config file `config_path` **with the Mode 3 slots `slots`** (an
    /// adapter is built over the same). The slots decide `exposeAgents`, so
    /// the sync's check and the adapter's must read the same ones (B2-02).
    #[must_use]
    pub fn is_for(&self, agent_id: &str, config_path: &Path, slots: Option<&SlotTemplate>) -> bool {
        self.cfg.agent_id == agent_id
            && self.cfg.config_path == config_path
            && self.cfg.slots.as_ref().map(|t| t.ids().collect::<Vec<_>>())
                == slots.map(|t| t.ids().collect::<Vec<_>>())
    }

    /// Tests: a whole sync that failed (the flag is cleared, as a failed
    /// [`Self::sync_all`] does), without running one.
    #[cfg(any(test, feature = "test-util"))]
    #[doc(hidden)]
    pub fn force_unsynced(&self) {
        self.synced
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }

    /// The heartbeat rules the copies' checks run under now.
    #[must_use]
    pub fn era(&self) -> HeartbeatEra {
        *super::lock(&self.era)
    }

    /// The adapter names the rules of the gateway's release (it learns the
    /// release at its start, or once the gateway answers): the one value
    /// the copies' checks and the adapter's read.
    pub fn set_era(&self, era: HeartbeatEra) {
        *super::lock(&self.era) = era;
    }

    /// The rule for B's global `tools.profile` the copies' checks run
    /// under now (C70).
    #[must_use]
    pub fn tools_profile(&self) -> GlobalToolsProfile {
        *super::lock(&self.tools_profile)
    }

    /// The adapter names the rule for B's global `tools.profile` from the
    /// versions it read (with [`Self::set_era`]).
    pub fn set_tools_profile(&self, profile: GlobalToolsProfile) {
        *super::lock(&self.tools_profile) = profile;
    }

    /// The rule for B's global `tools.profile` a sync judges with (item
    /// 963). Until the adapter has read both versions (a connector that
    /// started before OpenClaw's gateway answered), the stored rule is
    /// [`GlobalToolsProfile::Refused`]: then the versions are asked now, as
    /// `connector doctor` and the remover ask them
    /// ([`super::onboard_defaults::tools_profile_rule`]), and only a positive
    /// answer (both versions known and reviewed) turns it to
    /// [`GlobalToolsProfile::Accepted`]. Anything else stays refused.
    async fn known_tools_profile(&self) -> GlobalToolsProfile {
        let stored = self.tools_profile();
        if stored == GlobalToolsProfile::Accepted {
            return stored;
        }
        let now = super::onboard_defaults::tools_profile_rule(self.control.as_ref()).await;
        if now == GlobalToolsProfile::Accepted {
            self.set_tools_profile(now);
        }
        now
    }

    /// Whether the last [`Self::sync_all`] succeeded as a whole (none yet:
    /// `false`). Until it has, [`Self::template`] may lack copies the
    /// config holds, so the adapter writes nothing and serves nothing.
    #[must_use]
    pub fn is_synced(&self) -> bool {
        self.synced.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Whether the connector's records held copy `id` ever, and `id` is not
    /// the shared agent's own name. `false` when no records were set.
    fn knows(&self, id: &InstanceId) -> bool {
        id.as_str() != self.cfg.agent_id
            && super::lock(&self.records)
                .as_ref()
                .is_some_and(|known| known(id))
    }

    /// Whether `rh-none` and what routes to it are in `openclaw.json` exactly
    /// as the connector writes them now (the doctor's "dead end verified"; a
    /// config that can't be read is not). Reads the file only.
    #[must_use]
    pub fn dead_end_verified(&self) -> bool {
        let Ok(current) = read_config(&self.cfg.config_path) else {
            return false;
        };
        let none_ws = super::lock(&self.template).none_workspace.clone();
        dead_end_patch(
            &current,
            &self.cfg.agent_id,
            &none_ws,
            None,
            self.cfg.slots.as_ref(),
        )
        .is_ok_and(|(patch, _)| patch.as_object().is_some_and(serde_json::Map::is_empty))
    }

    /// The namespace root the instance manager uses for OpenClaw copies:
    /// `<canonical workspace root>/batonly-shared` (each copy's directory
    /// is its workspace).
    #[must_use]
    pub fn namespace_root(&self) -> PathBuf {
        self.root.join(OPENCLAW_SHARED_WORKSPACE_DIR)
    }

    /// Where the sweep quarantines an unrecorded `rh-req-*` workspace
    /// (§ 4.9): `<canonical workspace root>/batonly-shared-orphans/`, a
    /// sibling of [`Self::namespace_root`] on the same volume (a move is a
    /// rename). Not inside `batonly-shared/`: every OpenClaw agent the
    /// connector writes has its workspace at `batonly-shared/<its id>`,
    /// so the quarantine can never be an agent's own workspace, whatever
    /// the reserved IDs are, and the namespace root and the quarantine
    /// stay disjoint as [`crate::instances::Namespace::new`] requires.
    #[must_use]
    pub fn orphans_root(&self) -> PathBuf {
        self.root.join(ORPHANS_DIR)
    }

    /// The instance manager's namespace for OpenClaw copies:
    /// [`Self::namespace_root`] and [`Self::orphans_root`].
    ///
    /// # Errors
    ///
    /// As [`crate::instances::Namespace::new`].
    pub fn namespace(&self) -> std::io::Result<crate::instances::Namespace> {
        crate::instances::Namespace::new(self.namespace_root(), self.orphans_root())
    }

    /// Copy `id`'s workspace.
    #[must_use]
    pub fn workspace(&self, id: &InstanceId) -> PathBuf {
        self.namespace_root().join(id.as_str())
    }

    /// OpenClaw's per-agent directory for copy `id`: `<state>/agents/<id>`.
    #[must_use]
    pub fn agent_dir(&self, id: &InstanceId) -> PathBuf {
        self.cfg.state_dir.join("agents").join(id.as_str())
    }

    /// Copy `id`'s task token as OpenClaw's config holds it (the connector
    /// keeps no copy, § 10.2), for submitting its turns. `None` when the
    /// copy has no peer.
    #[must_use]
    pub fn task_token(&self, id: &InstanceId) -> Option<String> {
        let v = read_config(&self.cfg.config_path).ok()?;
        v.pointer(&format!("/channels/a2a/peers/{}/token", id.as_str()))
            .and_then(Value::as_str)
            .map(str::to_owned)
    }

    /// The approved skills (#427) the copy carries: each of `spec.skills`,
    /// found among the approved ones with the pinned hash.
    fn carried(&self, spec: &InstanceSpec) -> Result<Vec<SharedSkill>, RuntimeError> {
        let approved = crate::shared_skills::approved(&self.cfg.connector_dir, &spec.agent_id)
            .map_err(|_| write_err("skills_unreadable"))?;
        let mut out = Vec::new();
        for pin in &spec.skills.skills {
            let found = approved.skills.iter().find(|s| {
                s.name == pin.name
                    && s.sha256.strip_prefix("sha256:").unwrap_or(&s.sha256) == pin.sha256
            });
            match found {
                Some(s) => out.push(s.clone()),
                None => {
                    return Err(RuntimeError::SkillCopy {
                        skill: pin.name.clone(),
                    });
                }
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// The copy's workspace: `spec.dir` must be exactly
    /// `<root>/batonly-shared/<id>`, a real directory.
    fn checked_workspace(&self, spec: &InstanceSpec) -> Result<String, RuntimeError> {
        let want = self.workspace(&spec.instance_id);
        plain_dir(&self.namespace_root())?;
        plain_dir(&spec.dir)?;
        let got = crate::lockdown::canonical_plain(&spec.dir).map_err(|e| io_err(&e))?;
        if got != want {
            return Err(write_err("workspace_not_in_namespace"));
        }
        let s = want
            .to_str()
            .ok_or_else(|| write_err("workspace_not_utf8"))?;
        if s.contains('$') {
            return Err(write_err("workspace_dollar"));
        }
        Ok(s.to_owned())
    }

    /// Write the copy's workspace files: the #424 disclosure `AGENTS.md`,
    /// exactly the carried skills (anything else in `skills/` and
    /// `.agents` removed, Q5), and none of dreaming's files (#428).
    fn write_workspace(ws: &Path, skills: &[SharedSkill]) -> Result<(), RuntimeError> {
        super::shared_config::ensure_disclosure_block(ws).map_err(|e| template_err(&e))?;
        crate::shared_skills::install_openclaw(ws, skills).map_err(|_| {
            RuntimeError::SkillCopy {
                skill: skills
                    .first()
                    .map_or_else(|| "(none)".to_owned(), |s| s.name.clone()),
            }
        })?;
        crate::lockdown::purge_openclaw_dreaming(ws).map_err(|e| io_err(&e))?;
        Ok(())
    }

    /// The shape copy `spec` has with this profile token.
    fn shape(
        &self,
        spec: &InstanceSpec,
        ws: &str,
        skills: Vec<SharedSkill>,
        token: &str,
        peer: PeerExpect,
    ) -> Result<CopyShape, RuntimeError> {
        let target = self
            .proxies
            .target(spec.payer)
            .ok_or_else(|| write_err("payer_not_served"))?;
        if !crate::mode2::valid_model_id(&target.model) || target.port == 0 {
            return Err(write_err("proxy_target"));
        }
        let names: Vec<String> = skills.iter().map(|s| s.name.clone()).collect();
        Ok(CopyShape {
            workspace: ws.to_owned(),
            entry: instance_entry(ws, &names, &model_ref(&spec.instance_id, &target.model)),
            provider: instance_provider(&target, token),
            skills,
            peer,
            held: false,
            leaving: false,
        })
    }

    /// `config patch`, bounded by [`InstancesConfig::call_timeout`] (it
    /// runs under the config lock).
    async fn patch(&self, patch: &Value, replace: &[String]) -> Result<(), RuntimeError> {
        match tokio::time::timeout(
            self.cfg.call_timeout,
            self.control.patch_config(patch, replace),
        )
        .await
        {
            Ok(r) => r.map_err(|e| adapter_err("config_patch", &e)),
            Err(_) => Err(write_err("gateway_unreachable")),
        }
    }

    /// Patch, then read back (the file) and check the copy part exactly
    /// with `t`; the caller holds the config lock. When the check fails,
    /// the write is undone, best effort: every value it touched goes back
    /// to what `before` (the config the patch was made from) held
    /// ([`inverse_patch`]; `bindings` entry by entry, so a binding written
    /// meanwhile stays), so a failure never strips what was there, an
    /// existing copy included, and a copy part that doesn't check never
    /// stays served. The undo is read back.
    async fn write_checked(
        &self,
        patch: &Value,
        replace: &[String],
        t: &InstanceTemplate,
        before: &Value,
    ) -> Result<(), RuntimeError> {
        self.patch(patch, replace).await?;
        let after = read_config(&self.cfg.config_path)?;
        let checked = check_instances(&after, t, self.cfg.slots.as_ref(), self.era(), false)
            .map_err(|e| template_err(&e));
        if checked.is_err() {
            self.undo(patch, replace, before, &after).await;
        }
        checked
    }

    /// Undo `patch` (applied to `before`, giving `after`), and check the
    /// config is back where `before` was for everything the patch touched.
    async fn undo(&self, patch: &Value, replace: &[String], before: &Value, after: &Value) {
        let (mut undo, undo_replace) = inverse_patch(patch, before, replace);
        if let Some(b) = undo_bindings(patch, before, after) {
            undo["bindings"] = b;
        }
        let res = self.patch(&undo, &undo_replace).await;
        let back = read_config(&self.cfg.config_path)
            .is_ok_and(|now| undone(patch, before, &now, replace));
        if res.is_err() || !back {
            batonly_core::elog!(
                "batonly-connector: OpenClaw copy: a write that failed its check could not be undone completely; the config's copy part is refused until the next write or sweep fixes it"
            );
        }
    }

    /// Bring every recorded copy to its shape now, in **one** patch with one
    /// check (§ 3.1; at start, and when a payer's model or proxy port
    /// changes). Each copy's provider is rewritten for the payer's proxy
    /// as it is now (the Mode 1 proxy's port changes at every start), its
    /// workspace and skills synced (Q5), its profile token kept (minted at
    /// creation, § 5.3) and its peer made as `copies` says (a peer a failed
    /// removal left is removed). A copy at a time can't do this: each
    /// single-copy write is checked against the whole template, which the
    /// other copies' stale providers fail.
    ///
    /// **Each copy is validated first** (its approved skill pins, its
    /// workspace, its payer's proxy, a peer the record expects): one that
    /// fails is reported in [`SyncReport::failed`] and left as the config
    /// has it (held in the template as it stands, so it doesn't fail the
    /// others' check; the start marks it `failed`), and the good ones are written
    /// in one patch. A copy's `skills/` is set aside before it is rewritten
    /// and put back if that copy, or the whole write, fails. Then each
    /// written copy's proxy profile is registered again (disabled), except
    /// one whose payer and token are unchanged since its last registration
    /// (its running session is left alone).
    ///
    /// # Errors
    ///
    /// The whole sync failed (the config can't be read, a B-owned reserved
    /// name, the heartbeat rule, the check of the good copies' write, which
    /// is then undone).
    /// When the whole sync fails, every copy in `copies` is marked failed
    /// (none may spend until a sync succeeds for it).
    pub async fn sync_all(
        &self,
        copies: &[(InstanceSpec, PeerExpect)],
    ) -> Result<SyncReport, RuntimeError> {
        let _g = self.config_lock.lock().await;
        let r = self.sync_all_locked(copies).await;
        self.synced
            .store(r.is_ok(), std::sync::atomic::Ordering::SeqCst);
        if r.is_err() {
            for (spec, _) in copies {
                // The sync's own error is returned; this one is logged.
                let _ = self.mark_failed(&spec.instance_id).await;
            }
        }
        r
    }

    /// The start's sync was rolled back: the skill files it had meant to
    /// rewrite stay as they were (ids only).
    fn note_not_rewritten(ids: &[InstanceId]) {
        for id in ids {
            batonly_core::elog!(
                "batonly-connector: copy {id}: skill files differed from the approved set and could not be rewritten at the start: the sync was rolled back"
            );
        }
    }

    /// [`Self::sync_all`]'s work, under the config lock.
    #[allow(clippy::too_many_lines)] // validate, write, check, register: one pass
    async fn sync_all_locked(
        &self,
        copies: &[(InstanceSpec, PeerExpect)],
    ) -> Result<SyncReport, RuntimeError> {
        let current = read_config(&self.cfg.config_path)?;
        refuse_b_owned_reserved(&current, &self.namespace_root()).map_err(|e| template_err(&e))?;
        // B's gateway-wide settings this write leaves as they are, before
        // it (#1495): the rule `write_template` and `connector doctor` run.
        let profile = self.known_tools_profile().await;
        let kept =
            crate::lockdown::openclaw_kept_settings_problems(&current, &self.cfg.agent_id, profile);
        if !kept.is_empty() {
            let said = super::kept_settings_refused(
                self.control.as_ref(),
                &current,
                &self.cfg.agent_id,
                profile,
                &kept,
            )
            .await;
            return Err(template_err(&TemplateError::Mismatch(said)));
        }
        let ids: Vec<String> = copies
            .iter()
            .map(|(s, _)| s.instance_id.as_str().to_owned())
            .chain([NONE_AGENT.to_owned()])
            .collect();
        super::slots::check_heartbeat_before_write(&current, &self.cfg.agent_id, &ids, self.era())
            .map_err(|e| template_err(&e))?;
        let none_ws = PathBuf::from(&self.template().none_workspace);
        make_private_dir(&none_ws)?;
        plain_dir(&none_ws)?;
        let mut t = InstanceTemplate {
            none_workspace: self.template().none_workspace,
            copies: BTreeMap::new(),
        };
        let mut report = SyncReport::default();
        let mut working = current.clone();
        let mut patch = json!({});
        let mut replace: Vec<String> = Vec::new();
        let mut tokens = Vec::new();
        let mut set_aside: Vec<SkillsBackup> = Vec::new();
        let mut rewritten: Vec<InstanceId> = Vec::new();
        // The template as this process had it.
        let prev = self.template();
        for (spec, peer) in copies {
            let id = &spec.instance_id;
            // Validate before touching anything of this copy.
            let checked = self.checked_workspace(spec).and_then(|ws| {
                let skills = self.carried(spec)?;
                if self.proxies.target(spec.payer).is_none() {
                    return Err(write_err("payer_not_served"));
                }
                let has_peer = working
                    .pointer(&format!("/channels/a2a/peers/{}", id.as_str()))
                    .is_some();
                if *peer == PeerExpect::Present && !has_peer {
                    return Err(RuntimeError::Verify {
                        fields: vec![format!("channels.a2a.peers.{id} is missing")],
                    });
                }
                Ok((ws, skills))
            });
            let (ws, skills) = match checked {
                Ok(v) => v,
                Err(e) => {
                    let held = match self.mark_failed(id).await {
                        Ok(()) => {
                            self.hold_failed(&current, &prev, id, &mut t, &mut patch, &mut working)
                        }
                        Err(e) => Err(e),
                    };
                    if let Err(e) = held {
                        for b in set_aside {
                            b.restore();
                        }
                        Self::note_not_rewritten(&rewritten);
                        return Err(e);
                    }
                    report.failed.push((id.clone(), e));
                    continue;
                }
            };
            // What is on disk now, read before the rewrite: a skills
            // directory that is not the approved set is healed below (read before the backup sets it aside), and
            // said (ids only).
            let differs =
                crate::shared_skills::openclaw_difference(Path::new(&ws), &skills).is_err();
            let backup = match SkillsBackup::take(Path::new(&ws)) {
                Ok(b) => b,
                Err(e) => {
                    let held = match self.mark_failed(id).await {
                        Ok(()) => {
                            self.hold_failed(&current, &prev, id, &mut t, &mut patch, &mut working)
                        }
                        Err(e) => Err(e),
                    };
                    if let Err(e) = held {
                        for b in set_aside {
                            b.restore();
                        }
                        Self::note_not_rewritten(&rewritten);
                        return Err(e);
                    }
                    report.failed.push((id.clone(), io_err(&e)));
                    continue;
                }
            };
            let written = Self::write_workspace(Path::new(&ws), &skills).and_then(|()| {
                let token = working
                    .pointer(&format!("/models/providers/{}/apiKey", provider_name(id)))
                    .and_then(Value::as_str)
                    .filter(|t| plain_token(t) && count_str(&working, t) == 1)
                    .map_or_else(batonly_proxy::Secret::generate, batonly_proxy::Secret::new);
                let shape = self.shape(spec, &ws, skills, token.expose(), *peer)?;
                let (p, r) = create_patch(
                    &working,
                    &self.cfg.agent_id,
                    id,
                    &shape,
                    &t.none_workspace,
                    self.cfg.slots.as_ref(),
                )
                .map_err(|e| template_err(&e))?;
                Ok((token, shape, p, r))
            });
            let (token, shape, p, r) = match written {
                Ok(v) => v,
                Err(e) => {
                    backup.restore();
                    let held = match self.mark_failed(id).await {
                        Ok(()) => {
                            self.hold_failed(&current, &prev, id, &mut t, &mut patch, &mut working)
                        }
                        Err(e) => Err(e),
                    };
                    if let Err(e) = held {
                        for b in set_aside {
                            b.restore();
                        }
                        Self::note_not_rewritten(&rewritten);
                        return Err(e);
                    }
                    report.failed.push((id.clone(), e));
                    continue;
                }
            };
            set_aside.push(backup);
            if differs {
                // Said only once the checked write below has committed.
                rewritten.push(id.clone());
            }
            merge_patch(&mut working, &p, "", &r);
            merge_patch(&mut patch, &p, "", &[]);
            replace.extend(r);
            // A peer the record says is gone: removed in the same patch.
            if *peer == PeerExpect::Absent
                && working
                    .pointer(&format!("/channels/a2a/peers/{}", id.as_str()))
                    .is_some()
            {
                patch["channels"]["a2a"]["peers"][id.as_str()] = Value::Null;
                merge_patch(
                    &mut working,
                    &json!({ "channels": { "a2a": { "peers": { id.as_str(): null } } } }),
                    "",
                    &[],
                );
            }
            t.copies.insert(id.as_str().to_owned(), shape);
            tokens.push((id.clone(), spec.payer, token));
            report.records.push(record_of(id, Path::new(&ws)));
        }
        // The dead end exists whether or not a copy does (the copies' check
        // needs it): a sync of no copy, or of copies all failed and held,
        // makes it here.
        let (dp, dr) = dead_end_patch(
            &working,
            &self.cfg.agent_id,
            &t.none_workspace,
            None,
            self.cfg.slots.as_ref(),
        )
        .map_err(|e| template_err(&e))?;
        if dp != json!({}) {
            merge_patch(&mut working, &dp, "", &dr);
            merge_patch(&mut patch, &dp, "", &[]);
            replace.extend(dr);
        }
        replace.sort();
        replace.dedup();
        let written = if patch == json!({}) {
            check_instances(&current, &t, self.cfg.slots.as_ref(), self.era(), false)
                .map_err(|e| template_err(&e))
        } else {
            self.write_checked(&patch, &replace, &t, &current).await
        };
        if let Err(e) = written {
            for b in set_aside {
                b.restore();
            }
            Self::note_not_rewritten(&rewritten);
            return Err(e);
        }
        for b in set_aside {
            b.drop_backup();
        }
        // At a start the record is today's approvals: a difference is the
        // disk behind the record (a re-approval, an interrupted write, or a
        // change outside), which this cannot tell apart, so it is said
        // neutrally. The live per-copy check, whose record has not changed
        // since the copy was verified, is the one that names a change
        // outside (`check_skills`).
        for id in &rewritten {
            batonly_core::elog!(
                "batonly-connector: copy {id}: skill files differed from the approved set and were rewritten at the start"
            );
        }
        report.rewritten = rewritten;
        // The written copies are no longer failed ones.
        {
            let mut failed = super::lock(&self.sync_failed);
            for (id, _, _) in &tokens {
                failed.remove(id.as_str());
            }
        }
        // Which profiles need registering again: those whose payer, token,
        // entry, provider or peer changed (compared with the template this
        // process had, before it is replaced).
        let unchanged: Vec<bool> = tokens
            .iter()
            .map(|(id, payer, token)| {
                let same_profile = super::lock(&self.registered)
                    .get(id.as_str())
                    .is_some_and(|(p, k)| p == payer && k == token.expose());
                let same_shape = match (prev.copies.get(id.as_str()), t.copies.get(id.as_str())) {
                    (Some(a), Some(b)) => {
                        a.entry == b.entry && a.provider == b.provider && a.peer == b.peer
                    }
                    _ => false,
                };
                same_profile && same_shape
            })
            .collect();
        // The template first, so a registration that fails leaves it as the
        // config now is.
        *super::lock(&self.template) = t;
        for ((id, payer, token), unchanged) in tokens.iter().zip(unchanged) {
            if unchanged {
                continue;
            }
            if let Err(e) = self.register(id, *payer, token).await {
                self.mark_failed(id).await?;
                report.records.retain(|r| r.instance_id != *id);
                report.failed.push((id.clone(), write_err(e)));
            }
        }
        Ok(report)
    }

    /// A live check of the copies' part failed: when it is about **copies'
    /// own parts only** ([`classify_mismatch`]), suspend just those copies
    /// and leave the rest serving: each may not spend (its profile is
    /// disabled, no task token may be added until a sync or create succeeds
    /// for it), its peer is removed and its entry, provider and binding
    /// written back as the connector had them, all in one checked patch,
    /// and it is queued for the manager ([`Self::suspended_copies`]: the
    /// daemon's tick fails it, so its sessions end and it is `failed` in the
    /// store, with the way back of `instance retry`). Returns the copies
    /// suspended: empty when the failure is not a copy's alone (nothing is
    /// changed, the adapter refuses as before) or the repair did not check.
    ///
    /// **The gateway's config is read again here, under the config lock**
    /// (B3A-02): the caller's own read was taken before the lock was
    /// released, and another copy's write that waited behind it may have run
    /// since, which would make that copy look different too. Every copy
    /// marked is queued, **whatever the write did** (B3A-04): a write that
    /// does not check leaves them suspended in the runtime, and the manager
    /// must still hear of it. A copy already suspended whose file parts
    /// already are what the template says (the gateway's view merely lags)
    /// is not written again: one more `config patch` would restart the
    /// channel for every copy's running turn for nothing.
    ///
    /// # Errors
    ///
    /// A copy's profile could be neither disabled nor removed, or the
    /// config could not be read.
    pub async fn suspend_mismatched(&self) -> Result<Vec<InstanceId>, RuntimeError> {
        let _g = self.config_lock.lock().await;
        let live = self
            .control
            .live_config()
            .await
            .map_err(|e| adapter_err("live config", &e))?;
        let mut t = self.template();
        let Some(culprits) =
            classify_mismatch(&live, &t, self.cfg.slots.as_ref(), self.era(), true)
        else {
            return Ok(Vec::new());
        };
        if culprits.is_empty() {
            return Ok(Vec::new());
        }
        let current = read_config(&self.cfg.config_path)?;
        let mut patch = json!({});
        let mut replace: Vec<String> = Vec::new();
        let mut ids = Vec::new();
        let mut written = Vec::new();
        let mut bindings = current
            .get("bindings")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for (name, fields) in &culprits {
            let Ok(id) = name.parse::<InstanceId>() else {
                return Ok(Vec::new());
            };
            // No spending from here on, before anything is written; queued
            // for the manager at once, whatever the write below does.
            let marked = self.mark_failed(&id).await;
            self.queue_failure(&id, fields);
            marked?;
            let Some(c) = t.copies.get_mut(name) else {
                return Ok(Vec::new());
            };
            c.peer = PeerExpect::Absent;
            // Nothing to write when the file already holds the copy's parts
            // as the template has them (the gateway's view lags).
            if copy_part_difference(&current, name, c, false).is_some() {
                patch["agents"]["entries"][name] = c.entry.clone();
                replace.push(format!("agents.entries.{name}"));
                let p = provider_name(&id);
                patch["models"]["providers"][&p] = c.provider.clone();
                replace.push(format!("models.providers.{p}"));
                patch["channels"]["a2a"]["peers"][name] = Value::Null;
                bindings.retain(|b| !binding_names(b, name));
                bindings.push(instance_binding(name));
                written.push(name.clone());
            }
            ids.push(id);
        }
        if written.is_empty() {
            // Nothing to write: the gateway's view differs from a file that
            // already is what the connector wrote. Not written again (each
            // write of a peer restarts the channel for every copy's turn);
            // the way out is `instance retry` on the copy (its create writes
            // its parts again), or the gateway reading its file again
            // (R842-01).
            batonly_core::elog!(
                "batonly-connector: warning: the gateway still runs a suspended copy's parts other than OpenClaw's config file holds; nothing is written again. `batonly-connector instance retry <copy>` for it rewrites them, or restart the gateway"
            );
        }
        if !written.is_empty() {
            if current.get("bindings") != Some(&Value::Array(bindings.clone())) {
                patch["bindings"] = Value::Array(bindings);
            }
            replace.sort();
            replace.dedup();
            // `write_checked` undoes a write that does not check.
            if let Err(e) = self.write_checked(&patch, &replace, &t, &current).await {
                batonly_core::elog!(
                    "batonly-connector: could not suspend the mismatched copies' parts of OpenClaw's config: {e}"
                );
                return Ok(Vec::new());
            }
        }
        *super::lock(&self.template) = t;
        Ok(ids)
    }

    /// Queue copy `id` for the manager's fail: a set, so a copy suspended
    /// again before the tick is one entry (the latest field names).
    fn queue_failure(&self, id: &InstanceId, fields: &[String]) {
        super::lock(&self.mismatched).insert(id.as_str().to_owned(), fields.join(","));
    }

    /// The copies [`Self::suspend_mismatched`] suspended and the manager has
    /// not recorded yet, each with the names of the fields that differed
    /// (never a value), for the daemon's tick to fail through the manager.
    /// **Not drained**: an entry stays until [`Self::failure_handled`] says
    /// the manager has dealt with it (a store error or a copy that is held
    /// must not drop it, B3A-04). An entry whose copy the runtime no longer
    /// holds as failed (a sync or a create succeeded for it since: B retried
    /// it), or no longer holds at all (purged), is dropped here, so the
    /// tick never fails a copy that is healthy again.
    pub fn suspended_copies(&self) -> Vec<(InstanceId, String)> {
        let held = self.template();
        let mut q = super::lock(&self.mismatched);
        q.retain(|id, _| {
            held.has(id)
                && id
                    .parse::<InstanceId>()
                    .is_ok_and(|i| super::lock(&self.sync_failed).contains(i.as_str()))
        });
        q.iter()
            .filter_map(|(id, f)| id.parse().ok().map(|i| (i, f.clone())))
            .collect()
    }

    /// The manager recorded copy `id`'s failure (or it needs none: it is
    /// failed, purged or gone): drop its queue entry.
    pub fn failure_handled(&self, id: &InstanceId) {
        super::lock(&self.mismatched).remove(id.as_str());
    }

    /// Whether copy `id` may not serve now: a sync or a live check marked
    /// it failed and none has succeeded for it since. The result path reads
    /// this before each result (B2-06).
    #[must_use]
    pub fn copy_failed(&self, id: &InstanceId) -> bool {
        super::lock(&self.sync_failed).contains(id.as_str())
    }

    /// Before every turn and every result of copy `id` (instances.md § 2.4):
    /// its workspace's skill files are exactly the approved set its record
    /// carries ([`crate::shared_skills::openclaw_difference`], the comparison
    /// the install and the start use: the set of names, each file's hash, no
    /// link, no `.agents`). A read that differs is read once more (one
    /// passing error does not fail a copy); one that still differs fails
    /// **this copy only**: it is marked failed as any other live check marks
    /// it (its profile disabled, no task token added, [`Self::may_serve`]
    /// false), queued for the daemon's tick, which records it `failed` with
    /// `skills_changed_outside {files}`, and `instance.skills_tampered` is
    /// logged. The other copies and the runtime are not touched. A copy the
    /// template does not hold is not this check's (its callers read
    /// [`Self::may_serve`] first).
    ///
    /// # Errors
    ///
    /// The files that differ: names from the approved set (`skills/<name>/SKILL.md`),
    /// or `skills` / `.agents`, never a name or content read from the disk.
    pub async fn check_skills(&self, id: &InstanceId) -> Result<(), Vec<String>> {
        let Some(shape) = super::lock(&self.template).copies.get(id.as_str()).cloned() else {
            return Ok(());
        };
        let read = move || {
            let ws = PathBuf::from(&shape.workspace);
            crate::shared_skills::openclaw_difference(&ws, &shape.skills)
        };
        let mut found = Vec::new();
        for _ in 0..2 {
            let r = tokio::task::spawn_blocking(read.clone()).await;
            match r {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(d)) => found = d.files,
                // A check that could not run is a copy that could not be
                // checked: failed, never served unchecked.
                Err(_) => found = vec!["skills".to_owned()],
            }
        }
        if !self.copy_failed(id) {
            batonly_core::elog!(
                "batonly-connector: copy {id}: its skill files are not what the connector wrote (instance.skills_tampered: {}); the copy is failed and the others keep serving",
                found.join(",")
            );
        }
        let marked = self.mark_failed(id).await;
        self.queue_failure(id, &[format!("{SKILLS_CHANGED}:{}", found.join(","))]);
        if let Err(e) = marked {
            batonly_core::elog!("batonly-connector: error: copy {id}: {e}");
        }
        Err(found)
    }

    /// [`Self::check_skills`] for every copy the runtime still serves: what
    /// the adapter's readiness runs, so a changed skill file is seen without
    /// a task and is one copy's failure, never the whole runtime's.
    pub async fn sweep_skills(&self) {
        let ids: Vec<InstanceId> = super::lock(&self.template)
            .copies
            .keys()
            .filter_map(|k| k.parse().ok())
            .collect();
        for id in ids {
            if !self.copy_failed(&id) {
                let _ = self.check_skills(&id).await;
            }
        }
    }

    /// Whether the template holds copy `id` (the runtime has it, in any
    /// state of its own).
    #[must_use]
    pub fn has_copy(&self, id: &InstanceId) -> bool {
        super::lock(&self.template).copies.contains_key(id.as_str())
    }

    /// Whether the runtime may serve copy `id` now: the last whole sync
    /// succeeded, the template holds the copy, and no sync or live check
    /// has failed it since. A copy the runtime does not hold is not
    /// servable (an unknown ID never is). Read before a submit and before
    /// every result ([`super::copy_turns::CopyTurns`]), and before the copy's
    /// proxy profile is turned on.
    #[must_use]
    pub fn may_serve(&self, id: &InstanceId) -> bool {
        self.is_synced() && self.has_copy(id) && !self.copy_failed(id)
    }

    /// Turn copy `id`'s proxy profile on (`true`) or off for a task's turn
    /// (instances.md § 5.3; B1A-05: the router is the one that does, at the
    /// start and the end of the copy's tasks). **A copy the runtime may not
    /// serve is never turned on**: a suspended or failed copy's profile
    /// stays disabled.
    ///
    /// # Errors
    ///
    /// `copy_not_served` when turning on a copy the runtime may not serve;
    /// the proxy's refusal otherwise.
    pub fn set_profile_enabled(&self, id: &InstanceId, enabled: bool) -> Result<(), String> {
        if enabled && !self.may_serve(id) {
            return Err("copy_not_served".to_owned());
        }
        self.proxies.set_enabled(id, enabled)?;
        // A suspend can land between the check and the switch: read again,
        // and turn it off again (R844-03). Spend only, never a result, and
        // the suspend's own `mark_failed` disables it too when it runs after.
        if enabled && !self.may_serve(id) {
            let _ = self.proxies.set_enabled(id, false);
            return Err("copy_not_served".to_owned());
        }
        Ok(())
    }

    /// Copy `id` may not spend until a sync (or a create) succeeds for it:
    /// `add_token` refuses it and its proxy profile is disabled (removed
    /// when it can't be disabled).
    ///
    /// # Errors
    ///
    /// Its profile could be neither disabled nor removed (it may still
    /// serve).
    async fn mark_failed(&self, id: &InstanceId) -> Result<(), RuntimeError> {
        super::lock(&self.sync_failed).insert(id.as_str().to_owned());
        let Err(e) = self.proxies.set_enabled(id, false) else {
            return Ok(());
        };
        batonly_core::elog!(
            "batonly-connector: warning: could not disable failed copy {id}'s proxy profile ({e}); removing it"
        );
        self.unregister(id).await.map_err(|e| {
            batonly_core::elog!(
                "batonly-connector: error: could not remove failed copy {id}'s proxy profile either ({e})"
            );
            write_err("failed_copy_profile_still_served")
        })
    }

    /// Hold copy `id`, which failed this sync's validation, in the template
    /// so it doesn't fail the others' check, and stop it serving: its peer
    /// (the task token) is removed in this sync's patch and it is held with
    /// no peer (the caller has disabled its profile, before any write, and
    /// `add_token` refuses it until a sync succeeds for it). It is held as
    /// this process last had it when the config still equals that;
    /// otherwise its entry and provider must have exactly the form the
    /// connector writes for a copy (its own workspace, the Phase 1 shape,
    /// its own provider on a loopback proxy), with the skills its entry
    /// names that are approved. Nothing when the config doesn't have it.
    /// The start suspends every failed copy ([`SyncReport::failed`]).
    ///
    /// # Errors
    ///
    /// The config holds something else for the copy (changed outside the
    /// connector): the whole sync is refused rather than adopt it.
    fn hold_failed(
        &self,
        current: &Value,
        prev: &InstanceTemplate,
        id: &InstanceId,
        t: &mut InstanceTemplate,
        patch: &mut Value,
        working: &mut Value,
    ) -> Result<(), RuntimeError> {
        if working
            .pointer(&format!("/channels/a2a/peers/{}", id.as_str()))
            .is_some()
        {
            patch["channels"]["a2a"]["peers"][id.as_str()] = Value::Null;
            merge_patch(
                working,
                &json!({ "channels": { "a2a": { "peers": { id.as_str(): null } } } }),
                "",
                &[],
            );
        }
        let entry = current.pointer(&format!("/agents/entries/{}", id.as_str()));
        let provider = current.pointer(&format!("/models/providers/{}", provider_name(id)));
        let (Some(entry), Some(provider)) = (entry, provider) else {
            return Ok(());
        };
        let shape = match prev.copies.get(id.as_str()) {
            Some(p) if p.entry == *entry && p.provider == *provider => CopyShape {
                peer: PeerExpect::Absent,
                held: true,
                ..p.clone()
            },
            _ => CopyShape {
                held: true,
                ..self.well_formed_shape(id, entry, provider)?
            },
        };
        t.copies.insert(id.as_str().to_owned(), shape);
        Ok(())
    }

    /// The shape of copy `id` when `entry` and `provider` are exactly what
    /// the connector writes for it (its workspace, the Phase 1 entry for
    /// the skills it names, its own provider on a loopback proxy port with
    /// a plain token), held with no peer.
    ///
    /// # Errors
    ///
    /// [`RuntimeError::Verify`] when they are anything else.
    fn well_formed_shape(
        &self,
        id: &InstanceId,
        entry: &Value,
        provider: &Value,
    ) -> Result<CopyShape, RuntimeError> {
        let tampered = || RuntimeError::Verify {
            fields: vec![format!(
                "{id}: its entry or provider in OpenClaw's config is not a copy's shape (changed outside the connector); not adopted"
            )],
        };
        let ws = self.workspace(id);
        let ws_s = ws.to_str().ok_or_else(tampered)?;
        let names: Vec<String> = entry
            .get("skills")
            .and_then(Value::as_array)
            .ok_or_else(tampered)?
            .iter()
            .map(|v| v.as_str().map(str::to_owned))
            .collect::<Option<_>>()
            .ok_or_else(tampered)?;
        let model = entry
            .pointer("/model/primary")
            .and_then(Value::as_str)
            .and_then(|m| m.strip_prefix(&format!("{}/", provider_name(id))))
            .filter(|m| crate::mode2::valid_model_id(m))
            .ok_or_else(tampered)?;
        if *entry != instance_entry(ws_s, &names, &model_ref(id, model)) {
            return Err(tampered());
        }
        let port = provider
            .get("baseUrl")
            .and_then(Value::as_str)
            .and_then(|b| b.strip_prefix("http://127.0.0.1:"))
            .and_then(|b| b.strip_suffix("/v1"))
            .and_then(|p| p.parse::<u16>().ok())
            .filter(|p| *p != 0)
            .ok_or_else(tampered)?;
        let token = provider
            .get("apiKey")
            .and_then(Value::as_str)
            .filter(|t| plain_token(t))
            .ok_or_else(tampered)?;
        let target = ProxyTarget {
            port,
            model: model.to_owned(),
        };
        if *provider != instance_provider(&target, token) {
            return Err(tampered());
        }
        // Its skills as approved now, by the names its entry lists (the
        // on-disk check refuses a copy whose files differ).
        let skills = crate::shared_skills::approved(&self.cfg.connector_dir, &self.cfg.agent_id)
            .map(|a| {
                a.skills
                    .into_iter()
                    .filter(|s| names.contains(&s.name))
                    .collect()
            })
            .unwrap_or_default();
        Ok(CopyShape {
            workspace: ws_s.to_owned(),
            entry: entry.clone(),
            provider: provider.clone(),
            skills,
            peer: PeerExpect::Absent,
            held: false,
            leaving: false,
        })
    }

    /// Check a copy's session before each result is delivered (12l;
    /// the #683 rule, per copy: with one entry per copy, no other session
    /// stands for it). `tools.effective` for the session must offer only
    /// the copy's allowlist (the reviewed peer tools, `skills_read` only
    /// for a copy with skills), and `chat.history`'s
    /// `sessionInfo.modelProvider` must be the copy's own provider (a
    /// session moved to another provider could spend B's key uncapped, or
    /// another copy's token). The copy's task path holds the result until one read
    /// succeeds and refuses the task on a mismatch.
    ///
    /// Returns `Ok(true)` when both were read and match, `Ok(false)` when
    /// the session doesn't say yet (no history, no provider reported):
    /// hold the result and read again.
    ///
    /// # Errors
    ///
    /// [`RuntimeError::Verify`] naming the mismatch: refuse.
    pub async fn check_session(
        &self,
        id: &InstanceId,
        session_key: &str,
    ) -> Result<bool, RuntimeError> {
        let shape = super::lock(&self.template)
            .copies
            .get(id.as_str())
            .cloned()
            .ok_or_else(|| RuntimeError::Verify {
                fields: vec!["not_created".into()],
            })?;
        if parse_instance_session_key(session_key).is_none_or(|(k, _)| k != *id) {
            return Err(RuntimeError::Verify {
                fields: vec!["session_key".into()],
            });
        }
        let limit = self.cfg.call_timeout;
        let Ok(Ok(eff)) =
            tokio::time::timeout(limit, self.control.tools_effective(session_key)).await
        else {
            return Ok(false);
        };
        let tools =
            super::effective_tools(&eff).map_err(|m| RuntimeError::Verify { fields: vec![m] })?;
        let skills = !shape.skills.is_empty();
        let extra: Vec<&String> = tools
            .iter()
            .filter(|t| {
                !super::peer_may_have(t, self.cfg.lookups)
                    || (!skills && t.as_str() == crate::lockdown::OPENCLAW_SKILL_READ_TOOL)
            })
            .collect();
        if !extra.is_empty() {
            return Err(RuntimeError::Verify {
                fields: vec![format!("session offers tools beyond the copy's: {extra:?}")],
            });
        }
        let Ok(Ok(Some(hist))) =
            tokio::time::timeout(limit, self.control.chat_history(session_key, 1)).await
        else {
            return Ok(false);
        };
        let Some(provider) = hist
            .pointer("/sessionInfo/modelProvider")
            .and_then(Value::as_str)
        else {
            return Ok(false);
        };
        if provider != provider_name(id) {
            return Err(RuntimeError::Verify {
                fields: vec![format!(
                    "the copy's session runs provider {provider}, not its own {}",
                    provider_name(id)
                )],
            });
        }
        Ok(true)
    }

    /// Take a copy that already exists in OpenClaw's config into the
    /// template without writing (at start, for a recorded copy not
    /// synced now): its entry must be exactly what [`InstanceRuntime::create`]
    /// writes for `spec` with the token its provider holds, and that token
    /// is registered again with the payer's proxy (disabled), as the
    /// proxies keep no profile across a restart.
    ///
    /// # Errors
    ///
    /// [`RuntimeError::Verify`] when the config holds something else.
    pub async fn adopt(&self, spec: &InstanceSpec, peer: PeerExpect) -> Result<(), RuntimeError> {
        let _g = self.config_lock.lock().await;
        // A copy that doesn't check (its pins, its workspace and skills on
        // disk, its entry, its provider's shape) is marked failed: after a
        // restart nothing in memory says an earlier sync failed it.
        let r = self.adopt_checked(spec, peer).await;
        if r.is_err() {
            self.mark_failed(&spec.instance_id).await?;
        } else {
            super::lock(&self.sync_failed).remove(spec.instance_id.as_str());
        }
        r
    }

    /// [`Self::adopt`]'s work, under the config lock.
    async fn adopt_checked(
        &self,
        spec: &InstanceSpec,
        peer: PeerExpect,
    ) -> Result<(), RuntimeError> {
        let ws = self.checked_workspace(spec)?;
        let skills = self.carried(spec)?;
        // Its skills on disk are exactly the approved copies (a sync that
        // failed half-way may have left others).
        crate::shared_skills::openclaw_difference(Path::new(&ws), &skills).map_err(|d| {
            RuntimeError::Verify {
                fields: vec![format!("skills on disk: {}", d.safe_summary())],
            }
        })?;
        let current = read_config(&self.cfg.config_path)?;
        let token = current
            .pointer(&format!(
                "/models/providers/{}/apiKey",
                provider_name(&spec.instance_id)
            ))
            .and_then(Value::as_str)
            .filter(|t| plain_token(t))
            .ok_or_else(|| RuntimeError::Verify {
                fields: vec!["provider".into()],
            })?
            .to_owned();
        // The peer as the record says (a ready copy has one, an ended one
        // none): never "either", which would accept a peer a failed removal
        // left behind.
        let shape = self.shape(spec, &ws, skills, &token, peer)?;
        let id = spec.instance_id.as_str();
        if current.pointer(&format!("/agents/entries/{id}")) != Some(&shape.entry) {
            return Err(RuntimeError::Verify {
                fields: vec!["entry".into()],
            });
        }
        // Its peer as the record says: a leftover peer (a live task token)
        // on a copy that should have none is never cleared.
        let has_peer = current
            .pointer(&format!("/channels/a2a/peers/{id}"))
            .is_some();
        let peer_ok = match peer {
            PeerExpect::Present => has_peer,
            PeerExpect::Absent => !has_peer,
            PeerExpect::Either => true,
        };
        if !peer_ok {
            return Err(RuntimeError::Verify {
                fields: vec![format!("channels.a2a.peers.{id}")],
            });
        }
        // Its provider has a copy's shape (its proxy port may be stale until
        // the next sync).
        let provider = current
            .pointer(&format!(
                "/models/providers/{}",
                provider_name(&spec.instance_id)
            ))
            .ok_or_else(|| RuntimeError::Verify {
                fields: vec!["provider".into()],
            })?;
        self.well_formed_shape(&spec.instance_id, &shape.entry, provider)?;
        self.register(
            &spec.instance_id,
            spec.payer,
            &batonly_proxy::Secret::new(&token),
        )
        .await
        .map_err(write_err)?;
        super::lock(&self.template)
            .copies
            .insert(id.to_owned(), shape);
        Ok(())
    }

    /// Move copy `rec` to `payer` (§ 5.5, at its idle point): the profile
    /// token leaves the old payer's proxy (which returns once no call with
    /// it is in flight) before it joins the new one's, and the copy's
    /// provider and model follow, hot-reloaded. The token doesn't change.
    ///
    /// # Errors
    ///
    /// The proxy or the config write failed.
    pub async fn switch_payer(&self, spec: &InstanceSpec) -> Result<(), RuntimeError> {
        let _g = self.config_lock.lock().await;
        let id = &spec.instance_id;
        let old = super::lock(&self.template)
            .copies
            .get(id.as_str())
            .cloned()
            .ok_or_else(|| write_err("not_adopted"))?;
        let token = old
            .provider
            .get("apiKey")
            .and_then(Value::as_str)
            .ok_or_else(|| write_err("no_token"))?
            .to_owned();
        let shape = self.shape(spec, &old.workspace, old.skills.clone(), &token, old.peer)?;
        // The config first: a failed write leaves the token where it was.
        let current = read_config(&self.cfg.config_path)?;
        let none = self.template().none_workspace;
        let (patch, replace) = create_patch(
            &current,
            &self.cfg.agent_id,
            id,
            &shape,
            &none,
            self.cfg.slots.as_ref(),
        )
        .map_err(|e| template_err(&e))?;
        let mut t = self.template();
        t.copies.insert(id.as_str().to_owned(), shape.clone());
        self.write_checked(&patch, &replace, &t, &current).await?;
        // Then the token: out of the old payer's proxy (which returns once
        // nothing with it is in flight), then into the new one's.
        let secret = batonly_proxy::Secret::new(&token);
        let probe = self.probe_for(id);
        let moved = self.register(id, spec.payer, &secret).await;
        if let Err(e) = moved {
            // Back where it was: the old payer's profile and provider.
            let old_payer = match spec.payer {
                Payer::Provider => Payer::Requester,
                Payer::Requester => Payer::Provider,
            };
            if self.proxies.add(id, old_payer, &secret, &probe).is_ok() {
                super::lock(&self.registered)
                    .insert(id.as_str().to_owned(), (old_payer, token.clone()));
            }
            match read_config(&self.cfg.config_path) {
                Ok(after) => self.undo(&patch, &replace, &current, &after).await,
                Err(read) => {
                    batonly_core::elog!(
                        "batonly-connector: OpenClaw copy {id}: the payer switch failed ({e}) and its config write could not be undone (the config could not be read back); the copy's provider may name the new payer's proxy until the next sync"
                    );
                    return Err(read);
                }
            }
            return Err(write_err(e));
        }
        super::lock(&self.template)
            .copies
            .insert(id.as_str().to_owned(), shape);
        Ok(())
    }

    /// Stop and delete every session of agent `id` (§ 4.8, the slot release
    /// sequence): abort the running ones, delete the rest, until a fresh
    /// `sessions.list` is empty or [`InstancesConfig::purge_wait`] passes.
    async fn purge_sessions(&self, id: &str) -> Result<(), RuntimeError> {
        let deadline = tokio::time::Instant::now() + self.cfg.purge_wait;
        loop {
            // A list that fails (the channel restarting after the peer's
            // removal, say) is tried again until the deadline.
            let keys = match self.control.list_sessions(id).await {
                Ok(k) => k,
                Err(e) if tokio::time::Instant::now() >= deadline => {
                    return Err(adapter_err("sessions_list", &e));
                }
                Err(_) => {
                    tokio::time::sleep(self.cfg.stop_poll).await;
                    continue;
                }
            };
            if keys.is_empty() {
                return Ok(());
            }
            for k in &keys {
                let active = match self.control.chat_history(k, SESSION_READ).await {
                    Ok(Some(h)) => super::session::session_active(&h) != Some(false),
                    Ok(None) => false,
                    Err(_) => true,
                };
                if active {
                    let _ = self.control.abort_session(id, k, None).await;
                } else {
                    let _ = self.control.delete_session(id, k).await;
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(write_err("sessions_left"));
            }
            tokio::time::sleep(self.cfg.stop_poll).await;
        }
    }

    /// Remove copy `id` from the config (one patch: entry, binding, peer
    /// and provider) and from its proxy. The caller holds the config lock.
    async fn remove_copy_config(&self, id: &InstanceId) -> Result<(), RuntimeError> {
        let current = read_config(&self.cfg.config_path)?;
        if let Some(patch) = remove_patch(&current, id) {
            self.patch(&patch, &[]).await?;
            let after = read_config(&self.cfg.config_path)?;
            if !copy_gone(&after, id) {
                return Err(RuntimeError::Verify {
                    fields: vec![format!("{id} still in the config")],
                });
            }
        }
        super::lock(&self.template).copies.remove(id.as_str());
        super::lock(&self.probes).remove(id.as_str());
        self.unregister(id).await.map_err(write_err)
    }

    /// Delete OpenClaw's per-agent directory `<state>/agents/<name>`
    /// (sessions store, archived transcripts, `agent/`), never following a
    /// link: a link (a directory link on Windows included) is removed
    /// itself. **Only for an agent the gateway let go of**
    /// ([`Self::delete_agent_in_gateway`]): a database deleted while the
    /// gateway holds it open makes OpenClaw on Linux kill the whole gateway,
    /// B's own agents with it (#1770). A failed delete (Windows, a file
    /// still being closed) is retried, bounded by
    /// [`InstancesConfig::purge_wait`].
    async fn delete_agent_dir(&self, name: &str) -> Result<(), RuntimeError> {
        let agents = self.cfg.state_dir.join("agents");
        let dir = agents.join(name);
        let deadline = tokio::time::Instant::now() + self.cfg.purge_wait;
        loop {
            let res = match std::fs::symlink_metadata(&dir) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(e) => Err(e),
                Ok(m) if m.file_type().is_symlink() => {
                    std::fs::remove_file(&dir).or_else(|_| std::fs::remove_dir(&dir))
                }
                Ok(m) if !m.is_dir() => std::fs::remove_file(&dir),
                Ok(_) => {
                    plain_dir(&agents)?;
                    std::fs::remove_dir_all(&dir)
                }
            };
            match res {
                Ok(()) => return Ok(()),
                Err(e) if tokio::time::Instant::now() >= deadline => return Err(io_err(&e)),
                Err(_) => tokio::time::sleep(self.cfg.stop_poll).await,
            }
        }
    }

    /// Take agent `id` out of the running gateway's use, under the config
    /// lock: OpenClaw's own `agents.delete` (without its files) drains its
    /// runs, closes its databases, removes its entry and bindings and purges
    /// its session store, and the entry is read back as gone. Asked even
    /// when the config no longer names the agent: OpenClaw removes the entry
    /// before it closes the databases, so an entry gone is no sign the
    /// gateway let go (a call cut short, a purge retried); OpenClaw finishes
    /// a deletion it began, queues another behind it, and answers "not
    /// found" only when there is none: with the entry gone, that is done,
    /// whatever the config held when the call was made. Any other failure
    /// stops the purge before a file goes.
    async fn delete_agent_in_gateway(&self, id: &InstanceId) -> Result<(), RuntimeError> {
        let entry = format!("/agents/entries/{id}");
        match self.control.delete_agent(id.as_str()).await {
            Ok(_) => {}
            // "Not found", and the config no longer names it: nothing is left
            // to close (OpenClaw queues a second deletion behind one still
            // running, so this answer comes only once that one is done).
            Err(crate::runtime::AdapterError::NotFound)
                if read_config(&self.cfg.config_path)?
                    .pointer(&entry)
                    .is_none() =>
            {
                return Ok(());
            }
            Err(e) => return Err(adapter_err("agents_delete", &e)),
        }
        if read_config(&self.cfg.config_path)?
            .pointer(&entry)
            .is_some()
        {
            return Err(RuntimeError::Verify {
                fields: vec![format!("agents.entries.{id} still in the config")],
            });
        }
        Ok(())
    }

    /// Empty OpenClaw's per-agent directory `<state>/agents/<name>` of an
    /// agent the gateway may still hold (the dead end, the shared agent):
    /// everything but its database files ([`is_database_file`]), which the
    /// gateway keeps open while it runs and which no one may delete under it
    /// (#1770). Their sessions were deleted through the gateway first, so
    /// their rows are gone, but SQLite does not overwrite what it frees: the
    /// text of a deleted row can stay readable in the file's free space
    /// until SQLite reuses that page or the database is vacuumed (OpenClaw
    /// 2026.11.3 sets no `secure_delete`). Never follows a link; retried
    /// like [`Self::delete_agent_dir`]. The dead end's kept files are
    /// recorded, and its folder goes once nothing holds it ([`kept_files`],
    /// C101); the shared agent's stay (they can hold the owner's sign-in).
    async fn clear_agent_dir_keep_databases(&self, name: &str) -> Result<(), RuntimeError> {
        let agents = self.cfg.state_dir.join("agents");
        let dir = agents.join(name);
        let deadline = tokio::time::Instant::now() + self.cfg.purge_wait;
        loop {
            let res = match std::fs::symlink_metadata(&dir) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(e) => Err(e),
                Ok(m) if m.file_type().is_symlink() => {
                    std::fs::remove_file(&dir).or_else(|_| std::fs::remove_dir(&dir))
                }
                Ok(m) if !m.is_dir() => std::fs::remove_file(&dir),
                Ok(_) => {
                    plain_dir(&agents)?;
                    remove_all_but_databases(&dir, 0).map(|kept| {
                        // The dead end's: removed once nothing holds them
                        // (C101). Any other agent's are left.
                        if kept {
                            kept_files::note_kept(&self.cfg.connector_dir, name);
                        }
                    })
                }
            };
            match res {
                Ok(()) => return Ok(()),
                Err(e) if tokio::time::Instant::now() >= deadline => return Err(io_err(&e)),
                Err(_) => tokio::time::sleep(self.cfg.stop_poll).await,
            }
        }
    }

    /// The dead end's leftovers (§ 4.8): a turn from a peer without its
    /// binding lands in `rh-none` and its text stays in `rh-none`'s
    /// sessions and per-agent directory. Stop and delete every `rh-none`
    /// session until a fresh list is empty, then empty
    /// `<state>/agents/rh-none/` but for its database files, which the
    /// gateway holds while `rh-none` is configured
    /// ([`Self::clear_agent_dir_keep_databases`]). Run at every purge and
    /// orphan removal, and by the start sweep (the router calls this before
    /// serving).
    ///
    /// # Errors
    ///
    /// A session that didn't go, or the directory couldn't be deleted.
    pub async fn sweep_dead_end(&self) -> Result<(), RuntimeError> {
        // Sessions there (or a list that fails): the archive read cache may
        // hold their text too.
        if self
            .control
            .list_sessions(NONE_AGENT)
            .await
            .map_or(true, |l| !l.is_empty())
        {
            self.mark_cache_dirty();
        }
        self.purge_sessions(NONE_AGENT).await?;
        self.clear_agent_dir_keep_databases(NONE_AGENT).await
    }

    /// Remove the kept database files ([`kept_files`], C101) that nothing
    /// holds now: the folders of the agents whose database files the
    /// gateway held when they were emptied.
    pub async fn remove_kept_files(&self) -> kept_files::Swept {
        kept_files::look(self).await
    }

    /// Look for kept database files to remove every
    /// [`kept_files::WATCH_EVERY`] while any are recorded, until the handle
    /// is aborted (the copy router's shutdown).
    #[must_use]
    pub fn watch_kept_files(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(kept_files::watch(Arc::clone(self)))
    }

    /// Whether everything named `id` in `config` is shaped as the
    /// connector writes a copy (its entry [`looks_like_batonly_copy`], its
    /// peer exactly `{token}`, every binding naming it exactly its
    /// [`instance_binding`]): only then is it an orphan the sweep may
    /// remove (§ 4.9 step 5: B's own things are never touched).
    fn orphan_is_ours(&self, config: &Value, id: &InstanceId) -> bool {
        let k = id.as_str();
        let entry_ok = config
            .pointer(&format!("/agents/entries/{k}"))
            .is_none_or(|e| looks_like_batonly_copy(k, e, &self.namespace_root()));
        let peer_ok = config
            .pointer(&format!("/channels/a2a/peers/{k}"))
            .is_none_or(|p| {
                p.as_object()
                    .is_some_and(|o| o.len() == 1 && o.get("token").is_some_and(Value::is_string))
            });
        let bindings_ok = config
            .get("bindings")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|b| {
                b.get("agentId")
                    .and_then(Value::as_str)
                    .and_then(instance_name)
                    .as_deref()
                    == Some(k)
                    || b.pointer("/match/peer/id")
                        .and_then(Value::as_str)
                        .and_then(instance_name)
                        .as_deref()
                        == Some(k)
            })
            .all(|b| *b == instance_binding(k));
        let provider_ok = config
            .pointer(&format!("/models/providers/{}", provider_name(id)))
            .is_none_or(provider_is_ours);
        entry_ok && peer_ok && bindings_ok && provider_ok
    }

    /// The purge of § 4.8 and the sweep's orphan removal, token first:
    /// under the config lock, the copy's peer token alone is removed (one
    /// patch) and its proxy profile disabled, so its requester can start no
    /// new turn; then, outside the lock, its sessions are stopped and
    /// deleted until a fresh list is empty (a requester can't keep it
    /// non-empty any more); then, under the lock, OpenClaw's own
    /// `agents.delete` takes the copy out of the gateway's use (its runs
    /// drained, its databases closed, its entry and binding removed, its
    /// session store purged: [`Self::delete_agent_in_gateway`]), and what is
    /// left of it (peer, provider) goes in one patch and the profile is
    /// dropped; only then its per-agent directory, which the gateway no
    /// longer holds (#1770); then OpenClaw's archive read cache and the
    /// dead end's leftovers (these last two are logged and left to the next
    /// sweep when they fail: another requester's leftovers never block this
    /// purge). A copy the config no longer names (an earlier purge took it
    /// out) is not listed again, which could open its database again; the
    /// gateway is still asked to finish deleting it.
    async fn purge_copy(&self, id: &InstanceId, orphan: bool) -> Result<(), RuntimeError> {
        // An orphan is the connector's only when its own records held it:
        // a name and a shape are not ownership (B5I-01).
        if orphan && !self.knows(id) {
            batonly_core::elog!(
                "batonly-connector: {id} in OpenClaw's config or state is named like a Batonly copy but the connector never recorded it; it is left alone"
            );
            return Err(write_err("unknown_copy"));
        }
        // The archive read cache may hold this copy's text from now on
        // (marked on disk before any session work).
        self.mark_cache_dirty();
        let configured = {
            let _g = self.config_lock.lock().await;
            let current = read_config(&self.cfg.config_path)?;
            if orphan && !self.orphan_is_ours(&current, id) {
                batonly_core::elog!(
                    "batonly-connector: {id} in OpenClaw's config is not shaped as a Batonly copy; it is left alone (rename it: Batonly reserves rh-req-*)"
                );
                return Err(write_err("not_batonly_copy"));
            }
            self.proxies.set_enabled(id, false).map_err(write_err)?;
            // From here its parts may go one by one: the copies' checks accept
            // each exactly as written or gone (item 963 follow-up).
            if let Some(c) = super::lock(&self.template).copies.get_mut(id.as_str()) {
                c.leaving = true;
            }
            self.drop_peer(&current, id.as_str()).await?;
            current.pointer(&format!("/agents/entries/{id}")).is_some()
        };
        if configured {
            self.purge_sessions(id.as_str()).await?;
        }
        {
            let _g = self.config_lock.lock().await;
            self.delete_agent_in_gateway(id).await?;
            self.remove_copy_config(id).await?;
        }
        self.delete_agent_dir(id.as_str()).await?;
        // The copy is gone. What OpenClaw may still hold of its text outside
        // its own state (the dead end, the archive read cache) is cleaned
        // now; what isn't is a residual: the manager finishes this purge all
        // the same (directory, tombstone, follow-up copy) and its sweeps
        // retry the residual through `sweep_residuals` until it is clean.
        // Marked again just before: a sweep of another purge that took the
        // mark meanwhile can't have covered what this one's sessions wrote.
        self.mark_cache_dirty();
        self.sweep_shared_residuals().await
    }

    /// The residuals' work: [`Self::sweep_dead_end`] and the archive read
    /// cache ([`Self::clear_archive_cache`]), each recorded as pending
    /// until it succeeds ([`Self::residual_pending`]). The manager's sweep
    /// runs it (the start sweep and every 10 minutes) through
    /// [`InstanceRuntime::sweep_residuals`]; a purge's own residual never
    /// holds that copy's purge up (`residual_*`, `RuntimeError::is_residual`).
    ///
    /// # Errors
    ///
    /// `residual_<what>` for what is still left.
    pub async fn sweep_shared_residuals(&self) -> Result<(), RuntimeError> {
        let dead_end = self.sweep_dead_end().await;
        // The cache is looked at only when a purge (or a dead-end session)
        // may have put text there since it was last emptied: otherwise it is
        // clean, wherever OpenClaw keeps it.
        // The mark is taken before the clear: a purge that marks it while
        // this clear runs keeps it (and its marker file) for the next sweep.
        let cache = if self
            .cache_dirty
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            let r = self.clear_archive_cache();
            // Cleared; or, where the connector can't clear it (not Unix),
            // reported once for this purge, not at every sweep.
            if r.is_ok() || cfg!(not(unix)) {
                if !self.cache_dirty.load(std::sync::atomic::Ordering::SeqCst) {
                    self.clear_cache_marker();
                }
            } else {
                self.cache_dirty
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
            r
        } else {
            Ok(())
        };
        let what: Vec<&str> = {
            let mut left = super::lock(&self.residual);
            for (what, ok) in [
                ("dead_end", dead_end.is_ok()),
                ("archive_cache", cache.is_ok()),
            ] {
                if ok {
                    left.remove(what);
                } else {
                    left.insert(what);
                }
            }
            left.iter().copied().collect()
        };
        if what.is_empty() {
            return Ok(());
        }
        batonly_core::elog!(
            "batonly-connector: warning: a purge left {} to clean up; the next sweep tries again",
            what.join(" and ")
        );
        Err(write_err(format!("residual_{}", what.join("_"))))
    }

    /// Mark the archive read cache as possibly holding a requester's text:
    /// in memory and on disk ([`CACHE_DIRTY_MARKER`], `0600`, written without
    /// following a link). A failed write is logged; the mark in memory
    /// still holds for this run.
    fn mark_cache_dirty(&self) {
        self.cache_dirty
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let path = self.cfg.connector_dir.join(CACHE_DIRTY_MARKER);
        if let Err(e) = crate::runtime::hermes::profile::write_private(&path, "dirty\n") {
            batonly_core::elog!(
                "batonly-connector: warning: could not record that OpenClaw's archive read cache needs clearing ({e}); a restart before the next sweep may miss it"
            );
        }
    }

    /// The cache was emptied and nothing marked it since: drop the marker.
    fn clear_cache_marker(&self) {
        let path = self.cfg.connector_dir.join(CACHE_DIRTY_MARKER);
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => batonly_core::elog!(
                "batonly-connector: warning: could not remove {} ({e}); the next sweep clears the cache again",
                path.display()
            ),
        }
    }

    /// The in-memory mark, for tests.
    #[cfg(all(test, unix))]
    pub(crate) fn cache_dirty_flag(&self) -> Arc<std::sync::atomic::AtomicBool> {
        self.cache_dirty.clone()
    }

    /// Run `f` inside the next cache clears, before they clear (tests).
    #[cfg(all(test, unix))]
    pub(crate) fn set_on_clear(&self, f: impl Fn() + Send + Sync + 'static) {
        *super::lock(&self.on_clear) = Some(Box::new(f));
    }

    /// What purges left to clean up (empty when clean).
    #[must_use]
    pub fn residual_pending(&self) -> Vec<&'static str> {
        super::lock(&self.residual).iter().copied().collect()
    }

    /// Remove copy `id`'s peer token alone (the caller holds the config
    /// lock), and check it's gone.
    async fn drop_peer(&self, current: &Value, id: &str) -> Result<(), RuntimeError> {
        if current
            .pointer(&format!("/channels/a2a/peers/{id}"))
            .is_some()
        {
            let patch = json!({ "channels": { "a2a": { "peers": { id: null } } } });
            self.patch(&patch, &[]).await?;
            let after = read_config(&self.cfg.config_path)?;
            if after
                .pointer(&format!("/channels/a2a/peers/{id}"))
                .is_some()
            {
                return Err(RuntimeError::Verify {
                    fields: vec![format!("channels.a2a.peers.{id}")],
                });
            }
        }
        if let Some(c) = super::lock(&self.template).copies.get_mut(id) {
            c.peer = PeerExpect::Absent;
        }
        Ok(())
    }

    /// Empty OpenClaw's read cache of archived transcripts
    /// ([`InstancesConfig::archive_cache`]): after a purge it would still
    /// hold the copy's text (the contract run showed it). Only that one
    /// directory, found as OpenClaw finds it ([`ArchiveCache::OpenClawTmp`]),
    /// opened without following a link, and only when it and its parent are
    /// owned by OpenClaw's user (the owner of its state directory) and
    /// writable by no one else; only the files and links directly in it are
    /// removed (relative to the opened directory). The cache is OpenClaw's,
    /// shared with B's own agents, and refilled on demand: emptying it costs
    /// a re-read.
    ///
    /// # Errors
    ///
    /// The cache could not be found where OpenClaw would put it (unknown),
    /// or could not be emptied.
    fn clear_archive_cache(&self) -> Result<(), String> {
        #[cfg(test)]
        if let Some(f) = super::lock(&self.on_clear).as_ref() {
            f();
        }
        let dir = match &self.cfg.archive_cache {
            ArchiveCache::Skip => {
                // Reported, once for each purge that may have put text there
                // (C101): not cleared, and not retried.
                batonly_core::elog!("{WINDOWS_CACHE_LEFT}");
                return Ok(());
            }
            ArchiveCache::At(p) => p.clone(),
            ArchiveCache::OpenClawTmp { gateway_tmpdir } => {
                match openclaw_tmp_root(&self.cfg.state_dir, gateway_tmpdir.as_deref()) {
                    Ok(root) => root.join(ARCHIVE_CACHE_DIR),
                    Err(e) => {
                        batonly_core::elog!(
                            "batonly-connector: warning: Batonly could not find OpenClaw's temp directory ({e}): /tmp/openclaw is not OpenClaw's alone, and <TMPDIR>/openclaw-<uid> is not there for the gateway's TMPDIR as the connector knows it. A purged copy's text may stay in OpenClaw's archive read cache there until OpenClaw or the system clears it; the connector tries again at every sweep. Tell the connector the gateway's TMPDIR if it runs with one of its own."
                        );
                        return Err(e);
                    }
                }
            }
        };
        clear_cache_dir(&dir, &self.cfg.state_dir).map_err(|e| {
            batonly_core::elog!(
                "batonly-connector: warning: could not empty OpenClaw's archive read cache {} ({e}); the next sweep tries again",
                dir.display()
            );
            e.to_string()
        })
    }
}

/// How many read-then-remove passes emptying the archive read cache takes
/// at most.
#[cfg(unix)]
const CACHE_PASSES: usize = 5;

/// The marker, in the connector's directory, that OpenClaw's archive read
/// cache may hold a purged copy's text and needs clearing: written before a
/// purge's session work, removed only after a clear that nothing marked
/// again meanwhile, read at start.
pub const CACHE_DIRTY_MARKER: &str = "openclaw-archive-cache-dirty";

/// OpenClaw's archive read cache, in its temp directory.
pub const ARCHIVE_CACHE_DIR: &str = "session-archive-read-cache";

/// The log line for a purge where the connector does not clear OpenClaw's
/// archive read cache ([`ArchiveCache::Skip`], Windows): what is left, and
/// until when (C101). The log's words, not the owner's or a friend's.
pub const WINDOWS_CACHE_LEFT: &str = "batonly-connector: warning: Batonly does not clear OpenClaw's archive read cache on Windows: a removed friend's conversation text can stay in it, in OpenClaw's temp folder, until OpenClaw clears it";

/// OpenClaw's temp directory as OpenClaw 2026.11.3 resolves it
/// (`resolveSecureTempRoot`): `/tmp/openclaw` when it is a real directory
/// owned by OpenClaw's user and not group- or world-writable, else
/// `<tmpdir>/openclaw-<uid>`. OpenClaw's user is the owner of its state
/// directory.
///
/// # Errors
///
/// Neither is there as such a directory: where OpenClaw keeps its cache is
/// unknown (a residual, not clean).
#[cfg(unix)]
fn openclaw_tmp_root(state_dir: &Path, gateway_tmpdir: Option<&Path>) -> Result<PathBuf, String> {
    use std::os::unix::fs::MetadataExt as _;
    let uid = std::fs::metadata(state_dir)
        .map_err(|e| format!("state directory: {e}"))?
        .uid();
    let safe = |p: &Path| {
        std::fs::symlink_metadata(p).is_ok_and(|m| {
            m.is_dir() && !m.file_type().is_symlink() && m.uid() == uid && m.mode() & 0o022 == 0
        })
    };
    let preferred = Path::new("/tmp/openclaw");
    if safe(preferred) {
        return Ok(preferred.to_owned());
    }
    let base = gateway_tmpdir.map_or_else(std::env::temp_dir, Path::to_owned);
    let fallback = base.join(format!("openclaw-{uid}"));
    if safe(&fallback) {
        return Ok(fallback);
    }
    Err("OpenClaw's temp directory is not where OpenClaw would put it (unknown)".into())
}

#[cfg(not(unix))]
fn openclaw_tmp_root(_state_dir: &Path, _gateway_tmpdir: Option<&Path>) -> Result<PathBuf, String> {
    Err("OpenClaw's temp directory is not resolved on this platform".into())
}

/// [`OpenClawInstances::clear_archive_cache`]'s work: `Ok` when `dir` is
/// missing (nothing cached) or was emptied of files and links.
#[cfg(unix)]
fn clear_cache_dir(dir: &Path, owner_of: &Path) -> std::io::Result<()> {
    clear_cache_dir_with(dir, owner_of, &mut || {})
}

/// [`clear_cache_dir`], calling `after_pass` after each pass's removals
/// (tests: OpenClaw writing into the cache meanwhile).
#[cfg(unix)]
fn clear_cache_dir_with(
    dir: &Path,
    owner_of: &Path,
    after_pass: &mut dyn FnMut(),
) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt as _;

    use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, fstat, openat, statat, unlinkat};
    let uid = std::fs::metadata(owner_of)?.uid();
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let private = |st: &rustix::fs::Stat| st.st_uid == uid && st.st_mode & 0o022 == 0;
    let (Some(parent), Some(name)) = (dir.parent(), dir.file_name()) else {
        return Err(std::io::Error::other("no parent"));
    };
    let pfd = openat(CWD, parent, flags, Mode::empty())?;
    if !private(&fstat(&pfd)?) {
        return Err(std::io::Error::other(
            "its parent is not OpenClaw's user's alone",
        ));
    }
    // Names are collected first, then removed, pass after pass, until a
    // fresh read finds nothing: removing while one directory stream is
    // read could skip entries. Bounded: a cache OpenClaw keeps refilling
    // faster than this is a residual.
    for _ in 0..CACHE_PASSES {
        let dfd = match openat(&pfd, name, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        if !private(&fstat(&dfd)?) {
            return Err(std::io::Error::other("not OpenClaw's user's alone"));
        }
        let mut names = Vec::new();
        for entry in rustix::fs::Dir::read_from(&dfd)? {
            let entry = entry?;
            let n = entry.file_name();
            if n.to_bytes() == b"." || n.to_bytes() == b".." {
                continue;
            }
            let st = match statat(&dfd, n, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => st,
                Err(rustix::io::Errno::NOENT) => continue,
                Err(e) => return Err(e.into()),
            };
            if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
                names.push(n.to_owned());
            }
        }
        if names.is_empty() {
            return Ok(());
        }
        for n in &names {
            match unlinkat(&dfd, n.as_c_str(), AtFlags::empty()) {
                Ok(()) | Err(rustix::io::Errno::NOENT) => {}
                Err(e) => return Err(e.into()),
            }
        }
        after_pass();
    }
    Err(std::io::Error::other(format!(
        "still not empty after {CACHE_PASSES} passes"
    )))
}

#[cfg(not(unix))]
fn clear_cache_dir(dir: &Path, _owner_of: &Path) -> std::io::Result<()> {
    // Not cleared here: say so, so it counts as a residual, not as clean.
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        format!("{} is not cleared on this platform", dir.display()),
    ))
}

#[async_trait]
impl InstanceRuntime for OpenClawInstances {
    async fn create(&self, spec: &InstanceSpec) -> Result<RuntimeRecord, RuntimeError> {
        let _g = self.config_lock.lock().await;
        let ws = self.checked_workspace(spec)?;
        let skills = self.carried(spec)?;
        Self::write_workspace(Path::new(&ws), &skills)?;
        let none_ws = PathBuf::from(&self.template().none_workspace);
        make_private_dir(&none_ws)?;
        plain_dir(&none_ws)?;
        let current = read_config(&self.cfg.config_path)?;
        refuse_b_owned_reserved(&current, &self.namespace_root()).map_err(|e| template_err(&e))?;
        let id = &spec.instance_id;
        super::slots::check_heartbeat_before_write(
            &current,
            &self.cfg.agent_id,
            &[id.as_str().to_owned(), NONE_AGENT.to_owned()],
            self.era(),
        )
        .map_err(|e| template_err(&e))?;
        // The profile token is minted at the copy's first create and kept
        // (§ 5.3): a re-run (after a crash, or the start-up sync) reuses the
        // one its provider holds. a create never runs on a copy with an
        // open task.
        let token = current
            .pointer(&format!("/models/providers/{}/apiKey", provider_name(id)))
            .and_then(Value::as_str)
            .filter(|t| plain_token(t) && count_str(&current, t) == 1)
            .map_or_else(batonly_proxy::Secret::generate, batonly_proxy::Secret::new);
        let peer = if current
            .pointer(&format!("/channels/a2a/peers/{}", id.as_str()))
            .is_some()
        {
            PeerExpect::Present
        } else {
            PeerExpect::Absent
        };
        let shape = self.shape(spec, &ws, skills, token.expose(), peer)?;
        let mut t = self.template();
        t.copies.insert(id.as_str().to_owned(), shape.clone());
        let (patch, replace) = create_patch(
            &current,
            &self.cfg.agent_id,
            id,
            &shape,
            &t.none_workspace,
            self.cfg.slots.as_ref(),
        )
        .map_err(|e| template_err(&e))?;
        // The config first; a write that doesn't check is taken out again.
        if patch != json!({}) {
            self.write_checked(&patch, &replace, &t, &current).await?;
        }
        // Then the profile, disabled until a task enables it.
        self.register(id, spec.payer, &token)
            .await
            .map_err(write_err)?;
        super::lock(&self.sync_failed).remove(id.as_str());
        super::lock(&self.template)
            .copies
            .insert(id.as_str().to_owned(), shape);
        Ok(record_of(id, Path::new(&ws)))
    }

    async fn verify(&self, rec: &RuntimeRecord, spec: &InstanceSpec) -> Result<(), RuntimeError> {
        // Under the config lock, so no copy write lands between the reads.
        // (the adapter's `verify_with_instances` takes the same lock.)
        let _g = self.config_lock.lock().await;
        let id = &rec.instance_id;
        if *id != spec.instance_id {
            return Err(RuntimeError::Verify {
                fields: vec!["instance_id".into()],
            });
        }
        let t = self.template();
        let shape = t
            .copies
            .get(id.as_str())
            .cloned()
            .ok_or_else(|| RuntimeError::Verify {
                fields: vec!["not_created".into()],
            })?;
        // What `spec` asks for, built again: the template's shape must be
        // it (the right workspace, skills, payer's proxy and model).
        let token = shape
            .provider
            .get("apiKey")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let want = self.shape(
            spec,
            &self.checked_workspace(spec)?,
            self.carried(spec)?,
            &token,
            shape.peer,
        )?;
        if want.entry != shape.entry || want.provider != shape.provider {
            return Err(RuntimeError::Verify {
                fields: vec![format!("agents.entries.{id} is not what the spec asks for")],
            });
        }
        let (text, file) =
            super::read_config(&self.cfg.config_path).map_err(|e| template_err(&e))?;
        check_instances(&file, &t, self.cfg.slots.as_ref(), self.era(), false)
            .map_err(|e| template_err(&e))?;
        check_copy_on_disk(&text, id.as_str(), &shape, &self.cfg.state_dir)
            .map_err(|e| template_err(&e))?;
        // What the gateway runs.
        // Each gateway call bounded: they run under the config lock.
        let within = |what: &'static str| {
            move |r: Result<
                Result<Value, crate::runtime::AdapterError>,
                tokio::time::error::Elapsed,
            >| match r {
                Ok(v) => v.map_err(|e| adapter_err(what, &e)),
                Err(_) => Err(write_err("gateway_unreachable")),
            }
        };
        let limit = self.cfg.call_timeout;
        let live =
            within("live_config")(tokio::time::timeout(limit, self.control.live_config()).await)?;
        check_instances(&live, &t, self.cfg.slots.as_ref(), self.era(), true)
            .map_err(|e| template_err(&e))?;
        let status = within("skills_status")(
            tokio::time::timeout(limit, self.control.skills_status(id.as_str())).await,
        )?;
        let visible = super::model_visible_skills(&status)
            .map_err(|m| RuntimeError::Verify { fields: vec![m] })?;
        let names: Vec<&str> = shape.skills.iter().map(|s| s.name.as_str()).collect();
        let problems = super::skill_catalog_problems(
            &visible,
            &names,
            &crate::shared_skills::openclaw_skills_dir(Path::new(&shape.workspace)),
        );
        if !problems.is_empty() {
            return Err(RuntimeError::Verify {
                fields: vec![format!(
                    "{} (skills={})",
                    super::OPENCLAW_SKILLS_NOT_APPROVED,
                    problems.join(",")
                )],
            });
        }
        let catalog = within("tools_catalog")(
            tokio::time::timeout(limit, self.control.tools_catalog(id.as_str())).await,
        )?;
        let tools = super::catalog_tools(&catalog);
        let unreviewed = super::unreviewed_tools(&tools, &super::shared_config::deny_list());
        if tools.is_empty() || !unreviewed.is_empty() {
            return Err(RuntimeError::Verify {
                fields: vec![format!("tools.catalog: unreviewed {unreviewed:?}")],
            });
        }
        Ok(())
    }

    async fn add_token(
        &self,
        rec: &RuntimeRecord,
        token: &RuntimeToken,
    ) -> Result<(), RuntimeError> {
        let _g = self.config_lock.lock().await;
        let id = rec.instance_id.as_str();
        if !plain_token(token.expose()) {
            return Err(write_err("token_shape"));
        }
        // A copy its last sync failed serves no one until a sync (or a
        // create) succeeds for it.
        if super::lock(&self.sync_failed).contains(id) {
            return Err(write_err("copy_failed_sync"));
        }
        let mut t = self.template();
        let Some(c) = t.copies.get_mut(id) else {
            return Err(write_err("no_entry"));
        };
        c.peer = PeerExpect::Present;
        let patch =
            json!({ "channels": { "a2a": { "peers": { id: { "token": token.expose() } } } } });
        let before = read_config(&self.cfg.config_path)?;
        self.write_checked(&patch, &[format!("channels.a2a.peers.{id}")], &t, &before)
            .await?;
        if let Some(c) = super::lock(&self.template).copies.get_mut(id) {
            c.peer = PeerExpect::Present;
        }
        Ok(())
    }

    async fn remove_token(&self, rec: &RuntimeRecord) -> Result<(), RuntimeError> {
        let _g = self.config_lock.lock().await;
        // The copy may not spend from here on (§ 5.3: disabled at
        // `suspended`): first, so a failed peer removal still leaves the
        // proxy refusing the copy's model calls.
        self.proxies
            .set_enabled(&rec.instance_id, false)
            .map_err(write_err)?;
        let current = read_config(&self.cfg.config_path)?;
        self.drop_peer(&current, rec.instance_id.as_str()).await?;
        Ok(())
    }

    async fn abort_sessions(&self, rec: &RuntimeRecord) -> Result<(), RuntimeError> {
        // `Ok` means no session of the copy is alive: abort the running
        // ones until a fresh read shows none, or fail at the deadline.
        let id = rec.instance_id.as_str();
        let deadline = tokio::time::Instant::now() + self.cfg.purge_wait;
        loop {
            let keys = self
                .control
                .list_sessions(id)
                .await
                .map_err(|e| adapter_err("sessions_list", &e))?;
            let mut alive = false;
            for k in keys {
                let active = match self.control.chat_history(&k, SESSION_READ).await {
                    Ok(Some(h)) => super::session::session_active(&h) != Some(false),
                    Ok(None) => false,
                    // Not known to be stopped: counts as alive.
                    Err(_) => true,
                };
                if active {
                    alive = true;
                    let _ = self.control.abort_session(id, &k, None).await;
                }
            }
            if !alive {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(write_err("sessions_alive"));
            }
            tokio::time::sleep(self.cfg.stop_poll).await;
        }
    }

    async fn purge(&self, rec: &RuntimeRecord) -> Result<(), RuntimeError> {
        self.purge_copy(&rec.instance_id, false).await
    }

    async fn export(&self, rec: &RuntimeRecord, out: &Path) -> Result<u64, RuntimeError> {
        let id = &rec.instance_id;
        let ws = self.workspace(id);
        plain_dir(&ws)?;
        let ws_out = out.join("workspace");
        std::fs::create_dir(&ws_out).map_err(|e| io_err(&e))?;
        let mut n = copy_tree(&ws, &ws_out).map_err(|e| io_err(&e))?;
        let agent = self.agent_dir(id);
        let sessions = agent.join("sessions");
        if std::fs::symlink_metadata(&sessions).is_ok() {
            // Never through a link (a Windows directory link included).
            plain_dir(&agent)?;
            plain_dir(&sessions)?;
            let s_out = out.join("sessions");
            std::fs::create_dir(&s_out).map_err(|e| io_err(&e))?;
            n += copy_tree(&sessions, &s_out).map_err(|e| io_err(&e))?;
        }
        Ok(n)
    }

    async fn list_namespace(&self) -> Result<Vec<NamespaceEntry>, RuntimeError> {
        let config = read_config(&self.cfg.config_path)?;
        let mut ids = BTreeSet::new();
        let keys = |p: &str| -> Vec<String> {
            config
                .pointer(p)
                .and_then(Value::as_object)
                .map(|o| o.keys().cloned().collect())
                .unwrap_or_default()
        };
        for k in keys("/agents/entries")
            .into_iter()
            .chain(keys("/channels/a2a/peers"))
        {
            if let Ok(id) = k.parse::<InstanceId>() {
                ids.insert(id);
            }
        }
        for k in keys("/models/providers") {
            if let Some(hex) = k.strip_prefix(PROVIDER_PREFIX)
                && let Ok(id) = format!("{}{hex}", InstanceId::PREFIX).parse::<InstanceId>()
            {
                ids.insert(id);
            }
        }
        for b in config
            .get("bindings")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            for p in ["/agentId", "/match/peer/id"] {
                if let Some(Ok(id)) = b.pointer(p).and_then(Value::as_str).map(str::parse) {
                    ids.insert(id);
                }
            }
        }
        match std::fs::read_dir(self.cfg.state_dir.join("agents")) {
            Ok(rd) => {
                for e in rd.flatten() {
                    if let Some(Ok(id)) = e.file_name().to_str().map(str::parse::<InstanceId>) {
                        ids.insert(id);
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(&e)),
        }
        Ok(ids
            .into_iter()
            .map(|instance_id| NamespaceEntry { instance_id })
            .collect())
    }

    async fn remove_orphan(&self, id: &InstanceId) -> Result<(), RuntimeError> {
        self.purge_copy(id, true).await
    }

    async fn measure(&self, rec: &RuntimeRecord) -> Result<u64, RuntimeError> {
        // Q2: the workspace (skills included) and OpenClaw's per-agent
        // state.
        let id = &rec.instance_id;
        // The walk reads every file's size: off the async threads (links
        // are never followed).
        let (ws, state) = (self.workspace(id), self.agent_dir(id));
        let (ws, state) = tokio::task::spawn_blocking(move || {
            Ok::<_, std::io::Error>((dir_size(&ws)?, dir_size(&state)?))
        })
        .await
        .map_err(|_| io_err(&std::io::Error::other("join")))?
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::InvalidData {
                // The depth bound ([`MEASURE_MAX_DEPTH`]), the one error of
                // this kind the walk makes.
                write_err("tree_too_deep")
            } else {
                io_err(&e)
            }
        })?;
        Ok(ws.saturating_add(state))
    }

    /// The residuals ([`Self::sweep_shared_residuals`]), and a
    /// [`InstanceRuntime::retire_shared`] still pending first: its own last
    /// step sweeps the residuals, so they are swept once either way.
    async fn sweep_residuals(&self) -> Result<(), RuntimeError> {
        if self
            .retire_pending
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            let retired = self.retire_shared().await;
            if retired.is_ok() {
                return Ok(());
            }
            let rest = self.sweep_shared_residuals().await;
            return retired.and(rest);
        }
        self.sweep_shared_residuals().await
    }

    /// The shared agent's sessions and its `<state>/agents/<id>` directory,
    /// as the dead end's ([`Self::sweep_dead_end`]): its sessions are
    /// deleted through the gateway, then the directory is emptied but for
    /// its database files, which the gateway holds while the entry is
    /// configured ([`Self::clear_agent_dir_keep_databases`], #1770).
    /// OpenClaw keeps deleted transcripts as archives (removed with the
    /// directory) and the text in the agent's database (spike #1405 § 4):
    /// a deleted session's rows are gone, but their text can stay in the
    /// database's free space until SQLite reuses it.
    /// Its entry stays (unreachable: no peer, no binding). Its workspace
    /// stays: the connector writes it, and the agent may not write files
    /// (`group:fs` denied, memory and dreaming off). One that did not
    /// finish is pending, and every sweep runs it again
    /// ([`Self::sweep_residuals`]).
    async fn retire_shared(&self) -> Result<(), RuntimeError> {
        self.retire_pending
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let done = self.retire_shared_once().await;
        if done.is_ok() {
            self.retire_pending
                .store(false, std::sync::atomic::Ordering::SeqCst);
        }
        done
    }

    fn set_records(&self, known: Records) {
        *super::lock(&self.records) = Some(known);
    }
}

impl OpenClawInstances {
    /// One run of [`InstanceRuntime::retire_shared`].
    async fn retire_shared_once(&self) -> Result<(), RuntimeError> {
        let id = self.cfg.agent_id.clone();
        // Nothing left (every start after the first): no gateway call, so a
        // start never waits on one for nothing.
        if matches!(
            std::fs::symlink_metadata(self.cfg.state_dir.join("agents").join(&id)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound
        ) {
            return Ok(());
        }
        if self
            .control
            .list_sessions(&id)
            .await
            .map_or(true, |l| !l.is_empty())
        {
            self.mark_cache_dirty();
        }
        self.purge_sessions(&id).await?;
        self.clear_agent_dir_keep_databases(&id).await?;
        // OpenClaw's archive read cache may hold their text too: emptied now,
        // as after a purge.
        self.sweep_shared_residuals().await
    }
}

/// The on-disk part of a copy's check: its workspace is its own canonical
/// path overlapping no other entry's, holds none of dreaming's files
/// (#428), exactly its carried skills with their hashes and no `.agents`
/// (#427), the disclosure block (#424), and OpenClaw has no workshop skill
/// for it.
///
/// # Errors
///
/// [`TemplateError`] naming what differs.
pub fn check_copy_on_disk(
    text: &str,
    id: &str,
    shape: &CopyShape,
    state_dir: &Path,
) -> Result<(), TemplateError> {
    check_copy_on_disk_with(text, id, shape, state_dir, true)
}

/// [`check_copy_on_disk`], with the copy's skill files checked only when
/// `skills`. The adapter's whole-runtime file check leaves them out: a
/// copy's changed skill file is that copy's failure
/// ([`OpenClawInstances::check_skills`]), never the whole runtime's.
///
/// # Errors
///
/// [`TemplateError`] naming what differs.
pub fn check_copy_on_disk_with(
    text: &str,
    id: &str,
    shape: &CopyShape,
    state_dir: &Path,
    skills: bool,
) -> Result<(), TemplateError> {
    crate::lockdown::check_openclaw_workspace_on_disk(text, id, None)?;
    let ws = Path::new(&shape.workspace);
    if skills {
        // Only the sanitized summary: the strict message names what is on
        // the disk, and this error is logged and returned as `fields`.
        crate::shared_skills::openclaw_difference(ws, &shape.skills)
            .map_err(|d| TemplateError::Mismatch(d.safe_summary()))?;
    }
    super::shared_config::check_disclosure_block(ws)?;
    crate::shared_skills::check_openclaw_workshop(state_dir, id).map_err(TemplateError::Mismatch)
}

/// Delete the directory `<root>/<name>` of the connector's namespace: **the
/// one way** any caller here deletes a directory under `batonly-shared/`.
/// `root` must itself be a real directory, not a link (a link would lead the
/// delete into someone else's tree); the child must be a real directory, not
/// a link; and its canonical parent must be the canonical root. Anything
/// else is left alone (`Ok(false)`); a missing directory is `Ok(false)` too.
fn remove_dir_in_root(root: &Path, name: &str) -> std::io::Result<bool> {
    let real_dir = |p: &Path| {
        std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
    };
    if name.is_empty() || name.contains(['/', '\\']) || name == "." || name == ".." {
        return Ok(false);
    }
    let child = root.join(name);
    if !real_dir(root) || !real_dir(&child) {
        return Ok(false);
    }
    let (Ok(canonical_root), Ok(canonical_child)) =
        (std::fs::canonicalize(root), std::fs::canonicalize(&child))
    else {
        return Ok(false);
    };
    if canonical_child.parent() != Some(canonical_root.as_path()) {
        return Ok(false);
    }
    std::fs::remove_dir_all(&child)?;
    Ok(true)
}

/// Whether the connector's own records ever held copy `id` (a row in any
/// state, a purged copy's tombstone included). The only proof of ownership
/// for removing anything of a copy the manager does not have in hand.
pub type Records = Arc<dyn Fn(&InstanceId) -> bool + Send + Sync>;

/// What [`OpenClawInstances::leave_copies`] found and removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LeftCopies {
    /// Copies the config still held (a crash-left entry the store no longer
    /// records) that were purged.
    pub copies: usize,
    /// The dead end `rh-none` and what routed to it was taken out.
    pub dead_end: bool,
    /// Leftover copy workspaces under `batonly-shared/` that were removed.
    pub workspaces: usize,
    /// Providers named like a copy's that Batonly cannot claim (left alone).
    pub foreign_providers: usize,
    /// Copy IDs in the config or on disk that the connector's records never
    /// held (left alone, reported).
    pub unknown_copies: usize,
}

/// Whether `p` is exactly a provider the connector writes
/// ([`instance_provider`]): the payer's loopback proxy (`http://127.0.0.1:
/// <port>/v1`), one model, Chat Completions, keyed with a plain token. Read
/// back from `p` and rebuilt, so any other key or value makes it B's. A
/// name with the connector's prefix proves nothing (B12-01: B's own provider
/// may carry such a name).
fn provider_is_ours(p: &Value) -> bool {
    let port = p
        .get("baseUrl")
        .and_then(Value::as_str)
        .and_then(|u| u.strip_prefix("http://127.0.0.1:"))
        .and_then(|u| u.strip_suffix("/v1"))
        .and_then(|n| n.parse::<u16>().ok());
    let model = p.pointer("/models/0/id").and_then(Value::as_str);
    let token = p.get("apiKey").and_then(Value::as_str);
    match (port, model, token) {
        (Some(port), Some(model), Some(token))
            if port != 0 && crate::mode2::valid_model_id(model) && plain_token(token) =>
        {
            *p == instance_provider(
                &ProxyTarget {
                    port,
                    model: model.to_owned(),
                },
                token,
            )
        }
        _ => false,
    }
}

/// The providers in `config` named like a copy's (`batonly-proxy-…`) that
/// Batonly cannot claim: not what it writes ([`provider_is_ours`]), or for
/// an id its own records (`known`) never held. B's own, left alone by every
/// clean-up and reported by name (the doctor says so).
#[must_use]
pub fn foreign_copy_providers(config: &Value, known: &dyn Fn(&InstanceId) -> bool) -> Vec<String> {
    config
        .pointer("/models/providers")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter(|(k, v)| {
            k.strip_prefix(PROVIDER_PREFIX).is_some_and(|hex| {
                !provider_is_ours(v)
                    || format!("{}{hex}", InstanceId::PREFIX)
                        .parse::<InstanceId>()
                        .map_or(true, |id| !known(&id))
            })
        })
        .map(|(k, _)| k.clone())
        .collect()
}

/// The ids of every copy `config` names: first those an entry, peer or
/// binding names, then those only a provider named like a copy's names. An
/// id that is not shaped as the connector writes is B's: an error for the
/// first kind (reserved names are refused to B), skipped for a provider
/// ([`foreign_copy_providers`]).
fn copy_ids_in(config: &Value) -> Result<(Vec<InstanceId>, Vec<InstanceId>), RuntimeError> {
    let mut names: BTreeSet<String> = BTreeSet::new();
    let mut add = |k: &str| {
        if let Some(n) = instance_name(k).filter(|n| n != NONE_AGENT) {
            names.insert(n);
        }
    };
    for k in config
        .pointer("/agents/entries")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|o| o.keys())
        .chain(
            config
                .pointer("/channels/a2a/peers")
                .and_then(Value::as_object)
                .into_iter()
                .flat_map(|o| o.keys()),
        )
    {
        add(k);
    }
    for b in config
        .get("bindings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        for p in ["/agentId", "/match/peer/id"] {
            if let Some(k) = b.pointer(p).and_then(Value::as_str) {
                add(k);
            }
        }
    }
    let mut ids: Vec<InstanceId> = Vec::new();
    for n in names {
        ids.push(n.parse().map_err(|_| write_err("not_batonly_copy"))?);
    }
    let mut provider_only: Vec<InstanceId> = Vec::new();
    for k in config
        .pointer("/models/providers")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|o| o.keys())
    {
        if let Some(hex) = k.strip_prefix(PROVIDER_PREFIX)
            && let Ok(id) = format!("{}{hex}", InstanceId::PREFIX).parse::<InstanceId>()
            && !ids.contains(&id)
        {
            provider_only.push(id);
        }
    }
    Ok((ids, provider_only))
}

/// The merge patch (and replace paths) that takes the dead end out of
/// `current` and puts the Phase 1 shape back where it replaced it
/// ([`strip_instances`] reads the same way): `rh-none`'s entry, its
/// provider when no Mode 3 slot uses it, the channel-wide `a2a` bindings
/// back to the shared agent `agent_id`, the shared agent back in
/// `exposeAgents`. `None` when no part of the dead end is there.
///
/// # Errors
///
/// `not_batonly_copy` when `rh-none`'s entry is not shaped as the connector
/// wrote it (it is B's: never removed).
fn leave_patch(
    current: &Value,
    agent_id: &str,
    ns_root: &Path,
    slots_on: bool,
) -> Result<Option<(Value, Vec<String>)>, RuntimeError> {
    let mut patch = json!({});
    let mut replace = Vec::new();
    let mut any = false;
    if let Some(e) = current.pointer(&format!("/agents/entries/{NONE_AGENT}")) {
        // Exactly what the connector writes for the dead end, not a shape.
        let none_ws = ns_root.join(NONE_AGENT);
        if !looks_like_batonly_copy(NONE_AGENT, e, ns_root)
            || none_ws.to_str().is_none_or(|w| *e != none_entry(w))
        {
            return Err(write_err("not_batonly_copy"));
        }
        patch["agents"]["entries"][NONE_AGENT] = Value::Null;
        any = true;
    }
    if !slots_on
        && current.pointer(&format!("/models/providers/{IDLE_PROVIDER}")) == Some(&idle_provider())
    {
        patch["models"]["providers"][IDLE_PROVIDER] = Value::Null;
        any = true;
    }
    let none_bindings = a2a_bindings(NONE_AGENT);
    if let Some(b) = current.get("bindings").and_then(Value::as_array)
        && b.iter().any(|x| none_bindings.contains(x))
    {
        let mut kept: Vec<Value> = b
            .iter()
            .filter(|x| !none_bindings.contains(x))
            .cloned()
            .collect();
        kept.splice(0..0, a2a_bindings(agent_id));
        patch["bindings"] = Value::Array(kept);
        any = true;
    }
    if let Some(x) = current
        .pointer("/channels/a2a/exposeAgents")
        .and_then(Value::as_array)
        && x.iter().any(|v| v.as_str() == Some(NONE_AGENT))
    {
        let swapped: Vec<Value> = x
            .iter()
            .map(|v| {
                if v.as_str() == Some(NONE_AGENT) {
                    json!(agent_id)
                } else {
                    v.clone()
                }
            })
            .collect();
        patch["channels"]["a2a"]["exposeAgents"] = Value::Array(swapped);
        replace.push("channels.a2a.exposeAgents".to_owned());
        any = true;
    }
    Ok(any.then_some((patch, replace)))
}

/// Whether `config` still has the dead end or anything routed to it.
fn dead_end_left(config: &Value) -> bool {
    config
        .pointer(&format!("/agents/entries/{NONE_AGENT}"))
        .is_some()
        || count_str(config, NONE_AGENT) > 0
}

impl OpenClawInstances {
    /// **The way back from `per_requester` to a shared agent** (12c 6a2 B5i,
    /// B2-03): what copies left in B's `openclaw.json`, taken out, so the
    /// shared adapter can start on it. While copies are served the config
    /// holds the dead end `rh-none` (its entry, its provider, both
    /// channel-wide `a2a` bindings routed to it, `exposeAgents`), which the
    /// shared agent's own checks refuse as a reserved name, so without this
    /// a connector cannot go back without hand edits.
    ///
    /// **Call it only when no copy is served or kept**: the daemon calls it
    /// at a start whose config has no `per_requester` agent and whose store
    /// holds no unpurged copy (the start refuses with
    /// `per_requester_copies_remain` otherwise). Never while the agent is
    /// `per_requester`, or the shared entry (which the dead end keeps
    /// unreachable, D26) would be reachable. In order: a copy the config
    /// still names but the store does not record is purged as the sweep
    /// purges an orphan (and one shaped otherwise is B's and stops this);
    /// `rh-none`'s sessions and the archive read cache are swept; then one
    /// patch takes the dead end out and puts the Phase 1 bindings and
    /// `exposeAgents` back, read back to check; then `rh-none`'s directory
    /// and workspace go. A sweep residual is logged, not an error (nothing
    /// is served over it, and there is no later sweep).
    ///
    /// # Errors
    ///
    /// The config can't be read or patched, or holds a reserved name that is
    /// B's (`not_batonly_copy`); the shared agent must not start then.
    pub async fn leave_copies(&self) -> Result<LeftCopies, RuntimeError> {
        // At each start in shared mode, before the gateway is asked
        // anything: the dead end's kept files go if nothing holds them
        // (C101); else at the next start.
        self.remove_kept_files().await;
        let mut out = LeftCopies::default();
        let (ids, provider_only) = {
            let _g = self.config_lock.lock().await;
            copy_ids_in(&read_config(&self.cfg.config_path)?)?
        };
        for id in ids {
            if !self.knows(&id) {
                out.unknown_copies += 1;
                batonly_core::elog!(
                    "batonly-connector: warning: {id} in OpenClaw's config is named like a Batonly copy but the connector never recorded it; it is left alone (rename it: Batonly reserves rh-req-*)"
                );
                continue;
            }
            self.purge_copy(&id, true).await?;
            out.copies += 1;
        }
        // A provider with a copy's name and nothing else of a copy: removed
        // only for an id the records held and when it is what the connector
        // writes; anything else is B's and is left alone.
        for id in provider_only {
            let ours = self.knows(&id) && {
                let _g = self.config_lock.lock().await;
                self.orphan_is_ours(&read_config(&self.cfg.config_path)?, &id)
            };
            if ours {
                self.purge_copy(&id, true).await?;
                out.copies += 1;
            } else {
                out.foreign_providers += 1;
                batonly_core::elog!(
                    "batonly-connector: warning: the provider {} in OpenClaw's config is named like a Batonly copy's but Batonly cannot claim it; it is left alone (rename it: Batonly reserves batonly-proxy-*)",
                    provider_name(&id)
                );
            }
        }
        // A copy the config names that the records never held may still be
        // reachable through the dead end's neighbours: nothing of the dead
        // end is touched while one is there (the shared start refuses with
        // the reserved name and B decides).
        if out.unknown_copies > 0 {
            out.workspaces = self.remove_copy_workspaces(&mut out.unknown_copies);
            return Ok(out);
        }
        let slots_on = self.cfg.slots.is_some();
        let ns_root = self.namespace_root();
        let planned = {
            let _g = self.config_lock.lock().await;
            let current = read_config(&self.cfg.config_path)?;
            leave_patch(&current, &self.cfg.agent_id, &ns_root, slots_on)?
        };
        let Some(_) = planned else {
            out.workspaces = self.remove_copy_workspaces(&mut out.unknown_copies);
            return Ok(out);
        };
        // While the entry exists, `rh-none`'s sessions can be listed.
        if let Err(e) = self.sweep_shared_residuals().await {
            batonly_core::elog!(
                "batonly-connector: warning: leaving per-requester copies: {e}; text of a requester may remain under OpenClaw's state until it is deleted by hand"
            );
        }
        {
            let _g = self.config_lock.lock().await;
            // Read again under the lock: what is patched is what is there.
            let current = read_config(&self.cfg.config_path)?;
            if let Some((patch, replace)) =
                leave_patch(&current, &self.cfg.agent_id, &ns_root, slots_on)?
            {
                self.patch(&patch, &replace).await?;
                let after = read_config(&self.cfg.config_path)?;
                if dead_end_left(&after) {
                    return Err(RuntimeError::Verify {
                        fields: vec![format!("{NONE_AGENT} still in the config")],
                    });
                }
            }
        }
        // The gateway may still hold `rh-none`'s database (the sweep above
        // listed its sessions): its files stay (#1770).
        self.clear_agent_dir_keep_databases(NONE_AGENT).await?;
        // `rh-none`'s own empty workspace (best effort: an empty directory
        // of the connector's, never followed through a link).
        if let Err(e) = remove_dir_in_root(&ns_root, NONE_AGENT) {
            batonly_core::elog!(
                "batonly-connector: warning: the dead end's empty workspace could not be removed ({e})"
            );
        }
        out.dead_end = true;
        out.workspaces = self.remove_copy_workspaces(&mut out.unknown_copies);
        Ok(out)
    }

    /// Remove the workspaces of copies that no longer exist: a directory
    /// under `batonly-shared/` that is named as a copy
    /// (`rh-req-<12 hex>`), is a real directory (never a link), **and**
    /// holds the connector's own disclosure block in its `AGENTS.md`, as
    /// this connector or an earlier one wrote it (what the connector writes
    /// into every copy workspace, and nobody else).
    /// Anything else there (the shared agent's workspace, a directory B made
    /// with a lookalike name) stays. Called only when no copy is served or
    /// kept ([`Self::leave_copies`]). Best effort: a directory that cannot
    /// be removed is logged and left.
    fn remove_copy_workspaces(&self, unknown: &mut usize) -> usize {
        let root = self.namespace_root();
        // The root itself must be the connector's own real directory
        // ([`remove_dir_in_root`] checks it again at every delete).
        if !std::fs::symlink_metadata(&root)
            .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
        {
            if std::fs::symlink_metadata(&root).is_ok() {
                batonly_core::elog!(
                    "batonly-connector: warning: the shared workspace folder is a link or not a directory; no leftover copy workspace was removed"
                );
            }
            return 0;
        }
        let Ok(rd) = std::fs::read_dir(&root) else {
            return 0;
        };
        let mut removed = 0;
        for e in rd.flatten() {
            let path = e.path();
            let Some(name) = e.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Ok(id) = name.parse::<InstanceId>() else {
                continue;
            };
            if !std::fs::symlink_metadata(&path)
                .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
                || !super::shared_config::holds_connector_block(&path)
            {
                continue;
            }
            // Named and marked like a copy's, but only a copy the
            // connector's records held is the connector's to delete.
            if !self.knows(&id) {
                *unknown += 1;
                batonly_core::elog!(
                    "batonly-connector: warning: {id} under the shared workspace folder is named like a Batonly copy's but the connector never recorded it; it is left alone"
                );
                continue;
            }
            match remove_dir_in_root(&root, &name) {
                Ok(true) => removed += 1,
                Ok(false) => {}
                Err(err) => batonly_core::elog!(
                    "batonly-connector: warning: a leftover copy workspace could not be removed ({err}); delete it by hand"
                ),
            }
        }
        removed
    }
}

/// [`CopyProxies`] of a connector that serves no copy: no payer, no profile
/// (what [`OpenClawInstances::leave_copies`] runs over).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoProxies;

#[async_trait]
impl CopyProxies for NoProxies {
    fn target(&self, _payer: Payer) -> Option<ProxyTarget> {
        None
    }
    fn add(
        &self,
        _id: &InstanceId,
        _payer: Payer,
        _token: &batonly_proxy::Secret,
        _probe: &batonly_proxy::Secret,
    ) -> Result<(), String> {
        Err("no_proxy".into())
    }
    fn set_enabled(&self, _id: &InstanceId, _enabled: bool) -> Result<(), String> {
        Ok(())
    }
    async fn remove(&self, _id: &InstanceId) -> Result<(), String> {
        Ok(())
    }
}

pub mod kept_files;

#[cfg(test)]
mod tests;
