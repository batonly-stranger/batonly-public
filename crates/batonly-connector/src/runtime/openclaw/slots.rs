//! OpenClaw's Mode 3 slots ([mode3.md § 7.2] "OpenClaw slots", § 7.4, § 7.6).
//!
//! The connector submits over OpenClaw's A2A channel, and any change to
//! `channels.a2a` restarts the channel, which makes OpenClaw forget every
//! running task. So Mode 3 runs in a fixed pool of slot agents, `rh-slot-0`
//! … `rh-slot-<n−1>`, set up once with the Phase 1 template and never
//! touched in `channels.a2a` again:
//!
//! - **Routing.** OpenClaw 2026.11.3's A2A channel has no per-request agent:
//!   it routes by `bindings` (`resolveAgentRoute`, peer `<peer>:<contextId>`
//!   with parent peer `<peer>`), and `exposeAgents` only filters the public
//!   Agent Card. So each slot has its own A2A peer, named like the slot, with
//!   a token only the connector holds, and one binding that matches that
//!   peer (`match.peer`, which OpenClaw tries before the channel-wide
//!   binding that routes Batonly's requesters to the shared agent). The
//!   slots are also listed in `exposeAgents`, as the spec asks, so the
//!   public Agent Card lists the slot names (accepted: they say nothing
//!   about an attempt). The card lists them in `agents.entries` order.
//! - **Two shapes only.** A slot's `agents.entries` entry is either
//!   [`idle_entry`] (everything denied, `skills: []`, its SSH target an
//!   attempt that never runs) or [`assigned_entry`] for the attempt it runs:
//!   the approved template's copy as `workspace`, `skills` listing exactly
//!   the approved template's skill names (sorted, distinct, `[]` when none;
//!   #588), `sandbox` `{mode: all, backend: ssh, scope: session,
//!   workspaceAccess: none, ssh: {target batonly@rh-<attempt>,
//!   workspaceRoot /home/batonly/work/oc, command <the wrapper>,
//!   strictHostKeyChecking: true, updateHostKeys: false}}` (no key
//!   material), the § 7.4 allowlist with the deny list (both for the agent
//!   and for its sandbox, `tools.sandbox.tools`), `elevated` off, and the
//!   Mode 2 proxy as its model, through the slot's own provider (below).
//!   [`check_slots`] refuses anything else, and anything elsewhere in the
//!   config that names a slot.
//! - **A model token per attempt** (§ 7.2 step 4, #454 item 4). An assigned
//!   slot's model is `batonly-mode3-<k>/<model>`, and its provider
//!   `models.providers.batonly-mode3-<k>` ([`slot_provider`]) is the Mode 2
//!   proxy keyed with a token minted for the attempt alone
//!   ([`crate::mode3::hermes_home::AttemptProxy`]). The provider is written
//!   in the same `config patch` as the assigned entry and removed in the
//!   one that writes the slot idle (`models` is a hot reload in OpenClaw
//!   2026.11.3: it does not restart the A2A channel). The long-lived
//!   Mode 2 profile token never reaches a slot. [`check_slots`] refuses a
//!   slot provider that is not the pool's current one, anything else that
//!   names one, and the attempt's token anywhere else in the file.
//! - **No memory dreaming** (#428). OpenClaw's dreaming has no per-agent
//!   switch and runs over every agent's workspace, slots included; the
//!   Phase 1 template turns it off for the gateway
//!   ([`crate::lockdown::openclaw_plugins_template`]), which the file and
//!   live checks require with the slots in place, and the pool removes its
//!   files from the idle workspaces at start. An attempt's workspace is a
//!   fresh copy of the approved template (it must not exist yet) and is
//!   deleted when the slot is freed, so nothing carries over.
//! - **Assign** ([`OpenClawAdapter::assign_slot`]): one `config patch` of
//!   only `agents.entries.rh-slot-<k>` (the CLI applies it with the hash of
//!   the config it read), then the read-back (`config.get`), `openclaw
//!   sandbox explain --agent rh-slot-<k>` and `tools.catalog`.
//! - **Free** ([`OpenClawAdapter::release_slot`]): the slot is written
//!   [`idle_entry`] **first** (a late, resumed or queued run then sees no
//!   attempt sandbox, proxy model or workspace), then every session of the
//!   slot agent is stopped (`sessions.abort`) and **deleted**
//!   (`sessions.delete`, which drains queued work), every key `sessions.list`
//!   shows for the agent, not only the attempt's, until a fresh list is
//!   empty. "No active run" is not enough: OpenClaw's restart recovery
//!   resumes interrupted sessions from its store, and a resumed run reads
//!   the slot's config again. A turn is submitted only through
//!   [`OpenClawAdapter::submit_credentials`], which records it and allows
//!   one in flight per slot, and a slot whose turn's dispatch hasn't
//!   resolved ([`OpenClawAdapter::turn_resolved`]) is not freed: the
//!   detached A2A dispatch could still create its session. For the same
//!   reason a slot is freed only on a purge that began with the dispatch
//!   resolved (what an earlier one read may be older than that session).
//!   A missing session after a submit ends only once a new gateway process
//!   was seen since. No slot is freed within [`RECOVERY_WINDOW`] of the
//!   connector starting or seeing the gateway (re)start. Otherwise the slot
//!   is **quarantined** and freed by a later
//!   [`OpenClawAdapter::recheck_quarantined`] (one at a time, re-checked
//!   under the config lock). A free slot is purged again before reuse.
//! - **Idle model**: an idle slot names [`IDLE_MODEL`], whose connector-owned
//!   provider can't connect, so a stray run in it never falls back to B's
//!   default model and key.
//! - **Slot binding**: each slot in use has a
//!   [`crate::mode3::registry::SlotRecord`], which the wrapper checks
//!   ([`crate::mode3::registry::AttemptLookup::check_openclaw_slot`]).
//! - **Fresh session keys**: every attempt gets a new `contextId`, never
//!   reused ([`SlotLease::context_id`]).
//!
//! **Wiring.** The pool is off unless
//! [`super::OpenClawConfig::mode3_slots`] is set (the daemon sets it, `n` =
//! `[mode3] max_concurrent`, only when an agent is set up for Mode 3). The
//! attempt host ([`crate::mode3::host`]) assigns and releases slots, and a
//! turn is sent to a slot by [`super::slot_turns::SlotTurns`].
//!
//! [mode3.md § 7.2]: ../../../../../docs/protocol/mode3.md

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::shared_config::{TemplateError, differing_fields};
use super::{OpenClawAdapter, lock, new_token, session_key};
use crate::lockdown::{
    HeartbeatEra, OPENCLAW_OWNER_ONLY_DENY, OPENCLAW_PEER_ALLOWED_TOOLS, OPENCLAW_REVIEWED_DENY,
    openclaw_agent_id, openclaw_heartbeat_problem,
};
use crate::mode3::AttemptName;
use crate::mode3::registry::{
    FileRegistry, MAX_SLOTS, SLOT_PREFIX, SlotRecord, SlotRecordState, slot_index,
};
use crate::runtime::AdapterError;

/// The pool size until the `[mode3] max_concurrent` setting exists (§ 7.7).
pub const DEFAULT_SLOTS: usize = 2;
/// The tools an assigned slot has (§ 7.4), all run in A's sandbox.
pub const SLOT_TOOLS: &[&str] = &[
    "exec",
    "process",
    "read",
    "write",
    "edit",
    "apply_patch",
    "ls",
];
/// The sandbox's OpenClaw root: OpenClaw's layout under it is
/// `<root>/<runtimeId>/workspace` (§ 7.2).
pub const REMOTE_WORKSPACE_ROOT: &str = "/home/batonly/work/oc";
/// The attempt an idle slot's SSH target names: `batonly@rh-idle`. The
/// pool never assigns it, so the wrapper never serves it.
pub const IDLE_ATTEMPT: &str = "idle";
/// Idle slots' empty workspaces: `<data>/mode3-slots/<slot>/`.
pub const IDLE_DIR: &str = "mode3-slots";
/// Attempt directories, `<data>/mode3/<task>/` (as
/// `crate::mode3::openclaw_workspace::ATTEMPTS_DIR`).
const ATTEMPTS_DIR: &str = "mode3";
/// An attempt's OpenClaw workspace in its directory (as
/// `crate::mode3::openclaw_workspace::WORKSPACE_DIR`).
const WORKSPACE_DIR: &str = "openclaw";

/// Slot `k`'s agent ID (and its A2A peer's name).
#[must_use]
pub fn slot_id(k: usize) -> String {
    format!("{SLOT_PREFIX}{k}")
}

/// The deny list of an assigned slot, in order (§ 7.4): the core groups
/// other than `group:runtime` and `group:fs`, plugins and MCP
/// (`group:plugins`, the `bundle-mcp` plugin), the Phase 1 owner-only list,
/// the spec's names (`image` also denies `view_image` in OpenClaw's policy
/// expansion), every other tool Batonly reviewed in OpenClaw's catalog
/// (`OPENCLAW_REVIEWED_DENY`), and the catalog controls. Hooks are not
/// tools: the Phase 1 lockdown refuses a config with `hooks` at all.
#[must_use]
pub fn slot_deny_list() -> Vec<&'static str> {
    let mut d: Vec<&'static str> = vec![
        "group:web",
        "group:memory",
        "group:sessions",
        "group:ui",
        "group:messaging",
        "group:automation",
        "group:nodes",
        "group:agents",
        "group:media",
        "group:plugins",
        "bundle-mcp",
    ];
    let named = [
        "web_fetch",
        "web_search",
        "browser",
        "image",
        "pdf",
        "message",
        "cron",
        "sessions_spawn",
        "subagents",
        "plugins",
    ];
    for t in OPENCLAW_OWNER_ONLY_DENY
        .iter()
        .chain(named.iter())
        .chain(OPENCLAW_REVIEWED_DENY.iter())
        .chain(OPENCLAW_PEER_ALLOWED_TOOLS.iter())
    {
        if !SLOT_TOOLS.contains(t) && !d.contains(t) {
            d.push(t);
        }
    }
    d
}

/// An idle slot's deny list: everything (`*`), and every name besides.
#[must_use]
pub fn idle_deny_list() -> Vec<&'static str> {
    let mut d = vec!["*"];
    d.extend_from_slice(SLOT_TOOLS);
    d.extend(slot_deny_list());
    d
}

/// The `sandbox` block for SSH target `batonly@<host>`.
fn sandbox(host: &str, wrapper: &str) -> Value {
    json!({
        "mode": "all",
        "backend": "ssh",
        "scope": "session",
        "workspaceAccess": "none",
        "ssh": {
            "target": format!("{}@{host}", crate::mode3::SSH_USER),
            "workspaceRoot": REMOTE_WORKSPACE_ROOT,
            "command": wrapper,
            "strictHostKeyChecking": true,
            "updateHostKeys": false,
        },
    })
}

/// The model an idle slot names: a provider no config has (the connector
/// owns the `batonly-*` provider names), so a run in an idle slot (a
/// resumed or quarantined session) fails before any model call, instead of
/// falling back to B's `agents.defaults.model` and B's own key.
pub const IDLE_MODEL: &str = "batonly-none/none";
/// [`IDLE_MODEL`]'s provider, which the template writes with the pool:
/// OpenClaw's `config patch` refuses a model reference it can't resolve
/// (2026.11.3: "Unknown model"), so the provider exists, but it can never
/// connect (port 0).
pub const IDLE_PROVIDER: &str = "batonly-none";

/// `models.providers.batonly-none`.
#[must_use]
pub fn idle_provider() -> Value {
    json!({
        "baseUrl": "http://127.0.0.1:0/v1",
        "apiKey": IDLE_PROVIDER,
        "api": "openai-completions",
        "models": [{ "id": "none", "name": "none" }],
    })
}

/// The prefix of a slot's own model provider: `batonly-mode3-<k>` for
/// `rh-slot-<k>` (the connector owns the `batonly-*` provider names).
pub const SLOT_PROVIDER_PREFIX: &str = "batonly-mode3-";

/// Slot `slot`'s provider name, `batonly-mode3-<k>`; `None` when `slot` is
/// not a slot name.
#[must_use]
pub fn slot_provider_name(slot: &str) -> Option<String> {
    slot_index(slot).map(|k| format!("{SLOT_PROVIDER_PREFIX}{k}"))
}

/// Slot `slot`'s model reference for `model`: `batonly-mode3-<k>/<model>`.
#[must_use]
pub fn slot_model_ref(slot: &str, model: &str) -> Option<String> {
    slot_provider_name(slot).map(|p| format!("{p}/{model}"))
}

/// An assigned slot's provider: the Mode 2 proxy at `base_url`, keyed with
/// the attempt's own `token`, serving exactly `model` over Chat Completions
/// (the shape of [`super::shared_config::proxy_provider`]).
#[must_use]
pub fn slot_provider(base_url: &str, model: &str, token: &str) -> Value {
    json!({
        "baseUrl": base_url,
        "apiKey": token,
        "api": "openai-completions",
        "models": [{ "id": model, "name": model }],
    })
}

/// Whether `s` names a slot provider: `batonly-mode3-…` itself or a model
/// reference of one. Case and surrounding space are ignored (OpenClaw may
/// normalise both).
fn names_slot_provider(s: &str) -> bool {
    s.trim()
        .to_ascii_lowercase()
        .starts_with(SLOT_PROVIDER_PREFIX)
}

/// What an attempt's model token may be: `[A-Za-z0-9_-]`, 1 to 512
/// characters (so no `$`: the config has no substitution).
fn token_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 512
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// An idle slot's entry: its own empty workspace, the unresolvable
/// [`IDLE_MODEL`] with no fallbacks, every tool denied (for the agent and
/// its sandbox), elevated off, and a sandbox whose SSH target is `rh-idle`,
/// which the wrapper never serves. A session that outlives its attempt (a
/// quarantined slot) is cut off: it reaches no model, no tool and no
/// sandbox, and nothing on B.
#[must_use]
pub fn idle_entry(workspace: &str, wrapper: &str) -> Value {
    let deny = idle_deny_list();
    json!({
        "workspace": workspace,
        "skills": [],
        "model": { "primary": IDLE_MODEL, "fallbacks": [] },
        // No memory index of the slot's sessions (#428).
        "memory": crate::lockdown::openclaw_entry_memory_template(),
        "sandbox": sandbox(&format!("rh-{IDLE_ATTEMPT}"), wrapper),
        "tools": {
            "deny": deny,
            "elevated": { "enabled": false },
            "sandbox": { "tools": { "deny": deny } },
        },
    })
}

/// What an assigned slot's entry is made of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assigned {
    /// The attempt (`rh-<attempt>`).
    pub attempt: AttemptName,
    /// The attempt's workspace (`<data>/mode3/<task>/openclaw`, canonical).
    pub workspace: String,
    /// The wrapper (`sandbox.ssh.command`).
    pub wrapper: String,
    /// The slot's own model reference, `batonly-mode3-<k>/<model>`
    /// ([`slot_model_ref`]): the Mode 2 proxy through the slot's provider,
    /// which holds the attempt's own token ([`slot_provider`]), never the
    /// long-lived Mode 2 profile token.
    pub model_ref: String,
    /// The approved template's skill names (sorted, distinct), `[]` when
    /// the template has no skills (#588).
    pub skills: Vec<String>,
}

/// An assigned slot's entry (§ 7.2 step 4, § 7.4).
#[must_use]
pub fn assigned_entry(a: &Assigned) -> Value {
    let deny = slot_deny_list();
    json!({
        "workspace": a.workspace,
        "skills": a.skills,
        "model": { "primary": a.model_ref, "fallbacks": [] },
        // No memory index of the slot's sessions (#428).
        "memory": crate::lockdown::openclaw_entry_memory_template(),
        "sandbox": sandbox(&a.attempt.host(), &a.wrapper),
        "tools": {
            "allow": SLOT_TOOLS,
            "deny": deny,
            "elevated": { "enabled": false },
            "sandbox": { "tools": { "allow": SLOT_TOOLS, "deny": deny } },
        },
    })
}

/// The binding that routes slot `slot`'s A2A peer (and only it) to it.
#[must_use]
pub fn slot_binding(slot: &str) -> Value {
    json!({
        "agentId": slot,
        "match": {
            "channel": "a2a",
            "accountId": "*",
            "peer": { "kind": "direct", "id": slot },
        },
    })
}

/// Which of the two shapes a slot's entry has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotShape {
    /// [`idle_entry`].
    Idle,
    /// [`assigned_entry`] for this attempt and task.
    Assigned {
        /// The attempt.
        attempt: AttemptName,
        /// The task (its attempt directory).
        task: String,
    },
}

/// The settings a slot's shape depends on.
#[derive(Debug, Clone)]
pub struct ShapeRules {
    /// The data directory, canonical.
    pub data_dir: PathBuf,
    /// The wrapper.
    pub wrapper: String,
    /// The Mode 2 proxy's model, if Mode 2 runs.
    pub model: Option<String>,
    /// The Mode 2 proxy's base URL (`http://127.0.0.1:<port>/v1`), if
    /// Mode 2 runs.
    pub proxy_url: Option<String>,
}

impl ShapeRules {
    /// Slot `slot`'s idle workspace, `<data>/mode3-slots/<slot>`.
    #[must_use]
    pub fn idle_workspace(&self, slot: &str) -> PathBuf {
        self.data_dir.join(IDLE_DIR).join(slot)
    }

    /// Slot `slot`'s idle entry.
    #[must_use]
    pub fn idle(&self, slot: &str) -> Value {
        idle_entry(&self.idle_workspace(slot).to_string_lossy(), &self.wrapper)
    }

    /// Slot `slot`'s provider for an attempt's `token`: `None` without
    /// Mode 2, for a name that is no slot, or for a token that is not a
    /// plain one.
    #[must_use]
    pub fn provider(&self, slot: &str, token: &str) -> Option<Value> {
        slot_provider_name(slot)?;
        if !token_ok(token) {
            return None;
        }
        Some(slot_provider(
            self.proxy_url.as_deref()?,
            self.model.as_deref()?,
            token,
        ))
    }

    /// Whether `provider` is exactly a provider this pool would write for
    /// `slot` (the proxy, the model, a plain token).
    #[must_use]
    pub fn is_slot_provider(&self, slot: &str, provider: &Value) -> bool {
        provider
            .get("apiKey")
            .and_then(Value::as_str)
            .and_then(|t| self.provider(slot, t))
            .is_some_and(|want| want == *provider)
    }

    /// Which shape `entry` has as slot `slot`'s entry: exactly the idle one,
    /// or exactly an assigned one (an attempt workspace
    /// `<data>/mode3/<task>/openclaw`, an SSH target `batonly@rh-<attempt>`,
    /// a `skills` list of distinct valid skill-name strings, and everything
    /// else as [`assigned_entry`] writes it).
    ///
    /// # Errors
    ///
    /// Neither, naming the fields that differ from the nearer shape (never
    /// their values).
    pub fn shape(&self, slot: &str, entry: Option<&Value>) -> Result<SlotShape, String> {
        let idle = self.idle(slot);
        if entry == Some(&idle) {
            return Ok(SlotShape::Idle);
        }
        let assigned = (|| {
            let e = entry?;
            let host = e
                .pointer("/sandbox/ssh/target")?
                .as_str()?
                .strip_prefix(&format!("{}@", crate::mode3::SSH_USER))?;
            let attempt = AttemptName::from_host(host).ok()?;
            if attempt.as_str() == IDLE_ATTEMPT {
                return None;
            }
            let ws = e.get("workspace")?.as_str()?;
            let task = Path::new(ws)
                .strip_prefix(self.data_dir.join(ATTEMPTS_DIR))
                .ok()?
                .to_str()?
                .strip_suffix(&format!("/{WORKSPACE_DIR}"))?
                .to_owned();
            AttemptName::new(&task).ok()?;
            // Extract and validate the skills list (#588): an array of
            // distinct, valid skill-name strings, or absent (None → refuse).
            let skills_val = e.get("skills")?;
            let skills_arr = skills_val.as_array()?;
            let mut skills = Vec::new();
            let mut seen = BTreeSet::new();
            for v in skills_arr {
                let name = v.as_str()?;
                if !crate::shared_skills::valid_name(name) || !seen.insert(name.to_owned()) {
                    return None;
                }
                skills.push(name.to_owned());
            }
            // The list must be sorted.
            if !skills.windows(2).all(|w| w[0] < w[1]) {
                return None;
            }
            let want = assigned_entry(&Assigned {
                attempt: attempt.clone(),
                workspace: ws.to_owned(),
                wrapper: self.wrapper.clone(),
                model_ref: slot_model_ref(slot, self.model.as_deref()?)?,
                skills,
            });
            (e == &want).then_some(SlotShape::Assigned { attempt, task })
        })();
        assigned.ok_or_else(|| {
            // Name the fields against the idle shape; an entry with a model
            // was meant to be an assigned one.
            let why = if entry
                .and_then(|e| e.pointer("/model/primary"))
                .is_some_and(|m| m.as_str() != Some(IDLE_MODEL))
            {
                "not exactly an assigned slot's entry".to_owned()
            } else {
                differing_fields(&idle, entry)
            };
            format!("agents.entries.{slot} is neither the idle nor an assigned slot shape ({why})")
        })
    }
}

/// Whether `entry` under slot name `k` looks like one the connector wrote
/// (an SSH target `batonly@rh-…`, and an idle or attempt workspace), so
/// that, with no pool to check it against, it may be removed: anything else
/// in the slot namespace is B's own agent, which is refused, never deleted.
#[must_use]
pub fn looks_like_batonly_slot(k: &str, entry: &Value) -> bool {
    let target = entry
        .pointer("/sandbox/ssh/target")
        .and_then(Value::as_str)
        .is_some_and(|t| t.starts_with(&format!("{}@rh-", crate::mode3::SSH_USER)));
    let ws = entry
        .get("workspace")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let ours = ws.ends_with(&format!("/{IDLE_DIR}/{k}"))
        || (ws.ends_with(&format!("/{WORKSPACE_DIR}"))
            && ws.contains(&format!("/{ATTEMPTS_DIR}/")));
    target && ours
}

/// What the slot part of the template is now: for each slot, the entries
/// the config may hold (the first is the one a template write writes), and
/// the slots' A2A peers (name → token).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotTemplate {
    /// Slot → acceptable entries, in slot order.
    pub entries: Vec<(String, Vec<Value>)>,
    /// Slot peer → token.
    pub peers: BTreeMap<String, String>,
    /// Slot provider name (`batonly-mode3-<k>`) → the values
    /// `models.providers.<name>` may hold, `None` for "absent"; the first
    /// is what a template write leaves. A slot the list does not name has
    /// no provider.
    pub providers: Vec<(String, Vec<Option<Value>>)>,
}

impl SlotTemplate {
    /// The slot IDs, in order.
    pub fn ids(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|(s, _)| s.as_str())
    }

    /// Whether `name` is one of these slots.
    #[must_use]
    pub fn has(&self, name: &str) -> bool {
        self.ids().any(|s| s == name)
    }

    /// The values `models.providers.<name>` may hold for the pool's slot
    /// provider `name` (`None` for "absent"), or `None` when `name` is not
    /// the provider of one of these slots. A slot without an entry in
    /// [`Self::providers`] may only have none.
    #[must_use]
    pub fn provider_accept(&self, name: &str) -> Option<Vec<Option<Value>>> {
        if !self
            .ids()
            .any(|s| slot_provider_name(s).as_deref() == Some(name))
        {
            return None;
        }
        Some(
            self.providers
                .iter()
                .find(|(n, _)| n == name)
                .map_or_else(|| vec![None], |(_, a)| a.clone()),
        )
    }

    /// The pool's slot provider names, in slot order.
    pub fn provider_names(&self) -> impl Iterator<Item = String> + '_ {
        self.ids().filter_map(slot_provider_name)
    }
}

/// `channels.a2a.exposeAgents` with the slots: the shared agent, then each
/// slot.
#[must_use]
pub fn exposed(agent_id: &str, t: &SlotTemplate) -> Value {
    let mut v = vec![json!(agent_id)];
    v.extend(t.ids().map(|s| json!(s)));
    Value::Array(v)
}

/// `config` without the slot parts [`check_slots`] checked: the pool's
/// entries, their providers, their bindings, their peers and their place in
/// `exposeAgents`.
/// What is left is checked as Phase 1 checks it, so anything else naming a
/// slot is still refused there.
#[must_use]
pub fn strip_slots(config: &Value, t: &SlotTemplate) -> Value {
    let mut c = config.clone();
    if let Some(e) = c
        .pointer_mut("/agents/entries")
        .and_then(Value::as_object_mut)
    {
        for s in t.ids() {
            e.remove(s);
        }
    }
    if let Some(p) = c
        .pointer_mut("/models/providers")
        .and_then(Value::as_object_mut)
    {
        for name in t.provider_names() {
            p.remove(&name);
        }
    }
    if let Some(b) = c.get_mut("bindings").and_then(Value::as_array_mut) {
        b.retain(|b| !t.ids().any(|s| *b == slot_binding(s)));
    }
    if let Some(a2a) = c
        .pointer_mut("/channels/a2a")
        .and_then(Value::as_object_mut)
    {
        if let Some(x) = a2a.get_mut("exposeAgents").and_then(Value::as_array_mut) {
            x.retain(|v| !v.as_str().is_some_and(|s| t.has(s)));
        }
        if let Some(p) = a2a.get_mut("peers").and_then(Value::as_object_mut) {
            for s in t.ids() {
                p.remove(s);
            }
        }
    }
    c
}

/// The slot ID `s` names once OpenClaw normalised it, if any.
fn names_a_slot(s: &str) -> Option<String> {
    let id = openclaw_agent_id(s);
    slot_index(&id).map(|_| id)
}

/// The first place outside the slot parts where a key or string names a
/// slot or a slot's provider (the slot entries and the slot providers
/// themselves are checked exactly by [`check_slots`]).
fn find_slot_ref(v: &Value, path: &mut Vec<String>) -> Option<String> {
    let skipped = |path: &[String], k: &str| match path {
        [] => k == "bindings",
        [c] => c == "channels" && k == "a2a",
        [a, e] => {
            (a == "agents" && e == "entries" && slot_index(k).is_some())
                || (a == "models" && e == "providers" && names_slot_provider(k))
        }
        _ => false,
    };
    let names = |s: &str| names_a_slot(s).is_some() || names_slot_provider(s);
    match v {
        Value::String(s) if names(s) => Some(path.join(".")),
        Value::Array(a) => a.iter().enumerate().find_map(|(i, x)| {
            path.push(format!("[{i}]"));
            let r = find_slot_ref(x, path);
            path.pop();
            r
        }),
        Value::Object(o) => o.iter().find_map(|(k, x)| {
            if skipped(path, k) {
                return None;
            }
            path.push(k.clone());
            let r = if names(k) {
                Some(path.join("."))
            } else {
                find_slot_ref(x, path)
            };
            path.pop();
            r
        }),
        _ => None,
    }
}

/// The first place in `v` (at `path`), other than `own`, where a key or a
/// string holds `token` (as the whole value or inside one: a header, a URL,
/// an environment line). The path returned never shows the token: a key
/// that holds it is named `<a key holding the token>`.
fn find_token(v: &Value, token: &str, own: &[&str], path: &mut Vec<String>) -> Option<String> {
    match v {
        Value::String(s) if s.contains(token) => {
            // Segments, not a joined string: a key that itself contains a
            // `.` must not read as the slot's own path.
            let is_own = path.iter().map(String::as_str).eq(own.iter().copied());
            (!is_own || s != token).then(|| path.join("."))
        }
        Value::Array(a) => a.iter().enumerate().find_map(|(i, x)| {
            path.push(format!("[{i}]"));
            let r = find_token(x, token, own, path);
            path.pop();
            r
        }),
        Value::Object(o) => o.iter().find_map(|(k, x)| {
            if k.contains(token) {
                path.push("<a key holding the token>".to_owned());
                let at = path.join(".");
                path.pop();
                return Some(at);
            }
            path.push(k.clone());
            let r = find_token(x, token, own, path);
            path.pop();
            r
        }),
        _ => None,
    }
}

/// Check the slots' providers in `config`: the idle slots' dead-end
/// provider is exactly [`idle_provider`], each pool provider holds one of
/// the values the template accepts (absent, or the attempt's provider:
/// exactly in the file, by [`super::shared_config::live_provider_view`]
/// when `live`), no other `models.providers` key is a slot provider's name
/// (the pool's size changed, or another spelling), and, in the file, an
/// attempt's token appears nowhere but in its own provider's `apiKey`.
fn check_slot_providers(config: &Value, t: &SlotTemplate, live: bool) -> Result<(), String> {
    use super::shared_config::live_provider_view;
    let providers = config
        .pointer("/models/providers")
        .and_then(Value::as_object);
    // The idle slots' dead-end provider, exactly.
    let idle = providers.and_then(|p| p.get(IDLE_PROVIDER));
    let idle_ok = if live {
        idle.map(live_provider_view) == Some(live_provider_view(&idle_provider()))
    } else {
        idle == Some(&idle_provider())
    };
    if !idle_ok {
        return Err(format!(
            "models.providers.{IDLE_PROVIDER} is not exactly the idle slots' dead-end provider"
        ));
    }
    for name in t.provider_names() {
        let accept = t.provider_accept(&name).unwrap_or_else(|| vec![None]);
        let got = providers.and_then(|p| p.get(&name));
        let ok = accept.iter().any(|a| match (a, got) {
            (None, None) => true,
            (Some(a), Some(g)) if live => live_provider_view(a) == live_provider_view(g),
            (Some(a), Some(g)) => a == g,
            _ => false,
        });
        if !ok {
            return Err(format!(
                "models.providers.{name} is not the slot's current provider (the attempt's, or none)"
            ));
        }
        if live {
            continue;
        }
        let own = ["models", "providers", name.as_str(), "apiKey"];
        for token in accept
            .iter()
            .flatten()
            .filter_map(|p| p.get("apiKey").and_then(Value::as_str))
        {
            if let Some(at) = find_token(config, token, &own, &mut Vec::new()) {
                return Err(format!(
                    "{at} holds a Mode 3 attempt's model token (only its slot's provider may)"
                ));
            }
        }
    }
    for k in providers.into_iter().flat_map(|p| p.keys()) {
        if names_slot_provider(k) && t.provider_accept(k).is_none() {
            return Err(format!(
                "models.providers.{k:?} is a Mode 3 slot provider outside the pool, or another spelling of one"
            ));
        }
    }
    Ok(())
}

/// Check the slot part of `config` (the file, or with `live` the gateway's
/// `config.get`, where OpenClaw redacts peer tokens):
/// - each slot's entry is one of its acceptable entries in `t`, and no other
///   entry is a slot (by key, by another spelling, or by `id`);
/// - every binding that names a slot (as agent or as peer) is exactly its
///   slot binding, each once;
/// - `exposeAgents` is the shared agent then the slots, and each slot peer
///   is exactly `{token}` (the token itself when not `live`);
/// - OpenClaw would run no heartbeat on a slot (nor on the shared agent);
/// - each slot's provider is the attempt's or absent, as the template says,
///   and no other slot provider exists ([`check_slot_providers`]);
/// - nothing else in the config names a slot or a slot's provider.
///
/// # Errors
///
/// [`TemplateError::Mismatch`] naming what differs.
pub fn check_slots(
    config: &Value,
    agent_id: &str,
    t: &SlotTemplate,
    era: HeartbeatEra,
    live: bool,
) -> Result<(), TemplateError> {
    let bad = |m: String| Err(TemplateError::Mismatch(m));
    let entries = config.pointer("/agents/entries").and_then(Value::as_object);
    for (slot, accept) in &t.entries {
        let got = entries.and_then(|e| e.get(slot));
        if !got.is_some_and(|g| accept.contains(g)) {
            return bad(format!(
                "agents.entries.{slot} is not the slot's current shape ({})",
                differing_fields(&accept[0], got)
            ));
        }
    }
    for (k, e) in entries.into_iter().flatten() {
        if t.has(k) {
            continue;
        }
        if names_a_slot(k).is_some() {
            return bad(format!(
                "agents.entries.{k:?} is a slot outside the pool, or another spelling of one"
            ));
        }
        if e.get("id")
            .and_then(Value::as_str)
            .and_then(names_a_slot)
            .is_some()
        {
            return bad(format!("agents.entries.{k}.id names a slot"));
        }
    }
    let mut seen = BTreeSet::new();
    for b in config
        .get("bindings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let agent = b
            .get("agentId")
            .and_then(Value::as_str)
            .and_then(names_a_slot);
        let peer = b
            .pointer("/match/peer/id")
            .and_then(Value::as_str)
            .and_then(names_a_slot);
        let Some(slot) = agent.or(peer) else {
            continue;
        };
        if !t.has(&slot) || *b != slot_binding(&slot) || !seen.insert(slot.clone()) {
            return bad(format!(
                "a binding names slot {slot} other than as its one slot binding"
            ));
        }
    }
    if let Some(missing) = t.ids().find(|s| !seen.contains(*s)) {
        return bad(format!("bindings lack {missing}'s slot binding"));
    }
    if config.pointer("/channels/a2a/exposeAgents") != Some(&exposed(agent_id, t)) {
        return bad("channels.a2a.exposeAgents is not the shared agent and the slots".into());
    }
    let peers = config
        .pointer("/channels/a2a/peers")
        .and_then(Value::as_object);
    for (slot, token) in &t.peers {
        let p = peers.and_then(|p| p.get(slot)).and_then(Value::as_object);
        let ok = p.is_some_and(|p| {
            p.len() == 1
                && p.get("token").is_some_and(|v| {
                    if live {
                        v.is_string()
                    } else {
                        v.as_str() == Some(token)
                    }
                })
        });
        if !ok {
            return bad(format!(
                "channels.a2a.peers.{slot} is not exactly the slot's peer"
            ));
        }
    }
    for who in t.ids().chain(std::iter::once(agent_id)) {
        if let Some(p) = openclaw_heartbeat_problem(config, who, era) {
            return bad(format!("{p} (agent {who})"));
        }
    }
    if let Err(why) = check_slot_providers(config, t, live) {
        return bad(why);
    }
    if let Some(at) = find_slot_ref(config, &mut Vec::new()) {
        return bad(format!("{at} names a Mode 3 slot or a slot's provider"));
    }
    Ok(())
}

/// Before the first write of the slots: OpenClaw must not run heartbeat
/// turns on a slot once its entry exists (as for the shared agent,
/// [`super::shared_config::check_heartbeat_before_write`]).
///
/// # Errors
///
/// [`TemplateError::Input`] naming why.
pub fn check_heartbeat_before_write(
    current: &Value,
    agent_id: &str,
    slots: &[String],
    era: HeartbeatEra,
) -> Result<(), TemplateError> {
    let mut planned = super::shared_config::planned_after_write(current, agent_id, era);
    if let Some(e) = planned
        .pointer_mut("/agents/entries")
        .and_then(Value::as_object_mut)
    {
        for s in slots {
            e.entry(s.clone()).or_insert_with(|| json!({}));
        }
    }
    for s in slots {
        if let Some(p) = openclaw_heartbeat_problem(&planned, s, era) {
            return Err(TemplateError::Input(format!(
                "{p} (Mode 3 slot {s}); not writing the slots"
            )));
        }
    }
    Ok(())
}

/// Check a `sandbox explain --agent <slot> --json` answer for an assigned
/// slot: mode `all`, backend `ssh`, the session sandboxed, no workspace
/// access, elevated off and not allowed, and the sandbox's resolved tool
/// policy leaving exactly [`SLOT_TOOLS`] (its `allow` less its `deny`, both
/// as OpenClaw expanded them), with every reviewed catalog tool denied by
/// name.
///
/// # Errors
///
/// What differs.
pub fn check_explain(slot: &str, v: &Value) -> Result<(), String> {
    let s = |p: &str| v.pointer(p).and_then(Value::as_str);
    let b = |p: &str| v.pointer(p).and_then(Value::as_bool);
    let checks = [
        ("agentId", s("/agentId") == Some(slot)),
        ("sandbox.mode all", s("/sandbox/mode") == Some("all")),
        ("sandbox.backend ssh", s("/sandbox/backend") == Some("ssh")),
        (
            "sandbox.sessionIsSandboxed",
            b("/sandbox/sessionIsSandboxed") == Some(true),
        ),
        (
            "sandbox.workspaceAccess none",
            s("/sandbox/workspaceAccess") == Some("none"),
        ),
        (
            "elevated.enabled false",
            b("/elevated/enabled") == Some(false),
        ),
        (
            "elevated.allowedByConfig false",
            b("/elevated/allowedByConfig") == Some(false),
        ),
    ];
    let failed: Vec<&str> = checks
        .iter()
        .filter(|(_, ok)| !ok)
        .map(|(n, _)| *n)
        .collect();
    if !failed.is_empty() {
        return Err(format!(
            "openclaw sandbox explain --agent {slot}: {}",
            failed.join(", ")
        ));
    }
    let list = |p: &str| -> Option<BTreeSet<String>> {
        v.pointer(p)?
            .as_array()?
            .iter()
            .map(|x| x.as_str().map(str::to_ascii_lowercase))
            .collect()
    };
    let (Some(allow), Some(deny)) = (list("/sandbox/tools/allow"), list("/sandbox/tools/deny"))
    else {
        return Err(format!(
            "openclaw sandbox explain --agent {slot}: no sandbox tool policy"
        ));
    };
    let left: BTreeSet<&str> = allow
        .iter()
        .filter(|t| !deny.contains(*t))
        .map(String::as_str)
        .collect();
    let want: BTreeSet<&str> = SLOT_TOOLS.iter().copied().collect();
    if left != want {
        return Err(format!(
            "openclaw sandbox explain --agent {slot}: the sandbox allows {} (want {})",
            left.into_iter().collect::<Vec<_>>().join(", "),
            SLOT_TOOLS.join(", ")
        ));
    }
    // The catalog's tool IDs Batonly reviewed must each be denied by name.
    // (OpenClaw expands groups and renames aliases in this list: `cron`
    // shows as `automations`, so names outside the catalog are not
    // required here; the allow check above already bounds what is left.)
    let undenied: Vec<&str> = OPENCLAW_REVIEWED_DENY
        .iter()
        .chain(OPENCLAW_PEER_ALLOWED_TOOLS)
        .copied()
        .filter(|t| !SLOT_TOOLS.contains(t) && !deny.contains(*t))
        .collect();
    if !undenied.is_empty() {
        return Err(format!(
            "openclaw sandbox explain --agent {slot}: the sandbox does not deny {}",
            undenied.join(", ")
        ));
    }
    Ok(())
}

/// Check a slot's `tools.catalog`. OpenClaw's catalog is every tool the
/// agent could be offered, before its policy (2026.11.3
/// `tools-catalog`), so it equals the allowlist once the names the slot
/// denies are taken out: every [`SLOT_TOOLS`] tool is listed, and every
/// other tool listed is denied by name ([`slot_deny_list`]) or one of the
/// catalog controls OpenClaw offers regardless
/// ([`OPENCLAW_PEER_ALLOWED_TOOLS`]). An unknown tool fails, as in Phase 1.
///
/// # Errors
///
/// What differs.
pub fn check_catalog(slot: &str, catalog: &Value) -> Result<(), String> {
    let tools = super::catalog_tools(catalog);
    let missing: Vec<&str> = SLOT_TOOLS
        .iter()
        .copied()
        .filter(|t| !tools.iter().any(|x| x == t))
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "tools.catalog for {slot} lacks {} (the slot's allowlist names tools this OpenClaw does not have)",
            missing.join(", ")
        ));
    }
    let deny = slot_deny_list();
    let unknown: Vec<&String> = tools
        .iter()
        .filter(|t| {
            !SLOT_TOOLS.contains(&t.as_str())
                && !deny.contains(&t.as_str())
                && !OPENCLAW_PEER_ALLOWED_TOOLS.contains(&t.as_str())
        })
        .collect();
    if !unknown.is_empty() {
        return Err(format!(
            "tools.catalog for {slot} lists tools Batonly has not reviewed ({}); disable their plugins or update Batonly",
            unknown
                .iter()
                .map(|t| t.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    Ok(())
}

/// How long after the connector starts, or sees the gateway (re)start, no
/// slot is freed. OpenClaw 2026.11.3's restart recovery
/// (`main-session-restart-recovery`, `recoverStore`) resumes interrupted
/// sessions from its store, first about 5 s after start and then with
/// backoff (5, 10, 20 s; 3 tries), every resumed run reading the slot's
/// config again; and an A2A dispatch is detached
/// (`runDetachedWebhookWork`), so one in flight can still create its
/// session. OpenClaw reports no gateway start time over its RPCs, so the
/// window is measured from when the connector sees a new gateway process
/// (`status`'s `pid` changed) or sees the gateway come back up: at or after
/// the real start, never before it.
pub const RECOVERY_WINDOW: Duration = Duration::from_secs(90);

/// The pool's settings (`[mode3]`, next PR).
#[derive(Debug, Clone)]
pub struct SlotsConfig {
    /// How many slots (`[mode3] max_concurrent`), 1 to
    /// [`crate::mode3::registry::MAX_SLOTS`].
    pub count: usize,
    /// The connector's data directory (absolute; attempt workspaces in
    /// `<data>/mode3/`, idle ones in `<data>/mode3-slots/`, slot records
    /// in the attempt registry).
    pub data_dir: PathBuf,
    /// The connector directory, where the Mode 3 templates and approvals are.
    pub connector_dir: PathBuf,
    /// The `batonly-ssh` wrapper (`sandbox.ssh.command`), absolute.
    pub wrapper: PathBuf,
    /// No slot is freed until this long after the connector starts or sees
    /// the gateway (re)start ([`RECOVERY_WINDOW`]).
    pub recovery_window: Duration,
}

impl SlotsConfig {
    /// `count` slots with the default recovery window.
    #[must_use]
    pub fn new(count: usize, data_dir: PathBuf, connector_dir: PathBuf, wrapper: PathBuf) -> Self {
        Self {
            count,
            data_dir,
            connector_dir,
            wrapper,
            recovery_window: RECOVERY_WINDOW,
        }
    }
}

/// One attempt in a slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotLease {
    /// The slot, `rh-slot-<k>`: the agent, and the A2A peer to submit as
    /// ([`OpenClawAdapter::submit_credentials`]).
    pub slot: String,
    /// The attempt.
    pub attempt: AttemptName,
    /// The task (its attempt directory).
    pub task: String,
    /// The attempt's `contextId`: fresh, never used before.
    pub context_id: String,
    /// OpenClaw's session key for it.
    pub session_key: String,
    /// The attempt's workspace.
    pub workspace: PathBuf,
}

/// What a turn in a slot is submitted with: the slot's A2A peer and token,
/// and the attempt's `contextId`. Only [`OpenClawAdapter::submit_credentials`]
/// hands them out, after recording the turn.
#[derive(Clone, PartialEq, Eq)]
pub struct SubmitCredentials {
    /// The A2A peer name (the slot's).
    pub peer: String,
    /// The peer's bearer token.
    pub token: String,
    /// The attempt's `contextId`.
    pub context_id: String,
    /// OpenClaw's session key for it.
    pub session_key: String,
}

impl std::fmt::Debug for SubmitCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubmitCredentials")
            .field("peer", &self.peer)
            .field("context_id", &self.context_id)
            .finish_non_exhaustive()
    }
}

/// What to put in a slot.
#[derive(Debug, Clone, Copy)]
pub struct SlotRequest<'a> {
    /// The agent whose approved Mode 3 template the attempt runs.
    pub agent: &'a str,
    /// The task (`<data>/mode3/<task>/`).
    pub task: &'a str,
    /// The attempt.
    pub attempt: &'a AttemptName,
    /// The attempt's own Mode 2 proxy token
    /// ([`crate::mode3::hermes_home::AttemptProxy`]): the `apiKey` of the
    /// slot's provider for this attempt. Never the long-lived profile
    /// token.
    pub model_token: &'a str,
}

/// How a slot was given back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotRelease {
    /// Every session of the slot agent was deleted (or none existed) and no
    /// turn is in flight: the slot is free again.
    Freed,
    /// A session still ran, couldn't be deleted, a turn's dispatch is still
    /// in flight (or resolved only after the last look at the slot's
    /// sessions began), or the recovery window is open: the slot is idle
    /// but not reused until a later
    /// [`OpenClawAdapter::recheck_quarantined`] finds it clean.
    Quarantined,
}

/// The turns of an attempt.
#[derive(Debug, Clone, Copy, Default)]
struct Turns {
    /// The gateway epoch ([`SlotPool::epoch`]) of the latest submit, if any.
    submitted: Option<u64>,
    /// A submitted turn whose dispatch hasn't resolved
    /// ([`OpenClawAdapter::turn_resolved`]).
    in_flight: bool,
    /// `submitted` as it was before the turn now in flight was recorded:
    /// what a turn that never left the connector puts back
    /// ([`OpenClawAdapter::turn_not_sent`]).
    before: Option<u64>,
}

/// A quarantined slot.
#[derive(Debug, Clone)]
struct Quarantine {
    /// Tells this quarantine from a later one of the same slot.
    id: u64,
    /// The attempt's session, if known.
    key: Option<String>,
    /// The entry, when the idle write did not happen yet.
    entry: Option<Value>,
    /// The slot's provider the config may still hold, until that write.
    provider: Option<Value>,
    turns: Turns,
    /// The attempt's session was seen (so a missing one is a deleted one).
    seen: bool,
}

#[derive(Debug, Clone)]
enum State {
    Free,
    /// The entry and the provider being written.
    Assigning(Value, Value),
    Assigned {
        lease: SlotLease,
        entry: Value,
        provider: Value,
        turns: Turns,
    },
    Freeing {
        entry: Value,
        provider: Value,
        key: String,
        turns: Turns,
    },
    Quarantined(Quarantine),
}

/// The pool and what each slot holds.
#[derive(Debug)]
pub struct SlotPool {
    rules: ShapeRules,
    // Read only by the Unix attempt-workspace build (Mode 3 with B on
    // Windows is deferred, mode3.md section 13).
    #[cfg_attr(not(unix), allow(dead_code))]
    connector_dir: PathBuf,
    ids: Vec<String>,
    peers: BTreeMap<String, String>,
    states: Mutex<Vec<State>>,
    contexts: Mutex<HashSet<String>>,
    registry: FileRegistry,
    recovery_window: Duration,
    /// No slot is freed before this.
    fence: Mutex<Instant>,
    /// Gateway processes seen (by `pid`): the gateway epoch.
    gateway: Mutex<(Option<u64>, u64)>,
    /// Quarantine ids.
    next_id: std::sync::atomic::AtomicU64,
    /// One quarantine recheck at a time.
    recheck: tokio::sync::Mutex<()>,
}

fn input(why: impl Into<String>) -> TemplateError {
    TemplateError::Input(why.into())
}

impl SlotPool {
    /// The pool for `cfg`, given B's config as it is now. Slot peers get
    /// fresh tokens on every start (never ones found in the config). Slots
    /// an earlier connector left in use (a record, or an assigned entry
    /// without one) are quarantined, keeping a non-idle entry as it is
    /// until the first recheck writes it idle; they are freed once every
    /// session of the slot agent is deleted, after the recovery window
    /// (§ 7.6). An `rh-slot-<k>` entry that is neither slot shape is B's
    /// own agent: refused. Idle workspaces are created.
    ///
    /// # Errors
    ///
    /// [`TemplateError::Input`] for unusable settings (or on Windows, where
    /// Mode 3 is deferred), an agent of B's in the slot namespace, or slot
    /// records that fail their checks.
    pub fn new(
        cfg: &SlotsConfig,
        current: &Value,
        mode2: Option<&crate::mode2::ProxyEndpoint>,
    ) -> Result<Self, TemplateError> {
        if !cfg!(unix) {
            return Err(input("Mode 3 with B on Windows is deferred (no slots)"));
        }
        if cfg.count == 0 || cfg.count > MAX_SLOTS {
            return Err(input(format!("Mode 3 slots: 1 to {MAX_SLOTS}")));
        }
        let rules = shape_rules(cfg, mode2)?;
        let ids: Vec<String> = (0..cfg.count).map(slot_id).collect();
        refuse_b_s_agents(&rules, current)?;
        prepare_idle_workspaces(&rules, &ids)?;
        let mut peers = BTreeMap::new();
        for s in &ids {
            peers.insert(s.clone(), new_token().map_err(|e| input(e.to_string()))?);
        }
        let registry = FileRegistry::in_data_dir(&rules.data_dir);
        let records = registry
            .slot_records()
            .map_err(|e| input(format!("Mode 3 slot records: {e}")))?;
        let mut states = vec![State::Free; ids.len()];
        let mut contexts = HashSet::new();
        let mut next_id = 0;
        for r in &records {
            contexts.insert(r.context_id.clone());
            match ids.iter().position(|s| *s == r.slot) {
                Some(k) => {
                    next_id += 1;
                    states[k] = State::Quarantined(Quarantine {
                        id: next_id,
                        key: Some(session_key(&r.slot, &r.slot, &r.context_id)),
                        entry: None,
                        provider: None,
                        // Submitted before this connector started: epoch 0.
                        turns: Turns {
                            submitted: r.turn_submitted.then_some(0),
                            in_flight: false,
                            before: None,
                        },
                        seen: r.session_deleted,
                    });
                    registry
                        .write_slot(&SlotRecord {
                            state: SlotRecordState::Quarantined,
                            ..r.clone()
                        })
                        .map_err(|e| input(format!("Mode 3 slot records: {e}")))?;
                }
                // A slot no longer in the pool: its entry is removed.
                None => registry
                    .remove_slot(&r.slot)
                    .map_err(|e| input(format!("Mode 3 slot records: {e}")))?,
            }
        }
        for (k, s) in ids.iter().enumerate() {
            let (entry, provider) = left_in_config(&rules, current, s);
            match &mut states[k] {
                State::Quarantined(q) => {
                    q.entry = entry;
                    q.provider = provider;
                }
                State::Free if entry.is_some() => {
                    batonly_core::elog!(
                        "batonly-connector: warning: Mode 3 slot {s} was left in use without a record; it is quarantined until its sessions are deleted"
                    );
                    next_id += 1;
                    states[k] = State::Quarantined(Quarantine {
                        id: next_id,
                        key: None,
                        entry,
                        provider,
                        turns: Turns {
                            submitted: Some(0),
                            in_flight: false,
                            before: None,
                        },
                        seen: false,
                    });
                }
                _ => {}
            }
        }
        Ok(Self {
            rules,
            connector_dir: cfg.connector_dir.clone(),
            ids,
            peers,
            states: Mutex::new(states),
            contexts: Mutex::new(contexts),
            registry,
            recovery_window: cfg.recovery_window,
            fence: Mutex::new(Instant::now() + cfg.recovery_window),
            gateway: Mutex::new((None, 0)),
            next_id: std::sync::atomic::AtomicU64::new(next_id + 1),
            recheck: tokio::sync::Mutex::new(()),
        })
    }

    /// The slot IDs.
    #[must_use]
    pub fn ids(&self) -> &[String] {
        &self.ids
    }

    /// The shape rules.
    #[must_use]
    pub fn rules(&self) -> &ShapeRules {
        &self.rules
    }

    /// The slot binding records.
    #[must_use]
    pub fn registry(&self) -> &FileRegistry {
        &self.registry
    }

    /// The gateway may have (re)started: OpenClaw's restart recovery may
    /// resume sessions for the next [`SlotsConfig::recovery_window`], so no
    /// slot is freed before it ends.
    pub fn note_gateway_up(&self) {
        let until = Instant::now() + self.recovery_window;
        let mut f = lock(&self.fence);
        if *f < until {
            *f = until;
        }
    }

    /// The gateway's process ID as `status` reports it: a new one is a new
    /// gateway process (the first one seen counts, too: whatever ran before
    /// this connector started is over), which advances the epoch and opens
    /// the recovery window.
    pub fn observe_gateway(&self, pid: u64) {
        let new = {
            let mut g = lock(&self.gateway);
            let new = g.0 != Some(pid);
            if new {
                *g = (Some(pid), g.1 + 1);
            }
            new
        };
        if new {
            self.note_gateway_up();
        }
    }

    /// How many gateway processes this connector has seen.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        lock(&self.gateway).1
    }

    /// Whether the recovery window still holds frees back.
    #[must_use]
    pub fn fenced(&self) -> bool {
        Instant::now() < *lock(&self.fence)
    }

    /// The template part for the slots as they are now.
    #[must_use]
    pub fn template(&self) -> SlotTemplate {
        let states = lock(&self.states);
        let mut entries = Vec::new();
        let mut providers = Vec::new();
        for (s, st) in self.ids.iter().zip(states.iter()) {
            let idle = self.rules.idle(s);
            // The entry and the provider change in one write, so each
            // state accepts them in matching order: what a template write
            // leaves first.
            let (accept, prov) = match st {
                State::Free | State::Quarantined(Quarantine { entry: None, .. }) => {
                    (vec![idle], vec![None])
                }
                State::Assigning(e, p) => (vec![e.clone(), idle], vec![Some(p.clone()), None]),
                State::Assigned {
                    entry, provider, ..
                } => (vec![entry.clone()], vec![Some(provider.clone())]),
                State::Freeing {
                    entry: e,
                    provider: p,
                    ..
                } => (vec![idle, e.clone()], vec![None, Some(p.clone())]),
                State::Quarantined(Quarantine {
                    entry: Some(e),
                    provider: p,
                    ..
                }) => {
                    let mut prov = vec![None];
                    prov.extend(p.clone().map(Some));
                    (vec![idle, e.clone()], prov)
                }
            };
            entries.push((s.clone(), accept));
            if let Some(name) = slot_provider_name(s) {
                providers.push((name, prov));
            }
        }
        SlotTemplate {
            entries,
            peers: self.peers.clone(),
            providers,
        }
    }

    /// The attempt workspaces (`<data>/mode3/<task>/openclaw`) the slots'
    /// entries may still name: an assigned slot's, and one whose idle write
    /// has not happened yet.
    #[cfg(unix)]
    fn named_workspaces(&self) -> Vec<String> {
        let states = lock(&self.states);
        states
            .iter()
            .filter_map(|st| match st {
                State::Assigning(e, _)
                | State::Assigned { entry: e, .. }
                | State::Freeing { entry: e, .. }
                | State::Quarantined(Quarantine { entry: Some(e), .. }) => Some(e),
                _ => None,
            })
            .filter_map(|e| e.get("workspace").and_then(Value::as_str))
            .map(str::to_owned)
            .collect()
    }

    /// Remove the attempt workspaces nothing holds any more (§ 7.6, the
    /// orphan sweep): every `<data>/mode3/<task>/openclaw` whose task is not
    /// in `live_tasks` and that no slot's entry may still name. A workspace
    /// a slot may still name (its idle write failed, or an earlier
    /// connector left it assigned) stays until a recheck has written the
    /// slot idle. Returns the tasks whose workspace was removed, and what
    /// could not be.
    #[cfg(unix)]
    pub fn sweep_workspaces(&self, live_tasks: &BTreeSet<String>) -> (Vec<String>, Vec<String>) {
        let named = self.named_workspaces();
        let root = self.rules.data_dir.join(ATTEMPTS_DIR);
        let mut removed = Vec::new();
        let mut problems = Vec::new();
        let Ok(rd) = std::fs::read_dir(&root) else {
            return (removed, problems);
        };
        for task in rd
            .filter_map(Result::ok)
            .filter_map(|e| e.file_name().into_string().ok())
        {
            let ws = root.join(&task).join(WORKSPACE_DIR);
            if live_tasks.contains(&task) || std::fs::symlink_metadata(&ws).is_err() {
                continue;
            }
            if named.iter().any(|n| Path::new(n) == ws) {
                continue;
            }
            match crate::mode3::openclaw_workspace::remove(&self.rules.data_dir, &task) {
                Ok(()) => removed.push(task),
                Err(e) => problems.push(e.to_string()),
            }
        }
        (removed, problems)
    }

    /// Slots free now.
    #[must_use]
    pub fn free_count(&self) -> usize {
        lock(&self.states)
            .iter()
            .filter(|s| matches!(s, State::Free))
            .count()
    }

    /// Slots quarantined now.
    #[must_use]
    pub fn quarantined(&self) -> Vec<String> {
        lock(&self.states)
            .iter()
            .zip(&self.ids)
            .filter(|(s, _)| matches!(s, State::Quarantined(..)))
            .map(|(_, id)| id.clone())
            .collect()
    }

    /// The lease of the attempt in `slot`, while assigned.
    #[must_use]
    pub fn lease(&self, slot: &str) -> Option<SlotLease> {
        let k = self.ids.iter().position(|s| s == slot)?;
        match &lock(&self.states)[k] {
            State::Assigned { lease, .. } => Some(lease.clone()),
            _ => None,
        }
    }

    /// A `contextId` this pool never gave out (nor saw in a record).
    fn fresh_context(&self) -> String {
        let mut used = lock(&self.contexts);
        loop {
            let c = crate::ids::new_id();
            if used.insert(c.clone()) {
                return c;
            }
        }
    }

    fn quarantine_id(&self) -> u64 {
        self.next_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    fn record(
        &self,
        l: &SlotLease,
        state: SlotRecordState,
        submitted: bool,
        deleted: bool,
    ) -> std::io::Result<()> {
        self.registry.write_slot(&SlotRecord {
            slot: l.slot.clone(),
            attempt: l.attempt.clone(),
            context_id: l.context_id.clone(),
            state,
            turn_submitted: submitted,
            session_deleted: deleted,
        })
    }

    /// Mark a quarantined record: its session deleted.
    fn record_deleted(&self, slot: &str) {
        if let Ok(recs) = self.registry.slot_records()
            && let Some(r) = recs.into_iter().find(|r| r.slot == slot)
        {
            let _ = self.registry.write_slot(&SlotRecord {
                session_deleted: true,
                ..r
            });
        }
    }

    fn index(&self, slot: &str) -> Result<usize, AdapterError> {
        self.ids
            .iter()
            .position(|s| s == slot)
            .ok_or_else(|| AdapterError::Protocol(format!("{slot} is not a Mode 3 slot")))
    }
}

/// The shape rules for `cfg`, its paths checked.
fn shape_rules(
    cfg: &SlotsConfig,
    mode2: Option<&crate::mode2::ProxyEndpoint>,
) -> Result<ShapeRules, TemplateError> {
    let plain = |p: &Path| {
        p.is_absolute()
            && p.to_str()
                .is_some_and(|s| !s.contains('$') && !s.is_empty())
    };
    if !plain(&cfg.data_dir) || !plain(&cfg.wrapper) || !plain(&cfg.connector_dir) {
        return Err(input(
            "Mode 3 slots: the data directory, the connector directory and the wrapper must be absolute UTF-8 paths without '$'",
        ));
    }
    std::fs::create_dir_all(&cfg.data_dir)
        .map_err(|e| input(format!("{}: {e}", cfg.data_dir.display())))?;
    let data_dir = std::fs::canonicalize(&cfg.data_dir)
        .map_err(|e| input(format!("{}: {e}", cfg.data_dir.display())))?;
    if !plain(&data_dir) {
        return Err(input("Mode 3 slots: the data directory holds '$'"));
    }
    Ok(ShapeRules {
        data_dir,
        wrapper: cfg.wrapper.to_string_lossy().into_owned(),
        model: mode2.map(|e| e.model.clone()),
        proxy_url: mode2.map(crate::mode2::ProxyEndpoint::base_url),
    })
}

/// Create the idle slots' workspaces. An idle slot's workspace should stay
/// empty; memory dreaming, which runs over every agent's workspace, may
/// have written there before the template turned it off (#428), so its
/// files are removed.
fn prepare_idle_workspaces(rules: &ShapeRules, ids: &[String]) -> Result<(), TemplateError> {
    for s in ids {
        let ws = rules.idle_workspace(s);
        make_private_dir(&ws)?;
        let removed = crate::lockdown::purge_openclaw_dreaming(&ws)
            .map_err(|e| input(format!("{}: {e}", ws.display())))?;
        if !removed.is_empty() {
            batonly_core::elog!(
                "batonly-connector: removed OpenClaw memory dreaming's files from {} ({})",
                ws.display(),
                removed.join(", ")
            );
        }
    }
    Ok(())
}

/// What an earlier connector left of slot `s` in `current`: its entry when
/// it is not the idle one, and its provider. The config may hold both until
/// the first recheck writes the slot idle, which removes the provider. A
/// provider left with an entry that is already idle makes the idle entry
/// stand in as "not written yet", so that write still happens.
fn left_in_config(rules: &ShapeRules, current: &Value, s: &str) -> (Option<Value>, Option<Value>) {
    let entry = current
        .pointer(&format!("/agents/entries/{s}"))
        .filter(|e| **e != rules.idle(s))
        .cloned();
    let provider = slot_provider_name(s)
        .and_then(|n| current.pointer(&format!("/models/providers/{n}")))
        .cloned();
    let entry = match (entry, &provider) {
        (None, Some(_)) => Some(rules.idle(s)),
        (e, _) => e,
    };
    (entry, provider)
}

/// B's own agents in the slot namespace (any index) are refused: never
/// overwritten or deleted.
fn refuse_b_s_agents(rules: &ShapeRules, current: &Value) -> Result<(), TemplateError> {
    for (k, e) in current
        .pointer("/agents/entries")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        if slot_index(k).is_some()
            && rules.shape(k, Some(e)).is_err()
            && !looks_like_batonly_slot(k, e)
        {
            return Err(input(crate::lockdown::openclaw_reserved_agent_refusal(k)));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn make_private_dir(p: &Path) -> Result<(), TemplateError> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(p)
        .and_then(|()| std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)))
        .map_err(|e| input(format!("{}: {e}", p.display())))
}

#[cfg(not(unix))]
fn make_private_dir(p: &Path) -> Result<(), TemplateError> {
    std::fs::create_dir_all(p).map_err(|e| input(format!("{}: {e}", p.display())))
}

fn slot_error(why: impl std::fmt::Display) -> AdapterError {
    AdapterError::Unavailable(format!("Mode 3 slot: {why}"))
}

/// A lockdown refusal about `slot` (or about Mode 3 on this OpenClaw, with
/// no slot).
fn refused_slot(slot: &str, why: &str) -> AdapterError {
    let what = if slot.is_empty() {
        "Mode 3".to_owned()
    } else {
        format!("Mode 3 slot {slot}")
    };
    AdapterError::Unavailable(format!("{}{what}: {why}", crate::runtime::LOCKDOWN_PREFIX))
}

/// The `chat.history` read for a session's state.
const SESSION_READ: u32 = 1;

/// How a purge of a slot agent's sessions went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Purge {
    /// No session of the slot agent is left (listed, and the attempt's own
    /// key read), and none runs.
    clean: bool,
    /// The attempt's own session was seen (listed or read).
    seen: bool,
}

/// Whether a quarantined or released slot may be freed: clean, no dispatch
/// in flight, and, when the attempt's session never showed although a turn
/// was submitted, a new gateway process seen since that submit (the
/// dispatch can't create the session any more). The recovery window is
/// checked by the caller under the config lock, and so is that the purge
/// `p` began with the dispatch resolved.
///
/// A dispatch counts as in flight until [`OpenClawAdapter::turn_resolved`]
/// says otherwise, and that is said only for a final A2A state or a send
/// OpenClaw clearly did not take ([`super::slot_turns::SlotTurns`]): a send
/// with no clear answer stays in flight. Such a dispatch is over only once
/// a new gateway process was seen since its submit ([`dispatch_over`]): the
/// process that might still create its session is gone, and the recovery
/// window covers what the new one resumes.
fn may_free(p: Purge, turns: Turns, seen: bool, epoch: u64) -> bool {
    p.clean
        && dispatch_over(turns, epoch)
        && (seen || p.seen || turns.submitted.is_none_or(|e| epoch > e))
}

/// Whether the latest turn's dispatch can no longer create a session:
/// it resolved, or a new gateway process was seen since it was submitted
/// (`epoch`, [`SlotPool::epoch`]).
fn dispatch_over(turns: Turns, epoch: u64) -> bool {
    !turns.in_flight || turns.submitted.is_some_and(|e| epoch > e)
}

impl OpenClawAdapter {
    fn slot_pool(&self) -> Result<&SlotPool, AdapterError> {
        self.slots
            .as_ref()
            .ok_or_else(|| slot_error("Mode 3 slots are not configured"))
    }

    /// The pool, if Mode 3 slots are configured.
    #[must_use]
    pub fn slots(&self) -> Option<&SlotPool> {
        self.slots.as_ref()
    }

    /// Slot `slot`'s A2A peer token, if it is a slot of the pool.
    pub(super) fn slot_token(&self, slot: &str) -> Option<String> {
        self.slots.as_ref()?.peers.get(slot).cloned()
    }

    /// Why this OpenClaw may not run a Mode 3 attempt now, `None` when it
    /// may: both the CLI and the running gateway must have named a release
    /// in the reviewed range ([`super::unreviewed_version`]). B's opt-in for
    /// an unreviewed release covers Modes 1 and 2 only: the slot shapes, the
    /// wrapper's `-F` vetting and the deny list are facts about the
    /// reviewed release (mode3.md § 7.2 step 5).
    #[must_use]
    pub fn mode3_release_problem(&self) -> Option<String> {
        let (cli, gateway) = {
            let up = lock(&self.up);
            (up.cli_version.clone(), up.gateway_version.clone())
        };
        for (who, v) in [("the OpenClaw CLI", cli), ("the OpenClaw gateway", gateway)] {
            match v {
                None => {
                    return Some(format!(
                        "{} ({who} has not named its version)",
                        super::OPENCLAW_VERSION_UNKNOWN
                    ));
                }
                Some(v) => {
                    if let Some(why) = super::unreviewed_version(&v) {
                        return Some(format!("{who}: {why}"));
                    }
                }
            }
        }
        None
    }

    /// After an idle write of `slot`: the file holds exactly the idle entry
    /// and no provider for the slot, and the whole template still holds.
    async fn confirm_idle(&self, slot: &str) -> Result<(), AdapterError> {
        let pool = self.slot_pool()?;
        let bad = |why: String| slot_error(format!("after writing {slot} idle: {why}"));
        self.verify_now_blocking()
            .await
            .map_err(|e| bad(e.to_string()))?;
        let (_, file) =
            super::read_config(&self.cfg.config_path).map_err(|e| bad(e.to_string()))?;
        if file.pointer(&format!("/agents/entries/{slot}")) != Some(&pool.rules.idle(slot)) {
            return Err(bad("the config file does not hold the idle entry".into()));
        }
        let gone = slot_provider_name(slot)
            .is_some_and(|n| file.pointer(&format!("/models/providers/{n}")).is_none());
        if !gone {
            return Err(bad(
                "the slot's model provider is still in the config file".into()
            ));
        }
        Ok(())
    }

    /// The checks before every turn of the attempt in `slot` (mode3.md
    /// § 7.4: "checked before every turn"): the reviewed release, the
    /// adapter's own readiness (the lockdown of the file and of what the
    /// gateway runs, the slots included), and the slot's whole read-back
    /// again ([`Self::check_assigned`]: the entry and its provider in the
    /// file and in the gateway, `sandbox explain`, `tools.catalog`, the
    /// skills and the workshop).
    ///
    /// # Errors
    ///
    /// `slot` holds no attempt, or a check refused or got no answer: the
    /// turn is not sent.
    pub async fn check_slot_before_turn(&self, slot: &str) -> Result<(), AdapterError> {
        use crate::runtime::RuntimeAdapter as _;
        let pool = self.slot_pool()?;
        let k = pool.index(slot)?;
        match self.readiness().await {
            crate::runtime::Readiness::Ready { .. } => {}
            other => {
                return Err(AdapterError::Unavailable(format!(
                    "Mode 3 slot {slot}: OpenClaw is not ready ({other:?})"
                )));
            }
        }
        // After the readiness check, which reads the versions again.
        if let Some(why) = self.mode3_release_problem() {
            return Err(refused_slot(slot, &why));
        }
        let _guard = self.config_lock.lock().await;
        let (entry, provider) = match &lock(&pool.states)[k] {
            State::Assigned {
                entry, provider, ..
            } => (entry.clone(), provider.clone()),
            _ => return Err(slot_error(format!("{slot} holds no attempt"))),
        };
        self.check_assigned(slot, &entry, &provider).await
    }

    /// Remove the attempt workspaces nothing holds any more
    /// ([`SlotPool::sweep_workspaces`]); nothing without a pool.
    #[cfg(unix)]
    pub fn sweep_slot_workspaces(
        &self,
        live_tasks: &BTreeSet<String>,
    ) -> (Vec<String>, Vec<String>) {
        self.slots
            .as_ref()
            .map_or_else(Default::default, |p| p.sweep_workspaces(live_tasks))
    }

    /// The credentials to submit one turn on `slot`'s attempt: the slot's A2A
    /// peer and token and the attempt's `contextId`. The turn is recorded
    /// first (write-ahead, persisted), so a turn can't be submitted without
    /// the release knowing; and at most one turn is in flight per slot: the
    /// caller reports its dispatch resolved (the A2A task reached a final
    /// state, or the submit failed) with [`Self::turn_resolved`] before the
    /// next one. Until then the slot is not freed.
    ///
    /// # Errors
    ///
    /// `slot` holds no attempt, a turn is still in flight, or the record
    /// can't be written (then nothing may be submitted).
    ///
    /// Open for the Mode 3 wiring: whoever sends the slot's turn with these
    /// credentials must confirm, as the shared agent's turns are
    /// (`OpenClawAdapter::ran_in_own_session`), that the turn's message is
    /// in this slot's own session (`session_key`) before passing on its
    /// result, and send a `messageId` of its own (as the shared agent's turns
    /// do). Nothing does yet.
    pub fn submit_credentials(&self, slot: &str) -> Result<SubmitCredentials, AdapterError> {
        let pool = self.slot_pool()?;
        let k = pool.index(slot)?;
        let epoch = pool.epoch();
        let mut states = lock(&pool.states);
        let State::Assigned { lease, turns, .. } = &mut states[k] else {
            return Err(slot_error(format!("{slot} holds no attempt")));
        };
        if turns.in_flight {
            return Err(slot_error(format!("{slot} already has a turn in flight")));
        }
        pool.record(lease, SlotRecordState::Bound, true, false)
            .map_err(|e| slot_error(format!("slot record: {e}")))?;
        *turns = Turns {
            submitted: Some(epoch),
            in_flight: true,
            before: turns.submitted,
        };
        let token = pool
            .peers
            .get(slot)
            .cloned()
            .ok_or_else(|| slot_error(format!("{slot} has no peer")))?;
        Ok(SubmitCredentials {
            peer: slot.to_owned(),
            token,
            context_id: lease.context_id.clone(),
            session_key: lease.session_key.clone(),
        })
    }

    /// The turn submitted with `session_key`'s credentials has resolved:
    /// its A2A task reached a final state (or the submit failed). Another
    /// turn may be submitted, and the slot may be freed.
    pub fn turn_resolved(&self, session_key: &str) {
        let Some(pool) = self.slots.as_ref() else {
            return;
        };
        for st in lock(&pool.states).iter_mut() {
            match st {
                State::Assigned { lease, turns, .. } if lease.session_key == session_key => {
                    turns.in_flight = false;
                }
                State::Freeing { key, turns, .. } if key == session_key => {
                    turns.in_flight = false;
                }
                State::Quarantined(q) if q.key.as_deref() == Some(session_key) => {
                    q.turns.in_flight = false;
                }
                _ => {}
            }
        }
    }

    /// The turn submitted with `session_key`'s credentials never left the
    /// connector (its own rate limiter or size limit stopped it before any
    /// byte was sent): no turn exists anywhere, so it is as if it was never
    /// submitted. The slot's record and turn state go back to what they were
    /// before [`Self::submit_credentials`], and the slot is not held for a
    /// session that cannot show. A send that left, whatever OpenClaw
    /// answered, is never reported here: it ends with [`Self::turn_resolved`]
    /// (or stays in flight), and the attempt's session may still show late.
    ///
    /// The slot's record is rewritten first; when that fails the turn is
    /// only resolved, so the slot stays quarantined at release (the safe
    /// direction), and `false` is returned.
    pub fn turn_not_sent(&self, session_key: &str) -> bool {
        let Some(pool) = self.slots.as_ref() else {
            return false;
        };
        let mut restored = false;
        let mut states = lock(&pool.states);
        for st in states.iter_mut() {
            match st {
                State::Assigned { lease, turns, .. }
                    if lease.session_key == session_key && turns.in_flight =>
                {
                    if pool
                        .record(lease, SlotRecordState::Bound, turns.before.is_some(), false)
                        .is_ok()
                    {
                        turns.submitted = turns.before;
                        restored = true;
                    }
                    turns.in_flight = false;
                }
                // Already being released: the release has looked at the
                // turn as submitted; it is only resolved.
                State::Freeing { key, turns, .. } if key == session_key => {
                    turns.in_flight = false;
                }
                State::Quarantined(q) if q.key.as_deref() == Some(session_key) => {
                    q.turns.in_flight = false;
                }
                _ => {}
            }
        }
        restored
    }

    /// Write `entry` as `slot`'s entry and `provider` as its provider
    /// (`None` removes the provider): one `config patch` of only
    /// `agents.entries.<slot>` and `models.providers.batonly-mode3-<k>`, so
    /// the entry and the model token it uses change together.
    async fn write_slot_entry(
        &self,
        slot: &str,
        entry: &Value,
        provider: Option<&Value>,
    ) -> Result<(), AdapterError> {
        let name = slot_provider_name(slot)
            .ok_or_else(|| AdapterError::Protocol(format!("{slot} is not a Mode 3 slot")))?;
        let mut entries = serde_json::Map::new();
        entries.insert(slot.to_owned(), entry.clone());
        let mut providers = serde_json::Map::new();
        providers.insert(name.clone(), provider.cloned().unwrap_or(Value::Null));
        let mut replace = vec![format!("agents.entries.{slot}")];
        if provider.is_some() {
            replace.push(format!("models.providers.{name}"));
        }
        self.control
            .patch_config(
                &json!({
                    "agents": { "entries": entries },
                    "models": { "providers": providers },
                }),
                &replace,
            )
            .await
    }

    /// Delete every session of the slot agent `slot` (§ 7.6): each one
    /// listed (`sessions.list` by agent, archived included; this catches
    /// any key on the agent, not only the attempt's), plus the attempt's own
    /// `key` (deleted even if missing: OpenClaw answers `deleted: false`).
    /// A running one is stopped first (`sessions.abort`); `sessions.delete`
    /// drains its queued work. Clean once a fresh list is empty and `key`
    /// reads as no session.
    ///
    /// Tries for `wait`: at least one pass, and, when the pass that reaches
    /// `wait` sent an abort, one more (after `stop_poll`). A session is
    /// deleted in the pass after the one that stopped it, and a slow call
    /// (each is a CLI run, up to its own `call_timeout`) must not run the
    /// wait out in between, or the stopped session would be left behind.
    /// So the purge ends at most one `stop_poll` and one pass after the
    /// pass that reached `wait`. An abort sent again in that last pass (the
    /// session still ran, `REABORT_EVERY` later) gets no deleting
    /// pass: the session is left, the purge isn't clean, and the slot is
    /// quarantined.
    async fn purge_slot(&self, slot: &str, key: Option<&str>, wait: Duration) -> Purge {
        let deadline = tokio::time::Instant::now() + wait;
        let mut aborted: Option<tokio::time::Instant> = None;
        let mut seen = false;
        // The one pass past the deadline was used.
        let mut extra = false;
        loop {
            let mut ok = true;
            let mut busy = false;
            // No abort went out in this pass: nothing it stopped is still
            // waiting for the pass that deletes it.
            let mut checked = true;
            let mut keys = if let Ok(k) = self.control.list_sessions(slot).await {
                k
            } else {
                ok = false;
                Vec::new()
            };
            if let Some(k) = key {
                if keys.iter().any(|x| x == k) {
                    seen = true;
                } else {
                    keys.push(k.to_owned());
                }
            }
            let abort_due = aborted.is_none_or(|at| at.elapsed() >= super::REABORT_EVERY);
            for k in &keys {
                match self.control.chat_history(k, SESSION_READ).await {
                    Ok(Some(h)) => {
                        if Some(k.as_str()) == key {
                            seen = true;
                        }
                        if super::session::session_active(&h) != Some(false) {
                            busy = true;
                            if abort_due {
                                if let Err(e) = self.control.abort_session(slot, k, None).await {
                                    batonly_core::elog!(
                                        "batonly-connector: warning: OpenClaw did not stop a session of Mode 3 slot {slot}: {}",
                                        batonly_core::log::untrusted(&e.to_string())
                                    );
                                }
                                aborted = Some(tokio::time::Instant::now());
                                checked = false;
                            }
                            continue;
                        }
                    }
                    Ok(None) => {}
                    Err(_) => {
                        ok = false;
                        continue;
                    }
                }
                match self.control.delete_session(slot, k).await {
                    Ok(v) if v.get("ok") != Some(&Value::Bool(false)) => {}
                    _ => ok = false,
                }
            }
            if ok && !busy {
                let none_listed =
                    matches!(self.control.list_sessions(slot).await, Ok(l) if l.is_empty());
                let key_gone = match key {
                    Some(k) => matches!(self.control.chat_history(k, SESSION_READ).await, Ok(None)),
                    None => true,
                };
                if none_listed && key_gone {
                    return Purge { clean: true, seen };
                }
            }
            if tokio::time::Instant::now() >= deadline {
                if checked || extra {
                    return Purge { clean: false, seen };
                }
                extra = true;
            }
            tokio::time::sleep(self.cfg.stop_poll).await;
        }
    }

    /// Free the quarantined slots that are clean now (§ 7.6): first, a
    /// quarantined slot whose entry isn't idle yet is written idle; then,
    /// after the recovery window, every quarantined slot's sessions are
    /// stopped and deleted again ([`Self::purge_slot`]; also while its
    /// turn's dispatch is in flight, so a session that shows late doesn't
    /// stay until the dispatch resolves), and each slot left clean whose
    /// dispatch had resolved before that purge began (and, if its attempt's
    /// session never showed after a submit, a new gateway process seen
    /// since) is freed; one that resolved later is freed by the next
    /// recheck. One
    /// recheck runs at a time, nothing runs while the template write waits
    /// for the gateway's version, and a slot is freed only if it is still
    /// the same quarantine under the config lock. Called before every
    /// assignment; the orphan sweep (wiring PR) calls it too.
    pub async fn recheck_quarantined(&self) {
        let Ok(pool) = self.slot_pool() else {
            return;
        };
        if self.deferred.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let _one = pool.recheck.lock().await;
        // Cut off what an earlier connector left assigned.
        let unwritten: Vec<(usize, u64)> = lock(&pool.states)
            .iter()
            .enumerate()
            .filter_map(|(k, s)| match s {
                State::Quarantined(q) if q.entry.is_some() => Some((k, q.id)),
                _ => None,
            })
            .collect();
        for (k, id) in unwritten {
            let slot = pool.ids[k].clone();
            let _guard = self.config_lock.lock().await;
            let idle = pool.rules.idle(&slot);
            if self.write_slot_entry(&slot, &idle, None).await.is_err() {
                continue;
            }
            // The file must hold exactly the idle entry and no provider
            // now. The kept entry and provider are given up only after that
            // is confirmed (never before: until then the slot still names
            // its workspace, which the sweep must leave alone); otherwise
            // the write is tried again at the next recheck.
            if self.confirm_idle(&slot).await.is_ok()
                && let State::Quarantined(q) = &mut lock(&pool.states)[k]
                && q.id == id
            {
                q.entry = None;
                q.provider = None;
            }
        }
        if pool.fenced() {
            return;
        }
        let candidates: Vec<(usize, Quarantine)> = lock(&pool.states)
            .iter()
            .enumerate()
            .filter_map(|(k, s)| match s {
                State::Quarantined(q) if q.entry.is_none() => Some((k, q.clone())),
                _ => None,
            })
            .collect();
        for (k, q) in candidates {
            let slot = pool.ids[k].clone();
            // As it is when its purge begins.
            let q = match &lock(&pool.states)[k] {
                State::Quarantined(cur) if cur.id == q.id => cur.clone(),
                _ => continue,
            };
            // The gateway processes seen when the purge begins.
            let epoch = pool.epoch();
            let p = self
                .purge_slot(&slot, q.key.as_deref(), Duration::ZERO)
                .await;
            if p.clean && (p.seen || q.seen) {
                pool.record_deleted(&slot);
                if let State::Quarantined(cur) = &mut lock(&pool.states)[k]
                    && cur.id == q.id
                {
                    cur.seen = true;
                }
            }
            let _guard = self.config_lock.lock().await;
            let cur = match &lock(&pool.states)[k] {
                State::Quarantined(cur) if cur.id == q.id => cur.clone(),
                _ => continue,
            };
            // Only on a purge that began with the dispatch resolved: one
            // in flight then can create its session after the purge read
            // the slot, and resolve before the lock above was taken. The
            // next recheck frees such a slot.
            if !dispatch_over(q.turns, epoch)
                || pool.fenced()
                || !may_free(p, cur.turns, cur.seen, pool.epoch())
            {
                continue;
            }
            if pool.registry.remove_slot(&slot).is_ok() {
                lock(&pool.states)[k] = State::Free;
            }
        }
    }

    /// A free slot whose agent has no session at all (§ 7.6): a free slot
    /// with one left is quarantined and the next is tried. Called under
    /// the config lock.
    async fn take_clean_free_slot(&self, pool: &SlotPool) -> Result<usize, AdapterError> {
        loop {
            let k = {
                let states = lock(&pool.states);
                states
                    .iter()
                    .position(|s| matches!(s, State::Free))
                    .ok_or_else(|| slot_error("no free slot"))?
            };
            let slot = &pool.ids[k];
            if self.purge_slot(slot, None, Duration::ZERO).await.clean {
                return Ok(k);
            }
            batonly_core::elog!(
                "batonly-connector: warning: Mode 3 slot {slot} still has sessions; it is quarantined until they are deleted"
            );
            lock(&pool.states)[k] = State::Quarantined(Quarantine {
                id: pool.quarantine_id(),
                key: None,
                entry: None,
                provider: None,
                turns: Turns::default(),
                seen: false,
            });
        }
    }

    /// Put `req`'s attempt in a free slot (§ 7.2 step 4): make sure the slot
    /// agent has no session at all (a slot with one left is quarantined and
    /// the next is tried), build the attempt's workspace from the approved
    /// template, record the slot ahead (not served yet), write only the
    /// slot's entry, then read it back (the file and `config.get`,
    /// exactly), check `sandbox explain` and `tools.catalog`, and bind the
    /// slot (the wrapper serves the attempt from then on). Needs the Mode 2
    /// proxy (the slot's model). On failure the slot is written idle again
    /// and freed (quarantined if that write fails too), and the workspace
    /// removed. Turns are submitted with [`Self::submit_credentials`].
    ///
    /// # Errors
    ///
    /// No slot free ([`AdapterError::Unavailable`]), no Mode 2 proxy, the
    /// template not approved as it is, or a write or check that failed.
    pub async fn assign_slot(&self, req: &SlotRequest<'_>) -> Result<SlotLease, AdapterError> {
        let pool = self.slot_pool()?;
        if pool.rules.model.is_none() || pool.rules.proxy_url.is_none() {
            return Err(slot_error(
                "Mode 3 needs the Mode 2 proxy as the slot's model",
            ));
        }
        if req.attempt.as_str() == IDLE_ATTEMPT {
            return Err(slot_error("the attempt name is reserved"));
        }
        // Only the reviewed release, whatever B's opt-in for Modes 1 and 2
        // says (§ 7.2 step 5).
        if let Some(why) = self.mode3_release_problem() {
            return Err(refused_slot("", &why));
        }
        self.recheck_quarantined().await;
        let _guard = self.config_lock.lock().await;
        if self.deferred.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(super::unreachable(
                "OpenClaw gateway has not reported its version yet; no slot is written before it does",
            ));
        }
        let k = self.take_clean_free_slot(pool).await?;
        let slot = pool.ids[k].clone();
        let (model_ref, provider) = self.attempt_model(pool, &slot, req.model_token)?;
        let (workspace, skills) = build_workspace(pool, req)?;
        let context_id = pool.fresh_context();
        let lease = SlotLease {
            slot: slot.clone(),
            attempt: req.attempt.clone(),
            task: req.task.to_owned(),
            session_key: session_key(&slot, &slot, &context_id),
            context_id,
            workspace: workspace.clone(),
        };
        let entry = assigned_entry(&Assigned {
            attempt: req.attempt.clone(),
            workspace: workspace.to_string_lossy().into_owned(),
            wrapper: pool.rules.wrapper.clone(),
            model_ref,
            skills,
        });
        // The entry must be one the verifier accepts.
        if pool.rules.shape(&slot, Some(&entry))
            != Ok(SlotShape::Assigned {
                attempt: req.attempt.clone(),
                task: req.task.to_owned(),
            })
        {
            remove_workspace(pool, req.task);
            return Err(slot_error("the assigned entry fails its own shape check"));
        }
        lock(&pool.states)[k] = State::Assigning(entry.clone(), provider.clone());
        let done = async {
            pool.record(&lease, SlotRecordState::Assigning, false, false)
                .map_err(|e| slot_error(format!("slot record: {e}")))?;
            self.write_slot_entry(&slot, &entry, Some(&provider))
                .await?;
            self.check_assigned(&slot, &entry, &provider).await?;
            pool.record(&lease, SlotRecordState::Bound, false, false)
                .map_err(|e| slot_error(format!("slot record: {e}")))
        }
        .await;
        match done {
            Ok(()) => {
                lock(&pool.states)[k] = State::Assigned {
                    lease: lease.clone(),
                    entry,
                    provider,
                    turns: Turns::default(),
                };
                Ok(lease)
            }
            Err(e) => {
                self.undo_assignment(pool, k, &lease, entry, provider).await;
                Err(e)
            }
        }
    }

    /// The model reference and the provider of `slot` for an attempt's own
    /// `token` (§ 7.2 step 4).
    ///
    /// # Errors
    ///
    /// The token is not a plain one, or it is the long-lived Mode 2
    /// profile token (which never reaches a slot).
    fn attempt_model(
        &self,
        pool: &SlotPool,
        slot: &str,
        token: &str,
    ) -> Result<(String, Value), AdapterError> {
        let (Some(model_ref), Some(provider)) = (
            pool.rules
                .model
                .as_deref()
                .and_then(|m| slot_model_ref(slot, m)),
            pool.rules.provider(slot, token),
        ) else {
            return Err(slot_error("the attempt's model token is not a plain token"));
        };
        if self
            .cfg
            .mode2
            .as_ref()
            .is_some_and(|e| e.profile_token.expose() == token)
        {
            return Err(slot_error(
                "the attempt's model token is the long-lived Mode 2 token",
            ));
        }
        Ok((model_ref, provider))
    }

    /// An assignment of slot `k` failed after its entry may have been
    /// written (no turn was submitted, so no session can run in the slot):
    /// write the slot idle again and free it, or quarantine it with its
    /// entry and provider when that write cannot be confirmed. The
    /// attempt's workspace goes only once the slot no longer names it (else
    /// the sweep removes it after a recheck wrote the slot idle).
    async fn undo_assignment(
        &self,
        pool: &SlotPool,
        k: usize,
        lease: &SlotLease,
        entry: Value,
        provider: Value,
    ) {
        let slot = &lease.slot;
        let idle = pool.rules.idle(slot);
        // Confirmed as a release confirms it: while the slot is still
        // `Assigning` the template accepts the assigned entry too, so only
        // the file holding exactly the idle entry and no provider counts.
        let back = self.write_slot_entry(slot, &idle, None).await.is_ok()
            && self.confirm_idle(slot).await.is_ok();
        if back && pool.registry.remove_slot(slot).is_ok() {
            lock(&pool.states)[k] = State::Free;
        } else {
            let _ = pool.record(lease, SlotRecordState::Quarantined, false, false);
            lock(&pool.states)[k] = State::Quarantined(Quarantine {
                id: pool.quarantine_id(),
                key: Some(lease.session_key.clone()),
                entry: (!back).then_some(entry),
                provider: (!back).then_some(provider),
                turns: Turns::default(),
                seen: false,
            });
        }
        if back {
            remove_workspace(pool, &lease.task);
        }
    }

    /// The read-back of an assigned slot (§ 7.2 step 5, § 7.4, #588).
    async fn check_assigned(
        &self,
        slot: &str,
        entry: &Value,
        provider: &Value,
    ) -> Result<(), AdapterError> {
        let refused = |why: String| refused_slot(slot, &why);
        let pname = slot_provider_name(slot)
            .ok_or_else(|| refused("it is not a slot of the pool".into()))?;
        let at = format!("/models/providers/{pname}");
        // The file: the whole template, and this entry and provider exactly.
        self.verify_now_blocking()
            .await
            .map_err(|e| refused(e.to_string()))?;
        let (_, file) =
            super::read_config(&self.cfg.config_path).map_err(|e| refused(e.to_string()))?;
        if file.pointer(&format!("/agents/entries/{slot}")) != Some(entry) {
            return Err(refused("the config file holds another entry".into()));
        }
        if file.pointer(&at) != Some(provider) {
            return Err(refused(
                "the config file holds another model provider for the slot".into(),
            ));
        }
        // What the gateway runs.
        let live = self.control.live_config().await?;
        if live.pointer(&format!("/agents/entries/{slot}")) != Some(entry) {
            return Err(refused(format!(
                "the gateway runs another entry ({})",
                differing_fields(entry, live.pointer(&format!("/agents/entries/{slot}")))
            )));
        }
        let view = super::shared_config::live_provider_view;
        if live.pointer(&at).map(view) != Some(view(provider)) {
            return Err(refused(
                "the gateway runs another model provider for the slot".into(),
            ));
        }
        let pool = self.slot_pool()?;
        // With copies, their part of the live config is checked and taken
        // out first (the config lock is held: the template is this state's).
        let live = self
            .live_without_copies(live)
            .map_err(|e| refused(e.to_string()))?;
        check_slots(
            &live,
            &self.cfg.agent_id,
            &pool.template(),
            self.heartbeat_era(),
            true,
        )
        .map_err(|e| refused(e.to_string()))?;
        let explain = self.control.sandbox_explain(slot).await?;
        check_explain(slot, &explain).map_err(refused)?;
        let catalog = self.control.tools_catalog(slot).await?;
        check_catalog(slot, &catalog).map_err(refused)?;
        // #588: the skills the gateway resolves for the slot agent must be
        // exactly the approved list (from the entry's `skills`), each from
        // the attempt workspace. For slots, count every eligible skill
        // (not blocked by the agent filter) rather than only modelVisible
        // ones, because OpenClaw exempts workshop skills from the filter.
        let status = self
            .control
            .skills_status(slot)
            .await
            .map_err(|e| refused(format!("skills.status: {e}")))?;
        let visible = super::slot_eligible_skills(&status)
            .map_err(|e| refused(format!("skills.status: {e}")))?;
        let Some(approved) = entry.get("skills").and_then(Value::as_array) else {
            return Err(refused("the entry has no skills list".into()));
        };
        let approved_names: Vec<&str> = approved.iter().filter_map(Value::as_str).collect();
        if approved_names.len() != approved.len() {
            return Err(refused("the entry's skills list holds a non-name".into()));
        }
        let ws = entry
            .get("workspace")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let skills_dir = PathBuf::from(ws).join("skills");
        let problems = super::skill_catalog_problems(&visible, &approved_names, &skills_dir);
        if !problems.is_empty() {
            return Err(refused(format!(
                "the slot's skills are not exactly the approved list ({})",
                problems.join(", ")
            )));
        }
        // The slot agent's workshop directory must be empty: OpenClaw
        // exempts workshop skills from the agent filter, so one there
        // would reach the model outside the approved list (#427).
        let state_dir = self
            .cfg
            .resolved_state_dir()
            .map_err(|e| refused(format!("workshop: {e}")))?;
        crate::shared_skills::check_openclaw_workshop(&state_dir, slot)
            .map_err(|e| refused(format!("workshop: {e}")))?;
        Ok(())
    }

    /// The purge of a slot being released (slot `k`, in `State::Freeing`,
    /// its attempt's session `key`), and whether the turn's dispatch had
    /// resolved when the last purge began. One in flight then can create
    /// its session after the purge read the slot, and resolve before the
    /// release takes the config lock, so the slot is freed only when this
    /// is true. A dispatch that resolves during the purge (a cancelled
    /// turn's usually does) gets one more purge, without waiting, begun
    /// after it.
    async fn purge_released(&self, pool: &SlotPool, k: usize, key: &str) -> (Purge, bool) {
        let slot = &pool.ids[k];
        let in_flight = || match &lock(&pool.states)[k] {
            State::Freeing { turns, .. } => turns.in_flight,
            _ => true,
        };
        let resolved = !in_flight();
        let p = self.purge_slot(slot, Some(key), self.cfg.stop_wait).await;
        if resolved || in_flight() {
            return (p, resolved);
        }
        let again = self.purge_slot(slot, Some(key), Duration::ZERO).await;
        (
            Purge {
                clean: again.clean,
                seen: p.seen || again.seen,
            },
            true,
        )
    }

    /// Give `slot` back at the end of its attempt (§ 7.6 step 5): unbind it
    /// (the wrapper refuses its calls from now on), write it idle **first**
    /// (a run that starts late, a resumed or queued one, sees no attempt
    /// sandbox, no proxy model and no workspace), then stop and delete
    /// every session of the slot agent ([`Self::purge_slot`], for
    /// `stop_wait`, then at most one more pass, which deletes what the last
    /// abort stopped), and free the slot. When a turn's dispatch resolves
    /// ([`Self::turn_resolved`]) during that purge, the slot is purged once
    /// more without waiting: the dispatch may have created its session
    /// after the purge read the slot. It is quarantined instead when a
    /// session is left, a turn's dispatch hasn't resolved or resolved only
    /// after the last purge began, the attempt's session never showed after
    /// a submit, the unbinding wasn't recorded, or the recovery window is
    /// open (checked under the config lock). The attempt's workspace is
    /// removed once the slot is confirmed idle; when the idle write failed
    /// it stays for the sweep.
    ///
    /// # Errors
    ///
    /// `slot` holds no assigned attempt, or the idle write failed (the slot
    /// is then quarantined with its entry, and a later
    /// [`Self::recheck_quarantined`] retries).
    pub async fn release_slot(&self, slot: &str) -> Result<SlotRelease, AdapterError> {
        let pool = self.slot_pool()?;
        let k = pool.index(slot)?;
        let (lease, entry, provider, submitted) = {
            let mut states = lock(&pool.states);
            let State::Assigned {
                lease,
                entry,
                provider,
                turns,
            } = &states[k]
            else {
                return Err(slot_error(format!("{slot} holds no attempt")));
            };
            let out = (
                lease.clone(),
                entry.clone(),
                provider.clone(),
                turns.submitted.is_some(),
            );
            states[k] = State::Freeing {
                entry: entry.clone(),
                provider: provider.clone(),
                key: lease.session_key.clone(),
                turns: *turns,
            };
            out
        };
        let unbound = match pool.record(&lease, SlotRecordState::Freeing, submitted, false) {
            Ok(()) => true,
            Err(e) => {
                batonly_core::elog!(
                    "batonly-connector: Mode 3 slot {slot} could not be unbound ({e}); it is quarantined"
                );
                false
            }
        };
        let written = {
            let _guard = self.config_lock.lock().await;
            let idle = pool.rules.idle(slot);
            let w = self.write_slot_entry(slot, &idle, None).await;
            match w {
                Err(e) => Err(e),
                // The file must hold the idle entry and no provider now.
                Ok(()) => self.confirm_idle(slot).await,
            }
        };
        let (p, resolved) = self.purge_released(pool, k, &lease.session_key).await;
        // The workspace goes only once the slot is confirmed idle: until
        // then the entry OpenClaw may still run names it. One left here is
        // removed by the sweep ([`SlotPool::sweep_workspaces`]) after a
        // recheck wrote the slot idle.
        if written.is_ok() {
            remove_workspace(pool, &lease.task);
        }
        if p.clean && p.seen && unbound {
            let _ = pool.record(&lease, SlotRecordState::Freeing, submitted, true);
        }
        let _guard = self.config_lock.lock().await;
        let turns = match &lock(&pool.states)[k] {
            State::Freeing { turns, .. } => *turns,
            _ => Turns {
                submitted: Some(0),
                in_flight: true,
                before: None,
            },
        };
        let free = written.is_ok()
            && unbound
            && resolved
            && !pool.fenced()
            && may_free(p, turns, false, pool.epoch());
        if free && pool.registry.remove_slot(slot).is_ok() {
            lock(&pool.states)[k] = State::Free;
            return Ok(SlotRelease::Freed);
        }
        let _ = pool.record(
            &lease,
            SlotRecordState::Quarantined,
            submitted,
            p.clean && p.seen,
        );
        lock(&pool.states)[k] = State::Quarantined(Quarantine {
            id: pool.quarantine_id(),
            key: Some(lease.session_key.clone()),
            entry: written.is_err().then_some(entry),
            provider: written.is_err().then_some(provider),
            turns,
            seen: p.clean && p.seen,
        });
        match written {
            Ok(()) => {
                if !p.clean || turns.in_flight {
                    batonly_core::elog!(
                        "batonly-connector: warning: Mode 3 slot {slot} still has a session or a turn in flight; it is quarantined until it is clean"
                    );
                }
                Ok(SlotRelease::Quarantined)
            }
            Err(e) => Err(e),
        }
    }
}

#[cfg(unix)]
fn build_workspace(
    pool: &SlotPool,
    req: &SlotRequest<'_>,
) -> Result<(PathBuf, Vec<String>), AdapterError> {
    crate::mode3::openclaw_workspace::build(
        &pool.rules.data_dir,
        &pool.connector_dir,
        req.agent,
        req.task,
    )
    .map(|b| (b.path, b.skills))
    .map_err(slot_error)
}

#[cfg(not(unix))]
fn build_workspace(
    _pool: &SlotPool,
    _req: &SlotRequest<'_>,
) -> Result<(PathBuf, Vec<String>), AdapterError> {
    Err(slot_error("Mode 3 with B on Windows is deferred"))
}

#[cfg(unix)]
fn remove_workspace(pool: &SlotPool, task: &str) {
    if let Err(e) = crate::mode3::openclaw_workspace::remove(&pool.rules.data_dir, task) {
        batonly_core::elog!("batonly-connector: warning: {e}");
    }
}

#[cfg(not(unix))]
fn remove_workspace(_pool: &SlotPool, _task: &str) {}

#[cfg(test)]
#[allow(clippy::many_single_char_names, clippy::too_many_lines)]
mod tests {
    use super::*;

    /// A named change to an entry or config.
    type Case = (&'static str, Box<dyn Fn(&mut Value)>);

    const WRAPPER: &str = "/opt/batonly/bin/batonly-ssh";

    fn rules() -> ShapeRules {
        ShapeRules {
            data_dir: "/d".into(),
            wrapper: WRAPPER.into(),
            model: Some("openai/gpt-4o-mini".into()),
            proxy_url: Some("http://127.0.0.1:18791/v1".into()),
        }
    }

    /// The attempt's model token in these tests.
    const TOKEN: &str = "btyp_attempt-token-1";

    /// Slot 0's provider for [`TOKEN`].
    fn provider0() -> Value {
        rules().provider("rh-slot-0", TOKEN).unwrap()
    }

    fn assigned(attempt: &str, task: &str) -> Value {
        assigned_with_skills(attempt, task, vec!["greet".into()])
    }

    fn assigned_with_skills(attempt: &str, task: &str, skills: Vec<String>) -> Value {
        assigned_entry(&Assigned {
            attempt: AttemptName::new(attempt).unwrap(),
            workspace: format!("/d/mode3/{task}/openclaw"),
            wrapper: WRAPPER.into(),
            model_ref: "batonly-mode3-0/openai/gpt-4o-mini".into(),
            skills,
        })
    }

    /// The token is allowed only at the slot's own `apiKey` path, compared
    /// by path segments: a key that is literally named like the joined path
    /// is somewhere else, and is found.
    #[test]
    fn the_token_is_found_outside_the_slots_own_path_by_segments() {
        let own = ["models", "providers", "batonly-mode3-0", "apiKey"];
        let real =
            serde_json::json!({"models": {"providers": {"batonly-mode3-0": {"apiKey": TOKEN}}}});
        assert_eq!(find_token(&real, TOKEN, &own, &mut Vec::new()), None);
        // A key literally named `providers.batonly-mode3-0` under `models`.
        let fake = serde_json::json!({"models": {"providers.batonly-mode3-0": {"apiKey": TOKEN}}});
        assert_eq!(
            find_token(&fake, TOKEN, &own, &mut Vec::new()).as_deref(),
            Some("models.providers.batonly-mode3-0.apiKey")
        );
        // The own path holding more than the token is found too.
        let more = serde_json::json!({"models": {"providers": {"batonly-mode3-0": {"apiKey": format!("Bearer {TOKEN}")}}}});
        assert!(find_token(&more, TOKEN, &own, &mut Vec::new()).is_some());
    }

    #[test]
    fn constants_match_the_workspace_module() {
        #[cfg(unix)]
        {
            assert_eq!(ATTEMPTS_DIR, crate::mode3::openclaw_workspace::ATTEMPTS_DIR);
            assert_eq!(
                WORKSPACE_DIR,
                crate::mode3::openclaw_workspace::WORKSPACE_DIR
            );
        }
        assert_eq!(slot_id(3), "rh-slot-3");
        assert_eq!(slot_index(&slot_id(3)), Some(3));
    }

    /// § 7.4: the allowlist is exactly the seven tools; the deny list has
    /// every name the spec lists, none of the allowed tools, and every
    /// reviewed tool besides.
    #[test]
    fn the_tool_lists() {
        let deny = slot_deny_list();
        for t in [
            "group:automation",
            "group:nodes",
            "cron",
            "gateway",
            "nodes",
            "web_fetch",
            "web_search",
            "browser",
            "image",
            "pdf",
            "view_image",
            "message",
            "sessions_spawn",
            "subagents",
            "plugins",
            "group:plugins",
            "bundle-mcp",
            "tool_search",
            "dispatch_action",
        ] {
            assert!(deny.contains(&t), "{t}");
        }
        for t in SLOT_TOOLS {
            assert!(!deny.contains(t), "{t}");
        }
        for t in OPENCLAW_REVIEWED_DENY {
            assert!(SLOT_TOOLS.contains(t) || deny.contains(t), "{t}");
        }
        assert!(!deny.contains(&"group:fs") && !deny.contains(&"group:runtime"));
        let set: BTreeSet<_> = deny.iter().collect();
        assert_eq!(set.len(), deny.len(), "no duplicates");
        assert_eq!(idle_deny_list()[0], "*");
    }

    #[test]
    fn the_assigned_entry() {
        let e = assigned("a1", "t1");
        assert_eq!(e["sandbox"]["mode"], "all");
        assert_eq!(e["sandbox"]["backend"], "ssh");
        assert_eq!(e["sandbox"]["scope"], "session");
        assert_eq!(e["sandbox"]["workspaceAccess"], "none");
        let ssh = e["sandbox"]["ssh"].as_object().unwrap();
        let mut keys: Vec<&String> = ssh.keys().collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "command",
                "strictHostKeyChecking",
                "target",
                "updateHostKeys",
                "workspaceRoot"
            ],
            "no key material"
        );
        assert_eq!(ssh["target"], "batonly@rh-a1");
        assert_eq!(ssh["workspaceRoot"], REMOTE_WORKSPACE_ROOT);
        assert_eq!(ssh["command"], WRAPPER);
        assert_eq!(ssh["strictHostKeyChecking"], true);
        assert_eq!(ssh["updateHostKeys"], false);
        assert_eq!(e["tools"]["allow"], json!(SLOT_TOOLS));
        assert_eq!(e["tools"]["sandbox"]["tools"]["allow"], json!(SLOT_TOOLS));
        assert_eq!(e["tools"]["elevated"], json!({"enabled": false}));
        assert_eq!(
            e["model"],
            json!({"primary": "batonly-mode3-0/openai/gpt-4o-mini", "fallbacks": []})
        );
        // #588: the skills list.
        assert_eq!(e["skills"], json!(["greet"]));
        let no_skills = assigned_with_skills("a1", "t1", vec![]);
        assert_eq!(no_skills["skills"], json!([]));
        let idle = rules().idle("rh-slot-0");
        // A host path, in the platform's own form (backslashes on Windows).
        let want = Path::new("/d").join(IDLE_DIR).join("rh-slot-0");
        assert_eq!(idle["workspace"], want.to_string_lossy().as_ref());
        assert_eq!(idle["sandbox"]["ssh"]["target"], "batonly@rh-idle");
        assert_eq!(
            idle["model"],
            json!({"primary": IDLE_MODEL, "fallbacks": []})
        );
        assert_eq!(idle["tools"]["deny"][0], "*");
        assert!(idle["tools"].get("allow").is_none());
        // #588: idle has skills: [].
        assert_eq!(idle["skills"], json!([]));
    }

    /// Add `tool` to the list at `at` (made if absent).
    fn push(e: &mut Value, at: &str, tool: &str) {
        if let Some(a) = e.pointer_mut(at).and_then(Value::as_array_mut) {
            a.push(json!(tool));
        } else {
            let (parent, key) = at.rsplit_once('/').unwrap();
            e.pointer_mut(parent).unwrap()[key] = json!([tool]);
        }
    }

    /// Only the two shapes: anything widened (or just different) is
    /// refused.
    #[test]
    fn only_the_two_shapes_are_accepted() {
        let r = rules();
        assert_eq!(
            r.shape("rh-slot-0", Some(&r.idle("rh-slot-0"))),
            Ok(SlotShape::Idle)
        );
        let a = assigned("a1", "t1");
        assert_eq!(
            r.shape("rh-slot-0", Some(&a)),
            Ok(SlotShape::Assigned {
                attempt: AttemptName::new("a1").unwrap(),
                task: "t1".into()
            })
        );
        // #588: an assigned entry with no skills is accepted too.
        let no_skills = assigned_with_skills("a1", "t1", vec![]);
        assert_eq!(
            r.shape("rh-slot-0", Some(&no_skills)),
            Ok(SlotShape::Assigned {
                attempt: AttemptName::new("a1").unwrap(),
                task: "t1".into()
            })
        );
        // Another slot's idle entry, a missing entry.
        assert!(r.shape("rh-slot-0", Some(&r.idle("rh-slot-1"))).is_err());
        assert!(r.shape("rh-slot-0", None).is_err());
        // No Mode 2 model: no assigned shape.
        let no_model = ShapeRules {
            model: None,
            ..rules()
        };
        assert!(no_model.shape("rh-slot-0", Some(&a)).is_err());
        let widened: Vec<Case> = vec![
            (
                "elevated on",
                Box::new(|e| e["tools"]["elevated"] = json!({"enabled": true})),
            ),
            (
                "elevated absent",
                Box::new(|e| {
                    e["tools"].as_object_mut().unwrap().remove("elevated");
                }),
            ),
            (
                "extra tool",
                Box::new(|e| push(e, "/tools/allow", "web_fetch")),
            ),
            (
                "extra sandbox tool",
                Box::new(|e| push(e, "/tools/sandbox/tools/allow", "browser")),
            ),
            (
                "deny shortened",
                Box::new(|e| {
                    e["tools"]["deny"].as_array_mut().unwrap().pop();
                }),
            ),
            (
                "alsoAllow",
                Box::new(|e| e["tools"]["alsoAllow"] = json!(["message"])),
            ),
            (
                "identityData",
                Box::new(|e| {
                    e["sandbox"]["ssh"]["identityData"] =
                        json!("-----BEGIN OPENSSH PRIVATE KEY-----");
                }),
            ),
            (
                "knownHostsData",
                Box::new(|e| e["sandbox"]["ssh"]["knownHostsData"] = json!("x")),
            ),
            (
                "identityFile",
                Box::new(|e| e["sandbox"]["ssh"]["identityFile"] = json!("/k")),
            ),
            (
                "other command",
                Box::new(|e| e["sandbox"]["ssh"]["command"] = json!("ssh")),
            ),
            (
                "strict off",
                Box::new(|e| e["sandbox"]["ssh"]["strictHostKeyChecking"] = json!(false)),
            ),
            (
                "update host keys",
                Box::new(|e| e["sandbox"]["ssh"]["updateHostKeys"] = json!(true)),
            ),
            (
                "other root",
                Box::new(|e| e["sandbox"]["ssh"]["workspaceRoot"] = json!("/")),
            ),
            (
                "other user",
                Box::new(|e| e["sandbox"]["ssh"]["target"] = json!("root@rh-a1")),
            ),
            (
                "idle target",
                Box::new(|e| e["sandbox"]["ssh"]["target"] = json!("batonly@rh-idle")),
            ),
            (
                "bad target",
                Box::new(|e| e["sandbox"]["ssh"]["target"] = json!("batonly@evil.example")),
            ),
            (
                "mode non-main",
                Box::new(|e| e["sandbox"]["mode"] = json!("non-main")),
            ),
            (
                "mode off",
                Box::new(|e| e["sandbox"]["mode"] = json!("off")),
            ),
            (
                "docker",
                Box::new(|e| e["sandbox"]["backend"] = json!("docker")),
            ),
            (
                "workspace access",
                Box::new(|e| e["sandbox"]["workspaceAccess"] = json!("rw")),
            ),
            (
                "scope shared",
                Box::new(|e| e["sandbox"]["scope"] = json!("shared")),
            ),
            (
                "docker binds",
                Box::new(|e| e["sandbox"]["docker"] = json!({"binds": ["/:/host"]})),
            ),
            (
                "workspace elsewhere",
                Box::new(|e| e["workspace"] = json!("/Users/b/notes")),
            ),
            (
                "workspace traversal",
                Box::new(|e| e["workspace"] = json!("/d/mode3/../x/openclaw")),
            ),
            (
                "B's model",
                Box::new(|e| e["model"] = json!({"primary": "openai/gpt-4o", "fallbacks": []})),
            ),
            (
                "fallbacks",
                Box::new(|e| e["model"]["fallbacks"] = json!(["openai/gpt-4o"])),
            ),
            (
                "heartbeat",
                Box::new(|e| e["heartbeat"] = json!({"every": "30m"})),
            ),
            ("default flag", Box::new(|e| e["default"] = json!(true))),
            // #588: a skills key that is not valid.
            (
                "skills non-list",
                Box::new(|e| e["skills"] = json!("greet")),
            ),
            (
                "skills duplicate",
                Box::new(|e| e["skills"] = json!(["greet", "greet"])),
            ),
            ("skills non-string", Box::new(|e| e["skills"] = json!([42]))),
            (
                "skills unsorted",
                Box::new(|e| e["skills"] = json!(["greet", "alpha"])),
            ),
            (
                "skills invalid name",
                Box::new(|e| e["skills"] = json!(["Greet"])),
            ),
            (
                "skills absent",
                Box::new(|e| {
                    e.as_object_mut().unwrap().remove("skills");
                }),
            ),
        ];
        for (what, f) in &widened {
            let mut e = a.clone();
            f(&mut e);
            assert!(r.shape("rh-slot-0", Some(&e)).is_err(), "assigned, {what}");
            let mut i = r.idle("rh-slot-0");
            f(&mut i);
            if i != r.idle("rh-slot-0") {
                assert!(r.shape("rh-slot-0", Some(&i)).is_err(), "idle, {what}");
            }
        }
    }

    /// The pool's template: slot 0 has [`provider0`] exactly when its first
    /// acceptable entry is not the idle one (as [`SlotPool::template`]
    /// pairs them), slot 1 has none.
    fn template(accept0: Vec<Value>, accept1: Vec<Value>) -> SlotTemplate {
        let idle0 = rules().idle("rh-slot-0");
        let prov0 = match accept0.as_slice() {
            [e] if *e == idle0 => vec![None],
            [_] => vec![Some(provider0())],
            [e, ..] if *e == idle0 => vec![None, Some(provider0())],
            _ => vec![Some(provider0()), None],
        };
        SlotTemplate {
            entries: vec![("rh-slot-0".into(), accept0), ("rh-slot-1".into(), accept1)],
            peers: BTreeMap::from([
                ("rh-slot-0".to_owned(), "a".repeat(64)),
                ("rh-slot-1".to_owned(), "b".repeat(64)),
            ]),
            providers: vec![
                ("batonly-mode3-0".to_owned(), prov0),
                ("batonly-mode3-1".to_owned(), vec![None]),
            ],
        }
    }

    fn config(t: &SlotTemplate) -> Value {
        let mut entries = serde_json::Map::new();
        entries.insert("main".into(), json!({"workspace": "/b/ws"}));
        entries.insert(
            "shared".into(),
            json!({"workspace": "/c/batonly-shared/shared"}),
        );
        let mut bindings = vec![json!({"agentId": "main", "match": {"channel": "telegram"}})];
        let mut peers = serde_json::Map::new();
        peers.insert("bt-x".into(), json!({"token": "t"}));
        for (s, accept) in &t.entries {
            entries.insert(s.clone(), accept[0].clone());
            bindings.push(slot_binding(s));
            peers.insert(s.clone(), json!({"token": t.peers[s]}));
        }
        bindings.extend(super::super::shared_config::a2a_bindings("shared"));
        let mut providers = serde_json::Map::new();
        providers.insert(IDLE_PROVIDER.into(), idle_provider());
        for (name, accept) in &t.providers {
            if let Some(Some(p)) = accept.first() {
                providers.insert(name.clone(), p.clone());
            }
        }
        json!({
            "agents": {"ownership": "explicit",
                       "defaults": {"systemAgent": {"agentId": "main"}, "heartbeat": {"agentId": "main"}},
                       "entries": entries},
            "bindings": bindings,
            "models": {"providers": providers},
            "channels": {"a2a": {"enabled": true, "exposeAgents": exposed("shared", t), "peers": peers}},
            "talk": {"agentId": "main"},
        })
    }

    #[test]
    fn check_slots_accepts_the_pool_and_refuses_anything_else() {
        let r = rules();
        let t = template(vec![assigned("a1", "t1")], vec![r.idle("rh-slot-1")]);
        let c = config(&t);
        check_slots(&c, "shared", &t, HeartbeatEra::Runner, false).unwrap();
        // Stripped, nothing of the slots is left.
        let s = strip_slots(&c, &t);
        assert!(find_slot_ref(&s, &mut Vec::new()).is_none());
        assert_eq!(s["channels"]["a2a"]["exposeAgents"], json!(["shared"]));
        assert_eq!(s["bindings"].as_array().unwrap().len(), 3);
        // Live: tokens redacted.
        let mut live = c.clone();
        for slot in ["rh-slot-0", "rh-slot-1"] {
            live["channels"]["a2a"]["peers"][slot]["token"] = json!("__OPENCLAW_REDACTED__");
        }
        check_slots(&live, "shared", &t, HeartbeatEra::Runner, true).unwrap();
        assert!(check_slots(&live, "shared", &t, HeartbeatEra::Runner, false).is_err());

        let cases: Vec<Case> = vec![
            (
                "slot 0 idle while assigned",
                Box::new(|c| {
                    c["agents"]["entries"]["rh-slot-0"] = rules().idle("rh-slot-0");
                }),
            ),
            (
                "another attempt",
                Box::new(|c| {
                    c["agents"]["entries"]["rh-slot-0"] = assigned("a2", "t2");
                }),
            ),
            (
                "slot 0 widened",
                Box::new(|c| {
                    c["agents"]["entries"]["rh-slot-0"]["tools"]["elevated"]["enabled"] =
                        json!(true);
                }),
            ),
            (
                "slot missing",
                Box::new(|c| {
                    c["agents"]["entries"]
                        .as_object_mut()
                        .unwrap()
                        .remove("rh-slot-1");
                }),
            ),
            (
                "slot outside the pool",
                Box::new(|c| {
                    c["agents"]["entries"]["rh-slot-2"] = rules().idle("rh-slot-2");
                }),
            ),
            (
                "another spelling",
                Box::new(|c| {
                    c["agents"]["entries"]["RH-SLOT-1"] = json!({});
                }),
            ),
            (
                "an id naming a slot",
                Box::new(|c| {
                    c["agents"]["entries"]["x"] = json!({"id": "rh-slot-0"});
                }),
            ),
            (
                "slot bound to telegram",
                Box::new(|c| {
                    c["bindings"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!({"agentId": "rh-slot-0", "match": {"channel": "telegram"}}));
                }),
            ),
            (
                "slot peer routed to main",
                Box::new(|c| {
                    c["bindings"].as_array_mut().unwrap().insert(
                        0,
                        json!({"agentId": "main", "match": {"channel": "a2a", "accountId": "*",
                           "peer": {"kind": "direct", "id": "rh-slot-0"}}}),
                    );
                }),
            ),
            (
                "binding twice",
                Box::new(|c| {
                    c["bindings"]
                        .as_array_mut()
                        .unwrap()
                        .push(slot_binding("rh-slot-1"));
                }),
            ),
            (
                "binding missing",
                Box::new(|c| {
                    c["bindings"]
                        .as_array_mut()
                        .unwrap()
                        .retain(|b| *b != slot_binding("rh-slot-1"));
                }),
            ),
            (
                "not exposed",
                Box::new(|c| {
                    c["channels"]["a2a"]["exposeAgents"] = json!(["shared"]);
                }),
            ),
            (
                "peer with a url",
                Box::new(|c| {
                    c["channels"]["a2a"]["peers"]["rh-slot-0"]["url"] = json!("https://a.example");
                }),
            ),
            (
                "peer token changed",
                Box::new(|c| {
                    c["channels"]["a2a"]["peers"]["rh-slot-0"]["token"] = json!("other");
                }),
            ),
            (
                "system agent",
                Box::new(|c| {
                    c["agents"]["defaults"]["systemAgent"]["agentId"] = json!("rh-slot-0");
                }),
            ),
            (
                "idle provider repointed",
                Box::new(|c| {
                    c["models"]["providers"][IDLE_PROVIDER]["baseUrl"] =
                        json!("https://api.openai.com/v1");
                }),
            ),
            (
                "idle provider missing",
                Box::new(|c| {
                    c["models"]["providers"]
                        .as_object_mut()
                        .unwrap()
                        .remove(IDLE_PROVIDER);
                }),
            ),
            (
                "talk",
                Box::new(|c| c["talk"]["agentId"] = json!("rh-slot-1")),
            ),
            (
                "heartbeat on a slot",
                Box::new(|c| {
                    c["agents"]["defaults"]["heartbeat"]["agentId"] = json!("rh-slot-1");
                }),
            ),
            (
                "every agent beats",
                Box::new(|c| {
                    c["agents"]["defaults"]["heartbeat"] = json!({"every": "30m"});
                }),
            ),
            (
                "another channel names a slot",
                Box::new(|c| {
                    c["channels"]["telegram"] = json!({"defaultAgent": "rh-slot-0"});
                }),
            ),
            // #588: an extra skill vs the pool's entry.
            (
                "skills extra name vs pool",
                Box::new(|c| {
                    c["agents"]["entries"]["rh-slot-0"]["skills"] = json!(["greet", "other"]);
                }),
            ),
        ];
        for (what, f) in &cases {
            let mut x = c.clone();
            f(&mut x);
            assert!(
                matches!(
                    check_slots(&x, "shared", &t, HeartbeatEra::Runner, false),
                    Err(TemplateError::Mismatch(_))
                ),
                "{what}"
            );
        }
        // While a write is under way, both shapes pass.
        let both = template(
            vec![assigned("a1", "t1"), r.idle("rh-slot-0")],
            vec![r.idle("rh-slot-1")],
        );
        let mut x = c.clone();
        x["agents"]["entries"]["rh-slot-0"] = r.idle("rh-slot-0");
        check_slots(&x, "shared", &both, HeartbeatEra::Runner, false).unwrap();
    }

    /// § 7.2 step 4: an assigned slot's model is its own provider, keyed
    /// with the attempt's token; the config holds that provider exactly
    /// while the slot is assigned and not at all while it is idle, nothing
    /// else names a slot provider, and the token is nowhere else.
    #[test]
    fn check_slots_holds_the_slot_providers_exactly() {
        let r = rules();
        // The provider is the proxy, the one model and the token.
        assert_eq!(
            provider0(),
            json!({
                "baseUrl": "http://127.0.0.1:18791/v1",
                "apiKey": TOKEN,
                "api": "openai-completions",
                "models": [{"id": "openai/gpt-4o-mini", "name": "openai/gpt-4o-mini"}],
            })
        );
        assert!(r.is_slot_provider("rh-slot-0", &provider0()));
        assert!(r.provider("rh-slot-0", "has$dollar").is_none());
        assert!(r.provider("rh-slot-0", "").is_none());
        assert!(r.provider("main", TOKEN).is_none());
        let mut other = provider0();
        other["baseUrl"] = json!("http://127.0.0.1:1/v1");
        assert!(!r.is_slot_provider("rh-slot-0", &other));
        assert_eq!(
            slot_provider_name("rh-slot-3").as_deref(),
            Some("batonly-mode3-3")
        );
        assert_eq!(slot_provider_name("rh-slot-03"), None);

        let t = template(vec![assigned("a1", "t1")], vec![r.idle("rh-slot-1")]);
        let c = config(&t);
        check_slots(&c, "shared", &t, HeartbeatEra::Runner, false).unwrap();
        // Live: OpenClaw redacts the key and adds its model defaults.
        let mut live = c.clone();
        for slot in ["rh-slot-0", "rh-slot-1"] {
            live["channels"]["a2a"]["peers"][slot]["token"] = json!("__OPENCLAW_REDACTED__");
        }
        live["models"]["providers"]["batonly-mode3-0"]["apiKey"] = json!("__OPENCLAW_REDACTED__");
        live["models"]["providers"]["batonly-mode3-0"]["models"][0]["input"] = json!(["text"]);
        check_slots(&live, "shared", &t, HeartbeatEra::Runner, true).unwrap();

        let cases: Vec<Case> = vec![
            (
                "the provider is gone while the slot is assigned",
                Box::new(|c| {
                    c["models"]["providers"]
                        .as_object_mut()
                        .unwrap()
                        .remove("batonly-mode3-0");
                }),
            ),
            (
                "the provider points elsewhere",
                Box::new(|c| {
                    c["models"]["providers"]["batonly-mode3-0"]["baseUrl"] =
                        json!("https://example.invalid/v1");
                }),
            ),
            (
                "another token",
                Box::new(|c| {
                    c["models"]["providers"]["batonly-mode3-0"]["apiKey"] = json!("other");
                }),
            ),
            (
                "an extra key on the provider",
                Box::new(|c| {
                    c["models"]["providers"]["batonly-mode3-0"]["headers"] = json!({"x": "y"});
                }),
            ),
            (
                "an idle slot has a provider",
                Box::new(|c| {
                    c["models"]["providers"]["batonly-mode3-1"] = provider0();
                }),
            ),
            (
                "a slot provider outside the pool",
                Box::new(|c| {
                    c["models"]["providers"]["batonly-mode3-7"] = provider0();
                }),
            ),
            (
                "another spelling of a slot provider",
                Box::new(|c| {
                    c["models"]["providers"]["Batonly-Mode3-0"] = provider0();
                }),
            ),
            (
                "B's own agent uses the slot's provider",
                Box::new(|c| {
                    c["agents"]["entries"]["main"]["model"] =
                        json!("batonly-mode3-0/openai/gpt-4o-mini");
                }),
            ),
            (
                "the slot's provider as a fallback",
                Box::new(|c| {
                    c["agents"]["defaults"]["model"] = json!({"primary": "fake/m",
                        "fallbacks": [" BATONLY-MODE3-0/openai/gpt-4o-mini"]});
                }),
            ),
            (
                "an alias for the slot's model",
                Box::new(|c| {
                    c["agents"]["defaults"]["models"] =
                        json!({"batonly-mode3-0/openai/gpt-4o-mini": {"alias": "m"}});
                }),
            ),
            (
                "the attempt's token in another provider",
                Box::new(|c| {
                    c["models"]["providers"]["mine"] = json!({"baseUrl":
                        "https://example.invalid/v1", "apiKey": TOKEN});
                }),
            ),
            (
                "the attempt's token in B's own agent",
                Box::new(|c| {
                    c["agents"]["entries"]["main"]["env"] = json!({"K": TOKEN});
                }),
            ),
            (
                "the attempt's token inside another value",
                Box::new(|c| {
                    c["models"]["providers"]["mine"] = json!({"baseUrl":
                        "https://example.invalid/v1",
                        "headers": {"Authorization": format!("Bearer {TOKEN}")}});
                }),
            ),
            (
                "the attempt's token as a key",
                Box::new(|c| {
                    c["agents"]["entries"]["main"]["env"] = json!({TOKEN: "x"});
                }),
            ),
        ];
        for (what, f) in &cases {
            let mut x = c.clone();
            f(&mut x);
            assert!(
                matches!(
                    check_slots(&x, "shared", &t, HeartbeatEra::Runner, false),
                    Err(TemplateError::Mismatch(_))
                ),
                "{what}"
            );
        }
        // What is said about a token never shows it, also when a key holds it.
        for what in [
            "the attempt's token as a key",
            "the attempt's token inside another value",
        ] {
            let (_, f) = cases.iter().find(|(n, _)| *n == what).unwrap();
            let mut x = c.clone();
            f(&mut x);
            let e = check_slots(&x, "shared", &t, HeartbeatEra::Runner, false)
                .unwrap_err()
                .to_string();
            assert!(!e.contains(TOKEN), "{what}: {e}");
        }
        // Live, too, where it can be seen (the key is redacted there).
        for what in [0usize, 1, 4, 5, 7] {
            let mut x = live.clone();
            (cases[what].1)(&mut x);
            assert!(
                check_slots(&x, "shared", &t, HeartbeatEra::Runner, true).is_err(),
                "live, {}",
                cases[what].0
            );
        }
        // Idle: no provider at all.
        let idle = template(vec![r.idle("rh-slot-0")], vec![r.idle("rh-slot-1")]);
        let ci = config(&idle);
        assert!(ci["models"]["providers"].get("batonly-mode3-0").is_none());
        check_slots(&ci, "shared", &idle, HeartbeatEra::Runner, false).unwrap();
        let mut x = ci.clone();
        x["models"]["providers"]["batonly-mode3-0"] = provider0();
        assert!(check_slots(&x, "shared", &idle, HeartbeatEra::Runner, false).is_err());
        // Stripped for the Phase 1 checks, no slot provider is left.
        let s = strip_slots(&c, &t);
        assert!(s["models"]["providers"].get("batonly-mode3-0").is_none());
        assert!(s["models"]["providers"].get(IDLE_PROVIDER).is_some());
    }

    /// A dispatch with no clear answer stays in flight; it is over only
    /// once a new gateway process was seen since its submit.
    #[test]
    fn an_unresolved_dispatch_ends_with_its_gateway_process() {
        let clean = Purge {
            clean: true,
            seen: true,
        };
        let flying = Turns {
            submitted: Some(3),
            in_flight: true,
            before: None,
        };
        assert!(!dispatch_over(flying, 3));
        assert!(dispatch_over(flying, 4));
        assert!(!may_free(clean, flying, true, 3));
        assert!(may_free(clean, flying, true, 4));
        let resolved = Turns {
            submitted: Some(3),
            in_flight: false,
            before: None,
        };
        assert!(dispatch_over(resolved, 3));
        assert!(may_free(clean, resolved, false, 3));
        // The session never showed after a submit: only a new gateway.
        let unseen = Purge {
            clean: true,
            seen: false,
        };
        assert!(!may_free(unseen, resolved, false, 3));
        assert!(may_free(unseen, resolved, false, 4));
        // Never with a session left.
        let dirty = Purge {
            clean: false,
            seen: true,
        };
        assert!(!may_free(dirty, resolved, true, 9));
        // No turn at all.
        assert!(may_free(unseen, Turns::default(), false, 0));
    }

    #[test]
    fn heartbeat_before_the_first_write() {
        let slots = vec![slot_id(0)];
        // B's heartbeat pinned to main: fine.
        let ok = json!({"agents": {"ownership": "explicit",
            "defaults": {"heartbeat": {"agentId": "main"}}, "entries": {"main": {}}}});
        check_heartbeat_before_write(&ok, "shared", &slots, HeartbeatEra::Runner).unwrap();
        // Every agent beats: a slot would too.
        let every = json!({"agents": {"ownership": "explicit",
            "defaults": {"heartbeat": {"every": "30m", "agentId": null}}, "entries": {"main": {}, "x": {}}}});
        assert!(
            check_heartbeat_before_write(&every, "shared", &slots, HeartbeatEra::Runner).is_err()
        );
    }

    fn explain() -> Value {
        let mut deny: Vec<&str> = slot_deny_list()
            .into_iter()
            .filter(|t| !t.starts_with("group:"))
            .collect();
        deny.push("canvas");
        json!({
            "agentId": "rh-slot-0",
            "sandbox": {"mode": "all", "backend": "ssh", "scope": "agent",
                        "workspaceAccess": "none", "sessionIsSandboxed": true,
                        "tools": {"allow": SLOT_TOOLS, "deny": deny}},
            "elevated": {"enabled": false, "allowedByConfig": false},
        })
    }

    #[test]
    fn sandbox_explain_must_show_the_slot_locked_down() {
        check_explain("rh-slot-0", &explain()).unwrap();
        // OpenClaw adds view_image to an allow list unless it is denied.
        let mut x = explain();
        x["sandbox"]["tools"]["allow"]
            .as_array_mut()
            .unwrap()
            .push(json!("view_image"));
        check_explain("rh-slot-0", &x).unwrap();
        let cases: Vec<Case> = vec![
            (
                "mode",
                Box::new(|v| v["sandbox"]["mode"] = json!("non-main")),
            ),
            (
                "backend",
                Box::new(|v| v["sandbox"]["backend"] = json!("docker")),
            ),
            (
                "not sandboxed",
                Box::new(|v| v["sandbox"]["sessionIsSandboxed"] = json!(false)),
            ),
            (
                "workspace",
                Box::new(|v| v["sandbox"]["workspaceAccess"] = json!("ro")),
            ),
            (
                "elevated",
                Box::new(|v| v["elevated"]["enabled"] = json!(true)),
            ),
            (
                "elevated allowed",
                Box::new(|v| v["elevated"]["allowedByConfig"] = json!(true)),
            ),
            ("other agent", Box::new(|v| v["agentId"] = json!("main"))),
            (
                "extra tool",
                Box::new(|v| {
                    v["sandbox"]["tools"]["allow"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!("sessions_spawn"));
                    v["sandbox"]["tools"]["deny"]
                        .as_array_mut()
                        .unwrap()
                        .retain(|t| t != "sessions_spawn");
                }),
            ),
            (
                "tool missing",
                Box::new(|v| {
                    v["sandbox"]["tools"]["allow"]
                        .as_array_mut()
                        .unwrap()
                        .retain(|t| t != "exec");
                }),
            ),
            (
                "deny dropped",
                Box::new(|v| {
                    v["sandbox"]["tools"]["deny"]
                        .as_array_mut()
                        .unwrap()
                        .retain(|t| t != "web_fetch");
                }),
            ),
            (
                "no policy",
                Box::new(|v| {
                    v["sandbox"].as_object_mut().unwrap().remove("tools");
                }),
            ),
        ];
        for (what, f) in &cases {
            let mut v = explain();
            f(&mut v);
            assert!(check_explain("rh-slot-0", &v).is_err(), "{what}");
        }
    }

    #[test]
    fn the_catalog_must_reduce_to_the_allowlist() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/openclaw-tools-catalog.json"
        );
        let cat: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        check_catalog("rh-slot-0", &cat).unwrap();
        let mut more = cat.clone();
        more["groups"][0]["tools"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": "brand_new_tool"}));
        assert!(
            check_catalog("rh-slot-0", &more)
                .unwrap_err()
                .contains("brand_new_tool")
        );
        let few = json!({"groups": [{"tools": [{"id": "exec"}, {"id": "read"}]}]});
        assert!(
            check_catalog("rh-slot-0", &few)
                .unwrap_err()
                .contains("lacks")
        );
    }
}
