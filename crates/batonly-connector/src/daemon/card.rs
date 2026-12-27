//! Agent Cards B's connector issues: one per (agent, grant), built from the
//! connector's agent config and the grant, never from the runtime's own
//! card, and signed with JWS by B's device key ([agent-card.md](../../../../docs/protocol/agent-card.md)).
//!
//! The card lists only the skills the grant shares (`auto` or `ask`) and,
//! for a real runtime, only those the connector verified the runtime loads
//! (#427), each with where it runs (`params.skills.<id>.runs_in`); the
//! modes both the grant and this connector offer, the grant's caps for the
//! agent, and what the connector accepts. It names no host, user, path or
//! runtime URL. Every optional member at its default value is left out
//! before signing (agent-card.md § Signing, step 2).
//!
//! **Mode 3.** A card has a Mode 3 entry only when the grant allows mode 3
//! for the agent, the connector serves it, and the agent is ready for it
//! ([`CardInput::mode3`]: a sandbox in `connector.toml` and B's enabled,
//! unchanged template for the connector's runtime, Hermes or OpenClaw;
//! [`super::config::mode3_sandboxes`]). The
//! entry carries that `sandbox`. Without all three the card is, byte for
//! byte, the card of an agent without Mode 3.
//!
//! **Own devices (Mode 3A).** The Mode 3 entry carries `own_device: true`
//! while B holds the pair with the card's requester as own-device
//! ([`CardInput::own_device`], [`mode_entry`]; mode3.md § 14.2). The member
//! is never written as `false` and never appears in another mode's entry.
//! A peer B does not hold gets the entry without the member, which is how
//! A tells "the other device has not marked this pair" from "Mode 3 is not
//! offered" (agent-card.md); B admits no Mode 3 task from it whatever the
//! card and the grant say (admission rule 4, second part).
//!
//! **Isolation (#425).** Every card says `isolation` (instances.md § 6.1).
//! This connector has no per-requester copies yet, so it says
//! [`ISOLATION_SHARED`], which is what it already does (one shared agent,
//! more than one requester only with the opt-in); such a card carries no
//! `conversation_epoch` and no `retention`. Sending `shared` for the first
//! time is not a change: no grant is re-issued and no card re-sent for it.

use std::collections::BTreeMap;

use batonly_core::a2a::TASK_EXTENSION;
use batonly_core::grant::{Grant, SkillPolicy};
use batonly_core::jws::{self, DocumentType};
use batonly_core::types::{Mode, Timestamp};
use ed25519_dalek::SigningKey;
use serde_json::{Map, Value, json};

use super::config::AgentSpec;
use crate::passthrough::MAX_INLINE_RESULT_BYTES;
use crate::policy::MAX_INLINE_TEXT_BYTES;
use crate::runtime::{AdapterCapabilities, CancelSupport, FileLimits};

/// The compute extension URI.
pub const COMPUTE_EXTENSION: &str = "https://batonly.ai/ext/compute/v1";

/// The card's `isolation` while every agent runs as one shared agent
/// (instances.md § 6.1, § 12: the early S PR). The per-requester copies
/// (#425) add `per_requester`.
pub const ISOLATION_SHARED: &str = "shared";

/// What a card is built from.
#[derive(Debug, Clone, Copy)]
pub struct CardInput<'a> {
    /// The connector's description of the agent.
    pub agent: &'a AgentSpec,
    /// The grant the card is for (its current revision).
    pub grant: &'a Grant,
    /// Increases on every re-issue for this agent and grant.
    pub card_revision: u64,
    /// When the card is issued.
    pub issued_at: Timestamp,
    /// Modes this connector can run the agent in.
    pub offered_modes: &'a [Mode],
    /// The runtime kind shown to A (`openclaw`, `hermes`, …).
    pub runtime_kind: &'a str,
    /// The runtime's behaviour, for `behaviour`.
    pub capabilities: &'a AdapterCapabilities,
    /// The files A may send (`limits.accepts_files`); `None` when the
    /// connector has no blob store or the runtime takes no files.
    pub files: Option<&'a FileLimits>,
    /// Skill ID → where it runs (`chat`: Modes 1 and 2; `mode3`), for the
    /// skills the connector verified the runtime loads
    /// ([`super::config::skill_runs_in`]). `Some`: the card lists only
    /// these and gives each its `runs_in`. `None` (the fake runtime): the
    /// configured skills, without `runs_in`.
    pub skill_runs_in: Option<&'a BTreeMap<String, Vec<String>>>,
    /// Whether B holds the pair with the grant's requester as own-device
    /// (pairing.md § Own devices) at the moment the card is issued. The
    /// caller answers `false` whenever it cannot tell.
    pub own_device: bool,
    /// The agent is served with a copy per requester (#425, 12c PR 6a):
    /// the card says `isolation: per_requester`, with the copy's
    /// `conversation_epoch` and the `retention`. `None`: `shared`.
    pub copy: Option<&'a CardCopy>,
    /// The sandbox of the agent's Mode 3 entry, when the agent is ready
    /// for Mode 3 ([`super::config::mode3_sandboxes`]). `None`: the card
    /// lists no Mode 3, whatever the grant and `offered_modes` say.
    pub mode3: Option<&'a batonly_core::mode3::CardSandbox>,
    /// The starter status (starter-tasks.md § 3.4): `Some(used)` when B
    /// honours starter tasks (its starter key is bound) with `used` the
    /// requester's count for this agent, counted plus reserved. The card
    /// says `starter {used, of, spend_usd}` only when the grant's agent
    /// has a [`starter_policy`](batonly_core::grant::AgentGrant::starter_policy);
    /// `of` and `spend_usd` come from that policy and nowhere else (F-4),
    /// so a grant that drops `starter` gets a card without the field, and
    /// the card never carries B's daily budget. `None`: no field.
    pub starter_used: Option<u64>,
    /// Phase 2D (C18, [card.md](../../../../docs/protocol/card.md)): the
    /// cards' own settings, by skill, when the agent is offered as cards
    /// (the owner's record exists, [`crate::owner_skills::OwnerView::cards`]).
    /// The card then says `cards {lookups}` ([`Self::lookups`]), gives
    /// every skill it lists a `card` ([`crate::cards::cards_of`]), and takes
    /// at most [`crate::cards::CARD_FILE_BYTES`] of files. `None`: today's
    /// card, byte for byte.
    pub cards: Option<&'a BTreeMap<String, crate::cards::CardSetting>>,
    /// C27: this run gave the agent the lookup tool (`[[agents]] lookups`
    /// as the connector started with it): the card says `cards {lookups:
    /// true}`. Only an agent offered as cards ([`Self::cards`]) says it.
    pub lookups: bool,
}

/// What a `per_requester` card says of the requester's copy
/// (instances.md § 6.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardCopy {
    /// The copy's `conversation_epoch`; `None` when the grant makes no
    /// copy (Mode 3 only): the card then carries neither it nor
    /// `retention`.
    pub epoch: Option<String>,
    /// `[instances] retain_after_revoke_days`.
    pub after_revoke_days: u32,
    /// `[instances] retain_after_expiry_days`.
    pub after_expiry_days: u32,
}

/// The card's `isolation` for an agent served with a copy per requester.
pub const ISOLATION_PER_REQUESTER: &str = "per_requester";

/// Why no card could be built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CardBuildError {
    /// The grant does not share this agent.
    #[error("the grant does not share agent {0}")]
    NotInGrant(String),
    /// No mode is allowed by both the grant and this connector.
    #[error("no compute mode for agent {0} is both granted and offered")]
    NoMode(String),
    /// Signing failed.
    #[error("signing the card: {0}")]
    Sign(String),
    /// The agent's Mode 3 sandbox is not one a card may carry.
    #[error("the Mode 3 sandbox: {0}")]
    Sandbox(String),
}

/// The card's `behaviour` object for a runtime with capabilities `c`:
/// `cancel_stops_runtime` only for [`CancelSupport::Stops`] (omitted means
/// false).
#[must_use]
pub fn behaviour(c: &AdapterCapabilities) -> Map<String, Value> {
    let mut behaviour = Map::new();
    behaviour.insert("progress".into(), json!("state-only"));
    if c.cancel == CancelSupport::Stops {
        behaviour.insert("cancel_stops_runtime".into(), json!(true));
    }
    if c.keeps_tasks_across_restart {
        behaviour.insert("runtime_keeps_tasks".into(), json!(true));
    }
    if c.may_resume_after_restart {
        behaviour.insert("runtime_may_rerun_after_restart".into(), json!(true));
    }
    behaviour
}

/// The entry of `mode` in the extension's `modes`. The Mode 3 entry has
/// `own_device: true` when B holds the pair with the card's requester as
/// own-device (`own_device`), and no such member otherwise: absent means
/// false, and false is never written (agent-card.md § Signing). The entry
/// of any other mode never has the member.
#[must_use]
pub fn mode_entry(mode: Mode, own_device: bool) -> Value {
    let mut entry = Map::new();
    entry.insert("mode".into(), json!(mode.number()));
    if mode == Mode::AHostsExecution && own_device {
        entry.insert("own_device".into(), json!(true));
    }
    Value::Object(entry)
}

/// The Mode 3 entry: [`mode_entry`] with the agent's `sandbox`
/// (agent-card.md § Mode 3). `resources` is left out when B asks for
/// none, as every member at its default value is (§ Signing, step 2);
/// `egress` likewise (the type omits it when empty).
///
/// # Errors
///
/// The sandbox breaks a rule of the card ([`CardSandbox::validate`]): B
/// checks its own card before it signs it.
///
/// [`CardSandbox::validate`]: batonly_core::mode3::CardSandbox::validate
pub fn mode3_entry(
    sandbox: &batonly_core::mode3::CardSandbox,
    own_device: bool,
) -> Result<Value, CardBuildError> {
    sandbox
        .validate()
        .map_err(|e| CardBuildError::Sandbox(e.to_string()))?;
    let mut sb =
        serde_json::to_value(sandbox).map_err(|e| CardBuildError::Sandbox(e.to_string()))?;
    if let Some(o) = sb.as_object_mut()
        && o.get("resources")
            .and_then(Value::as_object)
            .is_some_and(Map::is_empty)
    {
        o.remove("resources");
    }
    // What goes out is what A's reader accepts.
    batonly_core::mode3::CardSandbox::from_card(&sb)
        .map_err(|e| CardBuildError::Sandbox(e.to_string()))?;
    let mut entry = mode_entry(Mode::AHostsExecution, own_device);
    entry["sandbox"] = sb;
    Ok(entry)
}

/// Build and sign the card.
///
/// # Errors
///
/// [`CardBuildError`].
pub fn build(input: &CardInput<'_>, key: &SigningKey) -> Result<Value, CardBuildError> {
    let mut card = build_unsigned(input)?;
    let sig = jws::sign(&card, key, DocumentType::AgentCard)
        .map_err(|e| CardBuildError::Sign(e.to_string()))?;
    card["signatures"] = json!([sig]);
    Ok(card)
}

/// The card as [`build`] signs it, without the signature: enough to
/// compare it with the card last sent, and nothing is signed for it.
///
/// # Errors
///
/// [`CardBuildError`] (never `Sign`).
pub fn build_unsigned(input: &CardInput<'_>) -> Result<Value, CardBuildError> {
    let agent = input.agent;
    let grant = input.grant;
    let ag = grant
        .agent(&agent.id)
        .ok_or_else(|| CardBuildError::NotInGrant(agent.id.clone()))?;
    let mut modes: Vec<Mode> = ag
        .modes
        .iter()
        .copied()
        .filter(|m| input.offered_modes.contains(m))
        // Mode 3 only for an agent that is ready for it.
        .filter(|m| *m != Mode::AHostsExecution || input.mode3.is_some())
        .collect();
    modes.sort();
    modes.dedup();
    if modes.is_empty() {
        return Err(CardBuildError::NoMode(agent.id.clone()));
    }
    let default_mode = if modes.contains(&ag.default_mode) {
        ag.default_mode
    } else {
        modes[0]
    };
    let (skills, per_skill) = card_skills(input, ag);
    let caps = ag.max_caps(&grant.caps);
    let caps = serde_json::to_value(&caps).unwrap_or_else(|_| json!({}));
    let mode_entries: Vec<Value> = modes
        .iter()
        .map(|m| match (m, input.mode3) {
            (Mode::AHostsExecution, Some(sb)) => mode3_entry(sb, input.own_device),
            _ => Ok(mode_entry(*m, input.own_device)),
        })
        .collect::<Result<_, _>>()?;

    let behaviour = behaviour(input.capabilities);

    let mut params = json!({
        "v": 1,
        "agent_id": agent.id,
        "provider": grant.provider,
        "grant_id": grant.grant_id,
        "grant_revision": grant.revision,
        "card_revision": input.card_revision,
        "issued_at": input.issued_at,
        "modes": mode_entries,
        "default_mode": default_mode.number(),
        "caps": caps,
        // `accepts_files` (default false) is added below when files are
        // accepted.
        "limits": {
            "max_inline_text_bytes": MAX_INLINE_TEXT_BYTES,
            "max_result_inline_bytes": MAX_INLINE_RESULT_BYTES,
        },
        "behaviour": Value::Object(behaviour),
        "isolation": ISOLATION_SHARED,
    });
    if let Some(c) = input.copy {
        params["isolation"] = json!(ISOLATION_PER_REQUESTER);
        // Only a card that offers Mode 1 or 2 has a copy (every mode on a
        // card here is 1 or 2).
        if let Some(epoch) = &c.epoch {
            params["conversation_epoch"] = json!(epoch);
            params["retention"] = json!({
                "after_revoke_days": c.after_revoke_days,
                "after_expiry_days": c.after_expiry_days,
            });
        }
    }
    if let Some(status) = starter_status(ag, input.starter_used) {
        params["starter"] = status;
    }
    if !input.runtime_kind.is_empty() {
        params["runtime"] = json!({"kind": input.runtime_kind});
    }
    if let Some(f) = input.files {
        add_file_limits(&mut params, f);
    }
    let mut per_skill = per_skill;
    add_cards(&mut params, &mut per_skill, &skills, input);
    if !per_skill.is_empty() {
        params["skills"] = Value::Object(per_skill);
    }

    let card = json!({
        "name": agent.name.clone().unwrap_or_else(|| agent.id.clone()),
        "description": agent.description.clone().unwrap_or_default(),
        "version": "1",
        "supportedInterfaces": [{
            "url": format!("batonly:{}/agents/{}", grant.provider, agent.id),
            "protocolBinding": "JSONRPC",
            "protocolVersion": "1.0",
        }],
        "capabilities": {
            "extensions": [
                {"uri": COMPUTE_EXTENSION, "description": "Batonly compute modes and caps", "params": params},
                {"uri": TASK_EXTENSION, "description": "Batonly task sidecar and metadata", "required": true},
            ]
        },
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain", "text/markdown"],
        "skills": skills,
    });
    Ok(card)
}

/// The card's `starter` member: `{"used", "of", "spend_usd"}` for an agent
/// whose grant has a starter policy, when B honours starter tasks (`used`
/// is `Some`). Only the policy is read (never the raw field), so an agent
/// that is not Mode 2 only, or whose `tasks` is 0, gets none.
#[must_use]
pub fn starter_status(ag: &batonly_core::grant::AgentGrant, used: Option<u64>) -> Option<Value> {
    let used = used?;
    let p = ag.starter_policy()?;
    Some(json!({"used": used, "of": p.tasks, "spend_usd": p.spend_usd}))
}

/// The card's `skills`, and the extension's per-skill `runs_in`: the
/// skills the grant shares and, when the connector knows which skills the
/// runtime loads ([`CardInput::skill_runs_in`]), only those. A offers a
/// `chat` skill in Modes 1 and 2 only, a `mode3` one in Mode 3 only
/// (agent-card.md § Skills).
fn card_skills(
    input: &CardInput<'_>,
    ag: &batonly_core::grant::AgentGrant,
) -> (Vec<Value>, Map<String, Value>) {
    let listed: Vec<&super::config::SkillSpec> = input
        .agent
        .skills
        .iter()
        .filter(|s| ag.skill_policy(Some(&s.id)) != SkillPolicy::Never)
        .filter(|s| input.skill_runs_in.is_none_or(|r| r.contains_key(&s.id)))
        .collect();
    let per_skill: Map<String, Value> = input
        .skill_runs_in
        .map(|r| {
            listed
                .iter()
                .filter_map(|s| {
                    r.get(&s.id)
                        .map(|w| (s.id.clone(), json!({ "runs_in": w })))
                })
                .collect()
        })
        .unwrap_or_default();
    let skills = listed
        .iter()
        .map(|s| {
            json!({
                "id": s.id,
                "name": s.name.clone().unwrap_or_else(|| s.id.clone()),
                "description": s.description.clone().unwrap_or_else(|| s.id.clone()),
                "tags": if s.tags.is_empty() { vec!["general".to_owned()] } else { s.tags.clone() },
            })
        })
        .collect();
    (skills, per_skill)
}

/// An agent offered as cards (card.md § How cards travel to the friend):
/// `cards {lookups}`, a `card` for every skill the card lists (`skills`,
/// the `AgentSkill`s, drafted from the agent's labels as admission drafts
/// them, [`super::config::SkillSpec::label`]), and files of at most
/// [`crate::cards::CARD_FILE_BYTES`] in all. Nothing when the agent is
/// not offered as cards (`input.cards` is `None`).
fn add_cards(
    params: &mut Value,
    per_skill: &mut Map<String, Value>,
    skills: &[Value],
    input: &CardInput<'_>,
) {
    let Some(settings) = input.cards else {
        return;
    };
    let specs = &input.agent.skills;
    // C27: what this run gave the agent; the member is required, so
    // `false` is written too.
    params["cards"] = json!({"lookups": input.lookups});
    let labels: Vec<(&str, crate::cards::Label)> = skills
        .iter()
        .filter_map(|s| s.get("id")?.as_str())
        .filter_map(|id| Some((id, specs.iter().find(|s| s.id == id)?.label())))
        .collect();
    let listed = labels.iter().map(|(id, l)| (*id, l));
    for (id, card) in crate::cards::cards_of(settings, listed) {
        let entry = per_skill.entry(id).or_insert_with(|| json!({}));
        entry["card"] = json!(card);
    }
    if params["limits"]["accepts_files"] == json!(true) {
        let cap = crate::cards::CARD_FILE_BYTES;
        let max = params["limits"]["max_file_bytes"].as_u64().unwrap_or(cap);
        params["limits"]["max_file_bytes"] = json!(max.min(cap));
        let total = params["limits"]["max_total_file_bytes"]
            .as_u64()
            .unwrap_or(cap);
        params["limits"]["max_total_file_bytes"] = json!(total.min(cap));
        // C25: a card's file always fits in the friend's one message, so
        // no file turns are offered (`cards::card_file_limits`).
        if let Some(l) = params["limits"].as_object_mut() {
            l.remove("file_turn_bytes");
        }
    }
}

/// The file limits in the extension's `limits`, and the blob feature.
fn add_file_limits(params: &mut Value, f: &crate::runtime::FileLimits) {
    params["limits"]["accepts_files"] = json!(true);
    params["limits"]["max_file_bytes"] = json!(f.max_file_bytes);
    if !f.media_types.is_empty() {
        params["limits"]["file_media_types"] = json!(f.media_types);
    }
    if let Some(t) = f.max_total_bytes {
        params["limits"]["max_total_file_bytes"] = json!(t);
    }
    if let Some(t) = f.turn_bytes {
        params["limits"]["file_turn_bytes"] = json!(t);
    }
    params["features"] = json!(["blob.v1"]);
}

#[cfg(test)]
mod tests {
    use batonly_core::grant::Grant;

    use super::*;
    use crate::daemon::config::{ConnectorConfig, GrantDraft, GrantSpec, SkillSpec};
    use crate::runtime::fake::openclaw_like;

    mod files_c25;

    /// #427: with the runtime's verified skills known, the card lists only
    /// those (and only if the grant shares them), each with `runs_in`; for
    /// the fake runtime (`None`) it lists the configured skills as before.
    #[test]
    fn the_card_carries_the_starter_status_only_from_the_grants_policy() {
        use batonly_core::grant::AgentStarter;
        let c = ConnectorConfig::parse(
            "[runtime]\nkind = \"fake\"\n[[agents]]\nid = \"research\"\nskills = [{ id = \"summarise\" }]\n",
        )
        .unwrap();
        let key = SigningKey::from_bytes(&[7; 32]);
        let dev = |n: u8| batonly_core::crypto::DeviceKey::from_seed(&[n; 32]).device_id();
        let caps = crate::runtime::fake::openclaw_like();
        let grant = |modes: Vec<u64>, starter: Option<AgentStarter>| {
            let spec = GrantSpec {
                modes,
                ..GrantSpec::default()
            };
            let mut g = spec
                .to_grant(&GrantDraft {
                    agents: &c.agents,
                    offered_modes: &[Mode::BHosts, Mode::APaysTokens],
                    provider: dev(1),
                    requester: dev(2),
                    grant_id: crate::ids::new_id().parse().unwrap(),
                    revision: 1,
                    now: Timestamp::now(),
                    starter_key_bound: false,
                })
                .unwrap();
            let a = g.agents[0].clone();
            g.agents[0] = a.with_starter(starter);
            g
        };
        let status = |g: &Grant, used: Option<u64>| {
            let card = build(
                &CardInput {
                    agent: &c.agents[0],
                    grant: g,
                    card_revision: 1,
                    issued_at: Timestamp::now(),
                    offered_modes: &[Mode::BHosts, Mode::APaysTokens],
                    runtime_kind: "openclaw",
                    capabilities: &caps,
                    files: None,
                    skill_runs_in: None,
                    own_device: false,
                    copy: None,
                    mode3: None,
                    starter_used: used,
                    lookups: false,
                    cards: None,
                },
                &key,
            )
            .unwrap();
            card["capabilities"]["extensions"][0]["params"]
                .get("starter")
                .cloned()
        };
        let three = || {
            Some(AgentStarter {
                tasks: 3,
                spend_usd: "0.25".parse().unwrap(),
            })
        };
        // An A-paid agent with a starter policy: used, of, spend_usd, and
        // nothing of B's daily budget.
        let g = grant(vec![2], three());
        assert_eq!(
            status(&g, Some(1)),
            Some(json!({"used": 1, "of": 3, "spend_usd": "0.25"}))
        );
        // B does not honour starter tasks (no key bound): no field.
        assert_eq!(status(&g, None), None);
        // The grant has no starter, or `tasks` is 0: no field.
        assert_eq!(status(&grant(vec![2], None), Some(0)), None);
        let zero = Some(AgentStarter {
            tasks: 0,
            spend_usd: "0.25".parse().unwrap(),
        });
        assert_eq!(status(&grant(vec![2], zero), Some(0)), None);
        // The agent allows Mode 1 (or lacks 2): the field is ignored, as at
        // admission.
        assert_eq!(status(&grant(vec![1, 2], three()), Some(0)), None);
        assert_eq!(status(&grant(vec![1], three()), Some(0)), None);
    }

    #[test]
    fn the_card_lists_only_skills_the_runtime_loads_with_runs_in() {
        let c = ConnectorConfig::parse(
            "[runtime]\nkind = \"fake\"\n[[agents]]\nid = \"research\"\nskills = [{ id = \"summarise\" }, { id = \"tone\" }, { id = \"pdf\" }, { id = \"secret\" }]\n",
        )
        .unwrap();
        let key = SigningKey::from_bytes(&[7; 32]);
        let dev = |n: u8| batonly_core::crypto::DeviceKey::from_seed(&[n; 32]).device_id();
        let mut spec = GrantSpec::default();
        spec.skills.insert("secret".into(), SkillPolicy::Never);
        let grant = spec
            .to_grant(&GrantDraft {
                agents: &c.agents,
                offered_modes: &[Mode::BHosts],
                provider: dev(1),
                requester: dev(2),
                grant_id: crate::ids::new_id().parse().unwrap(),
                revision: 1,
                now: Timestamp::now(),
                starter_key_bound: false,
            })
            .unwrap();
        let caps = crate::runtime::fake::openclaw_like();
        let runs: BTreeMap<String, Vec<String>> = [
            ("tone", vec!["chat"]),
            ("pdf", vec!["mode3"]),
            ("secret", vec!["chat"]),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.into_iter().map(str::to_owned).collect()))
        .collect();
        let input = |r| CardInput {
            agent: &c.agents[0],
            grant: &grant,
            card_revision: 1,
            issued_at: Timestamp::now(),
            offered_modes: &[Mode::BHosts],
            runtime_kind: "openclaw",
            capabilities: &caps,
            files: None,
            skill_runs_in: r,
            own_device: false,
            copy: None,
            mode3: None,
            starter_used: None,
            lookups: false,
            cards: None,
        };
        let ids = |card: &Value| -> Vec<String> {
            card["skills"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s["id"].as_str().unwrap().to_owned())
                .collect()
        };
        let card = build(&input(Some(&runs)), &key).unwrap();
        // `summarise` is a label the runtime does not load; `secret` is
        // not granted.
        assert_eq!(ids(&card), ["tone", "pdf"]);
        let params = &card["capabilities"]["extensions"][0]["params"];
        assert_eq!(
            params["skills"],
            json!({"tone": {"runs_in": ["chat"]}, "pdf": {"runs_in": ["mode3"]}})
        );
        // Nothing loads: no skills at all, and no per-skill object.
        let none = BTreeMap::new();
        let card = build(&input(Some(&none)), &key).unwrap();
        assert_eq!(ids(&card), Vec::<String>::new());
        assert!(
            card["capabilities"]["extensions"][0]["params"]
                .get("skills")
                .is_none()
        );
        // The fake runtime: the configured skills, unchanged.
        let card = build(&input(None), &key).unwrap();
        assert_eq!(ids(&card), ["summarise", "tone", "pdf"]);
        assert!(
            card["capabilities"]["extensions"][0]["params"]
                .get("skills")
                .is_none()
        );
    }

    /// C18: an agent offered as cards says `cards {lookups}` (C27: `true`
    /// only when this run gave the agent the tool), gives each skill it
    /// lists its card (the owner's sentence, else the drafted one) and caps
    /// files at `card_file_bytes`; without the record the card is today's,
    /// with lookups on or not.
    #[test]
    fn an_agent_offered_as_cards_carries_each_card_and_the_file_cap() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let caps = crate::runtime::fake::openclaw_like();
        let (a, g) = (agent(), grant());
        let files = crate::runtime::FileLimits {
            max_file_bytes: 10 * 1024 * 1024,
            max_total_bytes: None,
            media_types: vec!["text/*".into()],
            turn_bytes: None,
        };
        let settings: BTreeMap<String, crate::cards::CardSetting> = [(
            "summarise".to_owned(),
            crate::cards::CardSetting {
                sentence: None,
                files: true,
                ..Default::default()
            },
        )]
        .into();
        let build_with = |a: &AgentSpec, cards, lookups| {
            build(
                &CardInput {
                    agent: a,
                    grant: &g,
                    card_revision: 3,
                    issued_at: Timestamp::now(),
                    offered_modes: &[Mode::BHosts],
                    runtime_kind: "openclaw",
                    capabilities: &caps,
                    files: Some(&files),
                    skill_runs_in: None,
                    own_device: false,
                    copy: None,
                    mode3: None,
                    starter_used: None,
                    lookups,
                    cards,
                },
                &key,
            )
            .unwrap()["capabilities"]["extensions"][0]["params"]
                .clone()
        };
        let p = build_with(&a, Some(&settings), true);
        assert_eq!(p["cards"], json!({"lookups": true}));
        let p = build_with(&a, Some(&settings), false);
        assert_eq!(p["cards"], json!({"lookups": false}));
        assert_eq!(
            p["skills"]["summarise"]["card"],
            json!({"sentence": [{"text": "summarise: "}, {"gap": "what you need"}], "files": true})
        );
        assert_eq!(
            p["limits"]["max_file_bytes"],
            json!(crate::cards::CARD_FILE_BYTES)
        );
        assert_eq!(
            p["limits"]["max_total_file_bytes"],
            json!(crate::cards::CARD_FILE_BYTES)
        );
        // C20 (N20): a skill with a one line, even a long one, gets the
        // same one form (Dee, 16 Dec 2026), and admission's cards (`AgentOffer::card_list`, from the same labels)
        // are the Agent Card's, so a pass is checked against what was sent.
        let mut described = a.clone();
        described.skills[0].description = Some("Summarise a document or page. ".repeat(8));
        let p = build_with(&described, Some(&settings), false);
        let card = json!({
            "sentence": [{"text": "summarise: "}, {"gap": "what you need"}],
            "files": true,
        });
        assert_eq!(p["skills"]["summarise"]["card"], card);
        let mut offer = super::super::agent_offer(
            &described,
            &[Mode::BHosts],
            None,
            crate::policy::Mode1Caps::default(),
            None,
        );
        offer.owner = Some(Ok(crate::owner_skills::OwnerView {
            cards: Some(settings.clone()),
            ..Default::default()
        }));
        assert_eq!(json!(offer.card_list()["summarise"]), card);
        let p = build_with(&a, None, true);
        assert!(p.get("cards").is_none());
        assert!(p.get("skills").is_none());
        assert_eq!(p["limits"]["max_file_bytes"], json!(10 * 1024 * 1024));
    }

    fn grant() -> Grant {
        let v: Value = serde_json::from_str(include_str!(
            "../../../../docs/protocol/examples/grant.valid.json"
        ))
        .unwrap();
        Grant::from_value(&v).unwrap()
    }

    fn agent() -> AgentSpec {
        AgentSpec {
            id: "research".into(),
            name: None,
            description: None,
            skills: vec![SkillSpec {
                id: "summarise".into(),
                name: None,
                description: None,
                tags: vec![],
            }],
            mode3: None,
        }
    }

    /// The Mode 3 entry carries `own_device: true` only while B holds the
    /// pair as own-device. It is absent otherwise, never written as
    /// `false`, and never in another mode's entry.
    #[test]
    fn the_mode_3_entry_says_own_device_only_while_held() {
        assert_eq!(
            mode_entry(Mode::AHostsExecution, true),
            json!({"mode": 3, "own_device": true})
        );
        assert_eq!(mode_entry(Mode::AHostsExecution, false), json!({"mode": 3}));
        for own_device in [false, true] {
            assert_eq!(mode_entry(Mode::BHosts, own_device), json!({"mode": 1}));
            assert_eq!(
                mode_entry(Mode::APaysTokens, own_device),
                json!({"mode": 2})
            );
        }
    }

    fn sandbox() -> batonly_core::mode3::CardSandbox {
        batonly_core::mode3::CardSandbox::from_card(&json!({
            "image": "ghcr.io/example/research-tools@sha256:4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945",
            "size_mib": 1200,
            "platforms": ["linux/arm64", "linux/amd64"],
            "resources": {"vcpus": 2, "memory_mib": 2048, "disk_mib": 8192},
            "egress": ["api.github.com:443"],
            "tool_tunnel": "ssh",
        }))
        .unwrap()
    }

    /// A card for the test grant with mode 3 granted (`granted`), the
    /// connector offering `offered`, and the agent's sandbox (`mode3`).
    fn mode3_card(
        granted: bool,
        offered: &[Mode],
        runtime_kind: &str,
        mode3: Option<&batonly_core::mode3::CardSandbox>,
        own_device: bool,
    ) -> Result<Value, CardBuildError> {
        let mut g = grant();
        if granted {
            g.agents[0].modes.push(Mode::AHostsExecution);
        }
        let caps = openclaw_like();
        let a = agent();
        build(
            &CardInput {
                agent: &a,
                grant: &g,
                card_revision: 1,
                issued_at: g.issued_at,
                offered_modes: offered,
                runtime_kind,
                capabilities: &caps,
                files: None,
                skill_runs_in: None,
                own_device,
                mode3,
                copy: None,
                starter_used: None,
                lookups: false,
                cards: None,
            },
            &SigningKey::from_bytes(&[7; 32]),
        )
    }

    fn modes_of(card: &Value) -> &Value {
        &card["capabilities"]["extensions"][0]["params"]["modes"]
    }

    const ALL: &[Mode] = &[Mode::BHosts, Mode::APaysTokens, Mode::AHostsExecution];

    /// The agent is not set up for Mode 3 (`mode3: None`: no enabled
    /// template or no sandbox, or a runtime that is not Hermes): no card
    /// lists Mode 3 or the member, granted and offered or not, held or not.
    /// The card is the one an agent without Mode 3 always had.
    #[test]
    fn a_card_without_the_agents_sandbox_has_no_mode_3_entry() {
        let (mut held, mut not_held) = (
            mode3_card(true, ALL, "openclaw", None, true).unwrap(),
            mode3_card(true, ALL, "openclaw", None, false).unwrap(),
        );
        // The card of the same agent before Mode 3 existed for it: the
        // grant without mode 3, the connector offering modes 1 and 2.
        let before = mode3_card(
            false,
            &[Mode::BHosts, Mode::APaysTokens],
            "openclaw",
            None,
            false,
        )
        .unwrap();
        for card in [&held, &not_held] {
            assert_eq!(*modes_of(card), json!([{"mode": 1}, {"mode": 2}]));
            assert!(!card.to_string().contains("own_device"), "{card}");
            assert!(!card.to_string().contains("sandbox"), "{card}");
            assert_eq!(
                card["capabilities"]["extensions"][0]["params"],
                before["capabilities"]["extensions"][0]["params"],
                "byte for byte the card without Mode 3"
            );
        }
        held["signatures"] = Value::Null;
        not_held["signatures"] = Value::Null;
        assert_eq!(held, not_held);
    }

    /// Mode 3 is listed only when the grant allows it, the connector
    /// offers it and the agent has its sandbox: each one missing leaves the
    /// entry out, whoever the card is for.
    #[test]
    fn the_mode_3_entry_needs_the_grant_the_connector_and_the_agent() {
        let sb = sandbox();
        let no3 = &[Mode::BHosts, Mode::APaysTokens][..];
        for own_device in [false, true] {
            for card in [
                mode3_card(false, ALL, "hermes", Some(&sb), own_device),
                mode3_card(true, no3, "hermes", Some(&sb), own_device),
                mode3_card(true, ALL, "hermes", None, own_device),
            ] {
                let card = card.unwrap();
                assert_eq!(*modes_of(&card), json!([{"mode": 1}, {"mode": 2}]));
                assert!(!card.to_string().contains("own_device"), "{card}");
                assert!(!card.to_string().contains("sandbox"), "{card}");
                assert!(batonly_client::cards::mode3_sandbox(&card).is_none());
            }
        }
        // A grant of mode 3 alone, for an agent that is not set up: no
        // card at all, never an empty one.
        let mut g = grant();
        g.agents[0].modes = vec![Mode::AHostsExecution];
        g.agents[0].default_mode = Mode::AHostsExecution;
        let caps = openclaw_like();
        let a = agent();
        let e = build(
            &CardInput {
                agent: &a,
                grant: &g,
                card_revision: 1,
                issued_at: g.issued_at,
                offered_modes: ALL,
                runtime_kind: "hermes",
                capabilities: &caps,
                files: None,
                skill_runs_in: None,
                own_device: true,
                mode3: None,
                copy: None,
                starter_used: None,
                lookups: false,
                cards: None,
            },
            &SigningKey::from_bytes(&[7; 32]),
        )
        .unwrap_err();
        assert_eq!(e, CardBuildError::NoMode("research".into()));
    }

    /// With all three, the card has one Mode 3 entry with the agent's
    /// sandbox, which A's reader accepts as written; `own_device: true` is
    /// in it only for a pair B holds, and is the only difference between
    /// the two cards. Modes 1 and 2 are as before.
    #[test]
    fn the_mode_3_entry_carries_the_sandbox_and_own_device_only_while_held() {
        let sb = sandbox();
        let held = mode3_card(true, ALL, "hermes", Some(&sb), true).unwrap();
        let not_held = mode3_card(true, ALL, "hermes", Some(&sb), false).unwrap();
        let sandbox_json = json!({
            "image": "ghcr.io/example/research-tools@sha256:4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945",
            "size_mib": 1200,
            "platforms": ["linux/arm64", "linux/amd64"],
            "resources": {"vcpus": 2, "memory_mib": 2048, "disk_mib": 8192},
            "egress": ["api.github.com:443"],
            "tool_tunnel": "ssh",
        });
        assert_eq!(
            *modes_of(&held),
            json!([{"mode": 1}, {"mode": 2},
                   {"mode": 3, "own_device": true, "sandbox": sandbox_json}])
        );
        assert_eq!(
            *modes_of(&not_held),
            json!([{"mode": 1}, {"mode": 2}, {"mode": 3, "sandbox": sandbox_json}])
        );
        assert!(!not_held.to_string().contains("own_device"));
        let kid = batonly_core::types::DeviceId::from_verifying_key(
            &SigningKey::from_bytes(&[7; 32]).verifying_key(),
        );
        for card in [&held, &not_held] {
            // Signed, and read by A with the type B wrote it from.
            jws::verify(card, &kid, DocumentType::AgentCard).unwrap();
            assert_eq!(
                batonly_core::mode3::CardSandbox::from_modes(modes_of(card)).unwrap(),
                Some(sb.clone())
            );
            let (read, revision) = batonly_client::cards::mode3_sandbox(card).unwrap();
            assert_eq!((read, revision), (sb.clone(), 1));
        }
        // Under the signature: a peer cannot add the member to its card.
        let mut forged = not_held.clone();
        forged["capabilities"]["extensions"][0]["params"]["modes"][2]["own_device"] = json!(true);
        assert!(jws::verify(&forged, &kid, DocumentType::AgentCard).is_err());

        // Mode 3 alone (a grant issued with `--mode 3`): the card has it.
        let only = mode3_card_only(&sb);
        assert_eq!(modes_of(&only).as_array().unwrap().len(), 1);
        assert_eq!(modes_of(&only)[0]["mode"], 3);
        assert_eq!(
            only["capabilities"]["extensions"][0]["params"]["default_mode"],
            3
        );
    }

    fn mode3_card_only(sb: &batonly_core::mode3::CardSandbox) -> Value {
        let mut g = grant();
        g.agents[0].modes = vec![Mode::AHostsExecution];
        g.agents[0].default_mode = Mode::AHostsExecution;
        let caps = openclaw_like();
        let a = agent();
        build(
            &CardInput {
                agent: &a,
                grant: &g,
                card_revision: 1,
                issued_at: g.issued_at,
                offered_modes: &[Mode::APaysTokens, Mode::AHostsExecution],
                runtime_kind: "hermes",
                capabilities: &caps,
                files: None,
                skill_runs_in: None,
                own_device: true,
                mode3: Some(sb),
                copy: None,
                starter_used: None,
                lookups: false,
                cards: None,
            },
            &SigningKey::from_bytes(&[7; 32]),
        )
        .unwrap()
    }

    /// Members at their default are left out before signing (§ Signing,
    /// step 2): a sandbox that asks for no resources and no egress has
    /// neither member, and A reads it back the same. A sandbox that breaks
    /// a card rule is never signed.
    #[test]
    fn the_mode_3_entry_omits_defaults_and_refuses_a_bad_sandbox() {
        let mut sb = sandbox();
        sb.resources = batonly_core::mode3::CardResources::default();
        sb.egress.clear();
        let entry = mode3_entry(&sb, false).unwrap();
        assert_eq!(
            entry,
            json!({"mode": 3, "sandbox": {
                "image": "ghcr.io/example/research-tools@sha256:4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945",
                "size_mib": 1200,
                "platforms": ["linux/arm64", "linux/amd64"],
                "tool_tunnel": "ssh",
            }})
        );
        assert_eq!(
            batonly_core::mode3::CardSandbox::from_card(&entry["sandbox"]).unwrap(),
            sb
        );
        let mut bad = sandbox();
        bad.platforms.clear();
        assert!(matches!(
            mode3_entry(&bad, true),
            Err(CardBuildError::Sandbox(_))
        ));
        assert!(matches!(
            mode3_card(true, ALL, "hermes", Some(&bad), true),
            Err(CardBuildError::Sandbox(_))
        ));
    }

    /// #425 (instances.md § 6.1): every card says `isolation: shared`
    /// while the connector has no per-requester copies, with no
    /// `conversation_epoch` and no `retention`, and A's parser reads it as
    /// shared with no copy terms.
    #[test]
    fn every_card_says_isolation_shared_and_nothing_else_of_a_copy() {
        let g = grant();
        let key = SigningKey::from_bytes(&[7; 32]);
        let caps = openclaw_like();
        let a = agent();
        for offered in [
            &[Mode::BHosts][..],
            &[Mode::APaysTokens],
            &[Mode::BHosts, Mode::APaysTokens],
        ] {
            let card = build(
                &CardInput {
                    agent: &a,
                    grant: &g,
                    card_revision: 1,
                    issued_at: g.issued_at,
                    offered_modes: offered,
                    runtime_kind: "openclaw",
                    capabilities: &caps,
                    files: None,
                    skill_runs_in: None,
                    own_device: false,
                    copy: None,
                    mode3: None,
                    starter_used: None,
                    lookups: false,
                    cards: None,
                },
                &key,
            )
            .unwrap();
            let params = &card["capabilities"]["extensions"][0]["params"];
            assert_eq!(params["isolation"], json!("shared"), "{offered:?}");
            assert!(params.get("conversation_epoch").is_none(), "{params}");
            assert!(params.get("retention").is_none(), "{params}");
            let terms = batonly_client::cards::instance_terms(&card);
            assert_eq!(
                terms.isolation,
                batonly_client::model::Isolation::Shared,
                "{offered:?}"
            );
            assert_eq!((terms.retention, terms.conversation_epoch), (None, None));
            // The field is under the signature.
            let kid = batonly_core::types::DeviceId::from_verifying_key(&key.verifying_key());
            jws::verify(&card, &kid, DocumentType::AgentCard).unwrap();
            let mut forged = card.clone();
            forged["capabilities"]["extensions"][0]["params"]["isolation"] = json!("per_requester");
            assert!(jws::verify(&forged, &kid, DocumentType::AgentCard).is_err());
        }
    }
}
