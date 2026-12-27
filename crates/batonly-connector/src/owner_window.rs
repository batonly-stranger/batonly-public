//! What the owner's window names a card and a person by (C46, #1447).
//!
//! - **The card** is named as the agent's card gives the skill: its `name`
//!   in `connector.toml`, else its ID, as [`crate::daemon::SkillSpec::label`]
//!   gives the `AgentSkill` name, never the skill ID where the card shows
//!   another name (on 1dd48ea2 the notice said "tone" for "Calm tone"). A
//!   skill the agent does not list has no card name: a friend's task may
//!   name any skill, and what a friend sent is never shown as the card's
//!   name. The card built for one friend can leave out a skill this still
//!   names (one the friend's grant refuses with `never`, or one the
//!   runtime does not load), so a refused task can carry a name; it is the
//!   owner's text either way. A blank name is no name.
//! - **The person** is what the owner's computer keeps of them (C49's
//!   record, [`People::read`]): the name the owner typed, and the kind of
//!   device the friend's side said it is when a link let it in. Never a
//!   device code, and never the name a device gave about itself (the pair
//!   record's `name` is the one the other device sent; N15). The window
//!   words the kind; this module gives it as its wire value.
//!
//! The control socket adds `card_name`, `requester_kind` and
//! `requester_typed_name` to the items of `approvals.list` and
//! `activity.list`, each left out when it is not known. Read only: nothing
//! here writes.

use std::collections::BTreeMap;
use std::path::Path;

use batonly_core::pairing::invite::JoinerKind;
use batonly_core::types::DeviceId;
use serde_json::{Map, Value};

use crate::daemon::AgentSpec;

/// The card names of the shared agents: agent ID, then skill ID, to the
/// name the agent's card gives the skill.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CardNames(BTreeMap<String, BTreeMap<String, String>>);

impl CardNames {
    /// The names `agents` (as the running connector serves them, the
    /// owner's switched-on skills included) list.
    #[must_use]
    pub fn of_agents(agents: &[AgentSpec]) -> Self {
        Self(
            agents
                .iter()
                .map(|a| {
                    // A blank name is no name: the field is absent, never "".
                    let skills = a
                        .skills
                        .iter()
                        .map(|s| (s.id.clone(), s.label().name))
                        .filter(|(_, name)| !name.trim().is_empty())
                        .collect();
                    (a.id.clone(), skills)
                })
                .collect(),
        )
    }

    /// The names read from the data directory's `connector.toml` and the
    /// owner's switches, for a reader without the running connector (the
    /// app's look while the control socket is down). An estimate of what
    /// the card lists: a connector started with another `--config`, a
    /// switched-on skill whose source changed, or the fake runtime can
    /// list otherwise. Empty when the config cannot be read.
    #[must_use]
    pub fn from_config(data_dir: &Path) -> Self {
        let Ok(cfg) = crate::daemon::ConnectorConfig::load(&crate::daemon::config_path(data_dir))
        else {
            return Self::default();
        };
        let cdir = crate::daemon::connector_dir(data_dir);
        let mut names = Self::of_agents(&cfg.agents);
        for (agent, skills) in &mut names.0 {
            // A switched-on skill `connector.toml` does not list: its ID is
            // its name (`owner_skills_at_start`).
            let Ok(Some(rec)) = crate::owner_skills::load(&cdir, agent) else {
                continue;
            };
            for src in rec.sources {
                skills.entry(src.name.clone()).or_insert(src.name);
            }
        }
        names
    }

    /// The card name of `skill` on `agent`, if the agent lists it.
    #[must_use]
    pub fn name(&self, agent: &str, skill: Option<&str>) -> Option<&str> {
        self.0.get(agent)?.get(skill?).map(String::as_str)
    }
}

/// Who the people are, as the owner's computer keeps them (C49's record,
/// `person/<device>` in the wire store): the kind of device each said it
/// is when a link let it in, and the name the owner typed ("Add name").
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct People {
    /// The kind of device, by device.
    pub kinds: BTreeMap<DeviceId, JoinerKind>,
    /// The name the owner typed, by device (the owner's own text; still
    /// shown as text only).
    pub typed_names: BTreeMap<DeviceId, String>,
}

impl People {
    /// Read from `data_dir`'s wire store. The one place this module reads
    /// C49's record, so a rename there costs one line here.
    #[must_use]
    pub fn read(data_dir: &Path) -> Self {
        let mut out = Self::default();
        for (device, p) in crate::daemon::owner_notices::people(data_dir) {
            if let Some(k) = p.kind {
                out.kinds.insert(device.clone(), k);
            }
            if let Some(n) = p.name.filter(|n| !n.trim().is_empty()) {
                out.typed_names.insert(device, n);
            }
        }
        out
    }

    fn of(v: Option<&Value>) -> Option<DeviceId> {
        v?.as_str()?.parse().ok()
    }
}

/// Add `card_name`, `requester_kind` and `requester_typed_name` to one item
/// of `approvals.list` or `activity.list` (its `agent_id`, `skill_id` and
/// `requester`). A member already there is kept.
pub fn fill_item(item: &mut Map<String, Value>, cards: &CardNames, people: &People) {
    let card = item
        .get("agent_id")
        .and_then(Value::as_str)
        .and_then(|a| cards.name(a, item.get("skill_id").and_then(Value::as_str)))
        .map(str::to_owned);
    if let Some(c) = card {
        item.entry("card_name").or_insert(Value::String(c));
    }
    let Some(who) = People::of(item.get("requester")) else {
        return;
    };
    if let Some(k) = people.kinds.get(&who) {
        item.entry("requester_kind")
            .or_insert_with(|| Value::String(k.as_str().to_owned()));
    }
    if let Some(n) = people.typed_names.get(&who) {
        item.entry("requester_typed_name")
            .or_insert_with(|| Value::String(n.clone()));
    }
}

/// [`fill_item`] on each item of `activity.list`'s `running`, `waiting`
/// and `recent`.
pub fn fill_activity(m: &mut Map<String, Value>, cards: &CardNames, people: &People) {
    for list in ["running", "waiting", "recent"] {
        if let Some(Value::Array(items)) = m.get_mut(list) {
            for it in items.iter_mut().filter_map(Value::as_object_mut) {
                fill_item(it, cards, people);
            }
        }
    }
}

#[cfg(test)]
mod tests;
