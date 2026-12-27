//! What changes from one grant revision to the next, coded (#387 PR G2,
//! ui-contract.md § 5.5 `grant.preview`): one [`Change`] per field, with
//! values, never words, and whether the change gives the requester more
//! than before ([`Diff::widens`]). The app words it; the CLI keeps its own
//! English diff (`batonly-cli`'s `grant_diff`), which this follows field
//! for field.
//!
//! Pure: it reads the two grants and nothing else.
//!
//! Fields (`field`):
//!
//! - `agent` (`agent_id`): `from`/`to` whether the agent is shared;
//! - `skill_policy` (`agent_id`, `skill_id`): the policy a task naming the
//!   skill gets (its own entry, else the agent's `default_skill_policy`), so
//!   a skill that moves into or out of the list shows only when that
//!   policy changes;
//! - `plain_chat` (`agent_id`): the policy a task naming no skill gets
//!   (`plain_chat`, else `default_skill_policy`, #444);
//! - `default_skill_policy` (`agent_id`);
//! - `modes` (`agent_id`): the mode numbers;
//! - `starter` (`agent_id`): the starter policy in force, `{tasks,
//!   spend_usd}` or `null`;
//! - `caps.wall_clock_s`, `caps.spend_usd`, `caps.turns`: `null` is no cap
//!   (the wall clock then takes the connector's ceiling at admission);
//! - `concurrent_tasks`, `expires_at` (`null`: no expiry),
//!   `mode3_max_keep_s` (`null`: no `mode3` block), `auto_resubmit`,
//!   `approval_wait_s`, `input_wait_s`.
//!
//! An agent that is added has its `agent` change and then one change per
//! field above from `null`; an agent that is removed has only its `agent`
//! change. A new grant (no revision before it) is a diff from nothing:
//! every agent added, every grant field from `null`.
//!
//! **Widens** when an agent is added, a skill's or plain chat's policy or
//! an agent's `default_skill_policy` becomes more permissive (`never` <
//! `ask` < `auto`), a mode is added, a starter policy is added or gives more
//! tasks or a higher spend per task, a cap goes up or is removed,
//! `concurrent_tasks` or `auto_resubmit` goes up, `mode3_max_keep_s` goes up
//! as the limit in force (no `mode3` block is the protocol limit, 86,400 s),
//! or the expiry moves later or is removed. The two waits never widen (they
//! are how long a task waits, not what it may do).

use batonly_core::grant::{AgentGrant, Grant, SkillPolicy};
use batonly_core::types::{Timestamp, Usd};
use serde::Serialize;
use serde_json::{Value, json};

/// One changed field.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct Change {
    /// The field's code (module docs).
    pub field: &'static str,
    /// The agent, for a per-agent field.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    /// The skill, for `skill_policy`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skill_id: Option<String>,
    /// The value before (`null`: none, or no revision before).
    pub from: Value,
    /// The value after.
    pub to: Value,
}

/// What changes from one revision to the next.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub(crate) struct Diff {
    /// The changed fields, in a fixed order: removed agents, then each
    /// agent of the new revision in its order, then the grant's fields.
    pub changes: Vec<Change>,
    /// Whether any change gives the requester more (module docs).
    pub widens: bool,
}

/// How permissive a policy is: higher is wider.
fn rank(p: SkillPolicy) -> u8 {
    match p {
        SkillPolicy::Never => 0,
        SkillPolicy::Ask => 1,
        SkillPolicy::Auto => 2,
    }
}

fn policy(p: SkillPolicy) -> Value {
    json!(p)
}

fn modes(a: &AgentGrant) -> Value {
    json!(a.modes.iter().map(|m| m.number()).collect::<Vec<_>>())
}

fn starter(a: &AgentGrant) -> Value {
    a.starter_policy().map_or(
        Value::Null,
        |s| json!({"tasks": s.tasks, "spend_usd": s.spend_usd.to_string()}),
    )
}

/// Whether optional cap `to` is wider than `from` (`None`: no cap, the
/// widest).
fn cap_wider<T: PartialOrd>(from: Option<&T>, to: Option<&T>) -> bool {
    match (from, to) {
        (Some(_), None) => true,
        (Some(f), Some(t)) => t > f,
        (None, _) => false,
    }
}

/// Whether expiry `to` is later than `from` (`None`: never).
fn later(from: Option<Timestamp>, to: Option<Timestamp>) -> bool {
    match (from, to) {
        (Some(_), None) => true,
        (Some(f), Some(t)) => t > f,
        (None, _) => false,
    }
}

struct Builder {
    diff: Diff,
}

impl Builder {
    fn push(
        &mut self,
        field: &'static str,
        agent: Option<&str>,
        skill: Option<&str>,
        from: Value,
        to: Value,
        widens: bool,
    ) {
        if from == to {
            return;
        }
        self.diff.widens |= widens;
        self.diff.changes.push(Change {
            field,
            agent_id: agent.map(str::to_owned),
            skill_id: skill.map(str::to_owned),
            from,
            to,
        });
    }

    /// The per-agent fields of `a`, from `was` (`None`: added).
    fn agent(&mut self, was: Option<&AgentGrant>, a: &AgentGrant) {
        let id = Some(a.agent_id.as_str());
        if was.is_none() {
            self.push("agent", id, None, json!(false), json!(true), true);
        }
        let skills: std::collections::BTreeSet<&String> = was
            .iter()
            .flat_map(|w| w.skills.keys())
            .chain(a.skills.keys())
            .collect();
        for k in skills {
            let to = a.skill_policy(Some(k));
            let from = was.map(|w| w.skill_policy(Some(k)));
            self.push(
                "skill_policy",
                id,
                Some(k),
                from.map_or(Value::Null, policy),
                policy(to),
                from.is_none_or(|f| rank(to) > rank(f)),
            );
        }
        let to = a.plain_chat_policy();
        let from = was.map(AgentGrant::plain_chat_policy);
        self.push(
            "plain_chat",
            id,
            None,
            from.map_or(Value::Null, policy),
            policy(to),
            from.is_none_or(|f| rank(to) > rank(f)),
        );
        let to = a.default_skill_policy;
        let from = was.map(|w| w.default_skill_policy);
        self.push(
            "default_skill_policy",
            id,
            None,
            from.map_or(Value::Null, policy),
            policy(to),
            from.is_none_or(|f| rank(to) > rank(f)),
        );
        self.push(
            "modes",
            id,
            None,
            was.map_or(Value::Null, modes),
            modes(a),
            was.is_none_or(|w| a.modes.iter().any(|m| !w.modes.contains(m))),
        );
        let (from, to) = (was.and_then(AgentGrant::starter_policy), a.starter_policy());
        let wider = match (from, to) {
            (_, None) => false,
            (None, Some(_)) => true,
            (Some(f), Some(t)) => t.tasks > f.tasks || t.spend_usd > f.spend_usd,
        };
        self.push(
            "starter",
            id,
            None,
            was.map_or(Value::Null, starter),
            starter(a),
            wider,
        );
    }
}

/// What changes from `old` (`None`: a new grant) to `new`.
#[must_use]
#[allow(clippy::too_many_lines)] // one change per field, in order
pub(crate) fn diff(old: Option<&Grant>, new: &Grant) -> Diff {
    let mut b = Builder {
        diff: Diff::default(),
    };
    if let Some(old) = old {
        for a in &old.agents {
            if new.agent(a.agent_id.as_str()).is_none() {
                b.push(
                    "agent",
                    Some(a.agent_id.as_str()),
                    None,
                    json!(true),
                    json!(false),
                    false,
                );
            }
        }
    }
    for a in &new.agents {
        b.agent(old.and_then(|o| o.agent(a.agent_id.as_str())), a);
    }
    // The grant's own fields: `null` before a new grant.
    let field = |f: fn(&Grant) -> Value| old.map_or(Value::Null, f);
    let (oc, nc) = (old.map(|o| &o.caps), &new.caps);
    b.push(
        "caps.wall_clock_s",
        None,
        None,
        field(|g| json!(g.caps.wall_clock_s)),
        json!(nc.wall_clock_s),
        old.is_none()
            || cap_wider(
                oc.and_then(|c| c.wall_clock_s.as_ref()),
                nc.wall_clock_s.as_ref(),
            ),
    );
    let usd = |u: Option<&Usd>| u.map_or(Value::Null, |u| json!(u.to_string()));
    b.push(
        "caps.spend_usd",
        None,
        None,
        field(|g| {
            g.caps
                .spend_usd
                .as_ref()
                .map_or(Value::Null, |u| json!(u.to_string()))
        }),
        usd(nc.spend_usd.as_ref()),
        old.is_none() || cap_wider(oc.and_then(|c| c.spend_usd.as_ref()), nc.spend_usd.as_ref()),
    );
    b.push(
        "caps.turns",
        None,
        None,
        field(|g| json!(g.caps.turns)),
        json!(nc.turns),
        old.is_none() || cap_wider(oc.and_then(|c| c.turns.as_ref()), nc.turns.as_ref()),
    );
    b.push(
        "concurrent_tasks",
        None,
        None,
        field(|g| json!(g.concurrent_tasks)),
        json!(new.concurrent_tasks),
        old.is_none_or(|o| new.concurrent_tasks > o.concurrent_tasks),
    );
    b.push(
        "expires_at",
        None,
        None,
        field(|g| json!(g.expires_at)),
        json!(new.expires_at),
        old.is_none_or(|o| later(o.expires_at, new.expires_at)),
    );
    let keep = |g: &Grant| g.mode3.map(|m| m.max_keep_s);
    b.push(
        "mode3_max_keep_s",
        None,
        None,
        field(|g| json!(g.mode3.map(|m| m.max_keep_s))),
        json!(keep(new)),
        // No `mode3` block means the protocol's own limit applies, so the
        // comparison is of the effective limits, never of the blocks.
        old.is_none_or(|o| {
            keep(new).unwrap_or(batonly_core::mode3::MAX_KEEP_S)
                > keep(o).unwrap_or(batonly_core::mode3::MAX_KEEP_S)
        }),
    );
    b.push(
        "auto_resubmit",
        None,
        None,
        field(|g| json!(g.restart.auto_resubmit_max)),
        json!(new.restart.auto_resubmit_max),
        old.is_none_or(|o| new.restart.auto_resubmit_max > o.restart.auto_resubmit_max),
    );
    b.push(
        "approval_wait_s",
        None,
        None,
        field(|g| json!(g.timeouts.approval_s)),
        json!(new.timeouts.approval_s),
        false,
    );
    b.push(
        "input_wait_s",
        None,
        None,
        field(|g| json!(g.timeouts.input_s)),
        json!(new.timeouts.input_s),
        false,
    );
    b.diff
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use batonly_core::grant::{
        AgentGrant, AgentStarter, Caps, Grant, GrantStatus, Mode3, Restart, SkillPolicy, Timeouts,
    };
    use batonly_core::types::{DeviceId, Mode, Timestamp};
    use serde_json::{Value, json};

    use super::{Change, diff};

    fn device(n: u8) -> DeviceId {
        batonly_core::crypto::DeviceKey::from_seed(&[n; 32]).device_id()
    }

    fn agent(id: &str, skills: &[(&str, SkillPolicy)], modes: &[Mode]) -> AgentGrant {
        AgentGrant::new(
            id.parse().unwrap(),
            skills
                .iter()
                .map(|(k, p)| ((*k).to_owned(), *p))
                .collect::<BTreeMap<_, _>>(),
            Some(SkillPolicy::Ask),
            SkillPolicy::Ask,
            modes.to_vec(),
            modes[0],
            None,
        )
    }

    /// A grant with agent `research` (skill `summarise` `ask`, Mode 1).
    fn base() -> Grant {
        Grant {
            v: 1,
            grant_id: "0190a5e0-0000-7000-8000-000000000001".parse().unwrap(),
            revision: 1,
            status: GrantStatus::Active,
            provider: device(1),
            requester: device(2),
            issued_at: Timestamp::from_unix_millis(1_700_000_000_000),
            expires_at: Some(Timestamp::from_unix_millis(1_800_000_000_000)),
            agents: vec![agent(
                "research",
                &[("summarise", SkillPolicy::Ask)],
                &[Mode::BHosts],
            )],
            caps: Caps {
                spend_usd: Some("1.00".parse().unwrap()),
                wall_clock_s: Some(3600),
                turns: Some(10),
            },
            concurrent_tasks: 2,
            timeouts: Timeouts {
                approval_s: 86_400,
                input_s: 86_400,
            },
            restart: Restart {
                auto_resubmit_max: 0,
            },
            mode2: None,
            mode3: None,
            signatures: Vec::new(),
        }
    }

    fn only(d: &super::Diff) -> &Change {
        assert_eq!(d.changes.len(), 1, "{:?}", d.changes);
        &d.changes[0]
    }

    #[test]
    fn grant_diff_no_change_is_empty_and_does_not_widen() {
        let g = base();
        let mut next = g.clone();
        // A new revision issued later: no field B sets changed.
        next.revision = 2;
        next.issued_at = Timestamp::from_unix_millis(1_700_000_100_000);
        let d = diff(Some(&g), &next);
        assert_eq!(d.changes, Vec::new());
        assert!(!d.widens);
    }

    #[test]
    fn grant_diff_skill_policy_wider_and_narrower() {
        let g = base();
        let mut next = g.clone();
        next.agents[0]
            .skills
            .insert("summarise".into(), SkillPolicy::Auto);
        let d = diff(Some(&g), &next);
        assert_eq!(
            only(&d),
            &Change {
                field: "skill_policy",
                agent_id: Some("research".into()),
                skill_id: Some("summarise".into()),
                from: json!("ask"),
                to: json!("auto"),
            }
        );
        assert!(d.widens);
        next.agents[0]
            .skills
            .insert("summarise".into(), SkillPolicy::Never);
        let d = diff(Some(&g), &next);
        assert_eq!(only(&d).to, json!("never"));
        assert!(!d.widens);
    }

    #[test]
    fn grant_diff_skill_added_shows_only_when_its_policy_changes() {
        let g = base();
        let mut next = g.clone();
        // Listed at the policy it had as an unlisted skill (`ask`): no
        // change in what a task naming it gets.
        next.agents[0]
            .skills
            .insert("translate".into(), SkillPolicy::Ask);
        assert_eq!(diff(Some(&g), &next).changes, Vec::new());
        next.agents[0]
            .skills
            .insert("translate".into(), SkillPolicy::Auto);
        let d = diff(Some(&g), &next);
        assert_eq!(only(&d).skill_id.as_deref(), Some("translate"));
        assert_eq!(
            (&only(&d).from, &only(&d).to),
            (&json!("ask"), &json!("auto"))
        );
        assert!(d.widens);
    }

    #[test]
    fn grant_diff_plain_chat_and_default_policy() {
        let g = base();
        let mut next = g.clone();
        next.agents[0].plain_chat = Some(SkillPolicy::Auto);
        let d = diff(Some(&g), &next);
        assert_eq!(only(&d).field, "plain_chat");
        assert!(d.widens);
        // The same policy set explicitly instead of by default: no change.
        let mut old = g.clone();
        old.agents[0].plain_chat = None;
        assert_eq!(diff(Some(&old), &g).changes, Vec::new());
        let mut next = g.clone();
        next.agents[0].default_skill_policy = SkillPolicy::Never;
        let d = diff(Some(&g), &next);
        assert_eq!(only(&d).field, "default_skill_policy");
        assert!(!d.widens);
        let d = diff(Some(&next), &g);
        assert!(d.widens);
    }

    #[test]
    fn grant_diff_modes_added_widen_removed_do_not() {
        let g = base();
        let mut next = g.clone();
        next.agents[0].modes = vec![Mode::BHosts, Mode::APaysTokens];
        let d = diff(Some(&g), &next);
        assert_eq!(
            (only(&d).field, &only(&d).from, &only(&d).to),
            ("modes", &json!([1]), &json!([1, 2]))
        );
        assert!(d.widens);
        let d = diff(Some(&next), &g);
        assert!(!d.widens && d.changes.len() == 1);
    }

    #[test]
    fn grant_diff_agents_added_and_removed() {
        let g = base();
        let mut next = g.clone();
        next.agents.push(agent(
            "writer",
            &[("draft", SkillPolicy::Never)],
            &[Mode::BHosts],
        ));
        let d = diff(Some(&g), &next);
        assert!(d.widens);
        let fields: Vec<(&str, Option<&str>)> = d
            .changes
            .iter()
            .map(|c| (c.field, c.skill_id.as_deref()))
            .collect();
        assert_eq!(
            fields,
            vec![
                ("agent", None),
                ("skill_policy", Some("draft")),
                ("plain_chat", None),
                ("default_skill_policy", None),
                ("modes", None),
            ]
        );
        assert!(
            d.changes
                .iter()
                .all(|c| c.agent_id.as_deref() == Some("writer"))
        );
        assert!(d.changes[1..].iter().all(|c| c.from == Value::Null));
        // Removed: one change, not wider.
        let d = diff(Some(&next), &g);
        assert_eq!(
            only(&d),
            &Change {
                field: "agent",
                agent_id: Some("writer".into()),
                skill_id: None,
                from: json!(true),
                to: json!(false),
            }
        );
        assert!(!d.widens);
    }

    #[test]
    fn grant_diff_caps_up_or_removed_widen_down_does_not() {
        type Case = (fn(&mut Caps), &'static str, bool);
        let g = base();
        let cases: [Case; 6] = [
            (|c| c.wall_clock_s = Some(7200), "caps.wall_clock_s", true),
            (|c| c.wall_clock_s = Some(60), "caps.wall_clock_s", false),
            (|c| c.spend_usd = None, "caps.spend_usd", true),
            (
                |c| c.spend_usd = Some("0.50".parse().unwrap()),
                "caps.spend_usd",
                false,
            ),
            (|c| c.turns = Some(11), "caps.turns", true),
            (|c| c.turns = Some(9), "caps.turns", false),
        ];
        for (f, field, widens) in cases {
            let mut next = g.clone();
            f(&mut next.caps);
            let d = diff(Some(&g), &next);
            assert_eq!(only(&d).field, field);
            assert_eq!(d.widens, widens, "{field}: {:?}", d.changes);
        }
        let mut next = g.clone();
        next.caps.spend_usd = None;
        assert_eq!(only(&diff(Some(&g), &next)).from, json!("1.00"));
        assert_eq!(only(&diff(Some(&g), &next)).to, Value::Null);
    }

    #[test]
    fn grant_diff_expiry_later_or_removed_widens() {
        let g = base();
        let mut next = g.clone();
        next.expires_at = None;
        let d = diff(Some(&g), &next);
        assert_eq!(only(&d).field, "expires_at");
        assert!(d.widens);
        next.expires_at = Some(Timestamp::from_unix_millis(1_750_000_000_000));
        assert!(!diff(Some(&g), &next).widens);
        next.expires_at = Some(Timestamp::from_unix_millis(1_850_000_000_000));
        assert!(diff(Some(&g), &next).widens);
    }

    #[test]
    fn grant_diff_concurrency_keep_resubmit_and_waits() {
        let g = base();
        let mut next = g.clone();
        next.concurrent_tasks = 3;
        assert!(diff(Some(&g), &next).widens);
        assert!(!diff(Some(&next), &g).widens);
        let mut next = g.clone();
        next.mode3 = Some(Mode3 { max_keep_s: 60 });
        let d = diff(Some(&g), &next);
        // No block is the protocol limit (86 400 s): adding 60 narrows it.
        assert_eq!((only(&d).field, d.widens), ("mode3_max_keep_s", false));
        // Taking a tight block away widens it back to the protocol limit.
        let d = diff(Some(&next), &g);
        assert_eq!((only(&d).field, d.widens), ("mode3_max_keep_s", true));
        let mut tight = g.clone();
        tight.mode3 = Some(Mode3 { max_keep_s: 60 });
        let mut wide = g.clone();
        wide.mode3 = Some(Mode3 { max_keep_s: 3600 });
        assert!(diff(Some(&tight), &wide).widens);
        assert!(!diff(Some(&wide), &tight).widens);
        // An explicit block at the protocol limit is no change in effect.
        let mut same = g.clone();
        same.mode3 = Some(Mode3 {
            max_keep_s: batonly_core::mode3::MAX_KEEP_S,
        });
        assert!(!diff(Some(&g), &same).widens);
        assert!(!diff(Some(&same), &g).widens);
        let mut next = g.clone();
        next.restart.auto_resubmit_max = 2;
        let d = diff(Some(&g), &next);
        assert_eq!((only(&d).field, d.widens), ("auto_resubmit", true));
        let mut next = g.clone();
        next.timeouts.approval_s = 172_800;
        next.timeouts.input_s = 600;
        let d = diff(Some(&g), &next);
        let fields: Vec<&str> = d.changes.iter().map(|c| c.field).collect();
        assert_eq!(fields, vec!["approval_wait_s", "input_wait_s"]);
        assert!(!d.widens);
    }

    #[test]
    fn grant_diff_starter_added_or_raised_widens() {
        let mut g = base();
        g.agents[0].modes = vec![Mode::APaysTokens];
        g.agents[0].default_mode = Mode::APaysTokens;
        let st = |tasks, spend: &str| AgentStarter {
            tasks,
            spend_usd: spend.parse().unwrap(),
        };
        let mut next = g.clone();
        next.agents[0] = next.agents[0].clone().with_starter(Some(st(3, "0.25")));
        let d = diff(Some(&g), &next);
        assert_eq!(only(&d).field, "starter");
        assert_eq!(only(&d).to, json!({"tasks": 3, "spend_usd": "0.25"}));
        assert!(d.widens);
        let mut more = next.clone();
        more.agents[0] = more.agents[0].clone().with_starter(Some(st(3, "0.50")));
        assert!(diff(Some(&next), &more).widens);
        assert!(!diff(Some(&more), &next).widens);
        assert!(!diff(Some(&next), &g).widens);
    }

    #[test]
    fn grant_diff_new_grant_is_from_nothing_and_widens() {
        let g = base();
        let d = diff(None, &g);
        assert!(d.widens);
        assert!(
            d.changes
                .iter()
                .all(|c| c.from == Value::Null || c.field == "agent")
        );
        assert_eq!(d.changes[0].field, "agent");
        assert!(d.changes.iter().any(|c| c.field == "expires_at"));
        assert!(d.changes.iter().any(|c| c.field == "caps.spend_usd"));
    }
}
