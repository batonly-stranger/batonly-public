//! One requester per shared agent (mvp-decisions S2, threat model RT-4,
//! RT-11, R10; #283).
//!
//! Requesters bound to one shared agent share its runtime state: the
//! OpenClaw agent's workspace files and memory, the Hermes profile's
//! conversations and token set. A's content can then surface in another
//! requester's task. Until requesters are isolated (N2), the connector
//! serves each shared agent to at most one requester device with a live
//! grant, unless B opts in with `[sharing] multiple_requesters = true`.
//!
//! The rule is checked in one place, before any grant is provisioned,
//! stored or sent (`daemon::Shared::publish_grant`, which both `grant
//! issue` (the CLI, the grant offered at pairing) and the re-issue after a
//! key rotation go through). This module holds the rule itself, so the CLI
//! can tell B early with the same answer. (The lower-level
//! [`crate::orchestrator::Orchestrator::issue_grant`] stores and sends a
//! grant without this check; only the daemon calls it outside tests.)
//!
//! - A grant is **live** while its status is `active` and has not expired,
//!   and while its revocation has started but not finished (the runtime may
//!   still be stopping A's turn). A finished revocation frees the agent.
//! - **Expiry frees the agent too** (#409, owner 2026-11-30), once the
//!   connector has seen to two safeguards (`daemon::Shared::free_expired_agents`
//!   writes the outcome, [`Release`], and this module reads it): no task of
//!   the grant is still running (a running task is never cut off: the
//!   agent is freed when it ends, no fixed grace), and the runtime has
//!   cleaned the shared agent so the next requester starts with none of
//!   this one's conversation or state
//!   ([`crate::runtime::RuntimeAdapter::clean_shared_agent`]). An agent the
//!   runtime cannot clean stays reserved until B revokes
//!   ([`ExpiryState::ReservedUncleanable`]). Until the connector has
//!   written the outcome, an expired grant still holds the agent. An
//!   expired grant is still renewed by `grant issue`; a renewal makes the
//!   outcome stale (it names the expiry it was written for) and the grant
//!   holds again.
//! - A grant to a requester is refused when it names an agent that another
//!   requester holds a live grant for, and that this requester does not
//!   already hold. Re-granting, renewing and narrowing the same requester's
//!   grant are never refused.
//! - Live grants from before the rule (two requesters on one agent) are
//!   kept and served; the connector warns at start ([`Grants::crowded`]) and
//!   refuses any new requester on that agent.

use std::collections::{BTreeMap, BTreeSet};

use batonly_core::grant::{Grant, GrantStatus};
use batonly_core::types::{DeviceId, Timestamp, Uuid7};

/// What the connector decided for one agent of an expired grant, written
/// by `daemon::Shared::free_expired_agents` and read back as part of
/// [`Grants`]. It names the `expires_at` of the grant revision it was
/// written for, so a renewal (a later expiry) makes it stale.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Release {
    /// The agent was cleaned and is free to share again.
    Freed,
    /// The runtime cannot clean the agent: it stays reserved until B
    /// revokes.
    Uncleanable,
}

impl Release {
    /// The stored word.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Release::Freed => "freed",
            Release::Uncleanable => "uncleanable",
        }
    }

    /// The marker's value for a grant that expired at `expires_at`.
    #[must_use]
    pub fn marker(self, expires_at: &str) -> String {
        format!("{} {expires_at}", self.as_str())
    }

    fn parse(marker: &str) -> Option<(Self, &str)> {
        let (word, at) = marker.split_once(' ')?;
        let r = match word {
            "freed" => Release::Freed,
            "uncleanable" => Release::Uncleanable,
            _ => return None,
        };
        Some((r, at))
    }
}

/// What B and A's card show of an agent whose grant has expired (#409).
/// The codes are stable; batonly1 writes the card text from them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpiryState {
    /// "The agent is free to share again."
    Freed,
    /// Access ended, a task of the grant is still running: the agent is
    /// freed when it ends (it is never cut off).
    Finishing,
    /// "Access ended. This agent stays reserved until you stop sharing."
    /// The runtime cannot clean the agent for the next requester.
    ReservedUncleanable,
}

impl ExpiryState {
    /// The stable code.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            ExpiryState::Freed => "sharing.agent_freed_at_expiry",
            ExpiryState::Finishing => "sharing.agent_finishing_after_expiry",
            ExpiryState::ReservedUncleanable => "sharing.agent_reserved_uncleanable",
        }
    }
}

/// What `connector.toml` must say to let several requesters share an agent.
pub const OPT_IN: &str = "[sharing] multiple_requesters = true";

/// Another requester's live grant on an agent a new grant names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holder {
    /// The other requester.
    pub requester: DeviceId,
    /// The shared agent both would use.
    pub agent: String,
    /// The other requester's grant.
    pub grant_id: Uuid7,
    /// Its revocation has started but not finished (the runtime may still
    /// be stopping its tasks, or the connector retries it).
    pub revoking: bool,
    /// That revocation is of a requester no longer paired (it unpaired, or
    /// its key rotated): `grant revoke` cannot name it, and only the
    /// connector's own retries finish it.
    pub retried_by_connector: bool,
}

/// The connector's grants as the rule sees them.
#[derive(Debug, Clone, Default)]
pub struct Grants {
    all: Vec<Grant>,
    /// Grants whose revocation started and has not finished: the task
    /// store's pending revocations, and revocations an unpairing or key
    /// rotation queued for a retry.
    revoking: BTreeSet<Uuid7>,
    /// Key rotations B confirmed, by the old key's grant: the device key
    /// that requester has now (the newest, after several rotations).
    rotated: BTreeMap<Uuid7, DeviceId>,
    /// Of `revoking`: revocations of requesters no longer paired.
    unpaired: BTreeSet<Uuid7>,
    /// The time expiry is judged at. `None` (no expiry view, as in
    /// [`Self::new`]): an expired grant still holds, as before #409.
    now: Option<Timestamp>,
    /// Outcomes of expiry for (grant, agent): the marker the connector
    /// wrote, with the `expires_at` it was written for.
    released: BTreeMap<(Uuid7, String), (Release, String)>,
    /// Expired grants with a task still running.
    running: BTreeSet<Uuid7>,
}

impl Grants {
    /// Every stored grant (each one's current revision), the grants being
    /// revoked, and the confirmed key rotations (the old key's grant, the
    /// requester's current key).
    #[must_use]
    pub fn new(
        grants: Vec<Grant>,
        revoking: impl IntoIterator<Item = Uuid7>,
        rotated: impl IntoIterator<Item = (Uuid7, DeviceId)>,
    ) -> Self {
        Self {
            all: grants,
            revoking: revoking.into_iter().collect(),
            rotated: rotated.into_iter().collect(),
            unpaired: BTreeSet::new(),
            now: None,
            released: BTreeMap::new(),
            running: BTreeSet::new(),
        }
    }

    /// Judge expiry at `now` (#409): `released` are the connector's stored
    /// outcomes, as `(grant, agent, marker)` ([`Release::marker`]), and
    /// `running` the grants with a task still running. Without this an
    /// expired grant holds its agents as before.
    #[must_use]
    pub fn with_expiry(
        mut self,
        now: Timestamp,
        released: impl IntoIterator<Item = (Uuid7, String, String)>,
        running: impl IntoIterator<Item = Uuid7>,
    ) -> Self {
        self.now = Some(now);
        self.released = released
            .into_iter()
            .filter_map(|(g, a, m)| {
                let (r, at) = Release::parse(&m)?;
                Some(((g, a), (r, at.to_owned())))
            })
            .collect();
        self.running = running.into_iter().collect();
        self
    }

    /// The outcome of expiry stored for `g`'s `agent`, if it is for the
    /// expiry `g` has now (a renewal makes it stale).
    fn release_of(&self, g: &Grant, agent: &str) -> Option<Release> {
        let (r, at) = self.released.get(&(g.grant_id.clone(), agent.to_owned()))?;
        (g.expires_at.as_ref().map(ToString::to_string).as_deref() == Some(at.as_str()))
            .then_some(*r)
    }

    fn expired(&self, g: &Grant) -> bool {
        self.now.is_some_and(|now| g.is_expired_at(now))
    }

    /// What expiry did to `g`'s hold on `agent`: `None` while the grant has
    /// not expired, is not active, or the connector has not seen to it yet.
    #[must_use]
    pub fn expiry_state(&self, g: &Grant, agent: &str) -> Option<ExpiryState> {
        if g.status != GrantStatus::Active || !self.expired(g) || g.agent(agent).is_none() {
            return None;
        }
        match self.release_of(g, agent) {
            Some(Release::Freed) => Some(ExpiryState::Freed),
            Some(Release::Uncleanable) => Some(ExpiryState::ReservedUncleanable),
            None if self.running.contains(&g.grant_id) => Some(ExpiryState::Finishing),
            None => None,
        }
    }

    /// What expiry did to each agent of `g` ([`Self::expiry_state`]); empty
    /// until the grant expires.
    #[must_use]
    pub fn expiry_states(&self, g: &Grant) -> Vec<(String, ExpiryState)> {
        g.agents
            .iter()
            .filter_map(|a| {
                let id = a.agent_id.as_str();
                Some((id.to_owned(), self.expiry_state(g, id)?))
            })
            .collect()
    }

    /// Whether `g` holds `agent`: [`Self::is_live`], except an agent expiry
    /// has freed.
    fn holds(&self, g: &Grant, agent: &str) -> bool {
        if self.revoking.contains(&g.grant_id) {
            return true;
        }
        g.status == GrantStatus::Active
            && !(self.expired(g) && self.release_of(g, agent) == Some(Release::Freed))
    }

    /// Mark grants being revoked because their requester is no longer
    /// paired (an unpairing or key rotation): only the connector's own
    /// retries finish those ([`Self::retried_by_connector`]).
    #[must_use]
    pub fn with_unpaired(mut self, grants: impl IntoIterator<Item = Uuid7>) -> Self {
        self.unpaired.extend(grants);
        self
    }

    /// Whether `grant_id` is being revoked because its requester is no
    /// longer paired: `grant revoke` cannot name it, and the connector
    /// retries it on its own at each tick.
    #[must_use]
    pub fn retried_by_connector(&self, grant_id: &Uuid7) -> bool {
        self.revoking.contains(grant_id) && self.unpaired.contains(grant_id)
    }

    /// Whether `g` holds its agents: `active` (an expired grant too, until
    /// the connector has freed an agent, [`Self::holds`]), or revoked with
    /// the revocation not finished: until it is, the runtime may still be
    /// running A's turn.
    #[must_use]
    pub fn is_live(&self, g: &Grant) -> bool {
        g.status == GrantStatus::Active || self.revoking.contains(&g.grant_id)
    }

    /// Whether `grant_id`'s revocation has started and not finished.
    #[must_use]
    pub fn is_revoking(&self, grant_id: &Uuid7) -> bool {
        self.revoking.contains(grant_id)
    }

    /// Every stored grant (each one's current revision), for the control
    /// socket's `grants.list` and `grant.changed` (#387 PR G1).
    pub(crate) fn all(&self) -> &[Grant] {
        &self.all
    }

    fn live(&self) -> impl Iterator<Item = &Grant> {
        self.all.iter().filter(|g| self.is_live(g))
    }

    /// The live grants that name `agent` (its holders, oldest stored
    /// first), for the control socket's `status.get` (#387 PR F2).
    pub(crate) fn live_on<'a>(&'a self, agent: &'a str) -> impl Iterator<Item = &'a Grant> + 'a {
        self.live().filter(move |g| g.agent(agent).is_some())
    }

    /// The requester `g` counts as: its own, or, for a grant of an old key
    /// still being revoked after B confirmed the key's rotation, the
    /// requester's current key (one requester, two keys for a while). The
    /// rotation is recorded against that exact grant, so a grant the old key
    /// gets later (a new pairing) is never taken for the new key's.
    fn who<'a>(&'a self, g: &'a Grant) -> &'a DeviceId {
        if self.revoking.contains(&g.grant_id)
            && let Some(new) = self.rotated.get(&g.grant_id)
        {
            return new;
        }
        &g.requester
    }

    /// The live grants of requesters other than `requester` (and other
    /// than `replaces`, the old key of a requester whose device key
    /// rotated) on the `agents` a new grant to `requester` names, for each
    /// agent `requester` does not already hold a live grant on. Empty: the
    /// grant may be issued.
    #[must_use]
    pub fn conflicts(
        &self,
        requester: &DeviceId,
        agents: &[&str],
        replaces: Option<&DeviceId>,
    ) -> Vec<Holder> {
        let held = |agent: &str| {
            self.live().any(|g| {
                &g.requester == requester && g.agent(agent).is_some() && self.holds(g, agent)
            })
        };
        let mut out: Vec<Holder> = Vec::new();
        for agent in agents {
            if held(agent) {
                continue;
            }
            for g in self.live() {
                if self.who(g) == requester || Some(&g.requester) == replaces {
                    continue;
                }
                if g.agent(agent).is_some()
                    && self.holds(g, agent)
                    && !out
                        .iter()
                        .any(|h| h.requester == g.requester && h.agent == *agent)
                {
                    out.push(Holder {
                        requester: g.requester.clone(),
                        agent: (*agent).to_owned(),
                        grant_id: g.grant_id.clone(),
                        revoking: self.revoking.contains(&g.grant_id),
                        retried_by_connector: self.retried_by_connector(&g.grant_id),
                    });
                }
            }
        }
        out
    }

    /// The shared agents expiry can free now (#409), with the expired
    /// grants to write the outcome for (grant, its `expires_at`): every
    /// holder of the agent is active, expired, not being revoked and has no
    /// task running, and at least one has no outcome stored yet. An agent
    /// another requester still holds (live, or running a task) is not
    /// listed: cleaning it would wipe that requester's state. `skip` names
    /// agents served in per-requester copies, which are released by
    /// construction.
    #[must_use]
    pub fn to_release(&self, skip: &dyn Fn(&str) -> bool) -> Vec<(String, Vec<(Uuid7, String)>)> {
        let mut agents: BTreeSet<&str> = BTreeSet::new();
        for g in &self.all {
            agents.extend(g.agents.iter().map(|a| a.agent_id.as_str()));
        }
        let mut out = Vec::new();
        for agent in agents {
            if skip(agent) {
                continue;
            }
            let holders: Vec<&Grant> = self
                .all
                .iter()
                .filter(|g| g.agent(agent).is_some() && self.holds(g, agent))
                .collect();
            let idle_expired = |g: &&Grant| {
                g.status == GrantStatus::Active
                    && self.expired(g)
                    && !self.revoking.contains(&g.grant_id)
                    && !self.running.contains(&g.grant_id)
            };
            if holders.is_empty() || !holders.iter().all(idle_expired) {
                continue;
            }
            let pending: Vec<(Uuid7, String)> = holders
                .iter()
                .filter(|g| self.release_of(g, agent).is_none())
                .filter_map(|g| Some((g.grant_id.clone(), g.expires_at?.to_string())))
                .collect();
            if !pending.is_empty() {
                out.push((agent.to_owned(), pending));
            }
        }
        out
    }

    /// The agents more than one requester holds a live grant on, with
    /// those requesters (oldest grant first): grants from before the rule,
    /// or made with the opt-in. The old and new keys of one rotated
    /// requester count once. They are served; the connector warns at start.
    #[must_use]
    pub fn crowded(&self) -> Vec<(String, Vec<DeviceId>)> {
        self.crowded_except(&|_| false)
    }

    /// [`Self::crowded`] without the agents `skip` names (a per-requester
    /// agent serves each requester in a copy of their own: nothing is
    /// shared).
    #[must_use]
    pub fn crowded_except(&self, skip: &dyn Fn(&str) -> bool) -> Vec<(String, Vec<DeviceId>)> {
        let mut by_agent: Vec<(String, Vec<DeviceId>)> = Vec::new();
        for g in self.live() {
            let who = self.who(g);
            for a in &g.agents {
                if skip(a.agent_id.as_str()) || !self.holds(g, a.agent_id.as_str()) {
                    continue;
                }
                let id = a.agent_id.as_str().to_owned();
                match by_agent.iter_mut().find(|(x, _)| *x == id) {
                    Some((_, rs)) if !rs.contains(who) => rs.push(who.clone()),
                    Some(_) => {}
                    None => by_agent.push((id, vec![who.clone()])),
                }
            }
        }
        by_agent.retain(|(_, r)| r.len() > 1);
        by_agent
    }

    /// The start-up warning for [`Self::crowded`] agents, if any.
    #[must_use]
    pub fn crowded_warning(&self) -> Option<String> {
        self.crowded_warning_except(&|_| false)
    }

    /// [`Self::crowded_warning`] without the agents `skip` names.
    #[must_use]
    pub fn crowded_warning_except(&self, skip: &dyn Fn(&str) -> bool) -> Option<String> {
        let c = self.crowded_except(skip);
        if c.is_empty() {
            return None;
        }
        let list: Vec<String> = c
            .iter()
            .map(|(a, rs)| {
                let rs: Vec<String> = rs.iter().map(ToString::to_string).collect();
                format!("agent {a}: {}", rs.join(", "))
            })
            .collect();
        Some(format!(
            "WARNING: more than one requester holds a live grant on one shared agent ({}). \
             They share its runtime state (workspace files, memory, conversations), so one \
             requester's content can reach another's tasks. These grants were issued before \
             one requester per agent was enforced, or while `[sharing] multiple_requesters` \
             was on; they are kept and served, but no further requester is granted that \
             agent. Revoke all but one (`batonly grant revoke <peer>`), or set `{OPT_IN}` in \
             connector.toml to accept the sharing",
            list.join("; ")
        ))
    }
}

/// Why a grant to `requester` is refused, and how to go on, for B. It does
/// not say "not granted": the caller does.
#[must_use]
pub fn refusal(requester: &DeviceId, holders: &[Holder]) -> String {
    let who: Vec<String> = holders
        .iter()
        .map(|h| {
            if h.revoking {
                format!(
                    "{} (agent {}; its revocation is still finishing)",
                    h.requester, h.agent
                )
            } else {
                format!("{} (agent {})", h.requester, h.agent)
            }
        })
        .collect();
    let first = holders
        .first()
        .map_or_else(String::new, |h| h.requester.to_string());
    let how = if holders.iter().all(|h| h.revoking) {
        let retry = if holders.iter().all(|h| h.retried_by_connector) {
            // Unpaired or rotated away: `grant revoke` cannot name it.
            "That requester is no longer paired, so the connector retries the revocation on \
             its own at each tick"
                .to_owned()
        } else {
            format!("To retry it now, run `batonly grant revoke {first}`")
        };
        format!(
            "To serve {requester} instead, wait for that revocation to finish, then grant \
             again: the connector retries it, and `batonly grant list` shows the grant as \
             revoking until it has finished. {retry}; if it keeps failing, the connector's log \
             says why, and as a last resort `{OPT_IN}` lets another requester be granted the \
             agent meanwhile"
        )
    } else {
        format!(
            "To serve {requester} instead, revoke the other grant first \
             (`batonly grant revoke {first}`)"
        )
    };
    format!(
        "this connector already serves {} with a live grant, and one shared agent serves one \
         requester. Requesters on one agent share its runtime state (workspace files, memory, \
         conversations), so one requester's content could reach another's tasks. {how}. To let \
         several requesters share the agent anyway, set `{OPT_IN}` in connector.toml and \
         restart the connector",
        who.join(", ")
    )
}

#[cfg(test)]
#[allow(clippy::assert_is_empty)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn dev(n: u8) -> DeviceId {
        DeviceId::from_verifying_key(
            &ed25519_dalek::SigningKey::from_bytes(&[n; 32]).verifying_key(),
        )
    }

    /// The protocol's example grant, for `requester` on `agents`.
    pub(crate) fn grant(requester: &DeviceId, agents: &[&str], status: GrantStatus) -> Grant {
        let v: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/protocol/examples/grant.valid.json"
        ))
        .unwrap();
        let mut g = Grant::from_value(&v).unwrap();
        let template = g.agents[0].clone();
        g.grant_id = crate::ids::new_id().parse().unwrap();
        g.requester = requester.clone();
        g.status = status;
        g.agents = agents
            .iter()
            .map(|a| {
                let mut t = template.clone();
                t.agent_id = a.parse().unwrap();
                t
            })
            .collect();
        g
    }

    fn plain(gs: &[Grant]) -> Grants {
        Grants::new(gs.to_vec(), [], [])
    }

    #[test]
    fn a_second_requester_conflicts_the_same_one_does_not() {
        let (a, c) = (dev(1), dev(3));
        let gs = plain(&[grant(&a, &["research"], GrantStatus::Active)]);
        assert!(gs.conflicts(&a, &["research"], None).is_empty());
        let h = gs.conflicts(&c, &["research"], None);
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].requester, a);
        assert_eq!(h[0].agent, "research");
        assert!(!h[0].revoking);
        let msg = refusal(&c, &h);
        assert!(
            msg.contains(OPT_IN) && msg.contains(&format!("batonly grant revoke {a}")),
            "{msg}"
        );
        assert!(!msg.to_lowercase().contains("not granted"), "{msg}");
    }

    #[test]
    fn a_revoked_grant_frees_the_agent_an_expired_one_without_an_expiry_view_does_not() {
        let (a, c) = (dev(1), dev(3));
        let revoked = plain(&[grant(&a, &["research"], GrantStatus::Revoked)]);
        assert!(revoked.conflicts(&c, &["research"], None).is_empty());
        let mut expired = grant(&a, &["research"], GrantStatus::Active);
        expired.expires_at = Some("2020-01-01T00:00:00Z".parse().unwrap());
        assert_eq!(
            plain(&[expired]).conflicts(&c, &["research"], None).len(),
            1
        );
    }

    const PAST: &str = "2020-01-01T00:00:00Z";

    fn expired_grant(who: &DeviceId, agents: &[&str]) -> Grant {
        let mut g = grant(who, agents, GrantStatus::Active);
        g.expires_at = Some(PAST.parse().unwrap());
        g
    }

    fn now() -> Timestamp {
        "2026-01-01T00:00:00Z".parse().unwrap()
    }

    fn marker(r: Release) -> String {
        r.marker(&PAST.parse::<Timestamp>().unwrap().to_string())
    }

    fn view(g: &Grant, outcome: Option<Release>, running: bool) -> Grants {
        let released = outcome.map(|r| (g.grant_id.clone(), "research".to_owned(), marker(r)));
        let running = running.then(|| g.grant_id.clone());
        plain(std::slice::from_ref(g)).with_expiry(now(), released, running)
    }

    /// #409: expiry frees the agent only once the connector stored that it
    /// was cleaned: before that (and while a task runs, and when the
    /// runtime cannot clean it) the expired grant still holds it.
    #[test]
    fn expiry_frees_the_agent_only_with_a_stored_clean() {
        let (a, c) = (dev(1), dev(3));
        let g = expired_grant(&a, &["research"]);
        let free = |v: &Grants| v.conflicts(&c, &["research"], None).is_empty();
        assert!(!free(&view(&g, None, false)), "not seen to yet: held");
        assert!(!free(&view(&g, None, true)), "a task runs: held");
        assert!(!free(&view(&g, Some(Release::Uncleanable), false)));
        assert!(free(&view(&g, Some(Release::Freed), false)));
        // A grant that has not expired is held whatever is stored.
        let mut live = g.clone();
        live.expires_at = Some("2030-01-01T00:00:00Z".parse().unwrap());
        assert!(!free(&view(&live, Some(Release::Freed), false)));
    }

    #[test]
    fn the_states_are_distinct() {
        let a = dev(1);
        let g = expired_grant(&a, &["research"]);
        let st = |v: &Grants| v.expiry_state(&g, "research");
        assert_eq!(st(&view(&g, None, false)), None);
        assert_eq!(st(&view(&g, None, true)), Some(ExpiryState::Finishing));
        assert_eq!(
            st(&view(&g, Some(Release::Freed), false)),
            Some(ExpiryState::Freed)
        );
        assert_eq!(
            st(&view(&g, Some(Release::Uncleanable), false)),
            Some(ExpiryState::ReservedUncleanable)
        );
        let codes: BTreeSet<&str> = [
            ExpiryState::Freed,
            ExpiryState::Finishing,
            ExpiryState::ReservedUncleanable,
        ]
        .iter()
        .map(|s| s.code())
        .collect();
        assert_eq!(codes.len(), 3);
    }

    /// A renewal (a later expiry) makes the stored outcome stale: the grant
    /// holds the agent again.
    #[test]
    fn a_renewal_makes_the_stored_outcome_stale() {
        let (a, c) = (dev(1), dev(3));
        let g = expired_grant(&a, &["research"]);
        let mut renewed = g.clone();
        renewed.expires_at = Some("2030-01-01T00:00:00Z".parse().unwrap());
        let released = [(
            g.grant_id.clone(),
            "research".to_owned(),
            marker(Release::Freed),
        )];
        let v = plain(&[renewed.clone()]).with_expiry(now(), released.clone(), []);
        assert_eq!(v.conflicts(&c, &["research"], None).len(), 1);
        // And once the renewal itself expires, the old outcome is no answer.
        renewed.expires_at = Some("2025-01-01T00:00:00Z".parse().unwrap());
        let v = plain(&[renewed]).with_expiry(now(), released, []);
        assert_eq!(v.conflicts(&c, &["research"], None).len(), 1);
    }

    /// What `to_release` offers: every holder expired and idle; never an
    /// agent another requester still holds or runs a task on, an agent
    /// already decided, or one served in copies.
    #[test]
    fn to_release_lists_only_agents_nobody_else_still_holds() {
        let (a, c) = (dev(1), dev(3));
        let ga = expired_grant(&a, &["research"]);
        let none = |_: &str| false;
        let v = |gs: &[Grant], released: Vec<(Uuid7, String, String)>, running: Vec<Uuid7>| {
            plain(gs).with_expiry(now(), released, running)
        };
        let got = v(std::slice::from_ref(&ga), vec![], vec![]).to_release(&none);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, "research");
        assert_eq!(got[0].1[0].0, ga.grant_id);
        // A task running holds it.
        assert!(
            v(std::slice::from_ref(&ga), vec![], vec![ga.grant_id.clone()])
                .to_release(&none)
                .is_empty()
        );
        // Another requester's live grant on the same agent holds it: cleaning
        // would wipe their state.
        let mut live = grant(&c, &["research"], GrantStatus::Active);
        live.expires_at = Some("2030-01-01T00:00:00Z".parse().unwrap());
        assert!(
            v(&[ga.clone(), live], vec![], vec![])
                .to_release(&none)
                .is_empty()
        );
        // Two expired holders are released together, once.
        let gc = expired_grant(&c, &["research"]);
        let both = v(&[ga.clone(), gc.clone()], vec![], vec![]).to_release(&none);
        assert_eq!(both.len(), 1);
        assert_eq!(both[0].1.len(), 2);
        // Decided already.
        let done = vec![(
            ga.grant_id.clone(),
            "research".to_owned(),
            marker(Release::Uncleanable),
        )];
        assert!(
            v(std::slice::from_ref(&ga), done, vec![])
                .to_release(&none)
                .is_empty()
        );
        // A copy-served agent is not this rule's.
        assert!(
            v(&[ga], vec![], vec![])
                .to_release(&|a| a == "research")
                .is_empty()
        );
    }

    /// R2: a holder whose revocation has started (a pending unpairing or
    /// rotation retry leaves the grant `Active`) blocks the release: the
    /// runtime may still be stopping its turn.
    #[test]
    fn a_revoking_holder_blocks_the_release() {
        let a = dev(1);
        let g = expired_grant(&a, &["research"]);
        let v = Grants::new(vec![g.clone()], [g.grant_id.clone()], []).with_expiry(now(), [], []);
        assert!(v.to_release(&|_| false).is_empty());
        // The same grant, not revoking, is listed: the test can fail.
        assert_eq!(view(&g, None, false).to_release(&|_| false).len(), 1);
    }

    /// Crowded warnings and counts do not include an agent expiry freed.
    #[test]
    fn a_freed_agent_is_not_crowded() {
        let (a, c) = (dev(1), dev(3));
        let ga = expired_grant(&a, &["research"]);
        let gc = grant(&c, &["research"], GrantStatus::Active);
        let released = [(
            ga.grant_id.clone(),
            "research".to_owned(),
            marker(Release::Freed),
        )];
        let v = plain(&[ga, gc]).with_expiry(now(), released, []);
        assert!(v.crowded().is_empty());
    }

    #[test]
    fn a_revocation_still_finishing_holds_the_agent() {
        // `begin_revocation` stores the revoked revision first; until the
        // revocation finishes (pending, or queued for a retry) the runtime
        // may still run A's turn.
        let (a, c) = (dev(1), dev(3));
        let g = grant(&a, &["research"], GrantStatus::Revoked);
        let gs = Grants::new(vec![g.clone()], [g.grant_id.clone()], []);
        let h = gs.conflicts(&c, &["research"], None);
        assert_eq!(h.len(), 1);
        assert!(h[0].revoking);
        let msg = refusal(&c, &h);
        assert!(msg.contains("its revocation is still finishing"), "{msg}");
        assert!(msg.contains("shows the grant as revoking"), "{msg}");
        assert!(msg.contains(&format!("batonly grant revoke {a}")), "{msg}");
        // Of a requester that unpaired: `grant revoke` cannot name it.
        let gs = Grants::new(vec![g.clone()], [g.grant_id.clone()], [])
            .with_unpaired([g.grant_id.clone()]);
        let h = gs.conflicts(&c, &["research"], None);
        assert!(h[0].retried_by_connector);
        let msg = refusal(&c, &h);
        assert!(msg.contains("retries the revocation on its own"), "{msg}");
        assert!(!msg.contains("batonly grant revoke"), "{msg}");
        // Finished: free.
        assert!(plain(&[g]).conflicts(&c, &["research"], None).is_empty());
    }

    #[test]
    fn agents_are_counted_one_by_one() {
        let (a, c) = (dev(1), dev(3));
        let gs = plain(&[grant(&a, &["research"], GrantStatus::Active)]);
        assert!(gs.conflicts(&c, &["writer"], None).is_empty());
        assert_eq!(gs.conflicts(&c, &["writer", "research"], None).len(), 1);
    }

    #[test]
    fn a_rotated_key_is_the_same_requester() {
        let (old, new, c) = (dev(1), dev(5), dev(3));
        let gs = plain(&[grant(&old, &["research"], GrantStatus::Active)]);
        assert!(gs.conflicts(&new, &["research"], Some(&old)).is_empty());
        assert_eq!(gs.conflicts(&new, &["research"], None).len(), 1);

        // The old key's revocation failed and is queued for a retry (still
        // active) or is still finishing (revoked, pending): the re-issue to
        // the new key at `pair confirm` counts as the same requester, and
        // another requester is still refused.
        for status in [GrantStatus::Active, GrantStatus::Revoked] {
            let g = grant(&old, &["research"], status);
            let gs = Grants::new(vec![g.clone()], [g.grant_id.clone()], []);
            assert!(gs.conflicts(&new, &["research"], Some(&old)).is_empty());
            assert_eq!(gs.conflicts(&c, &["research"], None).len(), 1);
        }
    }

    #[test]
    fn a_rotated_requester_counts_once_while_its_old_grant_is_revoked() {
        let (old, new, c) = (dev(1), dev(5), dev(3));
        let old_g = grant(&old, &["research"], GrantStatus::Active);
        let new_g = grant(&new, &["research"], GrantStatus::Active);
        let gs = Grants::new(
            vec![old_g.clone(), new_g.clone()],
            [old_g.grant_id.clone()],
            [(old_g.grant_id.clone(), new.clone())],
        );
        assert!(gs.crowded().is_empty(), "{:?}", gs.crowded());
        assert!(gs.crowded_warning().is_none());
        // Re-granting the new key is not refused because of its old key.
        assert!(gs.conflicts(&new, &["research"], None).is_empty());
        assert_eq!(gs.conflicts(&c, &["research"], None).len(), 2);
        // Without the recorded rotation they read as two requesters.
        let two = Grants::new(vec![old_g.clone(), new_g], [old_g.grant_id], []);
        assert_eq!(two.crowded().len(), 1);
    }

    #[test]
    fn a_stale_rotation_record_never_merges_a_re_paired_old_key() {
        let (old, new) = (dev(1), dev(5));
        // The old key's first grant was rotated to `new` and its revocation
        // has finished; the old key then paired again and got a new grant.
        let first = grant(&old, &["research"], GrantStatus::Revoked);
        let again = grant(&old, &["research"], GrantStatus::Active);
        let gs = Grants::new(
            vec![first.clone(), again.clone()],
            [],
            [(first.grant_id.clone(), new.clone())],
        );
        assert_eq!(gs.conflicts(&new, &["research"], None).len(), 1);
        // Even with the new grant being revoked: the record names the
        // first grant only.
        let gs = Grants::new(
            vec![first.clone(), again.clone()],
            [again.grant_id.clone()],
            [(first.grant_id, new.clone())],
        );
        assert_eq!(gs.conflicts(&new, &["research"], None).len(), 1);
    }

    #[test]
    fn rotations_in_a_row_count_as_one_requester() {
        // key1 -> key2 (key1's revocation stuck), then key2 -> key3: the
        // connector records key1's grant as key3's when key3 is confirmed.
        let (k1, k2, k3, c) = (dev(1), dev(2), dev(6), dev(3));
        let g1 = grant(&k1, &["research"], GrantStatus::Active);
        let g2 = grant(&k2, &["research"], GrantStatus::Revoked);
        let gs = Grants::new(
            vec![g1.clone(), g2.clone()],
            [g1.grant_id.clone(), g2.grant_id.clone()],
            [(g1.grant_id.clone(), k3.clone()), (g2.grant_id, k3.clone())],
        );
        assert!(gs.conflicts(&k3, &["research"], Some(&k2)).is_empty());
        assert_eq!(gs.conflicts(&c, &["research"], None).len(), 2);
        let g3 = grant(&k3, &["research"], GrantStatus::Active);
        let mut all = vec![g1.clone(), g3];
        all.push(grant(&k2, &["research"], GrantStatus::Revoked));
        let gs = Grants::new(all, [g1.grant_id.clone()], [(g1.grant_id, k3)]);
        assert!(gs.crowded().is_empty(), "{:?}", gs.crowded());
    }

    #[test]
    fn a_requester_already_sharing_may_be_re_granted() {
        // Two live grants from before the rule: each is renewed, a third
        // requester is refused.
        let (a, c, d) = (dev(1), dev(3), dev(4));
        let both = [
            grant(&a, &["research"], GrantStatus::Active),
            grant(&c, &["research"], GrantStatus::Active),
        ];
        let gs = plain(&both);
        assert!(gs.conflicts(&a, &["research"], None).is_empty());
        assert!(gs.conflicts(&c, &["research"], None).is_empty());
        assert_eq!(gs.conflicts(&d, &["research"], None).len(), 2);
        assert_eq!(gs.crowded(), vec![("research".to_owned(), vec![a, c])]);
        assert!(gs.crowded_warning().is_some_and(|w| w.contains(OPT_IN)));
        assert!(plain(&both[..1]).crowded_warning().is_none());
        // A per-requester agent shares nothing: it is never crowded.
        assert!(gs.crowded_except(&|a| a == "research").is_empty());
        assert!(gs.crowded_warning_except(&|a| a == "research").is_none());
        assert!(gs.crowded_warning_except(&|a| a == "other").is_some());
    }
}
