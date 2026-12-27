//! The policy hook (instances.md § 11): a local trait whose default does
//! nothing, and [`NoPolicy`], the only implementation in the open
//! connector.
//!
//! Personal sharing is free and open source (owner, #327, #425): there is no
//! policy file, signature, fetch, endpoint or remote switch, no counting of
//! people, tasks or tokens, and no policy status in the control API. The
//! hook is keyed by [`RequesterId`] (§ 2.2), so it sees one person across
//! key rotations and a re-paired person as new.
//!
//! **Not called yet.** PR 6 wires it at its two call sites: `publish_grant`
//! under `grant_ops` (every grant path), and admission after rule 1.

use batonly_core::a2a::TaskSidecar;
use batonly_core::grant::Grant;

use super::ids::RequesterId;

/// A refusal by a policy. It maps to an existing task reason only, so A
/// sees nothing new (§ 11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PolicyRefusal {
    /// `agent_not_shared`.
    #[error("agent_not_shared")]
    AgentNotShared,
    /// `skill_denied`.
    #[error("skill_denied")]
    SkillDenied,
    /// `mode_not_allowed`.
    #[error("mode_not_allowed")]
    ModeNotAllowed,
    /// `caps_exceed_grant`.
    #[error("caps_exceed_grant")]
    CapsExceedGrant,
}

impl PolicyRefusal {
    /// The task reason it maps to.
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            Self::AgentNotShared => "agent_not_shared",
            Self::SkillDenied => "skill_denied",
            Self::ModeNotAllowed => "mode_not_allowed",
            Self::CapsExceedGrant => "caps_exceed_grant",
        }
    }
}

/// The hook. Both checks allow everything unless overridden.
pub trait PolicyBound: Send + Sync {
    /// At `publish_grant`, under `grant_ops`.
    ///
    /// # Errors
    ///
    /// A refusal, mapped to an existing reason.
    fn check_grant(&self, _requester: &RequesterId, _grant: &Grant) -> Result<(), PolicyRefusal> {
        Ok(())
    }

    /// At admission, after rule 1.
    ///
    /// # Errors
    ///
    /// A refusal, mapped to an existing reason.
    fn check_task(
        &self,
        _requester: &RequesterId,
        _grant: &Grant,
        _task: &TaskSidecar,
    ) -> Result<(), PolicyRefusal> {
        Ok(())
    }
}

/// The only implementation in the open connector: allows everything.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoPolicy;

impl PolicyBound for NoPolicy {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_map_to_existing_reasons_only() {
        let all = [
            PolicyRefusal::AgentNotShared,
            PolicyRefusal::SkillDenied,
            PolicyRefusal::ModeNotAllowed,
            PolicyRefusal::CapsExceedGrant,
        ];
        let reasons: Vec<_> = all.iter().map(|r| r.reason()).collect();
        assert_eq!(
            reasons,
            [
                "agent_not_shared",
                "skill_denied",
                "mode_not_allowed",
                "caps_exceed_grant"
            ]
        );
        for r in all {
            assert_eq!(r.to_string(), r.reason());
        }
    }

    #[test]
    fn no_policy_allows_everything() {
        let grant = Grant::from_json(include_str!(
            "../../../../docs/protocol/examples/grant.valid.json"
        ))
        .unwrap();
        let task: TaskSidecar = serde_json::from_value(serde_json::json!({
            "grant_id": grant.grant_id.as_str(),
            "agent_id": "research",
        }))
        .unwrap();
        let p: Box<dyn PolicyBound> = Box::new(NoPolicy);
        let rq = RequesterId::mint();
        assert_eq!(p.check_grant(&rq, &grant), Ok(()));
        assert_eq!(p.check_task(&rq, &grant, &task), Ok(()));
    }
}
