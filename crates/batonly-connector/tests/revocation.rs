//! Grant revocation plan and grant changes.

mod common;

use batonly_connector::audit::AuditEvent;
use batonly_connector::policy::{AdmissionContext, Decision, Mode3Context, admit, check_follow_up};
use batonly_connector::revocation::{
    GrantChangeError, OpenTask, RevocationAction as A, check_change, plan_revocation,
};
use batonly_core::grant::{Grant, GrantMessage, GrantStatus, SkillPolicy};
use batonly_core::protocol::{JSONRPC_INVALID_PARAMS, TaskReason};
use batonly_core::types::Mode;
use common::{grant, key_b, now, offer, request};

fn tasks() -> Vec<OpenTask> {
    vec![
        OpenTask {
            task_id: "t1".into(),
            mode: Mode::BHosts,
            credential_id: None,
        },
        OpenTask {
            task_id: "t2".into(),
            mode: Mode::APaysTokens,
            credential_id: Some("019a7a3e-5c00-7000-8000-0000000000e1".into()),
        },
    ]
}

#[test]
fn unpairing_and_rotation_cancel_with_their_own_reasons() {
    use batonly_connector::revocation::{PEER_KEY_ROTATED, PEER_UNPAIRED, cancel_reason};
    assert_eq!(cancel_reason(PEER_UNPAIRED), TaskReason::PeerUnpaired);
    assert_eq!(cancel_reason(PEER_KEY_ROTATED), TaskReason::PeerKeyRotated);
    assert_eq!(cancel_reason("moving house"), TaskReason::GrantRevoked);
    assert_eq!(cancel_reason(""), TaskReason::GrantRevoked);
    let plan = plan_revocation(&grant(), &tasks(), PEER_UNPAIRED, now(), &key_b()).unwrap();
    let reasons: Vec<TaskReason> = plan
        .actions
        .iter()
        .filter_map(|a| match a {
            A::CancelTask { reason, .. } => Some(*reason),
            _ => None,
        })
        .collect();
    assert_eq!(
        reasons,
        [TaskReason::PeerUnpaired, TaskReason::PeerUnpaired]
    );
}

#[test]
fn plan_follows_the_fixed_order() {
    let g = grant();
    let plan = plan_revocation(&g, &tasks(), "moving house", now(), &key_b()).unwrap();
    let r = plan.revoked.clone();
    let expected = vec![
        A::PersistRevokedGrant { grant: r.clone() },
        A::CancelTask {
            task_id: "t1".into(),
            reason: TaskReason::GrantRevoked,
        },
        A::CancelTask {
            task_id: "t2".into(),
            reason: TaskReason::GrantRevoked,
        },
        // #284: a Mode 1 task's proxy session too (none without a Mode 1
        // proxy: a no-op).
        A::StopMode2Proxy {
            task_id: "t1".into(),
        },
        A::StopMode2Proxy {
            task_id: "t2".into(),
        },
        A::CancelRuntimeTask {
            task_id: "t1".into(),
        },
        A::CancelRuntimeTask {
            task_id: "t2".into(),
        },
        A::DropPeerToken {
            peer: g.requester.clone(),
        },
        A::SendFinalTaskEvent {
            task_id: "t1".into(),
        },
        A::SendFinalUsageRecord {
            task_id: "t1".into(),
        },
        A::SendFinalTaskEvent {
            task_id: "t2".into(),
        },
        A::SendFinalUsageRecord {
            task_id: "t2".into(),
        },
        A::SendCredentialRelease {
            task_id: "t2".into(),
            credential_id: "019a7a3e-5c00-7000-8000-0000000000e1".into(),
        },
        // The audit record: after every stop and final event, so a log
        // that cannot be written holds up none of them.
        A::AppendAudit(AuditEvent::Revocation {
            revision: 4,
            reason: "moving house".into(),
            canceled_tasks: vec!["t1".into(), "t2".into()],
            replaced_by: None,
        }),
        A::SendGrantRevoke {
            grant: r,
            reason: "moving house".into(),
        },
    ];
    assert_eq!(plan.actions, expected);
}

/// Review of #85, L2: every proxy session (Mode 2, and Mode 1 since #284)
/// is stopped before any runtime task is canceled, whatever order the
/// tasks come in.
#[test]
fn every_proxy_stops_before_any_runtime_cancel() {
    let mode2 = |id: &str| OpenTask {
        task_id: id.into(),
        mode: Mode::APaysTokens,
        credential_id: None,
    };
    let open = vec![
        mode2("a"),
        OpenTask {
            task_id: "b".into(),
            mode: Mode::BHosts,
            credential_id: None,
        },
        mode2("c"),
    ];
    let plan = plan_revocation(&grant(), &open, "", now(), &key_b()).unwrap();
    let pos = |pred: &dyn Fn(&A) -> bool| -> Vec<usize> {
        plan.actions
            .iter()
            .enumerate()
            .filter(|(_, a)| pred(a))
            .map(|(i, _)| i)
            .collect()
    };
    let stops = pos(&|a| matches!(a, A::StopMode2Proxy { .. }));
    let cancels = pos(&|a| matches!(a, A::CancelRuntimeTask { .. }));
    assert_eq!(stops.len(), 3);
    assert_eq!(cancels.len(), 3);
    assert!(
        stops.iter().max() < cancels.iter().min(),
        "{:?}",
        plan.actions
    );
}

#[test]
fn revoked_revision_is_next_signed_and_verifies() {
    let g = grant();
    let plan = plan_revocation(&g, &[], "", now(), &key_b()).unwrap();
    let r = &plan.revoked;
    assert_eq!(r.revision, 4);
    assert_eq!(r.status, GrantStatus::Revoked);
    assert_eq!(r.issued_at, now());
    assert_eq!(r.agents, g.agents);
    // A accepts it as the next revision.
    let verified = Grant::accept(
        &r.to_value(),
        &g.provider,
        &g.requester,
        Some(&g),
        GrantMessage::Revoke,
    )
    .unwrap();
    assert_eq!(&verified, r);
    // An empty reason is still sent.
    assert_eq!(
        plan.actions.last(),
        Some(&A::SendGrantRevoke {
            grant: r.clone(),
            reason: String::new()
        })
    );
    // With no open tasks: persist, audit, drop token, revoke.
    assert_eq!(plan.actions.len(), 4);
}

#[test]
fn after_revocation_admission_and_follow_ups_stop() {
    let g = grant();
    let plan = plan_revocation(&g, &[], "", now(), &key_b()).unwrap();
    let o = offer();
    let ctx = AdmissionContext {
        now: now(),
        open_tasks: 0,
        offer: &o,
        own_device: false,
        mode3: Mode3Context::default(),
        starter: batonly_connector::starter::StarterContext::default(),
    };
    let a = admit(Some(&plan.revoked), &request(), &ctx);
    assert!(matches!(
        a.decision,
        Decision::Reject {
            reason: TaskReason::GrantRevoked,
            ..
        }
    ));
    let f = check_follow_up(Some(&plan.revoked), &g.requester, &g.grant_id, "research");
    assert_eq!(f.unwrap_err().code, JSONRPC_INVALID_PARAMS);
}

#[test]
fn a_revoked_grant_cannot_be_revoked_or_changed() {
    let g = grant();
    let plan = plan_revocation(&g, &[], "", now(), &key_b()).unwrap();
    assert_eq!(
        plan_revocation(&plan.revoked, &[], "", now(), &key_b()),
        Err(GrantChangeError::AlreadyRevoked)
    );
    let mut next = plan.revoked.clone();
    next.revision = 5;
    next.status = GrantStatus::Active;
    assert_eq!(
        check_change(&plan.revoked, &next),
        Err(GrantChangeError::AlreadyRevoked)
    );
}

#[test]
fn signing_with_another_key_fails() {
    let other = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
    assert!(matches!(
        plan_revocation(&grant(), &[], "", now(), &other),
        Err(GrantChangeError::Grant(_))
    ));
}

#[test]
fn grant_changes() {
    let g = grant();
    let mut next = grant();
    next.revision = 4;
    next.agents[0]
        .skills
        .insert("send-email".into(), SkillPolicy::Never);
    assert_eq!(check_change(&g, &next), Ok(()));

    let mut skip = next.clone();
    skip.revision = 5;
    assert_eq!(
        check_change(&g, &skip),
        Err(GrantChangeError::Revision {
            expected: 4,
            found: 5
        })
    );
    let mut same = next.clone();
    same.revision = 3;
    assert!(matches!(
        check_change(&g, &same),
        Err(GrantChangeError::Revision { .. })
    ));

    let mut other_id = next.clone();
    other_id.grant_id = "019a7a3e-4000-7000-8000-000000000002".parse().unwrap();
    assert_eq!(
        check_change(&g, &other_id),
        Err(GrantChangeError::Identity("grant_id"))
    );
    let mut swapped = next.clone();
    swapped.requester = g.provider.clone();
    assert_eq!(
        check_change(&g, &swapped),
        Err(GrantChangeError::Identity("requester"))
    );

    let mut revoke = next.clone();
    revoke.status = GrantStatus::Revoked;
    assert_eq!(
        check_change(&g, &revoke),
        Err(GrantChangeError::RevokeViaChange)
    );

    let mut invalid = next;
    invalid.mode2 = None;
    assert!(matches!(
        check_change(&g, &invalid),
        Err(GrantChangeError::Grant(_))
    ));
}
