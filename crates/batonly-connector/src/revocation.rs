//! Grant changes and revocation ([grant.md §
//! Lifecycle](../../../docs/protocol/grant.md#lifecycle) and [§
//! Revocation](../../../docs/protocol/grant.md#revocation)).
//!
//! [`plan_revocation`] returns the steps in grant.md's fixed order as data;
//! the connector core (#14) and the runtime adapters (#72, #73) execute
//! them. Nothing here does I/O.

use batonly_core::grant::{Grant, GrantError, GrantStatus};
use batonly_core::protocol::TaskReason;
use batonly_core::types::{DeviceId, Mode, Timestamp};
use ed25519_dalek::SigningKey;

use crate::audit::AuditEvent;

/// A non-terminal task under the grant being revoked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenTask {
    /// The A-facing task ID.
    pub task_id: String,
    /// The task's compute mode.
    pub mode: Mode,
    /// A's ledger ID for the task's Mode 2 key, if one was provided.
    pub credential_id: Option<String>,
}

/// One step of a revocation, in the order it must run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevocationAction {
    /// Step 1: store the revoked grant durably before anything else. From
    /// then on admission rejects new tasks with `grant_revoked` and
    /// follow-ups get `-32602`.
    PersistRevokedGrant {
        /// The signed revoked revision.
        grant: Grant,
    },
    /// Write the revocation to the grant's audit log. It comes after
    /// everything that stops the grant's work and tells A how its tasks
    /// ended, and only before `grant.revoke`: a log that cannot be written
    /// holds up nothing but that last message, and the connector tries
    /// both again until the record is written.
    AppendAudit(AuditEvent),
    /// Step 2: move the task to `CANCELED` with this reason.
    CancelTask {
        /// The task.
        task_id: String,
        /// `grant_revoked`, or the unpairing or key rotation reason
        /// ([`cancel_reason`]).
        reason: TaskReason,
    },
    /// Step 2 (Mode 2 and Mode 1 tasks, before the runtime): the proxy
    /// refuses new model calls for the task and closes its upstream
    /// connections (a no-op for a Mode 1 task with no session: no Mode 1
    /// proxy, #284). Its wait for an aborted call's true cost runs
    /// alongside the runtime cancels.
    StopMode2Proxy {
        /// The task.
        task_id: String,
    },
    /// Step 2: the runtime adapter cancels the runtime's task where it can.
    CancelRuntimeTask {
        /// The task.
        task_id: String,
    },
    /// Step 3: drop the per-peer token on the local runtime.
    DropPeerToken {
        /// The requester whose token goes.
        peer: DeviceId,
    },
    /// Step 4: send A the task's final event (`CANCELED`, `grant_revoked`).
    SendFinalTaskEvent {
        /// The task.
        task_id: String,
    },
    /// Step 4: send A the task's final usage record.
    SendFinalUsageRecord {
        /// The task.
        task_id: String,
    },
    /// Step 4 (Mode 2 tasks): send `credential.release` so A deletes the key.
    SendCredentialRelease {
        /// The task.
        task_id: String,
        /// A's ledger ID for the key.
        credential_id: String,
    },
    /// Step 4, last: send `grant.revoke` with the signed revoked revision and
    /// B's reason (always present, `""` if B gave none).
    SendGrantRevoke {
        /// The signed revoked revision.
        grant: Grant,
        /// Free text for A's user.
        reason: String,
    },
}

/// The revoked revision and the steps to apply it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationPlan {
    /// `revision + 1`, `status: "revoked"`, issued now, signed.
    pub revoked: Grant,
    /// Steps in order.
    pub actions: Vec<RevocationAction>,
}

/// Why a grant could not be revoked or changed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum GrantChangeError {
    /// The grant is already revoked; a revoked grant never changes again.
    #[error("grant is already revoked")]
    AlreadyRevoked,
    /// The new revision does not belong to the same grant, provider and requester.
    #[error("new revision changes {0}, which is fixed for a grant")]
    Identity(&'static str),
    /// The new revision is not exactly one higher.
    #[error("new revision must be {expected}, got {found}")]
    Revision {
        /// `current.revision + 1`.
        expected: u64,
        /// The new revision's number.
        found: u64,
    },
    /// A change must not revoke; use [`plan_revocation`].
    #[error("use plan_revocation to revoke a grant")]
    RevokeViaChange,
    /// Signing or validating the new revision failed.
    #[error(transparent)]
    Grant(#[from] GrantError),
}

/// The revocation text the connector uses when a peer unpaired
/// (`pair.remove`); its tasks end `CANCELED` with `peer_unpaired`.
pub const PEER_UNPAIRED: &str = "peer_unpaired";

/// The revocation text the connector uses when a peer rotated its device
/// key; its tasks end `CANCELED` with `peer_key_rotated`.
pub const PEER_KEY_ROTATED: &str = "peer_key_rotated";

/// The revocation text of B's own key change (#279, step 6a): the revoked
/// revision signed with the old key; its tasks end `CANCELED` with
/// `provider_key_rotated`.
pub const PROVIDER_KEY_ROTATED: &str = "provider_key_rotated";

/// The revocation texts the connector uses itself ([`PEER_UNPAIRED`],
/// [`PEER_KEY_ROTATED`], [`PROVIDER_KEY_ROTATED`]): each maps to a task
/// reason A reads as the connector's own doing, so an operator's free text
/// may not be one of them.
pub const RESERVED_REASONS: [&str; 3] = [PEER_UNPAIRED, PEER_KEY_ROTATED, PROVIDER_KEY_ROTATED];

/// Whether `reason`, an operator's free text, is one the connector keeps for
/// itself (compared without case and surrounding blanks).
#[must_use]
pub fn is_reserved_reason(reason: &str) -> bool {
    let r = reason.trim();
    RESERVED_REASONS.iter().any(|k| r.eq_ignore_ascii_case(k))
}

/// The reason a revocation's tasks end with: `peer_unpaired` or
/// `peer_key_rotated` for the connector's own revocations on unpairing and
/// key rotation ([`PEER_UNPAIRED`], [`PEER_KEY_ROTATED`]), `grant_revoked`
/// otherwise. Derived from the stored revocation text, so a revocation
/// finished after a restart cancels with the same reason.
#[must_use]
pub fn cancel_reason(revocation_reason: &str) -> TaskReason {
    match revocation_reason {
        PEER_UNPAIRED => TaskReason::PeerUnpaired,
        PEER_KEY_ROTATED => TaskReason::PeerKeyRotated,
        PROVIDER_KEY_ROTATED => TaskReason::ProviderKeyRotated,
        _ => TaskReason::GrantRevoked,
    }
}

/// Plan the revocation of `current` with B's free-text `reason` (`""` if
/// none), given its non-terminal tasks.
///
/// The steps follow grant.md § Revocation: persist the revoked revision;
/// cancel every task (the Mode 2 proxy for every task first, then each
/// runtime task); drop the
/// per-peer token; then tell A each task's final event, usage record and
/// credential release; write the audit record; and finally send
/// `grant.revoke`.
///
/// # Errors
///
/// [`GrantChangeError::AlreadyRevoked`], or a signing error.
pub fn plan_revocation(
    current: &Grant,
    open_tasks: &[OpenTask],
    reason: &str,
    now: Timestamp,
    key: &SigningKey,
) -> Result<RevocationPlan, GrantChangeError> {
    if current.status == GrantStatus::Revoked {
        return Err(GrantChangeError::AlreadyRevoked);
    }
    let mut next = current.clone();
    next.revision += 1;
    next.status = GrantStatus::Revoked;
    next.issued_at = now;
    let revoked = next.sign(key)?;

    let mut actions = vec![RevocationAction::PersistRevokedGrant {
        grant: revoked.clone(),
    }];
    // Step 2: every task is canceled, then the proxy is cut for every Mode 2
    // task and Mode 1 task (#284: a no-op for one with no session), and
    // only then are runtime tasks canceled, so no task's model
    // calls keep flowing while another task's runtime cancel runs. (The
    // connector starts every proxy stop first and runs the runtime cancels
    // while the proxies wait for their aborted calls' true cost.)
    for t in open_tasks {
        actions.push(RevocationAction::CancelTask {
            task_id: t.task_id.clone(),
            reason: cancel_reason(reason),
        });
    }
    for t in open_tasks
        .iter()
        .filter(|t| matches!(t.mode, Mode::APaysTokens | Mode::BHosts))
    {
        actions.push(RevocationAction::StopMode2Proxy {
            task_id: t.task_id.clone(),
        });
    }
    for t in open_tasks {
        actions.push(RevocationAction::CancelRuntimeTask {
            task_id: t.task_id.clone(),
        });
    }
    actions.push(RevocationAction::DropPeerToken {
        peer: current.requester.clone(),
    });
    for t in open_tasks {
        actions.push(RevocationAction::SendFinalTaskEvent {
            task_id: t.task_id.clone(),
        });
        actions.push(RevocationAction::SendFinalUsageRecord {
            task_id: t.task_id.clone(),
        });
        if let (Mode::APaysTokens, Some(c)) = (t.mode, &t.credential_id) {
            actions.push(RevocationAction::SendCredentialRelease {
                task_id: t.task_id.clone(),
                credential_id: c.clone(),
            });
        }
    }
    // After every stop and every final event: the audit log is B's record
    // of the revocation, not a condition of it.
    actions.push(RevocationAction::AppendAudit(AuditEvent::Revocation {
        revision: revoked.revision,
        reason: reason.to_owned(),
        canceled_tasks: open_tasks.iter().map(|t| t.task_id.clone()).collect(),
        replaced_by: None,
    }));
    actions.push(RevocationAction::SendGrantRevoke {
        grant: revoked.clone(),
        reason: reason.to_owned(),
    });
    Ok(RevocationPlan { revoked, actions })
}

/// Check that `next` is a valid change of `current` (not a revocation): same
/// grant, provider and requester, revision exactly one higher, `current`
/// not revoked, `next` active and valid apart from its signature.
///
/// # Errors
///
/// The first rule `next` breaks.
pub fn check_change(current: &Grant, next: &Grant) -> Result<(), GrantChangeError> {
    if current.status == GrantStatus::Revoked {
        return Err(GrantChangeError::AlreadyRevoked);
    }
    if next.grant_id != current.grant_id {
        return Err(GrantChangeError::Identity("grant_id"));
    }
    if next.provider != current.provider {
        return Err(GrantChangeError::Identity("provider"));
    }
    if next.requester != current.requester {
        return Err(GrantChangeError::Identity("requester"));
    }
    if next.revision != current.revision + 1 {
        return Err(GrantChangeError::Revision {
            expected: current.revision + 1,
            found: next.revision,
        });
    }
    if next.status == GrantStatus::Revoked {
        return Err(GrantChangeError::RevokeViaChange);
    }
    next.validate_unsigned()
        .map_err(|v| GrantChangeError::Grant(GrantError::Invalid(v)))
}

#[cfg(test)]
mod tests {
    use super::*;

    // #279 step 6a: the supersede's tasks end with B's own reason, never
    // `grant_revoked` and never A's `peer_key_rotated`.
    #[test]
    fn the_connectors_own_reasons_are_reserved_whatever_their_case() {
        for r in [
            "provider_key_rotated",
            " Peer_Unpaired ",
            "PEER_KEY_ROTATED",
        ] {
            assert!(is_reserved_reason(r), "{r}");
        }
        assert!(!is_reserved_reason("moving house"));
        assert!(!is_reserved_reason(""));
    }

    #[test]
    fn the_key_change_reason_maps_to_provider_key_rotated() {
        assert_eq!(
            cancel_reason(PROVIDER_KEY_ROTATED),
            TaskReason::ProviderKeyRotated
        );
        assert_eq!(cancel_reason(PEER_KEY_ROTATED), TaskReason::PeerKeyRotated);
        assert_eq!(cancel_reason("moving house"), TaskReason::GrantRevoked);
    }
}
