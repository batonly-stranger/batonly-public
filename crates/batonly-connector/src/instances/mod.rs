//! Per-requester instances of the shared agent (#425, #405;
//! [instances.md]): the requester key (§ 2.2), the instance record and its
//! store (§ 2.3), the lifecycle with its locks, write-ahead records and
//! sweep (§ 4), B's purge, reset and export (§ 4.8), runtime contexts keyed
//! by instance (§ 2.3, § 6.1), the `[instances]` settings (§ 7.2) and the
//! no-op policy hook (§ 11).
//!
//! **What instances isolate (§ 10.1):** each requester's conversations and
//! agent state live in their own copy, with their own runtime names, token,
//! directory and sessions, so another requester's task can't reach them and
//! a hostile requester can poison only their own copy; a grant end clears
//! the requester's token at once and their copy after retention. **What they
//! don't (§ 10.3):** the OS (every copy runs as B's one user, and OpenClaw
//! serves every copy from one process), B (who sees everything, R10), B's
//! model account in Mode 1, the template (shared by design), and loopback.
//! Tokens and credentials (§ 10.2): a copy's runtime token is minted by the
//! connector per copy, new at each reattach and rotation confirm, and is
//! never stored in the task store or sent on the wire.
//!
//! **Not wired yet.** This is a runtime-agnostic library, proven on
//! [`runtime::FakeInstanceRuntime`]. Every agent is still served `shared`
//! until the wiring PR (spec § 12 rows 4-6); no behaviour of the running
//! connector changes, no wire or config change.
//!
//! **Lock order:** `grant_ops` → the instance's lock → the runtime's own
//! config lock ([`lifecycle`]).
//!
//! [instances.md]: ../../../../docs/protocol/instances.md

pub mod ids;
pub mod lifecycle;
pub mod paths;
pub mod policy;
pub mod runtime;
pub mod settings;
pub mod store;
pub mod tombstone;

#[cfg(test)]
mod tests;

pub use ids::{ConversationEpoch, IdError, InstanceId, RequesterId, reserved_agent_id};
pub use lifecycle::{
    ContextLookup, EventSink, Export, GrantLiveness, GrantOps, GrantUnknown, HeldUndo,
    InstanceError, InstanceEvent, InstanceHost, InstanceManager, ReattachRefusal, Reattached,
    SweepReport, TaskPath, VecSink, needs_copy,
};
pub use paths::Namespace;
pub use policy::{NoPolicy, PolicyBound, PolicyRefusal};
pub use runtime::{InstanceRuntime, InstanceSpec, NamespaceEntry, RuntimeError, RuntimeRecord};
pub use settings::InstanceSettings;
pub use store::{
    CarriedSkills, EndReason, Ended, Failure, FailureCode, InstanceRecord, InstanceState, Payer,
    SkillPin, StoreTx,
};
