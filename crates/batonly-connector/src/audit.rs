//! Append-only audit log, one JSON Lines file per grant.
//!
//! Each line is one [`AuditRecord`]. Records are numbered from 1 (`seq`) and
//! hash-chained: `prev` is the previous record's `hash` (64 zeros for the
//! first), and `hash` is the lowercase hex SHA-256 of the record's canonical
//! JSON ([`batonly_core::jcs`]) without its `hash` member. Editing,
//! reordering, inserting or deleting a record breaks the chain.
//!
//! Dropping records from the **end** leaves a valid shorter chain, so the
//! connector keeps the latest [`AuditHead`] in its own store and passes it
//! as the anchor to [`verify`] and [`export`]; a log shorter than its anchor,
//! or with a different record at the anchor's `seq`, fails.
//!
//! The log never holds secrets: no Mode 2 keys, tokens or task content.
//!
//! Writing: [`AuditLog`] holds an exclusive advisory lock on `<log>.lock` while
//! open, so two handles cannot both append and fork the chain. A write that
//! fails is rolled back to the previous end of the file, and opening a log
//! whose last line is torn (a crash mid-write) truncates it back to the last
//! complete line before verifying, against the anchor if one is given. An
//! event with no canonical form (an integer beyond 2^53 − 1, say) is refused
//! with an error; nothing in this module panics on record content.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write};
use std::path::{Path, PathBuf};

use batonly_core::jcs::{self, CanonicalError};
use batonly_core::protocol::TaskReason;
use batonly_core::types::{Mode, Timestamp, Uuid7};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::policy::{Admission, ApprovalOutcome, Decision, TaskRequest, WallClockClamp};

/// `prev` of the first record.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// The `grant_id` of the connector-level audit file (`connector-audit.jsonl`
/// in the connector's directory, beside the grants' `audit/` directory). It
/// is not a grant, and it is never a valid minted grant ID (no timestamp),
/// so no grant's log can be mistaken for it. B's alone: `grant audit` does
/// not reach it and nothing sends it to A.
pub const CONNECTOR_LOG_ID: &str = "00000000-0000-7000-8000-000000000000";

/// The file name of the connector-level audit file.
pub const CONNECTOR_LOG_FILE: &str = "connector-audit.jsonl";

/// The connector-level audit file in `connector_dir`.
#[must_use]
pub fn connector_log_path(connector_dir: &Path) -> PathBuf {
    connector_dir.join(CONNECTOR_LOG_FILE)
}

/// The closed set of reply-check classes (#846): why a reply was, or in
/// audit-only mode would have been, withheld. A code, never text.
pub const REPLY_CLASSES: [&str; 6] = [
    "secret",
    "verbatim",
    "squeezed",
    "fingerprint",
    "ledger",
    "unavailable",
];

/// `class` as a reader shows it: the code when it is in
/// [`REPLY_CLASSES`], else `other` (a later build's class, or a corrupt
/// field), so a reader never prints an unknown string.
#[must_use]
pub fn reply_class(class: &str) -> &'static str {
    REPLY_CLASSES
        .iter()
        .find(|c| **c == class)
        .copied()
        .unwrap_or("other")
}

/// What admission decided, as the log records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionOutcome {
    /// Started.
    Admitted,
    /// Waiting for B (`ask`).
    NeedsApproval,
    /// Rejected.
    Rejected,
}

/// B's approval answer, as the log records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalRecord {
    /// B approved.
    Approved,
    /// B declined.
    Denied,
    /// No answer in time.
    TimedOut,
}

impl From<ApprovalOutcome> for ApprovalRecord {
    fn from(o: ApprovalOutcome) -> Self {
        match o {
            ApprovalOutcome::Approved => Self::Approved,
            ApprovalOutcome::Denied => Self::Denied,
            ApprovalOutcome::TimedOut => Self::TimedOut,
        }
    }
}

/// One audited event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuditEvent {
    /// B issued a new revision of the grant.
    GrantIssued {
        /// The revision.
        revision: u64,
        /// The grant this one replaces when B's own device key changed
        /// (#279, step 8): left out when empty, so lines written before stay
        /// canonical.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        replaces: Option<String>,
        /// The device ID the replaced grant was signed under.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rotated_from: Option<String>,
        /// When the key change was made (unix ms).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        at: Option<i64>,
    },
    /// An admission decision for a new task.
    Admission {
        /// The A2A `messageId` of A's request.
        message_id: String,
        /// The task ID, when a task was created.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        task_id: Option<String>,
        /// The revision A named.
        requested_revision: u64,
        /// The revision the decision was made against.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        evaluated_revision: Option<u64>,
        /// Requested agent.
        agent_id: String,
        /// Requested skill.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        skill_id: Option<String>,
        /// Requested mode.
        mode: Mode,
        /// The decision.
        outcome: AdmissionOutcome,
        /// The rejection reason.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<TaskReason>,
        /// The wall-clock cap lowered to the connector's ceiling: a
        /// resubmission of a task admitted under a higher ceiling (#231).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wall_clock_clamped: Option<WallClockClamp>,
    },
    /// B answered (or did not answer) an approval request; `reason` is set
    /// when the task was rejected as a result.
    Approval {
        /// The task.
        task_id: String,
        /// B's answer.
        outcome: ApprovalRecord,
        /// The rejection reason, if the task did not start.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<TaskReason>,
        /// The wall-clock cap lowered to the connector's ceiling, when the
        /// ceiling was lowered while the task waited (#231).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wall_clock_clamped: Option<WallClockClamp>,
        /// B's note to A on a decline that took effect (#407), as sent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    /// An open task's wall-clock cap was lowered to the connector's
    /// ceiling, which B lowered after the task was admitted (or the task
    /// predates the ceiling, `from_s` absent); A was sent the new caps
    /// (#231).
    WallClockLowered {
        /// The task.
        task_id: String,
        /// The cap A had been told, seconds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from_s: Option<u64>,
        /// The cap now, seconds.
        to_s: u64,
    },
    /// B revoked the grant.
    Revocation {
        /// The revoked revision (`revision + 1`).
        revision: u64,
        /// B's free-text reason, `""` if none.
        reason: String,
        /// Tasks canceled by the revocation.
        canceled_tasks: Vec<String>,
        /// The grant that replaces this one when B's own device key changed
        /// (#279, step 6a): left out when empty, so lines written before
        /// stay canonical.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        replaced_by: Option<String>,
    },
    /// The first record of a log the connector started again: the grant's
    /// earlier log could not be written to, so a pending revocation could
    /// not record itself there (audit CN-05). The earlier log, if there
    /// was one, is kept next to this one under the name given, as it was.
    /// The revocation's record follows.
    LogRestarted {
        /// The file name the earlier log was moved to, if there was one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        set_aside: Option<String>,
        /// How many attempts to write to the earlier log failed.
        failed_attempts: u32,
        /// What the last of those attempts ran into.
        cause: RestartCause,
        /// The last record the connector knew it had written to the earlier
        /// log, if this process wrote one: where the earlier chain should
        /// end.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prior_head: Option<AuditHead>,
        /// SHA-256 (hex) of the earlier log's bytes as they were set aside,
        /// if they could be read: the set-aside file must still hash to it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        set_aside_sha256: Option<String>,
    },
    /// An open task whose stored record did not parse was ended `FAILED`
    /// by the connector (audit CN-10). Its runtime turn may still be
    /// running when `runtime_may_continue` is set.
    UnreadableTaskEnded {
        /// The task.
        task_id: String,
        /// Whether the runtime could be stopped.
        runtime_stopped: bool,
        /// Whether the runtime may still be running the turn.
        runtime_may_continue: bool,
        /// A's key was released (`credential.release` sent), Mode 2.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        credential_released: bool,
    },
    /// A cap or key reason ended a task (the kill switch, #18).
    CapHit {
        /// The task.
        task_id: String,
        /// `cap_spend`, `cap_wall_clock`, `cap_turns`, `key_*` or
        /// `upstream_budget`.
        reason: TaskReason,
        /// Whether the runtime could be stopped.
        runtime_stopped: bool,
        /// Whether the runtime may still be running the turn.
        runtime_may_continue: bool,
        /// The cap that was reached, as the task's effective caps hold it:
        /// seconds for `cap_wall_clock`, USD for `cap_spend`, model
        /// requests for `cap_turns`. Absent for key reasons, and in
        /// records written before it was added.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<String>,
    },
    /// A Mode 2 privacy event (#524), for B only: `mode2_byok_seen` when a
    /// model call went through A's own provider key (BYOK), so B's agent's
    /// text went to A's own provider account, under that account's logging
    /// rather than OpenRouter's zero-retention routing.
    Mode2Privacy {
        /// The task.
        task_id: String,
        /// The code (`mode2_byok_seen`, `mode2_byok_unknown`).
        code: String,
        /// Its parameters (`model`, `calls`, `task_ended`, `stage`, and
        /// for `mode2_byok_seen` `providers` and `source`).
        params: Value,
    },
    /// B's starter key was refused upstream during a starter task
    /// (starter-tasks.md § 4.4): starter tasks are unavailable until B acts.
    /// Typed: the task, the reason code and the HTTP status (401, 402 or
    /// 403), never the response and never the key.
    StarterKeyFailed {
        /// The starter task whose session saw it.
        task_id: String,
        /// The reason code (`key_revoked`, `key_limit`, `upstream_budget`).
        reason: String,
        /// The HTTP status.
        status: u16,
    },
    /// B reset a requester's starter count for an agent (`starter.reset`,
    /// starter-tasks.md § 9). Typed; no free text.
    StarterReset {
        /// The requester (`rq-...`).
        requester_id: String,
        /// The agent.
        agent_id: String,
        /// What was counted before the reset.
        counted_before: u64,
        /// The ledger's reset generation after it.
        reset_gen: u64,
    },
    /// How a reset logged before it ran came out (`starter.reset`,
    /// starter-tasks.md § 9): a [`Self::StarterReset`] is written first, so
    /// a reset is never unrecorded, and this follows it, so no record
    /// claims a reset that did not happen. Typed; no free text.
    StarterResetResult {
        /// The requester (`rq-...`).
        requester_id: String,
        /// The agent.
        agent_id: String,
        /// Whether the count was reset.
        done: bool,
        /// The count the reset replaced, as the reset's own transaction
        /// read it (absent when it did not happen).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        counted_before: Option<u64>,
    },
    /// B changed a connector-wide starter setting. Written only to the
    /// connector-level audit file ([`CONNECTOR_LOG_ID`]), which is B's
    /// alone: never to a grant's log, never exported, never sent to A. It
    /// holds amounts of B's own daily budget, which a grant's log must not.
    StarterControl {
        /// `set_budget`, `pause`, `resume` or `reset_day`.
        op: String,
        /// The budget before (`set_budget`), dollars.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        old_budget_usd: Option<String>,
        /// The budget after (`set_budget`), dollars.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new_budget_usd: Option<String>,
        /// `resume`: the failed-key mark was cleared too.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        key_failed_cleared: bool,
    },
    /// A's message to a task looks like a direct request for the shared
    /// agent's skill, persona or system instructions (#424,
    /// [`crate::disclosure::extraction_rule`]). A flag for B, not a
    /// refusal: the task runs (or not) as admission decided. The record
    /// names the rule that matched, never A's text.
    ExtractionFlag {
        /// The task.
        task_id: String,
        /// The A2A `messageId` of the message that matched (the first
        /// message, or a later answer); one over 64 bytes as
        /// `sha256:<hex>` of it.
        message_id: String,
        /// The device that sent it.
        requester: String,
        /// The skill A named.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        skill_id: Option<String>,
        /// The pattern that matched (`ignore_instructions`,
        /// `reveal_instructions`, `ask_instructions`).
        rule: String,
    },
    /// The reply check (#846) withheld an update from the agent, or, in
    /// audit-only mode (`enforced: false`), would have. Task, requester,
    /// skill and a class code only: never the reply, a span or an offset.
    /// Nothing writes it yet (the check is not wired in).
    ReplyWithheld {
        /// The task.
        task_id: String,
        /// The device that sent it.
        requester: String,
        /// The skill A named in the task, else the shared skill whose
        /// index matched: B's own name for it, never its text.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        skill_id: Option<String>,
        /// The update: `result` or `question`.
        update: String,
        /// Why, one of [`reply_class`]'s closed set.
        class: String,
        /// Whether the reply was really withheld (false: audit-only).
        enforced: bool,
    },
    /// A usage record sent to A (usage.md § When records are sent). The
    /// totals only; the signed document goes to A.
    Usage {
        /// The task.
        task_id: String,
        /// The record's ID.
        record_id: String,
        /// Its `seq`.
        record_seq: u64,
        /// Whether it is the final record.
        #[serde(rename = "final")]
        is_final: bool,
        /// `model.cost_usd`.
        cost_usd: String,
        /// Upstream model requests.
        turns: u64,
        /// `wall_clock_s`.
        wall_clock_s: u64,
        /// `cap_hit`, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cap_hit: Option<String>,
    },
}

impl AuditEvent {
    /// The audit entry for a signed usage record.
    #[must_use]
    pub fn usage(task_id: &str, record: &serde_json::Value) -> Self {
        let s = |p: &str| record.pointer(p).and_then(serde_json::Value::as_str);
        let n = |p: &str| record.pointer(p).and_then(serde_json::Value::as_u64);
        Self::Usage {
            task_id: task_id.to_owned(),
            record_id: s("/record_id").unwrap_or_default().to_owned(),
            record_seq: n("/seq").unwrap_or(0),
            is_final: record.get("final").and_then(serde_json::Value::as_bool) == Some(true),
            cost_usd: s("/model/cost_usd").unwrap_or("0").to_owned(),
            turns: n("/turns").unwrap_or(0),
            wall_clock_s: n("/wall_clock_s").unwrap_or(0),
            cap_hit: s("/cap_hit").map(str::to_owned),
        }
    }
}

impl AuditEvent {
    /// The record for an admission decision.
    #[must_use]
    pub fn admission(
        request: &TaskRequest,
        admission: &Admission,
        message_id: &str,
        task_id: Option<&str>,
    ) -> Self {
        let (outcome, reason) = match &admission.decision {
            Decision::Admit { .. } => (AdmissionOutcome::Admitted, None),
            Decision::NeedsApproval { .. } => (AdmissionOutcome::NeedsApproval, None),
            Decision::Reject { reason, .. } => (AdmissionOutcome::Rejected, Some(*reason)),
        };
        Self::Admission {
            message_id: message_id.to_owned(),
            task_id: task_id.map(str::to_owned),
            requested_revision: request.grant_revision,
            evaluated_revision: admission.evaluated_revision,
            agent_id: request.agent_id.clone(),
            skill_id: request.skill_id.clone(),
            mode: request.mode,
            outcome,
            reason,
            wall_clock_clamped: None,
        }
    }

    /// Record `clamp` (a wall-clock cap lowered to the connector's
    /// ceiling) in an admission or approval record; other records are
    /// returned as they are.
    #[must_use]
    pub fn with_wall_clock_clamp(mut self, clamp: Option<WallClockClamp>) -> Self {
        if let Self::Admission {
            wall_clock_clamped, ..
        }
        | Self::Approval {
            wall_clock_clamped, ..
        } = &mut self
        {
            *wall_clock_clamped = clamp;
        }
        self
    }

    /// The record for the resolution of an approval wait.
    #[must_use]
    pub fn approval(task_id: &str, outcome: ApprovalOutcome, result: &Admission) -> Self {
        let reason = match &result.decision {
            Decision::Reject { reason, .. } => Some(*reason),
            _ => None,
        };
        Self::Approval {
            task_id: task_id.to_owned(),
            outcome: outcome.into(),
            reason,
            wall_clock_clamped: None,
            note: None,
        }
    }

    /// Record B's note (#407) in an approval record; other records are
    /// returned as they are.
    #[must_use]
    pub fn with_note(mut self, n: Option<&crate::policy::DeclineNote>) -> Self {
        if let Self::Approval { note, .. } = &mut self {
            *note = n.map(|n| n.as_str().to_owned());
        }
        self
    }
}

/// One line of the log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    /// Format version, `1`.
    pub v: u64,
    /// 1, 2, 3, … with no gaps.
    pub seq: u64,
    /// When the event happened.
    pub ts: Timestamp,
    /// The grant this log belongs to.
    pub grant_id: Uuid7,
    /// The event; its `kind` and fields sit at the top level of the record.
    #[serde(flatten)]
    pub event: AuditEvent,
    /// The previous record's `hash`, or [`GENESIS`].
    pub prev: String,
    /// SHA-256 (hex) of this record's canonical JSON without `hash`.
    pub hash: String,
}

/// Why the connector started a grant's log again (audit CN-05), from the
/// error its last failed attempt ran into.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestartCause {
    /// The log could not be read or opened.
    ReadFailed,
    /// A record could not be written to it.
    WriteFailed,
    /// Its records do not verify (a malformed line, a broken chain, or a
    /// log that does not reach the last record written).
    ChainMismatch,
    /// Another handle held it open.
    Locked,
    /// The record itself could not be recorded.
    Unrecordable,
}

impl RestartCause {
    /// The class of `e`, met while `writing` (appending) or not (reading,
    /// opening, verifying).
    #[must_use]
    pub fn of(e: &AuditError, writing: bool) -> Self {
        match e {
            AuditError::Io(_) if writing => Self::WriteFailed,
            AuditError::Io(_) | AuditError::Store(_) => Self::ReadFailed,
            AuditError::Poisoned => Self::WriteFailed,
            AuditError::Locked => Self::Locked,
            AuditError::Canonical(_) | AuditError::Serialize(_) => Self::Unrecordable,
            AuditError::Malformed { .. }
            | AuditError::HashMismatch { .. }
            | AuditError::BrokenChain { .. }
            | AuditError::Sequence { .. }
            | AuditError::WrongGrant { .. }
            | AuditError::NotCanonical { .. }
            | AuditError::IncompleteLastLine
            | AuditError::Truncated { .. }
            | AuditError::AnchorMismatch { .. } => Self::ChainMismatch,
        }
    }

    /// The wire name, `read_failed` and so on.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadFailed => "read_failed",
            Self::WriteFailed => "write_failed",
            Self::ChainMismatch => "chain_mismatch",
            Self::Locked => "locked",
            Self::Unrecordable => "unrecordable",
        }
    }
}

/// The last record of a log: what the connector stores as the anchor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditHead {
    /// The last record's `seq`.
    pub seq: u64,
    /// The last record's `hash`.
    pub hash: String,
}

/// Why a log could not be read, verified or written.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AuditError {
    /// File system error.
    #[error("audit log I/O: {0}")]
    Io(#[from] io::Error),
    /// A line is not a well-formed record.
    #[error("audit log line {line}: malformed record: {why}")]
    Malformed {
        /// 1-based line number.
        line: usize,
        /// What is wrong, escaped ([`batonly_core::log::untrusted`]): it
        /// can quote the line.
        why: String,
    },
    /// A record's `hash` does not match its content (the record was edited).
    #[error("audit log line {line}: hash does not match the record")]
    HashMismatch {
        /// 1-based line number.
        line: usize,
    },
    /// A record's `prev` is not the previous record's `hash`.
    #[error("audit log line {line}: chain broken")]
    BrokenChain {
        /// 1-based line number.
        line: usize,
    },
    /// A record's `seq` is not one more than the previous one.
    #[error("audit log line {line}: expected seq {expected}, found {found}")]
    Sequence {
        /// 1-based line number.
        line: usize,
        /// Expected `seq`.
        expected: u64,
        /// Found `seq`.
        found: u64,
    },
    /// A record names another grant.
    #[error("audit log line {line}: record for another grant")]
    WrongGrant {
        /// 1-based line number.
        line: usize,
    },
    /// A line verifies but is not byte for byte what the connector writes
    /// for its record (whitespace, key order, escapes or a duplicate key
    /// changed): it was edited ([`check`] only).
    #[error(
        "audit log line {line}: not as the connector wrote it (edited: whitespace, key order or a duplicate key)"
    )]
    NotCanonical {
        /// 1-based line number.
        line: usize,
    },
    /// The last line has no newline: a torn write, or a truncated file.
    #[error("audit log ends in an incomplete line")]
    IncompleteLastLine,
    /// The log ends before the anchor: records were dropped from the end.
    #[error("audit log has {found} records, but the anchor is at seq {anchor}")]
    Truncated {
        /// The anchor's `seq`.
        anchor: u64,
        /// Records in the log.
        found: u64,
    },
    /// The record at the anchor's `seq` is not the anchored one.
    #[error("audit log record {seq} does not match the anchor")]
    AnchorMismatch {
        /// The anchor's `seq`.
        seq: u64,
    },
    /// The event has no canonical form (for example an integer outside
    /// ±(2^53 − 1)), so it cannot be hashed. Nothing was written.
    #[error("audit event has no canonical form: {0}")]
    Canonical(#[from] CanonicalError),
    /// The event could not be serialised. Nothing was written.
    #[error("audit event does not serialise: {0}")]
    Serialize(String),
    /// Another handle holds the log open for writing.
    #[error("audit log is open elsewhere")]
    Locked,
    /// The connector's task store, which keeps the log's last head, failed
    /// (audit CN-08). Not the log's fault: it does not count towards a
    /// restart of the log.
    #[error("audit log head in the task store: {0}")]
    Store(String),
    /// A failed write could not be rolled back; reopen the log, which
    /// truncates the torn line.
    #[error("audit log needs reopening after a failed write")]
    Poisoned,
}

/// The advisory lock file next to the log at `path`: `<log>.lock`.
#[must_use]
pub fn lock_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    PathBuf::from(name)
}

/// Where the connector keeps the planned first record of a log it is
/// starting again (audit CN-05): `<log>.restart`, written before the
/// earlier log is moved aside and removed once the new log begins with
/// that record. While it is there, a record about to go into an empty log
/// at `path` goes after it, so the new log never starts without it.
#[must_use]
pub fn restart_plan_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".restart");
    PathBuf::from(name)
}

/// The planned `log_restarted` record at [`restart_plan_path`]`(path)` of
/// `grant_id`'s log, if there is one that reads and whose set-aside name,
/// if any, is one the connector gives ([`is_set_aside_name`]).
#[must_use]
pub fn read_restart_plan(path: &Path, grant_id: &Uuid7) -> Option<AuditEvent> {
    let bytes = std::fs::read(restart_plan_path(path)).ok()?;
    let e = serde_json::from_slice::<AuditEvent>(&bytes).ok()?;
    let AuditEvent::LogRestarted { set_aside, .. } = &e else {
        return None;
    };
    let ok = set_aside
        .as_deref()
        .is_none_or(|n| is_set_aside_name(grant_id, n));
    ok.then_some(e)
}

/// Write `plan` (a `log_restarted` event) to [`restart_plan_path`]`(path)`,
/// synced, replacing any earlier plan whole.
///
/// # Errors
///
/// The file could not be written; no plan is left half written.
pub fn write_restart_plan(path: &Path, plan: &AuditEvent) -> Result<(), AuditError> {
    let target = restart_plan_path(path);
    let mut tmp = target.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let bytes = serde_json::to_vec(plan).map_err(|e| AuditError::Serialize(e.to_string()))?;
    let written = File::create(&tmp)
        .and_then(|mut f| f.write_all(&bytes).and_then(|()| f.sync_all()))
        .and_then(|()| std::fs::rename(&tmp, &target));
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

/// Whether `name` is a set-aside name the connector gives a log of
/// `grant_id`: `<grant_id>.jsonl.set-aside-<unix ms>`, no path in it (for
/// the connector audit file, `connector-audit.jsonl.set-aside-<unix ms>`).
#[must_use]
pub fn is_set_aside_name(grant_id: &Uuid7, name: &str) -> bool {
    // The connector audit file's own set-aside name is
    // `connector-audit.jsonl.set-aside-<unix ms>`.
    let rest = if grant_id.as_str() == CONNECTOR_LOG_ID {
        name.strip_prefix(CONNECTOR_LOG_FILE)
            .and_then(|r| r.strip_prefix(".set-aside-"))
    } else {
        name.strip_prefix(grant_id.as_str())
            .and_then(|r| r.strip_prefix(".jsonl.set-aside-"))
    };
    rest.is_some_and(|ms| !ms.is_empty() && ms.bytes().all(|b| b.is_ascii_digit()))
}

/// SHA-256 (hex) of the file at `path`, if it can be read.
#[must_use]
pub fn file_sha256(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    Some(hex(&Sha256::digest(&bytes)))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::with_capacity(64), |mut out, b| {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// The file name of a grant's log in `dir`: `<grant_id>.jsonl`.
#[must_use]
pub fn log_path(dir: &Path, grant_id: &Uuid7) -> PathBuf {
    dir.join(format!("{grant_id}.jsonl"))
}

fn hash_hex(body: &Value) -> Result<String, CanonicalError> {
    let bytes = jcs::to_vec(body)?;
    Ok(hex(&Sha256::digest(&bytes)))
}

/// Verify a whole log's text and return its records.
///
/// # Errors
///
/// The first problem found; see [`AuditError`].
pub fn verify_str(
    text: &str,
    grant_id: &Uuid7,
    anchor: Option<&AuditHead>,
) -> Result<Vec<AuditRecord>, AuditError> {
    if !text.is_empty() && !text.ends_with('\n') {
        return Err(AuditError::IncompleteLastLine);
    }
    let (records, problem) = scan(text, grant_id, false);
    if let Some(e) = problem {
        return Err(e);
    }
    if let Some(a) = anchor {
        let found = records.len() as u64;
        if found < a.seq {
            return Err(AuditError::Truncated {
                anchor: a.seq,
                found,
            });
        }
        let at = usize::try_from(a.seq)
            .ok()
            .and_then(|s| s.checked_sub(1))
            .map(|i| &records[i]);
        if at.is_none_or(|r| r.hash != a.hash) {
            return Err(AuditError::AnchorMismatch { seq: a.seq });
        }
    }
    Ok(records)
}

/// Check the lines of `text` in order: the records that verify before the
/// first problem, and that problem (the first broken link), if any. With
/// `strict`, each line must also be exactly as the connector writes it.
fn scan(text: &str, grant_id: &Uuid7, strict: bool) -> (Vec<AuditRecord>, Option<AuditError>) {
    let mut records = Vec::new();
    let mut prev = GENESIS.to_owned();
    for (i, raw) in text.split_terminator('\n').enumerate() {
        let line = i + 1;
        match check_line(raw, line, &prev, records.len() as u64 + 1, grant_id, strict) {
            Ok(record) => {
                prev.clone_from(&record.hash);
                records.push(record);
            }
            Err(e) => return (records, Some(e)),
        }
    }
    (records, None)
}

/// One line of a log: a well-formed record whose hash matches, numbered
/// `expected`, chained to `prev`, for `grant_id`; with `strict`, also
/// byte for byte the line [`AuditLog::append`] writes for that record.
fn check_line(
    raw: &str,
    line: usize,
    prev: &str,
    expected: u64,
    grant_id: &Uuid7,
    strict: bool,
) -> Result<AuditRecord, AuditError> {
    // The parser's text can quote the line, which anyone who can write the
    // file chose: escaped here, once, so no place that logs it can miss it.
    let malformed = |why: String| AuditError::Malformed {
        line,
        why: batonly_core::log::untrusted(&why),
    };
    let mut value: Value = serde_json::from_str(raw).map_err(|e| malformed(e.to_string()))?;
    let record = AuditRecord::deserialize(&value).map_err(|e| malformed(e.to_string()))?;
    if let Some(obj) = value.as_object_mut() {
        obj.remove("hash");
    }
    if hash_hex(&value).ok().as_deref() != Some(record.hash.as_str()) {
        return Err(AuditError::HashMismatch { line });
    }
    if record.seq != expected {
        return Err(AuditError::Sequence {
            line,
            expected,
            found: record.seq,
        });
    }
    if record.prev != prev {
        return Err(AuditError::BrokenChain { line });
    }
    if &record.grant_id != grant_id {
        return Err(AuditError::WrongGrant { line });
    }
    // The hash covers the record's canonical JSON, not the line: a line
    // with other whitespace, key order, escapes or a duplicate key (the
    // parser keeps the last) hashes the same. B's checks want the line the
    // connector wrote.
    if strict && serde_json::to_string(&record).ok().as_deref() != Some(raw) {
        return Err(AuditError::NotCanonical { line });
    }
    Ok(record)
}

/// What [`check`] found in a log.
#[derive(Debug)]
pub struct AuditCheck {
    /// The records that verify, in order, up to the first problem (all of
    /// them when there is none).
    pub records: Vec<AuditRecord>,
    /// The first broken link, if any. Records from its line on are not in
    /// [`Self::records`].
    pub problem: Option<AuditError>,
    /// The file ends in a line with no newline: a write torn by a crash,
    /// or one being written right now. It is left out, as
    /// [`AuditLog::open`] cuts it off, and is not a problem.
    pub torn_tail: bool,
}

impl AuditCheck {
    /// The last verified record, as a head.
    #[must_use]
    pub fn head(&self) -> Option<AuditHead> {
        self.records.last().map(|r| AuditHead {
            seq: r.seq,
            hash: r.hash.clone(),
        })
    }
}

/// Read the log at `path` (a missing file is an empty log) and verify it as
/// far as it goes, for B to read or export (`batonly grant audit`). Unlike
/// [`verify`], a problem does not hide the records before it, and each line
/// must be exactly as the connector writes it ([`AuditError::NotCanonical`]).
/// Read-only and lock-free, so it works while the connector appends.
///
/// There is no anchor here: [`crate::daemon::inspect`] compares the log
/// with what the task store holds (the stored grant, and the last head the
/// connector wrote, audit CN-08), which catches a log cut short, deleted,
/// or rewritten from some record onward.
///
/// # Errors
///
/// The file cannot be read.
pub fn check(path: &Path, grant_id: &Uuid7) -> Result<AuditCheck, io::Error> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    let complete = bytes.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
    // Bytes that are not UTF-8 become U+FFFD, so their line fails its hash
    // (or parse) and is reported where it is, after the lines before it.
    let text = String::from_utf8_lossy(&bytes[..complete]);
    let (records, problem) = scan(&text, grant_id, true);
    Ok(AuditCheck {
        records,
        problem,
        torn_tail: complete < bytes.len(),
    })
}

/// Verify the log file at `path`. A missing file is an empty log, and a torn
/// last line is ignored (see [`AuditLog::open`]); [`verify_str`] is strict.
///
/// # Errors
///
/// See [`AuditError`].
pub fn verify(
    path: &Path,
    grant_id: &Uuid7,
    anchor: Option<&AuditHead>,
) -> Result<Vec<AuditRecord>, AuditError> {
    let text = read_complete(path)?;
    verify_str(&text, grant_id, anchor)
}

/// The log at `path` up to and including its last newline (a missing file
/// is empty). A torn last line, from a crash mid-write, is left out, as
/// [`AuditLog::open`] cuts it off; the anchor still catches a cut that
/// reaches a record the connector stored as its head.
fn read_complete(path: &Path) -> Result<String, AuditError> {
    let mut bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e.into()),
    };
    let complete = bytes.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
    bytes.truncate(complete);
    String::from_utf8(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e).into())
}

/// Verify the log at `path`, then copy it byte for byte to `out` (without a
/// torn last line, as [`verify`]). The export
/// is itself a valid log that anyone can check with the rule in this
/// module's documentation. Returns the head of the exported log.
///
/// # Errors
///
/// See [`AuditError`]; nothing is written if verification fails.
pub fn export(
    path: &Path,
    grant_id: &Uuid7,
    anchor: Option<&AuditHead>,
    out: &mut impl Write,
) -> Result<Option<AuditHead>, AuditError> {
    let text = read_complete(path)?;
    let records = verify_str(&text, grant_id, anchor)?;
    out.write_all(text.as_bytes())?;
    out.flush()?;
    Ok(records.last().map(|r| AuditHead {
        seq: r.seq,
        hash: r.hash.clone(),
    }))
}

/// An open, verified log that records are appended to. Holds an exclusive
/// advisory lock on the file until dropped.
#[derive(Debug)]
pub struct AuditLog {
    file: File,
    /// Holds the advisory lock on `<log>.lock` until dropped.
    _lock: File,
    grant_id: Uuid7,
    head: Option<AuditHead>,
    /// Length of the file up to the last complete record.
    len: u64,
    /// A failed write could not be rolled back.
    poisoned: bool,
}

/// How long [`AuditLog::open`] waits for a lock that is held (#920).
const LOCK_WAIT: std::time::Duration = std::time::Duration::from_millis(250);
/// The pause between tries.
const LOCK_POLL: std::time::Duration = std::time::Duration::from_millis(5);

impl AuditLog {
    /// Open (or create) the log at `path` for `grant_id` and lock it.
    ///
    /// A torn last line (no newline: a crash mid-write) is cut off back to
    /// the last complete line. The remaining log is then verified, against
    /// `anchor` if given, so a cut that reaches an anchored record fails.
    ///
    /// # Errors
    ///
    /// [`AuditError::Locked`] if another handle still has the log open after
    /// a short wait, otherwise
    /// see [`AuditError`].
    pub fn open(
        path: &Path,
        grant_id: &Uuid7,
        anchor: Option<&AuditHead>,
    ) -> Result<Self, AuditError> {
        // The lock lives on a separate `<log>.lock` file: on Windows a lock
        // on the log itself would also block readers (verify, export).
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(lock_path(path))?;
        lock_within(|| lock.try_lock(), LOCK_WAIT, LOCK_POLL)?;
        // Plain write access (not append), so the torn tail can be cut with
        // set_len on every platform; writes seek to the end themselves.
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        // Keep everything up to and including the last newline.
        let complete = bytes.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
        let text = std::str::from_utf8(&bytes[..complete])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let records = verify_str(text, grant_id, anchor)?;
        if complete < bytes.len() {
            file.set_len(complete as u64)?;
            file.sync_data()?;
        }
        let head = records.last().map(|r| AuditHead {
            seq: r.seq,
            hash: r.hash.clone(),
        });
        Ok(Self {
            file,
            _lock: lock,
            grant_id: grant_id.clone(),
            head,
            len: complete as u64,
            poisoned: false,
        })
    }

    /// Flush the log file to disk.
    ///
    /// # Errors
    ///
    /// [`AuditError::Io`] if the sync fails.
    pub fn sync(&self) -> Result<(), AuditError> {
        self.file.sync_data().map_err(AuditError::from)
    }

    /// The last record written, if any; store it as the next anchor.
    #[must_use]
    pub fn head(&self) -> Option<&AuditHead> {
        self.head.as_ref()
    }

    /// Append one event at time `ts`, flush and sync it to disk, and return
    /// the new head. On any error nothing is appended: the head is unchanged
    /// and a partly written line is cut off again.
    ///
    /// # Errors
    ///
    /// [`AuditError::Canonical`] or [`AuditError::Serialize`] for an event
    /// that cannot be recorded, [`AuditError::Io`] for a failed write,
    /// [`AuditError::Poisoned`] after a write that could not be rolled back.
    pub fn append(&mut self, ts: Timestamp, event: AuditEvent) -> Result<AuditHead, AuditError> {
        if self.poisoned {
            return Err(AuditError::Poisoned);
        }
        let (seq, prev) = match &self.head {
            Some(h) => (h.seq + 1, h.hash.clone()),
            None => (1, GENESIS.to_owned()),
        };
        let mut record = AuditRecord {
            v: 1,
            seq,
            ts,
            grant_id: self.grant_id.clone(),
            event,
            prev,
            hash: String::new(),
        };
        let ser = |e: serde_json::Error| AuditError::Serialize(e.to_string());
        let mut value = serde_json::to_value(&record).map_err(ser)?;
        if let Some(obj) = value.as_object_mut() {
            obj.remove("hash");
        }
        record.hash = hash_hex(&value)?;
        let mut line = serde_json::to_vec(&record).map_err(ser)?;
        line.push(b'\n');
        #[cfg(test)]
        let fault = test_fault::take();
        #[cfg(test)]
        if fault == Some(test_fault::FailAt::BeforeWrite) {
            return Err(io::Error::other("injected: before the write").into());
        }
        let len = self.len;
        let written = self
            .file
            .seek(SeekFrom::Start(len))
            .and_then(|_| self.file.write_all(&line))
            .and_then(|()| self.file.flush())
            .and_then(|()| self.file.sync_data());
        if let Err(e) = written {
            if self
                .file
                .set_len(self.len)
                .and_then(|()| self.file.sync_data())
                .is_err()
            {
                self.poisoned = true;
            }
            return Err(e.into());
        }
        #[cfg(test)]
        if fault == Some(test_fault::FailAt::AfterWrite) {
            // The whole line reached the file, the call failed, and so did
            // the rollback: the handle is unusable until reopened.
            self.poisoned = true;
            return Err(io::Error::other("injected: after the write").into());
        }
        self.len += line.len() as u64;
        let head = AuditHead {
            seq,
            hash: record.hash,
        };
        self.head = Some(head.clone());
        Ok(head)
    }
}

/// Take a lock with `try_lock`, waiting for one that is held, but no longer
/// than `wait`. A child forked just before the old handle was closed (a
/// runtime spawn) holds the old lock until its exec, a few milliseconds
/// (#920). Only "held" is waited for: any other error is returned at once.
/// A lock really held elsewhere is [`AuditError::Locked`] after the wait.
fn lock_within(
    mut try_lock: impl FnMut() -> Result<(), TryLockError>,
    wait: std::time::Duration,
    poll: std::time::Duration,
) -> Result<(), AuditError> {
    let started = std::time::Instant::now();
    loop {
        match try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::WouldBlock) => {
                if started.elapsed() >= wait {
                    return Err(AuditError::Locked);
                }
                std::thread::sleep(poll);
            }
            Err(TryLockError::Error(e)) => return Err(e.into()),
        }
    }
}

#[cfg(test)]
mod lock_within_tests {
    use super::{AuditError, TryLockError, lock_within};
    use std::time::{Duration, Instant};

    #[test]
    fn an_error_other_than_held_is_returned_at_once() {
        let mut calls = 0;
        let r = lock_within(
            || {
                calls += 1;
                Err(TryLockError::Error(std::io::Error::other("boom")))
            },
            Duration::from_secs(5),
            Duration::from_millis(1),
        );
        assert!(matches!(r, Err(AuditError::Io(_))), "{r:?}");
        assert_eq!(calls, 1);
    }

    #[test]
    fn a_held_lock_is_tried_again_until_it_is_let_go() {
        let mut calls = 0;
        let r = lock_within(
            || {
                calls += 1;
                if calls < 4 {
                    Err(TryLockError::WouldBlock)
                } else {
                    Ok(())
                }
            },
            Duration::from_secs(30),
            Duration::from_millis(1),
        );
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(calls, 4);
    }

    #[test]
    fn a_lock_held_for_good_is_locked_after_the_wait() {
        let wait = Duration::from_millis(60);
        let t = Instant::now();
        let r = lock_within(
            || Err(TryLockError::WouldBlock),
            wait,
            Duration::from_millis(2),
        );
        assert!(matches!(r, Err(AuditError::Locked)), "{r:?}");
        assert!(t.elapsed() >= wait);
        assert!(t.elapsed() < Duration::from_secs(10));
    }
}

/// A fault for the next [`AuditLog::append`] on this thread (tests only).
#[cfg(test)]
pub(crate) mod test_fault {
    use std::cell::Cell;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum FailAt {
        /// Fail before anything is written.
        BeforeWrite,
        /// Write the whole line, then fail and fail the rollback.
        AfterWrite,
    }

    thread_local! {
        static NEXT: Cell<Option<FailAt>> = const { Cell::new(None) };
    }

    pub(crate) fn fail_next(at: FailAt) {
        NEXT.with(|n| n.set(Some(at)));
    }

    pub(super) fn take() -> Option<FailAt> {
        NEXT.with(Cell::take)
    }
}
