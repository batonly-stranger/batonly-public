//! Grants: B's signed policy for one A ([grant.md](../../../docs/protocol/grant.md),
//! `schemas/grant.schema.json`).
//!
//! [`Grant`] mirrors the schema field for field. Deserialising checks the
//! shape and the closed enums (skill policies, modes, status); [`Grant::validate`]
//! checks the remaining schema rules and the Rust-side rules the schema cannot
//! express. [`Grant::verify`] checks the JWS over the document **as received**.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::jcs::MAX_SAFE_INTEGER;
use crate::jws::{self, DocumentType, JwsError, JwsSignature};
use crate::types::{DeviceId, Mode, Slug, Timestamp, Usd, Uuid7};

/// `grant.status`. Closed: an unknown value is rejected, never read as active.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GrantStatus {
    /// The grant is in force.
    Active,
    /// The grant was revoked. It never becomes active again.
    Revoked,
}

/// Policy for one skill. Closed enum: an unknown value is rejected, never
/// read as permissive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SkillPolicy {
    /// Run without asking B.
    Auto,
    /// B approves each task before it starts (`ask` on the wire).
    Ask,
    /// Refused.
    Never,
}

/// Per-task maximum caps ([grant.md § Caps](../../../docs/protocol/grant.md#caps)).
/// Every field is optional; an absent field sets no maximum at that level.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Caps {
    /// Spend in USD, as a decimal string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spend_usd: Option<Usd>,
    /// Wall-clock seconds, 1 to 2,592,000.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wall_clock_s: Option<u64>,
    /// Upstream model requests through the Mode 2 proxy, 1 to 100,000.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turns: Option<u64>,
}

impl Caps {
    /// Whether no field is set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.spend_usd.is_none() && self.wall_clock_s.is_none() && self.turns.is_none()
    }

    /// Each field of `self`, or of `fallback` where `self` has none.
    #[must_use]
    pub fn or(&self, fallback: &Caps) -> Caps {
        Caps {
            spend_usd: self
                .spend_usd
                .clone()
                .or_else(|| fallback.spend_usd.clone()),
            wall_clock_s: self.wall_clock_s.or(fallback.wall_clock_s),
            turns: self.turns.or(fallback.turns),
        }
    }

    /// Each field's lower limit of `self` and `other`; a field one leaves
    /// out takes the other's (an absent field sets no limit, so the other
    /// side's is the tighter).
    #[must_use]
    pub fn tighter(&self, other: &Caps) -> Caps {
        fn low<T: Clone>(x: Option<&T>, y: Option<&T>, le: impl Fn(&T, &T) -> bool) -> Option<T> {
            match (x, y) {
                (Some(x), Some(y)) => Some(if le(x, y) { x.clone() } else { y.clone() }),
                (Some(v), None) | (None, Some(v)) => Some(v.clone()),
                (None, None) => None,
            }
        }
        Caps {
            spend_usd: low(self.spend_usd.as_ref(), other.spend_usd.as_ref(), |x, y| {
                x.picodollars() <= y.picodollars()
            }),
            wall_clock_s: low(
                self.wall_clock_s.as_ref(),
                other.wall_clock_s.as_ref(),
                |x, y| x <= y,
            ),
            turns: low(self.turns.as_ref(), other.turns.as_ref(), |x, y| x <= y),
        }
    }

    /// The fields of `self` that exceed the same field of `max`, by name.
    /// A field `max` does not set is not limited.
    #[must_use]
    pub fn exceeding(&self, max: &Caps) -> Vec<&'static str> {
        let mut over = Vec::new();
        if let (Some(a), Some(m)) = (&self.spend_usd, &max.spend_usd)
            && a > m
        {
            over.push("spend_usd");
        }
        if let (Some(a), Some(m)) = (self.wall_clock_s, max.wall_clock_s)
            && a > m
        {
            over.push("wall_clock_s");
        }
        if let (Some(a), Some(m)) = (self.turns, max.turns)
            && a > m
        {
            over.push("turns");
        }
        over
    }

    /// The range rules this cap object breaks (`wall_clock_s` 1 to
    /// 2,592,000, `turns` 1 to 100,000), located under `path`. Applies to a
    /// requester's caps as well as a grant's.
    #[must_use]
    pub fn violations(&self, path: &str) -> Vec<Violation> {
        let mut out = Vec::new();
        self.check(path, &mut out);
        out
    }

    fn check(&self, path: &str, out: &mut Vec<Violation>) {
        if let Some(w) = self.wall_clock_s
            && !(1..=2_592_000).contains(&w)
        {
            out.push(Violation::new(
                format!("{path}/wall_clock_s"),
                "must be 1 to 2592000",
            ));
        }
        if let Some(t) = self.turns
            && !(1..=100_000).contains(&t)
        {
            out.push(Violation::new(
                format!("{path}/turns"),
                "must be 1 to 100000",
            ));
        }
    }
}

#[allow(clippy::ref_option)] // serde's skip_serializing_if passes `&Option<Caps>`
fn caps_is_empty(c: &Option<Caps>) -> bool {
    c.as_ref().is_none_or(Caps::is_empty)
}

/// `agents[].starter`: B pays for this requester's first `tasks` tasks on
/// the agent, in Mode 1, each capped at `spend_usd`
/// ([starter-tasks.md § 2](../../../docs/protocol/starter-tasks.md#2-the-grant-field)).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentStarter {
    /// How many tasks B pays for, 0 to 100. 0 is the same as absent.
    pub tasks: u64,
    /// The spend cap of each starter task, above zero.
    pub spend_usd: Usd,
}

impl AgentStarter {
    /// The most `tasks` a grant may carry.
    pub const MAX_TASKS: u64 = 100;
    /// What B's tooling fills in when it turns starter tasks on without
    /// numbers.
    pub const DEFAULT_TASKS: u64 = 3;
    /// See [`Self::DEFAULT_TASKS`].
    pub const DEFAULT_SPEND_USD: &'static str = "0.25";

    fn check(&self, path: &str, out: &mut Vec<Violation>) {
        if self.tasks > Self::MAX_TASKS {
            out.push(Violation::new(format!("{path}/tasks"), "must be 0 to 100"));
        }
        if self.spend_usd.picodollars() == 0 {
            out.push(Violation::new(
                format!("{path}/spend_usd"),
                "must be above zero",
            ));
        }
    }
}

/// One shared agent in a grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentGrant {
    /// B's ID for the shared agent profile; matches the Agent Card's `agent_id`.
    pub agent_id: Slug,
    /// Skill ID (A2A `AgentSkill.id`) to policy.
    pub skills: BTreeMap<String, SkillPolicy>,
    /// Policy for a task that names no skill (plain chat, #444). Optional
    /// on the wire: absent, [`Self::default_skill_policy`] applies instead
    /// ([grant.md § Plain chat](../../../docs/protocol/grant.md#plain-chat)).
    /// Absent stays absent when the grant is written again; `null` is
    /// refused like any value outside the closed enum.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_policy"
    )]
    pub plain_chat: Option<SkillPolicy>,
    /// Policy for a task that names a skill not in `skills`; with
    /// [`Self::plain_chat`] absent, also for a task that names no skill.
    pub default_skill_policy: SkillPolicy,
    /// Allowed compute modes.
    pub modes: Vec<Mode>,
    /// The mode A's app preselects; one of `modes`.
    pub default_mode: Mode,
    /// Per-agent caps; each field replaces the grant-level value and must not
    /// exceed it. Omitted when empty.
    #[serde(default, skip_serializing_if = "caps_is_empty")]
    pub caps: Option<Caps>,
    /// B pays for this requester's first tasks on the agent. Only B's
    /// tooling sets it ([`Self::with_starter`]). `null` is refused: absent
    /// and present never collapse.
    ///
    /// **Not public** (12q F-4): no admission, ledger or card site may read
    /// the raw field, since it is ignored on an agent that allows Mode 1 or
    /// lacks Mode 2. They call [`Self::starter_policy`]; tooling that must
    /// see what is stored (to print or to re-issue) calls
    /// [`Self::starter_raw`]. The compiler enforces it.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_starter"
    )]
    starter: Option<AgentStarter>,
}

impl AgentGrant {
    /// An agent entry with no starter policy.
    #[must_use]
    pub fn new(
        agent_id: Slug,
        skills: BTreeMap<String, SkillPolicy>,
        plain_chat: Option<SkillPolicy>,
        default_skill_policy: SkillPolicy,
        modes: Vec<Mode>,
        default_mode: Mode,
        caps: Option<Caps>,
    ) -> Self {
        Self {
            agent_id,
            skills,
            plain_chat,
            default_skill_policy,
            modes,
            default_mode,
            caps,
            starter: None,
        }
    }

    /// This entry with `starter` set (or removed): B's tooling only.
    #[must_use]
    pub fn with_starter(mut self, starter: Option<AgentStarter>) -> Self {
        self.starter = starter;
        self
    }

    /// The stored `starter`, whether or not it applies. For tooling that
    /// prints or re-issues the grant; admission, the ledger and the card
    /// use [`Self::starter_policy`].
    #[must_use]
    pub fn starter_raw(&self) -> Option<&AgentStarter> {
        self.starter.as_ref()
    }

    /// The starter policy that is in force: `starter` with `tasks` above 0
    /// on an agent whose modes hold 2 and not 1 (an A-paid copy to run
    /// in). On any other agent `starter` is ignored: no task there is a
    /// starter task ([starter-tasks.md § 2.2](../../../docs/protocol/starter-tasks.md#22-which-agents-may-offer-starter-tasks)).
    #[must_use]
    pub fn starter_policy(&self) -> Option<&AgentStarter> {
        self.starter.as_ref().filter(|s| {
            s.tasks > 0
                && self.modes.contains(&Mode::APaysTokens)
                && !self.modes.contains(&Mode::BHosts)
        })
    }

    /// The task's own policy (admission rule 3, before loaded skills): for
    /// a task naming `skill_id`, its entry in `skills`, else
    /// `default_skill_policy`; for a task naming none (plain chat),
    /// [`Self::plain_chat_policy`]. `plain_chat` never applies to a task
    /// that names a skill.
    #[must_use]
    pub fn skill_policy(&self, skill_id: Option<&str>) -> SkillPolicy {
        match skill_id {
            Some(s) => self
                .skills
                .get(s)
                .copied()
                .unwrap_or(self.default_skill_policy),
            None => self.plain_chat_policy(),
        }
    }

    /// The plain-chat policy (#444): `plain_chat` if present, else
    /// `default_skill_policy` (a grant issued before #444 keeps its old
    /// meaning).
    #[must_use]
    pub fn plain_chat_policy(&self) -> SkillPolicy {
        self.plain_chat.unwrap_or(self.default_skill_policy)
    }

    /// The maximum caps for this agent: its own caps, falling back field by
    /// field to the grant's.
    #[must_use]
    pub fn max_caps(&self, grant_caps: &Caps) -> Caps {
        self.caps
            .as_ref()
            .map_or_else(|| grant_caps.clone(), |c| c.or(grant_caps))
    }
}

/// `grant.timeouts`, seconds, each 300 to 604,800.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Timeouts {
    /// How long a task waits in `AUTH_REQUIRED` for B.
    pub approval_s: u64,
    /// How long a task waits in `INPUT_REQUIRED` for A.
    pub input_s: u64,
}

/// `grant.restart`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Restart {
    /// 0 to 3 automatic resubmissions of an interrupted task. 0 (the default,
    /// omitted when signing) means A is asked.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub auto_resubmit_max: u64,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if passes a reference
fn is_zero(n: &u64) -> bool {
    *n == 0
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(b: &bool) -> bool {
    !*b
}

/// A provider whose keys B's Mode 2 proxy accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Mode2Provider {
    /// `openrouter` (MVP).
    #[serde(rename = "openrouter")]
    OpenRouter,
}

/// An API format B's Mode 2 proxy speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Mode2Format {
    /// `openai-chat-completions` (MVP).
    #[serde(rename = "openai-chat-completions")]
    OpenAiChatCompletions,
}

/// `grant.mode2`, present when any agent allows mode 2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mode2 {
    /// Providers B's proxy accepts keys for.
    pub providers: Vec<Mode2Provider>,
    /// Formats the proxy speaks.
    pub formats: Vec<Mode2Format>,
    /// Whether the route-through-A variant is offered (reserved; omitted when false).
    #[serde(default, skip_serializing_if = "is_false")]
    pub via_a: bool,
}

/// `grant.mode3`: B's limits for this requester's Mode 3 tasks (mode3.md
/// § 6 rule 4a, § 9). Optional; absent, only the protocol's own limits
/// apply. Not closed: a member this version does not know is ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mode3 {
    /// The longest `keep_s` a Mode 3 task may ask for, seconds (0 to
    /// [`crate::mode3::MAX_KEEP_S`]). Required in the block, so `0` (no
    /// kept sandbox) is written, never omitted as a default.
    pub max_keep_s: u64,
}

/// A grant document, field for field as `schemas/grant.schema.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    /// Wire version, `1`.
    pub v: u64,
    /// `UUIDv7` minted by B's connector; stable across revisions.
    pub grant_id: Uuid7,
    /// ≥ 1, +1 on every change.
    pub revision: u64,
    /// `active` or `revoked`.
    pub status: GrantStatus,
    /// B's device ID (the signer).
    pub provider: DeviceId,
    /// A's device ID.
    pub requester: DeviceId,
    /// When this revision was issued.
    pub issued_at: Timestamp,
    /// When the grant ends, or `null` for no expiry. Required, nullable.
    #[serde(deserialize_with = "required_nullable")]
    pub expires_at: Option<Timestamp>,
    /// Shared agents.
    pub agents: Vec<AgentGrant>,
    /// Per-task maximum caps.
    pub caps: Caps,
    /// Non-terminal tasks A may have at once, 1 to 64.
    pub concurrent_tasks: u64,
    /// Approval and input waits.
    pub timeouts: Timeouts,
    /// Restart behaviour.
    pub restart: Restart,
    /// Mode 2 proxy offer; required when any agent allows mode 2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode2: Option<Mode2>,
    /// Mode 3 limits; only on a grant with an agent that allows mode 3.
    /// `null` is refused: absent and present never collapse.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_mode3"
    )]
    pub mode3: Option<Mode3>,
    /// JWS by B's device key. Empty only on an unsigned draft.
    pub signatures: Vec<JwsSignature>,
}

/// Deserialise an optional policy that, when present, is a policy: `null`
/// is refused (the schema allows only the enum), so absent and present
/// never collapse into one another.
#[allow(clippy::unnecessary_wraps)] // serde's deserialize_with signature
fn present_policy<'de, D>(d: D) -> Result<Option<SkillPolicy>, D::Error>
where
    D: Deserializer<'de>,
{
    SkillPolicy::deserialize(d).map(Some)
}

/// Deserialise `starter` when present: `null` is refused (the schema allows
/// only the object).
#[allow(clippy::unnecessary_wraps)] // serde's deserialize_with signature
fn present_starter<'de, D>(d: D) -> Result<Option<AgentStarter>, D::Error>
where
    D: Deserializer<'de>,
{
    AgentStarter::deserialize(d).map(Some)
}

/// Deserialise `mode3` when present: `null` is refused, so a grant never
/// reads as unlimited because of it.
#[allow(clippy::unnecessary_wraps)] // serde's deserialize_with signature
fn present_mode3<'de, D>(d: D) -> Result<Option<Mode3>, D::Error>
where
    D: Deserializer<'de>,
{
    Mode3::deserialize(d).map(Some)
}

/// Deserialise an `Option` that must be present but may be `null`.
fn required_nullable<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d)
}

/// One rule a grant breaks, located by JSON Pointer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    /// JSON Pointer of the offending value (`""` for the document).
    pub path: String,
    /// What is wrong.
    pub why: String,
}

impl Violation {
    fn new(path: impl Into<String>, why: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            why: why.into(),
        }
    }
}

impl std::fmt::Display for Violation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: {}",
            if self.path.is_empty() {
                "/"
            } else {
                &self.path
            },
            self.why
        )
    }
}

/// Why a grant was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum GrantError {
    /// Wrong shape, a missing field, a wrong type or an unknown enum value.
    #[error("malformed grant: {0}")]
    Malformed(String),
    /// Well-formed but breaks schema or Rust-side rules.
    #[error("invalid grant: {}", .0.iter().map(ToString::to_string).collect::<Vec<_>>().join("; "))]
    Invalid(Vec<Violation>),
    /// `provider` is not the pinned device the grant came from.
    #[error("grant provider {found} is not the pinned provider {expected}")]
    WrongProvider {
        /// The pinned provider.
        expected: DeviceId,
        /// The grant's `provider`.
        found: DeviceId,
    },
    /// The signing key does not belong to the grant's `provider`.
    #[error("signing key is not the grant provider's")]
    WrongSigner,
    /// `requester` is not the receiving device.
    #[error("grant is for {found}, not this device")]
    WrongRequester {
        /// The grant's `requester`.
        found: DeviceId,
    },
    /// The revision is not higher than the one already held.
    #[error("grant revision {found} is not higher than held revision {held}")]
    NotNewer {
        /// Revision already held.
        held: u64,
        /// Revision received.
        found: u64,
    },
    /// The JWS does not verify.
    #[error("grant signature: {0}")]
    Signature(#[from] JwsError),
    /// The message carries a different `grant_id` from the live grant A
    /// holds for this provider (at most one live grant per pair).
    #[error("grant {found} is not the held grant {held}")]
    OtherGrant {
        /// The grant A holds.
        held: Uuid7,
        /// The grant received.
        found: Uuid7,
    },
    /// The held grant is revoked: a revoked grant never becomes active again
    /// and never changes; B issues a new `grant_id` instead.
    #[error("grant {0} is revoked and never changes again")]
    HeldRevoked(Uuid7),
    /// The grant's `status` does not fit the message (`grant.issue` carries
    /// `active`, `grant.revoke` carries `revoked`).
    #[error("{message} must carry a grant with status {expected:?}")]
    WrongStatus {
        /// `grant.issue` or `grant.revoke`.
        message: &'static str,
        /// The status the message requires.
        expected: GrantStatus,
    },
}

/// The envelope type a grant arrived in, on A's side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantMessage {
    /// `grant.issue`: a new grant or a new active revision.
    Issue,
    /// `grant.revoke`: the final, revoked revision.
    Revoke,
}

impl GrantMessage {
    /// The envelope type.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Issue => "grant.issue",
            Self::Revoke => "grant.revoke",
        }
    }
}

impl GrantError {
    /// The document error code to report with `envelope.error`
    /// ([errors.md § Documents](../../../docs/protocol/errors.md#documents)).
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::WrongProvider { .. } | Self::WrongSigner | Self::Signature(_) => {
                "grant.bad_signature"
            }
            Self::Malformed(_)
            | Self::Invalid(_)
            | Self::WrongRequester { .. }
            | Self::NotNewer { .. }
            | Self::OtherGrant { .. }
            | Self::HeldRevoked(_)
            | Self::WrongStatus { .. } => "grant.invalid",
        }
    }
}

impl Grant {
    /// Parse and validate a grant from JSON, requiring at least one signature
    /// entry. Does not verify signatures; see [`Grant::verify`].
    ///
    /// # Errors
    ///
    /// [`GrantError::Malformed`] or [`GrantError::Invalid`].
    pub fn from_value(value: &Value) -> Result<Self, GrantError> {
        let grant = Self::deserialize(value).map_err(|e| GrantError::Malformed(e.to_string()))?;
        grant.validate().map_err(GrantError::Invalid)?;
        Ok(grant)
    }

    /// Parse and validate a grant from a JSON string. See [`Grant::from_value`].
    ///
    /// # Errors
    ///
    /// As [`Grant::from_value`]; also [`GrantError::Malformed`] on bad JSON.
    pub fn from_json(text: &str) -> Result<Self, GrantError> {
        let value: Value =
            serde_json::from_str(text).map_err(|e| GrantError::Malformed(e.to_string()))?;
        Self::from_value(&value)
    }

    /// The grant as JSON. Optional members at their default values are
    /// omitted, as signing requires.
    ///
    /// # Panics
    ///
    /// Never: every field serialises to JSON.
    #[must_use]
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).expect("grant serialises")
    }

    /// Every rule this grant breaks, including a missing signature.
    ///
    /// # Errors
    ///
    /// The list of violations, when not empty.
    pub fn validate(&self) -> Result<(), Vec<Violation>> {
        let mut out = self.violations_unsigned();
        if self.signatures.is_empty() {
            out.push(Violation::new("/signatures", "a grant must be signed"));
        }
        if out.is_empty() { Ok(()) } else { Err(out) }
    }

    /// Every rule this grant breaks, ignoring `signatures` (for a draft about
    /// to be signed).
    ///
    /// # Errors
    ///
    /// The list of violations, when not empty.
    pub fn validate_unsigned(&self) -> Result<(), Vec<Violation>> {
        let out = self.violations_unsigned();
        if out.is_empty() { Ok(()) } else { Err(out) }
    }

    /// A time that cannot be read back would make the stored and the sent
    /// grant unreadable.
    fn time_violations(&self, out: &mut Vec<Violation>) {
        for (name, t) in [
            ("issued_at", Some(self.issued_at)),
            ("expires_at", self.expires_at),
        ] {
            if t.is_some_and(|t| !t.is_writable()) {
                out.push(Violation::new(
                    format!("/{name}"),
                    "must be in the years 0000 to 9999",
                ));
            }
        }
    }

    /// The `mode3` block: only with an agent that allows mode 3, and its
    /// keep limit within the protocol's.
    fn mode3_violations(&self, out: &mut Vec<Violation>) {
        if let Some(m) = &self.mode3 {
            if !self
                .agents
                .iter()
                .any(|a| a.modes.contains(&Mode::AHostsExecution))
            {
                out.push(Violation::new(
                    "/mode3",
                    "only on a grant with an agent that allows mode 3",
                ));
            }
            if m.max_keep_s > crate::mode3::MAX_KEEP_S {
                out.push(Violation::new("/mode3/max_keep_s", "must be 0 to 86400"));
            }
        }
    }

    fn violations_unsigned(&self) -> Vec<Violation> {
        let mut out = Vec::new();
        if self.v != 1 {
            out.push(Violation::new("/v", "wire version must be 1"));
        }
        if self.revision < 1 {
            out.push(Violation::new("/revision", "revisions start at 1"));
        }
        if self.revision > MAX_SAFE_INTEGER {
            out.push(Violation::new("/revision", "must be at most 2^53 - 1"));
        }
        self.time_violations(&mut out);
        let mut seen = BTreeSet::new();
        for (i, a) in self.agents.iter().enumerate() {
            let p = format!("/agents/{i}");
            if !seen.insert(a.agent_id.as_str()) {
                out.push(Violation::new(
                    format!("{p}/agent_id"),
                    "agent listed twice",
                ));
            }
            for skill in a.skills.keys() {
                let n = skill.chars().count();
                if !(1..=128).contains(&n) {
                    out.push(Violation::new(
                        format!("{p}/skills"),
                        "skill IDs are 1 to 128 characters",
                    ));
                }
            }
            if a.modes.is_empty() {
                out.push(Violation::new(format!("{p}/modes"), "at least one mode"));
            }
            if a.modes.iter().collect::<BTreeSet<_>>().len() != a.modes.len() {
                out.push(Violation::new(format!("{p}/modes"), "modes must be unique"));
            }
            if !a.modes.contains(&a.default_mode) {
                out.push(Violation::new(
                    format!("{p}/default_mode"),
                    "must be one of modes",
                ));
            }
            if let Some(s) = a.starter_raw() {
                s.check(&format!("{p}/starter"), &mut out);
            }
            if let Some(c) = &a.caps {
                c.check(&format!("{p}/caps"), &mut out);
                for f in c.exceeding(&self.caps) {
                    out.push(Violation::new(
                        format!("{p}/caps/{f}"),
                        "per-agent cap must not exceed the grant cap",
                    ));
                }
            }
        }
        self.caps.check("/caps", &mut out);
        if !(1..=64).contains(&self.concurrent_tasks) {
            out.push(Violation::new("/concurrent_tasks", "must be 1 to 64"));
        }
        for (name, v) in [
            ("approval_s", self.timeouts.approval_s),
            ("input_s", self.timeouts.input_s),
        ] {
            if !(300..=604_800).contains(&v) {
                out.push(Violation::new(
                    format!("/timeouts/{name}"),
                    "must be 300 to 604800",
                ));
            }
        }
        if self.restart.auto_resubmit_max > 3 {
            out.push(Violation::new(
                "/restart/auto_resubmit_max",
                "must be 0 to 3",
            ));
        }
        let offers_mode2 = self
            .agents
            .iter()
            .any(|a| a.modes.contains(&Mode::APaysTokens));
        match &self.mode2 {
            None if offers_mode2 => {
                out.push(Violation::new(
                    "",
                    "a grant offering mode 2 must carry the mode2 block",
                ));
            }
            Some(m) => {
                if m.providers.is_empty() {
                    out.push(Violation::new("/mode2/providers", "at least one provider"));
                }
                if m.formats.is_empty() {
                    out.push(Violation::new("/mode2/formats", "at least one format"));
                }
            }
            None => {}
        }
        self.mode3_violations(&mut out);
        out
    }

    /// The agent with this ID, if the grant shares it.
    #[must_use]
    pub fn agent(&self, agent_id: &str) -> Option<&AgentGrant> {
        self.agents.iter().find(|a| a.agent_id.as_str() == agent_id)
    }

    /// Whether the grant has expired at `now` (`now >= expires_at`).
    #[must_use]
    pub fn is_expired_at(&self, now: Timestamp) -> bool {
        self.expires_at.is_some_and(|e| now >= e)
    }

    /// Sign this grant with B's device key, replacing any signatures.
    ///
    /// # Errors
    ///
    /// [`GrantError::Invalid`] if the draft breaks a rule,
    /// [`GrantError::WrongSigner`] if `key` is not `provider`'s, or a
    /// canonicalisation error.
    pub fn sign(mut self, key: &SigningKey) -> Result<Self, GrantError> {
        self.validate_unsigned().map_err(GrantError::Invalid)?;
        if DeviceId::from_verifying_key(&key.verifying_key()) != self.provider {
            return Err(GrantError::WrongSigner);
        }
        self.signatures.clear();
        let sig = jws::sign(&self.to_value(), key, DocumentType::Grant)?;
        self.signatures = vec![sig];
        Ok(self)
    }

    /// Parse, validate and verify a grant **as received**, against the
    /// provider device pinned at pairing. The signature is checked over
    /// `raw` itself, not over a re-serialisation, so unknown members are
    /// covered too.
    ///
    /// # Errors
    ///
    /// Any [`GrantError`]; [`GrantError::code`] gives the code to report.
    pub fn verify(raw: &Value, pinned_provider: &DeviceId) -> Result<Self, GrantError> {
        let grant = Self::from_value(raw)?;
        if &grant.provider != pinned_provider {
            return Err(GrantError::WrongProvider {
                expected: pinned_provider.clone(),
                found: grant.provider,
            });
        }
        jws::verify(raw, pinned_provider, DocumentType::Grant)?;
        Ok(grant)
    }

    /// What A does with a `grant.issue` or `grant.revoke` (`message`), given
    /// the grant it holds from this provider (`held`, if any):
    ///
    /// - verify against the pinned provider and check the grant is for `me`;
    /// - `grant.issue` must carry `status: "active"` and `grant.revoke`
    ///   `status: "revoked"`;
    /// - a revoked held grant never changes again: the only things accepted
    ///   over it are a re-delivery of the same `grant.revoke` (idempotent)
    ///   and a `grant.issue` of a **new** `grant_id`;
    /// - otherwise the `grant_id` must be the held one and the revision
    ///   higher than the held revision.
    ///
    /// An `Ok` for a re-delivered `grant.revoke` (the result equals `held`)
    /// changes nothing: the caller must check for that and **not** run the
    /// revocation side effects again (marking agents unavailable, deleting
    /// Mode 2 keys, notifying the user).
    ///
    /// # Errors
    ///
    /// Any [`GrantError`]; [`GrantError::code`] gives the code to report.
    pub fn accept(
        raw: &Value,
        pinned_provider: &DeviceId,
        me: &DeviceId,
        held: Option<&Grant>,
        message: GrantMessage,
    ) -> Result<Self, GrantError> {
        let grant = Self::verify(raw, pinned_provider)?;
        if &grant.requester != me {
            return Err(GrantError::WrongRequester {
                found: grant.requester,
            });
        }
        let expected = match message {
            GrantMessage::Issue => GrantStatus::Active,
            GrantMessage::Revoke => GrantStatus::Revoked,
        };
        if grant.status != expected {
            return Err(GrantError::WrongStatus {
                message: message.as_str(),
                expected,
            });
        }
        let Some(held) = held else {
            return Ok(grant);
        };
        if held.status == GrantStatus::Revoked {
            // A re-delivered `grant.revoke` (the same revoked revision A
            // already holds) is accepted again, so redelivery is idempotent.
            if message == GrantMessage::Revoke && &grant == held {
                return Ok(grant);
            }
            if grant.grant_id == held.grant_id || message == GrantMessage::Revoke {
                return Err(GrantError::HeldRevoked(held.grant_id.clone()));
            }
            return Ok(grant);
        }
        if grant.grant_id != held.grant_id {
            return Err(GrantError::OtherGrant {
                held: held.grant_id.clone(),
                found: grant.grant_id,
            });
        }
        if grant.revision <= held.revision {
            return Err(GrantError::NotNewer {
                held: held.revision,
                found: grant.revision,
            });
        }
        Ok(grant)
    }

    /// Revision-only check of a received grant: verify against the pinned
    /// provider, check the grant is for `me` and that its revision is higher
    /// than `held`.
    ///
    /// It does not compare `grant_id` or `status` with the grant A holds, so
    /// it would let a revoked grant become active again. Use
    /// [`Grant::accept`].
    ///
    /// # Errors
    ///
    /// Any [`GrantError`]; [`GrantError::code`] gives the code to report.
    #[deprecated(note = "does not check grant_id or status; use Grant::accept")]
    pub fn accept_issued(
        raw: &Value,
        pinned_provider: &DeviceId,
        me: &DeviceId,
        held: Option<u64>,
    ) -> Result<Self, GrantError> {
        let grant = Self::verify(raw, pinned_provider)?;
        if &grant.requester != me {
            return Err(GrantError::WrongRequester {
                found: grant.requester,
            });
        }
        if let Some(held) = held
            && grant.revision <= held
        {
            return Err(GrantError::NotNewer {
                held,
                found: grant.revision,
            });
        }
        Ok(grant)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn minimal() -> Value {
        json!({
            "v": 1, "grant_id": "019a7a3e-4000-7000-8000-000000000001", "revision": 1,
            "status": "active",
            "provider": "_BgVrUQAQABSoFL7u3fE4uRoh1nd585rFQanIXZMFt4",
            "requester": "ORzrGjr8HgyE59W8BZKqsK4e62nHDagZVoualL-iw9k",
            "issued_at": "2026-11-12T14:05:00Z", "expires_at": null,
            "agents": [{"agent_id": "a", "skills": {}, "default_skill_policy": "never",
                        "modes": [1], "default_mode": 1}],
            "caps": {}, "concurrent_tasks": 1,
            "timeouts": {"approval_s": 300, "input_s": 300}, "restart": {},
            "signatures": [{"protected": "x", "signature": "y"}]
        })
    }

    #[test]
    fn expires_at_is_required_but_nullable() {
        let g = Grant::from_value(&minimal()).unwrap();
        assert_eq!(g.expires_at, None);
        assert_eq!(g.to_value(), minimal());
        let mut v = minimal();
        v.as_object_mut().unwrap().remove("expires_at");
        assert!(matches!(
            Grant::from_value(&v),
            Err(GrantError::Malformed(_))
        ));
    }

    #[test]
    fn unknown_members_are_ignored() {
        let mut v = minimal();
        v["future_field"] = json!({"x": 1});
        v["agents"][0]["future"] = json!(true);
        assert!(Grant::from_value(&v).is_ok());
    }

    #[test]
    fn a_grant_whose_times_cannot_be_read_back_is_invalid() {
        let mut g = Grant::from_value(&minimal()).unwrap();
        g.expires_at = Some(g.issued_at.plus_seconds(3_000_000 * 86_400));
        let errs = g.validate_unsigned().unwrap_err();
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].path, "/expires_at");
        g.expires_at = Some("9999-12-31T23:59:59Z".parse().unwrap());
        assert!(g.validate_unsigned().is_ok());
        // What is valid is read back from its own text.
        assert_eq!(Grant::from_value(&g.to_value()).unwrap(), g);
    }

    /// #444: `plain_chat` is the closed skill-policy enum, optional on the
    /// wire; absent stays absent when written again (no default filled
    /// in), present round-trips, and it governs only a task with no skill.
    #[test]
    fn plain_chat_is_optional_closed_and_round_trips() {
        let g = Grant::from_value(&minimal()).unwrap();
        assert_eq!(g.agents[0].plain_chat, None);
        assert!(g.to_value()["agents"][0].get("plain_chat").is_none());
        assert_eq!(g.to_value(), minimal());
        // Absent: the default governs plain chat (Never here).
        assert_eq!(g.agents[0].skill_policy(None), SkillPolicy::Never);
        for (wire, p) in [
            ("auto", SkillPolicy::Auto),
            ("ask", SkillPolicy::Ask),
            ("never", SkillPolicy::Never),
        ] {
            let mut v = minimal();
            v["agents"][0]["plain_chat"] = json!(wire);
            let g = Grant::from_value(&v).unwrap();
            assert_eq!(g.agents[0].plain_chat, Some(p));
            assert_eq!(g.agents[0].skill_policy(None), p);
            assert_eq!(g.agents[0].plain_chat_policy(), p);
            // A named skill never uses plain_chat.
            assert_eq!(g.agents[0].skill_policy(Some("x")), SkillPolicy::Never);
            assert_eq!(g.to_value(), v);
        }
        for bad in [json!("allow"), json!("Auto"), json!(null), json!(1)] {
            let mut v = minimal();
            v["agents"][0]["plain_chat"] = bad.clone();
            assert!(
                matches!(Grant::from_value(&v), Err(GrantError::Malformed(_))),
                "{bad}"
            );
        }
    }

    /// 12q F-1/F-2: `starter` parses strictly. Absent is valid; a present
    /// `null`, a non-object, a negative, non-integer or wrong-type `tasks`
    /// and a missing or wrong-type `spend_usd` are Malformed. Values that
    /// parse but break a rule (`tasks` 101, `spend_usd` "0.00") are Invalid.
    #[test]
    fn starter_parses_strictly() {
        let mut v = minimal();
        v["agents"][0]["starter"] = json!({"tasks": 3, "spend_usd": "0.25"});
        let g = Grant::from_value(&v).unwrap();
        assert_eq!(g.to_value(), v);
        assert!(
            Grant::from_value(&minimal()).unwrap().agents[0]
                .starter
                .is_none()
        );
        // An unknown member inside starter is accepted and dropped.
        let mut u = v.clone();
        u["agents"][0]["starter"]["future"] = json!(1);
        assert_eq!(Grant::from_value(&u).unwrap().to_value(), v);
        for bad in [
            json!(null),
            json!(true),
            json!({}),
            json!({"tasks": -1, "spend_usd": "0.25"}),
            json!({"tasks": 3.5, "spend_usd": "0.25"}),
            json!({"tasks": "3", "spend_usd": "0.25"}),
            json!({"tasks": 3.0, "spend_usd": "0.25"}),
            json!({"tasks": 3}),
            json!({"tasks": 3, "spend_usd": 0.25}),
            json!({"tasks": 3, "spend_usd": null}),
            json!({"tasks": 3, "spend_usd": "-1"}),
            json!({"tasks": 3, "spend_usd": "1e3"}),
            json!({"tasks": null, "spend_usd": "0.25"}),
            serde_json::from_str::<Value>(
                r#"{"tasks": 18446744073709551616, "spend_usd": "0.25"}"#,
            )
            .unwrap(),
        ] {
            let mut v = minimal();
            v["agents"][0]["starter"] = bad.clone();
            assert!(
                matches!(Grant::from_value(&v), Err(GrantError::Malformed(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn rust_side_rules() {
        let mut v = minimal();
        v["agents"][0]["default_mode"] = json!(2);
        let dup = v["agents"][0].clone();
        v["agents"].as_array_mut().unwrap().push(dup);
        v["caps"] = json!({"wall_clock_s": 100});
        v["agents"][0]["caps"] = json!({"wall_clock_s": 200});
        v["concurrent_tasks"] = json!(65);
        v["timeouts"]["input_s"] = json!(299);
        v["restart"]["auto_resubmit_max"] = json!(4);
        let Err(GrantError::Invalid(errs)) = Grant::from_value(&v) else {
            panic!()
        };
        let paths: Vec<_> = errs.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "/agents/0/default_mode",
                "/agents/0/caps/wall_clock_s",
                "/agents/1/agent_id",
                "/agents/1/default_mode",
                "/concurrent_tasks",
                "/timeouts/input_s",
                "/restart/auto_resubmit_max",
            ]
        );
    }

    #[test]
    fn duplicate_modes_and_empty_mode2_lists() {
        let mut v = minimal();
        v["agents"][0]["modes"] = json!([2, 2]);
        v["agents"][0]["default_mode"] = json!(2);
        v["mode2"] = json!({"providers": [], "formats": []});
        let Err(GrantError::Invalid(errs)) = Grant::from_value(&v) else {
            panic!()
        };
        let paths: Vec<_> = errs.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(
            paths,
            ["/agents/0/modes", "/mode2/providers", "/mode2/formats"]
        );
    }

    #[test]
    fn error_codes() {
        assert_eq!(GrantError::Malformed(String::new()).code(), "grant.invalid");
        assert_eq!(GrantError::WrongSigner.code(), "grant.bad_signature");
        assert_eq!(
            GrantError::NotNewer { held: 3, found: 3 }.code(),
            "grant.invalid"
        );
    }
}
