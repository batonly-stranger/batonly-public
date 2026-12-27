//! A2A v1.0 types as they cross the relay, and the Batonly `a2a.*` payload
//! bodies ([envelope.md § Inner payload](../../../docs/protocol/envelope.md#inner-payload),
//! [task-lifecycle.md](../../../docs/protocol/task-lifecycle.md)).
//!
//! These are the subset of A2A v1.0 (JSON binding, camelCase) that Batonly
//! uses. Deserialising **drops every field not modelled here**: that is how
//! the connector rebuilds A's requests from an allowlist (threat model
//! RT-10). Batonly's own extension data lives under [`TASK_EXTENSION`] in
//! `metadata` objects.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::grant::{Caps, Mode2Format, Mode2Provider};
use crate::mode3::MAX_SIDECAR_BYTES;
use crate::types::{Mode, Timestamp, Usd, Uuid7};

/// The Batonly task extension URI: required in `extensions`, and the key of
/// Batonly data inside A2A `metadata` objects.
pub const TASK_EXTENSION: &str = "https://batonly.ai/ext/task/v1";

/// The only A2A version that crosses the relay.
pub const A2A_VERSION: &str = "1.0";

/// URI scheme of a blob reference part ([envelope.md §
/// Blobs](../../../docs/protocol/envelope.md#large-payloads-and-blobs)).
pub const BLOB_SCHEME: &str = "batonly-blob:";

/// A2A JSON-RPC error codes Batonly uses ([errors.md § A2A JSON-RPC
/// errors](../../../docs/protocol/errors.md#a2a-json-rpc-errors)).
pub mod codes {
    /// Parse error.
    pub const PARSE_ERROR: i64 = -32700;
    /// Invalid request.
    pub const INVALID_REQUEST: i64 = -32600;
    /// Method not found.
    pub const METHOD_NOT_FOUND: i64 = -32601;
    /// Invalid params.
    pub const INVALID_PARAMS: i64 = -32602;
    /// Internal error.
    pub const INTERNAL_ERROR: i64 = -32603;
    /// `TaskNotFoundError`.
    pub const TASK_NOT_FOUND: i64 = -32001;
    /// `TaskNotCancelableError`.
    pub const TASK_NOT_CANCELABLE: i64 = -32002;
    /// `UnsupportedOperationError`.
    pub const UNSUPPORTED_OPERATION: i64 = -32004;
    /// `ContentTypeNotSupportedError`.
    pub const CONTENT_TYPE_NOT_SUPPORTED: i64 = -32005;
    /// `ExtensionSupportRequiredError`.
    pub const EXTENSION_SUPPORT_REQUIRED: i64 = -32008;
    /// `VersionNotSupportedError`.
    pub const VERSION_NOT_SUPPORTED: i64 = -32009;

    /// Every code above (errors.md § A2A JSON-RPC errors lists the same
    /// set; a test compares them).
    pub const ALL: [i64; 11] = [
        PARSE_ERROR,
        INVALID_REQUEST,
        METHOD_NOT_FOUND,
        INVALID_PARAMS,
        INTERNAL_ERROR,
        TASK_NOT_FOUND,
        TASK_NOT_CANCELABLE,
        UNSUPPORTED_OPERATION,
        CONTENT_TYPE_NOT_SUPPORTED,
        EXTENSION_SUPPORT_REQUIRED,
        VERSION_NOT_SUPPORTED,
    ];
}

/// A2A `Role`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    /// `ROLE_USER`: A, or the connector speaking to the runtime.
    #[serde(rename = "ROLE_USER")]
    User,
    /// `ROLE_AGENT`: the agent, or the connector speaking to A.
    #[serde(rename = "ROLE_AGENT")]
    Agent,
}

/// A2A `TaskState`. Batonly adds none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[allow(missing_docs)] // each variant is its A2A name
pub enum TaskState {
    #[serde(rename = "TASK_STATE_SUBMITTED")]
    Submitted,
    #[serde(rename = "TASK_STATE_WORKING")]
    Working,
    #[serde(rename = "TASK_STATE_INPUT_REQUIRED")]
    InputRequired,
    #[serde(rename = "TASK_STATE_AUTH_REQUIRED")]
    AuthRequired,
    #[serde(rename = "TASK_STATE_COMPLETED")]
    Completed,
    #[serde(rename = "TASK_STATE_FAILED")]
    Failed,
    #[serde(rename = "TASK_STATE_CANCELED")]
    Canceled,
    #[serde(rename = "TASK_STATE_REJECTED")]
    Rejected,
}

impl TaskState {
    /// Every state, in declaration order. Callers that must cover all of
    /// them (the connector's blob sweep) use this. The
    /// `all_lists_every_state` test stops compiling when a variant is added
    /// and fails if the list does not match, so keep both in step.
    pub const ALL: [Self; 8] = [
        Self::Submitted,
        Self::Working,
        Self::InputRequired,
        Self::AuthRequired,
        Self::Completed,
        Self::Failed,
        Self::Canceled,
        Self::Rejected,
    ];

    /// Whether the state is final: a task never leaves it.
    #[must_use]
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed | Self::Canceled | Self::Rejected
        )
    }

    /// The wire name, `TASK_STATE_*`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Submitted => "TASK_STATE_SUBMITTED",
            Self::Working => "TASK_STATE_WORKING",
            Self::InputRequired => "TASK_STATE_INPUT_REQUIRED",
            Self::AuthRequired => "TASK_STATE_AUTH_REQUIRED",
            Self::Completed => "TASK_STATE_COMPLETED",
            Self::Failed => "TASK_STATE_FAILED",
            Self::Canceled => "TASK_STATE_CANCELED",
            Self::Rejected => "TASK_STATE_REJECTED",
        }
    }
}

/// A2A `Part`: exactly one of `text`, `raw`, `url` or `data`, with optional
/// `filename`, `mediaType` and `metadata`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Part {
    /// Inline text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Inline bytes, base64. Never accepted across the relay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<String>,
    /// A URL; across the relay only `batonly-blob:` references.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Structured data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    /// File name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    /// Media type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    /// Part metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Map<String, Value>>,
}

impl Part {
    /// A text part.
    #[must_use]
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            text: Some(text.into()),
            ..Self::default()
        }
    }

    /// How many content fields are set (valid parts have exactly one).
    #[must_use]
    pub fn content_fields(&self) -> usize {
        usize::from(self.text.is_some())
            + usize::from(self.raw.is_some())
            + usize::from(self.url.is_some())
            + usize::from(self.data.is_some())
    }

    /// Whether this part is a `batonly-blob:` reference.
    #[must_use]
    pub fn is_blob_ref(&self) -> bool {
        self.url
            .as_deref()
            .is_some_and(|u| u.starts_with(BLOB_SCHEME))
    }

    /// The Batonly extension object in this part's metadata, if any.
    #[must_use]
    pub fn batonly_metadata(&self) -> Option<&Map<String, Value>> {
        self.metadata
            .as_ref()?
            .get(TASK_EXTENSION)
            .and_then(Value::as_object)
    }
}

/// A2A `Message`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Message {
    /// Sender-chosen ID (`UUIDv7` from A).
    pub message_id: String,
    /// Conversation ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_id: Option<String>,
    /// The task this message continues.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    /// Who speaks.
    pub role: Role,
    /// Content.
    pub parts: Vec<Part>,
    /// Message metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Map<String, Value>>,
    /// Extensions used by this message.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<String>,
    /// Earlier tasks this message refers to.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reference_task_ids: Vec<String>,
}

impl Message {
    /// An agent message with one text part, for status messages.
    #[must_use]
    pub fn agent_text(message_id: impl Into<String>, text: impl Into<String>) -> Self {
        Self {
            message_id: message_id.into(),
            context_id: None,
            task_id: None,
            role: Role::Agent,
            parts: vec![Part::text(text)],
            metadata: None,
            extensions: Vec::new(),
            reference_task_ids: Vec::new(),
        }
    }

    /// UTF-8 bytes of inline text, summed over `text` parts.
    #[must_use]
    pub fn inline_text_bytes(&self) -> usize {
        self.parts
            .iter()
            .filter_map(|p| p.text.as_ref())
            .map(String::len)
            .sum()
    }

    /// Inline bytes for the size limit: UTF-8 bytes of `text` parts plus
    /// the serialised size of `data` parts (both reach the runtime as text).
    #[must_use]
    pub fn inline_bytes(&self) -> usize {
        self.parts
            .iter()
            .map(|p| match (&p.text, &p.data) {
                (Some(t), _) => t.len(),
                (None, Some(d)) => serde_json::to_vec(d).map_or(0, |v| v.len()),
                _ => 0,
            })
            .sum()
    }

    /// Whether any `text` part, `data` part, file name or media type holds a
    /// Unicode tag character ([`crate::text::is_tag`]): text a model reads and a
    /// person cannot see, refused at admission (`input_hidden_text`).
    #[must_use]
    pub fn has_tag_chars(&self) -> bool {
        let has = |s: &str| s.chars().any(crate::text::is_tag);
        self.parts.iter().any(|p| {
            p.text.as_deref().is_some_and(has)
                || p.data.as_ref().is_some_and(|d| has(&d.to_string()))
                || p.filename.as_deref().is_some_and(has)
                || p.media_type.as_deref().is_some_and(has)
        })
    }

    /// Whether any part carries inline `raw` bytes.
    #[must_use]
    pub fn has_raw_parts(&self) -> bool {
        self.parts.iter().any(|p| p.raw.is_some())
    }
}

/// A2A `TaskStatus`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskStatus {
    /// The state.
    pub state: TaskState,
    /// Human-readable explanation (role agent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<Message>,
    /// When the state was entered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<Timestamp>,
}

/// A2A `Artifact`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Artifact {
    /// ID, unique within the task.
    pub artifact_id: String,
    /// Name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Content.
    pub parts: Vec<Part>,
    /// Artifact metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Map<String, Value>>,
    /// Extensions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<String>,
}

/// A2A `Task`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Task {
    /// The A-facing task ID, minted by B's connector.
    pub id: String,
    /// Conversation ID, chosen by A.
    pub context_id: String,
    /// Current status.
    pub status: TaskStatus,
    /// Results.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<Artifact>,
    /// Messages, when asked for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<Message>,
    /// `{TASK_EXTENSION: {…}}` with the current Batonly task metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Map<String, Value>>,
}

/// A2A `TaskStatusUpdateEvent`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskStatusUpdateEvent {
    /// The task.
    pub task_id: String,
    /// Its context.
    pub context_id: String,
    /// The new status.
    pub status: TaskStatus,
    /// `{TASK_EXTENSION: {…}}` for this transition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Map<String, Value>>,
}

/// A2A `TaskArtifactUpdateEvent`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskArtifactUpdateEvent {
    /// The task.
    pub task_id: String,
    /// Its context.
    pub context_id: String,
    /// The artifact.
    pub artifact: Artifact,
    /// Append to an artifact with the same ID.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub append: bool,
    /// Last chunk of this artifact.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub last_chunk: bool,
    /// Event metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Map<String, Value>>,
}

/// A2A `StreamResponse`: the `event` of an `a2a.event` payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum StreamResponse {
    /// The full task.
    Task(Task),
    /// A message.
    Message(Message),
    /// A status change.
    StatusUpdate(TaskStatusUpdateEvent),
    /// A finished artifact.
    ArtifactUpdate(TaskArtifactUpdateEvent),
}

/// A JSON-RPC 2.0 request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    /// `"2.0"`.
    pub jsonrpc: String,
    /// Request ID (`UUIDv7` string from A).
    pub id: Value,
    /// A2A method name.
    pub method: String,
    /// Method params.
    #[serde(default)]
    pub params: Value,
}

/// A JSON-RPC 2.0 error object.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcError {
    /// Code.
    pub code: i64,
    /// Human text.
    pub message: String,
    /// `{"reason": "<task reason>"}` when one applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// A JSON-RPC 2.0 response: exactly one of `result` and `error`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    /// `"2.0"`.
    pub jsonrpc: String,
    /// The request's ID.
    pub id: Value,
    /// Success.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    /// A success response.
    #[must_use]
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id,
            result: Some(result),
            error: None,
        }
    }

    /// An error response, with `error.data.reason` when `reason` is given.
    #[must_use]
    pub fn err(id: Value, code: i64, message: impl Into<String>, reason: Option<&str>) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data: reason.map(|r| serde_json::json!({ "reason": r })),
            }),
        }
    }
}

/// A Mode 2 capped key ([usage.md § Mode 2
/// credential](../../../docs/protocol/usage.md#mode-2-credential)). Secret:
/// `Debug` never prints the key, it is never written to disk, and it is
/// wiped from memory when the value is dropped (each clone wipes its own
/// copy).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credential {
    /// A's ledger ID for the key.
    pub credential_id: Uuid7,
    /// Provider.
    pub provider: Mode2Provider,
    /// API format.
    pub format: Mode2Format,
    /// Upstream base URL (`https://`).
    pub base_url: String,
    /// The key itself.
    pub api_key: String,
    /// The key's spend limit.
    pub limit_usd: Usd,
    /// When the key expires.
    pub expires_at: Timestamp,
}

impl Drop for Credential {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.api_key.zeroize();
    }
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credential")
            .field("credential_id", &self.credential_id)
            .field("provider", &self.provider)
            .field("format", &self.format)
            .field("base_url", &self.base_url)
            .field("api_key", &"<redacted>")
            .field("limit_usd", &self.limit_usd)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// The Batonly task sidecar on `SendMessage` (`task`, schema
/// `task_sidecar`). It never reaches the runtime. On a resubmission by A
/// only `resubmit_of` is required.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaskSidecar {
    /// The grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<Uuid7>,
    /// The revision A believes is current.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_revision: Option<u64>,
    /// Agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    /// Skill.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skill_id: Option<String>,
    /// Compute mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
    /// Requested caps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caps: Option<Caps>,
    /// Mode 2 key (Modes 2 and 3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<Credential>,
    /// What A approved for a Mode 3 sandbox ([mode3.md §
    /// 2.1](../../../docs/protocol/mode3.md#21-the-mode3-sidecar-block)),
    /// untyped: admission reads it with
    /// [`crate::mode3::Mode3Request::from_sidecar`] and
    /// rejects a bad block with `mode3_mismatch`, so only a block over
    /// [`MAX_SIDECAR_BYTES`] makes the request itself malformed. An
    /// explicit `null` is kept as `Some(Null)` and is a mismatch.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "bounded_mode3"
    )]
    pub mode3: Option<Value>,
    /// The task this resubmits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resubmit_of: Option<String>,
    /// Phase 2D: the card a friend passes, or the card a change asks about
    /// ([card.md § Passing a card](../../../docs/protocol/card.md#passing-a-card)).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card: Option<CardPass>,
}

/// The sidecar's `card` (schema `card_pass`). Closed: there is no member
/// for finished text, so a `card` with any other member does not parse and
/// the request is malformed (`-32602`). Exactly one of the two shapes,
/// `gaps` with `card_revision` (a first pass) or `change_of` alone (a
/// change), is checked by the connector ([`CardPass::shape`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CardPass {
    /// The friend's words for each gap, in the sentence's order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gaps: Option<Vec<String>>,
    /// The Agent Card's `card_revision` the friend typed against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card_revision: Option<u64>,
    /// The card ID (Version 1's task ID) a change asks about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_of: Option<String>,
}

/// What a well-formed [`CardPass`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardPassShape<'a> {
    /// A first pass: the gap words and the `card_revision`.
    First {
        /// The gap words.
        gaps: &'a [String],
        /// The `card_revision`.
        card_revision: u64,
    },
    /// "Ask for a change" of the card `change_of`.
    Change {
        /// The card ID.
        change_of: &'a str,
    },
}

impl CardPass {
    /// The longest `change_of` (a task ID) the schema takes, in characters.
    pub const MAX_CHANGE_OF_CHARS: usize = 256;

    /// The pass's shape, or `None` when it is neither (the schema's
    /// `oneOf`, its bounds included: `card_revision` 1 to 2^53 − 1, at
    /// least one gap, a `change_of` of 1 to 256 characters).
    #[must_use]
    pub fn shape(&self) -> Option<CardPassShape<'_>> {
        match (&self.gaps, self.card_revision, &self.change_of) {
            (Some(g), Some(r), None)
                if !g.is_empty() && (1..=crate::jcs::MAX_SAFE_INTEGER).contains(&r) =>
            {
                Some(CardPassShape::First {
                    gaps: g,
                    card_revision: r,
                })
            }
            (None, None, Some(c))
                if !c.is_empty() && c.chars().count() <= Self::MAX_CHANGE_OF_CHARS =>
            {
                Some(CardPassShape::Change { change_of: c })
            }
            _ => None,
        }
    }
}

/// The sidecar's `mode3` value, kept untyped up to [`MAX_SIDECAR_BYTES`].
fn bounded_mode3<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    let v = Value::deserialize(d)?;
    let len = serde_json::to_vec(&v)
        .map_err(serde::de::Error::custom)?
        .len();
    if len > MAX_SIDECAR_BYTES {
        return Err(serde::de::Error::custom("mode3 block too large"));
    }
    Ok(Some(v))
}

/// Body of an `a2a.request` payload (A → B).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct A2aRequest {
    /// `"1.0"`.
    pub a2a_version: String,
    /// Active A2A extensions; must contain [`TASK_EXTENSION`].
    pub extensions: Vec<String>,
    /// The JSON-RPC request, verbatim A2A v1.0.
    pub rpc: JsonRpcRequest,
    /// The sidecar, on `SendMessage` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<TaskSidecar>,
}

/// Body of an `a2a.response` payload (B → A).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct A2aResponse {
    /// The JSON-RPC response.
    pub rpc: JsonRpcResponse,
}

/// Body of an `a2a.event` payload (B → A).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct A2aEvent {
    /// `"1.0"`.
    pub a2a_version: String,
    /// The event.
    pub event: StreamResponse,
}

/// `SendMessage` params, as the connector reads them. Anything not listed
/// (push config, `historyLength`, request `metadata`, unknown fields) is
/// dropped on deserialisation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendMessageParams {
    /// The message.
    pub message: Message,
    /// Configuration; only `acceptedOutputModes` is kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configuration: Option<SendMessageConfiguration>,
}

/// The kept part of `SendMessageConfiguration`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendMessageConfiguration {
    /// Output media types A accepts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accepted_output_modes: Vec<String>,
}

/// `GetTask` / `CancelTask` params.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskIdParams {
    /// The task ID, or A's `messageId` when `metadata` says `by_message_id`.
    pub id: String,
    /// Request metadata (`{TASK_EXTENSION: {"by_message_id": true}}`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Map<String, Value>>,
}

impl TaskIdParams {
    /// Whether `id` is a `messageId` (cancel before the task ID is known).
    #[must_use]
    pub fn by_message_id(&self) -> bool {
        self.metadata
            .as_ref()
            .and_then(|m| m.get(TASK_EXTENSION))
            .and_then(|b| b.get("by_message_id"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }
}

/// `ListTasks` params (the filters the connector supports).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListTasksParams {
    /// Only tasks in this context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_id: Option<String>,
    /// Only tasks in this state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<TaskState>,
    /// At most this many tasks (default and maximum 100).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_size: Option<u32>,
    /// The `nextPageToken` of the page before; none or empty for the first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_token: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../../../docs/protocol/examples/payload.valid.json");

    /// errors.md § A2A JSON-RPC errors lists exactly [`codes::ALL`] (a
    /// row may name two: "`-32700`, `-32600`").
    #[test]
    fn the_documented_json_rpc_codes_are_the_ones_used() {
        const DOC: &str = include_str!("../../../docs/protocol/errors.md");
        let section = DOC
            .split("\n## A2A JSON-RPC errors\n")
            .nth(1)
            .expect("errors.md has the A2A JSON-RPC errors section");
        let section = section.split("\n## ").next().unwrap_or(section);
        let mut documented: Vec<i64> = section
            .lines()
            .filter_map(|l| l.strip_prefix("| "))
            .filter(|l| l.starts_with('`'))
            .filter_map(|l| l.split_once(" |").map(|(cell, _)| cell))
            .flat_map(|cell| cell.split('`').skip(1).step_by(2))
            .map(|c| c.parse().unwrap_or_else(|_| panic!("{c} is not a number")))
            .collect();
        documented.sort_unstable();
        let mut used = codes::ALL.to_vec();
        used.sort_unstable();
        assert_eq!(documented, used);
    }

    #[test]
    fn all_lists_every_state() {
        // No wildcard arm: a new variant stops this compiling until it is
        // given an index here (and `ARMS` is raised) and added to `ALL`.
        const ARMS: usize = 8;
        fn index(s: TaskState) -> usize {
            match s {
                TaskState::Submitted => 0,
                TaskState::Working => 1,
                TaskState::InputRequired => 2,
                TaskState::AuthRequired => 3,
                TaskState::Completed => 4,
                TaskState::Failed => 5,
                TaskState::Canceled => 6,
                TaskState::Rejected => 7,
            }
        }
        assert_eq!(TaskState::ALL.len(), ARMS);
        for (i, s) in TaskState::ALL.into_iter().enumerate() {
            assert_eq!(index(s), i, "{s:?} is out of place in ALL");
        }
    }

    #[test]
    fn spec_example_parses_and_drops_unknown_fields() {
        let payload: Value = serde_json::from_str(EXAMPLE).unwrap();
        let req: A2aRequest = serde_json::from_value(payload["body"].clone()).unwrap();
        assert_eq!(req.a2a_version, A2A_VERSION);
        assert_eq!(req.rpc.method, "SendMessage");
        let params: SendMessageParams = serde_json::from_value(req.rpc.params.clone()).unwrap();
        assert_eq!(params.message.parts.len(), 2);
        assert!(params.message.parts[1].is_blob_ref());
        assert_eq!(
            params.configuration.unwrap().accepted_output_modes,
            ["text/plain", "text/markdown"]
        );
        let sidecar = req.task.unwrap();
        assert_eq!(sidecar.mode, Some(Mode::APaysTokens));
        let cred = sidecar.credential.unwrap();
        assert!(!format!("{cred:?}").contains("EXAMPLE-NOT-A-REAL-KEY"));
    }

    #[test]
    fn push_config_and_metadata_are_dropped() {
        let v = serde_json::json!({
            "message": {"messageId": "m", "role": "ROLE_USER", "parts": [{"text": "hi"}]},
            "configuration": {
                "acceptedOutputModes": ["text/plain"],
                "taskPushNotificationConfig": {"url": "http://localhost.:19905/hook"},
                "historyLength": 5
            },
            "metadata": {"x": 1}
        });
        let p: SendMessageParams = serde_json::from_value(v).unwrap();
        let out = serde_json::to_string(&p).unwrap();
        assert!(!out.contains("localhost"));
        assert!(!out.contains("historyLength"));
        assert!(!out.contains("\"x\""));
    }

    #[test]
    fn stream_response_is_externally_tagged() {
        let e = StreamResponse::StatusUpdate(TaskStatusUpdateEvent {
            task_id: "t".into(),
            context_id: "c".into(),
            status: TaskStatus {
                state: TaskState::Working,
                message: None,
                timestamp: None,
            },
            metadata: None,
        });
        let v = serde_json::to_value(&e).unwrap();
        assert_eq!(v["statusUpdate"]["status"]["state"], "TASK_STATE_WORKING");
        assert_eq!(TaskState::Working.as_str(), "TASK_STATE_WORKING");
    }

    #[test]
    fn terminal_states() {
        assert!(TaskState::Completed.is_terminal());
        assert!(TaskState::Rejected.is_terminal());
        assert!(!TaskState::InputRequired.is_terminal());
    }

    #[test]
    fn tag_characters_are_found_in_text_data_and_file_names() {
        let msg = |p: Part| Message {
            parts: vec![Part::text("hello"), p],
            ..Message::agent_text("m", "")
        };
        assert!(!msg(Part::text("caf\u{e9} \u{200b}")).has_tag_chars());
        assert!(msg(Part::text("x\u{E0041}")).has_tag_chars());
        assert!(
            msg(Part {
                data: Some(serde_json::json!({"k": ["\u{E007F}"]})),
                ..Part::default()
            })
            .has_tag_chars()
        );
        assert!(
            msg(Part {
                url: Some("batonly-blob:x".into()),
                filename: Some("a\u{E0001}.txt".into()),
                ..Part::default()
            })
            .has_tag_chars()
        );
        // Admission reads only the media type's essence; the adapters show
        // all of it to the model.
        assert!(
            msg(Part {
                url: Some("batonly-blob:x".into()),
                media_type: Some("text/plain; x=\u{E0041}".into()),
                ..Part::default()
            })
            .has_tag_chars()
        );
    }
}
