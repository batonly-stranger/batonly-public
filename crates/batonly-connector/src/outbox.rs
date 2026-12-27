//! The outbound boundary: payloads the connector core sends to A. The relay
//! and envelope side (#10, #11) implements [`Outbox`]: it seals each
//! payload into an envelope with the next `seq` for the recipient and
//! pushes it to the relay.
//!
//! The core writes every outbound payload to its task store in the same
//! transaction as the state change it reports (task-lifecycle.md §
//! Checkpoint), then hands it to the [`Outbox`] and marks it sent. Delivery
//! is at least once: after a crash, unsent rows are handed over again with
//! the same [`OutboxMessage::id`], which the envelope side should use to
//! deduplicate (for example as the envelope `id`).

use std::sync::Mutex;

use async_trait::async_trait;
use batonly_core::a2a::{
    A2A_VERSION, JsonRpcResponse, StreamResponse, TASK_EXTENSION, TaskStatus,
    TaskStatusUpdateEvent, codes,
};
use batonly_core::grant::Grant;
use batonly_core::mode3::{TunnelClose, TunnelRequest};
use batonly_core::types::DeviceId;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

/// One payload for A, as the core produces it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Outbound {
    /// `a2a.response`.
    Response {
        /// The JSON-RPC response.
        rpc: JsonRpcResponse,
    },
    /// `a2a.event`.
    Event {
        /// The A2A `StreamResponse`.
        event: StreamResponse,
    },
    /// `grant.issue` (A named an older revision).
    GrantIssue {
        /// The current signed revision.
        grant: Grant,
    },
    /// `grant.revoke`.
    GrantRevoke {
        /// The signed revoked revision.
        grant: Grant,
        /// B's free text, `""` if none.
        reason: String,
    },
    /// `credential.release`.
    CredentialRelease {
        /// The task.
        task_id: String,
        /// A's ledger ID for the key.
        credential_id: String,
        /// Why (the task's end state or reason).
        reason: String,
    },
    /// The task's final usage record is due. Usage records are signed by the
    /// usage side (#18), which turns this into a `usage.record` envelope; it
    /// is placed so that it goes before `credential.release`.
    UsageRecordDue {
        /// The task.
        task_id: String,
        /// Whether this is the final record.
        r#final: bool,
    },
    /// `usage.record`: a signed usage record (usage.md § Usage record).
    UsageRecord {
        /// The signed record document.
        record: Value,
    },
    /// `credential.request`: B needs a (new) Mode 2 key for a task.
    CredentialRequest {
        /// The task.
        task_id: String,
        /// The expiring key's ledger ID (required for `expiring`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        credential_id: Option<String>,
        /// `missing` or `expiring`.
        reason: String,
        /// When the new key is needed by.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        needed_by: Option<batonly_core::types::Timestamp>,
    },
    /// `tunnel.request`: a Mode 3 attempt asks A for its sandbox
    /// (mode3.md § 2.2, § 7.2 step 2).
    TunnelRequest {
        /// The body.
        request: TunnelRequest,
    },
    /// `tunnel.close`: B ends a Mode 3 attempt's tunnel (mode3.md § 7.6).
    TunnelClose {
        /// The body.
        close: TunnelClose,
    },
}

impl Outbound {
    /// The inner payload `type` and `body` ([envelope.md § Inner
    /// payload](../../../docs/protocol/envelope.md#inner-payload)).
    /// `UsageRecordDue` has no wire form of its own and returns `None`.
    #[must_use]
    pub fn to_payload(&self) -> Option<(&'static str, Value)> {
        Some(match self {
            Self::Response { rpc } => ("a2a.response", json!({ "rpc": rpc })),
            Self::Event { event } => (
                "a2a.event",
                json!({ "a2a_version": A2A_VERSION, "event": event }),
            ),
            Self::GrantIssue { grant } => ("grant.issue", json!({ "grant": grant.to_value() })),
            Self::GrantRevoke { grant, reason } => (
                "grant.revoke",
                json!({ "grant": grant.to_value(), "reason": reason }),
            ),
            Self::CredentialRelease {
                task_id,
                credential_id,
                reason,
            } => (
                "credential.release",
                json!({ "task_id": task_id, "credential_id": credential_id, "reason": reason }),
            ),
            Self::UsageRecord { record } => ("usage.record", json!({ "record": record })),
            Self::CredentialRequest {
                task_id,
                credential_id,
                reason,
                needed_by,
            } => {
                let mut b = json!({ "task_id": task_id, "reason": reason });
                if let Some(c) = credential_id {
                    b["credential_id"] = json!(c);
                }
                if let Some(t) = needed_by {
                    b["needed_by"] = json!(t);
                }
                ("credential.request", b)
            }
            Self::TunnelRequest { request } => (
                batonly_core::mode3::TUNNEL_REQUEST,
                serde_json::to_value(request).ok()?,
            ),
            Self::TunnelClose { close } => (
                batonly_core::mode3::TUNNEL_CLOSE,
                serde_json::to_value(close).ok()?,
            ),
            Self::UsageRecordDue { .. } => return None,
        })
    }
}

/// A payload addressed to one device.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutboxMessage {
    /// Stable ID (`UUIDv7`), the same on every redelivery.
    pub id: String,
    /// A's device.
    pub recipient: DeviceId,
    /// The envelope `id` this answers: the request, for `a2a.response`;
    /// for any other payload, the envelope of the recipient's that drew it
    /// with no task running for it (the current grant after a stale
    /// revision, a key released as not needed). The envelope side counts
    /// such a payload against the recipient; one with no `reply_to`
    /// belongs to a task or is a grant change of B's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    /// The payload.
    pub payload: Outbound,
}

impl OutboxMessage {
    /// The inner payload `type` it goes as, for logs.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        self.payload
            .to_payload()
            .map_or("usage.record", |(kind, _)| kind)
    }

    /// The size of its payload body as JSON, for logs.
    #[must_use]
    pub fn body_bytes(&self) -> usize {
        self.payload
            .to_payload()
            .and_then(|(_, body)| serde_json::to_vec(&body).ok())
            .map_or(0, |v| v.len())
    }

    /// What goes to A in place of a payload that can never be sent, under
    /// the same message ID and `reply_to`:
    ///
    /// - for a JSON-RPC response, a small JSON-RPC error, so A is not left
    ///   waiting for an answer. The request's `id` is echoed only when it is
    ///   short ([`MAX_ECHOED_ID_BYTES`], far more than the IDs A's app
    ///   uses); otherwise it is `null`, JSON-RPC's ID for a request that
    ///   cannot be identified, and A, which matches answers by `id`, cannot
    ///   match it;
    /// - for a task's status or full-task event, a status event with the
    ///   same task, context and state, no message or artifacts, the event's
    ///   short Batonly metadata fields, and `refetch: true`, which tells A to
    ///   read the task with `GetTask`;
    /// - nothing for anything else. An artifact event is always followed by
    ///   the task's full-task event, which repeats the artifact and so stands
    ///   in for it.
    ///
    /// A heartbeat ([`is_heartbeat`]) has none: it says nothing A must
    /// read again.
    #[must_use]
    pub fn stand_in(&self) -> Option<Self> {
        if self.is_heartbeat() {
            return None;
        }
        let payload = match &self.payload {
            Outbound::Response { rpc } => {
                let short =
                    serde_json::to_vec(&rpc.id).is_ok_and(|v| v.len() <= MAX_ECHOED_ID_BYTES);
                let id = if short { rpc.id.clone() } else { Value::Null };
                Outbound::Response {
                    rpc: JsonRpcResponse::err(
                        id,
                        codes::INTERNAL_ERROR,
                        "the response could not be sent",
                        None,
                    ),
                }
            }
            Outbound::Event {
                event: StreamResponse::StatusUpdate(e),
            } => status_stand_in(&e.task_id, &e.context_id, &e.status, e.metadata.as_ref()),
            Outbound::Event {
                event: StreamResponse::Task(t),
            } => status_stand_in(&t.id, &t.context_id, &t.status, t.metadata.as_ref()),
            _ => return None,
        };
        Some(Self {
            id: self.id.clone(),
            recipient: self.recipient.clone(),
            reply_to: self.reply_to.clone(),
            payload,
        })
    }
}

impl OutboxMessage {
    /// Whether it is a heartbeat ([`is_heartbeat`]).
    #[must_use]
    pub fn is_heartbeat(&self) -> bool {
        match &self.payload {
            Outbound::Event {
                event: StreamResponse::StatusUpdate(e),
            } => e
                .metadata
                .as_ref()
                .and_then(|m| m.get(TASK_EXTENSION))
                .and_then(|f| f.get(BEAT))
                .is_some(),
            _ => false,
        }
    }
}

/// The Batonly metadata member of a heartbeat (#408): its number, from 1
/// for each task.
pub const BEAT: &str = "beat";

/// How long a heartbeat envelope lives, seconds (#408; envelope.md § TTL):
/// one A did not take within 5 minutes says nothing any more, and it must
/// not wait at the relay for days like the task's other events.
pub const HEARTBEAT_TTL_S: u64 = 300;

/// Whether the payload `kind` with `body` is a heartbeat: an `a2a.event`
/// whose event is a `statusUpdate` with [`BEAT`] in its Batonly metadata.
#[must_use]
pub fn is_heartbeat(kind: &str, body: &Map<String, Value>) -> bool {
    kind == "a2a.event"
        && body
            .get("event")
            .and_then(|e| e.get("statusUpdate"))
            .and_then(|s| s.get("metadata"))
            .and_then(|m| m.get(TASK_EXTENSION))
            .and_then(|f| f.get(BEAT))
            .is_some()
}

/// The longest Batonly metadata field, as JSON, a status stand-in keeps.
const MAX_KEPT_FIELD_BYTES: usize = 256;

fn status_stand_in(
    task_id: &str,
    context_id: &str,
    status: &TaskStatus,
    metadata: Option<&Map<String, Value>>,
) -> Outbound {
    let mut fields: Map<String, Value> = metadata
        .and_then(|m| m.get(TASK_EXTENSION))
        .and_then(Value::as_object)
        .map(|f| {
            f.iter()
                .filter(|(_, v)| {
                    serde_json::to_vec(v).is_ok_and(|b| b.len() <= MAX_KEPT_FIELD_BYTES)
                })
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        })
        .unwrap_or_default();
    fields.insert("refetch".into(), Value::Bool(true));
    let mut meta = Map::new();
    meta.insert(TASK_EXTENSION.into(), Value::Object(fields));
    Outbound::Event {
        event: StreamResponse::StatusUpdate(TaskStatusUpdateEvent {
            task_id: task_id.to_owned(),
            context_id: context_id.to_owned(),
            status: TaskStatus {
                state: status.state,
                message: None,
                timestamp: status.timestamp,
            },
            metadata: Some(meta),
        }),
    }
}

/// The longest JSON-RPC `id`, as JSON, that [`OutboxMessage::stand_in`]
/// echoes.
pub const MAX_ECHOED_ID_BYTES: usize = 128;

/// Handing a payload to the envelope side failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OutboxError {
    /// It may work later (a store or randomness fault, the relay side not
    /// ready): the core keeps the payload and retries it, holding back only
    /// that recipient's later payloads.
    #[error("outbox: {0}")]
    Unavailable(String),
    /// It can never work as it is (it does not fit an envelope, or the
    /// recipient's pinned key cannot be sealed to): the core drops it and
    /// sends [`OutboxMessage::stand_in`] where there is one.
    #[error("outbox: cannot be sent: {0}")]
    Unsendable(String),
    /// Nothing can ever be sent to this recipient: its pinned encryption
    /// key can't be used (`PeerRecord::enc_key_invalid`), so it needs
    /// pairing again. The core drops the payload at once, with no
    /// [`OutboxMessage::stand_in`] (that could not go either), and goes on
    /// with the recipient's later payloads, which are dropped the same way.
    #[error("outbox: cannot be sent to this device: {0}")]
    RecipientUnusable(String),
}

/// Where the core's outbound payloads go.
#[async_trait]
pub trait Outbox: Send + Sync + 'static {
    /// Take responsibility for delivering `msg` (seal, persist `seq`, push).
    /// Returning `Ok` means the core may mark it sent.
    async fn send(&self, msg: &OutboxMessage) -> Result<(), OutboxError>;
}

/// An outbox that records messages in memory, for tests.
#[derive(Debug, Default)]
pub struct MemoryOutbox {
    sent: Mutex<Vec<OutboxMessage>>,
    fail: Mutex<bool>,
    /// Recipients whose payloads fail for now.
    fail_for: Mutex<Vec<DeviceId>>,
    /// Recipients whose payloads can never be sent.
    unsendable_to: Mutex<Vec<DeviceId>>,
    /// Recipients nothing can ever be sent to (an unusable pinned key).
    unusable: Mutex<Vec<DeviceId>>,
    /// Payload bodies larger than this can never be sent.
    max_body: Mutex<Option<usize>>,
    /// The next this many payloads can never be sent, whatever their size.
    refuse_next: Mutex<u32>,
    /// Every payload refused as one that can never be sent, in order.
    refused: Mutex<Vec<OutboxMessage>>,
    /// After each refusal, this many sends fail for now.
    fail_after_refusal: Mutex<u32>,
    /// Sends still to fail for now.
    failures_left: Mutex<u32>,
    /// While set, each `send` waits ([`Self::pause_sends`]).
    paused: Mutex<bool>,
    /// Wakes the sends waiting on a pause.
    resumed: tokio::sync::Notify,
}

impl MemoryOutbox {
    /// An empty outbox.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Everything sent so far.
    #[must_use]
    pub fn sent(&self) -> Vec<OutboxMessage> {
        self.sent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Make `send` fail (or succeed again).
    pub fn set_failing(&self, fail: bool) {
        *self
            .fail
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = fail;
    }

    /// Make `send` fail for now for `recipient` only (or succeed again).
    pub fn set_failing_for(&self, recipient: &DeviceId, fail: bool) {
        let mut f = self
            .fail_for
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f.retain(|d| d != recipient);
        if fail {
            f.push(recipient.clone());
        }
    }

    /// Refuse every payload for `recipient` as one that can never be sent.
    pub fn set_unsendable_to(&self, recipient: &DeviceId) {
        self.unsendable_to
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(recipient.clone());
    }

    /// Refuse every payload for `recipient` up front, as for a device
    /// whose pinned encryption key can't be used
    /// ([`OutboxError::RecipientUnusable`]).
    pub fn set_recipient_unusable(&self, recipient: &DeviceId) {
        self.unusable
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(recipient.clone());
    }

    /// Refuse payloads whose body is over `max` bytes of JSON as ones that
    /// can never be sent (`None`: no limit).
    pub fn set_max_body(&self, max: Option<usize>) {
        *self
            .max_body
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = max;
    }

    /// Refuse the next `n` payloads as ones that can never be sent, as a
    /// payload over [`Self::set_max_body`] is.
    pub fn refuse_next(&self, n: u32) {
        *self
            .refuse_next
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = n;
    }

    /// After each refusal, make the next `n` sends fail for now.
    pub fn set_fail_after_refusal(&self, n: u32) {
        *self
            .fail_after_refusal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = n;
    }

    /// Make each `send` wait until sends are resumed (`false`), as a slow
    /// relay would: a flush then stays in it.
    pub fn pause_sends(&self, paused: bool) {
        *self
            .paused
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = paused;
        if !paused {
            self.resumed.notify_waiters();
        }
    }

    /// The payloads refused as ones that can never be sent, in order.
    #[must_use]
    pub fn refused(&self) -> Vec<OutboxMessage> {
        self.refused
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The events sent so far, in order.
    #[must_use]
    pub fn events(&self) -> Vec<StreamResponse> {
        self.sent()
            .into_iter()
            .filter_map(|m| match m.payload {
                Outbound::Event { event } => Some(event),
                _ => None,
            })
            .collect()
    }
}

#[async_trait]
impl Outbox for MemoryOutbox {
    async fn send(&self, msg: &OutboxMessage) -> Result<(), OutboxError> {
        loop {
            // Registered before the check, so a resume between them wakes it.
            let resumed = self.resumed.notified();
            if !*self
                .paused
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
            {
                break;
            }
            resumed.await;
        }
        if *self
            .fail
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            return Err(OutboxError::Unavailable("relay unreachable".into()));
        }
        {
            let mut left = self
                .failures_left
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if *left > 0 {
                *left -= 1;
                return Err(OutboxError::Unavailable("relay unreachable".into()));
            }
        }
        if self
            .fail_for
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&msg.recipient)
        {
            return Err(OutboxError::Unavailable("relay unreachable".into()));
        }
        if self
            .unusable
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&msg.recipient)
        {
            self.refused
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(msg.clone());
            return Err(OutboxError::RecipientUnusable("recipient key".into()));
        }
        let too_large = self
            .max_body
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some_and(|max| msg.body_bytes() > max)
            || {
                let mut n = self
                    .refuse_next
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let refuse = *n > 0;
                *n = n.saturating_sub(1);
                refuse
            };
        let unusable = self
            .unsendable_to
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&msg.recipient);
        if too_large || unusable {
            self.refused
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(msg.clone());
            *self
                .failures_left
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = *self
                .fail_after_refusal
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            return Err(OutboxError::Unsendable(
                if too_large {
                    "too large"
                } else {
                    "recipient key"
                }
                .into(),
            ));
        }
        self.sent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(msg.clone());
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::assert_is_empty)]
mod tests {
    use super::*;
    use batonly_core::a2a::TaskState;

    #[test]
    fn payload_types() {
        let r = Outbound::CredentialRelease {
            task_id: "t".into(),
            credential_id: "c".into(),
            reason: "completed".into(),
        };
        let (ty, body) = r.to_payload().unwrap();
        assert_eq!(ty, "credential.release");
        assert_eq!(body["reason"], "completed");
        assert!(
            Outbound::UsageRecordDue {
                task_id: "t".into(),
                r#final: true
            }
            .to_payload()
            .is_none()
        );
    }

    fn response(id: Value) -> OutboxMessage {
        OutboxMessage {
            id: "m1".into(),
            recipient: "A".repeat(43).parse().unwrap(),
            reply_to: Some("e1".into()),
            payload: Outbound::Response {
                rpc: JsonRpcResponse::ok(id, json!({"task": {"id": "t"}})),
            },
        }
    }

    #[test]
    fn a_response_has_a_small_error_as_its_stand_in() {
        let m = response(json!("req-7"));
        let s = m.stand_in().unwrap();
        assert_eq!(s.id, m.id);
        assert_eq!(s.reply_to, m.reply_to);
        assert_eq!(s.recipient, m.recipient);
        let Outbound::Response { rpc } = &s.payload else {
            panic!("a response")
        };
        assert_eq!(rpc.id, json!("req-7"));
        assert!(rpc.result.is_none());
        assert_eq!(rpc.error.as_ref().unwrap().code, codes::INTERNAL_ERROR);
        assert!(s.body_bytes() < 512);
        assert_eq!(s.kind(), "a2a.response");
    }

    #[test]
    fn a_long_request_id_is_not_echoed_in_the_stand_in() {
        let s = response(json!("A".repeat(10_000))).stand_in().unwrap();
        let Outbound::Response { rpc } = &s.payload else {
            panic!("a response")
        };
        assert_eq!(rpc.id, Value::Null);
        assert!(s.body_bytes() < 512);
        // At the limit it is still echoed.
        let at = "B".repeat(MAX_ECHOED_ID_BYTES - 2);
        let s = response(json!(at)).stand_in().unwrap();
        let Outbound::Response { rpc } = &s.payload else {
            panic!("a response")
        };
        assert_eq!(rpc.id, json!(at));
    }

    fn status(state: TaskState, ext: Value) -> OutboxMessage {
        OutboxMessage {
            payload: Outbound::Event {
                event: StreamResponse::StatusUpdate(TaskStatusUpdateEvent {
                    task_id: "t1".into(),
                    context_id: "c1".into(),
                    status: TaskStatus {
                        state,
                        message: Some(batonly_core::a2a::Message::agent_text(
                            "m",
                            "x".repeat(1000),
                        )),
                        timestamp: None,
                    },
                    metadata: Some([(TASK_EXTENSION.to_owned(), ext)].into_iter().collect()),
                }),
            },
            ..response(json!(1))
        }
    }

    fn stand_in_status(m: &OutboxMessage) -> TaskStatusUpdateEvent {
        match m.stand_in().unwrap().payload {
            Outbound::Event {
                event: StreamResponse::StatusUpdate(e),
            } => e,
            other => panic!("not a status event: {other:?}"),
        }
    }

    #[test]
    fn a_status_event_has_a_short_status_as_its_stand_in() {
        let m = status(
            TaskState::Failed,
            json!({"reason": "runtime_error", "attempt": 1, "detail": "y".repeat(5000)}),
        );
        let e = stand_in_status(&m);
        assert_eq!(e.task_id, "t1");
        assert_eq!(e.context_id, "c1");
        assert_eq!(e.status.state, TaskState::Failed);
        assert!(e.status.message.is_none());
        let ext = &e.metadata.unwrap()[TASK_EXTENSION];
        assert_eq!(ext["refetch"], true);
        assert_eq!(ext["reason"], "runtime_error");
        assert_eq!(ext["attempt"], 1);
        // A long field is left out.
        assert!(ext.get("detail").is_none());
        assert!(m.stand_in().unwrap().body_bytes() < 1024);
    }

    #[test]
    fn a_full_task_event_has_a_short_status_as_its_stand_in() {
        let task = batonly_core::a2a::Task {
            id: "t2".into(),
            context_id: "c2".into(),
            status: TaskStatus {
                state: TaskState::Completed,
                message: None,
                timestamp: None,
            },
            artifacts: Vec::new(),
            history: Vec::new(),
            metadata: None,
        };
        let m = OutboxMessage {
            payload: Outbound::Event {
                event: StreamResponse::Task(task),
            },
            ..response(json!(1))
        };
        let e = stand_in_status(&m);
        assert_eq!(e.task_id, "t2");
        assert_eq!(e.status.state, TaskState::Completed);
        assert_eq!(e.metadata.unwrap()[TASK_EXTENSION]["refetch"], true);
    }

    #[test]
    fn other_payloads_have_no_stand_in() {
        let m = OutboxMessage {
            payload: Outbound::CredentialRelease {
                task_id: "t".into(),
                credential_id: "c".into(),
                reason: "completed".into(),
            },
            ..response(json!(1))
        };
        assert!(m.stand_in().is_none());
    }
}
