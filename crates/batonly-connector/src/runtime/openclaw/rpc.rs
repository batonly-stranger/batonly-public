//! OpenClaw's A2A v1.0 JSON-RPC on `/a2a/v1`: request bodies, and the
//! mapping from what the gateway answers to adapter results (spike #1).
//!
//! What the gateway answers, by case:
//! - success: HTTP 200, `{"result": …}`; `SendMessage` gives
//!   `{"task": {…}}`, `GetTask` the task itself;
//! - an unknown or other peer's task: HTTP 200, `-32001 Task not found`;
//! - the per-peer rate limit (30 req/min, polls included): HTTP 200,
//!   `-32000 Peer is rate limited`;
//! - a finished task whose reply is over 1 MiB: HTTP 200 on every `GetTask`,
//!   `-32000 A2A response exceeds the 1 MiB limit`;
//! - an over-cap request: HTTP 413 with a plain JSON body that is not a
//!   JSON-RPC envelope, or the connection closed while sending;
//! - a missing or wrong token: HTTP 401, plain JSON body;
//! - unsupported methods: `-32004` (cancel, streaming), `-32003` (push).

use batonly_core::a2a::{Artifact, Message, TaskState};
use serde::Deserialize;
use serde_json::{Value, json};

use super::http::{HttpFailure, HttpReply};
use crate::ids::new_id;
use crate::runtime::hermes::wire::misplaced_question;
use crate::runtime::hermes::wire::text::INPUT_REQUIRED_MARKER;
use crate::runtime::{AdapterError, RuntimeFailure, RuntimeState, RuntimeUpdate};

/// OpenClaw's JSON-RPC code for "task not found".
pub(crate) const TASK_NOT_FOUND: i64 = -32001;
/// OpenClaw's generic server error, used for the rate limit and the reply
/// limit (told apart by message).
pub(crate) const SERVER_ERROR: i64 = -32000;

/// `SendMessage` with `returnImmediately`.
pub(crate) fn send_message(rpc_id: &str, message: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": rpc_id,
        "method": "SendMessage",
        "params": {
            "message": message,
            "configuration": { "returnImmediately": true },
        },
    })
}

/// `GetTask`.
pub(crate) fn get_task(rpc_id: &str, task_id: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": rpc_id,
        "method": "GetTask",
        "params": { "id": task_id },
    })
}

/// The task as OpenClaw returns it. Unknown fields are ignored.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WireTask {
    pub id: String,
    #[serde(default)]
    pub context_id: Option<String>,
    pub status: WireStatus,
    #[serde(default)]
    pub artifacts: Vec<Artifact>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct WireStatus {
    pub state: String,
    #[serde(default)]
    pub message: Option<Message>,
}

impl WireTask {
    /// The adapter's view of this task, a question marked as Hermes marks
    /// one read as a question ([`marked_question`], C22).
    pub(crate) fn update(&self) -> Result<RuntimeUpdate, AdapterError> {
        Ok(marked_question(RuntimeUpdate {
            state: map_state(&self.status.state)?,
            message: self.status.message.clone(),
            artifacts: self.artifacts.clone(),
        }))
    }
}

/// Whether partial reply text may still turn into a marked question
/// ([`marked_question`]): it already is one, or, past leading blanks and
/// emphasis, it is the marker or the start of it so far (`[INPUT_REQ`), in
/// any case.
fn may_become_question(text: &str) -> bool {
    if misplaced_question(text).is_some() {
        return true;
    }
    let head = text
        .trim_start_matches(|c: char| c.is_whitespace() || matches!(c, '*' | '_' | '>' | '#'))
        .to_ascii_lowercase();
    let marker = INPUT_REQUIRED_MARKER.to_ascii_lowercase();
    !head.is_empty() && (marker.starts_with(&head) || head.starts_with(&marker))
}

/// A reply of the shared agent (or a copy) that asks the requester a
/// question, as `INPUT_REQUIRED` with the question as its status message
/// (C22, card.md § A question from the agent).
///
/// OpenClaw has no question state of its own: it ends every turn
/// `COMPLETED` with the reply. Batonly's instructions for the shared agent
/// and its copies (`disclosure::QUESTION_MARKER_RULE`, in the block at the
/// top of each `AGENTS.md`) tell it to start a question with Hermes's
/// marker, and this reads the marker with the check the Hermes adapter
/// already has for it, unchanged ([`misplaced_question`]). Nothing else is
/// read as a question: not Hermes's short-question backstop
/// (`wire::bare_question`), and never a reply only because it ends with a
/// question mark (N23). A reply without the marker stays `COMPLETED`.
///
/// The text read is the artifacts' text, or the status message's when
/// there is none, as for Hermes (`wire::TaskView::reply_text`). The
/// question replaces the artifacts, as Hermes's own `INPUT_REQUIRED` has
/// none. Before the final state, artifacts that are, or may still become,
/// a marked question ([`may_become_question`]) are held back, so they never
/// reach the core as a partial result.
pub(crate) fn marked_question(update: RuntimeUpdate) -> RuntimeUpdate {
    let arts: String = update
        .artifacts
        .iter()
        .flat_map(|a| a.parts.iter().filter_map(|p| p.text.as_deref()))
        .collect();
    match update.state {
        RuntimeState::Completed => {
            let reply = if arts.is_empty() {
                update.message.as_ref().map_or_else(String::new, |m| {
                    m.parts.iter().filter_map(|p| p.text.as_deref()).collect()
                })
            } else {
                arts
            };
            match misplaced_question(&reply) {
                Some(q) => RuntimeUpdate {
                    state: RuntimeState::InputRequired,
                    message: Some(Message::agent_text(new_id(), q)),
                    artifacts: Vec::new(),
                },
                None => update,
            }
        }
        s if !s.is_final() && !arts.is_empty() && may_become_question(&arts) => RuntimeUpdate {
            artifacts: Vec::new(),
            ..update
        },
        _ => update,
    }
}

/// An A2A state name to the adapter's state.
pub(crate) fn map_state(s: &str) -> Result<RuntimeState, AdapterError> {
    let state: TaskState = serde_json::from_value(Value::String(s.to_owned()))
        .map_err(|_| AdapterError::Protocol(format!("unknown task state {s:?}")))?;
    Ok(match state {
        TaskState::Submitted => RuntimeState::Submitted,
        TaskState::Working => RuntimeState::Working,
        TaskState::InputRequired => RuntimeState::InputRequired,
        TaskState::AuthRequired => RuntimeState::AuthRequired,
        TaskState::Completed => RuntimeState::Completed,
        TaskState::Failed => RuntimeState::Failed(RuntimeFailure::Error),
        TaskState::Canceled => RuntimeState::Canceled,
        TaskState::Rejected => RuntimeState::Rejected,
    })
}

/// A JSON-RPC error from the gateway, classified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RpcError {
    NotFound,
    RateLimited,
    ResponseTooLarge,
    Other { code: i64, message: String },
}

impl RpcError {
    fn classify(code: i64, message: &str) -> Self {
        let m = message.to_ascii_lowercase();
        match code {
            TASK_NOT_FOUND => Self::NotFound,
            SERVER_ERROR if m.contains("rate limit") => Self::RateLimited,
            SERVER_ERROR if m.contains("exceeds") && m.contains("limit") => Self::ResponseTooLarge,
            _ => Self::Other {
                code,
                message: message.chars().take(200).collect(),
            },
        }
    }

    pub(crate) fn into_adapter(self) -> AdapterError {
        match self {
            Self::NotFound => AdapterError::NotFound,
            Self::RateLimited => AdapterError::RateLimited,
            Self::ResponseTooLarge => AdapterError::ResponseTooLarge,
            Self::Other { code: -32004, .. } => AdapterError::Unsupported("OpenClaw -32004"),
            Self::Other { code: -32003, .. } => AdapterError::Unsupported("OpenClaw -32003"),
            Self::Other { code: -32601, .. } => AdapterError::Unsupported("OpenClaw -32601"),
            Self::Other { code, message } => {
                AdapterError::Protocol(format!("OpenClaw error {code}: {message}"))
            }
        }
    }
}

/// What one call produced: a `result` value, or a classified error.
#[derive(Debug)]
pub(crate) enum Outcome {
    Result(Value),
    Rpc(RpcError),
}

/// A body this close to OpenClaw's 1 MiB request cap that the server cut
/// off while it was being sent is taken as over the cap (OpenClaw answers
/// 413 and closes, spike #1); a smaller one as a broken connection.
pub(crate) fn near_cap(body_len: usize) -> bool {
    body_len >= super::OPENCLAW_BODY_CAP - 64 * 1024
}

/// Whether an exchange shows OpenClaw clearly refused the request, so it
/// did not start a turn: an HTTP 4xx, a JSON-RPC error answer, or a near-cap
/// body cut off while sending. Timeouts, broken connections and 5xx are
/// ambiguous (the turn may have started).
pub(crate) fn clear_refusal(reply: &Result<HttpReply, HttpFailure>, body_len: usize) -> bool {
    match reply {
        Ok(r) if r.status.is_client_error() => true,
        Ok(r) if r.status.is_success() => {
            serde_json::from_slice::<Value>(&r.body).is_ok_and(|v| v.get("error").is_some())
        }
        Err(HttpFailure::ClosedWhileSending) => near_cap(body_len),
        Ok(_) | Err(_) => false,
    }
}

/// Whether an exchange got no answer from OpenClaw, so a read-only call
/// (`GetTask`, the Agent Card) may be tried again ([`super::retry`], #528):
/// no reply in time, the connection refused (the gateway restarting or
/// reloading), broken or closed before a reply (a body cut off while
/// sending, unless it was near the request cap), or a 502 to 504 from in
/// front of it. Any reply from OpenClaw itself, error or not, is an answer.
pub(crate) fn no_answer(reply: &Result<HttpReply, HttpFailure>, body_len: usize) -> bool {
    match reply {
        Ok(r) => matches!(r.status.as_u16(), 502..=504),
        Err(HttpFailure::Timeout | HttpFailure::ConnectFailed(_) | HttpFailure::Unreachable(_)) => {
            true
        }
        Err(HttpFailure::ClosedWhileSending) => !near_cap(body_len),
        Err(HttpFailure::TooLarge) => false,
    }
}

/// Whether the request certainly never reached OpenClaw (no connection).
pub(crate) fn not_sent(reply: &Result<HttpReply, HttpFailure>) -> bool {
    matches!(reply, Err(HttpFailure::ConnectFailed(_)))
}

/// Map one exchange to an [`Outcome`], or to an adapter error when there is
/// no JSON-RPC answer at all. `body_len` is the request's size.
pub(crate) fn outcome(
    reply: Result<HttpReply, HttpFailure>,
    body_len: usize,
) -> Result<Outcome, AdapterError> {
    let reply = match reply {
        Ok(r) => r,
        Err(HttpFailure::ClosedWhileSending) if near_cap(body_len) => {
            return Err(AdapterError::RequestTooLarge);
        }
        Err(HttpFailure::ClosedWhileSending) => {
            return Err(AdapterError::Unavailable(
                "OpenClaw closed the connection".into(),
            ));
        }
        Err(HttpFailure::TooLarge) => return Err(AdapterError::ResponseTooLarge),
        Err(HttpFailure::Timeout) => {
            return Err(AdapterError::Unavailable(
                "OpenClaw did not answer in time".into(),
            ));
        }
        Err(HttpFailure::ConnectFailed(e) | HttpFailure::Unreachable(e)) => {
            return Err(AdapterError::Unavailable(format!(
                "OpenClaw unreachable: {e}"
            )));
        }
    };
    match reply.status.as_u16() {
        200 => {}
        // Plain JSON, not a JSON-RPC envelope.
        413 => return Err(AdapterError::RequestTooLarge),
        // A token not (yet) loaded, or the A2A channel not running (it
        // starts only once a peer exists, and restarts on a peer change):
        // transient.
        401 | 403 => {
            return Err(AdapterError::Unavailable(
                "OpenClaw refused the peer token (A2A channel reloading?)".into(),
            ));
        }
        404 => {
            return Err(AdapterError::Unavailable(
                "OpenClaw's A2A channel is not running".into(),
            ));
        }
        429 => return Err(AdapterError::RateLimited),
        502..=504 => {
            return Err(AdapterError::Unavailable(format!(
                "OpenClaw answered HTTP {}",
                reply.status
            )));
        }
        s => {
            return Err(AdapterError::Protocol(format!(
                "OpenClaw answered HTTP {s}"
            )));
        }
    }
    let v: Value = serde_json::from_slice(&reply.body)
        .map_err(|_| AdapterError::Protocol("OpenClaw reply is not JSON".into()))?;
    if let Some(e) = v.get("error") {
        let code = e.get("code").and_then(Value::as_i64).unwrap_or(0);
        let message = e.get("message").and_then(Value::as_str).unwrap_or("");
        return Ok(Outcome::Rpc(RpcError::classify(code, message)));
    }
    match v.get("result") {
        Some(r) => Ok(Outcome::Result(r.clone())),
        None => Err(AdapterError::Protocol(
            "OpenClaw reply has neither result nor error".into(),
        )),
    }
}

/// The task in a `SendMessage` result (`{"task": …}`). A bare message
/// answer has no task to follow, which `returnImmediately` should rule out.
pub(crate) fn task_of_send(result: &Value) -> Result<WireTask, AdapterError> {
    let t = result.get("task").ok_or_else(|| {
        AdapterError::Protocol("SendMessage returned no task (a message reply?)".into())
    })?;
    serde_json::from_value(t.clone())
        .map_err(|e| AdapterError::Protocol(format!("SendMessage task: {e}")))
}

/// The task in a `GetTask` result (the task itself; `{"task": …}` too, in
/// case a later version wraps it).
pub(crate) fn task_of_get(result: &Value) -> Result<WireTask, AdapterError> {
    let t = result.get("task").unwrap_or(result);
    serde_json::from_value(t.clone()).map_err(|e| AdapterError::Protocol(format!("GetTask: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http::StatusCode;

    #[allow(clippy::unnecessary_wraps)] // the shape `outcome` takes
    fn reply(status: u16, body: &str) -> Result<HttpReply, HttpFailure> {
        Ok(HttpReply {
            status: StatusCode::from_u16(status).unwrap(),
            body: Bytes::from(body.to_owned()),
        })
    }

    fn outcome_t(r: Result<HttpReply, HttpFailure>) -> Result<Outcome, AdapterError> {
        outcome(r, 100)
    }

    #[test]
    fn classifies_spike_errors() {
        let rl = r#"{"jsonrpc":"2.0","id":"1","error":{"code":-32000,"message":"Peer is rate limited"}}"#;
        assert!(matches!(
            outcome_t(reply(200, rl)),
            Ok(Outcome::Rpc(RpcError::RateLimited))
        ));
        let big = r#"{"error":{"code":-32000,"message":"A2A response exceeds the 1 MiB limit"}}"#;
        assert!(matches!(
            outcome_t(reply(200, big)),
            Ok(Outcome::Rpc(RpcError::ResponseTooLarge))
        ));
        let nf = r#"{"error":{"code":-32001,"message":"Task not found"}}"#;
        assert!(matches!(
            outcome_t(reply(200, nf)),
            Ok(Outcome::Rpc(RpcError::NotFound))
        ));
        let other = r#"{"error":{"code":-32000,"message":"boom"}}"#;
        assert!(matches!(
            outcome_t(reply(200, other)),
            Ok(Outcome::Rpc(RpcError::Other { code: -32000, .. }))
        ));
        assert_eq!(
            outcome_t(reply(
                413,
                r#"{"error":"Request body exceeds the 1 MiB limit"}"#
            ))
            .unwrap_err(),
            AdapterError::RequestTooLarge
        );
        // Cut off while sending: over the cap only when the body was near it.
        assert_eq!(
            outcome(Err(HttpFailure::ClosedWhileSending), 1024 * 1024).unwrap_err(),
            AdapterError::RequestTooLarge
        );
        assert!(matches!(
            outcome_t(Err(HttpFailure::ClosedWhileSending)).unwrap_err(),
            AdapterError::Unavailable(_)
        ));
        assert!(matches!(
            outcome_t(reply(404, "Not Found")).unwrap_err(),
            AdapterError::Unavailable(_)
        ));
        assert!(matches!(
            outcome_t(reply(401, r#"{"error":"Unauthorized"}"#)).unwrap_err(),
            AdapterError::Unavailable(_)
        ));
        assert!(matches!(
            outcome_t(Err(HttpFailure::Unreachable("refused".into()))).unwrap_err(),
            AdapterError::Unavailable(_)
        ));
        assert_eq!(
            outcome_t(Err(HttpFailure::TooLarge)).unwrap_err(),
            AdapterError::ResponseTooLarge
        );
    }

    #[test]
    fn clear_refusals_versus_ambiguous_failures() {
        assert!(clear_refusal(&reply(413, "{}"), 10));
        assert!(clear_refusal(&reply(401, "{}"), 10));
        assert!(clear_refusal(
            &reply(
                200,
                r#"{"error":{"code":-32000,"message":"Peer is rate limited"}}"#
            ),
            10
        ));
        assert!(!clear_refusal(&reply(200, r#"{"result":{}}"#), 10));
        assert!(!clear_refusal(&reply(502, ""), 10));
        assert!(!clear_refusal(&Err(HttpFailure::Timeout), 10));
        assert!(not_sent(&Err(HttpFailure::ConnectFailed("refused".into()))));
        assert!(!not_sent(&Err(HttpFailure::Unreachable("reset".into()))));
        assert!(!not_sent(&Err(HttpFailure::Timeout)));
        assert!(!clear_refusal(&Err(HttpFailure::ClosedWhileSending), 10));
        // #528: what a read may retry.
        for f in [
            HttpFailure::Timeout,
            HttpFailure::ConnectFailed("refused".into()),
            HttpFailure::Unreachable("reset".into()),
            HttpFailure::ClosedWhileSending,
        ] {
            assert!(no_answer(&Err(f.clone()), 10), "{f:?}");
        }
        assert!(no_answer(&reply(502, ""), 10));
        assert!(no_answer(&reply(504, ""), 10));
        assert!(!no_answer(
            &Err(HttpFailure::ClosedWhileSending),
            1024 * 1024
        ));
        assert!(!no_answer(&Err(HttpFailure::TooLarge), 10));
        for s in [200, 401, 404, 413, 429, 500] {
            assert!(!no_answer(&reply(s, "{}"), 10), "{s}");
        }
        assert!(clear_refusal(
            &Err(HttpFailure::ClosedWhileSending),
            1024 * 1024
        ));
    }

    /// C22: only a reply carrying Hermes's marker where Hermes's own check
    /// reads it is a question; a reply that merely ends with a question
    /// mark, or a short question alone, stays a finished reply (N23).
    #[test]
    fn a_marked_reply_is_a_question_and_nothing_else_is() {
        let done = |text: &str| {
            task_of_get(
                &serde_json::json!({"id":"t","status":{"state":"TASK_STATE_COMPLETED"},
                "artifacts":[{"artifactId":"a","parts":[{"text":text}]}]}),
            )
            .unwrap()
            .update()
            .unwrap()
        };
        for (reply, question) in [
            ("[INPUT_REQUIRED] Which year?", "Which year?"),
            ("[input_required] Which year?", "Which year?"),
            ("**[INPUT_REQUIRED]** Which year?", "Which year?"),
            (
                "Happy to help.\n\n[INPUT_REQUIRED] Which year?",
                "Happy to help.\n\nWhich year?",
            ),
            ("Which year? [INPUT_REQUIRED]", "Which year?"),
        ] {
            let u = done(reply);
            assert_eq!(u.state, RuntimeState::InputRequired, "{reply}");
            assert_eq!(u.artifacts, Vec::new(), "{reply}");
            let m = u.message.unwrap();
            assert_eq!(m.parts[0].text.as_deref(), Some(question), "{reply}");
        }
        for reply in [
            "Which year do you mean?",
            "What is the capital of France?",
            "Here is the plan. Anything else?",
            "The marker is **[INPUT_REQUIRED]** in Hermes.",
            "Use `[INPUT_REQUIRED]` to ask.",
            "[INPUT_REQUIRED]",
        ] {
            let u = done(reply);
            assert_eq!(u.state, RuntimeState::Completed, "{reply}");
            assert_eq!(u.artifacts[0].parts[0].text.as_deref(), Some(reply));
        }
        // No artifacts: the status message is the reply.
        let u = task_of_get(&serde_json::json!({"id":"t","status":{"state":"TASK_STATE_COMPLETED",
            "message":{"messageId":"m","role":"ROLE_AGENT","parts":[{"text":"[INPUT_REQUIRED] For whom?"}]}}}))
        .unwrap()
        .update()
        .unwrap();
        assert_eq!(u.state, RuntimeState::InputRequired);
        assert_eq!(
            u.message.unwrap().parts[0].text.as_deref(),
            Some("For whom?")
        );
        // Before the end, a marked question is not passed on as a partial
        // result; other text is.
        let working = |text: &str| {
            task_of_get(
                &serde_json::json!({"id":"t","status":{"state":"TASK_STATE_WORKING"},
                "artifacts":[{"artifactId":"a","parts":[{"text":text}]}]}),
            )
            .unwrap()
            .update()
            .unwrap()
        };
        for partial in [
            "[INPUT_REQUIRED] Which",
            "[INPUT_REQ",
            "**[input_required]",
            "[",
        ] {
            let u = working(partial);
            assert_eq!(u.state, RuntimeState::Working);
            assert_eq!(u.artifacts, Vec::new(), "{partial}");
        }
        for partial in ["Part one", "[1] Part one", "Here: [INPUT_REQUIRED] is"] {
            assert_eq!(working(partial).artifacts.len(), 1, "{partial}");
        }
        // A failure keeps its text, marker or not.
        let u = task_of_get(&serde_json::json!({"id":"t","status":{"state":"TASK_STATE_FAILED",
            "message":{"messageId":"m","role":"ROLE_AGENT","parts":[{"text":"[INPUT_REQUIRED] x"}]}}}))
        .unwrap()
        .update()
        .unwrap();
        assert_eq!(u.state, RuntimeState::Failed(RuntimeFailure::Error));
    }

    #[test]
    fn parses_spike_tasks() {
        let send = serde_json::json!({"task":{"id":"1e86","contextId":"ctx-1",
            "status":{"state":"TASK_STATE_WORKING","timestamp":"2026-11-11T10:00:00Z"},
            "artifacts":[],"history":[]}});
        let t = task_of_send(&send).unwrap();
        assert_eq!(t.id, "1e86");
        assert_eq!(t.update().unwrap().state, RuntimeState::Working);
        let get = serde_json::json!({"id":"1e86","status":{"state":"TASK_STATE_COMPLETED"},
            "artifacts":[{"artifactId":"a1","parts":[{"text":"fake-llm ok"}]}],"history":[]});
        let u = task_of_get(&get).unwrap().update().unwrap();
        assert_eq!(u.state, RuntimeState::Completed);
        assert_eq!(u.artifacts[0].parts[0].text.as_deref(), Some("fake-llm ok"));
        assert!(map_state("TASK_STATE_BOGUS").is_err());
        assert_eq!(
            map_state("TASK_STATE_REJECTED").unwrap(),
            RuntimeState::Rejected
        );
        assert!(task_of_send(&serde_json::json!({"message":{}})).is_err());
    }
}
