//! Reading one turn out of an OpenClaw session transcript (`chat.history`).
//!
//! OpenClaw forgets every A2A task on a restart, and also when the A2A
//! channel restarts after a peer change, but the session transcript stays.
//! After a restart, its session recovery re-runs an interrupted turn in the
//! same session (spike #1, finding 7): the transcript then holds our user
//! message (with `__openclaw.transport.messageId` = our A2A `messageId`), a
//! `[System] Your previous turn was interrupted …` user message without a
//! transport, and, once the resumed run ends, the assistant's reply. The
//! session info says whether a run is active.

use serde_json::Value;

use crate::lockdown::js_truthy;

/// Where our turn stands in the transcript.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Turn {
    /// The transcript has no user message with our `messageId`. `complete`
    /// is false when older history was cut off (or OpenClaw did not say), so
    /// the message may just not be in view; `idle` is true only when the
    /// session info says no run is active.
    Absent {
        /// The whole history was in view.
        complete: bool,
        /// No run is active in the session.
        idle: bool,
    },
    /// A run is active in the session and our turn has no later turn after
    /// it: OpenClaw is (re-)running it.
    Running,
    /// The turn ended with this reply text.
    Replied(String),
    /// The turn ended without a reply (failed or aborted), or recovery has
    /// not started it yet.
    Ended,
    /// The session info lacks the fields that say whether a run is active.
    Unclear,
    /// A graceful gateway restart cut the turn off before it replied, and
    /// OpenClaw (2026.11.5 and later) then prompted the agent to resume
    /// ([`is_restart_resume`]; from 2026.11.10 the prompt is hidden and the
    /// marks stand in for it: [`is_restart_abort`],
    /// [`is_internal_continuation`]). What follows answers that prompt, not
    /// necessarily A's message, so it is never A's reply. `running`: a run
    /// is active in the session (the resumed one).
    Restarted {
        /// A run is active in the session.
        running: bool,
    },
}

/// The prompt OpenClaw 2026.11.5 enqueues in a session it resumes after a
/// graceful restart (`session-restart-resume`: "The Gateway restarted while
/// you were working. Resume your work…", `enqueueSessionEventForHost`
/// with `source: "restart"`): a user message with
/// `provenance.sourceTool: "restart"`. It carries a synthetic transport
/// `messageId` (`channel-user:v1:…`), so it is no peer's message either.
pub(crate) fn is_restart_resume(m: &Value) -> bool {
    m.get("role").and_then(Value::as_str) == Some("user")
        && m.pointer("/provenance/sourceTool").and_then(Value::as_str) == Some("restart")
}

/// The error code OpenClaw 2026.11.10 writes on the assistant message of a
/// run it aborted for a graceful gateway restart (`errorCode`).
const RESTART_ABORT_CODE: &str = "OPENCLAW_RESTART_ABORT";

/// The error message of that abort (`AGENT_RUN_RESTART_ABORT_ERROR`). The
/// run-recording code also treats an abort that carries only this message
/// (no `errorCode`, empty text) as the restart abort.
const RESTART_ABORT_MESSAGE: &str = "agent run aborted for restart";

/// Whether `m` is the assistant message of a run OpenClaw aborted for a
/// graceful restart. 2026.11.10 records it with stop reason `aborted` or
/// `error` (the code decides, not the stop reason), and a message with
/// only the restart's error message counts too. `chat.history` removes
/// `errorCode` and `errorMessage` from error messages; when both are gone
/// nothing here shows the restart, and the adapter relies on the marks
/// that follow (below) and on the A2A task's own failure text
/// ([`says_restart_abort`]).
fn is_restart_abort(m: &Value) -> bool {
    m.get("role").and_then(Value::as_str) == Some("assistant")
        && (m.get("errorCode").and_then(Value::as_str) == Some(RESTART_ABORT_CODE)
            || (matches!(
                m.get("stopReason").and_then(Value::as_str),
                Some("aborted" | "error")
            ) && m.get("errorMessage").and_then(Value::as_str) == Some(RESTART_ABORT_MESSAGE)))
}

/// Whether failure text of an A2A task names the restart abort (2026.11.10:
/// "agent run aborted for restart"). That is evidence from the A2A side,
/// independent of what `chat.history` projects.
pub(crate) fn says_restart_abort(text: &str) -> bool {
    text.contains(RESTART_ABORT_MESSAGE) || text.contains(RESTART_ABORT_CODE)
}

/// The sources of the internal user messages `chat.history` hides from
/// 2026.11.10 (`shouldHideProjectedHistoryMessage`): a prompt of the
/// gateway's own, never a peer's message, whose answer is no reply to A.
///
/// Dependency: ending a turn at these prompts (and reading any continuation
/// mark as a restart) would drop a real answer if a tool that produces one
/// (`tool_handoff`, `exec`, `subagents`, `sessions_spawn`, ...) ever became
/// allowed on the shared agent (the answer after a `tool_handoff` result is
/// the continuation of A's own task), or if Mode 3 slot replies, whose
/// agents do have `exec`, were read through [`turn_of`] (they are not:
/// `slot_turns.rs`). Today every producing tool is denied by name on the
/// shared agent. Change either and revisit these enders.
const HIDDEN_PROMPT_TOOLS: &[&str] = &[
    "restart",
    "exec",
    "cron_failure_repair",
    "tool_handoff",
    "subagent_settle",
];

/// Whether `m` is an internal prompt of the kinds [`HIDDEN_PROMPT_TOOLS`]
/// (`provenance.kind` `internal_system` or `inter_session`), when
/// `chat.history` still shows one. `restart` is [`is_restart_resume`]'s.
fn is_hidden_prompt(m: &Value) -> bool {
    m.get("role").and_then(Value::as_str) == Some("user")
        && m.pointer("/provenance/kind")
            .and_then(Value::as_str)
            .is_some_and(|k| matches!(k, "internal_system" | "inter_session"))
        && m.pointer("/provenance/sourceTool")
            .and_then(Value::as_str)
            .is_some_and(|t| HIDDEN_PROMPT_TOOLS.contains(&t))
}

/// Whether `m` is a message that answers an internal prompt, not a peer's
/// message. From 2026.11.10 `chat.history` hides internal user messages
/// (the restart resume prompt among them, `provenance.sourceTool:
/// "restart"`) and marks the next message that can carry it (any role but
/// system and custom; a visible user message that starts a display turn
/// consumes the pending mark unmarked) with `__openclaw.turnBoundary` and,
/// for a restart, `__openclaw.continuation` (`{source: "restart"}`). Any
/// non-peer message with a mark counts, whatever its role: it is never
/// A's reply.
fn is_internal_continuation(m: &Value) -> bool {
    !is_peer_turn(m)
        && (m
            .pointer("/__openclaw/continuation")
            .is_some_and(|c| !c.is_null())
            || m.pointer("/__openclaw/turnBoundary")
                .and_then(Value::as_bool)
                == Some(true))
}

/// The IDs of the runs active in the session (`sessionInfo.activeRunIds`,
/// OpenClaw 2026.11.3 `chat.history`), if OpenClaw lists them.
pub(crate) fn active_run_ids(history: &Value) -> Option<Vec<String>> {
    history
        .pointer("/sessionInfo/activeRunIds")
        .and_then(Value::as_array)
        .map(|ids| {
            ids.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
}

/// Whether a run is active in the session of a `chat.history` result:
/// `hasActiveRun`, a `running` status or a listed active run says yes;
/// `hasActiveRun: false` (with no run listed) or another status says no;
/// `None` when OpenClaw says neither (callers fail closed).
pub(crate) fn session_active(history: &Value) -> Option<bool> {
    let info = history.get("sessionInfo")?;
    let listed = active_run_ids(history).is_some_and(|ids| !ids.is_empty());
    match (
        info.get("hasActiveRun").and_then(Value::as_bool),
        info.get("status").and_then(Value::as_str),
    ) {
        (Some(true), _) | (_, Some("running")) => Some(true),
        _ if listed => Some(true),
        (Some(false), _) | (None, Some(_)) => Some(false),
        (None, None) => None,
    }
}

/// One of the adapter's A2A messages as a transcript shows it: its
/// `messageId` (`__openclaw.transport.messageId`), and the idempotency key
/// OpenClaw derives from it ([`channel_idempotency_key`]), which is all
/// that is left when `chat.history` replaces an oversized message with a
/// placeholder.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Ours<'a> {
    pub message_id: &'a str,
    pub idempotency_key: Option<&'a str>,
}

/// The prefix of the idempotency key OpenClaw gives a channel user turn.
const SOURCE_TURN_PREFIX: &str = "channel-user:v1:";

/// The idempotency key OpenClaw 2026.11.3 records on the user message of an
/// A2A turn (`buildChannelSourceTurnId`): `channel-user:v1:` and the
/// SHA-256 of `JSON.stringify(["a2a", "default", "a2a:<peer>",
/// <messageId>])`. Peer names and the adapter's message IDs are plain
/// ASCII, so serde's JSON is the same bytes.
pub(crate) fn channel_idempotency_key(peer: &str, message_id: &str) -> String {
    use sha2::{Digest, Sha256};
    let json = serde_json::to_string(&serde_json::json!([
        "a2a",
        "default",
        format!("a2a:{peer}"),
        message_id.trim()
    ]))
    .unwrap_or_default();
    let d = Sha256::digest(json.as_bytes());
    format!("{SOURCE_TURN_PREFIX}{}", super::hex(&d))
}

fn transport_id(m: &Value) -> Option<&str> {
    m.pointer("/__openclaw/transport/messageId")
        .and_then(Value::as_str)
}

fn idempotency_key(m: &Value) -> Option<&str> {
    m.pointer("/__openclaw/idempotencyKey")
        .or_else(|| m.get("idempotencyKey"))
        .and_then(Value::as_str)
}

/// Whether `m` is a user message of a channel turn: it names its
/// transport, or it is an oversized one's placeholder that kept the turn's
/// idempotency key.
fn is_peer_turn(m: &Value) -> bool {
    m.get("role").and_then(Value::as_str) == Some("user")
        && !is_restart_resume(m)
        && !is_hidden_prompt(m)
        && (transport_id(m).is_some()
            || idempotency_key(m).is_some_and(|k| k.starts_with(SOURCE_TURN_PREFIX)))
}

/// Whether `m` is the user message of `ours`.
fn is_ours(m: &Value, ours: Ours<'_>) -> bool {
    is_peer_turn(m)
        && (transport_id(m) == Some(ours.message_id)
            || ours
                .idempotency_key
                .is_some_and(|k| idempotency_key(m) == Some(k)))
}

/// When OpenClaw recorded `m` (ms): `timestamp`, else
/// `__openclaw.recordTimestampMs`.
fn recorded_at(m: &Value) -> Option<i64> {
    m.get("timestamp").and_then(Value::as_i64).or_else(|| {
        m.pointer("/__openclaw/recordTimestampMs")
            .and_then(Value::as_i64)
    })
}

/// Whether a `chat.history` result shows `ours` in this session, recorded
/// at or after `not_before` (ms): in the transcript (an oversized one's
/// placeholder included), or among the session's pending inputs (a message
/// queued behind, or steered into, a running turn).
pub(crate) fn holds(history: &Value, ours: Ours<'_>, not_before: i64) -> bool {
    let empty = Vec::new();
    let in_transcript = history
        .get("messages")
        .and_then(Value::as_array)
        .unwrap_or(&empty)
        .iter()
        .any(|m| is_ours(m, ours) && recorded_at(m).is_some_and(|t| t >= not_before));
    let pending = history
        .pointer("/pendingInputs/items")
        .and_then(Value::as_array)
        .unwrap_or(&empty)
        .iter()
        .any(|i| {
            // Only an input still waiting to run: a cancelled or dropped
            // one never ran here.
            i.get("state")
                .and_then(Value::as_str)
                .is_none_or(|s| s == "queued")
                && i.get("message").is_some_and(|m| is_ours(m, ours))
                && i.get("acceptedAt")
                    .and_then(Value::as_i64)
                    .or_else(|| i.get("message").and_then(recorded_at))
                    .is_some_and(|t| t >= not_before)
        });
    in_transcript || pending
}

/// Find the turn of A2A message `message_id` in a `chat.history` result.
#[cfg(test)]
pub(crate) fn turn(history: &Value, message_id: &str) -> Turn {
    turn_of(
        history,
        Ours {
            message_id,
            idempotency_key: None,
        },
    )
}

/// [`turn`], also finding an oversized message by its idempotency key.
pub(crate) fn turn_of(history: &Value, ours: Ours<'_>) -> Turn {
    let empty = Vec::new();
    let messages = history
        .get("messages")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    let info = history.get("sessionInfo");
    // Whether a run is active; `None` when OpenClaw did not say.
    let active = match (
        info.and_then(|i| i.get("hasActiveRun"))
            .and_then(Value::as_bool),
        info.and_then(|i| i.get("status")).and_then(Value::as_str),
    ) {
        (Some(true), _) | (_, Some("running")) => Some(true),
        (Some(false), _) | (None, Some(_)) => Some(false),
        (None, None) => None,
    };
    let Some(start) = messages.iter().rposition(|m| is_ours(m, ours)) else {
        // A missing `hasMore` is not "complete".
        let complete = history.get("hasMore").and_then(Value::as_bool) == Some(false);
        return Turn::Absent {
            complete,
            idle: active == Some(false),
        };
    };
    let rest = &messages[start + 1..];
    // Our turn runs until the next peer message; a recovery notice
    // (2026.11.3) has no transport and belongs to our turn. A restart's
    // resume prompt (2026.11.5) ends it too.
    let end = rest
        .iter()
        .position(|m| {
            is_peer_turn(m)
                || is_restart_resume(m)
                || is_hidden_prompt(m)
                || is_internal_continuation(m)
        })
        .unwrap_or(rest.len());
    let later_turn = end < rest.len();
    // R827-02, open for the 2026.11.10 review (#750): 2026.11.10 re-projects
    // an assistant message with stop reason `error` as a failed "attempt",
    // without its stop reason and error fields, once a later run of the same
    // turn has produced visible text. If the restart abort was recorded that
    // way its partial text reads as a reply here, and no abort is seen.
    // Fail-closed fix once recorded live: at a mark, a prompt or an abort,
    // accept only text carrying an explicit `stop` or `length` stop reason.
    // Nothing after the run aborted for the restart is A's reply: it is the
    // resumed run's, marked or not (a mark can be consumed by a visible
    // user message, 2026.11.10). A reply before the abort stays.
    let abort_at = rest[..end].iter().position(is_restart_abort);
    let reply = rest[..abort_at.unwrap_or(end)]
        .iter()
        .filter(|m| m.get("role").and_then(Value::as_str) == Some("assistant"))
        .filter_map(final_text)
        .next_back();
    // From 2026.11.10 the resume prompt is hidden: the abort mark on our
    // turn's own message, or the continuation mark on the answer to the
    // prompt, shows the restart instead (and the abort mark alone does so
    // while the resumed run is still working).
    let restarted = rest
        .get(end)
        .is_some_and(|m| is_restart_resume(m) || is_internal_continuation(m))
        || abort_at.is_some();
    if reply.is_none() && restarted {
        // Cut off by the restart. A later peer turn after the resume ends
        // nothing more: this turn still never replied.
        return Turn::Restarted {
            running: active == Some(true),
        };
    }
    if later_turn {
        // A later peer turn started, so ours is over whatever the session
        // is doing now.
        return reply.map_or(Turn::Ended, Turn::Replied);
    }
    match (active, reply) {
        (Some(true), _) => Turn::Running,
        (Some(false), Some(text)) => Turn::Replied(text),
        (Some(false), None) => Turn::Ended,
        (None, _) => Turn::Unclear,
    }
}

/// Stop reasons of an assistant message cut off before it ended the turn
/// (OpenClaw 2026.11.5 writes them, `restart` on a graceful gateway
/// restart, `rpc` for a run ended from the gateway API): its text is
/// partial, never a reply. `length` (the model's output limit) is not
/// here: that text is what the model gave as its answer, cut short, as an
/// A2A reply would be, and A sees it as such; refusing it would fail turns
/// that are complete in every other way.
const CUT_OFF: &[&str] = &[
    "aborted",
    "restart",
    "error",
    "timeout",
    "cancelled",
    "cancel",
    "superseded",
    "blocked",
    "rpc",
];

/// The text of an assistant message that ends a turn: text content, no
/// tool call, and not cut off: no [`CUT_OFF`] stop reason, and no
/// `openclawAbort` marker. OpenClaw (2026.11.3 and 2026.11.5,
/// `chat-transcript-inject`) saves the partial text of a run stopped by
/// `sessions.abort`, `chat.abort` or `/stop` as an assistant message with
/// the default `stopReason: "stop"` and `openclawAbort: {aborted: true}`.
fn final_text(m: &Value) -> Option<String> {
    // An error recorded on the message (`errorCode`, `errorMessage`) means
    // the run failed or was aborted, whatever the stop reason says.
    let errored = ["errorCode", "errorMessage"].iter().any(|k| {
        m.get(*k)
            .and_then(Value::as_str)
            .is_some_and(|e| !e.trim().is_empty())
    });
    if errored
        || m.get("stopReason")
            .and_then(Value::as_str)
            .is_some_and(|r| CUT_OFF.contains(&r))
        || m.pointer("/openclawAbort/aborted").is_some_and(js_truthy)
    {
        return None;
    }
    match m.get("content") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Array(items)) => {
            if items
                .iter()
                .any(|i| i.get("type").and_then(Value::as_str) == Some("toolCall"))
            {
                return None;
            }
            let texts: Vec<&str> = items
                .iter()
                .filter(|i| i.get("type").and_then(Value::as_str) == Some("text"))
                .filter_map(|i| i.get("text").and_then(Value::as_str))
                .collect();
            (!texts.is_empty()).then(|| texts.join("\n"))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn user(id: Option<&str>, text: &str) -> Value {
        match id {
            Some(id) => json!({"role":"user","content":text,
                "__openclaw":{"senderIsOwner":false,"transport":{"channel":"a2a","messageId":id}}}),
            None => json!({"role":"user","content":text}),
        }
    }

    fn assistant(text: &str) -> Value {
        json!({"role":"assistant","content":[{"type":"text","text":text}],"stopReason":"stop"})
    }

    fn history(msgs: &[Value], active: bool) -> Value {
        json!({"messages": msgs, "hasMore": false,
               "sessionInfo": {"status": if active {"running"} else {"done"}, "hasActiveRun": active}})
    }

    #[test]
    fn session_activity() {
        assert_eq!(session_active(&history(&[], true)), Some(true));
        assert_eq!(session_active(&history(&[], false)), Some(false));
        assert_eq!(session_active(&json!({"sessionInfo": {}})), None);
        assert_eq!(session_active(&json!({"messages": []})), None);
        assert_eq!(
            session_active(&json!({"sessionInfo": {"hasActiveRun": false, "activeRunIds": ["r"]}})),
            Some(true)
        );
        assert_eq!(
            session_active(&json!({"sessionInfo": {"status": "done"}})),
            Some(false)
        );
    }

    /// OpenClaw 2026.11.5 after a graceful restart (contract stage
    /// "graceful restart"): A's message, the resume prompt (with a synthetic
    /// transport), and the reply to the prompt.
    #[test]
    fn restart_resume_reply_is_not_a_s_reply() {
        let resume = json!({"role":"user",
            "content":"The Gateway restarted while you were working. Resume your work: …",
            "provenance":{"kind":"internal_system","sourceTool":"restart"},
            "__openclaw":{"transport":{"channel":"a2a","messageId":"channel-user:v1:abc"}}});
        let mut msgs = vec![user(Some("m-1"), "task"), resume.clone()];
        assert_eq!(
            turn(&history(&msgs, true), "m-1"),
            Turn::Restarted { running: true }
        );
        msgs.push(assistant("RESUME-PROMPT-REPLY"));
        assert_eq!(
            turn(&history(&msgs, false), "m-1"),
            Turn::Restarted { running: false }
        );
        // A partial reply cut off by the restart is no reply either.
        let cut = json!({"role":"assistant","content":"part","stopReason":"restart"});
        let msgs = vec![
            user(Some("m-1"), "task"),
            cut,
            resume.clone(),
            assistant("x"),
        ];
        assert_eq!(
            turn(&history(&msgs, false), "m-1"),
            Turn::Restarted { running: false }
        );
        // A reply before the restart stays the reply, and the resume prompt
        // is never taken for a peer's message.
        let msgs = vec![user(Some("m-1"), "task"), assistant("done"), resume];
        assert_eq!(
            turn(&history(&msgs, false), "m-1"),
            Turn::Replied("done".into())
        );
        assert!(matches!(
            turn(&history(&msgs, false), "channel-user:v1:abc"),
            Turn::Absent { .. }
        ));
    }

    /// OpenClaw 2026.11.10 after a graceful restart (contract stage
    /// "graceful restart"): `chat.history` hides the resume prompt; our turn
    /// ends with the run aborted for the restart, and the answer to the
    /// prompt carries `continuation.source: "restart"`.
    #[test]
    fn hidden_restart_resume_reply_is_not_a_s_reply() {
        let abort = json!({"role":"assistant","content":[{"type":"text","text":"slow0 "}],
            "stopReason":"aborted","errorCode":"OPENCLAW_RESTART_ABORT",
            "errorMessage":"agent run aborted for restart"});
        let resumed = json!({"role":"assistant","content":[{"type":"text","text":"RESUME-REPLY"}],
            "stopReason":"stop",
            "__openclaw":{"continuation":{"source":"restart"},"turnBoundary":true}});
        let task = user(Some("m-1"), "task");
        // The resumed run is still working: not ours to follow.
        let msgs = vec![task.clone(), abort.clone()];
        assert_eq!(
            turn(&history(&msgs, true), "m-1"),
            Turn::Restarted { running: true }
        );
        // The answer to the hidden prompt is no reply, with or without the
        // abort mark in view.
        for msgs in [
            vec![task.clone(), abort.clone(), resumed.clone()],
            vec![task.clone(), resumed.clone()],
        ] {
            assert_eq!(
                turn(&history(&msgs, false), "m-1"),
                Turn::Restarted { running: false }
            );
        }
        // A reply before the restart stays the reply.
        let msgs = vec![task, assistant("done"), resumed];
        assert_eq!(
            turn(&history(&msgs, false), "m-1"),
            Turn::Replied("done".into())
        );
    }

    /// R825-01: 2026.11.10 lets any non-system role carry the mark of the
    /// hidden prompt, and a visible user message that starts a display turn
    /// consumes it unmarked.
    #[test]
    fn the_continuation_mark_counts_on_any_non_peer_role() {
        let task = user(Some("m-1"), "task");
        let mark = json!({"continuation":{"source":"restart"},"turnBoundary":true});
        for role_msg in [
            json!({"role":"assistant","content":"RESUMED","stopReason":"stop","__openclaw":mark}),
            json!({"role":"toolResult","content":[{"type":"text","text":"r"}],"__openclaw":mark}),
            json!({"role":"tool","content":"r","__openclaw":mark}),
            json!({"role":"user","content":"visible","__openclaw":mark}),
        ] {
            let msgs = vec![task.clone(), role_msg.clone()];
            assert_eq!(
                turn(&history(&msgs, false), "m-1"),
                Turn::Restarted { running: false },
                "{role_msg}"
            );
            // A reply before the mark stays the reply.
            let msgs = vec![task.clone(), assistant("done"), role_msg];
            assert_eq!(
                turn(&history(&msgs, false), "m-1"),
                Turn::Replied("done".into())
            );
        }
        // A peer's own message is never a mark carrier.
        let mut peer = user(Some("m-2"), "next");
        peer["__openclaw"]["turnBoundary"] = json!(true);
        assert!(!is_internal_continuation(&peer));
    }

    /// R825-01, second line: the answer after the restart abort is never
    /// A's reply, whether or not the mark survived (the visible user
    /// message consumed it), and neither is the answer to another hidden
    /// internal prompt.
    #[test]
    fn nothing_after_the_restart_abort_or_a_hidden_prompt_is_a_s_reply() {
        let task = user(Some("m-1"), "task");
        let abort = json!({"role":"assistant","content":[{"type":"text","text":"slow0 "}],
            "stopReason":"aborted","errorCode":"OPENCLAW_RESTART_ABORT"});
        // The mark was consumed by a visible user message: the answer is
        // unmarked, but it follows the abort.
        let msgs = vec![
            task.clone(),
            abort.clone(),
            user(None, "visible, starts a display turn"),
            assistant("UNMARKED-RESUME-REPLY"),
        ];
        for active in [true, false] {
            assert_eq!(
                turn(&history(&msgs, active), "m-1"),
                Turn::Restarted { running: active }
            );
        }
        // Another hidden internal prompt (still shown with its provenance)
        // ends our turn: its answer is not A's reply.
        for (kind, tool) in [
            ("internal_system", "exec"),
            ("internal_system", "cron_failure_repair"),
            ("internal_system", "tool_handoff"),
            ("inter_session", "subagent_settle"),
        ] {
            let prompt = json!({"role":"user","content":"[internal]",
                "provenance":{"kind":kind,"sourceTool":tool},
                "__openclaw":{"transport":{"channel":"a2a","messageId":"channel-user:v1:x"}}});
            let msgs = vec![
                task.clone(),
                prompt.clone(),
                assistant("ANSWER-TO-INTERNAL"),
            ];
            assert_eq!(turn(&history(&msgs, false), "m-1"), Turn::Ended, "{tool}");
            // A reply before the prompt stays; the prompt is no peer turn.
            let msgs = vec![task.clone(), assistant("done"), prompt, assistant("x")];
            assert_eq!(
                turn(&history(&msgs, false), "m-1"),
                Turn::Replied("done".into()),
                "{tool}"
            );
        }
        // The same words from a user message without that provenance are
        // not a hidden prompt (the 2026.11.3 recovery notice stays ours).
        let notice = user(None, "[System] Your previous turn was interrupted");
        let msgs = vec![task, notice, assistant("resumed reply")];
        assert_eq!(
            turn(&history(&msgs, false), "m-1"),
            Turn::Replied("resumed reply".into())
        );
    }

    /// R825-02: the restart abort recorded with stop reason `error` (or
    /// carrying only its error message), and what `chat.history` leaves of
    /// an error message.
    #[test]
    fn the_restart_abort_in_every_recorded_shape() {
        let task = user(Some("m-1"), "task");
        let resumed = json!({"role":"assistant","content":"RESUME-REPLY","stopReason":"stop",
            "__openclaw":{"continuation":{"source":"restart"},"turnBoundary":true}});
        for abort in [
            // 2026.11.10 source: stop reason `error` with the code.
            json!({"role":"assistant","content":[{"type":"text","text":"p"}],
                "stopReason":"error","errorCode":"OPENCLAW_RESTART_ABORT"}),
            json!({"role":"assistant","content":[],
                "stopReason":"aborted","errorCode":"OPENCLAW_RESTART_ABORT"}),
            // Only the message (the recorder's second accepted shape).
            json!({"role":"assistant","content":[{"type":"text","text":""}],
                "stopReason":"aborted","errorMessage":"agent run aborted for restart"}),
            json!({"role":"assistant","content":[{"type":"text","text":"p"}],
                "stopReason":"error","errorMessage":"agent run aborted for restart"}),
        ] {
            assert!(is_restart_abort(&abort), "{abort}");
            // While the resumed run works, and after its answer.
            assert_eq!(
                turn(&history(&[task.clone(), abort.clone()], true), "m-1"),
                Turn::Restarted { running: true }
            );
            assert_eq!(
                turn(
                    &history(&[task.clone(), abort, resumed.clone()], false),
                    "m-1"
                ),
                Turn::Restarted { running: false }
            );
        }
        // An error message that kept its stop reason but lost the code and
        // the message (chat.history removes both): cut off, no reply, no
        // restart shown by itself; the continuation mark still shows it.
        let bare =
            json!({"role":"assistant","content":[{"type":"text","text":"p"}],"stopReason":"error"});
        assert!(!is_restart_abort(&bare));
        assert_eq!(
            turn(&history(&[task.clone(), bare.clone()], false), "m-1"),
            Turn::Ended
        );
        assert_eq!(
            turn(
                &history(&[task.clone(), bare, resumed.clone()], false),
                "m-1"
            ),
            Turn::Restarted { running: false }
        );
        // With the stop reason gone too, an error text is no reply as long as
        // an error field survives; none of the four fields survive in the
        // projected "attempt" shape, which cannot be told from a reply here.
        for m in [
            json!({"role":"assistant","content":"partial","errorCode":"X"}),
            json!({"role":"assistant","content":"partial","errorMessage":"agent run aborted"}),
        ] {
            assert_eq!(
                turn(&history(&[task.clone(), m], false), "m-1"),
                Turn::Ended
            );
        }
        // Failure text of the A2A task.
        assert!(says_restart_abort("agent run aborted for restart"));
        assert!(says_restart_abort("failed: OPENCLAW_RESTART_ABORT"));
        assert!(!says_restart_abort("agent run aborted"));
        assert!(!says_restart_abort("model call failed"));
    }

    #[test]
    fn cut_off_assistant_text_is_no_reply() {
        for reason in ["aborted", "restart", "error", "timeout", "cancelled", "rpc"] {
            let msgs = vec![
                user(Some("m-1"), "task"),
                json!({"role":"assistant","content":[{"type":"text","text":"partial"}],"stopReason":reason}),
            ];
            assert_eq!(turn(&history(&msgs, false), "m-1"), Turn::Ended, "{reason}");
        }
        // An aborted run's saved partial text: `stopReason` "stop", but
        // marked (`chat-transcript-inject`).
        for abort in [
            json!({"aborted": true, "origin": "rpc", "runId": "r1"}),
            json!({"aborted": 1}),
        ] {
            let msgs = vec![
                user(Some("m-1"), "task"),
                json!({"role":"assistant","content":[{"type":"text","text":"partial"}],
                       "stopReason":"stop","openclawAbort":abort}),
            ];
            assert_eq!(turn(&history(&msgs, false), "m-1"), Turn::Ended, "{abort}");
        }
        // Without a stop reason, a normal one, `length` (cut by the output
        // limit, still the answer), or a false abort flag: the reply.
        for m in [
            json!({"role":"assistant","content":"done"}),
            json!({"role":"assistant","content":"done","stopReason":"end_turn"}),
            json!({"role":"assistant","content":"done","stopReason":"length"}),
            json!({"role":"assistant","content":"done","openclawAbort":{"aborted":false}}),
        ] {
            let msgs = vec![user(Some("m-1"), "task"), m];
            assert_eq!(
                turn(&history(&msgs, false), "m-1"),
                Turn::Replied("done".into())
            );
        }
    }

    #[test]
    fn recovery_running_then_replied() {
        // Shape seen on OpenClaw 2026.11.3 after a restart mid-turn.
        let mut msgs = vec![
            user(Some("m-1"), "earlier"),
            assistant("earlier reply"),
            user(Some("m-5"), "SLEEP: 60"),
            user(None, "[System] Your previous turn was interrupted …"),
        ];
        assert_eq!(turn(&history(&msgs, true), "m-5"), Turn::Running);
        msgs.push(json!({"role":"assistant","content":[{"type":"toolCall","name":"x"}]}));
        msgs.push(json!({"role":"toolResult","content":[{"type":"text","text":"r"}]}));
        msgs.push(assistant("resumed reply"));
        assert_eq!(
            turn(&history(&msgs, false), "m-5"),
            Turn::Replied("resumed reply".into())
        );
        assert_eq!(
            turn(&history(&msgs, false), "m-1"),
            Turn::Replied("earlier reply".into())
        );
    }

    #[test]
    fn absent_ended_and_later_turns() {
        let msgs = vec![
            user(Some("m-1"), "x"),
            user(Some("m-2"), "y"),
            assistant("for y"),
        ];
        assert_eq!(
            turn(&history(&msgs, false), "m-9"),
            Turn::Absent {
                complete: true,
                idle: true
            }
        );
        let mut cut = history(&msgs, false);
        cut["hasMore"] = json!(true);
        assert_eq!(
            turn(&cut, "m-9"),
            Turn::Absent {
                complete: false,
                idle: true
            }
        );
        // A run is active and our message is not there: not idle.
        assert_eq!(
            turn(&history(&msgs, true), "m-9"),
            Turn::Absent {
                complete: true,
                idle: false
            }
        );
        // m-1 has no reply, and a later turn followed: it ended.
        assert_eq!(turn(&history(&msgs, true), "m-1"), Turn::Ended);
        assert_eq!(turn(&history(&msgs, true), "m-2"), Turn::Running);
        // Fields missing: never "complete" or "idle", never ended.
        assert_eq!(
            turn(&json!({}), "m"),
            Turn::Absent {
                complete: false,
                idle: false
            }
        );
        let bare = json!({"messages": msgs, "hasMore": false});
        assert_eq!(turn(&bare, "m-2"), Turn::Unclear);
    }

    /// The idempotency key matches what OpenClaw 2026.11.3 recorded on a
    /// real A2A turn (peer `bt-p1`, messageId `m-2`).
    #[test]
    fn idempotency_key_matches_the_real_transcript() {
        let h: Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/openclaw-chat-history.json"
        )))
        .unwrap();
        let key = channel_idempotency_key("bt-p1", "m-2");
        assert_eq!(
            h["messages"][0]["__openclaw"]["idempotencyKey"].as_str(),
            Some(key.as_str())
        );
        let ours = Ours {
            message_id: "m-2",
            idempotency_key: Some(&key),
        };
        assert!(holds(&h, ours, 0));
        // Recorded before the send time: an older message, not ours.
        assert!(!holds(&h, ours, i64::MAX));
    }

    /// `chat.history` replaces a message over 128 KiB with a placeholder
    /// that keeps the idempotency key but not the transport: still ours.
    #[test]
    fn an_oversized_message_s_placeholder_is_found_by_its_key() {
        let key = channel_idempotency_key("bt-1", "bt-m-1");
        let placeholder = json!({"role":"user","timestamp":5,
            "content":[{"type":"text","text":"[chat.history omitted: message too large]"}],
            "__openclaw":{"id":"x","seq":1,"idempotencyKey":key,"truncated":true,"reason":"oversized"}});
        let h = json!({"messages":[placeholder, assistant("done")],
            "sessionInfo":{"hasActiveRun":false}});
        let ours = Ours {
            message_id: "bt-m-1",
            idempotency_key: Some(&key),
        };
        assert!(holds(&h, ours, 5));
        assert_eq!(turn_of(&h, ours), Turn::Replied("done".into()));
        // Another message's key, or no key to match: not ours.
        let other = channel_idempotency_key("bt-1", "bt-m-2");
        let theirs = Ours {
            message_id: "bt-m-2",
            idempotency_key: Some(&other),
        };
        assert!(!holds(&h, theirs, 0));
        assert!(!holds(
            &h,
            Ours {
                message_id: "bt-m-1",
                idempotency_key: None
            },
            0
        ));
    }

    /// A message waiting in the session's pending inputs (queued behind or
    /// steered into a running turn) is in this session.
    #[test]
    fn a_pending_input_is_in_the_session() {
        let ours = Ours {
            message_id: "bt-m-2",
            idempotency_key: None,
        };
        let h = json!({"messages":[user(Some("bt-m-1"), "first")],
            "pendingInputs":{"items":[{"id":"p1","acceptedAt":7,"state":"queued",
                "message": user(Some("bt-m-2"), "second")}]}});
        assert!(holds(&h, ours, 7));
        assert!(!holds(&h, ours, 8));
        // Without a state too; a cancelled input is not.
        let mut h2 = h.clone();
        h2["pendingInputs"]["items"][0]
            .as_object_mut()
            .unwrap()
            .remove("state");
        assert!(holds(&h2, ours, 7));
        h2["pendingInputs"]["items"][0]["state"] = json!("cancelled");
        assert!(!holds(&h2, ours, 7));
    }

    #[test]
    fn real_openclaw_history_fixture() {
        // `chat.history` of a finished A2A turn, OpenClaw 2026.11.3.
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/openclaw-chat-history.json"
        );
        let h: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        match turn(&h, "m-2") {
            Turn::Replied(t) => assert!(t.starts_with("fake-llm ok"), "{t}"),
            t => panic!("{t:?}"),
        }
        assert_eq!(
            turn(&h, "other"),
            Turn::Absent {
                complete: true,
                idle: true
            }
        );
    }
}
