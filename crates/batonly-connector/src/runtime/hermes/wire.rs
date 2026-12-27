//! HTTP to Hermes's A2A listener: JSON-RPC calls, SSE streams, and the
//! mapping of Hermes's task JSON onto [`RuntimeUpdate`].
//!
//! Loopback only, plain HTTP/1.1 (Hermes answers HTTP/1.0 and closes the
//! connection after every response; an SSE stream ends when the connection
//! closes). Hermes's JSON is read loosely as [`Value`]s: its timestamps and
//! IDs are not ours, and only state, text and artifacts cross into the core.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use batonly_core::a2a::{Artifact, Message, Part, Role};
use bytes::{Bytes, BytesMut};
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::{Value, json};
use tokio::net::TcpStream;

use super::identity::ConnCheck;

use crate::ids::new_id;
use crate::runtime::{AdapterError, Interruption, RuntimeFailure, RuntimeState, RuntimeUpdate};

/// Hermes refuses request bodies over 1 MiB (`_MAX_BODY` in the A2A plugin).
pub(crate) const MAX_REQUEST_BYTES: usize = 1_048_576;
/// Default for the most bytes the adapter reads from one response: a JSON
/// answer, or everything one SSE stream sends over its life. Hermes has no
/// reply limit of its own; this bounds what one task can make the connector
/// hold ([`crate::runtime::hermes::HermesConfig::max_response_bytes`]).
pub(crate) const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// JSON-RPC error codes Hermes uses.
mod code {
    pub const TASK_NOT_FOUND: i64 = -32001;
    pub const TASK_NOT_CANCELABLE: i64 = -32002;
    pub const UNAUTHORIZED: i64 = -32050;
    pub const RATE_LIMITED: i64 = -32051;
}

/// Exact texts Hermes puts in a status message for its own conditions
/// (plugin `adapter.py`, `b5f15a6`).
pub(crate) mod text {
    /// The submitting stream's client went away; Hermes failed the task but
    /// the turn runs on.
    pub const CLIENT_DISCONNECTED: &str = "[client disconnected]";
    /// The gateway is stopping and failed every pending reply.
    pub const SHUTTING_DOWN: &str = "[agent shutting down]";
    /// Sent before the gateway loop exists.
    pub const NOT_READY: &str = "Agent gateway not ready to accept A2A tasks.";
    /// How the agent asks its peer a question (plugin `protocol.py`
    /// `INPUT_REQUIRED_MARKER`): Hermes reports a reply that starts with it
    /// as `INPUT_REQUIRED`, marker stripped, and anything else `COMPLETED`.
    pub const INPUT_REQUIRED_MARKER: &str = "[INPUT_REQUIRED]";
    /// Hermes's own notice for an interrupted turn ("Operation
    /// interrupted: waiting for model response (...)").
    pub const INTERRUPTED_PREFIX: &str = "Operation interrupted";
    /// The anti-loop cap (`A2A_MAX_PINGPONG_TURNS`) refused the message.
    pub const ANTI_LOOP_PREFIX: &str = "Anti-loop protection:";
    /// The boundary notices the gateway puts last in the reply of a turn
    /// that failed (`agent/turn_failure_copy.py` `FAILED_TURN_NOTICE` and
    /// `PARTIAL_FAILED_TURN_NOTICE`, appended by `gateway/run_turn*.py`
    /// after a blank line). Fixed English constants, not translated.
    pub const FAILED_TURN_NOTICES: [&str; 2] = [
        "Your request was not processed. Send it again if you still want me to carry it out.",
        "This turn did not complete. Some actions may already have run; verify their effects before resending.",
    ];
    /// How Hermes's notice for a paused conversation starts, after its
    /// `⏸️` (`gateway/session_ingress.py` `pause_notice`). The gateway
    /// sends it as the reply to the first message queued behind a turn it
    /// lost in a crash (or behind a head it could not re-authorize), and
    /// answers nothing in that conversation until its owner sends
    /// `/discard` or `/reset`. Fixed English, not translated.
    pub const PAUSED_PREFIX: &str = "This conversation is paused:";
    /// How the two forms of the paused notice end: a turn lost in a restart
    /// (`unknown_execution`), and any other cause.
    pub const PAUSED_ENDINGS: [&str; 2] = [
        "or /reset to start a fresh conversation.",
        "or ask the operator to resume this one.",
    ];
    /// `pause_notice` for a transient pause: the gateway is restarting
    /// (`runtime_draining`) or other work runs in the conversation
    /// (`session_busy`). The message is queued and runs later, answered to
    /// nobody, after the notice.
    pub const DEFERRED: [&str; 2] = [
        "Hermes is restarting \u{2014} your message is saved and will be answered when it is back.",
        "Your message is saved and will be answered when the work running in this conversation finishes.",
    ];
    /// `QUEUE_FULL_REPLY`: the conversation's queue is full and nothing was
    /// committed.
    pub const QUEUE_FULL: &str = "Too many messages are already waiting in this conversation; send this again after the current reply.";
    /// `admit_message`: the queued message was dropped, not run, because
    /// its conversation moved ("... ({reason}): the conversation ...").
    pub const DROPPED: (&str, &str) = (
        "Hermes did not answer this message (",
        "): the conversation it was queued for moved, so it was dropped. Send it again to continue.",
    );
    /// `admit_message`: the gateway refused the message before saving it
    /// (`invalid_params`); the same message would be refused again.
    pub const REFUSED: (&str, &str) = (
        "Hermes refused this message (",
        "), so it was not saved or answered. Ask the operator to check gateway.log.",
    );
}

/// A reply that is one of the Hermes gateway's own notices about the
/// message (`gateway/session_ingress.py`, `b5f15a6`), not an answer. The
/// gateway sends each as the reply, which the A2A plugin reports
/// `COMPLETED`; none of them ran a turn for this message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GatewayNotice {
    /// The conversation is paused ([`is_paused_text`]).
    Paused,
    /// Queued to run later ([`text::DEFERRED`]).
    Deferred,
    /// The queue is full ([`text::QUEUE_FULL`]).
    QueueFull,
    /// Dropped from the queue ([`text::DROPPED`]).
    Dropped,
    /// Refused before it was saved ([`text::REFUSED`]).
    Refused,
}

impl GatewayNotice {
    /// What the core sees instead of `COMPLETED`.
    ///
    /// - paused: an interruption the runtime will not continue
    ///   (`interrupted`, `runtime_may_continue: false`);
    /// - deferred: an interruption the runtime will continue later
    ///   (`runtime_may_continue: true`, so never resubmitted automatically);
    /// - queue full: `runtime_rate_limited`, resubmittable (nothing saved);
    /// - dropped: `runtime_error`, resubmittable (nothing ran);
    /// - refused: rejected, `runtime_error` and not resubmittable (the same
    ///   message would be refused again).
    pub(crate) fn state(self) -> RuntimeState {
        match self {
            Self::Paused => {
                RuntimeState::Failed(RuntimeFailure::Interrupted(Interruption::ContextPaused))
            }
            Self::Deferred => {
                RuntimeState::Failed(RuntimeFailure::Interrupted(Interruption::Deferred))
            }
            Self::QueueFull => RuntimeState::Failed(RuntimeFailure::RateLimited),
            Self::Dropped => RuntimeState::Failed(RuntimeFailure::Error),
            Self::Refused => RuntimeState::Rejected,
        }
    }
}

/// `reply` without the leading emoji Hermes puts on its notices (one of
/// ⏸ ⏳ ⚠, with or without U+FE0F), trimmed.
fn without_notice_emoji(reply: &str) -> &str {
    let t = reply.trim();
    t.strip_prefix(['\u{23f8}', '\u{23f3}', '\u{26a0}'])
        .map_or(t, |r| r.strip_prefix('\u{fe0f}').unwrap_or(r))
        .trim_start()
}

/// Which gateway notice `reply` is, if it is one (the whole reply, see
/// [`GatewayNotice`]). Matched by Hermes's fixed English text, as fragile
/// as [`is_paused_text`].
pub(crate) fn gateway_notice(reply: &str) -> Option<GatewayNotice> {
    let t = without_notice_emoji(reply);
    let templated = |(head, tail): (&str, &str)| t.starts_with(head) && t.ends_with(tail);
    if is_paused_text(reply) {
        Some(GatewayNotice::Paused)
    } else if text::DEFERRED.contains(&t) {
        Some(GatewayNotice::Deferred)
    } else if t == text::QUEUE_FULL {
        Some(GatewayNotice::QueueFull)
    } else if templated(text::DROPPED) {
        Some(GatewayNotice::Dropped)
    } else if templated(text::REFUSED) {
        Some(GatewayNotice::Refused)
    } else {
        None
    }
}

/// Whether `reply` is Hermes's notice that the conversation is paused
/// ([`text::PAUSED_PREFIX`] to one of [`text::PAUSED_ENDINGS`], with or
/// without the leading `⏸️`), e.g. "⏸️ This conversation is paused: a
/// previous turn did not finish when Hermes restarted, …, or /reset to start
/// a fresh conversation."
///
/// No turn ran: the message is queued behind the paused head. Like
/// [`is_failed_turn_text`] this matches Hermes's text because nothing
/// structured tells it apart (the A2A plugin reports the task `COMPLETED`
/// with the notice as its reply, checked at `b5f15a6`). It is fragile the
/// same way, pinned by the contract test's crash stage: a Hermes release
/// that rewords the notice makes it `COMPLETED` again, and a model whose
/// whole reply is the notice (A can ask for that) ends its own task
/// `interrupted` with `runtime_may_continue: false`, which B's connector
/// may resubmit by itself, within the caps, `auto_resubmit_max` and the
/// attempt limit.
pub(crate) fn is_paused_text(reply: &str) -> bool {
    let t = reply.trim();
    let t = t
        .strip_prefix('\u{23f8}')
        .map_or(t, |r| r.strip_prefix('\u{fe0f}').unwrap_or(r))
        .trim_start();
    t.starts_with(text::PAUSED_PREFIX) && text::PAUSED_ENDINGS.iter().any(|e| t.ends_with(e))
}

/// Whether `reply` is a Hermes failed-turn reply: it ends with one of
/// [`text::FAILED_TURN_NOTICES`], alone or after a blank line.
///
/// This matches text because Hermes gives no structured signal (checked at
/// `b5f15a6`): a turn that raised or ended `failed` still has its apology
/// delivered as the final reply send, which the A2A plugin resolves as
/// `COMPLETED` (`adapter.py` `send`); the `FAILURE` outcome that follows
/// in `on_processing_complete` finds the task already resolved. It is
/// fragile in two ways, both pinned by the contract test's model-failure
/// stage: a Hermes release that rewords the notices makes failed turns
/// `COMPLETED` again, and a model told to end its reply with the exact
/// notice fails its own task (its requester's loss only).
pub(crate) fn is_failed_turn_text(reply: &str) -> bool {
    let t = reply.trim_end();
    text::FAILED_TURN_NOTICES.iter().any(|n| {
        t.strip_suffix(n)
            .is_some_and(|head| head.trim().is_empty() || head.ends_with("\n\n"))
    })
}

/// The question in a reply that carries Hermes's `[INPUT_REQUIRED]` marker
/// ([`text::INPUT_REQUIRED_MARKER`]) where the A2A plugin does not look for
/// it, if it does (#182).
///
/// The plugin turns a reply into `INPUT_REQUIRED` only when the reply
/// starts with the marker (`adapter.py` `_finalize_task`, `b5f15a6`):
/// a model that writes it in bold, after a sentence on a line of its own,
/// or after its question (`Which year? [INPUT_REQUIRED]`) ends its task
/// `COMPLETED` with the marker in the text, and A cannot answer. This
/// takes the marker as a question to A, case-insensitively as Hermes does
/// and with any matching `*` or `_` emphasis around it, in two places:
///
/// - first on a line, after blanks, `>` or `#` and emphasis touching the
///   marker (`**[INPUT_REQUIRED]**`); not after a list bullet (`* `, `- `);
/// - at the very end of the reply, right after a question mark (`?`, `？`
///   or `؟`, past blanks and emphasis).
///
/// A marker quoted as code is never one: in inline code (any number of
/// backticks), a fenced code block, or a line indented as code (four
/// spaces or a tab). Nor is one anywhere else (`The marker is
/// **[INPUT_REQUIRED]**` is a result). The question is the reply without
/// the uses that made it one (with their emphasis, a `:` right after and
/// the blanks that follow); other mentions stay. `None` if nothing is left.
///
/// Linear in the reply's length: it runs on every frame of a Hermes task,
/// whose text is the agent's.
///
/// Answering such a task is as safe as answering Hermes's own
/// `INPUT_REQUIRED`: the adapter sends A's answer as a new message in the
/// same Hermes context, never to the (ended) Hermes task.
pub(crate) fn misplaced_question(reply: &str) -> Option<String> {
    let blank_or_emphasis = |c: char| c.is_whitespace() || matches!(c, '*' | '_');
    // Where the trailing blanks and emphasis start: only a use that reaches
    // it is at the very end.
    let tail = reply.trim_end_matches(blank_or_emphasis).len();
    let asking: Vec<(usize, usize)> = marker_uses(reply)
        .into_iter()
        .filter(|u| {
            // Only the first use on a line can lead it, so each line's
            // prefix is read once.
            let leads = u.first_on_line
                && reply[u.line..u.start]
                    .trim_end_matches(['*', '_'])
                    .chars()
                    .all(|c| c.is_whitespace() || matches!(c, '>' | '#'));
            let ends_after_question = u.end >= tail
                && reply[..u.start]
                    .trim_end_matches(blank_or_emphasis)
                    .ends_with(['?', '\u{ff1f}', '\u{061f}']);
            leads || ends_after_question
        })
        .map(|u| (u.start, u.end))
        .collect();
    if asking.is_empty() {
        return None;
    }
    let mut question = String::with_capacity(reply.len());
    let mut at = 0;
    for (start, end) in asking {
        // Two uses can share the emphasis between them: never go back.
        let (start, end) = (start.max(at), end.max(at));
        question.push_str(&reply[at..start]);
        let rest = &reply[end..];
        let rest = rest.strip_prefix(':').unwrap_or(rest);
        let rest = rest.trim_start_matches([' ', '\t']);
        at = reply.len() - rest.len();
    }
    question.push_str(&reply[at..]);
    let question = question.trim();
    (!question.is_empty()).then(|| question.to_owned())
}

/// The longest reply, in characters, that [`bare_question`] reads as a
/// question to A.
pub(crate) const BARE_QUESTION_MAX_CHARS: usize = 200;

/// The reply, if it is nothing but one short question with no marker
/// (#182 backstop).
///
/// gpt-4o-mini on Hermes's agent loop sometimes ends a quiz turn with a
/// bare `What is the capital of France?`: Hermes reports it `COMPLETED`
/// and A's task ends before A can answer. The marker hint
/// ([`super::profile::A2A_HINT_APPEND`]) is the main fix; this catches
/// what slips past it, kept tight because a false positive turns a result
/// into a question (a riddle answered with a riddle):
///
/// - one line of at most [`BARE_QUESTION_MAX_CHARS`] characters, with any
///   emphasis around the whole line (`**...?**`) ignored;
/// - the question ends with a question mark (`?`, `？` or `؟`) and has no
///   other question mark, `!`, or a `.`, `:` or `;` followed by a blank;
/// - no code (no backtick);
/// - before the question, at most one sentence, of one of two kinds:
///   - one that only acknowledges A's last answer ([`ACKNOWLEDGEMENTS`]:
///     `Correct. What is the capital of Japan?`);
///   - one short plain statement ending in `.` or `!` ([`after_statement`]), such
///     as the answer to the last question, but only when the question
///     after it is quiz-shaped ([`quiz_question`]: `The capital of Brazil is
///     Brasilia. What is the capital of Canada?`). A finished result with
///     a question after it (`Paris is the capital. Anything else?`,
///     `Translated. Want another?`, `All tests pass. Ready to merge?`)
///     stays a result;
///
///   after either, an offer or closing (`Great. Shall I go on?`) stays a
///   result;
/// - not an offer of more help (`anything else`, `can I help`), which
///   Batonly's hint says must not be marked; only phrases where the
///   agent offers, so `Anything else I should know about the trip?` still
///   asks.
///
/// Known false positives: a result that is itself one short question (a
/// riddle, a translated question, a title such as `Is Your Code Lying to
/// You?`) reaches A as a question, with the text as the status message, not
/// as an artifact. A sees the text either way and can answer or end the
/// task. The question is the line as written.
pub(crate) fn bare_question(reply: &str) -> Option<String> {
    let line = reply.trim();
    if line.contains(['\r', '`']) || line.chars().count() > BARE_QUESTION_MAX_CHARS {
        return None;
    }
    // One line, or an acknowledgement alone on the first line, blank lines,
    // then the question (`Correct!\n\nWhat is ...?`).
    let one_line = match line.split_once('\n') {
        None => line.to_owned(),
        Some((first, rest)) => {
            let rest = rest.trim();
            // The first line is nothing but the acknowledgement.
            let only_ack = after_acknowledgement(&format!("{} x", first.trim())) == Some("x");
            if rest.contains('\n') || !only_ack {
                return None;
            }
            format!("{} {rest}", first.trim())
        }
    };
    let body = one_line.trim_matches(['*', '_']).trim();
    // One sentence may come before the question: an acknowledgement, or
    // one short statement such as the answer to the last question
    // (`The capital of Brazil is Brasilia. What is the capital of Canada?`).
    let (acked, stated, body) = match after_acknowledgement(body) {
        Some(rest) => (true, false, rest),
        None => match after_statement(body) {
            Some(rest) => (true, true, rest),
            None => (false, false, body),
        },
    };
    let body = body.trim_matches(['*', '_']).trim();
    // After a statement, only a quiz-shaped question: one that opens with
    // an interrogative word and has at least four words. A finished result
    // with an offer after it (`Translated. Want another?`, `All tests pass.
    // Ready to merge?`, `Done. What else?`, any other language) stays a
    // result.
    if stated && !quiz_question(body) {
        return None;
    }
    let is_q = |c: char| matches!(c, '?' | '\u{ff1f}' | '\u{061f}');
    let head = body.strip_suffix(is_q)?;
    if head.trim().is_empty()
        || head.contains(|c: char| is_q(c) || matches!(c, '!' | '\u{ff01}' | '\u{3002}'))
    {
        return None;
    }
    let lower = head.to_lowercase();
    if [
        "anything else i can",
        "can i help",
        "i can help",
        "help you with anything",
        "else can i help",
    ]
    .iter()
    .any(|p| lower.contains(p))
    {
        return None;
    }
    // After an acknowledgement, an offer is a closing, not the next
    // question (`Great. Shall I go on?`, `Perfect. Anything else?`).
    if acked
        && [
            "anything else",
            "would you like",
            "want me to",
            "shall i",
            "should i",
            "more detail",
            "explain",
            "need anything",
            "does that help",
            "does this help",
            "make sense",
            "is that clear",
            "any questions",
            "anything you'd like",
            "anything you would like",
            "help with",
            "do you want",
            "would you",
            "what do you think",
            "should we",
            "shall we",
            "why not",
            "interests you",
            "from here",
            "do we",
        ]
        .iter()
        .any(|p| lower.contains(p))
    {
        return None;
    }
    let mut chars = head.chars().peekable();
    while let Some(c) = chars.next() {
        if matches!(c, '.' | ':' | ';') && chars.peek().is_some_and(|n| n.is_whitespace()) {
            return None;
        }
    }
    Some(line.to_owned())
}

/// What an agent says, as a sentence of its own, before its next quiz or
/// interview question ([`after_acknowledgement`]). Not `Yes`, `No`, `OK`,
/// `Thanks` or `Got it`: those can be the whole answer to A, with an offer
/// after it (`Yes. Want me to show why?`).
pub(crate) const ACKNOWLEDGEMENTS: &[&str] = &[
    "correct",
    "that's correct",
    "that is correct",
    "right",
    "that's right",
    "that is right",
    "exactly",
    "spot on",
    "not quite",
    "incorrect",
    "that's incorrect",
    "wrong",
    "close",
    "great",
    "good",
    "nice",
    "excellent",
    "perfect",
    "well done",
    "good job",
    "great job",
];

/// Whether `q` opens like a quiz or interview question ([`after_statement`]):
/// an English interrogative word first and at least four words.
fn quiz_question(q: &str) -> bool {
    const OPENERS: &[&str] = &[
        "what", "which", "who", "whom", "whose", "where", "when", "name",
    ];
    let words: Vec<String> = q
        .split_whitespace()
        .map(|w| {
            w.trim_matches(|c: char| !c.is_alphanumeric())
                .to_lowercase()
        })
        .collect();
    let Some(first) = words.first() else {
        return false;
    };
    let opens = match first.as_str() {
        // "How many/much/far/long/old ..." asks for a fact; "How does it
        // sound?" or "How can I help?" does not.
        "how" => words
            .get(1)
            .is_some_and(|w| matches!(w.as_str(), "many" | "much" | "far" | "long" | "old")),
        // "In which/what year ...".
        "in" => words
            .get(1)
            .is_some_and(|w| matches!(w.as_str(), "which" | "what")),
        w => OPENERS.contains(&w),
    };
    opens && words.len() >= 4 && !words.iter().any(|w| w == "else")
}

/// The longest statement, in characters, that [`after_statement`] lets
/// come before a question.
const LEAD_STATEMENT_MAX_CHARS: usize = 120;

/// The rest of `body` after one leading statement sentence (#182: a quiz
/// that tells the answer, then asks the next question): at most
/// [`LEAD_STATEMENT_MAX_CHARS`] characters, ending in `.` or `!` followed by a
/// blank, with no question mark, colon or semicolon in it. The question after
/// it must pass [`bare_question`]'s own checks, offers and closings included
/// (`Paris is the capital. Anything else?` stays a result).
fn after_statement(body: &str) -> Option<&str> {
    let end = body.char_indices().find_map(|(i, c)| {
        let next = body[i + c.len_utf8()..].chars().next();
        (matches!(c, '.' | '!') && next.is_some_and(char::is_whitespace)).then_some(i)
    })?;
    let lead = &body[..end];
    if lead.trim().is_empty()
        || lead.chars().count() > LEAD_STATEMENT_MAX_CHARS
        || lead.contains(['?', '\u{ff1f}', '\u{061f}', ':', ';'])
    {
        return None;
    }
    Some(body[end + 1..].trim_start())
}

/// The rest of `body` after a leading acknowledgement sentence
/// (`Correct.`, `Not quite!`, `**Great!**`): one of [`ACKNOWLEDGEMENTS`],
/// any case, ending in `.` or `!` (repeated is fine) and followed by a
/// blank. `None` if `body` does not start with one, so a result such as
/// `Paris. Anything else?` is not read as a question.
fn after_acknowledgement(body: &str) -> Option<&str> {
    let end = body.find(['.', '!'])?;
    let ack = body[..end]
        .trim_matches(['*', '_'])
        .trim()
        .replace('\u{2019}', "'");
    if !ACKNOWLEDGEMENTS
        .iter()
        .any(|a| a.eq_ignore_ascii_case(&ack))
    {
        return None;
    }
    let rest = body[end..].trim_start_matches(['.', '!', '*', '_']);
    rest.starts_with(char::is_whitespace)
        .then(|| rest.trim_start())
}

/// One use of the marker that is not quoted as code.
struct MarkerUse {
    /// Byte range, with the emphasis wrapping it (`**[INPUT_REQUIRED]**`:
    /// the same run of `*` or `_` on both sides, so none is left
    /// unbalanced).
    start: usize,
    end: usize,
    /// Where its line starts.
    line: usize,
    /// No other use comes before it on its line.
    first_on_line: bool,
}

/// Every use of the marker in `reply` that is not quoted as code, in one
/// pass. Skipped: fenced code blocks (```` ``` ```` or `~~~`, to the closing
/// fence or the end), lines indented as code (four spaces or a tab), and
/// inline code: a run of backticks opens a span that the next run of the
/// same length closes (an unclosed span runs to the end of its line).
fn marker_uses(reply: &str) -> Vec<MarkerUse> {
    let marker = text::INPUT_REQUIRED_MARKER.as_bytes();
    let bytes = reply.as_bytes();
    let mut out = Vec::new();
    let mut in_fence = false;
    let mut line = 0;
    for text in reply.split_inclusive('\n') {
        let base = line;
        line += text.len();
        let trimmed = text.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence || text.starts_with("    ") || text.starts_with('\t') {
            continue;
        }
        let lb = text.as_bytes();
        let mut code: Option<usize> = None;
        let mut first_on_line = true;
        let mut i = 0;
        while i < lb.len() {
            if lb[i] == b'`' {
                let run = lb[i..].iter().take_while(|&&b| b == b'`').count();
                code = match code {
                    None => Some(run),
                    Some(open) if open == run => None,
                    still => still,
                };
                i += run;
                continue;
            }
            if code.is_none()
                && lb[i..]
                    .get(..marker.len())
                    .is_some_and(|m| m.eq_ignore_ascii_case(marker))
            {
                let (s, e) = (base + i, base + i + marker.len());
                let mut k = 0;
                while k < s
                    && e + k < bytes.len()
                    && matches!(bytes[s - k - 1], b'*' | b'_')
                    && bytes[s - k - 1] == bytes[e + k]
                {
                    k += 1;
                }
                out.push(MarkerUse {
                    start: s - k,
                    end: e + k,
                    line: base,
                    first_on_line,
                });
                first_on_line = false;
                i += marker.len();
                continue;
            }
            i += 1;
        }
    }
    out
}

/// A JSON-RPC call failed in a way the caller may want to tell apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RpcError {
    /// `-32002`: the task is already final.
    NotCancelable,
    /// HTTP 401/403 or `-32050`: the gateway refused the token.
    Unauthorized,
    /// The request reached Hermes (the connection was made and it was
    /// written), but no answer came back: Hermes may have acted on it.
    AfterSend(AdapterError),
    /// Anything else, already mapped. Hermes did not act on the request.
    Adapter(AdapterError),
}

impl From<AdapterError> for RpcError {
    fn from(e: AdapterError) -> Self {
        Self::Adapter(e)
    }
}

impl RpcError {
    pub(crate) fn into_adapter(self) -> AdapterError {
        match self {
            Self::NotCancelable => AdapterError::Protocol("task not cancelable".into()),
            Self::Unauthorized => {
                AdapterError::Protocol("Hermes refused the connector's token".into())
            }
            Self::AfterSend(e) | Self::Adapter(e) => e,
        }
    }
}

/// The connector of [`Wire`]'s client: a plain TCP connection, then the
/// check set with [`Wire::set_check`] (hermes-NEW-1) before the client
/// writes anything on it. A connection that fails it is dropped and the
/// request fails to connect, unsent.
#[derive(Clone)]
struct CheckedConnector {
    http: HttpConnector,
    check: Arc<RwLock<Option<ConnCheck>>>,
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

impl tower_service::Service<http::Uri> for CheckedConnector {
    type Response = TokioIo<TcpStream>;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, BoxError>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        self.http.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, uri: http::Uri) -> Self::Future {
        let connect = self.http.call(uri);
        let check = self
            .check
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        Box::pin(async move {
            let io = connect.await?;
            let Some(check) = check else {
                return Ok(io);
            };
            // The check reads OS tables and may sleep (#573): not on an
            // async worker. The stream goes into the closure and comes
            // back from it, so a dropped request future cannot close the
            // connection while its check still runs: the check ends
            // first, then the stream drops.
            tokio::task::spawn_blocking(move || {
                let s = io.inner();
                let (ours, server) = (s.local_addr()?, s.peer_addr()?);
                check(ours, server).map_err(BoxError::from)?;
                Ok::<_, BoxError>(io)
            })
            .await
            .map_err(|e| BoxError::from(format!("the connection check did not finish: {e}")))?
        })
    }
}

/// `e` and the errors under it, one line (hyper's own text for a failed
/// connect does not say why).
fn chain(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut next = e.source();
    while let Some(s) = next {
        out.push_str(": ");
        out.push_str(&s.to_string());
        next = s.source();
    }
    out
}

/// The HTTP client for one Hermes listener.
#[derive(Clone)]
pub(crate) struct Wire {
    client: Client<CheckedConnector, Full<Bytes>>,
    check: Arc<RwLock<Option<ConnCheck>>>,
    /// Base URL with a trailing slash, e.g. `http://127.0.0.1:19941/`.
    base: String,
    request_timeout: Duration,
    idle_timeout: Duration,
    max_response: usize,
}

impl std::fmt::Debug for Wire {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Wire")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

/// Check that `url` is `http://<loopback IP>[:port]/[path]` and return it
/// with a trailing slash. The listener holds per-peer tokens in plain HTTP,
/// so it must never be reached over a network. Only the IP literals
/// `127.0.0.1` and `::1`: a name such as `localhost` goes through the
/// resolver, which a hosts file can point elsewhere.
pub(crate) fn check_base_url(url: &str) -> Result<String, AdapterError> {
    let bad = |why: &str| AdapterError::Protocol(format!("Hermes URL {url:?}: {why}"));
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| bad("must be http:// on loopback"))?;
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.contains('@') {
        return Err(bad("no user info"));
    }
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next().unwrap_or_default()
    } else {
        authority.split(':').next().unwrap_or_default()
    };
    if !matches!(host, "127.0.0.1" | "::1") {
        return Err(bad("host must be 127.0.0.1 or [::1]"));
    }
    if url.contains(['?', '#']) {
        return Err(bad("no query or fragment"));
    }
    Ok(if url.ends_with('/') {
        url.to_owned()
    } else {
        format!("{url}/")
    })
}

impl Wire {
    pub(crate) fn new(
        base_url: &str,
        connect_timeout: Duration,
        request_timeout: Duration,
        idle_timeout: Duration,
        max_response: usize,
    ) -> Result<Self, AdapterError> {
        let base = check_base_url(base_url)?;
        let mut http = HttpConnector::new();
        http.set_connect_timeout(Some(connect_timeout));
        http.set_nodelay(true);
        let check = Arc::new(RwLock::new(None));
        let client = Client::builder(TokioExecutor::new())
            // Hermes closes every connection; do not keep idle ones around
            // (so every request is a new connection, checked).
            .pool_max_idle_per_host(0)
            .build(CheckedConnector {
                http,
                check: Arc::clone(&check),
            });
        Ok(Self {
            client,
            check,
            base,
            request_timeout,
            idle_timeout,
            max_response,
        })
    }

    /// Run `check` on every new connection before anything is written on
    /// it (hermes-NEW-1).
    pub(crate) fn set_check(&self, check: ConnCheck) {
        *self
            .check
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(check);
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path.trim_start_matches('/'))
    }

    /// Send `req`. A failure to connect is [`RpcError::Adapter`] (Hermes saw
    /// nothing); any later failure, or no answer in time, is
    /// [`RpcError::AfterSend`] (Hermes may have acted on it).
    async fn send(&self, req: Request<Full<Bytes>>) -> Result<hyper::Response<Incoming>, RpcError> {
        match tokio::time::timeout(self.request_timeout, self.client.request(req)).await {
            Ok(Ok(r)) => Ok(r),
            Ok(Err(e)) if e.is_connect() => Err(RpcError::Adapter(AdapterError::Unavailable(
                format!("Hermes unreachable: {}", chain(&e)),
            ))),
            Ok(Err(e)) => Err(RpcError::AfterSend(AdapterError::Unavailable(format!(
                "Hermes connection failed after sending: {e}"
            )))),
            Err(_) => Err(RpcError::AfterSend(AdapterError::Unavailable(
                "Hermes did not answer in time".into(),
            ))),
        }
    }

    /// `GET <base><path>`, JSON, unauthenticated (`/metrics`, the Agent Card).
    pub(crate) async fn get_json(&self, path: &str) -> Result<Value, AdapterError> {
        let req = Request::get(self.url(path))
            .header(header::ACCEPT, "application/json")
            .body(Full::new(Bytes::new()))
            .map_err(|e| AdapterError::Protocol(e.to_string()))?;
        let resp = self.send(req).await.map_err(RpcError::into_adapter)?;
        let status = resp.status();
        let body = self.read_body(resp.into_body()).await?;
        if !status.is_success() {
            return Err(http_error(status, &body).into_adapter());
        }
        serde_json::from_slice(&body)
            .map_err(|e| AdapterError::Protocol(format!("Hermes sent invalid JSON: {e}")))
    }

    fn rpc_request(
        &self,
        token: &str,
        method: &str,
        params: &Value,
    ) -> Result<Request<Full<Bytes>>, AdapterError> {
        let body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": new_id(),
            "method": method,
            "params": params,
        }))
        .map_err(|e| AdapterError::Protocol(e.to_string()))?;
        if body.len() > MAX_REQUEST_BYTES {
            return Err(AdapterError::RequestTooLarge);
        }
        Request::post(self.base.clone())
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("A2A-Version", "1.0")
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| AdapterError::Protocol(e.to_string()))
    }

    /// One JSON-RPC call; returns `result`.
    pub(crate) async fn rpc(
        &self,
        token: &str,
        method: &str,
        params: &Value,
    ) -> Result<Value, RpcError> {
        let req = self.rpc_request(token, method, params)?;
        let resp = self.send(req).await?;
        let status = resp.status();
        let body = self
            .read_body(resp.into_body())
            .await
            .map_err(RpcError::AfterSend)?;
        parse_rpc(status, &body)
    }

    /// A JSON-RPC call answered with an SSE stream (`SendStreamingMessage`,
    /// `SubscribeToTask`). A plain JSON answer (an error before the stream
    /// starts) is returned as the error.
    pub(crate) async fn stream(
        &self,
        token: &str,
        method: &str,
        params: &Value,
    ) -> Result<SseStream, RpcError> {
        let mut req = self.rpc_request(token, method, params)?;
        req.headers_mut().insert(
            header::ACCEPT,
            http::HeaderValue::from_static("text/event-stream"),
        );
        let resp = self.send(req).await?;
        let status = resp.status();
        let is_sse = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("text/event-stream"));
        if status.is_success() && is_sse {
            return Ok(SseStream {
                body: resp.into_body(),
                buf: BytesMut::new(),
                scanned: 0,
                total: 0,
                limit: self.max_response,
                idle: self.idle_timeout,
                done: false,
            });
        }
        let body = self
            .read_body(resp.into_body())
            .await
            .map_err(RpcError::AfterSend)?;
        match parse_rpc(status, &body) {
            Err(e) => Err(e),
            Ok(_) => Err(RpcError::Adapter(AdapterError::Protocol(
                "Hermes answered a streaming call without a stream".into(),
            ))),
        }
    }

    async fn read_body(&self, mut body: Incoming) -> Result<Bytes, AdapterError> {
        let mut out = BytesMut::new();
        let deadline = tokio::time::Instant::now() + self.request_timeout;
        loop {
            let frame = tokio::time::timeout_at(deadline, body.frame())
                .await
                .map_err(|_| AdapterError::Unavailable("Hermes response timed out".into()))?;
            match frame {
                None => return Ok(out.freeze()),
                Some(Err(e)) => {
                    return Err(AdapterError::Unavailable(format!(
                        "Hermes connection failed: {e}"
                    )));
                }
                Some(Ok(f)) => {
                    if let Ok(data) = f.into_data() {
                        if out.len() + data.len() > self.max_response {
                            return Err(AdapterError::ResponseTooLarge);
                        }
                        out.extend_from_slice(&data);
                    }
                }
            }
        }
    }
}

fn http_error(status: StatusCode, body: &[u8]) -> RpcError {
    RpcError::Adapter(match status {
        StatusCode::TOO_MANY_REQUESTS => AdapterError::RateLimited,
        StatusCode::PAYLOAD_TOO_LARGE => AdapterError::RequestTooLarge,
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => return RpcError::Unauthorized,
        s if s.is_server_error() => AdapterError::Unavailable(format!("Hermes HTTP {s}")),
        s => {
            let snippet = String::from_utf8_lossy(&body[..body.len().min(200)]).into_owned();
            AdapterError::Protocol(format!("Hermes HTTP {s}: {snippet}"))
        }
    })
}

fn parse_rpc(status: StatusCode, body: &[u8]) -> Result<Value, RpcError> {
    if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
        return Err(RpcError::Unauthorized);
    }
    let v: Option<Value> = serde_json::from_slice(body).ok();
    if let Some(err) = v.as_ref().and_then(|v| v.get("error")) {
        return Err(rpc_error(err));
    }
    if !status.is_success() {
        return Err(http_error(status, body));
    }
    match v.and_then(|mut v| v.get_mut("result").map(Value::take)) {
        Some(r) => Ok(r),
        None => Err(RpcError::Adapter(AdapterError::Protocol(
            "Hermes JSON-RPC answer has no result".into(),
        ))),
    }
}

fn rpc_error(err: &Value) -> RpcError {
    let c = err.get("code").and_then(Value::as_i64).unwrap_or(0);
    let msg = err
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .take(200)
        .collect::<String>();
    match c {
        code::TASK_NOT_FOUND => RpcError::Adapter(AdapterError::NotFound),
        code::TASK_NOT_CANCELABLE => RpcError::NotCancelable,
        code::RATE_LIMITED => RpcError::Adapter(AdapterError::RateLimited),
        code::UNAUTHORIZED => RpcError::Unauthorized,
        _ => RpcError::Adapter(AdapterError::Protocol(format!("Hermes error {c}: {msg}"))),
    }
}

/// One SSE event.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum SseEvent {
    /// A `data:` event, parsed as JSON.
    Data(Value),
    /// A comment line (`: keepalive`, `: done`).
    Comment(String),
}

/// An open SSE response.
pub(crate) struct SseStream {
    body: Incoming,
    buf: BytesMut,
    /// How far into `buf` a blank line has already been looked for.
    scanned: usize,
    /// Bytes read from this stream so far.
    total: usize,
    /// Most bytes this stream may send over its life.
    limit: usize,
    idle: Duration,
    done: bool,
}

impl SseStream {
    /// The next event, `None` when the stream has ended. No bytes for the
    /// idle timeout (Hermes sends a keepalive every 5 s) counts as a dropped
    /// connection.
    pub(crate) async fn next_event(&mut self) -> Result<Option<SseEvent>, AdapterError> {
        loop {
            if let Some(ev) = take_event(&mut self.buf, &mut self.scanned)? {
                return Ok(Some(ev));
            }
            if self.done {
                return Ok(None);
            }
            match tokio::time::timeout(self.idle, self.body.frame()).await {
                Err(_) => {
                    return Err(AdapterError::Unavailable(
                        "Hermes stream went silent".into(),
                    ));
                }
                Ok(None) => {
                    self.done = true;
                    // A last event without its blank line still counts.
                    if !self.buf.is_empty() {
                        self.buf.extend_from_slice(b"\n\n");
                    }
                }
                Ok(Some(Err(e))) => {
                    return Err(AdapterError::Unavailable(format!(
                        "Hermes stream broke: {e}"
                    )));
                }
                Ok(Some(Ok(f))) => {
                    if let Ok(data) = f.into_data() {
                        self.total += data.len();
                        if self.total > self.limit {
                            return Err(AdapterError::ResponseTooLarge);
                        }
                        self.buf.extend_from_slice(&data);
                    }
                }
            }
        }
    }

    /// The next `data:` frame's JSON-RPC `result`, skipping comments.
    pub(crate) async fn next_frame(&mut self) -> Result<Option<Value>, AdapterError> {
        loop {
            match self.next_event().await? {
                None => return Ok(None),
                Some(SseEvent::Comment(_)) => {}
                Some(SseEvent::Data(mut v)) => {
                    if let Some(err) = v.get("error") {
                        return Err(rpc_error(err).into_adapter());
                    }
                    // JSON-RPC envelope per A2A §9.4; tolerate a bare one.
                    return Ok(Some(match v.get_mut("result") {
                        Some(r) => r.take(),
                        None => v,
                    }));
                }
            }
        }
    }
}

/// Take one complete event (up to a blank line) off the front of `buf`.
/// `scanned` remembers how far a previous call already looked, so a large
/// event arriving in many small reads is not rescanned from the start.
fn take_event(buf: &mut BytesMut, scanned: &mut usize) -> Result<Option<SseEvent>, AdapterError> {
    loop {
        let Some((end, sep)) = find_blank_line(buf, *scanned) else {
            // A separator can straddle reads: look back up to 3 bytes.
            *scanned = buf.len().saturating_sub(3);
            return Ok(None);
        };
        *scanned = 0;
        let raw = buf.split_to(end + sep);
        let text = std::str::from_utf8(&raw[..end])
            .map_err(|_| AdapterError::Protocol("Hermes stream is not UTF-8".into()))?;
        let mut data: Option<String> = None;
        let mut comment: Option<String> = None;
        for line in text.lines() {
            if let Some(c) = line.strip_prefix(':') {
                comment.get_or_insert_with(|| c.trim().to_owned());
            } else if let Some(d) = line.strip_prefix("data:") {
                let d = d.strip_prefix(' ').unwrap_or(d);
                match &mut data {
                    Some(s) => {
                        s.push('\n');
                        s.push_str(d);
                    }
                    None => data = Some(d.to_owned()),
                }
            }
            // `event:`, `id:` and `retry:` lines carry nothing Hermes uses.
        }
        if let Some(d) = data {
            let v = serde_json::from_str(&d).map_err(|e| {
                AdapterError::Protocol(format!("Hermes sent an invalid frame: {e}"))
            })?;
            return Ok(Some(SseEvent::Data(v)));
        }
        if let Some(c) = comment {
            return Ok(Some(SseEvent::Comment(c)));
        }
        // An empty event: skip it.
    }
}

fn find_blank_line(buf: &[u8], from: usize) -> Option<(usize, usize)> {
    let mut i = from;
    while i + 1 < buf.len() {
        if buf[i] == b'\n' && buf[i + 1] == b'\n' {
            return Some((i, 2));
        }
        if buf[i..].starts_with(b"\r\n\r\n") {
            return Some((i, 4));
        }
        i += 1;
    }
    None
}

/// The state string Hermes uses, v1.0 or the pre-1.0 lowercase names.
fn parse_state(s: &str) -> Option<RuntimeState> {
    let s = s
        .strip_prefix("TASK_STATE_")
        .unwrap_or(s)
        .to_ascii_lowercase();
    Some(match s.as_str() {
        "submitted" => RuntimeState::Submitted,
        "working" => RuntimeState::Working,
        "input_required" | "input-required" => RuntimeState::InputRequired,
        "auth_required" | "auth-required" => RuntimeState::AuthRequired,
        "completed" => RuntimeState::Completed,
        "failed" => RuntimeState::Failed(RuntimeFailure::Error),
        "canceled" | "cancelled" => RuntimeState::Canceled,
        "rejected" => RuntimeState::Rejected,
        _ => return None,
    })
}

/// Concatenated text of a Hermes message or artifact's `parts`.
pub(crate) fn parts_text(v: &Value) -> String {
    v.get("parts")
        .and_then(Value::as_array)
        .map(|parts| {
            parts
                .iter()
                .filter_map(|p| p.get("text").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join("")
        })
        .unwrap_or_default()
}

/// Text parts only: Hermes replies are text (spike #2 §7).
fn text_parts(v: &Value) -> Vec<Part> {
    v.get("parts")
        .and_then(Value::as_array)
        .map(|parts| {
            parts
                .iter()
                .filter_map(|p| p.get("text").and_then(Value::as_str))
                .map(Part::text)
                .collect()
        })
        .unwrap_or_default()
}

fn to_message(v: &Value) -> Option<Message> {
    let parts = text_parts(v);
    if parts
        .iter()
        .all(|p| p.text.as_deref().is_none_or(str::is_empty))
    {
        return None;
    }
    Some(Message {
        message_id: new_id(),
        context_id: None,
        task_id: None,
        role: Role::Agent,
        parts,
        metadata: None,
        extensions: Vec::new(),
        reference_task_ids: Vec::new(),
    })
}

fn to_artifact(v: &Value) -> Option<Artifact> {
    let parts = text_parts(v);
    if parts.is_empty() {
        return None;
    }
    Some(Artifact {
        // Hermes regenerates artifact IDs on every read (spike #2 §1), so
        // they cannot identify anything; the core sanitises them anyway.
        artifact_id: new_id(),
        name: None,
        description: None,
        parts,
        metadata: None,
        extensions: Vec::new(),
    })
}

/// The most bytes of a `FAILED` status's text that
/// [`TaskView::failure_note`] reads.
const FAILED_TEXT_MAX: usize = 512;

/// What Hermes said about a task, accumulated over frames or read whole.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct TaskView {
    pub task_id: String,
    pub context_id: String,
    /// Hermes's own state, before the adapter's special cases.
    pub state: RuntimeState,
    /// Status message text, if any.
    pub status_text: String,
    pub message: Option<Message>,
    pub artifacts: Vec<Artifact>,
}

impl TaskView {
    /// A view from a whole Hermes `Task` (`GetTask`, or a stream's `task`
    /// frame).
    pub(crate) fn from_task(task: &Value) -> Result<Self, AdapterError> {
        let id = str_field(task, "id")?;
        let ctx = task
            .get("contextId")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let mut v = Self {
            task_id: id,
            context_id: ctx,
            state: RuntimeState::Submitted,
            status_text: String::new(),
            message: None,
            artifacts: Vec::new(),
        };
        v.apply_status(task.get("status").unwrap_or(&Value::Null))?;
        if let Some(arts) = task.get("artifacts").and_then(Value::as_array) {
            v.artifacts = arts.iter().filter_map(to_artifact).collect();
        }
        Ok(v)
    }

    /// An empty view of a task first seen in an update frame.
    pub(crate) fn empty(task_id: String, context_id: String) -> Self {
        Self {
            task_id,
            context_id,
            state: RuntimeState::Submitted,
            status_text: String::new(),
            message: None,
            artifacts: Vec::new(),
        }
    }

    fn apply_status(&mut self, status: &Value) -> Result<(), AdapterError> {
        let s = status
            .get("state")
            .and_then(Value::as_str)
            .ok_or_else(|| AdapterError::Protocol("Hermes task status has no state".into()))?;
        self.state = parse_state(s)
            .ok_or_else(|| AdapterError::Protocol(format!("Hermes sent unknown state {s:?}")))?;
        if let Some(m) = status.get("message") {
            self.status_text = parts_text(m);
            self.message = to_message(m);
        } else {
            self.status_text.clear();
            self.message = None;
        }
        Ok(())
    }

    /// Apply one stream frame (`task`, `statusUpdate` or `artifactUpdate`).
    /// Frames for another task are ignored.
    pub(crate) fn apply_frame(&mut self, frame: &Value) -> Result<(), AdapterError> {
        if let Some(task) = frame.get("task") {
            let fresh = Self::from_task(task)?;
            if fresh.task_id == self.task_id {
                *self = fresh;
            }
        } else if let Some(su) = frame.get("statusUpdate") {
            if su.get("taskId").and_then(Value::as_str) == Some(self.task_id.as_str()) {
                self.apply_status(su.get("status").unwrap_or(&Value::Null))?;
            }
        } else if let Some(au) = frame.get("artifactUpdate")
            && au.get("taskId").and_then(Value::as_str) == Some(self.task_id.as_str())
            && let Some(a) = au.get("artifact").and_then(to_artifact)
        {
            // Hermes sends one text artifact per task; keep every one sent.
            self.artifacts.push(a);
        }
        Ok(())
    }

    /// Whether Hermes will send nothing more for this task.
    pub(crate) fn is_final(&self) -> bool {
        self.state.is_final()
    }

    /// Whether this is the anti-loop refusal.
    pub(crate) fn is_anti_loop(&self) -> bool {
        self.state == RuntimeState::Rejected && self.status_text.starts_with(text::ANTI_LOOP_PREFIX)
    }

    /// The update the core sees, with Hermes's own conditions mapped:
    /// - `FAILED "[client disconnected]"`: the connector's own stream
    ///   dropped; Hermes forgot the task's reply but the turn may run on.
    ///   Reported as [`RuntimeState::NotFound`], so the core interrupts the
    ///   task and asks [`crate::runtime::RuntimeAdapter::follow_task`],
    ///   which stops the turn through its admission (#214).
    /// - `FAILED "[agent shutting down]"`: a graceful stop, like the
    ///   unrequested `CANCELED` Hermes also sends then. Reported as
    ///   [`RuntimeState::Canceled`], which the core treats as interrupted
    ///   when nobody asked for it.
    /// - `FAILED` before the gateway loop exists: [`RuntimeFailure::Unavailable`].
    /// - `COMPLETED` with Hermes's failed-turn reply ([`Self::is_failed_turn`],
    ///   e.g. the model provider is not configured or keeps failing):
    ///   [`RuntimeFailure::Error`], without the apology as a result.
    /// - `COMPLETED` with one of the gateway's own notices
    ///   ([`Self::notice`]): no turn ran for this message. Reported as
    ///   [`GatewayNotice::state`], without the notice. The paused one ends
    ///   `interrupted`, and the core then moves A's context to a fresh
    ///   runtime context
    ///   ([`crate::runtime::RuntimeAdapter::lost_turn_blocks_context`]).
    /// - `COMPLETED` with the `[INPUT_REQUIRED]` marker where Hermes does
    ///   not look for it ([`misplaced_question`], #182), or a reply that is
    ///   only one short question ([`bare_question`], the #182 backstop):
    ///   `INPUT_REQUIRED` with the question, as Hermes reports a reply that
    ///   starts with the marker.
    pub(crate) fn to_update(&self) -> RuntimeUpdate {
        if let Some(n) = self.notice() {
            return RuntimeUpdate::state(n.state());
        }
        if self.state == RuntimeState::Completed
            && !self.is_failed_turn()
            && let Some(q) = {
                let reply = self.reply_text();
                misplaced_question(&reply).or_else(|| bare_question(&reply))
            }
        {
            return RuntimeUpdate {
                state: RuntimeState::InputRequired,
                message: to_message(&json!({"parts": [{"text": q}]})),
                artifacts: Vec::new(),
            };
        }
        let state = match self.state {
            RuntimeState::Failed(_) => match self.status_text.as_str() {
                text::CLIENT_DISCONNECTED => RuntimeState::NotFound,
                text::SHUTTING_DOWN => RuntimeState::Canceled,
                text::NOT_READY => RuntimeState::Failed(RuntimeFailure::Unavailable),
                _ => RuntimeState::Failed(RuntimeFailure::Error),
            },
            RuntimeState::Completed if self.is_failed_turn() => {
                return RuntimeUpdate {
                    state: RuntimeState::Failed(RuntimeFailure::Error),
                    message: None,
                    artifacts: Vec::new(),
                };
            }
            s => s,
        };
        let message = match state {
            RuntimeState::NotFound | RuntimeState::Canceled => None,
            _ => self.message.clone(),
        };
        // Hermes sends the reply's artifact a frame before the final state.
        // A notice that the final state turns into a failure must not reach
        // the core meanwhile as a partial result.
        let artifacts = if !state.is_final() && self.is_notice_artifact() {
            Vec::new()
        } else {
            self.artifacts.clone()
        };
        RuntimeUpdate {
            state,
            message,
            artifacts,
        }
    }

    /// Whether the artifacts so far are only a gateway notice or Hermes's
    /// failed-turn notice, or a question the final `COMPLETED` turns into
    /// `INPUT_REQUIRED` ([`misplaced_question`], [`bare_question`]).
    fn is_notice_artifact(&self) -> bool {
        let arts: String = self
            .artifacts
            .iter()
            .flat_map(|a| a.parts.iter().filter_map(|p| p.text.as_deref()))
            .collect();
        !arts.is_empty()
            && (gateway_notice(&arts).is_some()
                || is_failed_turn_text(&arts)
                || misplaced_question(&arts).is_some()
                || bare_question(&arts).is_some())
    }

    /// The reply text: the artifacts' text, or the status message's when
    /// there is none.
    pub(crate) fn reply_text(&self) -> String {
        let arts: String = self
            .artifacts
            .iter()
            .flat_map(|a| a.parts.iter().filter_map(|p| p.text.as_deref()))
            .collect();
        if arts.is_empty() {
            self.status_text.clone()
        } else {
            arts
        }
    }

    /// Whether Hermes ended the turn `COMPLETED` with its failed-turn reply
    /// instead of an answer ([`is_failed_turn_text`]).
    pub(crate) fn is_failed_turn(&self) -> bool {
        self.state == RuntimeState::Completed && is_failed_turn_text(&self.reply_text())
    }

    /// For B's log, when this final view is a failed turn: what kind.
    /// `None` for anything else.
    ///
    /// No text of a reply is ever given. A `COMPLETED` reply that ends
    /// with a failed-turn notice ([`text::FAILED_TURN_NOTICES`]) may be
    /// Hermes's apology or a model's own answer that ends with the notice
    /// ([`is_failed_turn_text`]), detail line and all: nothing in it tells
    /// the two apart, and an answer is the task's text. Why the model call
    /// failed is in the proxy's own line instead (the upstream status and
    /// class, `mode2::log_upstream_failure`).
    ///
    /// A `FAILED` status carries the A2A plugin's own text
    /// (`[agent processing failed]` and the like), never a reply: a
    /// one-line one is given, its first [`FAILED_TEXT_MAX`] bytes, with
    /// anything that looks like a key removed ([`crate::redact`]) and
    /// quoted ([`batonly_core::log::untrusted`]).
    pub(crate) fn failure_note(&self) -> Option<String> {
        match self.state {
            RuntimeState::Failed(_) => {
                let t = self.status_text.trim();
                Some(if t.is_empty() || t.contains('\n') {
                    "Hermes reported the task FAILED".to_owned()
                } else {
                    // Cut before it is redacted: the work is bounded.
                    let mut end = t.len().min(FAILED_TEXT_MAX);
                    while !t.is_char_boundary(end) {
                        end -= 1;
                    }
                    format!(
                        "Hermes reported the task FAILED; Hermes said {}",
                        batonly_core::log::untrusted(&crate::redact::redact_line(&t[..end], &[]))
                    )
                })
            }
            RuntimeState::Completed if self.is_failed_turn() => {
                let reply = self.reply_text();
                let whole = reply.trim_end().ends_with(text::FAILED_TURN_NOTICES[0]);
                Some(
                    if whole {
                        "the reply ends with Hermes's failed-turn notice (the turn was not processed); the reply is not logged"
                    } else {
                        "the reply ends with Hermes's partial failed-turn notice (the turn failed part way); the reply is not logged"
                    }
                    .to_owned(),
                )
            }
            _ => None,
        }
    }

    /// The gateway notice Hermes answered `COMPLETED` with instead of
    /// running the turn ([`gateway_notice`]), if any.
    pub(crate) fn notice(&self) -> Option<GatewayNotice> {
        if self.state == RuntimeState::Completed {
            gateway_notice(&self.reply_text())
        } else {
            None
        }
    }

    /// Whether the reply is only Hermes's notice that the turn was
    /// interrupted (`agent/conversation_loop.py`).
    ///
    /// Only the status text counts, and only with no artifact text: a
    /// completed reply always comes with an artifact, so model output that
    /// happens to start with the same words is never taken for the notice.
    pub(crate) fn is_interrupted_reply(&self) -> bool {
        let no_artifact_text = self.artifacts.iter().all(|a| {
            a.parts
                .iter()
                .all(|p| p.text.as_deref().is_none_or(str::is_empty))
        });
        no_artifact_text
            && self
                .status_text
                .trim_start()
                .starts_with(text::INTERRUPTED_PREFIX)
    }

    /// Whether the task completed with nothing in it (spike #2 §5).
    pub(crate) fn is_empty_completed(&self) -> bool {
        self.state == RuntimeState::Completed
            && self.artifacts.iter().all(|a| {
                a.parts
                    .iter()
                    .all(|p| p.text.as_deref().is_none_or(str::is_empty))
            })
            && self.status_text.is_empty()
    }
}

fn str_field(v: &Value, k: &str) -> Result<String, AdapterError> {
    v.get(k)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| AdapterError::Protocol(format!("Hermes frame has no {k}")))
}

/// The task and context IDs a stream frame names.
pub(crate) fn frame_ids(frame: &Value) -> Result<(String, String), AdapterError> {
    let (obj, id_key) = if let Some(t) = frame.get("task") {
        (t, "id")
    } else if let Some(s) = frame.get("statusUpdate") {
        (s, "taskId")
    } else if let Some(a) = frame.get("artifactUpdate") {
        (a, "taskId")
    } else {
        return Err(AdapterError::Protocol(
            "Hermes stream frame names no task".into(),
        ));
    };
    let ctx = obj
        .get("contextId")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    Ok((str_field(obj, id_key)?, ctx))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// hermes-NEW-1: when the connection check refuses, nothing is written
    /// on the connection (the listener reads no byte, for a call, a `GET`
    /// and a stream alike), every call made one checked connection, and
    /// the failure is of the kind "the gateway saw nothing"
    /// ([`RpcError::Adapter`], not [`RpcError::AfterSend`]), so the caller
    /// may send the request again elsewhere without doing it twice.
    #[tokio::test]
    async fn a_refused_connection_is_sent_nothing_and_counts_as_unsent() {
        use tokio::io::AsyncReadExt as _;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // What the listener read on each connection, until it closed.
        let (read_tx, mut read_rx) = tokio::sync::mpsc::unbounded_channel::<usize>();
        tokio::spawn(async move {
            loop {
                let Ok((mut conn, _)) = listener.accept().await else {
                    return;
                };
                let tx = read_tx.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let _ =
                        tokio::time::timeout(Duration::from_secs(5), conn.read_to_end(&mut buf))
                            .await;
                    let _ = tx.send(buf.len());
                });
            }
        });
        let w = Wire::new(
            &format!("http://127.0.0.1:{port}"),
            Duration::from_secs(2),
            Duration::from_secs(2),
            Duration::from_secs(2),
            1 << 20,
        )
        .unwrap();
        let checked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&checked);
        w.set_check(Arc::new(move |ours, server| {
            seen.lock().unwrap().push((ours, server));
            Err("refused by the test".into())
        }));
        let unsent = |e: &RpcError| match e {
            RpcError::Adapter(AdapterError::Unavailable(why)) => {
                assert!(
                    why.contains("unreachable") && why.contains("refused by the test"),
                    "{why}"
                );
            }
            other => panic!("not an unsent failure: {other:?}"),
        };
        // A clone shares the check.
        let e = w
            .clone()
            .rpc("the-token", "SendMessage", &json!({"x": 1}))
            .await
            .unwrap_err();
        unsent(&e);
        let e = w
            .stream("the-token", "SendStreamingMessage", &json!({}))
            .await
            .err()
            .expect("a refused stream");
        unsent(&e);
        let e = w.get_json(".well-known/agent-card.json").await.unwrap_err();
        assert!(
            matches!(&e, AdapterError::Unavailable(why) if why.contains("refused by the test")),
            "{e:?}"
        );
        // Three calls, three connections, each checked with its own end
        // and the listener's.
        let checked = checked.lock().unwrap().clone();
        assert_eq!(checked.len(), 3, "{checked:?}");
        for (ours, server) in &checked {
            assert_eq!(server.port(), port);
            assert_ne!(ours.port(), port);
        }
        // Each connection was closed with nothing written on it.
        for _ in 0..3 {
            let read = tokio::time::timeout(Duration::from_secs(10), read_rx.recv())
                .await
                .expect("the connection was closed")
                .unwrap();
            assert_eq!(read, 0, "bytes reached the listener");
        }
        // Without the refusal the same client does write: the test would
        // see it.
        w.set_check(Arc::new(|_, _| Ok(())));
        let _ = w.rpc("the-token", "SendMessage", &json!({"x": 1})).await;
        let read = tokio::time::timeout(Duration::from_secs(10), read_rx.recv())
            .await
            .expect("the connection was closed")
            .unwrap();
        assert!(read > 0, "a passed connection carries the request");
    }

    /// #573: the connection check runs off the async workers: a check that
    /// blocks does not stall other tasks on a one-thread runtime. The check
    /// is held until another task of that runtime has run, so the order is
    /// what is tested, not how fast the machine is (#1212).
    #[tokio::test(flavor = "current_thread")]
    async fn a_blocking_connection_check_does_not_stall_the_runtime() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((conn, _)) = listener.accept().await else {
                    return;
                };
                drop(conn);
            }
        });
        // Long: no limit of the client's own may end the held check.
        let w = Wire::new(
            &format!("http://127.0.0.1:{port}"),
            Duration::from_mins(2),
            Duration::from_mins(2),
            Duration::from_mins(2),
            1 << 20,
        )
        .unwrap();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let entered_tx = std::sync::Mutex::new(Some(entered_tx));
        let release_rx = std::sync::Mutex::new(release_rx);
        let released = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = Arc::clone(&released);
        w.set_check(Arc::new(move |_, _| {
            if let Some(entered) = entered_tx.lock().unwrap().take() {
                let _ = entered.send(());
                // Blocks this thread until the other task releases it. The
                // limit only ends the test when that task cannot run.
                let wait = Duration::from_secs(30);
                if release_rx.lock().unwrap().recv_timeout(wait).is_ok() {
                    seen.store(true, std::sync::atomic::Ordering::SeqCst);
                }
            }
            Err("refused by the test".into())
        }));
        let other = tokio::spawn(async move {
            entered_rx.await.expect("the check ran");
            let _ = release_tx.send(());
        });
        let e = w.rpc("the-token", "SendMessage", &json!({})).await;
        assert!(matches!(e, Err(RpcError::Adapter(_))), "{e:?}");
        other.await.unwrap();
        assert!(
            released.load(std::sync::atomic::Ordering::SeqCst),
            "the runtime was stalled by the check: no other task ran while it blocked"
        );
    }

    /// #573 review: dropping the request future during the check does not
    /// close the connection under it, and a check that panics is a connect
    /// failure that sends nothing.
    #[tokio::test]
    async fn a_dropped_request_keeps_its_connection_until_the_check_ends_and_a_panic_sends_nothing()
    {
        use tokio::io::AsyncReadExt as _;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // When each connection was closed, and what was read on it.
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(std::time::Instant, usize)>();
        tokio::spawn(async move {
            loop {
                let Ok((mut conn, _)) = listener.accept().await else {
                    return;
                };
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let _ =
                        tokio::time::timeout(Duration::from_secs(5), conn.read_to_end(&mut buf))
                            .await;
                    let _ = tx.send((std::time::Instant::now(), buf.len()));
                });
            }
        });
        let w = Wire::new(
            &format!("http://127.0.0.1:{port}"),
            Duration::from_secs(2),
            Duration::from_secs(5),
            Duration::from_secs(2),
            1 << 20,
        )
        .unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<std::time::Instant>();
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = std::sync::Mutex::new(release_rx);
        w.set_check(Arc::new(move |_, _| {
            let _ = started_tx.send(());
            // Held until the test has dropped the request.
            let _ = release_rx
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(10));
            let _ = done_tx.send(std::time::Instant::now());
            Err("refused by the test".into())
        }));
        // Dropped as soon as the check has started (however slow the
        // connect was), 400 ms before it ends.
        {
            let params = json!({});
            let request = w.rpc("the-token", "SendMessage", &params);
            tokio::pin!(request);
            let started = tokio::task::spawn_blocking(move || {
                started_rx.recv_timeout(Duration::from_secs(10))
            });
            tokio::select! {
                biased;
                s = started => s.unwrap().expect("the check started"),
                r = &mut request => panic!("finished before its check started: {r:?}"),
            }
        }
        // The request is gone; the check is still running. Give a premature
        // close time to show, then let the check end.
        tokio::time::sleep(Duration::from_millis(300)).await;
        release_tx.send(()).unwrap();
        let (closed_at, read) = tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("the connection was closed")
            .unwrap();
        let finished = done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(closed_at >= finished, "closed while its check still ran");
        assert_eq!(read, 0);
        // A check that panics: a failed connect, nothing written.
        w.set_check(Arc::new(|_, _| panic!("the check panicked (test)")));
        let e = w.rpc("the-token", "SendMessage", &json!({})).await;
        match e {
            Err(RpcError::Adapter(AdapterError::Unavailable(why))) => {
                assert!(why.contains("did not finish"), "{why}");
            }
            other => panic!("not an unsent failure: {other:?}"),
        }
        let (_, read) = tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("the connection was closed")
            .unwrap();
        assert_eq!(read, 0, "bytes reached the listener");
    }

    #[test]
    fn base_url_must_be_loopback_http() {
        assert_eq!(
            check_base_url("http://127.0.0.1:19941").unwrap(),
            "http://127.0.0.1:19941/"
        );
        assert!(check_base_url("http://[::1]:1/").is_ok());
        for bad in [
            "http://localhost:1/x/",
            "https://127.0.0.1:1/",
            "http://10.0.0.1:1/",
            "http://127.0.0.1.evil:1/",
            "http://user@127.0.0.1:1/",
            "http://localhost.:1/",
            "http://127.0.0.1:1/?x",
        ] {
            assert!(check_base_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn sse_events_split_on_blank_lines() {
        let mut b = BytesMut::from(
            &b": keepalive\n\ndata: {\"a\":1}\r\n\r\ndata: {\"b\":\ndata: 2}\n\n: done\n\npartial"
                [..],
        );
        let mut n = 0;
        assert_eq!(
            take_event(&mut b, &mut n).unwrap(),
            Some(SseEvent::Comment("keepalive".into()))
        );
        assert_eq!(
            take_event(&mut b, &mut n).unwrap(),
            Some(SseEvent::Data(json!({"a": 1})))
        );
        assert_eq!(
            take_event(&mut b, &mut n).unwrap(),
            Some(SseEvent::Data(json!({"b": 2})))
        );
        assert_eq!(
            take_event(&mut b, &mut n).unwrap(),
            Some(SseEvent::Comment("done".into()))
        );
        assert_eq!(take_event(&mut b, &mut n).unwrap(), None);
        assert_eq!(&b[..], b"partial");
    }

    #[test]
    fn an_event_fed_a_byte_at_a_time_is_found_once_complete() {
        let whole = b"data: {\"a\":1}\r\n\r\n: done\n\n";
        let mut b = BytesMut::new();
        let mut scanned = 0;
        let mut events = Vec::new();
        for byte in whole {
            b.extend_from_slice(&[*byte]);
            while let Some(ev) = take_event(&mut b, &mut scanned).unwrap() {
                events.push(ev);
            }
            assert!(
                scanned <= b.len(),
                "the scan offset stays inside the buffer"
            );
        }
        assert_eq!(
            events,
            [
                SseEvent::Data(json!({"a": 1})),
                SseEvent::Comment("done".into())
            ]
        );
    }

    #[test]
    fn only_a_notice_without_a_reply_counts_as_interrupted() {
        let notice = "Operation interrupted: waiting for model response (7.2s elapsed).";
        let status_only = TaskView::from_task(&json!({"id": "t", "contextId": "c", "status": {
            "state": "TASK_STATE_COMPLETED",
            "message": {"parts": [{"text": notice}]}}}))
        .unwrap();
        assert!(status_only.is_interrupted_reply());
        // Model output that starts with the same words comes with an
        // artifact: a result, not the notice.
        let reply = TaskView::from_task(&json!({"id": "t", "contextId": "c",
            "status": {"state": "TASK_STATE_COMPLETED", "message": {"parts": [{"text": notice}]}},
            "artifacts": [{"artifactId": "a", "parts": [{"text": notice}]}]}))
        .unwrap();
        assert!(!reply.is_interrupted_reply());
    }

    /// The line B's log gets for a failed turn says what kind and holds
    /// no text of the reply: a model can end its own answer with Hermes's
    /// notice, with a forged `Provider said:` line before it, and nothing
    /// tells that from Hermes's apology. Only a `FAILED` status's own
    /// one-line text is given, bounded and redacted. A result gets no line.
    #[test]
    fn a_failed_turn_note_holds_no_reply_text() {
        let completed = |reply: &str| {
            TaskView::from_task(&json!({"id": "t", "contextId": "c",
                "status": {"state": "TASK_STATE_COMPLETED"},
                "artifacts": [{"artifactId": "a", "parts": [{"text": reply}]}]}))
            .unwrap()
        };
        let [whole, partial] = text::FAILED_TURN_NOTICES;
        let not_processed = "the reply ends with Hermes's failed-turn notice (the turn was not processed); the reply is not logged";
        for head in [
            // Hermes's own apology.
            "The model provider refused the request.\n\nProvider said: HTTP 404 REPLY-TEXT",
            // A model's answer, plain and with a forged detail line in the
            // apology's position.
            "REPLY-TEXT of the task",
            "REPLY-TEXT\n\nProvider said: REPLY-TEXT the task's secret",
            "Details: REPLY-TEXT",
        ] {
            let v = completed(&format!("{head}\n\n{whole}"));
            assert!(v.is_failed_turn(), "{head}");
            assert_eq!(v.failure_note().unwrap(), not_processed, "{head}");
        }
        assert_eq!(completed(whole).failure_note().unwrap(), not_processed);
        let note = completed(&format!("REPLY-TEXT\n\n{partial}"))
            .failure_note()
            .unwrap();
        assert!(note.contains("part way") && !note.contains("REPLY-TEXT"));

        let failed = |t: &str| {
            TaskView::from_task(&json!({"id": "t", "contextId": "c", "status": {
                "state": "TASK_STATE_FAILED",
                "message": {"role": "ROLE_AGENT", "parts": [{"text": t}]}}}))
            .unwrap()
            .failure_note()
            .unwrap()
        };
        assert_eq!(
            failed("[agent processing failed]"),
            "Hermes reported the task FAILED; Hermes said \"[agent processing failed]\""
        );
        let key = format!("sk-or-v1-{}", "0f".repeat(32));
        assert_eq!(
            failed(&format!("boom {key}")),
            "Hermes reported the task FAILED; Hermes said \"boom [redacted]\""
        );
        assert_eq!(failed("a\nb"), "Hermes reported the task FAILED");
        assert_eq!(failed(""), "Hermes reported the task FAILED");
        // A huge one-line status: only its start is read, and fast.
        let started = std::time::Instant::now();
        let note = failed(&"token=".repeat(1 << 20));
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        assert!(note.len() < 200, "{}", note.len());
        assert_eq!(completed("All done.").failure_note(), None);
    }

    #[test]
    fn task_view_maps_hermes_conditions() {
        let failed = |text: &str| {
            TaskView::from_task(&json!({"id": "t", "contextId": "c", "status": {
                "state": "TASK_STATE_FAILED",
                "message": {"role": "ROLE_AGENT", "parts": [{"text": text}]}}}))
            .unwrap()
            .to_update()
            .state
        };
        assert_eq!(failed(text::CLIENT_DISCONNECTED), RuntimeState::NotFound);
        assert_eq!(failed(text::SHUTTING_DOWN), RuntimeState::Canceled);
        assert_eq!(
            failed(text::NOT_READY),
            RuntimeState::Failed(RuntimeFailure::Unavailable)
        );
        assert_eq!(
            failed("[agent processing failed]"),
            RuntimeState::Failed(RuntimeFailure::Error)
        );
    }

    /// This thread's CPU time (the wall clock where that clock is not
    /// used): unaffected by other work on a loaded CI machine, where a
    /// wall-clock bound flaked (8.5 s for a 2 s bound at load 150-200).
    fn cpu_now() -> Duration {
        #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
        {
            use nix::time::{ClockId, clock_gettime};
            let t = clock_gettime(ClockId::CLOCK_THREAD_CPUTIME_ID).expect("thread CPU clock");
            Duration::new(
                u64::try_from(t.tv_sec()).unwrap_or(0),
                u32::try_from(t.tv_nsec()).unwrap_or(0),
            )
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
        {
            static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
            START.get_or_init(std::time::Instant::now).elapsed()
        }
    }

    /// #182: reading the agent's reply stays linear, whatever it holds
    /// (it runs on every frame, on the runtime's worker threads).
    ///
    /// A scaling check, not a time limit: each hostile shape is read at n
    /// and 16n repetitions, in this thread's CPU time, interleaved and the
    /// fastest of 3 of each, so a busy machine slows both sides alike.
    /// Linear work grows about 16x, a quadratic rescan about 256x.
    #[test]
    fn finding_the_marker_is_linear() {
        let m = text::INPUT_REQUIRED_MARKER;
        let shapes = |n: usize| {
            [
                m.repeat(n),
                format!("Which year? {}", m.repeat(n)),
                format!("{m}`").repeat(n),
                format!("**{m}").repeat(n),
                format!(">{}{}", " ".repeat(n), m.repeat(n)),
                format!("`` {m} `").repeat(n),
                format!("{m}\n").repeat(n),
                format!("{m}?").repeat(n),
            ]
        };
        let read = |reply: &str| {
            let start = cpu_now();
            let _ = misplaced_question(reply);
            cpu_now().saturating_sub(start)
        };
        let n = 10_000;
        for (small_reply, large_reply) in shapes(n).into_iter().zip(shapes(16 * n)) {
            let what = &small_reply[..40];
            let (mut small, mut large) = (Duration::MAX, Duration::MAX);
            for _ in 0..3 {
                // Fail fast on a regression, before a 16n run that would
                // take minutes quadratically.
                let s = read(&small_reply);
                assert!(
                    s < Duration::from_secs(2),
                    "{what:?} x {n}: {s:?} of CPU time"
                );
                small = small.min(s);
                large = large.min(read(&large_reply));
            }
            // Below about 1 ms, timer resolution dominates the ratio.
            let base = small.max(Duration::from_millis(1));
            let ratio = large.as_secs_f64() / base.as_secs_f64();
            assert!(
                // Linear work is ~16x and a quadratic rescan ~256x. The
                // x86_64 CI VMs measured 48.6 for linear code (cache
                // effects at 16n), so 100 keeps a wide margin both ways.
                ratio < 100.0,
                "{what:?}: {n} x {small:?}, {} x {large:?}, ratio {ratio:.1} (linear ~16, quadratic ~256)",
                16 * n
            );
        }
    }

    /// The template's hint quotes the marker in an example. It is system
    /// text, not a reply, but an agent that repeats it in a result (asked
    /// what its instructions are) has not asked a question: each marker in
    /// it is mid-sentence.
    #[test]
    fn the_a2a_hint_quoted_in_a_result_is_not_a_question() {
        use super::super::profile::{A2A_HINT_APPEND, A2A_HINT_APPEND_EARLIER};
        for h in A2A_HINT_APPEND_EARLIER.iter().chain([&A2A_HINT_APPEND]) {
            assert_eq!(misplaced_question(h), None, "{h}");
            assert_eq!(misplaced_question(&format!("My rule:\n\n{h}")), None);
        }
    }

    /// #182 backstop: a reply that is only one short question asks A; a
    /// result with a question in or after it stays a result.
    #[test]
    fn only_a_bare_short_question_asks() {
        for r in [
            "What is the capital of France?",
            "  What is the chemical symbol for Hydrogen?\n",
            "**Which of A, B or C?**",
            "Is it 3.14 or 22/7?",
            "\u{4f60}\u{597d}\u{5417}\u{ff1f}",
            "Anything else I should know about the trip?",
            "Which vitamin can help you with night vision?",
            "Correct. What is the capital of Japan?",
            "Correct, what is the capital of Japan?",
            "The capital of Brazil is Bras\u{ed}lia. What is the capital of Canada?",
            "Not quite, it's Canberra. Which country has the most islands?",
            "Not quite, it's Canberra! Which country has the largest population?",
            "It ended in 1945. In what year did WWI end?",
            "Correct.What is the capital of Japan?",
            "Not quite! Which element has the symbol Fe?",
            "**Great!** What is 7 times 8?",
            "That\u{2019}s right. What is the largest planet?",
            "Well done!! Is it 3.14 or 22/7?",
            "Correct!\n\nWhat is the capital of Japan?",
            "**Correct!**\nWhich planet is largest?",
        ] {
            assert_eq!(bare_question(r), Some(r.trim().to_owned()), "{r:?}");
        }
        let long = format!("Is it {}?", "a".repeat(BARE_QUESTION_MAX_CHARS));
        for r in [
            "Paris is the capital of France. Anything else?",
            "Here is the answer: 42. Want more?",
            "Done! Anything else?",
            "Paris.\n\nAnything else?",
            "What is 2+2? And 3+3?",
            "The answer is 42.",
            "Use `ls -la`?",
            "?",
            "** ? **",
            "Note: is it ready?",
            "Ready; shall I go on?",
            "Paris. Anything else?",
            "Correct. The capital of Japan is Tokyo. Want another?",
            "Correct. Is there anything else I can help with?",
            "Great. Done! What next?",
            "Yes. Want me to show why?",
            "No. Would you like more detail?",
            "Thanks! Anything else?",
            "Got it. Anything else?",
            "Perfect. Is there anything else you need?",
            "Great. Shall I continue?",
            "Correct. Want me to explain?",
            "Paris is the capital of France. Does that help?",
            "Here is your summary. Is there anything you'd like to change?",
            "The answer is 42. Any questions?",
            "Your report is ready. Do you want a PDF version too?",
            "Translated. Want another?",
            "Translated! Want another one?",
            "Here is the summary. Need it shorter?",
            "Fixed the bug. Should we add a regression test?",
            "All 42 tests pass. Ready to merge?",
            "Done. Next?",
            "Done. What else?",
            "The answer is 42. Can you double-check the inputs?",
            "x = 4. Shall we verify by substitution?",
            "2 + 2 = 4. Is that what you expected?",
            "Here is your poem. How does it sound?",
            "Hecho. \u{bf}Algo m\u{e1}s?",
            "Fertig. Noch etwas?",
            "Yes. Need the proof?",
            "No. Try another approach?",
            "Done. Why not try the other approach?",
            "Here is the draft. What do you think of it?",
            "The answer is 42. What should we tackle next?",
            "Saved the file. Where do we go from here?",
            "Paris is the capital of France. Which other country interests you?",
            "Done. Shall I continue with the next part?",
            "First. Second. What next?",
            "Note: this is long. Is it ok?",
            "Correct!\n\nThe capital of Japan is Tokyo.\n\nNext?",
            "Paris\n\nAnything else?",
            "Correct!\nWhat is X?\nOr Y?",
            "Correct! Good job\n\nWhat is X?",
            "Is there anything else I can help with?",
            "Is there anything else I can do for you?",
            "Can I help with anything else?",
            "What else can I help you with?",
            long.as_str(),
            "",
        ] {
            assert_eq!(bare_question(r), None, "{r:?}");
        }
    }

    #[test]
    fn a_completed_bare_question_is_input_required() {
        let completed = |reply: &str| {
            TaskView::from_task(&json!({"id": "t", "contextId": "c",
                "status": {"state": "TASK_STATE_COMPLETED"},
                "artifacts": [{"artifactId": "a", "parts": [{"text": reply}]}]}))
            .unwrap()
        };
        let u = completed("What is the capital of France?").to_update();
        assert_eq!(u.state, RuntimeState::InputRequired);
        assert_eq!(u.artifacts, Vec::new());
        assert_eq!(
            u.message.unwrap().parts[0].text.as_deref(),
            Some("What is the capital of France?")
        );
        let u = completed("Paris is the capital of France. Anything else?").to_update();
        assert_eq!(u.state, RuntimeState::Completed);
        assert_eq!(u.artifacts.len(), 1);
        // Before the final state, the question is not sent as a result.
        let mut v = TaskView::empty("t".into(), "c".into());
        v.apply_frame(&json!({"artifactUpdate": {"taskId": "t", "artifact": {"artifactId": "x", "parts": [{"text": "Which year?"}]}}}))
            .unwrap();
        assert_eq!(v.to_update().artifacts, Vec::new());
    }

    /// #182: the marker where Hermes does not look for it still asks A.
    #[test]
    fn a_misplaced_input_required_marker_is_a_question() {
        let q = |r: &str| misplaced_question(r);
        let some = |s: &str| Some(s.to_owned());
        assert_eq!(q("**[INPUT_REQUIRED]** Which year?"), some("Which year?"));
        assert_eq!(q("_[input_required]_: Which year?"), some("Which year?"));
        assert_eq!(q("> [INPUT_REQUIRED] Which year?"), some("> Which year?"));
        assert_eq!(q("Which year? [INPUT_REQUIRED]"), some("Which year?"));
        assert_eq!(
            q("Which year\u{ff1f}[INPUT_REQUIRED]"),
            some("Which year\u{ff1f}")
        );
        assert_eq!(
            q("**Which year?** _[INPUT_REQUIRED]_\n"),
            some("**Which year?**")
        );
        assert_eq!(
            q("Happy to help.\n\n[INPUT_REQUIRED] Question 1: your name?"),
            some("Happy to help.\n\nQuestion 1: your name?")
        );
        // Emphasis that spans more than the marker stays balanced. Every use
        // that asks goes; a mention stays.
        assert_eq!(
            q("**[INPUT_REQUIRED] Which year?**"),
            some("**Which year?**")
        );
        assert_eq!(
            q("**[INPUT_REQUIRED]** Which year? [INPUT_REQUIRED]"),
            some("Which year?")
        );
        assert_eq!(
            q("Is the marker [INPUT_REQUIRED]? [INPUT_REQUIRED]"),
            some("Is the marker [INPUT_REQUIRED]?")
        );
        assert_eq!(
            q("[INPUT_REQUIRED] Do I write `[INPUT_REQUIRED]` or [INPUT_REQUIRED] first?"),
            some("Do I write `[INPUT_REQUIRED]` or [INPUT_REQUIRED] first?")
        );
        assert_eq!(q("# [INPUT_REQUIRED] Which year?"), some("# Which year?"));
        // Mentioned or quoted, not used; or nothing left to ask.
        for r in [
            "Start your reply with [INPUT_REQUIRED] to ask.",
            "The marker is **[INPUT_REQUIRED]**",
            "The marker is [INPUT_REQUIRED].",
            "Use `[INPUT_REQUIRED]`",
            "`[INPUT_REQUIRED]` is how I ask.",
            "Use `the [INPUT_REQUIRED] marker`, like this?",
            "Use ``[INPUT_REQUIRED]``",
            "Is it ``a ` [INPUT_REQUIRED]``?",
            "Which year? ``[INPUT_REQUIRED]``",
            "Rules:\n* [INPUT_REQUIRED] asks the peer\n* the rest is a result",
            "- [INPUT_REQUIRED] asks the peer",
            "Like this:\n\n    [INPUT_REQUIRED] Which year?\n",
            "Like this:\n\n\t[INPUT_REQUIRED] Which year?",
            "Like this:\n\n```\n[INPUT_REQUIRED] Which year?\n```",
            "Like this:\n\n~~~text\n  [INPUT_REQUIRED] Which year?\n~~~\nDone.",
            "Which year?\n```\n[INPUT_REQUIRED]",
            "The answer is 42.",
            "**[INPUT_REQUIRED]**",
            "  [INPUT_REQUIRED]  ",
            "Which year?",
        ] {
            assert_eq!(q(r), None, "{r}");
        }
        // A real use beside a quoted one still asks.
        assert_eq!(
            q("```\n[INPUT_REQUIRED]\n```\n[INPUT_REQUIRED] Which year?"),
            some("```\n[INPUT_REQUIRED]\n```\nWhich year?")
        );

        let completed = |reply: &str| {
            TaskView::from_task(&json!({"id": "t", "contextId": "c",
                "status": {"state": "TASK_STATE_COMPLETED"},
                "artifacts": [{"artifactId": "a", "parts": [{"text": reply}]}]}))
            .unwrap()
        };
        let u = completed("**[INPUT_REQUIRED]** Which year?").to_update();
        assert_eq!(u.state, RuntimeState::InputRequired);
        assert_eq!(u.artifacts, Vec::new());
        let m = u.message.unwrap();
        assert_eq!(m.parts[0].text.as_deref(), Some("Which year?"));
        assert_eq!(
            completed("The answer is 42.").to_update().state,
            RuntimeState::Completed
        );
        // Not shown as a partial result before the final state.
        let mut v = TaskView::empty("t".into(), "c".into());
        v.apply_frame(
            &json!({"statusUpdate": {"taskId": "t", "status": {"state": "TASK_STATE_WORKING"}}}),
        )
        .unwrap();
        v.apply_frame(&json!({"artifactUpdate": {"taskId": "t", "artifact": {"artifactId": "x", "parts": [{"text": "Which year? [INPUT_REQUIRED]"}]}}}))
            .unwrap();
        assert_eq!(v.to_update().artifacts, Vec::new());
        v.apply_frame(
            &json!({"statusUpdate": {"taskId": "t", "status": {"state": "TASK_STATE_COMPLETED"}}}),
        )
        .unwrap();
        assert_eq!(v.to_update().state, RuntimeState::InputRequired);
    }

    #[test]
    fn frames_accumulate_into_a_view() {
        let mut v = TaskView::empty("t".into(), "c".into());
        v.apply_frame(&json!({"task": {"id": "t", "contextId": "c", "status": {"state": "TASK_STATE_SUBMITTED"}}}))
            .unwrap();
        v.apply_frame(
            &json!({"statusUpdate": {"taskId": "t", "status": {"state": "TASK_STATE_WORKING"}}}),
        )
        .unwrap();
        v.apply_frame(&json!({"artifactUpdate": {"taskId": "t", "artifact": {"artifactId": "x", "parts": [{"text": "hi"}]}}}))
            .unwrap();
        v.apply_frame(
            &json!({"statusUpdate": {"taskId": "other", "status": {"state": "TASK_STATE_FAILED"}}}),
        )
        .unwrap();
        assert_eq!(v.state, RuntimeState::Working);
        v.apply_frame(
            &json!({"statusUpdate": {"taskId": "t", "status": {"state": "TASK_STATE_COMPLETED"}}}),
        )
        .unwrap();
        let u = v.to_update();
        assert_eq!(u.state, RuntimeState::Completed);
        assert_eq!(u.artifacts.len(), 1);
        assert!(!v.is_empty_completed());
        let empty = TaskView::from_task(
            &json!({"id": "t", "contextId": "c", "status": {"state": "TASK_STATE_COMPLETED"}}),
        )
        .unwrap();
        assert!(empty.is_empty_completed());
    }

    /// #39: what Hermes `b5f15a6` sent for a turn whose provider was not
    /// configured (gateway exception path), and for a model that kept
    /// failing (agent-failed path), both `COMPLETED`.
    #[test]
    fn hermes_failed_turn_replies_are_failures() {
        let completed = |reply: &str| {
            TaskView::from_task(&json!({"id": "t", "contextId": "c",
                "status": {"state": "TASK_STATE_COMPLETED",
                    "message": {"role": "ROLE_AGENT", "parts": [{"text": reply}]}},
                "artifacts": [{"artifactId": "a", "parts": [{"text": reply}]}]}))
            .unwrap()
        };
        let not_configured = "\u{26a0}\u{fe0f} Something went wrong and I couldn't finish this reply.\nUse /retry to try again, or /new to start a fresh conversation. Technical details are in the gateway log (`hermes logs`).\n\nThis turn did not complete. Some actions may already have run; verify their effects before resending.";
        let model_failed = "custom returned a server error on all 3 attempts \u{2014} it looks temporarily unavailable. Wait a minute and send /retry.\n\nYour request was not processed. Send it again if you still want me to carry it out.";
        for r in [not_configured, model_failed, text::FAILED_TURN_NOTICES[0]] {
            let v = completed(r);
            assert!(v.is_failed_turn(), "{r}");
            let u = v.to_update();
            assert_eq!(u.state, RuntimeState::Failed(RuntimeFailure::Error));
            assert!(u.artifacts.is_empty() && u.message.is_none());
        }
        // Status text only (no artifact) counts too.
        let v = TaskView::from_task(&json!({"id": "t", "contextId": "c",
            "status": {"state": "TASK_STATE_COMPLETED",
                "message": {"parts": [{"text": model_failed}]}}}))
        .unwrap();
        assert!(v.is_failed_turn());
        // A real answer that quotes the notice, or runs it into its own
        // sentence, is still an answer.
        for r in [
            format!(
                "Hermes says \"{}\" when a turn fails.",
                text::FAILED_TURN_NOTICES[1]
            ),
            format!("Note: {}", text::FAILED_TURN_NOTICES[0]),
            "The answer is 42.".to_owned(),
        ] {
            let v = completed(&r);
            assert!(!v.is_failed_turn(), "{r}");
            assert_eq!(v.to_update().state, RuntimeState::Completed);
        }
        // Only a COMPLETED turn is remapped.
        let v = TaskView::from_task(&json!({"id": "t", "contextId": "c",
            "status": {"state": "TASK_STATE_INPUT_REQUIRED",
                "message": {"parts": [{"text": model_failed}]}}}))
        .unwrap();
        assert!(!v.is_failed_turn());
    }

    /// #39 S7: what Hermes `b5f15a6` sent, `COMPLETED`, for a resubmission
    /// landing in the conversation whose turn its gateway lost in a SIGKILL.
    const PAUSED_LOST_TURN: &str = "\u{23f8}\u{fe0f} This conversation is paused: a previous turn did not finish when Hermes restarted, and only you know whether to send it again. Your message is saved. Send /discard to drop the lost turn and continue (it is not re-run), or /reset to start a fresh conversation.";

    #[test]
    fn hermes_paused_notices_are_interruptions() {
        let completed = |reply: &str| {
            TaskView::from_task(&json!({"id": "t", "contextId": "c",
                "status": {"state": "TASK_STATE_COMPLETED"},
                "artifacts": [{"artifactId": "a", "parts": [{"text": reply}]}]}))
            .unwrap()
        };
        let slack = PAUSED_LOST_TURN.replace("Send /discard", "Send /hermes discard");
        let other = "\u{23f8}\u{fe0f} This conversation is paused: a queued message could not be re-authorized (profile_mismatch). Your message is saved but will not be answered here. Send /reset to start a fresh conversation, or ask the operator to resume this one.";
        let no_emoji = PAUSED_LOST_TURN.trim_start_matches(['\u{23f8}', '\u{fe0f}', ' ']);
        let bare_emoji = PAUSED_LOST_TURN.replace('\u{fe0f}', "");
        for r in [PAUSED_LOST_TURN, &slack, other, no_emoji, &bare_emoji] {
            assert!(is_paused_text(r), "{r}");
            let v = completed(r);
            assert_eq!(v.notice(), Some(GatewayNotice::Paused), "{r}");
            assert!(!v.is_failed_turn());
            let u = v.to_update();
            assert_eq!(u.state, PAUSED, "{r}");
            assert!(u.artifacts.is_empty() && u.message.is_none());
        }
        // As the status message only, too.
        let v = TaskView::from_task(&json!({"id": "t", "contextId": "c",
            "status": {"state": "TASK_STATE_COMPLETED",
                "message": {"parts": [{"text": PAUSED_LOST_TURN}]}}}))
        .unwrap();
        assert_eq!(v.to_update().state, PAUSED);
        // A real answer that quotes the notice, or only starts like it, is
        // still an answer; and only COMPLETED is remapped.
        for r in [
            format!("Hermes said: \"{PAUSED_LOST_TURN}\""),
            format!("{PAUSED_LOST_TURN} Anyway, the answer is 42."),
            "This conversation is paused: lunch break.".to_owned(),
            "The answer is 42.".to_owned(),
        ] {
            assert!(!is_paused_text(&r), "{r}");
            assert_eq!(completed(&r).to_update().state, RuntimeState::Completed);
        }
        let v = TaskView::from_task(&json!({"id": "t", "contextId": "c",
            "status": {"state": "TASK_STATE_INPUT_REQUIRED",
                "message": {"parts": [{"text": PAUSED_LOST_TURN}]}}}))
        .unwrap();
        assert_eq!(v.notice(), None);
        assert_eq!(v.to_update().state, RuntimeState::InputRequired);
    }

    const PAUSED: RuntimeState =
        RuntimeState::Failed(RuntimeFailure::Interrupted(Interruption::ContextPaused));

    /// The gateway's other notices (`gateway/session_ingress.py` at
    /// `b5f15a6`, verbatim) and what each becomes.
    #[test]
    fn hermes_gateway_notices_are_not_results() {
        let deferred = RuntimeState::Failed(RuntimeFailure::Interrupted(Interruption::Deferred));
        let cases = [
            (
                "\u{23f3} Hermes is restarting \u{2014} your message is saved and will be answered when it is back.",
                GatewayNotice::Deferred,
                deferred,
            ),
            (
                "\u{23f3} Your message is saved and will be answered when the work running in this conversation finishes.",
                GatewayNotice::Deferred,
                deferred,
            ),
            (
                "\u{23f3} Too many messages are already waiting in this conversation; send this again after the current reply.",
                GatewayNotice::QueueFull,
                RuntimeState::Failed(RuntimeFailure::RateLimited),
            ),
            (
                "\u{26a0}\u{fe0f} Hermes did not answer this message (stale_generation): the conversation it was queued for moved, so it was dropped. Send it again to continue.",
                GatewayNotice::Dropped,
                RuntimeState::Failed(RuntimeFailure::Error),
            ),
            (
                "\u{26a0}\u{fe0f} Hermes refused this message (invalid_params: text), so it was not saved or answered. Ask the operator to check gateway.log.",
                GatewayNotice::Refused,
                RuntimeState::Rejected,
            ),
        ];
        for (reply, notice, state) in cases {
            assert_eq!(gateway_notice(reply), Some(notice), "{reply}");
            let v = TaskView::from_task(&json!({"id": "t", "contextId": "c",
                "status": {"state": "TASK_STATE_COMPLETED"},
                "artifacts": [{"artifactId": "a", "parts": [{"text": reply}]}]}))
            .unwrap();
            let u = v.to_update();
            assert_eq!(u.state, state, "{reply}");
            assert!(u.artifacts.is_empty() && u.message.is_none());
            // Before the final state it is no partial result either.
            let mut w = TaskView::empty("t".into(), "c".into());
            w.apply_frame(&json!({"artifactUpdate": {"taskId": "t", "contextId": "c",
                "artifact": {"artifactId": "a", "parts": [{"text": reply}]}}}))
                .unwrap();
            assert!(w.to_update().artifacts.is_empty(), "{reply}");
        }
        assert!(Interruption::Deferred.runtime_may_continue());
        assert!(!Interruption::ContextPaused.runtime_may_continue());
        // Answers that only look like them stay answers.
        for r in [
            "Hermes is restarting soon.",
            "\u{23f3} Too many messages are already waiting in this conversation; send this again after the current reply. Meanwhile: 42.",
            "Hermes did not answer this message (x): it was busy.",
            "I read that \"Hermes refused this message (x), so it was not saved or answered. Ask the operator to check gateway.log.\"",
        ] {
            assert_eq!(gateway_notice(r), None, "{r}");
        }
    }

    /// Hermes sends the reply's artifact before the final state: a notice
    /// is not shown as a partial result while the task is still WORKING.
    #[test]
    fn a_notice_artifact_before_the_final_state_is_not_a_partial_result() {
        for notice in [PAUSED_LOST_TURN, text::FAILED_TURN_NOTICES[0]] {
            let mut v = TaskView::empty("t".into(), "c".into());
            v.apply_frame(&json!({"statusUpdate": {"taskId": "t", "contextId": "c",
                "status": {"state": "TASK_STATE_WORKING"}}}))
                .unwrap();
            v.apply_frame(&json!({"artifactUpdate": {"taskId": "t", "contextId": "c",
                "artifact": {"artifactId": "a", "parts": [{"text": notice}]}}}))
                .unwrap();
            let u = v.to_update();
            assert_eq!(u.state, RuntimeState::Working);
            assert!(u.artifacts.is_empty(), "{notice}");
        }
        let mut v = TaskView::empty("t".into(), "c".into());
        v.apply_frame(&json!({"artifactUpdate": {"taskId": "t", "contextId": "c",
            "artifact": {"artifactId": "a", "parts": [{"text": "The answer is 42."}]}}}))
            .unwrap();
        assert_eq!(v.to_update().artifacts.len(), 1);
    }

    #[test]
    fn anti_loop_is_recognised() {
        let v = TaskView::from_task(&json!({"id": "t", "contextId": "c", "status": {
            "state": "TASK_STATE_REJECTED",
            "message": {"parts": [{"text": "Anti-loop protection: context c exceeded 5 turns. Start a new context or increase A2A_MAX_PINGPONG_TURNS."}]}}}))
        .unwrap();
        assert!(v.is_anti_loop());
        assert_eq!(v.to_update().state, RuntimeState::Rejected);
    }
}
