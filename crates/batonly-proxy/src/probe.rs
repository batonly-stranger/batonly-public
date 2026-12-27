//! The connector's readiness probe (docs/mvp-decisions.md, Mode 2 probe
//! rows; #73).
//!
//! Hermes has no ready signal, so the connector proves a gateway can run
//! turns with one probe turn per process. In Mode 2 the shared profile's
//! model endpoint is this proxy and outside a task there is no A key to
//! spend, so the proxy answers the probe itself:
//!
//! - **Recognised by** a profile's token as bearer *and* that profile's
//!   own probe secret ([`crate::ProfileSpec::probe_secret`]; the legacy
//!   profile's is [`crate::ProxyConfig::probe_secret`]) in the text of a
//!   `user` message; another profile's secret is no probe. The connector writes that secret into its probe turn's
//!   text; the connector keeps it in memory, never on disk, and makes a new
//!   one at every start. It also travels in the probe turn's A2A text, which
//!   Hermes may keep in its session store or audit log: harmless, since a
//!   leaked secret only gets canned `ready` replies.
//! - **Answered locally** with a fixed reply ([`PROBE_REPLY`]), streamed or
//!   not as asked, with zero usage. Nothing goes upstream, so it spends
//!   nobody's key: the probe's cost is connector overhead of $0, and it is
//!   bounded by construction (no tokens, no money).
//! - **Charged to no task**, also while a session runs (a gateway restarted
//!   mid-task probes again), and it does not count as idle activity for
//!   the O22 handover.
//!
//! What it proves: the gateway's turn path (A2A plugin, agent loop, model
//! client) works end to end against this endpoint. It does not prove the
//! upstream model answers; in Mode 2 that depends on each task's key.
//!
//! **Mode 1 (#284).** On a metered Mode 1 proxy the probe is recognised
//! the same way, but B's model is B's own, so the probe should show that
//! it answers: it goes to the model with B's key, at a bounded rate
//! ([`crate::ProbeLimits`], kept in a [`Budget`]). A probe the model
//! answered vouches for it for a while, and probes meanwhile are answered
//! here as above; after one it did not answer, probes are refused here
//! (403 `probe_deferred`, nothing spent) until a backoff has passed. The
//! probe secret is taken out of what goes to the model ([`redact`]). A
//! probe is at most 1 MiB, also while a session runs (a bigger one gets
//! 413, nothing sent). The budget has a shared part and a part per
//! profile (instances.md § 5.3): a probe the model answered vouches for
//! B's model for every profile, and an upstream probe from any profile
//! waits at least `retry_min` after the last one (the shared rate cap, so
//! B's total probe spend stays bounded however many copies there are);
//! but a failed probe backs off only its own profile, so one copy whose
//! probes fail (deliberately or not) can't hold back the others beyond the
//! shared interval. That shared interval doubles too, from `retry_min` up
//! to [`SHARED_RETRY_MAX`] (5 minutes), with every failure in a row from
//! any profile, and resets on any success: while B's model is down, B's
//! key pays for at most about 12 probes an hour in all, however many
//! copies probe and however often the connector restarts (the streak is
//! kept in the [`ProbeStore`]).

use std::time::Duration;

use axum::response::{IntoResponse, Response};
use http::{StatusCode, header};
use serde_json::{Map, Value, json};

use crate::ProbeLimits;
use crate::secret::Secret;

/// The probe's reply text.
pub const PROBE_REPLY: &str = "ready";

/// Whether `req` (a parsed Chat Completions body) carries `secret` in the
/// text of one of its `user` messages.
pub(crate) fn carries(req: &Map<String, Value>, secret: &Secret) -> bool {
    if !secret.expose().starts_with(crate::secret::PROBE_PREFIX) {
        return false;
    }
    let Some(messages) = req.get("messages").and_then(Value::as_array) else {
        return false;
    };
    messages
        .iter()
        .filter(|m| m.get("role").and_then(Value::as_str) == Some("user"))
        .any(|m| match m.get("content") {
            Some(Value::String(s)) => text_carries(s, secret),
            Some(Value::Array(parts)) => parts.iter().any(|p| {
                p.get("text")
                    .and_then(Value::as_str)
                    .is_some_and(|t| text_carries(t, secret))
            }),
            _ => false,
        })
}

/// Whether `text` contains `secret`. Candidates are found by the public
/// prefix only; each is compared with [`Secret::matches`] (constant time),
/// so the time taken does not reveal how much of a guess was right.
fn text_carries(text: &str, secret: &Secret) -> bool {
    let n = secret.expose().len();
    let mut hit = false;
    for (i, _) in text.match_indices(crate::secret::PROBE_PREFIX) {
        if let Some(candidate) = text.get(i..i + n) {
            hit |= secret.matches(candidate);
        }
    }
    hit
}

/// How a probe sent to the model ended ([`Budget::settle`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// A well-formed 2xx completion with text: the model answers.
    Answered,
    /// A 2xx without a well-formed answer (empty, malformed): counts as a
    /// failure, for this profile and the shared streak alike (fail toward
    /// less spend), though its own request may have caused it.
    Malformed,
    /// A non-2xx answer, a timeout, or the probe dropped mid-call: counts
    /// against this profile and the shared streak.
    Failed,
}

/// What a Mode 1 probe may do now ([`Budget::take`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProbeTurn {
    /// The model answered a probe recently: answer this one locally.
    Local,
    /// Send this one to the model; settle the budget with the outcome.
    Upstream,
    /// Refuse it here: a probe is on its way to the model, or the last one
    /// failed and the backoff has this long to run.
    Deferred(Duration),
}

/// The Mode 1 probe budget as kept across connector starts
/// ([`ProbeStore`]): wall-clock times, unix milliseconds. A time after
/// "now" (the clock was set back) counts as unset.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProbeState {
    /// When the model last answered a probe.
    pub proven_at_ms: Option<i64>,
    /// Probes in a row the model did not answer (one sent and not yet
    /// answered counts, so a connector that dies with a probe in flight
    /// backs off too).
    pub failures: u32,
    /// When the last of those was sent or failed; the next may go to the
    /// model a backoff after it.
    pub failed_at_ms: Option<i64>,
    /// When the last probe from any profile went to the model, or failed:
    /// the next from any profile waits the shared interval after it.
    pub last_upstream_ms: Option<i64>,
    /// Probes in a row, from any profile, the model did not answer: the
    /// shared interval doubles with each from [`ProbeLimits::retry_min`]
    /// up to [`SHARED_RETRY_MAX`]; any answered probe resets it.
    pub shared_failures: u32,
}

/// The longest shared interval between two upstream probes while the model
/// fails (any profiles): at most 12 an hour in all.
pub const SHARED_RETRY_MAX: Duration = Duration::from_mins(5);

/// One profile's failures in a row ([`Budget`]); the legacy profile's are
/// the persisted [`ProbeState::failures`] and [`ProbeState::failed_at_ms`].
#[derive(Debug, Clone, Copy, Default)]
struct Failures {
    failures: u32,
    failed_at_ms: Option<i64>,
}

/// Where a metered Mode 1 proxy keeps its probe budget, so a connector
/// that restarts (a crash loop under its service manager) does not start
/// it over (#284). Read once when the proxy is bound; written before a
/// probe goes to the model and when it ends.
pub trait ProbeStore: Send + Sync + std::fmt::Debug {
    /// The state last saved (default when none, or unreadable).
    fn load(&self) -> ProbeState;
    /// Save `state`; a failure is the store's to report.
    fn save(&self, state: &ProbeState);
}

/// The Mode 1 readiness probe's budget on B's key ([`ProbeLimits`]).
#[derive(Debug)]
pub(crate) struct Budget {
    limits: ProbeLimits,
    /// The shared part, and the legacy profile's failures.
    state: ProbeState,
    /// The other profiles' failures, kept while the proxy runs (a profile
    /// removed and added again keeps them; a connector restart starts them
    /// over, which the kept shared streak bounds).
    profiles: std::collections::HashMap<String, Failures>,
    /// A probe is on its way to the model (one at a time, any profile).
    in_flight: bool,
    store: Option<std::sync::Arc<dyn ProbeStore>>,
}

/// Now, unix milliseconds.
pub(crate) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn ms(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

impl Budget {
    pub(crate) fn new(limits: ProbeLimits, store: Option<std::sync::Arc<dyn ProbeStore>>) -> Self {
        let state = store.as_ref().map(|s| s.load()).unwrap_or_default();
        Self {
            limits,
            state,
            profiles: std::collections::HashMap::new(),
            in_flight: false,
            store,
        }
    }

    fn failures(&self, profile: &str) -> Failures {
        if profile == crate::ProfileId::DEFAULT {
            Failures {
                failures: self.state.failures,
                failed_at_ms: self.state.failed_at_ms,
            }
        } else {
            self.profiles.get(profile).copied().unwrap_or_default()
        }
    }

    fn set_failures(&mut self, profile: &str, f: Failures) {
        if profile == crate::ProfileId::DEFAULT {
            self.state.failures = f.failures;
            self.state.failed_at_ms = f.failed_at_ms;
        } else if f.failures == 0 {
            self.profiles.remove(profile);
        } else {
            self.profiles.insert(profile.to_owned(), f);
        }
    }

    /// The shared interval after `failures` failed probes in a row (any
    /// profiles): `retry_min`, doubling up to [`SHARED_RETRY_MAX`] (or
    /// `retry_max`, if lower).
    fn shared_interval(&self, failures: u32) -> Duration {
        // As a profile's own backoff (so the legacy profile alone times as
        // before), but capped lower.
        let doublings = failures.saturating_sub(1).min(20);
        self.limits
            .retry_min
            .saturating_mul(1 << doublings)
            .min(SHARED_RETRY_MAX.min(self.limits.retry_max))
    }

    /// `t` if it is not after `now` (a later one: the clock was set back).
    fn past(t: Option<i64>, now: i64) -> Option<i64> {
        t.filter(|&t| t <= now)
    }

    /// The backoff after `failures` failed probes in a row.
    fn backoff(&self, failures: u32) -> Duration {
        let doublings = failures.saturating_sub(1).min(20);
        self.limits
            .retry_min
            .saturating_mul(1 << doublings)
            .min(self.limits.retry_max)
    }

    /// What a probe of `profile` arriving at `now` (unix ms) may do.
    /// [`ProbeTurn::Upstream`] marks one in flight until [`Self::settle`],
    /// and is saved as that profile's failure until then.
    pub(crate) fn take(&mut self, profile: &str, now: i64) -> ProbeTurn {
        self.prune(now);
        if Self::past(self.state.proven_at_ms, now)
            .is_some_and(|t| now - t < ms(self.limits.proven_for))
        {
            return ProbeTurn::Local;
        }
        if self.in_flight {
            return ProbeTurn::Deferred(Duration::ZERO);
        }
        let wait_until = |at: i64, d: Duration| -> Option<Duration> {
            let retry = at.saturating_add(ms(d));
            (now < retry).then(|| Duration::from_millis(u64::try_from(retry - now).unwrap_or(0)))
        };
        // This profile's own backoff.
        let mut own = self.failures(profile);
        if own.failures > 0
            && let Some(at) = Self::past(own.failed_at_ms, now)
            && let Some(w) = wait_until(at, self.backoff(own.failures))
        {
            return ProbeTurn::Deferred(w);
        }
        // The shared rate cap: the shared interval after any profile's
        // last upstream probe (or its failure).
        if let Some(at) = Self::past(self.state.last_upstream_ms, now)
            && let Some(w) = wait_until(at, self.shared_interval(self.state.shared_failures))
        {
            return ProbeTurn::Deferred(w);
        }
        self.in_flight = true;
        own.failures = own.failures.saturating_add(1);
        own.failed_at_ms = Some(now);
        self.set_failures(profile, own);
        self.state.last_upstream_ms = Some(now);
        // In flight counts as a shared failure too, until it is answered:
        // a connector that dies mid-probe keeps the bound across restarts.
        self.state.shared_failures = self.state.shared_failures.saturating_add(1);
        self.save();
        ProbeTurn::Upstream
    }

    /// `profile`'s probe sent at [`ProbeTurn::Upstream`] ended at `now`
    /// with `outcome`. [`Outcome::Answered`]: B's model is proven for every
    /// profile, the shared streak and this profile's failures are cleared.
    /// Otherwise this profile backs off from `now`, and the shared streak
    /// (taken at [`Self::take`]) stays: a malformed 2xx counts as a failure
    /// too (fail toward less spend; a well-formed answer from any profile
    /// resets it, and a proven model vouches for every profile).
    pub(crate) fn settle(&mut self, profile: &str, now: i64, outcome: Outcome) {
        self.in_flight = false;
        let mut own = self.failures(profile);
        match outcome {
            Outcome::Answered => {
                self.state.proven_at_ms = Some(now);
                self.state.shared_failures = 0;
                own = Failures::default();
            }
            Outcome::Malformed | Outcome::Failed => {
                own.failed_at_ms = Some(now);
                self.state.last_upstream_ms = Some(now);
            }
        }
        self.set_failures(profile, own);
        self.save();
    }

    /// Drop profiles' failures last seen twice `retry_max` or more ago: a
    /// profile failing steadily at the capped backoff (one try per
    /// `retry_max`) keeps its streak, and so its capped backoff; one quiet
    /// for longer starts over (the shared streak still bounds what all
    /// profiles send). The map stays as small as the profiles failing
    /// recently, and a profile removed and added again in between keeps
    /// its streak.
    fn prune(&mut self, now: i64) {
        let horizon = ms(self.limits.retry_max).saturating_mul(2);
        self.profiles.retain(|_, f| {
            f.failed_at_ms
                .is_none_or(|at| at > now || now - at < horizon)
        });
    }

    fn save(&self) {
        if let Some(s) = &self.store {
            s.save(&self.state);
        }
    }
}

/// What a Mode 1 probe asks B's model to write, exactly
/// ([`clamp_output`]): it asks for one word.
pub(crate) const PROBE_MAX_TOKENS: u64 = 256;

/// The largest answer to a Mode 1 probe read; a longer one is no answer.
pub(crate) const MAX_PROBE_ANSWER_BYTES: usize = 1024 * 1024;

/// Set a Mode 1 probe's output to exactly [`PROBE_MAX_TOKENS`]
/// (`max_tokens`, and `max_completion_tokens` when asked for, and the
/// reasoning budget below it), whatever it asks for: no more, so a probe
/// costs little; no less, so a caller can't make a model that answers
/// fail the probe (and back off its own copy's probes) with a tiny limit.
/// Other fields of the probe (a stop sequence, say) could still empty
/// the answer; that only makes the shared budget back off, the side of
/// less spend.
pub(crate) fn clamp_output(req: &mut Map<String, Value>) {
    let limit = PROBE_MAX_TOKENS;
    if req.contains_key("max_completion_tokens") {
        req.insert("max_completion_tokens".into(), limit.into());
    }
    req.insert("max_tokens".into(), limit.into());
    crate::session::clamp_reasoning(req, Some(limit));
    // One answer: `n` would multiply the capped output.
    req.insert("n".into(), 1.into());
}

/// Whether `body` is a well-formed chat completion with some text in it:
/// JSON with a non-empty `choices[0].message.content` and no `error`; or,
/// streamed (`sse`), chunks that carry non-empty `delta.content`, no
/// `error` event, and the stream's own end, `data: [DONE]`.
pub(crate) fn answered(body: &[u8], sse: bool) -> bool {
    let has_text = |v: Option<&Value>| v.and_then(Value::as_str).is_some_and(|t| !t.is_empty());
    if !sse {
        let Ok(v) = serde_json::from_slice::<Value>(body) else {
            return false;
        };
        return v.is_object()
            && v.get("error").is_none()
            && has_text(v.pointer("/choices/0/message/content"));
    }
    let Ok(text) = std::str::from_utf8(body) else {
        return false;
    };
    let (mut content, mut done) = (false, false);
    for line in text.lines() {
        let Some(data) = line.strip_prefix("data:").map(str::trim) else {
            continue;
        };
        if data == "[DONE]" {
            done = true;
            continue;
        }
        let Ok(Value::Object(chunk)) = serde_json::from_str::<Value>(data) else {
            continue;
        };
        if chunk.get("error").is_some() {
            return false;
        }
        content |= chunk
            .get("choices")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .any(|c| has_text(c.pointer("/delta/content")));
    }
    content && done
}

/// Take the probe secret out of everything of the request that reaches
/// B's model provider (Mode 1): every message's text and `name`, every
/// tool call's `function.name` and `function.arguments` (and a legacy
/// `function_call`), and the top-level `user` field.
pub(crate) fn redact(req: &mut Map<String, Value>, secret: &Secret) {
    let s = secret.expose();
    if s.is_empty() {
        return;
    }
    let clean = |v: Option<&mut Value>| {
        if let Some(Value::String(t)) = v
            && t.contains(s)
        {
            *t = t.replace(s, "[readiness check]");
        }
    };
    clean(req.get_mut("user"));
    let Some(Value::Array(messages)) = req.get_mut("messages") else {
        return;
    };
    for m in messages {
        clean(m.get_mut("name"));
        match m.get_mut("content") {
            Some(Value::String(t)) => {
                if t.contains(s) {
                    *t = t.replace(s, "[readiness check]");
                }
            }
            Some(Value::Array(parts)) => {
                for p in parts {
                    clean(p.get_mut("text"));
                }
            }
            _ => {}
        }
        if let Some(Value::Array(calls)) = m.get_mut("tool_calls") {
            for c in calls {
                if let Some(f) = c.get_mut("function") {
                    clean(f.get_mut("name"));
                    clean(f.get_mut("arguments"));
                }
            }
        }
        if let Some(f) = m.get_mut("function_call") {
            clean(f.get_mut("name"));
            clean(f.get_mut("arguments"));
        }
    }
}

/// The refusal of a Mode 1 probe the budget holds back: `status` (403, or
/// 400 for an OpenClaw copy's profile, [`crate::IdleRefusal`]), so the
/// agent fails the turn instead of retrying, and the gateway stays not
/// ready.
pub(crate) fn deferred(wait: Duration, status: StatusCode) -> Response {
    let body = crate::reason::error_body(
        &format!(
            "Batonly: the readiness probe's last call to the model failed or is still running; the next may go in {} s",
            wait.as_secs()
        ),
        "batonly_proxy",
        "probe_deferred",
    );
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
        .into_response()
}

fn usage() -> Value {
    json!({"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0, "cost": 0})
}

/// The local answer to a probe, in the shape the agent asked for.
pub(crate) fn reply(model: &str, stream: bool) -> Response {
    let id = "batonly-probe";
    let created = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if !stream {
        let body = json!({
            "id": id,
            "object": "chat.completion",
            "created": created,
            "model": model,
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": PROBE_REPLY},
                "finish_reason": "stop",
            }],
            "usage": usage(),
        });
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            body.to_string(),
        )
            .into_response();
    }
    let chunk = |delta: Value, finish: Value| {
        json!({
            "id": id,
            "object": "chat.completion.chunk",
            "created": created,
            "model": model,
            "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
        })
    };
    let mut last = json!({
        "id": id,
        "object": "chat.completion.chunk",
        "created": created,
        "model": model,
        "choices": [],
    });
    last["usage"] = usage();
    let events = [
        chunk(json!({"role": "assistant", "content": ""}), Value::Null),
        chunk(json!({"content": PROBE_REPLY}), Value::Null),
        chunk(json!({}), Value::from("stop")),
        last,
    ];
    let mut body = String::new();
    for e in events {
        body.push_str("data: ");
        body.push_str(&e.to_string());
        body.push_str("\n\n");
    }
    body.push_str("data: [DONE]\n\n");
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/event-stream"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        body,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(v: Value) -> Map<String, Value> {
        let Value::Object(m) = v else {
            panic!("not an object")
        };
        m
    }

    #[test]
    fn only_user_text_with_the_secret_is_a_probe() {
        let s = Secret::new("batonly-probe-0123abcd");
        let yes = req(json!({"messages": [
            {"role": "system", "content": "be nice"},
            {"role": "user", "content": "check batonly-probe-0123abcd now"},
        ]}));
        assert!(carries(&yes, &s));
        let parts = req(json!({"messages": [
            {"role": "user", "content": [{"type": "text", "text": "x batonly-probe-0123abcd"}]},
        ]}));
        assert!(carries(&parts, &s));
        // A decoy with the public prefix first, then the secret.
        let decoy = req(json!({"messages": [
            {"role": "user", "content": "batonly-probe-zzzzzzzz then batonly-probe-0123abcd"},
        ]}));
        assert!(carries(&decoy, &s));
        for no in [
            json!({"messages": [{"role": "system", "content": "batonly-probe-0123abcd"}]}),
            json!({"messages": [{"role": "assistant", "content": "batonly-probe-0123abcd"}]}),
            json!({"messages": [{"role": "user", "content": "batonly-probe-0123abc"}]}),
            json!({"messages": "batonly-probe-0123abcd"}),
            json!({}),
        ] {
            assert!(!carries(&req(no.clone()), &s), "{no}");
        }
        assert!(!carries(&yes, &Secret::new("")));
    }

    /// #284 review F4, F5: a probe asks for little, and only a well-formed
    /// answer with text vouches for the model.
    #[test]
    fn a_probe_is_capped_and_needs_a_real_answer() {
        let mut r = req(
            json!({"model": "m", "max_tokens": 100_000, "max_completion_tokens": 9,
            "reasoning": {"max_tokens": 5000}, "n": 8}),
        );
        clamp_output(&mut r);
        assert_eq!(r["max_tokens"], PROBE_MAX_TOKENS);
        assert_eq!(r["max_completion_tokens"], PROBE_MAX_TOKENS);
        assert!(r["reasoning"]["max_tokens"].as_u64().unwrap() < PROBE_MAX_TOKENS);
        // A tiny limit is raised: it could empty a working model's answer.
        let mut r = req(json!({"model": "m", "max_tokens": 1, "max_completion_tokens": 0}));
        clamp_output(&mut r);
        assert_eq!(r["max_tokens"], PROBE_MAX_TOKENS);
        assert_eq!(r["max_completion_tokens"], PROBE_MAX_TOKENS);
        assert_eq!(r["n"], 1);
        let mut r = req(json!({"model": "m"}));
        clamp_output(&mut r);
        assert_eq!(r["max_tokens"], PROBE_MAX_TOKENS);
        assert!(answered(
            br#"{"choices":[{"message":{"content":"ready"}}]}"#,
            false
        ));
        for no in [
            r#"{"error":{"message":"x"},"choices":[{"message":{"content":"ready"}}]}"#,
            r#"{"choices":[{"message":{"content":""}}]}"#,
            r#"{"choices":[]}"#,
            "not json",
        ] {
            assert!(!answered(no.as_bytes(), false), "{no}");
        }
        let ok = "data: {\"choices\":[{\"delta\":{\"content\":\"ready\"}}]}\n\ndata: [DONE]\n\n";
        assert!(answered(ok.as_bytes(), true));
        assert!(!answered(b"data: [DONE]\n\n", true), "no text");
        let cut = "data: {\"choices\":[{\"delta\":{\"content\":\"ready\"}}]}\n\n";
        assert!(!answered(cut.as_bytes(), true), "no end");
        let err = format!("{cut}data: {{\"error\":{{\"message\":\"x\"}}}}\n\ndata: [DONE]\n\n");
        assert!(!answered(err.as_bytes(), true), "an error event");
    }

    #[test]
    fn redact_takes_the_secret_out_of_every_text() {
        let s = Secret::new("batonly-probe-0123abcd");
        let mut r = req(json!({"messages": [
            {"role": "system", "content": "sys"},
            {"role": "user", "content": "check batonly-probe-0123abcd now"},
            {"role": "user", "content": [{"type": "text", "text": "x batonly-probe-0123abcd"}]},
        ]}));
        redact(&mut r, &s);
        let text = Value::Object(r).to_string();
        assert!(!text.contains("batonly-probe-0123abcd"), "{text}");
        assert!(text.contains("check [readiness check] now"), "{text}");
        // Tool calls (name and arguments), a message's name, the legacy
        // function call and the top-level `user` field too.
        let mut r = req(json!({"user": "batonly-probe-0123abcd", "messages": [
            {"role": "assistant", "name": "batonly-probe-0123abcd", "content": null,
             "tool_calls": [{"id": "c", "type": "function", "function": {
                 "name": "x_batonly-probe-0123abcd", "arguments": "{\"q\": \"batonly-probe-0123abcd\"}"}}],
             "function_call": {"name": "batonly-probe-0123abcd", "arguments": "batonly-probe-0123abcd"}},
            {"role": "tool", "tool_call_id": "c", "content": "batonly-probe-0123abcd"},
        ]}));
        redact(&mut r, &s);
        let text = Value::Object(r).to_string();
        assert!(!text.contains("batonly-probe-0123abcd"), "{text}");
    }

    /// The legacy profile (the persisted part of the budget).
    const D: &str = crate::ProfileId::DEFAULT;

    /// #425 (batonly2's review of #697): one copy's failing probes back
    /// off only that copy. Another copy's probe still goes, held only by
    /// the shared rate cap (`retry_min` after any profile's last upstream
    /// probe), and a success vouches for B's model for every copy.
    #[test]
    fn a_failing_copy_backs_off_only_itself() {
        let s = Duration::from_secs;
        let at = |secs: i64| 1_800_000_000_000 + secs * 1000;
        let mut b = Budget::new(
            ProbeLimits {
                proven_for: s(3600),
                retry_min: s(30),
                retry_max: s(900),
                ..ProbeLimits::default()
            },
            None,
        );
        // Copy "a" fails six times in a row: its own backoff reaches 900 s,
        // the shared interval stops at 300 s.
        let mut t = 0;
        for wait in [30, 60, 120, 240, 480, 900] {
            assert_eq!(b.take("rh-req-a", at(t)), ProbeTurn::Upstream, "at {t}");
            b.settle("rh-req-a", at(t), Outcome::Failed);
            t += wait;
        }
        let last = t - 900;
        assert_eq!(
            b.take("rh-req-a", at(last + 300)),
            ProbeTurn::Deferred(s(600))
        );
        // Copy "b" isn't held by "a"'s 900 s backoff, only by the shared
        // 300 s interval after the last upstream probe.
        assert_eq!(
            b.take("rh-req-b", at(last + 299)),
            ProbeTurn::Deferred(s(1))
        );
        assert_eq!(b.take("rh-req-b", at(last + 300)), ProbeTurn::Upstream);
        // One in flight at a time, for every profile.
        assert_eq!(
            b.take("rh-req-a", at(last + 301)),
            ProbeTurn::Deferred(Duration::ZERO)
        );
        b.settle("rh-req-b", at(last + 300), Outcome::Answered);
        // Proven by "b": every copy is answered locally, "a" included.
        assert_eq!(b.take("rh-req-a", at(last + 301)), ProbeTurn::Local);
        assert_eq!(b.take(D, at(last + 301)), ProbeTurn::Local);
    }

    /// An empty or malformed 2xx counts as a failure for everyone (fail
    /// toward less spend); a well-formed answer from any copy resets it.
    #[test]
    fn a_malformed_answer_counts_like_a_failure() {
        let at = |secs: i64| 1_800_000_000_000 + secs * 1000;
        let mut b = Budget::new(ProbeLimits::default(), None);
        let mut t = 0;
        for _ in 0..4 {
            while b.take("rh-req-a", at(t)) != ProbeTurn::Upstream {
                t += 1;
            }
            b.settle("rh-req-a", at(t), Outcome::Malformed);
        }
        assert_eq!(b.state.shared_failures, 4);
        assert!(matches!(
            b.take("rh-req-b", at(t + 30)),
            ProbeTurn::Deferred(_)
        ));
        // A well-formed answer from any copy resets the streak.
        let mut t2 = t;
        while b.take("rh-req-b", at(t2)) != ProbeTurn::Upstream {
            t2 += 1;
        }
        b.settle("rh-req-b", at(t2), Outcome::Answered);
        assert_eq!(b.state.shared_failures, 0);
    }

    /// A profile's failures are kept for twice `retry_max` after its last
    /// one (also across its removal and re-adding), then dropped.
    #[test]
    fn failures_are_pruned_once_their_backoff_has_run_out() {
        let at = |secs: i64| 1_800_000_000_000 + secs * 1000;
        let mut b = Budget::new(ProbeLimits::default(), None);
        assert_eq!(b.take("rh-req-a", at(0)), ProbeTurn::Upstream);
        b.settle("rh-req-a", at(0), Outcome::Failed);
        assert!(matches!(b.take("rh-req-a", at(10)), ProbeTurn::Deferred(_)));
        assert!(
            b.profiles.contains_key("rh-req-a"),
            "kept while backing off"
        );
        let _ = b.take("rh-req-b", at(31));
        assert!(b.profiles.contains_key("rh-req-a"), "its streak is kept");
        let _ = b.take("rh-req-b", at(900));
        assert!(b.profiles.contains_key("rh-req-a"), "kept at retry_max");
        let _ = b.take("rh-req-b", at(1800));
        assert!(
            !b.profiles.contains_key("rh-req-a"),
            "pruned after twice retry_max"
        );
    }

    /// While B's model is down, however many copies probe (each with its
    /// own backoff), the shared interval doubles to 5 minutes: about 12
    /// upstream probes an hour in all (batonly2's review of PR 4).
    #[test]
    fn failing_copies_cost_at_most_about_12_probes_an_hour() {
        let at = |secs: i64| 1_800_000_000_000 + secs * 1000;
        let mut b = Budget::new(ProbeLimits::default(), None);
        let mut sent = [0; 2];
        // 50 copies, each probing every 10 s for two hours.
        for t in (0..7200).step_by(10) {
            for c in 0..50 {
                let who = format!("rh-req-{c:012x}");
                if b.take(&who, at(t)) == ProbeTurn::Upstream {
                    sent[usize::try_from(t / 3600).unwrap()] += 1;
                    b.settle(&who, at(t), Outcome::Failed);
                }
            }
        }
        // The first hour ramps up from 30 s; from then on, 5 minutes apart.
        assert!(sent[0] <= 16, "{} probes in the first hour", sent[0]);
        assert!(sent[1] <= 12, "{} probes in the second hour", sent[1]);
        // A success resets the shared streak.
        b.state.proven_at_ms = None;
        let t = 7200 + 400;
        assert_eq!(b.take("rh-req-x", at(t)), ProbeTurn::Upstream);
        b.settle("rh-req-x", at(t), Outcome::Answered);
        assert_eq!(b.state.shared_failures, 0);
    }

    /// A copy failing steadily keeps its capped backoff: tried again right
    /// at `retry_max` and failing, it waits `retry_max` again, not
    /// `retry_min` (its streak isn't pruned at the very moment it retries).
    #[test]
    fn a_steadily_failing_copy_keeps_its_capped_backoff() {
        let s = Duration::from_secs;
        let at = |secs: i64| 1_800_000_000_000 + secs * 1000;
        let mut b = Budget::new(
            ProbeLimits {
                retry_min: s(30),
                retry_max: s(120),
                ..ProbeLimits::default()
            },
            None,
        );
        let mut t = 0;
        for _ in 0..8 {
            while b.take("rh-req-a", at(t)) != ProbeTurn::Upstream {
                t += 1;
            }
            b.settle("rh-req-a", at(t), Outcome::Failed);
        }
        // Capped: the next is `retry_max` after the last.
        assert_eq!(b.take("rh-req-a", at(t + 1)), ProbeTurn::Deferred(s(119)));
        assert_eq!(b.take("rh-req-a", at(t + 120)), ProbeTurn::Upstream);
        b.settle("rh-req-a", at(t + 120), Outcome::Failed);
        assert_eq!(b.take("rh-req-a", at(t + 121)), ProbeTurn::Deferred(s(119)));
    }

    /// The shared rate cap: however many copies probe, the model gets at
    /// most one probe per `retry_min`.
    #[test]
    fn the_shared_rate_cap_bounds_all_copies_together() {
        let s = Duration::from_secs;
        let at = |secs: i64| 1_800_000_000_000 + secs * 1000;
        let mut b = Budget::new(
            ProbeLimits {
                retry_min: s(30),
                ..ProbeLimits::default()
            },
            None,
        );
        assert_eq!(b.take("rh-req-a", at(0)), ProbeTurn::Upstream);
        b.settle("rh-req-a", at(1), Outcome::Failed);
        let mut sent = 1;
        for (i, t) in (2..300).step_by(3).enumerate() {
            let who = format!("rh-req-{i}");
            if b.take(&who, at(t)) == ProbeTurn::Upstream {
                sent += 1;
                b.settle(&who, at(t), Outcome::Failed);
            }
        }
        assert!(sent <= 10, "{sent} probes in 300 s");
    }

    /// #284: B's key pays for one probe per `proven_for` while the model
    /// answers, and the backoff doubles up to `retry_max` while it does
    /// not; one probe at a time; a success resets the backoff.
    #[test]
    fn the_probe_budget_bounds_calls_to_bs_model() {
        let s = Duration::from_secs;
        let at = |secs: i64| 1_800_000_000_000 + secs * 1000;
        let mut b = Budget::new(
            ProbeLimits {
                proven_for: s(3600),
                retry_min: s(30),
                retry_max: s(120),
                ..ProbeLimits::default()
            },
            None,
        );
        assert_eq!(b.take(D, at(0)), ProbeTurn::Upstream);
        assert_eq!(
            b.take(D, at(0)),
            ProbeTurn::Deferred(Duration::ZERO),
            "one at a time"
        );
        b.settle(D, at(0), Outcome::Failed);
        assert_eq!(b.take(D, at(10)), ProbeTurn::Deferred(s(20)));
        assert_eq!(b.take(D, at(30)), ProbeTurn::Upstream);
        b.settle(D, at(30), Outcome::Failed);
        assert_eq!(b.take(D, at(60)), ProbeTurn::Deferred(s(30)), "doubled");
        assert_eq!(b.take(D, at(90)), ProbeTurn::Upstream);
        b.settle(D, at(90), Outcome::Failed);
        // 30, 60, 120, then capped at 120.
        assert_eq!(b.take(D, at(91)), ProbeTurn::Deferred(s(119)));
        assert_eq!(b.take(D, at(210)), ProbeTurn::Upstream);
        b.settle(D, at(210), Outcome::Failed);
        assert_eq!(b.take(D, at(211)), ProbeTurn::Deferred(s(119)), "capped");
        assert_eq!(b.take(D, at(330)), ProbeTurn::Upstream);
        b.settle(D, at(330), Outcome::Answered);
        // Answered: local answers for an hour, then the model again.
        assert_eq!(b.take(D, at(331)), ProbeTurn::Local);
        assert_eq!(b.take(D, at(3929)), ProbeTurn::Local);
        assert_eq!(b.take(D, at(3930)), ProbeTurn::Upstream);
        b.settle(D, at(3930), Outcome::Failed);
        assert_eq!(
            b.take(D, at(3931)),
            ProbeTurn::Deferred(s(29)),
            "a success reset the backoff"
        );
    }

    #[derive(Debug, Default)]
    struct Mem(std::sync::Mutex<ProbeState>);

    impl ProbeStore for Mem {
        fn load(&self) -> ProbeState {
            *self.0.lock().unwrap()
        }
        fn save(&self, state: &ProbeState) {
            *self.0.lock().unwrap() = *state;
        }
    }

    /// #284 review M1: the budget outlives the proxy (a connector crash
    /// loop): a probe in flight when the process dies counts as failed,
    /// a proven model stays proven, and a time after now (the clock set
    /// back) counts as unset.
    #[test]
    fn the_probe_budget_is_kept_across_starts() {
        let s = Duration::from_secs;
        let limits = ProbeLimits {
            proven_for: s(3600),
            retry_min: s(30),
            retry_max: s(900),
            ..ProbeLimits::default()
        };
        let at = |secs: i64| 1_800_000_000_000 + secs * 1000;
        let store = std::sync::Arc::new(Mem::default());
        let start = || {
            Budget::new(
                limits,
                Some(store.clone() as std::sync::Arc<dyn ProbeStore>),
            )
        };
        let mut b = start();
        assert_eq!(b.take(D, at(0)), ProbeTurn::Upstream);
        drop(b); // the connector died with the probe in flight
        let mut b = start();
        // It counts in the shared streak too (taken at send).
        assert_eq!(b.state.shared_failures, 1);
        assert_eq!(b.take(D, at(5)), ProbeTurn::Deferred(s(25)));
        assert_eq!(b.take(D, at(30)), ProbeTurn::Upstream);
        b.settle(D, at(31), Outcome::Answered);
        let mut b = start();
        assert_eq!(b.take(D, at(40)), ProbeTurn::Local);
        // Clock set back an hour: the proof is in the future, unset.
        let mut b = start();
        assert_eq!(b.take(D, at(-3600)), ProbeTurn::Upstream);
        // The shared streak is kept too: copies failing before a restart
        // still hold the next copy back after it.
        let store = std::sync::Arc::new(Mem::default());
        let start = || {
            Budget::new(
                limits,
                Some(store.clone() as std::sync::Arc<dyn ProbeStore>),
            )
        };
        let mut b = start();
        let mut t = 0;
        for c in 0..4 {
            let who = format!("rh-req-{c}");
            while b.take(&who, at(t)) != ProbeTurn::Upstream {
                t += 1;
            }
            b.settle(&who, at(t), Outcome::Failed);
        }
        let streak = b.state.shared_failures;
        assert_eq!(streak, 4);
        drop(b);
        let mut b = start();
        assert_eq!(b.state.shared_failures, 4);
        assert!(matches!(
            b.take("rh-req-new", at(t + 1)),
            ProbeTurn::Deferred(_)
        ));
    }
}
