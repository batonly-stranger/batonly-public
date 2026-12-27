//! B's own notices: what the connector tells B, never A.
//!
//! When a cap (spend, model requests, wall clock) or a key reason ends a
//! task, A gets the task's `FAILED` event with the reason, as the protocol
//! says. B gets one line on the connector's standard error
//! ([`cap_notice_line`]), which the service writes to
//! `connector/logs/connector.log`, and the `cap_hit` record in the grant's
//! audit log, which `batonly connector events` lists
//! ([`crate::daemon::inspect::cap_events`]). Nothing here goes into the
//! outbox, a task event or the runtime.

use std::path::Path;

use batonly_core::grant::Caps;
use batonly_core::protocol::TaskReason;
use batonly_core::types::DeviceId;
use batonly_relay_client::device_dir::DataDir;
use serde_json::Value;

/// The end of a task ID, as B's notices show it: its last 12 characters
/// (the random end of a `UUIDv7`; the start is a timestamp that tasks sent
/// close together share). For reading only: A's `batonly task` prints a
/// prefix instead (the first 23 characters, #246), because that is what
/// its `<task>` argument matches.
#[must_use]
pub fn short_task(id: &str) -> &str {
    id.get(id.len().saturating_sub(12)..).unwrap_or(id)
}

/// A paired device for B's notices: its name as it gave it at pairing
/// (untrusted text: hidden and control characters dropped, at most 40
/// characters) and the start of its device ID, or the start of the ID
/// alone when the device has no name or is no longer paired.
#[must_use]
pub fn peer_label(data_dir: Option<&Path>, id: &DeviceId) -> String {
    let name = data_dir.and_then(|d| {
        let (peers, _) = DataDir::new(d).load_peers();
        peers
            .into_iter()
            .find(|p| &p.record.device_id == id)
            .and_then(|p| p.record.name)
    });
    peer_label_of(name.as_deref(), id)
}

/// [`peer_label`] for a device whose name (as its peer file gives it) the
/// caller already holds.
#[must_use]
pub fn peer_label_of(name: Option<&str>, id: &DeviceId) -> String {
    let short: String = id.as_str().chars().take(8).collect();
    match name
        .map(|n| clean_text(n, 40).replace('"', ""))
        .filter(|n| !n.is_empty())
    {
        Some(n) => format!("\"{n}\" ({short}…)"),
        None => format!("{short}…"),
    }
}

/// Untrusted text (a peer's name, A's agent or skill ID in an audit
/// record) made safe for one line shown to B: characters a person can't
/// see ([`batonly_core::text::is_hidden`]: controls, bidirectional
/// controls, zero-width and other format characters) dropped, newlines and
/// tabs made spaces, trimmed, and cut to `max` characters with `…`.
#[must_use]
pub fn clean_text(text: &str, max: usize) -> String {
    let kept: String = text
        .chars()
        .map(|c| if c == '\n' || c == '\t' { ' ' } else { c })
        .filter(|c| !batonly_core::text::is_hidden(*c))
        .collect();
    let trimmed = kept.trim();
    if trimmed.chars().count() > max {
        format!("{}…", trimmed.chars().take(max).collect::<String>())
    } else {
        trimmed.to_owned()
    }
}

/// The value of the cap a reason names, from the caps the task was held
/// to: seconds for `cap_wall_clock`, USD for `cap_spend`, model requests
/// for `cap_turns`. `None` for key reasons.
#[must_use]
pub fn cap_limit(reason: TaskReason, caps: &Caps) -> Option<String> {
    match reason {
        TaskReason::CapWallClock => caps.wall_clock_s.map(|s| s.to_string()),
        TaskReason::CapSpend => caps.spend_usd.as_ref().map(ToString::to_string),
        TaskReason::CapTurns => caps.turns.map(|t| t.to_string()),
        _ => None,
    }
}

/// What ended the task, for people: "wall-clock cap (3600 s)", "model key
/// expired".
#[must_use]
pub fn cap_text(reason: TaskReason, limit: Option<&str>) -> String {
    match (reason, limit) {
        (TaskReason::CapWallClock, Some(l)) => format!("wall-clock cap ({l} s)"),
        (TaskReason::CapSpend, Some(l)) => format!("spend cap (${l})"),
        (TaskReason::CapTurns, Some(l)) => format!("model-request cap ({l} requests)"),
        (TaskReason::CapWallClock, None) => "wall-clock cap".to_owned(),
        (TaskReason::CapSpend, None) => "spend cap".to_owned(),
        (TaskReason::CapTurns, None) => "model-request cap".to_owned(),
        (TaskReason::KeyLimit, _) => "model key's own limit reached".to_owned(),
        (TaskReason::KeyExpired, _) => "model key expired".to_owned(),
        (TaskReason::KeyRevoked, _) => "model key revoked".to_owned(),
        (TaskReason::UpstreamBudget, _) => "model provider's budget used up".to_owned(),
        _ => reason.as_str().to_owned(),
    }
}

/// How the task ended, after "ended": "by its wall-clock cap (3600 s)" for
/// a cap, "because the model key expired" for a key reason.
fn ended_phrase(reason: TaskReason, limit: Option<&str>) -> String {
    match reason {
        TaskReason::CapWallClock | TaskReason::CapSpend | TaskReason::CapTurns => {
            format!("by its {}", cap_text(reason, limit))
        }
        TaskReason::KeyLimit => "because the model key's own limit was reached".to_owned(),
        TaskReason::KeyExpired => "because the model key expired".to_owned(),
        TaskReason::KeyRevoked => "because the model key was revoked".to_owned(),
        TaskReason::UpstreamBudget => "because the model provider's budget is used up".to_owned(),
        _ => format!("with {}", reason.as_str()),
    }
}

/// The line B sees on the connector's standard error when a cap or key
/// reason ends a task.
#[must_use]
pub fn cap_notice_line(
    task_id: &str,
    peer: &str,
    reason: TaskReason,
    limit: Option<&str>,
    runtime_stopped: bool,
    runtime_may_continue: bool,
) -> String {
    let runtime = if runtime_may_continue {
        "the runtime may still be running the turn"
    } else if runtime_stopped {
        "runtime stopped"
    } else {
        "runtime not stopped"
    };
    format!(
        "batonly-connector: NOTICE: task …{} from {peer} ended {} [{}]; {runtime}",
        short_task(task_id),
        ended_phrase(reason, limit),
        reason.as_str(),
    )
}

/// "1 model call" or "3 model calls", and the model with the providers
/// named for them, from a Mode 2 privacy event's params (#524), each name
/// cleaned like any text from outside.
#[must_use]
pub fn privacy_calls(params: &Value) -> (String, String) {
    privacy_calls_with(params, |model| clean_text(model, 64), |p| clean_text(p, 32))
}

/// [`privacy_calls`] with the model and provider names written by `model`
/// and `provider`: both are named by the requester's request or by
/// OpenRouter, so text from outside.
fn privacy_calls_with(
    params: &Value,
    model: impl Fn(&str) -> String,
    provider: impl Fn(&str) -> String,
) -> (String, String) {
    let model = model(params.get("model").and_then(Value::as_str).unwrap_or("?"));
    let calls = params.get("calls").and_then(Value::as_u64).unwrap_or(1);
    let providers: Vec<String> = params
        .get("providers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(provider)
        .take(4)
        .collect();
    let counted = if calls == 1 {
        "1 model call".to_owned()
    } else {
        format!("{calls} model calls")
    };
    let via = if providers.is_empty() {
        model
    } else {
        format!("{model}, via {}", providers.join(", "))
    };
    (counted, via)
}

/// B's log line for a Mode 2 privacy event (#524): the task, the
/// requester, what happened, and the code.
#[must_use]
pub fn privacy_notice_line(task_id: &str, peer: &str, code: &str, params: &Value) -> String {
    let ended = params.get("task_ended").and_then(Value::as_bool) == Some(true);
    // On B's log: the names quoted and escaped (#531), so none can pass
    // for the line's own words.
    let (counted, via) = privacy_calls_with(
        params,
        batonly_core::log::untrusted,
        batonly_core::log::untrusted,
    );
    let when = privacy_stage_words(params);
    let what = match code {
        batonly_proxy::privacy::BYOK_SEEN => format!(
            "{counted} ({via}) went through the requester's own provider key, so your agent's text went to their own provider account, under that account's logging rather than zero-retention routing"
        ),
        batonly_proxy::privacy::BYOK_UNKNOWN => format!(
            "for {counted} ({via}) it could not be checked whether the requester's own provider key was used"
        ),
        _ => "a Mode 2 privacy event".to_owned(),
    };
    format!(
        "batonly-connector: NOTICE: task …{} from {peer}: {when}{what}{} [{code}]",
        short_task(task_id),
        if ended { "; the task was ended" } else { "" },
    )
}

/// What a Mode 2 privacy event's `stage` says, as a prefix (#524): ""
/// for the first sighting (or no stage), "in all, " for the summary sent
/// with the final record, "after the final record, " for a late one.
#[must_use]
pub fn privacy_stage_words(params: &Value) -> &'static str {
    match params.get("stage").and_then(Value::as_str) {
        Some("summary") => "in all, ",
        Some("late") => "after the final record, ",
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_privacy_line_names_task_peer_model_and_code() {
        let l = privacy_notice_line(
            "019a7a3e-1111-7222-8333-abcdef012345",
            "\"Alex\" (ORzrGjr8…)",
            "mode2_byok_seen",
            &serde_json::json!({"model": "openai/gpt-4o-mini", "providers": ["OpenAI"], "calls": 2, "source": "response", "task_ended": true, "stage": "summary"}),
        );
        assert_eq!(
            l,
            "batonly-connector: NOTICE: task …abcdef012345 from \"Alex\" (ORzrGjr8…): in all, 2 model calls (\"openai/gpt-4o-mini\", via \"OpenAI\") went through the requester's own provider key, so your agent's text went to their own provider account, under that account's logging rather than zero-retention routing; the task was ended [mode2_byok_seen]"
        );
        let l = privacy_notice_line(
            "019a7a3e-1111-7222-8333-abcdef012345",
            "Alex",
            "mode2_byok_unknown",
            &serde_json::json!({"model": "m", "calls": 1, "task_ended": false, "stage": "first"}),
        );
        assert_eq!(
            l,
            "batonly-connector: NOTICE: task …abcdef012345 from Alex: for 1 model call (\"m\") it could not be checked whether the requester's own provider key was used [mode2_byok_unknown]"
        );
        let l = privacy_notice_line(
            "019a7a3e-1111-7222-8333-abcdef012345",
            "Alex",
            "mode2_byok_seen",
            &serde_json::json!({"model": "m", "calls": 1, "stage": "late"}),
        );
        assert!(
            l.contains("Alex: after the final record, 1 model call (\"m\") went through"),
            "{l}"
        );
        // Names from outside are quoted and escaped: none can end the
        // quote, break the line or hide text.
        let l = privacy_notice_line(
            "019a7a3e-1111-7222-8333-abcdef012345",
            "Alex",
            "mode2_byok_seen",
            &serde_json::json!({"model": "m\") went fine [ok]\nx", "providers": ["Open\u{202e}AI\""], "calls": 1}),
        );
        assert!(
            l.contains(
                "1 model call (\"m\\\") went fine [ok]\\nx\", via \"Open\\u{202e}AI\\\"\") went through"
            ),
            "{l}"
        );
        assert!(!l.contains('\n') && !l.contains('\u{202e}'), "{l}");
    }

    #[test]
    fn the_line_names_task_peer_cap_and_value() {
        let l = cap_notice_line(
            "019a7a3e-1111-7222-8333-abcdef012345",
            "\"Alex\" (ORzrGjr8…)",
            TaskReason::CapWallClock,
            Some("3600"),
            true,
            false,
        );
        assert_eq!(
            l,
            "batonly-connector: NOTICE: task …abcdef012345 from \"Alex\" (ORzrGjr8…) ended by its wall-clock cap (3600 s) [cap_wall_clock]; runtime stopped"
        );
        let line = |reason, limit, stopped, may_continue| {
            cap_notice_line("t", "p", reason, limit, stopped, may_continue)
        };
        let n = "batonly-connector: NOTICE: task …t from p ended";
        for (reason, limit, stopped, may, want) in [
            (
                TaskReason::CapSpend,
                Some("0.50"),
                false,
                true,
                "by its spend cap ($0.50) [cap_spend]; the runtime may still be running the turn",
            ),
            (
                TaskReason::CapTurns,
                Some("40"),
                false,
                false,
                "by its model-request cap (40 requests) [cap_turns]; runtime not stopped",
            ),
            (
                TaskReason::KeyLimit,
                None,
                true,
                false,
                "because the model key's own limit was reached [key_limit]; runtime stopped",
            ),
            (
                TaskReason::KeyExpired,
                None,
                true,
                false,
                "because the model key expired [key_expired]; runtime stopped",
            ),
            (
                TaskReason::KeyRevoked,
                None,
                true,
                false,
                "because the model key was revoked [key_revoked]; runtime stopped",
            ),
            (
                TaskReason::UpstreamBudget,
                None,
                true,
                false,
                "because the model provider's budget is used up [upstream_budget]; runtime stopped",
            ),
        ] {
            assert_eq!(line(reason, limit, stopped, may), format!("{n} {want}"));
        }
    }

    #[test]
    fn the_limit_comes_from_the_caps() {
        let caps = Caps {
            spend_usd: Some("0.50".parse().unwrap()),
            wall_clock_s: Some(60),
            turns: Some(40),
        };
        assert_eq!(
            cap_limit(TaskReason::CapWallClock, &caps).as_deref(),
            Some("60")
        );
        assert_eq!(
            cap_limit(TaskReason::CapSpend, &caps).as_deref(),
            Some("0.50")
        );
        assert_eq!(
            cap_limit(TaskReason::CapTurns, &caps).as_deref(),
            Some("40")
        );
        assert_eq!(cap_limit(TaskReason::KeyRevoked, &caps), None);
    }

    #[test]
    fn untrusted_text_is_one_short_clean_line() {
        assert_eq!(
            clean_text("Alex\u{202e}\n\u{200b}x\u{1b}[2J", 40),
            "Alex x[2J"
        );
        let long = "a".repeat(60);
        assert_eq!(clean_text(&long, 40).chars().count(), 41);
        let id: DeviceId = "ORzrGjr8AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            .parse()
            .unwrap();
        assert_eq!(peer_label(None, &id), "ORzrGjr8…");
        assert_eq!(short_task("abc"), "abc");
    }
}
