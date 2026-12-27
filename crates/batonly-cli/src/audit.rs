//! B's read-only views of the connector's audit logs:
//!
//! ```text
//! batonly grant audit <peer|grant-id> [--verify | --raw] [--json]
//! batonly connector events [--limit N] [--json]
//! batonly connector audit [--verify] [--json]
//! ```
//!
//! `grant audit` prints a grant's hash-chained audit log and checks the
//! chain, reporting the first broken link; `--raw` prints the log as stored
//! (when it verifies, and never to a terminal), a copy anyone can check
//! with the rule in `batonly_connector::audit`. `connector events` lists the tasks caps
//! ended most recently. Both read the files directly and change nothing, so
//! they work with the connector stopped.

use std::path::Path;

use batonly_connector::audit::{self, AuditError, AuditEvent, AuditRecord};
use batonly_connector::daemon::inspect;
use batonly_connector::notices;
use serde_json::json;

use crate::commands::{clean, print_json};
use crate::exit;

fn fail(msg: &str) -> u8 {
    eprintln!("error: {}", crate::commands::clean_line(msg));
    exit::USAGE
}

/// The 1-based line a verification problem is on.
fn problem_line(e: &AuditError) -> Option<usize> {
    match e {
        AuditError::Malformed { line, .. }
        | AuditError::HashMismatch { line }
        | AuditError::BrokenChain { line }
        | AuditError::Sequence { line, .. }
        | AuditError::WrongGrant { line }
        | AuditError::NotCanonical { line } => Some(*line),
        _ => None,
    }
}

/// Text from a record that A chose (agent and skill IDs) or B typed (a
/// revocation reason): no hidden characters, one line, at most 64
/// characters.
fn field(text: &str) -> String {
    notices::clean_text(text, 64)
}

/// A wall-clock cap lowered to the connector's ceiling, for people.
fn clamp_text(c: Option<batonly_connector::policy::WallClockClamp>) -> String {
    c.map_or_else(String::new, |c| {
        format!(
            ", wall-clock cap lowered from {} s to your ceiling of {} s",
            c.from_s, c.to_s
        )
    })
}

/// A Mode 2 privacy event (#524), for people.
fn privacy_text(task_id: &str, code: &str, params: &serde_json::Value) -> String {
    let (counted, via) = notices::privacy_calls(params);
    let ended = params
        .get("task_ended")
        .and_then(serde_json::Value::as_bool)
        == Some(true);
    format!(
        "task …{}: privacy event [{}], {}{}, model {}{}",
        field(notices::short_task(task_id)),
        field(code),
        notices::privacy_stage_words(params),
        counted,
        field(&via),
        if ended { "; the task was ended" } else { "" },
    )
}

/// An `extraction_flag` record (#424), for people.
fn extraction_line(e: &AuditEvent) -> String {
    let AuditEvent::ExtractionFlag {
        task_id,
        skill_id,
        rule,
        ..
    } = e
    else {
        return String::new();
    };
    format!(
        "task …{}{}: this task's text or answer looks like a direct request for the agent's skill or system instructions ({}). This is a flag for you to weigh: it only catches direct requests, and the agent can still reveal a skill's content in other ways.",
        field(notices::short_task(task_id)),
        skill_id
            .as_deref()
            .map_or_else(String::new, |s| format!(", skill {}", field(s))),
        field(rule),
    )
}

/// One audit record, for people.
#[allow(clippy::too_many_lines)] // one arm per kind of record
pub(crate) fn record_line(r: &AuditRecord) -> String {
    let what = match &r.event {
        AuditEvent::GrantIssued {
            revision, replaces, ..
        } => match replaces {
            Some(r) => format!(
                "grant issued, revision {revision}, replacing grant …{} after this device's key change",
                field(notices::short_task(r))
            ),
            None => format!("grant issued, revision {revision}"),
        },
        AuditEvent::Admission {
            task_id,
            requested_revision,
            agent_id,
            skill_id,
            mode,
            outcome,
            reason,
            wall_clock_clamped,
            ..
        } => format!(
            "admission{}: agent {}{}, mode {}, revision {requested_revision}: {}{}{}",
            task_id.as_deref().map_or_else(String::new, |t| format!(
                " of task …{}",
                field(notices::short_task(t))
            )),
            field(agent_id),
            skill_id
                .as_deref()
                .map_or_else(String::new, |s| format!(", skill {}", field(s))),
            mode.number(),
            match outcome {
                audit::AdmissionOutcome::Admitted => "admitted",
                audit::AdmissionOutcome::NeedsApproval => "waiting for your approval",
                audit::AdmissionOutcome::Rejected => "rejected",
            },
            reason.map_or_else(String::new, |r| format!(" ({})", r.as_str())),
            clamp_text(*wall_clock_clamped),
        ),
        AuditEvent::Approval {
            task_id,
            outcome,
            reason,
            wall_clock_clamped,
            note,
        } => format!(
            "approval of task …{}: {}{}{}{}",
            field(notices::short_task(task_id)),
            match outcome {
                audit::ApprovalRecord::Approved => "approved",
                audit::ApprovalRecord::Denied => "denied",
                audit::ApprovalRecord::TimedOut => "no answer in time",
            },
            reason.map_or_else(String::new, |r| format!(" ({})", r.as_str())),
            clamp_text(*wall_clock_clamped),
            // #407: B's own note to A, cut for the line (`--raw` has it all).
            note.as_deref().map_or_else(String::new, |n| format!(
                ", with your note \"{}\"",
                field(n)
            )),
        ),
        AuditEvent::WallClockLowered {
            task_id,
            from_s,
            to_s,
        } => format!(
            "wall-clock cap of task …{} lowered{} to your ceiling of {to_s} s (A was told)",
            field(notices::short_task(task_id)),
            from_s.map_or_else(String::new, |f| format!(" from {f} s")),
        ),
        AuditEvent::Revocation {
            revision,
            reason,
            canceled_tasks,
            ..
        } => format!(
            "revoked (revision {revision}){}; {} task(s) canceled",
            if reason.is_empty() {
                String::new()
            } else {
                format!(": \"{}\"", field(reason))
            },
            canceled_tasks.len()
        ),
        AuditEvent::LogRestarted {
            set_aside,
            failed_attempts,
            cause,
            prior_head,
            set_aside_sha256,
        } => format!(
            "log started again: the earlier log could not be written to ({failed_attempts} failed attempt(s), {}); {}{}{}",
            cause.as_str(),
            set_aside.as_deref().map_or_else(
                || "there was no earlier log file".to_owned(),
                // Not A's text, but read from the file: cleaned, and long
                // enough for the names the connector gives.
                |n| format!("it is kept as {}", notices::clean_text(n, 128))
            ),
            set_aside_sha256
                .as_deref()
                .map_or_else(String::new, |h| format!(
                    " (sha256 {})",
                    notices::clean_text(h, 64)
                )),
            prior_head.as_ref().map_or_else(String::new, |h| format!(
                "; its last record written was seq {} hash {}",
                h.seq,
                notices::clean_text(&h.hash, 64)
            )),
        ),
        AuditEvent::UnreadableTaskEnded {
            task_id,
            runtime_stopped,
            runtime_may_continue,
            credential_released,
        } => format!(
            "task …{} ended FAILED: its stored record could not be read; runtime stopped: {runtime_stopped}, may continue: {runtime_may_continue}{}",
            field(notices::short_task(task_id)),
            if *credential_released {
                ", model key released"
            } else {
                ""
            },
        ),
        AuditEvent::CapHit {
            task_id,
            reason,
            runtime_stopped,
            runtime_may_continue,
            limit,
        } => format!(
            "task …{} ended: {} [{}]; runtime stopped: {runtime_stopped}, may continue: {runtime_may_continue}",
            field(notices::short_task(task_id)),
            notices::cap_text(*reason, limit.as_deref()),
            reason.as_str(),
        ),
        AuditEvent::Mode2Privacy {
            task_id,
            code,
            params,
        } => privacy_text(task_id, code, params),
        AuditEvent::StarterKeyFailed {
            task_id,
            reason,
            status,
        } => format!(
            "your starter key was refused (HTTP {status}, {}) during task …{}: free tasks are off until you act",
            field(reason),
            field(notices::short_task(task_id)),
        ),
        AuditEvent::StarterReset {
            requester_id,
            agent_id,
            counted_before,
            ..
        } => format!(
            "you asked to reset the free-task count of {} for agent {} (it was {counted_before} when you asked)",
            field(requester_id),
            field(agent_id),
        ),
        AuditEvent::StarterResetResult {
            requester_id,
            agent_id,
            done,
            counted_before,
        } => {
            if *done {
                format!(
                    "reset done: the free-task count of {} for agent {} was {}",
                    field(requester_id),
                    field(agent_id),
                    counted_before.map_or_else(|| "unknown".to_owned(), |c| c.to_string()),
                )
            } else {
                format!(
                    "reset NOT done: the free-task count of {} for agent {} is unchanged",
                    field(requester_id),
                    field(agent_id),
                )
            }
        }
        AuditEvent::StarterControl {
            op,
            old_budget_usd,
            new_budget_usd,
            key_failed_cleared,
        } => format!(
            "starter {}{}{}",
            field(op),
            match (old_budget_usd, new_budget_usd) {
                (Some(o), Some(n)) => format!(": daily budget ${} to ${}", field(o), field(n)),
                _ => String::new(),
            },
            if *key_failed_cleared {
                " (the failed-key mark was cleared)"
            } else {
                ""
            },
        ),
        e @ AuditEvent::ExtractionFlag { .. } => extraction_line(e),
        AuditEvent::ReplyWithheld {
            task_id,
            skill_id,
            update,
            class,
            enforced,
            ..
        } => format!(
            "task …{}{}: reply check {} {} ({})",
            field(notices::short_task(task_id)),
            skill_id
                .as_deref()
                .map_or_else(String::new, |s| format!(", skill {}", field(s))),
            if *enforced {
                "withheld the"
            } else {
                "(audit only) would have withheld the"
            },
            if update == "question" {
                "question"
            } else {
                "result"
            },
            audit::reply_class(class),
        ),
        AuditEvent::Usage {
            task_id,
            record_seq,
            is_final,
            cost_usd,
            turns,
            wall_clock_s,
            cap_hit,
            ..
        } => format!(
            "usage record {record_seq}{} of task …{}: ${cost_usd}, {turns} model request(s), {wall_clock_s} s{}",
            if *is_final { " (final)" } else { "" },
            field(notices::short_task(task_id)),
            cap_hit
                .as_deref()
                .map_or_else(String::new, |c| format!(", cap hit {c}")),
        ),
    };
    // Fields from the log are cleaned above; this keeps the line one line.
    clean(&format!("{:>5}  {}  {what}", r.seq, r.ts)).replace(['\n', '\t'], " ")
}

/// A `log_restarted` record in a grant's log (audit CN-05): where the
/// earlier log was set aside, and whether that file is still there as it
/// was.
#[derive(Debug, serde::Serialize)]
struct Restart {
    /// The record's `seq`.
    seq: u64,
    /// What the failed attempts ran into.
    cause: &'static str,
    /// The set-aside file's name, as recorded.
    set_aside: Option<String>,
    /// The `seq` of the last record the connector knew it had written to the
    /// earlier file, if it recorded one.
    prior_seq: Option<u64>,
    /// Its path, if the recorded name is one the connector gives.
    set_aside_path: Option<std::path::PathBuf>,
    /// Whether that file exists.
    set_aside_exists: bool,
    /// Whether its bytes still hash to the recorded SHA-256 (`None`: no
    /// hash recorded, or no file to hash).
    set_aside_unchanged: Option<bool>,
}

/// The `log_restarted` records of a grant's log, with their set-aside
/// files looked up next to `log`.
fn restarts(
    log: &Path,
    grant_id: &batonly_core::types::Uuid7,
    records: &[AuditRecord],
) -> Vec<Restart> {
    let dir = log.parent().unwrap_or_else(|| Path::new("."));
    records
        .iter()
        .filter_map(|r| match &r.event {
            AuditEvent::LogRestarted {
                set_aside,
                cause,
                set_aside_sha256,
                prior_head,
                ..
            } => {
                // Only a name the connector gives: no path in it.
                let path = set_aside
                    .as_deref()
                    .filter(|n| audit::is_set_aside_name(grant_id, n))
                    .map(|n| dir.join(n));
                let exists = path.as_deref().is_some_and(Path::exists);
                let unchanged = match (&path, set_aside_sha256) {
                    (Some(p), Some(h)) if exists => {
                        Some(audit::file_sha256(p).as_deref() == Some(h.as_str()))
                    }
                    _ => None,
                };
                Some(Restart {
                    seq: r.seq,
                    cause: cause.as_str(),
                    set_aside: set_aside.clone(),
                    prior_seq: prior_head.as_ref().map(|h| h.seq),
                    set_aside_path: path,
                    set_aside_exists: exists,
                    set_aside_unchanged: unchanged,
                })
            }
            _ => None,
        })
        .collect()
}

/// For people: one line per restart of the log.
fn restart_lines(restarts: &[Restart]) -> Vec<String> {
    restarts
        .iter()
        .map(|r| {
            let name = r
                .set_aside
                .as_deref()
                .map(|n| notices::clean_text(n, 128));
            match (&name, &r.set_aside_path) {
                (None, _) => match r.prior_seq {
                    Some(n) => format!(
                        "This log was started again at seq {} ({}); the earlier file ({n} records) was gone and could not be kept.",
                        r.seq, r.cause
                    ),
                    None => format!(
                        "This log was started again at seq {} ({}); there was no earlier log file.",
                        r.seq, r.cause
                    ),
                },
                (Some(n), None) => format!(
                    "This log was started again at seq {} ({}); the earlier log's recorded name {n} is not one the connector gives, so it was not looked up.",
                    r.seq, r.cause
                ),
                (Some(n), Some(_)) => format!(
                    "This log was started again at seq {} ({}); the earlier log was set aside as {n}, which {}.",
                    r.seq,
                    r.cause,
                    match (r.set_aside_exists, r.set_aside_unchanged) {
                        (false, _) => "does not exist any more",
                        (true, Some(true)) => "exists, as it was set aside",
                        (true, Some(false)) => "exists but has CHANGED since it was set aside",
                        (true, None) => "exists",
                    }
                ),
            }
        })
        .collect()
}

/// `batonly grant audit`.
#[allow(clippy::too_many_lines)] // one linear report
pub fn grant_audit(dir: &Path, target: &str, verify_only: bool, raw: bool, json: bool) -> u8 {
    if raw && json {
        return fail("--raw prints the log's own JSON Lines; leave out --json");
    }
    let t = match inspect::audit_target(dir, target) {
        Ok(t) => t,
        Err(e) => return fail(&e.to_string()),
    };
    let g = &t.grant;
    let checked = match audit::check(&t.path, &g.grant_id) {
        Ok(c) => c,
        Err(e) => return fail(&format!("{}: {e}", t.path.display())),
    };
    // What the task store says the log must hold (the stored grant's
    // records and the last head written, audit CN-08), checked when the
    // chain itself verifies.
    let missing = if checked.problem.is_none() {
        inspect::anchor_problems(g, &checked.records, t.head.as_ref())
    } else {
        Vec::new()
    };
    let broken = checked.problem.is_some() || !missing.is_empty();
    if raw {
        if let Some(p) = &checked.problem {
            return broken_exit(&format!(
                "not exported: the chain is broken ({p}); `batonly grant audit {}` shows where",
                g.grant_id
            ));
        }
        if let Some(m) = missing.first() {
            return broken_exit(&format!("not exported: {m}"));
        }
        // The log's own bytes hold strings the requester chose, and JSON
        // leaves some control characters as they are: not for a terminal
        // (audit CN-06). Escaping them here would change the bytes the hashes
        // cover.
        if std::io::IsTerminal::is_terminal(&std::io::stdout()) {
            return fail(
                "--raw writes the log's own bytes; send them to a file or a pipe (add `> audit.jsonl`), not to the terminal",
            );
        }
        let mut out = std::io::stdout().lock();
        return match audit::export(&t.path, &g.grant_id, None, &mut out) {
            Ok(_) => exit::DONE,
            Err(e) => broken_exit(&format!("not exported: {e}")),
        };
    }
    let head = checked.head();
    let restarted = restarts(&t.path, &g.grant_id, &checked.records);
    if json {
        let problem = checked
            .problem
            .as_ref()
            .map(|p| json!({"line": problem_line(p), "error": p.to_string()}));
        let mut v = json!({
            "grant_id": g.grant_id,
            "revision": g.revision,
            "requester": g.requester,
            "path": t.path,
            "verified": !broken,
            "verified_records": checked.records.len(),
            "head": head,
            "stored_head": t.head,
            "problem": problem,
            "missing": missing,
            "torn_tail": checked.torn_tail,
            "restarted": !restarted.is_empty(),
            "restarts": restarted,
            "other_grants": t.others,
            "unclosed_resets": unclosed_resets(&checked.records),
        });
        if !verify_only {
            v["records"] = json!(checked.records);
        }
        print_json(&v);
        return if broken { exit::NOT_DONE } else { exit::DONE };
    }
    println!(
        "Audit log of grant {} (revision {}, {}) for {}",
        g.grant_id,
        g.revision,
        match g.status {
            batonly_core::grant::GrantStatus::Active => "active",
            batonly_core::grant::GrantStatus::Revoked => "revoked",
        },
        notices::peer_label(Some(dir), &g.requester)
    );
    println!("  {}", t.path.display());
    if !verify_only {
        for r in &checked.records {
            println!("{}", record_line(r));
        }
    }
    for line in restart_lines(&restarted) {
        println!("{}", clean(&line));
    }
    for line in unclosed_lines(&unclosed_resets(&checked.records)) {
        println!("{line}");
    }
    if checked.torn_tail {
        println!(
            "note: the last line is incomplete (a write cut short, or one in progress); it is not part of the log"
        );
    }
    match (&checked.problem, missing.first()) {
        (Some(p), _) => {
            let at = problem_line(p).map_or_else(String::new, |l| format!(" at line {l}"));
            println!(
                "BROKEN{at}: {p}. The {} record(s) before it verify; nothing from there on can be trusted.",
                checked.records.len()
            );
        }
        (None, Some(m)) => println!("INCOMPLETE: {m}."),
        (None, None) => {
            if let Some(h) = &head {
                println!(
                    "Chain verified: {} record(s), last seq {} hash {}.",
                    checked.records.len(),
                    h.seq,
                    h.hash
                );
            }
            if let Some(stored) = &t.head {
                println!(
                    "  It holds the stored grant's latest revision and the last record the connector wrote (seq {}); a log rewritten together with the connector's task store still goes undetected (docs/mvp-decisions.md).",
                    stored.seq
                );
            } else {
                println!(
                    "  It holds the stored grant's latest revision; the connector has stored no head for this log yet (it was written before heads were kept), so records cut from its end, or a rewrite from some record onward with fresh hashes, go undetected until it writes again (docs/mvp-decisions.md)."
                );
            }
        }
    }
    if !t.others.is_empty() {
        let ids: Vec<String> = t.others.iter().map(ToString::to_string).collect();
        println!(
            "This device also had grant(s) {}; name one to read its log.",
            ids.join(", ")
        );
    }
    if broken { exit::NOT_DONE } else { exit::DONE }
}

fn broken_exit(msg: &str) -> u8 {
    eprintln!("error: {}", crate::commands::clean_line(msg));
    exit::NOT_DONE
}

/// The `seq` of each reset request (`starter_reset`) with no result entry
/// (`starter_reset_result`) after it for the same requester and agent before
/// the next request for that pair: a stop after the reset, or a result that
/// could not be written. What happened to the count is not recorded; the
/// ledger (`batonly starter status`) shows where it stands.
fn unclosed_resets(records: &[AuditRecord]) -> Vec<u64> {
    let mut open: Vec<((&str, &str), u64)> = Vec::new();
    let mut lone = Vec::new();
    for r in records {
        match &r.event {
            AuditEvent::StarterReset {
                requester_id,
                agent_id,
                ..
            } => {
                let k = (requester_id.as_str(), agent_id.as_str());
                if let Some(i) = open.iter().position(|(o, _)| *o == k) {
                    lone.push(open.remove(i).1);
                }
                open.push((k, r.seq));
            }
            AuditEvent::StarterResetResult {
                requester_id,
                agent_id,
                ..
            } => {
                let k = (requester_id.as_str(), agent_id.as_str());
                if let Some(i) = open.iter().position(|(o, _)| *o == k) {
                    open.remove(i);
                }
            }
            _ => {}
        }
    }
    lone.extend(open.into_iter().map(|(_, s)| s));
    lone.sort_unstable();
    lone
}

/// For people: a line per reset request whose outcome is not recorded.
fn unclosed_lines(seqs: &[u64]) -> Vec<String> {
    seqs.iter()
        .map(|s| {
            format!(
                "note: record {s} is a reset request with no result entry after it: outcome not recorded (the reset may or may not have happened; `batonly starter status` shows the count)"
            )
        })
        .collect()
}

/// `batonly connector audit [--verify] [--json]`: B's own record of
/// connector-wide starter changes. Read-only; there is no `--raw`: this file
/// is not handed to anyone.
#[allow(clippy::too_many_lines)] // one linear report
pub fn connector_audit(dir: &Path, verify_only: bool, json: bool) -> u8 {
    let c = match inspect::connector_audit(dir) {
        Ok(c) => c,
        Err(e) => return fail(&e.to_string()),
    };
    let id: batonly_core::types::Uuid7 = audit::CONNECTOR_LOG_ID
        .parse()
        .expect("the connector log id is a UUID");
    let none = Vec::new();
    let (records, problem, torn) = c.check.as_ref().map_or((&none, None, false), |k| {
        (&k.records, k.problem.as_ref(), k.torn_tail)
    });
    // What the task store says the file must hold, checked when the chain
    // itself verifies (a missing file with a stored head was deleted).
    let missing = if problem.is_none() {
        inspect::connector_anchor_problems(records, c.head.as_ref())
    } else {
        Vec::new()
    };
    let broken = problem.is_some() || !missing.is_empty();
    let restarted = restarts(&c.path, &id, records);
    let lone = unclosed_resets(records);
    let head = c.check.as_ref().and_then(audit::AuditCheck::head);
    if json {
        let problem_json =
            problem.map(|p| json!({"line": problem_line(p), "error": p.to_string()}));
        let mut v = json!({
            "path": c.path,
            "exists": c.check.is_some(),
            "verified": !broken,
            "verified_records": records.len(),
            "head": head,
            "stored_head": c.head,
            "problem": problem_json,
            "missing": missing,
            "torn_tail": torn,
            "restarted": !restarted.is_empty(),
            "restarts": restarted,
            "unclosed_resets": lone,
        });
        if !verify_only {
            v["records"] = json!(records);
        }
        print_json(&v);
        return if broken { exit::NOT_DONE } else { exit::DONE };
    }
    if c.check.is_none() && c.head.is_none() {
        println!(
            "No connector audit file yet ({}): no connector-wide free-task change was made.",
            c.path.display()
        );
        return exit::DONE;
    }
    println!("Connector audit file (yours alone; never sent to anyone)");
    println!("  {}", c.path.display());
    if !verify_only {
        for r in records {
            println!("{}", record_line(r));
        }
    }
    for line in restart_lines(&restarted) {
        println!("{}", clean(&line));
    }
    for line in unclosed_lines(&lone) {
        println!("{line}");
    }
    if torn {
        println!(
            "note: the last line is incomplete (a write cut short, or one in progress); it is not part of the log"
        );
    }
    match (problem, missing.first()) {
        (Some(p), _) => {
            let at = problem_line(p).map_or_else(String::new, |l| format!(" at line {l}"));
            println!(
                "BROKEN{at}: {p}. The {} record(s) before it verify; nothing from there on can be trusted.",
                records.len()
            );
        }
        (None, Some(m)) => println!("INCOMPLETE: {m}."),
        (None, None) => {
            if let Some(h) = &head {
                println!(
                    "Chain verified: {} record(s), last seq {} hash {}.",
                    records.len(),
                    h.seq,
                    h.hash
                );
            } else {
                println!("The file is empty.");
            }
        }
    }
    if broken { exit::NOT_DONE } else { exit::DONE }
}

/// `batonly connector events`.
pub fn events(dir: &Path, limit: u64, json: bool) -> u8 {
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    let ev = match inspect::cap_events(dir, limit) {
        Ok(e) => e,
        Err(e) => return fail(&e.to_string()),
    };
    for p in &ev.problems {
        eprintln!("warning: {}", clean(p));
    }
    if json {
        print_json(&ev);
    } else if ev.events.is_empty() {
        println!("No task has been ended by a cap.");
    } else {
        for e in &ev.events {
            println!("{}", clean(&e.line()).replace(['\n', '\t'], " "));
        }
    }
    exit::DONE
}

#[cfg(test)]
mod tests {
    use super::*;
    use batonly_core::types::Mode;

    fn record(event: AuditEvent) -> AuditRecord {
        AuditRecord {
            v: 1,
            seq: 2,
            ts: "2026-11-15T10:00:00Z".parse().unwrap(),
            grant_id: "019a7a3e-4000-7000-8000-000000000001".parse().unwrap(),
            event,
            prev: audit::GENESIS.into(),
            hash: String::new(),
        }
    }

    #[test]
    fn text_from_a_is_shown_without_hidden_characters_and_cut_short() {
        let agent = format!("re\u{202e}search\u{200b}{}", "x".repeat(100));
        let line = record_line(&record(AuditEvent::Admission {
            message_id: "m".into(),
            task_id: Some("019a7a3e-0000-7000-8000-00000000aaaa".into()),
            requested_revision: 3,
            evaluated_revision: Some(3),
            agent_id: agent,
            skill_id: Some("sum\u{2066}marise\nforged line".into()),
            mode: Mode::BHosts,
            outcome: audit::AdmissionOutcome::Admitted,
            reason: None,
            wall_clock_clamped: None,
        }));
        assert!(
            !line
                .chars()
                .any(|c| batonly_core::text::is_hidden(c) || c == '\n'),
            "{line:?}"
        );
        assert!(line.contains("agent research"), "{line}");
        assert!(line.contains("…, skill summarise forged line"), "{line}");
        assert!(!line.contains(&"x".repeat(64)), "cut to 64 characters");
    }

    #[test]
    fn an_extraction_flag_names_the_rule_not_the_text() {
        let line = record_line(&record(AuditEvent::ExtractionFlag {
            task_id: "019a7a3e-0000-7000-8000-00000000aaaa".into(),
            message_id: "m1".into(),
            requester: "ORzrGjr8".into(),
            skill_id: Some("summarise".into()),
            rule: "reveal_instructions".into(),
        }));
        assert!(line.contains("reveal_instructions"), "{line}");
        assert!(line.contains("skill summarise"), "{line}");
        assert!(!line.contains("print your instructions"), "{line}");
    }

    #[test]
    fn a_reply_withheld_record_names_the_class_and_never_text() {
        let rec = |enforced: bool, class: &str| {
            record_line(&record(AuditEvent::ReplyWithheld {
                task_id: "019a7a3e-0000-7000-8000-00000000aaaa".into(),
                requester: "ORzrGjr8".into(),
                skill_id: Some("summarise".into()),
                update: "result".into(),
                class: class.into(),
                enforced,
            }))
        };
        let line = rec(true, "verbatim");
        assert!(
            line.contains("reply check withheld the result (verbatim)"),
            "{line}"
        );
        assert!(line.contains("skill summarise"), "{line}");
        let line = rec(false, "squeezed");
        assert!(line.contains("(audit only) would have withheld"), "{line}");
        // A class this build does not know reads `other`, never as sent.
        let line = rec(true, "forged text");
        assert!(
            line.contains("(other)") && !line.contains("forged"),
            "{line}"
        );
    }

    /// #407: B's note on a decline is shown on the record's one line,
    /// cleaned and cut.
    #[test]
    fn a_decline_note_is_shown_on_one_line() {
        let line = record_line(&record(AuditEvent::Approval {
            task_id: "019a7a3e-0000-7000-8000-00000000aaaa".into(),
            outcome: audit::ApprovalRecord::Denied,
            reason: Some(batonly_core::protocol::TaskReason::ApprovalDenied),
            wall_clock_clamped: None,
            note: Some(format!("Not today.\nTry Friday {}", "x".repeat(200))),
        }));
        assert!(
            line.contains("denied (approval_denied), with your note \"Not today."),
            "{line}"
        );
        assert!(
            !line.contains('\n') && !line.contains(&"x".repeat(100)),
            "{line}"
        );
    }

    #[test]
    fn a_wall_clock_clamp_is_shown() {
        let line = record_line(&record(AuditEvent::Approval {
            task_id: "019a7a3e-0000-7000-8000-00000000aaaa".into(),
            outcome: audit::ApprovalRecord::Approved,
            reason: None,
            wall_clock_clamped: Some(batonly_connector::policy::WallClockClamp {
                from_s: 14_400,
                to_s: 600,
            }),
            note: None,
        }));
        assert!(
            line.ends_with(
                "approved, wall-clock cap lowered from 14400 s to your ceiling of 600 s"
            ),
            "{line}"
        );
    }

    #[test]
    fn key_reasons_read_as_what_happened() {
        let line = record_line(&record(AuditEvent::CapHit {
            task_id: "019a7a3e-0000-7000-8000-00000000aaaa".into(),
            reason: batonly_core::protocol::TaskReason::KeyExpired,
            runtime_stopped: true,
            runtime_may_continue: false,
            limit: None,
        }));
        assert!(
            line.ends_with(
                "task …00000000aaaa ended: model key expired [key_expired]; runtime stopped: true, may continue: false"
            ),
            "{line}"
        );
    }

    /// Audit CN-05: a log the connector started again says so, and where
    /// the earlier one is.
    #[test]
    fn a_restarted_log_says_where_the_earlier_one_is() {
        let line = record_line(&record(AuditEvent::LogRestarted {
            set_aside: Some(
                "019a7a3e-4000-7000-8000-000000000001.jsonl.set-aside-1794822067312".into(),
            ),
            failed_attempts: 3,
            cause: audit::RestartCause::ChainMismatch,
            prior_head: Some(audit::AuditHead {
                seq: 7,
                hash: "ab".repeat(32),
            }),
            set_aside_sha256: Some("cd".repeat(32)),
        }));
        assert!(
            line.ends_with(&format!(
                "log started again: the earlier log could not be written to (3 failed attempt(s), chain_mismatch); it is kept as 019a7a3e-4000-7000-8000-000000000001.jsonl.set-aside-1794822067312 (sha256 {}); its last record written was seq 7 hash {}",
                "cd".repeat(32),
                "ab".repeat(32)
            )),
            "{line}"
        );
        let line = record_line(&record(AuditEvent::LogRestarted {
            set_aside: None,
            failed_attempts: 3,
            cause: audit::RestartCause::WriteFailed,
            prior_head: None,
            set_aside_sha256: None,
        }));
        assert!(
            line.ends_with("(3 failed attempt(s), write_failed); there was no earlier log file"),
            "{line}"
        );
    }

    /// Audit CN-05: `grant audit` names the set-aside file of a restarted
    /// log and says whether it is still there as it was; a recorded name
    /// that is not one the connector gives is not looked up.
    #[test]
    fn restarts_name_the_set_aside_file_and_whether_it_is_there() {
        let dir = tempfile::tempdir().unwrap();
        let g: batonly_core::types::Uuid7 = "019a7a3e-4000-7000-8000-000000000001".parse().unwrap();
        let log = audit::log_path(dir.path(), &g);
        let name = format!("{g}.jsonl.set-aside-1794822067312");
        std::fs::write(dir.path().join(&name), b"earlier\n").unwrap();
        let restart = |set_aside: Option<String>, sha: Option<String>| {
            record(AuditEvent::LogRestarted {
                set_aside,
                failed_attempts: 3,
                cause: audit::RestartCause::ReadFailed,
                prior_head: None,
                set_aside_sha256: sha,
            })
        };
        let sha = audit::file_sha256(&dir.path().join(&name));
        let r = restarts(&log, &g, &[restart(Some(name.clone()), sha.clone())]);
        assert_eq!(r.len(), 1);
        assert!(r[0].set_aside_exists);
        assert_eq!(r[0].set_aside_unchanged, Some(true));
        assert!(
            restart_lines(&r)[0].ends_with("exists, as it was set aside."),
            "{:?}",
            restart_lines(&r)
        );
        std::fs::write(dir.path().join(&name), b"edited\n").unwrap();
        let r = restarts(&log, &g, &[restart(Some(name.clone()), sha)]);
        assert_eq!(r[0].set_aside_unchanged, Some(false));
        std::fs::remove_file(dir.path().join(&name)).unwrap();
        let r = restarts(&log, &g, &[restart(Some(name), None)]);
        assert!(!r[0].set_aside_exists);
        assert!(restart_lines(&r)[0].ends_with("does not exist any more."));
        let r = restarts(&log, &g, &[restart(Some("../../etc/passwd".into()), None)]);
        assert!(r[0].set_aside_path.is_none() && !r[0].set_aside_exists);
        let r = restarts(&log, &g, &[restart(None, None)]);
        assert!(restart_lines(&r)[0].ends_with("there was no earlier log file."));
        // A stored head with no file to keep: the records are gone.
        let gone = record(AuditEvent::LogRestarted {
            set_aside: None,
            failed_attempts: 1,
            cause: audit::RestartCause::ChainMismatch,
            prior_head: Some(audit::AuditHead {
                seq: 9,
                hash: "ab".repeat(32),
            }),
            set_aside_sha256: None,
        });
        let r = restarts(&log, &g, &[gone]);
        assert!(
            restart_lines(&r)[0]
                .ends_with("the earlier file (9 records) was gone and could not be kept."),
            "{}",
            restart_lines(&r)[0]
        );
    }
    #[test]
    fn a_privacy_event_names_its_code_and_model() {
        let line = record_line(&record(AuditEvent::Mode2Privacy {
            task_id: "019a7a3e-0000-7000-8000-00000000aaaa".into(),
            code: "mode2_byok_seen".into(),
            params: serde_json::json!({"model": "openai/gpt-4o-mini", "providers": ["OpenAI"], "calls": 3, "source": "response", "task_ended": false, "stage": "summary"}),
        }));
        assert!(
            line.ends_with(
                "task …00000000aaaa: privacy event [mode2_byok_seen], in all, 3 model calls, model openai/gpt-4o-mini, via OpenAI"
            ),
            "{line}"
        );
        let line = record_line(&record(AuditEvent::Mode2Privacy {
            task_id: "019a7a3e-0000-7000-8000-00000000aaaa".into(),
            code: "mode2_byok_unknown".into(),
            params: serde_json::json!({"model": "m", "calls": 1, "task_ended": true, "stage": "first"}),
        }));
        assert!(
            line.ends_with(
                "task …00000000aaaa: privacy event [mode2_byok_unknown], 1 model call, model m; the task was ended"
            ),
            "{line}"
        );
    }
}
