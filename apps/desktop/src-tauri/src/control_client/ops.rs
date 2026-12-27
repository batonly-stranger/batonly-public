//! B's sharing calls over the control socket (#387 PR F3b; ui-contract.md
//! § 5.5, § 5.6, § 5.10): the reads `activity.list`, `peers.list` and
//! `grants.list`; the read `grant.preview` (#387 PR G2's op) and the issue
//! it leads to, `grant.issue`; the safety ops
//! `sharing.pause`, `task.stop`, `grant.revoke` and `peer.remove`;
//! `sharing.resume`; "Approve and stop asking" (#407 part 2,
//! [`approve_and_allow`]: `grant.issue` then `task.approve`, one dialog);
//! and B's connector settings, `config.update` and `config.undo` (#387 PR
//! H2, [`config_update`], [`config_undo`]).
//!
//! - **Reads** need the `sharer` feature (`grant.preview`: `grant_preview`);
//!   their answers are passed on as
//!   the connector gives them. They hold untrusted text (`activity.list`'s
//!   `text`, `agent_id`, `skill_id`, `requester_label`; `peers.list`'s
//!   `name`), which is never logged here.
//! - **Dialog ops** (`sharing.resume`, `peer.remove`, `grant.issue`,
//!   `config.update`, `config.undo`) are
//!   asked in a system dialog built here from state read fresh from the
//!   connector (`status.get`; the device's `peers.list` row; a fresh
//!   `grant.preview`; a fresh `config.diff` or `config.get`), and sent with
//!   `confirmed: true` only on its yes
//!   (§ 5.6). The page passes IDs (and a grant's `spec`) only; nothing here
//!   takes `confirmed`. `peer.remove`'s `pin` is the fresh row's;
//!   `grant.issue`'s base revision is the fresh preview's.
//! - **Safety ops** are never gated by a dialog except `peer.remove`. The
//!   connector may refuse, the client never gives up (§ 5.1, § 5.9 item 10):
//!   when nothing could be sent on the socket ([`CallError::NotSent`]) or the
//!   socket's safety bound refused it (`too_many_requests`), the op goes
//!   through the file queue, as the CLI sends it (`pause_sharing` writes the
//!   pause to the store first, D7). An op the socket took, or may have taken
//!   (an answer lost, still queued), is never sent again.

use std::collections::BTreeMap;
use std::future::Future;
use std::time::Duration;

use batonly_connector::daemon::{self, CommandOutcome, CommandState, DaemonError, GrantSpec};
use batonly_core::grant::{Grant, GrantStatus, SkillPolicy};
use batonly_core::types::DeviceId;
use batonly_relay_client::device_dir::DataDir;
use serde_json::{Map, Value, json};

use super::{CallError, Client, ControlError, QUEUED_WITHIN, READ_WITHIN, coded, refusal};
use crate::confirm::{Answer, Question, device};

/// The socket's refusal of an op over one of its limits; for a safety op,
/// the file queue is used then (§ 5.1).
pub(crate) const TOO_MANY_REQUESTS: &str = "too_many_requests";

/// The feature the list reads need.
const SHARER: &str = "sharer";
/// The feature `grant.preview` needs.
const GRANT_PREVIEW: &str = "grant_preview";
/// The feature the queue's ops need.
const QUEUE: &str = "queue";

/// `bad_request {member}`, as the socket refuses a member of the wrong
/// type: refused here before anything is sent, on either road.
fn bad_request(member: &str) -> ControlError {
    coded("bad_request", json!({"member": member}))
}

/// A device ID, or `bad_request {member: "peer"}`.
fn peer_id(device_id: &str) -> Result<DeviceId, ControlError> {
    device_id.parse().map_err(|_| bad_request("peer"))
}

/// A read: `op` with `params`, when `hello` lists `feature` (else
/// `unknown_command {op}`, nothing sent); its answer as the connector gave
/// it.
async fn read(
    client: &Client,
    op: &str,
    params: Map<String, Value>,
    feature: &str,
) -> Result<Value, ControlError> {
    client
        .call(op, params, Some(feature), READ_WITHIN, true)
        .await
        .map(|(v, _)| Value::Object(v))
        .map_err(|e| e.error())
}

/// `activity.list`'s params: only the members given (the connector's
/// defaults otherwise; it refuses a value out of bounds, `bad_request`).
#[must_use]
pub(crate) fn activity_params(
    recent_limit: Option<u32>,
    recent_hours: Option<u32>,
) -> Map<String, Value> {
    let mut p = Map::new();
    if let Some(n) = recent_limit {
        p.insert("recent_limit".to_owned(), json!(n));
    }
    if let Some(n) = recent_hours {
        p.insert("recent_hours".to_owned(), json!(n));
    }
    p
}

/// `activity.list`.
pub(crate) async fn activity(
    client: &Client,
    recent_limit: Option<u32>,
    recent_hours: Option<u32>,
) -> Result<Value, ControlError> {
    read(
        client,
        "activity.list",
        activity_params(recent_limit, recent_hours),
        SHARER,
    )
    .await
}

/// `peers.list`.
pub(crate) async fn peers(client: &Client) -> Result<Value, ControlError> {
    read(client, "peers.list", Map::new(), SHARER).await
}

/// `notices.list` (C49): the owner's notices, kept by the connector.
pub(crate) async fn notices(client: &Client) -> Result<Value, ControlError> {
    read(client, "notices.list", Map::new(), SHARER).await
}

/// A queue op that is never a dialog and no safety op: over the socket
/// only. One the socket could not take is not sent again here; the owner
/// presses again.
async fn queued(
    client: &Client,
    op: &str,
    params: Map<String, Value>,
) -> Result<Map<String, Value>, ControlError> {
    client
        .call(op, params, Some(QUEUE), QUEUED_WITHIN, false)
        .await
        .map(|(v, _)| v)
        .map_err(|e| e.error())
}

/// `notice.close {notice}` (C49): never a dialog; it only takes a notice
/// away. `notice` is an ID `notices.list` gave.
pub(crate) async fn notice_close(
    client: &Client,
    notice: &str,
) -> Result<Map<String, Value>, ControlError> {
    if notice.is_empty() || notice.len() > 256 {
        return Err(bad_request("notice"));
    }
    let mut p = Map::new();
    p.insert("notice".to_owned(), json!(notice));
    queued(client, "notice.close", p).await
}

/// `notice.check_again {notice}` (C17, "Check again"): never a dialog; it
/// only tries a request waiting for free disk at once. `notice` is an ID
/// `notices.list` gave.
pub(crate) async fn notice_check_again(
    client: &Client,
    notice: &str,
) -> Result<Map<String, Value>, ControlError> {
    if notice.is_empty() || notice.len() > 256 {
        return Err(bad_request("notice"));
    }
    let mut p = Map::new();
    p.insert("notice".to_owned(), json!(notice));
    queued(client, "notice.check_again", p).await
}

/// `peer.name {peer, name}` (C49, "Add name"): never a dialog. The name
/// stays on this computer, is never sent and grants nothing; the
/// connector checks it (`pairing::name_ok`, no hidden character). An
/// empty one takes the name away.
pub(crate) async fn peer_name(
    client: &Client,
    device_id: &str,
    name: &str,
) -> Result<Map<String, Value>, ControlError> {
    let peer = peer_id(device_id)?;
    if name.len() > 4096 {
        return Err(bad_request("name"));
    }
    let mut p = Map::new();
    p.insert("peer".to_owned(), json!(peer));
    p.insert("name".to_owned(), json!(name));
    queued(client, "peer.name", p).await
}

// ---- C49 part 4b: the owner's six-word check ----

/// The system dialog after "Yes, the same" (Dee, 15 Dec): its title.
pub(crate) const CHECK_TITLE: &str = "Were the six words the same?";
/// Its yes; the other button is "Cancel", which goes back to the words
/// with nothing changed. "No, different" is in the box, never here.
pub(crate) const CHECK_YES: &str = "Yes, the same";

/// The question after "Yes, the same": the six words numbered, as the
/// connector gave them to this read (Randy's ruling on #1698: the owner's
/// yes is to words Rust read, never the page's), then Dee's sentence
/// naming the person (`person_name::check_inside`, from the connector's
/// row). The box stays behind it.
#[must_use]
pub(crate) fn check_question(
    device_id: &str,
    session: &str,
    words: &[String],
    typed_name: Option<&str>,
    kind: Option<&str>,
) -> Question {
    let who = crate::person_name::check_inside(typed_name, kind);
    let numbered: Vec<String> = words
        .iter()
        .enumerate()
        .map(|(i, w)| format!("{}. {w}", i + 1))
        .collect();
    Question {
        target: format!("reverify:{device_id}:{session}"),
        title: CHECK_TITLE,
        message: format!(
            "{}\n\nIf you say yes, {who} counts as checked and can pass cards to your agent. {}",
            numbered.join("\n"),
            crate::confirm::IF_DIFFERENT
        ),
        yes: CHECK_YES,
    }
}

/// `reverify.view {peer}` (C49 part 4a): where the check with the person
/// stands, as codes; the six words only while they are compared.
pub(crate) async fn reverify_view(client: &Client, device_id: &str) -> Result<Value, ControlError> {
    let peer = peer_id(device_id)?;
    let mut p = Map::new();
    p.insert("peer".to_owned(), json!(peer));
    read(client, "reverify.view", p, SHARER).await
}

/// `reverify.start {peer}`: never a dialog (it only asks the friend's app).
pub(crate) async fn reverify_start(
    client: &Client,
    device_id: &str,
) -> Result<Map<String, Value>, ControlError> {
    let peer = peer_id(device_id)?;
    let mut p = Map::new();
    p.insert("peer".to_owned(), json!(peer));
    queued(client, "reverify.start", p)
        .await
        .map(|a| session_only(&a))
}

/// What a check command's answer passes on to the page: `ok` and the
/// session (`view.session`) only. The connector answers with the whole
/// `ReverifyView`, whose `name` (what the device pinned for itself) and
/// `peer_warning` (free text) the page must never get.
fn session_only(answer: &Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    if let Some(ok) = answer.get("ok").filter(|v| v.is_boolean()) {
        out.insert("ok".to_owned(), ok.clone());
    }
    if let Some(session) = answer
        .get("view")
        .and_then(|v| v.get("session"))
        .and_then(Value::as_str)
    {
        out.insert("view".to_owned(), json!({ "session": session }));
    }
    out
}

/// A session ID the page names: plain and bounded, else `bad_request`.
fn session_of(session: &str) -> Result<&str, ControlError> {
    if session.is_empty()
        || session.len() > 64
        || !session
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(bad_request("session"));
    }
    Ok(session)
}

/// `reverify.cancel {peer, session}`: never a dialog (it only ends the
/// check, and trust changes only at a match).
pub(crate) async fn reverify_cancel(
    client: &Client,
    device_id: &str,
    session: &str,
) -> Result<Map<String, Value>, ControlError> {
    let peer = peer_id(device_id)?;
    let mut p = Map::new();
    p.insert("peer".to_owned(), json!(peer));
    p.insert("session".to_owned(), json!(session_of(session)?));
    queued(client, "reverify.cancel", p)
        .await
        .map(|a| session_only(&a))
}

/// The six words the connector shows now for `session`, read fresh (and
/// only words of the safety word list): the
/// page names the session it showed, never the words. Another session, one
/// past its words, or one the friend started (the owner's box answers only
/// its own checks) is `reverify_session_mismatch` and nothing is sent.
async fn shown_words(
    client: &Client,
    device_id: &str,
    session: &str,
) -> Result<Vec<String>, ControlError> {
    let view = reverify_view(client, device_id).await?;
    let check = view.get("check").filter(|c| {
        c.get("session").and_then(Value::as_str) == Some(session)
            && c.get("side").and_then(Value::as_str) == Some("initiator")
            && c.get("stage").and_then(Value::as_str) == Some("compare")
    });
    let words: Option<Vec<String>> = check
        .and_then(|c| c.get("words"))
        .and_then(|w| serde_json::from_value(w.clone()).ok());
    // Six words of the safety word list, nothing else: they are shown in
    // the system dialog, so no other text can ride in with them.
    let list = batonly_core::pairing::wordlist();
    match words {
        Some(w) if w.len() == 6 && w.iter().all(|x| list.contains(&x.as_str())) => Ok(w),
        _ => Err(coded("reverify_session_mismatch", json!({}))),
    }
}

/// "No, different" (`reverify.decide {matched: false}`): no dialog and no
/// `confirmed` (Steerer's ruling, C49 part 4a): it can only keep or start
/// a pause. The words are the connector's, read fresh.
pub(crate) async fn reverify_no(
    client: &Client,
    device_id: &str,
    session: &str,
) -> Result<Map<String, Value>, ControlError> {
    let peer = peer_id(device_id)?;
    let session = session_of(session)?;
    let words = shown_words(client, device_id, session).await?;
    let mut p = Map::new();
    p.insert("peer".to_owned(), json!(peer));
    p.insert("session".to_owned(), json!(session));
    p.insert("matched".to_owned(), json!(false));
    p.insert("words".to_owned(), json!(words));
    queued(client, "reverify.decide", p)
        .await
        .map(|a| session_only(&a))
}

/// "Yes, the same": the words read fresh, then the system dialog (`ask`),
/// built from the person's fresh row (the typed name and the kind, never
/// the page's), and only on its yes `reverify.decide {matched: true,
/// words, confirmed: true}`. A no or a closed dialog sends nothing.
pub(crate) async fn reverify_yes<F, Fut>(
    client: &Client,
    device_id: &str,
    session: &str,
    ask: F,
) -> Result<Map<String, Value>, ControlError>
where
    F: FnOnce(Question) -> Fut,
    Fut: Future<Output = Answer>,
{
    let peer = peer_id(device_id)?;
    let session = session_of(session)?;
    let words = shown_words(client, device_id, session).await?;
    let (list, _) = client
        .call("peers.list", Map::new(), Some(SHARER), READ_WITHIN, true)
        .await
        .map_err(|e| e.error())?;
    let row = list
        .get("peers")
        .and_then(Value::as_array)
        .and_then(|rows| {
            rows.iter()
                .find(|r| r.get("peer").and_then(Value::as_str) == Some(device_id))
        })
        .ok_or_else(|| coded("no_peer_named", json!({})))?;
    let text = |k: &str| row.get(k).and_then(Value::as_str);
    let q = check_question(device_id, session, &words, text("typed_name"), text("kind"));
    if let Some(code) = ask(q).await.refusal() {
        return Err(coded(code, json!({})));
    }
    let mut p = Map::new();
    p.insert("peer".to_owned(), json!(peer));
    p.insert("session".to_owned(), json!(session));
    p.insert("matched".to_owned(), json!(true));
    p.insert("words".to_owned(), json!(words));
    p.insert("confirmed".to_owned(), json!(true));
    client
        .call("reverify.decide", p, Some(QUEUE), QUEUED_WITHIN, false)
        .await
        .map(|(v, _)| session_only(&v))
        .map_err(|e| e.error())
}

/// `grants.list`.
pub(crate) async fn grants(client: &Client) -> Result<Value, ControlError> {
    read(client, "grants.list", Map::new(), SHARER).await
}

/// `grant.preview {peer, spec}`: what issuing `spec` to the device would
/// change, as the connector gave it. `spec` is sent as it is (the
/// connector's grant parser decides; a `spec` it can't parse is its
/// `bad_request`); one that is not a JSON object is refused here, as the
/// socket refuses it (`bad_request {member: "spec"}`), nothing sent. A
/// read: never the file queue, never `confirmed`.
pub(crate) async fn grant_preview(
    client: &Client,
    device_id: &str,
    spec: Value,
) -> Result<Value, ControlError> {
    let peer = peer_id(device_id)?;
    let Value::Object(spec) = spec else {
        return Err(bad_request("spec"));
    };
    let mut params = Map::new();
    params.insert("peer".to_owned(), json!(peer));
    params.insert("spec".to_owned(), Value::Object(spec));
    read(client, "grant.preview", params, GRANT_PREVIEW).await
}

/// The #392 guards a `spec` may name: when it names none, the issue sends
/// the ones of the preview its dialog showed.
const GUARDS: [&str; 3] = ["base_grant_id", "base_revision", "expect_new"];

/// A warning of a preview in plain words, never its code name; `None` for
/// the warnings of paying ways that Phase 2D refuses (N6: starter tasks, a
/// daily budget, the personal subscription, a task that runs on a device that
/// is not the owner's own), which no grant of this phase can raise. A code
/// this app does not know says only that there is one more warning.
fn warning_words(code: &str) -> Option<&'static str> {
    match code {
        "mode3_not_own_device"
        | "starter_over_budget"
        | "subscription_login_not_checked"
        | batonly_connector::runtime::subscription::SUBSCRIPTION_LOGIN_WARNING => None,
        "loaded_skill_ask" => Some("Some skills of your agent will ask you before they run."),
        "loaded_skill_never" => Some("Some skills of your agent stay switched off for them."),
        _ => Some("Batonly has one more warning about this change."),
    }
}

/// The sentences of a grant question after the first, each with a space
/// before it: more access, cards that stop, warnings. Nothing about who pays
/// (the payer switch, starter tasks and the daily budget cannot be reached in
/// Phase 2D: N6 gives every friend the same payer, "No 'who pays' choice
/// anywhere").
fn grant_extras(preview: &Map<String, Value>) -> String {
    let mut m = String::new();
    if preview.get("widens").and_then(Value::as_bool) == Some(true) {
        m.push_str(" They will be able to do more than they can now.");
    }
    if preview.get("restarts_runtime").and_then(Value::as_bool) == Some(true) {
        m.push_str(
            " Sharing stops for a moment and starts again; cards your agent is working on stop.",
        );
    }
    let mut seen: Vec<&'static str> = Vec::new();
    for w in preview
        .get("warnings")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        let Some(words) = warning_words(w.get("code").and_then(Value::as_str).unwrap_or_default())
        else {
            continue;
        };
        if !seen.contains(&words) {
            seen.push(words);
            m.push(' ');
            m.push_str(words);
        }
    }
    m
}

/// Whether a preview changes nothing for an existing grant: there is
/// nothing to ask, so nothing is asked and nothing is issued.
fn nothing_changes(preview: &Map<String, Value>) -> bool {
    let renew = preview.get("base_grant_id").is_some_and(|v| !v.is_null());
    let none = preview
        .get("changes")
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty);
    renew && none
}

/// The question before issuing a grant, from a fresh `grant.preview`'s
/// answer, in Dee's words (C48): one sentence with the person's name and
/// what they get, then only what they can decide on. No agent name (one
/// agent per owner), no setting name, no code name, no device code. The
/// title is fixed text, so the name is in the sentence.
#[must_use]
pub(crate) fn issue_question(
    preview: &Map<String, Value>,
    name: Option<&str>,
    device_id: &str,
) -> Question {
    let who = device(name, device_id);
    let renew = preview.get("base_grant_id").is_some_and(|v| !v.is_null());
    let mut m = if renew {
        format!(
            "{} will be able to do something different with your agent.",
            crate::confirm::sentence(&who)
        )
    } else {
        format!(
            "{} will be able to use your agent.",
            crate::confirm::sentence(&who)
        )
    };
    m.push_str(&grant_extras(preview));
    Question {
        target: format!("grant_issue:{device_id}"),
        title: if renew {
            "Change what they can do?"
        } else {
            "Let them in?"
        },
        message: m,
        yes: if renew { "Change it" } else { "Let them in" },
    }
}

/// `spec` with the #392 guards of the preview the dialog showed, when it
/// names none of its own: `base_grant_id` and `base_revision` for a grant
/// that exists, else `expect_new: true`. A `spec` that names one is sent
/// as it is: the preview already checked it against the live grant, and
/// the issue checks it again.
fn guarded(mut spec: Map<String, Value>, preview: &Map<String, Value>) -> Map<String, Value> {
    if GUARDS.iter().any(|g| spec.contains_key(*g)) {
        return spec;
    }
    match (preview.get("base_grant_id"), preview.get("base_revision")) {
        (Some(id), Some(rev)) if !id.is_null() && !rev.is_null() => {
            spec.insert("base_grant_id".to_owned(), id.clone());
            spec.insert("base_revision".to_owned(), rev.clone());
        }
        _ => {
            spec.insert("expect_new".to_owned(), json!(true));
        }
    }
    spec
}

/// `grant.issue {peer, spec, confirmed}`, after the system dialog (`ask`)
/// built from a fresh `grant.preview {peer, spec}` (ui-contract.md § 5.6):
/// the preview's refusal is passed on with nothing asked; on the yes the
/// issue is sent with `confirmed: true` and the preview's base revision
/// ([`guarded`]), so a grant changed in between is refused (`superseded`,
/// `stale_revision`, or the base check's `command_failed`), never widened.
/// The device's name in the question is read from `peers.list` when it
/// can be (the ID alone otherwise). Over the socket only: not a safety op,
/// and its dialog needs the preview the socket gives, so never the file
/// queue. The answer (`{grant, warnings?, starter_exposure?}`) and a
/// refusal are passed on as the connector gave them.
pub(crate) async fn grant_issue<F, Fut>(
    client: &Client,
    device_id: &str,
    spec: Value,
    ask: F,
) -> Result<Map<String, Value>, ControlError>
where
    F: FnOnce(Question) -> Fut,
    Fut: Future<Output = Answer>,
{
    let peer = peer_id(device_id)?;
    let Value::Object(spec) = spec else {
        return Err(bad_request("spec"));
    };
    let mut params = Map::new();
    params.insert("peer".to_owned(), json!(peer));
    params.insert("spec".to_owned(), Value::Object(spec.clone()));
    let (preview, _) = client
        .call(
            "grant.preview",
            params,
            Some(GRANT_PREVIEW),
            READ_WITHIN,
            true,
        )
        .await
        .map_err(|e| e.error())?;
    let name = match client
        .call("peers.list", Map::new(), Some(SHARER), READ_WITHIN, true)
        .await
    {
        Ok((list, _)) => row_of(&list, device_id).ok().and_then(|s| s.name),
        Err(_) => None,
    };
    // Nothing changes: there is nothing to ask and nothing to issue (Dee,
    // C48). Refused here, before any question and before anything is sent.
    if nothing_changes(&preview) {
        return Err(coded("nothing_to_change", json!({})));
    }
    let q = issue_question(&preview, name.as_deref(), device_id);
    if let Some(code) = ask(q).await.refusal() {
        return Err(coded(code, json!({})));
    }
    let mut params = Map::new();
    params.insert("peer".to_owned(), json!(peer));
    params.insert("spec".to_owned(), Value::Object(guarded(spec, &preview)));
    params.insert("confirmed".to_owned(), json!(true));
    client
        .call("grant.issue", params, Some(QUEUE), QUEUED_WITHIN, false)
        .await
        .map(|(v, _)| v)
        .map_err(|e| e.error())
}

// ---- #407 part 2: "Approve and stop asking" ----

/// The waiting task is not a task start (an answer, or the runtime's own
/// question): no skill policy decides it.
pub(crate) const NOT_A_SKILL_START: &str = "not_a_skill_start";
/// The waiting task names no skill (plain chat).
pub(crate) const NO_SKILL: &str = "no_skill";
/// The requester has no live grant (none, or revoked).
pub(crate) const NO_GRANT: &str = "no_grant";
/// The requester's grant is stored but can't be read.
pub(crate) const GRANT_UNREADABLE: &str = "grant_unreadable";
/// The requester's grant is being revoked (the connector's own code).
pub(crate) const REVOCATION_IN_PROGRESS: &str = "revocation_in_progress";
/// The grant does not have the skill at `ask` on the task's agent
/// (`params.policy`: what it has, `none` when the agent is not shared).
pub(crate) const SKILL_NOT_ASK: &str = "skill_not_ask";
/// An agent of the grant has its own caps, which a re-issue from the app
/// cannot carry over (as `batonly grant issue`; `params.agent_id`).
pub(crate) const GRANT_AGENT_CAPS: &str = "grant_agent_caps";
/// The grant's agents share no mode, so one set can't be written out.
pub(crate) const GRANT_MODES_DIFFER: &str = "grant_modes_differ";
/// The codes above the app decides itself (errors.md § "Approve and stop
/// asking" codes lists the same set; a test compares them).
/// `revocation_in_progress` is the connector's.
#[cfg(test)]
pub(crate) const APP_CODES: &[&str] = &[
    NOT_A_SKILL_START,
    NO_SKILL,
    NO_GRANT,
    GRANT_UNREADABLE,
    SKILL_NOT_ASK,
    GRANT_AGENT_CAPS,
    GRANT_MODES_DIFFER,
];

/// What "Approve and stop asking" did: the grant issued (`grant.issue`'s
/// answer as the connector gave it), then the approval's result: the
/// task's new state, or why the approval did not go through although the
/// grant changed (the task then still waits, and B can approve it as any
/// other).
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct ApprovedAndAllowed {
    pub grant: Map<String, Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_error: Option<ControlError>,
}

/// How wide a policy is: `never`, then `ask`, then `auto`.
fn rank(p: SkillPolicy) -> u8 {
    match p {
        SkillPolicy::Never => 0,
        SkillPolicy::Ask => 1,
        SkillPolicy::Auto => 2,
    }
}

/// The narrower of two policies.
fn narrower(a: SkillPolicy, b: SkillPolicy) -> SkillPolicy {
    if rank(b) < rank(a) { b } else { a }
}

/// The policy's wire word.
fn policy_word(p: SkillPolicy) -> &'static str {
    match p {
        SkillPolicy::Never => "never",
        SkillPolicy::Ask => "ask",
        SkillPolicy::Auto => "auto",
    }
}

/// The requester's live grant in a fresh `grants.list` answer: refused
/// `no_grant` (no row, or a revoked grant), `grant_unreadable` (a stored
/// grant that does not parse) or `revocation_in_progress`.
fn live_grant(list: &Map<String, Value>, device_id: &str) -> Result<Grant, ControlError> {
    let row = list
        .get("grants")
        .and_then(Value::as_array)
        .and_then(|rows| {
            rows.iter()
                .find(|r| r.get("peer").and_then(Value::as_str) == Some(device_id))
        })
        .ok_or_else(|| coded(NO_GRANT, json!({})))?;
    let grant = match row.get("grant") {
        Some(Value::Null) | None => return Err(coded(GRANT_UNREADABLE, json!({}))),
        Some(g) => Grant::from_value(g).map_err(|_| coded(GRANT_UNREADABLE, json!({})))?,
    };
    if grant.status != GrantStatus::Active {
        return Err(coded(NO_GRANT, json!({})));
    }
    let revoking = row
        .get("agents")
        .and_then(Value::as_array)
        .is_some_and(|a| {
            a.iter()
                .any(|a| a.get("holder_state").and_then(Value::as_str) == Some("revoking"))
        });
    if revoking {
        return Err(coded(REVOCATION_IN_PROGRESS, json!({})));
    }
    Ok(grant)
}

/// The modes every agent of `current` has, in the first agent's order. A spec
/// has no member for an agent's default mode: the connector sets it to the
/// first mode. A grant with no shared mode, or whose agents default to
/// another mode, would come back changed without the dialog showing it, so
/// it is `grant_modes_differ`.
fn shared_modes(current: &Grant) -> Result<Vec<u64>, ControlError> {
    let mut each = current.agents.iter();
    let first: Vec<u64> = each
        .next()
        .map(|a| a.modes.iter().map(|m| m.number()).collect())
        .unwrap_or_default();
    let rest: Vec<_> = each.collect();
    let modes: Vec<u64> = first
        .into_iter()
        .filter(|m| {
            rest.iter()
                .all(|a| a.modes.iter().any(|x| x.number() == *m))
        })
        .collect();
    if modes.is_empty()
        || current
            .agents
            .iter()
            .any(|a| Some(a.default_mode.number()) != modes.first().copied())
    {
        return Err(coded(GRANT_MODES_DIFFER, json!({})));
    }
    Ok(modes)
}

/// The re-issue of `current` with `skill` set to `auto` on agent `agent_id`
/// and nothing else asked for: every other field written out as `current`
/// has it (the connector fills a field the spec leaves out with its
/// default, not with the live grant's, so the app writes each one out, as
/// `batonly grant issue` does for a re-issue), pinned (`pinned`, each
/// agent's skills in `agent_skills`: a `connector.toml` changed since is
/// refused rather than widened) and tied to `current`'s revision
/// (`base_grant_id`, `base_revision`: a grant changed since is refused,
/// `superseded` or `stale_revision`).
///
/// Narrowed where one grant spec can't say what `current` has, as the
/// CLI's re-issue: one `default_skill_policy` for all agents (the
/// narrowest), the modes every agent shares, one wait for approval and
/// input (the shorter). The preview shows each such change in the dialog.
///
/// # Errors
///
/// `skill_not_ask {policy}` (the agent does not have `skill` at `ask`),
/// `grant_agent_caps {agent_id}`, `grant_modes_differ`.
pub(crate) fn allow_spec(
    current: &Grant,
    agent_id: &str,
    skill: &str,
) -> Result<Map<String, Value>, ControlError> {
    let policy = current.agent(agent_id).map(|a| a.skill_policy(Some(skill)));
    if policy != Some(SkillPolicy::Ask) {
        return Err(coded(
            SKILL_NOT_ASK,
            json!({"policy": policy.map_or("none", policy_word)}),
        ));
    }
    if let Some(a) = current
        .agents
        .iter()
        .find(|a| a.caps.as_ref().is_some_and(|c| !c.is_empty()))
    {
        return Err(coded(
            GRANT_AGENT_CAPS,
            json!({"agent_id": a.agent_id.as_str()}),
        ));
    }
    let mut agent_skills: BTreeMap<String, BTreeMap<String, SkillPolicy>> = current
        .agents
        .iter()
        .map(|a| (a.agent_id.to_string(), a.skills.clone()))
        .collect();
    if let Some(s) = agent_skills.get_mut(agent_id) {
        s.insert(skill.to_owned(), SkillPolicy::Auto);
    }
    let mut skills: BTreeMap<String, SkillPolicy> = BTreeMap::new();
    for (k, p) in agent_skills.values().flatten() {
        skills
            .entry(k.clone())
            .and_modify(|q| *q = narrower(*q, *p))
            .or_insert(*p);
    }
    let modes = shared_modes(current)?;
    let spec = GrantSpec {
        agents: current
            .agents
            .iter()
            .map(|a| a.agent_id.to_string())
            .collect(),
        skills,
        default_skill_policy: current
            .agents
            .iter()
            .map(|a| a.default_skill_policy)
            .reduce(narrower)
            .unwrap_or(SkillPolicy::Never),
        // Each agent's plain chat written out, as the CLI's re-issue: one
        // the grant left implicit is pinned at the policy it has.
        plain_chat: None,
        agent_plain_chat: current
            .agents
            .iter()
            .map(|a| (a.agent_id.to_string(), a.plain_chat_policy()))
            .collect(),
        mode3_max_keep_s: current
            .mode3
            .filter(|_| modes.contains(&3))
            .map(|m| m.max_keep_s),
        modes,
        wall_clock_s: current.caps.wall_clock_s,
        no_wall_clock: current.caps.wall_clock_s.is_none(),
        concurrent_tasks: current.concurrent_tasks,
        expires_in_days: None,
        expires_at: current.expires_at,
        base_grant_id: Some(current.grant_id.clone()),
        base_revision: Some(current.revision),
        expect_new: false,
        wait_s: current.timeouts.approval_s.min(current.timeouts.input_s),
        spend_usd: current.caps.spend_usd.as_ref().map(ToString::to_string),
        turns: current.caps.turns,
        auto_resubmit: current.restart.auto_resubmit_max,
        pinned: true,
        agent_skills,
        // Pinned: every skill is named per agent, so none is unnamed.
        unnamed_skills: batonly_connector::daemon::UnnamedSkills::Ask,
        starter: None,
        agent_starter: BTreeMap::new(),
        // Each agent's free tasks kept as they are (the connector checks
        // they are the live grant's, and needs no starter key for them).
        kept_starter: current
            .agents
            .iter()
            .filter_map(|a| a.starter_raw().map(|s| (a.agent_id.to_string(), s.clone())))
            .collect(),
    };
    match serde_json::to_value(spec) {
        Ok(Value::Object(m)) => Ok(m),
        _ => Err(coded("bad_request", json!({"member": "spec"}))),
    }
}

/// The one question before "Approve and stop asking": the request as the
/// approval dialog describes it, what the grant change does (from the
/// fresh `grant.preview`, as the grant dialog describes it), and in plain
/// words that this request is approved too and that, from now on, tasks
/// from this device that use this skill on this agent start without
/// asking.
#[must_use]
pub(crate) fn allow_question(
    items: &[crate::approvals::ApprovalView],
    a: &crate::approvals::ApprovalView,
    preview: &Map<String, Value>,
) -> Question {
    let who = device(a.requester_name.as_deref(), &a.requester_id);
    // The card as the approval question shows it, then Dee's sentence.
    let request = crate::confirm::approval_question(items, a).message;
    let card = a
        .request
        .skill_id
        .as_deref()
        .map_or_else(String::new, |s| crate::notices::plain(s, 40));
    let (whose, page) = if crate::confirm::is_named(a.requester_name.as_deref()) {
        (format!("{who}'s"), format!("{who}'s page"))
    } else {
        (format!("The cards of {who},"), "its page".to_owned())
    };
    let extras = grant_extras(preview);
    let more = if extras.is_empty() {
        String::new()
    } else {
        format!("\n\n{}", extras.trim_start())
    };
    let message = if crate::confirm::is_named(a.requester_name.as_deref()) {
        format!(
            "{request}\n\n{whose} \"{card}\" cards will now go to your agent without asking you. \
             You can change this on {page}.{more}"
        )
    } else {
        format!(
            "{request}\n\nThe \"{card}\" cards of {who} will now go to your agent without asking you. \
             You can change this on {page}.{more}"
        )
    };
    Question {
        target: format!("approve_allow:{}", a.request.task_id),
        title: "Approve and stop asking?",
        message,
        yes: "Approve and stop asking",
    }
}

/// "Approve and stop asking" (#407 part 2): approve the waiting task
/// `task_id` and re-issue its requester's grant with the task's skill set
/// to `auto` on its agent, after one system dialog (`ask`).
///
/// Everything is read fresh from the connector: the task from
/// `approvals.list` (it must be listed, with the view the page showed
/// (`page_view`), ready, a task start that names a skill, and B's
/// `unseen_ack` given when part of it can't be shown), the requester's
/// grant from `grants.list` ([`allow_spec`] builds the re-issue from it),
/// and the dialog's `grant.preview` of that re-issue. The page names only
/// the task.
///
/// On the yes only, `grant.issue {peer, spec, confirmed: true}` is sent
/// first and, only once it succeeded, the task is approved through the
/// approvals' own path ([`crate::approvals::Approvals::decide`], with the
/// view the dialog described): a refused grant (`superseded`,
/// `stale_revision`, ...) leaves the task waiting with nothing approved.
/// The approval after a grant that went through can still be refused (the
/// task ended or changed meanwhile): the answer then carries the grant and
/// the approval's code, and the task waits for B as before. Any other
/// answer of the dialog sends nothing.
///
/// # Errors
///
/// Nothing changed: the reads' and the issue's refusals, the dialog's
/// codes, `unknown_task`, `view_required`, `view_changed`,
/// `files_not_shown`, `unseen_not_acknowledged`, `not_a_skill_start
/// {kind}`, `no_skill`, `no_grant`, `grant_unreadable`,
/// `revocation_in_progress`, `skill_not_ask {policy}`, `grant_agent_caps
/// {agent_id}`, `grant_modes_differ`.
pub(crate) async fn approve_and_allow<F, Fut>(
    approvals: &crate::approvals::Approvals,
    client: &Client,
    task_id: &str,
    page_view: Option<&str>,
    unseen_ack: bool,
    ask: F,
) -> Result<ApprovedAndAllowed, ControlError>
where
    F: FnOnce(Question) -> Fut,
    Fut: Future<Output = Answer>,
{
    use batonly_connector::daemon::ApprovalKind;
    let (dir, _, items) = client.approvals().await.map_err(|e| e.error())?;
    // The names come from the peer files: off the async threads.
    let st =
        tauri::async_runtime::spawn_blocking(move || crate::approvals::socket_state(&dir, items))
            .await
            .map_err(|_| coded("store_error", json!({})))?;
    let item = crate::confirm::approval_target(&st.items, task_id, page_view)
        .map_err(|c| coded(c, json!({})))?;
    let req = &item.request;
    if req.kind != ApprovalKind::TaskStart {
        return Err(coded(NOT_A_SKILL_START, json!({"kind": req.kind})));
    }
    let Some(skill) = req.skill_id.as_deref() else {
        return Err(coded(NO_SKILL, json!({})));
    };
    // The connector would refuse the approval after the grant changed.
    if !req.unseen.is_empty() && !unseen_ack {
        return Err(coded("unseen_not_acknowledged", json!({})));
    }
    let peer = peer_id(&item.requester_id)?;
    let (list, _) = client
        .call("grants.list", Map::new(), Some(SHARER), READ_WITHIN, true)
        .await
        .map_err(|e| e.error())?;
    let current = live_grant(&list, &item.requester_id)?;
    let spec = allow_spec(&current, &req.agent_id, skill)?;
    let mut params = Map::new();
    params.insert("peer".to_owned(), json!(peer));
    params.insert("spec".to_owned(), Value::Object(spec.clone()));
    let (preview, _) = client
        .call(
            "grant.preview",
            params,
            Some(GRANT_PREVIEW),
            READ_WITHIN,
            true,
        )
        .await
        .map_err(|e| e.error())?;
    let described = req.view.clone();
    if let Some(code) = ask(allow_question(&st.items, item, &preview))
        .await
        .refusal()
    {
        return Err(coded(code, json!({})));
    }
    let mut params = Map::new();
    params.insert("peer".to_owned(), json!(peer));
    params.insert("spec".to_owned(), Value::Object(spec));
    params.insert("confirmed".to_owned(), json!(true));
    let (grant, _) = client
        .call("grant.issue", params, Some(QUEUE), QUEUED_WITHIN, false)
        .await
        .map_err(|e| e.error())?;
    let approved = approvals
        .decide(task_id, true, Some(&described), unseen_ack, None)
        .await;
    Ok(ApprovedAndAllowed {
        grant,
        task_state: approved.as_ref().ok().cloned(),
        approval_error: approved.err(),
    })
}

/// `{op, ...}` as the queue body; its op.
fn op_of(body: &Map<String, Value>) -> &str {
    body.get("op").and_then(Value::as_str).unwrap_or_default()
}

/// Send the safety op `body` (`{op, ...params}`): over the socket, and
/// through the file queue when nothing could be sent there or the socket
/// refused it `too_many_requests`. Its result, as the connector stored it.
async fn safety(
    client: &Client,
    body: Map<String, Value>,
) -> Result<Map<String, Value>, ControlError> {
    let mut params = body.clone();
    params.remove("op");
    match client
        .call(op_of(&body), params, Some(QUEUE), QUEUED_WITHIN, false)
        .await
    {
        Ok((v, _)) => Ok(v),
        // Not sent, or refused before it was queued: the second road.
        Err(CallError::NotSent(_)) => file_queue(client, body).await,
        Err(CallError::Refused(e)) if e.code == TOO_MANY_REQUESTS => file_queue(client, body).await,
        // Refused for itself, or sent and not answered (lost, still
        // queued): never sent again.
        Err(e) => Err(e.error()),
    }
}

/// Queue `body` through the connector's file queue, as the CLI does
/// (`sharing.pause`: the pause written to the store first). A connector
/// that does not run is not waited for: it runs the command when it starts.
async fn file_queue(
    client: &Client,
    body: Map<String, Value>,
) -> Result<Map<String, Value>, ControlError> {
    let (dir, running) = client.locate_dir().map_err(|u| u.error())?;
    let wait = if running {
        // Never upgrade a running connector's command store.
        daemon::check_command_queue(&dir).map_err(|_| coded("command_failed", json!({})))?;
        client.queue_wait
    } else {
        Duration::ZERO
    };
    let pause = op_of(&body) == daemon::control::OP_SHARING_PAUSE;
    let body = Value::Object(body);
    let out = if pause {
        daemon::control::pause_sharing_outcome(&dir, wait).await
    } else {
        daemon::submit_command(&dir, &body, wait).await
    };
    stored(out)
}

/// A file queue outcome as the socket gives one: the result without its
/// `ok`, or `{code, params}` (never the English `error`; a queue failure's
/// text, which can name a path, is not passed on).
fn stored(out: Result<CommandOutcome, DaemonError>) -> Result<Map<String, Value>, ControlError> {
    match out {
        Ok(CommandOutcome::Done(Value::Object(mut v))) => {
            if v.remove("ok") == Some(Value::Bool(true)) {
                Ok(v)
            } else {
                Err(refusal(&v))
            }
        }
        Ok(CommandOutcome::Done(_)) | Err(_) => Err(coded("command_failed", json!({}))),
        Ok(CommandOutcome::Queued(st)) => Err(coded(
            match st {
                CommandState::NotRunning => "queued_not_running",
                CommandState::Starting => "queued_starting",
                CommandState::Waiting => "queued_waiting",
                CommandState::Running => "queued_running",
            },
            json!({}),
        )),
    }
}

/// `sharing.pause` ("Stop sharing everywhere"): never a dialog.
pub(crate) async fn pause(client: &Client) -> Result<Map<String, Value>, ControlError> {
    let body = json!({"op": daemon::control::OP_SHARING_PAUSE});
    safety(client, body.as_object().cloned().unwrap_or_default()).await
}

/// `task.stop {task}`: never a dialog.
pub(crate) async fn stop_task(
    client: &Client,
    task_id: &str,
) -> Result<Map<String, Value>, ControlError> {
    let body = daemon::control::stop_task_body(task_id);
    safety(client, body.as_object().cloned().unwrap_or_default()).await
}

/// `grant.revoke {peer, reason?}`: never a dialog. `reason` is B's words,
/// sent to the device; an empty one is left out.
pub(crate) async fn grant_revoke(
    client: &Client,
    device_id: &str,
    reason: Option<&str>,
) -> Result<Map<String, Value>, ControlError> {
    let peer = peer_id(device_id)?;
    let mut body = Map::new();
    body.insert("op".to_owned(), json!("grant.revoke"));
    body.insert("peer".to_owned(), json!(peer));
    if let Some(r) = reason.filter(|r| !r.is_empty()) {
        body.insert("reason".to_owned(), json!(r));
    }
    safety(client, body).await
}

/// The question before resuming sharing, from a fresh `status.get`'s
/// `sharing.paused_since` (the connector's own time).
#[must_use]
pub(crate) fn resume_question(_paused_since: &str) -> Question {
    Question {
        target: "sharing_resume".to_owned(),
        title: "Share again?",
        message: "Your friends can pass cards to your agent again.".to_owned(),
        yes: "Resume sharing",
    }
}

/// `sharing.resume`, after the system dialog (`ask`) built from a fresh
/// `status.get`. Not paused: nothing is asked or sent, and the answer is
/// `{was_paused: false}`, as the connector's would be. Not a safety op: no
/// file queue (its dialog needs the fresh status the socket gives).
pub(crate) async fn resume<F, Fut>(
    client: &Client,
    ask: F,
) -> Result<Map<String, Value>, ControlError>
where
    F: FnOnce(Question) -> Fut,
    Fut: Future<Output = Answer>,
{
    let (status, _) = client
        .call("status.get", Map::new(), Some("status"), READ_WITHIN, true)
        .await
        .map_err(|e| e.error())?;
    let since = status
        .get("sharing")
        .and_then(|s| s.get("paused_since"))
        .and_then(Value::as_str);
    let Some(since) = since else {
        let mut r = Map::new();
        r.insert("was_paused".to_owned(), json!(false));
        return Ok(r);
    };
    if let Some(code) = ask(resume_question(since)).await.refusal() {
        return Err(coded(code, json!({})));
    }
    let mut params = Map::new();
    params.insert("confirmed".to_owned(), json!(true));
    client
        .call(
            daemon::control::OP_SHARING_RESUME,
            params,
            Some(QUEUE),
            QUEUED_WITHIN,
            false,
        )
        .await
        .map(|(v, _)| v)
        .map_err(|e| e.error())
}

// ---- #387 PR H2: B's connector settings (`config.update`, `config.undo`) ----

/// The feature the settings writes need (and, for their dialogs, the
/// reads they are built from: a connector with it serves `config_read`).
const CONFIG_WRITE: &str = "config_write";

/// The most characters a settings value or key may have and be asked about:
/// the new value is shown whole or the change is not asked.
const CONFIG_SHOWN_MAX: usize = 120;

/// A new settings value exactly as the question shows it; `None` when the
/// line could not show it whole and unaltered (too long, or holding
/// characters or spacing that a dialog line drops).
fn config_value_whole(v: &Value) -> Option<String> {
    match v {
        Value::Null => Some("none".to_owned()),
        Value::Bool(_) | Value::Number(_) => Some(v.to_string()),
        Value::String(s) if s.is_empty() => Some("(empty)".to_owned()),
        Value::String(s) => (crate::notices::plain(s, CONFIG_SHOWN_MAX) == *s).then(|| s.clone()),
        Value::Array(_) | Value::Object(_) => None,
    }
}

/// The question before changing the connector's settings, from a fresh
/// `config.diff`'s answer: every change (`key: from → to`; the closed list
/// of writable keys keeps it short; an old value may be cut), and whether
/// the connector needs a restart.
///
/// # Errors
///
/// `config_invalid {key, problem: "not_shown_whole"}` when a key or a new
/// value cannot be shown whole; `command_failed` for an answer without
/// `changes`.
pub(crate) fn config_update_question(diff: &Map<String, Value>) -> Result<Question, ControlError> {
    let Some(changes) = diff.get("changes").and_then(Value::as_array) else {
        return Err(coded("command_failed", json!({})));
    };
    // Checked as before, so a change that cannot be shown whole is still
    // refused; the question itself names no setting and no value (C48).
    for c in changes {
        let raw = c.get("key").and_then(Value::as_str).unwrap_or("?");
        let key = crate::notices::plain(raw, CONFIG_SHOWN_MAX);
        let to = c.get("to").and_then(config_value_whole);
        if to.is_none_or(|_| key != raw) {
            return Err(coded(
                "config_invalid",
                json!({"key": key, "problem": "not_shown_whole"}),
            ));
        }
    }
    // No press of the app reaches this question today, and a change here is
    // any key of the connector's file, which has no plain name; so it says
    // only what kind of change it is.
    let mut m = if changes.is_empty() {
        "Nothing changes in how Batonly shares.".to_owned()
    } else {
        "This changes how Batonly shares from this computer.".to_owned()
    };
    if diff.get("restart_needed").and_then(Value::as_bool) == Some(true) {
        m.push_str(" Batonly uses the new settings after sharing restarts.");
    }
    Ok(Question {
        target: "config_update".to_owned(),
        title: "Change Batonly's settings?",
        message: m,
        yes: "Change settings",
    })
}

/// `config.update {patch, preview_id, confirmed}`, after the system dialog
/// (`ask`) built from a fresh `config.diff {patch}` (ui-contract.md
/// § 5.6): the diff's refusal is passed on with nothing asked, and so is a
/// change the dialog could not show whole ([`config_update_question`]); on the yes
/// the update is sent with that diff's `preview_id` and `confirmed: true`,
/// so a file changed in between is refused (`preview_changed`), never
/// written. `patch` that is not a JSON object is refused here
/// (`bad_request {member: "patch"}`), nothing sent. Needs `config_write`
/// (else `unknown_command {op}`, nothing sent or asked). Over the socket
/// only, never the file queue. The answer (`{backup_id, restart_needed,
/// live}`) and a refusal are passed on as the connector gave them.
pub(crate) async fn config_update<F, Fut>(
    client: &Client,
    patch: Value,
    ask: F,
) -> Result<Map<String, Value>, ControlError>
where
    F: FnOnce(Question) -> Fut,
    Fut: Future<Output = Answer>,
{
    let Value::Object(patch) = patch else {
        return Err(bad_request("patch"));
    };
    let mut params = Map::new();
    params.insert("patch".to_owned(), Value::Object(patch.clone()));
    let (diff, _) = client
        .call("config.diff", params, Some(CONFIG_WRITE), READ_WITHIN, true)
        .await
        .map_err(|e| e.error())?;
    let Some(preview_id) = diff.get("preview_id").and_then(Value::as_str) else {
        return Err(coded("command_failed", json!({})));
    };
    let preview_id = preview_id.to_owned();
    // Every change is in the question, or nothing is asked or sent.
    let question = config_update_question(&diff)?;
    if let Some(code) = ask(question).await.refusal() {
        return Err(coded(code, json!({})));
    }
    let mut params = Map::new();
    params.insert("patch".to_owned(), Value::Object(patch));
    params.insert("preview_id".to_owned(), json!(preview_id));
    params.insert("confirmed".to_owned(), json!(true));
    client
        .call(
            "config.update",
            params,
            Some(CONFIG_WRITE),
            QUEUED_WITHIN,
            false,
        )
        .await
        .map(|(v, _)| v)
        .map_err(|e| e.error())
}

/// The question before undoing a settings change, from its row in a fresh
/// `config.get` (`at`: when it was made).
#[must_use]
pub(crate) fn config_undo_question(_at: &str) -> Question {
    Question {
        target: "config_undo".to_owned(),
        title: "Undo settings change?",
        message: "Undo your last change to Batonly's settings? Anything you changed since then \
             stays. Batonly uses them after sharing restarts."
            .to_owned(),
        yes: "Undo change",
    }
}

/// `config.undo {backup_id, confirmed}`, after the system dialog (`ask`)
/// built from a fresh `config.get`: a `backup_id` it does not list is
/// `bad_request {member: "backup_id"}` with nothing asked or sent; on the
/// yes the undo is sent with `confirmed: true`. Needs `config_write` (else
/// `unknown_command {op}`, nothing sent or asked). Over the socket only.
pub(crate) async fn config_undo<F, Fut>(
    client: &Client,
    backup_id: &str,
    ask: F,
) -> Result<Map<String, Value>, ControlError>
where
    F: FnOnce(Question) -> Fut,
    Fut: Future<Output = Answer>,
{
    let (got, _) = client
        .call(
            "config.get",
            Map::new(),
            Some(CONFIG_WRITE),
            READ_WITHIN,
            true,
        )
        .await
        .map_err(|e| e.error())?;
    let at = got
        .get("backups")
        .and_then(Value::as_array)
        .and_then(|list| {
            list.iter()
                .find(|b| b.get("backup_id").and_then(Value::as_str) == Some(backup_id))
        })
        .map(|b| {
            b.get("at")
                .and_then(Value::as_str)
                .unwrap_or("?")
                .to_owned()
        });
    let Some(at) = at else {
        return Err(bad_request("backup_id"));
    };
    if let Some(code) = ask(config_undo_question(&at)).await.refusal() {
        return Err(coded(code, json!({})));
    }
    let mut params = Map::new();
    params.insert("backup_id".to_owned(), json!(backup_id));
    params.insert("confirmed".to_owned(), json!(true));
    client
        .call(
            "config.undo",
            params,
            Some(CONFIG_WRITE),
            QUEUED_WITHIN,
            false,
        )
        .await
        .map(|(v, _)| v)
        .map_err(|e| e.error())
}

/// A device as the unpairing dialog shows it: its name as stored
/// (untrusted), and the pin `peer.remove` names.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Shown {
    pub name: Option<String>,
    pub pin: Value,
}

/// The device's row of a `peers.list` answer.
fn row_of(list: &Map<String, Value>, device_id: &str) -> Result<Shown, ControlError> {
    let row = list
        .get("peers")
        .and_then(Value::as_array)
        .and_then(|rows| {
            rows.iter()
                .find(|r| r.get("peer").and_then(Value::as_str) == Some(device_id))
        })
        .ok_or_else(|| coded("no_peer_named", json!({})))?;
    let pin = row
        .get("pin")
        .cloned()
        .ok_or_else(|| coded("unpairing_names_no_pin", json!({})))?;
    Ok(Shown {
        name: row.get("name").and_then(Value::as_str).map(str::to_owned),
        pin,
    })
}

/// The device's pair record read from the connector's files, when the
/// socket can't be read: the connector must run (unpairing needs it, as
/// for the CLI).
async fn from_files(client: &Client, peer: &DeviceId) -> Result<Shown, ControlError> {
    let (dir, running) = client.locate_dir().map_err(|u| u.error())?;
    if !running {
        return Err(coded("connector_not_running", json!({})));
    }
    let id = peer.clone();
    let read = tauri::async_runtime::spawn_blocking(move || DataDir::new(&dir).load_peer(&id))
        .await
        .map_err(|_| coded("store_error", json!({})))?;
    match read {
        Ok(Some(p)) => Ok(Shown {
            name: p.record.name.clone(),
            pin: daemon::unpair_command(peer, Some(&p))["pin"].clone(),
        }),
        Ok(None) => Err(coded("no_peer_named", json!({}))),
        // Never "no pin": nothing is changed.
        Err(_) => Err(coded("store_error", json!({}))),
    }
}

/// The question before unpairing, from the device's fresh row: its name
/// (untrusted: plain, quoted and isolated) and ID, and what unpairing does,
/// as the CLI says it.
#[must_use]
pub(crate) fn unpair_question(shown: &Shown, device_id: &str) -> Question {
    let who = device(shown.name.as_deref(), device_id);
    Question {
        target: format!("unpair:{device_id}"),
        title: "Remove this friend?",
        message: if crate::confirm::is_named(shown.name.as_deref()) {
            format!(
                "Remove {who}?\n\n{who}'s cards that are with your agent stop, and {who} needs a new link to come back."
            )
        } else {
            format!(
                "Remove {who}?\n\nThe cards of {who} that are with your agent stop, and it needs a new link to come back."
            )
        },
        yes: "Remove",
    }
}

/// `peer.remove {peer, pin, confirmed}`, after the system dialog (`ask`).
/// The device's row is read fresh (`peers.list`) and its `pin` sent; when
/// the socket can't be read (not reachable, an older connector, or its
/// limits), the pair record is read from the connector's files instead and
/// the op goes through the file queue, as the CLI's `pair remove` does.
pub(crate) async fn unpair<F, Fut>(
    client: &Client,
    device_id: &str,
    ask: F,
) -> Result<Map<String, Value>, ControlError>
where
    F: FnOnce(Question) -> Fut,
    Fut: Future<Output = Answer>,
{
    let peer = peer_id(device_id)?;
    let fresh = client
        .call("peers.list", Map::new(), Some(SHARER), READ_WITHIN, true)
        .await;
    let (shown, by_files) = match fresh {
        Ok((list, _)) => (row_of(&list, device_id)?, false),
        Err(CallError::NotSent(_)) => (from_files(client, &peer).await?, true),
        Err(CallError::Refused(e)) if e.code == TOO_MANY_REQUESTS => {
            (from_files(client, &peer).await?, true)
        }
        Err(e) => return Err(e.error()),
    };
    if let Some(code) = ask(unpair_question(&shown, device_id)).await.refusal() {
        return Err(coded(code, json!({})));
    }
    let mut body = Map::new();
    body.insert("op".to_owned(), json!(daemon::OP_UNPAIR));
    body.insert("peer".to_owned(), json!(peer));
    body.insert("pin".to_owned(), shown.pin);
    body.insert("confirmed".to_owned(), json!(true));
    if by_files {
        file_queue(client, body).await
    } else {
        safety(client, body).await
    }
}
