//! B's sharing commands for the window (#387 PR F3b; ui-contract.md
//! § 5.10): activity, paired devices, grants, a grant's preview and its
//! issue, pause and resume, stopping a task, unpairing and revoking a
//! grant, and changing or undoing the connector's settings (#387 PR H2),
//! over the connector's control socket
//! ([`crate::control_client::ops`]). Only this Rust side talks to the
//! socket; the page passes IDs (and a grant's `spec`) only, and no command
//! takes `confirmed`: `connector_resume`, `connector_unpair`,
//! `connector_grant_issue`, `connector_approve_and_allow` (#407),
//! `connector_config_update` and `connector_config_undo` ask in
//! the system dialog
//! (`confirm::ask`) from state read fresh from the connector. Errors are
//! `{code, params}`.
//!
//! The window reads again on `connector-activity-updated`,
//! `connector-peers-updated`, `connector-grants-updated` and
//! `connector-status-updated` (pause and resume), which the events
//! connection sends ([`crate::control_client::Sink::notice`]).
//!
//! Unix and Windows alike: on Windows the client reaches the connector's
//! named pipe (#387 PR E2c) through the same [`crate::control_client`].

use std::sync::Arc;

use serde_json::{Map, Value};
use tauri::{AppHandle, State};

use crate::approvals::{Approvals, DecideError};
use crate::confirm;
use crate::control_client::{Client, ops};

/// The socket client, or `no_connector` (simulated peers).
fn client(state: &Approvals) -> Result<&Arc<Client>, DecideError> {
    state
        .control()
        .ok_or_else(|| DecideError::code("no_connector"))
}

/// What the connector is doing for others (`activity.list`): running and
/// waiting tasks and the recent ended ones (`recentLimit` 0 to 200, default
/// 20; `recentHours` 0 to 720, default 24). A's text in it (`text`,
/// `agent_id`, `skill_id`, `requester_label`) is untrusted. Read again on
/// `connector-activity-updated`.
#[tauri::command]
pub async fn connector_activity(
    state: State<'_, Arc<Approvals>>,
    recent_limit: Option<u32>,
    recent_hours: Option<u32>,
) -> Result<Value, DecideError> {
    ops::activity(client(&state)?, recent_limit, recent_hours).await
}

/// The paired devices (`peers.list`); `name` is the device's own,
/// untrusted. Read again on `connector-peers-updated`.
#[tauri::command]
pub async fn connector_peers(state: State<'_, Arc<Approvals>>) -> Result<Value, DecideError> {
    ops::peers(client(&state)?).await
}

/// The owner's notices (`notices.list`, C49): who joined, took a link,
/// tried a used one, left, is out after a key change, or is paused. Coded,
/// no words; `name` is the name the owner typed. Read again on
/// `connector-notices-updated`.
#[tauri::command]
pub async fn connector_notices(state: State<'_, Arc<Approvals>>) -> Result<Value, DecideError> {
    ops::notices(client(&state)?).await
}

/// Close one of the owner's notices (`notice.close`, C49): never a
/// question.
#[allow(clippy::needless_pass_by_value)] // Tauri commands take owned arguments
#[tauri::command]
pub async fn connector_notice_close(
    state: State<'_, Arc<Approvals>>,
    notice: String,
) -> Result<Map<String, Value>, DecideError> {
    ops::notice_close(client(&state)?, &notice).await
}

/// "Check again" on the owner's notice that a person is waiting to get in
/// for want of free disk (`notice.check_again`, C17): never a question; it
/// only tries the waiting request at once.
#[allow(clippy::needless_pass_by_value)] // Tauri commands take owned arguments
#[tauri::command]
pub async fn connector_notice_check_again(
    state: State<'_, Arc<Approvals>>,
    notice: String,
) -> Result<Map<String, Value>, DecideError> {
    ops::notice_check_again(client(&state)?, &notice).await
}

/// The name the owner types for a person ("Add name", `peer.name`, C49):
/// never a question; it stays on this computer.
#[allow(clippy::needless_pass_by_value)] // Tauri commands take owned arguments
#[tauri::command]
pub async fn connector_peer_name(
    state: State<'_, Arc<Approvals>>,
    device_id: String,
    name: String,
) -> Result<Map<String, Value>, DecideError> {
    ops::peer_name(client(&state)?, &device_id, &name).await
}

/// Where the owner's six-word check with a person stands
/// (`reverify.view`, C49 part 4b): codes, and the six words only while
/// they are compared. Read again on `connector-reverify-updated`.
#[allow(clippy::needless_pass_by_value)] // Tauri commands take owned arguments
#[tauri::command]
pub async fn connector_reverify_view(
    state: State<'_, Arc<Approvals>>,
    device_id: String,
) -> Result<Value, DecideError> {
    ops::reverify_view(client(&state)?, &device_id).await
}

/// Start a six-word check with a person ("Check with six words", "Check
/// again"): never a question; the friend's app asks them to accept.
#[allow(clippy::needless_pass_by_value)] // Tauri commands take owned arguments
#[tauri::command]
pub async fn connector_reverify_start(
    state: State<'_, Arc<Approvals>>,
    device_id: String,
) -> Result<Map<String, Value>, DecideError> {
    ops::reverify_start(client(&state)?, &device_id).await
}

/// End the check `session` ("Cancel"): never a question.
#[allow(clippy::needless_pass_by_value)] // Tauri commands take owned arguments
#[tauri::command]
pub async fn connector_reverify_cancel(
    state: State<'_, Arc<Approvals>>,
    device_id: String,
    session: String,
) -> Result<Map<String, Value>, DecideError> {
    ops::reverify_cancel(client(&state)?, &device_id, &session).await
}

/// "No, different" in the check `session`: never a question (it can only
/// keep or start a pause); the words sent are the connector's.
#[allow(clippy::needless_pass_by_value)] // Tauri commands take owned arguments
#[tauri::command]
pub async fn connector_reverify_no(
    state: State<'_, Arc<Approvals>>,
    device_id: String,
    session: String,
) -> Result<Map<String, Value>, DecideError> {
    ops::reverify_no(client(&state)?, &device_id, &session).await
}

/// "Yes, the same" in the check `session`: the system dialog ("Were the
/// six words the same?"), built from the connector's state, then the
/// match with `confirmed: true` on its yes only.
#[allow(clippy::needless_pass_by_value)] // Tauri commands take owned arguments
#[tauri::command]
pub async fn connector_reverify_yes(
    app: AppHandle,
    state: State<'_, Arc<Approvals>>,
    device_id: String,
    session: String,
) -> Result<Map<String, Value>, DecideError> {
    ops::reverify_yes(client(&state)?, &device_id, &session, |q| {
        confirm::ask(&app, q)
    })
    .await
}

/// Each paired device's current grant (`grants.list`). Read again on
/// `connector-grants-updated`.
#[tauri::command]
pub async fn connector_grants(state: State<'_, Arc<Approvals>>) -> Result<Value, DecideError> {
    ops::grants(client(&state)?).await
}

/// What issuing `spec` (a `GrantSpec` as a JSON object, passed on as it
/// is: the connector's parser decides) to the device would change
/// (`grant.preview`, #387 PR G2): its answer as the connector gave it.
/// Needs the `grant_preview` feature. A read: nothing is signed or stored.
// Tauri commands receive owned arguments by design.
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub async fn connector_grant_preview(
    state: State<'_, Arc<Approvals>>,
    device_id: String,
    spec: Value,
) -> Result<Value, DecideError> {
    ops::grant_preview(client(&state)?, &device_id, spec).await
}

/// Issue `spec` (a `GrantSpec` object, as for `connector_grant_preview`)
/// to the device (`grant.issue`), after the system dialog built from a
/// fresh `grant.preview` of the same `spec`: sent with `confirmed: true`
/// only on its yes, and with that preview's base revision when `spec`
/// names none, so a grant changed in between is refused, never widened.
/// The page's own preview is only for its screen; it should still copy
/// that preview's `base_grant_id` and `base_revision` (or `expect_new:
/// true`) into `spec`, so a grant that changed after the page showed it is
/// refused too. Needs the `grant_preview` and `queue` features; never the
/// file queue. The window reads again on `connector-grants-updated`, which
/// the connector's `grant.changed` sends after the write.
// Tauri commands receive owned arguments by design.
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub async fn connector_grant_issue<R: tauri::Runtime>(
    app: AppHandle<R>,
    state: State<'_, Arc<Approvals>>,
    device_id: String,
    spec: Value,
) -> Result<Map<String, Value>, DecideError> {
    ops::grant_issue(client(&state)?, &device_id, spec, |q| confirm::ask(&app, q)).await
}

/// "Approve and stop asking" (#407 part 2): approve the waiting task and
/// re-issue its requester's grant with the task's skill set to `auto` on
/// its agent, after one system dialog built from state read fresh from the
/// connector (`approvals.list`, `grants.list`, `grant.preview`). The page
/// names the task, the `view` it showed and B's `unseen_ack`; the
/// device, the skill and the grant are read in Rust. On the yes, `grant.issue` with `confirmed: true` first, and only
/// if it went through, the approval ([`ops::approve_and_allow`]). Errors
/// are `{code, params}`, nothing changed; an approval refused after the
/// grant changed is in the answer (`approval_error`).
// Tauri commands receive owned arguments by design.
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub async fn connector_approve_and_allow<R: tauri::Runtime>(
    app: AppHandle<R>,
    state: State<'_, Arc<Approvals>>,
    task_id: String,
    view: Option<String>,
    unseen_ack: Option<bool>,
) -> Result<ops::ApprovedAndAllowed, DecideError> {
    let approvals: &Approvals = &state;
    ops::approve_and_allow(
        approvals,
        client(approvals)?,
        &task_id,
        view.as_deref(),
        unseen_ack == Some(true),
        |q| confirm::ask(&app, q),
    )
    .await
}

/// Change the connector's settings (`config.update`, #387 PR H2): `patch`
/// (nested like `connector.toml`, `null` takes a key out; the connector
/// decides which keys may change) after the system dialog built from a
/// fresh `config.diff` of the same `patch`: sent with that diff's
/// `preview_id` and `confirmed: true` only on its yes, so a file changed in
/// between is refused (`preview_changed`), never written. Needs the
/// `config_write` feature; never the file queue. The answer is
/// `{backup_id, restart_needed, live}`.
// Tauri commands receive owned arguments by design.
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub async fn connector_config_update<R: tauri::Runtime>(
    app: AppHandle<R>,
    state: State<'_, Arc<Approvals>>,
    patch: Value,
) -> Result<Map<String, Value>, DecideError> {
    ops::config_update(client(&state)?, patch, |q| confirm::ask(&app, q)).await
}

/// Undo one settings change (`config.undo`, #387 PR H2), named by a
/// `backup_id` of `config.get`'s `backups`, after the system dialog built
/// from a fresh `config.get` (an ID it does not list is `bad_request`,
/// nothing asked). The keys that change set go back, except one changed by
/// hand since. Needs `config_write`; never the file queue.
// Tauri commands receive owned arguments by design.
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub async fn connector_config_undo<R: tauri::Runtime>(
    app: AppHandle<R>,
    state: State<'_, Arc<Approvals>>,
    backup_id: String,
) -> Result<Map<String, Value>, DecideError> {
    ops::config_undo(client(&state)?, &backup_id, |q| confirm::ask(&app, q)).await
}

/// "Stop sharing everywhere" (`sharing.pause`): no dialog; through the
/// file queue when the socket can't take it.
#[tauri::command]
pub async fn connector_pause(
    state: State<'_, Arc<Approvals>>,
) -> Result<Map<String, Value>, DecideError> {
    ops::pause(client(&state)?).await
}

/// Share again (`sharing.resume`), after the system dialog built from a
/// fresh `status.get`.
#[tauri::command]
pub async fn connector_resume<R: tauri::Runtime>(
    app: AppHandle<R>,
    state: State<'_, Arc<Approvals>>,
) -> Result<Map<String, Value>, DecideError> {
    ops::resume(client(&state)?, |q| confirm::ask(&app, q)).await
}

/// Stop one of A's tasks (`task.stop`): no dialog; through the file queue
/// when the socket can't take it.
// Tauri commands receive owned arguments by design.
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub async fn connector_stop_task(
    state: State<'_, Arc<Approvals>>,
    task_id: String,
) -> Result<Map<String, Value>, DecideError> {
    ops::stop_task(client(&state)?, &task_id).await
}

/// Sent to the main window once the owner said yes to the removal's system question, with `{peer}`: the removal
/// is running (C100, #1818).
pub const UNPAIR_STARTED_EVENT: &str = "connector-unpair-started";

/// Unpair a device (`peer.remove`), after the system dialog built from
/// its fresh `peers.list` row, whose `pin` is sent.
// Tauri commands receive owned arguments by design.
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub async fn connector_unpair(
    app: AppHandle,
    state: State<'_, Arc<Approvals>>,
    device_id: String,
) -> Result<Map<String, Value>, DecideError> {
    let id = device_id.clone();
    ops::unpair(client(&state)?, &device_id, |q| async move {
        let answer = confirm::ask(&app, q).await;
        // C100: only after the owner's yes (the window then says the removal can take a minute or two).
        if answer == confirm::Answer::Yes {
            let _ = tauri::Emitter::emit_to(
                &app,
                crate::windows::MAIN,
                UNPAIR_STARTED_EVENT,
                serde_json::json!({ "peer": id }),
            );
        }
        answer
    })
    .await
}

/// Revoke a device's grant (`grant.revoke`; `reason`, B's words, is sent
/// to it): no dialog; through the file queue when the socket can't take
/// it.
// Tauri commands receive owned arguments by design.
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub async fn connector_grant_revoke(
    state: State<'_, Arc<Approvals>>,
    device_id: String,
    reason: Option<String>,
) -> Result<Map<String, Value>, DecideError> {
    ops::grant_revoke(client(&state)?, &device_id, reason.as_deref()).await
}

#[cfg(test)]
mod tests {
    /// The page can't pass `confirmed`: neither the issue, the preview,
    /// "Approve and stop asking" nor the settings writes (#387 PR H2) has a
    /// parameter for it (ui-contract 5.6, AP-5); the only `confirmed: true`
    /// the desktop sends for them is the dialog's, in `ops::grant_issue`,
    /// `ops::approve_and_allow`, `ops::config_update` and `ops::config_undo`.
    #[test]
    fn the_grant_commands_take_no_confirmed() {
        let source = include_str!("sharer.rs");
        for name in [
            "connector_grant_issue",
            "connector_grant_preview",
            "connector_approve_and_allow",
            "connector_config_update",
            "connector_config_undo",
        ] {
            // Generic over the runtime or not: the parameters follow the name.
            let params = source
                .split(&format!("pub async fn {name}"))
                .nth(1)
                .and_then(|s| s.split_once('('))
                .and_then(|(_, s)| s.split(") ->").next())
                .unwrap_or_else(|| panic!("the {name} parameters"));
            assert!(!params.contains("confirmed"), "{name}: {params}");
        }
    }
}
