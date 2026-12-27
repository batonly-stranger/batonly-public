//! B's stop controls (#388, #389): stop one task, pause sharing ("Stop
//! sharing now"), resume it.
//!
//! Inside the connector they are [`super::DaemonHandle::stop_task`],
//! [`super::DaemonHandle::pause_sharing`] and
//! [`super::DaemonHandle::resume_sharing`]. Another process (the CLI, the
//! desktop app until its control API lands, #387) reaches a running
//! connector through the command queue, as `grant revoke` does: the
//! functions here queue the command, wait for the connector's answer, and
//! return it as data. The command bodies are [`stop_task_body`],
//! [`pause_body`] and [`resume_body`]; their results deserialize into
//! [`StoppedTask`], [`Paused`] and [`Resumed`].

use std::path::Path;
use std::time::Duration;

use batonly_core::types::Timestamp;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::activity::{SHARING_PAUSED_KEY, read_paused};
use super::wire::WireStore;
use super::{CommandOutcome, CommandState, DaemonError, connector_dir, submit_command_observed};

/// The `task.stop` command op.
pub const OP_TASK_STOP: &str = "task.stop";
/// The `sharing.pause` command op.
pub const OP_SHARING_PAUSE: &str = "sharing.pause";
/// The `sharing.resume` command op.
pub const OP_SHARING_RESUME: &str = "sharing.resume";

/// The `connector.stop` command op.
pub const OP_CONNECTOR_STOP: &str = "connector.stop";

/// The queued command that stops the connector (as SIGTERM does).
#[must_use]
pub fn connector_stop_body() -> Value {
    json!({"op": OP_CONNECTOR_STOP})
}

/// The queued command that pauses sharing.
#[must_use]
pub fn pause_body() -> Value {
    json!({"op": OP_SHARING_PAUSE})
}

/// The queued command that resumes sharing.
#[must_use]
pub fn resume_body() -> Value {
    json!({"op": OP_SHARING_RESUME})
}

/// The queued command that stops `task_id`.
#[must_use]
pub fn stop_task_body(task_id: &str) -> Value {
    json!({"op": OP_TASK_STOP, "task": task_id})
}

/// A task B stopped: it is `CANCELED` with `canceled_by_provider`, and A
/// has been told.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoppedTask {
    /// The task.
    pub task_id: String,
    /// Its A2A state now (`TASK_STATE_CANCELED`).
    pub state: String,
    /// The task reason (`canceled_by_provider`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Whether the runtime confirmed the turn stopped.
    pub runtime_stopped: bool,
    /// Whether the runtime may still be running the turn (its output is
    /// discarded either way).
    pub runtime_may_continue: bool,
    /// Set when B's stop had already been done (an earlier `task.stop`, or
    /// a command row run again after a crash): the flags are the stored
    /// ones, nothing was stopped by this call.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub already_stopped: bool,
}

/// What pausing sharing did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Paused {
    /// Since when sharing is paused (an earlier pause keeps its time).
    pub since: Timestamp,
    /// Whether sharing was already paused.
    pub already_paused: bool,
    /// The tasks this pause canceled (`sharing_paused`), sorted.
    pub canceled: Vec<String>,
}

/// What resuming sharing did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resumed {
    /// Whether sharing was paused.
    pub was_paused: bool,
}

/// What a queued control command came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Submitted<T> {
    /// The connector did it.
    Done(T),
    /// The connector refused it: why, for people.
    Refused(String),
    /// Not done when the wait ended: it stays queued (or running) and the
    /// connector finishes it on its own. Where it stands.
    Queued(CommandState),
}

/// The connector's answer to a command, `{"ok": true, ...}` or
/// `{"ok": false, "error": ...}`, as data.
#[must_use]
pub fn parse_result<T: DeserializeOwned>(v: &Value) -> Submitted<T> {
    if v["ok"] != true {
        return Submitted::Refused(
            v["error"]
                .as_str()
                .unwrap_or("the connector refused it")
                .to_owned(),
        );
    }
    match serde_json::from_value::<T>(v.clone()) {
        Ok(t) => Submitted::Done(t),
        Err(e) => Submitted::Refused(format!("the connector's answer did not parse: {e}")),
    }
}

async fn submit<T: DeserializeOwned>(
    data_dir: &Path,
    body: &Value,
    wait: Duration,
    progress: impl FnMut(CommandState),
) -> Result<Submitted<T>, DaemonError> {
    Ok(
        match submit_command_observed(data_dir, body, wait, progress).await? {
            CommandOutcome::Done(v) => parse_result(&v),
            CommandOutcome::Queued(st) => Submitted::Queued(st),
        },
    )
}

/// The `task` member of a `task.stop` answer.
#[derive(Deserialize)]
struct StopAnswer {
    task: StoppedTask,
}

/// Stop one of A's tasks on the connector running on `data_dir`
/// ([`super::DaemonHandle::stop_task`]), waiting up to `wait`; `progress`
/// as in [`submit_command_observed`].
///
/// # Errors
///
/// The command queue cannot be written.
pub async fn stop_task(
    data_dir: &Path,
    task_id: &str,
    wait: Duration,
    progress: impl FnMut(CommandState),
) -> Result<Submitted<StoppedTask>, DaemonError> {
    Ok(
        match submit::<StopAnswer>(data_dir, &stop_task_body(task_id), wait, progress).await? {
            Submitted::Done(a) => Submitted::Done(a.task),
            Submitted::Refused(e) => Submitted::Refused(e),
            Submitted::Queued(st) => Submitted::Queued(st),
        },
    )
}

/// Pause sharing on the connector on `data_dir`
/// ([`super::DaemonHandle::pause_sharing`]). The pause is written to the
/// connector's store first, then the command queued: a connector that is
/// stopped, or still starting, starts paused (it reads the store before it
/// admits, starts or reattaches anything), and a running one picks the
/// command up and cancels its open tasks. With none running the result is
/// [`Submitted::Queued`] with [`CommandState::NotRunning`].
///
/// # Errors
///
/// The store or the command queue cannot be written.
pub async fn pause_sharing(
    data_dir: &Path,
    wait: Duration,
    progress: impl FnMut(CommandState),
) -> Result<Submitted<Paused>, DaemonError> {
    mark_paused(data_dir)?;
    submit(data_dir, &pause_body(), wait, progress).await
}

/// [`pause_sharing`], the same two steps, with the command's outcome as
/// stored: its answer line (`{"ok": true, ...}` or the refusal with its
/// `code` and `params`) or where it stands. For a caller that passes the
/// connector's codes on rather than its English (B's app when the control
/// socket can't take the pause, #387 PR F3b).
///
/// # Errors
///
/// As [`pause_sharing`].
pub async fn pause_sharing_outcome(
    data_dir: &Path,
    wait: Duration,
) -> Result<CommandOutcome, DaemonError> {
    mark_paused(data_dir)?;
    submit_command_observed(data_dir, &pause_body(), wait, |_| {}).await
}

/// Write the pause to the connector's store unless it is paused already,
/// so a connector that is stopped, or still starting, starts paused.
fn mark_paused(data_dir: &Path) -> Result<(), DaemonError> {
    let wire = open_wire(data_dir)?;
    if read_paused(&wire)?.is_none() {
        wire.set_meta(SHARING_PAUSED_KEY, &Timestamp::now().to_string())?;
    }
    Ok(())
}

/// Resume sharing on the connector on `data_dir`
/// ([`super::DaemonHandle::resume_sharing`]). Calling it is the person's
/// yes: the command is sent with `confirmed: true`
/// ([`super::with_user_confirmation`]; `sharing.resume` is a dialog op,
/// #387 PR E2), so only a tool whose own act is that yes
/// (`batonly connector resume`) calls it.
///
/// The command first: a running connector clears the store's pause itself
/// when it runs the command (and leaves it when it refuses or lapses it).
/// Only when no connector runs ([`Submitted::Queued`] with
/// [`CommandState::NotRunning`]) is the pause cleared here, so the
/// connector starts unpaused, as [`pause_sharing`] writes the store for a
/// stopped one; the queued command then finds sharing on (or lapses, with
/// nothing left to change).
///
/// # Errors
///
/// As [`pause_sharing`].
pub async fn resume_sharing(
    data_dir: &Path,
    wait: Duration,
    progress: impl FnMut(CommandState),
) -> Result<Submitted<Resumed>, DaemonError> {
    resume_with(
        data_dir,
        &super::with_user_confirmation(&resume_body()),
        wait,
        progress,
    )
    .await
}

/// [`resume_sharing`] with `body` sent exactly as given, as a tool built
/// before #387 PR E2 sends it (no `confirmed`). Tests only.
///
/// # Errors
///
/// As [`pause_sharing`].
#[cfg(any(test, feature = "test-util"))]
#[doc(hidden)]
pub async fn resume_sharing_sending(
    data_dir: &Path,
    body: &Value,
    wait: Duration,
    progress: impl FnMut(CommandState),
) -> Result<Submitted<Resumed>, DaemonError> {
    resume_with(data_dir, body, wait, progress).await
}

async fn resume_with(
    data_dir: &Path,
    body: &Value,
    wait: Duration,
    progress: impl FnMut(CommandState),
) -> Result<Submitted<Resumed>, DaemonError> {
    let out = submit(data_dir, body, wait, progress).await?;
    // The stopped-connector fallback, for a command that carries the yes:
    // one without it would be refused when the connector starts.
    if matches!(out, Submitted::Queued(CommandState::NotRunning))
        && body.get("confirmed").and_then(Value::as_bool) == Some(true)
    {
        open_wire(data_dir)?.delete_meta(SHARING_PAUSED_KEY)?;
    }
    Ok(out)
}

/// The connector's wire store, created owner-only as
/// [`submit_command_observed`] does.
fn open_wire(data_dir: &Path) -> Result<WireStore, DaemonError> {
    batonly_relay_client::device_dir::DataDir::new(data_dir)
        .ensure_root()
        .map_err(super::setup)?;
    let cdir = connector_dir(data_dir);
    super::private_dir(&cdir)?;
    Ok(WireStore::open(&super::private_file(
        &cdir.join("wire.sqlite"),
    )?)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bodies_and_answers_round_trip() {
        assert_eq!(pause_body(), json!({"op": "sharing.pause"}));
        assert_eq!(resume_body(), json!({"op": "sharing.resume"}));
        assert_eq!(stop_task_body("t1")["task"], "t1");
        let p: Submitted<Paused> = parse_result(&json!({
            "ok": true, "since": "2026-11-18T10:00:00Z", "already_paused": false,
            "canceled": ["a", "b"],
        }));
        let Submitted::Done(p) = p else {
            panic!("{p:?}")
        };
        assert_eq!(p.canceled, ["a", "b"]);
        assert!(!p.already_paused);
        let r: Submitted<Resumed> = parse_result(&json!({"ok": false, "error": "nope"}));
        assert_eq!(r, Submitted::Refused("nope".into()));
        let r: Submitted<Resumed> = parse_result(&json!({"ok": true}));
        assert!(matches!(r, Submitted::Refused(e) if e.contains("did not parse")));
    }
}
