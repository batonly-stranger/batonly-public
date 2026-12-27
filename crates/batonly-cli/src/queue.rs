//! Every command `batonly` puts on the connector's queue goes through here
//! (#387 PR E2): the typed command is the person's yes, so a dialog op
//! (`daemon::CONFIRM_POLICY`) is sent with `confirmed: true`
//! ([`daemon::with_user_confirmation`]); the connector refuses one without
//! it (`not_confirmed`). A body that already says `confirmed` keeps it, so
//! `relay erase`'s own answer stands. `a_cli_source_queues_only_through_here`
//! fails for a call to the connector's queue outside this module.

use std::path::Path;
use std::time::Duration;

use batonly_connector::daemon::{self, CommandOutcome, CommandState, DaemonError};
use serde_json::Value;

/// [`daemon::submit_command`] with the person's yes on a dialog op.
///
/// # Errors
///
/// As [`daemon::submit_command`].
pub(crate) async fn submit(
    dir: &Path,
    body: &Value,
    wait: Duration,
) -> Result<CommandOutcome, DaemonError> {
    daemon::submit_command(dir, &daemon::with_user_confirmation(body), wait).await
}

/// [`daemon::submit_command_observed`] with the person's yes on a dialog
/// op.
///
/// # Errors
///
/// As [`daemon::submit_command_observed`].
pub(crate) async fn submit_observed(
    dir: &Path,
    body: &Value,
    wait: Duration,
    progress: impl FnMut(CommandState),
) -> Result<CommandOutcome, DaemonError> {
    daemon::submit_command_observed(dir, &daemon::with_user_confirmation(body), wait, progress)
        .await
}

#[cfg(test)]
mod tests {
    use batonly_connector::daemon::{CONFIRM_POLICY, Confirm, with_user_confirmation};
    use serde_json::json;

    /// Every dialog op of the connector's table is sent with
    /// `confirmed: true`, and every other op is sent as built.
    #[test]
    fn the_cli_confirms_every_dialog_op_and_no_other() {
        assert!(CONFIRM_POLICY.len() > 10, "the table is read");
        for (op, policy) in CONFIRM_POLICY {
            let body = json!({"op": op, "peer": "x"});
            let sent = with_user_confirmation(&body);
            match policy {
                Confirm::Dialog => {
                    assert_eq!(sent["confirmed"], json!(true), "{op}");
                    assert_eq!(sent["peer"], "x", "{op}: the rest is kept");
                    // An explicit answer of the tool's own stays.
                    let no = json!({"op": op, "confirmed": false});
                    assert_eq!(with_user_confirmation(&no), no, "{op}");
                }
                Confirm::Never => assert_eq!(sent, body, "{op}"),
            }
        }
        // An op the connector does not know is sent as built.
        let unknown = json!({"op": "something.new"});
        assert_eq!(with_user_confirmation(&unknown), unknown);
    }

    /// No source of the CLI queues a command except through this module,
    /// so no dialog op is sent without the person's yes.
    #[test]
    fn a_cli_source_queues_only_through_here() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut seen = 0;
        let mut stack = vec![src];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                if path.extension().is_none_or(|e| e != "rs") || path.ends_with("queue.rs") {
                    continue;
                }
                seen += 1;
                let text = std::fs::read_to_string(&path).unwrap();
                for needle in ["submit_command", "enqueue_command"] {
                    assert!(
                        !text.contains(needle),
                        "{} calls `{needle}`: queue through `crate::queue` instead",
                        path.display()
                    );
                }
            }
        }
        assert!(seen > 10, "the CLI's sources were read: {seen}");
    }
}
