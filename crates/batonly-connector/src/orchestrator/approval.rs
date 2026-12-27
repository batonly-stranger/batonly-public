//! What B's approval covers (task-lifecycle.md § Auth-required): everything
//! the runtime gets while a task runs under B's approval was shown to B.
//!
//! - **The runtime context.** A task B approves runs in a runtime context
//!   that only B-approved messages went into
//!   ([`Orchestrator::runtime_context_for`]): the runtime's conversation
//!   holds nothing B did not see.
//! - **A's answers.** An answer to `INPUT_REQUIRED` in such a task waits for
//!   B's approval too (`inbound::follow_up`, [`TaskRecord::answer_approval`]).
//! - **Files.** The contents of A's files are loaded when the wait begins and
//!   kept in the store ([`Orchestrator::load_file_previews`]) for the views
//!   to show; until B has been shown every file in full, approval is
//!   refused ([`super::OrchestratorError::FilesNotShown`]).
//! - **The view.** An approval names the view B was shown
//!   ([`crate::approval_view::PendingApproval::view`]); one that no longer
//!   matches the task is refused ([`Orchestrator::approve_view`]).

use batonly_core::a2a::TaskState;
use batonly_core::types::{Timestamp, Uuid7};

use super::Orchestrator;
use crate::blob::BlobRef;
use crate::ids::new_id;
use crate::store::{FILE_PREVIEWS_MAX_BYTES, FilePreview, PreviewContents, StoreError, TaskRecord};

/// A file whose download failed is tried again this many seconds later at
/// the earliest: at the next tick.
const PREVIEW_RETRY_S: i64 = 0;

impl Orchestrator {
    /// The runtime context a new task of A's `context_id` under `grant_id`
    /// runs in. `approves_input`: B approves the task before it starts.
    /// `open`: the grant's tasks that have not ended. Under the admission
    /// lock.
    ///
    /// A runtime context records whether a message B did not approve went
    /// into it. A task B approves continues A's context's runtime context
    /// only if none did; otherwise A's context moves to a fresh one, without
    /// the earlier turns. A task B does not approve continues the runtime
    /// context and marks it, unless a task B approved is still open in it:
    /// then A's context moves to a fresh one, so that task's later turns
    /// (answers B approves) follow nothing B did not see. Returns the
    /// runtime context, and whether A's context moved off one it had (the
    /// task is marked `context_restarted`).
    ///
    /// # Errors
    ///
    /// Store errors.
    pub(super) fn runtime_context_for(
        &self,
        grant_id: &Uuid7,
        context_id: &str,
        approves_input: bool,
        open: &[TaskRecord],
    ) -> Result<(String, bool), StoreError> {
        let store = &self.inner.store;
        let current = store.context_mapping(grant_id, context_id)?;
        let restarted = current.is_some();
        let (runtime_context, unapproved, restarted) = match current {
            Some((rid, unapproved)) if unapproved != approves_input => return Ok((rid, false)),
            Some((rid, false)) if !approves_input => {
                let approved_open = open.iter().any(|t| {
                    t.approves_input && !t.state.is_terminal() && t.runtime.context_id == rid
                });
                if approved_open {
                    (new_id(), true, true)
                } else {
                    (rid, true, false)
                }
            }
            _ => (new_id(), !approves_input, restarted),
        };
        store.map_runtime_context(grant_id, context_id, &runtime_context, unapproved)?;
        Ok((runtime_context, restarted))
    }

    /// When a wait for B's approval that starts now in running task `t`
    /// ends: after the grant's `approval_s`, or when the task's wall clock
    /// runs out if that is sooner.
    pub(super) fn approval_deadline(&self, t: &TaskRecord, approval_s: u64) -> Timestamp {
        let wait = self
            .now()
            .plus_seconds(i64::try_from(approval_s).unwrap_or(i64::MAX));
        match (t.started_at, self.wall_clock_cap(t)) {
            (Some(s), Some(w)) => {
                let end = s.plus_seconds(i64::try_from(w).unwrap_or(i64::MAX));
                if end < wait { end } else { wait }
            }
            _ => wait,
        }
    }

    /// Load what B is shown of the files in the message task `task_id`
    /// waits on B for ([`TaskRecord::message_awaiting_approval`]): each
    /// file's contents, revealed, as text if they are UTF-8 (at most
    /// [`FILE_PREVIEWS_MAX_BYTES`] for all files of the message, which is
    /// what the runtime takes), into the store
    /// ([`crate::store::TaskStore::put_file_previews`]). Files already
    /// shown are not fetched again; a failed download is tried again at the
    /// next tick. At most one load per task runs at a time. Best effort: the
    /// task is not ready for approval until every file is shown.
    pub(super) async fn load_file_previews(&self, task_id: &str) {
        let Some(_loading) = self.claim_preview_load(task_id) else {
            return;
        };
        let Ok(Some(t)) = self.inner.store.task(task_id) else {
            return;
        };
        if t.state != TaskState::AuthRequired || t.awaits_runtime_request() {
            return;
        }
        let Some(message_id) = t.message_awaiting_approval().map(|m| m.message_id.clone()) else {
            return;
        };
        let Ok(previews) = self.inner.store.file_previews(task_id) else {
            return;
        };
        let now = self.now();
        let due: Vec<BlobRef> = t
            .files_awaiting_approval()
            .into_iter()
            .filter(|r| {
                !previews.iter().any(|p| {
                    p.is_of(r)
                        && match p.contents {
                            PreviewContents::Unavailable { at } => {
                                now < at.plus_seconds(PREVIEW_RETRY_S)
                            }
                            _ => true,
                        }
                })
            })
            .collect();
        if due.is_empty() {
            return;
        }
        let shown: usize = previews
            .iter()
            .filter(|p| due.iter().all(|r| !p.is_of(r)))
            .map(FilePreview::text_bytes)
            .sum();
        let mut budget = FILE_PREVIEWS_MAX_BYTES.saturating_sub(shown);
        let mut fresh = Vec::with_capacity(due.len());
        for r in &due {
            match self.inner.blobs.get(r).await {
                Ok(bytes) => {
                    let p = FilePreview::of(r, &bytes, budget);
                    budget = budget.saturating_sub(p.text_bytes());
                    fresh.push(p);
                }
                Err(e) => {
                    batonly_core::elog!(
                        "batonly-connector: task {task_id}: a file for B's approval could not be loaded: {}",
                        batonly_core::log::untrusted(&e.to_string())
                    );
                    fresh.push(FilePreview::unavailable(r, now));
                }
            }
        }
        if let Err(e) = self
            .inner
            .store
            .put_file_previews(task_id, &message_id, &fresh)
        {
            batonly_core::elog!("batonly-connector: task {task_id}: storing file previews: {e}");
        }
    }

    /// Whether task `t` waits for B with files not loaded yet that are due
    /// for a load (none, or a failed download a minute ago or more).
    pub(super) fn previews_due(&self, t: &TaskRecord) -> bool {
        if t.state != TaskState::AuthRequired || t.awaits_runtime_request() {
            return false;
        }
        let files = t.files_awaiting_approval();
        if files.is_empty() {
            return false;
        }
        let Ok(previews) = self.inner.store.file_previews(&t.task_id) else {
            return false;
        };
        let now = self.now();
        files.iter().any(|r| {
            !previews.iter().any(|p| {
                p.is_of(r)
                    && match p.contents {
                        PreviewContents::Unavailable { at } => {
                            now < at.plus_seconds(PREVIEW_RETRY_S)
                        }
                        _ => true,
                    }
            })
        })
    }

    /// The right to load task `task_id`'s file previews, until dropped;
    /// `None` while another load of it runs.
    fn claim_preview_load(&self, task_id: &str) -> Option<PreviewLoad> {
        let mut loading = self
            .inner
            .preview_loads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loading.insert(task_id.to_owned()).then(|| PreviewLoad {
            orch: self.clone(),
            task_id: task_id.to_owned(),
        })
    }
}

/// A running load of one task's file previews; ends when dropped.
struct PreviewLoad {
    orch: Orchestrator,
    task_id: String,
}

impl Drop for PreviewLoad {
    fn drop(&mut self) {
        self.orch
            .inner
            .preview_loads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.task_id);
    }
}
