//! "Remove" in the app (C53, #1454): unpairing an owner also erases the
//! cards this computer passed it, for every pair (a six-word one too).
//!
//! - **What goes:** each task whose agent is the owner's, with what the
//!   store keeps by its ID (its card, its uploads and result files' rows,
//!   its read-again and cancel notes, its envelope and request rows), and
//!   its saved result folder and download folder (the backend's part:
//!   only it knows the results folder, [`Requester::erase_tasks`]).
//!   Money rows stay: a Mode 2 key's ledger, a free task's count.
//! - **Resumable:** the row `requester/remove_owner/<owner>` is written
//!   in the unpairing's own transaction and goes only once every task is
//!   gone, so a stop
//!   (the app quit, a crash) is finished at the next start. A task whose
//!   folder can't be deleted (a file open in another program, on Windows)
//!   is kept, and the row says `unfinished`: the window says so, and
//!   "Finish removing" tries again.
//! - **Only once the owner is gone:** a row for an owner still paired
//!   (its unpair failed) erases nothing.

use std::collections::HashSet;

use batonly_core::types::DeviceId;
use serde_json::{Value, json};

use super::{CARD_PASS, ENV, GET_TASK, RESULT_BLOB, RPC, Requester, Result, UPLOAD};
use crate::model::TaskView;

/// Store key prefix of an owner being removed.
const REMOVE_OWNER: &str = "requester/remove_owner/";

/// An owner being removed, as the window shows it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Removal {
    /// The owner's device ID.
    pub owner: String,
    /// A folder could not be deleted: "Finish removing" tries again.
    pub unfinished: bool,
}

impl Requester {
    /// Start removing `owner`: unpair it, with the removal recorded in the
    /// same transaction that queues `pair.remove` ([`Self::unpair_with`]).
    /// The cards go at [`Self::erase_tasks`] (right after, and at each
    /// start until done).
    ///
    /// # Errors
    ///
    /// As [`Self::unpair`]: nothing is recorded then.
    pub fn remove_owner(&mut self, owner: &DeviceId) -> Result<()> {
        let row = (
            format!("{REMOVE_OWNER}{owner}"),
            json!({"unfinished": false}).to_string(),
        );
        self.unpair_with(owner, &[row]).map(|_| ())
    }

    /// The owners being removed.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub fn removals(&self) -> Result<Vec<Removal>> {
        Ok(self
            .store
            .meta_prefixed(REMOVE_OWNER)?
            .into_iter()
            .map(|(k, v)| Removal {
                owner: k[REMOVE_OWNER.len()..].to_owned(),
                unfinished: serde_json::from_str::<Value>(&v)
                    .ok()
                    .and_then(|v| v.get("unfinished").and_then(Value::as_bool))
                    .unwrap_or(false),
            })
            .collect())
    }

    /// Erase the tasks of each owner being removed that is no longer
    /// paired. `remove_folders` deletes a task's folders on disk (its
    /// saved results, its downloads) and fails when one can't be: that
    /// task is kept for the next try. Returns whether anything is left.
    ///
    /// # Errors
    ///
    /// The store fails (what is left is done next time).
    pub fn erase_tasks(
        &mut self,
        mut remove_folders: impl FnMut(&TaskView) -> std::io::Result<()>,
    ) -> Result<bool> {
        let mut left = false;
        for removal in self.removals()? {
            let Ok(owner) = removal.owner.parse::<DeviceId>() else {
                self.store
                    .delete_meta(&format!("{REMOVE_OWNER}{}", removal.owner))?;
                continue;
            };
            // Paired again (the row is written with the unpairing, so it
            // was undone by a new pair): that removal is over, and the new
            // pair's cards are not erased.
            if self.peers.contains_key(&owner) || self.dir.load_peer(&owner)?.is_some() {
                self.store.delete_meta(&format!("{REMOVE_OWNER}{owner}"))?;
                continue;
            }
            let mut kept = false;
            let tasks: Vec<TaskView> = self
                .store
                .tasks_all_readable()?
                .into_iter()
                .filter(|t| Self::task_peer(t).ok().as_ref() == Some(&owner))
                .collect();
            let ids: HashSet<&str> = tasks.iter().map(|t| t.local_id.as_str()).collect();
            // The envelope and request rows name their task in their value.
            let mut named = Vec::new();
            for prefix in [ENV, RPC] {
                for (k, v) in self.store.meta_prefixed(prefix)? {
                    let of = serde_json::from_str::<Value>(&v)
                        .ok()
                        .and_then(|j| j.get("local_id").and_then(Value::as_str).map(str::to_owned))
                        .unwrap_or(v);
                    if ids.contains(of.as_str()) {
                        named.push((of, k));
                    }
                }
            }
            for t in &tasks {
                if let Err(e) = remove_folders(t) {
                    batonly_core::elog!(
                        "batonly: removing a card's folder waits: {}",
                        batonly_core::log::untrusted(&e.to_string())
                    );
                    kept = true;
                    continue;
                }
                let id = &t.local_id;
                let mut keys: Vec<String> = [
                    CARD_PASS,
                    GET_TASK,
                    UPLOAD,
                    super::refetch::REFETCH,
                    super::mode2::CANCEL_ASKED,
                    super::own_device::CANCEL_OWED,
                ]
                .iter()
                .map(|p| format!("{p}{id}"))
                .collect();
                keys.extend(
                    named
                        .iter()
                        .filter(|(of, _)| of == id)
                        .map(|(_, k)| k.clone()),
                );
                self.store
                    .delete_task(id, &keys, &[format!("{RESULT_BLOB}{id}/")])?;
            }
            let key = format!("{REMOVE_OWNER}{owner}");
            if kept {
                self.store
                    .set_meta(&key, &json!({"unfinished": true}).to_string())?;
                left = true;
            } else {
                self.store.delete_meta(&key)?;
            }
        }
        Ok(left)
    }
}

#[cfg(test)]
#[path = "remove_owner_tests.rs"]
mod tests;
