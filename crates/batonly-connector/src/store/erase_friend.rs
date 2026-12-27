//! The erase of one friend's words (C16, #1417; Sam, 15 Dec 2026): what a
//! friend wrote goes from the task store when the friend is removed, when
//! their access runs out, and when their device forgets the owner
//! (`pair.remove`). One erase, by grant: every task created on one of the
//! friend's grants up to the erase, whether or not it ran in a copy of
//! their own. A grant ID is never shared between friends, so no other
//! friend's task is ever matched, and no device ID or time of another
//! pairing is read.
//!
//! The rows go as the ended requesters' do (`erase_ended_requesters_tasks_in`):
//! the finished tasks with their events, queued messages, contexts and
//! starter units; a row a stop still needs keeps no text and goes on a later
//! sweep; a task still running goes about a minute after it ends (the
//! sweep's look at ended requesters' tasks reads `erased_grants` too). The
//! write-ahead log is truncated after the commit.

use batonly_core::types::{Timestamp, Uuid7};
use rusqlite::params;
use serde_json::Value;

use super::{StoreError, TaskStore, erase_ended_requesters_tasks_in};
use crate::blob::BlobRef;

/// The table of erased grants: a task created on `grant_id` at or before
/// `at` (ms) is erased. A grant renewed after its erase keeps its later
/// tasks.
pub(super) const MIGRATION: &str = r"
CREATE TABLE IF NOT EXISTS erased_grants (
    grant_id TEXT PRIMARY KEY,
    at INTEGER NOT NULL
);
";

/// What one friend's erase found, for the stores outside the task store.
#[derive(Debug, Default)]
pub struct FriendErase {
    /// The files the friend's finished tasks referenced: their attachments
    /// and result blobs.
    pub blobs: Vec<BlobRef>,
    /// The runtime session keys the friend's tasks recorded.
    pub session_keys: Vec<String>,
    /// The friend's tasks still running: they go once they end.
    pub running: usize,
}

impl TaskStore {
    /// Erase every task created on one of `grants` up to `now` (see the
    /// module). Running it again erases what ended since.
    ///
    /// # Errors
    ///
    /// SQLite errors: nothing is changed.
    pub fn erase_friend_grants(
        &self,
        grants: &[Uuid7],
        now: Timestamp,
    ) -> Result<FriendErase, StoreError> {
        self.alive()?;
        let mut out = FriendErase::default();
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        for g in grants {
            tx.execute(
                "INSERT INTO erased_grants (grant_id, at) VALUES (?1, ?2)
                 ON CONFLICT (grant_id) DO UPDATE SET at = MAX(at, ?2)",
                params![g.as_str(), now.unix_millis()],
            )?;
        }
        let ids: Vec<&str> = grants.iter().map(Uuid7::as_str).collect();
        let ids = serde_json::to_string(&ids).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        {
            let mut st = tx.prepare(
                "SELECT terminal_at IS NOT NULL, record FROM tasks
                 WHERE grant_id IN (SELECT value FROM json_each(?1))",
            )?;
            let rows = st.query_map([&ids], |r| {
                Ok((r.get::<_, bool>(0)?, r.get::<_, String>(1)?))
            })?;
            for row in rows {
                let (ended, record) = row?;
                let Ok(v) = serde_json::from_str::<Value>(&record) else {
                    continue;
                };
                if !ended {
                    out.running += 1;
                }
                if let Some(k) = v.pointer("/runtime/session_key").and_then(Value::as_str) {
                    out.session_keys.push(k.to_owned());
                }
                if !ended {
                    continue;
                }
                let blobs = v
                    .get("attachments")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|a| a.get("blob"))
                    .chain(
                        v.get("result_blobs")
                            .and_then(Value::as_array)
                            .into_iter()
                            .flatten(),
                    );
                out.blobs.extend(
                    blobs.filter_map(|b| serde_json::from_value::<BlobRef>(b.clone()).ok()),
                );
            }
        }
        let (n, erased) = erase_ended_requesters_tasks_in(&tx, now)?;
        tx.commit()?;
        if n > 0 {
            self.truncate_after_erase(&conn);
        }
        drop(conn);
        out.session_keys.sort();
        out.session_keys.dedup();
        // For the wire store, at the unpair or the end of access
        // ([`TaskStore::take_erased_for`]).
        self.note_erased(erased);
        Ok(out)
    }

    /// Whether `grant`'s words were erased at or after `since` (ms).
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn grant_erased_since(&self, grant: &Uuid7, since: i64) -> Result<bool, StoreError> {
        self.alive()?;
        Ok(self.lock().query_row(
            "SELECT EXISTS (SELECT 1 FROM erased_grants WHERE grant_id = ?1 AND at >= ?2)",
            params![grant.as_str(), since],
            |r| r.get(0),
        )?)
    }
}

#[cfg(test)]
mod tests;
