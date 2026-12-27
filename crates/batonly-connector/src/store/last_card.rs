//! The friend's last card on a grant (C13, #1414; Sam: access lasts 90 days
//! after the last card): the daemon reads when the latest card was taken to
//! move the grant's expiry forward (`daemon::grant_reissue`).
//!
//! A card counts once the agent started on it: its record has `started_at`,
//! set at its first `WORKING` and never cleared. A card refused (at
//! admission or by the owner), one still waiting for the owner's approval,
//! and one cancelled, timed out or failed before it started never started,
//! so it never counts, whatever state it ended in. A card cancelled after it
//! started was taken, and counts.

use batonly_core::types::{Timestamp, Uuid7};
use rusqlite::{OptionalExtension as _, params};

use super::{StoreError, TaskStore};

impl TaskStore {
    /// When the latest card on `grant` created after `since` was taken:
    /// the newest `created_at` of a task on the grant that started (its
    /// record has `started_at`). `None` when there is none.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn last_card_since(
        &self,
        grant: &Uuid7,
        since: Timestamp,
    ) -> Result<Option<Timestamp>, StoreError> {
        self.alive()?;
        let at: Option<Option<i64>> = self
            .lock()
            .query_row(
                "SELECT MAX(created_at) FROM tasks \
                 WHERE grant_id = ?1 AND created_at > ?2 \
                 AND json_extract(record, '$.started_at') IS NOT NULL",
                params![grant.as_str(), since.unix_millis()],
                |r| r.get(0),
            )
            .optional()?;
        Ok(at.flatten().map(Timestamp::from_unix_millis))
    }
}

#[cfg(test)]
mod tests;
