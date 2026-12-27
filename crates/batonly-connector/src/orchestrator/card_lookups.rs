//! How many web pages the lookup tool opened for a card (C73, #1609;
//! card.md § Web pages a card read).
//!
//! The count itself is C26's ([`LookupCounts`]): the tool tells the
//! connector each page it opened for an agent, and the page counts for the
//! one task whose turn runs on that agent. Here each task's count starts
//! when the task starts working ([`Orchestrator::apply`]) and finishes at
//! every end: in `apply`, in the commit of a completed result (`drive.rs`)
//! and in a cancel's mark (`control.rs`). Every task on the agent is
//! counted, not only cards, so a page opened while two tasks run there is
//! never put on one of them. While a task waits for an answer
//! (`INPUT_REQUIRED`, `AUTH_REQUIRED`) its turn is over, so it does not
//! spoil the count of the card running beside it.
//!
//! A task that ends any other way than `COMPLETED` may still have a turn
//! running (a stop not yet done, `runtime_may_continue`): for
//! [`super::Config::turn_end_grace`] after its end its agent keeps an entry
//! of unknown count, so a page that turn opens makes the card beside it
//! unknown rather than adding to it.
//!
//! A card that ends `COMPLETED` with an exact count of at least one keeps
//! it ([`TaskRecord::web_pages`]) and carries it as `web_pages` in its
//! Batonly task metadata: on the event that ends it and in `Task.metadata`
//! from then on. Only the number goes out: never an address, a page title,
//! page text or search words, which the count never holds. A card that
//! opened none, whose count is not known (a page opened while another task
//! ran on the same agent, or a task already running when the connector
//! restarted), or that did not complete, carries nothing.
//!
//! In memory only, like the counts: after a restart a task that was
//! already working is counted as not known.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use batonly_core::a2a::TaskState;
use batonly_core::types::Timestamp;
use serde_json::{Map, Value, json};

use super::Orchestrator;
use crate::daemon::lookup_count::{LookupCounts, PageCount, Ticket};
use crate::store::TaskRecord;

/// The metadata member: how many web pages the card's agent read.
pub(super) const WEB_PAGES: &str = "web_pages";

/// A working task's count, and whether it waits for an answer.
#[derive(Debug)]
struct Counting {
    ticket: Ticket,
    idle: bool,
}

/// The counts the lookup tool reports into, and each task's count.
#[derive(Debug, Default)]
pub(super) struct TaskCounts {
    /// The daemon's counts ([`Orchestrator::set_lookup_counts`]); `None`
    /// where no lookup tool reports (tests, a host without the daemon), and
    /// then nothing is counted.
    counts: Mutex<Option<Arc<LookupCounts>>>,
    /// The count of each task that started working, by task ID, until it
    /// ends.
    tickets: Mutex<HashMap<String, Counting>>,
    /// Tasks that ended other than `COMPLETED` while their turn ran: an
    /// entry of unknown count on their agent, until the time given.
    lingering: Mutex<Vec<(Timestamp, Ticket)>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Orchestrator {
    /// Count each task's pages in `counts`, the counts the lookup tool
    /// reports into (`lookup.opened`, C26).
    pub fn set_lookup_counts(&self, counts: Arc<LookupCounts>) {
        *lock(&self.inner.task_counts.counts) = Some(counts);
    }

    fn lookup_counts(&self) -> Option<Arc<LookupCounts>> {
        lock(&self.inner.task_counts.counts).clone()
    }

    /// Lingering entries whose time is up are let go.
    fn sweep_lingering(&self, counts: &LookupCounts) {
        let now = self.now();
        let mut l = lock(&self.inner.task_counts.lingering);
        let (gone, kept): (Vec<_>, Vec<_>) = l.drain(..).partition(|(until, _)| *until <= now);
        *l = kept;
        drop(l);
        for (_, t) in gone {
            let _ = counts.finish(t);
        }
    }

    /// `t` moves from `was` to `to` ([`Orchestrator::apply`]): a task that
    /// starts working begins its count, once. One that was not `SUBMITTED`
    /// and has no count yet was working before this process saw it start
    /// (a restart), so its count is not known. A task that waits for an
    /// answer is idle until it works again.
    pub(super) fn note_lookup_start(&self, t: &TaskRecord, was: TaskState, to: TaskState) {
        let Some(counts) = self.lookup_counts() else {
            return;
        };
        self.sweep_lingering(&counts);
        let idle = match to {
            TaskState::Working => false,
            TaskState::InputRequired | TaskState::AuthRequired => true,
            _ => return,
        };
        let mut tickets = lock(&self.inner.task_counts.tickets);
        if let Some(c) = tickets.get_mut(&t.task_id) {
            counts.set_idle(&c.ticket, idle);
            c.idle = idle;
            return;
        }
        if idle {
            return;
        }
        let ticket = if was == TaskState::Submitted {
            counts.begin(&t.agent_id)
        } else {
            counts.begin_unknown(&t.agent_id)
        };
        tickets.insert(t.task_id.clone(), Counting { ticket, idle });
    }

    /// `t` ends in `state`: its count finishes. A card that completed with
    /// an exact count of at least one keeps it and says so in `fields` (the
    /// ending event's metadata).
    pub(super) fn note_lookup_end(
        &self,
        t: &mut TaskRecord,
        state: TaskState,
        fields: &mut Map<String, Value>,
    ) {
        let Some(counts) = self.lookup_counts() else {
            return;
        };
        self.sweep_lingering(&counts);
        let Some(c) = lock(&self.inner.task_counts.tickets).remove(&t.task_id) else {
            return;
        };
        let done = counts.finish(c.ticket);
        if state != TaskState::Completed {
            // Its turn may run on: its agent's count stays unknown a while.
            if !c.idle {
                let grace =
                    i64::try_from(self.inner.config.turn_end_grace.as_secs()).unwrap_or(600);
                lock(&self.inner.task_counts.lingering).push((
                    self.now().plus_seconds(grace),
                    counts.begin_unknown(&t.agent_id),
                ));
            }
            return;
        }
        if t.card_id.is_none() {
            return;
        }
        if let PageCount::Exact(n) = done.pages
            && n > 0
        {
            t.web_pages = Some(n);
            fields.insert(WEB_PAGES.into(), json!(n));
        }
    }

    /// A completed card's `web_pages`, in `Task.metadata` from its end on;
    /// nothing for any other task.
    pub(super) fn insert_card_lookups(t: &TaskRecord, m: &mut Map<String, Value>) {
        if t.card_id.is_none() {
            return;
        }
        if let Some(n) = t.web_pages.filter(|n| *n > 0) {
            m.insert(WEB_PAGES.into(), json!(n));
        }
    }
}

#[cfg(test)]
#[path = "card_lookups/tests.rs"]
mod tests;
