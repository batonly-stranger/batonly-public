use batonly_core::a2a::TaskState;
use batonly_core::types::{Timestamp, Uuid7};

use crate::store::TaskStore;
use crate::store::tests::record;

const G_A: &str = "019a7a3e-4000-7000-8000-00000000000a";
const G_C: &str = "019a7a3e-4000-7000-8000-00000000000c";

fn g(s: &str) -> Uuid7 {
    s.parse().unwrap()
}

/// A card on `grant` created at `at` (s), in `state`; `started`: the agent
/// started on it (its first `WORKING`).
fn put(s: &TaskStore, id: &str, grant: &str, at: i64, state: TaskState, started: bool) {
    let mut t = record(id, &format!("m-{id}"), state);
    t.grant_id = g(grant);
    t.created_at = Timestamp::from_unix_seconds(at);
    t.updated_at = t.created_at;
    t.started_at = started.then_some(t.created_at);
    t.terminal_at = state.is_terminal().then_some(t.created_at);
    s.insert_task(&t, &[]).unwrap();
}

fn at(s: i64) -> Timestamp {
    Timestamp::from_unix_seconds(s)
}

/// The newest card the agent started on counts, after `since` and on this
/// grant only.
#[test]
fn the_last_card_started_on_the_grant_counts() {
    let s = TaskStore::open_in_memory().unwrap();
    assert_eq!(s.last_card_since(&g(G_A), at(0)).unwrap(), None);
    put(&s, "a1", G_A, 100, TaskState::Completed, true);
    put(&s, "a2", G_A, 200, TaskState::Working, true);
    put(&s, "c1", G_C, 400, TaskState::Completed, true);
    assert_eq!(s.last_card_since(&g(G_A), at(0)).unwrap(), Some(at(200)));
    assert_eq!(s.last_card_since(&g(G_A), at(150)).unwrap(), Some(at(200)));
    assert_eq!(s.last_card_since(&g(G_A), at(200)).unwrap(), None);
    assert_eq!(s.last_card_since(&g(G_C), at(0)).unwrap(), Some(at(400)));
}

/// A card that never started never counts, whatever it ended in: refused,
/// waiting for the owner, or cancelled, timed out or failed while it
/// waited (Randy, #1674: `AUTH_REQUIRED` then `CANCELED` kept access open). A
/// card cancelled after it started was taken, and counts.
#[test]
fn a_card_that_never_started_never_counts() {
    let s = TaskStore::open_in_memory().unwrap();
    put(&s, "rejected", G_A, 300, TaskState::Rejected, false);
    put(&s, "waiting", G_A, 310, TaskState::AuthRequired, false);
    put(
        &s,
        "cancelled-waiting",
        G_A,
        320,
        TaskState::Canceled,
        false,
    );
    put(&s, "failed-waiting", G_A, 330, TaskState::Failed, false);
    put(&s, "submitted", G_A, 340, TaskState::Submitted, false);
    assert_eq!(s.last_card_since(&g(G_A), at(0)).unwrap(), None);
    put(&s, "cancelled-working", G_A, 250, TaskState::Canceled, true);
    assert_eq!(s.last_card_since(&g(G_A), at(0)).unwrap(), Some(at(250)));
}
