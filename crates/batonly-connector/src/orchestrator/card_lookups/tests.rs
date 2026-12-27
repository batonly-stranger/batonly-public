//! A card's web-page count (C73): started with its work, finished at its
//! end, and only an exact count of at least one on a completed card goes
//! out, as a number.

use std::collections::HashMap;
use std::sync::Arc;

use batonly_core::a2a::TaskState;
use batonly_core::types::DeviceId;
use serde_json::{Map, json};

use super::*;
use crate::clock::{Clock, ManualClock};
use crate::runtime::fake::{FakeAdapter, openclaw_like};
use crate::store::TaskStore;

fn orch(dir: &std::path::Path) -> Orchestrator {
    orch_at(dir).0
}

/// [`orch`], and its clock.
fn orch_at(dir: &std::path::Path) -> (Orchestrator, ManualClock) {
    let manual = ManualClock::new(batonly_core::types::Timestamp::from_unix_seconds(
        1_800_000_000,
    ));
    let clock: Arc<dyn Clock> = Arc::new(manual.clone());
    let o = Orchestrator::new(crate::orchestrator::Deps {
        store: TaskStore::open(&dir.join("tasks.sqlite")).unwrap(),
        adapter: Arc::new(FakeAdapter::new(openclaw_like(), Arc::clone(&clock))),
        outbox: Arc::new(crate::outbox::MemoryOutbox::new()),
        blobs: Arc::new(crate::blob::MemoryBlobStore::new()),
        proxy: Arc::new(crate::orchestrator::NoProxy),
        hook: Arc::new(crate::orchestrator::AskRequester),
        clock,
        offers: HashMap::new(),
        config: crate::orchestrator::Config::default(),
        unverified: Arc::new(|_: &DeviceId| false),
    });
    (o, manual)
}

/// A card task `id` on agent `shared`.
fn card(id: &str) -> TaskRecord {
    let mut t = crate::store::tests::record(id, &format!("m-{id}"), TaskState::Submitted);
    t.agent_id = "shared".into();
    t.card_id = Some(id.to_owned());
    t.version = Some(1);
    t
}

/// `t` ends in `state`: what its ending event and its `Task.metadata` say.
fn end(
    o: &Orchestrator,
    t: &mut TaskRecord,
    state: TaskState,
) -> (Map<String, Value>, Map<String, Value>) {
    let mut fields = Map::new();
    o.note_lookup_end(t, state, &mut fields);
    let mut meta = Map::new();
    Orchestrator::insert_card_lookups(t, &mut meta);
    (fields, meta)
}

#[test]
fn a_completed_card_carries_the_number_of_pages_and_nothing_else() {
    let d = tempfile::tempdir().unwrap();
    let o = orch(d.path());
    let counts = Arc::new(LookupCounts::default());
    o.set_lookup_counts(Arc::clone(&counts));
    let mut t = card("c1");
    o.note_lookup_start(&t, TaskState::Submitted, TaskState::Working);
    assert!(counts.opened("shared"));
    // Waiting for the friend's answer and back: the same count goes on.
    o.note_lookup_start(&t, TaskState::Working, TaskState::InputRequired);
    o.note_lookup_start(&t, TaskState::InputRequired, TaskState::Working);
    assert!(counts.opened("shared"));
    let (fields, meta) = end(&o, &mut t, TaskState::Completed);
    assert_eq!(t.web_pages, Some(2));
    assert_eq!(Value::Object(fields), json!({"web_pages": 2}));
    assert_eq!(Value::Object(meta), json!({"web_pages": 2}));
    // The stored record keeps only the number.
    let stored = serde_json::to_value(&t).unwrap();
    assert_eq!(stored["web_pages"], json!(2));
}

#[test]
fn a_card_that_opened_none_or_did_not_complete_carries_nothing() {
    let d = tempfile::tempdir().unwrap();
    let o = orch(d.path());
    let counts = Arc::new(LookupCounts::default());
    o.set_lookup_counts(Arc::clone(&counts));
    let mut none = card("c1");
    o.note_lookup_start(&none, TaskState::Submitted, TaskState::Working);
    let (fields, meta) = end(&o, &mut none, TaskState::Completed);
    assert!(fields.is_empty() && meta.is_empty());
    assert_eq!(none.web_pages, None);
    for (i, state) in [TaskState::Failed, TaskState::Canceled]
        .into_iter()
        .enumerate()
    {
        let mut t = card(&format!("c2-{i}"));
        o.note_lookup_start(&t, TaskState::Submitted, TaskState::Working);
        counts.opened("shared");
        let (fields, meta) = end(&o, &mut t, state);
        assert!(fields.is_empty() && meta.is_empty(), "{state:?}");
        assert_eq!(t.web_pages, None);
    }
    // A task that never started has no count to finish.
    let mut never = card("c3");
    let (fields, _) = end(&o, &mut never, TaskState::Completed);
    assert!(fields.is_empty());
}

#[test]
fn pages_while_two_tasks_run_on_the_agent_give_no_number() {
    let d = tempfile::tempdir().unwrap();
    let o = orch(d.path());
    let counts = Arc::new(LookupCounts::default());
    o.set_lookup_counts(Arc::clone(&counts));
    let mut a = card("a");
    // A task that is not a card counts too, so its pages never land on
    // the card beside it; it carries nothing itself.
    let mut plain = card("plain");
    plain.card_id = None;
    o.note_lookup_start(&a, TaskState::Submitted, TaskState::Working);
    o.note_lookup_start(&plain, TaskState::Submitted, TaskState::Working);
    assert!(!counts.opened("shared"));
    let (fields, _) = end(&o, &mut plain, TaskState::Completed);
    assert!(fields.is_empty());
    let (fields, meta) = end(&o, &mut a, TaskState::Completed);
    assert!(fields.is_empty() && meta.is_empty());
    assert_eq!(a.web_pages, None);
}

#[test]
fn a_task_working_before_a_restart_is_not_known_and_neither_is_its_neighbour() {
    let d = tempfile::tempdir().unwrap();
    let o = orch(d.path());
    let counts = Arc::new(LookupCounts::default());
    o.set_lookup_counts(Arc::clone(&counts));
    // Reattached after a restart: WORKING again with no count of its own.
    let mut old = card("old");
    o.note_lookup_start(&old, TaskState::Working, TaskState::Working);
    let mut new = card("new");
    o.note_lookup_start(&new, TaskState::Submitted, TaskState::Working);
    assert!(!counts.opened("shared"));
    let (fields, _) = end(&o, &mut old, TaskState::Completed);
    assert!(fields.is_empty());
    let (fields, _) = end(&o, &mut new, TaskState::Completed);
    assert!(fields.is_empty());
}

#[test]
fn without_the_counts_nothing_is_counted_or_sent() {
    let d = tempfile::tempdir().unwrap();
    let o = orch(d.path());
    let mut t = card("c1");
    o.note_lookup_start(&t, TaskState::Submitted, TaskState::Working);
    let (fields, meta) = end(&o, &mut t, TaskState::Completed);
    assert!(fields.is_empty() && meta.is_empty());
    // A number stored on a task that is not a card is never sent.
    let mut plain = card("p");
    plain.card_id = None;
    plain.web_pages = Some(3);
    let mut meta = Map::new();
    Orchestrator::insert_card_lookups(&plain, &mut meta);
    assert!(meta.is_empty());
}

/// A card waiting for the friend's answer has no turn running: a page
/// opened meanwhile is the other card's, and its own count goes on when it
/// works again.
#[test]
fn a_card_waiting_for_an_answer_leaves_the_count_to_the_card_beside_it() {
    let d = tempfile::tempdir().unwrap();
    let o = orch(d.path());
    let counts = Arc::new(LookupCounts::default());
    o.set_lookup_counts(Arc::clone(&counts));
    let mut asks = card("asks");
    let mut other = card("other");
    o.note_lookup_start(&asks, TaskState::Submitted, TaskState::Working);
    assert!(counts.opened("shared"));
    o.note_lookup_start(&asks, TaskState::Working, TaskState::InputRequired);
    o.note_lookup_start(&other, TaskState::Submitted, TaskState::Working);
    assert!(counts.opened("shared"));
    let (fields, _) = end(&o, &mut other, TaskState::Completed);
    assert_eq!(Value::Object(fields), json!({"web_pages": 1}));
    o.note_lookup_start(&asks, TaskState::InputRequired, TaskState::Working);
    assert!(counts.opened("shared"));
    let (fields, _) = end(&o, &mut asks, TaskState::Completed);
    assert_eq!(Value::Object(fields), json!({"web_pages": 2}));
}

/// A task that ended other than completed may still have its turn running:
/// for the turn-end grace its pages make the card beside it unknown, never
/// a higher number. One that ended while waiting for an answer does not.
#[test]
fn a_turn_that_may_run_on_after_its_end_never_adds_to_another_card() {
    let d = tempfile::tempdir().unwrap();
    let (o, clock) = orch_at(d.path());
    let counts = Arc::new(LookupCounts::default());
    o.set_lookup_counts(Arc::clone(&counts));
    let mut gone = card("gone");
    o.note_lookup_start(&gone, TaskState::Submitted, TaskState::Working);
    let _ = end(&o, &mut gone, TaskState::Canceled);
    let mut next = card("next");
    o.note_lookup_start(&next, TaskState::Submitted, TaskState::Working);
    assert!(!counts.opened("shared"));
    let (fields, _) = end(&o, &mut next, TaskState::Completed);
    assert!(fields.is_empty());
    // After the grace the agent's count is its cards' own again.
    clock.advance(
        i64::try_from(
            crate::orchestrator::Config::default()
                .turn_end_grace
                .as_secs(),
        )
        .unwrap(),
    );
    let mut later = card("later");
    o.note_lookup_start(&later, TaskState::Submitted, TaskState::Working);
    assert!(counts.opened("shared"));
    let (fields, _) = end(&o, &mut later, TaskState::Completed);
    assert_eq!(Value::Object(fields), json!({"web_pages": 1}));
    // Ended while it waited for an answer: no turn to run on.
    let mut waited = card("waited");
    o.note_lookup_start(&waited, TaskState::Submitted, TaskState::Working);
    o.note_lookup_start(&waited, TaskState::Working, TaskState::InputRequired);
    let _ = end(&o, &mut waited, TaskState::Failed);
    let mut after = card("after");
    o.note_lookup_start(&after, TaskState::Submitted, TaskState::Working);
    assert!(counts.opened("shared"));
    let (fields, _) = end(&o, &mut after, TaskState::Completed);
    assert_eq!(Value::Object(fields), json!({"web_pages": 1}));
}
