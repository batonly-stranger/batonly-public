use batonly_core::a2a::TaskState;
use batonly_core::types::{Timestamp, Uuid7};

use crate::blob::BlobRef;
use crate::store::TaskStore;
use crate::store::tests::record;

const G_A: &str = "019a7a3e-4000-7000-8000-00000000000a";
const G_C: &str = "019a7a3e-4000-7000-8000-00000000000c";

fn g(s: &str) -> Uuid7 {
    s.parse().unwrap()
}

/// A task of the friend on `grant`, created at `at` (s), in `state`.
fn put(s: &TaskStore, id: &str, grant: &str, at: i64, state: TaskState) {
    let mut t = record(id, &format!("m-{id}"), state);
    t.grant_id = g(grant);
    t.created_at = Timestamp::from_unix_seconds(at);
    t.updated_at = t.created_at;
    t.terminal_at = state.is_terminal().then_some(t.created_at);
    t.runtime.context_id = format!("rctx-{id}");
    t.runtime.session_key = Some(format!("agent:research:a2a:default:direct:bt-x:rctx-{id}"));
    t.result_blobs = vec![BlobRef {
        id: format!("blob-{id}"),
        size: 1,
        sha256: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        alg: batonly_core::blob::ALG.into(),
        chunk: batonly_core::blob::CHUNK as u64,
        expires_at: Timestamp::from_unix_seconds(10_000_000),
    }];
    s.insert_task(&t, &[]).unwrap();
}

fn has(s: &TaskStore, id: &str) -> bool {
    s.task(id).unwrap().is_some()
}

/// Only the erased grant's tasks go; what they referenced is reported.
#[test]
fn only_the_friends_grants_are_erased() {
    let s = TaskStore::open_in_memory().unwrap();
    put(&s, "a1", G_A, 100, TaskState::Completed);
    put(&s, "c1", G_C, 100, TaskState::Completed);
    let f = s
        .erase_friend_grants(&[g(G_A)], Timestamp::from_unix_seconds(200))
        .unwrap();
    assert!(!has(&s, "a1"));
    assert!(has(&s, "c1"));
    assert_eq!(f.running, 0);
    assert_eq!(
        f.blobs.iter().map(|b| b.id.as_str()).collect::<Vec<_>>(),
        ["blob-a1"]
    );
    assert_eq!(
        f.session_keys,
        ["agent:research:a2a:default:direct:bt-x:rctx-a1"]
    );
    // Queued for the wire store, by device.
    let device = record("x", "x", TaskState::Completed).requester;
    let queued = s.take_erased_for(device.as_str());
    assert_eq!(
        queued
            .iter()
            .map(|t| t.task_id.as_str())
            .collect::<Vec<_>>(),
        ["a1"]
    );
}

/// A task still running is kept until it ends, then the sweep takes it; a
/// task created after the erase (a renewed grant) is kept.
#[test]
fn a_running_task_goes_when_it_ends_and_a_later_one_stays() {
    let s = TaskStore::open_in_memory().unwrap();
    put(&s, "run", G_A, 100, TaskState::Working);
    let f = s
        .erase_friend_grants(&[g(G_A)], Timestamp::from_unix_seconds(200))
        .unwrap();
    assert_eq!(f.running, 1);
    assert!(has(&s, "run"));
    assert!(s.grant_erased_since(&g(G_A), 200_000).unwrap());
    assert!(!s.grant_erased_since(&g(G_A), 200_001).unwrap());
    assert!(!s.grant_erased_since(&g(G_C), 0).unwrap());
    put(&s, "later", G_A, 300, TaskState::Completed);
    s.update_task("run", |t| {
        t.state = TaskState::Completed;
        t.terminal_at = Some(Timestamp::from_unix_seconds(250));
        Some(vec![])
    })
    .unwrap()
    .unwrap();
    s.age_ended_erase_throttle(std::time::Duration::from_secs(120));
    s.purge_expired(Timestamp::from_unix_seconds(400)).unwrap();
    assert!(!has(&s, "run"), "erased once it ended");
    assert!(has(&s, "later"), "created after the erase");
}
