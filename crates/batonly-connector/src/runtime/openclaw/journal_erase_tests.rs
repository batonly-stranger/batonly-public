//! Item F2: an erased friend's sessions leave the journal, so the live check
//! (`effective_for_some_session`) does not ask `tools.effective` about them
//! again; a live friend's still are asked.

use super::Journal;

const AGENT: &str = "agent:shared:a2a:";
const ERASED: &str = "agent:shared:a2a:default:direct:bt-erased:c1";
const LIVE: &str = "agent:shared:a2a:default:direct:bt-live:c1";

fn accepted(j: &Journal, key: &str, at: i64, id: &str) {
    j.record(key, id, at, None).unwrap();
    j.set_task(key, id, "t");
}

#[test]
fn an_erased_friends_session_is_not_asked_again_and_a_live_friends_still_is() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("j.json");
    let j = Journal::open(&path).unwrap();
    // The erased friend's is the newest, so it is asked first today.
    accepted(&j, LIVE, 10, "m1");
    accepted(&j, ERASED, 20, "m2");
    assert_eq!(j.accepted_sessions(AGENT, 5), [ERASED, LIVE]);

    j.forget_sessions([&ERASED.to_owned()]);
    assert_eq!(j.accepted_sessions(AGENT, 5), [LIVE]);

    // Durable: a reopened journal does not bring it back.
    drop(j);
    let j = Journal::open(&path).unwrap();
    assert_eq!(j.accepted_sessions(AGENT, 5), [LIVE]);
}

#[test]
fn forgetting_a_session_the_journal_never_had_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let j = Journal::open(&dir.path().join("j.json")).unwrap();
    accepted(&j, LIVE, 10, "m1");
    j.forget_sessions([&ERASED.to_owned()]);
    assert_eq!(j.accepted_sessions(AGENT, 5), [LIVE]);
}
