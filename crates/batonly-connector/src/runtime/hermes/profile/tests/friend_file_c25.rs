//! C25 (#1426, N22): with Hermes, a friend's file text that sits in a
//! copy's session store goes when the copy is idle past the retention
//! period (HM-07), also while its gateway is stopped.

use super::*;

/// The sweep of a stopped copy keeps a session store written within 30
/// days and removes one idle for longer, with the file's text in it.
#[test]
fn an_idle_copys_session_store_with_a_friends_file_is_swept() {
    let dir = tempfile::tempdir().unwrap();
    let data = std::fs::canonicalize(dir.path()).unwrap();
    let root = HermesHome::root_for(&data, "batonly-shared").unwrap();
    let home = HermesHome::write(&data, &openrouter(), &env()).unwrap();
    let store = ["state.db", "state.db-wal"];
    for f in store {
        std::fs::write(root.join(f), "FRIEND-FILE-c25: quarterly report").unwrap();
    }
    let aged = |d: std::time::Duration| {
        for f in store {
            age(&root.join(f), d);
        }
    };
    let hour = std::time::Duration::from_secs(3600);
    aged(HERMES_CONTENT_RETENTION.checked_sub(hour).unwrap());
    home.sweep_stopped(std::time::SystemTime::now()).unwrap();
    assert!(
        store.iter().all(|f| root.join(f).exists()),
        "kept within 30 days"
    );
    aged(HERMES_CONTENT_RETENTION + hour);
    home.sweep_stopped(std::time::SystemTime::now()).unwrap();
    assert!(
        store.iter().all(|f| !root.join(f).exists()),
        "swept when idle"
    );
}
