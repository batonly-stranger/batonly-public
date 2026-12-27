use std::collections::BTreeSet;

use serde_json::json;

use super::{drop_index_entries, remove_transcripts, session_id};

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

/// The friend's live transcript and its archives go; another session's,
/// a name that only starts the same, and a folder stay.
#[test]
fn only_the_friends_transcripts_and_archives_go() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path();
    for f in [
        "s1.jsonl",
        "s1.jsonl.deleted.2026-12-15T10-00-00.ab12.zst",
        "s10.jsonl",
        "s2.jsonl",
        "s2.jsonl.deleted.2026-12-15T10-00-00.cd34.zst",
        "s1.json",
        "sessions.json",
    ] {
        std::fs::write(p.join(f), "x").unwrap();
    }
    std::fs::create_dir(p.join("s1.jsonl.dir")).unwrap();
    remove_transcripts(p, &set(&["s1"])).unwrap();
    let mut left: Vec<String> = std::fs::read_dir(p)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    left.sort();
    assert_eq!(
        left,
        [
            "s1.json",
            "s1.jsonl.dir",
            "s10.jsonl",
            "s2.jsonl",
            "s2.jsonl.deleted.2026-12-15T10-00-00.cd34.zst",
            "sessions.json",
        ]
    );
    // A missing folder holds nothing.
    remove_transcripts(&p.join("none"), &set(&["s1"])).unwrap();
}

/// The index loses the friend's keys only; one in another shape is left.
#[test]
fn the_index_loses_only_the_friends_keys() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("sessions.json");
    let mine = "agent:research:a2a:default:direct:bt-a:c1";
    let theirs = "agent:research:a2a:default:direct:bt-b:c1";
    std::fs::write(
        &path,
        json!({mine: {"sessionId": "s1"}, theirs: {"sessionId": "s2"}}).to_string(),
    )
    .unwrap();
    drop_index_entries(&path, &set(&[mine])).unwrap();
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(v, json!({theirs: {"sessionId": "s2"}}));
    // Not an object: left as it is.
    std::fs::write(&path, "[1]").unwrap();
    drop_index_entries(&path, &set(&[mine])).unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "[1]");
    drop_index_entries(&d.path().join("none.json"), &set(&[mine])).unwrap();
}

/// A session ID that could name a path is never used.
#[test]
fn a_session_id_with_path_parts_is_refused() {
    assert_eq!(
        session_id(&json!({"sessionId": "abc-1_2"})),
        Some("abc-1_2")
    );
    assert_eq!(
        session_id(&json!({"sessionInfo": {"sessionId": "s9"}})),
        Some("s9")
    );
    for bad in ["../x", "a/b", "a\\b", "..", ".", ""] {
        assert_eq!(session_id(&json!({"sessionId": bad})), None, "{bad}");
    }
}

/// A transcript name that is a link is removed as a link: what it points at,
/// a file or a folder outside the sessions folder, stays.
#[cfg(unix)]
#[test]
fn a_link_is_removed_and_not_followed() {
    let d = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let target_file = outside.path().join("kept.txt");
    std::fs::write(&target_file, "kept").unwrap();
    let target_dir = outside.path().join("kept-dir");
    std::fs::create_dir(&target_dir).unwrap();
    std::fs::write(target_dir.join("inner.txt"), "kept").unwrap();
    let p = d.path();
    std::os::unix::fs::symlink(&target_file, p.join("s1.jsonl")).unwrap();
    std::os::unix::fs::symlink(&target_dir, p.join("s1.jsonl.deleted.x.zst")).unwrap();
    remove_transcripts(p, &set(&["s1"])).unwrap();
    assert_eq!(std::fs::read_dir(p).unwrap().count(), 0);
    assert_eq!(std::fs::read_to_string(&target_file).unwrap(), "kept");
    assert_eq!(
        std::fs::read_to_string(target_dir.join("inner.txt")).unwrap(),
        "kept"
    );
}
