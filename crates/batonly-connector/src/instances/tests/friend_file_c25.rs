//! C25 (#1426, N22): a friend's file on the owner's computer goes from the
//! task store with its card at the end of retention (30 days, O17), or at
//! once when the friend is removed, and from the friend's copy at removal.
//! What the store keeps of a file is its reference (with the key that
//! opens it at the relay) in the card's message and, only while "Ask me
//! before each task" holds the card, the text the owner is shown.

#![allow(clippy::assert_is_empty)]

use super::*;
use crate::blob::BlobRef;
use batonly_core::a2a::TaskState::{AuthRequired, Completed};

/// A card task of `dev` that waited for the owner with a file whose text is
/// `text`: the message carries the file's reference, and the store holds
/// the text the owner was shown. Then it ended `Completed` at `t(2)`.
fn card_with_file(fx: &Fx, task: &str, dev: u8, text: &str) -> BlobRef {
    let mut rec = task_made(fx, task, dev, "Summarise this report", t(1), AuthRequired);
    let blob = BlobRef {
        id: format!("blob-{task}"),
        size: text.len() as u64,
        sha256: "A".repeat(43),
        key: format!("KEY-{task}-{}", "k".repeat(30)),
        alg: batonly_core::blob::ALG.to_owned(),
        chunk: batonly_core::blob::CHUNK as u64,
        expires_at: t(7 * DAY),
    };
    rec.messages[0]
        .parts
        .push(blob.to_part(Some("report.txt".into()), Some("text/plain".into())));
    fx.store
        .update_task(task, |t| {
            t.messages = rec.messages.clone();
            Some(vec![])
        })
        .unwrap();
    let preview = crate::store::FilePreview::of(&blob, text.as_bytes(), 1 << 20);
    assert!(
        fx.store
            .put_file_previews(task, &format!("m-{task}"), &[preview])
            .unwrap(),
        "the preview is kept while the card waits"
    );
    fx.store
        .update_task(task, |task| {
            task.state = Completed;
            task.terminal_at = Some(t(2));
            Some(vec![])
        })
        .unwrap();
    // The text the owner was shown goes when the card leaves the wait.
    assert!(fx.store.file_previews(task).unwrap().is_empty());
    blob
}

/// N22: kept with its card for the retention period, then gone from the
/// store's file, its log and its shared-memory file: the text the owner
/// was shown and the reference with its key.
#[tokio::test]
async fn a_friends_file_leaves_the_task_store_with_its_card_after_30_days() {
    let fx = Fx::new();
    let (_, _) = fx.grant(1, 1, t(0)).await;
    let blob = card_with_file(&fx, "card", 1, "FILE-TEXT-c25-30days");
    fx.store
        .purge_expired(t(2 + crate::store::RETENTION_S - 1))
        .unwrap();
    assert!(fx.store.task("card").unwrap().is_some(), "kept for 30 days");
    assert!(
        store_files_hold(&fx, &blob.key),
        "the reference stays with the card"
    );
    fx.store
        .purge_expired(t(2 + crate::store::RETENTION_S + 1))
        .unwrap();
    assert!(fx.store.task("card").unwrap().is_none());
    assert!(fx.store.file_previews("card").unwrap().is_empty());
    assert!(!store_files_hold(&fx, "FILE-TEXT-c25-30days"));
    assert!(!store_files_hold(&fx, &blob.key));
}

/// N22: removing the friend takes their file from the task store at once,
/// and their copy's folder, where the agent program keeps its history,
/// goes too. Another friend's card and file stay.
#[tokio::test]
async fn removing_a_friend_takes_their_file_from_the_store_and_their_copy() {
    let fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    fx.grant(2, 2, t(0)).await;
    let blob = card_with_file(&fx, "theirs", 1, "FILE-TEXT-c25-leave");
    card_with_file(&fx, "other", 2, "FILE-TEXT-c25-stay");
    // The agent program's history in the copy holds the file's text.
    let history = fx.ns().dir_for(&rec.instance_id).join("history.jsonl");
    std::fs::write(&history, "FILE-TEXT-c25-leave").unwrap();
    assert!(store_files_hold(&fx, &blob.key));
    {
        let ops = ops!(fx);
        fx.mgr.forget_device(&ops, &device(1), t(3)).await.unwrap();
    }
    assert!(fx.store.task("theirs").unwrap().is_none());
    assert!(fx.store.file_previews("theirs").unwrap().is_empty());
    assert!(!store_files_hold(&fx, "FILE-TEXT-c25-leave"));
    assert!(!store_files_hold(&fx, &blob.key));
    assert_eq!(fx.rec(&rec.instance_id).state, InstanceState::Purged);
    fx.gone(&rec.instance_id);
    assert!(!history.exists());
    // The other friend's stays.
    assert!(fx.store.task("other").unwrap().is_some());
}
