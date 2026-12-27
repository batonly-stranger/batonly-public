#![allow(clippy::assert_is_empty)]
//! "Remove" erases the owner's cards, resumably (C53).

use std::io;

use super::REMOVE_OWNER;
use crate::model::TaskView;
use crate::requester::peers::tests::{B, a_paired_with, issue};
use crate::requester::{CARD_PASS, Removal, SendTask};

fn a_with_a_card(dir: &std::path::Path) -> (crate::requester::Requester, B, String) {
    let mut b = B::new();
    let mut a = a_paired_with(dir, &b);
    issue(&mut a, &mut b, 1, &serde_json::json!([1]), "2.00");
    let v = a
        .send_task(
            &b.id(),
            &SendTask {
                text: "hello".into(),
                card: Some(batonly_core::a2a::CardPass {
                    gaps: Some(vec!["x".into()]),
                    card_revision: Some(1),
                    change_of: None,
                }),
                ..SendTask::default()
            },
        )
        .unwrap();
    (a, b, v.local_id)
}

/// Remove unpairs the owner and erases its tasks with their rows; the
/// folders are asked to go first.
#[test]
fn remove_erases_the_owners_cards() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, b, id) = a_with_a_card(dir.path());
    assert!(a.store.meta(&format!("{CARD_PASS}{id}")).unwrap().is_some());
    a.remove_owner(&b.id()).unwrap();
    assert!(a.dir.load_peer(&b.id()).unwrap().is_none());
    assert_eq!(
        a.removals().unwrap(),
        vec![Removal {
            owner: b.id().to_string(),
            unfinished: false
        }]
    );
    let mut asked = Vec::new();
    let left = a
        .erase_tasks(|t: &TaskView| {
            asked.push(t.local_id.clone());
            Ok(())
        })
        .unwrap();
    assert!(!left);
    // Every task of the owner's (the fixture holds one more, `l`).
    assert!(asked.contains(&id), "{asked:?}");
    assert!(a.store.task(&id).unwrap().is_none());
    assert!(a.store.meta(&format!("{CARD_PASS}{id}")).unwrap().is_none());
    let left_of_owner = a
        .store
        .tasks_all_readable()
        .unwrap()
        .into_iter()
        .filter(|t| t.agent_key.starts_with(&format!("{}/", b.id())))
        .count();
    assert_eq!(left_of_owner, 0);
    assert!(a.removals().unwrap().is_empty());
}

/// A folder that can't be deleted (a file open in another program) keeps
/// its task and says unfinished; the next try finishes.
#[test]
fn a_folder_that_cant_go_is_tried_again() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, b, id) = a_with_a_card(dir.path());
    a.remove_owner(&b.id()).unwrap();
    let left = a.erase_tasks(|_| Err(io::Error::other("in use"))).unwrap();
    assert!(left);
    assert!(a.store.task(&id).unwrap().is_some());
    assert!(a.removals().unwrap()[0].unfinished);
    // The app started again: still there, and finished now.
    let left = a.erase_tasks(|_| Ok(())).unwrap();
    assert!(!left);
    assert!(a.store.task(&id).unwrap().is_none());
    assert!(a.removals().unwrap().is_empty());
}

/// A row for an owner paired again erases nothing of the new pair, and
/// goes (that removal is over).
#[test]
fn nothing_is_erased_while_the_owner_is_paired() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, b, id) = a_with_a_card(dir.path());
    a.store
        .set_meta(&format!("{REMOVE_OWNER}{}", b.id()), "{}")
        .unwrap();
    let left = a.erase_tasks(|_| panic!("no folder is touched")).unwrap();
    assert!(!left);
    assert!(a.store.task(&id).unwrap().is_some());
    assert!(a.removals().unwrap().is_empty());
}

/// Another owner's cards are untouched: only the removed owner's tasks
/// (and folders) go.
#[test]
fn another_owners_cards_stay() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, b, id) = a_with_a_card(dir.path());
    let other = batonly_core::crypto::DeviceKey::from_seed(&[77; 32]).device_id();
    let mut theirs = a.store.task(&id).unwrap().unwrap();
    theirs.local_id = "other-owners-card".into();
    theirs.agent_key = format!("{other}/agent");
    a.store.put_task(&theirs).unwrap();
    a.remove_owner(&b.id()).unwrap();
    let mut asked = Vec::new();
    a.erase_tasks(|t| {
        asked.push(t.local_id.clone());
        Ok(())
    })
    .unwrap();
    assert!(asked.contains(&id), "{asked:?}");
    assert!(!asked.iter().any(|x| x == "other-owners-card"));
    assert!(a.store.task(&id).unwrap().is_none());
    assert!(a.store.task("other-owners-card").unwrap().is_some());
}

/// The removal is recorded with the unpairing itself: a stop right after
/// it (before any erasing) leaves the row, and the next start erases.
#[test]
fn a_removal_cut_off_before_the_erasing_finishes_later() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, b, id) = a_with_a_card(dir.path());
    a.remove_owner(&b.id()).unwrap();
    drop(a);
    let mut a = crate::requester::Requester::open(dir.path()).unwrap();
    assert_eq!(a.removals().unwrap().len(), 1);
    assert!(a.store.task(&id).unwrap().is_some());
    assert!(!a.erase_tasks(|_| Ok(())).unwrap());
    assert!(a.store.task(&id).unwrap().is_none());
}

/// C97 (#1812): Remove, from the Devices dialog or the friend's page in the
/// app (both call `friend_agent_remove`: unpair, then erase with
/// `results::remove_task_folders`), leaves nothing of that owner's tasks in
/// the store and nothing of their saved results in the results folder.
#[test]
fn remove_leaves_nothing_of_the_owners_cards_in_the_store_or_the_results_folder() {
    let dir = tempfile::tempdir().unwrap();
    let base = tempfile::tempdir().unwrap();
    let (mut a, b, id) = a_with_a_card(dir.path());
    let mut t = a.store.task(&id).unwrap().unwrap();
    let saved = crate::results::save(&t, base.path(), 0).unwrap();
    assert!(saved.exists());
    t.results_dir = Some(saved.display().to_string());
    t.version += 1;
    assert!(
        a.store.put_task(&t).unwrap(),
        "the store keeps where the results are"
    );
    a.remove_owner(&b.id()).unwrap();
    let left = a
        .erase_tasks(|t| crate::results::remove_task_folders(t, Some(base.path())))
        .unwrap();
    assert!(!left);
    assert!(!saved.exists(), "the saved results are gone");
    let of_owner = a
        .store
        .tasks_all_readable()
        .unwrap()
        .into_iter()
        .filter(|t| t.agent_key.starts_with(&format!("{}/", b.id())))
        .count();
    assert_eq!(of_owner, 0);
    assert!(a.store.meta(&format!("{CARD_PASS}{id}")).unwrap().is_none());
    assert!(a.removals().unwrap().is_empty());
}
