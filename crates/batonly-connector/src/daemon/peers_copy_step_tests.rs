//! C100 (#1818): `batonly pair remove` reads whether the removal is ending
//! the friend's copy now (only a note made since it asked counts).

use super::{COPY_END, unpair_copy_step_started};
use crate::daemon::{WireStore, connector_dir};
use batonly_core::types::DeviceId;

fn data_with(note: Option<(&DeviceId, &str)>) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(connector_dir(dir.path())).unwrap();
    let wire = WireStore::open(&connector_dir(dir.path()).join("wire.sqlite")).unwrap();
    if let Some((peer, value)) = note {
        wire.set_meta(&format!("{COPY_END}{peer}"), value).unwrap();
    }
    dir
}

fn peer() -> DeviceId {
    DeviceId::from_verifying_key(&ed25519_dalek::SigningKey::from_bytes(&[7; 32]).verifying_key())
}

#[test]
fn a_removal_with_a_copy_is_seen_and_one_without_is_not() {
    let p = peer();
    let with = data_with(Some((&p, "2000")));
    assert!(unpair_copy_step_started(with.path(), &p, 1000).unwrap());
    let without = data_with(None);
    assert!(!unpair_copy_step_started(without.path(), &p, 1000).unwrap());
}

#[test]
fn a_note_left_by_an_earlier_removal_is_not_this_ones() {
    let p = peer();
    let old = data_with(Some((&p, "500")));
    assert!(!unpair_copy_step_started(old.path(), &p, 1000).unwrap());
    let damaged = data_with(Some((&p, "not a time")));
    assert!(!unpair_copy_step_started(damaged.path(), &p, 1000).unwrap());
}
