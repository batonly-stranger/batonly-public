//! C106 (#1853): turning sharing on records when, so an older start error in the log is not read as this start's.

use super::*;

fn folder() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(crate::daemon::connector_dir(d.path())).unwrap();
    d
}

#[test]
fn the_time_of_the_last_press_is_kept_and_read_back() {
    let d = folder();
    assert_eq!(last_start_ms(d.path()), None);
    note_start(d.path(), 1_797_100_300_000);
    assert_eq!(last_start_ms(d.path()), Some(1_797_100_300_000));
    note_start(d.path(), 1_797_100_400_000);
    assert_eq!(last_start_ms(d.path()), Some(1_797_100_400_000));
}

#[test]
fn a_file_that_does_not_read_is_no_time() {
    let d = folder();
    std::fs::write(last_start_path(d.path()), "not a time").unwrap();
    assert_eq!(last_start_ms(d.path()), None);
}
