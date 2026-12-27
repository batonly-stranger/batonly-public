//! C17: the `lent` notice's values, and which grant refusal is `disk_low`.

use serde_json::json;

use super::{Because, Lifted, is_disk_low};
use crate::daemon::DaemonError;

#[test]
fn because_is_windows_only_on_windows() {
    assert_eq!(
        Because::here(),
        if cfg!(windows) {
            Because::Windows
        } else {
            Because::Key
        }
    );
    assert_eq!(Because::Key.as_str(), "key");
    assert_eq!(Because::Windows.as_str(), "windows");
}

#[test]
fn the_stored_words_are_the_listed_ones() {
    for (b, s) in [(Because::Key, "key"), (Because::Windows, "windows")] {
        assert_eq!(serde_json::to_value(b).unwrap(), json!(s));
    }
    for (l, s) in [
        (Lifted::CanJoin, "can_join"),
        (Lifted::LinkRanOut, "link_ran_out"),
    ] {
        assert_eq!(serde_json::to_value(l).unwrap(), json!(s));
        assert_eq!(l.as_str(), s);
    }
}

#[test]
fn only_a_copy_refused_for_free_disk_is_disk_low() {
    let copy = |code| DaemonError::Copy {
        code,
        params: json!({}),
        message: String::new(),
    };
    assert!(is_disk_low(&copy("disk_low")));
    for code in ["create_failed", "rotation_held", "has_open_tasks"] {
        assert!(!is_disk_low(&copy(code)), "{code}");
    }
    assert!(!is_disk_low(&DaemonError::Grant("disk_low".into())));
}

#[test]
fn the_space_needed_is_the_minimum_less_what_is_free() {
    let low = |params| DaemonError::Copy {
        code: "disk_low",
        params,
        message: String::new(),
    };
    assert_eq!(
        super::disk_needed_mb(&low(json!({"free_mb": 100, "min_free_mb": 2048}))),
        Some(1948)
    );
    // Never zero: something is short, or it would not be refused.
    assert_eq!(
        super::disk_needed_mb(&low(json!({"free_mb": 2048, "min_free_mb": 2048}))),
        Some(1)
    );
    assert_eq!(super::disk_needed_mb(&low(json!({}))), None);
}

#[test]
fn the_drive_is_named_only_on_windows() {
    let here = super::os_here();
    if cfg!(windows) {
        assert_eq!(here, "windows");
        assert_eq!(
            super::drive_of(std::path::Path::new(r"c:\Users\sam")),
            Some("C:".to_owned())
        );
        assert_eq!(
            super::drive_of(std::path::Path::new(r"\\?\D:\data")),
            Some("D:".to_owned())
        );
        assert_eq!(
            super::drive_of(std::path::Path::new(r"\\server\share\data")),
            None
        );
    } else {
        assert_eq!(
            here,
            if cfg!(target_os = "macos") {
                "mac"
            } else {
                "other"
            }
        );
        assert_eq!(super::drive_of(std::path::Path::new("/Users/sam")), None);
    }
}
