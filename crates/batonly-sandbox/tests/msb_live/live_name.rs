//! Sandbox names for the live tests.
//!
//! `SandboxName::parse` wants 8 to 64 characters after `bt-`. A tag such as
//! `live` plus a bare process id is too short when the id has fewer than three
//! digits (`bt-live-44` fails), which a Windows runner can hand out. The id is
//! padded to three digits so every name is valid for any id.

/// `bt-<tag>-<pid, at least 3 digits>`. Tags are 4 or more characters, so the
/// part after `bt-` is at least 8 characters.
pub fn live_name(tag: &str, pid: u32) -> String {
    format!("bt-{tag}-{pid:03}")
}

mod tests {
    use super::live_name;
    use batonly_sandbox::SandboxName;

    /// Every tag the live tests use.
    const TAGS: [&str; 10] = [
        "live", "livet", "livep", "liveo", "livee", "lives", "livek", "liva", "livb", "livd",
    ];

    #[test]
    fn names_parse_for_small_and_large_pids() {
        for tag in TAGS {
            for pid in [0, 1, 7, 42, 99, 100, 4_194_304, u32::MAX] {
                let n = live_name(tag, pid);
                assert!(SandboxName::parse(&n).is_ok(), "{n} must parse");
            }
        }
    }

    #[test]
    fn names_differ_by_tag() {
        let mut all: Vec<String> = TAGS.iter().map(|t| live_name(t, 1)).collect();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), TAGS.len());
    }
}
