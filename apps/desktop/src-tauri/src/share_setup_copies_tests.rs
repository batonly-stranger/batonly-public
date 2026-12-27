//! #1811 (Steerer, 16 Dec): a failed friend's copy fails `batonly connector
//! doctor`, but the app's check reads its lines as warnings: `ok` stays
//! true and Continue (and turning sharing on) passes. Any other failing
//! line still blocks, the other "Copies" lines included.

use batonly_connector::daemon::doctor::Check;
use serde_json::Value;

use super::app_lines;

fn status_of<'a>(lines: &'a [Value], check: &str) -> Vec<&'a str> {
    lines
        .iter()
        .filter(|l| l["check"] == check)
        .filter_map(|l| l["status"].as_str())
        .collect()
}

fn failed_copy() -> Vec<Check> {
    vec![
        Check::pass("Relay", "connected"),
        Check::fail("Copies", "failed 1, ready 2", ""),
        Check::fail(
            "Copy failed",
            "rh-req-1: runtime_verify_failed (start_failed); it serves nothing",
            "`batonly-connector instance retry rh-req-1`; the log says why it failed",
        ),
    ]
}

/// A failed copy: `ok` stays true, and both lines are there as warnings.
#[test]
fn a_failed_copy_leaves_the_check_passing_with_its_lines_as_warnings() {
    let (ok, lines) = app_lines(failed_copy());
    assert!(ok, "{lines:?}");
    assert_eq!(status_of(&lines, "Copies"), ["warn"]);
    assert_eq!(status_of(&lines, "Copy failed"), ["warn"]);
    assert_eq!(status_of(&lines, "Relay"), ["pass"]);
    assert_eq!(lines.len(), 3, "every line is still shown");
}

/// Any other failing line still blocks, beside a failed copy too.
#[test]
fn any_other_failing_line_still_blocks() {
    let mut checks = failed_copy();
    checks.push(Check::fail("Lockdown", "would not serve", "fix it"));
    let (ok, lines) = app_lines(checks);
    assert!(!ok);
    assert_eq!(status_of(&lines, "Lockdown"), ["fail"]);
    assert_eq!(status_of(&lines, "Copy failed"), ["warn"]);
}

/// The other "Copies" lines keep failing: copies of earlier requesters (a
/// line with a code), and copy records that can't be read (no failed-copy
/// line beside it).
#[test]
fn the_other_copies_lines_still_block() {
    let remain = Check::fail(
        "Copies",
        "no agent has isolation = \"per_requester\", but 1 copy of earlier requesters remain",
        "fix",
    )
    .with_code("per_requester_copies_remain", Vec::new());
    let (ok, lines) = app_lines(vec![remain]);
    assert!(!ok);
    assert_eq!(status_of(&lines, "Copies"), ["fail"]);
    let unreadable = Check::fail("Copies", "could not read the copy records: x", "fix");
    let (ok, lines) = app_lines(vec![unreadable]);
    assert!(!ok);
    assert_eq!(status_of(&lines, "Copies"), ["fail"]);
}

/// Without a failed copy nothing changes: a passing check passes.
#[test]
fn a_check_without_a_failed_copy_is_read_as_before() {
    let (ok, lines) = app_lines(vec![Check::pass("Copies", "ready 2")]);
    assert!(ok);
    assert_eq!(status_of(&lines, "Copies"), ["pass"]);
}
