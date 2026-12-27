//! Item 1039 (Steerer, 16 Dec): the Windows "OpenClaw account" line is a
//! warning, and the app's check keeps it out of `ok`, so it never stops
//! Continue or turning sharing on.

use batonly_connector::daemon::doctor::{
    Check, OPENCLAW_NO_ACCOUNT, OPENCLAW_NO_ACCOUNT_LINE, no_account_line,
};

use super::app_lines;

#[test]
fn the_no_account_warning_never_fails_the_app_check() {
    let line = no_account_line(true, true).unwrap();
    let (ok, lines) = app_lines(vec![Check::pass("Connector config", "fine"), line]);
    assert!(ok, "{lines:?}");
    let l = lines
        .iter()
        .find(|l| l["check"] == "OpenClaw account")
        .unwrap();
    assert_eq!(l["status"], "warn");
    assert_eq!(l["code"], OPENCLAW_NO_ACCOUNT);
    assert!(OPENCLAW_NO_ACCOUNT_LINE.starts_with("Batonly can't find an AI account"));
}

#[test]
fn another_failing_line_still_blocks_beside_it() {
    let (ok, _) = app_lines(vec![
        no_account_line(true, true).unwrap(),
        Check::fail("Connector config", "broken", "fix it"),
    ]);
    assert!(!ok);
}
