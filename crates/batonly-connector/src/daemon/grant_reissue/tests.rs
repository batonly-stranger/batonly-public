use batonly_core::grant::{Grant, GrantStatus};
use batonly_core::types::Timestamp;
use serde_json::Value;

use super::{expiry_revision, extended_end, rule_set};

const DAY: i64 = 86_400;

fn day(n: i64) -> Timestamp {
    Timestamp::from_unix_seconds(1_800_000_000 + n * DAY)
}

/// The grant at admission, issued at day 0 and ending at day 90.
fn admitted() -> Grant {
    let v: Value = serde_json::from_str(include_str!(
        "../../../../../docs/protocol/examples/grant.valid.json"
    ))
    .unwrap();
    let mut g = Grant::from_value(&v).unwrap();
    g.status = GrantStatus::Active;
    g.issued_at = day(0);
    g.expires_at = Some(day(90));
    g
}

/// Every card counts: a card at day 29 keeps the access to day 119, one at
/// day 89 to day 179.
#[test]
fn every_card_moves_the_end_to_ninety_days_after_it() {
    let g = admitted();
    assert_eq!(extended_end(&g, Some(day(89)), day(89)), Some(day(179)));
    // Seen by a pass after the end: the card was taken before it.
    assert_eq!(extended_end(&g, Some(day(89)), day(91)), Some(day(179)));
    assert_eq!(extended_end(&g, Some(day(29)), day(29)), Some(day(119)));
    assert_eq!(extended_end(&g, Some(day(29)), day(31)), Some(day(119)));
    // A card on the day of admission, a minute after the issue.
    let first = day(0).plus_seconds(60);
    assert_eq!(
        extended_end(&g, Some(first), first),
        Some(first.plus_seconds(90 * DAY))
    );
}

/// No card, a revoked grant, no expiry, or a card from before the grant's
/// last 90 days (on an end set later): nothing.
#[test]
fn nothing_moves_without_a_card_in_the_window() {
    let g = admitted();
    assert_eq!(extended_end(&g, None, day(89)), None);
    let mut revoked = g.clone();
    revoked.status = GrantStatus::Revoked;
    assert_eq!(extended_end(&revoked, Some(day(89)), day(89)), None);
    let mut open = g.clone();
    open.expires_at = None;
    assert_eq!(extended_end(&open, Some(day(89)), day(89)), None);
    let mut later = g;
    later.expires_at = Some(day(200));
    assert_eq!(extended_end(&later, Some(day(100)), day(150)), None);
    assert_eq!(
        extended_end(&later, Some(day(150)), day(150)),
        Some(day(240))
    );
}

/// A pass after a stop longer than the new 90 days (card at day 89, pass
/// at day 180): the end it would set is past, so nothing is re-issued and
/// the access ends (Randy's nit, #1674).
#[test]
fn an_end_already_past_is_not_re_issued() {
    let g = admitted();
    assert_eq!(extended_end(&g, Some(day(89)), day(180)), None);
    assert_eq!(extended_end(&g, Some(day(89)), day(179)), None);
    assert_eq!(extended_end(&g, Some(day(89)), day(178)), Some(day(179)));
}

/// The re-issue changes only the expiry (with the revision and when it
/// was issued): nothing widens (#392).
#[test]
fn the_re_issue_changes_only_the_expiry() {
    let g = admitted();
    let r = expiry_revision(&g, day(179), day(89));
    assert_eq!(r.revision, g.revision + 1);
    assert_eq!(r.issued_at, day(89));
    assert_eq!(r.expires_at, Some(day(179)));
    let mut back = r.clone();
    back.revision = g.revision;
    back.issued_at = g.issued_at;
    back.expires_at = g.expires_at;
    assert_eq!(back, g);
}

/// Only an end the rule set moves: the revision's own 90 days, or the end
/// the last extension recorded. An end the owner set otherwise, or none,
/// stays.
#[test]
fn only_an_end_the_rule_set_moves() {
    let g = admitted();
    assert!(rule_set(&g, None));
    // Extended: issued a minute after a card of day 89, ending at day 179
    // by the record.
    let r = expiry_revision(&g, day(179), day(89).plus_seconds(60));
    assert!(rule_set(&r, Some(day(179).unix_millis())));
    // A skills-only re-issue keeps the end and its record.
    let mut kept = r.clone();
    kept.revision += 1;
    kept.issued_at = day(100);
    assert!(rule_set(&kept, Some(day(179).unix_millis())));
    // The owner cut it to day 95.
    let mut cut = kept;
    cut.expires_at = Some(day(95));
    assert!(!rule_set(&cut, Some(day(179).unix_millis())));
    assert!(!rule_set(&r, None));
    let mut open = g;
    open.expires_at = None;
    assert!(!rule_set(&open, None));
}
