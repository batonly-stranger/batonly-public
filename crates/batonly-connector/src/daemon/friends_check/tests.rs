//! The owner's warnings about friends' cards (C16 part 4).

use batonly_proxy::friends_key::FriendsKeyCause;

use super::*;

/// With nothing served and nothing refused, no warning; the key's warning
/// carries its cause and status, never more.
#[test]
fn the_key_warning_says_its_cause_and_status() {
    assert_eq!(warnings(None, None), Vec::<Value>::new());
    for (cause, code, status) in [
        (FriendsKeyCause::Revoked, "revoked", 401),
        (FriendsKeyCause::Limit, "limit", 403),
        (FriendsKeyCause::NoCredit, "no_credit", 402),
        (FriendsKeyCause::Unnamed, "unnamed", 402),
    ] {
        let w = warnings(None, Some((cause, status)));
        assert_eq!(
            w,
            [json!({"code": "friends_key_failed", "params": {"cause": code, "status": status}})]
        );
    }
}

/// The codes the app reads are the ones the errors table names.
#[test]
fn the_codes_are_fixed() {
    assert_eq!(OP_FRIENDS_CHECK, "friends.check");
    assert_eq!(ROUTE_UNSET_WARNING, "friends_route_unset");
    assert_eq!(CHECK_BUSY, "friends_check_busy");
    assert_eq!(CHECK_TOO_SOON, "friends_check_too_soon");
    assert_eq!(CHECK_NOT_SERVED, "friends_not_served");
}

/// errors.md § The owner's notices about friends' cards lists exactly the
/// card's code and the refusals of "Check again".
#[test]
fn the_documented_codes_are_the_ones_used() {
    const DOC: &str = include_str!("../../../../../docs/protocol/errors.md");
    let section = DOC
        .split("\n## The owner's notices about friends' cards (B only, C16 part 4)\n")
        .nth(1)
        .expect("errors.md has the section");
    let section = section.split("\n## ").next().unwrap_or(section);
    let mut documented: Vec<&str> = section
        .lines()
        .filter_map(|l| l.strip_prefix("| `"))
        .filter_map(|l| l.split_once("` |").map(|(c, _)| c))
        .collect();
    documented.sort_unstable();
    let mut codes = vec![
        crate::orchestrator::friends_key::FRIENDS_KEY_FAILED,
        CHECK_BUSY,
        CHECK_TOO_SOON,
        CHECK_NOT_SERVED,
    ];
    codes.sort_unstable();
    assert_eq!(documented, codes);
}
