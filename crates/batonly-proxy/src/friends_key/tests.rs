//! The owner's key causes (C16 part 4): each notice's cause from the field
//! OpenRouter names it with, never from message text.

use super::*;
use serde_json::json;

fn cause(status: u16, body: &Value) -> Option<FriendsKeyCause> {
    friends_key_cause(
        StatusCode::from_u16(status).unwrap(),
        body.to_string().as_bytes(),
    )
}

fn sourced(code: u16, source: &str) -> Value {
    json!({"error": {"code": code, "message": "x", "metadata": {"limit_source": source}}})
}

#[test]
fn a_401_is_a_key_openrouter_no_longer_accepts() {
    let body = json!({"error": {"code": 401, "message": "User not found."}});
    assert_eq!(cause(401, &body), Some(FriendsKeyCause::Revoked));
}

#[test]
fn a_402_naming_the_balance_is_no_credit() {
    assert_eq!(
        cause(402, &sourced(402, NO_CREDIT_SOURCE)),
        Some(FriendsKeyCause::NoCredit)
    );
}

#[test]
fn the_key_limit_is_named_on_a_402_as_on_a_403() {
    assert_eq!(
        cause(402, &sourced(402, KEY_LIMIT_SOURCE)),
        Some(FriendsKeyCause::Limit)
    );
    assert_eq!(
        cause(403, &sourced(403, KEY_LIMIT_SOURCE)),
        Some(FriendsKeyCause::Limit)
    );
    let scoped = json!({"error": {"code": 403, "metadata": {"scope": "key_limit"}}});
    assert_eq!(cause(403, &scoped), Some(FriendsKeyCause::Limit));
}

#[test]
fn a_full_in_flight_budget_marks_nothing() {
    assert_eq!(cause(402, &sourced(402, IN_FLIGHT_SOURCE)), None);
}

#[test]
fn a_refusal_naming_no_cause_is_unnamed() {
    let bare = json!({"error": {"code": 402, "message": "Insufficient credits"}});
    assert_eq!(cause(402, &bare), Some(FriendsKeyCause::Unnamed));
    assert_eq!(
        cause(402, &sourced(402, "something_new")),
        Some(FriendsKeyCause::Unnamed)
    );
    assert_eq!(
        cause(403, &sourced(403, "workspace_budget")),
        Some(FriendsKeyCause::Unnamed)
    );
    assert_eq!(
        cause(402, &json!("not an object")),
        Some(FriendsKeyCause::Unnamed)
    );
}

#[test]
fn what_is_not_the_keys_marks_nothing() {
    // A provider's own refusal, a moderation 403, a 429.
    let provider = json!({"error": {"code": 402, "metadata": {"provider_name": "P", "limit_source": NO_CREDIT_SOURCE}}});
    assert_eq!(cause(402, &provider), None);
    let moderation = json!({"error": {"code": 403, "metadata": {"reasons": ["x"]}}});
    assert_eq!(cause(403, &moderation), None);
    assert_eq!(cause(429, &sourced(429, NO_CREDIT_SOURCE)), None);
    // The text alone names nothing.
    let text = json!({"error": {"code": 403, "message": "openrouter_credits key_limit"}});
    assert_eq!(cause(403, &text), None);
}

#[test]
fn each_cause_has_its_own_code() {
    let all = [
        FriendsKeyCause::Revoked,
        FriendsKeyCause::Limit,
        FriendsKeyCause::NoCredit,
        FriendsKeyCause::Unnamed,
    ];
    let codes: std::collections::BTreeSet<_> = all.iter().map(|c| c.code()).collect();
    assert_eq!(codes.len(), all.len());
}
