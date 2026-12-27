//! C49, part 4a (Steerer's ruling on part 4): `reverify.decide` needs the
//! person's yes only for a match. "No, different" can only keep or start a
//! pause, so it asks nothing; a body whose `matched` is missing or not a
//! boolean is taken as a yes, and refused without `confirmed: true`.

use serde_json::json;

use super::{
    CODE_NOT_CONFIRMED, Confirm, confirm_of, confirm_of_body, confirm_refusal,
    with_user_confirmation,
};

fn decide(matched: &serde_json::Value) -> serde_json::Value {
    json!({"op": "reverify.decide", "peer": "p", "session": "s", "matched": matched, "words": []})
}

#[test]
fn only_a_match_needs_the_persons_yes() {
    assert_eq!(confirm_of("reverify.decide"), Some(Confirm::Dialog));
    assert_eq!(
        confirm_of_body(&decide(&json!(true))),
        Some(Confirm::Dialog)
    );
    assert_eq!(
        confirm_of_body(&decide(&json!(false))),
        Some(Confirm::Never)
    );
    for odd in [json!("false"), json!(0), json!(null)] {
        assert_eq!(
            confirm_of_body(&decide(&odd)),
            Some(Confirm::Dialog),
            "{odd}"
        );
    }
    let mut no_matched = decide(&json!(true));
    no_matched.as_object_mut().unwrap().remove("matched");
    assert_eq!(confirm_of_body(&no_matched), Some(Confirm::Dialog));
    // Another op with `matched: false` keeps its own policy.
    let other = json!({"op": "peer.own.set", "peer": "p", "matched": false});
    assert_eq!(confirm_of_body(&other), Some(Confirm::Dialog));
}

#[test]
fn a_no_runs_without_a_yes_and_a_yes_does_not() {
    assert!(confirm_refusal(&decide(&json!(false))).is_none());
    let refused = confirm_refusal(&decide(&json!(true))).unwrap();
    assert_eq!(refused["code"], CODE_NOT_CONFIRMED, "{refused}");
    let refused = confirm_refusal(&decide(&json!("false"))).unwrap();
    assert_eq!(refused["code"], CODE_NOT_CONFIRMED, "{refused}");
    let mut yes = decide(&json!(true));
    yes["confirmed"] = json!(true);
    assert!(confirm_refusal(&yes).is_none());
}

#[test]
fn the_cli_confirms_a_yes_and_leaves_a_no_as_it_is() {
    let yes = with_user_confirmation(&decide(&json!(true)));
    assert_eq!(yes["confirmed"], true);
    let no = with_user_confirmation(&decide(&json!(false)));
    assert!(no.get("confirmed").is_none(), "{no}");
}
