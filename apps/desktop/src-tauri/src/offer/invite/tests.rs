//! C44 part 2: the facts a press of "Copy invite link" reads.

use serde_json::{Value, json};

use super::{INVITE_CODES, access_of, sharing_of};
use crate::connector_service::State as Service;

fn grant(peer: &str, states: &[&str]) -> Value {
    let agents: Vec<Value> = states.iter().map(|s| json!({"holder_state": s})).collect();
    json!({"peer": peer, "grant": {"revision": 1}, "agents": agents})
}

fn peer(id: &str, typed: Option<&str>, kind: &str, own: bool) -> Value {
    json!({"peer": id, "typed_name": typed, "kind": kind, "own_device": own, "name": "Device's own name"})
}

#[test]
fn sharing_is_told_as_dee_splits_it() {
    let running = Service::Running {
        restart_needed: false,
        unit_problem: None,
        paused: None,
    };
    assert_eq!(sharing_of(&running), "on");
    // C61: running and paused (the lockdown refuses the runtime): no link.
    let paused = Service::Running {
        restart_needed: false,
        unit_problem: None,
        paused: Some("runtime_setting_on".to_owned()),
    };
    assert_eq!(sharing_of(&paused), "paused");
    assert_eq!(sharing_of(&Service::Starting), "starting");
    assert_eq!(sharing_of(&Service::ConnectFailed), "starting");
    assert_eq!(sharing_of(&Service::Disabled { unit_problem: None }), "off");
    let stopped = Service::InstalledStopped {
        unit_problem: None,
        last_exit: None,
    };
    assert_eq!(sharing_of(&stopped), "not_working");
    assert_eq!(sharing_of(&Service::NeedsRestart), "not_working");
    assert_eq!(sharing_of(&Service::NotSetUp), "not_working");
    // Set up with no background part: off, as Settings says; turning on installs it.
    assert_eq!(sharing_of(&Service::NoService), "off");
    let absent = Service::NotInstalled {
        reason: batonly_connector::service::NotInstalledReason::Absent,
    };
    assert_eq!(sharing_of(&absent), "off");
}

#[test]
fn nobody_has_access_with_no_grant_or_only_released_ones() {
    let peers = json!({"peers": [peer("a", Some("Maya"), "mac", false)]});
    assert_eq!(
        access_of(Some(&peers), Some(&json!({"grants": []}))),
        (false, Value::Null)
    );
    let released = json!({"grants": [grant("a", &["released"])]});
    assert_eq!(
        access_of(Some(&peers), Some(&released)),
        (false, Value::Null)
    );
}

#[test]
fn a_live_grant_is_somebody_named_by_the_typed_name_or_kind_only() {
    let peers =
        json!({"peers": [peer("a", Some("Maya"), "iphone", false), peer("b", None, "mac", false)]});
    let (someone, holder) = access_of(
        Some(&peers),
        Some(&json!({"grants": [grant("a", &["active"])]})),
    );
    assert!(someone);
    assert_eq!(holder, json!({"typedName": "Maya", "kind": "iphone"}));
    assert!(!holder.to_string().contains("Device's own name"));
    let odd = json!({"peers": [peer("c", None, "<b>phone</b>", false)]});
    let (_, holder) = access_of(
        Some(&odd),
        Some(&json!({"grants": [grant("c", &["active"])]})),
    );
    assert_eq!(
        holder,
        json!({"typedName": null, "kind": null}),
        "a kind off the list is dropped"
    );
    let (_, holder) = access_of(
        Some(&peers),
        Some(&json!({"grants": [grant("b", &["revoking"])]})),
    );
    assert_eq!(holder, json!({"typedName": null, "kind": "mac"}));
}

#[test]
fn what_cannot_be_told_counts_as_somebody() {
    let peers = json!({"peers": [peer("a", None, "mac", false)]});
    assert!(access_of(None, Some(&json!({"grants": []}))).0);
    assert!(access_of(Some(&peers), None).0);
    assert!(
        access_of(
            Some(&peers),
            Some(&json!({"grants": [], "omitted": {"grants": 2}}))
        )
        .0
    );
    let unknown = json!({"grants": [{"peer": "a", "grant": null, "agents": []}]});
    assert!(access_of(Some(&peers), Some(&unknown)).0);
    assert!(access_of(Some(&peers), Some(&json!({"grants": [{"grant": {}}]}))).0);
}

#[test]
fn the_owners_own_device_is_not_a_person() {
    let peers = json!({"peers": [peer("mine", None, "iphone", true)]});
    let live = json!({"grants": [grant("mine", &["active"])]});
    assert_eq!(access_of(Some(&peers), Some(&live)), (false, Value::Null));
}

#[test]
fn the_invite_codes_are_the_owners_and_have_words_on_the_page() {
    let words = include_str!("../../../../src/lib/failureWords.ts");
    for code in INVITE_CODES.iter().filter(|c| c.starts_with("invite.")) {
        assert!(
            words.contains(&format!("\"{code}\":")),
            "{code} has no row in FAILURE_WORDS"
        );
    }
    let errors = include_str!("../../../../../../docs/protocol/errors.md");
    for code in INVITE_CODES.iter().filter(|c| c.starts_with("invite.")) {
        assert!(
            errors.contains(&format!("| `{code}` |")),
            "{code} is not in errors.md"
        );
    }
}
