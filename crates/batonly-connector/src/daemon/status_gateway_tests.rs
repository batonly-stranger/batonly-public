//! C87 (#1772): a gateway that does not answer has its own status code, and the other reasons for "unavailable" keep
//! their own meaning.

use super::*;
use crate::clock::SystemClock;

fn board(per_requester: bool) -> (Arc<EventLog>, StatusBoard) {
    let fixed = Fixed {
        runtime_kind: "openclaw".into(),
        agents: vec![AgentInfo {
            id: "research".into(),
            modes: vec![2],
            per_requester,
        }],
        ..Fixed::default()
    };
    let log = Arc::new(EventLog::new(
        Arc::new(SystemClock),
        vec!["research".to_owned()],
    ));
    let b = StatusBoard::new(Arc::clone(&log), Arc::new(SystemClock), fixed, None);
    (log, b)
}

fn code(why: &str) -> Option<&'static str> {
    runtime_status(
        &Readiness::Unavailable(why.to_owned()),
        Timestamp::from_unix_seconds(1_800_000_000),
    )
    .code
}

/// Every reason the adapter gives when the gateway did not answer gets the gateway code; the other reasons keep theirs.
#[test]
fn each_unavailable_reason_keeps_its_own_code() {
    let gateway = [
        crate::runtime::GATEWAY_NOT_REACHABLE.to_owned(),
        format!(
            "{} (connection refused)",
            crate::runtime::GATEWAY_UNREACHABLE
        ),
        format!(
            "{} (gateway version: no answer); the shared agent's entry is written once it answers",
            crate::runtime::GATEWAY_UNREACHABLE
        ),
    ];
    for why in &gateway {
        assert_eq!(code(why), Some("openclaw_gateway_not_answering"), "{why}");
    }
    // A lockdown refusal that mentions an unanswered check is still a refusal.
    assert_eq!(
        code(&format!(
            "{}(live) x (still refused: the check since got no answer, {})",
            crate::runtime::LOCKDOWN_PREFIX,
            crate::runtime::GATEWAY_UNREACHABLE
        )),
        Some("runtime_refused")
    );
    for other in [
        "per-requester copies are not taken in yet (the copies' sync has not succeeded)",
        "OpenClaw gateway reports no version; the shared agent's entry is written once it does",
        "OpenClaw \"1\" is older than 2026.11.3 or unreadable",
        "the connector is shutting down",
    ] {
        assert_eq!(code(other), Some("runtime_unavailable"), "{other}");
    }
}

/// `runtimes[]` says whether the friends' copies are on, for the gateway code only, and never the runtime's text.
#[test]
fn the_gateway_code_says_whether_copies_are_on() {
    for copies in [true, false] {
        let (log, b) = board(copies);
        assert!(b.gateway_down().is_none());
        b.saw_readiness(&Readiness::Unavailable(format!(
            "{} (secret path /Users/b)",
            crate::runtime::GATEWAY_UNREACHABLE
        )));
        assert!(b.gateway_down().is_some());
        let e = log.kept().pop().unwrap();
        let r = &e["data"]["runtimes"][0];
        assert_eq!(r["code"], "openclaw_gateway_not_answering");
        assert_eq!(r["copies"], copies);
        assert!(!e.to_string().contains("secret"), "{e}");
    }
    // Another reason: no `copies` member.
    let (log, b) = board(true);
    b.saw_readiness(&Readiness::Unavailable("boom".into()));
    assert!(b.gateway_down().is_none());
    assert!(
        log.kept().pop().unwrap()["data"]["runtimes"][0]
            .get("copies")
            .is_none()
    );
}

/// Down, then back: the board says so, and `since` stays at the first sight of the outage.
#[test]
fn the_board_follows_the_gateway_down_and_back_up() {
    let (log, b) = board(true);
    let since = Timestamp::from_unix_seconds(1_700_000_000);
    b.saw_readiness(&Readiness::Unavailable(
        crate::runtime::GATEWAY_NOT_REACHABLE.into(),
    ));
    let first = log.kept().pop().unwrap()["data"]["runtimes"][0]["since"].clone();
    b.saw_readiness(&Readiness::Unavailable(format!(
        "{} (x)",
        crate::runtime::GATEWAY_UNREACHABLE
    )));
    assert_eq!(log.kept().len(), 1, "the same code is no new event");
    assert_eq!(
        log.kept().pop().unwrap()["data"]["runtimes"][0]["since"],
        first
    );
    b.saw_readiness(&Readiness::Ready { since });
    assert!(b.gateway_down().is_none());
    assert_eq!(
        log.kept().pop().unwrap()["data"]["runtimes"][0]["readiness"],
        "ready"
    );
}
