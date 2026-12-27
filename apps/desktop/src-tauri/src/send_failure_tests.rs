// C53 (#1454): a failed `send_task` names its cause in app.log by code or
// kind, never by the error's text.

use super::{line, plain};
use batonly_client::backend::BackendError;
use batonly_client::requester::RequesterError;

#[test]
fn each_backend_error_is_named_by_its_code_or_kind() {
    let cases: Vec<(BackendError, &str)> = vec![
        (
            BackendError::UnknownAgent("dev/agent".into()),
            "unknown_agent",
        ),
        (BackendError::UnknownTask("t".into()), "unknown_task"),
        (BackendError::Invalid("/Users/sam/x".into()), "invalid"),
        (
            BackendError::WrongState {
                action: "sent",
                status: "done".into(),
            },
            "wrong_state",
        ),
        (BackendError::Other("Plan a trip to Rome".into()), "other"),
        (
            BackendError::Refused {
                code: "billing_key_missing",
                message: "save it in /Users/sam/keys".into(),
            },
            "billing_key_missing",
        ),
        (
            BackendError::Coded {
                code: "spend_cap_missing",
                params: serde_json::Map::new(),
            },
            "spend_cap_missing",
        ),
    ];
    for (e, kind) in cases {
        assert_eq!(e.kind(), kind);
        let l = line(e.kind());
        assert_eq!(l, format!("batonly: send_task failed: {kind}"));
        assert!(!l.contains("/Users") && !l.contains("Rome") && !l.contains("dev/agent"));
    }
}

#[test]
fn each_requester_error_is_named_by_its_kind() {
    assert_eq!(
        RequesterError::Invalid("/Users/sam".into()).kind(),
        "invalid"
    );
    assert_eq!(RequesterError::Seal("x".into()).kind(), "seal");
    assert_eq!(RequesterError::Redeliver.kind(), "redeliver");
    assert_eq!(
        RequesterError::Coded {
            code: "starter_used_up",
            params: serde_json::Map::new(),
            message: "words".into(),
        }
        .kind(),
        "starter_used_up"
    );
}

#[test]
fn anything_but_a_plain_kind_is_other_kind() {
    assert_eq!(plain("file.too_large"), "file.too_large");
    for k in [
        "",
        "Bad Kind",
        "/Users/sam",
        "UPPER",
        "naïve",
        &"a".repeat(65),
    ] {
        assert_eq!(plain(k), "other_kind", "{k:?}");
    }
}
