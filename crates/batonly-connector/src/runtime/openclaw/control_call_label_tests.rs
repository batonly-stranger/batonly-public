//! C100 (#1818): what the log says an OpenClaw call was: its words and the
//! copy, never any other argument.

use super::call_label;

fn args(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn a_config_patch_is_named_and_its_flags_are_not() {
    assert_eq!(
        call_label(&args(&[
            "config",
            "patch",
            "--stdin",
            "--replace-path",
            "agents"
        ])),
        "config patch"
    );
}

#[test]
fn a_gateway_call_names_its_method_and_the_copy_only() {
    let params = r#"{"agentId":"rh-req-f6a89d398bac","key":"agent:secret-session-key","token":"sk-live-123"}"#;
    let label = call_label(&args(&[
        "gateway",
        "call",
        "sessions.delete",
        "--params",
        params,
        "--json",
    ]));
    assert_eq!(
        label,
        "gateway call sessions.delete for rh-req-f6a89d398bac"
    );
    for secret in ["secret-session-key", "sk-live-123", "token"] {
        assert!(!label.contains(secret), "{label}");
    }
}

#[test]
fn an_agent_that_is_not_a_copy_is_not_named() {
    let params = r#"{"agentId":"my-private-agent"}"#;
    assert_eq!(
        call_label(&args(&[
            "gateway",
            "call",
            "agents.delete",
            "--params",
            params
        ])),
        "gateway call agents.delete"
    );
    assert_eq!(
        call_label(&args(&[
            "sandbox",
            "explain",
            "--agent",
            "rh-req-abc123",
            "--json"
        ])),
        "sandbox explain for rh-req-abc123"
    );
}

#[test]
fn nothing_plain_gives_a_fixed_name() {
    assert_eq!(call_label(&args(&[])), "openclaw");
    assert_eq!(call_label(&args(&["--version"])), "openclaw");
}
