//! C104 (#1847): an OpenClaw auth setting the lockdown refuses gives the
//! `Lockdown` line (and the gateway settings line, when only auth settings
//! are refused) a code per cause, so the app's box says the cause (Dee's
//! words) and not the generic sentence. No code names a setting or a value.

use super::tests::{NoAnswer, kept_line};
use super::*;
use crate::daemon::doctor::{
    OPENCLAW_AUTH_PROFILES, OPENCLAW_GATEWAY_AUTH_MODE, OPENCLAW_SETTINGS_REFUSED,
};
use serde_json::json;

fn lockdown_line(root: &Value) -> Check {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("openclaw.json");
    let input = DoctorInput {
        gateway_url: "http://127.0.0.1:1",
        agent_id: "shared",
        config_path: &config,
        config_port: 1,
        allow_unreviewed: false,
        records_dir: dir.path(),
        gateway_wait: Duration::ZERO,
        lookup: None,
        copies: false,
        copies_retry: false,
        connector_running: true,
    };
    let mut out = Vec::new();
    lockdown(
        &mut out,
        &root.to_string(),
        root,
        &input,
        HeartbeatEra::of(&[]),
        ProfileRule::Known(GlobalToolsProfile::Accepted),
    );
    out.into_iter()
        .find(|c| c.name == "Lockdown")
        .expect("a Lockdown line")
}

fn root(extra: &Value) -> Value {
    let mut r = json!({"agents": {"entries": {"shared": {}}}});
    for (k, v) in extra.as_object().unwrap() {
        r[k] = v.clone();
    }
    r
}

fn code_of(c: &Check) -> Option<(&'static str, usize)> {
    c.code.as_ref().map(|k| (k.code, k.params.len()))
}

#[test]
fn a_gateway_auth_mode_other_than_token_gets_its_code() {
    let r = root(&json!({"gateway": {"auth": {"mode": "password"}}}));
    let c = lockdown_line(&r);
    assert_eq!(c.status, Status::Fail);
    assert_eq!(code_of(&c), Some((OPENCLAW_GATEWAY_AUTH_MODE, 0)));
}

#[test]
fn a_refused_auth_block_gets_its_code() {
    let r = root(&json!({"auth": {"profiles": {"p": {"provider": "x"}}}}));
    assert_eq!(
        code_of(&lockdown_line(&r)),
        Some((OPENCLAW_AUTH_PROFILES, 0))
    );
}

#[test]
fn the_gateways_mode_is_named_first_when_both_are_there() {
    let r = root(&json!({"gateway": {"auth": {"mode": "none"}}, "auth": {"x": 1}}));
    assert_eq!(
        code_of(&lockdown_line(&r)),
        Some((OPENCLAW_GATEWAY_AUTH_MODE, 0))
    );
}

#[test]
fn a_token_mode_and_no_auth_block_give_no_auth_code() {
    let r = root(&json!({"gateway": {"auth": {"mode": "token"}}}));
    assert_eq!(auth_code(&r), None);
    // No auth code: the line's own (C105) names where the refusal is.
    let code = code_of(&lockdown_line(&r)).map(|(c, _)| c);
    assert_ne!(code, Some(OPENCLAW_GATEWAY_AUTH_MODE));
    assert_ne!(code, Some(OPENCLAW_AUTH_PROFILES));
}

#[test]
fn the_gateway_settings_line_says_the_auth_cause_when_only_auth_is_refused() {
    let r = json!({"gateway": {"auth": {"mode": "password"}}});
    let c = kept_line(&r, &NoAnswer);
    assert_eq!(code_of(&c), Some((OPENCLAW_GATEWAY_AUTH_MODE, 0)));
    let r = json!({"auth": {"profiles": {"p": {"provider": "x"}}}});
    assert_eq!(
        code_of(&kept_line(&r, &NoAnswer)),
        Some((OPENCLAW_AUTH_PROFILES, 0))
    );
}

#[test]
fn the_gateway_settings_line_keeps_its_code_when_another_setting_is_refused_too() {
    let r = json!({"gateway": {"auth": {"mode": "password"}}, "skills": {"install": {"x": 1}}});
    let c = kept_line(&r, &NoAnswer);
    assert_eq!(c.code.as_ref().unwrap().code, OPENCLAW_SETTINGS_REFUSED);
}
