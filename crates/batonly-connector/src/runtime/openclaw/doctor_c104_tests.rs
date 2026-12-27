//! C104 (#1847): a leftover `channels.a2a` peer fails the `OpenClaw config`
//! line with its code, so the app's box says the cause (Dee's words) and not
//! the generic sentence. The code names no peer.

use super::config_file;
use crate::daemon::doctor::{OPENCLAW_FOREIGN_PEERS, Status};

fn config(json: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("openclaw.json");
    std::fs::write(&path, json).unwrap();
    (dir, path)
}

#[test]
fn a_leftover_peer_fails_with_its_code_and_names_no_peer() {
    let (_dir, path) = config(r#"{"channels":{"a2a":{"peers":{"old-friend":{"token":"x"}}}}}"#);
    let mut out = Vec::new();
    assert!(config_file(&mut out, &path, false).is_none());
    let line = &out[0];
    assert_eq!(line.status, Status::Fail);
    // The doctor's own words are unchanged.
    assert_eq!(
        line.detail,
        "channels.a2a has peers Batonly did not create (old-friend)"
    );
    let code = line.code.as_ref().expect("a code");
    assert_eq!(code.code, OPENCLAW_FOREIGN_PEERS);
    assert_eq!(code.params, vec![], "no peer name leaves the connector");
}

#[test]
fn a_config_with_only_batonly_peers_passes_with_no_code() {
    let (_dir, path) = config(r#"{"channels":{"a2a":{"peers":{"bt-abc":{"token":"x"}}}}}"#);
    let mut out = Vec::new();
    assert!(config_file(&mut out, &path, false).is_some());
    assert_eq!(out[0].status, Status::Pass);
    assert!(out[0].code.is_none());
}
