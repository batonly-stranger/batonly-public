//! C105 (#1851): where a refusal of the doctor's `Lockdown` line is, for
//! the app's words (`openclaw_shared_agent_refused`, `part`), what is
//! judged as the start writes it while no connector runs, and what stays
//! refused.

use std::path::Path;

use serde_json::{Value, json};

use super::{LockdownPart, on_disk, settings_part};
use crate::lockdown::{
    GlobalToolsProfile, HeartbeatEra, OPENCLAW_SHARED_WORKSPACE_DIR, SharedAgentTools,
    openclaw_with_start_switches,
};
use crate::lookup::give::Launch;
use crate::runtime::openclaw::shared_config;

const AGENT: &str = "shared";

/// The shared folder's parent, the shared folder, and B's own folder, in
/// the form the platform's template takes.
#[cfg(windows)]
const PATHS: [&str; 3] = [
    r"C:\b\connector\batonly-shared",
    r"C:\b\connector\batonly-shared\shared",
    r"C:\b\ws-main",
];
#[cfg(not(windows))]
const PATHS: [&str; 3] = [
    "/home/b/connector/batonly-shared",
    "/home/b/connector/batonly-shared/shared",
    "/home/b/ws-main",
];

/// B's config as a start leaves it.
fn base() -> Value {
    let mut v = json!({
        "agents": {"ownership": "explicit", "entries": {"main": {"workspace": PATHS[2]}}},
        "channels": {"a2a": shared_config::a2a_channel(AGENT, &std::collections::BTreeMap::new())},
    });
    v = shared_config::with_shared_entry_and_bindings(&v, AGENT, PATHS[1]);
    openclaw_with_start_switches(&v)
}

/// The settings checks the line runs (the lockdown's tools check and the
/// routes), as `lockdown` runs them.
fn passes(lookup: Option<&Launch>) -> impl Fn(&Value) -> bool + '_ {
    move |r: &Value| {
        let text = serde_json::to_string(r).unwrap();
        SharedAgentTools::from_openclaw_config_with_lookup(
            &text,
            AGENT,
            None,
            HeartbeatEra::Retired,
            GlobalToolsProfile::Accepted,
            lookup,
        )
        .map_err(|e| e.to_string())
        .and_then(|t| t.check().map_err(|e| e.to_string()))
        .and_then(|()| shared_config::check_routes(r, AGENT).map_err(|e| e.to_string()))
        .is_ok()
    }
}

fn part(root: &Value, lookup: Option<&Launch>) -> LockdownPart {
    settings_part(root, PATHS[1], AGENT, None, lookup, &passes(lookup))
}

#[test]
fn as_a_start_leaves_it_the_settings_pass() {
    assert!(passes(None)(&base()), "the test's base must pass");
}

#[test]
fn the_shared_agents_own_entry_is_the_entry() {
    let mut v = base();
    v["agents"]["entries"][AGENT]["tools"]["deny"] = json!([]);
    assert!(!passes(None)(&v));
    assert_eq!(part(&v, None), LockdownPart::Entry);
    // Its binding too.
    let mut v = base();
    v["bindings"][0]["match"]["channel"] = json!("telegram");
    assert!(!passes(None)(&v));
    assert_eq!(part(&v, None), LockdownPart::Entry);
}

#[test]
fn a_start_switch_turned_on_is_the_switch() {
    let mut v = base();
    v["plugins"]["entries"]["memory-core"]["config"]["dreaming"]["enabled"] = json!(true);
    assert_eq!(part(&v, None), LockdownPart::Switch);
    let mut v = base();
    v["plugins"]["entries"]["deep-research"] = json!({"enabled": true});
    assert_eq!(part(&v, None), LockdownPart::Switch);
}

#[test]
fn a_setting_the_connector_never_writes_is_the_gateway() {
    let mut v = base();
    v["gateway"] = json!({"bind": "lan"});
    assert_eq!(part(&v, None), LockdownPart::Gateway);
    // With a switch on as well: the switch words would not cover it.
    v["plugins"]["entries"]["memory-core"]["config"]["dreaming"]["enabled"] = json!(true);
    assert_eq!(part(&v, None), LockdownPart::Gateway);
    // Another agent of B's bound to a2a: not the shared agent's binding.
    let mut v = base();
    v["bindings"]
        .as_array_mut()
        .unwrap()
        .push(json!({"agentId": "main", "match": {"channel": "a2a"}}));
    assert_eq!(part(&v, None), LockdownPart::Gateway);
}

#[test]
fn an_own_agent_on_the_shared_folder_is_the_folder_first() {
    let mut v = base();
    v["agents"]["entries"]["main"]["workspace"] = json!(PATHS[0]);
    v["gateway"] = json!({"bind": "lan"});
    assert_eq!(part(&v, None), LockdownPart::Folder);
}

#[test]
fn an_own_agent_without_the_lookup_deny_is_the_lookup() {
    let launch = Launch {
        command: "/opt/batonly/batonly-connector".to_owned(),
        args: vec!["lookup".to_owned()],
    };
    let mut v = base();
    v["mcp"] = launch.openclaw_mcp();
    assert_eq!(part(&v, Some(&launch)), LockdownPart::Lookup);
    // As the start leaves it: the names are in B's agents' deny lists.
    let started = shared_config::as_started_on_shared_agent(&v, AGENT, PATHS[1], Some(&launch));
    assert_eq!(
        started["agents"]["entries"]["main"]["tools"]["deny"],
        json!(crate::lookup::give::OPENCLAW_TOOLS)
    );
    assert!(passes(Some(&launch))(&started));
}

#[test]
fn as_started_changes_only_the_shared_agent_switches_and_deny_lists() {
    let own = json!({
        "gateway": {"bind": "lan"},
        "agents": {"entries": {
            "main": {"workspace": PATHS[2], "tools": {"allow": ["x"]}},
            AGENT: {"workspace": "/elsewhere", "tools": {}}}},
        "bindings": [
            {"agentId": "main", "match": {"channel": "telegram"}},
            {"agentId": "SHARED", "match": {"channel": "telegram"}}],
        "channels": {"a2a": {"exposeAgents": ["main"]}},
        "plugins": {"entries": {"anthropic": {"enabled": true}}},
    });
    let v = shared_config::as_started_on_shared_agent(&own, AGENT, PATHS[1], None);
    // Kept as they are.
    assert_eq!(v["gateway"], own["gateway"]);
    assert_eq!(
        v["agents"]["entries"]["main"],
        own["agents"]["entries"]["main"]
    );
    assert_eq!(v["channels"], own["channels"]);
    assert_eq!(
        v["plugins"]["entries"]["anthropic"],
        json!({"enabled": true})
    );
    // The shared agent's entry and bindings as the start writes them.
    assert_eq!(v["agents"]["entries"][AGENT]["workspace"], json!(PATHS[1]));
    let b = v["bindings"].as_array().unwrap();
    assert_eq!(b.len(), 3);
    assert_eq!(b[..2], shared_config::a2a_bindings(AGENT));
    assert_eq!(b[2], own["bindings"][0]);
    // The three switches.
    let off = json!({"enabled": false});
    assert_eq!(
        v["plugins"]["entries"]["memory-core"]["config"]["dreaming"],
        off
    );
    assert_eq!(v["plugins"]["entries"]["deep-research"], off);
    assert_eq!(v["hooks"]["internal"]["entries"]["session-memory"], off);
}

#[test]
fn the_parts_have_their_params() {
    let all = [
        (LockdownPart::Entry, "entry"),
        (LockdownPart::Folder, "folder"),
        (LockdownPart::FolderLink, "folder_link"),
        (LockdownPart::FolderSpelling, "folder_spelling"),
        (LockdownPart::DreamingFiles, "dreaming_files"),
        (LockdownPart::FolderMissing, "folder_missing"),
        (LockdownPart::Lookup, "lookup"),
        (LockdownPart::Switch, "switch"),
        (LockdownPart::Gateway, "gateway"),
    ];
    for (p, s) in all {
        assert_eq!(p.param(), s);
    }
}

/// A config naming `ws` as the shared agent's workspace.
fn on_disk_config(ws: &Path) -> (String, Value) {
    let v = json!({"agents": {"entries": {AGENT: {"workspace": ws.to_str().unwrap()}}}});
    (serde_json::to_string(&v).unwrap(), v)
}

/// The shared workspace under a fresh folder, canonical, not created.
fn shared_ws() -> (tempfile::TempDir, std::path::PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let root = crate::lockdown::canonical_plain(d.path()).unwrap();
    let ws = root.join(OPENCLAW_SHARED_WORKSPACE_DIR).join(AGENT);
    (d, ws)
}

fn on_disk_part(ws: &Path, running: bool) -> Result<(), LockdownPart> {
    let (text, root) = on_disk_config(ws);
    on_disk(&text, &root, AGENT, None, running).map_err(|(_, p)| p)
}

#[test]
fn dreaming_files_are_judged_as_the_start_leaves_them_only_with_no_connector() {
    let (_d, ws) = shared_ws();
    std::fs::create_dir_all(ws.join("memory")).unwrap();
    std::fs::write(ws.join("MEMORY.md"), "x").unwrap();
    assert_eq!(on_disk_part(&ws, false), Ok(()));
    assert_eq!(on_disk_part(&ws, true), Err(LockdownPart::DreamingFiles));
    // A file not on the list was never refused.
    std::fs::write(ws.join("AGENTS.md"), "x").unwrap();
    assert_eq!(on_disk_part(&ws, false), Ok(()));
}

#[test]
fn a_missing_folder_is_judged_as_the_start_leaves_it_only_with_no_connector() {
    let (_d, ws) = shared_ws();
    assert_eq!(on_disk_part(&ws, false), Ok(()));
    assert_eq!(on_disk_part(&ws, true), Err(LockdownPart::FolderMissing));
}

#[cfg(unix)]
#[test]
fn a_link_on_the_path_is_never_forgiven() {
    let (_d, ws) = shared_ws();
    let parent = ws.parent().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(elsewhere.path().join(AGENT).join("memory")).unwrap();
    std::fs::create_dir_all(parent.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(elsewhere.path(), parent).unwrap();
    // Dreaming files behind a link: refused, as the link.
    assert_eq!(on_disk_part(&ws, false), Err(LockdownPart::FolderLink));
    assert_eq!(on_disk_part(&ws, true), Err(LockdownPart::FolderLink));
    // A link to a folder that is not there: the workspace can't be read,
    // and is still refused, as the link.
    let (_d2, ws2) = shared_ws();
    let parent2 = ws2.parent().unwrap();
    std::fs::create_dir_all(parent2.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(elsewhere.path().join("gone"), parent2).unwrap();
    assert_eq!(on_disk_part(&ws2, false), Err(LockdownPart::FolderLink));
}

#[test]
fn a_missing_folder_where_an_owners_folder_is_stays_refused() {
    let (_d, ws) = shared_ws();
    let v = json!({"agents": {"entries": {
        AGENT: {"workspace": ws.to_str().unwrap()},
        "main": {"workspace": ws.parent().unwrap().to_str().unwrap()}}}});
    let text = serde_json::to_string(&v).unwrap();
    assert_eq!(
        on_disk(&text, &v, AGENT, None, false).map_err(|(_, p)| p),
        Err(LockdownPart::Folder)
    );
}

#[test]
fn an_owners_mcp_with_lookups_off_is_not_the_lookup() {
    let mut v = base();
    v["mcp"] = json!({"servers": {"own": {"command": "/bin/own"}}});
    assert_eq!(part(&v, None), LockdownPart::Gateway);
    // Nothing of the lookup tool is changed with lookups off.
    let started = shared_config::as_started_on_shared_agent(&v, AGENT, PATHS[1], None);
    assert_eq!(started["mcp"], v["mcp"]);
    assert_eq!(
        started["agents"]["entries"]["main"],
        v["agents"]["entries"]["main"]
    );
}

/// Randy's review of PR 1912: with no connector running the deny lists are
/// judged as the start leaves them, so what is left of the lookup check
/// (here `agents.ownership` not `"explicit"` with no agent of B's listed,
/// which the start writes and the doctor judges as it is) is a setting
/// outside the shared agent, never "so sharing is paused".
#[test]
fn with_no_connector_what_is_left_of_the_lookup_is_outside_the_agent() {
    let launch = Launch {
        command: "/opt/batonly/batonly-connector".to_owned(),
        args: vec!["lookup".to_owned()],
    };
    let mut v = base();
    v["mcp"] = launch.openclaw_mcp();
    v["agents"]["ownership"] = json!("implicit");
    v["agents"]["entries"]
        .as_object_mut()
        .unwrap()
        .remove("main");
    let checks = passes(Some(&launch));
    assert!(!checks(&v));
    // A connector running (the line is given the lookups): the lookup.
    assert_eq!(
        settings_part(&v, PATHS[1], AGENT, None, Some(&launch), &checks),
        LockdownPart::Lookup
    );
    // None running (the line gives no lookups to the part): outside.
    assert_eq!(
        settings_part(&v, PATHS[1], AGENT, None, None, &checks),
        LockdownPart::Gateway
    );
}
