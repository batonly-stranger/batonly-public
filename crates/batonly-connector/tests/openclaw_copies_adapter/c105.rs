//! C105 (#1851, Randy's review of PR 1912): the doctor's `Lockdown` line
//! for an agent with per-requester copies while no connector runs on the
//! data folder. The copies the connector wrote are taken out first, as the
//! run path judges them; then what every start writes on the shared agent
//! is judged as the start leaves it. A sharing period that started and
//! stopped (put-back) passes; a binding the connector did not write is
//! still refused, and while a connector runs the file is judged as it is.

use batonly_connector::daemon::doctor::{Check, OPENCLAW_SHARED_AGENT_REFUSED, Status};
use batonly_connector::runtime::openclaw::doctor::{DoctorInput, checks};
use batonly_connector::runtime::openclaw::put_back;

use super::*;

/// The `Lockdown` line with the agent's copies on. `records_dir` is the
/// adapter's workspace root here, as the connector's folder is both in a
/// real connector (the shared folder is judged where the start makes it).
async fn lockdown(r: &Rig, connector_running: bool) -> Check {
    let input = DoctorInput {
        gateway_url: &r.cfg.gateway_url,
        agent_id: AGENT,
        config_path: &r.cfg.config_path,
        config_port: 0,
        allow_unreviewed: false,
        records_dir: &r.cfg.workspace_root,
        gateway_wait: Duration::ZERO,
        lookup: None,
        copies: true,
        copies_retry: false,
        connector_running,
    };
    let lines = checks(&input, r.control.as_ref()).await;
    let names: Vec<String> = lines
        .iter()
        .map(|c| format!("{:?} {}: {}", c.status, c.name, c.detail))
        .collect();
    lines
        .into_iter()
        .find(|c| c.name == "Lockdown")
        .unwrap_or_else(|| panic!("no Lockdown line: {names:#?}"))
}

/// The `part` of a failed Lockdown line.
fn part(line: &Check) -> String {
    let code = line.code.as_ref().expect("a code");
    assert_eq!(code.code, OPENCLAW_SHARED_AGENT_REFUSED);
    code.params
        .iter()
        .find(|(k, _)| *k == "part")
        .map(|(_, v)| v.clone())
        .expect("a part")
}

#[tokio::test]
async fn with_copies_a_stop_leaves_a_check_that_passes_and_a_binding_not_ours_is_refused() {
    let r = Rig::new().await;
    r.sync(&[C1, C2]).await;
    let a = r.adapter().await;
    r.resync(&[C1, C2]).await;
    assert!(is_ready(&ready(&a).await));
    drop(a);
    // Sharing stops: the switches go back to what they were (absent on a
    // fresh home), the shared agent's entry and the copies' writes stay.
    put_back::put_back(r.control.as_ref(), &r.cfg.config_path, &r.root)
        .await
        .unwrap();
    let stopped = r.config();
    assert!(
        stopped
            .pointer(&format!("/agents/entries/{AGENT}"))
            .is_some(),
        "{stopped}"
    );
    assert!(
        stopped.pointer("/plugins/entries/memory-core").is_none(),
        "{stopped}"
    );
    assert!(
        stopped["bindings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["agentId"] == NONE_AGENT),
        "{stopped}"
    );
    // No connector running: as the start leaves it, so it passes.
    let line = lockdown(&r, false).await;
    assert_eq!(line.status, Status::Pass, "{}", line.detail);
    assert!(line.code.is_none());
    // A connector running: the file as it is, the switch refused.
    let line = lockdown(&r, true).await;
    assert_eq!(line.status, Status::Fail);
    assert!(line.detail.contains("dreaming"), "{}", line.detail);
    assert_eq!(part(&line), "switch");
    // A binding the connector did not write: still refused with no
    // connector, as a setting outside the shared agent.
    r.edit(|c| {
        c["bindings"].as_array_mut().unwrap().push(
            json!({"agentId": NONE_AGENT, "match": {"channel": "a2a", "accountId": "other"}}),
        );
    });
    let line = lockdown(&r, false).await;
    assert_eq!(line.status, Status::Fail, "{}", line.detail);
    assert_eq!(part(&line), "gateway");
}
