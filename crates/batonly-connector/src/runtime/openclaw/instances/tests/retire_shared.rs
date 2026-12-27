//! C16 part 3 (#1417): at the move to copies, the shared agent's sessions
//! and its OpenClaw state directory go, but for its database files, which
//! the gateway holds while the entry is configured (#1770); its config
//! entry and workspace stay, and B's own agents are not touched.

use super::*;

#[tokio::test]
async fn the_shared_agents_history_goes_and_its_entry_stays() {
    let r = RtRig::new();
    r.gw.sessions.lock().unwrap().insert(
        "shared".to_owned(),
        vec!["agent:shared:a2a:default:direct:bt-x:c".to_owned()],
    );
    let state = r.root.join("state/agents/shared/agent");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(state.join("openclaw-agent.sqlite"), "a friend's text").unwrap();
    std::fs::write(state.join("openclaw-agent.sqlite-wal"), "a friend's text").unwrap();
    let transcripts = r.root.join("state/agents/shared/sessions");
    std::fs::create_dir_all(&transcripts).unwrap();
    std::fs::write(transcripts.join("c.jsonl"), "a friend's text").unwrap();
    // B's own agent beside it.
    let own = r.root.join("state/agents/main/agent");
    std::fs::create_dir_all(&own).unwrap();
    std::fs::write(own.join("openclaw-agent.sqlite"), "B's own").unwrap();
    let before = std::fs::read_to_string(&r.cfg.config_path).unwrap();

    r.rt.retire_shared().await.unwrap();
    assert_eq!(
        r.gw.sessions.lock().unwrap()["shared"],
        Vec::<String>::new()
    );
    assert!(!transcripts.exists());
    assert!(state.join("openclaw-agent.sqlite").exists(), "held: kept");
    assert!(
        state.join("openclaw-agent.sqlite-wal").exists(),
        "held: kept"
    );
    assert!(r.gw.agent_deletes.lock().unwrap().is_empty());
    assert!(own.join("openclaw-agent.sqlite").exists());
    assert_eq!(
        std::fs::read_to_string(&r.cfg.config_path).unwrap(),
        before,
        "the config is not changed"
    );
    assert!(
        r.root.join("batonly-shared/shared").is_dir(),
        "the workspace stays"
    );
    // Again, with nothing there: success.
    r.rt.retire_shared().await.unwrap();
}

/// A retire the gateway could not answer (down at the move to copies) is
/// pending: the next sweep, once the gateway answers again, deletes the
/// shared agent's conversations, without a connector start; then nothing is
/// pending and a sweep asks nothing more of the shared agent.
#[tokio::test]
async fn a_retire_the_gateway_missed_is_finished_by_the_next_sweep() {
    let r = RtRig::new();
    r.gw.sessions.lock().unwrap().insert(
        "shared".to_owned(),
        vec!["agent:shared:a2a:default:direct:bt-x:c".to_owned()],
    );
    let transcripts = r.root.join("state/agents/shared/sessions");
    std::fs::create_dir_all(&transcripts).unwrap();
    std::fs::write(transcripts.join("c.jsonl"), "a friend's text").unwrap();
    // Down: every list fails until the purge's deadline.
    *r.gw.list_fail.lock().unwrap() = u32::MAX;
    assert!(r.rt.retire_shared().await.is_err());
    assert_eq!(r.gw.sessions.lock().unwrap()["shared"].len(), 1);
    // Still down at a sweep: still pending, nothing deleted.
    assert!(r.rt.sweep_residuals().await.is_err());
    assert_eq!(r.gw.sessions.lock().unwrap()["shared"].len(), 1);
    // Up again: the sweep finishes it.
    *r.gw.list_fail.lock().unwrap() = 0;
    r.rt.sweep_residuals().await.unwrap();
    assert_eq!(
        r.gw.sessions.lock().unwrap()["shared"],
        Vec::<String>::new()
    );
    assert!(!transcripts.exists());
    // Done: the next sweep does not look at the shared agent again.
    r.gw.listed.lock().unwrap().clear();
    r.rt.sweep_residuals().await.unwrap();
    assert!(!r.gw.listed.lock().unwrap().iter().any(|a| a == "shared"));
}
