//! C16 part 3 (§ 6.3 as spike #1405 § 4 changed it): the cards open in the
//! shared agent when the friend moves to a copy of their own.

use super::*;

/// A's answer to the task `task` waiting for it, in `context`.
fn answer(grant: &batonly_core::grant::Grant, context: &str, task: &str, text: &str) -> A2aRequest {
    let mut v = serde_json::to_value(send_message(grant, context, text)).unwrap();
    v["rpc"]["params"]["message"]["taskId"] = json!(task);
    serde_json::from_value(v).unwrap()
}

/// Three cards open in the shared agent when copies are switched on: one
/// running, one waiting for the friend's answer, one waiting behind the
/// first. The move removes the shared agent's sessions
/// (`retire_shared`), so the runtime after the restart knows none of them
/// (a fresh fake). The running one ends `interrupted` (resubmittable) at
/// the restart pass, as at any restart that loses a turn; the answered one
/// ends `runtime_unavailable` (resubmittable) with no turn sent, B's log
/// saying `context_left` (its context belongs to no copy); the waiting one
/// runs in the new copy, in a runtime context that copy minted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::many_single_char_names, clippy::too_many_lines)]
async fn cards_open_in_the_shared_agent_at_the_move() {
    use batonly_core::a2a::TaskState as S;
    common::watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("optin-open-b"), scratch("optin-open-a"));
    let (_, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let f = fake();
    // Shared days: one turn at a time in a conversation; the first card is
    // held, the second asks the friend.
    f.set_one_turn_per_context(true);
    f.script(Behaviour::Block);
    f.script(Behaviour::AskInput {
        after_polls: 1,
        question: "Which year?".into(),
    });
    let d = Daemon::start(options(&b_dir, &f)).unwrap();
    assert!(d.wait_ready(T).await);
    let h = d.handle();
    let spec = GrantSpec {
        concurrent_tasks: 3,
        ..auto_spec()
    };
    let g = h.issue_tied(&a_id, &spec).await.unwrap();
    let orch = h.orchestrator();
    let state = |id: &str| orch.store().task(id).unwrap().expect("kept").state;
    let running = task_id_of(
        &orch
            .handle_request(&a_id, None, send_message(&g, "c1", "first"))
            .await,
    );
    until_b("the first card runs", || f.submissions().len() == 1).await;
    let asking = task_id_of(
        &orch
            .handle_request(&a_id, None, send_message(&g, "c2", "a question"))
            .await,
    );
    until_b("the second card asks", || {
        state(&asking) == S::InputRequired
    })
    .await;
    let waiting = task_id_of(
        &orch
            .handle_request(&a_id, None, send_message(&g, "c1", "second"))
            .await,
    );
    for _ in 0..5 {
        orch.tick().await.unwrap();
    }
    assert_eq!(state(&running), S::Working);
    let w = orch.store().task(&waiting).unwrap().unwrap();
    assert_eq!(w.state, S::Submitted, "{:?}", w.meta);
    d.shutdown().await;

    // Copies on: the move at this start, on a runtime that no longer has
    // the shared agent's sessions.
    let f2 = fake();
    let rt = FakeInstanceRuntime::new();
    let bb = start_b_with(&b_dir, f2.clone(), rt.clone()).await;
    let c = bb.copy_of(&a_id).await.expect("a copy made at the move");
    assert_eq!(rt.calls(FakeOp::RetireShared), 1);
    let copy: InstanceId = c["instance_id"].as_str().unwrap().parse().unwrap();
    until_b("the running card ended", || {
        b_task(&bb, &running).state == S::Failed
    })
    .await;
    let rec = b_task(&bb, &running);
    assert_eq!(rec.meta["reason"], "interrupted", "{:?}", rec.meta);
    assert_eq!(rec.meta["resubmittable"], true, "{:?}", rec.meta);
    until_b("the waiting card ran", || {
        b_task(&bb, &waiting).state == S::Completed
    })
    .await;
    let rec = b_task(&bb, &waiting);
    let minted = bb
        .h()
        .orchestrator()
        .store()
        .instance_for_runtime_context(&rec.runtime.context_id)
        .unwrap();
    assert_eq!(minted, Some(copy.clone()), "the copy minted its context");
    assert_eq!(f2.submissions().last().unwrap().agent_id, copy.to_string());
    // The answer to the card that asked in the shared agent.
    assert_eq!(b_task(&bb, &asking).state, S::InputRequired);
    bb.h()
        .orchestrator()
        .handle_request(&a_id, None, answer(&g, "c2", &asking, "2025"))
        .await;
    until_b("the answered card ended", || {
        b_task(&bb, &asking).state == S::Failed
    })
    .await;
    // The copy gate's `context_left` (B's log): no turn was sent anywhere.
    let rec = b_task(&bb, &asking);
    assert_eq!(rec.meta["reason"], "runtime_unavailable", "{:?}", rec.meta);
    assert_eq!(rec.meta["resubmittable"], true, "{:?}", rec.meta);
    assert!(
        f2.submissions().iter().all(|s| s.task_id != asking),
        "the answer ran nowhere"
    );
    bb.daemon.shutdown().await;
}
