//! C46 (#1447), part 1: the card's name and the person on the control
//! socket's `approvals.list` and `activity.list`, from a running daemon.
//! A module of `daemon_e2e` for its harness; its own file so that the
//! shared one only names it.

use super::*;

/// The members C46 adds, and nothing that names the device otherwise.
fn named(item: &Value) -> (Option<&str>, Option<&str>, Option<&str>) {
    (
        item.get("card_name").and_then(Value::as_str),
        item.get("requester_typed_name").and_then(Value::as_str),
        item.get("requester_kind").and_then(Value::as_str),
    )
}

/// Randy's review of #1656 (1): the daemon gives its control socket the
/// names its agents' cards list (`with_card_names`), so a card waiting in
/// the owner's hand and a card the agent works on are named as the card
/// lists the skill ("Summarise"), never by its ID. The person is named
/// only by what the owner's computer keeps (C49's record): the name the
/// device sent when it paired ("Alex's laptop") is never the typed name,
/// and the name the owner types shows on both lists.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_lists_name_the_card_as_the_card_lists_it_and_the_person_as_the_owner_typed() {
    watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("c46-names-b"), scratch("c46-names-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = FakeAdapter::new(caps(), Arc::new(batonly_connector::clock::SystemClock));
    fake.script(Behaviour::Block);
    let daemon = start_sharer_with(&b_dir, &relay, None, fake).await;
    let mut spec = auto_spec();
    spec.skills
        .insert("summarise".into(), batonly_core::grant::SkillPolicy::Ask);
    daemon.handle().issue_tied(&a_id, &spec).await.unwrap();
    let mut a = A::open(&a_dir).await;
    a.until("the grant", |r| r.grant(&b).unwrap().is_some())
        .await;
    let mut s = Socket::open(&b_dir).await;

    let local = a
        .req
        .send_task(
            &b,
            &SendTask {
                text: "Please".into(),
                skill_id: Some("summarise".into()),
                ..SendTask::default()
            },
        )
        .unwrap()
        .local_id;
    a.until("AUTH_REQUIRED", |r| {
        r.store()
            .task(&local)
            .unwrap()
            .is_some_and(|t| t.state == Some(TaskState::AuthRequired))
    })
    .await;

    // In the owner's hand: the card's name; the device's own name is not
    // the person's, and nothing names the kind (it was not let in by a
    // link).
    let items = s.ok("approvals.list", json!({})).await["items"].clone();
    assert_eq!(items.as_array().unwrap().len(), 1, "{items}");
    assert_eq!(items[0]["requester"], json!(a_id), "{items}");
    assert_eq!(named(&items[0]), (Some("Summarise"), None, None), "{items}");
    assert!(!items[0].to_string().contains("Alex"), "{items}");

    // The name the owner types is the person's, on the waiting card.
    // `peer.name` asks nothing and takes no `confirmed` (C49 part 3).
    s.ok("peer.name", json!({"peer": a_id, "name": "Maya"}))
        .await;
    let items = s.ok("approvals.list", json!({})).await["items"].clone();
    assert_eq!(
        named(&items[0]),
        (Some("Summarise"), Some("Maya"), None),
        "{items}"
    );
    let activity = s.ok("activity.list", json!({})).await;
    assert_eq!(
        named(&activity["waiting"][0]),
        (Some("Summarise"), Some("Maya"), None),
        "{activity}"
    );

    // Passed to the agent: the running card carries the same names.
    let task = items[0]["task_id"].clone();
    let out = submit_command(
        &b_dir,
        &json!({"op": "task.approve", "task": task, "view": items[0]["view"]}),
        T,
    )
    .await
    .unwrap();
    assert!(
        matches!(&out, CommandOutcome::Done(v) if v["ok"] == true),
        "{out:?}"
    );
    a.until("WORKING", |r| {
        r.store()
            .task(&local)
            .unwrap()
            .is_some_and(|t| t.state == Some(TaskState::Working))
    })
    .await;
    let activity = s.ok("activity.list", json!({})).await;
    assert_eq!(activity["running"][0]["task_id"], task, "{activity}");
    assert_eq!(
        named(&activity["running"][0]),
        (Some("Summarise"), Some("Maya"), None),
        "{activity}"
    );
    daemon.shutdown().await;
}
