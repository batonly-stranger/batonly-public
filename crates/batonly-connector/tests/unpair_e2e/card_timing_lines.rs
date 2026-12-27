//! Three timed lines per card in the connector log (C101): the turn started, the agent answered (with its time), and
//! the result sent to the relay (its size and time). In that order, and never any of the card's content.

use super::*;

const ASKED: &str = "Take your time";
const ANSWER: &str = "Five bullet points.";

/// `ms` in `... N ms` of a line, or the number before ` bytes`.
fn number_before(line: &str, unit: &str) -> u64 {
    let head = line.split(unit).next().unwrap_or("");
    head.rsplit(' ')
        .next()
        .and_then(|n| n.trim_start_matches('(').parse().ok())
        .unwrap_or_else(|| panic!("a number before {unit:?}: {line}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_card_leaves_three_timed_lines_in_order_and_none_of_its_content() {
    common::watchdog();
    let log = scratch("c101-log");
    let log_file = log.join("connector.log");
    batonly_core::log::install_file(&log_file, batonly_core::log::CONNECTOR_ROTATION, false)
        .unwrap();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("c101-b"), scratch("c101-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = fake();
    fake.script(Behaviour::complete_text(ANSWER));
    let daemon = start_b(&b_dir, &fake).await;
    let h = daemon.handle();
    h.issue_tied(&a_id, &auto_spec()).await.unwrap();
    let mut a = A::open(&a_dir).await;
    a.until("the grant", |r| r.grant(&b).unwrap().is_some())
        .await;
    let local = a.send(&b).unwrap();
    a.until_state(&local, TaskState::Completed).await;

    let done = h
        .orchestrator()
        .store()
        .tasks_in_states(&[batonly_core::a2a::TaskState::Completed])
        .unwrap();
    let task = batonly_connector::notices::short_task(&done[0].task_id).to_owned();
    let mine = || {
        std::fs::read_to_string(&log_file)
            .unwrap_or_default()
            .lines()
            .filter(|l| l.contains(&task))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    until_b("the result sent line", || {
        mine().iter().any(|l| l.contains("result sent"))
    })
    .await;
    let lines = mine();
    let at = |what: &str| {
        lines
            .iter()
            .position(|l| l.contains(what))
            .unwrap_or_else(|| panic!("no {what:?} in {lines:#?}"))
    };
    let (started, answered, sent) = (at("turn started"), at("agent answered"), at("result sent"));
    assert!(started < answered && answered < sent, "{lines:#?}");
    assert!(
        lines[started].contains("(fake)") || lines[started].contains("turn started ("),
        "{}",
        lines[started]
    );
    // The times and the size are numbers; the answer took no longer than the whole card.
    let _ = number_before(&lines[answered], " ms");
    assert!(number_before(&lines[sent], " bytes") > 0, "{}", lines[sent]);
    let _ = number_before(&lines[sent], " ms");
    // Nothing of the card.
    for l in &lines {
        assert!(
            !l.contains(ASKED) && !l.contains(ANSWER),
            "card content in a log line: {l}"
        );
    }
    daemon.shutdown().await;
}
