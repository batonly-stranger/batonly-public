//! Issue #1811: the live check asks the journaled sessions side by side, each at most once per check, and decides
//! as it did when it asked them one after another.

use std::sync::atomic::Ordering::SeqCst;

use super::*;

/// Five accepted sessions of one peer, newest last submitted; their keys, newest first.
async fn five_sessions(t: &T, a: &OpenClawAdapter) -> Vec<String> {
    let peer = common::requester();
    let mut keys = Vec::new();
    for i in 0..5 {
        let s = submission(&peer, &format!("ctx-{i}"), "hi");
        keys.push(a.session_key(&s).unwrap());
        a.submit(s).await.unwrap();
        // Distinct times: the journal orders by when each was accepted.
        tokio::time::sleep(Duration::from_millis(3)).await;
    }
    keys.reverse();
    let _ = t;
    keys
}

fn script(t: &T, key: &str, answers: Vec<Result<Value, AdapterError>>) {
    t.control
        .effective_script
        .lock()
        .unwrap()
        .insert(key.to_owned(), answers.into());
}

#[tokio::test]
async fn five_unknown_sessions_are_asked_side_by_side_and_each_once() {
    let t = setup(json!({})).await;
    let a = t.adapter().await;
    let keys = five_sessions(&t, &a).await;
    for k in &keys {
        t.control
            .unknown_effective
            .lock()
            .unwrap()
            .insert(k.clone());
    }
    t.control.effective_calls.lock().unwrap().clear();
    *t.control.effective_delay.lock().unwrap() = Duration::from_millis(80);
    t.control.max_asks_in_flight.store(0, SeqCst);
    let started = std::time::Instant::now();
    assert!(matches!(a.readiness().await, Readiness::Ready { .. }));
    let took = started.elapsed();
    let mut asked = t.control.effective_calls.lock().unwrap().clone();
    asked.sort();
    let mut want = keys.clone();
    want.sort();
    assert_eq!(asked, want, "every session asked, each once");
    let most = t.control.max_asks_in_flight.load(SeqCst);
    assert!((2..=3).contains(&most), "side by side, at most 3: {most}");
    // One after another: 5 x 80 ms. Side by side in threes: two rounds.
    assert!(took < Duration::from_millis(330), "{took:?}");
}

/// What the check decided when it asked one after another: the first session, newest first, that decides stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ask {
    Answers,
    Unknown,
    BadShape,
    CallError,
}

fn sequential_verdict(asks: &[Ask]) -> bool {
    for a in asks {
        match a {
            Ask::Answers => return true,
            Ask::Unknown => {}
            Ask::BadShape | Ask::CallError => return false,
        }
    }
    true
}

#[tokio::test]
async fn the_verdict_is_what_one_after_another_gave_for_every_mix_of_three_sessions() {
    use Ask::{Answers, BadShape, CallError, Unknown};
    let all = [Answers, Unknown, BadShape, CallError];
    for first in all {
        for second in all {
            for third in all {
                let asks = [first, second, third];
                let t = setup(json!({})).await;
                let a = t.adapter().await;
                let peer = common::requester();
                let mut keys = Vec::new();
                for i in 0..3 {
                    let s = submission(&peer, &format!("c{i}"), "hi");
                    keys.push(a.session_key(&s).unwrap());
                    a.submit(s).await.unwrap();
                    tokio::time::sleep(Duration::from_millis(3)).await;
                }
                keys.reverse();
                for (key, ask) in keys.iter().zip(asks) {
                    let answer = match ask {
                        Answers => Ok(json!({"toolAccess": {"tools": []}, "groups": []})),
                        Unknown => Err(AdapterError::Unavailable(
                            "tools.effective failed: NOT_FOUND".into(),
                        )),
                        BadShape => Ok(json!({"unexpected": true})),
                        CallError => Err(AdapterError::Protocol("boom".into())),
                    };
                    script(&t, key, vec![answer]);
                }
                // The first live check of this adapter reads them.
                let ready = matches!(a.readiness().await, Readiness::Ready { .. });
                assert_eq!(ready, sequential_verdict(&asks), "{asks:?}");
            }
        }
    }
}

#[tokio::test]
async fn a_rate_limited_ask_is_asked_again_and_the_check_still_decides() {
    let t = setup(json!({})).await;
    let a = t.adapter().await;
    let keys = five_sessions(&t, &a).await;
    // The newest session is rate limited once, then answers; the others are unknown.
    for k in &keys[1..] {
        t.control
            .unknown_effective
            .lock()
            .unwrap()
            .insert(k.clone());
    }
    script(
        &t,
        &keys[0],
        vec![
            Err(AdapterError::RateLimited),
            Ok(json!({"toolAccess": {"tools": []}, "groups": []})),
        ],
    );
    t.control.effective_calls.lock().unwrap().clear();
    assert!(matches!(a.readiness().await, Readiness::Ready { .. }));
    let calls = t.control.effective_calls.lock().unwrap().clone();
    assert_eq!(
        calls.iter().filter(|k| **k == keys[0]).count(),
        2,
        "asked again alone: {calls:?}"
    );
}

fn ok_tools() -> Value {
    json!({"toolAccess": {"tools": []}, "groups": []})
}

/// The second round (sessions 4 and 5) is read too, and decided after the first: an earlier session that
/// answers still wins over a later one that would refuse.
#[tokio::test]
async fn the_second_round_is_read_and_an_earlier_answer_still_wins() {
    let t = setup(json!({})).await;
    let a = t.adapter().await;
    let keys = five_sessions(&t, &a).await;
    for k in &keys[..3] {
        t.control
            .unknown_effective
            .lock()
            .unwrap()
            .insert(k.clone());
    }
    // The 4th answers; the 5th would be a refusal: never decides.
    script(&t, &keys[3], vec![Ok(ok_tools())]);
    script(
        &t,
        &keys[4],
        vec![Err(AdapterError::Protocol("boom".into()))],
    );
    assert!(matches!(a.readiness().await, Readiness::Ready { .. }));
    // And a 4th that fails decides before the 5th's answer.
    let t2 = setup(json!({})).await;
    let a2 = t2.adapter().await;
    let keys2 = five_sessions(&t2, &a2).await;
    for k in &keys2[..3] {
        t2.control
            .unknown_effective
            .lock()
            .unwrap()
            .insert(k.clone());
    }
    script(
        &t2,
        &keys2[3],
        vec![Err(AdapterError::Protocol("boom".into()))],
    );
    script(&t2, &keys2[4], vec![Ok(ok_tools())]);
    assert!(matches!(a2.readiness().await, Readiness::Unavailable(_)));
}

/// `INVALID_REQUEST` is told from an unknown session by `chat_history`: a session OpenClaw knows is refused, one
/// it does not is skipped, as before.
#[tokio::test]
async fn invalid_request_is_settled_by_the_sessions_history() {
    let t = setup(json!({})).await;
    let a = t.adapter().await;
    let keys = five_sessions(&t, &a).await;
    for k in &keys {
        script(
            &t,
            k,
            vec![Err(AdapterError::Unavailable(
                "tools.effective failed: INVALID_REQUEST".into(),
            ))],
        );
    }
    // The sessions exist in OpenClaw (the fake knows them): refused.
    assert!(matches!(a.readiness().await, Readiness::Unavailable(_)));
    // Not known to OpenClaw any more: skipped, and no session left to ask is a pass.
    let t = setup(json!({})).await;
    let a = t.adapter().await;
    let keys = five_sessions(&t, &a).await;
    t.oc.lock().sessions.clear();
    for k in &keys {
        script(
            &t,
            k,
            vec![Err(AdapterError::Unavailable(
                "tools.effective failed: INVALID_REQUEST".into(),
            ))],
        );
    }
    assert!(matches!(a.readiness().await, Readiness::Ready { .. }));
}

/// Mode 2's model check: a session whose `chat_history` is rate limited is asked again, alone, and the check still
/// reads its model (here a switched one): the retry is that call only, and `tools.effective` is asked once per key.
#[tokio::test]
async fn a_rate_limited_history_in_the_model_check_is_asked_again_and_still_decides() {
    let t = mode2_setup().await;
    let a = t.adapter().await;
    let peer = common::requester();
    a.provision_peer(&peer).await.unwrap();
    let mut keys = Vec::new();
    for i in 0..2 {
        let s = submission(&peer, &format!("m{i}"), "hi");
        keys.push(a.session_key(&s).unwrap());
        a.submit(s).await.unwrap();
        tokio::time::sleep(Duration::from_millis(3)).await;
    }
    keys.reverse();
    *t.control.session_model.lock().unwrap() = Some(("fake".into(), "m".into()));
    t.control
        .history_limited_once
        .lock()
        .unwrap()
        .insert(keys[0].clone());
    t.control.effective_calls.lock().unwrap().clear();
    let before = *t.control.history_reads.lock().unwrap();
    let why = unavailable(a.readiness().await);
    assert!(why.contains("fake/m") && why.contains("switched"), "{why}");
    // The limited session's history asked twice, the other once.
    assert_eq!(*t.control.history_reads.lock().unwrap() - before, 3);
}
