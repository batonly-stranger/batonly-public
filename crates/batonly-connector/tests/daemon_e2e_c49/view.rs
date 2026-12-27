//! C49 (#1450), part 4a: the app reads where the owner's six-word check
//! stands (`reverify.view {peer}`, group `sharer`), hears when it changes
//! (`reverify.changed {peer}`), and answers it. Only the owner's *yes*
//! needs a yes of its own (`confirmed: true`, the system dialog): "No,
//! different" can only keep or start a pause, so it asks nothing (Steerer's
//! ruling on part 4).

use super::super::*;
use batonly_client::model::ReverifyStage;
use batonly_connector::daemon::reverify::Stage;

/// B's daemon with its control socket, paired with A.
async fn start_b_with_socket(b_dir: &Path, fake: &FakeAdapter) -> Daemon {
    let mut o = DaemonOptions::new(b_dir.to_path_buf(), agents(), Arc::new(fake.clone()));
    o.tick = Duration::from_millis(100);
    o.orchestrator.ready_poll = Duration::from_millis(10);
    o.control_socket = true;
    let d = Daemon::start(o).unwrap();
    assert!(d.wait_ready(T).await, "daemon reconciled");
    assert!(d.wait_connected(T).await, "daemon connected");
    d
}

/// `body` from the file queue as given: no `confirmed` added (the harness's
/// `submit_command` adds it, as the CLI does), as the app sends an answer.
async fn raw_answer(b_dir: &Path, body: &Value) -> Value {
    match batonly_connector::daemon::submit_command(b_dir, body, T)
        .await
        .unwrap()
    {
        CommandOutcome::Done(v) => v,
        CommandOutcome::Queued(_) => panic!("the connector did not run {body}"),
    }
}

/// An RFC 3339 time of an answer, in milliseconds.
fn millis(v: &Value) -> i64 {
    v.as_str()
        .unwrap()
        .parse::<batonly_core::types::Timestamp>()
        .unwrap()
        .unix_millis()
}

/// `reverify.view`'s `check` for `peer`.
async fn check(s: &mut Socket, peer: &DeviceId) -> Value {
    let v = s.ok("reverify.view", json!({"peer": peer})).await;
    assert_eq!(v["peer"], json!(peer), "{v}");
    v["check"].clone()
}

/// `reverify.view` until its `check` is at `stage`.
async fn check_until(s: &mut Socket, peer: &DeviceId, stage: &str) -> Value {
    let deadline = tokio::time::Instant::now() + T;
    loop {
        let c = check(s, peer).await;
        if c["stage"] == stage {
            return c;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "waiting for {stage}, at {c}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// B's owner starts a check from the queue, and A's user accepts it: the
/// session, once the six words show on B's side.
async fn started_and_shown(
    s: &mut Socket,
    a: &mut A,
    b_dir: &Path,
    b: &DeviceId,
    a_id: &DeviceId,
) -> (String, Vec<String>) {
    let started = queued_answer(b_dir, json!({"op": "reverify.start", "peer": a_id})).await;
    assert_eq!(started["ok"], true, "{started}");
    let session = started["view"]["session"].as_str().unwrap().to_owned();

    let waiting = check(s, a_id).await;
    assert_eq!(waiting["stage"], "waiting_for_peer", "{waiting}");
    assert_eq!(waiting["side"], "initiator", "{waiting}");
    assert_eq!(waiting["session"], session.as_str(), "{waiting}");
    // The engine's deadline: 15 minutes from its start (`at` is taken a
    // moment apart from the engine's own clock reading).
    let ahead = millis(&waiting["expires_at"]) - millis(&waiting["at"]);
    assert!(
        (15 * 60 * 1000 - 5_000..=15 * 60 * 1000 + 5_000).contains(&ahead),
        "{ahead} ms, {waiting}"
    );
    assert_eq!(waiting["words_shown"], false, "{waiting}");
    assert!(waiting.get("words").is_none(), "{waiting}");
    assert!(waiting.get("message").is_none() && waiting.get("name").is_none());

    a.until("A shows the request", |r| {
        matches!(
            r.reverify_view(b).map(|v| v.stage),
            Some(ReverifyStage::Prompt)
        )
    })
    .await;
    a.req.reverify_respond(b, &session, true).unwrap();
    a.until("A shows the words", |r| a_words_in(r, b)).await;
    let shown = check_until(s, a_id, "compare").await;
    let words: Vec<String> = serde_json::from_value(shown["words"].clone()).unwrap();
    assert_eq!(words.len(), 6, "{shown}");
    let Some(ReverifyStage::Compare { words: a_words, .. }) =
        a.req.reverify_view(b).map(|v| v.stage)
    else {
        unreachable!()
    };
    assert_eq!(words, a_words, "both screens show the same six words");
    assert_eq!(shown["words_shown"], true, "{shown}");
    assert!(shown["expires_at"].is_string(), "{shown}");
    (session, words)
}

/// The owner's check, read as it goes: nothing before it starts, the
/// waiting step with its deadline, the six words A shows too, and the end
/// as codes. Each change is told by `reverify.changed {peer}`, which never
/// carries the words. "No, different" is sent with no `confirmed`, and
/// pauses the person.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_owners_check_is_read_as_it_goes_and_a_no_asks_nothing() {
    watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("c49-view-b"), scratch("c49-view-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = FakeAdapter::new(caps(), Arc::new(batonly_connector::clock::SystemClock));
    let daemon = start_b_with_socket(&b_dir, &fake).await;
    let mut a = A::open(&a_dir).await;
    let mut ev = Socket::open(&b_dir).await;
    ev.ok("events.subscribe", json!({})).await;
    let mut s = Socket::open(&b_dir).await;

    assert!(check(&mut s, &a_id).await.is_null());
    let missing = s.call("reverify.view", json!({})).await;
    assert_eq!(missing["ok"], false, "{missing}");
    let not_a_device = s.call("reverify.view", json!({"peer": "maya"})).await;
    assert_eq!(not_a_device["ok"], false, "{not_a_device}");

    let (session, words) = started_and_shown(&mut s, &mut a, &b_dir, &b, &a_id).await;
    let no = raw_answer(
        &b_dir,
        &json!({"op": "reverify.decide", "peer": a_id, "session": session,
                "matched": false, "words": words}),
    )
    .await;
    assert_eq!(no["ok"], true, "{no}");

    let ended = check_until(&mut s, &a_id, "done").await;
    assert_eq!(ended["outcome"], "mismatch", "{ended}");
    assert_eq!(ended["by_peer"], false, "{ended}");
    assert_eq!(ended["flagged"], true, "{ended}");
    assert_eq!(ended["words_shown"], true, "{ended}");
    assert!(ended.get("words").is_none() && ended.get("expires_at").is_none());
    assert!(ended.get("message").is_none() && ended.get("name").is_none());
    assert_eq!(ended["peer_warned"], false, "{ended}");
    assert!(!b_record(&b_dir, &a_id).safety_code_verified);
    let row = s.ok("peers.list", json!({})).await["peers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["peer"] == json!(a_id))
        .cloned()
        .unwrap();
    assert_eq!(row["paused"]["said"], "owner", "{row}");

    let changed = events_of(&mut ev, "reverify.changed").await;
    assert!(changed.len() >= 3, "start, words, end: {changed:?}");
    for e in &changed {
        assert_eq!(e["peer"], json!(a_id), "{e}");
        assert_eq!(shown_word(e, &words, &["peer"]), None, "{e}");
    }
    drop(daemon);
}

/// The first of `words` that `v` shows as a whole word in one of its
/// string values (keys aren't text it shows; neither are the fields named
/// in `skip`, which the caller pins exactly). Not a substring: a word can
/// sit inside a random peer ID or inside the event's own name
/// ("reverify.changed" holds "change") without the event showing it.
fn shown_word(v: &Value, words: &[String], skip: &[&str]) -> Option<String> {
    match v {
        Value::String(text) => text
            .split(|c: char| !c.is_ascii_alphabetic())
            .find_map(|t| words.iter().find(|w| w.eq_ignore_ascii_case(t)).cloned()),
        Value::Array(items) => items.iter().find_map(|i| shown_word(i, words, skip)),
        Value::Object(map) => map
            .iter()
            .filter(|(k, _)| !skip.contains(&k.as_str()))
            .find_map(|(_, i)| shown_word(i, words, skip)),
        _ => None,
    }
}

/// The check behind "a change event never shows the six words", over 200
/// seeds: a random peer ID and six random words from the real list never
/// count as shown, nor does a peer ID or the event's name that holds a
/// word inside it; a word in any other value does, whole and in any case.
#[test]
fn a_word_inside_a_peer_id_is_not_a_shown_word() {
    const B64U: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let list = batonly_core::pairing::wordlist();
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let mut inside = 0;
    for seq in 0..200_u32 {
        let words: Vec<String> = (0..6)
            .map(|_| list[usize::try_from(next() % 2048).unwrap()].to_owned())
            .collect();
        let mut peer: String = (0..43)
            .map(|_| char::from(B64U[usize::try_from(next() % 64).unwrap()]))
            .collect();
        if seq % 2 == 0 {
            // Half the IDs hold one of the words, as the flaky run's did.
            peer.replace_range(5..5 + words[0].len(), &words[0]);
        }
        inside += usize::from(words.iter().any(|w| peer.contains(w.as_str())));
        let event = json!({"at": "2026-12-15T21:54:18.302Z", "peer": peer,
                           "seq": seq, "type": "reverify.changed"});
        assert_eq!(shown_word(&event, &words, &["peer"]), None, "{event}");
        let mut words_with_change = words.clone();
        words_with_change[5] = "change".to_owned();
        assert_eq!(shown_word(&event, &words_with_change, &["peer"]), None);
        let w = &words[usize::try_from(seq).unwrap() % 6];
        for leak in [
            json!({"message": format!("{w}!")}),
            json!({"words": [w.to_uppercase()]}),
            json!({"view": {"note": format!("({w})")}}),
        ] {
            assert_eq!(
                shown_word(&leak, &words, &["peer"]).as_ref(),
                Some(w),
                "{leak}"
            );
        }
    }
    assert!(inside >= 100, "{inside} of 200 peer IDs held a word");
}

/// Only the owner's yes needs a yes of its own: without `confirmed: true`
/// (or with no `matched` at all) it is refused `not_confirmed` and nothing
/// changes; with it, the person is checked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_owners_yes_needs_confirming() {
    watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("c49-yes-b"), scratch("c49-yes-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = FakeAdapter::new(caps(), Arc::new(batonly_connector::clock::SystemClock));
    let daemon = start_b_with_socket(&b_dir, &fake).await;
    let mut a = A::open(&a_dir).await;
    let mut s = Socket::open(&b_dir).await;
    let before = b_record(&b_dir, &a_id);

    let (session, words) = started_and_shown(&mut s, &mut a, &b_dir, &b, &a_id).await;
    for body in [
        json!({"op": "reverify.decide", "peer": a_id, "session": session,
               "matched": true, "words": words}),
        json!({"op": "reverify.decide", "peer": a_id, "session": session, "words": words}),
        json!({"op": "reverify.decide", "peer": a_id, "session": session,
               "matched": "false", "words": words}),
    ] {
        let v = raw_answer(&b_dir, &body).await;
        assert_eq!(v["ok"], false, "{body}: {v}");
        assert_eq!(v["code"], "not_confirmed", "{body}: {v}");
        assert_eq!(check(&mut s, &a_id).await["stage"], "compare");
        assert_eq!(b_record(&b_dir, &a_id), before);
    }

    let yes = raw_answer(
        &b_dir,
        &json!({"op": "reverify.decide", "peer": a_id, "session": session,
                "matched": true, "words": words, "confirmed": true}),
    )
    .await;
    assert_eq!(yes["ok"], true, "{yes}");
    let ended = check_until(&mut s, &a_id, "done").await;
    assert_eq!(ended["outcome"], "match", "{ended}");
    assert_eq!(ended["flagged"], false, "{ended}");
    assert!(b_record(&b_dir, &a_id).safety_code_verified);
    drop(daemon);
}

/// A check the friend starts shows on the owner's side as a prompt to
/// answer (the responder's side); when the friend takes it back before the
/// owner answered, the prompt goes and the check reads as ended by the
/// other side, cancelled, with `reverify.changed`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_check_the_friend_takes_back_ends_as_cancelled() {
    watchdog();
    let relay = Relay::start().await;
    let (b_dir, a_dir) = (scratch("c49-back-b"), scratch("c49-back-a"));
    let (b, a_id) = pair(&relay, &b_dir, &a_dir).await;
    let fake = FakeAdapter::new(caps(), Arc::new(batonly_connector::clock::SystemClock));
    let daemon = start_b_with_socket(&b_dir, &fake).await;
    let h = daemon.handle();
    let mut a = A::open(&a_dir).await;
    let mut ev = Socket::open(&b_dir).await;
    ev.ok("events.subscribe", json!({})).await;
    let mut s = Socket::open(&b_dir).await;

    a.req.reverify_start(&b).unwrap();
    a_until_b_view(&mut a, &h, &a_id, "the request", |v| {
        v.stage == Stage::Prompt
    })
    .await;
    let prompt = check(&mut s, &a_id).await;
    assert_eq!(prompt["stage"], "prompt", "{prompt}");
    assert_eq!(prompt["side"], "responder", "{prompt}");
    assert!(prompt["expires_at"].is_string(), "{prompt}");
    assert!(prompt.get("words").is_none(), "{prompt}");
    let _ = events_of(&mut ev, "reverify.changed").await;

    a.req.reverify_cancel(&b).unwrap();
    a_until_b_view(&mut a, &h, &a_id, "the end", |v| !v.running()).await;
    let ended = check(&mut s, &a_id).await;
    assert_eq!(ended["stage"], "done", "{ended}");
    assert_eq!(ended["outcome"], "cancelled", "{ended}");
    assert_eq!(ended["by_peer"], true, "{ended}");
    assert_eq!(ended["flagged"], false, "{ended}");
    assert_eq!(ended["words_shown"], false, "{ended}");
    let changed = events_of(&mut ev, "reverify.changed").await;
    assert!(
        changed.iter().any(|e| e["peer"] == json!(a_id)),
        "{changed:?}"
    );
    drop(daemon);
}
