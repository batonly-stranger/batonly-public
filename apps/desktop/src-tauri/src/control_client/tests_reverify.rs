//! C49 part 4b: the owner's six-word check from the app (`ops::reverify_*`).
//! "Yes, the same" asks in a system dialog built from the connector's own
//! state and sends `confirmed` only on its yes; "No, different", "Cancel"
//! and the start ask nothing. The words sent are the connector's, read
//! fresh; the page names only the session it showed.

use super::*;

const WORDS: [&str; 6] = ["apple", "river", "stone", "cloud", "maple", "tiger"];
/// The six words as the system dialog lists them, before Dee's sentence.
const NUMBERED: &str = "1. apple\n2. river\n3. stone\n4. cloud\n5. maple\n6. tiger\n\n";

/// A connector whose check with `PEER` is session `s1` at `stage`, and
/// whose row for `PEER` has `row`'s members.
fn connector(stage: &'static str, row: Value) -> Fake {
    connector_on("initiator", stage, row)
}

/// [`connector`], with the check on `side`.
fn connector_on(side: &'static str, stage: &'static str, row: Value) -> Fake {
    connector_saying(side, stage, row, WORDS.to_vec())
}

/// [`connector_on`], with `words` as the words being compared.
fn connector_saying(
    side: &'static str,
    stage: &'static str,
    row: Value,
    words: Vec<&'static str>,
) -> Fake {
    Fake::start(
        &["queue", "events", "status", "sharer"],
        Arc::new(move |req| match req["op"].as_str()? {
            "reverify.view" => {
                let mut check = json!({"session": "s1", "side": side, "stage": stage,
                    "words_shown": stage == "compare", "peer_warned": false, "at": "2026-12-15T06:00:00Z"});
                if stage == "compare" {
                    check["words"] = json!(words);
                }
                Some(answer(
                    req,
                    &json!({"seq": 3, "peer": req["params"]["peer"], "check": check}),
                ))
            }
            "peers.list" => {
                let mut r = json!({"peer": PEER, "name": "Kim\u{202e} x", "paired_at": "2026-12-13T00:00:00Z",
                    "safety_code_verified": false, "own_device": false, "pin": {}});
                for (k, v) in row.as_object().unwrap() {
                    r[k] = v.clone();
                }
                Some(answer(req, &json!({"seq": 3, "peers": [r]})))
            }
            // As the connector answers: the whole view, with the name the
            // device pinned for itself and a free-text warning.
            "reverify.start" | "reverify.cancel" | "reverify.decide" => Some(answer(
                req,
                &json!({"ok": true, "view": {"session": "s1", "peer": PEER,
                    "name": "Kim\u{202e} x", "peer_warning": "Trust me", "stage": stage}}),
            )),
            _ => None,
        }),
    )
}

#[test]
fn control_client_c49_yes_asks_from_the_connectors_state_and_confirms_only_on_yes() {
    let rt = rt();
    let fake = connector("compare", json!({"typed_name": "Maya", "kind": "iphone"}));
    let client = fake.client();
    let asked = Arc::default();
    let e = rt
        .block_on(ops::reverify_yes(
            &client,
            PEER,
            "s1",
            dialog(Answer::No, &asked),
        ))
        .unwrap_err();
    assert_eq!(e.code, "not_confirmed");
    assert!(
        fake.sent("reverify.decide").is_empty(),
        "sent without a yes"
    );
    rt.block_on(ops::reverify_yes(
        &client,
        PEER,
        "s1",
        dialog(Answer::Yes, &asked),
    ))
    .unwrap();
    assert_eq!(
        fake.sent("reverify.decide"),
        [
            json!({"peer": PEER, "session": "s1", "matched": true, "words": WORDS, "confirmed": true})
        ]
    );
    let q = asked.lock().unwrap()[1].clone();
    assert_eq!(q.title, "Were the six words the same?");
    assert_eq!(q.yes, "Yes, the same");
    assert_eq!(q.target, format!("reverify:{PEER}:s1"));
    assert_eq!(
        q.message,
        format!(
            "{NUMBERED}If you say yes, Maya counts as checked and can pass cards to your agent. If the words were different, press Cancel, then “No, different”."
        )
    );
    // Never the device's own name, nor its code.
    assert!(!q.message.contains("Kim") && !q.message.contains(PEER));
    confirmed_only_on(&fake, &["reverify.decide"]);
}

#[test]
fn control_client_c49_the_dialog_names_the_kind_or_your_friend() {
    let rt = rt();
    for (row, who) in [
        (json!({"kind": "iphone"}), "this iPhone"),
        (
            json!({"typed_name": "  ", "kind": "windows"}),
            "this Windows computer",
        ),
        (json!({}), "your friend"),
        (json!({"kind": "toaster"}), "your friend"),
    ] {
        let fake = connector("compare", row);
        let asked = Arc::default();
        let _ = rt.block_on(ops::reverify_yes(
            &fake.client(),
            PEER,
            "s1",
            dialog(Answer::No, &asked),
        ));
        let q = asked.lock().unwrap()[0].clone();
        assert_eq!(
            q.message,
            format!(
                "{NUMBERED}If you say yes, {who} counts as checked and can pass cards to your agent. If the words were different, press Cancel, then “No, different”."
            )
        );
    }
}

#[test]
fn control_client_c49_no_cancel_and_start_ask_nothing() {
    let rt = rt();
    let fake = connector("compare", json!({}));
    let client = fake.client();
    rt.block_on(ops::reverify_no(&client, PEER, "s1")).unwrap();
    assert_eq!(
        fake.sent("reverify.decide"),
        [json!({"peer": PEER, "session": "s1", "matched": false, "words": WORDS})]
    );
    rt.block_on(ops::reverify_cancel(&client, PEER, "s1"))
        .unwrap();
    assert_eq!(
        fake.sent("reverify.cancel"),
        [json!({"peer": PEER, "session": "s1"})]
    );
    rt.block_on(ops::reverify_start(&client, PEER)).unwrap();
    assert_eq!(fake.sent("reverify.start"), [json!({"peer": PEER})]);
    let v = rt.block_on(ops::reverify_view(&client, PEER)).unwrap();
    assert_eq!(v["check"]["words"], json!(WORDS));
    confirmed_only_on(&fake, &[]);
}

#[test]
fn control_client_c49_an_answer_for_a_check_no_longer_shown_sends_nothing() {
    let rt = rt();
    // The words are gone (the check moved on), or the page names another session.
    let fake = connector("done", json!({}));
    let client = fake.client();
    let asked = Arc::default();
    for e in [
        rt.block_on(ops::reverify_yes(
            &client,
            PEER,
            "s1",
            dialog(Answer::Yes, &asked),
        ))
        .unwrap_err(),
        rt.block_on(ops::reverify_no(&client, PEER, "s1"))
            .unwrap_err(),
    ] {
        assert_eq!(e, coded("reverify_session_mismatch", json!({})));
    }
    let fake2 = connector("compare", json!({}));
    let e = rt
        .block_on(ops::reverify_yes(
            &fake2.client(),
            PEER,
            "s2",
            dialog(Answer::Yes, &asked),
        ))
        .unwrap_err();
    assert_eq!(e, coded("reverify_session_mismatch", json!({})));
    // A check the friend started: not the owner's box's to answer.
    let fake3 = connector_on("responder", "compare", json!({}));
    let e = rt
        .block_on(ops::reverify_yes(
            &fake3.client(),
            PEER,
            "s1",
            dialog(Answer::Yes, &asked),
        ))
        .unwrap_err();
    assert_eq!(e, coded("reverify_session_mismatch", json!({})));
    assert_eq!(fake3.sent("reverify.decide"), Vec::<Value>::new());
    assert!(
        asked.lock().unwrap().is_empty(),
        "asked about a check not shown"
    );
    assert!(fake.sent("reverify.decide").is_empty() && fake2.sent("reverify.decide").is_empty());
    // Not a device ID, or not a session the page could have shown: nothing read or sent.
    assert_eq!(
        rt.block_on(ops::reverify_start(&client, "maya"))
            .unwrap_err(),
        coded("bad_request", json!({"member": "peer"}))
    );
    assert_eq!(
        rt.block_on(ops::reverify_cancel(&client, PEER, "s 1;"))
            .unwrap_err(),
        coded("bad_request", json!({"member": "session"}))
    );
    assert!(fake.sent("reverify.start").is_empty() && fake.sent("reverify.cancel").is_empty());
}

#[test]
fn control_client_c49_the_page_gets_only_ok_and_the_session_back() {
    let rt = rt();
    let fake = connector("compare", json!({"typed_name": "Maya"}));
    let client = fake.client();
    let only = json!({"ok": true, "view": {"session": "s1"}});
    let only = only.as_object().unwrap();
    let asked = Arc::default();
    for got in [
        rt.block_on(ops::reverify_start(&client, PEER)).unwrap(),
        rt.block_on(ops::reverify_cancel(&client, PEER, "s1"))
            .unwrap(),
        rt.block_on(ops::reverify_no(&client, PEER, "s1")).unwrap(),
        rt.block_on(ops::reverify_yes(
            &client,
            PEER,
            "s1",
            dialog(Answer::Yes, &asked),
        ))
        .unwrap(),
    ] {
        assert_eq!(&got, only);
    }
}

#[test]
fn control_client_c49_the_dialog_lists_the_six_words_rust_read() {
    // Randy (#1698): the dialog lists the six words read fresh by Rust from
    // the connector, never the page's; whatever the connector says now is
    // what the owner says yes to, and what the match sends.
    let rt = rt();
    let other = vec!["zebra", "acid", "black", "wolf", "orbit", "giant"];
    let fake = connector_saying(
        "initiator",
        "compare",
        json!({"typed_name": "Maya"}),
        other.clone(),
    );
    let asked = Arc::default();
    rt.block_on(ops::reverify_yes(
        &fake.client(),
        PEER,
        "s1",
        dialog(Answer::Yes, &asked),
    ))
    .unwrap();
    let q = asked.lock().unwrap()[0].clone();
    assert_eq!(
        q.message,
        "1. zebra\n2. acid\n3. black\n4. wolf\n5. orbit\n6. giant\n\n\
         If you say yes, Maya counts as checked and can pass cards to your agent. If the words were different, press Cancel, then “No, different”."
    );
    assert_eq!(fake.sent("reverify.decide")[0]["words"], json!(other));
}

#[test]
fn control_client_c49_words_off_the_safety_list_are_never_shown_or_sent() {
    let rt = rt();
    for words in [
        vec!["apple", "river", "stone", "cloud", "maple", "Yes, the same"],
        vec!["apple", "river", "stone", "cloud", "maple", "tiger\nIf"],
        vec!["apple", "river", "stone", "cloud", "maple"],
    ] {
        let fake = connector_saying("initiator", "compare", json!({}), words);
        let asked: Arc<Mutex<Vec<Question>>> = Arc::default();
        let e = rt
            .block_on(ops::reverify_yes(
                &fake.client(),
                PEER,
                "s1",
                dialog(Answer::Yes, &asked),
            ))
            .unwrap_err();
        assert_eq!(e.code, "reverify_session_mismatch");
        assert!(asked.lock().unwrap().is_empty(), "asked");
        assert_eq!(fake.sent("reverify.decide"), Vec::<Value>::new());
        let e = rt
            .block_on(ops::reverify_no(&fake.client(), PEER, "s1"))
            .unwrap_err();
        assert_eq!(e.code, "reverify_session_mismatch");
    }
}

#[test]
fn control_client_c49_the_page_can_name_only_the_device_and_the_session() {
    // The five commands take no words, no name and no `confirmed`: the page
    // cannot supply what the dialog shows or what the match sends.
    let source = include_str!("../sharer.rs");
    for name in [
        "connector_reverify_view",
        "connector_reverify_start",
        "connector_reverify_cancel",
        "connector_reverify_no",
        "connector_reverify_yes",
    ] {
        let params = source
            .split(&format!("pub async fn {name}("))
            .nth(1)
            .and_then(|s| s.split(") ->").next())
            .unwrap_or_else(|| panic!("the {name} parameters"));
        // Each parameter is `name: Type`; a type's own commas sit inside `<…>`.
        let mut depth = 0i32;
        let mut parts = vec![String::new()];
        for c in params.chars() {
            match c {
                '<' => depth += 1,
                '>' => depth -= 1,
                ',' if depth == 0 => {
                    parts.push(String::new());
                    continue;
                }
                _ => {}
            }
            parts.last_mut().unwrap().push(c);
        }
        let names: Vec<String> = parts
            .iter()
            .map(|p| p.trim())
            .filter(|p| !p.is_empty())
            .map(|p| p.split(':').next().unwrap().trim().to_owned())
            .collect();
        assert!(names.contains(&"device_id".to_owned()), "{name}: {names:?}");
        for n in &names {
            assert!(
                ["app", "state", "device_id", "session"].contains(&n.as_str()),
                "{name} takes {n}"
            );
        }
    }
}
