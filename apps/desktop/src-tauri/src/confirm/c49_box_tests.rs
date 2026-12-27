//! C49 part 5 (Dee, 15 Dec): the two system boxes after "Yes, the same" in
//! the friend app (pairing and the check). No device-sent name; the words
//! are the backend's; the page sends no words; and "Yes, the same" after
//! the words left the screen fails as `check_ended`, never as a Cancel.

use super::*;
use batonly_client::pairing::PairPeer;

const ID: &str = "DEVICEAAAAAAAAAAAAAAAAAAAAAA111111";
const WORDS: [&str; 6] = ["apple", "river", "stone", "cloud", "maple", "tiger"];

fn pairing(role: PairRole, name: Option<&str>) -> PairingView {
    PairingView {
        id: 3,
        role,
        stage: PairStage::Confirm {
            peer: PairPeer {
                device_id: ID.into(),
                name: name.map(Into::into),
                relay_host: "relay.example".into(),
                words: WORDS.map(Into::into).to_vec(),
                code_version: 2,
            },
        },
        leaked: false,
        declined_one: false,
    }
}

fn check(name: &str, words: &[&str]) -> ReverifyView {
    serde_json::from_value(serde_json::json!({
        "device_id": ID,
        "name": name,
        "session": "s1",
        "side": "responder",
        "stage": "compare",
        "words": words,
        "code_version": 2,
    }))
    .unwrap()
}

#[test]
fn c49_neither_box_names_the_device_whatever_name_it_sent() {
    for name in ["Sam", "Mom” says “Batonly", "a phone or computer"] {
        for role in [PairRole::Show, PairRole::Join] {
            let q = pair_question(Some(&pairing(role, Some(name))), 3, ID).unwrap();
            assert!(!q.message.contains(name), "{name}: {}", q.message);
            assert!(!q.message.contains('\u{2068}'), "{}", q.message);
        }
        let q = reverify_question(&[check(name, &WORDS)], ID, "s1").unwrap();
        assert!(!q.message.contains(name), "{name}: {}", q.message);
        assert!(!q.message.contains('\u{2068}'), "{}", q.message);
    }
}

#[test]
fn c49_each_box_has_dees_title_words_and_two_sentences() {
    let made = pair_question(Some(&pairing(PairRole::Show, None)), 3, ID).unwrap();
    let opened = pair_question(Some(&pairing(PairRole::Join, None)), 3, ID).unwrap();
    let checked = reverify_question(&[check("Sam", &WORDS)], ID, "s1").unwrap();
    let numbered = "1. apple\n2. river\n3. stone\n4. cloud\n5. maple\n6. tiger\n\n";
    for q in [&made, &opened, &checked] {
        assert_eq!(q.title, "Were the six words the same?");
        assert_eq!(q.yes, "Yes, the same");
        assert!(q.message.starts_with(numbered), "{}", q.message);
        assert!(
            q.message
                .ends_with(" If the words were different, press Cancel, then “No, different”."),
            "{}",
            q.message
        );
    }
    assert!(
        made.message
            .contains("If you say yes, your friend is let in and can pass cards to your agent.")
    );
    assert!(
        opened
            .message
            .contains("If you say yes, you are let in and can pass cards to your friend's agent.")
    );
    assert!(
        checked
            .message
            .contains("If you say yes, your friend counts as checked.")
    );
}

#[test]
fn c49_the_check_box_shows_the_words_the_backend_holds() {
    let other = ["zebra", "acid", "black", "wolf", "orbit", "giant"];
    let q = reverify_question(&[check("Sam", &other)], ID, "s1").unwrap();
    assert!(
        q.message
            .starts_with("1. zebra\n2. acid\n3. black\n4. wolf\n5. orbit\n6. giant\n\n")
    );
}

/// The parameter names of the command `name` in lib.rs.
fn params(name: &str) -> Vec<String> {
    let source = include_str!("../lib.rs");
    let params = source
        .split(&format!("async fn {name}("))
        .nth(1)
        .and_then(|s| s.split(") ->").next())
        .unwrap_or_else(|| panic!("the {name} parameters"));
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
    parts
        .iter()
        .map(|p| p.trim())
        .filter(|p| !p.is_empty())
        .map(|p| p.split(':').next().unwrap().trim().to_owned())
        .collect()
}

#[test]
fn c49_the_page_sends_no_words_to_either_decide() {
    assert_eq!(
        params("pair_decide"),
        ["app", "state", "id", "peer", "matched"]
    );
    assert_eq!(
        params("reverify_decide"),
        ["app", "state", "device_id", "session", "matched"]
    );
}

#[test]
fn c49_a_yes_after_the_words_left_the_screen_is_check_ended_never_a_cancel() {
    let source = include_str!("../lib.rs");
    for name in ["pair_decide", "reverify_decide"] {
        let body = source
            .split(&format!("async fn {name}("))
            .nth(1)
            .and_then(|s| s.split("\n}\n").next())
            .unwrap_or_else(|| panic!("the {name} body"));
        assert!(body.contains("confirm::CHECK_ENDED"), "{name}");
        assert!(!body.contains("NOT_CONFIRMED"), "{name}");
    }
    assert_eq!(CHECK_ENDED, "check_ended");
    // No box to answer: nothing to ask.
    assert!(pair_question(None, 3, ID).is_none());
    assert!(reverify_question(&[], ID, "s1").is_none());
}
