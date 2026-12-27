//! C80 (#1743) group 2, part 2: no reason sentence uses a letter (B or A) for the paired computer or a person, and
//! none shows a name the other device sent: "The other computer …" (Dee, 17 Dec).

use batonly_client::model::reason;
use serde_json::{Map, Value, json};

fn params(pairs: &[(&str, &str)]) -> Map<String, Value> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), json!(v)))
        .collect()
}

/// Every sentence A can show for a reason, with each of the `params` that change it.
fn all_sentences() -> Vec<(String, &'static str)> {
    let mut codes: Vec<&str> = reason::B_COMMAND_CODES.to_vec();
    codes.extend(reason::A_ONLY);
    codes.extend([
        "peer_unpaired",
        "peer_key_rotated",
        "undelivered",
        "send_abandoned",
        "mode3_needs_own_device",
        "plain_chat_not_allowed",
        "plain_chat_denied",
    ]);
    let variants: [Map<String, Value>; 9] = [
        Map::new(),
        params(&[("by", "self")]),
        params(&[("by", "peer")]),
        params(&[("cause", "waited")]),
        params(&[("cause", "refused")]),
        params(&[("cause", "rotated")]),
        params(&[("missing", "this_device")]),
        params(&[("missing", "other_device")]),
        params(&[("missing", "both")]),
    ];
    let mut out = Vec::new();
    for code in codes {
        for v in &variants {
            if let Some(text) = reason::explain_for(code, v) {
                out.push((code.to_owned(), text));
            }
        }
    }
    out
}

#[test]
fn no_reason_sentence_has_a_letter_for_a_computer_or_a_person() {
    let all = all_sentences();
    assert!(all.len() > 40, "the sentences were found: {}", all.len());
    for (code, text) in all {
        let bad = text
            .split(|c: char| !c.is_alphanumeric() && c != '\'')
            .any(|w| matches!(w, "A" | "B" | "A's" | "B's"));
        assert!(!bad, "{code}: {text}");
    }
}

#[test]
fn the_sentences_read_as_sentences() {
    assert_eq!(
        reason::explain("approval_denied"),
        Some("The other computer declined this task.")
    );
    assert_eq!(
        reason::explain("starter_used_up"),
        Some("You've used all of the other computer's free tasks on this agent.")
    );
    assert_eq!(
        reason::explain("runtime_unavailable"),
        Some("The other computer's agent isn't running. Try again once it is running.")
    );
    assert_eq!(
        reason::explain("undelivered"),
        Some(
            "The other computer was offline until the request expired. It never saw it. Send it again once that computer is on."
        )
    );
    assert_eq!(
        reason::explain_for("peer_unpaired", &params(&[("by", "peer")])),
        Some(
            "The other computer unpaired this computer, so this task can no longer be followed. Results that arrived before are kept."
        )
    );
    assert_eq!(
        reason::explain_for("peer_unpaired", &params(&[("by", "self")])),
        Some(
            "You unpaired the other computer, so this task can no longer be followed. Results that arrived before are kept."
        )
    );
    assert_eq!(
        reason::explain_for(
            "mode3_needs_own_device",
            &params(&[("missing", "other_device")])
        ),
        Some(
            "Mode 3 only works between your own devices, and the other computer hasn't marked this one as yours. Run `batonly connector own` there, then send again."
        )
    );
}

#[test]
fn a_grant_notice_says_the_other_computer_not_its_announced_name_or_id() {
    let id = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    for name in [json!("Sam's Mac"), json!(null)] {
        let n: batonly_client::requester::GrantNotice = serde_json::from_value(json!({
            "peer": id, "peer_name": name, "at": "", "at_ms": 0, "changes": []
        }))
        .unwrap();
        let text = n.text();
        assert!(
            text.starts_with("The other computer changed the grant it gives you: "),
            "{text}"
        );
        assert!(!text.contains("Sam") && !text.contains(id), "{text}");
    }
}
