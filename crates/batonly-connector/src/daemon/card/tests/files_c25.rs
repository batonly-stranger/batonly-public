//! C25 (#1426, N22): the file limits an agent offered as cards advertises.

use super::*;

/// With file turns on (`[files] mode1_file_turns`, which the app never
/// sets), an agent offered as cards still advertises one file of at most
/// `card_file_bytes` and no file turns; the same agent not offered as
/// cards keeps the runtime's limits.
#[test]
fn a_card_agent_offers_no_file_turns_whatever_the_setting() {
    let key = SigningKey::from_bytes(&[7; 32]);
    let caps = crate::runtime::fake::openclaw_like();
    let (a, g) = (agent(), grant());
    let files = crate::runtime::files::limits(true, 60 * 1024, 63 * 1024);
    assert!(files.turn_bytes.is_some());
    let settings: BTreeMap<String, crate::cards::CardSetting> = [(
        "summarise".to_owned(),
        crate::cards::CardSetting {
            sentence: None,
            files: true,
            ..Default::default()
        },
    )]
    .into();
    let params = |cards| {
        build(
            &CardInput {
                agent: &a,
                grant: &g,
                card_revision: 1,
                issued_at: Timestamp::now(),
                offered_modes: &[Mode::BHosts],
                runtime_kind: "openclaw",
                capabilities: &caps,
                files: Some(&files),
                skill_runs_in: None,
                own_device: false,
                copy: None,
                mode3: None,
                starter_used: None,
                cards,
                lookups: false,
            },
            &key,
        )
        .unwrap()["capabilities"]["extensions"][0]["params"]["limits"]
            .clone()
    };
    let l = params(Some(&settings));
    let cap = json!(crate::cards::CARD_FILE_BYTES);
    assert_eq!(l["max_file_bytes"], cap, "{l}");
    assert_eq!(l["max_total_file_bytes"], cap, "{l}");
    assert!(l.get("file_turn_bytes").is_none(), "{l}");
    assert_eq!(
        l["file_media_types"],
        json!(crate::runtime::files::media_types())
    );

    let l = params(None);
    assert_eq!(l["file_turn_bytes"], json!(60 * 1024), "{l}");
    assert_eq!(
        l["max_file_bytes"],
        json!(crate::runtime::files::MAX_FILE_TEXT_BYTES)
    );
}

/// The connector's own limits for a card's file are the Agent Card's.
#[test]
fn the_card_file_limits_are_the_advertised_ones() {
    let l =
        crate::cards::card_file_limits(crate::runtime::files::limits(true, 60 * 1024, 63 * 1024));
    assert_eq!(l.max_file_bytes, crate::cards::CARD_FILE_BYTES);
    assert_eq!(l.max_total_bytes, Some(crate::cards::CARD_FILE_BYTES));
    assert_eq!(l.turn_bytes, None);
    // A runtime that takes less keeps its own, smaller, limit.
    let l = crate::cards::card_file_limits(crate::runtime::files::limits(false, 0, 4096));
    assert_eq!((l.max_file_bytes, l.max_total_bytes), (4096, Some(4096)));
}
