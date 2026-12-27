//! C44 part 3b: [`super::config_agent_with_id`], which keeps the app's first setup
//! from writing over an OpenClaw agent the owner already has.

use super::config_agent_with_id;

#[test]
fn an_entry_or_a_list_item_with_the_id_names_it() {
    let entries = r#"{ agents: { entries: { "shared-agent": {}, main: {} } } }"#;
    assert_eq!(
        config_agent_with_id(entries, "shared-agent"),
        Ok(Some("shared-agent".to_owned()))
    );
    let list = r#"{ "agents": { "list": [ { "id": "main" }, { "id": "shared-agent", "name": "Mine" } ] } }"#;
    assert_eq!(
        config_agent_with_id(list, "shared-agent"),
        Ok(Some("shared-agent".to_owned()))
    );
    // As OpenClaw normalises agent IDs, named as the owner wrote it.
    let upper = r#"{ agents: { entries: { "Shared-Agent": {} } } }"#;
    assert_eq!(
        config_agent_with_id(upper, "shared-agent"),
        Ok(Some("Shared-Agent".to_owned()))
    );
}

#[test]
fn other_agents_or_none_do_not() {
    for text in [
        "{}",
        "{ agents: {} }",
        r#"{ agents: { entries: { main: {} }, list: [ { id: "main" } ] } }"#,
        // A name that only looks like it, or the id somewhere else.
        r#"{ agents: { entries: { "shared-agent-2": {} }, list: [ { name: "shared-agent" } ] } }"#,
        r#"{ channels: { a2a: { exposeAgents: ["shared-agent"] } } }"#,
    ] {
        assert_eq!(
            config_agent_with_id(text, "shared-agent"),
            Ok(None),
            "{text}"
        );
    }
}

#[test]
fn json5_with_comments_is_read_and_an_unreadable_text_is_an_error() {
    let commented =
        "// mine\n{ agents: { entries: { 'shared-agent': { workspace: '~/x', }, }, }, }";
    assert_eq!(
        config_agent_with_id(commented, "shared-agent"),
        Ok(Some("shared-agent".to_owned()))
    );
    assert!(config_agent_with_id("{ agents: ", "shared-agent").is_err());
}
