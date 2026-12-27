//! C80 (#1743) group 3 (Dee's words, 17 Dec 2026): the errors the owner reads and the log notes that had no person or
//! device known say "your", "the person who passed the card", "the sender's side", "Batonly's sharing" and
//! "`batonly task`", never a letter. The texts are in code that needs a whole machine to reach, so this reads the source
//! for them (and the unit tests in `config.rs` and `grant_offer.rs` run the ones a config can reach).

const SOURCES: [(&str, &str); 7] = [
    ("daemon/config.rs", include_str!("../src/daemon/config.rs")),
    ("daemon/mod.rs", include_str!("../src/daemon/mod.rs")),
    (
        "daemon/refusals.rs",
        include_str!("../src/daemon/refusals.rs"),
    ),
    ("daemon/stale.rs", include_str!("../src/daemon/stale.rs")),
    (
        "client requester.rs",
        include_str!("../../batonly-client/src/requester.rs"),
    ),
    (
        "client relay_backend.rs",
        include_str!("../../batonly-client/src/relay_backend.rs"),
    ),
    (
        "cli grant_offer.rs",
        include_str!("../../batonly-cli/src/grant_offer.rs"),
    ),
];

fn all() -> String {
    SOURCES
        .iter()
        .map(|(_, s)| *s)
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn dees_words_are_in_the_code() {
    let src = all();
    for want in [
        "Batonly's sharing already uses {}. To pass cards from this computer too, give `batonly task` a folder of its own with --data-dir.",
        "Batonly's sharing already uses {shown}. To pass cards from this computer too, give `batonly task` a folder of its own with --data-dir.",
        "`batonly task` is already using {}. Sharing and `batonly task` need separate folders: start one of them with --data-dir and another folder.",
        "[starter] needs api_key_file (the file holding your OpenRouter key) or api_key_env (the name of a variable that holds it). Batonly never picks a key for you.",
        "[mode2] with OpenClaw: remove [runtime.model]. For now one side pays for the cards: the people who pass them (through [mode2]) or you (through [runtime.model]), not both. (mode_not_served)",
        "[mode2] with Hermes: remove [runtime.model]. With [mode2], the shared agent uses the [mode2] model, paid with the key of the person who passed the card.",
        "A limit of ${s} per task is too small for any mode {} task (the smallest limit the sender's key can carry is $0.000001). Set a larger --spend, or leave it out.",
        "Mode 1 needs the connector's model proxy (your key stays with it).",
        "provider openrouter needs api_key_file (the file holding your OpenRouter key) or api_key_env (the variable holding it).",
        "the sender's side deletes the key itself once the task has ended",
        "the sender's side reads its open tasks again with GetTask (on start and after 10 minutes offline)",
        "the task's usage stays in this computer's audit log; the sender's side counts the provider's own figure for the task",
    ] {
        assert!(src.contains(want), "missing: {want}");
    }
}

#[test]
fn the_old_words_are_gone() {
    let src = all();
    for old in [
        "A's side needs its own data directory",
        "A's side needs a data directory of its own",
        "the connector and A's side need separate data directories",
        "holding B's OpenRouter key",
        "there is no implicit key\"",
        "until 6b: A pays",
        "on A's key\".into()",
        "the smallest key A can mint",
        "(B's key stays with it)",
        "A's own sweep deletes the key once",
        "(A reads its open tasks again with GetTask)",
        "\"A reads its open tasks again with GetTask (on start",
        "audit log; A counts the provider's own figure",
    ] {
        assert!(!src.contains(old), "still there: {old}");
    }
}
