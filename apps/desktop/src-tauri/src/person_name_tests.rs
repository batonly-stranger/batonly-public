//! The Rust kind table stays `personName.ts`'s (the Steerer's condition for
//! the one copy), and the check's names are Dee's.

use super::{A_FRIEND, KIND_PHRASES, YOUR_FRIEND, check_inside, start};

/// Every `kind: { start: "…", inside: "…" }` of `KIND_PHRASES`, and its
/// `A_FRIEND` and `YOUR_FRIEND`, read from the TypeScript source.
fn typescript_table() -> (Vec<(String, String, String)>, String, String) {
    let src = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../src/lib/personName.ts"
    ))
    .unwrap();
    let start = src.find("export const KIND_PHRASES").unwrap();
    let end = start + src[start..].find("});").unwrap();
    let mut rows = Vec::new();
    for line in src[start..end].lines() {
        let line = line.trim();
        let Some((kind, rest)) = line.split_once(": { start: ") else {
            continue;
        };
        let start = rest.trim_start_matches('"');
        let start = &start[..start.find('"').unwrap()];
        let inside = rest.split("inside: \"").nth(1).unwrap();
        let inside = &inside[..inside.find('"').unwrap()];
        rows.push((kind.to_owned(), start.to_owned(), inside.to_owned()));
    }
    let constant = |name: &str| {
        src.lines()
            .find_map(|l| l.strip_prefix(&format!("export const {name} = \"")))
            .unwrap()
            .trim_end_matches("\";")
            .to_owned()
    };
    (rows, constant("A_FRIEND"), constant("YOUR_FRIEND"))
}

#[test]
fn the_kind_table_is_person_name_ts() {
    let (rows, a_friend, your_friend) = typescript_table();
    let ours: Vec<(String, String, String)> = KIND_PHRASES
        .iter()
        .map(|(k, s, i)| ((*k).to_owned(), (*s).to_owned(), (*i).to_owned()))
        .collect();
    assert_eq!(rows.len(), 9, "the TypeScript table was not read");
    assert_eq!(ours, rows, "KIND_PHRASES drifted from personName.ts");
    assert_eq!(A_FRIEND, a_friend);
    assert_eq!(YOUR_FRIEND, your_friend);
}

#[test]
fn the_check_names_the_person_as_dee_wrote() {
    assert_eq!(check_inside(Some("Maya"), Some("iphone")), "Maya");
    assert_eq!(check_inside(Some("  Maya "), None), "Maya");
    assert_eq!(check_inside(Some("   "), Some("iphone")), "this iPhone");
    assert_eq!(check_inside(None, Some("windows")), "this Windows computer");
    assert_eq!(check_inside(None, Some("toaster")), "your friend");
    assert_eq!(check_inside(None, None), "your friend");
}

#[test]
fn a_sentence_starts_with_the_person_as_dee_wrote() {
    assert_eq!(start(Some("Maya"), Some("iphone")), "Maya");
    assert_eq!(start(Some(" Maya "), None), "Maya");
    assert_eq!(start(Some("  "), Some("iphone")), "An iPhone");
    assert_eq!(start(None, Some("mac")), "A Mac");
    assert_eq!(start(None, Some("other")), "A web browser");
    assert_eq!(start(None, Some("toaster")), "A friend");
    assert_eq!(start(None, None), "A friend");
}
