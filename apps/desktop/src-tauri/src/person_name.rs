//! The one Rust copy of C46's kind names (C49 part 4b): `KIND_PHRASES` of
//! `src/lib/personName.ts`, in both forms, for the words built in Rust from
//! the connector's own state (`typed_name` and `kind`), never from the
//! page: the system dialog after "Yes, the same" (the inside form) and the
//! system notice for a waiting card (the start form, #1450). The Steerer
//! allowed it as the one exception to "one naming function";
//! `person_name_tests` reads `personName.ts` and fails if the two drift.

/// The kinds a friend's side may say it is (invite.md § The kind of
/// device), each with its start form ("An iPhone") and its
/// inside-a-sentence form ("the iPhone") as `personName.ts` has them.
pub(crate) const KIND_PHRASES: &[(&str, &str, &str)] = &[
    ("iphone", "An iPhone", "the iPhone"),
    ("ipad", "An iPad", "the iPad"),
    ("android_phone", "An Android phone", "the Android phone"),
    ("android_tablet", "An Android tablet", "the Android tablet"),
    ("mac", "A Mac", "the Mac"),
    ("windows", "A Windows computer", "the Windows computer"),
    ("linux", "A Linux computer", "the Linux computer"),
    ("chromebook", "A Chromebook", "the Chromebook"),
    ("other", "A web browser", "the web browser"),
];

/// No typed name and no kind, at the start of a sentence (`A_FRIEND`).
pub(crate) const A_FRIEND: &str = "A friend";

/// No typed name and no kind, inside a sentence (`YOUR_FRIEND`).
pub(crate) const YOUR_FRIEND: &str = "your friend";

/// The person as the six-word check names them inside a sentence (Dee,
/// 15 Dec): the name the owner typed ("Maya"), else "this" and the kind
/// ("this iPhone"), else "your friend". A typed name of only spaces counts
/// as none; a kind off the list counts as unknown.
#[must_use]
pub(crate) fn check_inside(typed_name: Option<&str>, kind: Option<&str>) -> String {
    if let Some(typed) = typed_name.map(str::trim).filter(|t| !t.is_empty()) {
        return typed.to_owned();
    }
    kind.and_then(phrases).map_or_else(
        || YOUR_FRIEND.to_owned(),
        |(_, _, inside)| format!("this {}", inside.trim_start_matches("the ")),
    )
}

/// The person at the start of a sentence (C46's `start`, Dee, 15 Dec): the
/// name the owner typed ("Maya"), else the kind ("An iPhone"), else "A
/// friend". The typed name comes back as it is; the caller makes it plain.
#[must_use]
pub(crate) fn start(typed_name: Option<&str>, kind: Option<&str>) -> String {
    if let Some(typed) = typed_name.map(str::trim).filter(|t| !t.is_empty()) {
        return typed.to_owned();
    }
    kind.and_then(phrases)
        .map_or_else(|| A_FRIEND.to_owned(), |(_, start, _)| (*start).to_owned())
}

/// The row of `kind`, if it is on the list.
fn phrases(kind: &str) -> Option<&'static (&'static str, &'static str, &'static str)> {
    KIND_PHRASES.iter().find(|(w, _, _)| *w == kind)
}

#[cfg(test)]
#[path = "person_name_tests.rs"]
mod person_name_tests;
