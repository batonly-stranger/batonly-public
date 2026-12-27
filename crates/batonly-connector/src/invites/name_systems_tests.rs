//! The owner's name on each system (#1775, C88; Dee, 16 Dec): the first
//! word of the account's full name, never the login name, never the
//! surname. Each system's full name is run through the code that reads it
//! (`gecos_of` for Linux; the `id -F` / `id -un` and Windows pairs through
//! `full_name_given`), then the name a link carries is checked.
//!
//! The real calls (`id -F`, `getent`, `NetUserGetInfo`) are not run here
//! except on the system the tests run on; the Windows calls are compiled
//! for Windows only, so on other systems their answers are given as
//! values.

use std::sync::Arc;

use batonly_core::crypto::{DeviceIdentity, MemoryKeyStore};
use batonly_core::pairing::invite::InviteLink;
use batonly_core::types::Timestamp;

use super::name::{first_name, full_name_given, gecos_of, given_first};
use super::{InviteStore, NameFrom};

/// What a link shows friends for a system's full name and login name.
fn friends_see(full: &str, login: &str) -> Option<String> {
    first_name(&full_name_given(full, Some(login))?)
}

/// Linux: the passwd line's name field and login.
fn linux(line: &str) -> Option<String> {
    let (full, login) = gecos_of(line, 1000)?;
    friends_see(&full, login.as_deref()?)
}

#[test]
fn macos_full_name_of_two_words_one_word_none_and_the_login() {
    // `id -F` answers a line with a newline.
    assert_eq!(friends_see("Sam Huang\n", "sam").as_deref(), Some("Sam"));
    assert_eq!(friends_see("Maya\n", "mlin").as_deref(), Some("Maya"));
    assert_eq!(friends_see("\n", "sam"), None);
    assert_eq!(friends_see("sam\n", "sam"), None);
}

#[test]
fn linux_name_field_of_two_words_one_word_none_and_the_login() {
    assert_eq!(
        linux("sam:x:1000:1000:Sam Huang,,,:/home/sam:/bin/bash").as_deref(),
        Some("Sam")
    );
    assert_eq!(
        linux("mlin:x:1000:1000:Maya:/home/mlin:/bin/bash").as_deref(),
        Some("Maya")
    );
    assert_eq!(linux("sam:x:1000:1000::/home/sam:/bin/bash"), None);
    assert_eq!(
        linux("ec2-user:x:1000:1000:ec2-user:/home/ec2-user:/bin/bash"),
        None
    );
}

#[test]
fn windows_display_name_of_two_words_one_word_none_and_the_login() {
    assert_eq!(friends_see("Sam Huang", "shuang").as_deref(), Some("Sam"));
    assert_eq!(friends_see("Maya", "mlin").as_deref(), Some("Maya"));
    assert_eq!(friends_see("", "mlin"), None);
    assert_eq!(friends_see("MLin", "mlin"), None);
}

#[test]
fn only_the_first_word_is_ever_the_name() {
    for (full, login) in [
        ("Sam Huang", "shuang"),
        ("Sam Quincy Huang", "shuang"),
        ("Sam Huang,Room 4,,", "shuang"),
    ] {
        let n = friends_see(full, login).unwrap();
        assert_eq!(n, "Sam");
        assert!(!n.contains("Huang") && !n.contains(login));
    }
}

fn store() -> (tempfile::TempDir, InviteStore) {
    let tmp = tempfile::tempdir().unwrap();
    let keys = Arc::new(MemoryKeyStore::default());
    let store = InviteStore::open(tmp.path(), keys).unwrap();
    (tmp, store)
}

#[test]
fn a_name_the_owner_typed_always_wins_over_the_computers() {
    let (_t, s) = store();
    let computer = || first_name("Sam Huang");
    assert_eq!(
        s.owner_name_with(computer).unwrap(),
        (Some("Sam".to_owned()), NameFrom::Computer)
    );
    s.set_owner_name(Some("Sammy")).unwrap();
    assert_eq!(
        s.owner_name_with(computer).unwrap(),
        (Some("Sammy".to_owned()), NameFrom::Chosen)
    );
    // Even when the computer has no name at all.
    assert_eq!(
        s.owner_name_with(|| None).unwrap(),
        (Some("Sammy".to_owned()), NameFrom::Chosen)
    );
    // Back to the computer's.
    s.set_owner_name(None).unwrap();
    assert_eq!(s.owner_name_with(|| None).unwrap(), (None, NameFrom::None));
}

#[test]
fn the_link_carries_the_first_word_only() {
    let (_t, s) = store();
    let (name, _) = s
        .owner_name_with(|| friends_see("Sam Huang", "shuang"))
        .unwrap();
    let id = DeviceIdentity::generate(Timestamp::from_unix_millis(0)).unwrap();
    let link = InviteLink::create(
        "wss://relay.batonly.ai/v1/ws",
        id.device.device_id(),
        id.enc_keys.current_statement().public_key().unwrap(),
        name,
        Vec::new(),
        Timestamp::from_unix_millis(0),
    )
    .unwrap();
    let back = InviteLink::parse_link(&link.to_link()).unwrap();
    assert_eq!(back.name.as_deref(), Some("Sam"));
}

#[test]
fn windows_surname_comma_given_gives_the_given_name() {
    let win = |full: &str, login: &str| friends_see(&given_first(full), login);
    assert_eq!(win("Huang, Sam", "shuang").as_deref(), Some("Sam"));
    assert_eq!(win("Huang,Sam", "shuang").as_deref(), Some("Sam"));
    assert_eq!(win("Sam Huang", "shuang").as_deref(), Some("Sam"));
    assert_eq!(win("Huang,", "shuang").as_deref(), Some("Huang"));
}
