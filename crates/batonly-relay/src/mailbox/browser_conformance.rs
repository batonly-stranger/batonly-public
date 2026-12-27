//! The browser cleanup rules (N12, C11) checked against every [`Mailbox`]
//! backend, at each limit: one millisecond before it and at it. And the
//! restart path of the SQLite file.

#![allow(clippy::assert_is_empty, clippy::many_single_char_names)]

use batonly_core::types::{DeviceId, b64u_encode};

use super::{
    BrowserCleanup, Mailbox, MemoryMailbox, NewEnvelope, Quota, SqliteMailbox, StaleBrowserDevice,
    StoreOutcome, TokenKind, TokenOpen,
};
use crate::browser_cleanup::{SILENT_DAYS, UNALLOWED_DAYS, rules};

const NOW: i64 = 1_794_492_150_000;
const DAY: i64 = 86_400_000;
const UNALLOWED: i64 = UNALLOWED_DAYS * DAY;
const SILENT: i64 = SILENT_DAYS * DAY;
const BIG: Quota = Quota {
    items: 100,
    bytes: 1 << 20,
    sender_items: 100,
    sender_bytes: 1 << 20,
    dedup_per_sender: 1000,
};

fn dev(n: u8) -> DeviceId {
    b64u_encode([n; 32]).parse().unwrap()
}

fn env<'a>(from: &'a DeviceId, to: &'a DeviceId, id: &'a str, now: i64) -> NewEnvelope<'a> {
    NewEnvelope {
        to,
        from,
        id,
        raw: r#"{"h":{},"ct":"x","sig":"y"}"#,
        expires_at: now + 60_000,
        dedup_until: now + 120_000,
    }
}

fn backends() -> Vec<(&'static str, Box<dyn Mailbox>)> {
    vec![
        ("memory", Box::new(MemoryMailbox::new())),
        ("sqlite", Box::new(SqliteMailbox::open_in_memory().unwrap())),
    ]
}

/// The devices the rules find at `now`.
fn stale(mb: &dyn Mailbox, now: i64) -> Vec<StaleBrowserDevice> {
    mb.stale_browser_devices(&rules(now), None, 100, now)
        .unwrap()
}

fn stale_ids(mb: &dyn Mailbox, now: i64) -> Vec<DeviceId> {
    stale(mb, now).into_iter().map(|s| s.device).collect()
}

/// One cleanup pass at `now`: remove every device found. Returns them.
fn sweep(mb: &dyn Mailbox, now: i64) -> Vec<DeviceId> {
    let r = rules(now);
    stale(mb, now)
        .into_iter()
        .filter(|s| mb.remove_stale_browser_device(s, &r, now).unwrap())
        .map(|s| s.device)
        .collect()
}

#[test]
fn the_cutoffs_are_14_and_180_days() {
    assert_eq!(
        rules(NOW),
        BrowserCleanup {
            unallowed_since: NOW - 14 * DAY,
            signed_in_before: NOW - 180 * DAY,
        }
    );
}

#[test]
fn a_browser_device_nobody_allows_goes_14_days_after_its_first_auth() {
    for (name, mb) in backends() {
        let (owner, b) = (dev(1), dev(2));
        mb.register_device(&owner, NOW).unwrap();
        assert!(mb.register_browser_device(&b, NOW).unwrap(), "{name}");
        // It allows its owner (as the page does); that does not keep it.
        mb.allow_peer(&b, &owner, 10).unwrap();
        // And it signs in every day: still nobody lets it in.
        for d in 1..14 {
            assert!(mb.sign_in(&b, NOW + d * DAY).unwrap(), "{name}");
        }
        assert!(
            sweep(&*mb, NOW + UNALLOWED - 1).is_empty(),
            "{name}: just before"
        );
        assert!(mb.device_exists(&b).unwrap(), "{name}");
        assert_eq!(sweep(&*mb, NOW + UNALLOWED), vec![b.clone()], "{name}: at");
        assert!(!mb.device_exists(&b).unwrap(), "{name}");
        // Its own allowlist went with it; the owner stays.
        assert!(mb.device_exists(&owner).unwrap(), "{name}");
        assert!(mb.peers(&b).unwrap().is_empty(), "{name}");
    }
}

#[test]
fn an_app_device_is_never_removed() {
    for (name, mb) in backends() {
        let (app, b) = (dev(1), dev(2));
        mb.register_device(&app, NOW).unwrap();
        // Registering it again as a browser device changes nothing.
        assert!(!mb.register_browser_device(&app, NOW).unwrap(), "{name}");
        // A browser device stays one if it later comes back without Origin.
        mb.register_browser_device(&b, NOW).unwrap();
        assert!(!mb.register_device(&b, NOW).unwrap(), "{name}");
        let late = NOW + SILENT + UNALLOWED;
        assert_eq!(stale_ids(&*mb, late), vec![b.clone()], "{name}");
        // Removing an app device by these rules is refused even if asked.
        let forged = StaleBrowserDevice {
            device: app.clone(),
            signed_in_at: NOW,
        };
        assert!(
            !mb.remove_stale_browser_device(&forged, &rules(late), late)
                .unwrap(),
            "{name}"
        );
        assert!(mb.device_exists(&app).unwrap(), "{name}");
    }
}

#[test]
fn an_allowed_browser_device_stays_and_goes_14_days_after_its_last_allowlist() {
    for (name, mb) in backends() {
        let (owner, other, b) = (dev(1), dev(3), dev(2));
        mb.register_device(&owner, NOW).unwrap();
        mb.register_device(&other, NOW).unwrap();
        mb.register_browser_device(&b, NOW).unwrap();
        // Let in on day 13, by two owners.
        mb.allow_peer(&owner, &b, 10).unwrap();
        mb.allow_peer(&other, &b, 10).unwrap();
        let t = NOW + 13 * DAY;
        assert!(sweep(&*mb, t).is_empty(), "{name}");
        // Long after the first 14 days: kept, it is on an allowlist.
        assert!(sweep(&*mb, NOW + 100 * DAY).is_empty(), "{name}");
        // One owner removes it: still on the other's.
        mb.remove_peer(&owner, &b).unwrap();
        assert!(sweep(&*mb, NOW + 101 * DAY).is_empty(), "{name}");
        // The other one is purged (device.purge): now on none. The first
        // sweep after that starts the 14 days.
        mb.purge_device(&other, NOW + 102 * DAY).unwrap();
        let off = NOW + 103 * DAY;
        mb.sign_in(&b, off).unwrap();
        assert!(sweep(&*mb, off).is_empty(), "{name}");
        assert!(
            sweep(&*mb, off + UNALLOWED - 1).is_empty(),
            "{name}: just before"
        );
        assert_eq!(sweep(&*mb, off + UNALLOWED), vec![b.clone()], "{name}: at");
    }
}

#[test]
fn being_let_in_again_before_the_14_days_starts_them_over() {
    for (name, mb) in backends() {
        let (owner, b) = (dev(1), dev(2));
        mb.register_device(&owner, NOW).unwrap();
        mb.register_browser_device(&b, NOW).unwrap();
        // Let in on day 13, removed on day 13 before any sweep: still not
        // on the clock from its first auth, since being let in cleared it.
        mb.allow_peer(&owner, &b, 10).unwrap();
        mb.remove_peer(&owner, &b).unwrap();
        mb.sign_in(&b, NOW + 13 * DAY).unwrap();
        let t = NOW + 13 * DAY;
        assert!(sweep(&*mb, t).is_empty(), "{name}");
        assert!(sweep(&*mb, NOW + UNALLOWED).is_empty(), "{name}");
        assert!(sweep(&*mb, t + UNALLOWED - 1).is_empty(), "{name}");
        assert_eq!(sweep(&*mb, t + UNALLOWED), vec![b.clone()], "{name}");
    }
}

#[test]
fn a_silent_browser_device_goes_after_180_days_even_if_allowed() {
    for (name, mb) in backends() {
        let (owner, b) = (dev(1), dev(2));
        mb.register_device(&owner, NOW).unwrap();
        mb.register_browser_device(&b, NOW).unwrap();
        mb.allow_peer(&owner, &b, 10).unwrap();
        mb.allow_peer(&b, &owner, 10).unwrap();
        let last = NOW + 10 * DAY;
        assert!(mb.sign_in(&b, last).unwrap(), "{name}");
        // Its queued messages, an open token and a de-dup entry it holds.
        assert!(matches!(
            mb.store(&env(&owner, &b, "to-b", last), None, &BIG, last)
                .unwrap(),
            StoreOutcome::Stored { .. }
        ));
        assert!(matches!(
            mb.store(&env(&b, &owner, "from-b", last), None, &BIG, last)
                .unwrap(),
            StoreOutcome::Stored { .. }
        ));
        mb.open_pair_token(
            &b,
            "tok",
            &TokenOpen {
                kind: TokenKind::Pair,
                expires_at: last + SILENT + DAY,
                max_uses: 1,
                max_live_invites: 1,
                now: last,
            },
        )
        .unwrap();
        let t = last + SILENT;
        assert!(sweep(&*mb, t - 1).is_empty(), "{name}: just before");
        assert_eq!(mb.count(&b, t - 1).unwrap(), 0, "{name}: expired by then");
        assert_eq!(sweep(&*mb, t), vec![b.clone()], "{name}: at");
        // Everything of it is gone: mailbox, allowlist, its place on the
        // owner's allowlist, its de-dup entries.
        assert!(!mb.device_exists(&b).unwrap(), "{name}");
        assert!(!mb.is_peer(&owner, &b).unwrap(), "{name}");
        assert!(mb.peers(&b).unwrap().is_empty(), "{name}");
        // The same key comes back as a new device, empty. At the relay it
        // is on no allowlist until an owner allows it again; an owner's
        // connector does that for a verified paired peer, so this removal
        // is housekeeping, not an end to the friend's access.
        assert!(mb.register_browser_device(&b, t).unwrap(), "{name}");
        assert_eq!(mb.count(&b, t).unwrap(), 0, "{name}");
        // Its open token went too: nobody can push to it on that token.
        let x = dev(9);
        mb.register_device(&x, t).unwrap();
        assert_eq!(
            mb.store(&env(&x, &b, "tok-push", t), Some("tok"), &BIG, t)
                .unwrap(),
            StoreOutcome::NotAllowed,
            "{name}"
        );
        assert_eq!(
            mb.store(&env(&b, &owner, "again", t), None, &BIG, t)
                .unwrap(),
            StoreOutcome::NotAllowed,
            "{name}"
        );
        // Its old de-dup entry went with it: the same ID would store if
        // allowed (nothing of the old device answers for it).
        mb.allow_peer(&owner, &b, 10).unwrap();
        assert!(matches!(
            mb.store(&env(&b, &owner, "from-b", t), None, &BIG, t)
                .unwrap(),
            StoreOutcome::Stored { .. }
        ));
    }
}

#[test]
fn a_sign_in_or_an_allow_after_the_read_keeps_the_device() {
    for (name, mb) in backends() {
        let (owner, b, c) = (dev(1), dev(2), dev(3));
        mb.register_device(&owner, NOW).unwrap();
        mb.register_browser_device(&b, NOW).unwrap();
        mb.register_browser_device(&c, NOW).unwrap();
        let t = NOW + SILENT;
        let found = stale(&*mb, t);
        assert_eq!(found.len(), 2, "{name}");
        // b signs in, c is let in, after the read and before the removal.
        mb.sign_in(&b, t).unwrap();
        mb.allow_peer(&owner, &c, 10).unwrap();
        let r = rules(t);
        let by_id = |d: &DeviceId| found.iter().find(|s| &s.device == d).unwrap().clone();
        assert!(
            !mb.remove_stale_browser_device(&by_id(&b), &r, t).unwrap(),
            "{name}: signed in"
        );
        // c is still silent for 180 days: that rule holds whatever its
        // allowlist, and it did not sign in, so it goes.
        assert!(
            mb.remove_stale_browser_device(&by_id(&c), &r, t).unwrap(),
            "{name}: silent"
        );
        assert!(mb.device_exists(&b).unwrap(), "{name}");
        // Only the 14-day rule: an allow after the read keeps it.
        let d = dev(4);
        mb.register_browser_device(&d, t).unwrap();
        let t2 = t + UNALLOWED;
        let found = stale(&*mb, t2);
        let sd = found.iter().find(|s| s.device == d).unwrap().clone();
        mb.allow_peer(&owner, &d, 10).unwrap();
        assert!(
            !mb.remove_stale_browser_device(&sd, &rules(t2), t2).unwrap(),
            "{name}: let in"
        );
        // A sign-in after the read that a removal finds gone fails.
        mb.purge_device(&d, t2).unwrap();
        assert!(!mb.sign_in(&d, t2).unwrap(), "{name}");
    }
}

#[test]
fn allowing_itself_does_not_count() {
    for (name, mb) in backends() {
        let b = dev(2);
        mb.register_browser_device(&b, NOW).unwrap();
        mb.allow_peer(&b, &b, 10).unwrap();
        assert_eq!(sweep(&*mb, NOW + UNALLOWED), vec![b], "{name}");
    }
}

#[test]
fn a_device_already_on_an_allowlist_when_it_first_signs_in_is_let_in() {
    for (name, mb) in backends() {
        let (owner, b) = (dev(1), dev(2));
        mb.register_device(&owner, NOW).unwrap();
        mb.allow_peer(&owner, &b, 10).unwrap();
        mb.register_browser_device(&b, NOW).unwrap();
        assert!(sweep(&*mb, NOW + UNALLOWED).is_empty(), "{name}");
    }
}

#[test]
fn candidates_come_in_pages() {
    for (name, mb) in backends() {
        for n in 1..=5 {
            mb.register_browser_device(&dev(n), NOW).unwrap();
        }
        let t = NOW + UNALLOWED;
        let first = mb.stale_browser_devices(&rules(t), None, 2, t).unwrap();
        assert_eq!(first.len(), 2, "{name}");
        let rest = mb
            .stale_browser_devices(&rules(t), Some(&first[1].device), 10, t)
            .unwrap();
        assert_eq!(rest.len(), 3, "{name}");
        let mut all: Vec<_> = first
            .iter()
            .chain(&rest)
            .map(|s| s.device.clone())
            .collect();
        all.dedup();
        assert_eq!(all.len(), 5, "{name}");
    }
}

// ---------- the SQLite file across a restart ----------

#[test]
fn the_times_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("relay.db");
    let (owner, b, c) = (dev(1), dev(2), dev(3));
    {
        let mb = SqliteMailbox::open(&p).unwrap();
        mb.register_device(&owner, NOW).unwrap();
        mb.register_browser_device(&b, NOW).unwrap();
        mb.register_browser_device(&c, NOW).unwrap();
        mb.allow_peer(&owner, &c, 10).unwrap();
        mb.sign_in(&c, NOW + DAY).unwrap();
        // c is taken off; a sweep on day 2 starts its 14 days.
        mb.remove_peer(&owner, &c).unwrap();
        assert!(sweep(&mb, NOW + 2 * DAY).is_empty());
    }
    // A restart on day 13 does not start anything over.
    let mb = SqliteMailbox::open(&p).unwrap();
    assert!(sweep(&mb, NOW + 13 * DAY).is_empty());
    assert!(sweep(&mb, NOW + UNALLOWED - 1).is_empty());
    assert_eq!(sweep(&mb, NOW + UNALLOWED), vec![b]);
    assert!(sweep(&mb, NOW + 2 * DAY + UNALLOWED - 1).is_empty());
    assert_eq!(sweep(&mb, NOW + 2 * DAY + UNALLOWED), vec![c]);
    assert!(mb.device_exists(&owner).unwrap());
}

#[test]
fn a_file_from_before_the_browser_flag_gains_it_and_keeps_every_device() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("old.db");
    let (a, b) = (dev(1), dev(2));
    {
        let mb = SqliteMailbox::open(&p).unwrap();
        mb.register_device(&a, NOW).unwrap();
        mb.register_device(&b, NOW).unwrap();
        mb.allow_peer(&a, &b, 10).unwrap();
    }
    {
        let conn = rusqlite::Connection::open(&p).unwrap();
        conn.execute_batch(
            "DROP INDEX devices_browser_signed_in;
             DROP INDEX devices_browser_unallowed;
             DROP INDEX devices_app_signed_in;
             ALTER TABLE devices DROP COLUMN browser;
             ALTER TABLE devices DROP COLUMN signed_in_at;
             ALTER TABLE devices DROP COLUMN unallowed_since;",
        )
        .unwrap();
    }
    let mb = SqliteMailbox::open(&p).unwrap();
    let cols = mb.columns("devices").unwrap();
    for c in ["browser", "signed_in_at", "unallowed_since"] {
        assert!(cols.contains(&c.to_owned()), "{c}");
    }
    // Every device from before is an app's: never removed.
    let late = NOW + SILENT + UNALLOWED;
    assert!(sweep(&mb, late).is_empty());
    assert!(mb.device_exists(&a).unwrap() && mb.device_exists(&b).unwrap());
    assert!(mb.is_peer(&a, &b).unwrap());
    // A third open of the same file adds nothing twice.
    drop(mb);
    SqliteMailbox::open(&p).unwrap();
}
