//! The same rules checked against every [`Mailbox`] backend.

#![allow(clippy::assert_is_empty, clippy::many_single_char_names)]

use batonly_core::types::{DeviceId, b64u_encode};

use super::{
    ACKED_DEDUP_KEEP_MS, AllowOutcome, Body, Mailbox, MemoryMailbox, NewEnvelope, OpenOutcome,
    Quota, SqliteMailbox, StoreOutcome, TokenKind, TokenOpen,
};

const NOW: i64 = 1_794_492_150_000;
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

fn env<'a>(from: &'a DeviceId, to: &'a DeviceId, id: &'a str) -> NewEnvelope<'a> {
    NewEnvelope {
        to,
        from,
        id,
        raw: r#"{"h":{},"ct":"x","sig":"y"}"#,
        expires_at: NOW + 60_000,
        dedup_until: NOW + 120_000,
    }
}

fn backends() -> Vec<(&'static str, Box<dyn Mailbox>)> {
    vec![
        ("memory", Box::new(MemoryMailbox::new())),
        ("sqlite", Box::new(SqliteMailbox::open_in_memory().unwrap())),
    ]
}

/// Open a token of `kind` on `mb` for `device`, with a limit of 3 live
/// invite tokens.
fn open(
    mb: &dyn Mailbox,
    device: &DeviceId,
    token: &str,
    kind: TokenKind,
    expires_at: i64,
    max_uses: u32,
    now: i64,
) -> OpenOutcome {
    mb.open_pair_token(
        device,
        token,
        &TokenOpen {
            kind,
            expires_at,
            max_uses,
            max_live_invites: 3,
            now,
        },
    )
    .unwrap()
}

/// A six-word token, opened at `NOW`.
fn open_pair(mb: &dyn Mailbox, device: &DeviceId, token: &str, expires_at: i64, max_uses: u32) {
    assert_eq!(
        open(
            mb,
            device,
            token,
            TokenKind::Pair,
            expires_at,
            max_uses,
            NOW
        ),
        OpenOutcome::Opened
    );
}

fn stored(o: &StoreOutcome) -> u64 {
    match o {
        StoreOutcome::Stored { cursor, .. } => *cursor,
        other => panic!("expected Stored, got {other:?}"),
    }
}

#[test]
fn allowlist_dedup_fetch_ack() {
    for (name, mb) in backends() {
        let (a, b) = (dev(1), dev(2));
        assert!(mb.register_device(&a, NOW).unwrap(), "{name}");
        assert!(!mb.register_device(&a, NOW).unwrap(), "{name}");
        // b does not exist yet: same answer as not allowed.
        assert_eq!(
            mb.store(&env(&a, &b, "1"), None, &BIG, NOW).unwrap(),
            StoreOutcome::NotAllowed,
            "{name}"
        );
        mb.register_device(&b, NOW).unwrap();
        assert_eq!(
            mb.store(&env(&a, &b, "1"), None, &BIG, NOW).unwrap(),
            StoreOutcome::NotAllowed,
            "{name}"
        );
        assert_eq!(mb.allow_peer(&b, &a, 10).unwrap(), AllowOutcome::Allowed);
        let c1 = stored(&mb.store(&env(&a, &b, "1"), None, &BIG, NOW).unwrap());
        assert_eq!(
            mb.store(&env(&a, &b, "1"), None, &BIG, NOW).unwrap(),
            StoreOutcome::Duplicate {
                expires_at: NOW + 60_000
            },
            "{name}"
        );
        let c2 = stored(&mb.store(&env(&a, &b, "2"), None, &BIG, NOW).unwrap());
        assert!(c2 > c1, "{name}");
        assert_eq!(mb.count(&b, NOW).unwrap(), 2);
        let items = mb.fetch(&b, 0, 10, usize::MAX, NOW).unwrap();
        assert_eq!(
            items.iter().map(|i| i.cursor).collect::<Vec<_>>(),
            vec![c1, c2]
        );
        assert_eq!(mb.fetch(&b, c1, 10, usize::MAX, NOW).unwrap().len(), 1);
        let acked = mb.ack(&b, &[c1, 999], NOW).unwrap();
        assert_eq!(acked.len(), 1);
        assert_eq!(acked[0].from, a);
        assert_eq!(acked[0].id, "1");
        assert!(mb.ack(&b, &[c1], NOW).unwrap().is_empty(), "{name}");
        // Acked, but still a duplicate within its lifetime.
        assert!(matches!(
            mb.store(&env(&a, &b, "1"), None, &BIG, NOW).unwrap(),
            StoreOutcome::Duplicate { .. }
        ));
        mb.remove_peer(&b, &a).unwrap();
        assert_eq!(mb.peers(&b).unwrap(), vec![]);
        // Queued envelopes from a removed peer stay.
        assert_eq!(mb.count(&b, NOW).unwrap(), 1, "{name}");
    }
}

#[test]
fn quotas_and_sender_share() {
    for (name, mb) in backends() {
        let (a, b, c) = (dev(1), dev(2), dev(3));
        for d in [&a, &b, &c] {
            mb.register_device(d, NOW).unwrap();
        }
        mb.allow_peer(&b, &a, 10).unwrap();
        mb.allow_peer(&b, &c, 10).unwrap();
        let q = Quota {
            items: 3,
            bytes: 1 << 20,
            sender_items: 2,
            sender_bytes: 1 << 20,
            dedup_per_sender: 1000,
        };
        stored(&mb.store(&env(&a, &b, "1"), None, &q, NOW).unwrap());
        stored(&mb.store(&env(&a, &b, "2"), None, &q, NOW).unwrap());
        assert_eq!(
            mb.store(&env(&a, &b, "3"), None, &q, NOW).unwrap(),
            StoreOutcome::MailboxFull,
            "{name}"
        );
        stored(&mb.store(&env(&c, &b, "1"), None, &q, NOW).unwrap());
        assert_eq!(
            mb.store(&env(&c, &b, "2"), None, &q, NOW).unwrap(),
            StoreOutcome::MailboxFull,
            "{name}"
        );
        let q = Quota { bytes: 10, ..BIG };
        assert_eq!(
            mb.store(&env(&c, &b, "9"), None, &q, NOW).unwrap(),
            StoreOutcome::MailboxFull,
            "{name}"
        );
    }
}

#[test]
fn pairing_tokens() {
    for (name, mb) in backends() {
        let (a, b) = (dev(1), dev(2));
        mb.register_device(&a, NOW).unwrap();
        mb.register_device(&b, NOW).unwrap();
        open_pair(&*mb, &b, "tok", NOW + 1000, 2);
        // Re-opening never extends.
        open_pair(&*mb, &b, "tok", NOW + 9000, 5);
        assert_eq!(
            mb.store(&env(&a, &b, "1"), Some("other"), &BIG, NOW)
                .unwrap(),
            StoreOutcome::NotAllowed
        );
        let o = mb.store(&env(&a, &b, "1"), Some("tok"), &BIG, NOW).unwrap();
        assert!(
            matches!(
                o,
                StoreOutcome::Stored {
                    allowlisted: false,
                    ..
                }
            ),
            "{name}"
        );
        // A duplicate spends no use.
        assert!(matches!(
            mb.store(&env(&a, &b, "1"), Some("tok"), &BIG, NOW).unwrap(),
            StoreOutcome::Duplicate { .. }
        ));
        stored(&mb.store(&env(&a, &b, "2"), Some("tok"), &BIG, NOW).unwrap());
        assert_eq!(
            mb.store(&env(&a, &b, "3"), Some("tok"), &BIG, NOW).unwrap(),
            StoreOutcome::NotAllowed,
            "{name}: used up"
        );
        open_pair(&*mb, &b, "t2", NOW + 1000, 5);
        assert_eq!(
            mb.store(&env(&a, &b, "4"), Some("t2"), &BIG, NOW + 1000)
                .unwrap(),
            StoreOutcome::NotAllowed,
            "{name}: expired"
        );
        mb.close_pair_token(&b, "t2").unwrap();
        mb.close_pair_token(&b, "never").unwrap();
        // A token belongs to its device: b's token does not open a.
        assert_eq!(
            mb.store(&env(&b, &a, "1"), Some("t2"), &BIG, NOW).unwrap(),
            StoreOutcome::NotAllowed
        );
    }
}

/// Phase 2D (C7): an invite token is kept with its kind, at most
/// `max_live_invites` live ones per device; one that expired, ran out of
/// uses or was closed no longer counts, and other devices' tokens and
/// six-word tokens never count.
#[test]
#[allow(clippy::too_many_lines)]
fn invite_tokens_are_capped_per_device() {
    for (name, mb) in backends() {
        let (a, b, c) = (dev(1), dev(2), dev(3));
        for d in [&a, &b, &c] {
            mb.register_device(d, NOW).unwrap();
        }
        let inv = |d: &DeviceId, t: &str, exp: i64, uses: u32, now: i64| {
            open(&*mb, d, t, TokenKind::Invite, exp, uses, now)
        };
        let day = 86_400_000;
        assert_eq!(
            inv(&b, "i1", NOW + day, 10, NOW),
            OpenOutcome::Opened,
            "{name}"
        );
        assert_eq!(
            inv(&b, "i2", NOW + 1000, 1, NOW),
            OpenOutcome::Opened,
            "{name}"
        );
        assert_eq!(
            inv(&b, "i3", NOW + day, 10, NOW),
            OpenOutcome::Opened,
            "{name}"
        );
        // Six-word tokens and other devices' invite tokens do not count.
        open_pair(&*mb, &b, "p1", NOW + 1000, 5);
        assert_eq!(
            inv(&c, "i1", NOW + day, 10, NOW),
            OpenOutcome::Opened,
            "{name}"
        );
        // The fourth live one is refused, and nothing is stored.
        assert_eq!(
            inv(&b, "i4", NOW + day, 10, NOW),
            OpenOutcome::TooMany,
            "{name}"
        );
        assert_eq!(
            mb.store(&env(&a, &b, "x"), Some("i4"), &BIG, NOW).unwrap(),
            StoreOutcome::NotAllowed,
            "{name}"
        );
        // Re-opening one it holds is not a new token, and never extends it.
        assert_eq!(
            inv(&b, "i3", NOW + 2 * day, 10, NOW),
            OpenOutcome::Opened,
            "{name}"
        );
        // An invite token admits any envelope from any sender, one use
        // each, until its uses are gone; then it no longer counts.
        stored(&mb.store(&env(&a, &b, "1"), Some("i2"), &BIG, NOW).unwrap());
        assert_eq!(
            mb.store(&env(&c, &b, "1"), Some("i2"), &BIG, NOW).unwrap(),
            StoreOutcome::NotAllowed,
            "{name}: used up"
        );
        assert_eq!(
            inv(&b, "i4", NOW + day, 10, NOW),
            OpenOutcome::Opened,
            "{name}"
        );
        assert_eq!(
            inv(&b, "i5", NOW + day, 10, NOW),
            OpenOutcome::TooMany,
            "{name}"
        );
        // A closed one no longer counts.
        mb.close_pair_token(&b, "i4").unwrap();
        assert_eq!(
            inv(&b, "i5", NOW + day, 10, NOW),
            OpenOutcome::Opened,
            "{name}"
        );
        // An expired one no longer counts, swept or not.
        let later = NOW + day;
        assert_eq!(
            inv(&b, "i6", later + day, 10, later),
            OpenOutcome::Opened,
            "{name}"
        );
        assert_eq!(
            inv(&b, "i7", later + day, 10, later),
            OpenOutcome::Opened,
            "{name}"
        );
        assert_eq!(
            inv(&b, "i8", later + day, 10, later),
            OpenOutcome::Opened,
            "{name}"
        );
        assert_eq!(
            inv(&b, "i9", later + day, 10, later),
            OpenOutcome::TooMany,
            "{name}"
        );
        // A token stays open after its first use from a sender the
        // recipient then allows: that sender's pushes spend no use, and
        // another device can still push on it (the recipient answers it).
        mb.allow_peer(&b, &a, 10).unwrap();
        for i in 0..3 {
            stored(
                &mb.store(&env(&a, &b, &format!("a{i}")), Some("i6"), &BIG, later)
                    .unwrap(),
            );
        }
        for i in 0..10 {
            stored(
                &mb.store(&env(&c, &b, &format!("c{i}")), Some("i6"), &BIG, later)
                    .unwrap(),
            );
        }
        assert_eq!(
            mb.store(&env(&c, &b, "c10"), Some("i6"), &BIG, later)
                .unwrap(),
            StoreOutcome::NotAllowed,
            "{name}: ten uses"
        );
        // At expiry it is gone.
        assert_eq!(
            mb.store(&env(&c, &b, "late"), Some("i7"), &BIG, later + day)
                .unwrap(),
            StoreOutcome::NotAllowed,
            "{name}: expired"
        );
        // Opening an expired token again, before the sweep, is a new token
        // (the device's own choice; it counts toward the limit).
        let later2 = later + day;
        assert_eq!(
            inv(&b, "i7", later2 + 1000, 1, later2),
            OpenOutcome::Opened,
            "{name}"
        );
        stored(
            &mb.store(&env(&c, &b, "again"), Some("i7"), &BIG, later2)
                .unwrap(),
        );
        // A purge deletes them.
        mb.purge_device(&b, later).unwrap();
        mb.register_device(&b, later).unwrap();
        assert_eq!(
            mb.store(&env(&a, &b, "after"), Some("i7"), &BIG, later)
                .unwrap(),
            StoreOutcome::NotAllowed,
            "{name}: purged"
        );
        for t in ["n1", "n2", "n3"] {
            assert_eq!(
                inv(&b, t, later + day, 10, later),
                OpenOutcome::Opened,
                "{name}"
            );
        }
    }
}

/// Re-opening keeps the kind a token was opened with: a six-word token
/// re-opened as an invite stays a six-word token and does not count.
#[test]
fn reopening_keeps_the_kind() {
    for (name, mb) in backends() {
        let b = dev(2);
        mb.register_device(&b, NOW).unwrap();
        open_pair(&*mb, &b, "p", NOW + 1000, 5);
        for t in ["p", "i1", "i2", "i3"] {
            assert_eq!(
                open(&*mb, &b, t, TokenKind::Invite, NOW + 1000, 5, NOW),
                OpenOutcome::Opened,
                "{name}"
            );
        }
        assert_eq!(
            open(&*mb, &b, "i4", TokenKind::Invite, NOW + 1000, 5, NOW),
            OpenOutcome::TooMany,
            "{name}"
        );
    }
}

#[test]
fn expiry_leaves_a_notice_and_dedup_expires() {
    for (name, mb) in backends() {
        let (a, b) = (dev(1), dev(2));
        mb.register_device(&a, NOW).unwrap();
        mb.register_device(&b, NOW).unwrap();
        mb.allow_peer(&b, &a, 10).unwrap();
        stored(&mb.store(&env(&a, &b, "1"), None, &BIG, NOW).unwrap());
        assert!(mb.expire(NOW + 59_999, 1000).unwrap().is_empty());
        let gone = mb.expire(NOW + 60_000, 1000).unwrap();
        assert_eq!(gone.len(), 1, "{name}");
        assert!(gone[0].noticed);
        assert_eq!(mb.count(&b, NOW + 60_000).unwrap(), 0);
        let items = mb.fetch(&a, 0, 10, usize::MAX, NOW + 60_000).unwrap();
        assert_eq!(items.len(), 1);
        let Body::Notice(n) = &items[0].body else {
            panic!("{name}: not a notice")
        };
        assert_eq!(
            (n.kind.as_str(), n.id.as_str(), n.to.as_str(), n.expired_at),
            ("expired", "1", b.as_str(), NOW + 60_000)
        );
        // Still a duplicate until dedup_until, then accepted again.
        assert!(matches!(
            mb.store(&env(&a, &b, "1"), None, &BIG, NOW + 60_000)
                .unwrap(),
            StoreOutcome::Duplicate { .. }
        ));
        mb.expire(NOW + 120_000, 1000).unwrap();
        assert!(
            mb.fetch(&a, 0, 10, usize::MAX, NOW + 120_000)
                .unwrap()
                .is_empty(),
            "{name}: notice expired"
        );
        assert!(matches!(
            mb.store(&env(&a, &b, "1"), None, &BIG, NOW + 120_000)
                .unwrap(),
            StoreOutcome::Stored { .. }
        ));
    }
}

#[test]
fn purge_and_peer_limit_and_logs() {
    for (name, mb) in backends() {
        let (a, b, c) = (dev(1), dev(2), dev(3));
        mb.register_device(&a, NOW).unwrap();
        mb.register_device(&b, NOW).unwrap();
        assert_eq!(mb.allow_peer(&b, &a, 1).unwrap(), AllowOutcome::Allowed);
        assert_eq!(mb.allow_peer(&b, &a, 1).unwrap(), AllowOutcome::Allowed);
        assert_eq!(
            mb.allow_peer(&b, &c, 1).unwrap(),
            AllowOutcome::Full,
            "{name}"
        );
        assert!(mb.is_peer(&b, &a).unwrap());
        stored(&mb.store(&env(&a, &b, "1"), None, &BIG, NOW).unwrap());
        open_pair(&*mb, &b, "tok", NOW + 1000, 5);
        // Other devices' allowlists: `a` allows `b` and `c`.
        mb.allow_peer(&a, &b, 2).unwrap();
        mb.allow_peer(&a, &c, 2).unwrap();
        mb.purge_device(&b, NOW).unwrap();
        assert!(!mb.device_exists(&b).unwrap());
        assert!(mb.peers(&b).unwrap().is_empty());
        // The purged device is off them, the others stay.
        assert_eq!(mb.peers(&a).unwrap(), vec![c.clone()], "{name}");
        assert!(!mb.is_peer(&a, &b).unwrap(), "{name}");
        mb.register_device(&b, NOW).unwrap();
        assert_eq!(mb.count(&b, NOW).unwrap(), 0, "{name}");
        assert_eq!(
            mb.store(&env(&c, &b, "1"), Some("tok"), &BIG, NOW).unwrap(),
            StoreOutcome::NotAllowed
        );

        let l1 = mb.log_connect(&a, "192.0.2.1", NOW).unwrap();
        mb.log_disconnect(l1, NOW + 5).unwrap();
        mb.log_connect(&a, "192.0.2.1", NOW + 10).unwrap();
        assert_eq!(
            mb.connection_logs(&a).unwrap(),
            vec![
                ("192.0.2.1".to_owned(), NOW, Some(NOW + 5)),
                ("192.0.2.1".to_owned(), NOW + 10, None)
            ]
        );
        assert_eq!(mb.prune_connection_logs(NOW + 1).unwrap(), 1, "{name}");
        assert_eq!(mb.connection_logs(&a).unwrap().len(), 1);
    }
}

fn env_sized<'a>(
    from: &'a DeviceId,
    to: &'a DeviceId,
    id: &'a str,
    raw: &'a str,
) -> NewEnvelope<'a> {
    NewEnvelope {
        raw,
        ..env(from, to, id)
    }
}

#[test]
fn counters_follow_ack_and_expiry() {
    // Review H1: quotas come from counters, so they must stay exact.
    for (name, mb) in backends() {
        let (a, b) = (dev(1), dev(2));
        mb.register_device(&a, NOW).unwrap();
        mb.register_device(&b, NOW).unwrap();
        mb.allow_peer(&b, &a, 10).unwrap();
        let q = Quota {
            items: 2,
            sender_items: 2,
            ..BIG
        };
        let c1 = stored(&mb.store(&env(&a, &b, "1"), None, &q, NOW).unwrap());
        stored(&mb.store(&env(&a, &b, "2"), None, &q, NOW).unwrap());
        assert_eq!(
            mb.store(&env(&a, &b, "3"), None, &q, NOW).unwrap(),
            StoreOutcome::MailboxFull,
            "{name}"
        );
        mb.ack(&b, &[c1], NOW).unwrap();
        stored(&mb.store(&env(&a, &b, "3"), None, &q, NOW).unwrap());
        mb.expire(NOW + 60_000, 1000).unwrap();
        stored(&mb.store(&env(&a, &b, "4"), None, &q, NOW).unwrap());
        stored(&mb.store(&env(&a, &b, "5"), None, &q, NOW).unwrap());
        assert_eq!(
            mb.store(&env(&a, &b, "6"), None, &q, NOW).unwrap(),
            StoreOutcome::MailboxFull,
            "{name}"
        );
        // Bytes too.
        let raw = "x".repeat(100);
        let q = Quota { bytes: 250, ..BIG };
        let (c, d) = (dev(3), dev(4));
        mb.register_device(&c, NOW).unwrap();
        mb.register_device(&d, NOW).unwrap();
        mb.allow_peer(&d, &c, 10).unwrap();
        let k = stored(
            &mb.store(&env_sized(&c, &d, "1", &raw), None, &q, NOW)
                .unwrap(),
        );
        stored(
            &mb.store(&env_sized(&c, &d, "2", &raw), None, &q, NOW)
                .unwrap(),
        );
        assert_eq!(
            mb.store(&env_sized(&c, &d, "3", &raw), None, &q, NOW)
                .unwrap(),
            StoreOutcome::MailboxFull
        );
        mb.ack(&d, &[k], NOW).unwrap();
        stored(
            &mb.store(&env_sized(&c, &d, "3", &raw), None, &q, NOW)
                .unwrap(),
        );
    }
}

#[test]
fn fetch_stops_at_a_byte_budget_but_returns_one_item() {
    for (name, mb) in backends() {
        let (a, b) = (dev(1), dev(2));
        mb.register_device(&a, NOW).unwrap();
        mb.register_device(&b, NOW).unwrap();
        mb.allow_peer(&b, &a, 10).unwrap();
        let raw = "y".repeat(1000);
        for id in ["1", "2", "3"] {
            stored(
                &mb.store(&env_sized(&a, &b, id, &raw), None, &BIG, NOW)
                    .unwrap(),
            );
        }
        assert_eq!(mb.fetch(&b, 0, 10, 2500, NOW).unwrap().len(), 2, "{name}");
        assert_eq!(mb.fetch(&b, 0, 10, 10, NOW).unwrap().len(), 1, "{name}");
        assert_eq!(
            mb.fetch(&b, 0, 10, usize::MAX, NOW).unwrap().len(),
            3,
            "{name}"
        );
    }
}

#[test]
fn dedup_entries_per_sender_are_capped() {
    // Review M6: the de-dup set outlives acks, so it needs its own cap.
    for (name, mb) in backends() {
        let (a, b) = (dev(1), dev(2));
        mb.register_device(&a, NOW).unwrap();
        mb.register_device(&b, NOW).unwrap();
        mb.allow_peer(&b, &a, 10).unwrap();
        let q = Quota {
            dedup_per_sender: 2,
            ..BIG
        };
        let c = stored(&mb.store(&env(&a, &b, "1"), None, &q, NOW).unwrap());
        stored(&mb.store(&env(&a, &b, "2"), None, &q, NOW).unwrap());
        mb.ack(&b, &[c], NOW).unwrap();
        assert_eq!(
            mb.store(&env(&a, &b, "3"), None, &q, NOW).unwrap(),
            StoreOutcome::SenderBusy,
            "{name}"
        );
        // Entries age out with their envelopes' lifetime.
        mb.expire(NOW + 120_000, 1000).unwrap();
        stored(
            &mb.store(&env(&a, &b, "3"), None, &q, NOW + 120_000)
                .unwrap(),
        );
    }
}

/// An envelope with a long lifetime (14 days), as the relay holds it.
fn long_env<'a>(from: &'a DeviceId, to: &'a DeviceId, id: &'a str, at: i64) -> NewEnvelope<'a> {
    let end = at + 14 * 24 * 3_600_000;
    NewEnvelope {
        expires_at: end,
        dedup_until: end,
        ..env(from, to, id)
    }
}

#[test]
fn an_acked_entry_is_kept_an_hour_not_the_lifetime() {
    // pairing-NEW-3: an entry outlives the ack by ACKED_DEDUP_KEEP_MS at
    // most, so a late re-push of the same (from, id) is still a duplicate
    // within that hour, and then stored again.
    for (name, mb) in backends() {
        let (a, b) = (dev(1), dev(2));
        mb.register_device(&a, NOW).unwrap();
        mb.register_device(&b, NOW).unwrap();
        mb.allow_peer(&b, &a, 10).unwrap();
        let first = long_env(&a, &b, "1", NOW);
        let c = stored(&mb.store(&first, None, &BIG, NOW).unwrap());
        let acked_at = NOW + 1_000;
        assert_eq!(mb.ack(&b, &[c], acked_at).unwrap().len(), 1, "{name}");
        // Within the hour after the ack: the original's answer.
        let late = acked_at + ACKED_DEDUP_KEEP_MS - 1;
        assert_eq!(
            mb.store(&long_env(&a, &b, "1", late), None, &BIG, late)
                .unwrap(),
            StoreOutcome::Duplicate {
                expires_at: first.expires_at
            },
            "{name}"
        );
        // An hour after the ack (long before the lifetime ends), the sweep
        // drops the entry and the same (from, id) is stored again. The
        // recipient's seen set drops this repeat (envelope.md step 7).
        let after = acked_at + ACKED_DEDUP_KEEP_MS;
        mb.expire(after, 1000).unwrap();
        stored(
            &mb.store(&long_env(&a, &b, "1", after), None, &BIG, after)
                .unwrap(),
        );
        // A second ack of the cursor already acked changes nothing.
        assert!(mb.ack(&b, &[c], after).unwrap().is_empty(), "{name}");
        assert!(matches!(
            mb.store(&long_env(&a, &b, "1", after), None, &BIG, after + 1)
                .unwrap(),
            StoreOutcome::Duplicate { .. }
        ));
    }
}

#[test]
fn an_ack_does_not_shorten_a_newer_entry_for_the_same_id() {
    // An item that expired but was not swept yet can still be acked; its
    // ack must not cut short the entry of a newer copy stored meanwhile.
    for (name, mb) in backends() {
        let (a, b) = (dev(1), dev(2));
        mb.register_device(&a, NOW).unwrap();
        mb.register_device(&b, NOW).unwrap();
        mb.allow_peer(&b, &a, 10).unwrap();
        let old = stored(&mb.store(&env(&a, &b, "1"), None, &BIG, NOW).unwrap());
        // Past dedup_until, before any sweep: a new copy is stored.
        let t = NOW + 120_000;
        let newer = long_env(&a, &b, "1", t);
        stored(&mb.store(&newer, None, &BIG, t).unwrap());
        mb.ack(&b, &[old], t).unwrap();
        let later = t + ACKED_DEDUP_KEEP_MS + 1;
        mb.expire(later, 1000).unwrap();
        assert!(
            matches!(
                mb.store(&long_env(&a, &b, "1", later), None, &BIG, later)
                    .unwrap(),
                StoreOutcome::Duplicate { expires_at } if expires_at == newer.expires_at
            ),
            "{name}"
        );
    }
}

#[test]
fn the_sender_budget_counts_acked_entries_for_an_hour_only() {
    // pairing-NEW-3: a day of pushes from `a` to `h`, one a minute, with
    // envelopes of a 14-day lifetime, each acked at once, under a budget of
    // an hour's pushes. Acked entries end within the hour, so every push is
    // stored, and so is one to `c` at the end.
    for (name, mb) in backends() {
        let (a, h, c) = (dev(1), dev(2), dev(3));
        for d in [&a, &h, &c] {
            mb.register_device(d, NOW).unwrap();
        }
        mb.allow_peer(&h, &a, 10).unwrap();
        mb.allow_peer(&c, &a, 10).unwrap();
        let per_hour = 60;
        let q = Quota {
            dedup_per_sender: per_hour + 2,
            ..BIG
        };
        let step = 3_600_000 / i64::try_from(per_hour).unwrap();
        for i in 0..24 * per_hour {
            let at = NOW + i64::try_from(i).unwrap() * step;
            mb.expire(at, 1000).unwrap();
            let id = format!("h{i}");
            let k = match mb.store(&long_env(&a, &h, &id, at), None, &q, at).unwrap() {
                StoreOutcome::Stored { cursor, .. } => cursor,
                other => panic!("{name}: push {i} to h: {other:?}"),
            };
            mb.ack(&h, &[k], at).unwrap();
        }
        let at = NOW + 24 * 3_600_000;
        mb.expire(at, 1000).unwrap();
        stored(&mb.store(&long_env(&a, &c, "c", at), None, &q, at).unwrap());
    }
}

#[test]
fn waiting_entries_per_recipient_stay_within_the_mailbox_share() {
    // pairing-NEW-3: entries of envelopes that wait are bounded per
    // recipient by the sender's share of that mailbox; past it the sender
    // gets MailboxFull for that recipient only, not SenderBusy.
    for (name, mb) in backends() {
        let (a, h, c) = (dev(1), dev(2), dev(3));
        for d in [&a, &h, &c] {
            mb.register_device(d, NOW).unwrap();
        }
        mb.allow_peer(&h, &a, 10).unwrap();
        mb.allow_peer(&c, &a, 10).unwrap();
        let q = Quota {
            sender_items: 5,
            dedup_per_sender: 6,
            ..BIG
        };
        for i in 0..5 {
            stored(
                &mb.store(&long_env(&a, &h, &format!("h{i}"), NOW), None, &q, NOW)
                    .unwrap(),
            );
        }
        assert_eq!(
            mb.store(&long_env(&a, &h, "h5", NOW), None, &q, NOW)
                .unwrap(),
            StoreOutcome::MailboxFull,
            "{name}"
        );
        stored(
            &mb.store(&long_env(&a, &c, "c", NOW), None, &q, NOW)
                .unwrap(),
        );
    }
}

/// `h` purges its mailbox, registers again and allows `a` again.
fn purge_and_return(mb: &dyn Mailbox, h: &DeviceId, a: &DeviceId, at: i64) {
    mb.purge_device(h, at).unwrap();
    assert!(mb.register_device(h, at).unwrap());
    mb.allow_peer(h, a, 10).unwrap();
}

#[test]
fn a_purged_entry_is_kept_an_hour_not_the_lifetime() {
    // pairing-NEW-3: an envelope the recipient purged leaves the mailbox
    // as an acked one does, and its entry outlives the purge by
    // ACKED_DEDUP_KEEP_MS at most.
    for (name, mb) in backends() {
        let (a, b) = (dev(1), dev(2));
        mb.register_device(&a, NOW).unwrap();
        mb.register_device(&b, NOW).unwrap();
        mb.allow_peer(&b, &a, 10).unwrap();
        let first = long_env(&a, &b, "1", NOW);
        stored(&mb.store(&first, None, &BIG, NOW).unwrap());
        let purged_at = NOW + 1_000;
        purge_and_return(mb.as_ref(), &b, &a, purged_at);
        // Within the hour after the purge: the original's answer.
        let late = purged_at + ACKED_DEDUP_KEEP_MS - 1;
        assert_eq!(
            mb.store(&long_env(&a, &b, "1", late), None, &BIG, late)
                .unwrap(),
            StoreOutcome::Duplicate {
                expires_at: first.expires_at
            },
            "{name}"
        );
        assert_eq!(mb.count(&b, late).unwrap(), 0, "{name}");
        // An hour after the purge (long before the lifetime ends), the
        // sweep drops the entry and the same (from, id) is stored again.
        let after = purged_at + ACKED_DEDUP_KEEP_MS;
        mb.expire(after, 1000).unwrap();
        stored(
            &mb.store(&long_env(&a, &b, "1", after), None, &BIG, after)
                .unwrap(),
        );
    }
}

#[test]
fn a_purge_does_not_shorten_a_newer_entry_for_the_same_id() {
    // An item that expired but was not swept yet is still in the mailbox
    // when it is purged; that must not cut short the entry of a newer copy
    // stored meanwhile (here in another mailbox).
    for (name, mb) in backends() {
        let (a, b, c) = (dev(1), dev(2), dev(3));
        for d in [&a, &b, &c] {
            mb.register_device(d, NOW).unwrap();
        }
        mb.allow_peer(&b, &a, 10).unwrap();
        mb.allow_peer(&c, &a, 10).unwrap();
        stored(&mb.store(&env(&a, &b, "1"), None, &BIG, NOW).unwrap());
        // Past dedup_until, before any sweep: a new copy is stored.
        let t = NOW + 120_000;
        let newer = long_env(&a, &c, "1", t);
        stored(&mb.store(&newer, None, &BIG, t).unwrap());
        mb.purge_device(&b, t).unwrap();
        let later = t + ACKED_DEDUP_KEEP_MS + 1;
        mb.expire(later, 1000).unwrap();
        assert!(
            matches!(
                mb.store(&long_env(&a, &c, "1", later), None, &BIG, later)
                    .unwrap(),
                StoreOutcome::Duplicate { expires_at } if expires_at == newer.expires_at
            ),
            "{name}"
        );
    }
}

#[test]
fn an_ack_or_a_purge_never_extends_an_entry() {
    // The hour is a ceiling: an entry that ends sooner (here 120 s after
    // NOW) still ends then, whether its envelope was acked or purged.
    for (name, mb) in backends() {
        let (a, b, c) = (dev(1), dev(2), dev(3));
        for d in [&a, &b, &c] {
            mb.register_device(d, NOW).unwrap();
        }
        mb.allow_peer(&b, &a, 10).unwrap();
        mb.allow_peer(&c, &a, 10).unwrap();
        let k = stored(&mb.store(&env(&a, &b, "acked"), None, &BIG, NOW).unwrap());
        stored(&mb.store(&env(&a, &c, "purged"), None, &BIG, NOW).unwrap());
        assert_eq!(mb.ack(&b, &[k], NOW).unwrap().len(), 1, "{name}");
        purge_and_return(mb.as_ref(), &c, &a, NOW);
        // Still held just before its own end...
        let before = NOW + 120_000 - 1;
        mb.expire(before, 1000).unwrap();
        for (to, id) in [(&b, "acked"), (&c, "purged")] {
            assert!(
                matches!(
                    mb.store(&env(&a, to, id), None, &BIG, before).unwrap(),
                    StoreOutcome::Duplicate { .. }
                ),
                "{name}: {id}"
            );
        }
        // ...and gone at it, long before the hour is over.
        let end = NOW + 120_000;
        mb.expire(end, 1000).unwrap();
        for (to, id) in [(&b, "acked"), (&c, "purged")] {
            let again = NewEnvelope {
                expires_at: end + 60_000,
                dedup_until: end + 120_000,
                ..env(&a, to, id)
            };
            assert!(
                matches!(
                    mb.store(&again, None, &BIG, end).unwrap(),
                    StoreOutcome::Stored { .. }
                ),
                "{name}: {id}"
            );
        }
    }
}

#[test]
fn the_sender_budget_counts_purged_entries_for_an_hour_only() {
    // pairing-NEW-3: for a day, every half hour `a` fills its share of
    // `h`'s mailbox with envelopes of a 14-day lifetime, and `h` purges
    // its mailbox and allows `a` again. Purged entries end within the hour,
    // so the live entries stay within two rounds of the share: every push
    // is stored, and so is one to `c` at the end.
    for (name, mb) in backends() {
        let (a, h, c) = (dev(1), dev(2), dev(3));
        for d in [&a, &h, &c] {
            mb.register_device(d, NOW).unwrap();
        }
        mb.allow_peer(&h, &a, 10).unwrap();
        mb.allow_peer(&c, &a, 10).unwrap();
        let q = Quota {
            sender_items: 5,
            dedup_per_sender: 12,
            ..BIG
        };
        for round in 0..48 {
            let at = NOW + i64::from(round) * 30 * 60_000;
            mb.expire(at, 1000).unwrap();
            for i in 0..5 {
                let id = format!("h{round}-{i}");
                match mb.store(&long_env(&a, &h, &id, at), None, &q, at).unwrap() {
                    StoreOutcome::Stored { .. } => {}
                    other => panic!("{name}: round {round}, push {i} to h: {other:?}"),
                }
            }
            purge_and_return(mb.as_ref(), &h, &a, at);
        }
        let at = NOW + 24 * 3_600_000;
        mb.expire(at, 1000).unwrap();
        stored(&mb.store(&long_env(&a, &c, "c", at), None, &q, at).unwrap());
    }
}

#[test]
fn an_expired_entry_is_kept_an_hour_after_expiry_not_the_lifetime() {
    // pairing-NEW-3: the relay expires an envelope long before its stated
    // lifetime (30 days) ends. Its entry answers a re-push until an hour
    // after that expiry, however late the sweep runs, and then ends.
    for (name, mb) in backends() {
        let (a, b) = (dev(1), dev(2));
        mb.register_device(&a, NOW).unwrap();
        mb.register_device(&b, NOW).unwrap();
        mb.allow_peer(&b, &a, 10).unwrap();
        let first = NewEnvelope {
            dedup_until: NOW + 30 * 24 * 3_600_000,
            ..env(&a, &b, "1")
        };
        stored(&mb.store(&first, None, &BIG, NOW).unwrap());
        let end = first.expires_at + ACKED_DEDUP_KEEP_MS;
        // Swept ten minutes after the expiry: within the skew window the
        // same bytes are a duplicate.
        let swept = first.expires_at + 10 * 60_000;
        assert_eq!(mb.expire(swept, 1000).unwrap().len(), 1, "{name}");
        assert_eq!(
            mb.store(&first, None, &BIG, swept).unwrap(),
            StoreOutcome::Duplicate {
                expires_at: first.expires_at
            },
            "{name}"
        );
        // Still a duplicate just before the hour is over...
        mb.expire(end - 1, 1000).unwrap();
        assert!(
            matches!(
                mb.store(&first, None, &BIG, end - 1).unwrap(),
                StoreOutcome::Duplicate { .. }
            ),
            "{name}"
        );
        // ...and gone at it, 29 days before the lifetime ends.
        mb.expire(end, 1000).unwrap();
        let again = NewEnvelope {
            expires_at: end + 60_000,
            dedup_until: end + 120_000,
            ..env(&a, &b, "1")
        };
        stored(&mb.store(&again, None, &BIG, end).unwrap());
    }
}

#[test]
fn an_ack_or_a_purge_after_expiry_ends_the_entry_an_hour_after_the_expiry() {
    // pairing-NEW-3: an envelope acked or purged after its relay expiry but
    // before the sweep keeps its entry until an hour after the expiry, as
    // the sweep would have left it, not until an hour after the ack or purge.
    for (name, mb) in backends() {
        let (a, b, c) = (dev(1), dev(2), dev(3));
        for d in [&a, &b, &c] {
            mb.register_device(d, NOW).unwrap();
        }
        mb.allow_peer(&b, &a, 10).unwrap();
        mb.allow_peer(&c, &a, 10).unwrap();
        let long = |to, id| NewEnvelope {
            dedup_until: NOW + 30 * 24 * 3_600_000,
            ..env(&a, to, id)
        };
        let k = stored(&mb.store(&long(&b, "acked"), None, &BIG, NOW).unwrap());
        stored(&mb.store(&long(&c, "purged"), None, &BIG, NOW).unwrap());
        let expired_at = NOW + 60_000;
        // Half an hour after the expiry, with no sweep in between.
        let late = expired_at + 30 * 60_000;
        assert_eq!(mb.ack(&b, &[k], late).unwrap().len(), 1, "{name}");
        purge_and_return(mb.as_ref(), &c, &a, late);
        let end = expired_at + ACKED_DEDUP_KEEP_MS;
        mb.expire(end - 1, 1000).unwrap();
        for (to, id) in [(&b, "acked"), (&c, "purged")] {
            assert!(
                matches!(
                    mb.store(&env(&a, to, id), None, &BIG, end - 1).unwrap(),
                    StoreOutcome::Duplicate { .. }
                ),
                "{name}: {id}"
            );
        }
        mb.expire(end, 1000).unwrap();
        for (to, id) in [(&b, "acked"), (&c, "purged")] {
            let again = NewEnvelope {
                expires_at: end + 60_000,
                dedup_until: end + 120_000,
                ..env(&a, to, id)
            };
            assert!(
                matches!(
                    mb.store(&again, None, &BIG, end).unwrap(),
                    StoreOutcome::Stored { .. }
                ),
                "{name}: {id}"
            );
        }
    }
}

#[test]
fn an_expiry_never_extends_an_entry() {
    // The hour after expiry is a ceiling: an entry that ends sooner (here
    // 60 s after the expiry) still ends then.
    for (name, mb) in backends() {
        let (a, b) = (dev(1), dev(2));
        mb.register_device(&a, NOW).unwrap();
        mb.register_device(&b, NOW).unwrap();
        mb.allow_peer(&b, &a, 10).unwrap();
        let first = env(&a, &b, "1");
        stored(&mb.store(&first, None, &BIG, NOW).unwrap());
        assert_eq!(
            mb.expire(first.expires_at, 1000).unwrap().len(),
            1,
            "{name}"
        );
        mb.expire(first.dedup_until - 1, 1000).unwrap();
        assert!(
            matches!(
                mb.store(&first, None, &BIG, first.dedup_until - 1).unwrap(),
                StoreOutcome::Duplicate { .. }
            ),
            "{name}"
        );
        let end = first.dedup_until;
        mb.expire(end, 1000).unwrap();
        let again = NewEnvelope {
            expires_at: end + 60_000,
            dedup_until: end + 120_000,
            ..env(&a, &b, "1")
        };
        stored(&mb.store(&again, None, &BIG, end).unwrap());
    }
}

#[test]
fn acks_only_touch_the_acking_device() {
    for (name, mb) in backends() {
        let (a, b, c) = (dev(1), dev(2), dev(3));
        for d in [&a, &b, &c] {
            mb.register_device(d, NOW).unwrap();
        }
        mb.allow_peer(&b, &a, 10).unwrap();
        let k = stored(&mb.store(&env(&a, &b, "1"), None, &BIG, NOW).unwrap());
        assert!(mb.ack(&c, &[k], NOW).unwrap().is_empty(), "{name}");
        assert_eq!(mb.count(&b, NOW).unwrap(), 1, "{name}");
    }
}

#[test]
fn totals_count_every_mailbox_without_naming_one() {
    for (name, mb) in backends() {
        assert_eq!(
            mb.totals().unwrap(),
            super::MailboxTotals::default(),
            "{name}"
        );
        let (a, b, c) = (dev(1), dev(2), dev(3));
        for d in [&a, &b, &c] {
            mb.register_device(d, NOW).unwrap();
        }
        mb.allow_peer(&b, &a, 10).unwrap();
        mb.allow_peer(&c, &a, 10).unwrap();
        let first = stored(&mb.store(&env(&a, &b, "1"), None, &BIG, NOW).unwrap());
        stored(&mb.store(&env(&a, &b, "2"), None, &BIG, NOW).unwrap());
        stored(&mb.store(&env(&a, &c, "3"), None, &BIG, NOW).unwrap());
        let size = env(&a, &b, "1").raw.len() as u64;
        let t = mb.totals().unwrap();
        assert_eq!(
            t,
            super::MailboxTotals {
                devices: 3,
                items: 3,
                bytes: 3 * size,
                max_items: 2,
                max_bytes: 2 * size,
            },
            "{name}"
        );
        mb.ack(&b, &[first], NOW).unwrap();
        let t = mb.totals().unwrap();
        assert_eq!((t.items, t.bytes, t.max_items), (2, 2 * size, 1), "{name}");
    }
}
