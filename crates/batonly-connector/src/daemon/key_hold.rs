//! Which retired encryption keys of this device B keeps longer while a
//! paired device's pinned key can't be used
//! ([`PeerRecord::enc_key_invalid`]; connector.md § B: grant and revoke,
//! *A device that needs pairing again*).
//!
//! Such a device can't be sent this device's newer key, so it may still
//! seal to an older one: its newer key or its unpairing then still opens
//! here for longer. The hold is bounded:
//!
//! - **At most [`KEY_INVALID_HOLD_SECS`] (75 days) after the pin was first
//!   seen flagged** (wire meta [`KEY_INVALID_SINCE`]`<peer>`, written once
//!   and removed when the flag clears or the peer is forgotten). The
//!   device knows at most the key that was current then; that key is
//!   current up to 30 days more and kept at most 45 after, so a longer
//!   hold keeps nothing it could use.
//! - **Not for a device whose grant B revoked** (`batonly grant revoke`,
//!   the way out the warning names): B gave up on reaching it.
//!
//! One decision ([`retired_keys_kept`]) for the daemon (at start and at
//! each hourly housekeeping) and for B's other programs that load the
//! identity ([`retired_keys_kept_in`]: `batonly pair`, the grant offer),
//! so none of them prunes what another holds.

use std::collections::HashMap;
use std::path::Path;

use batonly_core::crypto::KeepPolicy;
use batonly_core::grant::GrantStatus;
use batonly_core::pairing::PeerRecord;
use batonly_core::types::{DeviceId, Timestamp, Uuid7};
use batonly_relay_client::device_dir::DataDir;

use super::wire::WireStore;
use crate::store::TaskStore;

/// Wire meta `key_invalid_since/<peer>`: when this device first saw
/// `<peer>`'s pinned encryption key unusable, in ms.
pub(super) const KEY_INVALID_SINCE: &str = "key_invalid_since/";

/// How long after a pin is first seen flagged the retired keys are held
/// for it: 75 days (the 30-day key lifetime plus the 45-day longest
/// retention).
pub const KEY_INVALID_HOLD_SECS: i64 = 75 * 86_400;

/// The wire meta key recording when `peer`'s pin was first seen flagged.
pub(super) fn since_key(peer: &DeviceId) -> String {
    format!("{KEY_INVALID_SINCE}{peer}")
}

/// Which retired keys to keep: every one ([`KeepPolicy::All`], up to 45
/// days after its retirement instead of 14) while some pin in `pins` is
/// flagged, was first seen flagged (`since`; a pin with no record counts
/// as flagged just now) less than [`KEY_INVALID_HOLD_SECS`] ago, and its
/// grant is not `revoked`; else the default.
pub(super) fn retired_keys_kept<'a>(
    pins: impl IntoIterator<Item = &'a PeerRecord>,
    since: &HashMap<DeviceId, Timestamp>,
    revoked: impl Fn(&DeviceId) -> bool,
    now: Timestamp,
) -> KeepPolicy {
    let holds = pins.into_iter().any(|p| {
        p.enc_key_invalid()
            && since
                .get(&p.device_id)
                .is_none_or(|t| now < t.plus_seconds(KEY_INVALID_HOLD_SECS))
            && !revoked(&p.device_id)
    });
    if holds {
        KeepPolicy::All
    } else {
        KeepPolicy::default()
    }
}

/// A row of [`KEY_INVALID_SINCE`]: its peer and time, if it parses.
fn parse_row(k: &str, v: &str) -> Option<(DeviceId, Timestamp)> {
    Some((
        k.strip_prefix(KEY_INVALID_SINCE)?
            .parse::<DeviceId>()
            .ok()?,
        Timestamp::from_unix_millis(v.parse::<i64>().ok()?),
    ))
}

/// The recorded times, by peer (a row that does not parse is left out:
/// its pin counts as flagged just now).
fn read_since(wire: &WireStore) -> HashMap<DeviceId, Timestamp> {
    match wire.meta_prefixed(KEY_INVALID_SINCE) {
        Ok(rows) => rows.iter().filter_map(|(k, v)| parse_row(k, v)).collect(),
        Err(e) => {
            batonly_core::elog!("batonly-connector: reading when pins were flagged: {e}");
            HashMap::new()
        }
    }
}

/// Record `now` for each flagged pin in `pins` with no record yet, and
/// remove every other record (its flag cleared, it was forgotten, or the
/// row does not parse). The records then, for [`retired_keys_kept`]. The
/// daemon only: it owns the wire store.
pub(super) fn note_flagged<'a>(
    wire: &WireStore,
    pins: impl IntoIterator<Item = &'a PeerRecord>,
    now: Timestamp,
) -> HashMap<DeviceId, Timestamp> {
    let flagged: Vec<&DeviceId> = pins
        .into_iter()
        .filter(|p| p.enc_key_invalid())
        .map(|p| &p.device_id)
        .collect();
    let rows = wire.meta_prefixed(KEY_INVALID_SINCE).unwrap_or_else(|e| {
        batonly_core::elog!("batonly-connector: reading when pins were flagged: {e}");
        Vec::new()
    });
    let mut since = HashMap::new();
    for (k, v) in rows {
        match parse_row(&k, &v) {
            Some((id, at)) if flagged.contains(&&id) => {
                since.insert(id, at);
            }
            _ => {
                if let Err(e) = wire.delete_meta(&k) {
                    batonly_core::elog!("batonly-connector: {e}");
                }
            }
        }
    }
    for id in flagged {
        if !since.contains_key(id) {
            match wire.set_meta(&since_key(id), &now.unix_millis().to_string()) {
                Ok(()) => {
                    since.insert(id.clone(), now);
                }
                Err(e) => batonly_core::elog!("batonly-connector: {e}"),
            }
        }
    }
    since
}

/// Whether `peer`'s current grant (wire meta `grant/<peer>`) is stored
/// revoked.
pub(super) fn grant_revoked(wire: &WireStore, store: &TaskStore, peer: &DeviceId) -> bool {
    wire.meta(&format!("grant/{peer}"))
        .ok()
        .flatten()
        .and_then(|id| id.parse::<Uuid7>().ok())
        .and_then(|id| store.grant(&id).ok().flatten())
        .is_some_and(|g| g.status == GrantStatus::Revoked)
}

/// [`retired_keys_kept`] as the connector on `data_dir` decides it, for
/// another program loading this device's identity there (`batonly pair`,
/// the grant offer): the pins on disk, and the connector's records read
/// without changing them. The default on a directory the connector never
/// ran on; every retired key ([`KeepPolicy::All`]) when a flagged pin's
/// records can't be read, rather than one the connector holds deleted.
#[must_use]
pub fn retired_keys_kept_in(data_dir: &Path, now: Timestamp) -> KeepPolicy {
    let cdir = super::connector_dir(data_dir);
    let wire_path = cdir.join("wire.sqlite");
    if !wire_path.exists() {
        return KeepPolicy::default();
    }
    let (stored, _) = DataDir::new(data_dir).load_peers();
    if !stored.iter().any(|p| p.record.enc_key_invalid()) {
        return KeepPolicy::default();
    }
    let wire = match WireStore::open(&wire_path) {
        Ok(w) => w,
        Err(e) => {
            batonly_core::elog!(
                "batonly: reading the connector's records: {e}; keeping every retired key"
            );
            return KeepPolicy::All;
        }
    };
    // No task store (or an unreadable one): no grant counts as revoked.
    let store = super::task_store_read_only(&cdir).ok().flatten();
    retired_keys_kept(
        stored.iter().map(|p| &p.record),
        &read_since(&wire),
        |p| store.as_ref().is_some_and(|s| grant_revoked(&wire, s, p)),
        now,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use batonly_core::crypto::{DeviceKey, EncKeyStatement, EncryptionSecret};
    use batonly_core::grant::Grant;
    use batonly_core::pairing::{Role, SafetyCode};
    use serde_json::Value;

    const DAY: i64 = 86_400;

    fn peer(seed: u8, enc_pk: &[u8; 32]) -> PeerRecord {
        let key = DeviceKey::from_seed(&[seed; 32]);
        PeerRecord {
            device_id: key.device_id(),
            name: None,
            enc_key: EncKeyStatement::sign(&key, enc_pk, Timestamp::now()),
            relay: "wss://relay.example".into(),
            versions: vec![1],
            features: Vec::new(),
            paired_at: Timestamp::now(),
            safety_code: SafetyCode::from_hash(&[0; 64]),
            safety_code_verified: true,
            safety_code_version: 2,
            safety_code_verified_at: None,
            role: Role::Inviter,
            own_device: false,
            joined_by_link: false,
        }
    }

    fn good(seed: u8) -> PeerRecord {
        peer(seed, &EncryptionSecret::generate().unwrap().public_key())
    }

    /// As an earlier build may have pinned it.
    fn flagged(seed: u8) -> PeerRecord {
        peer(seed, &[0u8; 32])
    }

    fn never(_: &DeviceId) -> bool {
        false
    }

    /// While a pin's key can't be used, every retired key of this device
    /// is kept up to 45 days (that device may still seal to one); with
    /// only usable pins, the usual 14.
    #[test]
    fn retired_keys_are_kept_longer_while_a_pin_is_flagged() {
        use batonly_core::crypto::{ENC_KEY_KEPT_RETENTION_SECS, ENC_KEY_RETENTION_SECS};
        let now = Timestamp::now();
        let (ok, weak) = (good(7), flagged(8));
        let none = HashMap::new();
        assert_eq!(
            retired_keys_kept([&ok], &none, never, now),
            KeepPolicy::default()
        );
        // No record yet: flagged just now.
        assert_eq!(
            retired_keys_kept([&ok, &weak], &none, never, now),
            KeepPolicy::All
        );
        // What the ring then keeps: a key retired 20 days ago.
        let dev = DeviceKey::from_seed(&[1; 32]);
        let t0 = Timestamp::from_unix_seconds(1_800_000_000);
        let after = t0.plus_seconds(ENC_KEY_RETENTION_SECS.midpoint(ENC_KEY_KEPT_RETENTION_SECS));
        for (policy, kept) in [(KeepPolicy::default(), 0), (KeepPolicy::All, 1)] {
            let mut ring = batonly_core::crypto::EncKeyRing::generate(&dev, t0).unwrap();
            ring.rotate_to(&dev, EncryptionSecret::generate().unwrap(), t0)
                .unwrap();
            ring.keep(policy);
            ring.prune(after).unwrap();
            assert_eq!(ring.retired().len(), kept);
        }
    }

    /// A fresh flag holds; one first seen 75 days ago or more no longer
    /// does; a revoked grant ends the hold for that device only.
    #[test]
    fn the_hold_ends_after_75_days_or_with_a_revoked_grant() {
        let now = Timestamp::from_unix_seconds(1_800_000_000);
        let (a, b) = (flagged(8), flagged(9));
        let at = |days: i64| HashMap::from([(a.device_id.clone(), now.plus_seconds(-days * DAY))]);
        assert_eq!(retired_keys_kept([&a], &at(1), never, now), KeepPolicy::All);
        assert_eq!(
            retired_keys_kept([&a], &at(74), never, now),
            KeepPolicy::All
        );
        assert_eq!(
            retired_keys_kept([&a], &at(75), never, now),
            KeepPolicy::default()
        );
        assert_eq!(
            retired_keys_kept([&a], &at(200), never, now),
            KeepPolicy::default()
        );
        // Its grant revoked: no hold for it, however fresh the flag.
        let revoked_a = |p: &DeviceId| p == &a.device_id;
        assert_eq!(
            retired_keys_kept([&a], &at(1), revoked_a, now),
            KeepPolicy::default()
        );
        // Another flagged device still holds.
        assert_eq!(
            retired_keys_kept([&a, &b], &at(1), revoked_a, now),
            KeepPolicy::All
        );
    }

    /// The time a pin was first seen flagged is written once, and removed
    /// when the flag clears or the peer is gone.
    #[test]
    fn the_flag_time_is_written_once_and_cleared() {
        let wire = WireStore::open_in_memory().unwrap();
        let t0 = Timestamp::from_unix_seconds(1_800_000_000);
        let (a, b, ok) = (flagged(8), flagged(9), good(7));
        let since = note_flagged(&wire, [&a, &ok], t0);
        assert_eq!(since, HashMap::from([(a.device_id.clone(), t0)]));
        // Later: still the first time.
        let later = t0.plus_seconds(DAY);
        let since = note_flagged(&wire, [&a, &b, &ok], later);
        assert_eq!(since[&a.device_id], t0);
        assert_eq!(since[&b.device_id], later);
        // `a` usable again, `b` forgotten: both records gone.
        let mut a_fixed = good(8);
        a_fixed.device_id = a.device_id.clone();
        let since = note_flagged(&wire, [&a_fixed, &ok], later);
        assert_eq!(since, HashMap::new());
        assert_eq!(wire.meta_prefixed(KEY_INVALID_SINCE).unwrap(), Vec::new());
        // Flagged again: a new first time.
        let again = later.plus_seconds(DAY);
        assert_eq!(note_flagged(&wire, [&a], again)[&a.device_id], again);
        // A row that does not parse is dropped.
        wire.set_meta(&format!("{KEY_INVALID_SINCE}junk"), "1")
            .unwrap();
        note_flagged(&wire, [&a], again);
        assert_eq!(wire.meta_prefixed(KEY_INVALID_SINCE).unwrap().len(), 1);
    }

    fn grant(requester: &DeviceId, status: GrantStatus) -> Grant {
        let v: Value = serde_json::from_str(include_str!(
            "../../../../docs/protocol/examples/grant.valid.json"
        ))
        .unwrap();
        let mut g = Grant::from_value(&v).unwrap();
        g.grant_id = crate::ids::new_id().parse().unwrap();
        g.requester = requester.clone();
        g.status = status;
        g
    }

    /// The peer's current grant, stored revoked, counts; an active one or
    /// none doesn't.
    #[test]
    fn a_revoked_current_grant_counts() {
        let wire = WireStore::open_in_memory().unwrap();
        let store = TaskStore::open_in_memory().unwrap();
        let (a, b, c) = (flagged(8), flagged(9), flagged(10));
        for (p, status) in [(&a, GrantStatus::Revoked), (&b, GrantStatus::Active)] {
            let g = grant(&p.device_id, status);
            store.put_grant(&g).unwrap();
            wire.set_meta(&format!("grant/{}", p.device_id), g.grant_id.as_str())
                .unwrap();
        }
        assert!(grant_revoked(&wire, &store, &a.device_id));
        assert!(!grant_revoked(&wire, &store, &b.device_id));
        assert!(!grant_revoked(&wire, &store, &c.device_id));
    }

    /// Another program's view of a connector directory: the default without
    /// a connector, the hold with a flagged pin, none once it is 75 days
    /// old or its grant is revoked.
    #[test]
    fn another_program_reads_the_same_decision() {
        let dir = tempfile::tempdir().unwrap();
        let dd = DataDir::new(dir.path());
        let now = Timestamp::now();
        let a = flagged(8);
        dd.save_peer(&batonly_relay_client::device_dir::StoredPeer {
            record: a.clone(),
            last_seq_sent: 0,
            last_seq_received: 0,
            seen: Vec::new(),
            peer_paired_at_ms: None,
        })
        .unwrap();
        // The connector never ran here.
        assert_eq!(retired_keys_kept_in(dir.path(), now), KeepPolicy::default());
        let cdir = super::super::connector_dir(dir.path());
        std::fs::create_dir_all(&cdir).unwrap();
        let wire = WireStore::open(&cdir.join("wire.sqlite")).unwrap();
        assert_eq!(retired_keys_kept_in(dir.path(), now), KeepPolicy::All);
        // First seen flagged 80 days ago.
        wire.set_meta(
            &since_key(&a.device_id),
            &now.plus_seconds(-80 * DAY).unix_millis().to_string(),
        )
        .unwrap();
        assert_eq!(retired_keys_kept_in(dir.path(), now), KeepPolicy::default());
        // Fresh again, with its grant revoked.
        wire.set_meta(&since_key(&a.device_id), &now.unix_millis().to_string())
            .unwrap();
        assert_eq!(retired_keys_kept_in(dir.path(), now), KeepPolicy::All);
        let store = TaskStore::open(&cdir.join("tasks.sqlite")).unwrap();
        let g = grant(&a.device_id, GrantStatus::Revoked);
        store.put_grant(&g).unwrap();
        wire.set_meta(&format!("grant/{}", a.device_id), g.grant_id.as_str())
            .unwrap();
        drop(store);
        assert_eq!(retired_keys_kept_in(dir.path(), now), KeepPolicy::default());
    }
}
