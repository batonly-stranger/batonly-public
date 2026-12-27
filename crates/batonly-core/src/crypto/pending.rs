//! A device key rotation's **pending** key, kept beside the current
//! identity until the rotation is promoted (#220;
//! [pairing.md § Key rotation](../../../../docs/protocol/pairing.md#key-rotation)).
//!
//! The rotating device makes a new device key and a new encryption key for
//! it, and keeps them in the key store under [`PENDING_ENTRY`], with the
//! same protection as the identity itself (the same [`KeyStore`]: `0600`
//! files or the OS key store). The current identity is not touched: the old
//! device key still authenticates to the relay and signs the rotation it
//! sends from the old ID.
//!
//! Before the rotation is queued for the first peer, the sender marks the
//! pending entry **sent** ([`DeviceIdentity::mark_rotation_sent`]). From
//! then on the pending key is never discarded, whatever the caller's own
//! state says: peers may already hold it. Only when the relay has accepted
//! every rotation push does the sender promote the pending key
//! (through [`OwnRotation::promote`](crate::pairing::own_rotation::OwnRotation::promote)):
//!
//! 1. the whole new identity (the new device key, the new encryption key as
//!    current, and the old encryption keys retired) is written to the
//!    pending entry, marked as promoting;
//! 2. the old identity entry is removed from the key store
//!    ([`KeyStore::shred`]; the overwrite is best effort): every peer treats
//!    the old device key as compromised from the rotation on, so it is not
//!    kept;
//! 3. the new identity is written as the identity, and read back;
//! 4. temporary files an interrupted write left are removed
//!    ([`KeyStore::shred_temp_files`]), then, only if that succeeded, the
//!    pending entry is removed the same way as in step 2 (W3). Neither
//!    failing fails the promotion (V3): the new identity is saved and read
//!    back by then. A pending entry kept beside the new identity is the
//!    leftover marker, so the next load tries the whole cleanup again. A
//!    temporary file the file store can't overwrite and remove counts as a
//!    failure (X1). While the marker is left, the next
//!    [`DeviceIdentity::begin_rotation`] is refused with a "try again"
//!    until the cleanup succeeds (X5): the safe direction, as a new
//!    rotation never starts beside a leftover. The refusal
//!    ([`CryptoError::RotationCleanup`]) and each load
//!    ([`Maintenance::rotation_cleanup`](super::Maintenance::rotation_cleanup))
//!    carry what the key store reported, such as how many temporary files
//!    are left and in which directory (Y1).
//!
//! Each step is safe to stop after. Loading the identity
//! ([`DeviceIdentity::load_or_create`]) finishes a promotion that was
//! marked in step 1 (an identity entry that step 2 left all zeros, or that
//! can't be read, counts as none then), and never makes a new identity
//! while a pending entry exists. The old **encryption** keys keep their
//! routine retention
//! ([`ENC_KEY_RETENTION_SECS`](super::ENC_KEY_RETENTION_SECS), up to
//! [`ENC_KEY_KEPT_RETENTION_SECS`](super::ENC_KEY_KEPT_RETENTION_SECS) when
//! asked), so envelopes sealed to them still open. Their statements are
//! re-signed by the new device key in the stored ring; they are never sent.
//!
//! While a rotation is pending, a routine encryption key rotation that
//! would make the promotion too large for the key store's entry is skipped
//! (V2, `routine_rotation_fits`). Meanwhile the current statement stays
//! expired and a new pairing refuses it, until the ring fits again: at
//! most 14 days, 45 if a key is kept (W4).
//!
//! What "removed" covers: the entry is gone from the key store, and a
//! file the store kept it in is overwritten before it is unlinked. Copies
//! outside that file are not reached: earlier writes replaced the file by
//! rename without zeroing the one replaced, and SSDs, copy-on-write file
//! systems, snapshots and backups can keep old blocks.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{
    CryptoError, DeviceIdentity, DeviceKey, EncKey, EncKeyRing, EncKeyStatement, EncryptionSecret,
    IDENTITY_ENTRY, KeyStore, KeyStoreError, MAX_IDENTITY_ENTRY_BYTES, StoredRing, decode_fixed,
    zeroizing_string,
};
use crate::types::{DeviceId, Timestamp, b64u_encode};

/// Key store entry of a pending device key rotation.
pub const PENDING_ENTRY: &str = "identity-pending";

/// The pending key of a device key rotation: the new device key with its
/// encryption key, the device ID it replaces and the rotation's `at`.
#[derive(Debug)]
pub struct PendingRotation {
    /// The device ID being replaced (the current identity's, until
    /// promotion).
    pub old: DeviceId,
    /// The rotation's time (`at` in the `rotate` object), and the
    /// `created_at` of the new key's encryption key statement.
    pub at: Timestamp,
    /// The new device key and its encryption keys. Before promotion its
    /// ring holds only the new encryption key.
    pub identity: DeviceIdentity,
    /// Set once the sender confirmed promotion: from here the rotation only
    /// finishes, it is never discarded.
    promoting: bool,
    /// Set before the rotation is queued for the first peer: from here the
    /// pending key is never discarded.
    sent: bool,
}

impl PendingRotation {
    /// The new device ID.
    #[must_use]
    pub fn new_id(&self) -> DeviceId {
        self.identity.device.device_id()
    }

    /// The new key's encryption key statement, signed by the new key: the
    /// `enc_key` of the rotation.
    #[must_use]
    pub fn enc_key(&self) -> &EncKeyStatement {
        self.identity.enc_keys.current_statement()
    }

    /// Whether promotion has started (it is then finished, never undone).
    #[must_use]
    pub fn promoting(&self) -> bool {
        self.promoting
    }

    /// Whether the rotation was marked sent
    /// ([`DeviceIdentity::mark_rotation_sent`]): it may be queued for a
    /// peer, so the pending key is never discarded.
    #[must_use]
    pub fn sent(&self) -> bool {
        self.sent
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredPending {
    v: u8,
    old: DeviceId,
    at: Timestamp,
    #[serde(with = "zeroizing_string")]
    device_seed: Zeroizing<String>,
    enc_keys: StoredRing,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    promoting: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    sent: bool,
}

fn rotation(why: &'static str) -> CryptoError {
    CryptoError::Rotation(why)
}

fn load_pending(store: &dyn KeyStore) -> Result<Option<PendingRotation>, CryptoError> {
    let Some(bytes) = store.get(PENDING_ENTRY)? else {
        return Ok(None);
    };
    // A removal cut short between its overwrite and its unlink: nothing
    // is pending ([`settle_unlocked`] removes what is left).
    if bytes.iter().all(|&b| b == 0) {
        return Ok(None);
    }
    let stored: StoredPending = serde_json::from_slice(&bytes)
        .map_err(|_| CryptoError::Malformed("stored pending rotation"))?;
    if stored.v != 1 {
        return Err(CryptoError::Malformed("stored pending rotation version"));
    }
    let seed = decode_fixed::<32>(&stored.device_seed, "stored device key")?;
    let device = DeviceKey::from_seed(&seed);
    let enc_keys = EncKeyRing::from_stored(stored.enc_keys, &device.device_id())?;
    if device.device_id() == stored.old {
        return Err(CryptoError::Malformed("stored pending rotation"));
    }
    Ok(Some(PendingRotation {
        old: stored.old,
        at: stored.at,
        identity: DeviceIdentity { device, enc_keys },
        promoting: stored.promoting,
        sent: stored.sent,
    }))
}

/// The stored form of `p`, as [`save_pending`] writes it.
fn pending_bytes(p: &PendingRotation) -> Zeroizing<Vec<u8>> {
    let stored = StoredPending {
        v: 1,
        old: p.old.clone(),
        at: p.at,
        device_seed: Zeroizing::new(b64u_encode(*p.identity.device.seed())),
        enc_keys: p.identity.enc_keys.to_stored(),
        promoting: p.promoting,
        sent: p.sent,
    };
    // Pre-sized so serialisation does not reallocate and leave copies of
    // the secrets behind.
    let mut out = Zeroizing::new(Vec::with_capacity(
        2048 * (2 + p.identity.enc_keys.retired.len()),
    ));
    serde_json::to_writer(&mut *out, &stored).expect("pending rotation serialises");
    out
}

fn save_pending(store: &dyn KeyStore, p: &PendingRotation) -> Result<(), CryptoError> {
    store.put(PENDING_ENTRY, &pending_bytes(p))?;
    Ok(())
}

/// When the old current encryption key retires at promotion: the latest of
/// `now`, the rotation's `at` and the newest time in the old ring, so a
/// clock that stepped back never blocks a promotion whose pushes were
/// accepted, and the ring's times never go backwards (F6).
fn retired_at(old: &DeviceIdentity, pending: &PendingRotation, now: Timestamp) -> Timestamp {
    std::cmp::max(std::cmp::max(now, pending.at), old.enc_keys.newest_time())
}

fn copy_secret(k: &EncKey) -> EncryptionSecret {
    EncryptionSecret::from_bytes(*k.secret.to_bytes())
}

/// The identity after the rotation: the pending key's device key and
/// encryption key, with the old encryption keys retired at `retired_at`
/// (the old current one) or as they were, re-signed by the new device key.
fn merged(
    old: &DeviceIdentity,
    pending: &PendingRotation,
    retired_at: Timestamp,
) -> DeviceIdentity {
    let device = DeviceKey::from_seed(&pending.identity.device.seed());
    let current = &pending.identity.enc_keys.current;
    let resign = |k: &EncKey, at: Timestamp| EncKey {
        statement: EncKeyStatement::sign(&device, &k.secret.public_key(), k.statement.created_at),
        secret: copy_secret(k),
        retired_at: Some(at),
    };
    let mut retired: Vec<EncKey> = old
        .enc_keys
        .retired
        .iter()
        .filter_map(|k| k.retired_at.map(|at| resign(k, at)))
        .collect();
    retired.push(resign(&old.enc_keys.current, retired_at));
    // Not pruned here: the next load or maintenance prunes with the
    // caller's keep policy, which may hold a key past 14 days.
    let ring = EncKeyRing {
        current: EncKey {
            secret: copy_secret(current),
            statement: current.statement.clone(),
            retired_at: None,
        },
        retired,
        kept: super::KeepPolicy::default(),
    };
    DeviceIdentity {
        device,
        enc_keys: ring,
    }
}

/// The size of the largest entry a promotion of `pending` over `current`
/// at `now` writes: the pending entry marked promoting, which holds the
/// whole new identity and more. (A routine encryption key rotation of the
/// current identity before promotion adds one key, about 450 bytes; room
/// for it is not reserved here. Instead the routine rotation is skipped
/// while a rotation is pending and the rotated ring would not fit
/// ([`routine_rotation_fits`], V2).)
fn promotion_bytes(current: &DeviceIdentity, pending: &PendingRotation, now: Timestamp) -> usize {
    let ready = PendingRotation {
        old: pending.old.clone(),
        at: pending.at,
        identity: merged(current, pending, retired_at(current, pending, now)),
        promoting: true,
        sent: true,
    };
    pending_bytes(&ready).len()
}

/// A copy of `id`, its secrets included (for a size check only).
fn copy_identity(id: &DeviceIdentity) -> DeviceIdentity {
    let key = |k: &EncKey| EncKey {
        secret: copy_secret(k),
        statement: k.statement.clone(),
        retired_at: k.retired_at,
    };
    DeviceIdentity {
        device: DeviceKey::from_seed(&id.device.seed()),
        enc_keys: EncKeyRing {
            current: key(&id.enc_keys.current),
            retired: id.enc_keys.retired.iter().map(key).collect(),
            kept: super::KeepPolicy::default(),
        },
    }
}

/// V2: whether a routine encryption key rotation of `current` at `now`
/// (already pruned) still leaves room for promoting the device key
/// rotation pending for it. True when no rotation is pending for
/// `current` (or one is already promoting, which no longer reads the
/// current ring). Under the store's lock.
///
/// W4: while the routine rotation is skipped, the current encryption key
/// statement stays expired, and a new pairing refuses it, until the ring
/// fits again: once the device key rotation is promoted, or once a retired
/// key passes its retention (at most 14 days, 45 if kept). Peers already
/// paired may still seal to the expired key.
pub(super) fn routine_rotation_fits(
    store: &dyn KeyStore,
    current: &DeviceIdentity,
    now: Timestamp,
) -> Result<bool, CryptoError> {
    let Some(pending) = load_pending(store)? else {
        return Ok(true);
    };
    if pending.promoting || pending.old != current.device.device_id() {
        return Ok(true);
    }
    let mut rotated = copy_identity(current);
    let secret = EncryptionSecret::generate()?;
    rotated.enc_keys.rotate_to(&rotated.device, secret, now)?;
    Ok(promotion_bytes(&rotated, &pending, now) <= MAX_IDENTITY_ENTRY_BYTES)
}

/// The identity entry during a promotion (F1): an entry that is all zeros
/// (a removal cut short between its overwrite and its unlink) or that
/// can't be read counts as none, since the promoting pending entry holds
/// the whole new identity. So does the OS key store's report that the
/// identity it held is gone ([`KeyStoreError::IdentityMissing`], V3): the
/// promoting entry is a confirmed replacement for it. Other key store
/// errors still fail.
fn identity_while_promoting(store: &dyn KeyStore) -> Result<Option<DeviceIdentity>, CryptoError> {
    let bytes = match store.get(IDENTITY_ENTRY) {
        Ok(Some(b)) => b,
        Ok(None) | Err(KeyStoreError::IdentityMissing) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if bytes.iter().all(|&b| b == 0) {
        return Ok(None);
    }
    Ok(DeviceIdentity::parse_stored(&bytes).ok())
}

/// Steps 2 to 4 of a promotion marked in the pending entry, under the
/// store's lock: idempotent from any point.
///
/// Returns the new identity, and what the cleanup left
/// ([`clean_up_after_promotion`]).
fn finish_promotion(
    store: &dyn KeyStore,
    pending: &PendingRotation,
) -> Result<(DeviceIdentity, Option<String>), CryptoError> {
    let new = pending.new_id();
    match identity_while_promoting(store)? {
        Some(id) if id.device.device_id() == new => {}
        Some(id) if id.device.device_id() != pending.old => {
            return Err(rotation(
                "the key store holds an identity this rotation does not replace",
            ));
        }
        // The old identity, or none (stopped in or after step 2).
        _ => {
            store.shred(IDENTITY_ENTRY)?;
            pending.identity.save_unlocked(store)?;
        }
    }
    // Read back before the pending entry, the only other copy, goes (F2).
    let saved =
        DeviceIdentity::load_unlocked(store)?.ok_or(rotation("the new identity did not save"))?;
    if saved.device.device_id() != new
        || saved.enc_keys.current_statement() != pending.identity.enc_keys.current_statement()
    {
        return Err(rotation(
            "the identity read back is not the one the rotation promotes",
        ));
    }
    // V3: the new identity is saved and verified, so cleanup is not
    // fatal. What is left is tried again on the next load.
    let cleanup = clean_up_after_promotion(store);
    Ok((saved, cleanup))
}

/// Step 4 of a promotion, once the new identity is saved and read back:
/// remove the temporary files an interrupted write left, and only once
/// that succeeded, the pending entry (W3). If the temporary files can't be
/// removed, the pending entry is kept as the leftover marker: beside the
/// new identity it reads as a finished promotion (promoting, or naming the
/// identity as its new key), so the next load retries both. Neither failing
/// is an error (V3): what the key store reported is returned instead, for
/// the caller to show (Y1; the store's error text names counts and paths,
/// never key material).
fn clean_up_after_promotion(store: &dyn KeyStore) -> Option<String> {
    if let Err(e) = store.shred_temp_files() {
        return Some(format!(
            "leftover temporary key files were not removed: {e}"
        ));
    }
    store
        .shred(PENDING_ENTRY)
        .err()
        .map(|e| format!("the pending entry was not removed: {e}"))
}

/// Run before the identity is loaded, under the store's lock: finish a
/// promotion that was confirmed, drop a pending entry a finished
/// promotion left, and refuse (never create a new identity) when the
/// identity is missing while a rotation is pending.
///
/// Returns what a finished promotion's cleanup left, if it is still not
/// done (Y1; see [`clean_up_after_promotion`]).
pub(super) fn settle_unlocked(store: &dyn KeyStore) -> Result<Option<String>, CryptoError> {
    if store
        .get(PENDING_ENTRY)?
        .is_some_and(|b| b.iter().all(|&x| x == 0))
    {
        // A pending entry is removed only beside an identity (after a
        // promotion wrote and read back the new one, or on a discard).
        if store.get(IDENTITY_ENTRY)?.is_none() {
            return Err(rotation(
                "the device identity is missing while a device key rotation was being removed; \
                 restore the key store, or pair again from a new data directory",
            ));
        }
        // V3: not fatal; tried again on the next load.
        let _ = store.delete(PENDING_ENTRY);
        return Ok(None);
    }
    let Some(pending) = load_pending(store)? else {
        return Ok(None);
    };
    if pending.promoting {
        let (_, cleanup) = finish_promotion(store, &pending)?;
        return Ok(cleanup);
    }
    match DeviceIdentity::load_unlocked(store)? {
        None => Err(rotation(
            "the device identity is missing while a device key rotation is pending; \
             restore the key store, or pair again from a new data directory",
        )),
        // What a finished promotion left behind (V3: its removal is not
        // fatal; tried again on the next load; W3: after the temporary
        // files).
        Some(id) if id.device.device_id() == pending.new_id() => {
            Ok(clean_up_after_promotion(store))
        }
        // Waiting for the sender (or another identity's leftover, which
        // `begin_rotation` refuses to build on).
        Some(_) => Ok(None),
    }
}

impl DeviceIdentity {
    /// Start a device key rotation of the identity in `store`, or return
    /// the one already pending for it (after a restart, the same new key).
    ///
    /// A new pending key is a new device key and a new encryption key whose
    /// statement it signs, created at `now`, which becomes the rotation's
    /// `at`. The current identity is not changed.
    ///
    /// `relay_now` is the relay's clock (its `hello` time) as the caller
    /// read it just before. Peers refuse a rotation dated more than 5
    /// minutes ahead of their clock, so a rotation whose `at` is more than
    /// 5 minutes ahead of the relay's is refused here, before anything is
    /// sent (a pending key reused after a restart keeps its `at`, and is
    /// checked again). The check is one-sided: it can't see a peer whose
    /// own clock is behind the relay's (F5; the residual is in
    /// mvp-decisions.md). Pushes again happen only before promotion, for
    /// peers whose push the relay has not accepted, on a session
    /// authenticated as the old ID. After promotion a peer learns the new
    /// key only from the push the relay already accepted; a peer that
    /// refuses it (its clock more than 5 minutes behind) or never fetches
    /// it within its TTL is cut off, and the two pair again.
    ///
    /// Once the rotation was marked sent
    /// ([`mark_rotation_sent`](Self::mark_rotation_sent)) it only goes
    /// forward: the pending key is returned as it is, without these checks.
    ///
    /// # Errors
    ///
    /// [`CryptoError::ClockBehind`] when `now` is not after the newest time
    /// in the current key ring (a later rotation must be dated after the
    /// one before it); [`CryptoError::ClockAhead`] when `at` is more than 5
    /// minutes after `relay_now`; [`CryptoError::RotationTooLarge`] when the
    /// identity after promotion would be more than
    /// [`MAX_IDENTITY_ENTRY_BYTES`]; [`CryptoError::Rotation`] when there
    /// is no identity, or a pending entry belongs to another identity;
    /// [`CryptoError::RotationCleanup`] when the previous rotation's
    /// pending entry is still left beside the identity ("try again" until
    /// its cleanup succeeds, X5), naming what the key store reported (Y1;
    /// [`CryptoError::Rotation`] if it reported nothing); key store
    /// errors. Nothing is written when it fails.
    pub fn begin_rotation(
        store: &dyn KeyStore,
        now: Timestamp,
        relay_now: Timestamp,
    ) -> Result<PendingRotation, CryptoError> {
        let _lock = store.lock()?;
        let cleanup = settle_unlocked(store)?;
        let current =
            Self::load_unlocked(store)?.ok_or(rotation("there is no device identity to rotate"))?;
        let old = current.device.device_id();
        let (pending, is_new) = match load_pending(store)? {
            Some(p) if p.old == old => (p, false),
            Some(p) if p.new_id() == old => {
                return Err(match cleanup {
                    Some(cause) => CryptoError::RotationCleanup(format!(
                        "the previous rotation's pending entry is not removed yet ({cause}); \
                         fix that and try again"
                    )),
                    None => rotation(
                        "the previous rotation's pending entry is not removed yet; try again",
                    ),
                });
            }
            Some(_) => {
                return Err(rotation(
                    "a pending rotation in the key store belongs to another identity",
                ));
            }
            None => {
                if now <= current.enc_keys.newest_time() {
                    return Err(CryptoError::ClockBehind);
                }
                let device = DeviceKey::generate()?;
                let enc_keys = EncKeyRing::generate(&device, now)?;
                let p = PendingRotation {
                    old,
                    at: now,
                    identity: Self { device, enc_keys },
                    promoting: false,
                    sent: false,
                };
                (p, true)
            }
        };
        if pending.sent {
            return Ok(pending);
        }
        if pending.at > relay_now.plus_seconds(crate::pairing::SKEW_SECS) {
            return Err(CryptoError::ClockAhead);
        }
        if promotion_bytes(&current, &pending, now) > MAX_IDENTITY_ENTRY_BYTES {
            return Err(CryptoError::RotationTooLarge);
        }
        if is_new {
            save_pending(store, &pending)?;
        }
        Ok(pending)
    }

    /// The rotation pending for the identity in `store`, if any (read only;
    /// a confirmed promotion is finished first).
    ///
    /// # Errors
    ///
    /// [`CryptoError::Rotation`] when the pending entry belongs to another
    /// identity; key store errors.
    pub fn pending_rotation(store: &dyn KeyStore) -> Result<Option<PendingRotation>, CryptoError> {
        let _lock = store.lock()?;
        settle_unlocked(store)?;
        let Some(p) = load_pending(store)? else {
            return Ok(None);
        };
        match Self::load_unlocked(store)? {
            Some(id) if id.device.device_id() == p.old => Ok(Some(p)),
            // A finished promotion whose cleanup did not finish (V3):
            // nothing is pending.
            Some(id) if id.device.device_id() == p.new_id() => Ok(None),
            _ => Err(rotation(
                "a pending rotation in the key store belongs to another identity",
            )),
        }
    }

    /// The device ID of the identity the key store holds now, read only
    /// (nothing is created, rotated or pruned). `None` when there is none.
    /// For a running process to check that the key it holds is still the
    /// store's (#279: after a promotion the old process holds the old key).
    ///
    /// # Errors
    ///
    /// Key store errors, [`CryptoError::Malformed`] for a corrupt entry.
    pub fn stored_device_id(store: &dyn KeyStore) -> Result<Option<DeviceId>, CryptoError> {
        let _lock = store.lock()?;
        Ok(Self::load_unlocked(store)?.map(|id| id.device.device_id()))
    }

    /// Mark the pending rotation to `new` as sent, durably, before it is
    /// queued for the first peer (F4). From then on it is never discarded,
    /// even by a caller that lost its own state. Marking it again is not an
    /// error. Returns the pending rotation, marked.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Rotation`] when nothing is pending for `new`, or the
    /// pending entry belongs to another identity; key store errors.
    pub fn mark_rotation_sent(
        store: &dyn KeyStore,
        new: &DeviceId,
    ) -> Result<PendingRotation, CryptoError> {
        let _lock = store.lock()?;
        settle_unlocked(store)?;
        let Some(mut p) = load_pending(store)? else {
            return Err(rotation("no rotation to this key is pending"));
        };
        if &p.new_id() != new {
            return Err(rotation("the pending rotation is to another key"));
        }
        match Self::load_unlocked(store)? {
            Some(id) if id.device.device_id() == p.old => {}
            _ => {
                return Err(rotation(
                    "a pending rotation in the key store belongs to another identity",
                ));
            }
        }
        if !p.sent {
            p.sent = true;
            save_pending(store, &p)?;
        }
        Ok(p)
    }

    /// Throw away the pending rotation to `new`: removed from the key
    /// store, overwrite best effort ([`KeyStore::shred`]). Only before it
    /// was marked sent. Discarding a rotation that is not there is not an
    /// error. Public through
    /// [`OwnRotation::discard`](crate::pairing::own_rotation::OwnRotation::discard),
    /// which checks the caller's state too.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Rotation`] when the pending key is another one, it
    /// was marked sent, or promotion has started; key store errors.
    pub(crate) fn discard_rotation(
        store: &dyn KeyStore,
        new: &DeviceId,
    ) -> Result<(), CryptoError> {
        let _lock = store.lock()?;
        let Some(p) = load_pending(store)? else {
            return Ok(());
        };
        if &p.new_id() != new {
            return Err(rotation("the pending rotation is to another key"));
        }
        if p.promoting {
            return Err(rotation("the rotation is being promoted"));
        }
        if p.sent {
            return Err(rotation(
                "the rotation was marked sent; it is finished, never discarded",
            ));
        }
        store.shred(PENDING_ENTRY)?;
        Ok(())
    }

    /// Make the pending key to `new` the device's identity, and remove the
    /// old device key from the key store (overwrite best effort). Call it
    /// only once the relay has accepted the rotation push to every peer:
    /// public through
    /// [`OwnRotation::promote`](crate::pairing::own_rotation::OwnRotation::promote),
    /// which checks that. Returns the new identity. Running it again after
    /// it finished (or after loading finished it) returns the identity.
    ///
    /// The old current encryption key retires at the latest of `now`, the
    /// rotation's `at` and the newest time in the ring, so a clock that
    /// stepped back does not block it.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Rotation`] when nothing is pending for `new` and the
    /// identity is not `new`, or the store holds another identity; key
    /// store errors.
    pub(crate) fn promote_rotation(
        store: &dyn KeyStore,
        new: &DeviceId,
        now: Timestamp,
    ) -> Result<Self, CryptoError> {
        let _lock = store.lock()?;
        // A promotion stopped part way is finished (and what it left
        // removed) before anything else.
        settle_unlocked(store)?;
        let Some(mut pending) = load_pending(store)? else {
            return match Self::load_unlocked(store)? {
                Some(id) if &id.device.device_id() == new => Ok(id),
                _ => Err(rotation("no rotation to this key is pending")),
            };
        };
        if &pending.new_id() != new {
            return Err(rotation("the pending rotation is to another key"));
        }
        if pending.promoting {
            return finish_promotion(store, &pending).map(|(id, _)| id);
        }
        let old = match Self::load_unlocked(store)? {
            Some(id) if id.device.device_id() == pending.old => id,
            Some(id) if &id.device.device_id() == new => {
                // V3: not fatal; tried again on the next load.
                let _ = clean_up_after_promotion(store);
                return Ok(id);
            }
            _ => {
                return Err(rotation(
                    "the key store holds an identity this rotation does not replace",
                ));
            }
        };
        let identity = merged(&old, &pending, retired_at(&old, &pending, now));
        pending.identity = identity;
        pending.promoting = true;
        // Step 1: from here the promotion is finished, never undone. If
        // this write fails (a store that refuses the size, say), nothing
        // has changed.
        save_pending(store, &pending)?;
        finish_promotion(store, &pending).map(|(id, _)| id)
    }
}

/// Test helpers shared with the rotation state's tests.
#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use zeroize::Zeroizing;

    use super::super::{KeyStore, KeyStoreError, StoreLock};

    /// A key store that stops working at its `fail_at`-th write, as if the
    /// process stopped there: that write and every later one fail, and
    /// nothing is written. Writes are `put`, `delete`, `shred_temp_files`
    /// and each half of `shred`, which, like `FileKeyStore::shred`, first
    /// overwrites the entry with zeros and then removes it. Reads always
    /// work.
    pub(crate) struct FailingStore<'a> {
        inner: &'a dyn KeyStore,
        writes: AtomicUsize,
        fail_at: usize,
    }

    impl<'a> FailingStore<'a> {
        pub(crate) fn new(inner: &'a dyn KeyStore, fail_at: usize) -> Self {
            Self {
                inner,
                writes: AtomicUsize::new(0),
                fail_at,
            }
        }

        /// Writes tried so far, the failing ones included.
        pub(crate) fn writes(&self) -> usize {
            self.writes.load(Ordering::SeqCst)
        }

        fn write(&self) -> Result<(), KeyStoreError> {
            let n = self.writes.fetch_add(1, Ordering::SeqCst) + 1;
            if n >= self.fail_at {
                return Err(KeyStoreError::Io("stopped (test)".into()));
            }
            Ok(())
        }
    }

    impl KeyStore for FailingStore<'_> {
        fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
            self.inner.get(name)
        }

        fn put(&self, name: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
            self.write()?;
            self.inner.put(name, secret)
        }

        fn delete(&self, name: &str) -> Result<(), KeyStoreError> {
            self.write()?;
            self.inner.delete(name)
        }

        fn shred(&self, name: &str) -> Result<(), KeyStoreError> {
            if let Some(b) = self.inner.get(name)? {
                self.write()?;
                self.inner.put(name, &vec![0u8; b.len()])?;
            }
            self.write()?;
            self.inner.delete(name)
        }

        fn shred_temp_files(&self) -> Result<usize, KeyStoreError> {
            self.write()?;
            self.inner.shred_temp_files()
        }

        fn lock(&self) -> Result<StoreLock<'_>, KeyStoreError> {
            self.inner.lock()
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use super::super::FileKeyStore;
    use super::super::{
        ENC_KEY_KEPT_RETENTION_SECS, ENC_KEY_LIFETIME_SECS, ENC_KEY_RETENTION_SECS, KeepPolicy,
        KeyId, MemoryKeyStore, rotation_due,
    };
    use super::test_support::FailingStore;
    use super::*;

    fn t0() -> Timestamp {
        "2026-11-23T10:00:00Z".parse().unwrap()
    }

    /// The device seed an entry holds, if any (never printed).
    fn seed_of(store: &dyn KeyStore, entry: &str) -> Option<Zeroizing<String>> {
        store.get(entry).unwrap().map(|b| {
            let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
            Zeroizing::new(v["device_seed"].as_str().unwrap().to_owned())
        })
    }

    /// Whether an entry holds this device seed (a boolean, so a failing
    /// assertion prints no key material).
    fn holds_seed(store: &dyn KeyStore, entry: &str, seed: &str) -> bool {
        seed_of(store, entry).is_some_and(|s| s.as_str() == seed)
    }

    /// A rotation as the sender starts it, with the relay's clock agreeing.
    fn begin(store: &dyn KeyStore, now: Timestamp) -> Result<PendingRotation, CryptoError> {
        DeviceIdentity::begin_rotation(store, now, now)
    }

    fn copy(from: &MemoryKeyStore) -> MemoryKeyStore {
        let s = MemoryKeyStore::default();
        for e in [IDENTITY_ENTRY, PENDING_ENTRY] {
            if let Some(b) = from.get(e).unwrap() {
                s.put(e, &b).unwrap();
            }
        }
        s
    }

    #[test]
    fn a_pending_key_sits_beside_the_identity_and_is_reused() {
        let store = MemoryKeyStore::default();
        let (id, _) = DeviceIdentity::load_or_create(&store, t0()).unwrap();
        let before = store.get(IDENTITY_ENTRY).unwrap().unwrap();
        let at = t0().plus_seconds(60);
        let p = begin(&store, at).unwrap();
        assert_eq!(p.old, id.device.device_id());
        assert_ne!(p.new_id(), p.old);
        assert_eq!(p.at, at);
        assert_eq!(p.enc_key().device_id, p.new_id());
        assert_eq!(p.enc_key().created_at, at);
        assert!(!p.promoting());
        assert!(!p.sent());
        // The identity is untouched (compared by hash: it is secret).
        let hash = |b: &[u8]| super::super::blake2b256(&[b]);
        assert_eq!(
            hash(&store.get(IDENTITY_ENTRY).unwrap().unwrap()),
            hash(&before)
        );
        // A restart (later) reuses the same pending key and `at`.
        let again = begin(&store, at.plus_seconds(3600)).unwrap();
        assert_eq!(again.new_id(), p.new_id());
        assert_eq!(again.at, at);
        let read = DeviceIdentity::pending_rotation(&store).unwrap().unwrap();
        assert_eq!(read.new_id(), p.new_id());
        // Loading still gives the old identity.
        let (loaded, _) = DeviceIdentity::load_or_create(&store, at).unwrap();
        assert_eq!(loaded.device.device_id(), id.device.device_id());
    }

    #[test]
    fn a_discarded_pending_key_is_gone_and_a_new_one_differs() {
        let store = MemoryKeyStore::default();
        let _ = DeviceIdentity::load_or_create(&store, t0()).unwrap();
        let p = begin(&store, t0().plus_seconds(1)).unwrap();
        let other = DeviceKey::from_seed(&[7; 32]).device_id();
        assert!(matches!(
            DeviceIdentity::discard_rotation(&store, &other),
            Err(CryptoError::Rotation(_))
        ));
        DeviceIdentity::discard_rotation(&store, &p.new_id()).unwrap();
        assert!(store.get(PENDING_ENTRY).unwrap().is_none());
        assert!(DeviceIdentity::pending_rotation(&store).unwrap().is_none());
        DeviceIdentity::discard_rotation(&store, &p.new_id()).unwrap();
        let q = begin(&store, t0().plus_seconds(2)).unwrap();
        assert_ne!(q.new_id(), p.new_id());
    }

    /// F4: once marked sent, the pending key is never discarded, and a
    /// restart returns it as it is.
    #[test]
    fn a_rotation_marked_sent_is_never_discarded() {
        let store = MemoryKeyStore::default();
        let _ = DeviceIdentity::load_or_create(&store, t0()).unwrap();
        let p = begin(&store, t0().plus_seconds(1)).unwrap();
        let other = DeviceKey::from_seed(&[7; 32]).device_id();
        assert!(matches!(
            DeviceIdentity::mark_rotation_sent(&store, &other),
            Err(CryptoError::Rotation(_))
        ));
        let marked = DeviceIdentity::mark_rotation_sent(&store, &p.new_id()).unwrap();
        assert!(marked.sent());
        // Marking again is not an error.
        assert!(
            DeviceIdentity::mark_rotation_sent(&store, &p.new_id())
                .unwrap()
                .sent()
        );
        assert!(matches!(
            DeviceIdentity::discard_rotation(&store, &p.new_id()),
            Err(CryptoError::Rotation(_))
        ));
        let read = DeviceIdentity::pending_rotation(&store).unwrap().unwrap();
        assert!(read.sent());
        // A restart, even with the relay's clock far behind, gets the same
        // key: the rotation only goes forward.
        let again =
            DeviceIdentity::begin_rotation(&store, t0().plus_seconds(5), t0().plus_seconds(-3600))
                .unwrap();
        assert_eq!(again.new_id(), p.new_id());
        assert!(again.sent());
        DeviceIdentity::promote_rotation(&store, &p.new_id(), t0().plus_seconds(2)).unwrap();
        assert!(matches!(
            DeviceIdentity::mark_rotation_sent(&store, &p.new_id()),
            Err(CryptoError::Rotation(_))
        ));
    }

    #[test]
    fn promotion_replaces_the_identity_and_removes_the_old_device_key() {
        let store = MemoryKeyStore::default();
        let (old, _) = DeviceIdentity::load_or_create(&store, t0()).unwrap();
        let old_seed = seed_of(&store, IDENTITY_ENTRY).unwrap();
        let old_kid = old.enc_keys.current_statement().kid.clone();
        let at = t0().plus_seconds(60);
        let p = begin(&store, at).unwrap();
        let now = at.plus_seconds(600);
        let id = DeviceIdentity::promote_rotation(&store, &p.new_id(), now).unwrap();
        assert_eq!(id.device.device_id(), p.new_id());
        assert_eq!(id.enc_keys.current_statement(), p.enc_key());
        // Nothing in the store holds the old device key any more.
        assert!(store.get(PENDING_ENTRY).unwrap().is_none());
        assert!(!holds_seed(&store, IDENTITY_ENTRY, &old_seed));
        // The old encryption key keeps its routine retention.
        assert_eq!(id.enc_keys.retired().len(), 1);
        assert_eq!(id.enc_keys.retired()[0].retired_at, Some(now));
        assert!(id.enc_keys.find(&old_kid, now).is_some());
        let last = now.plus_seconds(ENC_KEY_RETENTION_SECS - 1);
        assert!(id.enc_keys.find(&old_kid, last).is_some());
        assert!(
            id.enc_keys
                .find(&old_kid, now.plus_seconds(ENC_KEY_RETENTION_SECS))
                .is_none()
        );
        // Up to 45 days while asked.
        let (kept, _) = DeviceIdentity::load_or_create_keeping(
            &store,
            now.plus_seconds(ENC_KEY_RETENTION_SECS + 60),
            KeepPolicy::List(vec![old_kid.clone()]),
        )
        .unwrap();
        assert!(
            kept.enc_keys
                .find(&old_kid, now.plus_seconds(ENC_KEY_KEPT_RETENTION_SECS - 1))
                .is_some()
        );
        // Loading gives the new identity; promoting again is a no-op.
        let (loaded, _) = DeviceIdentity::load_or_create(&store, now).unwrap();
        assert_eq!(loaded.device.device_id(), p.new_id());
        let again = DeviceIdentity::promote_rotation(&store, &p.new_id(), now).unwrap();
        assert_eq!(again.device.device_id(), p.new_id());
    }

    #[test]
    fn a_rotation_is_dated_after_the_key_ring() {
        let store = MemoryKeyStore::default();
        let _ = DeviceIdentity::load_or_create(&store, t0()).unwrap();
        // The clock is behind (or at) the newest time in the ring.
        for now in [t0().plus_seconds(-60), t0()] {
            assert_eq!(begin(&store, now).unwrap_err(), CryptoError::ClockBehind);
        }
        assert!(store.get(PENDING_ENTRY).unwrap().is_none());
    }

    /// F6: a clock that stepped back after the pushes were accepted does
    /// not block promotion; the old key retires at the latest time known.
    #[test]
    fn a_clock_that_stepped_back_still_promotes() {
        let store = MemoryKeyStore::default();
        let _ = DeviceIdentity::load_or_create(&store, t0()).unwrap();
        let at = t0().plus_seconds(60);
        let p = begin(&store, at).unwrap();
        // The ring rotated (routine) after `at`, as a running app would.
        let (mut cur, _) = DeviceIdentity::load_or_create(&store, at).unwrap();
        let later = t0().plus_seconds(ENC_KEY_LIFETIME_SECS);
        assert!(
            cur.maintain_and_save(&store, later)
                .unwrap()
                .rotated
                .is_some()
        );
        // Promoted with the clock before `at` and before the ring.
        let id =
            DeviceIdentity::promote_rotation(&store, &p.new_id(), at.plus_seconds(-30)).unwrap();
        assert_eq!(id.device.device_id(), p.new_id());
        // Both old encryption keys are held, retired; none before the
        // ring's newest time.
        let retired: Vec<Timestamp> = id
            .enc_keys
            .retired()
            .iter()
            .map(|k| k.retired_at.unwrap())
            .collect();
        assert_eq!(retired, vec![later, later]);
        assert_eq!(id.enc_keys.newest_time(), later);
        // Promoted with the clock between `at` and the ring: the same.
        let store = MemoryKeyStore::default();
        let _ = DeviceIdentity::load_or_create(&store, t0()).unwrap();
        let p = begin(&store, at).unwrap();
        let id =
            DeviceIdentity::promote_rotation(&store, &p.new_id(), at.plus_seconds(-1)).unwrap();
        assert_eq!(id.enc_keys.retired()[0].retired_at, Some(at));
    }

    /// F5: a rotation dated more than 5 minutes after the relay's clock is
    /// refused before anything is written, and so is a reused one.
    #[test]
    fn a_rotation_ahead_of_the_relay_clock_is_refused() {
        let store = MemoryKeyStore::default();
        let _ = DeviceIdentity::load_or_create(&store, t0()).unwrap();
        let at = t0().plus_seconds(60);
        let skew = crate::pairing::SKEW_SECS;
        assert_eq!(
            DeviceIdentity::begin_rotation(&store, at, at.plus_seconds(-skew - 1)).unwrap_err(),
            CryptoError::ClockAhead
        );
        assert!(store.get(PENDING_ENTRY).unwrap().is_none());
        // Exactly 5 minutes ahead is accepted, as peers accept it.
        let p = DeviceIdentity::begin_rotation(&store, at, at.plus_seconds(-skew)).unwrap();
        // Reused after a restart: its `at` is checked again.
        assert_eq!(
            DeviceIdentity::begin_rotation(&store, at.plus_seconds(10), at.plus_seconds(-skew - 1))
                .unwrap_err(),
            CryptoError::ClockAhead
        );
        let again = DeviceIdentity::begin_rotation(&store, at.plus_seconds(10), at).unwrap();
        assert_eq!(again.new_id(), p.new_id());
        // The relay's clock ahead of this device is fine.
        let store = MemoryKeyStore::default();
        let _ = DeviceIdentity::load_or_create(&store, t0()).unwrap();
        DeviceIdentity::begin_rotation(&store, at, at.plus_seconds(3600)).unwrap();
    }

    /// F1, F2, F10: a promotion stopped at every write of the store (each
    /// half of a removal counts, so an identity entry left all zeros is
    /// among them), resumed by loading and by the sender promoting again:
    /// the same end state, never a new identity, and never the old key.
    #[test]
    fn a_promotion_stopped_at_any_write_finishes() {
        let mut left_zeros = false;
        let mut stopped = 0;
        let mut in_cleanup = 0;
        for fail_at in 1.. {
            let store = MemoryKeyStore::default();
            let _ = DeviceIdentity::load_or_create(&store, t0()).unwrap();
            let old_seed = seed_of(&store, IDENTITY_ENTRY).unwrap();
            let at = t0().plus_seconds(60);
            let p = begin(&store, at).unwrap();
            let new = p.new_id();
            let failing = FailingStore::new(&store, fail_at);
            let done = DeviceIdentity::promote_rotation(&failing, &new, at);
            if let Ok(id) = &done {
                if failing.writes() < fail_at {
                    break;
                }
                // V3: stopped in the cleanup after the new identity read
                // back: the promotion succeeded; a later load cleans up.
                assert_eq!(id.device.device_id(), new, "write {fail_at}");
                let (loaded, _) = DeviceIdentity::load_or_create(&store, at).unwrap();
                assert_eq!(loaded.device.device_id(), new, "write {fail_at}");
                assert!(store.get(PENDING_ENTRY).unwrap().is_none());
                assert!(!holds_seed(&store, IDENTITY_ENTRY, &old_seed));
                in_cleanup += 1;
                continue;
            }
            stopped += 1;
            if store
                .get(IDENTITY_ENTRY)
                .unwrap()
                .is_some_and(|b| b.iter().all(|&x| x == 0))
            {
                left_zeros = true;
            }
            // Stopped before the promoting mark was written: nothing
            // changed, loading keeps the old identity and the pending key.
            let marked = load_pending(&store).unwrap().is_none_or(|q| q.promoting());
            for by_loading in [true, false] {
                let s = copy(&store);
                let id = if by_loading {
                    let id = DeviceIdentity::load_or_create(&s, at).unwrap().0;
                    if !marked {
                        assert_eq!(id.device.device_id(), p.old, "write {fail_at}");
                        assert!(s.get(PENDING_ENTRY).unwrap().is_some());
                        assert!(holds_seed(&s, IDENTITY_ENTRY, &old_seed));
                        continue;
                    }
                    id
                } else {
                    DeviceIdentity::promote_rotation(&s, &new, at).unwrap()
                };
                assert_eq!(id.device.device_id(), new, "stopped at write {fail_at}");
                assert_eq!(id.enc_keys.retired().len(), 1, "write {fail_at}");
                assert!(s.get(PENDING_ENTRY).unwrap().is_none(), "write {fail_at}");
                assert!(
                    !holds_seed(&s, IDENTITY_ENTRY, &old_seed),
                    "write {fail_at}: the old key is left"
                );
            }
        }
        // Step 1, both halves of the identity's removal and step 3 fail
        // the promotion; the temporary files and both halves of the
        // pending entry's removal do not (V3).
        assert!(stopped >= 4, "{stopped}");
        assert!(in_cleanup >= 3, "{in_cleanup}");
        assert!(left_zeros, "no run left an identity entry of zeros");
    }

    /// F1: an identity entry that can't be read beside a promoting pending
    /// entry counts as none; without the promoting mark it stays an error.
    #[test]
    fn an_unreadable_identity_during_promotion_counts_as_none() {
        for (bytes, promoting) in [
            (b"{\"v\":1,".to_vec(), true),
            (vec![0u8; 40], true),
            (b"{\"v\":1,".to_vec(), false),
        ] {
            let store = MemoryKeyStore::default();
            let _ = DeviceIdentity::load_or_create(&store, t0()).unwrap();
            let at = t0().plus_seconds(60);
            let p = begin(&store, at).unwrap();
            if promoting {
                let mut ready = load_pending(&store).unwrap().unwrap();
                let old = DeviceIdentity::load_unlocked(&store).unwrap().unwrap();
                ready.identity = merged(&old, &ready, at);
                ready.promoting = true;
                save_pending(&store, &ready).unwrap();
            }
            store.put(IDENTITY_ENTRY, &bytes).unwrap();
            let loaded = DeviceIdentity::load_or_create(&store, at);
            if promoting {
                assert_eq!(loaded.unwrap().0.device.device_id(), p.new_id());
                assert!(store.get(PENDING_ENTRY).unwrap().is_none());
            } else {
                assert!(matches!(loaded, Err(CryptoError::Malformed(_))));
                assert!(store.get(PENDING_ENTRY).unwrap().is_some());
            }
        }
    }

    /// F2: the pending entry, the only copy of the new key, stays until the
    /// identity read back is the promoted one.
    #[test]
    fn the_pending_entry_stays_until_the_identity_reads_back() {
        /// A store whose identity writes are lost.
        struct Lossy(MemoryKeyStore);
        impl KeyStore for Lossy {
            fn get(
                &self,
                n: &str,
            ) -> Result<Option<Zeroizing<Vec<u8>>>, super::super::KeyStoreError> {
                self.0.get(n)
            }
            fn put(&self, n: &str, s: &[u8]) -> Result<(), super::super::KeyStoreError> {
                if n == IDENTITY_ENTRY {
                    return Ok(());
                }
                self.0.put(n, s)
            }
            fn delete(&self, n: &str) -> Result<(), super::super::KeyStoreError> {
                self.0.delete(n)
            }
            fn lock(&self) -> Result<super::super::StoreLock<'_>, super::super::KeyStoreError> {
                self.0.lock()
            }
        }
        let inner = MemoryKeyStore::default();
        let _ = DeviceIdentity::load_or_create(&inner, t0()).unwrap();
        let p = begin(&inner, t0().plus_seconds(1)).unwrap();
        let lossy = Lossy(inner);
        assert!(matches!(
            DeviceIdentity::promote_rotation(&lossy, &p.new_id(), t0().plus_seconds(2)),
            Err(CryptoError::Rotation(_))
        ));
        let kept = load_pending(&lossy.0).unwrap().unwrap();
        assert!(kept.promoting());
        assert_eq!(kept.new_id(), p.new_id());
        // A working store then finishes it.
        let id = DeviceIdentity::load_or_create(&lossy.0, t0().plus_seconds(2))
            .unwrap()
            .0;
        assert_eq!(id.device.device_id(), p.new_id());
    }

    #[test]
    fn a_promotion_under_way_is_never_discarded() {
        let store = MemoryKeyStore::default();
        let _ = DeviceIdentity::load_or_create(&store, t0()).unwrap();
        let p = begin(&store, t0().plus_seconds(1)).unwrap();
        let mut ready = load_pending(&store).unwrap().unwrap();
        ready.promoting = true;
        save_pending(&store, &ready).unwrap();
        assert!(matches!(
            DeviceIdentity::discard_rotation(&store, &p.new_id()),
            Err(CryptoError::Rotation(_))
        ));
    }

    #[test]
    fn a_missing_identity_with_a_pending_key_is_an_error_not_a_new_identity() {
        let store = MemoryKeyStore::default();
        let _ = DeviceIdentity::load_or_create(&store, t0()).unwrap();
        let _ = begin(&store, t0().plus_seconds(1)).unwrap();
        store.delete(IDENTITY_ENTRY).unwrap();
        assert!(matches!(
            DeviceIdentity::load_or_create(&store, t0()),
            Err(CryptoError::Rotation(_))
        ));
        assert!(store.get(IDENTITY_ENTRY).unwrap().is_none());
    }

    #[test]
    fn a_pending_key_of_another_identity_is_refused() {
        let store = MemoryKeyStore::default();
        let _ = DeviceIdentity::load_or_create(&store, t0()).unwrap();
        let _ = begin(&store, t0().plus_seconds(1)).unwrap();
        // The identity is replaced by another one (restored from elsewhere,
        // by hand: `save` refuses it).
        let other = DeviceIdentity::generate(t0()).unwrap();
        assert!(matches!(other.save(&store), Err(CryptoError::Rotation(_))));
        other.save_unlocked(&store).unwrap();
        assert!(matches!(
            begin(&store, t0().plus_seconds(2)),
            Err(CryptoError::Rotation(_))
        ));
        assert!(matches!(
            DeviceIdentity::pending_rotation(&store),
            Err(CryptoError::Rotation(_))
        ));
        // Loading still works with what the store holds.
        let (id, _) = DeviceIdentity::load_or_create(&store, t0()).unwrap();
        assert_eq!(id.device.device_id(), other.device.device_id());
    }

    /// Answer (c): `save` writes only over the same identity, a missing or
    /// unreadable one, never over another device's or beside a pending
    /// rotation.
    #[test]
    fn save_refuses_another_identity_and_a_pending_rotation() {
        let store = MemoryKeyStore::default();
        let (id, _) = DeviceIdentity::load_or_create(&store, t0()).unwrap();
        id.save(&store).unwrap();
        let other = DeviceIdentity::generate(t0()).unwrap();
        assert_eq!(other.save(&store), Err(CryptoError::IdentityMismatch));
        let _ = begin(&store, t0().plus_seconds(1)).unwrap();
        assert!(matches!(id.save(&store), Err(CryptoError::Rotation(_))));
        // A missing or unreadable identity is restored.
        let store = MemoryKeyStore::default();
        other.save(&store).unwrap();
        store.put(IDENTITY_ENTRY, b"not json").unwrap();
        id.save(&store).unwrap();
        let (back, _) = DeviceIdentity::load_or_create(&store, t0()).unwrap();
        assert_eq!(back.device.device_id(), id.device.device_id());
    }

    #[test]
    fn two_rotations_in_a_row() {
        let store = MemoryKeyStore::default();
        let (a, _) = DeviceIdentity::load_or_create(&store, t0()).unwrap();
        let p1 = begin(&store, t0().plus_seconds(10)).unwrap();
        let b =
            DeviceIdentity::promote_rotation(&store, &p1.new_id(), t0().plus_seconds(20)).unwrap();
        // The second rotation must be dated after the first's promotion.
        assert_eq!(
            begin(&store, t0().plus_seconds(20)).unwrap_err(),
            CryptoError::ClockBehind
        );
        let p2 = begin(&store, t0().plus_seconds(30)).unwrap();
        assert_eq!(p2.old, b.device.device_id());
        let c =
            DeviceIdentity::promote_rotation(&store, &p2.new_id(), t0().plus_seconds(40)).unwrap();
        assert_eq!(c.device.device_id(), p2.new_id());
        assert_ne!(p2.new_id(), a.device.device_id());
        assert_eq!(c.enc_keys.retired().len(), 2);
    }

    /// F9, F10: the old identity file is overwritten before it is unlinked.
    /// A hard link made before promotion still reaches the old file's
    /// contents afterwards, so a plain delete (which leaves them) fails
    /// this test; only the overwrite passes it.
    #[cfg(unix)]
    #[test]
    fn the_pending_key_is_an_owner_only_file_and_the_old_one_is_overwritten() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = tempfile::tempdir().unwrap();
        let keys = d.path().join("keys");
        let store = FileKeyStore::open(&keys).unwrap();
        let _ = DeviceIdentity::load_or_create(&store, t0()).unwrap();
        let old_seed = seed_of(&store, IDENTITY_ENTRY).unwrap();
        let p = begin(&store, t0().plus_seconds(1)).unwrap();
        let mode = |f: &str| {
            std::fs::metadata(keys.join(f))
                .unwrap()
                .permissions()
                .mode()
                & 0o777
        };
        assert_eq!(mode("identity-pending.key"), 0o600);
        // A second name for the old identity's file, outside the store.
        let held = d.path().join("held");
        std::fs::hard_link(keys.join("identity.key"), &held).unwrap();
        let before = std::fs::read(&held).unwrap();
        assert!(
            before
                .windows(old_seed.len())
                .any(|w| w == old_seed.as_bytes()),
            "the link reaches the old file"
        );
        // A temporary file an interrupted write left.
        let tmp = keys.join(".identity.0123456789abcdef.tmp");
        std::fs::write(&tmp, &before).unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).unwrap();
        DeviceIdentity::promote_rotation(&store, &p.new_id(), t0().plus_seconds(2)).unwrap();
        assert_eq!(store.entries().unwrap(), vec![IDENTITY_ENTRY]);
        assert_eq!(mode("identity.key"), 0o600);
        assert!(!tmp.exists(), "the temporary file is removed");
        // The old file's contents are zeros now.
        let after = std::fs::read(&held).unwrap();
        assert_eq!(after.len(), before.len());
        assert!(
            after.iter().all(|&b| b == 0),
            "the old file was not overwritten"
        );
        // No file in the directory holds the old device key.
        for f in std::fs::read_dir(&keys).unwrap() {
            let bytes = std::fs::read(f.unwrap().path()).unwrap();
            assert!(
                !bytes
                    .windows(old_seed.len())
                    .any(|w| w == old_seed.as_bytes())
            );
        }
    }

    #[test]
    fn the_pending_key_follows_the_os_key_store() {
        use super::super::{
            DeviceKeyStore, KeyStorePreference, MemorySecretBackend, SecretBackend,
        };
        use std::sync::Arc;
        let d = tempfile::tempdir().unwrap();
        let keys = d.path().join("keys");
        let b = Arc::new(MemorySecretBackend::new());
        let src: super::super::BackendSource = {
            let b = Arc::clone(&b);
            Arc::new(move |_| Ok(Arc::clone(&b) as Arc<dyn SecretBackend>))
        };
        let s = DeviceKeyStore::open(&keys, "batonly-test", src, KeyStorePreference::Auto).unwrap();
        let _ = DeviceIdentity::load_or_create(&s, t0()).unwrap();
        let p = begin(&s, t0().plus_seconds(1)).unwrap();
        let names = |b: &MemorySecretBackend| -> Vec<String> {
            b.accounts()
                .into_iter()
                .map(|a| a.split_once('.').unwrap().1.to_owned())
                .collect()
        };
        assert_eq!(names(&b), vec![IDENTITY_ENTRY, PENDING_ENTRY]);
        assert!(!keys.join("identity-pending.key").exists());
        let id = DeviceIdentity::promote_rotation(&s, &p.new_id(), t0().plus_seconds(2)).unwrap();
        assert_eq!(id.device.device_id(), p.new_id());
        assert_eq!(names(&b), vec![IDENTITY_ENTRY]);
        // The OS store still flags that it holds the identity.
        b.delete(&b.accounts()[0]).unwrap();
        assert!(DeviceIdentity::load_or_create(&s, t0().plus_seconds(3)).is_err());
    }

    /// A ring as full as routine rotation makes it: the current key and two
    /// retired (a 30-day lifetime, held 45 days at most).
    fn full_ring(m: &MemoryKeyStore) -> Timestamp {
        let (mut id, _) = DeviceIdentity::load_or_create(m, t0()).unwrap();
        for n in 1..=2 {
            let secret = EncryptionSecret::generate().unwrap();
            id.enc_keys
                .rotate_to(&id.device, secret, t0().plus_seconds(n * 20 * 86_400))
                .unwrap();
        }
        id.save(m).unwrap();
        t0().plus_seconds(41 * 86_400)
    }

    /// Windows Credential Manager holds 2560 bytes. The most keys a rotated
    /// identity keeps after one rotation of a full ring: the new current
    /// one, the old current one and two older retired ones.
    #[test]
    fn the_largest_rotated_identity_fits_windows_credential_manager() {
        let m = MemoryKeyStore::default();
        let at = full_ring(&m);
        let p = begin(&m, at).unwrap();
        // The pending entry while promoting is the largest.
        let mut ready = load_pending(&m).unwrap().unwrap();
        ready.identity = merged(
            &DeviceIdentity::load_unlocked(&m).unwrap().unwrap(),
            &ready,
            at,
        );
        assert_eq!(ready.identity.enc_keys.retired().len(), 3);
        ready.promoting = true;
        ready.sent = true;
        save_pending(&m, &ready).unwrap();
        let len = m.get(PENDING_ENTRY).unwrap().unwrap().len();
        assert!(len <= MAX_IDENTITY_ENTRY_BYTES, "pending: {len} bytes");
        let id = DeviceIdentity::promote_rotation(&m, &p.new_id(), at).unwrap();
        assert_eq!(id.enc_keys.retired().len(), 3);
        let len = m.get(IDENTITY_ENTRY).unwrap().unwrap().len();
        assert!(len <= MAX_IDENTITY_ENTRY_BYTES, "{len} bytes");
    }

    /// F3: a second rotation right after the first, on a full ring, would
    /// hold one key more than fits: it is refused before anything is
    /// written, and allowed once the oldest keys are past retention.
    #[test]
    fn two_rotations_on_a_full_ring_are_refused_until_keys_expire() {
        let m = MemoryKeyStore::default();
        let at = full_ring(&m);
        let p = begin(&m, at).unwrap();
        DeviceIdentity::promote_rotation(&m, &p.new_id(), at).unwrap();
        let second = at.plus_seconds(60);
        assert_eq!(
            begin(&m, second).unwrap_err(),
            CryptoError::RotationTooLarge
        );
        assert!(m.get(PENDING_ENTRY).unwrap().is_none());
        // The identity is unchanged.
        let (id, _) = DeviceIdentity::load_or_create(&m, second).unwrap();
        assert_eq!(id.device.device_id(), p.new_id());
        // Once the older keys are past their 14 days, it fits.
        let later = t0().plus_seconds(40 * 86_400 + ENC_KEY_RETENTION_SECS);
        let (id, _) = DeviceIdentity::load_or_create(&m, later).unwrap();
        assert!(id.enc_keys.retired().len() < 3);
        let q = begin(&m, later.plus_seconds(1)).unwrap();
        let id = DeviceIdentity::promote_rotation(&m, &q.new_id(), later.plus_seconds(1)).unwrap();
        let len = m.get(IDENTITY_ENTRY).unwrap().unwrap().len();
        assert!(len <= MAX_IDENTITY_ENTRY_BYTES, "{len} bytes");
        let _ = id;
    }

    /// A store whose cleanup steps fail: temporary files and removing the
    /// pending entry (V3).
    struct NoCleanup(MemoryKeyStore);
    impl KeyStore for NoCleanup {
        fn get(&self, n: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
            self.0.get(n)
        }
        fn put(&self, n: &str, s: &[u8]) -> Result<(), KeyStoreError> {
            self.0.put(n, s)
        }
        fn delete(&self, n: &str) -> Result<(), KeyStoreError> {
            if n == PENDING_ENTRY {
                return Err(KeyStoreError::Io("refused (test)".into()));
            }
            self.0.delete(n)
        }
        fn shred(&self, n: &str) -> Result<(), KeyStoreError> {
            if n == PENDING_ENTRY {
                return Err(KeyStoreError::Io("refused (test)".into()));
            }
            self.0.shred(n)
        }
        fn shred_temp_files(&self) -> Result<usize, KeyStoreError> {
            Err(KeyStoreError::Io("refused (test)".into()))
        }
        fn lock(&self) -> Result<super::super::StoreLock<'_>, KeyStoreError> {
            self.0.lock()
        }
    }

    /// V3: once the new identity is saved and read back, failing cleanup
    /// does not fail the promotion or later loads; the next load with a
    /// working store finishes it.
    #[test]
    fn failing_cleanup_after_promotion_is_not_fatal() {
        let store = NoCleanup(MemoryKeyStore::default());
        let (old, _) = DeviceIdentity::load_or_create(&store, t0()).unwrap();
        let at = t0().plus_seconds(60);
        let p = begin(&store, at).unwrap();
        let id = DeviceIdentity::promote_rotation(&store, &p.new_id(), at).unwrap();
        assert_eq!(id.device.device_id(), p.new_id());
        // The pending entry is left, still marked promoting.
        assert!(load_pending(&store.0).unwrap().unwrap().promoting());
        for _ in 0..2 {
            let (loaded, _) = DeviceIdentity::load_or_create(&store, at).unwrap();
            assert_eq!(loaded.device.device_id(), p.new_id());
            assert!(DeviceIdentity::pending_rotation(&store).unwrap().is_none());
            let again = DeviceIdentity::promote_rotation(&store, &p.new_id(), at).unwrap();
            assert_eq!(again.device.device_id(), p.new_id());
        }
        // A new rotation waits for the cleanup, and says why (Y1).
        assert!(matches!(
            begin(&store, at.plus_seconds(60)),
            Err(CryptoError::RotationCleanup(why)) if why.contains("refused (test)")
        ));
        // A working store removes what was left.
        let (loaded, _) = DeviceIdentity::load_or_create(&store.0, at).unwrap();
        assert_eq!(loaded.device.device_id(), p.new_id());
        assert_ne!(loaded.device.device_id(), old.device.device_id());
        assert!(store.0.get(PENDING_ENTRY).unwrap().is_none());

        // A pending entry left as zeros, or one a finished promotion left
        // unmarked, whose removal fails: loading still works.
        for leftover in [None, Some(())] {
            let store = NoCleanup(MemoryKeyStore::default());
            let _ = DeviceIdentity::load_or_create(&store, t0()).unwrap();
            let p = begin(&store, at).unwrap();
            let unmarked = load_pending(&store.0).unwrap().unwrap();
            let bytes = pending_bytes(&unmarked);
            DeviceIdentity::promote_rotation(&store, &p.new_id(), at).unwrap();
            match leftover {
                None => store.0.put(PENDING_ENTRY, &[0u8; 16]).unwrap(),
                Some(()) => store.0.put(PENDING_ENTRY, &bytes).unwrap(),
            }
            let (loaded, _) = DeviceIdentity::load_or_create(&store, at).unwrap();
            assert_eq!(loaded.device.device_id(), p.new_id());
            assert!(store.0.get(PENDING_ENTRY).unwrap().is_some());
            let (loaded, _) = DeviceIdentity::load_or_create(&store.0, at).unwrap();
            assert_eq!(loaded.device.device_id(), p.new_id());
            assert!(store.0.get(PENDING_ENTRY).unwrap().is_none());
        }
    }

    use std::sync::atomic::Ordering::Relaxed;

    /// A store whose temporary-file cleanup fails until `works` is set;
    /// everything else works (W3).
    struct TempCleanupFails {
        inner: MemoryKeyStore,
        works: std::sync::atomic::AtomicBool,
        tries: std::sync::atomic::AtomicUsize,
    }
    impl KeyStore for TempCleanupFails {
        fn get(&self, n: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
            self.inner.get(n)
        }
        fn put(&self, n: &str, s: &[u8]) -> Result<(), KeyStoreError> {
            self.inner.put(n, s)
        }
        fn delete(&self, n: &str) -> Result<(), KeyStoreError> {
            self.inner.delete(n)
        }
        fn shred(&self, n: &str) -> Result<(), KeyStoreError> {
            self.inner.shred(n)
        }
        fn shred_temp_files(&self) -> Result<usize, KeyStoreError> {
            self.tries.fetch_add(1, Relaxed);
            if self.works.load(Relaxed) {
                return self.inner.shred_temp_files();
            }
            Err(KeyStoreError::Io("refused (test)".into()))
        }
        fn lock(&self) -> Result<super::super::StoreLock<'_>, KeyStoreError> {
            self.inner.lock()
        }
    }

    /// W3: the pending entry is removed only after the temporary files
    /// were; while their cleanup fails, the pending entry stays as the
    /// leftover marker and every load tries the cleanup again.
    #[test]
    fn the_pending_entry_stays_until_temporary_files_are_removed() {
        for unmarked_leftover in [false, true] {
            let store = TempCleanupFails {
                inner: MemoryKeyStore::default(),
                works: false.into(),
                tries: 0.into(),
            };
            let _ = DeviceIdentity::load_or_create(&store, t0()).unwrap();
            let at = t0().plus_seconds(60);
            let p = begin(&store, at).unwrap();
            let unmarked = pending_bytes(&load_pending(&store.inner).unwrap().unwrap());
            let id = DeviceIdentity::promote_rotation(&store, &p.new_id(), at).unwrap();
            assert_eq!(id.device.device_id(), p.new_id());
            assert_eq!(store.tries.load(Relaxed), 1);
            // Kept: still promoting, beside the new identity.
            assert!(load_pending(&store.inner).unwrap().unwrap().promoting());
            if unmarked_leftover {
                // A leftover that names the identity as its new key, not
                // marked promoting: kept the same way.
                store.inner.put(PENDING_ENTRY, &unmarked).unwrap();
            }
            for _ in 0..2 {
                let tries = store.tries.load(Relaxed);
                let (loaded, _) = DeviceIdentity::load_or_create(&store, at).unwrap();
                assert_eq!(loaded.device.device_id(), p.new_id());
                assert!(store.tries.load(Relaxed) > tries, "each load tries again");
                assert!(store.inner.get(PENDING_ENTRY).unwrap().is_some());
                assert!(DeviceIdentity::pending_rotation(&store).unwrap().is_none());
            }
            // The cleanup works again: both are removed.
            store.works.store(true, Relaxed);
            let (loaded, _) = DeviceIdentity::load_or_create(&store, at).unwrap();
            assert_eq!(loaded.device.device_id(), p.new_id());
            assert!(store.inner.get(PENDING_ENTRY).unwrap().is_none());
        }
    }

    /// X1: the same with the real file store. A temporary file that can't
    /// be overwritten and removed (here one open to other users, which the
    /// store refuses to write through; on Unix only, where the store checks
    /// modes) makes `shred_temp_files` fail, so the pending entry stays and
    /// every load tries again; once the file can be removed, a load
    /// finishes the cleanup.
    #[cfg(unix)]
    #[test]
    fn a_temporary_file_the_file_store_cannot_remove_keeps_the_pending_entry() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = tempfile::tempdir().unwrap();
        let keys = d.path().join("keys");
        let store = FileKeyStore::open(&keys).unwrap();
        let _ = DeviceIdentity::load_or_create(&store, t0()).unwrap();
        let at = t0().plus_seconds(60);
        let p = begin(&store, at).unwrap();
        // What an interrupted write of the identity leaves (zeros here),
        // plus one that can be removed.
        let stuck = keys.join(".identity.0123456789abcdef.tmp");
        let other = keys.join(".identity.fedcba9876543210.tmp");
        std::fs::write(&stuck, [0u8; 32]).unwrap();
        std::fs::set_permissions(&stuck, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::write(&other, [0u8; 32]).unwrap();
        std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o600)).unwrap();

        let id = DeviceIdentity::promote_rotation(&store, &p.new_id(), at).unwrap();
        assert_eq!(id.device.device_id(), p.new_id());
        // The removable one went; the stuck one stays, and so does the
        // pending entry, as the leftover marker.
        assert!(!other.exists());
        assert!(stuck.exists());
        assert!(load_pending(&store).unwrap().unwrap().promoting());
        {
            let _lock = store.lock().unwrap();
            assert!(KeyStore::shred_temp_files(&store).is_err());
        }
        for _ in 0..2 {
            let (loaded, _) = DeviceIdentity::load_or_create(&store, at).unwrap();
            assert_eq!(loaded.device.device_id(), p.new_id());
            assert!(store.get(PENDING_ENTRY).unwrap().is_some());
            assert!(DeviceIdentity::pending_rotation(&store).unwrap().is_none());
        }
        // X5: the leftover marker blocks the next rotation until the
        // cleanup succeeds. Y1: the refusal and each load name the cause
        // (how many temporary files are left, and where).
        let dir = keys.display().to_string();
        match DeviceIdentity::begin_rotation(&store, at.plus_seconds(1), at.plus_seconds(1)) {
            Err(CryptoError::RotationCleanup(why)) => {
                assert!(why.contains("1 temporary key file(s)"), "{why}");
                assert!(why.contains(&dir), "{why}");
            }
            other => panic!("expected a cleanup refusal, got {other:?}"),
        }
        let (_, done) = DeviceIdentity::load_or_create(&store, at).unwrap();
        let notice = done.rotation_cleanup.expect("a load notice");
        assert!(notice.contains("1 temporary key file(s)"), "{notice}");
        assert!(notice.contains(&dir), "{notice}");
        // The file can be removed again: the next load finishes.
        std::fs::set_permissions(&stuck, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (loaded, done) = DeviceIdentity::load_or_create(&store, at).unwrap();
        assert_eq!(loaded.device.device_id(), p.new_id());
        assert_eq!(done.rotation_cleanup, None);
        assert!(!stuck.exists());
        assert!(store.get(PENDING_ENTRY).unwrap().is_none());
        assert!(
            DeviceIdentity::begin_rotation(&store, at.plus_seconds(1), at.plus_seconds(1)).is_ok()
        );
    }

    /// V3: the OS key store's report that the identity it held is gone,
    /// during a promotion that was marked, counts as no identity: the
    /// promoting entry holds the new one. Without the mark it stays an
    /// error, never a new identity.
    #[test]
    fn a_missing_os_identity_during_promotion_finishes_it() {
        use super::super::{
            DeviceKeyStore, KeyStorePreference, MemorySecretBackend, SecretBackend,
        };
        use std::sync::Arc;
        for promoting in [true, false] {
            let d = tempfile::tempdir().unwrap();
            let keys = d.path().join("keys");
            let b = Arc::new(MemorySecretBackend::new());
            let src: super::super::BackendSource = {
                let b = Arc::clone(&b);
                Arc::new(move |_| Ok(Arc::clone(&b) as Arc<dyn SecretBackend>))
            };
            let s =
                DeviceKeyStore::open(&keys, "batonly-test", src, KeyStorePreference::Auto).unwrap();
            let _ = DeviceIdentity::load_or_create(&s, t0()).unwrap();
            let at = t0().plus_seconds(60);
            let p = begin(&s, at).unwrap();
            if promoting {
                let mut ready = load_pending(&s).unwrap().unwrap();
                let old = DeviceIdentity::load_unlocked(&s).unwrap().unwrap();
                ready.identity = merged(&old, &ready, at);
                ready.promoting = true;
                save_pending(&s, &ready).unwrap();
            }
            // The identity item is gone from the OS store.
            let item = b
                .accounts()
                .into_iter()
                .find(|a| a.ends_with(&format!(".{IDENTITY_ENTRY}")))
                .unwrap();
            b.delete(&item).unwrap();
            let loaded = DeviceIdentity::load_or_create(&s, at);
            if promoting {
                assert_eq!(loaded.unwrap().0.device.device_id(), p.new_id());
                assert!(s.get(PENDING_ENTRY).unwrap().is_none());
                let (again, _) = DeviceIdentity::load_or_create(&s, at).unwrap();
                assert_eq!(again.device.device_id(), p.new_id());
            } else {
                assert!(matches!(
                    loaded,
                    Err(CryptoError::Store(KeyStoreError::IdentityMissing))
                ));
                assert!(s.get(PENDING_ENTRY).unwrap().is_some());
            }
        }
    }

    /// V5: `save` restores over an unreadable or missing identity only;
    /// any other error reading it is returned and nothing is written.
    #[test]
    fn save_returns_errors_other_than_an_unreadable_identity() {
        // A key store that fails to read the identity.
        struct NoRead(MemoryKeyStore);
        impl KeyStore for NoRead {
            fn get(&self, n: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
                if n == IDENTITY_ENTRY {
                    return Err(KeyStoreError::Io("unreadable (test)".into()));
                }
                self.0.get(n)
            }
            fn put(&self, n: &str, s: &[u8]) -> Result<(), KeyStoreError> {
                self.0.put(n, s)
            }
            fn delete(&self, n: &str) -> Result<(), KeyStoreError> {
                self.0.delete(n)
            }
            fn lock(&self) -> Result<super::super::StoreLock<'_>, KeyStoreError> {
                self.0.lock()
            }
        }
        let id = DeviceIdentity::generate(t0()).unwrap();
        // A store from an earlier build.
        let store = MemoryKeyStore::default();
        store.put(super::super::LEGACY_ENTRIES[0], b"x").unwrap();
        assert!(matches!(id.save(&store), Err(CryptoError::LegacyStore(_))));
        assert!(store.get(IDENTITY_ENTRY).unwrap().is_none());
        let store = NoRead(MemoryKeyStore::default());
        let other = DeviceIdentity::generate(t0()).unwrap();
        other.save_unlocked(&store.0).unwrap();
        assert!(matches!(
            id.save(&store),
            Err(CryptoError::Store(KeyStoreError::Io(_)))
        ));
        let kept = DeviceIdentity::load_unlocked(&store.0).unwrap().unwrap();
        assert_eq!(kept.device.device_id(), other.device.device_id());
    }

    const DAY: i64 = 86_400;

    /// V2: a ring with the current key due at the returned time and three
    /// retired keys (retired at days 1, 2 and 4); with `pending`, a device
    /// key rotation was begun at day 3, before the last of them. Returns
    /// the time and the kids of the keys retired at days 2 and 4.
    fn due_ring(m: &MemoryKeyStore, pending: bool) -> (Timestamp, KeyId, KeyId) {
        let (mut id, _) = DeviceIdentity::load_or_create(m, t0()).unwrap();
        for n in [1, 2] {
            let secret = EncryptionSecret::generate().unwrap();
            id.enc_keys
                .rotate_to(&id.device, secret, t0().plus_seconds(n * DAY))
                .unwrap();
        }
        id.save(m).unwrap();
        if pending {
            let _ = begin(m, t0().plus_seconds(3 * DAY)).unwrap();
        }
        let secret = EncryptionSecret::generate().unwrap();
        id.enc_keys
            .rotate_to(&id.device, secret, t0().plus_seconds(4 * DAY))
            .unwrap();
        id.save_unlocked(m).unwrap();
        let kid = |i: usize| id.enc_keys.retired()[i].statement.kid.clone();
        (t0().plus_seconds(35 * DAY), kid(1), kid(2))
    }

    /// V2: while a rotation is pending, a routine rotation that would leave
    /// its promotion too large is skipped, and pruning still runs.
    #[test]
    fn a_routine_rotation_that_would_not_fit_a_pending_promotion_is_skipped() {
        let m = MemoryKeyStore::default();
        let (now, k2, k4) = due_ring(&m, true);
        let keep = KeepPolicy::List(vec![k2, k4]);
        let (id, done) = DeviceIdentity::load_or_create_keeping(&m, now, keep).unwrap();
        assert_eq!(done.rotated, None);
        assert!(!done.clock_behind);
        // The key retired at day 1 is past its 14 days: pruned, and saved.
        assert_eq!(id.enc_keys.retired().len(), 2);
        let stored = DeviceIdentity::load_unlocked(&m).unwrap().unwrap();
        assert_eq!(stored.enc_keys.retired().len(), 2);
        assert!(rotation_due(id.enc_keys.current_statement(), now));
        // The promotion still fits, and the rotation happens after it.
        let p = DeviceIdentity::pending_rotation(&m).unwrap().unwrap();
        let id = DeviceIdentity::promote_rotation(&m, &p.new_id(), now).unwrap();
        let len = m.get(IDENTITY_ENTRY).unwrap().unwrap().len();
        assert!(len <= MAX_IDENTITY_ENTRY_BYTES, "{len} bytes");
        assert_eq!(id.enc_keys.current_statement(), p.enc_key());
        // No pending entry: the same ring rotates as before.
        let m = MemoryKeyStore::default();
        let (now, k2, k4) = due_ring(&m, false);
        let (id, done) =
            DeviceIdentity::load_or_create_keeping(&m, now, KeepPolicy::List(vec![k2, k4]))
                .unwrap();
        assert!(done.rotated.is_some());
        assert_eq!(id.enc_keys.retired().len(), 3);
        // A ring that still fits beside the pending rotation rotates.
        let m = MemoryKeyStore::default();
        let (now, _, k4) = due_ring(&m, true);
        let (id, done) =
            DeviceIdentity::load_or_create_keeping(&m, now, KeepPolicy::List(vec![k4])).unwrap();
        assert!(done.rotated.is_some());
        assert_eq!(id.enc_keys.retired().len(), 2);
        let p = DeviceIdentity::pending_rotation(&m).unwrap().unwrap();
        DeviceIdentity::promote_rotation(&m, &p.new_id(), now).unwrap();
        let len = m.get(IDENTITY_ENTRY).unwrap().unwrap().len();
        assert!(len <= MAX_IDENTITY_ENTRY_BYTES, "{len} bytes");
    }
}
