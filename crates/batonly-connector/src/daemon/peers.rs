//! Unpairing and device key rotation on B's side
//! ([pairing.md § Unpairing](../../../../docs/protocol/pairing.md#unpairing),
//! [§ Key rotation](../../../../docs/protocol/pairing.md#key-rotation)).
//!
//! - **`pair.remove`** from a paired peer (its envelope already opened and
//!   verified against the pin): the peer's grant is revoked as by
//!   `batonly grant revoke`, its tasks ending `CANCELED` with
//!   `peer_unpaired` and the revocation in the grant's audit log; its
//!   runtime token is dropped; its pin is deleted and its envelopes are no
//!   longer accepted; the daemon takes it off its relay allowlist. Every
//!   step can run again, so a crash part way is finished when the payload
//!   is acted on after the restart.
//! - **B's user unpairs** (`batonly pair remove`, [`OP_UNPAIR`]): the same,
//!   with `pair.remove` sealed for the peer between the revocation and the
//!   forgetting. A record written first ([`UNPAIRING`]) makes a stop part
//!   way finish at the next tick ([`Shared::unpair_by_user`]).
//! - **`identity.update` with `rotate`**: verified ([`Rotation::verify`],
//!   `at` not ahead of the clock and later than an earlier rotation into the
//!   pinned key). The new key is pinned **unverified** and allowlisted on
//!   the relay at once, so the two devices can re-verify
//!   ([`super::reverify`]); until a re-verification matches, admission
//!   refuses its tasks (`peer_unverified`) and no grant is issued to it. The
//!   old key is forgotten at once, as on unpairing, with `peer_key_rotated`
//!   (it is the key suspected of compromise). When B's user confirms the
//!   fresh safety words (`batonly pair confirm`, which re-verifies), the old
//!   key's grant is re-issued to the new device ID as a new grant
//!   ([`Shared::finish_rotation`]). A rotation to a key already paired with
//!   B forgets the old key the same way and leaves the new key's pin and
//!   grant as they are; one to a key whose pin B can't read, or whose pin
//!   or rotation record B can't save, forgets the old key too and leaves
//!   nothing for the new one: the device pairs again (an unreadable pin is
//!   never "not paired"). The rotation record is written before the pin
//!   ([`Shared::pin_rotated_key`]). The re-issue belongs to the
//!   pin the rotation wrote: if the new key is unpaired, or paired again,
//!   before its re-check, the rotation is dropped and that pair starts
//!   without a grant.
//!
//! A pin whose file can't be deleted when it is forgotten stays forgotten:
//! a `forgetting/<id>` row keeps it out of reloads and restarts, and the
//! tick deletes the file once it can ([`Shared::retry_forgotten_pins`]).
//!
//! Relay allowlist changes are queued in the wire store's meta table
//! (`relay_allow/<id>`, `relay_remove/<id>`) and made by the relay loop over
//! the daemon's connection ([`apply_allowlist`]).

use batonly_core::envelope::{SKEW_MS, default_ttl, new_envelope_id};
use batonly_core::grant::{Grant, GrantStatus};
use batonly_core::pairing::{PeerRecord, Rotation};
use batonly_core::protocol::TaskReason;
use batonly_core::types::{DeviceId, Timestamp, Uuid7};
use batonly_relay_client::client::{Client, ClientError, DisconnectCause};
use batonly_relay_client::device_dir::StoredPeer;
use serde_json::{Value, json};

use super::{DaemonError, Shared};
use crate::revocation::{PEER_KEY_ROTATED, PEER_UNPAIRED};

/// Meta key prefix: a device whose invite links could not be withdrawn
/// when it was removed (C13): tried again until done
/// ([`Shared::retry_link_withdrawals`]).
const INVITE_WITHDRAW: &str = "invite_withdraw/";
/// Meta key prefix: a device to add to the relay allowlist.
const RELAY_ALLOW: &str = "relay_allow/";
/// Meta key prefix: a device to take off the relay allowlist. The value is
/// `{"due", "pin", "queued"}` ([`Removal`]); a row from before the pin was
/// kept is a bare `due`.
const RELAY_REMOVE: &str = "relay_remove/";
/// Meta key prefix: a pin B forgot whose file could not be deleted, by
/// device ID; the value is `{"pin", "at"}` ([`Forgetting`]). Reloads of
/// the peer files leave that file out, and the tick deletes it
/// ([`Shared::retry_forgotten_pins`]); a new pin of the device written
/// since is loaded as usual.
const FORGETTING: &str = "forgetting/";
/// Meta key prefix: a rotated key waiting for B's re-check, by new device
/// ID; the value is `{"old", "at", "grant", "pin"}` (`pin`: the stamp of
/// the pin the rotation wrote; a record from before it was kept has none).
pub(super) const ROTATION: &str = "rotation/";
/// Meta key prefix: the `at` of the rotation that pinned this key, so a
/// later rotation of it must be newer.
const ROTATED_AT: &str = "rotated_at/";
/// Meta key prefix: an unpairing or rotation revocation that failed before
/// it was recorded, by grant ID; the value is `{"peer", "reason"}`.
const REVOKE_RETRY: &str = "revoke_retry/";

/// Wire meta: what expiry did to one agent of one expired grant (#409),
/// `agent_release/<grant>/<agent>` = [`crate::sharing::Release::marker`].
pub(super) const AGENT_RELEASE: &str = "agent_release/";
/// Meta key prefix: a key rotation B confirmed, by the old key's grant ID;
/// the value is the requester's current device ID. One requester per agent
/// (#283, [`crate::sharing`]) counts that grant, while its revocation has
/// not finished, as the current key's. Deleted once the revocation has
/// finished ([`Shared::retry_revocations`]) or when the confirm fails.
const ROTATED: &str = "rotated/";
/// Meta key prefix: the copy of this device (a requester's copy of the
/// agent) is being ended and purged by B's removal of it, by device ID; the
/// value is when it started (Unix ms). Written before the copy step, deleted
/// after it, only when the device has a copy: `batonly pair remove` reads it
/// to say once that the removal takes a minute or two (C100, #1818).
const COPY_END: &str = "copy_end/";
/// Command op: B's user unpairs `peer` (`batonly pair remove` on B's
/// computer; [`Shared::unpair_by_user`]).
pub const OP_UNPAIR: &str = "peer.remove";
/// Meta key prefix: an unpairing by B's user, by device ID; the value is
/// an [`Unpairing`]. Written before anything is changed, so one a stop
/// interrupted is finished by the tick ([`Shared::resume_unpairings`]),
/// and kept until its `pair.remove` is pushed or given up: to seal that
/// again once the pin is gone ([`unpairing_record`]), and to tell
/// a new pair of the same device from the one unpaired
/// ([`Shared::pair_remove_outdated`]).
const UNPAIRING: &str = "unpairing/";
/// Meta key prefix: the requester end of a peer-initiated unpair that no
/// unpairing row carries (#786, K6A-02), by device ID; the value is an
/// [`EndOwed`]. Written when the end failed and
/// [`Shared::record_unpairing`] wrote no row for the pin seen (the device
/// was paired again meanwhile, its pin was gone, or the row could not be
/// written). The tick retries the end from the device ID alone, with the
/// same backoff as an unpairing row's, and deletes the note once the
/// requester has ended. While it stands no grant is issued to the device
/// and its tasks are refused.
const END_OWED: &str = "end_owed/";
/// First wait before an owed requester end is tried again, ms; it doubles
/// each failure up to [`END_RETRY_MAX_MS`] (#786, K6A-09).
const END_RETRY_MS: i64 = 5_000;
/// Longest wait between tries of an owed requester end, ms.
const END_RETRY_MAX_MS: i64 = 300_000;
/// Meta key prefix: the relay answered ok to B's erase of its relay data
/// (#561), by device ID; written before the pairs are forgotten, so a stop
/// part way finishes forgetting at the next start. Without it an erase's
/// unpairing rows are cancelled at start.
const ERASE_OK: &str = "erase_ok/";
/// Meta key prefixes: the relay took B's own `pair.remove` (by envelope
/// ID), or it was given up; the value is when the note lapses (ms).
const PAIR_REMOVE_TAKEN: &str = "pair_remove_taken/";
pub(super) const PAIR_REMOVE_DROPPED: &str = "pair_remove_dropped/";
/// Meta key prefix: the relay took this device off B's allowlist (by
/// device ID), as an unpairing queued it; the value is when the note
/// lapses (ms). Deleted when another removal is queued.
const RELAY_REMOVED: &str = "relay_removed/";
/// How long those notes are kept, ms.
const PAIR_REMOVE_NOTE_MS: i64 = 3_600_000;
/// How long a `peer.remove` command may wait in the queue before it lapses
/// unrun, ms: it names the pin the person was shown, and is a decision of
/// that moment.
pub const UNPAIR_MAX_AGE_MS: i64 = 300_000;
/// The body member the daemon adds to a stored `pair.remove`: the
/// envelope's `ts` (ms). Never sent.
pub(super) const SEALED_AT_MS: &str = "batonly_sealed_at_ms";
/// How long a relay allowlist change the relay refused waits before it is
/// tried again, ms.
const ALLOWLIST_RETRY_MS: i64 = 60_000;

/// Delete the [`ROTATED`] records naming `new` as the requester's key (a
/// rotation to it that was declined).
fn drop_rotation_records_to(wire: &super::WireStore, new: &DeviceId) {
    for (k, v) in wire.meta_prefixed(ROTATED).unwrap_or_default() {
        if v == new.as_str() {
            let _ = wire.delete_meta(&k);
        }
    }
}

/// The grants as one requester per agent sees them ([`crate::sharing`]):
/// every stored grant, those whose revocation has not finished (pending in
/// the task store, or queued here for a retry), and the confirmed key
/// rotations.
pub(super) fn sharing_grants(
    store: &crate::store::TaskStore,
    wire: &super::WireStore,
    now: Timestamp,
) -> Result<crate::sharing::Grants, DaemonError> {
    let err = |e: crate::store::StoreError| DaemonError::Setup(e.to_string());
    // One read of both: see `TaskStore::grants_with_pending`.
    let (grants, pending) = store.grants_with_pending().map_err(err)?;
    // Unpairing and rotation revocations: their peer is forgotten.
    let mut unpaired: Vec<Uuid7> = pending
        .iter()
        .filter(|(_, r)| r == PEER_UNPAIRED || r == PEER_KEY_ROTATED)
        .map(|(g, _)| g.clone())
        .collect();
    unpaired.extend(
        wire.meta_prefixed(REVOKE_RETRY)?
            .into_iter()
            .filter_map(|(k, _)| k[REVOKE_RETRY.len()..].parse::<Uuid7>().ok()),
    );
    let mut revoking: Vec<Uuid7> = pending.into_iter().map(|(g, _)| g).collect();
    revoking.extend(unpaired.iter().cloned());
    let rotated = wire
        .meta_prefixed(ROTATED)?
        .into_iter()
        .filter_map(|(k, v)| {
            Some((
                k[ROTATED.len()..].parse::<Uuid7>().ok()?,
                v.parse::<DeviceId>().ok()?,
            ))
        });
    // Expiry (#409): the outcomes the connector stored, and the grants
    // that still have a task running.
    let released: Vec<(Uuid7, String, String)> = wire
        .meta_prefixed(AGENT_RELEASE)?
        .into_iter()
        .filter_map(|(k, v)| {
            let (g, a) = k[AGENT_RELEASE.len()..].split_once('/')?;
            Some((g.parse::<Uuid7>().ok()?, a.to_owned(), v))
        })
        .collect();
    let running: Vec<Uuid7> = store
        .open_tasks()
        .map_err(err)?
        .into_iter()
        .map(|t| t.grant_id)
        .collect();
    Ok(
        crate::sharing::Grants::new(grants, revoking, rotated.collect::<Vec<_>>())
            .with_unpaired(unpaired)
            .with_expiry(now, released, running),
    )
}

impl Shared {
    /// A verified `pair.remove` from `peer`. One sealed before the pin was
    /// made is of an earlier pair of the same devices (it waited in a
    /// mailbox or an outbox while they paired again) and is ignored
    /// (pairing.md § Unpairing; [`Self::sealed_before_pairing`]).
    pub(super) async fn pair_remove(&self, peer: &DeviceId, body: &serde_json::Map<String, Value>) {
        let file = self.sealer.dir.load_peer(peer);
        if let Some(sealed) = body.get(SEALED_AT_MS).and_then(Value::as_i64)
            && self.sealed_before_pairing(peer, sealed, file.as_ref().ok().and_then(Option::as_ref))
        {
            batonly_core::elog!(
                "batonly-connector: ignored a pair.remove from {peer} sealed before the current pairing"
            );
            return;
        }
        batonly_core::elog!(
            "batonly-connector: {peer} unpaired; revoking its grant and forgetting it"
        );
        // The owner's "left" notice (C49): what was kept of the device is
        // read before its pin goes, and the cards its leaving stopped are
        // what this removal's revocation canceled (as for a swap, C14).
        // Not for the owner's own device, nor a device with no pin.
        let left = file
            .as_ref()
            .ok()
            .and_then(Option::as_ref)
            .is_some_and(|p| !p.record.own_device);
        let person = self.person(peer);
        if left {
            self.swap_stopped_slot(peer, true);
        }
        // C16: an own device is not a friend, and nothing it wrote is
        // erased. Read before `retire` below ends its standing (a reload
        // after that saves the pin without the mark).
        let own_device = file
            .as_ref()
            .ok()
            .and_then(Option::as_ref)
            .is_some_and(|p| p.record.own_device)
            || self.sealer.peer(peer).is_some_and(|r| r.own_device);
        // Accepted: from here on the pair is not held as own-device
        // (pairing.md § Own devices), not only once its pin is deleted.
        self.sealer.retire(peer, TaskReason::PeerUnpaired);
        let retired = self
            .retire_peer(peer, PEER_UNPAIRED, seen_pin(file.as_ref()), own_device)
            .await;
        // Not when it was paired again meanwhile (its new pin is kept); a
        // device whose copies could not be ended yet has left all the same
        // (its unpairing is finished later).
        if left {
            let stopped = self.swap_stopped_slot(peer, false).is_some_and(|n| n > 0);
            if retired.forgotten || !retired.copies_ended {
                self.notice_left(peer, person, stopped);
            }
        }
    }

    /// B's user unpairs `peer` (pairing.md § Unpairing): its grant is
    /// revoked (its tasks end `CANCELED` with `peer_unpaired`, the
    /// revocation in the grant's audit log), `pair.remove` is sealed for
    /// it through the outbox, and it is forgotten as when it unpairs (pin,
    /// own-device mark and notes, the `resend/` note, what else is
    /// queued for it), and taken off the relay allowlist. A rotated key
    /// waiting for its re-check is unpaired the same way, and its
    /// rotation goes with it: nothing of the old key's grant is re-issued.
    ///
    /// `expected`: the pin the person was shown (`Some(None)`: no peer
    /// file), from the command ([`unpair_command`]). When the pin on disk
    /// is another one, the device was paired again since: nothing is
    /// changed ([`UnpairOutcome::PairedAgain`]). `None`: no check (B's
    /// own code and tests).
    ///
    /// The [`UNPAIRING`] row is written first: a stop part way is
    /// finished before the next start serves anything, and running this
    /// again finishes it too. Once done, running it again changes nothing.
    ///
    /// # Errors
    ///
    /// The device's pin can't be read (nothing is changed: an unreadable
    /// pin is never "not paired"), or the row can't be written.
    pub(super) async fn unpair_by_user(
        &self,
        peer: &DeviceId,
        expected: PinShown,
    ) -> Result<Unpaired, DaemonError> {
        let _one = self.unpairings.lock().await;
        let mut row = match self.record_unpairing(peer, expected)? {
            Recorded::NotPaired => return Ok(Unpaired::default()),
            Recorded::PairedAgain => {
                batonly_core::elog!(
                    "batonly-connector: not unpairing {peer}: it was paired again after the unpairing was asked for"
                );
                return Ok(Unpaired {
                    outcome: UnpairOutcome::PairedAgain,
                    ..Unpaired::default()
                });
            }
            Recorded::Row(r) => *r,
        };
        batonly_core::elog!(
            "batonly-connector: unpairing {peer} (asked on this computer): revoking its grant, telling it and forgetting it"
        );
        Ok(self.finish_unpairing(peer, &mut row).await)
    }

    /// Remove `peer` completely because its invite link moved to another
    /// device before it passed a card (invite.md § A second device, C13):
    /// as [`Self::unpair_by_user`], with `pair.remove {reason:
    /// "replaced"}`. The link it held is the new holder's now (recorded
    /// first), so that link is not withdrawn and it may take it back ("Use
    /// it here"); any other link it still holds is, as for every removal.
    ///
    /// # Errors
    ///
    /// As [`Self::unpair_by_user`].
    pub(super) async fn unpair_replaced(&self, peer: &DeviceId) -> Result<Unpaired, DaemonError> {
        batonly_core::elog!(
            "batonly-connector: removing {peer}: its invite link moved to another device before it passed a card"
        );
        self.unpair_telling(peer, Telling::Replaced).await
    }

    /// Undo the pin and the grant of a device whose admission on an invite
    /// link could not be finished (C13): as [`Self::unpair_by_user`], but
    /// the link stays the device's (the admission puts it back itself), so
    /// it is not withdrawn, at this step or when the unpairing finishes
    /// after a restart.
    ///
    /// # Errors
    ///
    /// As [`Self::unpair_by_user`].
    pub(super) async fn unpair_undone(&self, peer: &DeviceId) -> Result<Unpaired, DaemonError> {
        self.unpair_telling(peer, Telling::Undone).await
    }

    async fn unpair_telling(
        &self,
        peer: &DeviceId,
        telling: Telling,
    ) -> Result<Unpaired, DaemonError> {
        let _one = self.unpairings.lock().await;
        let mut row = match self.record_unpairing_as(peer, PinShown::Unchecked, false, telling)? {
            Recorded::NotPaired | Recorded::PairedAgain => return Ok(Unpaired::default()),
            Recorded::Row(r) => *r,
        };
        Ok(self.finish_unpairing(peer, &mut row).await)
    }

    /// Withdraw every invite link `peer` holds with its holder removed
    /// ([`crate::invites::InviteStore::withdraw_held_by`]). A store that
    /// cannot be written now is noted ([`INVITE_WITHDRAW`]) and tried again
    /// before any invite request is answered and at every tick, until it
    /// is done (Randy's review of C13): the removal goes on meanwhile.
    pub(super) fn withdraw_links_held_by(&self, peer: &DeviceId) {
        match self.invites.store().withdraw_held_by(peer) {
            Ok(0) => {}
            Ok(n) => batonly_core::elog!(
                "batonly-connector: {peer} was removed: {n} invite link(s) it held now refuse it"
            ),
            Err(e) => {
                batonly_core::elog!(
                    "batonly-connector: the invite links {peer} held could not be ended yet ({e}); tried again"
                );
                if let Err(e) = self
                    .sealer
                    .wire
                    .set_meta(&format!("{INVITE_WITHDRAW}{peer}"), "1")
                {
                    batonly_core::elog!("batonly-connector: {e}");
                }
            }
        }
    }

    /// Try again the withdrawals [`Self::withdraw_links_held_by`] noted.
    pub(super) fn retry_link_withdrawals(&self) {
        let Ok(rows) = self.sealer.wire.meta_prefixed(INVITE_WITHDRAW) else {
            return;
        };
        for (key, _) in rows {
            let Ok(peer) = key[INVITE_WITHDRAW.len()..].parse::<DeviceId>() else {
                let _ = self.sealer.wire.delete_meta(&key);
                continue;
            };
            if self.invites.store().withdraw_held_by(&peer).is_ok() {
                let _ = self.sealer.wire.delete_meta(&key);
            }
        }
    }

    /// The first step of [`Self::unpair_by_user`]: the [`UNPAIRING`] row
    /// of `peer`, written; nothing is written when it is not paired, or is
    /// not the pin `expected`.
    pub(super) fn record_unpairing(
        &self,
        peer: &DeviceId,
        expected: PinShown,
    ) -> Result<Recorded, DaemonError> {
        self.record_unpairing_as(peer, expected, false, Telling::Removed)
    }

    /// [`Self::record_unpairing`]; `erase`: B's erase of its relay data
    /// writes it (a new row only: one already there keeps its meaning).
    /// `telling`: what its `pair.remove` says, and whether the links the
    /// device holds are withdrawn (only for [`Telling::Removed`]).
    pub(super) fn record_unpairing_as(
        &self,
        peer: &DeviceId,
        expected: PinShown,
        erase: bool,
        telling: Telling,
    ) -> Result<Recorded, DaemonError> {
        let file = self.sealer.dir.load_peer(peer).map_err(|e| {
            DaemonError::Peer(format!(
                "the pairing record of {peer} can't be read ({e}); nothing was changed. \
                 `batonly grant revoke {peer}` stops sharing with it now"
            ))
        })?;
        // A pin forgotten whose file could not be deleted yet is gone.
        let file = file.filter(|s| !forgotten_on_disk(&self.sealer.wire, s));
        let pin = file.as_ref().map(PinStamp::of);
        if !expected.is(pin) {
            return Ok(if pin.is_some() {
                Recorded::PairedAgain
            } else {
                Recorded::NotPaired
            });
        }
        if file.is_some() && self.sealer.peer(peer).is_none() {
            // Written since the last reload (a pairing just now).
            self.reload_peers();
        }
        let record = match (&file, self.sealer.peer(peer)) {
            (Some(s), _) => s.record.clone(),
            // Its file was deleted by hand while the connector ran.
            (None, Some(r)) => r,
            (None, None) => return Ok(Recorded::NotPaired),
        };
        let old = self.unpairing(peer);
        if old.is_none()
            && matches!(
                self.sealer.wire.meta(&format!("{UNPAIRING}{peer}")),
                Ok(Some(_))
            )
        {
            // A row that is there and does not read is an unfinished one
            // of another pin as far as anyone can tell (#786, K6A-21).
            self.owe_requester_end(
                peer,
                "an unpairing record of it that does not read is replaced by a new one",
            );
        }
        if let Some(o) = &old
            && !o.forgotten
            && o.pin != pin
        {
            // The device was paired again while an unpairing of the old
            // pin still waited: the new row replaces it, so its requester
            // end is noted before it goes (#786, K6A-13).
            self.owe_requester_end(
                peer,
                "an unpairing of its earlier pin was still waiting and a new one replaces it",
            );
        }
        let row = match old {
            // One a stop interrupted: the same `pair.remove`.
            Some(r) if r.pin == pin && !r.forgotten => r,
            _ => Unpairing {
                // The grant the unpairing revokes, so a stop before that
                // and a new pairing since revoke that grant and no other
                // (no clock compared).
                grant: match self.current_grant(peer)? {
                    Ok(Some(g)) if g.status == GrantStatus::Active => Some(GrantSeen {
                        id: g.grant_id.as_str().to_owned(),
                        revision: Some(g.revision),
                    }),
                    Ok(_) => None,
                    // Ended as far as it can be identified.
                    Err(id) => Some(GrantSeen {
                        id: id.as_str().to_owned(),
                        revision: None,
                    }),
                },
                pin,
                envelope: new_envelope_id(self.now())
                    .map_err(|e| DaemonError::Peer(e.to_string()))?
                    .as_str()
                    .to_owned(),
                record,
                forgotten: false,
                sealed: false,
                at: self.now().unix_millis(),
                tries: 0,
                next_try: 0,
                erase,
                telling,
            },
        };
        self.save_unpairing(peer, &row)?;
        let mut row = row;
        // A removal meeting an unpairing that kept the link (an admission
        // undone) makes it a removal: the links go too.
        if telling == Telling::Removed && row.telling == Telling::Undone {
            row.telling = Telling::Removed;
            self.save_unpairing(peer, &row)?;
        }
        // Every removal ends the links the device holds, so it is answered
        // `removed` on its own link and never let in on it again (C13;
        // Randy's review of C12). A replaced device no longer holds the link
        // it was replaced on, so only its others go; an admission undone
        // keeps its link (the admission puts it back).
        if row.telling != Telling::Undone {
            self.withdraw_links_held_by(peer);
        }
        Ok(Recorded::Row(Box::new(row)))
    }

    /// Whether an unpair of `peer` has begun and is not finished: its
    /// standing is being ended here, or an unpairing row waits (also one
    /// a stop left). A store that can't be read says yes. Once it has
    /// begun, the pin may have been saved without its own-device mark, so
    /// only the unpair (from its row's copy of the pin) decides an erase.
    pub(super) fn unpair_begun(&self, peer: &DeviceId) -> bool {
        self.sealer.retiring_reason(peer).is_some()
            || !matches!(
                self.sealer.wire.meta(&format!("{UNPAIRING}{peer}")),
                Ok(None)
            )
    }

    fn save_unpairing(&self, peer: &DeviceId, row: &Unpairing) -> Result<(), DaemonError> {
        Ok(self
            .sealer
            .wire
            .set_meta(&format!("{UNPAIRING}{peer}"), &row.to_string())?)
    }

    /// [`Self::retire_peer_inner`]'s erase of an unpaired friend's words
    /// (C16): when the device was paired again since `seen`, the new
    /// pairing's are kept.
    async fn erase_unpaired(
        &self,
        peer: &DeviceId,
        seen: Seen,
        own_device: bool,
        old_grant: Option<&str>,
    ) {
        let repaired_at = match (seen, self.sealer.dir.load_peer(peer)) {
            (Some(Some(old)), Ok(Some(now))) if PinStamp::of(&now) != old => {
                Some(now.record.paired_at)
            }
            _ => None,
        };
        self.erase_friend(
            peer,
            super::erase_friend::Exit::Unpaired {
                repaired_at,
                own_device,
                old_grant,
            },
        )
        .await;
    }

    /// Carry out the unpairing `row` of `peer` (every step can run again).
    pub(super) async fn finish_unpairing(&self, peer: &DeviceId, row: &mut Unpairing) -> Unpaired {
        let rotation = self.pending_rotation(peer).is_some();
        let r = self
            .retire_peer_telling(
                peer,
                PEER_UNPAIRED,
                Some(row.pin),
                Some(&*row),
                // The pin as it was when B's user asked (C16).
                row.record.own_device,
                row.old_grant(),
            )
            .await;
        let sealing = r.told.unwrap_or(Sealing::Never);
        if !r.copies_ended {
            // #425: kept as it is (pin and row) for the tick to finish.
            return Unpaired {
                outcome: UnpairOutcome::Unpaired,
                revoked: r.revoked,
                queued: sealing == Sealing::Sealed,
                retrying: true,
                envelope: Some(row.envelope.clone()),
                rotation,
            };
        }
        if r.forgotten {
            // Finished: a set-aside record kept for this device is done.
            self.forget_set_aside(peer);
        }
        if !r.forgotten || sealing == Sealing::Never {
            // Paired again meanwhile (the `pair.remove` is not the new
            // pair's), or nothing can ever be sealed to it.
            self.drop_unpairing(peer, row);
        } else {
            row.forgotten = true;
            row.sealed = sealing == Sealing::Sealed;
            // The backoff of a failing requester end (#786) is over; the
            // `pair.remove` seal retries count from none.
            row.tries = 0;
            row.next_try = 0;
            if let Err(e) = self.save_unpairing(peer, row) {
                batonly_core::elog!("batonly-connector: {e}");
            }
        }
        Unpaired {
            outcome: if r.forgotten {
                UnpairOutcome::Unpaired
            } else {
                UnpairOutcome::PairedAgain
            },
            revoked: r.revoked,
            queued: r.forgotten && sealing == Sealing::Sealed,
            retrying: r.forgotten && sealing == Sealing::Later,
            envelope: Some(row.envelope.clone()),
            rotation,
        }
    }

    /// Whether `peer`'s unpairing row is still waiting for the end of its
    /// requester's copies (#425): a row that is there and not yet
    /// `forgotten` after [`Self::finish_unpairing`] (the pin was kept).
    pub(super) fn unpairing_end_owed(&self, peer: &DeviceId) -> bool {
        // A row that can't be read counts as owed: fail closed.
        unpairing_unfinished(&self.sealer.wire, peer)
    }

    /// The [`UNPAIRING`] row of `peer`, if there is one that reads.
    fn unpairing(&self, peer: &DeviceId) -> Option<Unpairing> {
        unpairing_row(&self.sealer.wire, peer)
    }

    /// Give up on the unpairing `row` of `peer`: its `pair.remove`, if it
    /// still waits, then the row.
    fn drop_unpairing(&self, peer: &DeviceId, row: &Unpairing) {
        let wire = &self.sealer.wire;
        if wire.is_pending(&row.envelope).unwrap_or(false) {
            let _ = wire.mark_pushed(&row.envelope, self.now());
            self.note_pair_remove(PAIR_REMOVE_DROPPED, &row.envelope);
        }
        let _ = wire.delete_meta(&format!("{UNPAIRING}{peer}"));
    }

    /// Carry on with the unpairings by B's user: finish those a stop
    /// interrupted (also before a start serves anything), seal again a
    /// `pair.remove` that could not be sealed for now, and drop the rows of
    /// those whose `pair.remove` is no longer waiting (each tick). Skipped
    /// while an unpairing command runs, which does the same.
    pub(super) async fn resume_unpairings(&self) {
        self.resume_unpairings_with(false).await;
    }

    /// [`Self::resume_unpairings`] at a start, before anything is served:
    /// a wait a failing requester end set before the stop does not apply
    /// (#786), as the start is a fresh attempt.
    pub(super) async fn resume_unpairings_at_start(&self) {
        self.resume_unpairings_with(true).await;
    }

    /// The relay named by the record of the oldest unpairing by B's user
    /// whose pin is forgotten and whose `pair.remove` has not gone yet:
    /// with no pair left and no configured relay the daemon would not dial,
    /// and the peer would not learn it was unpaired (#944). `None`: no row
    /// waits (the row is deleted once the `pair.remove` is pushed or given
    /// up, so this ends by itself).
    pub(super) fn relay_of_waiting_unpairing(&self) -> Option<String> {
        waiting_unpairing_relay(&self.sealer.wire)
    }

    async fn resume_unpairings_with(&self, at_start: bool) {
        let Ok(_one) = self.unpairings.try_lock() else {
            return;
        };
        let Ok(rows) = self.sealer.wire.meta_prefixed(UNPAIRING) else {
            return;
        };
        for (key, v) in rows {
            let Ok(peer) = key[UNPAIRING.len()..].parse::<DeviceId>() else {
                batonly_core::elog!(
                    "batonly-connector: dropped an unpairing record whose key names no device"
                );
                let _ = self.sealer.wire.delete_meta(&key);
                continue;
            };
            let Ok(mut row) = serde_json::from_str::<Unpairing>(&v) else {
                self.finish_unreadable_unpairing(&peer, &key).await;
                continue;
            };
            if row.erase && !row.forgotten && !self.erase_ok(&peer, &row.envelope) {
                batonly_core::elog!(
                    "batonly-connector: dropped the unpairing of {peer} that an erase of the relay data began: the relay had not answered, so the pair is kept"
                );
                let _ = self.sealer.wire.delete_meta(&key);
                continue;
            }
            if row.forgotten {
                self.follow_unpairing(&peer, &mut row);
                continue;
            }
            match self.sealer.dir.load_peer(&peer) {
                // Waits until it reads.
                Err(_) => {}
                Ok(Some(s)) if Some(PinStamp::of(&s)) != row.pin => {
                    if !at_start && !retry_due(self.now().unix_millis(), row.next_try) {
                        continue;
                    }
                    if !self.unpaired_then_paired_again(&peer, &row).await {
                        self.back_off_unpairing(&peer, &mut row);
                    }
                }
                Ok(_) => {
                    // A requester end that keeps failing waits (#786,
                    // K6A-09): the row's `tries` and `next_try`.
                    if !at_start && !retry_due(self.now().unix_millis(), row.next_try) {
                        continue;
                    }
                    let retry = row.tries > 0;
                    if !retry {
                        batonly_core::elog!(
                            "batonly-connector: finishing the unpairing of {peer} that is not finished yet (a stop interrupted it, or the end of its agent copies failed)"
                        );
                    }
                    self.finish_unpairing(&peer, &mut row).await;
                    // #425: while the requester's end fails the row and
                    // `erase_ok` stay, so the next pass retries it.
                    let owed = self.unpairing_end_owed(&peer);
                    if owed {
                        if !row.forgotten {
                            self.back_off_unpairing(&peer, &mut row);
                        }
                    } else {
                        if retry {
                            batonly_core::elog!(
                                "batonly-connector: the agent copies of {peer} ended; its unpairing is finished"
                            );
                        }
                        if row.erase {
                            // The relay erased: its allowlist changes still
                            // to be made are moot, as in the live path.
                            let _ = self.clear_erase_ok(&peer);
                            drop_relay_removals(&self.sealer.wire);
                        }
                    }
                }
            }
        }
        self.resume_owed_ends(at_start).await;
    }

    /// An unpairing record of `peer` that does not read: which pin it was
    /// for and its `pair.remove` are lost. It is finished towards
    /// forgetting, not trust: whatever pin of the device is there is
    /// unpaired here (its grant revoked, it forgotten and taken off the
    /// relay allowlist), and the device is told nothing (a fresh
    /// `pair.remove` could undo a pairing made since on its side too).
    async fn finish_unreadable_unpairing(&self, peer: &DeviceId, key: &str) {
        batonly_core::elog!(
            "batonly-connector: the record of the unpairing of {peer} does not read; unpairing it here without telling it (ask its user to unpair this computer too)"
        );
        // C16: the row that would say whether the pin was an own device's
        // does not read; the pin as loaded now says it, unless an earlier
        // run's `retire` already ended its standing and a reload saved it
        // without the mark (then it is erased as a friend's).
        let own_device = self.sealer.peer(peer).is_some_and(|r| r.own_device);
        let r = self
            .retire_peer_telling(peer, PEER_UNPAIRED, None, None, own_device, None)
            .await;
        // #425: kept for the next pass while the requester's end fails.
        if r.copies_ended {
            let _ = self.sealer.wire.delete_meta(key);
            // Only once the pin is forgotten, never while its file is there.
            if r.forgotten {
                self.forget_set_aside(peer);
            }
            // The row is gone, so is what its erase marker was for.
            let _ = self.clear_erase_ok(peer);
        }
    }

    /// The forgotten pair of `row`: seal its `pair.remove` again if it
    /// could not be sealed for now (for as long as the message would
    /// live), or drop the row once the message no longer waits.
    fn follow_unpairing(&self, peer: &DeviceId, row: &mut Unpairing) {
        if row.sealed {
            if !self.sealer.wire.is_pending(&row.envelope).unwrap_or(true) {
                let _ = self.sealer.wire.delete_meta(&format!("{UNPAIRING}{peer}"));
            }
            return;
        }
        let lives = default_ttl("pair.remove", false).unwrap_or(7 * 86_400);
        let ends = row.at.saturating_add(
            i64::try_from(lives)
                .unwrap_or(i64::MAX)
                .saturating_mul(1000),
        );
        if self.now().unix_millis() >= ends {
            self.drop_unpairing(peer, row);
            return;
        }
        let now = self.now().unix_millis();
        if now < row.next_try {
            return;
        }
        match self.send_pair_remove(peer, row) {
            Sealing::Sealed => {
                row.sealed = true;
                if let Err(e) = self.save_unpairing(peer, row) {
                    batonly_core::elog!("batonly-connector: {e}");
                }
            }
            Sealing::Later => {
                // A minute, doubling, at most an hour.
                row.tries = row.tries.saturating_add(1);
                let wait = 60_000_i64
                    .saturating_mul(1 << (row.tries - 1).min(6))
                    .min(3_600_000);
                row.next_try = now.saturating_add(wait);
                if let Err(e) = self.save_unpairing(peer, row) {
                    batonly_core::elog!("batonly-connector: {e}");
                }
            }
            Sealing::Never => self.drop_unpairing(peer, row),
        }
    }

    /// The unpairing `row` of `peer` was interrupted before the pin was
    /// forgotten, and the device has been paired again since: the old
    /// pair's grant, the one the row names, is revoked all the same if it
    /// is still that revision (a grant issued or re-issued since is the new
    /// pair's, and stays), the new pin is kept, it is told nothing, and
    /// the row goes. A grant that can't be read now keeps the row, for the
    /// next tick. Whether the row went (`false`: kept, for the caller to
    /// back off).
    async fn unpaired_then_paired_again(&self, peer: &DeviceId, row: &Unpairing) -> bool {
        let still_old = match (&row.grant, self.current_grant(peer)) {
            (_, Err(e)) => {
                batonly_core::elog!(
                    "batonly-connector: {peer} was paired again before its unpairing finished; reading its grant: {e}; trying again"
                );
                return false;
            }
            (Some(seen), Ok(Ok(Some(g)))) => {
                g.status == GrantStatus::Active
                    && g.grant_id.as_str() == seen.id
                    && seen.revision.is_none_or(|r| r == g.revision)
            }
            // No grant then, or none now.
            (None, Ok(_)) | (Some(_), Ok(Ok(None))) => false,
            // Unreadable: ended as far as it can be identified, as
            // `retire_peer_telling` does.
            (Some(seen), Ok(Err(id))) => id.as_str() == seen.id,
        };
        if row.tries == 0 {
            batonly_core::elog!(
                "batonly-connector: {peer} was paired again before its unpairing finished; {}keeping the new pair",
                if still_old {
                    "revoking the old pair's grant and "
                } else {
                    ""
                }
            );
        }
        if still_old {
            // `seen` is the unpaired pin: the new one is kept.
            // C16: the old pin's own-device mark, as the row keeps it; the
            // pin loaded now is the new pair's (Randy, #1670).
            self.retire_peer_telling(
                peer,
                PEER_UNPAIRED,
                Some(row.pin),
                None,
                row.record.own_device,
                row.old_grant(),
            )
            .await;
        }
        // #425: the unpaired pair's requester ends here whatever became of
        // its grant (an erase's grant was revoked before the relay
        // answered, its copies kept until now): the new pair never inherits
        // its copies, and is a new requester at its next grant.
        // Kept for the next pass while that fails: never dropped with the
        // old requester still mapped.
        if !self.end_requester_now(peer).await {
            return false;
        }
        // C16 (#1417): the unpaired pairing's words go, not the new
        // pairing's (its grants are issued after its pin), also when the
        // old grant was gone already. Not for B's erase of its relay data.
        if !still_old
            && !row.erase
            && let Ok(Some(now)) = self.sealer.dir.load_peer(peer)
        {
            self.erase_friend(
                peer,
                super::erase_friend::Exit::Unpaired {
                    repaired_at: Some(now.record.paired_at),
                    // The old pin's, as the row keeps it.
                    own_device: row.record.own_device,
                    old_grant: row.old_grant(),
                },
            )
            .await;
        }
        if row.erase {
            let _ = self.clear_erase_ok(peer);
        }
        self.drop_unpairing(peer, row);
        true
    }

    /// Whether the `pair.remove` `envelope_id` for `peer` may be pushed:
    /// not once the device was paired again since B's user unpaired it (a
    /// pin on disk other than the one unpaired), or when nothing says which
    /// pair it was for (it would undo the new pair). When the record or
    /// the pin can't be read, it is held and looked at again later.
    pub(super) fn pair_remove_check(&self, peer: &DeviceId, envelope_id: &str) -> PushCheck {
        let row = match self.sealer.wire.meta(&format!("{UNPAIRING}{peer}")) {
            Ok(Some(v)) => serde_json::from_str::<Unpairing>(&v).ok(),
            Ok(None) => None,
            Err(_) => return PushCheck::Hold,
        };
        let on_disk = self.sealer.dir.load_peer(peer).map_err(drop);
        outdated(
            row.as_ref(),
            envelope_id,
            on_disk.as_ref().map(Option::as_ref).map_err(|&()| ()),
        )
    }

    /// The note that the relay took B's own `pair.remove` `envelope_id`
    /// (see [`Self::note_pair_remove`]), as a meta row for the transaction
    /// that marks the row taken (#1331).
    pub(super) fn pair_remove_taken_note(&self, envelope_id: &str) -> (String, String) {
        let until = self.now().unix_millis().saturating_add(PAIR_REMOVE_NOTE_MS);
        (
            format!("{PAIR_REMOVE_TAKEN}{envelope_id}"),
            until.to_string(),
        )
    }

    /// The relay refused B's own `pair.remove` `envelope_id` for `peer`
    /// for good (the device took B off its allowlist): its row was dropped,
    /// and the unpairing's record goes too, with the forgotten device's
    /// keys and name.
    pub(super) fn pair_remove_refused(&self, peer: &DeviceId, envelope_id: &str) {
        // #425: only once the pin is forgotten (the requester's end
        // succeeded); before that the row stays for the end to be retried.
        if self
            .unpairing(peer)
            .is_some_and(|r| r.envelope == envelope_id && r.forgotten)
        {
            let _ = self.sealer.wire.delete_meta(&format!("{UNPAIRING}{peer}"));
        }
    }

    /// Note what became of B's own `pair.remove` `envelope_id`, for
    /// `batonly pair remove` to read ([`unpair_progress`]); kept an hour.
    pub(super) fn note_pair_remove(&self, prefix: &str, envelope_id: &str) {
        let until = self.now().unix_millis().saturating_add(PAIR_REMOVE_NOTE_MS);
        let _ = self
            .sealer
            .wire
            .set_meta(&format!("{prefix}{envelope_id}"), &until.to_string());
    }

    /// Drop the notes of [`Self::note_pair_remove`] that have lapsed
    /// (housekeeping).
    pub(super) fn prune_pair_remove_notes(&self) {
        let now = self.now().unix_millis();
        for prefix in [PAIR_REMOVE_TAKEN, PAIR_REMOVE_DROPPED, RELAY_REMOVED] {
            let _ = self.sealer.wire.delete_meta_lapsed(prefix, now);
        }
    }

    /// Whether an envelope `peer` sealed at `sealed` (ms, its clock)
    /// predates the current pin of it.
    ///
    /// Both times are the peer's clock: the pin keeps the `ts` of the
    /// peer's last pairing envelope (or its rotation's `at`), read from the
    /// file, which a pairing made while the daemon runs has updated before
    /// memory. Anything it sealed for an earlier pair is older on that
    /// clock, and anything since is not, however far its clock is from
    /// this one; a tie counts as since.
    ///
    /// A pin made before that time was kept has only `paired_at`, this
    /// device's clock. Then the envelope counts as earlier only if it is
    /// older by more than the envelope skew ([`SKEW_MS`]), so a sender
    /// whose clock is behind by up to that much is still unpaired. A wrong
    /// guess this way costs an unwanted unpairing, which re-pairing
    /// repairs; the other way would leave a pair A thinks is gone.
    fn sealed_before_pairing(
        &self,
        peer: &DeviceId,
        sealed: i64,
        file: Option<&StoredPeer>,
    ) -> bool {
        if let Some(at) = file.and_then(|s| s.peer_paired_at_ms) {
            return sealed < i64::try_from(at).unwrap_or(i64::MAX);
        }
        let paired_at = [
            self.sealer.peer(peer).map(|r| r.paired_at),
            file.map(|s| s.record.paired_at),
        ]
        .into_iter()
        .flatten()
        .max();
        paired_at.is_some_and(|p| sealed.saturating_add(SKEW_MS) < p.unix_millis())
    }

    /// Revoke `peer`'s live grant with `reason`, drop its runtime token and
    /// forget its pin. Safe to repeat. Serialised with grant issuing, so no
    /// grant can land for the peer once it is forgotten.
    ///
    /// `seen` is the pin the decision was made on ([`seen_pin`]): one
    /// written since, by `batonly pair` in another process while the
    /// revocation ran, is a new pair and is kept ([`Self::forget_peer`]).
    ///
    /// `grant_ops` is held for the whole revocation, runtime cancels and a
    /// possible Hermes gateway restart included: a `grant issue` or
    /// `pair confirm` arriving meanwhile waits in the command loop until it
    /// ends. A delay, not a deadlock (neither holds another lock across it).
    /// Commands run one at a time, so a `grant revoke` for another peer
    /// queued behind that command waits too (bounded by the revocation:
    /// about 45 s of runtime cancels plus a Hermes gateway restart; see
    /// mvp-decisions).
    ///
    /// When the requester's end fails (#425) the pin is kept and the end
    /// is owed. An unpairing row for the pin seen carries it (the tick
    /// finishes it, for that pin only: a pairing made meanwhile is not
    /// unpaired); when no row can be written (the device was paired again
    /// while this ran, its pin is gone, or the store failed) an
    /// [`END_OWED`] note carries it instead, and the tick retries the end
    /// from the device ID alone (#786, K6A-02). Either way the log says
    /// which. A row written here is later finished as an unpairing by B's
    /// user, so B seals a `pair.remove` to a peer that unpaired first
    /// (which that peer, having forgotten B, ignores) and a rotation's
    /// retry runs as `peer_unpaired`: accepted, for the one recovery path
    /// that already exists.
    ///
    /// `own_device`: the pin retired was an own device's, read by the
    /// caller before anything ended its standing (C16: its words are not
    /// erased).
    async fn retire_peer(
        &self,
        peer: &DeviceId,
        reason: &str,
        seen: Seen,
        own_device: bool,
    ) -> Retired {
        // The row or the note is written inside the retirement, under the
        // same `grant_ops` hold (#786, K6A-15).
        self.retire_peer_inner(
            peer,
            reason,
            seen,
            None,
            Retire {
                forget: true,
                copy_end: CopyEnd::Forget,
                owe: true,
                own_device,
                // `pair.remove` and rotations: no unpairing row.
                old_grant: None,
            },
        )
        .await
    }

    /// The end of `peer`'s requester failed in [`Self::retire_peer`], with
    /// `grant_ops` still held by it: the unpairing row for the pin seen, or
    /// when none can be written an [`END_OWED`] note (#786, K6A-02,
    /// K6A-14, K6A-15).
    fn owe_after_failed_end(&self, peer: &DeviceId, seen: Seen) {
        match self.record_unpairing(peer, pin_shown(seen)) {
            Ok(Recorded::Row(r)) => {
                batonly_core::elog!(
                    "batonly-connector: {peer} is not forgotten yet (its agent copies could not be ended); an unpairing record was written and the connector retries it with a growing wait"
                );
                // An erase's row the relay has not confirmed may still be
                // cancelled, and the end it carries with it: also noted
                // (#786, K6A-20).
                if r.erase && !self.erase_ok(peer, &r.envelope) {
                    self.owe_requester_end(
                        peer,
                        "the record is an erase's, which the relay has not confirmed, so it may be cancelled",
                    );
                }
            }
            Ok(other) => {
                let what = if matches!(other, Recorded::PairedAgain) {
                    "it was paired again meanwhile, so no unpairing record was written for the pin seen"
                } else {
                    "it has no pin to record an unpairing for"
                };
                self.owe_requester_end(
                    peer,
                    &format!("{what}; the requester's end is noted and the connector retries it"),
                );
            }
            Err(e) => {
                batonly_core::elog!("batonly-connector: {e}");
                // The pin may read fine (a grant read or a row write
                // failed): it stays either way, since the note only ends
                // the requester.
                self.owe_requester_end(
                    peer,
                    "no unpairing record could be written, so its pin stays: the requester's end is noted and the connector retries it, and `batonly pair remove` forgets the pin",
                );
            }
        }
    }

    /// Note that the requester end of `peer` is owed ([`END_OWED`]), and
    /// say why in the log. Says plainly when even the note can't be
    /// written (then nothing retries it here: the sweep still retires the
    /// copies under the revoke retention).
    fn owe_requester_end(&self, peer: &DeviceId, why: &str) {
        let wire = &self.sealer.wire;
        let key = format!("{END_OWED}{peer}");
        match wire.meta(&key) {
            Ok(Some(_)) => {
                batonly_core::elog!("batonly-connector: {peer}: the requester's end is still owed");
                return;
            }
            Ok(None) => {}
            Err(e) => {
                batonly_core::elog!(
                    "batonly-connector: {peer}: the requester's end failed and the note of it can't be read ({e}); nothing here retries it"
                );
                return;
            }
        }
        let note = EndOwed {
            at: self.now().unix_millis(),
            ..EndOwed::default()
        };
        match wire.set_meta(&key, &serde_json::to_string(&note).unwrap_or_default()) {
            Ok(()) => batonly_core::elog!(
                "batonly-connector: the end of the requester of {peer} is owed: {why}"
            ),
            Err(e) => batonly_core::elog!(
                "batonly-connector: {peer}: the requester's end failed and could not be noted ({e}); nothing here retries it (the copies' sweep still retires them)"
            ),
        }
    }

    /// End the requester `peer` maps to now (the copies' unpair or, while
    /// a key rotation waits, its decline; without copies the mapping).
    /// Whether it ended.
    async fn end_requester_now(&self, peer: &DeviceId) -> bool {
        if let Some(c) = &self.copies {
            let ops = crate::instances::GrantOps::new(self.grant_ops.lock().await);
            match self.pending_rotation(peer) {
                Some(p) => c.decline(&ops, &p.old).await,
                None => c.unpair(&ops, peer).await,
            }
            .is_ok()
        } else {
            self.end_requester_without_copies(peer).is_ok()
        }
    }

    /// The tick's retry of the [`END_OWED`] notes (#786, K6A-02, K6A-09):
    /// each one whose wait has passed, unless an unpairing row for the
    /// device is there to carry the end. A failure backs off and logs once
    /// (the first); the end that works deletes the note.
    async fn resume_owed_ends(&self, at_start: bool) {
        let wire = &self.sealer.wire;
        let Ok(notes) = wire.meta_prefixed(END_OWED) else {
            return;
        };
        for (key, v) in notes {
            let Ok(peer) = key[END_OWED.len()..].parse::<DeviceId>() else {
                let _ = wire.delete_meta(&key);
                continue;
            };
            // Fail closed on a note that does not read: owed, due now.
            let mut note = serde_json::from_str::<EndOwed>(&v).unwrap_or_default();
            let now = self.now().unix_millis();
            if !at_start && !retry_due(now, note.next_try) {
                continue;
            }
            // The row's own retry ends it, when the tick can act on the row:
            // a row that does not read, or whose pin does not read, waits
            // without limit, so the note's retry runs then (#786, K6A-16).
            if let Some(r) = self.unpairing(&peer).filter(|r| !r.forgotten)
                && tick_can_act(
                    &self
                        .sealer
                        .dir
                        .load_peer(&peer)
                        .map(|f| f.map(|s| PinStamp::of(&s))),
                    r.pin,
                    || self.current_grant(&peer).is_ok(),
                )
            {
                continue;
            }
            if self.end_requester_now(&peer).await {
                let _ = wire.delete_meta(&key);
                batonly_core::elog!("batonly-connector: the requester end owed for {peer} is done");
                continue;
            }
            note.tries = note.tries.saturating_add(1);
            note.next_try = now.saturating_add(end_retry_wait(note.tries));
            if note.tries == 1 {
                batonly_core::elog!(
                    "batonly-connector: the requester end owed for {peer} failed again; trying again with a growing wait"
                );
            }
            let _ = wire.set_meta(&key, &serde_json::to_string(&note).unwrap_or_default());
        }
    }

    /// Back off the retry of unpairing `row` of `peer` whose requester end
    /// failed (#786, K6A-09): the row's `tries` and `next_try` carry the
    /// wait, which [`Self::finish_unpairing`] resets once the pin is
    /// forgotten. Logs the first failure only.
    fn back_off_unpairing(&self, peer: &DeviceId, row: &mut Unpairing) {
        let now = self.now().unix_millis();
        row.tries = row.tries.saturating_add(1);
        row.next_try = now.saturating_add(end_retry_wait(row.tries));
        if row.tries == 1 {
            batonly_core::elog!(
                "batonly-connector: the unpairing of {peer} is not finished (its agent copies or grant could not be settled); trying again with a growing wait"
            );
        }
        if let Err(e) = self.save_unpairing(peer, row) {
            batonly_core::elog!("batonly-connector: {e}");
        }
    }

    /// [`Self::retire_peer`]; with `tell`, B's user unpairs: after the
    /// revocation and before the pin is forgotten, the peer is sent
    /// `pair.remove` under the envelope ID `tell`, which alone is kept of
    /// what is queued for it ([`Self::send_pair_remove`]).
    async fn retire_peer_telling(
        &self,
        peer: &DeviceId,
        reason: &str,
        seen: Seen,
        tell: Option<&Unpairing>,
        own_device: bool,
        old_grant: Option<&str>,
    ) -> Retired {
        self.retire_peer_inner(
            peer,
            reason,
            seen,
            tell,
            Retire {
                forget: true,
                copy_end: CopyEnd::Forget,
                owe: false,
                own_device,
                old_grant,
            },
        )
        .await
    }

    /// [`Self::retire_peer_telling`]; with `forget` false (B's erase of its
    /// relay data, #561, before the relay has answered) the grant is
    /// revoked, its tasks end and the peer is told, but the pin, the
    /// own-device mark and the rest are kept. `copy_end`: what becomes of
    /// the peer's per-requester copies (#425): held for an accepted key
    /// rotation, else purged as at an unpair.
    async fn retire_peer_inner(
        &self,
        peer: &DeviceId,
        reason: &str,
        seen: Seen,
        tell: Option<&Unpairing>,
        how: Retire<'_>,
    ) -> Retired {
        let Retire {
            forget,
            copy_end,
            owe,
            own_device,
            old_grant,
        } = how;
        let ends_with = crate::revocation::cancel_reason(reason);
        if forget {
            self.sealer.retire(peer, ends_with);
        }
        let ops = crate::instances::GrantOps::new(self.grant_ops.lock().await);
        let live = match self.current_grant(peer) {
            Ok(Ok(g)) => g.filter(|g| g.status == GrantStatus::Active),
            // Revoked as far as it can be identified (audit CN-10); the
            // token is dropped below.
            Ok(Err(id)) => {
                if let Err(e) = self
                    .orch
                    .end_unreadable_grant(&id, peer, reason, false)
                    .await
                {
                    batonly_core::elog!(
                        "batonly-connector: ending the unreadable grant of {peer}: {e}"
                    );
                }
                None
            }
            Err(e) => {
                batonly_core::elog!("batonly-connector: reading the grant of {peer}: {e}");
                None
            }
        };
        let revoked = live.as_ref().map(|g| g.grant_id.clone());
        match live {
            // Revocation drops the runtime token (step 3); a revocation
            // that fails part way stays pending and the tick finishes it.
            Some(g) => self.revoke_or_retry(peer, &g.grant_id, reason).await,
            None => {
                let _ = self.adapter.drop_peer(peer).await;
            }
        }
        // A Mode 3 task the revocation did not end (the peer had no live
        // grant to revoke) ends here, with the same reason.
        self.end_mode3_tasks_of(peer, Some(ends_with)).await;
        // #425: the requester's copies, in the same `grant_ops` hold as the
        // revocation (a sweep can't see the revoked grant first). An
        // accepted rotation holds them (§ 4.7 step 1); anything else
        // forgets the requester (§ 4.6). Unpairing a rotated key whose
        // rotation still waits declines it: the requester maps through the
        // old device until the confirm (§ 4.7 step 4). Not for an erase the
        // relay hasn't confirmed (`forget` false): it may still be
        // cancelled, and its unpairing's finish (with `forget`) purges.
        // What an earlier ending of this device queued for the wire store and
        // never used is dropped first, so that what the ending below queues
        // is all the one forget of this pairing can take (#597).
        self.discard_queued_endings(peer);
        // C92: the friend's page ends on this `pair.remove` (the
        // `grant.revoke` above does not end it), so it is sealed and
        // sent BEFORE the copy purge below, which can take minutes. The
        // revocation's queue is flushed first: `send_pair_remove` drops
        // what is still unpushed for the peer (but this envelope), so it
        // must see the revoke already sealed, never before. Only the
        // order moves: the purge, the erase and the pin's forgetting
        // below are as before.
        self.orch.flush_and_wait().await;
        let told = tell.map(|row| self.send_pair_remove(peer, row));
        if told.is_some() {
            self.orch.flush_and_wait().await;
        }
        let mut copies_ended = true;
        if forget && let Some(c) = &self.copies {
            match copy_end {
                CopyEnd::Hold => c.hold(&ops, peer).await,
                CopyEnd::Forget => {
                    // C100: said by `batonly pair remove` while the copy is ended
                    // and purged, which can take a minute or two.
                    let noted = self.note_copy_end(peer);
                    copies_ended = match self.pending_rotation(peer) {
                        Some(p) => c.decline(&ops, &p.old).await,
                        None => c.unpair(&ops, peer).await,
                    }
                    .is_ok();
                    if noted {
                        let _ = self.sealer.wire.delete_meta(&format!("{COPY_END}{peer}"));
                    }
                }
            }
        }
        // Without per-requester copies nothing else ends the requester's
        // mapping: it ends here, with its starter ledger in the same commit,
        // so a re-paired key starts with a fresh allowance (spec § 3.3).
        if forget && self.copies.is_none() && matches!(copy_end, CopyEnd::Forget) {
            copies_ended = self.end_requester_without_copies(peer).is_ok();
        }
        // The requester has ended: an owed end noted for the device (#786)
        // is done, whichever path ended it.
        if forget && copies_ended && matches!(copy_end, CopyEnd::Forget) {
            let _ = self.sealer.wire.delete_meta(&format!("{END_OWED}{peer}"));
        }
        if owe && forget && !copies_ended {
            self.owe_after_failed_end(peer, seen);
        }
        // The pin is not forgotten while the requester is still mapped (its
        // end failed): a later pairing of the same key would get it back.
        // The caller keeps or writes an unpairing row, which the tick
        // finishes.
        if !forget || !copies_ended {
            return Retired {
                revoked,
                told,
                forgotten: false,
                copies_ended,
            };
        }
        // C16 (#1417): a friend removed (by B's user or by its own
        // `pair.remove`) has its words erased, copy or not, before the pin
        // is forgotten (which erases the wire rows of what this found). Not
        // for a key rotation's old key, nor B's erase of its relay data,
        // which keeps local history (#561).
        if reason == PEER_UNPAIRED
            && matches!(copy_end, CopyEnd::Forget)
            && !tell.is_some_and(|r| r.erase)
        {
            self.erase_unpaired(peer, seen, own_device, old_grant).await;
        }
        // Unpairing: A has taken B off its allowlist (or, when B's user
        // unpairs, forgets B on the `pair.remove`), so what is still
        // queued for A is dropped. A rotation's old key may still read its
        // mailbox: its final events and `grant.revoke` are left to drain
        // (they expire with their TTL).
        let keep = tell.map(|row| row.envelope.as_str());
        // What the revocation queued is sealed before the pin goes, even
        // when another flush is running (a plain flush would return at
        // once and the holder's next pass would find the peer gone).
        self.orch.flush_and_wait().await;
        let forgotten = self.forget_peer(peer, reason == PEER_UNPAIRED, seen, keep);
        self.sync_own_device().await;
        Retired {
            revoked,
            told,
            forgotten,
            copies_ended,
        }
    }

    /// Note ([`COPY_END`]) that `peer` has a copy to end, when it has one
    /// that is not purged yet. Whether it was noted.
    fn note_copy_end(&self, peer: &DeviceId) -> bool {
        let store = self.orch.store();
        let has_copy = store
            .requester_for_device(peer)
            .ok()
            .flatten()
            .is_some_and(|r| {
                store.instances_of(&r).is_ok_and(|v| {
                    v.iter()
                        .any(|i| i.state != crate::instances::InstanceState::Purged)
                })
            });
        has_copy
            && self
                .sealer
                .wire
                .set_meta(
                    &format!("{COPY_END}{peer}"),
                    &self.now().unix_millis().to_string(),
                )
                .is_ok()
    }

    /// A rotation from `old` to `new` was dropped: end its requester (and
    /// the starter ledger with it). The requester maps through `old`, or
    /// through `new` if a confirm moved it and then failed. The requester
    /// `new` maps to is ended only when its device history holds `old`: if
    /// `new` was paired again since, it belongs to a fresh pair that may
    /// have a requester of its own, which is not the rotated one (12Q-A-19).
    fn end_dropped_rotation_requester(
        &self,
        new: &DeviceId,
        old: &DeviceId,
    ) -> Result<(), crate::store::StoreError> {
        let store = self.orch.store();
        let now = self.now();
        let on_new = match store.requester_for_device(new)? {
            Some(r)
                if store
                    .requester_devices(&r)?
                    .iter()
                    .any(|(d, _, _)| d == old) =>
            {
                store.end_requester(&r, now, &[]).map(|_| ())
            }
            _ => Ok(()),
        };
        let on_old = store.end_requester_of_device(old, now);
        on_new.and(on_old)
    }

    /// End the requester `peer` maps to (or, while its key rotation waits,
    /// the old device does) in a connector without per-requester copies: the
    /// mapping and the starter ledger go in one commit.
    fn end_requester_without_copies(
        &self,
        peer: &DeviceId,
    ) -> Result<(), crate::store::StoreError> {
        // While a rotation waits the requester maps through the old key; a
        // confirm that moved it and then failed left it on the new one. Both
        // end, so a declined rotation never leaves a requester mapped to a
        // declined key.
        let store = self.orch.store();
        let now = self.now();
        let old = self.pending_rotation(peer).map(|p| p.old);
        let first = store.end_requester_of_device(peer, now);
        let second = old.map_or(Ok(()), |o| store.end_requester_of_device(&o, now));
        first.and(second)
    }

    /// Seal the `pair.remove` of the unpairing `row` for `peer`, once, to
    /// the pin it unpaired: what was queued for it before is dropped first
    /// (A forgets B on it, so nothing queued before it would be acted on).
    /// Not when a pin other than the one unpaired is on disk (paired again:
    /// what is queued is the new pair's), or the pin can't be read for now.
    fn send_pair_remove(&self, peer: &DeviceId, row: &Unpairing) -> Sealing {
        let wire = &self.sealer.wire;
        let id = row.envelope.as_str();
        // Sealed before a stop: not again (a new `seq` would be a gap).
        if wire.is_sealed(id).unwrap_or(false) {
            return Sealing::Sealed;
        }
        match self.sealer.dir.load_peer(peer) {
            Ok(Some(s)) if Some(PinStamp::of(&s)) != row.pin => return Sealing::Never,
            Ok(_) => {}
            Err(_) => return Sealing::Later,
        }
        if let Err(e) = wire.drop_unpushed_except(peer, self.now(), id) {
            batonly_core::elog!("batonly-connector: {e}");
        }
        let body = if row.telling == Telling::Replaced {
            batonly_core::pairing::invite::RemoveReason::Replaced.to_body()
        } else {
            serde_json::Map::new()
        };
        match self.sealer.send_to(
            &row.record,
            Some(id),
            "pair.remove",
            body,
            super::Cause::Own,
        ) {
            Ok(()) => Sealing::Sealed,
            Err(e) => {
                // Held back by the outbox's flow control: given up only if
                // the device took B off its allowlist (as on
                // `relay.not_allowed` at push); a full mailbox (A offline)
                // or a count that could not be read is tried again later,
                // with a growing wait.
                let later = match e {
                    super::SendError::Other(_) => true,
                    super::SendError::Refused => !self
                        .sealer
                        .refusals
                        .refused_with(peer.as_str(), "relay.not_allowed"),
                    _ => false,
                };
                batonly_core::elog!(
                    "batonly-connector: {peer} is unpaired here but is not told{}: {}",
                    if later { " yet (tried again)" } else { "" },
                    super::send_error_text(&e)
                );
                if later {
                    Sealing::Later
                } else {
                    Sealing::Never
                }
            }
        }
    }

    /// Revoke `grant` with `reason`. If that fails before the revocation
    /// is recorded (so the tick would not finish it), drop the runtime
    /// token anyway and queue a retry ([`Self::retry_revocations`]).
    async fn revoke_or_retry(&self, peer: &DeviceId, grant: &Uuid7, reason: &str) {
        match self
            .orch
            .revoke_grant_reporting(grant, reason, self.keys.device().signing_key())
            .await
        {
            Ok((_, canceled)) => {
                let _ = self
                    .sealer
                    .wire
                    .delete_meta(&format!("{REVOKE_RETRY}{grant}"));
                // A swap waits to hear how many cards this removal stopped
                // (C14): the tasks this call canceled. A revocation an
                // earlier call started leaves it unknown.
                if let Some(canceled) = canceled {
                    self.note_swap_stopped(peer, canceled.len());
                }
            }
            // Someone else's revocation runs; it drops the token.
            Err(crate::orchestrator::OrchestratorError::RevocationInProgress) => {}
            // C17 (#1418): the grant was issued under an earlier identity
            // of this computer, so no revoked revision can ever be signed
            // for it, and a retry would fail the same way each tick. It is
            // ended here once, as far as it can be, with one log line.
            Err(crate::orchestrator::OrchestratorError::Grant(
                crate::revocation::GrantChangeError::Grant(
                    batonly_core::grant::GrantError::WrongSigner,
                ),
            )) if self.end_grant_of_old_identity(peer, grant, reason).await => {}
            Err(e) => {
                batonly_core::elog!(
                    "batonly-connector: revoking the grant of {peer}: {e}; will retry"
                );
                let _ = self.adapter.drop_peer(peer).await;
                let v = json!({"peer": peer, "reason": reason}).to_string();
                if let Err(e) = self
                    .sealer
                    .wire
                    .set_meta(&format!("{REVOKE_RETRY}{grant}"), &v)
                {
                    batonly_core::elog!("batonly-connector: {e}");
                }
            }
        }
    }

    /// [`Self::revoke_or_retry`] for a `grant` of `peer` this computer
    /// issued under an earlier device identity (C17, #1418): set aside and
    /// its tasks ended
    /// ([`crate::orchestrator::Orchestrator::end_grant_of_old_identity`]),
    /// the runtime token dropped, and no retry queued (one queued before is
    /// deleted). `false` when it could not be ended now (a store error,
    /// another run holding the grant, or the grant is not one of an earlier
    /// identity after all): the caller then queues the retry as for any
    /// failure.
    async fn end_grant_of_old_identity(
        &self,
        peer: &DeviceId,
        grant: &Uuid7,
        reason: &str,
    ) -> bool {
        let current = self.keys.device_id();
        match self
            .orch
            .end_grant_of_old_identity(grant, peer, &current, reason, false)
            .await
        {
            // As a revocation's: the cards this removal stopped, for a
            // swap waiting to hear (C14).
            Ok(canceled) => self.note_swap_stopped(peer, canceled.len()),
            // Another revocation of this grant runs in this process (an
            // operator's `grant revoke`, which fails the same way): the
            // retry is queued as for any failure, and the next pass looks
            // at the grant again.
            Err(crate::orchestrator::OrchestratorError::RevocationInProgress) => return false,
            Err(e) => {
                batonly_core::elog!(
                    "batonly-connector: ending the grant of {peer} from this computer's earlier device identity: {e}"
                );
                return false;
            }
        }
        let _ = self.adapter.drop_peer(peer).await;
        let _ = self
            .sealer
            .wire
            .delete_meta(&format!("{REVOKE_RETRY}{grant}"));
        true
    }

    /// For a swap waiting to hear how many cards `peer`'s removal stopped
    /// (C14): `n`, the tasks its revocation canceled.
    fn note_swap_stopped(&self, peer: &DeviceId, n: usize) {
        if let Some(slot) = self
            .swap_stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_mut(peer)
        {
            *slot = Some(u64::try_from(n).unwrap_or(u64::MAX));
        }
    }

    /// End the grants of this computer's earlier identity, retry the
    /// unpairing and rotation revocations that failed (each tick), then
    /// drop the rotation records of grants whose revocation has finished.
    pub(super) async fn retry_revocations(&self) {
        self.end_grants_of_old_identity().await;
        self.retry_failed_revocations().await;
        self.drop_finished_rotations();
    }

    /// C17 (#1418): every active grant this computer issued under an
    /// earlier device identity (its key store lost the identity and a new
    /// one was made) is ended once, removed friend or not
    /// ([`crate::orchestrator::Orchestrator::end_grant_of_old_identity`],
    /// one log line each): nothing can be signed for it any more, its
    /// requester pinned the old identity and can't reach this one, and
    /// while it stood it held the agent, so a next friend was told the
    /// agent is lent. Its requester gets a grant again only by pairing
    /// again. Not while this computer's own key change (#279) is under way
    /// or its record can't be read: that change revokes the old key's
    /// grants itself, with the old key.
    async fn end_grants_of_old_identity(&self) {
        if !matches!(super::own_rotation::load(&self.sealer.wire), Ok(None)) {
            return;
        }
        let Ok(grants) = self.orch.store().grants() else {
            return;
        };
        let current = self.keys.device_id();
        for g in grants
            .into_iter()
            .filter(|g| g.status == GrantStatus::Active && g.provider != current)
        {
            match self
                .orch
                .end_grant_of_old_identity(&g.grant_id, &g.requester, &current, "", true)
                .await
            {
                Ok(_) => {
                    let _ = self
                        .sealer
                        .wire
                        .delete_meta(&format!("{REVOKE_RETRY}{}", g.grant_id));
                }
                // Another revocation of it runs in this process (a
                // removal, which ends it the same way), or it changed
                // meanwhile: the next pass looks again.
                Err(
                    crate::orchestrator::OrchestratorError::RevocationInProgress
                    | crate::orchestrator::OrchestratorError::UnknownGrant,
                ) => {}
                Err(e) => batonly_core::elog!(
                    "batonly-connector: ending the grant of {} from this computer's earlier device identity: {e}",
                    g.requester
                ),
            }
        }
    }

    /// Delete [`ROTATED`] rows whose grant is no longer being revoked.
    fn drop_finished_rotations(&self) {
        let wire = &self.sealer.wire;
        let Ok(rows) = wire.meta_prefixed(ROTATED) else {
            return;
        };
        if rows.is_empty() {
            return;
        }
        let Ok(pending) = self.orch.store().pending_revocations() else {
            return;
        };
        for (k, _) in rows {
            let id = &k[ROTATED.len()..];
            let unfinished = pending.iter().any(|(g, _)| g.as_str() == id)
                || wire
                    .meta(&format!("{REVOKE_RETRY}{id}"))
                    .ok()
                    .flatten()
                    .is_some();
            if !unfinished {
                let _ = wire.delete_meta(&k);
            }
        }
    }

    async fn retry_failed_revocations(&self) {
        let Ok(rows) = self.sealer.wire.meta_prefixed(REVOKE_RETRY) else {
            return;
        };
        for (key, v) in rows {
            let parsed = key[REVOKE_RETRY.len()..]
                .parse::<Uuid7>()
                .ok()
                .zip(serde_json::from_str::<Value>(&v).ok());
            let Some((grant, v)) = parsed else {
                let _ = self.sealer.wire.delete_meta(&key);
                continue;
            };
            let live = self
                .orch
                .store()
                .grant(&grant)
                .ok()
                .flatten()
                .is_some_and(|g| g.status == GrantStatus::Active);
            let (Some(peer), Some(reason)) = (
                v.get("peer")
                    .and_then(Value::as_str)
                    .and_then(|p| p.parse::<DeviceId>().ok()),
                v.get("reason").and_then(Value::as_str),
            ) else {
                let _ = self.sealer.wire.delete_meta(&key);
                continue;
            };
            if live {
                self.revoke_or_retry(&peer, &grant, reason).await;
            } else {
                let _ = self.sealer.wire.delete_meta(&key);
            }
        }
    }

    /// Delete `peer`'s pin and stop accepting its envelopes; queue its
    /// removal from the relay allowlist; with `unpaired`, give up on
    /// envelopes to it not yet pushed.
    ///
    /// Unless the peer file is no longer the pin `seen`: the two devices
    /// paired again meanwhile (`batonly pair` runs in its own process, and
    /// the revocation before this can take most of a minute). That pin is
    /// kept, loaded, on the relay allowlist and with what is queued for it;
    /// only the old pair's grant is gone.
    ///
    /// A key rotation waiting for `peer`'s re-check goes with the pin it
    /// was for, so a later pair of the same key never inherits the old
    /// key's grant; `unpaired` (not the old key of a rotation, whose
    /// records move to the new key) also drops the rotation records naming
    /// it, and what is queued for it.
    ///
    /// `keep`: the envelope of B's own `pair.remove`, which is not dropped
    /// with the rest. Returns `false` when a new pair's pin was kept.
    fn forget_peer(&self, peer: &DeviceId, unpaired: bool, seen: Seen, keep: Option<&str>) -> bool {
        if let Err(e) = self.drop_rotation(peer, unpaired) {
            batonly_core::elog!("batonly-connector: {e}");
        }
        {
            // A reload in between would read the file and put the peer
            // back: the file and the in-memory pin change together, under
            // `peer_files` (which a reload takes first). The disk work,
            // which on Windows can wait out another handle for about a
            // second, is not done under the peers lock: senders and
            // receivers only wait for the map change itself.
            let _files = self
                .peer_files
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(seen) = seen
                && let Ok(Some(now)) = self.sealer.dir.load_peer(peer)
                && Some(PinStamp::of(&now)) != seen
            {
                batonly_core::elog!(
                    "batonly-connector: {peer} was paired again while it was being forgotten; \
                     keeping the new pair (it has no grant: issue one with `batonly grant issue`)"
                );
                self.sealer
                    .peers
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(peer.clone(), now.record);
                // The new pair is its own: unmarked, as its file says; and
                // it starts afresh with this device's key and keeps nothing
                // of what the earlier pair was sent (#446).
                self.sealer.retired(peer);
                self.sealer.forget_sent(peer);
                // What the old pairing's ending queued for the wire store is
                // dropped, never looked up: it names the old pairing's tasks,
                // and the new pairing's rows must not be matched by it (#597).
                self.discard_queued_endings(peer);
                return false;
            }
            let loaded = self
                .sealer
                .peers
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(peer);
            self.sealer
                .flagged
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(peer);
            self.remove_pin(peer, loaded.map(|r| r.paired_at));
            // Gone with its record, and so is its own-device mark.
            self.sealer.retired(peer);
            // The wire rows of the tasks this ending erased, and of those it
            // cancelled while they ran, are erased now, in one transaction,
            // while no new pairing of the device can have sent anything and a
            // receive that is committing holds the store's lock. Nothing is
            // kept for later, so no later pass can meet another pairing's
            // rows (#597).
            self.erase_wire_text_of_erased_tasks(peer);
        }
        // Whatever removed it (B's user, its own `pair.remove`, a key change
        // that forgets this key): the links it holds refuse it from now on
        // (C13). A device pushed out by a swap holds none any more; an
        // admission undone keeps its link (the admission puts it back).
        let _ = self
            .sealer
            .wire
            .delete_meta(&format!("{}{peer}", super::invite_admit::ADMITTED));
        // What was kept of the person, and the notices it was the cause of
        // (C49).
        self.notices_forget_peer(peer);
        self.check_forget(peer);
        if self
            .unpairing(peer)
            .is_none_or(|r| r.telling != Telling::Undone)
        {
            self.withdraw_links_held_by(peer);
        }
        self.card_lists
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(peer);
        // Its budgets and hold go with it (#572): what it drew neither
        // follows a later pair of the same device nor holds anything.
        self.sealer.forget_budgets(peer);
        let wire = &self.sealer.wire;
        let _ = wire.delete_meta(&format!("{RELAY_ALLOW}{peer}"));
        let _ = wire.delete_meta(&super::key_hold::since_key(peer));
        // State noted as lost for it is not sent again: it is gone (a
        // later pair of the same device starts with nothing noted).
        let _ = self.sealer.forget_lost_state(peer.as_str());
        let _ = wire.delete_meta(&super::own_device::card_key(peer));
        // What it was sent of this device's key, and the payloads kept for
        // a stale-key refusal of what it took (#446): a later pair of the
        // same device starts afresh.
        self.sealer.forget_sent(peer);
        // With the pin forgotten: a different one found on disk when the
        // removal is made is a new pair's (`apply_allowlist`).
        let removal = Removal {
            due: 0,
            forgotten: seen,
            queued: Some(self.now().unix_millis()),
        };
        // The row before the note goes, so a reader always sees one of the
        // two.
        if let Err(e) = wire.set_meta(&format!("{RELAY_REMOVE}{peer}"), &removal.row()) {
            batonly_core::elog!("batonly-connector: {e}");
        }
        let _ = wire.delete_meta(&format!("{RELAY_REMOVED}{peer}"));
        if unpaired {
            let _ = match keep {
                Some(id) => wire.drop_unpushed_except(peer, self.now(), id),
                None => wire.drop_unpushed(peer, self.now()),
            };
            // The last step: what the cleanups above dropped is out of the
            // log too (#597).
            wire.truncate_log();
        }
        // This device's own key change no longer waits for a peer that
        // was unpaired (#279, S-8).
        if unpaired {
            self.rotation_peer_unpaired(peer);
        }
        // R2-7: whatever forgets the pin (an unpairing from either side, or
        // the peer's own key change), the grant the key change owed it is
        // not re-issued.
        self.rotation_journal_drop(peer);
        self.sealer.notify.notify_one();
        true
    }

    /// Drop, without any wire look-up, the erased tasks queued for `peer`
    /// that no forget has taken (#597).
    fn discard_queued_endings(&self, peer: &DeviceId) {
        let _ = self.orch.store().take_erased_for(peer.as_str());
    }

    /// Erase the wire rows of the tasks the task store erased for `peer` (and
    /// of those still running that the ending cancelled), at this instant
    /// ([`super::wire::erase_unpaired_text`]). Under `peer_files`, at the
    /// ending, nowhere else (#597).
    pub(super) fn erase_wire_text_of_erased_tasks(&self, peer: &DeviceId) {
        super::wire::erase_unpaired_text(self.orch.store(), &self.sealer.wire, peer.as_str());
    }

    /// Delete `peer`'s pin file, which is forgotten (under `peer_files`).
    /// If that fails, a [`FORGETTING`] row keeps the file out of reloads
    /// until the tick has deleted it: a pin that comes back would trust
    /// the peer again. `loaded`: the `paired_at` of the pin as it was
    /// loaded, if it was ([`Forgetting::covers`]).
    fn remove_pin(&self, peer: &DeviceId, loaded: Option<Timestamp>) {
        let wire = &self.sealer.wire;
        let key = format!("{FORGETTING}{peer}");
        let Err(e) = self.sealer.dir.remove_peer(peer) else {
            let _ = wire.delete_meta(&key);
            return;
        };
        let left = match self.sealer.dir.load_peer(peer) {
            // Gone after all (only the folder's sync failed).
            Ok(None) => {
                let _ = wire.delete_meta(&key);
                return;
            }
            Ok(Some(s)) => Some(PinStamp::of(&s)),
            Err(_) => None,
        };
        batonly_core::elog!(
            "batonly-connector: {e}; {peer} is forgotten, and deleting its peer file is retried"
        );
        // Not before the pairing time of the pin as loaded, whatever the
        // clock says now (it may have been set back since).
        let now = self.now().unix_millis();
        let row = Forgetting {
            pin: left,
            at: loaded.map_or(now, |p| now.max(p.unix_millis())),
        };
        if let Err(e) = wire.set_meta(&key, &row.to_string()) {
            batonly_core::elog!("batonly-connector: {e}");
        }
    }

    /// Delete the peer files B forgot but could not delete then (each
    /// tick). A file that can't be read waits; one that is a new pin of
    /// the device ([`Forgetting::covers`]) is kept, and loaded.
    pub(super) fn retry_forgotten_pins(&self) {
        let wire = &self.sealer.wire;
        let Ok(rows) = wire.meta_prefixed(FORGETTING) else {
            return;
        };
        for (key, v) in rows {
            let Ok(id) = key[FORGETTING.len()..].parse::<DeviceId>() else {
                let _ = wire.delete_meta(&key);
                continue;
            };
            let row = Forgetting::parse(&v);
            let _files = self
                .peer_files
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match self.sealer.dir.load_peer(&id) {
                Ok(Some(s)) if row.covers(&s) => {
                    if self.sealer.dir.remove_peer(&id).is_ok() {
                        let _ = wire.delete_meta(&key);
                    }
                }
                // Gone, or a new pair's pin.
                Ok(_) => {
                    let _ = wire.delete_meta(&key);
                }
                Err(_) => {}
            }
        }
    }

    /// `identity.update {"rotate": …}` from the pinned `peer`.
    pub(super) async fn rotate_peer(&self, peer: &DeviceId, rotate: &Value) {
        let r = match Rotation::verify(rotate, peer) {
            Ok(r) => r,
            Err(e) => {
                // The error can quote the peer's rotation.
                batonly_core::elog!(
                    "batonly-connector: refused a key rotation from {peer}: {}",
                    batonly_core::log::untrusted(&e.to_string())
                );
                return;
            }
        };
        if let Err(why) = self.check_rotation(&r) {
            batonly_core::elog!("batonly-connector: refused a key rotation from {peer}: {why}");
            return;
        }
        // Its requester must end (an unpair of it failed to end it): a
        // rotation would hold that requester and move it to the new key
        // (#786, K6A-15).
        if unpairing_pending(&self.sealer.wire, peer) {
            batonly_core::elog!(
                "batonly-connector: refused a key rotation from {peer}: an unpairing of it is still waiting for its agent copies to end, so the device must pair again"
            );
            return;
        }
        // The new key waiting (a note or an unfinished row, or a store that
        // can't say: fail closed) is not a rotation to accept: a note or row
        // for it would be resolved through this rotation (its end goes to
        // the rotation's old device), not ended for the requester it was
        // written for (#786, K6A-22). The device signed that it left the old
        // key, though, so the old key is retired as on an unreadable pin and
        // neither key is trusted (K6A-27).
        let new_waits = unpairing_pending(&self.sealer.wire, &r.new);
        // Accepted: the old key's pair is not held as own-device from
        // here on, and the mark is not carried to the new key (pairing.md
        // § Key rotation, step 2).
        let was_marked = self.sealer.peer(peer).is_some_and(|r| r.own_device);
        self.sealer.retire(peer, TaskReason::PeerKeyRotated);
        if was_marked {
            batonly_core::elog!(
                "batonly-connector: {peer} was marked as an own device: its device key change clears that mark."
            );
        }
        let new = r.new.clone();
        let seen = seen_pin(self.sealer.dir.load_peer(peer).as_ref());
        // Already recorded (the payload is acted on again after a crash):
        // finish forgetting the old key.
        let resumed = self.pending_rotation(&new).is_some_and(|p| &p.old == peer);
        // A rotation this payload already started (its record and unverified
        // pin are there) is finished, not retired: it was accepted when the
        // new key waited on nothing, and unpairing the new key meanwhile
        // drops it (R828-01).
        if new_waits && !resumed {
            self.retire_for_waiting_new_key(peer, &new, was_marked, seen)
                .await;
            return;
        }
        // The file too: a pairing made while the daemon runs may not be
        // loaded yet, and its pin must not be overwritten.
        // An unreadable pin of the new key is not "not paired": the pin is
        // the trust anchor, so a rotation must not write over a file it
        // could not read. Nothing is pinned for the new key; the old key is
        // still the one suspected of compromise (mvp-decisions: forgotten
        // at once), so it goes as on any rotation.
        let on_disk = if resumed || self.sealer.peer(&new).is_some() {
            None
        } else {
            match self.sealer.dir.load_peer(&new) {
                Ok(pin) => pin,
                Err(e) => {
                    let why = format!("whose pin on this computer can't be read ({e})");
                    self.retire_unpinned(peer, &new, &why, seen).await;
                    return;
                }
            }
        };
        let paired = !resumed && (self.sealer.peer(&new).is_some() || on_disk.is_some());
        if paired {
            // Both keys signed it, and the new one is already a paired peer
            // with its own pin and grant: nothing to re-check or re-issue,
            // but the old key is still the one suspected of compromise.
            batonly_core::elog!(
                "batonly-connector: {peer} says it moved to {new}, which is already paired; \
                 revoking the grant of {peer} and forgetting it"
            );
            // A device key rotation was accepted with `new` as its new
            // key: that pair starts unmarked too, and this device's user
            // marks it again (its verification is its own and is kept).
            self.clear_own_device(&new, super::own_device::Why::KeyChange);
            if was_marked {
                // B's user is told the key change cleared the mark.
                self.sealer
                    .note_cleared_by(&new, super::own_device::ClearedBy::KeyChange);
                Self::log_mark_can_be_set(&new);
            }
            // C49: the owner's notices and what was kept of the person
            // follow the device to its key.
            self.notices_move_peer(peer, &new);
            self.retire_rotated(peer, seen).await;
            return;
        }
        if !resumed {
            let Some(old) = self.sealer.peer(peer) else {
                // Nothing loaded to forget.
                self.sealer.retired(peer);
                return;
            };
            if let Err(why) = self.pin_rotated_key(peer, old, &r) {
                // Fail closed, as for an unreadable pin.
                self.retire_unpinned(peer, &new, &why, seen).await;
                return;
            }
        }
        // Acted on again after a stop between the record and the pin
        // ([`Self::pin_rotated_key`]): no pin to admit, so fail closed.
        if resumed && matches!(self.sealer.dir.load_peer(&new), Ok(None)) {
            if let Err(e) = self.drop_rotation(&new, false) {
                batonly_core::elog!("batonly-connector: {e}");
            }
            let why = "whose pin was never saved (the connector stopped part way)";
            self.retire_unpinned(peer, &new, why, seen).await;
            return;
        }
        if was_marked {
            // The new key is pinned, unmarked: B's user is told the key
            // change cleared the mark (`batonly pair list`).
            self.sealer
                .note_cleared_by(&new, super::own_device::ClearedBy::KeyChange);
            Self::log_mark_can_be_set(&new);
        }
        // C49: the owner's notices and what was kept of the person follow
        // the device to its new key, before the old one is forgotten.
        self.notices_move_peer(peer, &new);
        if let Err(e) = self.admit_rotated_key(&new) {
            // Retried when the payload is acted on again (it stays in the
            // inbox only on a crash) or by the next reload of the peer files.
            batonly_core::elog!("batonly-connector: key rotation from {peer}: {e}");
        }
        // C49: the new key is paused until a six-word check passes, and
        // the owner is told why ("Maya's device changed").
        self.check_key_moved(&new, was_marked);
        self.retire_rotated_held(peer, seen).await;
        batonly_core::elog!(
            "batonly-connector: WARNING: the safety code changed for {peer}: it says it moved to a new device key {new}. \
             Its grant is revoked and no task is accepted from the new key until you re-verify it with the other person \
             present (`batonly pair confirm {new}` compares fresh safety words); if in doubt, unpair and pair again in person."
        );
    }

    /// K6A-27: the rotation from `peer` is to a key whose own unpairing
    /// waits. The device signed that it left `peer`, so that key is retired
    /// and neither is trusted; the new key is left as it was, except that a
    /// new key that is paired already loses its own-device mark, as when a
    /// rotation names a paired key.
    async fn retire_for_waiting_new_key(
        &self,
        peer: &DeviceId,
        new: &DeviceId,
        was_marked: bool,
        seen: Seen,
    ) {
        if self.sealer.peer(new).is_some() || matches!(self.sealer.dir.load_peer(new), Ok(Some(_)))
        {
            self.clear_own_device(new, super::own_device::Why::KeyChange);
            if was_marked {
                self.sealer
                    .note_cleared_by(new, super::own_device::ClearedBy::KeyChange);
                Self::log_mark_can_be_set(new);
            }
        }
        let why = "whose own unpairing is still waiting for its agent copies to end \
                   (or whose record can't be read)";
        self.retire_unpinned(peer, new, why, seen).await;
    }

    /// Said only where the new key is pinned: the own-device mark can be set
    /// for it once its safety words have been compared.
    fn log_mark_can_be_set(new: &DeviceId) {
        batonly_core::elog!(
            "batonly-connector: the own-device mark can be set again for the new key {new} once the safety words have been compared for it (`batonly connector own {new}`)."
        );
    }

    /// Pin `r.new`, the key `peer` (pinned as `old`) rotated to, unverified,
    /// with the [`ROTATION`] record that waits for B's re-check. Returns
    /// why it could not; nothing is left for the new key then.
    ///
    /// The record is written first: a pin a rotation wrote never exists
    /// without its record, even after a crash between the two, so it is
    /// trusted only through `batonly pair confirm` (and it is unverified
    /// besides). A crash after the record and before the pin leaves a
    /// record with no pin: acted on again, the rotation finds it, cannot
    /// admit the key and forgets the old one; the record is dropped as
    /// "no pinned key" ([`Self::drop_replaced_rotation`]).
    fn pin_rotated_key(
        &self,
        peer: &DeviceId,
        old: PeerRecord,
        r: &Rotation,
    ) -> Result<(), String> {
        let new = &r.new;
        let grant = self
            .grant_for(peer)
            .ok()
            .flatten()
            .filter(|g| g.status == GrantStatus::Active)
            .map(|g| g.grant_id);
        let mut record = old;
        record.device_id = new.clone();
        record.enc_key = r.enc_key.clone();
        record.paired_at = self.now();
        // The words last compared stay; nothing is computed from the
        // new key. Unverified until a re-verification matches.
        record.safety_code_verified = false;
        record.safety_code_verified_at = None;
        // Nor does an invite link's consent carry over to a new key: the
        // new key is checked with six words like any other (C13).
        record.joined_by_link = false;
        // The new key starts unmarked: the own-device mark is never
        // carried over a device key rotation (pairing.md § Own devices).
        record.own_device = false;
        let stored = StoredPeer {
            record,
            last_seq_sent: 0,
            last_seq_received: 0,
            seen: Vec::new(),
            // The rotation's own time, A's clock, for
            // `sealed_before_pairing`.
            peer_paired_at_ms: u64::try_from(r.at.unix_millis()).ok(),
        };
        let pending = json!({
            "old": peer, "at": r.at, "grant": grant, "pin": PinStamp::of(&stored),
        });
        let key = format!("{ROTATION}{new}");
        self.sealer
            .wire
            .set_meta(&key, &pending.to_string())
            .map_err(|e| format!("whose rotation could not be recorded ({e})"))?;
        {
            // Serialised with re-verification record changes and reloads.
            let _files = self
                .peer_files
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Err(e) = self.sealer.dir.save_peer(&stored) else {
                return Ok(());
            };
            batonly_core::elog!("batonly-connector: key rotation from {peer}: {e}");
            // The file may be there all the same (only the folder's sync
            // failed): it never stays without its record. A removal that
            // fails leaves a `forgetting/` row, so no reload loads it.
            self.remove_pin(new, Some(stored.record.paired_at));
        }
        if let Err(e) = self.drop_rotation(new, false) {
            batonly_core::elog!("batonly-connector: {e}");
        }
        Err("whose pin could not be saved".into())
    }

    /// A rotation from `peer` to `new` whose pin can't be read, recorded
    /// or saved (`why`): nothing is pinned for `new`, and `peer` is
    /// forgotten all the same, as the key suspected of compromise
    /// (mvp-decisions). Neither key is trusted: the device pairs again.
    async fn retire_unpinned(&self, peer: &DeviceId, new: &DeviceId, why: &str, seen: Seen) {
        batonly_core::elog!(
            "batonly-connector: {peer} says it moved to {new}, {}; revoking the grant of {peer} \
             and forgetting it. Neither key is trusted now: pair the device again with `batonly pair` \
             (there is nothing to `batonly pair confirm`)",
            batonly_core::log::untrusted(why)
        );
        // C49: the device is out with neither key trusted; the owner is
        // told (its joined notice goes with the old pin).
        if self.sealer.peer(peer).is_some_and(|r| !r.own_device) {
            self.notice_key_changed(peer);
        }
        self.retire_rotated(peer, seen).await;
    }

    /// Forget `peer`, the old key of a rotation (suspected of compromise),
    /// and the rotation that pinned it.
    async fn retire_rotated(&self, peer: &DeviceId, seen: Seen) {
        // Not an unpair: nothing is erased (C16), so no own-device fact.
        let _ = self.retire_peer(peer, PEER_KEY_ROTATED, seen, false).await;
        let _ = self.sealer.wire.delete_meta(&format!("{ROTATED_AT}{peer}"));
    }

    /// [`Self::retire_rotated`] for an accepted rotation that waits for B's
    /// re-check: the peer's per-requester copies are held (#425, § 4.7).
    async fn retire_rotated_held(&self, peer: &DeviceId, seen: Seen) {
        self.retire_peer_inner(
            peer,
            PEER_KEY_ROTATED,
            seen,
            None,
            Retire {
                forget: true,
                copy_end: CopyEnd::Hold,
                owe: false,
                // Not an unpair: nothing is erased (C16).
                own_device: false,
                old_grant: None,
            },
        )
        .await;
        let _ = self.sealer.wire.delete_meta(&format!("{ROTATED_AT}{peer}"));
    }

    /// The rotated key `new`, pinned unverified on disk: accept its
    /// envelopes and allowlist it on the relay, so the two devices can
    /// re-verify. Admission refuses its tasks while it is unverified.
    fn admit_rotated_key(&self, new: &DeviceId) -> Result<(), DaemonError> {
        let _files = self
            .peer_files
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let stored = self
            .sealer
            .dir
            .load_peer(new)
            .map_err(|e| DaemonError::Peer(e.to_string()))?
            .ok_or_else(|| DaemonError::Peer(format!("{new} has no pinned key")))?;
        {
            let mut r = self
                .receiver
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.sealer
                .wire
                .import_peer(&mut r, new, 0, 0, &[], self.now())?;
        }
        self.sealer
            .peers
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(new.clone(), stored.record);
        let wire = &self.sealer.wire;
        let _ = wire.delete_meta(&format!("{RELAY_REMOVE}{new}"));
        // An earlier unpairing's "off the allowlist" no longer holds.
        let _ = wire.delete_meta(&format!("{RELAY_REMOVED}{new}"));
        wire.set_meta(&format!("{RELAY_ALLOW}{new}"), "0")?;
        self.sealer.notify.notify_one();
        Ok(())
    }

    /// A device let in on an invite link (C13, invite.md § Steps, 4):
    /// queue its `peers.allow` for the relay loop, then save its pin
    /// (a save that fails leaves none) and load it, so its envelopes are
    /// accepted from now on.
    pub(super) fn admit_invited_pin(&self, stored: &StoredPeer) -> Result<(), DaemonError> {
        let id = &stored.record.device_id;
        let wire = &self.sealer.wire;
        let allow = format!("{RELAY_ALLOW}{id}");
        wire.set_meta(&allow, "0")?;
        // Not saved: nothing of it stays queued for the relay either.
        let unqueue = |e: DaemonError| {
            let _ = wire.delete_meta(&allow);
            e
        };
        {
            let _files = self
                .peer_files
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.sealer
                .dir
                .save_new_peer(stored)
                .map_err(|e| unqueue(DaemonError::Peer(e.to_string())))?;
            let mut r = self
                .receiver
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // Its request is in the seen set already; this marks it
            // imported, so a reload does not import it again.
            let imported = self
                .sealer
                .wire
                .import_peer(&mut r, id, 0, 0, &[], self.now());
            drop(r);
            if let Err(e) = imported {
                // Not loaded: the pin goes too, so nothing is half saved.
                let _ = self.sealer.dir.remove_peer(id);
                return Err(unqueue(e.into()));
            }
            self.sealer
                .peers
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(id.clone(), stored.record.clone());
        }
        // Saved: an earlier unpairing's "off the allowlist" no longer holds.
        let _ = wire.delete_meta(&format!("{RELAY_REMOVE}{id}"));
        let _ = wire.delete_meta(&format!("{RELAY_REMOVED}{id}"));
        self.sealer.notify.notify_one();
        Ok(())
    }

    /// Freshness of a verified rotation: `at` not ahead of the clock (with
    /// the envelope skew) and later than the rotation that pinned this key.
    fn check_rotation(&self, r: &Rotation) -> Result<(), String> {
        let now = self.now().unix_millis();
        if r.at.unix_millis() > now.saturating_add(SKEW_MS) {
            return Err("its time is ahead of this computer's clock".into());
        }
        if let Ok(Some(prev)) = self.sealer.wire.meta(&format!("{ROTATED_AT}{}", r.old))
            && let Ok(prev) = prev.parse::<Timestamp>()
            && r.at <= prev
        {
            return Err("it is not newer than the rotation that pinned this key".into());
        }
        Ok(())
    }

    pub(super) fn pending_rotation(&self, new: &DeviceId) -> Option<PendingRotation> {
        let v = self.sealer.wire.meta(&format!("{ROTATION}{new}")).ok()??;
        let v: Value = serde_json::from_str(&v).ok()?;
        Some(PendingRotation {
            old: v.get("old")?.as_str()?.parse().ok()?,
            at: v.get("at")?.as_str()?.to_owned(),
            grant: v
                .get("grant")
                .and_then(Value::as_str)
                .and_then(|g| g.parse().ok()),
            pin: v
                .get("pin")
                .and_then(|p| serde_json::from_value(p.clone()).ok()),
        })
    }

    /// Forget the rotation waiting for `new`'s re-check; with `records`,
    /// also the [`ROTATED`] records naming `new` as a requester's key.
    fn drop_rotation(&self, new: &DeviceId, records: bool) -> Result<(), DaemonError> {
        let wire = &self.sealer.wire;
        wire.delete_meta(&format!("{ROTATION}{new}"))?;
        if records {
            drop_rotation_records_to(wire, new);
        }
        self.rotation_retried(new);
        Ok(())
    }

    /// Drop `pending`, the rotation waiting for `new`'s re-check, unless
    /// `new`'s pin is still the one it wrote; returns why it was dropped.
    /// A pin that is gone (B's user unpaired it, or deleted it by hand:
    /// declined) or is another
    /// one (the two devices paired again since) is not the rotated key's:
    /// that pair gets nothing of the old key's grant.
    fn drop_replaced_rotation(
        &self,
        new: &DeviceId,
        pending: &PendingRotation,
    ) -> Result<Option<String>, DaemonError> {
        let pin = self
            .sealer
            .dir
            .load_peer(new)
            .map_err(|e| DaemonError::Peer(e.to_string()))?;
        let why = match pin {
            Some(pin) if !pending.pin_replaced(&pin) => return Ok(None),
            Some(_) => format!(
                "{new} was paired again after its device key changed, so nothing waits for a re-check; \
                 the grant of {} is not re-issued to it (issue a new grant with `batonly grant issue`)",
                pending.old
            ),
            None => format!("{new} has no pinned key (its peer file was deleted)"),
        };
        self.drop_rotation(new, true)?;
        Ok(Some(why))
    }

    /// `batonly pair confirm` on B's side: re-verify the rotated key `new`
    /// with its user. Nothing is trusted here: the grant is re-issued only
    /// when B's user confirms matching words ([`Self::finish_rotation`]).
    pub(super) fn confirm_peer(
        &self,
        new: &DeviceId,
    ) -> Result<super::reverify::ReverifyView, DaemonError> {
        let Some(pending) = self.pending_rotation(new) else {
            return Err(DaemonError::Peer(format!(
                "{new} is not waiting for a safety code re-check"
            )));
        };
        if let Some(why) = self.drop_replaced_rotation(new, &pending)? {
            return Err(DaemonError::Peer(why));
        }
        // Again (each step is idempotent): a key pinned by an earlier build
        // was never allowlisted, or the import at rotation failed.
        self.admit_rotated_key(new)?;
        self.reverify_start(new)
    }

    /// Rotations whose re-verification matched (the pin is verified) and
    /// whose grant is not re-issued yet: finish them (each tick).
    pub(super) async fn finish_verified_rotations(&self) {
        let Ok(rows) = self.sealer.wire.meta_prefixed(ROTATION) else {
            return;
        };
        for (k, _) in rows {
            let Ok(new) = k[ROTATION.len()..].parse::<DeviceId>() else {
                continue;
            };
            if !self.sealer.unverified(&new)
                && self.rotation_retry_due(&new)
                && let Err(e) = self.retry_rotation(&new).await
            {
                batonly_core::elog!(
                    "batonly-connector: re-issuing the grant of {new}: {e}; will retry"
                );
            }
        }
    }

    /// B's user confirmed matching words with the rotated key `new`: the
    /// old key's grant is re-issued to it, unless that grant is gone or
    /// expired. A failure leaves the rotation waiting; the tick retries it.
    ///
    /// Only for the pin the rotation wrote. If `new`'s pin is gone or is
    /// another one (unpaired and paired again since), the rotation is
    /// dropped and nothing is issued: a fresh pairing never inherits the
    /// old key's grant.
    pub(super) async fn finish_rotation(&self, new: &DeviceId) -> Result<RotationEnd, DaemonError> {
        self.try_finish_rotation(new, false).await
    }

    /// The tick's try at [`Self::finish_rotation`]: made only if still due
    /// once `grant_ops` is held and a rotation waits
    /// ([`RotationEnd::NotDue`] otherwise).
    pub(super) async fn retry_rotation(&self, new: &DeviceId) -> Result<RotationEnd, DaemonError> {
        self.try_finish_rotation(new, true).await
    }

    async fn try_finish_rotation(
        &self,
        new: &DeviceId,
        by_tick: bool,
    ) -> Result<RotationEnd, DaemonError> {
        // #524: the Mode 2 model check, only when a grant with mode 2 will
        // be re-issued, and before `grant_ops` (it may fetch from
        // OpenRouter). If one is due only once the lock is held (a
        // rotation recorded meanwhile), the lock is let go for the check.
        let mut model_check = None;
        let ops = loop {
            if model_check.is_none() && self.rotation_needs_model_check(new) {
                model_check = self.mode2_model_check().await;
            }
            let ops = self.grant_ops.lock().await;
            if model_check.is_some() || !self.rotation_needs_model_check(new) {
                break crate::instances::GrantOps::new(ops);
            }
        };
        let Some(pending) = self.pending_rotation(new) else {
            return Ok(RotationEnd::NotPending);
        };
        // The tick found its try due before it waited for `grant_ops`. A
        // try B's user made meanwhile (`pair confirm`) counts: had it
        // failed, trying again at once would write the rotation records
        // that try just took back and repeat its re-issue (the model check,
        // provisioning) before the retry interval. Every try is counted
        // under this lock, so the claim is decided with the tries. Claimed
        // only once a rotation is known to wait, so a rotation finished or
        // dropped meanwhile leaves no retry entry behind.
        if by_tick && !self.claim_rotation_retry(new) {
            return Ok(RotationEnd::NotDue);
        }
        if let Some(why) = self.drop_replaced_rotation(new, &pending)? {
            batonly_core::elog!("batonly-connector: {why}");
            // #425: nothing can confirm it now: declined (§ 4.7 step 4).
            if let Some(c) = &self.copies {
                let _ = c.decline(&ops, &pending.old).await;
            } else {
                // The requester maps through the old key, or the new one if
                // a confirm moved it and then failed.
                if let Err(e) = self.end_dropped_rotation_requester(new, &pending.old) {
                    batonly_core::elog!(
                        "batonly-connector: a dropped rotation could not end its requester: {e}"
                    );
                }
            }
            return Ok(RotationEnd::Dropped(why));
        }
        // Not while flagged either (`Sealer::unverified`): a failed check
        // whose record could not be saved.
        if self.sealer.unverified(new) {
            return Err(DaemonError::Peer(format!("{new} is not re-verified")));
        }
        let wire = &self.sealer.wire;
        let template = match &pending.grant {
            Some(id) => self
                .orch
                .store()
                .grant(id)
                .map_err(crate::orchestrator::OrchestratorError::from)?,
            None => None,
        };
        let now = self.now();
        // Before the re-issue: the old key's grant may still be live (its
        // revocation unfinished), and it is the same requester. So are the
        // grants of earlier keys recorded for the old key (rotations in a
        // row): they move to the new key.
        for (k, v) in wire.meta_prefixed(ROTATED)? {
            if v == pending.old.as_str() {
                wire.set_meta(&k, new.as_str())?;
            }
        }
        if let Some(g) = &pending.grant {
            wire.set_meta(&format!("{ROTATED}{g}"), new.as_str())?;
        }
        // #425: a confirm with no grant to re-issue still moves the
        // requester's copies to the new key.
        self.confirm_copies_without_grant(&ops, &pending, new, template.as_ref(), now)
            .await?;
        let issued = match template {
            Some(old) if old.is_expired_at(now) => {
                batonly_core::elog!(
                    "batonly-connector: the grant of {} had expired; {new} is trusted without one (issue a new grant with `batonly grant issue`)",
                    pending.old
                );
                None
            }
            Some(old) => match self.reissue(&ops, new, old, model_check).await {
                Ok(g) => Some(g),
                Err(e) => {
                    // The rotation records go back to the old key; the
                    // rotation stays waiting and is retried.
                    if let Some(g) = &pending.grant {
                        let _ = wire.delete_meta(&format!("{ROTATED}{g}"));
                    }
                    for (k, v) in wire.meta_prefixed(ROTATED).unwrap_or_default() {
                        if v == new.as_str() {
                            let _ = wire.set_meta(&k, pending.old.as_str());
                        }
                    }
                    // Whoever tried (the person's confirm or the tick), the
                    // tick waits its interval before trying again.
                    self.rotation_tried(new);
                    return Err(e);
                }
            },
            None => None,
        };
        wire.set_meta(&format!("{ROTATED_AT}{new}"), &pending.at)?;
        wire.delete_meta(&format!("{ROTATION}{new}"))?;
        self.rotation_retried(new);
        batonly_core::elog!(
            "batonly-connector: {new} re-verified; it replaces {}",
            pending.old
        );
        Ok(RotationEnd::Finished(issued.map(Box::new)))
    }

    /// A confirmed rotation in a connector without per-requester copies:
    /// the device mapping moves from the old key to the new one in one
    /// commit ([`TaskStore::commit_rotation`](crate::store::TaskStore)), so
    /// the requester, its allowance and its streak stay. Nothing happens if
    /// the old key maps to no requester (or the move was made by an earlier
    /// try). A failure takes the rotation records back, as a failed re-issue
    /// does, and the rotation stays waiting.
    fn move_requester_without_copies(
        &self,
        pending: &PendingRotation,
        new: &DeviceId,
        now: Timestamp,
    ) -> Result<(), DaemonError> {
        let store = self.orch.store();
        let moved = match store.requester_for_device(&pending.old) {
            Ok(Some(r)) => store
                .commit_rotation(&r, &pending.old, new, now, &[])
                .map(|_| ()),
            Ok(None) => Ok(()),
            Err(e) => Err(e),
        };
        if let Err(e) = moved {
            let wire = &self.sealer.wire;
            if let Some(g) = &pending.grant {
                let _ = wire.delete_meta(&format!("{ROTATED}{g}"));
            }
            for (k, v) in wire.meta_prefixed(ROTATED).unwrap_or_default() {
                if v == new.as_str() {
                    let _ = wire.set_meta(&k, pending.old.as_str());
                }
            }
            self.rotation_tried(new);
            return Err(DaemonError::Peer(format!(
                "moving the requester to the new key: {e}"
            )));
        }
        Ok(())
    }

    /// #425: a confirm with no grant to re-issue (the old one expired
    /// meanwhile, or there is none) still moves the requester's copies to
    /// the new key (§ 4.7): kept as after that expiry, none revived. A
    /// failure takes the rotation records back, as a failed re-issue does.
    async fn confirm_copies_without_grant(
        &self,
        ops: &crate::instances::GrantOps<'_>,
        pending: &PendingRotation,
        new: &DeviceId,
        template: Option<&Grant>,
        now: Timestamp,
    ) -> Result<(), DaemonError> {
        let Some(c) = &self.copies else {
            // No copies: the requester still moves to the new key, so its
            // starter ledger (and everything keyed by it) is kept (§ 4.7,
            // starter-tasks.md § 3.3).
            return self.move_requester_without_copies(pending, new, now);
        };
        let expired = match template {
            Some(old) if old.is_expired_at(now) => {
                old.expires_at.map(|t| (old.grant_id.clone(), t.min(now)))
            }
            Some(_) => return Ok(()),
            None => None,
        };
        let expired = expired.as_ref().map(|(g, t)| (g, *t));
        if let Err(e) = c.confirm(ops, &pending.old, new, None, expired).await {
            let wire = &self.sealer.wire;
            if let Some(g) = &pending.grant {
                let _ = wire.delete_meta(&format!("{ROTATED}{g}"));
            }
            for (k, v) in wire.meta_prefixed(ROTATED).unwrap_or_default() {
                if v == new.as_str() {
                    let _ = wire.set_meta(&k, pending.old.as_str());
                }
            }
            self.rotation_tried(new);
            return Err(e);
        }
        Ok(())
    }

    /// [`Self::finish_rotation`] right after B's user confirmed matching
    /// words: the grant re-issued, if any. `rotating`: a rotation was
    /// waiting for `new` before the decision. Once the pin is verified the
    /// tick may finish that rotation first; the grant `new` then holds is
    /// this decision's answer, not "none".
    pub(super) async fn finish_decided_rotation(
        &self,
        new: &DeviceId,
        rotating: bool,
    ) -> Result<Option<Grant>, DaemonError> {
        let end = self.finish_rotation(new).await?;
        self.rotation_grant(new, end, rotating)
    }

    /// `batonly pair confirm` for a key re-verified already, whose grant
    /// was not re-issued then: [`Self::finish_decided_rotation`], refused
    /// when `new`'s pin is no longer the rotation's.
    pub(super) async fn finish_confirmed_rotation(
        &self,
        new: &DeviceId,
        rotating: bool,
    ) -> Result<Option<Grant>, DaemonError> {
        match self.finish_rotation(new).await? {
            RotationEnd::Dropped(why) => Err(DaemonError::Peer(why)),
            end => self.rotation_grant(new, end, rotating),
        }
    }

    /// The grant to answer with after `end`, for a caller that saw a
    /// rotation waiting for `new` beforehand (`rotating`).
    fn rotation_grant(
        &self,
        new: &DeviceId,
        end: RotationEnd,
        rotating: bool,
    ) -> Result<Option<Grant>, DaemonError> {
        match end {
            RotationEnd::Finished(g) => Ok(g.map(|g| *g)),
            // Someone else finished it since (the tick).
            RotationEnd::NotPending if rotating => Ok(self
                .grant_for(new)?
                .filter(|g| g.status == GrantStatus::Active)),
            // Only the tick's try ends `NotDue`, and the tick never asks
            // for a grant to answer with.
            RotationEnd::NotDue => {
                debug_assert!(false, "rotation_grant after the tick's NotDue");
                Ok(None)
            }
            RotationEnd::NotPending | RotationEnd::Dropped(_) => Ok(None),
        }
    }

    /// Whether finishing the rotation waiting for `new` would re-issue a
    /// live grant with mode 2, which needs the Mode 2 model check (#524).
    /// Reads only local state. A read that fails says no: the re-issue
    /// then fails on the same read.
    fn rotation_needs_model_check(&self, new: &DeviceId) -> bool {
        if self.mode2.is_none() {
            return false;
        }
        let Some(id) = self.pending_rotation(new).and_then(|p| p.grant) else {
            return false;
        };
        self.orch
            .store()
            .grant(&id)
            .ok()
            .flatten()
            .is_some_and(|g| !g.is_expired_at(self.now()) && super::has_mode2(&g))
    }

    /// The policy of the old key's grant, as a new grant for `new`.
    async fn reissue(
        &self,
        ops: &crate::instances::GrantOps<'_>,
        new: &DeviceId,
        old: Grant,
        model_check: Option<Result<(), batonly_proxy::ZeroRetentionError>>,
    ) -> Result<Grant, DaemonError> {
        if let Some(g) = self
            .grant_for(new)?
            .filter(|g| g.status == GrantStatus::Active)
        {
            return Ok(g);
        }
        // The old key is the same requester: its grant does not count as
        // another requester's (one requester per agent, #283).
        let replaces = old.requester.clone();
        let was = old.clone();
        let mut g = old;
        g.grant_id = crate::ids::new_id()
            .parse::<Uuid7>()
            .map_err(|e| DaemonError::Grant(e.to_string()))?;
        g.revision = 1;
        g.status = GrantStatus::Active;
        g.requester = new.clone();
        g.issued_at = self.now();
        let g = g
            .sign(self.keys.device().signing_key())
            .map_err(|e| DaemonError::Grant(e.to_string()))?;
        let baseline = super::IssueStamp {
            epoch: self.peer_epoch(new),
            replay_from_ms: None,
        };
        self.publish_grant(
            ops,
            new,
            g,
            &[],
            Some(&replaces),
            super::IssueRun::new(model_check, baseline),
        )
        .await
        .inspect(|g| {
            // Item 865: the friend's new key keeps a grant at admission
            // following the switches.
            self.carry_switch_mark(&was, g);
        })
    }
}

/// What becomes of a retired peer's per-requester copies (#425).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CopyEnd {
    /// An accepted key rotation: held until B's re-check (§ 4.7 step 1).
    Hold,
    /// Anything else: the requester is forgotten (§ 4.6).
    Forget,
}

/// How [`Shared::retire_peer_inner`] retires a peer.
#[derive(Debug, Clone, Copy)]
struct Retire<'a> {
    /// `false`: B's erase of its relay data, before the relay answered
    /// (#561): the grant is revoked, nothing is forgotten.
    forget: bool,
    /// What becomes of its per-requester copies.
    copy_end: CopyEnd,
    /// A failed end of its requester is noted for the tick.
    owe: bool,
    /// The pin retired was an own device's (C16: nothing is erased), as
    /// the caller read it before anything ended its standing: the
    /// unpairing row's copy of the pin, or the pin as loaded before
    /// `retire`. Read later, a reload may have saved the pin without its
    /// mark, or a new pair's pin may be there.
    own_device: bool,
    /// The retired pair's grant, as its unpairing row names it: after a
    /// re-pair, the one grant of the old pair erased whatever its revision
    /// says (C16).
    old_grant: Option<&'a str>,
}

impl Unpairing {
    /// The grant the row names, for [`Retire::old_grant`].
    fn old_grant(&self) -> Option<&str> {
        self.grant.as_ref().map(|g| g.id.as_str())
    }
}

/// What [`Shared::retire_peer_telling`] did.
struct Retired {
    /// The live grant it revoked, if there was one.
    revoked: Option<Uuid7>,
    /// How sealing the `pair.remove` went (`None`: none was sent).
    told: Option<Sealing>,
    /// `false`: a new pair's pin was found and kept (or it wasn't
    /// forgotten: see `copies_ended`).
    forgotten: bool,
    /// `false`: ending the peer's requester (#425) failed, so nothing was
    /// forgotten; the unpairing must be finished later.
    copies_ended: bool,
}

/// An unpairing by B's user ([`UNPAIRING`]).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(super) struct Unpairing {
    /// The grant to revoke: the live one when the row was written.
    #[serde(default)]
    grant: Option<GrantSeen>,
    /// The pin unpaired (`None`: no peer file was there, only the pin
    /// loaded in memory).
    pin: Option<PinStamp>,
    /// The `pair.remove`'s envelope ID.
    pub(super) envelope: String,
    /// The pinned record, to seal the `pair.remove` again once the pin
    /// is gone.
    record: PeerRecord,
    /// The pin is forgotten; the row waits for the `pair.remove` to go.
    #[serde(default)]
    forgotten: bool,
    /// The `pair.remove` is in the outbox (or was pushed).
    #[serde(default)]
    sealed: bool,
    /// When B's user unpaired (ms, this device's clock): a `pair.remove`
    /// that could not be sealed yet is tried for as long as it would live.
    #[serde(default)]
    at: i64,
    /// Tries at sealing it since it could not be sealed for now, and when
    /// the next is due (ms).
    #[serde(default)]
    tries: u32,
    #[serde(default)]
    next_try: i64,
    /// Written by B's erase of its relay data (#561), which forgets
    /// nothing until the relay has answered ok: a start that finds this
    /// row without [`ERASE_OK`] cancels it instead of finishing it.
    #[serde(default)]
    erase: bool,
    /// The device's invite link moved to another device before it passed
    /// a card (invite.md § A second device, C13): its `pair.remove` says
    /// `reason: "replaced"`, so its side offers "Use it here".
    #[serde(default, skip_serializing_if = "Telling::is_removed")]
    telling: Telling,
}

/// What an unpairing's `pair.remove` tells the device (invite.md §
/// Messages).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Telling {
    /// Removed (no `reason`).
    #[default]
    Removed,
    /// `reason: "replaced"`: its invite link moved to another device
    /// before it passed a card.
    Replaced,
    /// Removed (no `reason`) because its admission on an invite link could
    /// not be finished: its link is not withdrawn (C13).
    Undone,
}

impl Telling {
    #[allow(clippy::trivially_copy_pass_by_ref)] // serde's signature
    fn is_removed(&self) -> bool {
        *self == Self::Removed
    }
}

impl Unpairing {
    /// The name the pinned device gave itself, if any (untrusted text).
    pub(super) fn peer_name(&self) -> Option<&str> {
        self.record.name.as_deref()
    }
}

/// The note of an owed requester end ([`END_OWED`]).
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
struct EndOwed {
    /// When the end first failed (ms, this device's clock).
    #[serde(default)]
    at: i64,
    /// Failed tries since, and when the next is due (ms).
    #[serde(default)]
    tries: u32,
    #[serde(default)]
    next_try: i64,
}

/// Whether the tick can act on an unfinished unpairing row (#786, K6A-16,
/// K6A-25): its pin reads, and for a row of another pin (the device was
/// paired again) the grant reads too. A row it cannot act on waits without
/// limit, so the requester end owed behind it runs by its note instead.
fn tick_can_act<E>(
    on_disk: &Result<Option<PinStamp>, E>,
    row_pin: Option<PinStamp>,
    grant_reads: impl FnOnce() -> bool,
) -> bool {
    match *on_disk {
        Err(_) => false,
        Ok(Some(p)) if Some(p) != row_pin => grant_reads(),
        Ok(_) => true,
    }
}

/// Whether a try due at `next_try` is due at `now` (ms): also a wait longer
/// than the longest one ever set, which only a clock set back leaves
/// (#786, K6A-17).
fn retry_due(now: i64, next_try: i64) -> bool {
    now >= next_try || next_try.saturating_sub(now) > END_RETRY_MAX_MS
}

/// The wait after the `tries`th failure of an owed requester end, ms.
fn end_retry_wait(tries: u32) -> i64 {
    END_RETRY_MS
        .saturating_mul(1 << tries.saturating_sub(1).min(10))
        .min(END_RETRY_MAX_MS)
}

/// A grant an unpairing revokes: its ID, and its revision (`None`: it
/// could not be read).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct GrantSeen {
    id: String,
    revision: Option<u64>,
}

/// How sealing an unpairing's `pair.remove` went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Sealing {
    /// In the outbox (or pushed already).
    Sealed,
    /// Not for now: tried again while the unpairing's record lives.
    Later,
    /// Never: nothing can be sealed to the pin, or the device was paired
    /// again.
    Never,
}

/// What [`Shared::record_unpairing`] found.
pub(super) enum Recorded {
    /// Not paired: nothing written.
    NotPaired,
    /// Another pin than the one expected: nothing written.
    PairedAgain,
    /// The row, written.
    Row(Box<Unpairing>),
}

/// The pin a person was shown when asking to unpair
/// ([`Shared::unpair_by_user`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PinShown {
    /// Not checked (B's own code and tests).
    Unchecked,
    /// That pin.
    Pin(PinStamp),
    /// No readable peer file.
    NoFile,
}

impl PinShown {
    /// Whether `pin` (on disk now; `None`: no file) is the one shown.
    fn is(self, pin: Option<PinStamp>) -> bool {
        match self {
            Self::Unchecked => true,
            Self::Pin(p) => pin == Some(p),
            Self::NoFile => pin.is_none(),
        }
    }
}

impl std::fmt::Display for Unpairing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", serde_json::to_value(self).unwrap_or(Value::Null))
    }
}

/// What an unpairing by B's user came to ([`Unpaired::outcome`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnpairOutcome {
    /// The device was not paired here: nothing was changed.
    #[default]
    NotPaired,
    /// Unpaired: its grant revoked, it forgotten here.
    Unpaired,
    /// It was paired again: after the unpairing was asked for (nothing
    /// was changed), or while it ran (the old pair's grant is revoked, the
    /// new pair is kept and is told nothing).
    PairedAgain,
}

/// What an unpairing by B's user did ([`OP_UNPAIR`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Unpaired {
    /// What it came to.
    pub outcome: UnpairOutcome,
    /// The live grant revoked, if there was one.
    pub revoked: Option<Uuid7>,
    /// Its `pair.remove` is in the outbox (or pushed already). `false`
    /// when nothing can be sealed to it: it is unpaired here only.
    pub queued: bool,
    /// Its `pair.remove` could not be sealed for now: the connector tries
    /// again while it runs, for as long as the message would live.
    pub retrying: bool,
    /// The `pair.remove`'s envelope ID ([`unpair_progress`]).
    pub envelope: Option<String>,
    /// It was a rotated key waiting for its re-check: the rotation is
    /// dropped with it.
    pub rotation: bool,
}

/// What to do with a `pair.remove` about to be pushed
/// ([`Shared::pair_remove_check`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PushCheck {
    /// It is for the pair it unpaired: push it.
    Push,
    /// Paired again since, or no record of it: drop it.
    Drop,
    /// Can't tell now: hold it, and look again on a later pass.
    Hold,
}

/// [`Shared::pair_remove_check`], given the [`UNPAIRING`] row of its
/// device and the device's pin on disk (`Err`: it can't be read).
fn outdated(
    row: Option<&Unpairing>,
    envelope_id: &str,
    on_disk: Result<Option<&StoredPeer>, ()>,
) -> PushCheck {
    let Some(row) = row.filter(|r| r.envelope == envelope_id) else {
        return PushCheck::Drop;
    };
    match on_disk {
        Ok(Some(s)) if Some(PinStamp::of(s)) != row.pin => PushCheck::Drop,
        // Forgotten, as it should be (or its file not deleted yet).
        Ok(_) => PushCheck::Push,
        Err(()) => PushCheck::Hold,
    }
}

/// Whether B's user is unpairing `peer` and its pin is not forgotten yet
/// (a row that can't be read counts as such: admission fails closed).
pub(super) fn unpairing_unfinished(wire: &super::WireStore, peer: &DeviceId) -> bool {
    match wire.meta(&format!("{UNPAIRING}{peer}")) {
        Ok(Some(v)) => serde_json::from_str::<Unpairing>(&v).map_or(true, |r| !r.forgotten),
        Ok(None) => false,
        Err(_) => true,
    }
}

/// The refusal of a grant to `peer` while it is being unpaired (#786):
/// "pair again" only where an unpairing row is there; a note alone may
/// stand for a device that is paired again already.
pub(super) fn unpairing_refusal(wire: &super::WireStore, peer: &DeviceId) -> String {
    let then = if unpairing_row_unfinished(wire, peer) {
        " To share with it again, pair again after that"
    } else {
        ""
    };
    format!(
        "{peer} is being unpaired (here or by the device itself) and its agent copies are not all ended yet, so no grant is issued to it; the connector finishes the unpairing on its next pass.{then}"
    )
}

/// Whether the unpairing of `peer` has an unfinished row for the pin it
/// names (the device is not paired again since), for the wording of a
/// refusal (#786, K6A-17).
pub(super) fn unpairing_row_unfinished(wire: &super::WireStore, peer: &DeviceId) -> bool {
    unpairing_row(wire, peer).is_some_and(|r| !r.forgotten)
}

/// Whether `peer` is being unpaired and that has not finished: by B's user
/// (an unfinished row) or with its requester end owed (a note, #786).
pub(super) fn unpairing_pending(wire: &super::WireStore, peer: &DeviceId) -> bool {
    unpairing_unfinished(wire, peer) || requester_end_noted(wire, peer)
}

/// Whether the requester end of `peer` is noted as owed ([`END_OWED`]). A
/// note that can't be read counts as owed: admission fails closed.
pub(super) fn requester_end_noted(wire: &super::WireStore, peer: &DeviceId) -> bool {
    !matches!(wire.meta(&format!("{END_OWED}{peer}")), Ok(None))
}

/// The [`UNPAIRING`] row of `peer`, if there is one that reads.
fn unpairing_row(wire: &super::WireStore, peer: &DeviceId) -> Option<Unpairing> {
    let v = wire.meta(&format!("{UNPAIRING}{peer}")).ok()??;
    serde_json::from_str(&v).ok()
}

/// The pairs waiting on their agent copies, in the connector of
/// `data_dir`, for `batonly connector doctor` (#786, K6A-09): each is unpaired (by
/// B's user, the device, or an erase the relay confirmed) but ending its
/// requester failed, so the pin is kept and the connector retries. A label
/// is the peer's own name (untrusted: the caller quotes it) and its device
/// ID, or the device ID alone. Empty when nothing waits, or the store
/// can't be read (doctor says nothing then).
pub(super) fn pairs_waiting_on_copies(data_dir: &std::path::Path) -> Vec<String> {
    let path = super::connector_dir(data_dir).join("wire.sqlite");
    if !path.exists() {
        return Vec::new();
    }
    let Ok(wire) = super::WireStore::open(&path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (key, v) in wire.meta_prefixed(UNPAIRING).unwrap_or_default() {
        let id = &key[UNPAIRING.len()..];
        match serde_json::from_str::<Unpairing>(&v) {
            // A first try that has not failed is not waiting yet.
            Ok(r) if !r.forgotten && r.tries > 0 => out.push(match r.peer_name() {
                Some(n) => format!("{n} ({id})"),
                None => id.to_owned(),
            }),
            Ok(_) => {}
            Err(_) => out.push(id.to_owned()),
        }
    }
    for (key, _) in wire.meta_prefixed(END_OWED).unwrap_or_default() {
        out.push(key[END_OWED.len()..].to_owned());
    }
    out
}

/// [`Shared::relay_of_waiting_unpairing`] on the store: the oldest row
/// whose pin is forgotten and whose `pair.remove` has not gone yet names
/// the relay. A row whose sealed message is no longer pending (the relay
/// took it, as an erase's wait does before the purge) only waits for the
/// tick to drop it: it is no reason to dial.
fn waiting_unpairing_relay(wire: &super::WireStore) -> Option<String> {
    let rows = wire.meta_prefixed(UNPAIRING).ok()?;
    rows.iter()
        .filter_map(|(_, v)| serde_json::from_str::<Unpairing>(v).ok())
        .filter(|r| r.forgotten)
        .filter(|r| !r.sealed || wire.is_pending(&r.envelope).unwrap_or(true))
        .min_by_key(|r| r.at)
        .map(|r| r.record.relay.clone())
}

/// The record to seal outbox row `envelope_id` for `peer` with, once its
/// pin is gone: the `pair.remove` of an unpairing by B's user
/// ([`super::Sealer::reseal`]).
///
/// # Errors
///
/// The record can't be read now (try later; not a reason to drop it).
pub(super) fn unpairing_record(
    wire: &super::WireStore,
    peer: &DeviceId,
    envelope_id: &str,
) -> Result<Option<PeerRecord>, super::WireError> {
    Ok(wire
        .meta(&format!("{UNPAIRING}{peer}"))?
        .and_then(|v| serde_json::from_str::<Unpairing>(&v).ok())
        .filter(|r| r.envelope == envelope_id)
        .map(|r| r.record))
}

/// The `peer.remove` command for `peer`, naming the pin `pinned` the
/// person was shown (`None`: no readable peer file). The connector unpairs
/// only that pin ([`OP_UNPAIR`]).
#[must_use]
pub fn unpair_command(peer: &DeviceId, pinned: Option<&StoredPeer>) -> Value {
    json!({"op": OP_UNPAIR, "peer": peer, "pin": pin_value(pinned)})
}

/// The `pin` a `peer.remove` command names for the pin `pinned` (`null`:
/// no readable peer file): [`unpair_command`]'s, and the control socket's
/// `peers.list` rows' (#387 PR G1).
pub(super) fn pin_value(pinned: Option<&StoredPeer>) -> Value {
    json!(pinned.map(PinStamp::of))
}

/// The pin a `peer.remove` command names: `None` when it names none (not
/// [`unpair_command`]'s).
pub(super) fn command_pin(body: &Value) -> Option<PinShown> {
    let v = body.get("pin")?;
    Some(
        match serde_json::from_value::<Option<PinStamp>>(v.clone()).ok()? {
            Some(p) => PinShown::Pin(p),
            None => PinShown::NoFile,
        },
    )
}

/// Where B's own `pair.remove` stands ([`unpair_progress`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    /// The relay took it: the device is told once it reads its mailbox.
    Taken,
    /// Still in the outbox, or not sealed yet.
    Waiting,
    /// Given up (the device was paired again, no longer allows this one,
    /// or its lifetime ended): the device is not told.
    GivenUp,
}

/// Where B's own `pair.remove` `envelope_id` stands, given what the
/// outbox said of it first (`pushed`, from
/// [`super::WireStore::push_state`]): the second read, of the notes.
///
/// The outbox is read first and the notes after (#1331): the note that
/// the relay took the envelope is written in the transaction that marks
/// its row done, so a row read as done always has its note by the time
/// the notes are read, in this process or another (`batonly pair
/// remove`). Read the other way round, a row marked taken between the
/// two reads read as given up.
pub(super) fn delivery_after(
    wire: &super::WireStore,
    envelope_id: &str,
    pushed: Option<bool>,
) -> Result<Delivery, super::WireError> {
    // Still in the outbox: nothing has been made of it yet.
    if pushed == Some(false) {
        return Ok(Delivery::Waiting);
    }
    Ok(
        if wire
            .meta(&format!("{PAIR_REMOVE_TAKEN}{envelope_id}"))?
            .is_some()
        {
            Delivery::Taken
        } else if wire
            .meta(&format!("{PAIR_REMOVE_DROPPED}{envelope_id}"))?
            .is_some()
        {
            Delivery::GivenUp
        } else if pushed.is_none() {
            // Not sealed yet.
            Delivery::Waiting
        } else {
            // Left the outbox with no note of how: not known to be delivered.
            Delivery::GivenUp
        },
    )
}

impl Shared {
    /// B's erase of its relay data (#561), first part: record the
    /// unpairing of `peer`, revoke its grant (its tasks end
    /// `peer_unpaired`) and seal `pair.remove` for it, but forget nothing.
    /// `Ok(None)`: not paired (any more). The record is finished by
    /// [`Self::finish_unpairing`] once the relay has erased, or deleted by
    /// [`Self::cancel_unpairing`] if it did not. The last answer is true for
    /// a row that was there before and is not an erase's: it is not
    /// cancelled by this erase.
    pub(super) async fn end_and_tell(
        &self,
        peer: &DeviceId,
    ) -> Result<Option<(Unpairing, Sealing, bool)>, DaemonError> {
        // A marker left by an earlier erase says nothing about this one,
        // except where the relay's ok is the one of a row still waiting for
        // its requester end (#786, K6A-08): that erase did happen, this run
        // reuses the row, and the marker stays so a failure of this run
        // never turns it into "the relay had not answered".
        if !self.unpairing_owed_after_erase(peer) {
            self.clear_erase_ok(peer)?;
        }
        // A row that was there before and is not an erase's (B's user, or a
        // device's own `pair.remove`, whose requester end failed) is the
        // tick's to finish: this erase never cancels it (#786, K6A-12).
        let before = self.unpairing(peer);
        let Recorded::Row(row) =
            self.record_unpairing_as(peer, PinShown::Unchecked, true, Telling::Removed)?
        else {
            return Ok(None);
        };
        let not_ours = !row.erase
            && before
                .as_ref()
                .is_some_and(|b| !b.forgotten && b.envelope == row.envelope);
        let r = self
            .retire_peer_inner(
                peer,
                PEER_UNPAIRED,
                Some(row.pin),
                Some(&row),
                Retire {
                    forget: false,
                    copy_end: CopyEnd::Forget,
                    owe: false,
                    // B's erase of its relay data erases nothing local
                    // (#561); the row's pin, as everywhere.
                    own_device: row.record.own_device,
                    old_grant: row.old_grant(),
                },
            )
            .await;
        Ok(Some((*row, r.told.unwrap_or(Sealing::Never), not_ours)))
    }

    /// The relay answered ok to the erase: from here a stop finishes
    /// forgetting. One marker per device, naming the unpairing row it
    /// belongs to (its envelope ID), all written in one transaction.
    pub(super) fn mark_erase_ok(&self, rows: &[(DeviceId, String)]) -> Result<(), DaemonError> {
        let rows: Vec<(String, String)> = rows
            .iter()
            .map(|(p, env)| (format!("{ERASE_OK}{p}"), env.clone()))
            .collect();
        Ok(self.sealer.wire.set_meta_many(&rows)?)
    }

    /// [`Self::mark_erase_ok`] for one device's current row, for tests.
    pub(super) fn mark_erase_ok_hook(&self, peer: &DeviceId) {
        if let Some(row) = self.unpairing(peer) {
            let _ = self.mark_erase_ok(&[(peer.clone(), row.envelope)]);
        }
    }

    /// Whether the relay's ok is recorded for the unpairing row `envelope`
    /// of `peer` (a marker of another run does not count).
    fn erase_ok(&self, peer: &DeviceId, envelope: &str) -> bool {
        self.sealer
            .wire
            .meta(&format!("{ERASE_OK}{peer}"))
            .ok()
            .flatten()
            .is_some_and(|v| v == envelope)
    }

    /// Whether `peer`'s unpairing row is an erase's, not forgotten yet, with
    /// the relay's ok recorded for it: its requester end is owed
    /// ([`Self::cancel_unpairing`] leaves it alone).
    fn unpairing_owed_after_erase(&self, peer: &DeviceId) -> bool {
        self.unpairing(peer)
            .is_some_and(|r| r.erase && !r.forgotten && self.erase_ok(peer, &r.envelope))
    }

    pub(super) fn clear_erase_ok(&self, peer: &DeviceId) -> Result<(), DaemonError> {
        Ok(self.sealer.wire.delete_meta(&format!("{ERASE_OK}{peer}"))?)
    }

    /// Give up on the unpairing record of `peer` without forgetting it:
    /// the relay did not erase, so the pair is kept. Not a row that already
    /// has the relay's ok (an earlier erase did erase; its requester end is
    /// still owed, and the tick finishes it: #786, K6A-08).
    pub(super) fn cancel_unpairing(&self, peer: &DeviceId) {
        if self.unpairing_owed_after_erase(peer) {
            return;
        }
        let _ = self.sealer.wire.delete_meta(&format!("{UNPAIRING}{peer}"));
    }
}

/// The relay allowlist changes still to be made are moot once the relay
/// has erased this device's data (#561): drop them.
pub(super) fn drop_relay_removals(wire: &super::WireStore) {
    for (k, _) in wire.meta_prefixed(RELAY_REMOVE).unwrap_or_default() {
        let _ = wire.delete_meta(&k);
    }
}

/// How far an unpairing by B's user has got, for `batonly pair remove`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnpairProgress {
    /// Its `pair.remove`.
    pub delivery: Delivery,
    /// The relay took the device off this computer's allowlist (not only
    /// queued to be taken off).
    pub off_allowlist: bool,
}

/// Where the unpairing of `peer` whose `pair.remove` is `envelope_id`
/// stands, in the connector of `data_dir`.
///
/// # Errors
///
/// The wire store can't be opened or read.
pub fn unpair_progress(
    data_dir: &std::path::Path,
    peer: &DeviceId,
    envelope_id: &str,
) -> Result<UnpairProgress, DaemonError> {
    unpair_progress_between(data_dir, peer, envelope_id, || {})
}

/// [`unpair_progress`], with `between` run between its read of the
/// outbox and its read of the notes: for tests, which make a push land
/// there (#1331).
#[doc(hidden)]
#[cfg(any(test, feature = "test-util"))]
pub fn unpair_progress_with(
    data_dir: &std::path::Path,
    peer: &DeviceId,
    envelope_id: &str,
    between: impl FnOnce(),
) -> Result<UnpairProgress, DaemonError> {
    unpair_progress_between(data_dir, peer, envelope_id, between)
}

fn unpair_progress_between(
    data_dir: &std::path::Path,
    peer: &DeviceId,
    envelope_id: &str,
    between: impl FnOnce(),
) -> Result<UnpairProgress, DaemonError> {
    let wire = super::WireStore::open(&super::connector_dir(data_dir).join("wire.sqlite"))?;
    let pushed = wire.push_state(envelope_id)?;
    between();
    let delivery = delivery_after(&wire, envelope_id, pushed)?;
    Ok(UnpairProgress {
        delivery,
        off_allowlist: wire.meta(&format!("{RELAY_REMOVED}{peer}"))?.is_some(),
    })
}

/// Whether B's removal of `peer` is ending and purging its copy of the agent
/// now, and started at or after `since_ms` (Unix ms): `batonly pair remove`
/// says once that this takes a minute or two (C100, #1818). Read-only.
///
/// # Errors
///
/// The wire store can't be opened or read.
pub fn unpair_copy_step_started(
    data_dir: &std::path::Path,
    peer: &DeviceId,
    since_ms: i64,
) -> Result<bool, DaemonError> {
    let wire = super::WireStore::open(&super::connector_dir(data_dir).join("wire.sqlite"))?;
    Ok(wire
        .meta(&format!("{COPY_END}{peer}"))?
        .and_then(|v| v.trim().parse::<i64>().ok())
        .is_some_and(|at| at >= since_ms))
}

/// Which pin a peer file held: B's pairing time and the peer's. A
/// pairing again writes new ones; a routine encryption key update keeps
/// them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct PinStamp {
    paired_at: Timestamp,
    peer_paired_at_ms: Option<u64>,
}

impl PinStamp {
    pub(super) fn of(s: &StoredPeer) -> Self {
        Self {
            paired_at: s.record.paired_at,
            peer_paired_at_ms: s.peer_paired_at_ms,
        }
    }
}

/// The peer file a decision to forget a peer was made on: `Some(None)`
/// for none, `None` if it could not be read (then whatever is there is
/// forgotten).
type Seen = Option<Option<PinStamp>>;

/// The pin an unpairing row is recorded for, from the pin a decision saw
/// ([`seen_pin`]): the row names it, so a pairing made since is not
/// unpaired by the tick (#425). Only a pin that could not be read at all
/// is unchecked.
fn pin_shown(seen: Seen) -> PinShown {
    match seen {
        Some(Some(p)) => PinShown::Pin(p),
        Some(None) => PinShown::NoFile,
        None => PinShown::Unchecked,
    }
}

fn seen_pin<E>(file: Result<&Option<StoredPeer>, E>) -> Seen {
    file.ok().map(|f| f.as_ref().map(PinStamp::of))
}

pub(super) struct PendingRotation {
    old: DeviceId,
    at: String,
    grant: Option<Uuid7>,
    /// The pin the rotation wrote (`None`: a record from before it was
    /// kept).
    pin: Option<PinStamp>,
}

impl PendingRotation {
    /// Whether `on_disk` is not the pin this rotation wrote: the key was
    /// paired again since. A record without the stamp goes by the peer's
    /// pairing time, which a rotated pin takes from the rotation.
    fn pin_replaced(&self, on_disk: &StoredPeer) -> bool {
        if let Some(stamp) = self.pin {
            return PinStamp::of(on_disk) != stamp;
        }
        let at = self
            .at
            .parse::<Timestamp>()
            .ok()
            .and_then(|t| u64::try_from(t.unix_millis()).ok());
        at.is_none() || on_disk.peer_paired_at_ms != at
    }
}

/// What [`Shared::finish_rotation`] found.
pub(super) enum RotationEnd {
    /// No rotation waits for the key: none did, or it was finished already
    /// (the tick does that too).
    NotPending,
    /// The waiting rotation is finished now, with the grant re-issued;
    /// `None` when the old grant is gone or expired.
    Finished(Option<Box<Grant>>),
    /// The waiting rotation was dropped, and why: the key's pin is gone or
    /// is not the one the rotation wrote.
    Dropped(String),
    /// The tick's try only ([`Shared::retry_rotation`]): another try was
    /// made within the retry interval, so none was made now.
    NotDue,
}

/// A pin B forgot whose file could not be deleted ([`FORGETTING`]):
/// `pin`, the stamp of the file left (`None` if it could not be read), and
/// `at`, when (ms, this device's clock; never before the `paired_at` of
/// the pin as it was loaded).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Forgetting {
    pin: Option<PinStamp>,
    at: i64,
}

impl Forgetting {
    fn parse(v: &str) -> Self {
        let v = serde_json::from_str::<Value>(v).unwrap_or(Value::Null);
        Self {
            pin: v
                .get("pin")
                .and_then(|p| serde_json::from_value::<Option<PinStamp>>(p.clone()).ok())
                .flatten(),
            // A row that doesn't say when covers every pin from before
            // now: the forgotten one is older than the row.
            at: v.get("at").and_then(Value::as_i64).unwrap_or(i64::MAX),
        }
    }

    /// Whether the peer file `on_disk` is the forgotten pin, not a new
    /// pair's: the same stamp, or, when the forgotten file could not be
    /// read, a pairing time not later than the row.
    ///
    /// That fallback compares this device's wall clock at two moments
    /// (the pin's `paired_at` and the row's `at`). A clock set back
    /// before the forgetting would make the forgotten pin look newer than
    /// the row; `at` is therefore never before the `paired_at` of the pin
    /// as it was loaded ([`Shared::remove_pin`]). The file left could
    /// still differ from what was loaded (rewritten by another process,
    /// unseen); then the clock decides. A clock set back between the
    /// forgetting and a new pairing can make the new pin count as the
    /// forgotten one: it is left out and deleted, and the device pairs
    /// again (an error towards forgetting, not trust).
    fn covers(&self, on_disk: &StoredPeer) -> bool {
        match self.pin {
            Some(stamp) => PinStamp::of(on_disk) == stamp,
            None => on_disk.record.paired_at.unix_millis() <= self.at,
        }
    }
}

impl std::fmt::Display for Forgetting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", json!({ "pin": self.pin, "at": self.at }))
    }
}

/// Whether `stored` is a pin B forgot and could not delete yet
/// ([`FORGETTING`]): left out of the peers loaded. A row that can't be
/// read leaves it out too.
pub(super) fn forgotten_on_disk(wire: &super::WireStore, stored: &StoredPeer) -> bool {
    match wire.meta(&format!("{FORGETTING}{}", stored.record.device_id)) {
        Ok(Some(v)) => Forgetting::parse(&v).covers(stored),
        Ok(None) => false,
        Err(_) => true,
    }
}

/// A queued relay allowlist removal ([`RELAY_REMOVE`]): due at `due` (ms),
/// with the pin it was queued for (`"pin"`: the forgotten pin's stamp,
/// `null` if there was none, left out if it could not be read) and when it
/// was queued (ms, this device's clock; `None` in a row from before that
/// was kept).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Removal {
    due: i64,
    forgotten: Seen,
    queued: Option<i64>,
}

impl Removal {
    fn row(&self) -> String {
        let mut v = json!({ "due": self.due });
        if let Some(f) = self.forgotten {
            v["pin"] = serde_json::to_value(f).unwrap_or(Value::Null);
        }
        if let Some(q) = self.queued {
            v["queued"] = json!(q);
        }
        v.to_string()
    }

    /// A queued removal's row. A bare number (a row from before the pin
    /// was kept) has `due` only.
    fn parse(v: &str) -> Self {
        let bare = |due| Self {
            due,
            forgotten: None,
            queued: None,
        };
        if let Ok(due) = v.trim().parse::<i64>() {
            return bare(due);
        }
        let Ok(v) = serde_json::from_str::<Value>(v) else {
            return bare(0);
        };
        Self {
            due: v.get("due").and_then(Value::as_i64).unwrap_or(0),
            forgotten: v
                .get("pin")
                .and_then(|p| serde_json::from_value::<Option<PinStamp>>(p.clone()).ok()),
            queued: v.get("queued").and_then(Value::as_i64),
        }
    }

    /// Whether this removal belongs to an earlier pair: the device has a
    /// verified pin on disk that is not the one forgotten, because it was
    /// paired again (by `batonly pair`, which replaces this connection, so
    /// the removal could still be waiting; #276). The same pin still
    /// there (deleting it failed) is the one being unpaired: the removal
    /// goes ahead. A rotated key waiting for B's re-check is unverified, so
    /// its removal does too. A row with no pin (there was none, or it
    /// could not be read) counts a verified pin as a new pair only if it
    /// was made after the removal was queued; an old row that doesn't say
    /// when counts any.
    fn is_stale(&self, on_disk: Option<&StoredPeer>) -> bool {
        let Some(now) = on_disk.filter(|s| s.record.may_be_served()) else {
            return false;
        };
        match self.forgotten {
            Some(Some(stamp)) => PinStamp::of(now) != stamp,
            Some(None) | None => self
                .queued
                .is_none_or(|q| now.record.paired_at.unix_millis() > q),
        }
    }
}

/// Make the queued relay allowlist changes over `client`. Each entry's
/// value is when it is next due (ms); a refusal from the relay keeps the
/// entry and makes it due again in [`ALLOWLIST_RETRY_MS`], without holding
/// up the others. A connection failure, or a request with no answer
/// within `limit`, ends the session.
pub(super) async fn apply_allowlist(
    shared: &Shared,
    client: &mut Client,
    limit: std::time::Duration,
) -> Result<(), DisconnectCause> {
    let wire = &shared.sealer.wire;
    let now = shared.now().unix_millis();
    for (prefix, allow) in [(RELAY_REMOVE, false), (RELAY_ALLOW, true)] {
        let Ok(rows) = wire.meta_prefixed(prefix) else {
            continue;
        };
        for (key, row) in rows {
            let mut removal = if allow {
                Removal {
                    due: row.trim().parse::<i64>().unwrap_or(0),
                    forgotten: None,
                    queued: None,
                }
            } else {
                Removal::parse(&row)
            };
            if removal.due > now {
                continue;
            }
            let next = now.saturating_add(ALLOWLIST_RETRY_MS);
            let again = |removal: &mut Removal| {
                removal.due = next;
                let row = if allow {
                    next.to_string()
                } else {
                    removal.row()
                };
                let _ = wire.set_meta(&key, &row);
            };
            let Ok(id) = key[prefix.len()..].parse::<DeviceId>() else {
                let _ = wire.delete_meta(&key);
                continue;
            };
            if !allow {
                // A pin that can't be read is left for a later pass (in
                // `ALLOWLIST_RETRY_MS`): taken as "no pin" it could drop
                // the allowlist of a pair made again since the removal was
                // queued.
                let Ok(on_disk) = shared.sealer.dir.load_peer(&id) else {
                    again(&mut removal);
                    continue;
                };
                if removal.is_stale(on_disk.as_ref()) {
                    // The new pair's allowlist entry must stay, or A's
                    // envelopes, its next `pair.remove` among them, are
                    // refused for good.
                    let _ = wire.delete_meta(&key);
                    continue;
                }
            }
            let what = format!(
                "{} {id}",
                if allow { "peers.allow" } else { "peers.remove" }
            );
            let r = super::relay::bounded_as(what, limit, client, async |c| {
                if allow {
                    c.peers_allow(&id).await
                } else {
                    c.peers_remove(&id).await
                }
            })
            .await?;
            match r {
                Ok(()) => {
                    if !allow {
                        // For `batonly pair remove` ([`unpair_progress`]).
                        // Noted before the row goes, so a reader always
                        // sees one of the two.
                        let until = shared
                            .now()
                            .unix_millis()
                            .saturating_add(PAIR_REMOVE_NOTE_MS);
                        let _ = wire.set_meta(&format!("{RELAY_REMOVED}{id}"), &until.to_string());
                    }
                    // Only the row this pass acted on: one queued again
                    // meanwhile (forgotten, paired and forgotten again) is
                    // made on a later pass.
                    let _ = wire.delete_meta_if(&key, &row);
                }
                Err(ClientError::Relay { message, .. }) => {
                    batonly_core::elog!(
                        "batonly-connector: relay allowlist for {id}: {}; trying again later",
                        batonly_core::log::untrusted(&message)
                    );
                    again(&mut removal);
                }
                Err(e) => return Err(client.disconnect_cause(&e)),
            }
        }
    }
    Ok(())
}

/// Allow again the paired devices the relay's allowlist lacks, as after
/// the relay lost its database or moved (#489). Run once per connection.
/// Only a device with a verified pin on disk is sent, and not one with a
/// removal or an allow still queued (the queue makes those, and a removal
/// must not be undone). A refusal from the relay ends the pass quietly (no
/// retry before the next connection); a connection failure, or no answer
/// within `limit`, ends the session.
pub(super) async fn resend_missing_allows(
    shared: &Shared,
    client: &mut Client,
    limit: std::time::Duration,
) -> Result<(), DisconnectCause> {
    let listed = match super::relay::bounded_as("peers.list".to_owned(), limit, client, async |c| {
        c.peers_list().await
    })
    .await?
    {
        Ok(l) => l,
        Err(ClientError::Relay { .. }) => return Ok(()),
        Err(e) => return Err(client.disconnect_cause(&e)),
    };
    let wire = &shared.sealer.wire;
    let (stored, _) = shared.sealer.dir.load_peers();
    let mut ids: Vec<DeviceId> = stored
        .iter()
        .filter(|p| p.record.may_be_served())
        .map(|p| p.record.device_id.clone())
        .filter(|id| !listed.iter().any(|l| l == id.as_str()))
        .collect();
    ids.sort();
    for id in ids {
        let queued = [RELAY_REMOVE, RELAY_ALLOW]
            .iter()
            .any(|p| wire.meta(&format!("{p}{id}")).ok().flatten().is_some());
        if queued {
            continue;
        }
        match super::relay::bounded_as(format!("peers.allow {id}"), limit, client, async |c| {
            c.peers_allow(&id).await
        })
        .await?
        {
            Ok(()) => {}
            Err(ClientError::Relay { message, .. }) => {
                batonly_core::elog!(
                    "batonly-connector: relay allowlist for {id}: {}; trying again on the next connection",
                    batonly_core::log::untrusted(&message)
                );
                return Ok(());
            }
            Err(e) => return Err(client.disconnect_cause(&e)),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use batonly_core::types::Timestamp;

    use super::*;

    fn stamp(ms: i64) -> PinStamp {
        PinStamp {
            paired_at: Timestamp::from_unix_millis(ms),
            peer_paired_at_ms: u64::try_from(ms - 5).ok(),
        }
    }

    /// #786, K6A-16 and K6A-25: the tick acts on a row whose pin reads, and
    /// for a row of another pin only when the grant reads too; otherwise
    /// the owed end behind it runs by its note.
    #[test]
    fn the_tick_acts_on_a_row_only_when_what_it_needs_reads() {
        let (a, b) = (stamp(100), stamp(200));
        let grant_ok = || true;
        let grant_bad = || false;
        // Same pin: acts, the grant is not asked.
        assert!(tick_can_act::<()>(&Ok(Some(a)), Some(a), || panic!(
            "asked"
        )));
        assert!(tick_can_act::<()>(&Ok(None), Some(a), || panic!("asked")));
        // The pin does not read: waits.
        assert!(!tick_can_act(&Err(()), Some(a), grant_ok));
        // Paired again: acts only if the grant reads.
        assert!(tick_can_act::<()>(&Ok(Some(b)), Some(a), grant_ok));
        assert!(!tick_can_act::<()>(&Ok(Some(b)), Some(a), grant_bad));
    }

    /// #786, K6A-27: a store that can't be read says "waiting" (a rotation
    /// to that key retires the old key: fail closed, the device left it).
    #[test]
    fn a_store_that_cannot_be_read_counts_as_an_unpairing_waiting() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wire.sqlite");
        let wire = super::super::WireStore::open(&path).unwrap();
        let id: DeviceId = batonly_core::types::b64u_encode([9_u8; 32])
            .parse()
            .unwrap();
        assert!(!unpairing_pending(&wire, &id), "nothing waits");
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch("DROP TABLE meta")
            .unwrap();
        assert!(wire.meta(&format!("{END_OWED}{id}")).is_err());
        assert!(unpairing_pending(&wire, &id), "a failed read waits");
    }

    /// #944: with no pair left, the relay of an unpairing whose pin is
    /// forgotten is still dialled, so its `pair.remove` can go; a row not
    /// yet forgotten (its pair is still there) and no row name none.
    #[test]
    fn a_forgotten_unpairing_names_the_relay_to_dial() {
        let dir = tempfile::tempdir().unwrap();
        let wire = super::super::WireStore::open(&dir.path().join("wire.sqlite")).unwrap();
        assert_eq!(waiting_unpairing_relay(&wire), None, "no row");
        let row_sealed = |forgotten: bool, at: i64, relay: &str, sealed: bool| {
            let mut record = pin_at(1_000, true).record;
            record.relay = relay.into();
            serde_json::to_string(&Unpairing {
                grant: None,
                pin: None,
                envelope: "e".into(),
                record,
                forgotten,
                sealed,
                at,
                tries: 0,
                next_try: 0,
                erase: false,
                telling: Telling::Removed,
            })
            .unwrap()
        };
        let row = |forgotten: bool, at: i64, relay: &str| row_sealed(forgotten, at, relay, false);
        wire.set_meta(
            &format!("{UNPAIRING}{}", dev(1)),
            &row(false, 1, "wss://not-yet"),
        )
        .unwrap();
        assert_eq!(waiting_unpairing_relay(&wire), None, "pin still there");
        wire.set_meta(
            &format!("{UNPAIRING}{}", dev(2)),
            &row(true, 9, "wss://later"),
        )
        .unwrap();
        wire.set_meta(
            &format!("{UNPAIRING}{}", dev(3)),
            &row(true, 5, "wss://oldest"),
        )
        .unwrap();
        assert_eq!(
            waiting_unpairing_relay(&wire).as_deref(),
            Some("wss://oldest")
        );
        wire.delete_meta(&format!("{UNPAIRING}{}", dev(3))).unwrap();
        wire.delete_meta(&format!("{UNPAIRING}{}", dev(2))).unwrap();
        assert_eq!(waiting_unpairing_relay(&wire), None, "pair.remove gone");
        // A sealed message the relay already took (an erase waits for that
        // before the purge) is no reason to dial: the row waits for the
        // tick to drop it.
        wire.set_meta(
            &format!("{UNPAIRING}{}", dev(4)),
            &row_sealed(true, 3, "wss://taken", true),
        )
        .unwrap();
        assert_eq!(
            waiting_unpairing_relay(&wire),
            None,
            "sealed and not pending"
        );
        // The same row with its message still in the outbox (#944: the peer
        // is told after B's last pair is gone): the relay is dialled.
        wire.lock_for_tests()
            .execute(
                "INSERT INTO outbox (envelope_id, peer, seq, kind, envelope, created_ms)
                 VALUES ('e', ?1, 1, 'pair.remove', '{}', 0)",
                [dev(4).as_str()],
            )
            .unwrap();
        assert_eq!(
            waiting_unpairing_relay(&wire).as_deref(),
            Some("wss://taken"),
            "sealed and still pending"
        );
        wire.mark_pushed("e", Timestamp::now()).unwrap();
        assert_eq!(
            waiting_unpairing_relay(&wire),
            None,
            "pushed: no longer pending"
        );
    }

    #[test]
    fn a_removal_row_keeps_the_forgotten_pin() {
        for forgotten in [Some(Some(stamp(1_700_000_000_123))), Some(None), None] {
            for queued in [Some(1_700_000_000_200), None] {
                let r = Removal {
                    due: 42,
                    forgotten,
                    queued,
                };
                assert_eq!(Removal::parse(&r.row()), r, "{}", r.row());
            }
        }
        // Rows from before the pin was kept: a bare due time.
        let bare = |due| Removal {
            due,
            forgotten: None,
            queued: None,
        };
        assert_eq!(Removal::parse("0"), bare(0));
        assert_eq!(Removal::parse("1700000060000"), bare(1_700_000_060_000));
    }

    fn pin_at(ms: i64, verified: bool) -> StoredPeer {
        let dk = batonly_core::crypto::DeviceKey::from_seed(&[7; 32]);
        let at = Timestamp::from_unix_millis(ms);
        StoredPeer {
            record: batonly_core::pairing::PeerRecord {
                device_id: dk.device_id(),
                name: None,
                enc_key: batonly_core::crypto::EncKeyStatement::sign(&dk, &[9u8; 32], at),
                relay: "wss://relay.example".into(),
                versions: vec![1],
                features: Vec::new(),
                paired_at: at,
                safety_code: batonly_core::pairing::SafetyCode::from_hash(&[0; 64]),
                safety_code_verified: verified,
                safety_code_version: 2,
                safety_code_verified_at: None,
                role: batonly_core::pairing::Role::Inviter,
                own_device: false,
                joined_by_link: false,
            },
            last_seq_sent: 0,
            last_seq_received: 0,
            seen: Vec::new(),
            peer_paired_at_ms: u64::try_from(ms - 5).ok(),
        }
    }

    /// B's own `pair.remove` goes only to the pair it unpaired: not once
    /// another pin of the device is on disk (paired again), not without
    /// its row, and not for another envelope. Its row reads back as
    /// written.
    /// The unpairing row a failed requester end leaves names the pin the
    /// decision saw, not "whatever is pinned when the row is written": a
    /// pairing made meanwhile is then not unpaired by the tick (#425).
    #[test]
    fn the_row_for_a_failed_end_names_the_pin_seen() {
        let old = pin_at(1_000, true);
        let seen = PinStamp::of(&old);
        assert_eq!(pin_shown(Some(Some(seen))), PinShown::Pin(seen));
        assert_eq!(pin_shown(Some(None)), PinShown::NoFile);
        assert_eq!(pin_shown(None), PinShown::Unchecked);
        // A pin made since is not the one shown.
        let newer = PinStamp::of(&pin_at(2_000, true));
        assert_ne!(seen, newer);
        assert!(pin_shown(Some(Some(seen))).is(Some(seen)));
        assert!(!pin_shown(Some(Some(seen))).is(Some(newer)));
        assert!(!pin_shown(Some(None)).is(Some(newer)));
    }

    #[test]
    fn a_pair_remove_from_bs_user_goes_only_to_the_pair_it_unpaired() {
        let old = pin_at(1_000, true);
        let row = Unpairing {
            pin: Some(PinStamp::of(&old)),
            envelope: "e1".into(),
            grant: None,
            record: old.record.clone(),
            forgotten: true,
            sealed: true,
            at: 7,
            tries: 0,
            next_try: 0,
            erase: false,
            telling: Telling::Removed,
        };
        let back: Unpairing = serde_json::from_str(&row.to_string()).unwrap();
        assert_eq!(
            (
                back.pin,
                back.envelope.as_str(),
                back.forgotten,
                back.sealed,
                back.at
            ),
            (row.pin, "e1", true, true, 7)
        );
        // The command names the pin the person was shown.
        let cmd = unpair_command(&old.record.device_id, Some(&old));
        assert_eq!(cmd["op"], OP_UNPAIR);
        assert_eq!(command_pin(&cmd), Some(PinShown::Pin(PinStamp::of(&old))));
        let none = unpair_command(&old.record.device_id, None);
        assert_eq!(command_pin(&none), Some(PinShown::NoFile));
        assert_eq!(command_pin(&json!({"op": OP_UNPAIR})), None);
        assert_eq!(back.record, old.record);
        // Forgotten (or the file left, not deleted yet), or unreadable.
        assert_eq!(outdated(Some(&row), "e1", Ok(None)), PushCheck::Push);
        assert_eq!(outdated(Some(&row), "e1", Ok(Some(&old))), PushCheck::Push);
        assert_eq!(outdated(Some(&row), "e1", Err(())), PushCheck::Hold);
        // Paired again since.
        let new = pin_at(9_000, true);
        assert_eq!(outdated(Some(&row), "e1", Ok(Some(&new))), PushCheck::Drop);
        // No row for it, or one for another envelope.
        assert_eq!(outdated(None, "e1", Ok(None)), PushCheck::Drop);
        assert_eq!(outdated(Some(&row), "e2", Ok(None)), PushCheck::Drop);
        // Unpaired with no peer file (only the pin in memory): any pin on
        // disk is a new pair's.
        let memory_only = Unpairing { pin: None, ..row };
        assert_eq!(
            outdated(Some(&memory_only), "e1", Ok(Some(&old))),
            PushCheck::Drop
        );
        assert_eq!(
            outdated(Some(&memory_only), "e1", Ok(None)),
            PushCheck::Push
        );
    }

    /// A removal queued with no pin (none, or unreadable) counts a
    /// verified pin as a new pair only if it was made after the removal
    /// was queued (#521 review); an old row without the time counts any.
    #[test]
    fn a_removal_with_no_pin_goes_by_when_it_was_queued() {
        let (old, new) = (pin_at(1_000_000, true), pin_at(3_000_000, true));
        for forgotten in [Some(None), None] {
            let r = Removal {
                due: 0,
                forgotten,
                queued: Some(2_000_000),
            };
            assert!(!r.is_stale(Some(&old)), "the pin it was queued for");
            assert!(r.is_stale(Some(&new)), "a pair made since");
            assert!(!r.is_stale(Some(&pin_at(3_000_000, false))), "unverified");
            assert!(!r.is_stale(None));
            let r = Removal { queued: None, ..r };
            assert!(r.is_stale(Some(&old)));
        }
        let r = Removal {
            due: 0,
            forgotten: Some(Some(PinStamp::of(&old))),
            queued: Some(2_000_000),
        };
        assert!(!r.is_stale(Some(&old)));
        assert!(
            r.is_stale(Some(&pin_at(500_000, true))),
            "another pin, even older"
        );
    }

    /// A forgotten pin whose file is still there is left out of reloads;
    /// a new pin of the same device is not (#521 review).
    #[test]
    fn a_forgetting_row_covers_only_the_forgotten_pin() {
        let (old, new) = (pin_at(1_000_000, true), pin_at(3_000_000, true));
        let f = Forgetting {
            pin: Some(PinStamp::of(&old)),
            at: 2_000_000,
        };
        assert_eq!(Forgetting::parse(&f.to_string()), f);
        assert!(f.covers(&old));
        assert!(!f.covers(&new));
        // The file left could not be read: by when it was forgotten.
        let f = Forgetting {
            pin: None,
            at: 2_000_000,
        };
        assert_eq!(Forgetting::parse(&f.to_string()), f);
        assert!(f.covers(&old));
        assert!(!f.covers(&new));
        // A damaged row covers what is there.
        assert!(Forgetting::parse("not json").covers(&new));
        let wire = super::super::WireStore::open_in_memory().unwrap();
        assert!(!forgotten_on_disk(&wire, &old));
        wire.set_meta(
            &format!("{FORGETTING}{}", old.record.device_id),
            &Forgetting {
                pin: Some(PinStamp::of(&old)),
                at: 2_000_000,
            }
            .to_string(),
        )
        .unwrap();
        assert!(forgotten_on_disk(&wire, &old));
        assert!(!forgotten_on_disk(&wire, &new));
    }

    fn dev(n: u8) -> DeviceId {
        DeviceId::from_verifying_key(
            &ed25519_dalek::SigningKey::from_bytes(&[n; 32]).verifying_key(),
        )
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

    /// `sharing_grants` reads the task store's pending revocations, the
    /// queued retries and the rotation records (#283).
    #[test]
    fn the_sharing_view_wires_the_stores_together() {
        let store = crate::store::TaskStore::open_in_memory().unwrap();
        let wire = super::super::WireStore::open_in_memory().unwrap();
        let (old, new, c) = (dev(1), dev(2), dev(3));
        let agent = ["research"];
        // The old key's grant, revoked with the revocation unfinished.
        let g_old = grant(&old, GrantStatus::Revoked);
        store.begin_revocation(&g_old, "peer_key_rotated").unwrap();
        // The new key's grant.
        let g_new = grant(&new, GrantStatus::Active);
        store.put_grant(&g_new).unwrap();
        let view = sharing_grants(&store, &wire, Timestamp::now()).unwrap();
        assert!(view.is_revoking(&g_old.grant_id));
        assert!(!view.is_revoking(&g_new.grant_id));
        // Without a rotation record: two requesters.
        assert_eq!(view.crowded().len(), 1);
        assert_eq!(view.conflicts(&c, &agent, None).len(), 2);
        // With one, against the old grant: one.
        wire.set_meta(&format!("{ROTATED}{}", g_old.grant_id), new.as_str())
            .unwrap();
        let view = sharing_grants(&store, &wire, Timestamp::now()).unwrap();
        assert!(view.crowded().is_empty(), "{:?}", view.crowded());

        // A retry queued for an unpairing: that grant (still active) is
        // revoking too.
        let g_c = grant(&c, GrantStatus::Active);
        store.put_grant(&g_c).unwrap();
        wire.set_meta(&format!("{REVOKE_RETRY}{}", g_c.grant_id), "{}")
            .unwrap();
        let view = sharing_grants(&store, &wire, Timestamp::now()).unwrap();
        assert!(view.is_revoking(&g_c.grant_id));
        assert!(view.retried_by_connector(&g_c.grant_id));
        // The old key's revocation is a rotation's: the connector's too.
        assert!(view.retried_by_connector(&g_old.grant_id));
        let h = view.conflicts(&dev(4), &agent, None);
        assert!(h.iter().any(|h| h.requester == c && h.revoking), "{h:?}");
    }

    /// #542's wiring through the tick, not only the claim: a tick that
    /// found a re-verified rotation's retry due, then waits for `grant_ops`
    /// while another try (B's user's `pair confirm`) holds it and fails,
    /// makes no try of its own once it gets the lock (no `rotated/{grant}`
    /// written). Once the retry is due again, the tick finishes it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_tick_waiting_for_the_grant_lock_does_not_retry_after_a_failed_try() {
        use std::sync::Arc;
        use std::task::Poll;
        use std::time::Duration;

        use crate::clock::SystemClock;
        use crate::runtime::fake::{FakeAdapter, openclaw_like};

        let d = tempfile::tempdir().unwrap();
        let data = batonly_relay_client::device_dir::DataDir::new(d.path());
        data.ensure_root().unwrap();
        // The rotated key, paired and re-verified (its pin is verified),
        // on a loopback relay nothing listens on.
        let stored =
            super::super::relay_url::test_peer(9, None, "ws://127.0.0.1:9/v1/ws", 1_700_000_000);
        let new = stored.record.device_id.clone();
        data.save_peer(&stored).unwrap();
        let fake = FakeAdapter::new(openclaw_like(), Arc::new(SystemClock));
        let mut o = super::super::DaemonOptions::new(
            d.path().to_path_buf(),
            vec![super::super::AgentSpec {
                id: "research".into(),
                name: None,
                description: None,
                skills: Vec::new(),
                mode3: None,
            }],
            Arc::new(fake),
        );
        // Only the first pass of the ticker and of the safety task runs by
        // itself, before the rotation exists: both, since the safety task's
        // revocation pass drops the rotation records of a grant no longer
        // being revoked, and a late first pass would drop this test's.
        o.tick = Duration::from_secs(3600);
        let daemon = super::super::Daemon::start(o).unwrap();
        assert!(daemon.wait_ready(Duration::from_secs(30)).await);
        let shared = Arc::clone(&daemon.shared);
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let passes = || {
            use std::sync::atomic::Ordering::SeqCst;
            shared
                .ticks
                .load(SeqCst)
                .min(shared.safety_ticks.load(SeqCst))
        };
        while passes() == 0 {
            assert!(std::time::Instant::now() < deadline, "no first pass");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // The old key's grant, expired: finishing the rotation re-issues
        // nothing (no runtime or relay involved) and writes its records.
        let old = dev(1);
        let mut g = grant(&old, GrantStatus::Active);
        g.expires_at = Some(Timestamp::from_unix_seconds(1_600_000_000));
        shared.orch.store().put_grant(&g).unwrap();
        let wire = &shared.sealer.wire;
        let rotation = format!("{ROTATION}{new}");
        wire.set_meta(
            &rotation,
            &json!({"old": old, "at": Timestamp::now().to_string(),
                "grant": g.grant_id, "pin": PinStamp::of(&stored)})
            .to_string(),
        )
        .unwrap();
        let rotated = format!("{ROTATED}{}", g.grant_id);

        let ops = shared.grant_ops.lock().await;
        let mut tick = std::pin::pin!(shared.finish_verified_rotations());
        // One poll: the retry is due, so the tick now waits for the lock.
        let first = std::future::poll_fn(|cx| Poll::Ready(tick.as_mut().poll(cx))).await;
        assert!(first.is_pending(), "the tick did not wait for grant_ops");
        // The other try, under the lock, fails (and took its records back).
        shared.rotation_tried(&new);
        drop(ops);
        tick.await;
        assert_eq!(wire.meta(&rotated).unwrap(), None, "the tick tried again");
        assert!(wire.meta(&rotation).unwrap().is_some());

        // Due again: the tick's try finishes the rotation.
        shared.rotation_retried(&new);
        shared.finish_verified_rotations().await;
        assert_eq!(wire.meta(&rotated).unwrap().as_deref(), Some(new.as_str()));
        assert_eq!(wire.meta(&rotation).unwrap(), None);
        daemon.shutdown().await;
    }

    /// A declined rotation drops the records an earlier, crashed confirm of
    /// that key left (#283).
    #[test]
    fn a_declined_rotation_drops_its_records() {
        let wire = super::super::WireStore::open_in_memory().unwrap();
        let (new, other) = (dev(2), dev(3));
        let (g1, g2): (Uuid7, Uuid7) = (
            crate::ids::new_id().parse().unwrap(),
            crate::ids::new_id().parse().unwrap(),
        );
        wire.set_meta(&format!("{ROTATED}{g1}"), new.as_str())
            .unwrap();
        wire.set_meta(&format!("{ROTATED}{g2}"), other.as_str())
            .unwrap();
        drop_rotation_records_to(&wire, &new);
        let left = wire.meta_prefixed(ROTATED).unwrap();
        assert_eq!(left, vec![(format!("{ROTATED}{g2}"), other.to_string())]);
    }
}

#[cfg(test)]
#[path = "peers_copy_step_tests.rs"]
mod copy_step_tests;
