//! Telling the paired devices this device's encryption key (#446;
//! pairing.md § Key rotation, connector.md § B: grant and revoke).
//!
//! The key rotates every 30 days, in whichever of B's programs loads the
//! identity first after that: the connector (at start, or in its hourly
//! housekeeping) or `batonly pair`. Each paired device is sent the current
//! key's statement in `identity.update {"enc_key": …}`, as A's side does
//! (batonly-client `requester::enc_key`):
//!
//! - **Who is due**: a loaded pin whose key can be used, paired before the
//!   current key was created (it pinned an older one), or within
//!   [`PAIRING_WINDOW_MS`] after a rotation (a pairing that loaded the
//!   identity before another process rotated it offered the old key), that
//!   has not been sent the current key's statement. A pin waiting for its
//!   re-check (a rotated device key) is due too: the re-check binds this
//!   device's current key. A device being forgotten is not.
//! - **Recorded with the envelope**: what each peer was sent
//!   ([`ENC_KEY_SENT`]) is written in the same transaction that stores the
//!   `identity.update` in the wire outbox, so a key another process
//!   rotated, or a run that stopped before sending, is caught up by the
//!   next look. The record is read in that same transaction too, so two
//!   looks at once (the housekeeping and a new pairing) queue it once, also
//!   across a restart. Lost state sent again records it too. Forgetting a
//!   peer (or finding it paired again) deletes its record.
//! - **When**: at start, at each hourly housekeeping (which re-reads the
//!   identity from the key store first), and when a reload of the peer
//!   files brings in a new pairing (`batonly pair` may have rotated the key
//!   as it paired: the connector reads it on its next tick, not up to an
//!   hour later; not in the reload itself, which runs under other locks,
//!   since the key store can be slow).

use batonly_core::crypto::KeyId;
use batonly_core::pairing::PeerRecord;
use batonly_core::types::{DeviceId, Timestamp};
use serde_json::{Map, Value, json};

use super::wire::SealWith;
use super::{Cause, Sealer, SendError, Shared, key_hold};

/// Wire meta prefix: the encryption key statement last sent to a peer, by
/// device ID: `{"kid", "at_ms"}`.
pub(super) const ENC_KEY_SENT: &str = "enc_key_sent/";

/// A peer paired this long after a rotation may have been offered the key
/// before it: a pairing session loads the identity when it starts.
const PAIRING_WINDOW_MS: i64 = 60 * 60 * 1000;

impl Shared {
    /// Re-read the identity from the key store (another process may have
    /// rotated the encryption key), rotate and prune as due at `now`, and
    /// send the current key to each peer not yet sent it. Returns whether
    /// the identity was read from the key store.
    pub(super) fn maintain_keys(&self, now: Timestamp) -> bool {
        let mut read = false;
        if let Ok(store) = self.sealer.dir.key_store() {
            let keep = {
                // A copy: the stores are not used under the peers lock.
                let peers: Vec<PeerRecord> = self
                    .sealer
                    .peers
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .values()
                    .cloned()
                    .collect();
                let wire = &self.sealer.wire;
                key_hold::retired_keys_kept(
                    &peers,
                    &key_hold::note_flagged(wire, &peers, now),
                    |p| key_hold::grant_revoked(wire, self.orch.store(), p),
                    now,
                )
            };
            let mut id = self.sealer.keys.ring();
            match id.maintain_and_save_keeping(&store, now, keep) {
                Ok(_) => read = true,
                Err(e) => batonly_core::elog!("batonly-connector: key maintenance: {e}"),
            }
        }
        self.announce_enc_key();
        read
    }

    /// Send the current key's statement to each due peer not yet sent it.
    pub(super) fn announce_enc_key(&self) {
        for p in self.sealer.peer_ids() {
            let Some(rec) = self.sealer.peer(&p) else {
                continue;
            };
            let forgetting = self
                .sealer
                .retiring
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains_key(&p);
            if forgetting || !self.sealer.enc_key_due(&rec) {
                continue;
            }
            if self.sealer.sent_enc_key(&p).as_ref() == Some(&self.sealer.current_kid()) {
                continue;
            }
            // Checked again where it is queued.
            match self.sealer.send_enc_key(&p, true) {
                // Dropped for the relay's refusals: noted as lost state,
                // and sent (and recorded) when it takes envelopes again.
                Ok(()) | Err(SendError::Refused) => {}
                Err(e) => {
                    batonly_core::elog!("batonly-connector: identity.update to {p}: {e:?}");
                }
            }
        }
    }
}

impl Sealer {
    /// This device's current encryption key ID.
    fn current_kid(&self) -> KeyId {
        self.keys.ring().enc_keys.current_statement().kid.clone()
    }

    /// Whether the peer `rec` may hold an older key than the current one.
    fn enc_key_due(&self, rec: &PeerRecord) -> bool {
        // Nothing can be sealed to it: it is told nothing.
        if rec.enc_key_invalid() {
            return false;
        }
        let id = self.keys.ring();
        let ring = &id.enc_keys;
        let created = ring.current_statement().created_at;
        if rec.paired_at < created {
            return true;
        }
        // Paired just after a rotation: perhaps with the key before it.
        let rotated = ring.retired().iter().any(|k| k.retired_at == Some(created));
        rotated
            && rec.paired_at.unix_millis() < created.unix_millis().saturating_add(PAIRING_WINDOW_MS)
    }

    /// The key ID last sent to `peer`, if recorded.
    fn sent_enc_key(&self, peer: &DeviceId) -> Option<KeyId> {
        let v = self.wire.meta(&format!("{ENC_KEY_SENT}{peer}")).ok()??;
        let v: Value = serde_json::from_str(&v).ok()?;
        serde_json::from_value(v.get("kid")?.clone()).ok()
    }

    /// Whether `peer` is paired here: loaded and not being forgotten.
    pub(super) fn still_paired(&self, peer: &DeviceId) -> bool {
        self.peer(peer).is_some()
            && !self
                .retiring
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains_key(peer)
    }

    /// Forget what `peer` was sent of this device's key, and the payloads
    /// kept for a stale-key refusal of what it took (#446).
    pub(super) fn forget_sent(&self, peer: &DeviceId) {
        let _ = self.wire.delete_meta(&format!("{ENC_KEY_SENT}{peer}"));
        let _ = self.wire.clear_kept(peer);
        let copied = format!("{}{peer}/", super::stale::COPIED);
        for (key, _) in self.wire.meta_prefixed(&copied).unwrap_or_default() {
            let _ = self.wire.delete_meta(&key);
        }
    }

    /// Clear the payloads kept for peers no longer paired here: one taken
    /// as its peer was being forgotten (housekeeping).
    pub(super) fn clear_kept_unpaired(&self) {
        for p in self.wire.kept_peers().unwrap_or_default() {
            if p.parse::<DeviceId>().is_ok_and(|d| self.still_paired(&d)) {
                continue;
            }
            if let Ok(d) = p.parse::<DeviceId>() {
                let _ = self.wire.clear_kept(&d);
            }
        }
    }

    /// Record that `peer` was sent this device's current encryption key
    /// (B's own key change, step 8: the rotation notice carried it).
    pub(super) fn mark_enc_key_sent(&self, peer: &DeviceId) {
        let st = self.keys.ring().enc_keys.current_statement().clone();
        let _ = self.wire.set_meta(
            &format!("{ENC_KEY_SENT}{peer}"),
            &json!({"kid": st.kid.as_str(), "at_ms": self.clock.now().unix_millis()}).to_string(),
        );
    }

    /// Seal `identity.update {"enc_key": <current statement>}` for `peer`
    /// as this device's own doing, recording it ([`ENC_KEY_SENT`]) in the
    /// same transaction. `once`: not when the record names this key
    /// already, read in that transaction (an announcement; lost state goes
    /// again whatever the record says).
    pub(super) fn send_enc_key(&self, peer: &DeviceId, once: bool) -> Result<(), SendError> {
        let Some(rec) = self.peer(peer) else {
            return Err(SendError::UnknownPeer);
        };
        let st = self.keys.ring().enc_keys.current_statement().clone();
        let mut body = Map::new();
        body.insert("enc_key".into(), st.to_value());
        let sent = [(
            format!("{ENC_KEY_SENT}{peer}"),
            json!({"kid": st.kid.as_str(), "at_ms": self.clock.now().unix_millis()}).to_string(),
        )];
        let key = format!("{ENC_KEY_SENT}{peer}");
        let extra = SealWith {
            meta: &sent,
            unless_sent: once.then_some((key.as_str(), st.kid.as_str())),
            ..SealWith::default()
        };
        self.send_to_with(&rec, None, "identity.update", body, Cause::Own, extra)
    }
}
