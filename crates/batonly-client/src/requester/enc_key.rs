//! A's own encryption key rotation
//! ([pairing.md § Key rotation](../../../../docs/protocol/pairing.md#key-rotation)).
//!
//! The key rotates every 30 days, in whichever process loads the identity
//! first after that (this requester, the app's pairing session or
//! `batonly pair`). Every paired peer is told the new key in
//! `identity.update {"enc_key": …}`:
//!
//! - **Who is due**: a peer paired before the current key was created (it
//!   pinned an older one), or within [`PAIRING_WINDOW_MS`] after a rotation
//!   (a pairing session that loaded the identity before another process
//!   rotated it offered the old key), that has not been sent the current
//!   key's statement. What each peer was sent is recorded in the store, in
//!   the same transaction that queues the `identity.update` in the outbox,
//!   so a rotation made by another process, or a run that ended before
//!   queuing, is caught up by the next look, and nothing is queued twice.
//!   The outbox pushes it on the next connection; the relay keeps it for a
//!   peer that is offline. A peer unpaired meanwhile has what was queued
//!   for it dropped with the rest of its outbox.
//! - **When**: [`Requester::maintain_keys`] re-reads the identity from the
//!   key store (picking up another process's rotation), rotates and prunes
//!   as due, and sends to the peers that are due. It runs when the
//!   requester opens, whenever the peers are reloaded (after pairing), and
//!   at least hourly during syncs, so a long-running app rotates too.
//! - **The retired keys are held** (kept for opening beyond the usual 14
//!   days, up to 45: [`EncKeyRing::keep`](batonly_core::crypto::EncKeyRing::keep))
//!   until every due peer has been seen sealing to the current key, so a
//!   peer that missed the update while offline for longer than its mailbox
//!   keeps envelopes can still reach A. The hold list is in this store, not
//!   in the identity, whose format stays as earlier builds read it; A's
//!   programs that load the identity without a requester (pairing) read it
//!   through [`super::load_identity`]. B's connector has its own data
//!   directory and keeps 14 days, longer while a paired device's pinned
//!   key can't be used (`batonly_connector::daemon::key_hold`, which B's
//!   `batonly pair` passes to [`super::load_identity_keeping`]).
//! - **A peer still sealing to a retired key** has missed the statement:
//!   it is sent again, at most once an hour per peer. The `envelope.stale_key`
//!   reply carries it too (envelope.md § Receiving), within the same limit,
//!   since a refused envelope can be delivered again and again.

use crate::store::Store;
use batonly_core::crypto::{KeepPolicy, KeyId};
use batonly_core::pairing::PeerRecord;
use batonly_core::types::DeviceId;
use serde_json::{Map, Value, json};

use super::{Out, Requester, Result, now, now_ms};

/// Meta key prefix: the encryption key statement last sent to a peer, by
/// device ID: `{"kid", "at_ms"}`.
pub(super) const ENC_KEY_SENT: &str = "requester/enc_key_sent/";
/// Meta key prefix: the key ID of this device's current key once a peer
/// has been seen sealing to it, by device ID.
pub(super) const ENC_KEY_USED: &str = "requester/enc_key_used/";
/// Meta key prefix: a retired key of this device held for a peer that has
/// not used the current key yet, by key ID: `{"held_since_ms"}`.
const ENC_KEY_HOLD: &str = "requester/enc_key_hold/";
/// How often a sync re-reads the identity and rotates when due.
pub(super) const MAINTAIN_EVERY_MS: u64 = 60 * 60 * 1000;
/// At most this often, the current key goes again to a peer that still
/// seals to a retired one (or is answered `stale_key`).
const RESEND_AFTER_MS: u64 = 60 * 60 * 1000;
/// A peer paired this long after a rotation may have been offered the key
/// before it: the pairing session loads the identity when it starts, and
/// runs up to 32 minutes in the app (15 in `batonly pair`).
pub(super) const PAIRING_WINDOW_MS: i64 = 60 * 60 * 1000;

impl Requester {
    /// Re-read the device identity from the key store (another process may
    /// have rotated the encryption key), rotate and prune as due now, queue
    /// the current encryption key statement for every peer that has not
    /// been sent it, and hold or release the retired keys.
    ///
    /// # Errors
    ///
    /// The data directory or the store fails. A key maintenance failure
    /// (a clock behind the newest key, say) is reported, not returned: the
    /// keys held are still usable.
    pub fn maintain_keys(&mut self) -> Result<()> {
        self.keys_maintained_ms = now_ms();
        let store = self.dir.key_store()?;
        let keep = held_kids(&self.store)?;
        match self.identity.maintain_and_save_keeping(&store, now(), keep) {
            Ok(m) if m.clock_behind => batonly_core::elog!(
                "batonly: this computer's clock is behind the newest encryption key; check the time"
            ),
            Ok(_) => {}
            Err(e) => batonly_core::elog!("batonly: encryption key maintenance: {e}"),
        }
        self.announce_enc_key()?;
        self.hold_retired_keys()
    }

    /// Whether the peer `rec` may hold an older key than the current one.
    fn due(&self, rec: &PeerRecord) -> bool {
        // Nothing can be sealed to it: it is told nothing, and is never
        // waited for.
        if rec.enc_key_invalid() {
            return false;
        }
        let ring = &self.identity.enc_keys;
        let created = ring.current_statement().created_at;
        if rec.paired_at < created {
            return true;
        }
        // Paired just after a rotation: perhaps with the key before it.
        let rotated = ring.retired().iter().any(|k| k.retired_at == Some(created));
        rotated
            && rec.paired_at.unix_millis() < created.unix_millis().saturating_add(PAIRING_WINDOW_MS)
    }

    /// Queue `identity.update` with the current statement for each due
    /// peer that has not been sent this one.
    fn announce_enc_key(&self) -> Result<()> {
        let kid = self.identity.enc_keys.current_statement().kid.as_str();
        for (peer, rec) in &self.peers {
            if !self.due(rec) || self.sent_enc_key(peer)?.is_some_and(|(k, _)| k == kid) {
                continue;
            }
            if let Err(e) = self.send_enc_key(peer) {
                batonly_core::elog!("batonly: telling {peer} the new encryption key: {e}");
            }
        }
        Ok(())
    }

    /// Hold the retired keys while a due peer has not been seen sealing to
    /// the current key; release them once every one has.
    fn hold_retired_keys(&mut self) -> Result<()> {
        let retired: Vec<KeyId> = self
            .identity
            .enc_keys
            .retired()
            .iter()
            .map(|k| k.statement.kid.clone())
            .collect();
        let kid = self.identity.enc_keys.current_statement().kid.as_str();
        let mut waiting = false;
        if !retired.is_empty() {
            for (peer, rec) in &self.peers {
                if self.due(rec)
                    && self
                        .store
                        .meta(&format!("{ENC_KEY_USED}{peer}"))?
                        .as_deref()
                        != Some(kid)
                {
                    waiting = true;
                    break;
                }
            }
        }
        for (key, _) in self.store.meta_prefixed(ENC_KEY_HOLD)? {
            let held = &key[ENC_KEY_HOLD.len()..];
            if !waiting || !retired.iter().any(|k| k.as_str() == held) {
                self.store.delete_meta(&key)?;
            }
        }
        if waiting {
            for k in &retired {
                let key = format!("{ENC_KEY_HOLD}{}", k.as_str());
                if self.store.meta(&key)?.is_none() {
                    self.store
                        .set_meta(&key, &json!({"held_since_ms": now_ms()}).to_string())?;
                }
            }
            self.identity.enc_keys.keep(KeepPolicy::List(retired));
        } else {
            self.identity.enc_keys.keep(KeepPolicy::default());
        }
        Ok(())
    }

    /// The key ID last sent to `peer` and when (ms).
    fn sent_enc_key(&self, peer: &DeviceId) -> Result<Option<(String, u64)>> {
        let Some(v) = self.store.meta(&format!("{ENC_KEY_SENT}{peer}"))? else {
            return Ok(None);
        };
        let v: Value = serde_json::from_str(&v).unwrap_or(Value::Null);
        Ok(v["kid"]
            .as_str()
            .map(|k| (k.to_owned(), v["at_ms"].as_u64().unwrap_or(0))))
    }

    /// Queue `identity.update {"enc_key": <current statement>}` for
    /// `peer`, recording it in the same transaction.
    fn send_enc_key(&self, peer: &DeviceId) -> Result<()> {
        let st = self.identity.enc_keys.current_statement();
        let mut body = Map::new();
        body.insert("enc_key".into(), st.to_value());
        let mut out = Out::new(peer, "identity.update", body);
        out.meta.push((
            format!("{ENC_KEY_SENT}{peer}"),
            json!({"kid": st.kid.as_str(), "at_ms": now_ms()}).to_string(),
        ));
        self.queue(out).map(|_| ())
    }

    /// [`Self::send_enc_key`] again, unless the current key went to `peer`
    /// less than an hour ago.
    pub(super) fn resend_enc_key(&self, peer: &DeviceId) -> Result<()> {
        let kid = self.identity.enc_keys.current_statement().kid.as_str();
        if self
            .sent_enc_key(peer)?
            .is_some_and(|(k, at)| k == kid && now_ms() < at.saturating_add(RESEND_AFTER_MS))
        {
            return Ok(());
        }
        self.send_enc_key(peer)
    }

    /// An envelope from the paired `peer`, sealed to `rkid`, opened. Sealed
    /// to a retired key: the peer has not taken the current one, so it is
    /// sent again. Sealed to the current key for the first time: the peer
    /// has it, and the retired keys may no longer need holding for it.
    pub(super) fn peer_sealed_to(&mut self, peer: &DeviceId, rkid: &KeyId) -> Result<()> {
        if !self.peers.contains_key(peer) {
            return Ok(());
        }
        let kid = self.identity.enc_keys.current_statement().kid.clone();
        if *rkid != kid {
            return self.resend_enc_key(peer);
        }
        let key = format!("{ENC_KEY_USED}{peer}");
        if self.store.meta(&key)?.as_deref() == Some(kid.as_str()) {
            return Ok(());
        }
        self.store.set_meta(&key, kid.as_str())?;
        self.hold_retired_keys()
    }
}

/// The retired keys A holds, from `store`. A hold row that can't be read
/// keeps every retired key for this load: a held key is never deleted for
/// want of reading which it was.
pub(super) fn held_kids(store: &Store) -> Result<KeepPolicy> {
    let mut kids = Vec::new();
    for (key, _) in store.meta_prefixed(ENC_KEY_HOLD)? {
        let Ok(k) = serde_json::from_value::<KeyId>(json!(&key[ENC_KEY_HOLD.len()..])) else {
            batonly_core::elog!(
                "batonly: an unreadable encryption key hold ({key}); keeping every retired key"
            );
            return Ok(KeepPolicy::All);
        };
        kids.push(k);
    }
    Ok(KeepPolicy::List(kids))
}

#[cfg(test)]
#[allow(clippy::assert_is_empty)]
mod tests {
    use batonly_core::crypto::{DeviceIdentity, EncKeyStatement, EncryptionSecret};
    use batonly_core::envelope::{
        self, ErrorCode, OpenContext, Payload, ReceiverState, SealParams, new_envelope_id,
        seal_payload,
    };
    use batonly_core::pairing::{PeerRecord, Role, SafetyCode};
    use batonly_core::types::Timestamp;
    use batonly_relay_client::device_dir::{DataDir, StoredPeer};

    use super::*;
    use crate::requester::Received;

    const RELAY: &str = "ws://127.0.0.1:4100/v1/ws";
    const DAY: i64 = 86_400;

    /// A peer with its keys, so it can open what A queues for it.
    struct Peer {
        id: DeviceIdentity,
        seq: u64,
    }

    impl Peer {
        fn new() -> Self {
            Self {
                id: DeviceIdentity::generate(now()).unwrap(),
                seq: 0,
            }
        }

        fn device_id(&self) -> DeviceId {
            self.id.device.device_id()
        }

        /// Pin this peer in A's `dir`, paired at `paired_at`.
        fn pin(&self, dir: &std::path::Path, paired_at: Timestamp) {
            let dd = DataDir::new(dir);
            // A's identity exists before the pin, as after pairing.
            let _ = dd.identity(paired_at).unwrap();
            dd.save_peer(&StoredPeer {
                record: PeerRecord {
                    device_id: self.device_id(),
                    name: Some("Sam's MacBook".into()),
                    enc_key: self.id.enc_keys.current_statement().clone(),
                    relay: RELAY.into(),
                    versions: vec![1],
                    features: Vec::new(),
                    paired_at,
                    safety_code: SafetyCode::from_hash(&[0; 64]),
                    safety_code_verified: true,
                    safety_code_version: 2,
                    safety_code_verified_at: None,
                    role: Role::Inviter,
                    own_device: false,
                    joined_by_link: false,
                },
                last_seq_sent: 0,
                last_seq_received: 0,
                seen: Vec::new(),
                peer_paired_at_ms: None,
            })
            .unwrap();
        }

        /// What A has queued for this peer, opened: (type, body).
        fn queued(&self, a: &Requester) -> Vec<(String, Map<String, Value>)> {
            let (me, a_id) = (self.device_id(), a.device_id());
            let paired = |d: &DeviceId| *d == a_id;
            a.store
                .outbox_pending()
                .unwrap()
                .into_iter()
                .filter(|e| e.peer == me.as_str())
                .map(|e| {
                    let o = envelope::open(
                        &e.bytes,
                        &OpenContext {
                            me: &me,
                            keys: &self.id.enc_keys,
                            is_paired: &paired,
                            provisional: &batonly_core::envelope::no_provisional,
                            state: &ReceiverState::default(),
                            now: now(),
                        },
                    )
                    .unwrap();
                    (o.payload.kind, o.payload.body)
                })
                .collect()
        }

        /// The `identity.update` statements A queued for this peer.
        fn updates(&self, a: &Requester) -> Vec<Value> {
            self.queued(a)
                .into_iter()
                .filter(|(k, _)| k == "identity.update")
                .map(|(_, b)| b["enc_key"].clone())
                .collect()
        }

        /// A `card.update` to A, sealed to `enc_pk`.
        fn seal(&mut self, a: &Requester, enc_pk: &[u8; 32]) -> Value {
            self.seq += 1;
            let now = now();
            let mut body = Map::new();
            body.insert("cards".into(), json!([]));
            seal_payload(
                &SealParams {
                    sender: &self.id.device,
                    to: &a.device_id(),
                    recipient_enc_pk: enc_pk,
                    id: new_envelope_id(now).unwrap(),
                    ts: u64::try_from(now.unix_millis()).unwrap(),
                    ttl: 3600,
                },
                &Payload::new(self.seq, "card.update", body),
            )
            .unwrap()
            .to_value()
        }
    }

    fn ago(days: i64) -> Timestamp {
        now().plus_seconds(-days * DAY)
    }

    fn current(a: &Requester) -> &EncKeyStatement {
        a.identity.enc_keys.current_statement()
    }

    /// Record that the current key went to `peer` `hours` ago.
    fn sent_hours_ago(a: &Requester, peer: &Peer, hours: u64) {
        let at = now_ms() - hours * 3_600_000;
        a.store
            .set_meta(
                &format!("{ENC_KEY_SENT}{}", peer.device_id()),
                &json!({"kid": current(a).kid.as_str(), "at_ms": at}).to_string(),
            )
            .unwrap();
    }

    fn clear_outbox(a: &Requester) {
        for e in a.store.outbox_pending().unwrap() {
            a.store.outbox_done(&e.envelope_id).unwrap();
        }
    }

    #[test]
    fn a_rotation_is_sent_once_to_the_peers_that_pinned_an_older_key() {
        let dir = tempfile::tempdir().unwrap();
        let (b, c) = (Peer::new(), Peer::new());
        // Paired 31 days ago, with the key created then.
        b.pin(dir.path(), ago(31));
        let (old, _) = DataDir::new(dir.path()).identity(ago(31)).unwrap();
        let old = old.enc_keys.current_statement().clone();

        // Opening rotates the key, and B is told the new one.
        let a = Requester::open(dir.path()).unwrap();
        assert_ne!(current(&a).kid, old.kid);
        let sent = b.updates(&a);
        assert_eq!(sent.len(), 1, "{sent:?}");
        // B accepts it over the key it pinned.
        let st = EncKeyStatement::verify_update(&sent[0], &a.device_id(), &old).unwrap();
        assert_eq!(&st, current(&a));

        // Not again on the next open, even before it went out.
        drop(a);
        let a = Requester::open(dir.path()).unwrap();
        assert_eq!(b.updates(&a).len(), 1);
        // Nor after it went out.
        clear_outbox(&a);
        drop(a);
        // A device paired just after the rotation may have been offered
        // the old key (a pairing session that started before): it is sent
        // the new one too, once; B nothing more.
        c.pin(dir.path(), now());
        let mut a = Requester::open(dir.path()).unwrap();
        a.reload_peers().unwrap();
        assert!(a.knows(&c.device_id()));
        assert_eq!(c.updates(&a).len(), 1);
        assert!(b.queued(&a).is_empty());
    }

    #[test]
    fn a_rotation_made_by_another_process_reaches_peers_and_the_running_requester() {
        let dir = tempfile::tempdir().unwrap();
        let (mut b, mut c) = (Peer::new(), Peer::new());
        b.pin(dir.path(), ago(1));
        let mut a = Requester::open(dir.path()).unwrap();
        assert!(a.store.outbox_pending().unwrap().is_empty());
        let old = current(&a).clone();

        // Two hours ago the app's pairing session rotated the key (it was
        // due when it loaded the identity); C paired since, with the new
        // key.
        let dd = DataDir::new(dir.path());
        let store = dd.key_store().unwrap();
        let mut other = DeviceIdentity::load_or_create(&store, now()).unwrap().0;
        let secret = EncryptionSecret::generate().unwrap();
        let new_pk = secret.public_key();
        other
            .enc_keys
            .rotate_to(&other.device, secret, now().plus_seconds(-2 * 3600))
            .unwrap();
        other.save(&store).unwrap();
        c.pin(dir.path(), now());

        // C's first envelope, sealed to the new key, opens in the running
        // requester; B, paired before, is told the new key.
        let env = c.seal(&a, &new_pk);
        assert!(matches!(
            a.receive(&env).unwrap(),
            Received::Accepted { .. }
        ));
        assert_eq!(
            current(&a).enc_pk,
            other.enc_keys.current_statement().enc_pk
        );
        let sent = b.updates(&a);
        assert_eq!(sent.len(), 1);
        EncKeyStatement::verify_update(&sent[0], &a.device_id(), &old).unwrap();
        assert!(c.updates(&a).is_empty());
        // B's envelopes sealed to the old key still open meanwhile.
        let env = b.seal(&a, &old.public_key().unwrap());
        assert!(matches!(
            a.receive(&env).unwrap(),
            Received::Accepted { .. }
        ));
    }

    #[test]
    fn a_peer_still_sealing_to_the_retired_key_is_sent_the_current_one_again() {
        let dir = tempfile::tempdir().unwrap();
        let mut b = Peer::new();
        b.pin(dir.path(), ago(31));
        let (old, _) = DataDir::new(dir.path()).identity(ago(31)).unwrap();
        let old_pk = old.enc_keys.current_statement().public_key().unwrap();
        let mut a = Requester::open(dir.path()).unwrap();
        assert_eq!(b.updates(&a).len(), 1);
        clear_outbox(&a);

        // In flight before B took it: opens, and is not answered again
        // within the hour.
        let env = b.seal(&a, &old_pk);
        assert!(matches!(
            a.receive(&env).unwrap(),
            Received::Accepted { .. }
        ));
        assert!(b.updates(&a).is_empty());
        // An hour later B still seals to the old key: it missed the update
        // (expired in its mailbox, say), so it is sent again.
        let key = format!("{ENC_KEY_SENT}{}", b.device_id());
        let at = now_ms() - RESEND_AFTER_MS - 1;
        a.store
            .set_meta(
                &key,
                &json!({"kid": current(&a).kid.as_str(), "at_ms": at}).to_string(),
            )
            .unwrap();
        let env = b.seal(&a, &old_pk);
        assert!(matches!(
            a.receive(&env).unwrap(),
            Received::Accepted { .. }
        ));
        assert_eq!(b.updates(&a).len(), 1);
        // Sealed to the current key: nothing more.
        clear_outbox(&a);
        let env = b.seal(&a, &current(&a).public_key().unwrap());
        assert!(matches!(
            a.receive(&env).unwrap(),
            Received::Accepted { .. }
        ));
        assert!(b.queued(&a).is_empty());
    }

    #[test]
    fn stale_key_is_answered_with_the_current_key() {
        let dir = tempfile::tempdir().unwrap();
        let mut b = Peer::new();
        b.pin(dir.path(), ago(50));
        let dd = DataDir::new(dir.path());
        let (old, _) = dd.identity(ago(50)).unwrap();
        let old = old.enc_keys.current_statement().clone();
        // Rotated 14 days and an hour ago by a run that told nobody (an
        // earlier build): the old secret's retention is over.
        let (_, then) = dd.identity(now().plus_seconds(-14 * DAY - 3600)).unwrap();
        assert!(then.rotated.is_some());

        // Caught up on open; that went out over an hour ago.
        let mut a = Requester::open(dir.path()).unwrap();
        assert_eq!(b.updates(&a).len(), 1);
        clear_outbox(&a);
        sent_hours_ago(&a, &b, 2);
        // B, not having taken it yet, seals to the old key: `stale_key`,
        // with the current key.
        let env = b.seal(&a, &old.public_key().unwrap());
        assert_eq!(
            a.receive(&env).unwrap(),
            Received::Dropped(ErrorCode::StaleKey)
        );
        let q = b.queued(&a);
        let kinds: Vec<&str> = q.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(kinds, ["envelope.error", "identity.update"]);
        assert_eq!(q[0].1["code"], "envelope.stale_key");
        let st = EncKeyStatement::verify_update(&q[1].1["enc_key"], &a.device_id(), &old).unwrap();
        assert_eq!(&st, current(&a));
        // The same envelope again (refused, so not in the seen set): the
        // error again, but no second key within the hour.
        clear_outbox(&a);
        assert_eq!(
            a.receive(&env).unwrap(),
            Received::Dropped(ErrorCode::StaleKey)
        );
        let kinds: Vec<String> = b.queued(&a).into_iter().map(|(k, _)| k).collect();
        assert_eq!(kinds, ["envelope.error"]);
    }

    #[test]
    fn a_peer_paired_while_another_process_rotated_is_sent_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let (b, c, d) = (Peer::new(), Peer::new(), Peer::new());
        let _ = DataDir::new(dir.path()).identity(ago(2)).unwrap();
        let mut a = Requester::open(dir.path()).unwrap();
        // Three hours ago another process rotated the key, while a pairing
        // session that had loaded the identity before was offering the old
        // one: C paired five minutes after the rotation (it may hold either
        // key), D two hours after it (it can only hold the new one).
        let rotated = now().plus_seconds(-3 * 3600);
        let store = DataDir::new(dir.path()).key_store().unwrap();
        let mut other = DeviceIdentity::load_or_create(&store, now()).unwrap().0;
        other
            .enc_keys
            .rotate_to(
                &other.device,
                EncryptionSecret::generate().unwrap(),
                rotated,
            )
            .unwrap();
        other.save(&store).unwrap();
        c.pin(dir.path(), rotated.plus_seconds(300));
        d.pin(dir.path(), rotated.plus_seconds(2 * 3600));
        a.reload_peers().unwrap();
        assert_eq!(c.updates(&a).len(), 1);
        assert!(d.updates(&a).is_empty());
        // B, paired after a first identity (no rotation): nothing.
        b.pin(dir.path(), now());
        a.reload_peers().unwrap();
        assert!(b.updates(&a).is_empty());
    }

    /// A's identity in `dir`, created 50 days ago and rotated 20 days ago:
    /// its retired key is past the usual 14 days.
    fn rotated_20_days_ago(dir: &std::path::Path) {
        let dd = DataDir::new(dir);
        let _ = dd.identity(ago(50)).unwrap();
        let (_, done) = dd.identity(ago(20)).unwrap();
        assert!(done.rotated.is_some());
    }

    #[test]
    fn an_unreadable_store_keeps_every_retired_key() {
        let dir = tempfile::tempdir().unwrap();
        rotated_20_days_ago(dir.path());
        // A's store can't be opened (a damaged file): which keys are held
        // is unknown, so none is deleted.
        std::fs::write(crate::requester::store_path(dir.path()), b"not a database").unwrap();
        let (id, _) = crate::requester::load_identity(dir.path(), now()).unwrap();
        assert_eq!(id.enc_keys.retired().len(), 1);
        let (id, _) = crate::requester::load_identity(dir.path(), now()).unwrap();
        assert_eq!(id.enc_keys.retired().len(), 1, "still in the key store");
        // Without a store at all (B's side, or before A's first run): the
        // usual 14 days.
        std::fs::remove_file(crate::requester::store_path(dir.path())).unwrap();
        let (id, _) = crate::requester::load_identity(dir.path(), now()).unwrap();
        assert!(id.enc_keys.retired().is_empty());
    }

    #[test]
    fn an_unreadable_hold_row_keeps_every_retired_key() {
        let dir = tempfile::tempdir().unwrap();
        rotated_20_days_ago(dir.path());
        let store = Store::open(&crate::requester::store_path(dir.path())).unwrap();
        store
            .set_meta(&format!("{ENC_KEY_HOLD}not a key id"), "{}")
            .unwrap();
        assert_eq!(held_kids(&store).unwrap(), KeepPolicy::All);
        drop(store);
        let (id, _) = crate::requester::load_identity(dir.path(), now()).unwrap();
        assert_eq!(id.enc_keys.retired().len(), 1);
        // The requester too.
        let a = Requester::open(dir.path()).unwrap();
        assert_eq!(a.identity.enc_keys.retired().len(), 1);
    }

    #[test]
    fn a_retired_key_is_held_until_every_peer_uses_the_new_one() {
        let dir = tempfile::tempdir().unwrap();
        let (mut b, mut c) = (Peer::new(), Peer::new());
        b.pin(dir.path(), ago(50));
        c.pin(dir.path(), ago(50));
        let dd = DataDir::new(dir.path());
        let (old, _) = dd.identity(ago(50)).unwrap();
        let old_pk = old.enc_keys.current_statement().public_key().unwrap();
        // Rotated 20 days ago by this requester, which held the old key
        // since neither peer had used the new one.
        let (then, done) = dd.identity(ago(20)).unwrap();
        assert!(done.rotated.is_some());
        let old_kid = old.enc_keys.current_statement().kid.clone();
        assert_eq!(then.enc_keys.retired()[0].statement.kid, old_kid);
        let hold = format!("{ENC_KEY_HOLD}{}", old_kid.as_str());
        let store = Store::open(&crate::requester::store_path(dir.path())).unwrap();
        store.set_meta(&hold, "{}").unwrap();
        drop(store);

        // `batonly pair` (or the app's pairing session) loads the identity
        // meanwhile: the held key is kept.
        let (id, _) = crate::requester::load_identity(dir.path(), now()).unwrap();
        assert_eq!(id.enc_keys.retired().len(), 1);

        // Past 14 days, the held key is still there: B, silent all along
        // (offline past its mailbox), still reaches A with it.
        let mut a = Requester::open(dir.path()).unwrap();
        assert_eq!(a.identity.enc_keys.retired().len(), 1);
        let env = b.seal(&a, &old_pk);
        assert!(matches!(
            a.receive(&env).unwrap(),
            Received::Accepted { .. }
        ));
        // B takes the new key; C has not used it yet, so it stays held.
        let new_pk = current(&a).public_key().unwrap();
        let env = b.seal(&a, &new_pk);
        assert!(matches!(
            a.receive(&env).unwrap(),
            Received::Accepted { .. }
        ));
        assert!(a.store.meta(&hold).unwrap().is_some());
        // C uses the new key too: released, and 14 days after the rotation
        // the old key no longer opens anything.
        let env = c.seal(&a, &new_pk);
        assert!(matches!(
            a.receive(&env).unwrap(),
            Received::Accepted { .. }
        ));
        assert!(a.store.meta(&hold).unwrap().is_none());
        let env = b.seal(&a, &old_pk);
        assert_eq!(
            a.receive(&env).unwrap(),
            Received::Dropped(ErrorCode::StaleKey)
        );
        drop(a);
        let a = Requester::open(dir.path()).unwrap();
        assert!(a.identity.enc_keys.retired().is_empty());
    }

    #[test]
    fn a_peer_unpaired_meanwhile_is_not_sent_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let b = Peer::new();
        b.pin(dir.path(), ago(31));
        let _ = DataDir::new(dir.path()).identity(ago(31)).unwrap();
        let mut a = Requester::open(dir.path()).unwrap();
        assert_eq!(b.updates(&a).len(), 1);
        a.unpair(&b.device_id()).unwrap();
        let q = b.queued(&a);
        let kinds: Vec<&str> = q.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(kinds, ["pair.remove"]);
        assert!(
            a.store
                .meta(&format!("{ENC_KEY_SENT}{}", b.device_id()))
                .unwrap()
                .is_none()
        );
        // Nor later.
        drop(a);
        let a = Requester::open(dir.path()).unwrap();
        assert!(b.updates(&a).is_empty());
    }
}
