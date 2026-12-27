//! After B's own key change: whether each requester applied it (#279, PR 4b;
//! `docs/protocol/provider-key-rotation.md` § 3 step 9).
//!
//! * **Applied** is shown by the requester itself: the relay takes a push
//!   from the new ID to it (it allowlists the new ID when it applies the
//!   change), or a valid envelope from it arrives. Both are recorded as the
//!   core state's `NewIdPushAccepted` and `PeerSpoke` ([`Shared::rotation_new_id_took`],
//!   [`Shared::rotation_peer_spoke`]) and the device-level record is written
//!   again.
//! * **The probe** ([`Shared::rotation_probe_tick`]): for each requester that
//!   has not applied it, at most once an hour and for 14 days from the key
//!   change, an empty `card.update` is sent from the new ID when nothing is
//!   waiting for that requester (a waiting envelope is retried by the outbox
//!   and tells the same). The relay's refusal is never a failure and never
//!   proof; only its acceptance is read.
//! * **The 7-day notice** is [`not_applied_after`], used by `connector
//!   doctor` and `identity rotation`.

use batonly_core::pairing::own_rotation::RotationEvent;
use batonly_core::types::DeviceId;
use serde_json::Map;

use super::own_rotation::load;
use super::{Cause, Shared};

/// How long a key change is probed (14 days, in ms).
pub const PROBE_FOR_MS: i64 = 14 * 24 * 60 * 60 * 1000;
/// The least time between two probes of a requester (an hour, in ms).
pub const PROBE_EVERY_MS: i64 = 60 * 60 * 1000;
/// The lifetime of the key change notice, after which a requester that has
/// not applied it is named (7 days, in ms).
pub const NOTICE_AFTER_MS: i64 = 7 * 24 * 60 * 60 * 1000;

/// The wire store meta key of the last probe to `peer` (unix ms).
fn probe_key(peer: &DeviceId) -> String {
    format!("rotation_probe/{peer}")
}

/// The requesters the relay took the key change notice for that have not
/// applied it `now`, more than [`NOTICE_AFTER_MS`] after the key change at
/// `at_ms` (excluded ones are not waited for, and neither are those
/// `paired` says are no longer paired here: the probe skips them the same
/// way, and there is nothing left to ask their user).
#[must_use]
pub fn not_applied_after(
    core: &batonly_core::pairing::own_rotation::OwnRotation,
    now_ms: i64,
    paired: &dyn Fn(&DeviceId) -> bool,
) -> Vec<DeviceId> {
    if now_ms.saturating_sub(core.at().unix_millis()) < NOTICE_AFTER_MS {
        return Vec::new();
    }
    core.peers()
        .iter()
        .filter(|(p, prog)| {
            prog.queued && !core.applied(p) && !core.excluded().contains(*p) && paired(p)
        })
        .map(|(p, _)| p.clone())
        .collect()
}

impl Shared {
    /// Whether this process runs under the new key of a finished key change
    /// and `peer` was told of it and has not applied it yet.
    fn rotation_unapplied(&self, peer: &DeviceId) -> bool {
        let Ok(Some(st)) = load(&self.sealer.wire) else {
            return false;
        };
        st.core.is_promoted()
            && &self.keys.device_id() == st.core.new_id()
            && !st.core.excluded().contains(peer)
            && !st.core.applied(peer)
            && st.core.peers().get(peer).is_some_and(|p| p.queued)
    }

    /// The relay took an envelope for `peer` (`peer_took`): after the key
    /// change that is a push from the new ID, so `peer` applied it.
    pub(super) fn rotation_new_id_took(&self, peer: &DeviceId) {
        self.rotation_applied(peer, |peer| RotationEvent::NewIdPushAccepted { peer });
    }

    /// A valid envelope from `peer` arrived (`dispatch`): after the key
    /// change that is the first one addressed to the new key.
    pub(super) fn rotation_peer_spoke(&self, peer: &DeviceId) {
        self.rotation_applied(peer, |peer| RotationEvent::PeerSpoke { peer });
    }

    fn rotation_applied(&self, peer: &DeviceId, event: impl FnOnce(DeviceId) -> RotationEvent) {
        // Nothing to read for a device that never changed its key: one cheap
        // look, before the lock.
        if !self.rotation_unapplied(peer) {
            return;
        }
        let r = self.rotation_update(|core, _wrap, pins| {
            Ok(((), core.record(event(peer.clone()), pins).is_ok()))
        });
        match r {
            Ok(Some(())) => {
                if let Err(e) = self.rotation_write_record() {
                    batonly_core::elog!("batonly-connector: key change: {e}");
                } else {
                    batonly_core::elog!(
                        "batonly-connector: key change: {peer} applied the new device ID"
                    );
                }
            }
            Ok(None) => {}
            Err(e) => batonly_core::elog!("batonly-connector: key change: {e}"),
        }
    }

    /// The probe, called by the key change task: see the module's text.
    pub(super) fn rotation_probe_tick(&self) {
        let st = match load(&self.sealer.wire) {
            Ok(Some(st)) => st,
            Ok(None) => return,
            Err(e) => {
                batonly_core::elog!("batonly-connector: key change: {e}");
                return;
            }
        };
        // Only under the new key, and after step 8 dropped what the old key
        // sealed.
        if !st.core.is_promoted()
            || &self.keys.device_id() != st.core.new_id()
            || !st.wrap.step8_cleaned
        {
            return;
        }
        let now = self.now().unix_millis();
        if now.saturating_sub(st.core.at().unix_millis()) > PROBE_FOR_MS {
            return;
        }
        for (peer, prog) in st.core.peers() {
            if !prog.queued
                || st.core.applied(peer)
                || st.core.excluded().contains(peer)
                || !self.sealer.still_paired(peer)
            {
                continue;
            }
            let key = probe_key(peer);
            let last = self
                .sealer
                .wire
                .meta(&key)
                .ok()
                .flatten()
                .and_then(|t| t.parse::<i64>().ok())
                .unwrap_or(0);
            if now.saturating_sub(last) < PROBE_EVERY_MS {
                continue;
            }
            // What waits for it is retried by the outbox, and says the same.
            if self
                .sealer
                .wire
                .pending_for(peer)
                .is_ok_and(|(waiting, _)| waiting > 0)
            {
                continue;
            }
            let mut body = Map::new();
            body.insert("cards".into(), serde_json::Value::Array(Vec::new()));
            body.insert("removed".into(), serde_json::Value::Array(Vec::new()));
            // Whether it was sealed or dropped, the next one is an hour on.
            let _ = self
                .sealer
                .send(peer, None, "card.update", body, Cause::Own);
            let _ = self.sealer.wire.set_meta(&key, &now.to_string());
        }
    }
}
