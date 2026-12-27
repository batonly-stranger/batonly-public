//! B's connector rotating its **own** device key (#279, PR 2 of the plan:
//! steps 0 to 5 and 6b to 6e, with the `own_rotation_b` wrapper state).
//!
//! The protocol is A's (#220, `batonly-core`'s [`OwnRotation`]): the core
//! state machine says what is next, this module does the I/O of a running
//! connector. What is built here, in the plan's own numbering
//! (`docs/protocol/provider-key-rotation.md` § 4):
//!
//! * **0/1** [`Shared::rotation_begin`]: the daemon's preflight, the
//!   pending key, the core state. B keeps serving.
//! * **1** the new ID registers on its own pull session, and every pinned
//!   peer is allowlisted under it.
//! * **4** the notices are pushed by the relay loop on the old-ID session;
//!   the relay's answers reach the core state through
//!   [`Shared::rotation_mark_taken`] and
//!   [`Shared::rotation_notice_refused`].
//! * **5** the old mailbox is read to the end on that same session
//!   ([`take_drain_request`]).
//! * **6b** the final check under the data-directory lock and the admission
//!   lock; **6c** the old-ID session is closed for good (`old_session_closed`,
//!   then the relay loop's connection and the Mode 3 transport go);
//!   **6d** the wipe (`device.purge`) on one dedicated old-ID connection,
//!   `wipe_sent`, then `wipe_done` or, after 3 failed tries, `wipe_failed`;
//!   **6e** the key store promotes, `promoted`, and the connector asks to
//!   exit with [`EXIT_ROTATED`](super::EXIT_ROTATED) (step 7).
//!
//! **Elsewhere:** 3a (stop serving and settle) and 3b (mark sent and queue
//! the notices, each with its [`RotationEvent::Queued`] and its row in
//! [`Wrapper::notices`] in one transaction) are in `own_rotation_send`: the
//! driver returns [`Stage::NeedsSend`] and the key change task runs them.
//! 3c's start pass is PR 1's (the stop at start). 6a (supersede every grant
//! with the old key; it sets [`Wrapper::supersede_done`], without which 6b
//! never runs, so nothing irreversible can happen with a grant still naming
//! the old key) is in `own_rotation_grants`. **Not here (PR 4):** the CLI. Nothing starts a rotation but
//! [`Shared::rotation_begin`], and with no `own_rotation` row nothing in
//! this module does anything.
//!
//! **State.** The core state lives in the wire-store meta row
//! [`CORE_KEY`], B's own markers in [`rotation_marks::META_KEY`]
//! ([`Wrapper`]); the two are saved together in one transaction when both
//! change. Every marker is written before the step it names whose effect
//! is not idempotent, and after the one that is. The key store is the truth
//! about promotion, never the marker alone (§ 4.4).
//!
//! **Resume (§ 4.4).** [`Shared::rotation_advance`] reads the markers and
//! goes on from there: `wipe_done` or `wipe_failed` promotes; `wipe_sent`
//! repeats the wipe (never reopening the old-ID session); `old_session_closed`
//! goes to 6d; `final_check_passed` runs 6b again, then 6c. At **start**,
//! [`promote_first_at_start`] promotes before the identity is loaded for use
//! and before any relay session when the wipe was done or failed.
//!
//! No key material is logged or put in an error: IDs only.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::time::Duration;

use batonly_core::crypto::{CryptoError, DeviceIdentity, KeyStore};
use batonly_core::log::untrusted;
use batonly_core::pairing::own_rotation::{
    DurableSwitchMarks, NextStep, OldSessionClosed, OwnRotation, PeerPin, PinState,
    RelaySessionState, RotationEvent, SessionDown, SwitchLocks, Unpaired,
};
use batonly_core::types::{DeviceId, Timestamp};
use batonly_relay_client::client::{Client, ClientError};
use batonly_relay_client::frames::Mode;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::own_rotation_grants::{DeviceRecord, JournalRow};
use super::wire::WireStore;
use super::{DaemonError, Shared, rotation_marks};

/// The wire-store meta row of the core [`OwnRotation`] (shared in shape
/// with A's).
pub const CORE_KEY: &str = "own_rotation";

/// Waits between the wipe's tries: after the first failure, after the
/// second (the spec quotes these; a test pins them).
pub const WIPE_BACKOFF: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(5)];

/// The most the connection and the `device.purge` of one try may take
/// together: each waits at most the relay timeout, 30 s by default, so the
/// cap and the two steps agree. A relay timeout set above 30 s is cut by
/// this cap.
pub const WIPE_TRY_TIMEOUT: Duration = Duration::from_secs(60);

/// The close of the wipe's connection after the relay answered: its own
/// bound, outside the try's cap, so a slow close never turns an answered
/// wipe into a failed try.
pub const WIPE_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// The most one connection of the relay loop (the TCP connect, TLS,
/// WebSocket, hello and auth) may take: when it fires the connect fails like
/// any connect error and the loop tries again. Without it a hung sign-in
/// would hold the dial lock, and so park a key change at 6c, for as long as
/// it lasts (P2-2c). A timed-out connect is dropped, so it never completes a
/// sign-in afterwards.
pub const RELAY_CONNECT_LIMIT: Duration = Duration::from_secs(30);

/// How long `begin` waits for the unpairing lock the safety task takes at
/// every pass before it takes an unpairing to be running.
pub const UNPAIRING_WAIT: Duration = Duration::from_secs(3);

/// How many times the wipe is tried before the rotation goes on without it
/// (R2-5).
pub const WIPE_TRIES: u8 = 3;

/// What the log says when the wipe failed [`WIPE_TRIES`] times (R2-5): a
/// statement about security, kept in one place and asserted by a test.
pub const OLD_ID_NOT_PURGED: &str = "old_id_not_purged: the old device ID was not wiped on the relay: it keeps its place on every requester's allowlist, so whoever holds the old key can still send to a requester that has not applied the change; ask each such requester's user to remove the pair (remove those pairs by hand)";

/// The relay loop's `connected` flag as the core's view of the old ID's
/// session.
struct ConnectedFlag<'a>(&'a tokio::sync::watch::Sender<bool>);

impl RelaySessionState for ConnectedFlag<'_> {
    fn is_connected(&self) -> bool {
        *self.0.borrow()
    }
}

/// How one try of the wipe ended.
#[derive(PartialEq, Eq)]
enum Purge {
    Done,
    Failed,
    Stopped,
}

/// A wipe try that is given back when it did not end (a stop, or the step
/// dropped by one).
struct SpentTry<'a> {
    shared: &'a Shared,
    armed: bool,
}

impl Drop for SpentTry<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.shared.rotation_update(|_c, w, _p| {
                w.wipe_tries = w.wipe_tries.saturating_sub(1);
                Ok(((), true))
            });
        }
    }
}

/// How long 6c waits for the relay loop to leave the old ID's connection.
const CLOSE_WAIT: Duration = Duration::from_secs(10);

// serde's `skip_serializing_if` takes a reference.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(b: &bool) -> bool {
    !*b
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero(n: &u8) -> bool {
    *n == 0
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero_i64(n: &i64) -> bool {
    *n == 0
}

/// B's wrapper state of a key change (the meta row
/// [`rotation_marks::META_KEY`], plan § 2.3 "where the state lives"): the
/// markers the core state refuses to hold (it refuses unknown fields).
///
/// [`rotation_marks`] reads two of the booleans on its own and ignores the
/// rest, so a field added here that PR 3 owns (the grant journal, the
/// device-level record) is kept as it is in [`Self::rest`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
// One flag per marker of the plan, persisted as is.
#[allow(clippy::struct_excessive_bools)]
pub struct Wrapper {
    /// Step 3a (PR 3): serving is stopped.
    #[serde(default, skip_serializing_if = "is_false")]
    pub serving_stopped: bool,
    /// Step 5: the old mailbox was read to the end after the relay took every
    /// notice. Cleared when the rotation goes back to waiting for a push (a
    /// peer paired meanwhile), so the next switch reads it again.
    #[serde(default, skip_serializing_if = "is_false")]
    pub drained: bool,
    /// Step 6a (PR 3): every grant that is not revoked was revoked with the
    /// old key. 6b never runs without it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub supersede_done: bool,
    /// Step 6b passed.
    #[serde(default, skip_serializing_if = "is_false")]
    pub final_check_passed: bool,
    /// Step 6c: the relay loop and the Mode 3 stream transport never sign in
    /// as the old ID again.
    #[serde(default, skip_serializing_if = "is_false")]
    pub old_session_closed: bool,
    /// Step 6d: the wipe was started (recorded before the connection).
    #[serde(default, skip_serializing_if = "is_false")]
    pub wipe_sent: bool,
    /// Step 6d: the relay answered the wipe ok.
    #[serde(default, skip_serializing_if = "is_false")]
    pub wipe_done: bool,
    /// Step 6d: the wipe failed [`WIPE_TRIES`] times; the rotation went on.
    /// The durable source of `old_id_not_purged` (E2).
    #[serde(default, skip_serializing_if = "is_false")]
    pub wipe_failed: bool,
    /// When the next wipe try may start (unix ms), after a failed one; the
    /// backoff survives a stop or a crash.
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub wipe_retry_at: i64,
    /// The relay this key change began on: the wipe's address when no peer
    /// or setting names one any more (the last peer unpaired meanwhile).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
    /// Old device IDs whose wipe failed, kept for good across later key
    /// changes (`old_id_not_purged`): a new key change never drops them.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub not_purged: BTreeSet<DeviceId>,
    /// How many wipe tries were started; written before each, so the limit
    /// survives a crash during 6d.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub wipe_tries: u8,
    /// Step 6e: the key store promoted.
    #[serde(default, skip_serializing_if = "is_false")]
    pub promoted: bool,
    /// The notices queued for the peers: envelope ID to peer. PR 3 writes
    /// it in the same transaction as the core state's `Queued` event and the
    /// outbox row (step 3b), never apart from them. What the relay's answer to a
    /// push is matched against.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub notices: BTreeMap<String, DeviceId>,
    /// Peers excluded after they were allowed under the new ID, to take off
    /// its allowlist.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub unallow: BTreeSet<DeviceId>,
    /// Step 6a: one row per unexpired grant the key change replaces
    /// ([`JournalRow`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub journal: Vec<JournalRow>,
    /// Step 6a: grants that were expired when they were revoked with the old
    /// key (no journal row, never re-issued); kept so a repeat writes their
    /// missing audit record.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub superseded_expired: Vec<String>,
    /// The requester of each grant in [`Self::superseded_expired`], for the
    /// device-level record. A row written before this field existed has
    /// none: the stored grant's requester is read instead.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub superseded_expired_by: BTreeMap<String, DeviceId>,
    /// Step 8: the start under the new key dropped what the old key sealed
    /// (outbox and inbox), restarted the sequence numbers and recorded the
    /// new encryption key as sent; done once.
    #[serde(default, skip_serializing_if = "is_false")]
    pub step8_cleaned: bool,
    /// What step 8 dropped at the first start under the new key (rows).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step8_dropped: Option<super::own_rotation_grants::Dropped>,
    /// The device-level record of the key change, kept after it ends
    /// ([`DeviceRecord`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_record: Option<DeviceRecord>,
    /// Who confirmed this key change at a terminal (`identity rotate`'s
    /// words, kept for the device-level record). Per rotation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_by: Option<String>,
    /// What other builds of this row hold.
    #[serde(flatten)]
    pub rest: Map<String, Value>,
}

impl DurableSwitchMarks for Wrapper {
    fn final_check_passed(&self) -> bool {
        self.final_check_passed
    }

    fn old_session_closed(&self) -> bool {
        self.old_session_closed
    }
}

impl Wrapper {
    pub(super) fn text(&self) -> Result<String, String> {
        serde_json::to_string(self).map_err(|e| format!("the key change record: {e}"))
    }
}

/// Where a rotation stands after [`Shared::rotation_advance`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// No rotation under way.
    NoRotation,
    /// The new ID is being registered or the peers allowlisted under it,
    /// and a step did not finish (the relay refused, or could not be
    /// reached): tried again at the next tick.
    Preparing,
    /// A peer's pin can't be used (unreadable, mismatched, or gone): the
    /// connector waits; `identity exclude` or `pair remove` (PR 4).
    Held,
    /// Every peer is allowlisted under the new ID; the notices are not
    /// queued yet (steps 3a and 3b, [`Shared::rotation_send`]).
    NeedsSend,
    /// Step 3a: serving is stopped but the key change is not sent yet: an
    /// open Mode 3 attempt is still ending, or the relay has not taken the
    /// final events; tried again at the next tick.
    Settling,
    /// The notices are queued; the relay has not taken every one.
    AwaitingPush,
    /// The relay took every notice; the old mailbox is not empty yet.
    Draining,
    /// Ready for the switch, but step 6a has not run (held by a test).
    AwaitingSupersede,
    /// A lock of the switch (a pairing session, an admission) is not free,
    /// or the final check did not pass: nothing irreversible was done.
    SwitchWaiting,
    /// 6c: the old-ID session is closing.
    ClosingSession,
    /// 6d: the wipe is under way (tried again at the next tick).
    Wiping,
    /// The key store promoted: the connector exits to start on the new key.
    Promoted,
}

/// Where one peer stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[allow(clippy::struct_excessive_bools)] // one fact per step, shown as is
pub struct PeerStatus {
    /// The peer.
    pub peer: DeviceId,
    /// Allowlisted under the new ID.
    pub allowed: bool,
    /// The notice is queued.
    pub queued: bool,
    /// The relay took the notice.
    pub accepted: bool,
    /// The relay answered `relay.not_allowed` to the notice (unknown).
    pub refused_unknown: bool,
    /// The user stopped waiting for it.
    pub excluded: bool,
}

/// A rotation as the CLI and doctor will show it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RotationStatus {
    /// The device ID being replaced.
    pub old: DeviceId,
    /// The new device ID.
    pub new: DeviceId,
    /// Each peer.
    pub peers: Vec<PeerStatus>,
    /// The wrapper markers.
    pub markers: Wrapper,
    /// The wipe failed: the old ID keeps its place on every requester's
    /// allowlist (`old_id_not_purged`).
    pub old_id_not_purged: bool,
}

/// The core state and the wrapper, as read from the wire store.
pub(super) struct Loaded {
    pub(super) core: OwnRotation,
    pub(super) wrap: Wrapper,
}

/// Read the rotation state: `None` when there is no core row.
///
/// # Errors
///
/// A row that is there and unreadable (fail closed), or the store.
pub(super) fn load(wire: &WireStore) -> Result<Option<Loaded>, String> {
    let Some(core) = wire
        .meta(CORE_KEY)
        .map_err(|e| format!("the key change record cannot be queried: {e}"))?
    else {
        return Ok(None);
    };
    let core: OwnRotation = serde_json::from_str(&core)
        .map_err(|_| "the key change record is not readable".to_owned())?;
    let wrap = match wire
        .meta(rotation_marks::META_KEY)
        .map_err(|e| format!("the key change record cannot be queried: {e}"))?
    {
        Some(t) => serde_json::from_str(&t)
            .map_err(|_| "the key change markers are not readable".to_owned())?,
        None => Wrapper::default(),
    };
    Ok(Some(Loaded { core, wrap }))
}

/// Save both rows in one transaction.
pub(super) fn save(wire: &WireStore, core: &OwnRotation, wrap: &Wrapper) -> Result<(), String> {
    let core = serde_json::to_string(core).map_err(|e| format!("the key change record: {e}"))?;
    wire.set_meta_many(&[
        (CORE_KEY.to_owned(), core),
        (rotation_marks::META_KEY.to_owned(), wrap.text()?),
    ])
    .map_err(|e| format!("the key change record cannot be saved: {e}"))
}

/// The key store's promotion at start, **before** the identity is loaded for
/// use and before any relay session (§ 4.4, E2): with `wipe_done` or
/// `wipe_failed` recorded and the pending key still beside the old
/// identity, the key store promotes. A store that cannot be read refuses
/// the start. Does nothing without a rotation row.
///
/// # Errors
///
/// A text for the log: the rows or the key store cannot be read, or the
/// promotion failed.
pub(super) fn promote_first_at_start(
    wire: &WireStore,
    store: &dyn KeyStore,
    now: Timestamp,
) -> Result<(), String> {
    let Some(mut st) = load(wire)? else {
        return Ok(());
    };
    let pending = DeviceIdentity::pending_rotation(store)
        .map_err(|e| format!("the key store cannot be read: {e}"))?;
    // The switch marks are set but the key store has neither the pending key
    // nor the new key as the identity: it is damaged, and a start that went
    // on would let the old ID sign in. Refuse (fail closed).
    if st.wrap.old_session_closed
        && pending.is_none()
        && DeviceIdentity::stored_device_id(store)
            .map_err(|e| format!("the key store cannot be read: {e}"))?
            .as_ref()
            != Some(st.core.new_id())
    {
        return Err(
            "the key change is recorded closed but the key store has neither its pending key nor the new key"
                .to_owned(),
        );
    }
    if !(st.wrap.wipe_done || st.wrap.wipe_failed) {
        return Ok(());
    }
    if pending.is_some_and(|p| &p.new_id() == st.core.new_id() && &p.old == st.core.old()) {
        // A wipe was done or failed, so both marks before it were written:
        // a row without them is not one this code wrote (fail closed).
        let proof = st.core.resume_proof(&st.wrap).ok_or_else(|| {
            "the key change record says the wipe ran without the final check and the closed session"
                .to_owned()
        })?;
        st.core
            .promote_with_proof(proof, store, now)
            .map_err(|e| format!("the device key change could not be finished: {e}"))?;
        batonly_core::elog!(
            "batonly-connector: finished this device's key change before signing in: now {}",
            st.core.new_id()
        );
    }
    Ok(())
}

/// The reply slot of a step 5 drain request, if one is waiting: taken by
/// the relay loop, which reads the mailbox on its session.
pub(super) fn take_drain_request(shared: &Shared) -> Option<tokio::sync::oneshot::Sender<bool>> {
    super::lock(&shared.rotation_drain).take()
}

/// Why a rotation was not begun, or a step was refused.
pub(super) fn refused(code: &'static str, message: impl Into<String>) -> DaemonError {
    DaemonError::Rotation {
        code,
        message: message.into(),
    }
}

fn crypto_refusal(e: &CryptoError) -> DaemonError {
    match e {
        CryptoError::ClockBehind => refused(
            "rotation_clock_behind",
            "this computer's clock is not after the newest time in its encryption keys; check the clock and try again",
        ),
        CryptoError::ClockAhead => refused(
            "rotation_clock_ahead",
            "this computer's clock is more than 5 minutes ahead of the relay's; check the clock and try again",
        ),
        CryptoError::RotationTooLarge => refused(
            "rotation_too_large",
            "the new device key would not fit in the key store's entry",
        ),
        CryptoError::RotationCleanup(why) => refused(
            "rotation_cleanup",
            format!("the last key change's leftover is not removed yet: {why}"),
        ),
        other => refused("rotation_failed", other.to_string()),
    }
}

impl Shared {
    /// A named durable point: tests hold the code here and stop the
    /// connector, as a crash would.
    #[cfg_attr(not(any(test, feature = "test-util")), allow(unused_variables))]
    pub(super) async fn rotation_point(&self, name: &str) {
        #[cfg(any(test, feature = "test-util"))]
        if self.test_commands
            && let Some(f) = &self.faults
        {
            f.pass_point(name).await;
        }
    }

    /// The pins as the rotation sees them: every loaded peer (unusable when
    /// its encryption key is), and every pin file that is not loaded (held:
    /// it is never "not paired"). Pins being forgotten are left out.
    pub(super) fn rotation_pins(&self) -> Result<Vec<PeerPin>, String> {
        let wire = &self.sealer.wire;
        let mut pins: Vec<PeerPin> = Vec::new();
        for id in self.sealer.peer_ids() {
            if super::peers::unpairing_pending(wire, &id) {
                continue;
            }
            // A loaded pin whose file could not be read at the last reload
            // is held too: it is never "not paired".
            let unread = super::lock(&self.sealer.unread).contains(&id);
            let usable = !unread && self.sealer.peer(&id).is_some_and(|r| !r.enc_key_invalid());
            pins.push(PeerPin {
                peer: id,
                state: if usable {
                    PinState::Readable
                } else {
                    PinState::Unreadable
                },
            });
        }
        let folder = self.sealer.dir.root().join("peers");
        let entries = match std::fs::read_dir(&folder) {
            Ok(e) => Some(e),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(format!(
                    "the paired devices in {} can't be listed: {e}",
                    folder.display()
                ));
            }
        };
        for entry in entries.into_iter().flatten() {
            let path = entry
                .map_err(|e| format!("the paired devices can't be listed: {e}"))?
                .path();
            if path.extension().and_then(|x| x.to_str()) != Some("json") {
                continue;
            }
            let Some(id) = path
                .file_stem()
                .and_then(|s| s.to_str())
                .and_then(|s| s.parse::<DeviceId>().ok())
            else {
                continue;
            };
            if pins.iter().any(|p| p.peer == id) || super::peers::unpairing_pending(wire, &id) {
                continue;
            }
            let state = match self.sealer.dir.load_peer(&id) {
                // Gone since it was listed.
                Ok(None) => continue,
                Ok(Some(s)) if s.record.device_id == id => {
                    if super::peers::forgotten_on_disk(wire, &s) {
                        continue;
                    }
                    // Reads, but is not loaded yet.
                    PinState::Unreadable
                }
                Ok(Some(_)) => PinState::Mismatched,
                Err(_) => PinState::Unreadable,
            };
            pins.push(PeerPin { peer: id, state });
        }
        pins.sort_by(|a, b| a.peer.as_str().cmp(b.peer.as_str()));
        Ok(pins)
    }

    /// Change the rotation state: load it, give `f` the core state, the
    /// wrapper and the pins, and save what `f` left, all under one lock so
    /// the relay loop's hooks and the ticker never interleave a
    /// read-modify-write. `Ok(None)`: no rotation. `f` returns whether it
    /// changed anything; a failed `f` saves nothing.
    pub(super) fn rotation_update<R>(
        &self,
        f: impl FnOnce(&mut OwnRotation, &mut Wrapper, &[PeerPin]) -> Result<(R, bool), String>,
    ) -> Result<Option<R>, String> {
        let _guard = super::lock(&self.rotation_state);
        let Some(mut st) = load(&self.sealer.wire)? else {
            return Ok(None);
        };
        let pins = self.rotation_pins()?;
        let (r, changed) = f(&mut st.core, &mut st.wrap, &pins)?;
        if changed {
            save(&self.sealer.wire, &st.core, &st.wrap)?;
        }
        Ok(Some(r))
    }

    /// The relay took the outbox row `id` of `kind`: mark it taken. For a
    /// key change notice the core state's `Accepted` event is written in the
    /// **same transaction** as the row being done (P2-1; A's #220 path does
    /// the same), so a stop can never leave the row done and the acceptance
    /// lost. A stop before the write leaves the row to be pushed again (the
    /// relay answers `duplicate`), and the acceptance is then recorded.
    /// `notes`: meta rows that say what the row being taken means, for
    /// readers in this or another process (B's own `pair.remove`: #1331),
    /// written in that same transaction too.
    pub(super) async fn rotation_mark_taken(
        &self,
        id: &str,
        kind: &str,
        paired: bool,
        notes: Vec<(String, String)>,
    ) -> Result<(), super::wire::WireError> {
        let wire = &self.sealer.wire;
        if kind != "identity.update" {
            return wire.mark_taken_with(id, self.now(), paired, &notes);
        }
        self.rotation_point("rotation_notice_taken").await;
        let _guard = super::lock(&self.rotation_state);
        let mut rows = notes;
        // Never done without the acceptance (P2-1b): a record that cannot be
        // read, or an acceptance that cannot be recorded for a notice of an
        // open key change, leaves the row to be pushed again.
        let unrecorded = |why: &str| {
            batonly_core::elog!(
                "batonly-connector: key change: the relay took a notice but its acceptance could not be recorded ({why}); it is pushed again"
            );
            super::wire::WireError::Seal(format!("key change: {why}"))
        };
        match load(wire) {
            Err(e) => return Err(unrecorded(&e)),
            Ok(None) => {}
            Ok(Some(mut st)) => {
                if let Some(peer) = st.wrap.notices.get(id).cloned() {
                    // A finished rotation takes nothing more; any other
                    // refusal is not recorded and not done.
                    if !st.core.is_promoted() {
                        // `Accepted` looks at no pin.
                        st.core
                            .record(RotationEvent::Accepted(peer), &[])
                            .map_err(|e| unrecorded(&e.to_string()))?;
                        let text = serde_json::to_string(&st.core)
                            .map_err(|e| unrecorded(&e.to_string()))?;
                        rows.push((CORE_KEY.to_owned(), text));
                    }
                }
            }
        }
        wire.mark_taken_with(id, self.now(), paired, &rows)
    }

    /// The relay answered `relay.not_allowed` to the notice of envelope
    /// `id`, pushed from the old ID: recorded for the user as unknown (not a
    /// failure, never acceptance).
    pub(super) fn rotation_notice_refused(&self, id: &str) {
        let old = self.keys.device_id();
        let r = self.rotation_update(|core, wrap, pins| {
            let Some(peer) = wrap.notices.get(id).cloned() else {
                return Ok(((), false));
            };
            let ok = core
                .record(RotationEvent::OldIdRefusedUnknown { peer, from: old }, pins)
                .is_ok();
            Ok(((), ok))
        });
        if let Err(e) = r {
            batonly_core::elog!("batonly-connector: key change: {e}");
        }
    }

    /// B's user (or A) unpaired `peer` (called where the pin is forgotten):
    /// the rotation no longer waits for it and goes on (S-8). Nothing
    /// without a rotation, and never for a peer that is still listed.
    pub(super) fn rotation_peer_unpaired(&self, peer: &DeviceId) {
        let r = self.rotation_update(|core, _wrap, pins| {
            Ok((
                (),
                core.forget_peer(&Unpaired::by_user(peer.clone()), pins)
                    .is_ok(),
            ))
        });
        if let Err(e) = r {
            batonly_core::elog!("batonly-connector: key change: {e}");
        }
    }

    /// The user stops waiting for `peer` (`identity exclude`, PR 4): only
    /// while the relay has not taken the notice to it. A peer that was
    /// already allowlisted under the new ID is taken off that allowlist at
    /// the next step.
    ///
    /// # Errors
    ///
    /// No rotation; the core refuses (the relay already took the notice, or
    /// the rotation is finished); the store.
    pub fn rotation_exclude(&self, peer: &DeviceId) -> Result<(), DaemonError> {
        let r = self.rotation_update(|core, wrap, _pins| {
            let allowed = core.exclude_peer(peer).map_err(|e| e.to_string())?;
            if allowed {
                wrap.unallow.insert(peer.clone());
            }
            Ok(((), true))
        });
        match r {
            Ok(Some(())) => Ok(()),
            Ok(None) => Err(refused("no_rotation", "no device key change is under way")),
            Err(e) => Err(refused("rotation_refused", e)),
        }
    }

    /// The rotation as it stands, or `None`.
    ///
    /// # Errors
    ///
    /// The rows cannot be read.
    pub fn rotation_status(&self) -> Result<Option<RotationStatus>, DaemonError> {
        let Some(st) = load(&self.sealer.wire).map_err(|e| refused("rotation_unreadable", e))?
        else {
            return Ok(None);
        };
        let peers = st
            .core
            .peers()
            .iter()
            .map(|(peer, p)| PeerStatus {
                peer: peer.clone(),
                allowed: p.allowed,
                queued: p.queued,
                accepted: p.accepted,
                refused_unknown: p.old_id_refused_unknown,
                excluded: st.core.excluded().contains(peer),
            })
            .collect();
        Ok(Some(RotationStatus {
            old: st.core.old().clone(),
            new: st.core.new_id().clone(),
            old_id_not_purged: st.wrap.wipe_failed || !st.wrap.not_purged.is_empty(),
            markers: st.wrap,
            peers,
        }))
    }

    /// Whether the key store holds the rotation's new key as the identity:
    /// the truth about promotion.
    pub(super) fn rotation_promoted_in_store(&self, new: &DeviceId) -> Result<bool, String> {
        let ks = self.sealer.dir.key_store().map_err(|e| e.to_string())?;
        DeviceIdentity::stored_device_id(&ks)
            .map(|id| id.as_ref() == Some(new))
            .map_err(|e| format!("the key store cannot be read: {e}"))
    }

    /// Begin a rotation of this device's own key (steps 0 and 1; the person
    /// confirming at a terminal is the CLI's, PR 4): the daemon's preflight,
    /// the pending key and the core state. B keeps serving. With one under
    /// way it is returned as it is.
    ///
    /// # Errors
    ///
    /// A refusal with nothing changed: another rotation's markers still
    /// hold serving stopped, an unpairing or an erase is running, a pin is
    /// a rotated key waiting for B's re-check, a pairing session runs, no
    /// relay is known or reachable, the relay's clock is not within 5
    /// minutes of this computer's, or the key store refuses.
    pub async fn rotation_begin(&self) -> Result<RotationStatus, DaemonError> {
        self.rotation_begin_by(None).await
    }

    /// [`Self::rotation_begin`], with who confirmed it at a terminal (the
    /// CLI's `identity rotate`), kept for the device-level record.
    ///
    /// # Errors
    ///
    /// As [`Self::rotation_begin`].
    #[allow(clippy::too_many_lines)] // one preflight, one record
    pub async fn rotation_begin_by(
        &self,
        confirmed_by: Option<String>,
    ) -> Result<RotationStatus, DaemonError> {
        let _run = self.rotation_run.lock().await;
        let wire = &self.sealer.wire;
        let io = |e: String| refused("rotation_unreadable", e);
        // One under way (or promoted and waiting for the next start): as is.
        if let Some(st) = load(wire).map_err(io)? {
            if !self
                .rotation_promoted_in_store(st.core.new_id())
                .map_err(io)?
            {
                return self
                    .rotation_status()?
                    .ok_or_else(|| refused("no_rotation", "the rotation went away"));
            }
            // Finished. The last one's markers must not hold serving
            // stopped, or bar this one's sessions (R929-6).
            if st.wrap.serving_stopped {
                return Err(refused(
                    "rotation_not_finished",
                    "the last device key change is not finished: serving is still stopped for it",
                ));
            }
        }
        let _pairing = self.sealer.dir.pairing_guard().map_err(|_| {
            refused(
                "rotation_pairing_running",
                "a pairing session is running on this computer; finish it first, then try again",
            )
        })?;
        // The safety task takes this lock for a moment at every pass: wait
        // for it a little before taking an unpairing to be running.
        let unpairing_lock = tokio::time::timeout(UNPAIRING_WAIT, self.unpairings.lock()).await;
        if unpairing_lock.is_err()
            || self
                .sealer
                .peer_ids()
                .iter()
                .any(|p| super::peers::unpairing_pending(wire, p))
        {
            return Err(refused(
                "rotation_unpairing_running",
                "an unpairing or an erase is running; try again once it has finished",
            ));
        }
        if !super::reverify::pending_rotations(&self.data_dir)?.is_empty() {
            return Err(refused(
                "rotation_recheck_waiting",
                "a paired device changed its key and waits for this computer's re-check; finish that first",
            ));
        }
        self.reload_peers();
        let url = self.relay_url().ok_or_else(|| {
            refused(
                "rotation_no_relay",
                "no relay is known for this device; nothing was changed",
            )
        })?;
        let (_raw, hello) = tokio::time::timeout(
            self.relay_timing.request,
            batonly_relay_client::client::connect_raw_with(&url, &self.client_opts),
        )
        .await
        .map_err(|_| refused("rotation_relay_unreachable", "the relay did not answer"))?
        .map_err(|e| {
            refused(
                "rotation_relay_unreachable",
                format!(
                    "the relay could not be reached: {}",
                    untrusted(&e.to_string())
                ),
            )
        })?;
        let relay_now = Timestamp::from_unix_millis(hello.time);
        // The finished rotation's record goes first, and its markers are
        // reset to what is not per-rotation: a crash after this has no
        // rotation (the key store says nothing is pending), never stale
        // markers beside a new pending key. What stays for good is kept
        // (`not_purged`, and what PR 3 keeps in `rest`): the row is never
        // deleted whole (P2-6).
        let kept = match wire.meta(rotation_marks::META_KEY)? {
            Some(t) => {
                let prev: Wrapper = serde_json::from_str(&t)
                    .map_err(|_| io("the key change markers are not readable".to_owned()))?;
                Wrapper {
                    not_purged: prev.not_purged,
                    device_record: prev.device_record,
                    rest: prev.rest,
                    relay: Some(url.clone()),
                    confirmed_by,
                    ..Wrapper::default()
                }
            }
            None => Wrapper {
                relay: Some(url.clone()),
                confirmed_by,
                ..Wrapper::default()
            },
        };
        wire.set_meta(rotation_marks::META_KEY, &kept.text().map_err(io)?)?;
        wire.delete_meta(CORE_KEY)?;
        let ks = self
            .sealer
            .dir
            .key_store()
            .map_err(|e| refused("rotation_failed", e.to_string()))?;
        let old = self.keys.device_id();
        let pending = DeviceIdentity::begin_rotation(&ks, self.now(), relay_now)
            .map_err(|e| crypto_refusal(&e))?;
        self.rotation_point("rotation_begun").await;
        let pins = self
            .rotation_pins()
            .map_err(|e| refused("rotation_unreadable", e))?;
        let core = OwnRotation::start(&old, &pending, &pins)
            .map_err(|e| refused("rotation_failed", e.to_string()))?;
        save(wire, &core, &kept).map_err(io)?;
        self.rotation_status()?
            .ok_or_else(|| refused("no_rotation", "the rotation went away"))
    }

    /// A session as the new ID in pull mode (nothing is delivered on it):
    /// the relay's first `auth` of a device makes its mailbox.
    async fn rotation_new_session(&self, new: &DeviceId) -> Result<Client, String> {
        let ks = self.sealer.dir.key_store().map_err(|e| e.to_string())?;
        let pending = DeviceIdentity::pending_rotation(&ks)
            .map_err(|e| format!("the key store cannot be read: {e}"))?
            .filter(|p| &p.new_id() == new)
            .ok_or_else(|| "the rotation's new key is not in the key store".to_owned())?;
        let url = self
            .relay_url()
            .ok_or_else(|| "no relay is known".to_owned())?;
        let mut opts = self.client_opts.clone();
        opts.mode = Mode::Pull;
        let (c, _) = tokio::time::timeout(
            self.relay_timing.request,
            Client::connect(&url, pending.identity.device.signing_key(), &opts),
        )
        .await
        .map_err(|_| "the relay did not answer the new device ID".to_owned())?
        .map_err(|e| {
            format!(
                "the relay refused or could not be reached for the new device ID: {}",
                untrusted(&e.to_string())
            )
        })?;
        Ok(c)
    }

    /// Carry the rotation on as far as it goes now. Safe to call at any
    /// time, again after a failure or a kill, and called by the ticker. A
    /// step that cannot finish now leaves what was done and says where it
    /// stands; nothing irreversible is done before the final check.
    ///
    /// # Errors
    ///
    /// The rows or the key store cannot be read, or a state is found that
    /// does not belong to the key store (nothing is changed then).
    pub async fn rotation_advance(&self) -> Result<Stage, DaemonError> {
        let _run = self.rotation_run.lock().await;
        let io = |e: String| refused("rotation_unreadable", e);
        let Some(st) = load(&self.sealer.wire).map_err(io)? else {
            return Ok(Stage::NoRotation);
        };
        // Promoted, recorded, and this process holds the new key: nothing
        // to look at (the key store is read below only until then).
        if st.wrap.promoted && &self.keys.device_id() == st.core.new_id() {
            return Ok(Stage::Promoted);
        }
        // The key store is the truth about promotion (§ 4.4).
        if self
            .rotation_promoted_in_store(st.core.new_id())
            .map_err(io)?
        {
            return self.rotation_after_promotion(&st);
        }
        let ks = self.sealer.dir.key_store().map_err(|e| io(e.to_string()))?;
        let pending = DeviceIdentity::pending_rotation(&ks)
            .map_err(|e| io(format!("the key store cannot be read: {e}")))?;
        st.core
            .check_keys(&self.keys.device_id(), pending.as_ref())
            .map_err(|e| refused("rotation_mismatch", e.to_string()))?;
        let w = &st.wrap;
        // The markers, from the last one back (§ 4.4). From the closed
        // session on, the wipe and the promotion belong to the wipe task
        // ([`Shared::rotation_wipe_tick`]); this only says so.
        if w.wipe_done || w.wipe_failed || w.wipe_sent || w.old_session_closed {
            return Ok(Stage::Wiping);
        }
        if w.final_check_passed {
            // Nothing irreversible has happened: the check is made again
            // (pins may have changed while the connector was down), then 6c.
            return self.rotation_switch().await;
        }
        self.rotation_before_switch().await
    }

    /// Steps 1, 4 and 5: register, allowlist, wait for the relay to take the
    /// notices, drain, and then the switch.
    async fn rotation_before_switch(&self) -> Result<Stage, DaemonError> {
        let io = |e: String| refused("rotation_unreadable", e);
        let mut session: Option<Client> = None;
        let stage = self.rotation_prepare(&mut session).await;
        if let Some(c) = session {
            c.close().await;
        }
        let stage = stage?;
        if stage != Stage::Draining {
            // Waiting for a push again: what was read is not the end.
            self.rotation_update(|_c, w, _p| {
                let was = w.drained;
                w.drained = false;
                Ok(((), was))
            })
            .map_err(io)?;
            return Ok(stage);
        }
        // Step 5: the old mailbox, on the old-ID session, to the end, once.
        let drained = load(&self.sealer.wire)
            .map_err(io)?
            .ok_or_else(|| refused("no_rotation", "the rotation went away"))?
            .wrap
            .drained;
        if !drained {
            if !self.rotation_drain().await {
                return Ok(Stage::Draining);
            }
            self.rotation_update(|_c, w, _p| {
                w.drained = true;
                Ok(((), true))
            })
            .map_err(io)?;
        }
        self.rotation_point("rotation_drained").await;
        let st = load(&self.sealer.wire)
            .map_err(io)?
            .ok_or_else(|| refused("no_rotation", "the rotation went away"))?;
        // 6a: every grant that is not revoked is revoked with the old key
        // before anything irreversible runs.
        if !st.wrap.supersede_done {
            if self.rotation_supersede_held() {
                return Ok(Stage::AwaitingSupersede);
            }
            if !self.rotation_supersede().await? {
                return Ok(Stage::SwitchWaiting);
            }
            self.rotation_point("rotation_superseded").await;
        }
        self.rotation_switch().await
    }

    /// The core's steps up to "every notice taken": `Preparing`, `Held`,
    /// `NeedsSend`, `AwaitingPush`, or `Draining` when the relay took them
    /// all (the next step is the drain).
    async fn rotation_prepare(&self, session: &mut Option<Client>) -> Result<Stage, DaemonError> {
        let io = |e: String| refused("rotation_unreadable", e);
        self.reload_peers();
        let req = self.relay_timing.request;
        loop {
            let (next, new) = {
                let _g = super::lock(&self.rotation_state);
                let st = load(&self.sealer.wire)
                    .map_err(io)?
                    .ok_or_else(|| refused("no_rotation", "the rotation went away"))?;
                let pins = self.rotation_pins().map_err(io)?;
                (st.core.next(&pins), st.core.new_id().clone())
            };
            match next {
                NextStep::Register => {
                    if session.is_none() {
                        match self.rotation_new_session(&new).await {
                            Ok(c) => *session = Some(c),
                            Err(e) => {
                                batonly_core::elog!("batonly-connector: key change: {e}");
                                return Ok(Stage::Preparing);
                            }
                        }
                    }
                    self.rotation_point("rotation_registered").await;
                    self.rotation_update(|core, _w, pins| {
                        core.record(RotationEvent::Registered, pins)
                            .map_err(|e| e.to_string())?;
                        Ok(((), true))
                    })
                    .map_err(io)?;
                }
                NextStep::Allow(peers) => {
                    for peer in peers {
                        if session.is_none() {
                            match self.rotation_new_session(&new).await {
                                Ok(c) => *session = Some(c),
                                Err(e) => {
                                    batonly_core::elog!("batonly-connector: key change: {e}");
                                    return Ok(Stage::Preparing);
                                }
                            }
                        }
                        let c = session.as_mut().expect("just set");
                        match tokio::time::timeout(req, c.peers_allow(&peer)).await {
                            Ok(Ok(())) => {}
                            Ok(Err(ClientError::Relay { message, .. })) => {
                                batonly_core::elog!(
                                    "batonly-connector: key change: the relay refused to allowlist {peer} under the new device ID: {}; trying again later",
                                    untrusted(&message)
                                );
                                return Ok(Stage::Preparing);
                            }
                            Ok(Err(e)) => {
                                batonly_core::elog!(
                                    "batonly-connector: key change: allowlisting {peer}: {}; trying again later",
                                    untrusted(&e.to_string())
                                );
                                *session = None;
                                return Ok(Stage::Preparing);
                            }
                            Err(_) => {
                                *session = None;
                                return Ok(Stage::Preparing);
                            }
                        }
                        self.rotation_point("rotation_allowed").await;
                        self.rotation_update(|core, _w, pins| {
                            core.record(RotationEvent::Allowed(peer.clone()), pins)
                                .map_err(|e| e.to_string())?;
                            Ok(((), true))
                        })
                        .map_err(io)?;
                    }
                }
                NextStep::Hold(_) => return Ok(Stage::Held),
                NextStep::Queue(_) => return Ok(Stage::NeedsSend),
                NextStep::AwaitAccepted(_) => {
                    self.rotation_unallow(&new, session).await;
                    return Ok(Stage::AwaitingPush);
                }
                NextStep::Promote => {
                    self.rotation_unallow(&new, session).await;
                    return Ok(Stage::Draining);
                }
                NextStep::Done => {
                    return Err(refused(
                        "rotation_mismatch",
                        "the rotation is recorded as promoted, but this connector holds the old key",
                    ));
                }
            }
        }
    }

    /// Take the excluded peers that were allowed under the new ID off its
    /// allowlist; one the relay refuses stays listed for the next time.
    async fn rotation_unallow(&self, new: &DeviceId, session: &mut Option<Client>) {
        let owed = match load(&self.sealer.wire) {
            Ok(Some(st)) => st.wrap.unallow,
            _ => return,
        };
        for peer in owed {
            if session.is_none() {
                match self.rotation_new_session(new).await {
                    Ok(c) => *session = Some(c),
                    Err(e) => {
                        batonly_core::elog!("batonly-connector: key change: {e}");
                        return;
                    }
                }
            }
            let c = session.as_mut().expect("just set");
            let removed = tokio::time::timeout(self.relay_timing.request, c.peers_remove(&peer))
                .await
                .is_ok_and(|r| r.is_ok());
            if removed {
                let _ = self.rotation_update(|_c, w, _p| Ok(((), w.unallow.remove(&peer))));
            } else {
                batonly_core::elog!(
                    "batonly-connector: key change: taking {peer} off the new device ID's allowlist failed; trying again later"
                );
                *session = None;
            }
        }
    }

    /// Step 5: read the old mailbox to the end, on the relay loop's old-ID
    /// session. `false`: not now (no session, or it did not empty).
    async fn rotation_drain(&self) -> bool {
        if !*self.connected.borrow() {
            return false;
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        *super::lock(&self.rotation_drain) = Some(tx);
        self.sealer.notify.notify_one();
        let wait = self.relay_timing.request * 4;
        let done = matches!(tokio::time::timeout(wait, rx).await, Ok(Ok(true)));
        if !done {
            super::lock(&self.rotation_drain).take();
        }
        done
    }

    /// Wait for the relay loop to leave the old ID's connection (6c). The
    /// mark is written before this is called, so a sign-in that begins now
    /// is refused; one already under way holds `relay_dial` from its first
    /// ask to its second and to the `connected` flag, and is waited for
    /// here (P2-2), then ended by the reset.
    async fn rotation_session_down(&self) -> bool {
        let mut stop = self.stop.subscribe();
        let wait = async {
            drop(self.relay_dial.lock().await);
            self.relay_reset.notify_one();
            let mut rx = self.connected.subscribe();
            rx.wait_for(|c| !*c).await.is_ok()
        };
        tokio::select! {
            r = tokio::time::timeout(CLOSE_WAIT, wait) => r.unwrap_or(false),
            () = super::until_set(&mut stop) => false,
        }
    }

    /// 6b and 6c, under the data-directory lock and the admission lock.
    /// Reads the state again under them. Nothing irreversible happens
    /// before the final check passes; after it, 6c, and then the wipe and
    /// the promotion.
    async fn rotation_switch(&self) -> Result<Stage, DaemonError> {
        let io = |e: String| refused("rotation_unreadable", e);
        let Ok(pairing) = self.sealer.dir.pairing_guard() else {
            return Ok(Stage::SwitchWaiting);
        };
        let admission = self.orch.admission_lock().await;
        self.reload_peers();
        // 6b: the final check, from the state and the pins as they are now.
        let check = {
            let _g = super::lock(&self.rotation_state);
            let st = load(&self.sealer.wire)
                .map_err(io)?
                .ok_or_else(|| refused("no_rotation", "the rotation went away"))?;
            let pins = self.rotation_pins().map_err(io)?;
            let unpairing = self
                .sealer
                .peer_ids()
                .iter()
                .any(|p| super::peers::unpairing_pending(&self.sealer.wire, p));
            // Wrapper markers of a switch begun before are not looked at
            // again: only the pins and the pushes.
            if st.wrap.supersede_done && !unpairing {
                st.core
                    .final_check(&pins, &SwitchLocks::held(&pairing, &admission))
                    .ok()
            } else {
                None
            }
        };
        let Some(check) = check else {
            // The old ID is still registered and nothing irreversible has
            // happened. A peer that went back to held waits for `identity
            // exclude` or `pair remove`; the marker is not kept.
            self.rotation_update(|_c, w, _p| {
                let was = w.final_check_passed;
                w.final_check_passed = false;
                Ok(((), was))
            })
            .map_err(io)?;
            return Ok(Stage::SwitchWaiting);
        };
        self.rotation_update(|_c, w, _p| {
            w.final_check_passed = true;
            Ok(((), true))
        })
        .map_err(io)?;
        self.rotation_point("rotation_final_check").await;
        // 6c: the marker first, then the connections.
        self.rotation_update(|_c, w, _p| {
            w.old_session_closed = true;
            Ok(((), true))
        })
        .map_err(io)?;
        self.rotation_point("rotation_session_closed").await;
        self.shared_close_old_session();
        // The session is called down only once the dial lock was really
        // obtained (a sign-in under way, however long it takes, is waited
        // for; else this comes back at the next tick): P2-2b.
        if !self.rotation_session_down().await {
            return Ok(Stage::ClosingSession);
        }
        let Some(down) = SessionDown::observe(&ConnectedFlag(&self.connected)) else {
            return Ok(Stage::ClosingSession);
        };
        // The proof of this run is not carried on: the wipe task takes the
        // locks again and reads both marks (the final check and the closed
        // session) from the record, as a start after a kill does.
        let _ = OldSessionClosed::closing(check, down);
        drop(admission);
        drop(pairing);
        Ok(Stage::Wiping)
    }

    /// The wipe task's pass (6d and 6e; `rotation_wipe` task): only from the
    /// durable mark of 6c on. A `wipe_done` or `wipe_failed` mark promotes;
    /// anything earlier is the wipe, one try per pass, with its own backoff
    /// ([`WIPE_BACKOFF`]) recorded, never slept. The relay loop never signs
    /// in as the old ID meanwhile, whatever happens to it (R2-1).
    pub(super) async fn rotation_wipe_tick(&self) {
        match rotation_marks::read(&self.sealer.wire) {
            Ok(m) if m.old_session_closed => {}
            Ok(_) => return,
            Err(e) => {
                batonly_core::elog!("batonly-connector: key change: {e}");
                return;
            }
        }
        let mut stop = self.stop.subscribe();
        let outcome = tokio::select! {
            r = self.rotation_wipe_step() => r,
            () = super::until_set(&mut stop) => return,
        };
        self.rotation_note(outcome);
    }

    /// One pass of the wipe task, under the key change lock.
    async fn rotation_wipe_step(&self) -> Result<Stage, DaemonError> {
        let _run = self.rotation_run.lock().await;
        let io = |e: String| refused("rotation_unreadable", e);
        let Some(st) = load(&self.sealer.wire).map_err(io)? else {
            return Ok(Stage::NoRotation);
        };
        if self
            .rotation_promoted_in_store(st.core.new_id())
            .map_err(io)?
        {
            return self.rotation_after_promotion(&st);
        }
        let ks = self.sealer.dir.key_store().map_err(|e| io(e.to_string()))?;
        let pending = DeviceIdentity::pending_rotation(&ks)
            .map_err(|e| io(format!("the key store cannot be read: {e}")))?;
        st.core
            .check_keys(&self.keys.device_id(), pending.as_ref())
            .map_err(|e| refused("rotation_mismatch", e.to_string()))?;
        let w = &st.wrap;
        if w.wipe_done || w.wipe_failed {
            let proof = st.core.resume_proof(w).ok_or_else(|| {
                refused(
                    "rotation_mismatch",
                    "the wipe is recorded without the final check and the closed session",
                )
            })?;
            // A retry of 6e runs under the same two locks as the rest.
            let Ok(pairing) = self.sealer.dir.pairing_guard() else {
                return Ok(Stage::SwitchWaiting);
            };
            let admission = self.orch.admission_lock().await;
            let stage = self.rotation_promote(proof).await;
            drop(admission);
            drop(pairing);
            return stage;
        }
        self.rotation_resume_closed().await
    }

    /// 6d and 6e from a marker found at start or at a later tick
    /// (`old_session_closed`, `wipe_sent`): the same locks as the switch.
    async fn rotation_resume_closed(&self) -> Result<Stage, DaemonError> {
        let Ok(pairing) = self.sealer.dir.pairing_guard() else {
            return Ok(Stage::SwitchWaiting);
        };
        let admission = self.orch.admission_lock().await;
        let io = |e: String| refused("rotation_unreadable", e);
        let st = load(&self.sealer.wire)
            .map_err(io)?
            .ok_or_else(|| refused("no_rotation", "the rotation went away"))?;
        // The marks an earlier run wrote before it closed the session.
        let proof = st.core.resume_proof(&st.wrap).ok_or_else(|| {
            refused(
                "rotation_mismatch",
                "the session is recorded closed without the final check",
            )
        })?;
        let stage = self.rotation_wipe(proof).await;
        drop(admission);
        drop(pairing);
        stage
    }

    /// 6c's other half: the Mode 3 stream transport goes, so nothing of it
    /// signs in as the old ID (its live streams are ended at 3a, PR 3).
    fn shared_close_old_session(&self) {
        self.orch.set_relay_stream(false);
        self.mode3.clear_transport();
    }

    /// 6d: one try of the wipe on a dedicated old-ID connection per call,
    /// then 6e. A failed try is followed by a wait ([`WIPE_BACKOFF`]) that is
    /// recorded, not slept under the locks: the call ends and the next tick
    /// goes on when it is over. The third failure records `wipe_failed`.
    async fn rotation_wipe(&self, proof: OldSessionClosed) -> Result<Stage, DaemonError> {
        let io = |e: String| refused("rotation_unreadable", e);
        // The old-ID session is closed for good, in this process too: always
        // through the gate, whatever the connected flag says (a sign-in
        // under way is not connected yet).
        if !self.rotation_session_down().await {
            return Ok(Stage::ClosingSession);
        }
        let st = load(&self.sealer.wire)
            .map_err(io)?
            .ok_or_else(|| refused("no_rotation", "the rotation went away"))?;
        // Never a wipe of another ID than the record's old one.
        let key = self.keys.device();
        if &key.device_id() != st.core.old() {
            return Err(refused(
                "rotation_mismatch",
                "this connector does not hold the key change's old device key; nothing was wiped",
            ));
        }
        let now_ms = self.now().unix_millis();
        // A wait is a wall-clock time in the record. One further ahead than
        // the longest backoff means the clock was set back: it is due.
        let longest = WIPE_BACKOFF.iter().max().copied().unwrap_or_default();
        let longest_ms = i64::try_from(longest.as_millis()).unwrap_or(i64::MAX);
        if st.wrap.wipe_retry_at > now_ms
            && st.wrap.wipe_retry_at.saturating_sub(now_ms) <= longest_ms
        {
            return Ok(Stage::Wiping);
        }
        let tries = st.wrap.wipe_tries;
        // No address to try: not a try. The relay recorded at the start of
        // the key change is the one to use; without it the wipe cannot be
        // sent and the key change goes on, the old ID not wiped.
        let Some(url) = self.relay_url().or_else(|| st.wrap.relay.clone()) else {
            self.rotation_update(|_c, w, _p| {
                w.wipe_sent = true;
                Ok(((), true))
            })
            .map_err(io)?;
            return self.rotation_wipe_outcome(proof, false).await;
        };
        self.rotation_update(|_c, w, _p| {
            w.wipe_sent = true;
            Ok(((), true))
        })
        .map_err(io)?;
        self.rotation_point("rotation_wipe_sent").await;
        if tries >= WIPE_TRIES {
            return self.rotation_wipe_outcome(proof, false).await;
        }
        // Counted before the connection, so a crash loop cannot try for
        // ever.
        self.rotation_update(|_c, w, _p| {
            w.wipe_tries = w.wipe_tries.saturating_add(1);
            Ok(((), true))
        })
        .map_err(io)?;
        // A stop (or the step cancelled by one) is not a failed try: the
        // count is given back unless the try ended.
        let mut spent = SpentTry {
            shared: self,
            armed: true,
        };
        let purged = self.rotation_purge_old_id(&url).await;
        match purged {
            Purge::Stopped => return Ok(Stage::Wiping),
            Purge::Done | Purge::Failed => spent.armed = false,
        }
        if purged == Purge::Done {
            return self.rotation_wipe_outcome(proof, true).await;
        }
        if tries + 1 >= WIPE_TRIES {
            return self.rotation_wipe_outcome(proof, false).await;
        }
        let wait = WIPE_BACKOFF[usize::from(tries).min(WIPE_BACKOFF.len() - 1)];
        let at = self
            .now()
            .unix_millis()
            .saturating_add(i64::try_from(wait.as_millis()).unwrap_or(i64::MAX));
        self.rotation_update(|_c, w, _p| {
            w.wipe_retry_at = at;
            Ok(((), true))
        })
        .map_err(io)?;
        Ok(Stage::Wiping)
    }

    /// One try of the wipe: a connection as the old ID that sends
    /// `device.purge` and closes. Ends at once when the connector is asked
    /// to stop.
    async fn rotation_purge_old_id(&self, url: &str) -> Purge {
        let mut stop = self.stop.subscribe();
        tokio::select! {
            ok = self.rotation_purge_try(url) => if ok { Purge::Done } else { Purge::Failed },
            () = super::until_set(&mut stop) => Purge::Stopped,
        }
    }

    async fn rotation_purge_try(&self, url: &str) -> bool {
        let key = self.keys.device();
        let mut opts = self.client_opts.clone();
        opts.mode = Mode::Pull;
        let limit = self.relay_timing.request;
        let attempt = async {
            let (mut c, _) =
                tokio::time::timeout(limit, Client::connect(url, key.signing_key(), &opts))
                    .await
                    .ok()?
                    .ok()?;
            let ok = matches!(
                tokio::time::timeout(limit, c.purge_in_place()).await,
                Ok(Ok(()))
            );
            Some((c, ok))
        };
        // The cap covers the connection and the purge; the close is bounded
        // on its own, after the answer is in.
        let Ok(Some((c, ok))) = tokio::time::timeout(WIPE_TRY_TIMEOUT, attempt).await else {
            batonly_core::elog!(
                "batonly-connector: key change: the wipe of the old device ID could not connect; trying again"
            );
            return false;
        };
        let _ = tokio::time::timeout(WIPE_CLOSE_TIMEOUT, c.close()).await;
        if !ok {
            batonly_core::elog!(
                "batonly-connector: key change: the relay did not answer the wipe of the old device ID ok"
            );
        }
        ok
    }

    /// Record how the wipe ended (`wipe_done`, or `wipe_failed` after
    /// [`WIPE_TRIES`] failures: the rotation goes on, R2-5), then 6e.
    async fn rotation_wipe_outcome(
        &self,
        proof: OldSessionClosed,
        done: bool,
    ) -> Result<Stage, DaemonError> {
        let io = |e: String| refused("rotation_unreadable", e);
        self.rotation_update(|c, w, _p| {
            if done {
                w.wipe_done = true;
            } else {
                w.wipe_failed = true;
                // Kept for good, across later key changes.
                w.not_purged.insert(c.old().clone());
            }
            Ok(((), true))
        })
        .map_err(io)?;
        // Said once the failure is on record, not before.
        if !done {
            batonly_core::elog!("batonly-connector: {OLD_ID_NOT_PURGED}");
        }
        self.rotation_point("rotation_wipe_recorded").await;
        self.rotation_promote(proof).await
    }

    /// 6e: the key store promotes (crash-safe at every write), `promoted`
    /// is recorded, and the connector asks to exit and restart on the new
    /// key. The promotion does not look at the pins again: the final check
    /// was made before the old session closed, and the old ID is wiped.
    async fn rotation_promote(&self, proof: OldSessionClosed) -> Result<Stage, DaemonError> {
        let io = |e: String| refused("rotation_unreadable", e);
        let mut st = load(&self.sealer.wire)
            .map_err(io)?
            .ok_or_else(|| refused("no_rotation", "the rotation went away"))?;
        if !self
            .rotation_promoted_in_store(st.core.new_id())
            .map_err(io)?
        {
            let ks = self.sealer.dir.key_store().map_err(|e| io(e.to_string()))?;
            st.core
                .promote_with_proof(proof, &ks, self.now())
                .map_err(|e| refused("rotation_failed", e.to_string()))?;
        }
        self.rotation_point("rotation_key_store_promoted").await;
        self.rotation_after_promotion(&st)
    }

    /// The key store holds the new key: record `promoted`, say so in the
    /// core state, and (in the process that still holds the old key) ask to
    /// exit. Idempotent; no other post-promotion work here (step 8, PR 3).
    fn rotation_after_promotion(&self, st: &Loaded) -> Result<Stage, DaemonError> {
        let new = st.core.new_id().clone();
        self.rotation_update(|core, w, _p| {
            let changed = !w.promoted;
            if changed {
                // The core state is told only when both marks of the switch
                // are there to show for it; the key store is the truth
                // either way.
                if let Some(proof) = core.resume_proof(w)
                    && let Ok(ks) = self.sealer.dir.key_store()
                {
                    let _ = core.adopt_with_proof(proof, &ks);
                }
                w.promoted = true;
            }
            Ok(((), changed))
        })
        .map_err(|e| refused("rotation_unreadable", e))?;
        if self.keys.device_id() != new {
            // This process holds the old key: it restarts to switch.
            self.rotation_exit.send_replace(true);
        }
        Ok(Stage::Promoted)
    }

    /// The key change task's call (the `rotation` task, not the ticker):
    /// nothing without a rotation row.
    pub(super) async fn rotation_tick(&self) {
        self.rotation_step8_tick().await;
        self.rotation_probe_tick();
        match self.sealer.wire.meta(CORE_KEY) {
            Ok(None) => return,
            Ok(Some(_)) => {}
            Err(e) => {
                batonly_core::elog!(
                    "batonly-connector: key change: the record cannot be queried: {e}"
                );
                return;
            }
        }
        // A stop ends the step where it is: what was recorded stays, and the
        // next start goes on from it.
        let mut stop = self.stop.subscribe();
        let mut advanced = tokio::select! {
            r = self.rotation_advance() => r,
            () = super::until_set(&mut stop) => return,
        };
        // Every peer is allowlisted under the new ID and the notices are not
        // queued: stop serving, settle, send (steps 3a and 3b). On this task,
        // not the ticker's, because the settle waits.
        if matches!(advanced, Ok(Stage::NeedsSend)) && !self.rotation_send_held() {
            advanced = tokio::select! {
                r = self.rotation_send() => r,
                () = super::until_set(&mut stop) => return,
            };
        }
        self.rotation_note(advanced);
    }

    /// Say, once for each distinct stage or error, where a pass of the key
    /// change tasks ended.
    fn rotation_note(&self, advanced: Result<Stage, DaemonError>) {
        match advanced {
            Ok(stage) => {
                let mut last = super::lock(&self.rotation_stage);
                if *last != Some(stage) {
                    batonly_core::elog!("batonly-connector: key change: {stage:?}");
                    *last = Some(stage);
                }
            }
            Err(e) => {
                let text = e.to_string();
                let mut last = super::lock(&self.rotation_error);
                if last.as_deref() != Some(text.as_str()) {
                    batonly_core::elog!("batonly-connector: key change: {text}");
                    *last = Some(text);
                }
            }
        }
    }

    /// The `reverify.respond` refusal once the key change is past "sent"
    /// (R929-7): the daemon must never answer a re-verification as an ID
    /// the change replaces.
    pub(super) fn rotation_sent_refusal(&self) -> Option<DaemonError> {
        let sent = self
            .sealer
            .dir
            .key_store()
            .map_err(|e| e.to_string())
            .and_then(|ks| DeviceIdentity::pending_rotation(&ks).map_err(|e| e.to_string()));
        match sent {
            Ok(Some(p)) if p.sent() => Some(refused(
                "key_rotation_running",
                "this computer is changing its device key; finish that first, then answer the re-verification",
            )),
            Ok(_) => None,
            Err(e) => Some(refused(
                "identity_error",
                format!("this computer's keys can't be read: {e}"),
            )),
        }
    }
}

/// The type of [`Shared::rotation_state`].
pub(super) type StateLock = Mutex<()>;

/// Stand-ins for the steps still to come, for tests of the steps built:
/// step 3b without 3a's stop (the real one is [`Shared::rotation_send`]),
/// and a 6a that is said to be done.
#[cfg(any(test, feature = "test-util"))]
impl Shared {
    /// Queue the notices for every peer the core asks for (step 3b's
    /// mechanics, without stopping serving): [`Shared::rotation_queue_notices`].
    pub(super) fn rotation_queue_for_test(&self) -> Result<usize, String> {
        self.rotation_queue_notices()
    }

    /// Mark step 6a done, as PR 3 will once every grant is superseded.
    pub(super) fn rotation_supersede_done_for_test(&self) -> Result<(), String> {
        self.rotation_update(|_c, w, _p| {
            w.supersede_done = true;
            Ok(((), true))
        })
        .map(|_| ())
    }

    /// Forget the relay recorded at the start of the key change and mark step
    /// 6a done, in one update under the key change state lock (the one every
    /// read-modify-write of the record takes). A test that edits the row
    /// from outside can lose to a pass that loaded the row before the edit
    /// and saves it after: the relay is back and the wipe runs.
    pub(super) fn rotation_forget_relay_and_supersede_for_test(&self) -> Result<(), String> {
        self.rotation_update(|_c, w, _p| {
            w.relay = None;
            w.supersede_done = true;
            Ok(((), true))
        })
        .map(|_| ())
    }

    /// Change the wrapper's markers in one update under the key change state
    /// lock (the one every read-modify-write of the record takes), so a pass
    /// that loaded the row before the edit cannot save over it. Nothing
    /// without a key change.
    pub(super) fn rotation_edit_wrapper_for_test(
        &self,
        f: impl FnOnce(&mut Wrapper),
    ) -> Result<(), String> {
        self.rotation_update(|_c, w, _p| {
            f(w);
            Ok(((), true))
        })
        .map(|_| ())
    }

    /// Write the core record's row as raw text (possibly unreadable) under
    /// the key change state lock: an edit from outside would race a pass that
    /// holds the row between its load and its save.
    pub(super) fn rotation_set_core_row_raw_for_test(&self, text: &str) -> Result<(), String> {
        let _guard = super::lock(&self.rotation_state);
        self.sealer
            .wire
            .set_meta(CORE_KEY, text)
            .map_err(|e| format!("the key change record cannot be written: {e}"))
    }
}

impl super::DaemonHandle {
    /// Tests: what PR 3's step 3b queues (see [`Shared::rotation_queue_for_test`]).
    ///
    /// # Errors
    ///
    /// A text.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-util"))]
    pub fn rotation_queue_for_test(&self) -> Result<usize, String> {
        self.shared.rotation_queue_for_test()
    }

    /// Tests: hold the unpairing lock (the one the safety task takes at
    /// every pass) for `d`, returning once it is held.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-util"))]
    pub async fn hold_unpairings_for_test(&self, d: std::time::Duration) {
        let shared = std::sync::Arc::clone(&self.shared);
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let _g = shared.unpairings.lock().await;
            let _ = tx.send(());
            tokio::time::sleep(d).await;
        });
        let _ = rx.await;
    }

    /// Tests: hold the unpairing lock like [`Self::hold_unpairings_for_test`],
    /// but until the returned sender is used or dropped, not for a time: a
    /// test that must see the held state for as long as its own steps take
    /// (which a loaded machine stretches) releases it itself.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-util"))]
    pub async fn hold_unpairings_until_released_for_test(
        &self,
    ) -> tokio::sync::oneshot::Sender<()> {
        let shared = std::sync::Arc::clone(&self.shared);
        let (held_tx, held_rx) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let _g = shared.unpairings.lock().await;
            let _ = held_tx.send(());
            let _ = released.await;
        });
        let _ = held_rx.await;
        release
    }

    /// Tests: mark step 6a done.
    ///
    /// # Errors
    ///
    /// A text.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-util"))]
    pub fn rotation_supersede_done_for_test(&self) -> Result<(), String> {
        self.shared.rotation_supersede_done_for_test()
    }

    /// Tests: forget the recorded relay and mark step 6a done, atomically
    /// (see [`Shared::rotation_forget_relay_and_supersede_for_test`]).
    ///
    /// # Errors
    ///
    /// A text.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-util"))]
    pub fn rotation_forget_relay_and_supersede_for_test(&self) -> Result<(), String> {
        self.shared.rotation_forget_relay_and_supersede_for_test()
    }

    /// Tests: change the wrapper's markers atomically (see
    /// [`Shared::rotation_edit_wrapper_for_test`]).
    ///
    /// # Errors
    ///
    /// A text.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-util"))]
    pub fn rotation_edit_wrapper_for_test(
        &self,
        f: impl FnOnce(&mut Wrapper),
    ) -> Result<(), String> {
        self.shared.rotation_edit_wrapper_for_test(f)
    }

    /// Tests: write the core record's row as raw text under the state lock
    /// (see [`Shared::rotation_set_core_row_raw_for_test`]).
    ///
    /// # Errors
    ///
    /// A text.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-util"))]
    pub fn rotation_set_core_row_raw_for_test(&self, text: &str) -> Result<(), String> {
        self.shared.rotation_set_core_row_raw_for_test(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use batonly_core::crypto::MemoryKeyStore;

    fn t0() -> Timestamp {
        Timestamp::from_unix_millis(1_700_000_000_000)
    }

    /// A key store with an identity and a pending rotation, and the state
    /// of that rotation in a wire store.
    fn started() -> (MemoryKeyStore, WireStore, DeviceId, DeviceId) {
        let store = MemoryKeyStore::default();
        let (id, _) = DeviceIdentity::load_or_create(&store, t0()).unwrap();
        let pending =
            DeviceIdentity::begin_rotation(&store, t0().plus_seconds(5), t0().plus_seconds(5))
                .unwrap();
        let mut core = OwnRotation::start(&id.device.device_id(), &pending, &[]).unwrap();
        // The state of a rotation that reached the switch (C-1).
        core.record(RotationEvent::Registered, &[]).unwrap();
        let wire = WireStore::open_in_memory().unwrap();
        save(&wire, &core, &Wrapper::default()).unwrap();
        (store, wire, id.device.device_id(), pending.new_id())
    }

    fn with_wrapper(wire: &WireStore, f: impl FnOnce(&mut Wrapper)) {
        let mut st = load(wire).unwrap().unwrap();
        f(&mut st.wrap);
        save(wire, &st.core, &st.wrap).unwrap();
    }

    /// The wrapper keeps what it does not know (PR 3's journal), writes
    /// nothing for an unset marker, and what it writes is what the marks
    /// reader of PR 1 reads.
    #[test]
    fn the_wrapper_keeps_unknown_fields_and_the_marks_reader_agrees() {
        let text =
            r#"{"serving_stopped":true,"future_field":[{"old":"x"}],"final_check_passed":true}"#;
        let w: Wrapper = serde_json::from_str(text).unwrap();
        assert!(w.serving_stopped && w.final_check_passed && !w.old_session_closed);
        let back: Value = serde_json::from_str(&w.text().unwrap()).unwrap();
        assert_eq!(back["future_field"][0]["old"], "x");
        assert_eq!(back.as_object().unwrap().len(), 3, "{back}");
        let wire = WireStore::open_in_memory().unwrap();
        let mut w = w;
        w.old_session_closed = true;
        wire.set_meta(rotation_marks::META_KEY, &w.text().unwrap())
            .unwrap();
        let marks = rotation_marks::read(&wire).unwrap();
        assert!(marks.serving_stopped && marks.old_session_closed);
        // A marker that is not a boolean is not read (fail closed).
        assert!(serde_json::from_str::<Wrapper>(r#"{"old_session_closed":1}"#).is_err());
    }

    /// 6e at start (E2): the pending key is promoted before the identity is
    /// loaded only with `wipe_done` or `wipe_failed`, never before; and a
    /// row that says the wipe ran without the two marks before it refuses.
    #[test]
    fn a_start_promotes_first_only_after_the_wipe_was_done_or_failed() {
        for (mark, promotes) in [
            ("", false),
            ("old_session_closed", false),
            ("wipe_sent", false),
            ("wipe_done", true),
            ("wipe_failed", true),
        ] {
            let (store, wire, old, new) = started();
            with_wrapper(&wire, |w| {
                if !mark.is_empty() {
                    w.final_check_passed = true;
                    w.old_session_closed = true;
                }
                match mark {
                    "wipe_sent" => w.wipe_sent = true,
                    "wipe_done" => {
                        w.wipe_sent = true;
                        w.wipe_done = true;
                    }
                    "wipe_failed" => {
                        w.wipe_sent = true;
                        w.wipe_failed = true;
                    }
                    _ => {}
                }
            });
            promote_first_at_start(&wire, &store, t0().plus_seconds(10)).unwrap();
            let stored = DeviceIdentity::stored_device_id(&store).unwrap().unwrap();
            assert_eq!(stored, if promotes { new } else { old }, "{mark:?}");
        }
    }

    /// Each of the two conditions on its own: a wipe recorded without the
    /// final check, or without the closed session, is not promoted on.
    #[test]
    fn a_start_never_promotes_on_a_wipe_recorded_without_one_of_the_two_marks() {
        for (check, closed) in [(false, true), (true, false), (false, false)] {
            let (store, wire, old, _new) = started();
            with_wrapper(&wire, |w| {
                w.final_check_passed = check;
                w.old_session_closed = closed;
                w.wipe_sent = true;
                w.wipe_done = true;
            });
            assert!(promote_first_at_start(&wire, &store, t0().plus_seconds(10)).is_err());
            let stored = DeviceIdentity::stored_device_id(&store).unwrap().unwrap();
            assert_eq!(stored, old, "{check} {closed}");
        }
    }

    /// No rotation row: nothing happens. A row that cannot be read refuses.
    #[test]
    fn a_start_without_a_rotation_changes_nothing_and_a_broken_row_refuses() {
        let store = MemoryKeyStore::default();
        let (id, _) = DeviceIdentity::load_or_create(&store, t0()).unwrap();
        let wire = WireStore::open_in_memory().unwrap();
        promote_first_at_start(&wire, &store, t0()).unwrap();
        assert_eq!(
            DeviceIdentity::stored_device_id(&store).unwrap().unwrap(),
            id.device.device_id()
        );
        wire.set_meta(CORE_KEY, "garbage").unwrap();
        assert!(promote_first_at_start(&wire, &store, t0()).is_err());
    }

    /// A promotion that is already done is not done twice, and a pending
    /// key of another rotation is not promoted.
    #[test]
    fn a_start_after_the_promotion_and_a_foreign_pending_key_do_nothing() {
        let (store, wire, _old, new) = started();
        with_wrapper(&wire, |w| {
            w.final_check_passed = true;
            w.old_session_closed = true;
            w.wipe_done = true;
        });
        promote_first_at_start(&wire, &store, t0().plus_seconds(10)).unwrap();
        promote_first_at_start(&wire, &store, t0().plus_seconds(11)).unwrap();
        assert_eq!(
            DeviceIdentity::stored_device_id(&store).unwrap().unwrap(),
            new
        );
        // Another rotation's state against a store whose pending key is not
        // its own: left alone.
        let (store2, _wire2, old2, _new2) = started();
        let (_s3, wire3, _o3, _n3) = started();
        with_wrapper(&wire3, |w| {
            w.final_check_passed = true;
            w.old_session_closed = true;
            w.wipe_done = true;
        });
        promote_first_at_start(&wire3, &store2, t0().plus_seconds(10)).unwrap();
        assert_eq!(
            DeviceIdentity::stored_device_id(&store2).unwrap().unwrap(),
            old2
        );
    }

    /// No key material in what the status says: IDs and markers only.
    #[test]
    fn the_status_is_ids_and_markers_only() {
        let w = Wrapper {
            wipe_failed: true,
            ..Wrapper::default()
        };
        let text = format!("{w:?} {}", serde_json::to_string(&w).unwrap());
        assert!(!text.to_lowercase().contains("seed"));
        assert!(!text.to_lowercase().contains("secret"));
    }

    /// A start with the switch marks set whose key store has neither the
    /// pending key nor the new key refuses (a damaged key store would let
    /// the old ID sign in).
    #[test]
    fn a_start_refuses_a_damaged_key_store_after_the_session_closed() {
        let (_store, wire, _old, _new) = started();
        with_wrapper(&wire, |w| {
            w.final_check_passed = true;
            w.old_session_closed = true;
        });
        // A key store with an identity and nothing else.
        let damaged = MemoryKeyStore::default();
        let _ = DeviceIdentity::load_or_create(&damaged, t0()).unwrap();
        assert!(promote_first_at_start(&wire, &damaged, t0().plus_seconds(10)).is_err());
        // The same marks with the pending key there are fine.
        let (store, wire2, _o, _n) = started();
        with_wrapper(&wire2, |w| {
            w.final_check_passed = true;
            w.old_session_closed = true;
        });
        promote_first_at_start(&wire2, &store, t0().plus_seconds(10)).unwrap();
    }
}
