//! A rotating **its own** device key (#220), the client flow of
//! [pairing.md § Key rotation](../../../../docs/protocol/pairing.md#key-rotation)
//! on top of the core's state machine
//! ([`OwnRotation`](batonly_core::pairing::own_rotation::OwnRotation)) and
//! pending key ([`DeviceIdentity::begin_rotation`]).
//!
//! The user starts it ([`Requester::rotate_own_key`]); nothing starts one
//! by itself. The steps, each resumable after a kill at any point:
//!
//! 1. **Start**: with no pairing session running on this data directory
//!    (its pairing lock is taken for the step; A's own requester lock is
//!    held by this process), the new device key is made as the key store's
//!    pending key, its `at` checked against the relay's clock and the key
//!    ring (strictly after the newest time in it), and the state stored in
//!    A's store ([`OWN_ROTATION`]).
//! 2. **Register**: a session authenticated as the new ID (pull mode, so
//!    nothing is delivered on it) makes its mailbox. A relay that refuses
//!    the new device stops the rotation here: nothing was sent.
//! 3. **Allow**: `peers.allow` of every peer under the new ID, on that
//!    session. A peer whose pin can't be read, names another device, can't
//!    be sealed to, or is gone without the user unpairing it, **holds the
//!    whole rotation**; only the user lets it go on, by unpairing it
//!    ([`Requester::unpair`] calls the core's `forget_peer`) or by
//!    choosing to stop waiting for it ([`Requester::rotation_exclude_peer`]).
//! 4. **Queue**: the pending key is marked sent in the key store, then the
//!    `identity.update {"rotate": …}` is queued once per peer, from the old
//!    key, with the state (the peer marked queued and the outbox row
//!    named) in **the same transaction** as the outbox entry.
//! 5. **Wait for the relay**: the rotation rows go out with the outbox's
//!    pushes on the old-ID session ([`Requester::flush`]), the same sealed
//!    bytes (sealed again only to stay inside the relay's time window,
//!    same envelope ID) with the outbox's backoff, until the relay accepts
//!    each. They are never dropped by the outbox's give-up rules. An
//!    acceptance is recorded with the row's removal in one transaction. A
//!    `relay.not_allowed` is unknown (the core's `OldIdRefusedUnknown`):
//!    shown, never counted as accepted or as failed. An acceptance lost to
//!    a kill is usually recorded on the next push all the same: the relay
//!    answers the same envelope `ok` as a duplicate while it remembers it
//!    (until an hour after the peer acked it), even once the peer took the
//!    old ID off its allowlist; after that the push is refused, and the
//!    peer waits for the user's choice.
//! 6. **Promote**, only once the relay accepted the push to every peer not
//!    excluded. The old ID's mailbox is drained first: a sync until nothing
//!    arrives for a moment (a peer sending more often than that keeps the
//!    sync going, and the promotion waits until it pauses), then `fetch`
//!    on the same connection until the
//!    relay answers that nothing waits for the old ID (no items and no
//!    `more`); what it returns is received and acked like any delivery.
//!    Then the pairing lock is taken, and **under it** the state and the
//!    pins are read again and the promotion goes ahead only if every peer
//!    is still accepted (a device paired meanwhile is allowed and sent the
//!    rotation first). The key store promotes the pending key and removes
//!    the old device key (overwrite best effort), this process takes the
//!    new identity, and every outbox row the old ID sealed is dropped (the
//!    kept rotation envelopes without a word; any other as a row given up,
//!    cause `rotated`: a task request never pushed ends `undelivered`, a
//!    Mode 3 request a push of which got no answer ends `send_abandoned`
//!    with a cancel by its message ID). The open tasks to every peer of
//!    the rotation end `CANCELED peer_key_rotated` (`by: "self"`): the peer
//!    ends them on its side when it applies the rotation, and its answers
//!    would go to the old ID. Re-sealing queued work under the new key
//!    instead is a possible follow-up (#646), not built: the user sends it
//!    again once the peer has re-checked the new key. The caller
//!    reconnects ([`OwnRotationView::reconnect`]); other Batonly programs on
//!    this directory load the new identity when they start: none can run
//!    meanwhile (A's requester lock is held by this process; a pairing
//!    session holds the pairing lock for its whole run, so promotion waits
//!    for it, and pairing refuses to start while the pending key is marked
//!    sent). Mail that reaches the old ID after the drain (a peer that has
//!    not applied the rotation yet, in the moment before promotion) is
//!    never read: such a peer learns the new key from the rotation, or is
//!    cut off.
//! 7. **Probe**: after promotion, `identity.update {"enc_key": <the
//!    statement the rotation carried>}` from the new ID, once per peer the
//!    rotation was queued for, until the relay takes it; tried again at
//!    most once an hour, and once at each start of the app (but not within
//!    5 minutes of the last), for 14 days after promotion (by this
//!    computer's clock: a clock set back pauses them, one set forward ends
//!    them early). A peer allowlists the new ID when it applies the
//!    rotation, so the relay's `ok` shows that it took the new key
//!    (`NewIdPushAccepted`, [`OwnRotationPeer::applied`]); a refusal is
//!    unknown. The peer only logs the statement as not newer: a probe
//!    changes no pin, mark or grant, here or there. That the peer's
//!    **user re-checked** the new key shows only when the peer speaks to
//!    it (the first valid envelope from it to the new key, `PeerSpoke`,
//!    [`OwnRotationPeer::rechecked`]); until then, and for at most the 14
//!    days, the app shows it waiting to re-check.
//!
//! Nothing here reads or writes a pair record's own-device mark, the
//! own-device confirmation records or history, a grant or a card: this
//! device's pins of its peers do not change (pairing.md § Own devices).
//!
//! A peer the user stopped waiting for that is not known to have taken the
//! rotation is cut off and must pair again, and it **still trusts the old
//! device key**: whoever holds that key can still reach it as this device
//! until its user removes this device there ([`stop_waiting_text`]). A
//! peer the user unpaired after its rotation was queued may have taken the
//! rotation and then dropped the `pair.remove` the old key sealed. For
//! both, a notice stays until the user dismisses it ([`old_key_notices`]):
//! remove this device on that peer.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;

use batonly_core::crypto::{CryptoError, DeviceIdentity, EncKeyStatement};
use batonly_core::log::untrusted;
use batonly_core::pairing::own_rotation::{
    NextStep, OwnRotation, OwnRotationError, PeerPin, PinState, RotationEvent, Unpaired,
};
use batonly_core::types::{DeviceId, Timestamp};
use batonly_relay_client::client::{Client, ClientError};
use batonly_relay_client::frames::{ErrorCode as RelayCode, Mode};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::outbox::{Cause, Refusal, sealed_just_now, sealed_long_ago};
use super::{
    Out, Pusher, Requester, RequesterError, Result, SyncKeys, enc_key, invalid, new_envelope_id,
    now, now_ms,
};
use crate::store::{OutboxEntry, Store};

/// Meta key: this device's own key rotation, while one is under way or
/// waiting for its peers to apply it ([`Stored`]).
pub(super) const OWN_ROTATION: &str = "requester/own_rotation";

/// The probe is tried again at most this often per peer (ms).
pub const PROBE_EVERY_MS: u64 = 60 * 60 * 1000;

/// For this long after promotion (ms) the probe is tried and a peer is
/// shown waiting to re-check; then the rotation's state goes.
pub const PROBE_FOR_MS: u64 = 14 * 24 * 60 * 60 * 1000;

/// The probe at a start is not sent within this long (ms) of the last one
/// (each `batonly` command is a start).
const PROBE_FLOOR_MS: u64 = 5 * 60 * 1000;

/// How many `fetch` rounds the drain before promotion takes at most.
const DRAIN_ROUNDS: usize = 20;

/// Meta key prefix: a peer that may still trust this device's old key, by
/// device ID: `{"name", "why", "at"}` ([`OldKeyNotice`]); kept until the
/// user dismisses it.
const OLD_KEY_NOTICE: &str = "requester/old_key_notice/";

/// How long the drain before promotion waits with nothing arriving before
/// it takes the old mailbox as empty.
#[cfg(not(test))]
const DRAIN_IDLE: Duration = Duration::from_secs(2);
#[cfg(test)]
const DRAIN_IDLE: Duration = Duration::from_millis(300);

/// A rotation's state as stored in A's store: the core's state and what
/// the client keeps beside it. Unknown fields are refused, as by the core.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Stored {
    v: u8,
    pub(super) rotation: OwnRotation,
    /// The relay the new ID registers on (this device's relay).
    relay: String,
    /// The rotation's `enc_key` statement, signed by the new key (public):
    /// the probe's body.
    statement: Value,
    /// The rotation rows in the outbox: envelope ID → peer.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    rows: BTreeMap<String, DeviceId>,
    /// Peers to take off the new ID's allowlist (excluded or unpaired
    /// after they were allowed under it).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    unallow: BTreeSet<DeviceId>,
    /// Peers whose rotation row outlived its lifetime before the relay
    /// took it: it can't be pushed any more.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    expired: BTreeSet<DeviceId>,
    /// When the promotion was recorded here (ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) promoted_ms: Option<u64>,
    /// The probes after promotion, per peer.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    probes: BTreeMap<DeviceId, Probe>,
    /// Peers that spoke to the new key: their user re-checked it.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    spoke: BTreeSet<DeviceId>,
    /// Peers that get an [`OldKeyNotice`] at promotion (excluded, or
    /// unpaired after their rotation was queued), with why and their name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    notices: BTreeMap<DeviceId, PendingNotice>,
}

/// A notice to write at promotion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingNotice {
    why: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}

impl Stored {
    fn new(rotation: OwnRotation, relay: String, statement: Value) -> Self {
        Self {
            v: 1,
            rotation,
            relay,
            statement,
            rows: BTreeMap::new(),
            unallow: BTreeSet::new(),
            expired: BTreeSet::new(),
            promoted_ms: None,
            probes: BTreeMap::new(),
            spoke: BTreeSet::new(),
            notices: BTreeMap::new(),
        }
    }

    /// A state for the identity `old` with the pending key in `ks`, for
    /// tests of what promotion drops.
    #[cfg(test)]
    pub(super) fn for_test(old: &DeviceId, ks: &dyn batonly_core::crypto::KeyStore) -> Self {
        let pending = DeviceIdentity::pending_rotation(ks).unwrap().unwrap();
        let rotation = OwnRotation::start(old, &pending, &[]).unwrap();
        Self::new(rotation, String::new(), pending.enc_key().to_value())
    }
}

/// Why a peer may still trust this device's old key.
pub mod old_key_why {
    /// The user stopped waiting for it during the rotation, and it was not
    /// seen to take the new key.
    pub const EXCLUDED: &str = "excluded";
    /// The user unpaired it after its rotation was queued: it may have
    /// taken the rotation, and then dropped the unpairing the old key
    /// sealed.
    pub const UNPAIRED: &str = "unpaired";
    /// The relay was not known to have taken its rotation when this
    /// device's key changed (the state lost track of it).
    pub const NOT_ACCEPTED: &str = "not_accepted";
}

/// A paired device (or one unpaired during this device's key rotation)
/// that may still list this device under its old key, or under the new one
/// unverified: its user should remove this device there. Kept until the
/// user dismisses it ([`Requester::dismiss_old_key_notice`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OldKeyNotice {
    /// The device's ID.
    pub device_id: String,
    /// Its name as pinned (untrusted: it chose it).
    pub name: Option<String>,
    /// [`old_key_why`].
    pub why: String,
    /// When the rotation was promoted (RFC 3339).
    pub at: String,
    /// The user dismissed it. The record stays (it is the only durable
    /// note that the device may still trust the old key), and is shown
    /// again on request; it goes only when the device is seen to take the
    /// new key.
    #[serde(default)]
    pub dismissed: bool,
}

impl OldKeyNotice {
    /// The CLI's words (the app words it from `why`).
    #[must_use]
    pub fn message(&self) -> String {
        let name = naming(self.name.as_deref(), &self.device_id);
        match self.why.as_str() {
            old_key_why::UNPAIRED => format!(
                "{name} was unpaired while this computer changed its device key; it may still list \
                 this computer. If it does, remove this computer there."
            ),
            _ => still_trusts_old_key_text(self.name.as_deref(), &self.device_id),
        }
    }
}

/// The [`OldKeyNotice`]s in A's store that were not dismissed.
///
/// # Errors
///
/// The store fails.
pub fn old_key_notices(store: &Store) -> Result<Vec<OldKeyNotice>> {
    Ok(old_key_notices_all(store)?
        .into_iter()
        .filter(|n| !n.dismissed)
        .collect())
}

/// Every [`OldKeyNotice`] in A's store, dismissed ones too (`dismissed`).
///
/// # Errors
///
/// The store fails.
pub fn old_key_notices_all(store: &Store) -> Result<Vec<OldKeyNotice>> {
    Ok(store
        .meta_prefixed(OLD_KEY_NOTICE)?
        .into_iter()
        .filter_map(|(k, v)| {
            let v: Value = serde_json::from_str(&v).ok()?;
            Some(OldKeyNotice {
                device_id: k[OLD_KEY_NOTICE.len()..].to_owned(),
                name: v["name"].as_str().map(str::to_owned),
                why: v["why"].as_str()?.to_owned(),
                at: v["at"].as_str().unwrap_or_default().to_owned(),
                dismissed: v["dismissed_ms"].is_u64(),
            })
        })
        .collect())
}

/// How the CLI names a peer: its pinned name in quotes ([`untrusted`]
/// adds them, escaped inside), with its device ID.
fn naming(name: Option<&str>, device_id: &str) -> String {
    match name {
        Some(n) => format!("{} ({device_id})", untrusted(n)),
        None => format!("the device {device_id}"),
    }
}

/// One peer's probe.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Probe {
    /// When it was last queued (ms).
    last_ms: u64,
    /// Its outbox row while it waits there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    row: Option<String>,
}

/// What a row of the outbox is to the rotation ([`Requester::flush`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum RotationRow {
    /// The rotation to this peer, from the old ID (before promotion).
    Rotation(DeviceId),
    /// The probe to this peer, from the new ID (after promotion).
    Probe(DeviceId),
}

/// What [`Requester::push_rotation_row`] did, for the pass.
pub(super) enum RowFlow {
    /// The relay took it.
    Pushed,
    /// Its recipient waits (refused, or paused).
    Held,
    /// Nothing pushed; go on.
    Skip,
    /// End the pass (the connection's or the relay's problem).
    Break,
}

/// Where the rotation is, as the app shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnRotationStep {
    /// The new ID is to authenticate to the relay.
    Register,
    /// Peers are to be allowlisted under the new ID.
    Allow,
    /// A peer holds the rotation: nothing more is sent until its pin can
    /// be used, or the user unpairs it or stops waiting for it.
    Held,
    /// The rotation is to be queued for peers.
    Queue,
    /// Waiting for the relay to accept the push to some peers.
    Waiting,
    /// Every push was accepted: the next resume drains the old mailbox and
    /// promotes.
    Ready,
    /// Promoted: the new key is this device's; peers apply it in their
    /// own time.
    Done,
}

/// One peer of the rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnRotationPeerStatus {
    /// To be allowlisted under the new ID.
    ToAllow,
    /// Its pin can't be used ([`OwnRotationPeer::pin`]): it holds the
    /// rotation.
    Held,
    /// Allowlisted, the rotation not queued yet.
    ToQueue,
    /// Queued; the relay has not accepted the push yet.
    WaitingForRelay,
    /// The relay accepted the push.
    Accepted,
    /// The user chose to stop waiting for it.
    Excluded,
    /// The user unpaired it during the rotation.
    Unpaired,
}

/// What stopping to wait for a peer means, for the confirmation text
/// ([`stop_waiting_text`]). Before promotion nothing can show that a peer
/// took the rotation (a refused re-push is unknown), so there is one
/// meaning: the peer is not known to have taken it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopWaiting {
    /// The peer is not known to have taken the rotation: it may be cut off
    /// (the two then pair again), and it may still trust the old device
    /// key, so its user should remove this device there.
    CutsOff,
}

/// One peer, as [`OwnRotationView`] shows it.
// One flag per fact the app shows, serialised as is.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnRotationPeer {
    /// The peer's device ID.
    pub device_id: String,
    /// Its name as pinned (untrusted: the peer chose it).
    pub name: Option<String>,
    pub status: OwnRotationPeerStatus,
    /// For [`OwnRotationPeerStatus::Held`]: why its pin can't be used
    /// (`unreadable`, `mismatched`, `missing`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<PinState>,
    /// The relay answered a push of the rotation `relay.not_allowed`.
    /// Unknown: not proof that the peer applied it, and not a failure.
    #[serde(default)]
    pub old_id_refused_unknown: bool,
    /// The peer took the new key: the relay accepted the probe from the new
    /// ID (the peer allowlisted it), or the peer spoke to it. Not that its
    /// user re-checked it ([`Self::rechecked`]).
    #[serde(default)]
    pub applied: bool,
    /// The peer spoke to the new key: its user re-checked it (it sends
    /// nothing to an unconfirmed key). Until then, after promotion, it is
    /// "waiting to re-check".
    #[serde(default)]
    pub rechecked: bool,
    /// The rotation row's lifetime ended before the relay took it: it is
    /// not pushed any more; only stopping to wait for the peer ends it.
    #[serde(default)]
    pub expired: bool,
    /// The peer was excluded, or unpaired, without having applied the
    /// rotation: it still trusts the old device key (until its user removes
    /// this device there). Show it with the advice to unpair this device on
    /// that peer.
    #[serde(default)]
    pub still_trusts_old_key: bool,
    /// When the user may stop waiting for it now, what that means (it
    /// decides the confirmation's text); absent when nothing waits for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_waiting: Option<StopWaiting>,
}

/// This device's own key rotation, for the app and the CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnRotationView {
    /// The device ID being replaced.
    pub old_device_id: String,
    /// The new device ID.
    pub new_device_id: String,
    /// The rotation's `at` (RFC 3339).
    pub at: String,
    pub step: OwnRotationStep,
    pub peers: Vec<OwnRotationPeer>,
    /// Whether the rotation can still be thrown away (nothing was sent).
    pub discardable: bool,
    /// This device now has the new identity: drop the relay connection and
    /// connect again (as the new ID) before anything else.
    #[serde(default)]
    pub reconnect: bool,
    /// The relay the rotation runs on: every connection given to
    /// [`Requester::rotation_resume`] must be to it (`rotation_other_relay`
    /// otherwise). Empty only for a pending key whose state was not stored
    /// and no relay is known.
    #[serde(default)]
    pub relay: String,
}

/// The confirmation text for "stop waiting for" the device `device_id`
/// named `name` (its pinned name, untrusted; CLI: the app words it from
/// [`StopWaiting`]).
#[must_use]
pub fn stop_waiting_text(name: Option<&str>, device_id: &str, how: StopWaiting) -> String {
    let who = naming(name, device_id);
    match how {
        StopWaiting::CutsOff => format!(
            "Stop waiting for {who}? It is not known to have taken this computer's new key, so it \
             may be cut off, and the two devices then pair again. It may still trust this \
             computer's old key: whoever has that key could still reach it as this computer until \
             its user removes this computer there. Remove this computer on {who}."
        ),
    }
}

/// What a peer that may still trust the old key means (CLI; the app words
/// it from [`OwnRotationPeer::still_trusts_old_key`]).
#[must_use]
pub fn still_trusts_old_key_text(name: Option<&str>, device_id: &str) -> String {
    let who = naming(name, device_id);
    format!(
        "{who} is not known to have taken this computer's new key and may still trust the old \
         one: whoever has the old key could still reach it as this computer. Remove this computer \
         on {who}; pair the two again if you still want them paired."
    )
}

/// The client's error for a core refusal.
fn core_error(e: &OwnRotationError) -> RequesterError {
    match e {
        OwnRotationError::Crypto(c) => crypto_error(c),
        other => invalid(format!("device key rotation: {other}")),
    }
}

/// The client's error for a key store refusal, coded where the user can do
/// something about it (ui-contract.md § 2.12.1).
fn crypto_error(e: &CryptoError) -> RequesterError {
    let coded = |code: &'static str, message: String| RequesterError::Coded {
        code,
        params: Map::new(),
        message,
    };
    match e {
        CryptoError::ClockBehind => coded(
            "rotation_clock_behind",
            "this computer's clock is not after the newest time in its encryption keys; check the clock, or wait until that time has passed, and try again".into(),
        ),
        CryptoError::ClockAhead => coded(
            "rotation_clock_ahead",
            "this computer's clock is more than 5 minutes ahead of the relay's; set the clock right and try again".into(),
        ),
        CryptoError::RotationTooLarge => coded(
            "rotation_too_large",
            "the key store can't hold the identity after the rotation; try again after the old encryption keys expire".into(),
        ),
        CryptoError::RotationCleanup(cause) => coded(
            "rotation_cleanup",
            format!("the previous device key rotation is not cleaned up yet: {cause}"),
        ),
        other => invalid(format!("device key rotation: {other}")),
    }
}

/// The client's flow can be stopped at named points in tests, as by a kill.
#[cfg(test)]
pub(super) mod crash {
    use std::cell::Cell;

    thread_local! {
        static AT: Cell<Option<&'static str>> = const { Cell::new(None) };
    }

    /// Stop at `point` (once).
    pub(crate) fn at(point: &'static str) {
        AT.with(|c| c.set(Some(point)));
    }

    pub(super) fn point(name: &'static str) -> super::Result<()> {
        if AT.with(|c| c.get() == Some(name)) {
            AT.with(|c| c.set(None));
            return Err(super::invalid(format!("test crash at {name}")));
        }
        Ok(())
    }
}

#[cfg(test)]
use crash::point as crash_point;
#[cfg(not(test))]
#[allow(clippy::unnecessary_wraps)]
fn crash_point(_: &'static str) -> Result<()> {
    Ok(())
}

/// What one process remembers of the probes: the peers probed since it
/// started (each is probed once at every start, then at most hourly).
#[derive(Debug, Default)]
pub(super) struct RotationMem {
    probed: BTreeSet<DeviceId>,
}

/// The device IDs named by the pin files in `<data dir>/peers`, readable or
/// not. A folder that can't be listed is an error: a pin it may hold is not
/// "not paired".
fn pin_file_ids(root: &std::path::Path) -> Result<Vec<DeviceId>> {
    let dir = root.join("peers");
    let entries = match std::fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(invalid(format!(
                "the paired devices in {} can't be listed ({e}); nothing was changed",
                dir.display()
            )));
        }
    };
    let mut out = Vec::new();
    for e in entries {
        let e = e.map_err(|e| {
            invalid(format!(
                "the paired devices in {} can't be listed ({e}); nothing was changed",
                dir.display()
            ))
        })?;
        let path = e.path();
        if path.extension().and_then(|x| x.to_str()) != Some("json") {
            continue;
        }
        if let Some(id) = path
            .file_stem()
            .and_then(|s| s.to_str())
            .and_then(|s| s.parse::<DeviceId>().ok())
        {
            out.push(id);
        }
    }
    Ok(out)
}

/// The sender of a sealed envelope, from its header.
fn sealed_by(bytes: &[u8]) -> Option<DeviceId> {
    serde_json::from_slice::<Value>(bytes)
        .ok()?
        .pointer("/h/from")?
        .as_str()?
        .parse()
        .ok()
}

impl Requester {
    /// The stored rotation, if any.
    ///
    /// # Errors
    ///
    /// The store fails, or the stored state can't be read.
    pub(super) fn own_rotation_state(&self) -> Result<Option<Stored>> {
        let Some(text) = self.store.meta(OWN_ROTATION)? else {
            return Ok(None);
        };
        let st: Stored = serde_json::from_str(&text)
            .map_err(|e| invalid(format!("the stored device key rotation can't be read: {e}")))?;
        if st.v != 1 {
            return Err(invalid(
                "the stored device key rotation was written by another version of Batonly",
            ));
        }
        Ok(Some(st))
    }

    pub(super) fn save_rotation(&self, st: &Stored) -> Result<()> {
        self.store.set_meta(OWN_ROTATION, &stored_text(st)?)?;
        Ok(())
    }

    /// Whether this process holds the rotation's new identity.
    fn rotation_promoted(&self, st: &Stored) -> bool {
        &self.device_id() == st.rotation.new_id()
    }

    /// Whether `st` is a rotation that was never sent and whose pending
    /// key is gone from the key store (a discard cut short, or a key store
    /// replaced): nothing is left to carry out or protect.
    fn rotation_stale(&self, st: &Stored) -> Result<bool> {
        if self.rotation_promoted(st) || st.rotation.check_discard().is_err() {
            return Ok(false);
        }
        let ks = self.dir.key_store()?;
        let pending = DeviceIdentity::pending_rotation(&ks).map_err(|e| crypto_error(&e))?;
        // Another rotation's pending key (sent or not) is not this state's:
        // the state goes, and one rebuilt for that key takes over.
        Ok(pending.is_none_or(|p| &p.new_id() != st.rotation.new_id()))
    }

    /// The stored rotation, with a stale one ([`Self::rotation_stale`])
    /// removed first.
    fn live_rotation_state(&self) -> Result<Option<Stored>> {
        let Some(st) = self.own_rotation_state()? else {
            return Ok(None);
        };
        if self.rotation_stale(&st)? {
            batonly_core::elog!(
                "batonly: removed a device key rotation that was never sent and whose new key is gone"
            );
            self.store.delete_meta(OWN_ROTATION)?;
            return Ok(None);
        }
        Ok(Some(st))
    }

    /// How each peer's pin reads now, as the core needs it: every loaded
    /// peer (one whose key can't be sealed to counts as unreadable), and
    /// every pin file that isn't loaded and isn't being forgotten. A peer
    /// the rotation knows with no pin at all is left out (the core holds
    /// it as missing).
    ///
    /// # Errors
    ///
    /// The peers folder can't be listed, or the store fails.
    fn rotation_pins(&self) -> Result<Vec<PeerPin>> {
        let retiring = self.retiring()?;
        let mut pins: Vec<PeerPin> = self
            .peers
            .iter()
            .map(|(id, rec)| PeerPin {
                peer: id.clone(),
                state: if rec.enc_key_invalid() {
                    PinState::Unreadable
                } else {
                    PinState::Readable
                },
            })
            .collect();
        for id in pin_file_ids(self.dir.root())? {
            if self.peers.contains_key(&id) || retiring.contains(&id) {
                continue;
            }
            let state = match self.dir.load_peer(&id) {
                // Gone since it was listed (an unpairing).
                Ok(None) => continue,
                // Reads but isn't loaded: written just now (the next
                // resume loads it), or its folder couldn't be listed.
                Ok(Some(s)) if s.record.device_id == id => PinState::Unreadable,
                Ok(Some(_)) => PinState::Mismatched,
                Err(_) => PinState::Unreadable,
            };
            pins.push(PeerPin { peer: id, state });
        }
        pins.sort_by(|a, b| a.peer.as_str().cmp(b.peer.as_str()));
        Ok(pins)
    }

    /// The rotation as the app shows it.
    fn rotation_view(&self, st: &Stored, reconnect: bool) -> Result<OwnRotationView> {
        let r = &st.rotation;
        let promoted = self.rotation_promoted(st);
        let pins = if promoted {
            Vec::new()
        } else {
            self.rotation_pins()?
        };
        let next = r.next(&pins);
        let held: HashMap<DeviceId, PinState> = match &next {
            NextStep::Hold(h) => h.iter().map(|p| (p.peer.clone(), p.state)).collect(),
            _ => HashMap::new(),
        };
        let step = if promoted {
            OwnRotationStep::Done
        } else {
            match next {
                NextStep::Register => OwnRotationStep::Register,
                NextStep::Allow(_) => OwnRotationStep::Allow,
                NextStep::Hold(_) => OwnRotationStep::Held,
                NextStep::Queue(_) => OwnRotationStep::Queue,
                NextStep::AwaitAccepted(_) => OwnRotationStep::Waiting,
                NextStep::Promote => OwnRotationStep::Ready,
                NextStep::Done => OwnRotationStep::Done,
            }
        };
        let mut ids: BTreeSet<DeviceId> = r.peers().keys().cloned().collect();
        ids.extend(r.excluded().iter().cloned());
        ids.extend(r.unpaired().iter().cloned());
        if !promoted {
            ids.extend(pins.iter().map(|p| p.peer.clone()));
        }
        let mut peers = Vec::new();
        for id in ids {
            let progress = r.peers().get(&id).copied().unwrap_or_default();
            let applied = progress.applied;
            let excluded = r.excluded().contains(&id);
            let unpaired = r.unpaired().contains(&id);
            let status = if unpaired {
                OwnRotationPeerStatus::Unpaired
            } else if excluded {
                OwnRotationPeerStatus::Excluded
            } else if held.contains_key(&id) {
                OwnRotationPeerStatus::Held
            } else if !progress.allowed {
                OwnRotationPeerStatus::ToAllow
            } else if !progress.queued {
                OwnRotationPeerStatus::ToQueue
            } else if !progress.accepted {
                OwnRotationPeerStatus::WaitingForRelay
            } else {
                OwnRotationPeerStatus::Accepted
            };
            // Something waits for it, and only the user can end that.
            let waits = !promoted
                && matches!(
                    status,
                    OwnRotationPeerStatus::Held | OwnRotationPeerStatus::WaitingForRelay
                );
            let stop_waiting = waits.then_some(StopWaiting::CutsOff);
            peers.push(OwnRotationPeer {
                device_id: id.as_str().to_owned(),
                name: self
                    .peers
                    .get(&id)
                    .and_then(|p| p.name.as_deref().and_then(crate::cards::clean_device_name)),
                status,
                pin: held.get(&id).copied(),
                old_id_refused_unknown: progress.old_id_refused_unknown,
                applied,
                rechecked: st.spoke.contains(&id),
                expired: st.expired.contains(&id),
                still_trusts_old_key: (excluded && !applied)
                    || (unpaired && st.notices.contains_key(&id)),
                stop_waiting,
            });
        }
        // Nothing queued, and the key store's pending key (if it is still
        // there) not marked sent.
        let discardable = !promoted
            && r.check_discard().is_ok()
            && self
                .dir
                .key_store()
                .is_ok_and(|ks| match DeviceIdentity::pending_rotation(&ks) {
                    Ok(Some(p)) => &p.new_id() != r.new_id() || !p.sent(),
                    Ok(None) => true,
                    Err(_) => false,
                });
        Ok(OwnRotationView {
            old_device_id: r.old().as_str().to_owned(),
            new_device_id: r.new_id().as_str().to_owned(),
            at: r.at().to_string(),
            step,
            peers,
            discardable,
            reconnect,
            relay: st.relay.clone(),
        })
    }

    /// This device's own key rotation, if one is under way, or promoted and
    /// still waiting for peers to apply it. A pending key in the key store
    /// whose state was not stored yet (stopped right after it was made)
    /// shows as a rotation about to register.
    ///
    /// # Errors
    ///
    /// The store, the key store or the peers folder fails, or the stored
    /// state doesn't belong to this device's keys.
    pub fn rotation_status(&self) -> Result<Option<OwnRotationView>> {
        let st = match self.live_rotation_state()? {
            Some(st) => st,
            None => match self.rebuilt_rotation(self.any_relay().unwrap_or_default())? {
                Some(st) => st,
                None => return Ok(None),
            },
        };
        Ok(Some(self.rotation_view(&st, false)?))
    }

    /// A state for a pending key whose state is not stored (the run that
    /// made it stopped before storing it, or the store was replaced): a
    /// fresh start for it, not stored. `relay`: the relay to register on.
    fn rebuilt_rotation(&self, relay: String) -> Result<Option<Stored>> {
        let ks = self.dir.key_store()?;
        let Some(pending) = DeviceIdentity::pending_rotation(&ks).map_err(|e| crypto_error(&e))?
        else {
            return Ok(None);
        };
        let rotation = OwnRotation::start(&self.device_id(), &pending, &self.rotation_pins()?)
            .map_err(|e| core_error(&e))?;
        Ok(Some(Stored::new(
            rotation,
            relay,
            pending.enc_key().to_value(),
        )))
    }

    /// Refuse (`rotation_other_relay`) when a paired device uses another
    /// relay than `relay`: the new ID registers on one relay only.
    fn check_one_relay(&self, relay: &str) -> Result<()> {
        if let Some(other) = self.peers.values().find(|p| p.relay != relay) {
            let mut params = Map::new();
            params.insert("device_id".into(), json!(other.device_id.as_str()));
            return Err(RequesterError::Coded {
                code: "rotation_other_relay",
                params,
                message: format!(
                    "{} uses another relay ({}); a device key rotation needs every paired device on one relay",
                    other.device_id,
                    untrusted(&other.relay)
                ),
            });
        }
        Ok(())
    }

    /// Refuse (`rotation_other_relay`, `params.relay`: the rotation's)
    /// a connection that is not to `relay`, the rotation's relay, before
    /// anything is sent over it: the old ID's pushes and the probes must
    /// reach the relay the peers and the new ID use.
    fn check_client_relay(client: &Client, relay: &str) -> Result<()> {
        if client.url() == relay {
            return Ok(());
        }
        let mut params = Map::new();
        params.insert("relay".into(), json!(relay));
        Err(RequesterError::Coded {
            code: "rotation_other_relay",
            params,
            message: format!(
                "this connection is to another relay ({}) than the device key rotation's ({}); nothing was sent",
                untrusted(client.url()),
                untrusted(relay)
            ),
        })
    }

    /// This data directory's pairing lock, or `rotation_pairing_running`.
    fn pairing_lock(&self) -> Result<batonly_relay_client::device_dir::PairingGuard> {
        self.dir.pairing_guard().map_err(|_| RequesterError::Coded {
            code: "rotation_pairing_running",
            params: Map::new(),
            message:
                "a pairing session is running on this computer; finish it first, then try again"
                    .into(),
        })
    }

    /// Start rotating this device's own device key (pairing.md § Key
    /// rotation; the user's choice, after a suspected compromise): make the
    /// new key as the key store's pending key and store the rotation. Then
    /// [`Self::rotation_resume`] carries it out. With a rotation already
    /// under way, it is returned as it is.
    ///
    /// `client`: a connection to `relay` as this device (its clock is the
    /// relay's: the rotation's `at` may be at most 5 minutes after it).
    /// `relay`: this device's relay, which every paired device uses.
    ///
    /// # Errors
    ///
    /// A pairing session runs on this data directory; `client` is not this
    /// device's connection; a paired device uses another relay; the peers
    /// folder can't be listed; the clock is behind the newest encryption
    /// key (`rotation_clock_behind`) or ahead of the relay's
    /// (`rotation_clock_ahead`); the key store can't hold the result
    /// (`rotation_too_large`) or still holds the last rotation's leftover
    /// (`rotation_cleanup`). Nothing is changed then.
    pub fn rotate_own_key(&mut self, client: &Client, relay: &str) -> Result<OwnRotationView> {
        if let Some(st) = self.live_rotation_state()? {
            // One under way (or promoted and recorded, still waiting for
            // peers to apply it, which a new rotation replaces).
            if !self.rotation_promoted(&st) || st.promoted_ms.is_none() {
                return self.rotation_view(&st, false);
            }
        }
        if client.device() != &self.device_id() {
            return Err(invalid(
                "the relay connection is not this device's; connect again",
            ));
        }
        Self::check_client_relay(client, relay)?;
        self.check_one_relay(relay)?;
        // No pairing session on this directory while the key store changes.
        let _guard = self.pairing_lock()?;
        let pins = self.rotation_pins()?;
        let ks = self.dir.key_store()?;
        let relay_now = Timestamp::from_unix_millis(client.relay_now_ms());
        let pending = DeviceIdentity::begin_rotation(&ks, now(), relay_now).map_err(|e| {
            if matches!(e, CryptoError::ClockBehind) {
                let until = self.identity.enc_keys.newest_time();
                let mut params = Map::new();
                params.insert("until".into(), json!(until.to_string()));
                return RequesterError::Coded {
                    code: "rotation_clock_behind",
                    params,
                    message: format!(
                        "this computer's clock is not after {until}, the newest time in its encryption keys; check the clock, or wait until that time has passed, and try again"
                    ),
                };
            }
            crypto_error(&e)
        })?;
        crash_point("started")?;
        let rotation =
            OwnRotation::start(&self.device_id(), &pending, &pins).map_err(|e| core_error(&e))?;
        let st = Stored::new(rotation, relay.to_owned(), pending.enc_key().to_value());
        self.save_rotation(&st)?;
        self.rotation_view(&st, false)
    }

    /// Carry the rotation on as far as it can go now, over `client` (this
    /// device's connection): register the new ID, allowlist the peers under
    /// it, queue the rotation, push it, and once the relay accepted every
    /// push, drain the old mailbox and promote. After promotion
    /// ([`OwnRotationView::reconnect`]) the caller connects again, as the
    /// new ID, and calls this again: the probes go out then. Safe to call
    /// at any time, again after a failure or a kill.
    ///
    /// # Errors
    ///
    /// No rotation; the relay refused a step (the new device, a
    /// `peers.allow`) or the connection failed; the store or key store
    /// failed; a pairing session holds the data directory at promotion.
    /// Whatever was done is kept, and the next call goes on from there.
    pub async fn rotation_resume(&mut self, client: &mut Client) -> Result<OwnRotationView> {
        let mut st = if let Some(st) = self.live_rotation_state()? {
            st
        } else {
            let relay = self
                .any_relay()
                .ok_or_else(|| invalid("no relay is known for this device"))?;
            let st = self
                .rebuilt_rotation(relay)?
                .ok_or_else(|| invalid("no device key rotation is under way"))?;
            self.save_rotation(&st)?;
            st
        };
        // Only over a connection to the rotation's relay, before anything.
        Self::check_client_relay(client, &st.relay)?;
        let ks = self.dir.key_store()?;
        let pending = DeviceIdentity::pending_rotation(&ks).map_err(|e| crypto_error(&e))?;
        st.rotation
            .check_keys(&self.device_id(), pending.as_ref())
            .map_err(|e| core_error(&e))?;
        if self.rotation_promoted(&st) {
            self.after_promotion(&mut st)?;
            if client.device() != &self.device_id() {
                return self.rotation_view(&st, true);
            }
            // Allowlist removals a relay error left: on this session, now
            // the new ID's own.
            for peer in st.unallow.clone() {
                match client.peers_remove(&peer).await {
                    Ok(()) => {
                        st.unallow.remove(&peer);
                        self.save_rotation(&st)?;
                    }
                    Err(ClientError::Relay { message, .. }) => batonly_core::elog!(
                        "batonly: taking {peer} off this device's allowlist: {}; trying again later",
                        untrusted(&message)
                    ),
                    Err(e) => return Err(e.into()),
                }
            }
            self.queue_probes(&mut st)?;
            Box::pin(self.flush(client)).await?;
            let latest = self.own_rotation_state()?.unwrap_or(st);
            return self.rotation_view(&latest, false);
        }
        if client.device() != &self.device_id() {
            return Err(invalid(
                "the relay connection is not this device's; connect again",
            ));
        }
        // Pins that read but weren't loaded yet are loaded first.
        self.reload_peers()?;
        self.check_one_relay(&st.relay)?;
        let mut new_session: Option<Client> = None;
        let result = Box::pin(self.rotation_steps(client, &mut st, &mut new_session)).await;
        if let Some(c) = new_session {
            c.close().await;
        }
        result
    }

    /// The steps of [`Self::rotation_resume`] before promotion, and the
    /// promotion. `new_session`: the session as the new ID, opened when a
    /// step needs it.
    async fn rotation_steps(
        &mut self,
        client: &mut Client,
        st: &mut Stored,
        new_session: &mut Option<Client>,
    ) -> Result<OwnRotationView> {
        loop {
            let pins = self.rotation_pins()?;
            match st.rotation.next(&pins) {
                NextStep::Register => {
                    let c = self.connect_new_id(st).await?;
                    crash_point("registered")?;
                    *new_session = Some(c);
                    self.record(st, RotationEvent::Registered, &pins)?;
                }
                NextStep::Allow(peers) => {
                    for peer in peers {
                        // The new key of a key change not re-checked yet
                        // gets no place on the new ID's allowlist now
                        // (#958): it is allowed there once its re-check
                        // starts or matches. Recorded as done, so the
                        // rotation goes on.
                        if self.hold_allow(&peer, st.rotation.new_id())? {
                            self.record(st, RotationEvent::Allowed(peer), &pins)?;
                            continue;
                        }
                        let c = self.new_session(st, new_session).await?;
                        c.peers_allow(&peer).await?;
                        crash_point("allowed")?;
                        self.record(st, RotationEvent::Allowed(peer), &pins)?;
                    }
                }
                NextStep::Hold(_) => {
                    self.unallow(st, new_session).await?;
                    return self.rotation_view(st, false);
                }
                NextStep::Queue(peers) => {
                    let ks = self.dir.key_store()?;
                    let pending = st.rotation.mark_sent(&ks).map_err(|e| core_error(&e))?;
                    crash_point("marked")?;
                    let body = st
                        .rotation
                        .update_body(&self.identity.device, &pending)
                        .map_err(|e| core_error(&e))?;
                    for peer in peers {
                        self.queue_rotation(st, &peer, &body, &pins)?;
                        crash_point("queued")?;
                    }
                }
                NextStep::AwaitAccepted(_) => {
                    self.unallow(st, new_session).await?;
                    Box::pin(self.flush(client)).await?;
                    *st = self
                        .own_rotation_state()?
                        .ok_or_else(|| invalid("the device key rotation was removed"))?;
                    if matches!(st.rotation.next(&pins), NextStep::AwaitAccepted(_)) {
                        return self.rotation_view(st, false);
                    }
                }
                NextStep::Promote => {
                    self.unallow(st, new_session).await?;
                    if let Some(c) = new_session.take() {
                        c.close().await;
                    }
                    // The old mailbox is read to the end first: once the
                    // old key is gone, nothing there can be opened or
                    // fetched (a `pair.remove` sent meanwhile, say).
                    Box::pin(self.sync_with(client, DRAIN_IDLE, SyncKeys::Off, |_| false, |_| {}))
                        .await?;
                    if !self.outbox.is_caught_up(&client.hello().nonce)
                        || self.holding()
                        || !Box::pin(self.drain_old_mailbox(client)).await?
                    {
                        return self.rotation_view(st, false);
                    }
                    if !self.promote_own_key(st)? {
                        continue;
                    }
                    return self.rotation_view(st, true);
                }
                NextStep::Done => {
                    // The key store's identity is the new one but this
                    // process holds the old one: another process promoted.
                    return Err(invalid(
                        "this device's key changed in another program; open Batonly again",
                    ));
                }
            }
        }
    }

    /// Record `event` in the stored state.
    fn record(&self, st: &mut Stored, event: RotationEvent, pins: &[PeerPin]) -> Result<()> {
        st.rotation
            .record(event, pins)
            .map_err(|e| core_error(&e))?;
        self.save_rotation(st)
    }

    /// A session as the new ID (pull mode: nothing is delivered on it).
    /// The relay's first `auth` of a device makes its mailbox.
    async fn connect_new_id(&self, st: &Stored) -> Result<Client> {
        let ks = self.dir.key_store()?;
        let pending = DeviceIdentity::pending_rotation(&ks)
            .map_err(|e| crypto_error(&e))?
            .filter(|p| &p.new_id() == st.rotation.new_id())
            .ok_or_else(|| invalid("the rotation's new key is not in the key store"))?;
        let mut opts = self.client_opts.clone();
        opts.mode = Mode::Pull;
        let (c, _) = Client::connect(&st.relay, pending.identity.device.signing_key(), &opts)
            .await
            .map_err(|e| {
                if e.code().is_some() {
                    batonly_core::elog!(
                        "batonly: the relay refused this device's new key ({}); nothing was sent, try again later",
                        untrusted(&e.to_string())
                    );
                }
                RequesterError::Relay(e)
            })?;
        Ok(c)
    }

    /// The session as the new ID, opened if need be.
    async fn new_session<'a>(
        &self,
        st: &Stored,
        session: &'a mut Option<Client>,
    ) -> Result<&'a mut Client> {
        if session.is_none() {
            *session = Some(self.connect_new_id(st).await?);
        }
        Ok(session.as_mut().expect("just set"))
    }

    /// Take the peers in `st.unallow` off the new ID's allowlist.
    async fn unallow(&self, st: &mut Stored, session: &mut Option<Client>) -> Result<()> {
        for peer in st.unallow.clone() {
            let c = self.new_session(st, session).await?;
            match c.peers_remove(&peer).await {
                Ok(()) => {}
                Err(ClientError::Relay { message, .. }) => {
                    batonly_core::elog!(
                        "batonly: taking {peer} off the new device ID's allowlist: {}; trying again later",
                        untrusted(&message)
                    );
                    continue;
                }
                Err(e) => return Err(e.into()),
            }
            st.unallow.remove(&peer);
            self.save_rotation(st)?;
        }
        Ok(())
    }

    /// Queue the rotation `body` for `peer`, from the old key, with the
    /// state recording it in the same transaction.
    fn queue_rotation(
        &self,
        st: &mut Stored,
        peer: &DeviceId,
        body: &Value,
        pins: &[PeerPin],
    ) -> Result<()> {
        let mut next = st.clone();
        next.rotation
            .record(RotationEvent::Queued(peer.clone()), pins)
            .map_err(|e| core_error(&e))?;
        let id = new_envelope_id(now()).map_err(|e| RequesterError::Seal(e.to_string()))?;
        next.rows.insert(id.as_str().to_owned(), peer.clone());
        let Value::Object(body) = body.clone() else {
            return Err(invalid("the rotation body is not an object"));
        };
        let mut out = Out::new(peer, "identity.update", body);
        out.id = Some(id);
        out.meta = vec![(OWN_ROTATION.to_owned(), stored_text(&next)?)];
        self.queue(out)?;
        *st = next;
        Ok(())
    }

    /// After the sync's idle: confirm with the relay that nothing waits
    /// for the old ID (`fetch` answering no items and no `more`). What it
    /// returns is received and acked like a delivery. Whether the mailbox
    /// is empty; `false` when something was held (a pin that can't be
    /// read) or it did not empty within [`DRAIN_ROUNDS`].
    async fn drain_old_mailbox(&mut self, client: &mut Client) -> Result<bool> {
        for _ in 0..DRAIN_ROUNDS {
            let (items, more) = client.fetch(0, 100).await?;
            if items.is_empty() && !more {
                return Ok(true);
            }
            for d in items {
                if let Some(env) = &d.env {
                    if matches!(self.receive(env)?, super::Received::Held) {
                        return Ok(false);
                    }
                } else if let Some(n) = &d.notice {
                    self.expired(&n.id)?;
                }
                client.ack(&[d.cursor]).await?;
                self.store.set_cursor(d.cursor)?;
            }
        }
        Ok(false)
    }

    /// Promote, under the pairing lock, taken first: the state and the pins
    /// are read again under it, and the promotion goes ahead only if every
    /// peer is still accepted (a device paired meanwhile is allowed and
    /// sent the rotation first: `false`). Then the key store promotes, this
    /// process takes the new identity, and [`Self::after_promotion`].
    pub(super) fn promote_own_key(&mut self, st: &mut Stored) -> Result<bool> {
        let _guard = self.pairing_lock()?;
        crash_point("drained")?;
        self.reload_peers()?;
        *st = self
            .own_rotation_state()?
            .ok_or_else(|| invalid("the device key rotation was removed"))?;
        let pins = self.rotation_pins()?;
        if st.rotation.next(&pins) != NextStep::Promote {
            return Ok(false);
        }
        let ks = self.dir.key_store()?;
        let identity = st
            .rotation
            .promote(&ks, &pins, now())
            .map_err(|e| core_error(&e))?;
        crash_point("promoted")?;
        self.identity = identity;
        self.after_promotion(st)?;
        Ok(true)
    }

    /// After the key store promoted (here, or before a kill), with this
    /// process holding the new identity: the core's state is marked
    /// promoted, every row the old ID sealed goes, the open tasks to the
    /// rotation's peers end, the notices for peers that may still trust the
    /// old key are written, the state records the promotion, and the peers
    /// are not sent the new key's statement by the routine announcement
    /// (the probe sends it). Idempotent.
    fn after_promotion(&mut self, st: &mut Stored) -> Result<()> {
        if !self.rotation_promoted(st) {
            return Err(invalid(
                "this device's identity is not the rotation's new key",
            ));
        }
        // Allowlist entries held back from the new ID (#958) whose
        // re-check matched or is running meanwhile: allowed now.
        self.held_allow_released(None)?;
        if st.promoted_ms.is_some() {
            return Ok(());
        }
        if st.rotation.next(&[]) != NextStep::Done {
            // After a kill between the key store's promotion and this: the
            // key store holds the new key, so the promotion happened. The
            // peers the state knows are taken as they were then (all
            // accepted); one the core can't take so (a store older than
            // the key store) is logged, and the promotion is recorded all
            // the same.
            let ks = self.dir.key_store()?;
            let known: Vec<PeerPin> = st
                .rotation
                .peers()
                .keys()
                .filter(|p| !st.rotation.excluded().contains(*p))
                .map(|p| PeerPin::readable(p.clone()))
                .collect();
            if let Err(e) = st.rotation.promote(&ks, &known, now()) {
                batonly_core::elog!(
                    "batonly: recording this device's key rotation as finished: {e}"
                );
                // Its peers not accepted there are not known to have the
                // rotation: each gets the notice.
                // Excluded ones get their own notice below.
                let unsure: Vec<DeviceId> = st
                    .rotation
                    .peers()
                    .iter()
                    .filter(|(id, p)| !p.accepted && !st.rotation.excluded().contains(*id))
                    .map(|(id, _)| id.clone())
                    .collect();
                for p in unsure {
                    let name = self
                        .peers
                        .get(&p)
                        .and_then(|r| r.name.as_deref().and_then(crate::cards::clean_device_name));
                    st.notices.entry(p).or_insert(PendingNotice {
                        why: old_key_why::NOT_ACCEPTED.into(),
                        name,
                    });
                }
            }
        }
        self.drop_old_rows(st)?;
        crash_point("dropped")?;
        self.end_rotated_tasks(st)?;
        st.rows.clear();
        let promoted_ms = now_ms();
        st.promoted_ms = Some(promoted_ms);
        let kid = self
            .identity
            .enc_keys
            .current_statement()
            .kid
            .as_str()
            .to_owned();
        let mut rows = vec![(OWN_ROTATION.to_owned(), stored_text(st)?)];
        let mut told: BTreeSet<DeviceId> = st.rotation.peers().keys().cloned().collect();
        told.extend(self.peers.keys().cloned());
        for peer in told {
            rows.push((
                format!("{}{peer}", enc_key::ENC_KEY_SENT),
                json!({"kid": kid, "at_ms": now_ms()}).to_string(),
            ));
        }
        // Excluded peers not seen to take the new key, and peers unpaired
        // after their rotation was queued: a notice until dismissed.
        let mut notices = st.notices.clone();
        for p in st.rotation.excluded() {
            if !st.rotation.applied(p) {
                notices.entry(p.clone()).or_insert(PendingNotice {
                    why: old_key_why::EXCLUDED.into(),
                    name: self
                        .peers
                        .get(p)
                        .and_then(|r| r.name.as_deref().and_then(crate::cards::clean_device_name)),
                });
            }
        }
        // A peer allowed under the new ID at the Allow step and forgotten
        // since (#964: its own key change arrived before this promotion,
        // and its old ID's removal was made under the old ID): off the new
        // ID's allowlist too.
        for (p, progress) in st.rotation.peers() {
            if progress.allowed && self.peer_forgotten(p) {
                // st.relay is the relay the Allow step used, so the removal names the same list.
                rows.push(super::peers::allowlist_removal(p, &st.relay));
            }
        }
        let at = crate::clock::rfc3339(promoted_ms);
        for (p, n) in notices {
            rows.push((
                format!("{OLD_KEY_NOTICE}{p}"),
                json!({"name": n.name, "why": n.why, "at": at}).to_string(),
            ));
        }
        self.store.write_meta(&rows, &[])?;
        self.own_rotation_mem.probed.clear();
        batonly_core::elog!(
            "batonly: this device's key is now {}; the old key {} was removed from the key store",
            st.rotation.new_id(),
            st.rotation.old()
        );
        Ok(())
    }

    /// End the open tasks to every peer of the rotation (`CANCELED
    /// peer_key_rotated`, `by: "self"`, through the unpairing's
    /// [`Self::end_tasks_except`]): the peer ends them on its side when it
    /// applies the rotation, and any answer would go to the old ID. Their
    /// Mode 2 keys go as for any ended task. Left as they are: tasks whose
    /// request never left (they ended with the dropped rows, cause
    /// `rotated`), a task that owes a cancel by its message ID (it ends
    /// through that), and a task whose request was queued under the new
    /// key and that B never had (still to be sent: no task ID from B,
    /// delivery `sending` or `queued`). A row the new key sealed for a task
    /// B already holds (a `GetTask`, an answer, a cancel) keeps nothing
    /// open: B ends that task when it takes the new key.
    fn end_rotated_tasks(&self, st: &Stored) -> Result<()> {
        use crate::model::{DeliveryState, reason};
        let old = st.rotation.old();
        let mut keep: std::collections::HashSet<String> = std::collections::HashSet::new();
        for e in self.store.outbox_pending()? {
            let Some(l) = e.local_id else { continue };
            if sealed_by(&e.bytes).is_none_or(|from| &from == old) {
                continue;
            }
            let pre_send = self.store.task(&l)?.is_some_and(|t| {
                t.task_id.is_none()
                    && matches!(t.delivery, DeliveryState::Sending | DeliveryState::Queued)
            });
            if pre_send {
                keep.insert(l);
            }
        }
        for (k, _) in self.store.meta_prefixed(super::own_device::CANCEL_OWED)? {
            keep.insert(k[super::own_device::CANCEL_OWED.len()..].to_owned());
        }
        let mut peers: BTreeSet<DeviceId> = st.rotation.peers().keys().cloned().collect();
        peers.extend(st.rotation.excluded().iter().cloned());
        let mut params = Map::new();
        params.insert("by".into(), json!("self"));
        for peer in &peers {
            self.end_tasks_except(peer, reason::PEER_KEY_ROTATED, &params, false, &keep)?;
        }
        Ok(())
    }

    /// Drop every outbox row the old ID sealed: rotation rows (kept until
    /// now for pushing again) without a word, the others as any row given
    /// up, cause `rotated`, so what waited on them is told.
    pub(super) fn drop_old_rows(&mut self, st: &Stored) -> Result<()> {
        let old = st.rotation.old().clone();
        for e in self.store.outbox_pending()? {
            let rotation_row = st.rows.contains_key(&e.envelope_id);
            if !rotation_row && sealed_by(&e.bytes).is_some_and(|from| from != old) {
                continue;
            }
            if rotation_row {
                self.store.outbox_done(&e.envelope_id)?;
                continue;
            }
            let kind = self.outbox_kind(&e.envelope_id);
            self.drop_row_now(
                &e,
                &kind,
                "this device changed its device key before it was sent",
                Cause::Rotated,
            )?;
        }
        Ok(())
    }

    /// The user's explicit choice to **stop waiting for** `peer` in the
    /// rotation (the core's `exclude_peer`): a held peer, or one whose push
    /// the relay has not accepted. Only from the user's confirmed choice,
    /// whose text says what it means ([`stop_waiting_text`]): a peer that
    /// never applied the rotation is cut off and still trusts the old key.
    /// A peer allowlisted under the new ID but never sent the rotation is
    /// taken off that allowlist on the next resume.
    ///
    /// # Errors
    ///
    /// No rotation, it is promoted, or the relay already accepted the push
    /// to `peer`; the store fails.
    pub fn rotation_exclude_peer(&mut self, peer: &DeviceId) -> Result<OwnRotationView> {
        let mut st = self
            .own_rotation_state()?
            .ok_or_else(|| invalid("no device key rotation is under way"))?;
        if self.rotation_promoted(&st) {
            return Err(invalid("the device key rotation is finished"));
        }
        let listed = self.rotation_pins()?.iter().any(|p| &p.peer == peer);
        if !listed && !st.rotation.peers().contains_key(peer) {
            return Err(invalid(format!("{peer} is not a device of this rotation")));
        }
        let was_allowed = st.rotation.exclude_peer(peer).map_err(|e| core_error(&e))?;
        if was_allowed {
            st.unallow.insert(peer.clone());
        }
        if let Some(n) = self
            .peers
            .get(peer)
            .and_then(|r| r.name.as_deref().and_then(crate::cards::clean_device_name))
        {
            st.notices.insert(
                peer.clone(),
                PendingNotice {
                    why: old_key_why::EXCLUDED.into(),
                    name: Some(n),
                },
            );
        }
        self.save_rotation(&st)?;
        self.rotation_view(&st, false)
    }

    /// Throw the rotation away: only while it was never sent (the key
    /// store's sent mark and the state both say so). The pending key is
    /// removed from the key store (overwrite best effort).
    ///
    /// # Errors
    ///
    /// No rotation; it was sent (it then only goes forward); the store or
    /// key store fails.
    pub fn rotation_discard(&mut self) -> Result<()> {
        let st = match self.own_rotation_state()? {
            Some(st) => st,
            None => self
                .rebuilt_rotation(String::new())?
                .ok_or_else(|| invalid("no device key rotation is under way"))?,
        };
        if self.rotation_promoted(&st) {
            return Err(invalid("the device key rotation is finished"));
        }
        let ks = self.dir.key_store()?;
        st.rotation.discard(&ks).map_err(|e| core_error(&e))?;
        crash_point("discarded")?;
        self.store.delete_meta(OWN_ROTATION)?;
        Ok(())
    }

    /// The user unpaired `peer` ([`Self::unpair`], after its pin was
    /// removed or is on its way out): the rotation no longer waits for it.
    /// Only from the user's unpairing; never for a pin that is missing or
    /// can't be read.
    pub(super) fn rotation_unpaired(&mut self, peer: &DeviceId, name: Option<String>) {
        let r = (|| -> Result<()> {
            let Some(mut st) = self.own_rotation_state()? else {
                return Ok(());
            };
            if self.rotation_promoted(&st) {
                return Ok(());
            }
            let progress = st.rotation.peers().get(peer).copied();
            let allowed = progress.is_some_and(|p| p.allowed);
            // Its rotation was queued: it may take it and then drop the
            // `pair.remove` the old key sealed behind it.
            if progress.is_some_and(|p| p.queued) {
                st.notices.insert(
                    peer.clone(),
                    PendingNotice {
                        why: old_key_why::UNPAIRED.into(),
                        name,
                    },
                );
            } else {
                st.notices.remove(peer);
            }
            let pins = self.rotation_pins()?;
            st.rotation
                .forget_peer(&Unpaired::by_user(peer.clone()), &pins)
                .map_err(|e| core_error(&e))?;
            if allowed {
                st.unallow.insert(peer.clone());
            }
            st.rows.retain(|_, p| p != peer);
            self.save_rotation(&st)
        })();
        if let Err(e) = r {
            batonly_core::elog!("batonly: the device key rotation after unpairing {peer}: {e}");
        }
    }

    /// An envelope from `peer` was opened and committed. If this device's
    /// identity is a rotation's new key and the peer was sent the
    /// rotation, it applied it (the core's `PeerSpoke`). Display only.
    pub(super) fn rotation_peer_spoke(&mut self, peer: &DeviceId) {
        let r = (|| -> Result<()> {
            let Some(mut st) = self.own_rotation_state()? else {
                return Ok(());
            };
            if !self.rotation_promoted(&st)
                || st.spoke.contains(peer)
                || st.rotation.peers().get(peer).is_none_or(|p| !p.queued)
            {
                return Ok(());
            }
            st.rotation
                .record(RotationEvent::PeerSpoke { peer: peer.clone() }, &[])
                .map_err(|e| core_error(&e))?;
            st.spoke.insert(peer.clone());
            self.store.write_meta(
                &[(OWN_ROTATION.to_owned(), stored_text(&st)?)],
                &[format!("{OLD_KEY_NOTICE}{peer}")],
            )?;
            self.rotation_settled(&st).map(drop)
        })();
        if let Err(e) = r {
            batonly_core::elog!("batonly: recording that {peer} took this device's new key: {e}");
        }
    }

    /// Once promoted, the state goes when every peer still paired here that
    /// the rotation was queued for (excluded ones aside: their notice
    /// stays on its own) has spoken to the new key, or when
    /// [`PROBE_FOR_MS`] has passed since promotion.
    fn rotation_settled(&self, st: &Stored) -> Result<bool> {
        // Only once the promotion is recorded (the old ID's rows dropped).
        if !self.rotation_promoted(st) || st.promoted_ms.is_none() {
            return Ok(false);
        }
        let over = st
            .promoted_ms
            .is_some_and(|at| now_ms() > at.saturating_add(PROBE_FOR_MS));
        let waiting = st.rotation.peers().iter().any(|(p, prog)| {
            prog.queued
                && !st.spoke.contains(p)
                && !st.rotation.excluded().contains(p)
                && self.peers.contains_key(p)
        });
        if over || !waiting {
            self.store.delete_meta(OWN_ROTATION)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Dismiss the notice that `peer` may still trust this device's old
    /// key ([`old_key_notices`]). The record is kept and marked: it is the
    /// only durable note of that, and [`old_key_notices_all`] still lists
    /// it. It goes when the peer is seen to take the new key.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub fn dismiss_old_key_notice(&self, peer: &DeviceId) -> Result<()> {
        let key = format!("{OLD_KEY_NOTICE}{peer}");
        let Some(text) = self.store.meta(&key)? else {
            return Ok(());
        };
        let Ok(mut row) = serde_json::from_str::<Value>(&text) else {
            return Ok(());
        };
        if row["dismissed_ms"].is_u64() {
            return Ok(());
        }
        row["dismissed_ms"] = json!(now_ms());
        self.store.set_meta(&key, &row.to_string())?;
        Ok(())
    }

    /// Whether pushing must wait: this process holds a rotation's new
    /// identity but the promotion is not recorded (its finishing failed
    /// at open), so rows the old ID sealed may still be queued.
    pub(super) fn rotation_blocks_pushes(&mut self) -> bool {
        let unfinished = |me: &Self| {
            me.own_rotation_state()
                .ok()
                .flatten()
                .is_some_and(|st| me.rotation_promoted(&st) && st.promoted_ms.is_none())
        };
        if !unfinished(self) {
            return false;
        }
        self.rotation_on_open();
        unfinished(self)
    }

    /// At open, before anything is pushed: a promotion the key store made
    /// before a kill is finished here (the old ID's rows go).
    pub(super) fn rotation_on_open(&mut self) {
        let r = (|| -> Result<()> {
            let Some(mut st) = self.live_rotation_state()? else {
                return Ok(());
            };
            if self.rotation_promoted(&st) && st.promoted_ms.is_none() {
                // The pins first, without the routine key announcement: a
                // cancel the dropped rows owe is sealed to its peer's key.
                self.load_pins()?;
                self.after_promotion(&mut st)?;
            }
            Ok(())
        })();
        if let Err(e) = r {
            batonly_core::elog!("batonly: finishing this device's key rotation: {e}");
        }
    }

    /// During syncs: the probes due now are queued (no network here; the
    /// sync's pushes take them).
    pub(super) fn rotation_tick(&mut self) {
        let r = (|| -> Result<()> {
            let Some(mut st) = self.own_rotation_state()? else {
                return Ok(());
            };
            // Settled first: a statement that fails to verify must not
            // keep the state past its window.
            if self.rotation_settled(&st)? {
                return Ok(());
            }
            self.queue_probes(&mut st)
        })();
        if let Err(e) = r {
            batonly_core::elog!(
                "batonly: checking whether paired devices took this device's new key: {e}"
            );
        }
    }

    /// Queue the probes due now: to each peer the rotation was queued for
    /// that is still paired here and not seen to apply it, once at each
    /// start and then at most hourly, for [`PROBE_FOR_MS`] after promotion.
    fn queue_probes(&mut self, st: &mut Stored) -> Result<()> {
        if !self.rotation_promoted(st) {
            return Ok(());
        }
        let Some(since) = st.promoted_ms else {
            return Ok(());
        };
        let now = now_ms();
        if now > since.saturating_add(PROBE_FOR_MS) {
            return Ok(());
        }
        let statement = EncKeyStatement::verify(&st.statement, st.rotation.new_id())
            .map_err(|e| invalid(format!("the rotation's encryption key statement: {e}")))?;
        let in_outbox: BTreeSet<String> = self
            .store
            .outbox_pending()?
            .into_iter()
            .map(|e| e.envelope_id)
            .collect();
        let retiring = self.retiring()?;
        let due: Vec<DeviceId> = st
            .rotation
            .peers()
            .iter()
            .filter(|(p, prog)| {
                prog.queued
                    && !prog.applied
                    && self.peers.contains_key(*p)
                    && !retiring.contains(*p)
                    && self.peers.get(*p).is_some_and(|r| !r.enc_key_invalid())
            })
            .map(|(p, _)| p.clone())
            .filter(|p| {
                let probe = st.probes.get(p).cloned().unwrap_or_default();
                let waiting = probe.row.as_ref().is_some_and(|r| in_outbox.contains(r));
                let again = if self.own_rotation_mem.probed.contains(p) {
                    now >= probe.last_ms.saturating_add(PROBE_EVERY_MS)
                } else {
                    now >= probe.last_ms.saturating_add(PROBE_FLOOR_MS)
                };
                !waiting && again
            })
            .collect();
        for peer in due {
            let id = new_envelope_id(now_from_ms(now))
                .map_err(|e| RequesterError::Seal(e.to_string()))?;
            let mut next = st.clone();
            next.probes.insert(
                peer.clone(),
                Probe {
                    last_ms: now,
                    row: Some(id.as_str().to_owned()),
                },
            );
            let mut body = Map::new();
            body.insert("enc_key".into(), statement.to_value());
            let mut out = Out::new(&peer, "identity.update", body);
            out.id = Some(id);
            out.meta = vec![(OWN_ROTATION.to_owned(), stored_text(&next)?)];
            self.queue(out)?;
            *st = next;
            self.own_rotation_mem.probed.insert(peer);
            crash_point("probe_queued")?;
        }
        Ok(())
    }

    /// The rotation's rows in the outbox, for the pass: before promotion
    /// the rotation rows, after it the probes. An unreadable state names
    /// none (the rows then go as any other).
    pub(super) fn rotation_rows(&self) -> HashMap<String, RotationRow> {
        let st = match self.own_rotation_state() {
            Ok(Some(st)) => st,
            Ok(None) => return HashMap::new(),
            Err(e) => {
                batonly_core::elog!("batonly: {e}");
                return HashMap::new();
            }
        };
        if self.rotation_promoted(&st) {
            st.probes
                .into_iter()
                .filter_map(|(p, probe)| Some((probe.row?, RotationRow::Probe(p))))
                .collect()
        } else {
            st.rows
                .into_iter()
                .map(|(id, p)| (id, RotationRow::Rotation(p)))
                .collect()
        }
    }

    /// Push one of the rotation's rows ([`Self::rotation_rows`]) in a pass
    /// of [`Self::flush`]. Never dropped by the outbox's give-up rules: a
    /// rotation row waits for the relay's acceptance or the user's choice,
    /// a probe is tried again later.
    ///
    /// # Errors
    ///
    /// The store fails, or the connection failed.
    pub(super) async fn push_rotation_row<P: Pusher>(
        &mut self,
        relay: &mut P,
        e: &OutboxEntry,
        mut env: Value,
        row: &RotationRow,
    ) -> Result<RowFlow> {
        let (peer, probe) = match row {
            RotationRow::Rotation(p) => (p, false),
            RotationRow::Probe(p) => (p, true),
        };
        // The rotation's peers and the new ID are on the rotation's relay
        // only: a connection to another relay pushes none of its rows
        // (nor a probe), and they stay queued for the right one (#655).
        match self.own_rotation_state()? {
            Some(st) if st.relay == relay.url() => {}
            _ => return Ok(RowFlow::Skip),
        }
        if sealed_long_ago(&env, now_ms()) {
            let fresh = match self.reseal_row(e, &env) {
                Ok(f) => f,
                Err(why) => {
                    self.rotation_row_not_sealed(e, peer, probe, why)?;
                    return Ok(RowFlow::Skip);
                }
            };
            if !self.store.outbox_reseal(&e.envelope_id, &fresh.to_vec())? {
                return Ok(RowFlow::Skip);
            }
            env = fresh.to_value();
        }
        let answer = relay.push_env(&env).await;
        match answer {
            Ok(()) => {
                crash_point("pushed")?;
                self.outbox.clock_fine();
                self.recipient_answered(&e.peer)?;
                let event = if probe {
                    RotationEvent::NewIdPushAccepted { peer: peer.clone() }
                } else {
                    RotationEvent::Accepted(peer.clone())
                };
                self.rotation_row_answered(e, peer, event)?;
                Ok(RowFlow::Pushed)
            }
            Err(ClientError::Relay { code, message, .. }) => {
                self.log_refusal(e, code, &message);
                match code {
                    // Unknown: never applied, never failed.
                    RelayCode::NotAllowed => {
                        if probe {
                            self.rotation_probe_unanswered(e, peer)?;
                        } else {
                            let from = self.device_id();
                            self.rotation_event(RotationEvent::OldIdRefusedUnknown {
                                peer: peer.clone(),
                                from,
                            })?;
                        }
                        self.recipient_refused(&e.peer, None, Refusal::Envelope)?;
                        Ok(RowFlow::Held)
                    }
                    RelayCode::ClockSkew if sealed_just_now(&env, now_ms()) => {
                        self.note_clock_off(relay.relay_now_ms());
                        Ok(RowFlow::Break)
                    }
                    // Sealed a while ago, and the two clocks differ by a
                    // few minutes: sealed again now (same ID), pushed on
                    // the next pass.
                    RelayCode::ClockSkew => {
                        if let Ok(fresh) = self.reseal_row(e, &env) {
                            self.store.outbox_reseal(&e.envelope_id, &fresh.to_vec())?;
                        }
                        Ok(RowFlow::Held)
                    }
                    RelayCode::RateLimited | RelayCode::Internal | RelayCode::Unavailable => {
                        Ok(RowFlow::Break)
                    }
                    // Its recipient's mailbox, its time (sealed again next
                    // pass), or the envelope itself: a pause, then again.
                    _ => {
                        if probe {
                            self.rotation_probe_unanswered(e, peer)?;
                        }
                        self.recipient_refused(&e.peer, None, Refusal::Envelope)?;
                        Ok(RowFlow::Held)
                    }
                }
            }
            Err(err) => Err(err.into()),
        }
    }

    /// Row `e` sealed again (same ID and `seq`, a new `ts`, its expiry),
    /// or why it can't be.
    fn reseal_row(
        &self,
        e: &OutboxEntry,
        env: &Value,
    ) -> std::result::Result<batonly_core::envelope::Envelope, &'static str> {
        let note = self.outbox_note(&e.envelope_id).ok().flatten();
        let ts = env.pointer("/h/ts").and_then(Value::as_u64).unwrap_or(0);
        let ttl = env.pointer("/h/ttl").and_then(Value::as_u64).unwrap_or(0);
        let expiry = ts.saturating_add(ttl.saturating_mul(1000));
        self.reseal(e, note.as_ref(), now_ms(), (expiry, ttl))
    }

    /// A row that could not be sealed again for `why`. A probe goes (another
    /// follows within the hour). A rotation row is kept: when its lifetime
    /// is over it is marked expired (only the user's choice ends the wait);
    /// otherwise (its peer's pin can't be read just now, say) it is tried
    /// again on a later pass.
    fn rotation_row_not_sealed(
        &mut self,
        e: &OutboxEntry,
        peer: &DeviceId,
        probe: bool,
        why: &str,
    ) -> Result<()> {
        if probe {
            return self.rotation_probe_unanswered(e, peer);
        }
        if why != super::outbox::LIFETIME_OVER {
            batonly_core::elog!(
                "batonly: the device key rotation message to {peer} can't be sealed again now ({why}); trying again later"
            );
            return Ok(());
        }
        let Some(mut st) = self.own_rotation_state()? else {
            return Ok(());
        };
        if st.expired.insert(peer.clone()) {
            batonly_core::elog!(
                "batonly: the device key rotation message to {peer} expired before the relay took it; stop waiting for that device or pair again"
            );
            self.save_rotation(&st)?;
        }
        Ok(())
    }

    /// The relay accepted a rotation row or a probe: `event` recorded and
    /// the row removed, in one transaction.
    fn rotation_row_answered(
        &mut self,
        e: &OutboxEntry,
        peer: &DeviceId,
        event: RotationEvent,
    ) -> Result<()> {
        let Some(mut st) = self.own_rotation_state()? else {
            self.store.outbox_done(&e.envelope_id)?;
            return Ok(());
        };
        // A peer the rotation no longer knows (unpaired meanwhile): the
        // row goes, nothing is recorded.
        if let Err(err) = st.rotation.record(event, &[]) {
            batonly_core::elog!(
                "batonly: the relay took a device key rotation message to {peer}: {err}"
            );
        }
        st.rows.remove(&e.envelope_id);
        st.expired.remove(peer);
        if let Some(p) = st.probes.get_mut(peer)
            && p.row.as_deref() == Some(e.envelope_id.as_str())
        {
            p.row = None;
        }
        let text = stored_text(&st)?;
        if !self
            .store
            .outbox_withdraw(&e.envelope_id, &[(OWN_ROTATION.to_owned(), text.clone())])?
        {
            self.store.set_meta(OWN_ROTATION, &text)?;
        }
        // It took the new key: an excluded peer no longer trusts the old one.
        if st.rotation.applied(peer) && st.rotation.excluded().contains(peer) {
            self.store.delete_meta(&format!("{OLD_KEY_NOTICE}{peer}"))?;
        }
        self.rotation_settled(&st).map(drop)
    }

    /// A probe the relay did not take (refused, or its life over): the row
    /// goes; the next one follows within the hour. Unknown: nothing else.
    fn rotation_probe_unanswered(&mut self, e: &OutboxEntry, peer: &DeviceId) -> Result<()> {
        let Some(mut st) = self.own_rotation_state()? else {
            self.store.outbox_done(&e.envelope_id)?;
            return Ok(());
        };
        if let Some(p) = st.probes.get_mut(peer) {
            p.row = None;
        }
        let text = stored_text(&st)?;
        if !self
            .store
            .outbox_withdraw(&e.envelope_id, &[(OWN_ROTATION.to_owned(), text.clone())])?
        {
            self.store.set_meta(OWN_ROTATION, &text)?;
        }
        Ok(())
    }

    /// Record `event` (one the pins don't matter for) in the stored state;
    /// one the state refuses is logged, and changes nothing.
    fn rotation_event(&self, event: RotationEvent) -> Result<()> {
        let Some(mut st) = self.own_rotation_state()? else {
            return Ok(());
        };
        if let Err(e) = st.rotation.record(event, &[]) {
            batonly_core::elog!("batonly: device key rotation: {e}");
            return Ok(());
        }
        self.save_rotation(&st)
    }
}

fn stored_text(st: &Stored) -> Result<String> {
    serde_json::to_string(st).map_err(|e| invalid(e.to_string()))
}

fn now_from_ms(ms: u64) -> Timestamp {
    Timestamp::from_unix_millis(i64::try_from(ms).unwrap_or(i64::MAX))
}

#[cfg(test)]
#[path = "own_rotation_tests.rs"]
mod tests;
