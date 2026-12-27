//! Rotating **this device's own** device key (#220; `batonly identity
//! rotate`), the sending side of
//! [pairing.md § Key rotation](../../../../docs/protocol/pairing.md#key-rotation).
//!
//! No network I/O here. The key store half is
//! [`DeviceIdentity::begin_rotation`] ([`PendingRotation`]); this module has
//!
//! - [`rotation_update`]: the `identity.update {"rotate": {…}}` body, made
//!   with [`Rotation::sign`] and checked with [`Rotation::verify`] before it
//!   is handed out;
//! - [`OwnRotation`]: the steps, as a state the caller persists and a
//!   function that says what to do next ([`OwnRotation::next`]). The caller
//!   does the I/O and reports each step done ([`OwnRotation::record`]),
//!   with the peers its pair store lists now; the key store steps are
//!   [`OwnRotation::mark_sent`], [`OwnRotation::promote`] and
//!   [`OwnRotation::discard`], which check this state first.
//!
//! The steps, in this order, none skipped:
//!
//! 1. the pending key exists (the caller made it with
//!    [`DeviceIdentity::begin_rotation`], giving the relay's clock, before
//!    [`OwnRotation::start`]);
//! 2. [`NextStep::Register`]: the device authenticates to the relay as the
//!    new ID, which makes its mailbox. A relay that refuses the new device
//!    (its limit on new devices, say) stops the rotation here: nothing has
//!    been sent, and the step is tried again later, or the rotation is
//!    discarded;
//! 3. [`NextStep::Allow`]: `peers.allow` of every peer under the new ID.
//!    A peer whose pin can't be read, or doesn't name it, or that is no
//!    longer listed, is held ([`NextStep::Hold`]): it is never treated as
//!    not paired, and nothing is sent to any peer while one is held or not
//!    yet allowed. Only the user lets the rotation go on without a held
//!    peer: by unpairing it ([`OwnRotation::forget_peer`]) or by choosing to
//!    stop waiting for it ([`OwnRotation::exclude_peer`]);
//! 4. [`NextStep::Queue`]: the pending key is marked sent in the key store
//!    ([`OwnRotation::mark_sent`]; from then on it is never discarded), and
//!    the rotation is queued for each peer once, from the old key. The
//!    caller writes the outbox entry and this state (with the peer marked
//!    queued, [`RotationEvent::Queued`]) in **one transaction**, so after a
//!    crash a rotation is never queued twice;
//! 5. [`NextStep::AwaitAccepted`]: the relay accepts each push
//!    ([`RotationEvent::Accepted`]). A `relay.not_allowed` on a push from
//!    the old ID is unknown: it is not proof that the peer applied the
//!    rotation, and it is not a failure
//!    ([`RotationEvent::OldIdRefusedUnknown`] records it and changes
//!    nothing). The relay gives the same answer when the recipient does not
//!    exist or never allowed the sender (relay.md § push, rule 6);
//! 6. [`NextStep::Promote`]: [`OwnRotation::promote`] makes the pending key
//!    the identity and removes the old device key from the key store
//!    (overwrite best effort; every peer treats it as compromised from the
//!    rotation on). Only now; never before the relay accepted the push to
//!    every peer that is not excluded. The only other way past a peer is
//!    the user's explicit choice to stop waiting for it
//!    ([`OwnRotation::exclude_peer`]).
//!
//! Pushes again happen only **before** promotion, for peers whose push the
//! relay has not accepted yet, on a session authenticated as the old ID
//! (the relay takes a push only from an authenticated sender). After
//! promotion no session as the old ID is possible, so a peer learns the new
//! key only from the push the relay already accepted. A peer that refuses
//! it (its clock more than 5 minutes behind the rotation's `at`) or never
//! fetches it within its TTL is cut off, and the two pair again.
//!
//! The client (`batonly-client`, `requester/own_rotation.rs`):
//! - pushes the same sealed bytes again with backoff, on the old-ID
//!   session, until the relay accepts them or the user stops waiting for
//!   the peer;
//! - drains the old ID's mailbox before promotion;
//! - at promotion, drops the kept sealed envelopes and the old ID's outbox
//!   entries, including those of excluded peers the rotation was queued
//!   for;
//! - words "stop waiting for this peer" as "not known to have taken the
//!   rotation": before promotion nothing it sees can set
//!   [`OwnRotation::applied`] (its probe and the peer speaking to the new
//!   key come after promotion), so a peer whose acceptance went
//!   unrecorded and then applied it reads like any other.
//!
//! Whether a peer **applied** the rotation is a separate, later status,
//! which promotion never waits for: the only proof is the peer speaking to
//! the new ID, the first valid envelope received from that peer addressed
//! to the new key (it sends one, `card.list`, once its user confirmed the
//! safety code), or a push from the new ID that the relay accepts (a peer
//! allowlists the new ID when it applies the rotation, before that
//! confirmation; the client sends a harmless probe for it after
//! promotion). The caller reports them with [`RotationEvent::PeerSpoke`]
//! and [`RotationEvent::NewIdPushAccepted`], also after promotion, and
//! reads them with [`OwnRotation::applied`]; until then the app shows the
//! peer as waiting to re-check. A refusal of either push is never
//! reported as applied.
//!
//! The state takes and returns no pair records, own-device marks or
//! confirmation records: this device's pins of its peers do not change, and
//! it keeps its own-device marks (pairing.md § Own devices). What each peer
//! does with the rotation (clearing its mark, a re-check) is the peer's.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Rotation, RotationError};
use crate::crypto::{
    CryptoError, DeviceIdentity, DeviceKey, EncKeyStatement, KeyStore, PendingRotation,
};
use crate::types::{DeviceId, Timestamp};

/// The `identity.update` body moving `old` to `new` at `at`:
/// `{"rotate": {…}}` with both signatures and `enc_key`, the new key's
/// encryption key statement, signed by the new key. The body is
/// deterministic (Ed25519 signatures are), so building it again gives the
/// same bytes. A sender rotating its own key builds it with
/// [`OwnRotation::update_body`], which checks that the rotation was marked
/// sent first.
///
/// # Errors
///
/// [`RotationError::Unchanged`] when `new` is `old`;
/// [`RotationError::BadEncKey`] when `enc_key` is not signed by `new`; any
/// other [`Rotation::verify`] failure of the result.
pub fn rotation_update(
    old: &DeviceKey,
    new: &DeviceKey,
    enc_key: &EncKeyStatement,
    at: Timestamp,
) -> Result<Value, RotationError> {
    let (o, n) = (old.device_id(), new.device_id());
    if o == n {
        return Err(RotationError::Unchanged);
    }
    EncKeyStatement::verify(&enc_key.to_value(), &n).map_err(RotationError::BadEncKey)?;
    let rotate = Rotation::sign(old, new, enc_key, at)?;
    Rotation::verify(&rotate, &o)?;
    Ok(json!({ "rotate": rotate }))
}

/// Why a step of an [`OwnRotation`] was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum OwnRotationError {
    /// The new key is the old one.
    #[error("the rotation does not change the device key")]
    Unchanged,
    /// A step reported before the one it needs ([`OwnRotation::next`] did
    /// not ask for it, with the pins given).
    #[error("rotation step out of order: {0}")]
    OutOfOrder(&'static str),
    /// The rotation was already queued for this peer: it is queued once.
    #[error("the rotation was already queued for {0}")]
    AlreadyQueued(DeviceId),
    /// The persisted state does not match the key store's keys.
    #[error("the rotation state does not match the key store: {0}")]
    KeysDiffer(&'static str),
    /// The rotation can't be discarded once it was marked sent or queued
    /// for a peer.
    #[error("the rotation was already sent")]
    AlreadySent,
    /// The body is built only once the rotation was marked sent in the key
    /// store ([`OwnRotation::mark_sent`]).
    #[error("the rotation was not marked sent in the key store")]
    NotMarkedSent,
    /// The user chose to stop waiting for this peer
    /// ([`OwnRotation::exclude_peer`]).
    #[error("{0} is excluded from the rotation")]
    Excluded(DeviceId),
    /// The peer is still in the pair store's list: it was not unpaired.
    #[error("{0} is still paired")]
    StillListed(DeviceId),
    /// Building the body failed.
    #[error(transparent)]
    Body(#[from] RotationError),
    /// A key operation failed.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

/// How a peer's pin reads, as the caller found it in its pair store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PinState {
    /// The pin reads and names this peer.
    Readable,
    /// The pin is there but can't be read.
    Unreadable,
    /// The pin reads but names another device than its peer.
    Mismatched,
    /// A peer this rotation knows is not in the list the caller gave
    /// (only [`OwnRotation::next`] reports it; it is not "not paired").
    Missing,
}

/// One peer of this device, as the caller's pair store lists it: its
/// device ID and how its pin reads. Nothing else of the pair is needed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerPin {
    /// The peer's device ID.
    pub peer: DeviceId,
    /// How its pin reads.
    pub state: PinState,
}

impl PeerPin {
    /// A peer whose pin reads.
    #[must_use]
    pub fn readable(peer: DeviceId) -> Self {
        Self {
            peer,
            state: PinState::Readable,
        }
    }
}

/// The user's unpairing of a peer, as [`OwnRotation::forget_peer`] needs
/// it. The caller makes it only where it carries out an unpairing the user
/// asked for (`batonly pair remove`, the app's unpair action), after the
/// peer's pin was removed from its pair store; never from a pin that is
/// missing or can't be read. The rotation checks the other half: the peer
/// is no longer in the pair store's list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unpaired {
    peer: DeviceId,
}

impl Unpaired {
    /// The user unpaired `peer`, and its pin was removed.
    #[must_use]
    pub fn by_user(peer: DeviceId) -> Self {
        Self { peer }
    }

    /// The peer unpaired.
    #[must_use]
    pub fn peer(&self) -> &DeviceId {
        &self.peer
    }
}

/// Where the rotation is for one peer.
// One flag per step recorded for the peer, persisted as is.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerProgress {
    /// Allowlisted on the relay under the new ID.
    pub allowed: bool,
    /// The rotation is in the outbox for it (recorded with the entry).
    pub queued: bool,
    /// The relay accepted the push. The only fact promotion waits for.
    pub accepted: bool,
    /// The relay answered a push of the rotation from the old ID with
    /// `relay.not_allowed` ([`RotationEvent::OldIdRefusedUnknown`]). Unknown:
    /// not proof that the peer applied the rotation, and not a failure.
    /// Shown to the user only; it never counts for promotion.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub old_id_refused_unknown: bool,
    /// The peer applied the rotation: the first valid envelope from it
    /// addressed to the new key was received ([`RotationEvent::PeerSpoke`]),
    /// or the relay accepted a push from the new ID to it
    /// ([`RotationEvent::NewIdPushAccepted`]). Separate from promotion,
    /// which never waits for it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub applied: bool,
}

/// What the caller must do next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NextStep {
    /// Authenticate to the relay as the new ID (makes its mailbox), then
    /// report [`RotationEvent::Registered`]. If the relay refuses the new
    /// device, report nothing: nothing has been sent.
    Register,
    /// `peers.allow` each of these under the new ID, reporting
    /// [`RotationEvent::Allowed`] for each.
    Allow(Vec<DeviceId>),
    /// These peers' pins can't be used: nothing more is sent until they
    /// can, or the user unpairs one ([`OwnRotation::forget_peer`]) or
    /// chooses to stop waiting for it ([`OwnRotation::exclude_peer`]).
    /// Never resolved automatically.
    Hold(Vec<PeerPin>),
    /// Mark the rotation sent ([`OwnRotation::mark_sent`], once; again is
    /// harmless), then queue the rotation ([`OwnRotation::update_body`])
    /// once for each of these, from the old key, writing
    /// [`RotationEvent::Queued`] into this state in the same transaction as
    /// the outbox entry.
    Queue(Vec<DeviceId>),
    /// Wait for the relay to accept the push to each of these, reporting
    /// [`RotationEvent::Accepted`]. A `relay.not_allowed` on the push is
    /// unknown ([`RotationEvent::OldIdRefusedUnknown`]) and leaves the peer
    /// here; push again later with backoff. Only the user's explicit choice
    /// ends the wait for a peer without acceptance
    /// ([`OwnRotation::exclude_peer`]). Push again only on a session
    /// authenticated as the old ID, so only before promotion.
    AwaitAccepted(Vec<DeviceId>),
    /// Promote the pending key and remove the old device key from the key
    /// store: [`OwnRotation::promote`].
    Promote,
    /// The rotation is finished.
    Done,
}

/// A step the caller has done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RotationEvent {
    /// The relay accepted the new ID's authentication.
    Registered,
    /// `peers.allow` of this peer under the new ID succeeded.
    Allowed(DeviceId),
    /// The rotation for this peer is in the outbox (same transaction).
    Queued(DeviceId),
    /// The relay accepted the rotation push to this peer.
    Accepted(DeviceId),
    /// The relay answered a push of the rotation to `peer` from `from` with
    /// `relay.not_allowed`.
    ///
    /// A `relay.not_allowed` on a push from the old ID is unknown: it is not
    /// proof that the peer applied the rotation, and it is not a failure.
    /// The relay gives the same answer when the recipient does not exist or
    /// never allowed the sender (relay.md § push, rule 6): after an unpair,
    /// the peer's purge, or relay state loss, say. So this event is recorded
    /// for the user to see ([`PeerProgress::old_id_refused_unknown`]) and
    /// changes nothing else: the peer stays in
    /// [`NextStep::AwaitAccepted`], it never counts as acceptance, and
    /// promotion still needs [`Accepted`](Self::Accepted) (or the user's
    /// [`OwnRotation::exclude_peer`]).
    ///
    /// The caller reports it only when all of these hold:
    /// - the code is exactly `relay.not_allowed`, answering a `push` (not a
    ///   `blob.put` or any other request);
    /// - the refused push carried the rotation envelope itself, after it
    ///   was queued for `peer` ([`Queued`](Self::Queued));
    /// - the session that pushed it was authenticated as the old ID
    ///   (`from`);
    /// - it is the relay's answer to that push, not a cached per-recipient
    ///   refusal (the connector keeps those in `daemon/refusals.rs`; one of
    ///   those is never reported here).
    ///
    /// Refused (and nothing changed) for a peer the rotation was not queued
    /// for, or when `from` is not the old ID.
    OldIdRefusedUnknown {
        /// The peer the push was for.
        peer: DeviceId,
        /// The device ID the refused push was sent from.
        from: DeviceId,
    },
    /// The peer applied the rotation: the first valid envelope received
    /// from `peer` addressed to the new key (opened and verified like any
    /// other; the peer sends `card.list` once its user confirmed the safety
    /// code). Sets [`PeerProgress::applied`], durably; it has no effect on
    /// promotion, before or after it. Valid only for a peer the rotation
    /// was queued for, and also after promotion (it usually comes later).
    PeerSpoke {
        /// The peer the envelope came from.
        peer: DeviceId,
    },
    /// The relay accepted a push from the **new** ID to `peer` (the
    /// client's probe after promotion: `identity.update {"enc_key": …}`
    /// with the exact statement the rotation carried, which the peer takes
    /// as the one it already pinned and changes nothing for). A peer
    /// allowlists the new ID when it applies the
    /// rotation (pairing.md § Key rotation, step 2), so the relay's `ok`
    /// shows that the peer applied it. Sets [`PeerProgress::applied`], like
    /// [`PeerSpoke`](Self::PeerSpoke), durably; it has no effect on
    /// promotion, before or after it.
    ///
    /// Never reported from a refusal: a `relay.not_allowed` on a push from
    /// the new ID is unknown (the peer may be offline, not yet applied, or
    /// gone), as it is from the old ID. Valid only for a peer the rotation
    /// was queued for.
    NewIdPushAccepted {
        /// The peer the accepted push was for.
        peer: DeviceId,
    },
    /// The pending key is the identity; the old device key is removed from
    /// the key store. [`OwnRotation::promote`] records it itself.
    Promoted,
}

/// The caller's two locks of the switch (the data-directory lock and the
/// admission lock), as a value that borrows both guards.
///
/// **A speed bump with names, not a proof:** [`Self::held`] accepts any two
/// references, so the core cannot tell that they are the locks. It makes a
/// call without the locks a visible mistake in review; the caller still must
/// hold them. [`OwnRotation::final_check`] takes it for that reason.
#[derive(Debug, Clone, Copy)]
pub struct SwitchLocks<'a> {
    _held: std::marker::PhantomData<&'a ()>,
}

impl<'a> SwitchLocks<'a> {
    /// The caller says both locks are held: `data_dir` and `admission` are
    /// the guards. Not checked (see the type's text).
    #[must_use]
    pub fn held<A, B>(data_dir: &'a A, admission: &'a B) -> Self {
        let _ = (data_dir, admission);
        Self {
            _held: std::marker::PhantomData,
        }
    }
}

/// Proof that the final check passed under the locks. Made only by
/// [`OwnRotation::final_check`].
#[derive(Debug)]
pub struct FinalCheckPassed {
    new: DeviceId,
}

/// The old ID's relay session, as the caller's own state reports it. The
/// core asks it itself ([`SessionDown::observe`]), but the answer is the
/// caller's report: a speed bump with names, not a proof.
pub trait RelaySessionState {
    /// Whether the old ID's session is up now.
    fn is_connected(&self) -> bool;
}

/// What the old ID's relay session was seen to be: down. Made only by
/// [`SessionDown::observe`], which asks the session itself.
#[derive(Debug)]
pub struct SessionDown {
    _seen: (),
}

impl SessionDown {
    /// Look at the session now. `None` while it is up.
    #[must_use]
    pub fn observe(session: &dyn RelaySessionState) -> Option<Self> {
        (!session.is_connected()).then_some(Self { _seen: () })
    }
}

/// The durable switch marks of an earlier run, as the caller's record
/// reports them when asked ([`OwnRotation::resume_proof`]). The answer is
/// the caller's report: a speed bump with names, not a proof.
pub trait DurableSwitchMarks {
    /// The final check passed (recorded before the session closed).
    fn final_check_passed(&self) -> bool;
    /// The old ID's session was closed for good (recorded before the wipe).
    fn old_session_closed(&self) -> bool;
}

/// Proof that the final check passed under the locks **and** the old ID's
/// session is closed. The only input of the two methods that finish a
/// promotion without checking the pins again
/// ([`OwnRotation::promote_with_proof`], [`OwnRotation::adopt_with_proof`]).
/// It has no public constructor but [`Self::closing`] (from a
/// [`FinalCheckPassed`] and a [`SessionDown`], each made by core code that
/// did the check or looked at the session) and [`OwnRotation::resume_proof`]
/// (which asks the durable marks). Its fields are private.
#[derive(Debug)]
pub struct OldSessionClosed {
    new: DeviceId,
}

impl OldSessionClosed {
    /// The final check passed and the old session is down.
    #[must_use]
    // The proofs are spent by value on purpose: one cannot be used twice.
    #[allow(clippy::needless_pass_by_value)]
    pub fn closing(check: FinalCheckPassed, down: SessionDown) -> Self {
        let SessionDown { _seen: () } = down;
        Self { new: check.new }
    }
}

/// A rotation of this device's own key, from `old` to `new`, as the caller
/// persists it between steps (serde; unknown fields refused).
///
/// Y3: unknown fields are refused, so a saved state holding
/// `excluded_allowed` (like `excluded`) does not load on an older build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnRotation {
    old: DeviceId,
    new: DeviceId,
    at: Timestamp,
    registered: bool,
    peers: BTreeMap<DeviceId, PeerProgress>,
    promoted: bool,
    /// Peers the user chose to stop waiting for: never sent to unless the
    /// rotation was already queued for them (their progress is then kept).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    excluded: BTreeSet<DeviceId>,
    /// Peers the user unpaired during the rotation.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    unpaired: BTreeSet<DeviceId>,
    /// Excluded peers the rotation was not queued for that had been
    /// allowed under the new ID (X4): kept so a repeated
    /// [`exclude_peer`](Self::exclude_peer), after a crash say, still tells
    /// the caller to take them off the new ID's allowlist. Left out while
    /// empty.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    excluded_allowed: BTreeSet<DeviceId>,
}

fn pin_state(pins: &[PeerPin], peer: &DeviceId) -> PinState {
    pins.iter()
        .find(|p| &p.peer == peer)
        .map_or(PinState::Missing, |p| p.state)
}

impl OwnRotation {
    /// A rotation to the pending key `pending`, of the identity `old`, for
    /// the peers the pair store lists now (more can join until they are
    /// sent to; see [`next`](Self::next)).
    ///
    /// # Errors
    ///
    /// [`OwnRotationError::Unchanged`] when the pending key is `old`;
    /// [`OwnRotationError::KeysDiffer`] when it is not a rotation of `old`.
    pub fn start(
        old: &DeviceId,
        pending: &PendingRotation,
        peers: &[PeerPin],
    ) -> Result<Self, OwnRotationError> {
        let new = pending.new_id();
        if &new == old {
            return Err(OwnRotationError::Unchanged);
        }
        if &pending.old != old {
            return Err(OwnRotationError::KeysDiffer(
                "the pending key replaces another identity",
            ));
        }
        Ok(Self {
            old: old.clone(),
            new,
            at: pending.at,
            registered: false,
            peers: peers
                .iter()
                .map(|p| (p.peer.clone(), PeerProgress::default()))
                .collect(),
            promoted: false,
            excluded: BTreeSet::new(),
            unpaired: BTreeSet::new(),
            excluded_allowed: BTreeSet::new(),
        })
    }

    /// The device ID being replaced.
    #[must_use]
    pub fn old(&self) -> &DeviceId {
        &self.old
    }

    /// The new device ID.
    #[must_use]
    pub fn new_id(&self) -> &DeviceId {
        &self.new
    }

    /// The rotation's `at`.
    #[must_use]
    pub fn at(&self) -> Timestamp {
        self.at
    }

    /// Each peer's progress.
    #[must_use]
    pub fn peers(&self) -> &BTreeMap<DeviceId, PeerProgress> {
        &self.peers
    }

    /// Whether this state is promoted (recorded by [`promote`](Self::promote)
    /// or by the proof-taking methods).
    #[must_use]
    pub fn is_promoted(&self) -> bool {
        self.promoted
    }

    /// The peers the user chose to stop waiting for
    /// ([`exclude_peer`](Self::exclude_peer)).
    #[must_use]
    pub fn excluded(&self) -> &BTreeSet<DeviceId> {
        &self.excluded
    }

    /// Whether `peer` applied the rotation: the first valid envelope from
    /// it addressed to the new key was received
    /// ([`RotationEvent::PeerSpoke`]), or the relay accepted a push from
    /// the new ID to it ([`RotationEvent::NewIdPushAccepted`]). Separate
    /// from promotion; until then the app shows the peer as waiting to
    /// re-check.
    #[must_use]
    pub fn applied(&self, peer: &DeviceId) -> bool {
        self.peers.get(peer).is_some_and(|p| p.applied)
    }

    /// The peers the user unpaired during the rotation
    /// ([`forget_peer`](Self::forget_peer)).
    #[must_use]
    pub fn unpaired(&self) -> &BTreeSet<DeviceId> {
        &self.unpaired
    }

    /// Whether the rotation was queued for any peer. Once it was, the
    /// rotation can't be discarded: it only goes forward.
    #[must_use]
    pub fn sent_any(&self) -> bool {
        self.peers.values().any(|p| p.queued)
    }

    /// Check, after a restart, that this state belongs to the keys the key
    /// store holds: the identity `current` and the pending key `pending`.
    /// Before promotion the identity is `old` and the pending key is `new`
    /// at `at`; once the key store promoted (the event may not have been
    /// recorded yet), the identity is `new`.
    ///
    /// # Errors
    ///
    /// [`OwnRotationError::KeysDiffer`].
    pub fn check_keys(
        &self,
        current: &DeviceId,
        pending: Option<&PendingRotation>,
    ) -> Result<(), OwnRotationError> {
        if current == &self.new {
            return Ok(());
        }
        if self.promoted {
            return Err(OwnRotationError::KeysDiffer(
                "promoted, but the identity is not the new key",
            ));
        }
        if current != &self.old {
            return Err(OwnRotationError::KeysDiffer(
                "the identity is neither the old nor the new key",
            ));
        }
        match pending {
            Some(p) if p.new_id() == self.new && p.old == self.old && p.at == self.at => Ok(()),
            Some(_) => Err(OwnRotationError::KeysDiffer(
                "the pending key is another rotation's",
            )),
            None => Err(OwnRotationError::KeysDiffer("the pending key is missing")),
        }
    }

    /// Mark this rotation's pending key sent in the key store
    /// ([`DeviceIdentity::mark_rotation_sent`]), before it is queued for
    /// the first peer. From then on the pending key is never discarded,
    /// even if this state is lost. Marking again is harmless. Returns the
    /// pending rotation, marked, to build the body with.
    ///
    /// # Errors
    ///
    /// [`OwnRotationError::OutOfOrder`] before the new ID registered or
    /// after promotion; [`OwnRotationError::KeysDiffer`] when the pending
    /// key is not this rotation's; [`OwnRotationError::Crypto`].
    pub fn mark_sent(&self, store: &dyn KeyStore) -> Result<PendingRotation, OwnRotationError> {
        if !self.registered {
            return Err(OwnRotationError::OutOfOrder(
                "marked sent before the new ID registered",
            ));
        }
        if self.promoted {
            return Err(OwnRotationError::OutOfOrder("the rotation is finished"));
        }
        let p = DeviceIdentity::mark_rotation_sent(store, &self.new)?;
        if p.old != self.old || p.at != self.at {
            return Err(OwnRotationError::KeysDiffer(
                "the pending key is another rotation's",
            ));
        }
        Ok(p)
    }

    /// The body to queue for every peer: [`rotation_update`] with the old
    /// key and the pending key, at this rotation's `at`.
    ///
    /// # Errors
    ///
    /// [`OwnRotationError::NotMarkedSent`] when `pending` was not marked
    /// sent ([`mark_sent`](Self::mark_sent)); [`OwnRotationError::KeysDiffer`]
    /// when the keys are not this rotation's; [`OwnRotationError::Body`].
    pub fn update_body(
        &self,
        old: &DeviceKey,
        pending: &PendingRotation,
    ) -> Result<Value, OwnRotationError> {
        if old.device_id() != self.old || pending.new_id() != self.new || pending.at != self.at {
            return Err(OwnRotationError::KeysDiffer(
                "the keys are not this rotation's",
            ));
        }
        if !pending.sent() {
            return Err(OwnRotationError::NotMarkedSent);
        }
        Ok(rotation_update(
            old,
            &pending.identity.device,
            pending.enc_key(),
            self.at,
        )?)
    }

    /// What to do next, given the peers the pair store lists now. A peer
    /// listed that the rotation does not know yet is allowlisted (and then
    /// sent to) like the others; a peer it knows that is not listed, or
    /// whose pin is not [`PinState::Readable`], holds every step not yet
    /// done for it. Excluded peers are left out.
    #[must_use]
    pub fn next(&self, pins: &[PeerPin]) -> NextStep {
        if self.promoted {
            return NextStep::Done;
        }
        if !self.registered {
            return NextStep::Register;
        }
        let state_of = |peer: &DeviceId| pin_state(pins, peer);
        // Excluded peers whose rotation was queued keep their progress in
        // `peers` (for `PeerSpoke`); nothing waits for them.
        let mut all: BTreeMap<&DeviceId, PeerProgress> = self
            .peers
            .iter()
            .filter(|(k, _)| !self.excluded.contains(*k))
            .map(|(k, v)| (k, *v))
            .collect();
        for p in pins {
            if !self.excluded.contains(&p.peer) {
                all.entry(&p.peer).or_default();
            }
        }
        let usable = |peer: &DeviceId| state_of(peer) == PinState::Readable;
        let to_allow: Vec<DeviceId> = all
            .iter()
            .filter(|(peer, p)| !p.allowed && usable(peer))
            .map(|(peer, _)| DeviceId::clone(peer))
            .collect();
        if !to_allow.is_empty() {
            return NextStep::Allow(to_allow);
        }
        // Held: a peer whose rotation is not yet queued and whose pin
        // can't be used. Nothing more is queued, and nothing promoted.
        let held: Vec<PeerPin> = all
            .iter()
            .filter(|(peer, p)| !p.queued && !usable(peer))
            .map(|(peer, _)| PeerPin {
                peer: DeviceId::clone(peer),
                state: state_of(peer),
            })
            .collect();
        if !held.is_empty() {
            return NextStep::Hold(held);
        }
        let to_queue: Vec<DeviceId> = all
            .iter()
            .filter(|(_, p)| !p.queued)
            .map(|(peer, _)| DeviceId::clone(peer))
            .collect();
        if !to_queue.is_empty() {
            return NextStep::Queue(to_queue);
        }
        let waiting: Vec<DeviceId> = all
            .iter()
            .filter(|(_, p)| !p.accepted)
            .map(|(peer, _)| DeviceId::clone(peer))
            .collect();
        if !waiting.is_empty() {
            return NextStep::AwaitAccepted(waiting);
        }
        NextStep::Promote
    }

    /// Record a step the caller has done, with the peers the pair store
    /// lists now (as for [`next`](Self::next)). A step that
    /// [`next`](Self::next) would not ask for with these pins is refused
    /// and changes nothing: a peer is allowed only while its pin reads, and
    /// nothing is queued or promoted while a peer is held.
    ///
    /// # Errors
    ///
    /// [`OwnRotationError::OutOfOrder`];
    /// [`OwnRotationError::AlreadyQueued`] for a second
    /// [`RotationEvent::Queued`] of a peer; [`OwnRotationError::Excluded`]
    /// for an excluded peer; [`OwnRotationError::KeysDiffer`] for a
    /// [`RotationEvent::OldIdRefusedUnknown`] not from the old ID.
    /// After promotion only [`RotationEvent::PeerSpoke`] and
    /// [`RotationEvent::NewIdPushAccepted`] are taken.
    pub fn record(
        &mut self,
        event: RotationEvent,
        pins: &[PeerPin],
    ) -> Result<(), OwnRotationError> {
        use OwnRotationError::OutOfOrder;
        // `PeerSpoke` and `NewIdPushAccepted` are not about promotion:
        // taken before and after it.
        let applied_only = matches!(
            event,
            RotationEvent::PeerSpoke { .. } | RotationEvent::NewIdPushAccepted { .. }
        );
        if self.promoted && !applied_only {
            return Err(OutOfOrder("the rotation is finished"));
        }
        match event {
            RotationEvent::PeerSpoke { peer } | RotationEvent::NewIdPushAccepted { peer } => {
                let p = self
                    .peers
                    .get_mut(&peer)
                    .filter(|p| p.queued)
                    .ok_or(OutOfOrder(
                        "a peer applied the rotation before it was queued",
                    ))?;
                p.applied = true;
            }
            RotationEvent::Registered => self.registered = true,
            RotationEvent::Allowed(peer) => {
                if !self.registered {
                    return Err(OutOfOrder("a peer allowed before the new ID registered"));
                }
                if self.excluded.contains(&peer) {
                    return Err(OwnRotationError::Excluded(peer));
                }
                if pin_state(pins, &peer) != PinState::Readable {
                    return Err(OutOfOrder("a peer allowed while its pin can't be used"));
                }
                self.unpaired.remove(&peer);
                self.peers.entry(peer).or_default().allowed = true;
            }
            RotationEvent::Queued(peer) => {
                if self.excluded.contains(&peer) {
                    return Err(OwnRotationError::Excluded(peer));
                }
                if self.peers.get(&peer).is_some_and(|p| p.queued) {
                    return Err(OwnRotationError::AlreadyQueued(peer));
                }
                match self.next(pins) {
                    NextStep::Queue(to) if to.contains(&peer) => {}
                    _ => {
                        return Err(OutOfOrder("queued while a peer is held or not yet allowed"));
                    }
                }
                let p = self
                    .peers
                    .get_mut(&peer)
                    .ok_or(OutOfOrder("queued for a peer not allowed"))?;
                p.queued = true;
            }
            RotationEvent::Accepted(peer) => {
                let p = self
                    .peers
                    .get_mut(&peer)
                    .filter(|p| p.queued)
                    .ok_or(OutOfOrder("accepted before it was queued"))?;
                p.accepted = true;
            }
            RotationEvent::OldIdRefusedUnknown { peer, from } => {
                if from != self.old {
                    return Err(OwnRotationError::KeysDiffer(
                        "the refused push was not sent from the old ID",
                    ));
                }
                let Some(p) = self.peers.get_mut(&peer).filter(|p| p.queued) else {
                    if self.excluded.contains(&peer) {
                        return Err(OwnRotationError::Excluded(peer));
                    }
                    return Err(OutOfOrder("refused before it was queued"));
                };
                // Unknown: recorded for the user, nothing else changes.
                p.old_id_refused_unknown = true;
            }
            RotationEvent::Promoted => {
                if self.next(pins) != NextStep::Promote {
                    return Err(OutOfOrder("promoted before every push was accepted"));
                }
                self.promoted = true;
            }
        }
        Ok(())
    }

    /// Promote the pending key in `store` and record it: the new key
    /// becomes the identity and the old device key is removed from the key
    /// store (overwrite best effort). Only when [`next`](Self::next) asks
    /// for it with these pins: the relay accepted the push to every peer
    /// that is not excluded, and no peer is held. A refusal
    /// ([`RotationEvent::OldIdRefusedUnknown`]) never counts, and whether a
    /// peer applied the rotation ([`RotationEvent::PeerSpoke`]) is not
    /// waited for.
    /// Running it again once promoted returns the identity. Returns the new
    /// identity; the caller then persists this state.
    ///
    /// # Errors
    ///
    /// [`OwnRotationError::OutOfOrder`]; [`OwnRotationError::Crypto`] from
    /// the key store.
    pub fn promote(
        &mut self,
        store: &dyn KeyStore,
        pins: &[PeerPin],
        now: Timestamp,
    ) -> Result<DeviceIdentity, OwnRotationError> {
        if !self.promoted && self.next(pins) != NextStep::Promote {
            return Err(OwnRotationError::OutOfOrder(
                "promoted before every push was accepted",
            ));
        }
        let id = DeviceIdentity::promote_rotation(store, &self.new, now)?;
        self.promoted = true;
        Ok(id)
    }

    /// The proof that the final check passed, made here and nowhere else:
    /// every peer that is not excluded has its push accepted and no peer is
    /// held or new ([`next`](Self::next) says [`NextStep::Promote`]), with
    /// the caller's two locks held (`locks`, which borrows them). It is the
    /// first half of what [`promote_with_proof`](Self::promote_with_proof)
    /// and [`adopt_with_proof`](Self::adopt_with_proof) need.
    ///
    /// # Errors
    ///
    /// [`OwnRotationError::OutOfOrder`] when a peer is held, not yet allowed
    /// or queued, or its push not accepted.
    pub fn final_check(
        &self,
        pins: &[PeerPin],
        locks: &SwitchLocks<'_>,
    ) -> Result<FinalCheckPassed, OwnRotationError> {
        let _ = locks;
        if self.promoted || self.next(pins) != NextStep::Promote {
            return Err(OwnRotationError::OutOfOrder(
                "the final check does not pass: a peer is held or its push is not accepted",
            ));
        }
        Ok(FinalCheckPassed {
            new: self.new.clone(),
        })
    }

    /// The proof for a restart that finds the switch marks written by an
    /// earlier run: `marks` is asked, and both must be set; and what this
    /// state itself knows must agree with a passed final check: it
    /// registered the new ID and every peer it knows that is not excluded
    /// has its push accepted (that never changes after the check). `None`
    /// otherwise.
    #[must_use]
    pub fn resume_proof(&self, marks: &dyn DurableSwitchMarks) -> Option<OldSessionClosed> {
        let accepted = self.registered
            && self
                .peers
                .iter()
                .all(|(peer, p)| self.excluded.contains(peer) || p.accepted);
        (accepted && marks.final_check_passed() && marks.old_session_closed()).then(|| {
            OldSessionClosed {
                new: self.new.clone(),
            }
        })
    }

    /// Promote the pending key in `store` **without** [`promote`](Self::promote)'s
    /// check of the pins, for a caller that made its final check earlier,
    /// under its locks, and then closed the old ID's relay session and did
    /// something that cannot be undone on the strength of it (B's key
    /// change, #279: the wipe of the old ID on the relay). Holding the
    /// promotion back then would leave a device that can no longer sign in
    /// as either ID. A's own rotation never calls this.
    ///
    /// The `proof` is taken by value and has no other way to be made than
    /// [`final_check`](Self::final_check) plus [`SessionDown::observe`]
    /// ([`OldSessionClosed::closing`]), or [`resume_proof`](Self::resume_proof)
    /// from the durable marks. It must be this rotation's. Running it again
    /// once promoted returns the identity. The state is marked promoted.
    ///
    /// # Errors
    ///
    /// [`OwnRotationError::KeysDiffer`] for another rotation's proof;
    /// [`OwnRotationError::Crypto`] from the key store.
    pub fn promote_with_proof(
        &mut self,
        proof: OldSessionClosed,
        store: &dyn KeyStore,
        now: Timestamp,
    ) -> Result<DeviceIdentity, OwnRotationError> {
        self.check_proof(proof)?;
        let id = DeviceIdentity::promote_rotation(store, &self.new, now)?;
        self.promoted = true;
        Ok(id)
    }

    /// Take note that the key store holds the new key as the identity, when
    /// this state was not told: the core reads `store` itself, with the same
    /// `proof` as [`promote_with_proof`](Self::promote_with_proof). The
    /// state of a rotation whose store does not hold the new key is not
    /// changed. Returns whether the state is promoted now.
    ///
    /// # Errors
    ///
    /// [`OwnRotationError::KeysDiffer`] for another rotation's proof;
    /// [`OwnRotationError::Crypto`] when the key store cannot be read.
    pub fn adopt_with_proof(
        &mut self,
        proof: OldSessionClosed,
        store: &dyn KeyStore,
    ) -> Result<bool, OwnRotationError> {
        self.check_proof(proof)?;
        if DeviceIdentity::stored_device_id(store)?.as_ref() == Some(&self.new) {
            self.promoted = true;
        }
        Ok(self.promoted)
    }

    fn check_proof(&self, proof: OldSessionClosed) -> Result<(), OwnRotationError> {
        let OldSessionClosed { new } = proof;
        if new == self.new {
            Ok(())
        } else {
            Err(OwnRotationError::KeysDiffer(
                "the proof is another rotation's",
            ))
        }
    }

    /// Discard the rotation: its pending key is removed from `store`
    /// (overwrite best effort). Only while nothing was queued for any peer
    /// in this state **and** the key store has not marked it sent, so a
    /// lost or fresh state can't discard a key peers may hold.
    ///
    /// # Errors
    ///
    /// [`OwnRotationError::AlreadySent`]; [`OwnRotationError::Crypto`] from
    /// the key store (the pending key is another rotation's, say).
    pub fn discard(&self, store: &dyn KeyStore) -> Result<(), OwnRotationError> {
        self.check_discard()?;
        if DeviceIdentity::pending_rotation(store)?
            .is_some_and(|p| p.new_id() == self.new && p.sent())
        {
            return Err(OwnRotationError::AlreadySent);
        }
        DeviceIdentity::discard_rotation(store, &self.new)?;
        Ok(())
    }

    /// The user unpaired `unpaired.peer()` while the rotation was under way
    /// (the unpairing itself is the caller's): the rotation no longer waits
    /// for it. Never for a peer whose pin only can't be read or is missing:
    /// [`Unpaired`] comes from the user's unpairing, and the peer must be
    /// gone from the pair store's list `pins`. If it is paired again later,
    /// it is listed again and treated as a new peer.
    ///
    /// # Errors
    ///
    /// [`OwnRotationError::StillListed`] when `pins` still lists the peer;
    /// [`OwnRotationError::OutOfOrder`] after promotion.
    pub fn forget_peer(
        &mut self,
        unpaired: &Unpaired,
        pins: &[PeerPin],
    ) -> Result<(), OwnRotationError> {
        if self.promoted {
            return Err(OwnRotationError::OutOfOrder("the rotation is finished"));
        }
        let peer = unpaired.peer();
        if pins.iter().any(|p| &p.peer == peer) {
            return Err(OwnRotationError::StillListed(peer.clone()));
        }
        self.peers.remove(peer);
        self.unpaired.insert(peer.clone());
        Ok(())
    }

    /// The user's explicit choice to **stop waiting for** `peer`: a held
    /// one (its pin can't be read, say), or one whose push the relay has
    /// not accepted (it keeps answering `relay.not_allowed`, which is
    /// unknown, see [`RotationEvent::OldIdRefusedUnknown`]). Never called
    /// automatically: only from the user's confirmed choice, which the app
    /// and the CLI name in their text. The rotation then no longer waits
    /// for the peer, and promotes once every other peer is done.
    ///
    /// If that peer never applied the rotation, it is cut off from this
    /// device: it keeps the old device key, which is removed from this
    /// device at promotion, so the two must pair again. That peer **still
    /// trusts the old device key**: whoever holds the old key (the reason
    /// for a rotation may be that it leaked) can still reach that peer as
    /// this device, until its user removes the pin. So the user should
    /// unpair this device on that peer; the confirmation text says so
    /// (X2). This device's pin of the peer is not changed here; the caller
    /// decides what to do with it.
    ///
    /// - A peer the rotation was not queued for is never sent it. Returns
    ///   whether it had already been allowed on the relay under the new ID
    ///   ([`RotationEvent::Allowed`]): when it had, the caller takes it off
    ///   the new ID's allowlist (`peers.remove` as the new ID). Excluding it
    ///   again returns the same answer, also after a reload of this state
    ///   (X4), so the caller can finish that after a crash.
    /// - A peer the rotation was already queued for may hold it already
    ///   (its acceptance unrecorded after a crash, say) or still receive
    ///   it: its progress is kept, it stays allowed under the new ID, and
    ///   [`RotationEvent::PeerSpoke`] can still show it applied the
    ///   rotation. Returns `false` (nothing to take back).
    ///
    /// # Errors
    ///
    /// [`OwnRotationError::OutOfOrder`] after promotion, or when the relay
    /// already accepted the push to the peer (nothing waits for it).
    pub fn exclude_peer(&mut self, peer: &DeviceId) -> Result<bool, OwnRotationError> {
        if self.promoted {
            return Err(OwnRotationError::OutOfOrder("the rotation is finished"));
        }
        let allowed = match self.peers.get(peer) {
            Some(p) if p.accepted => {
                return Err(OwnRotationError::OutOfOrder(
                    "the relay already accepted the push to this peer",
                ));
            }
            Some(p) if p.queued => false,
            _ => {
                if self.peers.remove(peer).is_some_and(|p| p.allowed) {
                    self.excluded_allowed.insert(peer.clone());
                }
                // X4: the same answer when excluded again.
                self.excluded_allowed.contains(peer)
            }
        };
        self.excluded.insert(peer.clone());
        Ok(allowed)
    }

    /// Check that the rotation can still be discarded, as far as this
    /// state knows: only while nothing was queued for any peer.
    /// [`discard`](Self::discard) also checks the key store's sent mark.
    ///
    /// # Errors
    ///
    /// [`OwnRotationError::AlreadySent`].
    pub fn check_discard(&self) -> Result<(), OwnRotationError> {
        if self.sent_any() || self.promoted {
            return Err(OwnRotationError::AlreadySent);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
