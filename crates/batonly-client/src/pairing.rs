//! Pairing from A's app: show a link, or join one, and compare the safety
//! code on screen (`pairing.md § Handshake`). The protocol and its relay
//! calls are [`batonly_relay_client::pairing`]; this module runs one session on a
//! thread of its own and turns it into [`PairingView`]s for the UI.
//!
//! A session needs this device's relay connection to itself (the relay keeps
//! one connection per device). [`Session::start`] takes the data
//! directory's pairing lock, which also keeps `batonly pair` and the
//! connector out, and then waits for the caller's [`Gate`] to say the app's
//! own connection is closed before connecting. The gate is released when the
//! session ends, so the app reconnects and picks up the new device.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use batonly_core::crypto::DeviceIdentity;
use batonly_core::pairing::{self as core_pairing, Confirmation, DeclineReason, PairingPayload};
use batonly_core::types::{DeviceId, Timestamp};
use batonly_relay_client::client::{self, Client};
use batonly_relay_client::device_dir::{DataDir, PairingGuard, StoredPeer};
use batonly_relay_client::pairing::{
    self as relay_pairing, Decision, Device, Inviter, PairError, Paired, PairingUi,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{oneshot, watch};
use tokio::time::timeout;

use crate::backend::{BackendError, BackendResult};

/// The hosted relay, used for a device's first pair unless `BATONLY_RELAY`
/// names another.
pub const DEFAULT_RELAY: &str = "wss://relay.batonly.ai/v1/ws";

/// Most time to wait for connecting to the relay.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Most time to wait for the app's own connection to close. After that the
/// session connects anyway: the relay then closes the worker's (older)
/// connection with 4009.
const HANDOVER_TIMEOUT: Duration = Duration::from_secs(35);
/// How often to look for a cancel while waiting for the hand-over.
const HANDOVER_SLICE: Duration = Duration::from_millis(100);
/// Most time a whole session may take: the link's 15 minutes, then up to 15
/// for the words, plus margin. A relay call stuck on a dead connection
/// can't keep the app off the relay for longer.
const SESSION_LIMIT: Duration = Duration::from_mins(32);
/// After Cancel, how long the library may take to decline and clean up
/// before the session is dropped.
const CANCEL_GRACE: Duration = Duration::from_secs(10);
// The library's cleanup after a cancel must fit in the grace on both paths
// (the inviter's: budget, removal floor, close floor; the joiner's: budget,
// removal floor), or the session would be dropped mid-cleanup. Compared in
// milliseconds.
const _: () = assert!(
    batonly_relay_client::pairing::INVITER_CLEANUP_WORST_CASE.as_millis()
        <= CANCEL_GRACE.as_millis()
        && batonly_relay_client::pairing::JOINER_CLEANUP_WORST_CASE.as_millis()
            <= CANCEL_GRACE.as_millis()
);

/// How the user wants to pair.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "how", rename_all = "snake_case")]
pub enum PairStart {
    /// Make a link for the other device.
    Show {
        /// The name the other device sees for this one.
        #[serde(default)]
        name: Option<String>,
    },
    /// Use the other device's link.
    Join {
        /// `https://batonly.ai/pair#…` or `batonly://pair#…`.
        link: String,
        /// The name the other device sees for this one.
        #[serde(default)]
        name: Option<String>,
    },
}

/// Which side this device plays.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PairRole {
    /// Showed the link.
    Show,
    /// Used a link.
    Join,
}

/// The other device, as the safety-code screen shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PairPeer {
    /// Its device ID.
    pub device_id: String,
    /// The name it gave, if any. Untrusted text.
    pub name: Option<String>,
    /// The relay host both devices use, shown next to the words.
    pub relay_host: String,
    /// The six safety-code words.
    pub words: Vec<String>,
    /// The code's version, shown next to the words ("Safety words · v2").
    pub code_version: u8,
}

impl PairPeer {
    fn from_confirmation(c: &Confirmation) -> Self {
        Self {
            device_id: c.peer.to_string(),
            name: c.name.as_deref().and_then(crate::cards::clean_device_name),
            relay_host: c.relay_host.clone(),
            words: c
                .safety_code
                .words()
                .iter()
                .map(|w| (*w).to_owned())
                .collect(),
            code_version: c.code_version,
        }
    }
}

/// Where a session is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "stage", rename_all = "snake_case")]
pub enum PairStage {
    /// Connecting to the relay (and, for a link, opening it).
    Connecting,
    /// The link is open; waiting for the other device to use it.
    Link {
        /// The link (`https://batonly.ai/pair#…`). It carries the pairing
        /// secret.
        link: String,
        /// The same link in the app's scheme (`batonly://pair#…`), which
        /// opens the Batonly app on the other device.
        app_link: String,
        /// When it stops working (RFC 3339).
        expires_at: String,
    },
    /// Inviter: a device answered the link and was sent this device's
    /// nonce; its words come once its reveal arrives. Nothing to compare
    /// yet ("A device is connecting…").
    PeerConnecting {
        /// The device that answered.
        device_id: String,
    },
    /// Compare these words with the other screen, then decide. Only ever
    /// shown once the handshake allows the words to be shown.
    Confirm {
        /// The other device.
        peer: PairPeer,
    },
    /// This side said the words match; waiting for the other side.
    Waiting {
        /// The other device.
        peer: PairPeer,
    },
    /// Paired.
    Paired {
        /// The new device's ID.
        device_id: String,
        /// Its name, if it gave one.
        name: Option<String>,
        /// Always 0: a second device answering the link now ends the
        /// session (`Failed` with `code: "pair.link_leaked"`). Kept until the
        /// UI stops reading it.
        other_joiners: usize,
    },
    /// Ended without a pair.
    Failed {
        /// What happened, for the user.
        message: String,
        /// Why, as a code the UI words itself ([`fail_code`]): every
        /// failure has one. The handshake's own are the errors.md § Pairing
        /// codes (`pair.link_leaked`, `pair.bad_commitment`,
        /// `pair.reveal_timeout`, `pair.unsupported_version`,
        /// `pair.link_used`); the rest are this app's.
        code: String,
        /// What the UI needs beyond `code` to word the failure itself,
        /// for the codes that have any ([`PairFailParams`]).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        params: Option<PairFailParams>,
    },
}

/// The codes of [`PairStage::Failed`] (ui-contract.md § 2.2).
pub mod fail_code {
    /// The link's handshake version is not this app's
    /// ([`super::PairFailParams::UnsupportedVersion`]).
    pub const UNSUPPORTED_VERSION: &str = "pair.unsupported_version";
    /// The other device's check did not pass: its reveal did not open its
    /// commitment, or a second, different commitment or nonce came.
    pub const BAD_COMMITMENT: &str = "pair.bad_commitment";
    /// The other device did not finish within 2 minutes.
    pub const REVEAL_TIMEOUT: &str = "pair.reveal_timeout";
    /// A second device answered the link.
    pub const LINK_LEAKED: &str = "pair.link_leaked";
    /// This device answered that link before.
    pub const LINK_USED: &str = "pair.link_used";
    /// This device already holds a pair with the other one (#333): remove
    /// it first.
    pub const ALREADY_PAIRED: &str = "pair.already_paired";
    /// Cancelled on this device.
    pub const CANCELLED: &str = "pair_cancelled";
    /// Nobody answered the link, or the other device stopped answering,
    /// within the time pairing allows.
    pub const TIMEOUT: &str = "pair_timeout";
    /// The relay couldn't be reached, didn't answer, or the connection to
    /// it was lost ([`super::PairFailParams::Relay`]).
    pub const RELAY_UNREACHABLE: &str = "relay_unreachable";
    /// The relay no longer takes the link: it expired or was used up.
    pub const LINK_EXPIRED_OR_USED: &str = "link_expired_or_used";
    /// This device's user said the words don't match.
    pub const SELF_MISMATCH: &str = "self_mismatch";
    /// The other device's user said the words don't match.
    pub const PEER_MISMATCH: &str = "peer_mismatch";
    /// The other device gave up waiting.
    pub const PEER_GAVE_UP: &str = "peer_gave_up";
    /// The other device cancelled.
    pub const PEER_CANCELLED: &str = "peer_cancelled";
    /// The other device's answer doesn't match its link (its name or
    /// encryption key).
    pub const ANSWER_MISMATCH: &str = "answer_mismatch";
    /// The other device couldn't be saved
    /// ([`super::PairFailParams::Save`]).
    pub const SAVE_FAILED: &str = "save_failed";
    /// The whole session took longer than allowed
    /// ([`super::PairFailParams::SessionLimit`]).
    pub const SESSION_LIMIT: &str = "session_limit";
    /// This app couldn't start its pairing worker; nothing reached the
    /// relay.
    pub const START_FAILED: &str = "start_failed";
    /// This computer's identity couldn't be loaded.
    pub const IDENTITY_ERROR: &str = "identity_error";
    /// This computer is changing its own device key and the change was
    /// sent: pairing waits until it is finished ([`super::rotation_blocks_pairing`]).
    pub const KEY_ROTATION_RUNNING: &str = "key_rotation_running";
    /// Anything else.
    pub const INTERNAL: &str = "internal";

    /// Every code above (ui-contract.md § 2.2, *Failure codes*, lists the
    /// same set; a test compares them).
    pub const ALL: &[&str] = &[
        UNSUPPORTED_VERSION,
        BAD_COMMITMENT,
        REVEAL_TIMEOUT,
        LINK_LEAKED,
        LINK_USED,
        ALREADY_PAIRED,
        CANCELLED,
        TIMEOUT,
        RELAY_UNREACHABLE,
        LINK_EXPIRED_OR_USED,
        SELF_MISMATCH,
        PEER_MISMATCH,
        PEER_GAVE_UP,
        PEER_CANCELLED,
        ANSWER_MISMATCH,
        SAVE_FAILED,
        SESSION_LIMIT,
        START_FAILED,
        IDENTITY_ERROR,
        KEY_ROTATION_RUNNING,
        INTERNAL,
    ];
}

/// The parameters of a [`PairStage::Failed`] code, as an object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum PairFailParams {
    /// `pair.unsupported_version`: the link was made for another pairing
    /// handshake than this app's.
    UnsupportedVersion {
        /// Who has to update. `true`: the other device, which made the
        /// link, runs an older Batonly (ask its user to update, then to
        /// send a new link). `false`: this app is the older one (update
        /// it, then open the link again).
        older: bool,
        /// The handshake version of the link (the other device's). A
        /// link may name any number: one beyond `u32` reads as its
        /// maximum, so the value is exact in JavaScript too.
        peer_version: u32,
        /// The handshake version this app speaks.
        ours: u32,
    },
    /// `relay_unreachable`: which relay.
    Relay {
        /// The relay's host, as shown next to the safety words.
        relay_host: String,
    },
    /// `save_failed`: which side this device played. For `show`, the
    /// other device may already list this one.
    Save {
        /// This device's role.
        role: PairRole,
    },
    /// `session_limit`: the limit.
    SessionLimit {
        /// Seconds a whole session may take.
        limit_s: u64,
    },
}

impl PairStage {
    /// Ended without a pair, for `code` ([`fail_code`]), with no
    /// parameters.
    fn failed(code: &str, message: impl Into<String>) -> Self {
        Self::Failed {
            message: message.into(),
            code: code.to_owned(),
            params: None,
        }
    }
}

impl PairStage {
    /// The session has ended.
    #[must_use]
    pub fn is_over(&self) -> bool {
        matches!(self, Self::Paired { .. } | Self::Failed { .. })
    }
}

/// What the pairing screen shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PairingView {
    /// Identifies the session, so a late click can't act on a newer one.
    pub id: u64,
    /// Which side this device plays.
    pub role: PairRole,
    /// Where it is.
    #[serde(flatten)]
    pub stage: PairStage,
    /// More than one device answered the link: it may have leaked, and the
    /// session ended (`Failed` says what to do).
    pub leaked: bool,
    /// Always false: *Doesn't match* now ends the session (a new link is
    /// needed). Kept until the UI stops reading it.
    pub declined_one: bool,
}

/// What the app's own relay connection and a pairing session share: the
/// session asks for the connection, the app's worker hands it over.
#[derive(Debug, Default)]
pub struct Gate {
    state: Mutex<GateState>,
    changed: Condvar,
}

#[derive(Debug, Default)]
struct GateState {
    paused: bool,
    online: bool,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Gate {
    /// The app's worker should stay off the relay.
    #[must_use]
    pub fn paused(&self) -> bool {
        lock(&self.state).paused
    }

    /// The worker is about to connect. Returns `false` (and the worker must
    /// not connect) while paused.
    #[must_use]
    pub fn go_online(&self) -> bool {
        let mut s = lock(&self.state);
        if s.paused {
            return false;
        }
        s.online = true;
        true
    }

    /// The worker's connection is closed (or never opened).
    pub fn offline(&self) {
        lock(&self.state).online = false;
        self.changed.notify_all();
    }

    fn pause(&self) {
        lock(&self.state).paused = true;
    }

    fn resume(&self) {
        lock(&self.state).paused = false;
        self.changed.notify_all();
    }

    /// Wait until the worker is offline, for at most `limit`. Returns whether
    /// it is.
    fn wait_offline(&self, limit: Duration) -> bool {
        let s = lock(&self.state);
        let (s, _) = self
            .changed
            .wait_timeout_while(s, limit, |s| s.online)
            .unwrap_or_else(PoisonError::into_inner);
        !s.online
    }
}

/// Where the session reports to.
pub trait PairingHost: Send + Sync + 'static {
    /// The view changed.
    fn pairing_changed(&self, view: &PairingView);
    /// Ask the app's worker to look at the [`Gate`] now (pause or resume).
    fn wake_worker(&self);
}

/// The running (or last) session, as the UI side holds it.
#[derive(Default)]
pub struct Slot {
    current: Mutex<Option<Live>>,
    next_id: Mutex<u64>,
}

struct Live {
    view: PairingView,
    /// The safety-code question waiting for an answer: the peer it's about,
    /// and where the answer goes.
    asking: Option<(String, oneshot::Sender<Decision>)>,
    cancel: watch::Sender<bool>,
}

impl std::fmt::Debug for Slot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Slot").finish_non_exhaustive()
    }
}

impl Slot {
    /// The current or last session's view.
    #[must_use]
    pub fn view(&self) -> Option<PairingView> {
        lock(&self.current).as_ref().map(|l| l.view.clone())
    }

    /// Answer the safety-code question for `peer` in session `id`.
    ///
    /// # Errors
    ///
    /// The session isn't asking about that peer (any more).
    pub fn decide(&self, id: u64, peer: &str, matched: bool) -> BackendResult<()> {
        let mut cur = lock(&self.current);
        let live = cur
            .as_mut()
            .filter(|l| l.view.id == id)
            .ok_or_else(|| gone("This pairing has ended."))?;
        match live.asking.take() {
            Some((p, tx)) if p == peer => {
                let _ = tx.send(if matched {
                    Decision::Match
                } else {
                    Decision::NoMatch
                });
                Ok(())
            }
            other => {
                live.asking = other;
                Err(gone("That device is no longer waiting for an answer."))
            }
        }
    }

    /// Stop session `id`. It declines the device it was talking to and
    /// ends as cancelled. Stopping a session that has ended is a no-op.
    pub fn cancel(&self, id: u64) {
        if let Some(l) = lock(&self.current).as_ref().filter(|l| l.view.id == id) {
            let _ = l.cancel.send(true);
        }
    }

    /// Stop whatever session runs (the app is closing).
    pub fn cancel_any(&self) {
        if let Some(l) = lock(&self.current).as_ref() {
            let _ = l.cancel.send(true);
        }
    }

    fn running(&self) -> bool {
        lock(&self.current)
            .as_ref()
            .is_some_and(|l| !l.view.stage.is_over())
    }

    /// Make a new session the current one and give it its ID, unless one
    /// is running. The look and the write are one step under the slot's
    /// lock, so two starts at once can't both take the slot, and a
    /// session that just started is never overwritten.
    ///
    /// # Errors
    ///
    /// A session is running.
    fn claim(
        &self,
        role: PairRole,
        stage: PairStage,
        cancel: watch::Sender<bool>,
    ) -> BackendResult<PairingView> {
        let mut current = lock(&self.current);
        if current.as_ref().is_some_and(|l| !l.view.stage.is_over()) {
            return Err(invalid("Pairing is already running."));
        }
        let id = {
            let mut n = lock(&self.next_id);
            *n += 1;
            *n
        };
        let view = PairingView {
            id,
            role,
            stage,
            leaked: false,
            declined_one: false,
        };
        *current = Some(Live {
            view: view.clone(),
            asking: None,
            cancel,
        });
        Ok(view)
    }
}

fn gone(msg: &str) -> BackendError {
    BackendError::Invalid(msg.into())
}

fn invalid(msg: impl Into<String>) -> BackendError {
    BackendError::Invalid(msg.into())
}

/// One pairing session.
pub struct Session;

/// What [`Session::start`] needs about where it runs.
pub struct Context {
    /// This device's data directory.
    pub data_dir: PathBuf,
    /// Shared with the app's worker.
    pub gate: Arc<Gate>,
    /// Holds the session for the UI side.
    pub slot: Arc<Slot>,
    /// Where updates go.
    pub host: Arc<dyn PairingHost>,
    /// The relay a first pair uses (`BATONLY_RELAY`, else [`DEFAULT_RELAY`]).
    pub default_relay: String,
}

/// The relay a device's first pair uses: `BATONLY_RELAY`, else the hosted one.
#[must_use]
pub fn default_relay() -> String {
    std::env::var("BATONLY_RELAY")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_RELAY.to_owned())
}

/// The relay a pairing link names, for the join form to show before Pair
/// is pressed: pressing it connects there, and that relay learns this
/// computer's address and device key (#144).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinkRelay {
    /// The relay's host, as shown next to the safety words.
    pub host: String,
    /// Whether it's the relay this computer already uses or, before its
    /// first pair, the one it would use ([`default_relay`]), by the whole
    /// address.
    pub usual: bool,
    /// This computer already uses a different relay (the whole address,
    /// as [`Session::start`] compares it), so Pair refuses the link.
    pub refused: bool,
}

/// The host of the relay this computer already uses, if it is paired, to
/// name it when a link names another.
#[must_use]
pub fn relay_host_in_use(data_dir: &Path) -> Option<String> {
    current_relay(&DataDir::new(data_dir)).map(|r| core_pairing::relay_host(&r))
}

/// [`LinkRelay`] for `link`, or `None` when it isn't a pairing link. Only
/// parses: nothing is contacted.
#[must_use]
pub fn link_relay(link: &str, data_dir: &Path, default_relay: &str) -> Option<LinkRelay> {
    let payload = PairingPayload::parse_link(link.trim()).ok()?;
    let current = current_relay(&DataDir::new(data_dir));
    let usual = current.clone().unwrap_or_else(|| default_relay.to_owned());
    let host = core_pairing::relay_host(&payload.relay);
    Some(LinkRelay {
        // By the whole address (scheme, host, port, path), not the host:
        // the same host on another port or path is another relay (#740).
        usual: payload.relay == usual,
        refused: current.is_some_and(|c| c != payload.relay),
        host,
    })
}

/// The relay this device already uses (the first paired peer's), if any.
fn current_relay(dir: &DataDir) -> Option<String> {
    let (mut peers, _) = dir.load_peers();
    peers.sort_by_key(|p| p.record.paired_at);
    peers.first().map(|p| p.record.relay.clone())
}

/// [`current_relay`] for starting a session: a pin that can't be read may
/// name the relay this device uses, so the one-relay check can't be made
/// and pairing is refused until it reads again.
fn relay_in_use(dir: &DataDir) -> BackendResult<Option<String>> {
    if let Some(why) = unreadable_record(dir) {
        return Err(invalid(why));
    }
    Ok(current_relay(dir))
}

/// How often the pins are read before pairing is refused over one that
/// doesn't read, and how long between: a pin being saved or removed just
/// then (on Windows, one another program has open for a moment) reads on
/// the next try, and is not a reason to refuse.
const PIN_READ_TRIES: u32 = 3;
const PIN_READ_PAUSE: Duration = Duration::from_millis(150);

/// Why no pairing can start in `dir` now: a paired device's record there
/// can't be read (or names another device), or the folder that holds them
/// can't be listed, and one of them may name the relay this device uses.
/// `None` when every record reads.
///
/// Every warning of [`DataDir::load_peers`] counts, read up to
/// [`PIN_READ_TRIES`] times, with one exception: a `.json` file there
/// whose name is not a device ID is no device's record (nothing loads it
/// by that name), so it is noted once and doesn't refuse pairing. The
/// refusal says the way out for a record that will never read again
/// (deleting the file; that device then pairs again).
#[must_use]
pub fn unreadable_record(dir: &DataDir) -> Option<String> {
    unreadable_record_inner(dir)
}

/// Why pairing must not start on `dir` because of this device's own key
/// rotation (#220): its new key is marked sent in the key store, so the
/// device ID a new pairing would pin is about to be replaced (and the
/// promotion, which waits for the pairing lock, would cut that peer off).
/// Called with the pairing lock held, before the identity is loaded. A key
/// store that can't be read refuses too. `None`: pairing may go on (a
/// pending key not yet sent is picked up by the rotation, which sends to
/// a device paired meanwhile). `Some((code, message))`: the
/// [`fail_code`] (`key_rotation_running`, or `identity_error` when the
/// keys can't be read) and the CLI's words.
#[must_use]
pub fn rotation_blocks_pairing(dir: &DataDir) -> Option<(&'static str, String)> {
    rotation_sent_refusal(dir, "pair")
}

/// [`rotation_blocks_pairing`] for any program that would load this
/// device's identity and act as its ID while its own key change is past
/// "sent" (`doing` finishes "Finish that first, then ..."): on B's computer
/// `pair verify --respond` and the grant offer (#279, plan § 2.3 step 4,
/// R2-1), which must never authenticate as, or name as provider, an ID the
/// key change is about to replace. The same key store test, so with no key
/// change it is `None`; an unreadable key store refuses.
#[must_use]
pub fn rotation_sent_refusal(dir: &DataDir, doing: &str) -> Option<(&'static str, String)> {
    let pending = dir
        .key_store()
        .map_err(|e| e.to_string())
        .and_then(|ks| DeviceIdentity::pending_rotation(&ks).map_err(|e| e.to_string()));
    match pending {
        Ok(Some(p)) if p.sent() => Some((
            fail_code::KEY_ROTATION_RUNNING,
            format!("This computer is changing its device key. Finish that first, then {doing}."),
        )),
        Ok(_) => None,
        Err(e) => Some((
            fail_code::IDENTITY_ERROR,
            format!("Couldn't read this computer's keys: {e}"),
        )),
    }
}

fn unreadable_record_inner(dir: &DataDir) -> Option<String> {
    unreadable_after(
        dir,
        || dir.load_peers().1,
        || std::thread::sleep(PIN_READ_PAUSE),
    )
}

/// [`unreadable_record`], with the reading (`warnings`: those of
/// [`DataDir::load_peers`]) and the wait between tries given.
fn unreadable_after(
    dir: &DataDir,
    mut warnings: impl FnMut() -> Vec<String>,
    mut pause: impl FnMut(),
) -> Option<String> {
    let mut tries = PIN_READ_TRIES;
    loop {
        let found = warnings();
        if found.is_empty() {
            return None;
        }
        let files = json_files(dir);
        let blocking = found.iter().find(|w| !is_stray(w, &files));
        for (path, _) in files.iter().filter(|(_, id)| id.is_none()) {
            note_stray(path);
        }
        let first = blocking?;
        tries -= 1;
        if tries == 0 {
            return Some(refusal(dir, first, &files));
        }
        pause();
    }
}

/// The `.json` files in `dir`'s peers folder, each with the device ID its
/// name says, if it says one. Empty when the folder can't be listed (the
/// warning about that then stands).
fn json_files(dir: &DataDir) -> Vec<(PathBuf, Option<DeviceId>)> {
    let Ok(entries) = std::fs::read_dir(dir.root().join("peers")) else {
        return Vec::new();
    };
    entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("json"))
        .map(|p| {
            let id = p
                .file_stem()
                .and_then(|s| s.to_str())
                .and_then(|s| s.parse::<DeviceId>().ok());
            (p, id)
        })
        .collect()
}

/// Whether the warning `w` (it starts with the path it is about) is about
/// the file `path`.
fn about(w: &str, path: &Path) -> bool {
    w.strip_prefix(&path.display().to_string())
        .is_some_and(|rest| rest.starts_with(": "))
}

/// Whether `w` is about a file whose name is not a device ID, and about no
/// file whose name is one.
fn is_stray(w: &str, files: &[(PathBuf, Option<DeviceId>)]) -> bool {
    let of = |named: bool| {
        files
            .iter()
            .any(|(p, id)| id.is_some() == named && about(w, p))
    };
    of(false) && !of(true)
}

/// Say once per process that `path` is in the peers folder but is no
/// pairing record.
fn note_stray(path: &Path) {
    static NOTED: Mutex<Option<std::collections::HashSet<PathBuf>>> = Mutex::new(None);
    let new = NOTED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get_or_insert_with(Default::default)
        .insert(path.to_path_buf());
    if new {
        batonly_core::elog!(
            "batonly: note: {} is in the paired devices folder but is not a pairing record (its name is not a device ID); it is ignored",
            batonly_core::log::untrusted(&path.display().to_string())
        );
    }
}

/// The refusal for the warning `w`, which stood after every try.
fn refusal(dir: &DataDir, w: &str, files: &[(PathBuf, Option<DeviceId>)]) -> String {
    let trouble = files
        .iter()
        .find_map(|(p, id)| id.as_ref().filter(|_| about(w, p)))
        .and_then(|id| crate::requester::pin_trouble(dir, id));
    match trouble {
        Some(t) => {
            let mut what = t.what;
            if let Some(first) = what.get_mut(..1) {
                first.make_ascii_uppercase();
            }
            format!("{what}. {} Then pair.", t.way_out)
        }
        // The folder, an entry of its listing, or a record that read
        // when it was looked at again.
        None => format!(
            "A paired device's record can't be read ({w}). Make it readable again before pairing."
        ),
    }
}

enum Plan {
    Show { relay: String },
    Join { payload: Box<PairingPayload> },
}

impl Session {
    /// Check the request, take the pairing lock and start the session on a
    /// thread of its own. Returns its first view.
    ///
    /// # Errors
    ///
    /// A session already runs (here, in `batonly pair`, or the connector
    /// pairs), the name or link is unusable, or the link names another relay
    /// than the one this device uses.
    pub fn start(ctx: Context, start: PairStart) -> BackendResult<PairingView> {
        if ctx.slot.running() {
            return Err(invalid("Pairing is already running."));
        }
        let (role, name, plan) = match start {
            PairStart::Show { name } => {
                let name = clean_name(name)?;
                let dir = DataDir::new(&ctx.data_dir);
                let relay = relay_in_use(&dir)?.unwrap_or_else(|| ctx.default_relay.clone());
                core_pairing::check_relay_url(&relay).map_err(|e| {
                    invalid(format!("The relay address {relay} can't be used: {e}."))
                })?;
                (PairRole::Show, name, Plan::Show { relay })
            }
            PairStart::Join { link, name } => {
                let name = clean_name(name)?;
                let payload = match PairingPayload::parse_link(link.trim()) {
                    Ok(p) => p,
                    // A link of another handshake version: nothing is
                    // contacted, and the session ends at once with the
                    // code and who has to update.
                    Err(core_pairing::PairingError::UnsupportedVersion { older, version }) => {
                        return Self::ended_at_once(
                            &ctx,
                            PairRole::Join,
                            PairStage::Failed {
                                message: unsupported_message(older).into(),
                                code: fail_code::UNSUPPORTED_VERSION.into(),
                                params: Some(unsupported_params(older, version)),
                            },
                        );
                    }
                    Err(_) => {
                        return Err(invalid(
                            "That isn't a Batonly pairing link. Copy the whole link from the other device.",
                        ));
                    }
                };
                payload.check_fresh(Timestamp::now()).map_err(|_| {
                    invalid("This link has expired. Ask the other device for a new one.")
                })?;
                if let Some(mine) = relay_in_use(&DataDir::new(&ctx.data_dir))?
                    && mine != payload.relay
                {
                    return Err(invalid(format!(
                        "This link uses the relay {}, but this computer already uses {}. A device can use only one relay for now.",
                        core_pairing::relay_host(&payload.relay),
                        core_pairing::relay_host(&mine),
                    )));
                }
                (
                    PairRole::Join,
                    name,
                    Plan::Join {
                        payload: Box::new(payload),
                    },
                )
            }
        };
        let guard = DataDir::new(&ctx.data_dir).pairing_guard().map_err(|_| {
            invalid("Pairing, or this computer's device key change, is already running on this computer (`batonly pair`, the connector, or the key change). Wait for it to finish first.")
        })?;
        let (cancel, cancel_rx) = watch::channel(false);
        let view = ctx.slot.claim(role, PairStage::Connecting, cancel)?;
        let id = view.id;
        let slot = Arc::clone(&ctx.slot);
        let runner = Runner {
            ctx,
            id,
            role,
            name,
            cancel: cancel_rx,
            link: Mutex::new(None),
        };
        if let Err(e) = std::thread::Builder::new()
            .name("batonly-pair".into())
            .spawn(move || runner.run(plan, guard))
        {
            // Nothing runs: don't leave a session that looks alive.
            if let Some(l) = lock(&slot.current).as_mut().filter(|l| l.view.id == id) {
                l.view.stage =
                    PairStage::failed(fail_code::START_FAILED, "Couldn't start pairing.");
            }
            return Err(BackendError::Other(format!("couldn't start pairing: {e}")));
        }
        Ok(view)
    }
}

impl Session {
    /// A session that ended before anything ran (no thread, no relay):
    /// it takes the slot as the last session, so the pairing screen and
    /// [`Slot::view`] show how it ended, and the UI is told.
    ///
    /// # Errors
    ///
    /// A session is running ([`Slot::claim`]): it is left as it is.
    fn ended_at_once(
        ctx: &Context,
        role: PairRole,
        stage: PairStage,
    ) -> BackendResult<PairingView> {
        // Nothing to cancel: the sender only completes the record.
        let (cancel, _) = watch::channel(true);
        let view = ctx.slot.claim(role, stage, cancel)?;
        ctx.host.pairing_changed(&view);
        Ok(view)
    }
}

fn clean_name(name: Option<String>) -> BackendResult<Option<String>> {
    let Some(n) = name.map(|n| n.trim().to_owned()).filter(|n| !n.is_empty()) else {
        return Ok(None);
    };
    if core_pairing::name_ok(&n) {
        Ok(Some(n))
    } else {
        Err(invalid(
            "That name can't be used: keep it under 64 characters, on one line, with at least one visible character.",
        ))
    }
}

struct Runner {
    ctx: Context,
    id: u64,
    role: PairRole,
    name: Option<String>,
    cancel: watch::Receiver<bool>,
    /// The inviter's link and expiry, to go back to after a mismatch.
    link: Mutex<Option<(String, String, String)>>,
}

impl Runner {
    fn run(self, plan: Plan, guard: PairingGuard) {
        let end = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.drive(plan)))
            .unwrap_or_else(|_| {
                PairStage::failed(
                    fail_code::INTERNAL,
                    "Pairing stopped because of an internal error. Try again.",
                )
            });
        // Whatever happened: give the connection and the lock back, then
        // show the end.
        if let Some(l) = lock(&self.ctx.slot.current)
            .as_mut()
            .filter(|l| l.view.id == self.id)
        {
            l.asking = None;
        }
        drop(guard);
        self.ctx.gate.resume();
        self.ctx.host.wake_worker();
        self.set(|v| {
            v.stage = end;
        });
    }

    fn cancelled_now(&self) -> bool {
        *self.cancel.borrow()
    }

    /// Take over the connection, then run the session to its end.
    fn drive(&self, plan: Plan) -> PairStage {
        // Take over this device's relay connection from the app's worker.
        self.ctx.gate.pause();
        self.ctx.host.wake_worker();
        let until = std::time::Instant::now() + HANDOVER_TIMEOUT;
        while !self.ctx.gate.wait_offline(HANDOVER_SLICE) {
            if self.cancelled_now() {
                return cancelled();
            }
            if std::time::Instant::now() >= until {
                break;
            }
        }
        match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => {
                let end = rt.block_on(self.bounded(plan));
                // A cancelled confirm may still be parked; don't wait for it.
                rt.shutdown_background();
                end
            }
            Err(e) => PairStage::failed(
                fail_code::START_FAILED,
                format!("Couldn't start pairing: {e}"),
            ),
        }
    }

    /// The session, ended by [`SESSION_LIMIT`] at the latest, and dropped
    /// [`CANCEL_GRACE`] after a cancel if the library hasn't finished
    /// cleaning up (a relay call may hang on a dead connection).
    async fn bounded(&self, plan: Plan) -> PairStage {
        let mut cancel = self.cancel.clone();
        let session = self.session(plan);
        tokio::pin!(session);
        tokio::select! {
            end = &mut session => end,
            () = tokio::time::sleep(SESSION_LIMIT) => PairStage::Failed {
                message: "Pairing took too long and was stopped. Start again when both devices are ready.".into(),
                code: fail_code::SESSION_LIMIT.into(),
                params: Some(PairFailParams::SessionLimit { limit_s: SESSION_LIMIT.as_secs() }),
            },
            Ok(_) = cancel.wait_for(|c| *c) => match timeout(CANCEL_GRACE, &mut session).await {
                Ok(end) => end,
                Err(_) => cancelled(),
            },
        }
    }

    /// Change this session's view and tell the UI.
    fn set(&self, f: impl FnOnce(&mut PairingView)) {
        let view = {
            let mut cur = lock(&self.ctx.slot.current);
            let Some(l) = cur.as_mut().filter(|l| l.view.id == self.id) else {
                return;
            };
            f(&mut l.view);
            l.view.clone()
        };
        self.ctx.host.pairing_changed(&view);
    }

    async fn session(&self, plan: Plan) -> PairStage {
        // The pairing lock is held (`start`): a device key rotation of this
        // computer that was sent waits for this session to end before it
        // promotes, and this session doesn't pair under a key about to go.
        if let Some((code, why)) = rotation_blocks_pairing(&DataDir::new(&self.ctx.data_dir)) {
            return PairStage::failed(code, why);
        }
        // Keeping the retired keys A holds; a rotation here reaches the
        // paired peers through the app's requester, which re-reads the
        // identity after pairing (`Requester::maintain_keys`).
        let identity = match crate::requester::load_identity(&self.ctx.data_dir, Timestamp::now()) {
            Ok((id, _)) => id,
            Err(e) => {
                return PairStage::failed(
                    fail_code::IDENTITY_ERROR,
                    format!("Couldn't load this computer's Batonly identity: {e}"),
                );
            }
        };
        let url = match &plan {
            Plan::Show { relay } => relay.clone(),
            Plan::Join { payload } => payload.relay.clone(),
        };
        let mut client = match self.connect(&url, &identity).await {
            Ok(c) => c,
            Err(stage) => return stage,
        };
        let device = Device {
            identity: &identity,
            name: self.name.as_deref(),
            features: &[],
        };
        let opts = relay_pairing::Options::default();
        let result = match plan {
            Plan::Show { relay } => match Inviter::open(&mut client, device, &relay, &opts).await {
                Ok(inviter) => {
                    let link = inviter.link().as_str().to_owned();
                    let app_link = inviter
                        .invitation()
                        .payload()
                        .to_app_link()
                        .as_str()
                        .to_owned();
                    let expires = inviter.invitation().expires_at().to_string();
                    *lock(&self.link) = Some((link.clone(), app_link.clone(), expires.clone()));
                    self.set(|v| {
                        v.stage = PairStage::Link {
                            link,
                            app_link,
                            expires_at: expires,
                        };
                    });
                    inviter.run(&mut client, device, self, &opts).await
                }
                Err(e) => Err(e),
            },
            Plan::Join { payload } => {
                relay_pairing::join(*payload, &mut client, device, self, &opts).await
            }
        };
        let _ = timeout(Duration::from_secs(5), client.close()).await;
        match result {
            Ok(p) => PairStage::Paired {
                device_id: p.record.device_id.to_string(),
                name: p
                    .record
                    .name
                    .as_deref()
                    .and_then(crate::cards::clean_device_name),
                other_joiners: 0,
            },
            Err(e) => {
                let code = error_code(&e);
                if code == fail_code::LINK_LEAKED {
                    self.set(|v| v.leaked = true);
                }
                PairStage::Failed {
                    message: explain(&e, self.role),
                    code: code.to_owned(),
                    params: fail_params(&e, self.role, &url),
                }
            }
        }
    }

    async fn connect(&self, url: &str, id: &DeviceIdentity) -> Result<Client, PairStage> {
        let mut cancel = self.cancel.clone();
        let options = client::Options::default();
        let connect = Client::connect(url, id.device.signing_key(), &options);
        tokio::select! {
            r = timeout(CONNECT_TIMEOUT, connect) => match r {
                Ok(Ok((c, _))) => Ok(c),
                Ok(Err(e)) => Err(relay_unreachable(
                    url,
                    format!(
                        "Couldn't connect to the relay {} ({e}).",
                        core_pairing::relay_host(url)
                    ),
                )),
                Err(_) => Err(relay_unreachable(
                    url,
                    format!(
                        "The relay {} didn't answer. Check the network and try again.",
                        core_pairing::relay_host(url)
                    ),
                )),
            },
            _ = cancel.wait_for(|c| *c) => Err(cancelled()),
        }
    }
}

/// Cancelled on this device.
fn cancelled() -> PairStage {
    PairStage::failed(fail_code::CANCELLED, "Pairing cancelled.")
}

/// The relay at `url` can't be reached or doesn't answer.
fn relay_unreachable(url: &str, message: String) -> PairStage {
    PairStage::Failed {
        message,
        code: fail_code::RELAY_UNREACHABLE.into(),
        params: Some(PairFailParams::Relay {
            relay_host: core_pairing::relay_host(url),
        }),
    }
}

/// The code of a session's failure ([`fail_code`]): the errors.md code
/// when the handshake itself ended it, else this app's own. Every failure
/// has one.
fn error_code(e: &PairError) -> &'static str {
    use core_pairing::PairingError as P;
    match e {
        PairError::Pairing(P::UnsupportedVersion { .. }) => fail_code::UNSUPPORTED_VERSION,
        PairError::Pairing(P::NameMismatch | P::EncKeyMismatch) => fail_code::ANSWER_MISMATCH,
        PairError::Pairing(P::Expired) | PairError::LinkExpiredOrUsed => {
            fail_code::LINK_EXPIRED_OR_USED
        }
        PairError::LinkAlreadyUsed(_) => fail_code::LINK_USED,
        // This device ended it for a reason of the handshake itself.
        PairError::Aborted(r) => r.error_code().unwrap_or(fail_code::INTERNAL),
        PairError::Declined(r) => match r {
            DeclineReason::Mismatch => fail_code::PEER_MISMATCH,
            DeclineReason::Timeout => fail_code::PEER_GAVE_UP,
            DeclineReason::BadCommitment
            | DeclineReason::RevealTimeout
            | DeclineReason::LinkLeaked => r.error_code().unwrap_or(fail_code::INTERNAL),
            // Cancelled, or a reason of its own: its text is never a code.
            _ => fail_code::PEER_CANCELLED,
        },
        PairError::TimedOut => fail_code::TIMEOUT,
        PairError::Mismatch => fail_code::SELF_MISMATCH,
        PairError::Cancelled => fail_code::CANCELLED,
        PairError::Persist(_) | PairError::PersistNotTold(_) => fail_code::SAVE_FAILED,
        PairError::AlreadyPaired(_) => fail_code::ALREADY_PAIRED,
        // The connection, not a refusal the relay answered with.
        PairError::Relay(c) if c.code().is_none() => fail_code::RELAY_UNREACHABLE,
        PairError::CleanupNeeded { error, .. } => error_code(error),
        // Another link problem, a sealing failure, a call the relay
        // refused.
        _ => fail_code::INTERNAL,
    }
}

/// The parameters of the failure's code, for the codes that have any.
/// `role` is this device's; `relay` the relay the session used.
fn fail_params(e: &PairError, role: PairRole, relay: &str) -> Option<PairFailParams> {
    match e {
        PairError::Pairing(core_pairing::PairingError::UnsupportedVersion { older, version }) => {
            Some(unsupported_params(*older, *version))
        }
        PairError::Persist(_) | PairError::PersistNotTold(_) => Some(PairFailParams::Save { role }),
        PairError::Relay(c) if c.code().is_none() => Some(PairFailParams::Relay {
            relay_host: core_pairing::relay_host(relay),
        }),
        PairError::CleanupNeeded { error, .. } => fail_params(error, role, relay),
        _ => None,
    }
}

fn unsupported_params(older: bool, version: u64) -> PairFailParams {
    PairFailParams::UnsupportedVersion {
        older,
        peer_version: u32::try_from(version).unwrap_or(u32::MAX),
        ours: u32::try_from(core_pairing::HANDSHAKE).unwrap_or(u32::MAX),
    }
}

/// What to tell the user about a link of another handshake version.
fn unsupported_message(older: bool) -> &'static str {
    if older {
        "This link was made by an older version of Batonly. Ask the other person to update Batonly, then send a new link."
    } else {
        "This link needs a newer version of Batonly. Update Batonly, then open the link again."
    }
}

/// [`PairError`] as the user should read it.
fn explain(e: &PairError, role: PairRole) -> String {
    match e {
        PairError::LinkAlreadyUsed(_) => {
            "This device already answered that link. Ask the other device for a new one.".into()
        }
        PairError::Aborted(r)
        | PairError::Declined(
            r @ (DeclineReason::BadCommitment
            | DeclineReason::RevealTimeout
            | DeclineReason::LinkLeaked),
        ) => r.message().into(),
        PairError::Pairing(core_pairing::PairingError::UnsupportedVersion { older, .. }) => {
            unsupported_message(*older).into()
        }
        PairError::Pairing(
            core_pairing::PairingError::NameMismatch | core_pairing::PairingError::EncKeyMismatch,
        ) => "The other device's answer doesn't match its link, so nothing was paired. Ask for a new link and share it in person or over a channel you trust.".into(),
        PairError::LinkExpiredOrUsed => {
            "This link expired or was already used. Ask the other device for a new one.".into()
        }
        PairError::TimedOut => "Pairing timed out. Start again when both devices are ready.".into(),
        PairError::Declined(DeclineReason::Mismatch) => {
            "The other device said the words don't match. Nothing was paired.".into()
        }
        PairError::Declined(DeclineReason::Timeout) => {
            "The other device gave up waiting. Start again when both devices are ready.".into()
        }
        PairError::Declined(_) => "The other device cancelled pairing.".into(),
        PairError::Mismatch => {
            "You said the words don't match, so nothing was paired. Make a new link and share it in person or over a channel you trust.".into()
        }
        PairError::Cancelled => "Pairing cancelled.".into(),
        // The tidy on the next connection takes the device off the allowlist.
        PairError::CleanupNeeded { error, .. } => explain(error, role),
        // The joiner saves before it confirms, so when this device showed
        // the link the other one may already list it.
        PairError::Persist(m) if role == PairRole::Show => format!(
            "Couldn't save the other device ({m}), so this computer isn't paired with it. The other device was told to drop the pair (it does so when it connects); if it still lists this one, remove it there, then try again."
        ),
        PairError::PersistNotTold(m) if role == PairRole::Show => format!(
            "Couldn't save the other device ({m}), so this computer isn't paired with it, and the other device could not be told to drop the pair. It still lists this one: remove it there, then try again."
        ),
        PairError::AlreadyPaired(d) => format!(
            "This computer already holds a pair with {d} (a pair that was saved but never confirmed counts too). Remove that device from the list, then pair again."
        ),
        PairError::Persist(m) | PairError::PersistNotTold(m) => {
            format!("Couldn't save the other device ({m}), so nothing was paired. Try again.")
        }
        other => format!("Pairing failed: {other}"),
    }
}

impl PairingUi for Runner {
    fn confirm(&self, c: Confirmation) -> impl Future<Output = Decision> + Send {
        let peer = PairPeer::from_confirmation(&c);
        let (tx, rx) = oneshot::channel();
        if let Some(l) = lock(&self.ctx.slot.current)
            .as_mut()
            .filter(|l| l.view.id == self.id)
        {
            l.asking = Some((peer.device_id.clone(), tx));
        }
        self.set(|v| {
            v.stage = PairStage::Confirm { peer: peer.clone() };
        });
        async move {
            // The sender only goes away when the session ends.
            let d = rx.await.unwrap_or(Decision::Cancel);
            // *Doesn't match* ends the session on either side.
            if d == Decision::Match {
                self.set(|v| v.stage = PairStage::Waiting { peer });
            }
            d
        }
    }

    fn already_paired(&self, peer: &batonly_core::types::DeviceId) -> bool {
        // A pair that can't be read counts as held.
        !matches!(DataDir::new(&self.ctx.data_dir).load_peer(peer), Ok(None))
    }

    fn use_link(&self, token: &str, expires_at: Timestamp) -> Result<(), String> {
        DataDir::new(&self.ctx.data_dir)
            .use_link(token, expires_at, Timestamp::now())
            .map_err(|e| e.to_string())
    }

    fn connecting(&self, peer: &batonly_core::types::DeviceId) {
        let device_id = peer.to_string();
        self.set(|v| v.stage = PairStage::PeerConnecting { device_id });
    }

    fn cancelled(&self) -> impl Future<Output = ()> + Send {
        let mut rx = self.cancel.clone();
        async move {
            if rx.wait_for(|c| *c).await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }

    fn persist(&self, paired: &Paired) -> Result<(), String> {
        save_peer(&self.ctx.data_dir, paired)
    }
}

fn save_peer(dir: &Path, paired: &Paired) -> Result<(), String> {
    // A save that reports a failure leaves no record (`save_new_peer`).
    DataDir::new(dir)
        .save_new_peer(&StoredPeer::from_paired(paired))
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ui-contract.md § 2.2's *Failure codes* table lists exactly
    /// [`fail_code::ALL`], no more, no less.
    #[test]
    fn the_documented_fail_codes_are_the_ones_the_app_sets() {
        const DOC: &str = include_str!("../../../docs/dev/ui-contract.md");
        let table = DOC
            .split("\n**Failure codes** for the `failed` stage")
            .nth(1)
            .expect("ui-contract.md § 2.2 has the failure codes table");
        let mut documented: Vec<&str> = table
            .lines()
            .skip(1)
            .skip_while(|l| !l.starts_with('|'))
            .take_while(|l| l.starts_with('|'))
            .filter_map(|l| l.strip_prefix("| `"))
            .filter_map(|l| l.split_once("` |").map(|(c, _)| c))
            .collect();
        documented.sort_unstable();
        let mut set = fail_code::ALL.to_vec();
        set.sort_unstable();
        assert_eq!(documented, set);
    }

    /// #279 R2-1: the refusal for programs that would act as this device's
    /// ID while its own key change is past "sent". Nothing without a key
    /// change, nothing before "sent", the doing in the words, and an
    /// unreadable key store refuses.
    #[test]
    fn a_sent_key_change_refuses_other_programs_and_nothing_else_does() {
        use batonly_core::crypto::DeviceIdentity;
        let dir = tempfile::tempdir().unwrap();
        let dd = DataDir::new(dir.path());
        assert!(rotation_sent_refusal(&dd, "x").is_none(), "no identity yet");
        let ks = dd.key_store().unwrap();
        let now = Timestamp::now();
        let _ = DeviceIdentity::load_or_create(&ks, now).unwrap();
        assert!(rotation_sent_refusal(&dd, "x").is_none());
        let later = now.plus_seconds(5);
        let p = DeviceIdentity::begin_rotation(&ks, later, later).unwrap();
        assert!(rotation_sent_refusal(&dd, "x").is_none(), "not sent yet");
        DeviceIdentity::mark_rotation_sent(&ks, &p.new_id()).unwrap();
        let (code, why) = rotation_sent_refusal(&dd, "answer it").unwrap();
        assert_eq!(code, fail_code::KEY_ROTATION_RUNNING);
        assert!(why.ends_with("then answer it."), "{why}");
        // Pairing's own check is the same test with its own words.
        let (code, why) = rotation_blocks_pairing(&dd).unwrap();
        assert_eq!(code, fail_code::KEY_ROTATION_RUNNING);
        assert!(why.ends_with("then pair."), "{why}");
        // An unreadable identity fails closed.
        batonly_core::crypto::KeyStore::put(&ks, batonly_core::crypto::IDENTITY_ENTRY, b"junk")
            .unwrap();
        let (code, _) = rotation_sent_refusal(&dd, "x").unwrap();
        assert_eq!(code, fail_code::IDENTITY_ERROR);
    }

    /// #333: a save that reports a failure after the file was renamed (the
    /// folder's fsync) leaves no record, so it cannot later refuse pairing
    /// again (`already_paired`).
    #[test]
    fn a_save_that_fails_after_the_rename_leaves_no_record() {
        use batonly_relay_client::device_dir::test_hooks::{block_save, fail_after_rename};
        let dir = tempfile::tempdir().unwrap();
        let dd = DataDir::new(dir.path());
        let me = dd.identity(Timestamp::now()).unwrap().0;
        let other = batonly_core::crypto::DeviceKey::from_seed(&[5; 32]);
        let paired = Paired {
            record: batonly_core::pairing::PeerRecord {
                device_id: other.device_id(),
                name: Some("x".into()),
                enc_key: batonly_core::crypto::EncKeyStatement::sign(
                    &other,
                    &batonly_core::crypto::EncryptionSecret::generate()
                        .unwrap()
                        .public_key(),
                    Timestamp::now(),
                ),
                relay: "ws://127.0.0.1:4100/v1/ws".into(),
                versions: vec![1],
                features: Vec::new(),
                paired_at: Timestamp::now(),
                safety_code: batonly_core::pairing::SafetyCode::from_hash(&[0; 64]),
                safety_code_verified: true,
                safety_code_version: 2,
                safety_code_verified_at: None,
                role: batonly_core::pairing::Role::Inviter,
                own_device: false,
                joined_by_link: false,
            },
            last_seq_sent: 0,
            last_seq_received: 0,
            seen: Vec::new(),
            peer_paired_at_ms: 1,
        };
        let _ = me;
        let file = dd
            .peers_dir()
            .unwrap()
            .join(format!("{}.json", other.device_id()));
        fail_after_rename(&file, true);
        let saved = save_peer(dir.path(), &paired);
        fail_after_rename(&file, false);
        assert!(saved.is_err());
        assert!(
            matches!(dd.load_peer(&other.device_id()), Ok(None)),
            "no record is left"
        );
        // And a save that works is kept.
        assert!(save_peer(dir.path(), &paired).is_ok());
        assert!(matches!(dd.load_peer(&other.device_id()), Ok(Some(_))));
        // A record that stood before is never removed by a failed save,
        // whether it failed before the rename or after it.
        block_save(&file, true);
        assert!(save_peer(dir.path(), &paired).is_err());
        block_save(&file, false);
        assert!(matches!(dd.load_peer(&other.device_id()), Ok(Some(_))));
        fail_after_rename(&file, true);
        assert!(save_peer(dir.path(), &paired).is_err());
        fail_after_rename(&file, false);
        assert!(matches!(dd.load_peer(&other.device_id()), Ok(Some(_))));
    }

    #[test]
    fn a_link_shows_its_relay_before_anything_is_contacted() {
        let dir = tempfile::tempdir().unwrap();
        let link = |relay: &str| {
            PairingPayload::create(
                relay,
                batonly_core::crypto::DeviceKey::from_seed(&[3; 32]).device_id(),
                [9; 32],
                None,
                vec![],
                Timestamp::now(),
            )
            .unwrap()
            .to_link()
            .as_str()
            .to_owned()
        };
        let usual = "wss://staging.example:2096/v1/ws";
        assert_eq!(
            link_relay(&format!(" {}\n", link(usual)), dir.path(), usual),
            Some(LinkRelay {
                host: "staging.example".into(),
                usual: true,
                refused: false,
            })
        );
        assert_eq!(
            link_relay(&link("wss://relay.evil.example/v1/ws"), dir.path(), usual),
            Some(LinkRelay {
                host: "relay.evil.example".into(),
                usual: false,
                refused: false,
            })
        );
        // #740: the usual host on another port, or another path, is another
        // relay: asked about, not waved through.
        for other in [
            "wss://staging.example:2097/v1/ws",
            "wss://staging.example:2096/other/ws",
        ] {
            let l = link_relay(&link(other), dir.path(), usual).unwrap();
            assert!(!l.usual, "{other}");
        }
        assert_eq!(link_relay("not a link", dir.path(), usual), None);
    }

    struct NoHost;

    impl PairingHost for NoHost {
        fn pairing_changed(&self, _view: &PairingView) {}
        fn wake_worker(&self) {}
    }

    /// A pin that can't be read may name the relay this device uses: the
    /// one-relay check can't be made, so pairing is refused (showing a
    /// link and joining one) before anything is contacted.
    #[test]
    fn pairing_is_refused_while_a_pin_cant_be_read() {
        let dir = tempfile::tempdir().unwrap();
        let peers = DataDir::new(dir.path()).peers_dir().unwrap();
        let other = batonly_core::crypto::DeviceKey::from_seed(&[4; 32]).device_id();
        std::fs::write(peers.join(format!("{other}.json")), b"not a pin").unwrap();
        let ctx = || Context {
            data_dir: dir.path().to_path_buf(),
            gate: Arc::default(),
            slot: Arc::default(),
            host: Arc::new(NoHost),
            default_relay: "wss://staging.example:2096/v1/ws".into(),
        };
        let link = PairingPayload::create(
            "wss://staging.example:2096/v1/ws",
            batonly_core::crypto::DeviceKey::from_seed(&[3; 32]).device_id(),
            [9; 32],
            None,
            vec![],
            Timestamp::now(),
        )
        .unwrap()
        .to_link()
        .as_str()
        .to_owned();
        for start in [
            PairStart::Show { name: None },
            PairStart::Join { link, name: None },
        ] {
            let c = ctx();
            let slot = Arc::clone(&c.slot);
            let err = Session::start(c, start).unwrap_err().to_string();
            assert!(err.contains("can't be read"), "{err}");
            assert!(!slot.running(), "nothing started");
        }
    }

    /// The same while the folder of pins can't be listed: the pins in it
    /// are not "nothing paired".
    #[cfg(unix)]
    #[test]
    fn pairing_is_refused_while_the_pins_cant_be_listed() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let dd = DataDir::new(dir.path());
        assert_eq!(unreadable_record(&dd), None, "no folder: nothing paired");
        let peers = dd.peers_dir().unwrap();
        assert_eq!(unreadable_record(&dd), None, "an empty folder");
        std::fs::set_permissions(&peers, std::fs::Permissions::from_mode(0o000)).unwrap();
        let listed = std::fs::read_dir(&peers).is_ok();
        let why = unreadable_record(&dd);
        let slot = Arc::<Slot>::default();
        let started = Session::start(
            Context {
                data_dir: dir.path().to_path_buf(),
                gate: Arc::default(),
                slot: Arc::clone(&slot),
                host: Arc::new(NoHost),
                default_relay: "wss://staging.example:2096/v1/ws".into(),
            },
            PairStart::Show { name: None },
        );
        std::fs::set_permissions(&peers, std::fs::Permissions::from_mode(0o700)).unwrap();
        if listed {
            // Permissions don't bind this user (root): nothing to test.
            return;
        }
        let why = why.expect("refused");
        assert!(why.contains("can't be read"), "{why}");
        let err = started.unwrap_err().to_string();
        assert!(err.contains("can't be read"), "{err}");
        assert!(!slot.running(), "nothing started");
    }

    /// A pin of the device with key seed `seed`, as pairing stores it.
    fn stored(seed: u8) -> StoredPeer {
        use batonly_core::crypto::{DeviceKey, EncKeyStatement};
        use batonly_core::pairing::{PeerRecord, Role, SafetyCode};
        let key = DeviceKey::from_seed(&[seed; 32]);
        let now = Timestamp::now();
        StoredPeer {
            record: PeerRecord {
                device_id: key.device_id(),
                name: Some("B".into()),
                enc_key: EncKeyStatement::sign(&key, &[9u8; 32], now),
                relay: "wss://staging.example:2096/v1/ws".into(),
                versions: vec![1],
                features: Vec::new(),
                paired_at: now,
                safety_code: SafetyCode::from_hash(&[0; 64]),
                safety_code_verified: true,
                safety_code_version: 2,
                safety_code_verified_at: None,
                role: Role::Joiner,
                own_device: false,
                joined_by_link: false,
            },
            last_seq_sent: 0,
            last_seq_received: 0,
            seen: Vec::new(),
            peer_paired_at_ms: None,
        }
    }

    /// A pin that doesn't read at first (being saved or removed just
    /// then, or open in another program for a moment) is read again before
    /// pairing is refused over it: reading on the last try refuses
    /// nothing, and one that never reads is refused after the last try.
    #[test]
    fn a_pin_that_reads_on_a_later_try_refuses_nothing() {
        use std::cell::Cell;
        let dir = tempfile::tempdir().unwrap();
        let dd = DataDir::new(dir.path());
        let peers = dd.peers_dir().unwrap();
        let id = batonly_core::crypto::DeviceKey::from_seed(&[4; 32]).device_id();
        let busy = format!(
            "{}: in use by another program; read again on the next pass",
            peers.join(format!("{id}.json")).display()
        );
        let (reads, pauses) = (Cell::new(0), Cell::new(0));
        let flaky = || {
            reads.set(reads.get() + 1);
            if reads.get() < PIN_READ_TRIES {
                vec![busy.clone()]
            } else {
                Vec::new()
            }
        };
        let pause = || pauses.set(pauses.get() + 1);
        assert_eq!(unreadable_after(&dd, flaky, pause), None);
        assert_eq!((reads.get(), pauses.get()), (PIN_READ_TRIES, 2));

        reads.set(0);
        pauses.set(0);
        let never = || {
            reads.set(reads.get() + 1);
            vec![busy.clone()]
        };
        let why = unreadable_after(&dd, never, pause).expect("refused");
        assert!(why.contains("in use by another program"), "{why}");
        assert_eq!((reads.get(), pauses.get()), (PIN_READ_TRIES, 2));
    }

    /// A `.json` file in the peers folder whose name is not a device ID
    /// (a backup, a copy) is no device's record: it doesn't refuse
    /// pairing. A device's record that can't be read still does, and the
    /// refusal names that file and the way out.
    #[test]
    fn a_file_that_is_no_devices_record_doesnt_refuse_pairing() {
        let dir = tempfile::tempdir().unwrap();
        let dd = DataDir::new(dir.path());
        let peers = dd.peers_dir().unwrap();
        std::fs::write(peers.join("backup.json"), b"not a pin").unwrap();
        // A copy of a real pin under another name.
        let pin = stored(5);
        dd.save_peer(&pin).unwrap();
        std::fs::copy(
            peers.join(format!("{}.json", pin.record.device_id)),
            peers.join("copy of B.json"),
        )
        .unwrap();
        assert_eq!(dd.load_peers().1.len(), 2, "both are warned about");
        assert_eq!(unreadable_record(&dd), None);

        let id = batonly_core::crypto::DeviceKey::from_seed(&[4; 32]).device_id();
        std::fs::write(peers.join(format!("{id}.json")), b"not a pin").unwrap();
        let why = unreadable_record(&dd).expect("refused");
        assert!(why.contains(&format!("{id}.json")), "{why}");
        assert!(why.contains("can't be read"), "{why}");
        assert!(why.contains("delete the file"), "{why}");
        assert!(why.contains("pairing again"), "{why}");
        assert!(!why.contains("backup.json"), "{why}");
    }

    /// A record under one device's name that names another device has its
    /// own refusal, with its own way out.
    #[test]
    fn a_record_that_names_another_device_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let dd = DataDir::new(dir.path());
        let peers = dd.peers_dir().unwrap();
        let pin = stored(5);
        dd.save_peer(&pin).unwrap();
        let other = batonly_core::crypto::DeviceKey::from_seed(&[4; 32]).device_id();
        std::fs::copy(
            peers.join(format!("{}.json", pin.record.device_id)),
            peers.join(format!("{other}.json")),
        )
        .unwrap();
        let why = unreadable_record(&dd).expect("refused");
        assert!(why.contains("names another device"), "{why}");
        assert!(why.contains(&format!("{other}.json")), "{why}");
        assert!(why.contains("delete it"), "{why}");
        assert!(!why.contains("can't be read"), "{why}");
    }

    #[test]
    fn the_gate_keeps_the_worker_off_while_paused() {
        let g = Gate::default();
        assert!(g.go_online());
        g.pause();
        assert!(!g.wait_offline(Duration::from_millis(10)), "still online");
        g.offline();
        assert!(g.wait_offline(Duration::from_millis(10)));
        assert!(!g.go_online(), "paused: must not connect");
        g.resume();
        assert!(g.go_online());
    }

    #[test]
    fn waiting_for_the_handover_wakes_when_the_worker_goes_offline() {
        let g = Arc::new(Gate::default());
        assert!(g.go_online());
        g.pause();
        let g2 = Arc::clone(&g);
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            g2.offline();
        });
        assert!(g.wait_offline(Duration::from_secs(5)));
        t.join().unwrap();
    }

    #[test]
    fn a_late_answer_for_another_session_or_device_is_refused() {
        let slot = Slot::default();
        let (cancel, _) = watch::channel(false);
        let (tx, mut rx) = oneshot::channel();
        *lock(&slot.current) = Some(Live {
            view: PairingView {
                id: 2,
                role: PairRole::Show,
                stage: PairStage::Connecting,
                leaked: false,
                declined_one: false,
            },
            asking: Some(("peer-a".into(), tx)),
            cancel,
        });
        assert!(slot.decide(1, "peer-a", true).is_err(), "old session");
        assert!(slot.decide(2, "peer-b", true).is_err(), "other device");
        assert!(rx.try_recv().is_err(), "nothing answered yet");
        slot.decide(2, "peer-a", false).unwrap();
        assert_eq!(rx.try_recv().unwrap(), Decision::NoMatch);
        assert!(slot.decide(2, "peer-a", true).is_err(), "answered once");
    }

    #[test]
    fn names_are_trimmed_and_checked() {
        assert_eq!(clean_name(None).unwrap(), None);
        assert_eq!(clean_name(Some("  ".into())).unwrap(), None);
        assert_eq!(
            clean_name(Some(" Sam's laptop ".into()))
                .unwrap()
                .as_deref(),
            Some("Sam's laptop")
        );
        assert!(clean_name(Some("a\nb".into())).is_err());
    }

    /// Collects the views a session publishes.
    #[derive(Default)]
    struct Seen(Mutex<Vec<PairingView>>);

    impl PairingHost for Seen {
        fn pairing_changed(&self, view: &PairingView) {
            lock(&self.0).push(view.clone());
        }
        fn wake_worker(&self) {}
    }

    /// A pairing link like the app's own, but with handshake version `v`.
    fn link_of_version(v: u64) -> String {
        let mut payload = PairingPayload::create(
            "wss://relay.batonly.ai/v1/ws",
            batonly_core::crypto::DeviceKey::from_seed(&[3; 32]).device_id(),
            [9; 32],
            None,
            vec![],
            Timestamp::now(),
        )
        .unwrap()
        .to_value();
        payload["v"] = serde_json::json!(v);
        format!(
            "{}{}",
            core_pairing::LINK_PREFIX,
            batonly_core::types::b64u_encode(serde_json::to_vec(&payload).unwrap())
        )
    }

    /// A link of another handshake version ends the session at once as
    /// `failed` with `pair.unsupported_version` and who has to update, as
    /// data: the UI words it without reading the English. Nothing runs
    /// and the next session can start.
    #[test]
    fn a_link_of_another_version_fails_with_who_has_to_update() {
        let dir = tempfile::tempdir().unwrap();
        let seen = Arc::new(Seen::default());
        let slot = Arc::new(Slot::default());
        let ctx = || Context {
            data_dir: dir.path().to_path_buf(),
            gate: Arc::new(Gate::default()),
            slot: Arc::clone(&slot),
            host: Arc::clone(&seen) as Arc<dyn PairingHost>,
            default_relay: "wss://relay.batonly.ai/v1/ws".into(),
        };
        let ours = u32::try_from(core_pairing::HANDSHAKE).unwrap();
        // (the link's v, as the UI gets it, who is older, the sentence)
        for (n, (v, shown, older, says)) in [
            (1, 1, true, "older version"),
            (u64::from(ours) + 1, ours + 1, false, "newer version"),
            // Beyond what a script number holds exactly: the maximum.
            (u64::MAX, u32::MAX, false, "newer version"),
            ((1 << 53) + 1, u32::MAX, false, "newer version"),
        ]
        .into_iter()
        .enumerate()
        {
            let view = Session::start(
                ctx(),
                PairStart::Join {
                    link: format!(" {}\n", link_of_version(v)),
                    name: None,
                },
            )
            .unwrap();
            assert_eq!(view.role, PairRole::Join);
            assert!(!view.leaked);
            let PairStage::Failed {
                message,
                code,
                params,
            } = &view.stage
            else {
                panic!("v{v}: {view:?}")
            };
            assert!(message.contains(says), "{message}");
            assert_eq!(code, "pair.unsupported_version");
            assert_eq!(
                params,
                &Some(PairFailParams::UnsupportedVersion {
                    older,
                    peer_version: shown,
                    ours,
                })
            );
            // As the UI reads it.
            let json = serde_json::to_value(&view).unwrap();
            assert_eq!(json["stage"], "failed");
            assert_eq!(json["code"], "pair.unsupported_version");
            assert_eq!(
                json["params"],
                serde_json::json!({"older": older, "peer_version": shown, "ours": ours})
            );
            // It is the last session, told to the UI, and over.
            assert_eq!(slot.view().as_ref(), Some(&view));
            assert_eq!(lock(&seen.0).len(), n + 1);
            assert_eq!(lock(&seen.0).last(), Some(&view));
            assert!(!slot.running());
            slot.cancel(view.id);
        }
        // Each is a session of its own.
        let ids: Vec<u64> = lock(&seen.0).iter().map(|v| v.id).collect();
        assert_eq!(ids, [1, 2, 3, 4]);
        // Nothing was written: no lock held, no link marked used.
        assert!(DataDir::new(dir.path()).pairing_guard().is_ok());

        // Text that is no link at all is still refused outright.
        let err = Session::start(
            ctx(),
            PairStart::Join {
                link: "https://example.com/pair#abc".into(),
                name: None,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("isn't a Batonly pairing link"));
        assert_eq!(lock(&seen.0).len(), 4);
    }

    /// A session that ends at once never takes the slot from a running
    /// one: the look and the write are one step. Many starts at once take
    /// the slot one at a time, each with its own ID, and of many that
    /// would run only one gets it.
    #[test]
    fn the_slot_is_taken_in_one_step() {
        let dir = tempfile::tempdir().unwrap();
        let seen = Arc::new(Seen::default());
        let slot = Arc::new(Slot::default());
        let ctx = || Context {
            data_dir: dir.path().to_path_buf(),
            gate: Arc::new(Gate::default()),
            slot: Arc::clone(&slot),
            host: Arc::clone(&seen) as Arc<dyn PairingHost>,
            default_relay: "wss://relay.batonly.ai/v1/ws".into(),
        };
        let failed = || PairStage::failed(fail_code::INTERNAL, "x");

        // Sessions that end at once, from many threads: all are told to
        // the UI, each with an ID of its own, and the last one stays.
        let link = link_of_version(1);
        let views: Vec<PairingView> = std::thread::scope(|s| {
            let starts: Vec<_> = (0..32)
                .map(|_| {
                    s.spawn(|| {
                        Session::start(
                            ctx(),
                            PairStart::Join {
                                link: link.clone(),
                                name: None,
                            },
                        )
                        .unwrap()
                    })
                })
                .collect();
            starts.into_iter().map(|t| t.join().unwrap()).collect()
        });
        let mut ids: Vec<u64> = views.iter().map(|v| v.id).collect();
        ids.sort_unstable();
        assert_eq!(ids, (1..=32).collect::<Vec<u64>>());
        assert!(views.contains(&slot.view().unwrap()));
        assert_eq!(lock(&seen.0).len(), 32);

        // Many that would run, at once: exactly one takes the slot.
        let taken: usize = std::thread::scope(|s| {
            let claims: Vec<_> = (0..32)
                .map(|_| {
                    s.spawn(|| {
                        let (cancel, _) = watch::channel(false);
                        slot.claim(PairRole::Show, PairStage::Connecting, cancel)
                            .is_ok()
                    })
                })
                .collect();
            claims
                .into_iter()
                .map(|t| usize::from(t.join().unwrap()))
                .sum()
        });
        assert_eq!(taken, 1);
        let running = slot.view().unwrap();
        assert_eq!(running.stage, PairStage::Connecting);
        assert_eq!(running.id, 33);

        // While it runs, a session that would end at once is refused and
        // leaves it alone, also when it gets past the first look.
        let err = Session::ended_at_once(&ctx(), PairRole::Join, failed()).unwrap_err();
        assert!(err.to_string().contains("already running"));
        let err = Session::start(
            ctx(),
            PairStart::Join {
                link: link.clone(),
                name: None,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("already running"));
        assert_eq!(slot.view(), Some(running));
        assert_eq!(lock(&seen.0).len(), 32, "nothing new was told");
    }

    /// Every way a session fails has a code, with the English kept; the
    /// codes with parameters carry them, the others no `params` member.
    #[test]
    #[allow(clippy::too_many_lines)] // one table of every failure
    fn every_failure_has_a_code() {
        use core_pairing::PairingError as P;
        const RELAY: &str = "wss://relay.batonly.ai/v1/ws";
        let stage = |e: &PairError, role: PairRole| PairStage::Failed {
            message: explain(e, role),
            code: error_code(e).to_owned(),
            params: fail_params(e, role, RELAY),
        };
        let json = |s: &PairStage| serde_json::to_value(s).unwrap();
        let closed = || PairError::Relay(client::ClientError::Closed(None));
        let refused = PairError::Relay(client::ClientError::Relay {
            code: batonly_relay_client::frames::ErrorCode::RateLimited,
            message: "slow down".into(),
            retry_after_ms: None,
        });
        let peer = batonly_core::crypto::DeviceKey::from_seed(&[3; 32]).device_id();
        let none = serde_json::Value::Null;
        let host = serde_json::json!({"relay_host": "relay.batonly.ai"});
        let cases: Vec<(PairError, &str, serde_json::Value)> = vec![
            (PairError::Cancelled, "pair_cancelled", none.clone()),
            (PairError::TimedOut, "pair_timeout", none.clone()),
            (closed(), "relay_unreachable", host.clone()),
            (
                PairError::Relay(client::ClientError::Timeout(Duration::from_secs(10))),
                "relay_unreachable",
                host.clone(),
            ),
            (refused, "internal", none.clone()),
            (
                PairError::Pairing(P::UnsupportedVersion {
                    older: true,
                    version: 1,
                }),
                "pair.unsupported_version",
                serde_json::json!({"older": true, "peer_version": 1, "ours": 2}),
            ),
            (
                PairError::Aborted(DeclineReason::BadCommitment),
                "pair.bad_commitment",
                none.clone(),
            ),
            (
                PairError::Declined(DeclineReason::BadCommitment),
                "pair.bad_commitment",
                none.clone(),
            ),
            (
                PairError::Aborted(DeclineReason::RevealTimeout),
                "pair.reveal_timeout",
                none.clone(),
            ),
            (
                PairError::Declined(DeclineReason::LinkLeaked),
                "pair.link_leaked",
                none.clone(),
            ),
            (
                PairError::LinkAlreadyUsed("used".into()),
                "pair.link_used",
                none.clone(),
            ),
            (
                PairError::LinkExpiredOrUsed,
                "link_expired_or_used",
                none.clone(),
            ),
            (
                PairError::Pairing(P::Expired),
                "link_expired_or_used",
                none.clone(),
            ),
            (PairError::Mismatch, "self_mismatch", none.clone()),
            (
                PairError::Declined(DeclineReason::Mismatch),
                "peer_mismatch",
                none.clone(),
            ),
            (
                PairError::Declined(DeclineReason::Timeout),
                "peer_gave_up",
                none.clone(),
            ),
            (
                PairError::Declined(DeclineReason::Cancelled),
                "peer_cancelled",
                none.clone(),
            ),
            // The other device's own text is never a code.
            (
                PairError::Declined(DeclineReason::Other("pair_timeout".into())),
                "peer_cancelled",
                none.clone(),
            ),
            (
                PairError::Pairing(P::NameMismatch),
                "answer_mismatch",
                none.clone(),
            ),
            (
                PairError::Pairing(P::EncKeyMismatch),
                "answer_mismatch",
                none.clone(),
            ),
            (
                PairError::Persist("disk full".into()),
                "save_failed",
                serde_json::json!({"role": "show"}),
            ),
            (
                PairError::Pairing(P::NoCommonVersion),
                "internal",
                none.clone(),
            ),
            // What ended the session is what counts, not the tidy left.
            (
                PairError::CleanupNeeded {
                    peer,
                    error: Box::new(closed()),
                },
                "relay_unreachable",
                host.clone(),
            ),
        ];
        for (e, code, params) in &cases {
            let j = json(&stage(e, PairRole::Show));
            assert_eq!(j["stage"], "failed", "{e:?}");
            assert_eq!(j["code"], *code, "{e:?}");
            assert!(j["message"].as_str().is_some_and(|m| !m.is_empty()));
            assert_eq!(j.get("params").unwrap_or(&none), params, "{e:?}");
        }
        assert_eq!(
            json(&stage(&PairError::Persist("x".into()), PairRole::Join))["params"],
            serde_json::json!({"role": "join"})
        );

        // The failures outside the session itself.
        assert_eq!(
            json(&cancelled()),
            serde_json::json!({
                "stage": "failed", "code": "pair_cancelled", "message": "Pairing cancelled."
            })
        );
        let unreachable = json(&relay_unreachable(RELAY, "No answer.".into()));
        assert_eq!(unreachable["code"], "relay_unreachable");
        assert_eq!(unreachable["params"], host);
    }

    /// A relay nothing listens on: the session ends as `relay_unreachable`
    /// with the relay's host; cancelling a session ends it as
    /// `pair_cancelled`.
    #[test]
    fn an_unreachable_relay_and_a_cancel_end_with_their_codes() {
        let dir = tempfile::tempdir().unwrap();
        let seen = Arc::new(Seen::default());
        let slot = Arc::new(Slot::default());
        let ctx = |relay: &str| Context {
            data_dir: dir.path().to_path_buf(),
            gate: Arc::new(Gate::default()),
            slot: Arc::clone(&slot),
            host: Arc::clone(&seen) as Arc<dyn PairingHost>,
            default_relay: relay.into(),
        };
        let ended = |id: u64| {
            let until = std::time::Instant::now() + Duration::from_secs(60);
            loop {
                if let Some(v) = slot.view().filter(|v| v.id == id && v.stage.is_over()) {
                    return serde_json::to_value(v).unwrap();
                }
                assert!(std::time::Instant::now() < until, "the session never ended");
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        // Nothing listens on the discard port.
        let first = Session::start(
            ctx("ws://127.0.0.1:9/v1/ws"),
            PairStart::Show { name: None },
        )
        .unwrap();
        let end = ended(first.id);
        assert_eq!(end["stage"], "failed");
        assert_eq!(end["code"], "relay_unreachable");
        assert_eq!(
            end["params"],
            serde_json::json!({"relay_host": "127.0.0.1"})
        );
        assert!(end["message"].as_str().unwrap().contains("127.0.0.1"));

        // Cancelled while it waits for the app's connection to be handed
        // over (the gate says the worker is still online).
        let gate = Arc::new(Gate::default());
        assert!(gate.go_online());
        let second = Session::start(
            Context {
                gate: Arc::clone(&gate),
                ..ctx("ws://127.0.0.1:9/v1/ws")
            },
            PairStart::Show { name: None },
        )
        .unwrap();
        slot.cancel(second.id);
        let end = ended(second.id);
        assert_eq!(end["stage"], "failed");
        assert_eq!(end["code"], "pair_cancelled");
        assert!(end.get("params").is_none());
    }
}
