//! Re-verifying an existing pair
//! ([pairing.md § Re-verifying an existing pair](../../../../docs/protocol/pairing.md#re-verifying-an-existing-pair)).
//!
//! The same commit-then-reveal as the pairing handshake, between two
//! devices that are already paired: the **initiator** `R` (whose user
//! started it) commits to `nonce_R`; the **responder** `P` asks its user,
//! and only when that user accepts sends `nonce_P`; `R` reveals `nonce_R`
//! and shows the words once the relay accepted that push; `P` opens the
//! commitment and shows the words. Each user taps *Match* or *Doesn't
//! match*, and each device changes only its own record.
//!
//! [`Reverifier`] is the state machine for one peer, without I/O: the host
//! (A's app, B's connector, the CLI) feeds it the peer's `pair.verify.*`
//! payloads, its own user's actions and the time, and carries out the
//! [`Step`]s it returns: envelopes to send, things to show, and a change to
//! the peer's record. Nonces live only in memory. The host persists the
//! [`PresentedLog`] (the per-peer limit must survive a restart) and, while
//! [`Reverifier::nonce_outstanding`] is set, a marker that lets it flag the
//! pair as incomplete if the process ends before the session does.
//!
//! A device sends `pair.verify.nonce`, a `match` result, or sets
//! `safety_code_verified`, only on an action of its own user in that
//! session ([`Reverifier::accept_prompt`], [`Reverifier::decide`]); nothing
//! here answers on its own. A headless connector lists the pending prompt
//! and a person answers it (`batonly pair verify --respond <peer>`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::{
    Commitment, HANDSHAKE, Nonce, PeerRecord, REVEAL_TIMEOUT_SECS, SAFETY_CODE_VERSION, SafetyCode,
    kind,
};
use crate::crypto::{CryptoError, KeyId};
use crate::jcs;
use crate::types::{DeviceId, Timestamp, Uuid7, b64u_encode};

/// How long a responder waits for its user to accept, and how long either
/// side waits for the other side or its own user before ending a session:
/// 15 minutes.
pub const PROMPT_TIMEOUT_SECS: i64 = 15 * 60;

/// Session IDs a [`Reverifier`] remembers, so that an ID is used once.
const SEEN_SESSIONS: usize = 32;

/// Requests a responder presents per peer in any [`LIMIT_WINDOW_SECS`].
pub const LIMIT_PER_WINDOW: usize = 3;

/// The window of [`LIMIT_PER_WINDOW`]: 24 hours.
pub const LIMIT_WINDOW_SECS: i64 = 24 * 3600;

/// The re-verification transcript (pairing.md § Re-verifying an existing
/// pair): the two device IDs in their roles, each side's current
/// encryption key ID as the initiator sees it, and the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReverifyTranscript {
    /// `R`.
    pub initiator: DeviceId,
    /// `R`'s current encryption key ID.
    pub initiator_kid: KeyId,
    /// `P`.
    pub responder: DeviceId,
    /// The encryption key ID `R` has pinned for `P`.
    pub responder_kid: KeyId,
    /// A fresh `UUIDv7` minted by `R`.
    pub session: Uuid7,
}

impl ReverifyTranscript {
    /// The transcript as JSON.
    #[must_use]
    pub fn to_value(&self) -> Value {
        json!({
            "handshake": HANDSHAKE,
            "purpose": "reverify",
            "initiator": b64u_encode(self.initiator.to_bytes()),
            "initiator_kid": self.initiator_kid.as_str(),
            "responder": b64u_encode(self.responder.to_bytes()),
            "responder_kid": self.responder_kid.as_str(),
            "session": self.session.as_str(),
        })
    }

    /// `JCS(transcript)`.
    ///
    /// # Panics
    ///
    /// Never: the transcript holds only strings and a small integer.
    #[must_use]
    pub fn to_jcs(&self) -> Vec<u8> {
        jcs::to_vec(&self.to_value()).expect("transcript holds only strings")
    }
}

/// How a session ended, as `pair.verify.result {result}` carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyOutcome {
    /// The user tapped *Match*.
    Match,
    /// The user tapped *Doesn't match*.
    Mismatch,
    /// The responder's user declined.
    Declined,
    /// A user cancelled, or the initiator withdrew its request (tie-break).
    Cancelled,
    /// Nobody answered within 15 minutes.
    Timeout,
    /// The reveal did not open the commitment, or a session received a
    /// second, different commitment or nonce (`pair.bad_commitment`).
    BadCommitment,
    /// The responder sent its nonce and the session ended without a valid
    /// reveal (`pair.verify_incomplete`).
    Incomplete,
    /// A session with the peer is already running past its nonce, or the
    /// tie-break kept the other request.
    Busy,
    /// The responder presented its limit of requests for this peer today.
    RateLimited,
    /// A key ID in the request is not the current one (a routine rotation
    /// is in flight): retry once the `identity.update` has arrived.
    StaleKey,
    /// The peer sent `match` before this device had shown its words: no
    /// comparison can have taken place, so the session ends here and
    /// nothing changes. This device's own conclusion: it is never sent,
    /// and a peer's `out_of_order` is read as [`Self::Other`].
    OutOfOrder,
    /// Anything else, as received (untrusted text).
    Other(String),
}

impl VerifyOutcome {
    /// The wire string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Match => "match",
            Self::Mismatch => "mismatch",
            Self::Declined => "declined",
            Self::Cancelled => "cancelled",
            Self::Timeout => "timeout",
            Self::BadCommitment => "bad_commitment",
            Self::Incomplete => "incomplete",
            Self::Busy => "busy",
            Self::RateLimited => "rate_limited",
            Self::StaleKey => "stale_key",
            Self::OutOfOrder => "out_of_order",
            Self::Other(s) => s,
        }
    }

    fn parse(s: &str) -> Self {
        match s {
            "match" => Self::Match,
            "mismatch" => Self::Mismatch,
            "declined" => Self::Declined,
            "cancelled" => Self::Cancelled,
            "timeout" => Self::Timeout,
            "bad_commitment" => Self::BadCommitment,
            "incomplete" => Self::Incomplete,
            "busy" => Self::Busy,
            "rate_limited" => Self::RateLimited,
            "stale_key" => Self::StaleKey,
            other => Self::Other(
                other
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(200)
                    .collect(),
            ),
        }
    }

    /// Whether, coming from the peer, this is shown as a warning (at the
    /// terminal: "<name>'s side said the six words were different, or its
    /// check failed. Nothing was confirmed.").
    #[must_use]
    pub fn is_peer_warning(&self) -> bool {
        matches!(
            self,
            Self::Mismatch | Self::BadCommitment | Self::Incomplete
        )
    }
}

/// Why a `pair.verify.*` message was dropped (ignored and logged) or an
/// action refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ReverifyError {
    /// A body is malformed.
    #[error("malformed {0}")]
    Malformed(&'static str),
    /// A message for an unknown or finished session.
    #[error("re-verification message for an unknown or finished session")]
    UnknownSession,
    /// A message or action that does not fit the session's state.
    #[error("unexpected re-verification step: {0}")]
    Unexpected(&'static str),
    /// A session with this peer is already running.
    #[error("a re-verification with this device is already running")]
    Busy,
    /// Randomness failed.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

// ---------- bodies ----------

fn session_of(m: &Map<String, Value>) -> Result<Uuid7, ReverifyError> {
    m.get("session")
        .and_then(Value::as_str)
        .and_then(|s| s.parse().ok())
        .ok_or(ReverifyError::Malformed("session"))
}

fn kid_of(m: &Map<String, Value>, k: &'static str) -> Result<KeyId, ReverifyError> {
    m.get(k)
        .and_then(Value::as_str)
        .and_then(|s| s.parse().ok())
        .ok_or(ReverifyError::Malformed(k))
}

/// The body of `pair.verify.request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyRequest {
    /// The session.
    pub session: Uuid7,
    /// The initiator's current key ID.
    pub initiator_kid: KeyId,
    /// The key ID the initiator has pinned for the responder.
    pub responder_kid: KeyId,
    /// The commitment to `nonce_R`.
    pub commit: Commitment,
}

impl VerifyRequest {
    /// The payload body.
    #[must_use]
    pub fn to_body(&self) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("session".into(), json!(self.session.as_str()));
        m.insert("initiator_kid".into(), json!(self.initiator_kid.as_str()));
        m.insert("responder_kid".into(), json!(self.responder_kid.as_str()));
        m.insert("commit".into(), json!(self.commit.to_b64u()));
        m
    }

    /// Parse a body. Unknown members are ignored.
    ///
    /// # Errors
    ///
    /// [`ReverifyError::Malformed`].
    pub fn from_body(m: &Map<String, Value>) -> Result<Self, ReverifyError> {
        Ok(Self {
            session: session_of(m)?,
            initiator_kid: kid_of(m, "initiator_kid")?,
            responder_kid: kid_of(m, "responder_kid")?,
            commit: m
                .get("commit")
                .and_then(Value::as_str)
                .and_then(Commitment::parse)
                .ok_or(ReverifyError::Malformed("commit"))?,
        })
    }
}

/// The body of `pair.verify.nonce` and `pair.verify.reveal`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyNonce {
    /// The session.
    pub session: Uuid7,
    /// `nonce_P` or `nonce_R`.
    pub nonce: Nonce,
}

impl VerifyNonce {
    /// The payload body.
    #[must_use]
    pub fn to_body(&self) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("session".into(), json!(self.session.as_str()));
        m.insert("nonce".into(), json!(self.nonce.to_b64u()));
        m
    }

    /// Parse a body.
    ///
    /// # Errors
    ///
    /// [`ReverifyError::Malformed`].
    pub fn from_body(m: &Map<String, Value>) -> Result<Self, ReverifyError> {
        Ok(Self {
            session: session_of(m)?,
            nonce: m
                .get("nonce")
                .and_then(Value::as_str)
                .and_then(Nonce::parse)
                .ok_or(ReverifyError::Malformed("nonce"))?,
        })
    }
}

/// The body of `pair.verify.result`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyResult {
    /// The session.
    pub session: Uuid7,
    /// How it ended on the sender.
    pub result: VerifyOutcome,
}

impl VerifyResult {
    /// The payload body.
    #[must_use]
    pub fn to_body(&self) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("session".into(), json!(self.session.as_str()));
        m.insert("result".into(), json!(self.result.as_str()));
        m
    }

    /// Parse a body.
    ///
    /// # Errors
    ///
    /// [`ReverifyError::Malformed`].
    pub fn from_body(m: &Map<String, Value>) -> Result<Self, ReverifyError> {
        Ok(Self {
            session: session_of(m)?,
            result: VerifyOutcome::parse(
                m.get("result")
                    .and_then(Value::as_str)
                    .ok_or(ReverifyError::Malformed("result"))?,
            ),
        })
    }
}

/// An envelope payload to send to the peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outbound {
    /// `pair.verify.request`.
    Request(VerifyRequest),
    /// `pair.verify.nonce`. Call [`Reverifier::nonce_pushed`] once the
    /// relay accepted it.
    Nonce(VerifyNonce),
    /// `pair.verify.reveal`. Call [`Reverifier::reveal_pushed`] once the
    /// relay accepted it (the words are shown only then), or
    /// [`Reverifier::reveal_refused`].
    Reveal(VerifyNonce),
    /// `pair.verify.result`.
    Result(VerifyResult),
}

impl Outbound {
    /// The payload type.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Request(_) => kind::VERIFY_REQUEST,
            Self::Nonce(_) => kind::VERIFY_NONCE,
            Self::Reveal(_) => kind::VERIFY_REVEAL,
            Self::Result(_) => kind::VERIFY_RESULT,
        }
    }

    /// The payload body.
    #[must_use]
    pub fn to_body(&self) -> Map<String, Value> {
        match self {
            Self::Request(r) => r.to_body(),
            Self::Nonce(n) | Self::Reveal(n) => n.to_body(),
            Self::Result(r) => r.to_body(),
        }
    }

    /// The session it belongs to.
    #[must_use]
    pub fn session(&self) -> &Uuid7 {
        match self {
            Self::Request(r) => &r.session,
            Self::Nonce(n) | Self::Reveal(n) => &n.session,
            Self::Result(r) => &r.session,
        }
    }
}

/// This device's side in a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Side {
    /// This device's user started it.
    Initiator,
    /// The peer's user started it.
    Responder,
}

/// Something for the host to show or record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    /// Ask this device's user whether the peer's user is with them to
    /// compare safety words now ([`Reverifier::accept_prompt`] or
    /// [`Reverifier::decline_prompt`]).
    Prompt {
        /// The session.
        session: Uuid7,
    },
    /// The prompt for this session is withdrawn (replaced by a newer
    /// request, or the initiator cancelled before the nonce).
    PromptWithdrawn {
        /// The session.
        session: Uuid7,
    },
    /// Show the six words (labelled v2) and ask *Match* / *Doesn't match*.
    Words {
        /// The session.
        session: Uuid7,
        /// This device's side.
        side: Side,
        /// The code.
        code: SafetyCode,
    },
    /// The session ended.
    Ended {
        /// The session.
        session: Uuid7,
        /// This device's side.
        side: Side,
        /// How: this device's own outcome when `by_peer` is false, the
        /// peer's `result` otherwise. [`VerifyOutcome::Match`] is only
        /// ever this device's own: its user tapped *Match* on words it
        /// showed. A peer's `match` never ends a session as one.
        outcome: VerifyOutcome,
        /// The peer ended it (its `pair.verify.result`).
        by_peer: bool,
    },
    /// The peer reported a result for a session this device has shown
    /// words for or decided on. A [`VerifyOutcome::is_peer_warning`] one is
    /// shown as a warning; it never changes this device's record here (an
    /// owner's connector flags the pin on a peer's `mismatch`: C49, its
    /// `daemon/reverify.rs`).
    PeerReported {
        /// The session.
        session: Uuid7,
        /// The peer's result.
        result: VerifyOutcome,
    },
}

/// A change to this device's record of the peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RecordChange {
    /// Nothing changes.
    #[default]
    None,
    /// This device's user tapped *Match*: verified, version 2, at `at`,
    /// with `code` as the words last compared.
    Verified {
        /// The words.
        code: SafetyCode,
        /// When.
        at: Timestamp,
    },
    /// *Doesn't match*, or a failed or incomplete check on the responder:
    /// the pair is flagged unverified until a re-verification matches.
    Unverified,
}

impl RecordChange {
    /// Apply to `record`. Returns whether it changed.
    pub fn apply(&self, record: &mut PeerRecord) -> bool {
        match *self {
            Self::None => false,
            Self::Verified { code, at } => {
                record.safety_code_verified = true;
                record.safety_code_version = SAFETY_CODE_VERSION;
                record.safety_code_verified_at = Some(at);
                record.safety_code = code;
                true
            }
            Self::Unverified => {
                // A failed check also ends an invite link's consent: the pair
                // is served again only after a check matches.
                let changed = record.safety_code_verified || record.joined_by_link;
                record.safety_code_verified = false;
                record.joined_by_link = false;
                changed
            }
        }
    }
}

/// What one input to a [`Reverifier`] produced: payloads to send to the
/// peer, in order; things to show; and a change to this device's record of
/// the peer, which the host persists before it sends anything.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Step {
    /// Payloads for the peer, in order.
    pub send: Vec<Outbound>,
    /// What to show.
    pub notices: Vec<Notice>,
    /// The record change.
    pub record: RecordChange,
}

impl Step {
    fn send(mut self, o: Outbound) -> Self {
        self.send.push(o);
        self
    }

    fn notice(mut self, n: Notice) -> Self {
        self.notices.push(n);
        self
    }

    fn record(mut self, r: RecordChange) -> Self {
        self.record = r;
        self
    }

    /// This step, then `next` (its record change wins if it has one).
    fn then(mut self, next: Self) -> Self {
        self.send.extend(next.send);
        self.notices.extend(next.notices);
        if next.record != RecordChange::None {
            self.record = next.record;
        }
        self
    }

    fn result(session: &Uuid7, result: VerifyOutcome) -> Outbound {
        Outbound::Result(VerifyResult {
            session: session.clone(),
            result,
        })
    }
}

/// The requests a responder presented to its user, per peer, for the limit
/// of [`LIMIT_PER_WINDOW`] in any [`LIMIT_WINDOW_SECS`]. The host persists
/// it (one file per device) so a restart does not reset the count.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PresentedLog {
    /// When each request was presented, by peer device ID.
    #[serde(default)]
    pub presented: BTreeMap<String, Vec<Timestamp>>,
    /// Until when every peer counts as over the limit: set when the stored
    /// count was damaged and had to be started again, so a lost count never
    /// lifts the limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_until: Option<Timestamp>,
}

impl PresentedLog {
    /// Requests presented for `peer` in the window before `now`.
    #[must_use]
    pub fn count(&self, peer: &DeviceId, now: Timestamp) -> usize {
        let since = now.plus_seconds(-LIMIT_WINDOW_SECS);
        self.presented
            .get(peer.as_str())
            .map_or(0, |v| v.iter().filter(|t| **t > since).count())
    }

    /// Whether one more request from `peer` may be presented at `now`.
    #[must_use]
    pub fn allows(&self, peer: &DeviceId, now: Timestamp) -> bool {
        self.blocked_until.is_none_or(|t| now >= t) && self.count(peer, now) < LIMIT_PER_WINDOW
    }

    /// A fresh log for a damaged one, set aside at `now`: the limit counts
    /// as reached for every peer for the next window.
    #[must_use]
    pub fn after_damage(now: Timestamp) -> Self {
        Self {
            presented: BTreeMap::new(),
            blocked_until: Some(now.plus_seconds(LIMIT_WINDOW_SECS)),
        }
    }

    /// Count a request presented at `now`, dropping entries older than the
    /// window.
    pub fn record(&mut self, peer: &DeviceId, now: Timestamp) {
        let since = now.plus_seconds(-LIMIT_WINDOW_SECS);
        for v in self.presented.values_mut() {
            v.retain(|t| *t > since);
        }
        self.presented.retain(|_, v| !v.is_empty());
        self.presented
            .entry(peer.as_str().to_owned())
            .or_default()
            .push(now);
    }
}

// ---------- the state machine ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutStage {
    AwaitingNonce,
    Revealing,
    Shown,
}

#[derive(Debug)]
struct Outgoing {
    session: Uuid7,
    jcs: Vec<u8>,
    nonce_r: Nonce,
    nonce_p: Option<Nonce>,
    code: Option<SafetyCode>,
    stage: OutStage,
    since: Timestamp,
}

impl Outgoing {
    /// When this session ends by itself: 15 minutes after it was started
    /// and, once its words are shown, 15 minutes after they appeared.
    fn deadline(&self) -> Timestamp {
        self.since.plus_seconds(PROMPT_TIMEOUT_SECS)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InStage {
    Prompting,
    AwaitingReveal,
    Shown,
}

#[derive(Debug)]
struct Incoming {
    session: Uuid7,
    jcs: Vec<u8>,
    commit: Commitment,
    nonce_p: Option<Nonce>,
    nonce_r: Option<Nonce>,
    code: Option<SafetyCode>,
    stage: InStage,
    since: Timestamp,
    reveal_due: Option<Timestamp>,
}

impl Incoming {
    /// When this session ends by itself: 15 minutes after its last step
    /// (the request came, this device's user accepted it, its words were
    /// shown) and, while the reveal is awaited, 2 minutes after the relay
    /// took this device's nonce if that is sooner.
    fn deadline(&self) -> Timestamp {
        let answer = self.since.plus_seconds(PROMPT_TIMEOUT_SECS);
        self.reveal_due.map_or(answer, |r| r.min(answer))
    }
}

/// Re-verification with one paired peer: at most one session this device
/// started and one the peer started, of which only one ever gets past its
/// nonce.
#[derive(Debug)]
pub struct Reverifier {
    me: DeviceId,
    my_kid: KeyId,
    peer: DeviceId,
    peer_kid: KeyId,
    outgoing: Option<Outgoing>,
    incoming: Option<Incoming>,
    /// Sessions that ended after words were shown, so a late result from
    /// the peer can still be reported.
    finished: Vec<Uuid7>,
    /// The IDs of the sessions this device started or presented, running
    /// or ended (the last [`SEEN_SESSIONS`]). A request that names one of
    /// them again is not a new session: the peer picks the ID of the
    /// sessions it starts, and an answer or a cancel meant for an ended
    /// session must find nothing under its ID.
    seen: Vec<Uuid7>,
}

impl Reverifier {
    /// Re-verification between this device (`me`, with its current key ID)
    /// and `peer` (with the key ID pinned for it).
    #[must_use]
    pub fn new(me: DeviceId, my_kid: KeyId, peer: DeviceId, peer_kid: KeyId) -> Self {
        Self {
            me,
            my_kid,
            peer,
            peer_kid,
            outgoing: None,
            incoming: None,
            finished: Vec::new(),
            seen: Vec::new(),
        }
    }

    /// The peer.
    #[must_use]
    pub fn peer(&self) -> &DeviceId {
        &self.peer
    }

    /// Update the key IDs after a routine encryption key rotation (either
    /// side's `identity.update`).
    pub fn set_kids(&mut self, my_kid: KeyId, peer_kid: KeyId) {
        self.my_kid = my_kid;
        self.peer_kid = peer_kid;
    }

    /// Whether no session is running.
    #[must_use]
    pub fn is_idle(&self) -> bool {
        self.outgoing.is_none() && self.incoming.is_none()
    }

    /// The session this device started, if it is running.
    #[must_use]
    pub fn outgoing_session(&self) -> Option<&Uuid7> {
        self.outgoing.as_ref().map(|o| &o.session)
    }

    /// The peer's session, if it is running.
    #[must_use]
    pub fn incoming_session(&self) -> Option<&Uuid7> {
        self.incoming.as_ref().map(|i| &i.session)
    }

    /// The peer's session waiting for this device's user to accept, if
    /// any (what `batonly pair list` shows as pending).
    #[must_use]
    pub fn pending_prompt(&self) -> Option<&Uuid7> {
        self.incoming
            .as_ref()
            .filter(|i| i.stage == InStage::Prompting)
            .map(|i| &i.session)
    }

    /// The peer's session in which this device has sent its nonce and not
    /// yet seen a valid reveal. While set, the host keeps a durable marker:
    /// if the process ends before the session does, the check is
    /// incomplete and the pair is flagged on restart.
    #[must_use]
    pub fn nonce_outstanding(&self) -> Option<&Uuid7> {
        self.incoming
            .as_ref()
            .filter(|i| i.stage == InStage::AwaitingReveal)
            .map(|i| &i.session)
    }

    /// When the next timer is due, for the host to call [`Self::tick`].
    #[must_use]
    pub fn next_deadline(&self) -> Option<Timestamp> {
        let out = self.outgoing.as_ref().map(Outgoing::deadline);
        let inc = self.incoming.as_ref().map(Incoming::deadline);
        match (out, inc) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// When the running `session` ends by itself unless it moves on
    /// first, for the host to show: the moment [`Self::tick`] ends it at.
    /// The current step's limit: 15 minutes for the other user to accept
    /// (initiator) or for this one to answer the prompt (responder), 15
    /// minutes to answer once the words are shown, and for a responder
    /// waiting for the reveal, 2 minutes from the relay taking its nonce.
    /// `None` when `session` is not running.
    #[must_use]
    pub fn deadline(&self, session: &Uuid7) -> Option<Timestamp> {
        if let Some(o) = self.outgoing.as_ref().filter(|o| &o.session == session) {
            return Some(o.deadline());
        }
        self.incoming
            .as_ref()
            .filter(|i| &i.session == session)
            .map(Incoming::deadline)
    }

    fn transcript(&self, initiator: bool, session: &Uuid7) -> ReverifyTranscript {
        let (r, rk, p, pk) = if initiator {
            (&self.me, &self.my_kid, &self.peer, &self.peer_kid)
        } else {
            (&self.peer, &self.peer_kid, &self.me, &self.my_kid)
        };
        ReverifyTranscript {
            initiator: r.clone(),
            initiator_kid: rk.clone(),
            responder: p.clone(),
            responder_kid: pk.clone(),
            session: session.clone(),
        }
    }

    fn remember(&mut self, session: &Uuid7) {
        self.seen.retain(|s| s != session);
        self.seen.push(session.clone());
        if self.seen.len() > SEEN_SESSIONS {
            self.seen.remove(0);
        }
    }

    /// The clock for one session a user or the relay acts on: when it is
    /// past its deadline at `now`, it has ended (as [`Self::tick`] ends
    /// it), whether or not the host ticked in time. Returns what ending it
    /// produced; the action then does nothing else.
    fn overdue(&mut self, session: &Uuid7, now: Timestamp) -> Option<Step> {
        let due = self.deadline(session)?;
        (now >= due).then(|| self.tick(now))
    }

    fn finish(&mut self, session: &Uuid7) {
        self.finished.retain(|s| s != session);
        self.finished.push(session.clone());
        if self.finished.len() > 8 {
            self.finished.remove(0);
        }
    }

    // ----- this device's user -----

    /// This device's user starts a re-verification: returns the
    /// `pair.verify.request` to send. `session` is a fresh `UUIDv7`.
    ///
    /// # Errors
    ///
    /// [`ReverifyError::Busy`] while a session with the peer runs (answer
    /// a pending prompt instead); [`ReverifyError::Crypto`].
    pub fn start(&mut self, session: Uuid7, now: Timestamp) -> Result<Step, ReverifyError> {
        self.start_with_nonce(session, now, Nonce::generate()?)
    }

    /// As [`Self::start`] with a given `nonce_R` (tests only: a nonce is
    /// never reused).
    ///
    /// # Errors
    ///
    /// As [`Self::start`].
    pub fn start_with_nonce(
        &mut self,
        session: Uuid7,
        now: Timestamp,
        nonce_r: Nonce,
    ) -> Result<Step, ReverifyError> {
        if !self.is_idle() {
            return Err(ReverifyError::Busy);
        }
        self.remember(&session);
        let t = self.transcript(true, &session);
        let jcs = t.to_jcs();
        let commit = Commitment::compute(&nonce_r, &jcs);
        self.outgoing = Some(Outgoing {
            session: session.clone(),
            jcs,
            nonce_r,
            nonce_p: None,
            code: None,
            stage: OutStage::AwaitingNonce,
            since: now,
        });
        Ok(Step::default().send(Outbound::Request(VerifyRequest {
            session,
            initiator_kid: t.initiator_kid,
            responder_kid: t.responder_kid,
            commit,
        })))
    }

    /// This device's user accepted the prompt (the peer's user is with
    /// them): draw `nonce_P` and send it. An accept at or after the
    /// prompt's deadline comes too late: the session ends as `timeout`
    /// (the step says so), no nonce is sent and nothing is flagged.
    ///
    /// # Errors
    ///
    /// [`ReverifyError::UnknownSession`] when no prompt for `session` is
    /// pending; [`ReverifyError::Crypto`].
    pub fn accept_prompt(
        &mut self,
        session: &Uuid7,
        now: Timestamp,
    ) -> Result<Step, ReverifyError> {
        self.accept_prompt_with_nonce(session, now, Nonce::generate()?)
    }

    /// As [`Self::accept_prompt`] with a given `nonce_P` (tests only).
    ///
    /// # Errors
    ///
    /// As [`Self::accept_prompt`].
    pub fn accept_prompt_with_nonce(
        &mut self,
        session: &Uuid7,
        now: Timestamp,
        nonce_p: Nonce,
    ) -> Result<Step, ReverifyError> {
        if self.pending_prompt() != Some(session) {
            return Err(ReverifyError::UnknownSession);
        }
        if let Some(ended) = self.overdue(session, now) {
            return Ok(ended);
        }
        let i = self
            .incoming
            .as_mut()
            .filter(|i| &i.session == session && i.stage == InStage::Prompting)
            .ok_or(ReverifyError::UnknownSession)?;
        i.nonce_p = Some(nonce_p.clone());
        i.stage = InStage::AwaitingReveal;
        i.since = now;
        Ok(Step::default().send(Outbound::Nonce(VerifyNonce {
            session: session.clone(),
            nonce: nonce_p,
        })))
    }

    /// This device's user declined the prompt.
    ///
    /// # Errors
    ///
    /// [`ReverifyError::UnknownSession`] when no prompt for `session` is
    /// pending.
    pub fn decline_prompt(&mut self, session: &Uuid7) -> Result<Step, ReverifyError> {
        if self.pending_prompt() != Some(session) {
            return Err(ReverifyError::UnknownSession);
        }
        self.incoming = None;
        Ok(Step::default()
            .send(Step::result(session, VerifyOutcome::Declined))
            .notice(Notice::Ended {
                session: session.clone(),
                side: Side::Responder,
                outcome: VerifyOutcome::Declined,
                by_peer: false,
            }))
    }

    /// This device's user tapped *Match* (`matched`) or *Doesn't match* on
    /// the words of `session`. An answer at or after the deadline of the
    /// words comes too late: the session ends as `timeout` (the step says
    /// so) and the record does not change, whichever the answer.
    ///
    /// # Errors
    ///
    /// [`ReverifyError::UnknownSession`] unless that session's words are on
    /// screen.
    ///
    /// # Panics
    ///
    /// Never: the words of a session on screen were computed when it was shown.
    pub fn decide(
        &mut self,
        session: &Uuid7,
        matched: bool,
        now: Timestamp,
    ) -> Result<Step, ReverifyError> {
        let (side, code) = if let Some(o) = self
            .outgoing
            .as_ref()
            .filter(|o| &o.session == session && o.stage == OutStage::Shown)
        {
            (Side::Initiator, o.code.expect("shown"))
        } else if let Some(i) = self
            .incoming
            .as_ref()
            .filter(|i| &i.session == session && i.stage == InStage::Shown)
        {
            (Side::Responder, i.code.expect("shown"))
        } else {
            return Err(ReverifyError::UnknownSession);
        };
        if let Some(ended) = self.overdue(session, now) {
            return Ok(ended);
        }
        match side {
            Side::Initiator => self.outgoing = None,
            Side::Responder => self.incoming = None,
        }
        self.finish(session);
        let (outcome, record) = if matched {
            (
                VerifyOutcome::Match,
                RecordChange::Verified { code, at: now },
            )
        } else {
            (VerifyOutcome::Mismatch, RecordChange::Unverified)
        };
        Ok(Step::default()
            .send(Step::result(session, outcome.clone()))
            .notice(Notice::Ended {
                session: session.clone(),
                side,
                outcome,
                by_peer: false,
            })
            .record(record))
    }

    /// This device's user cancelled `session` (either side). A responder
    /// that sent its nonce and has not seen a valid reveal ends it as
    /// incomplete and flags the pair; before its nonce, cancelling is
    /// declining.
    ///
    /// # Errors
    ///
    /// [`ReverifyError::UnknownSession`].
    pub fn cancel(&mut self, session: &Uuid7) -> Result<Step, ReverifyError> {
        if self.outgoing_session() == Some(session) {
            self.outgoing = None;
            return Ok(Step::default()
                .send(Step::result(session, VerifyOutcome::Cancelled))
                .notice(Notice::Ended {
                    session: session.clone(),
                    side: Side::Initiator,
                    outcome: VerifyOutcome::Cancelled,
                    by_peer: false,
                }));
        }
        let stage = self
            .incoming
            .as_ref()
            .filter(|i| &i.session == session)
            .map(|i| i.stage)
            .ok_or(ReverifyError::UnknownSession)?;
        Ok(match stage {
            InStage::Prompting => self.decline_prompt(session)?,
            InStage::AwaitingReveal => self.incomplete(),
            InStage::Shown => {
                self.incoming = None;
                self.finish(session);
                Step::default()
                    .send(Step::result(session, VerifyOutcome::Cancelled))
                    .notice(Notice::Ended {
                        session: session.clone(),
                        side: Side::Responder,
                        outcome: VerifyOutcome::Cancelled,
                        by_peer: false,
                    })
            }
        })
    }

    // ----- the relay -----

    /// The relay accepted the `pair.verify.nonce` push at `now`: the
    /// reveal is due within 2 minutes.
    pub fn nonce_pushed(&mut self, session: &Uuid7, now: Timestamp) {
        if let Some(i) = self
            .incoming
            .as_mut()
            .filter(|i| &i.session == session && i.stage == InStage::AwaitingReveal)
            && i.reveal_due.is_none()
        {
            i.reveal_due = Some(now.plus_seconds(REVEAL_TIMEOUT_SECS));
        }
    }

    /// The relay accepted the `pair.verify.reveal` push at `now`: show the
    /// words. The 15 minutes for this device's user to answer run from
    /// here. Past the session's deadline no words are shown: it ends as
    /// `timeout`.
    ///
    /// # Errors
    ///
    /// [`ReverifyError::UnknownSession`] when no reveal of `session` was
    /// being pushed.
    ///
    /// # Panics
    ///
    /// Never: a session revealing has the nonce it received.
    pub fn reveal_pushed(
        &mut self,
        session: &Uuid7,
        now: Timestamp,
    ) -> Result<Step, ReverifyError> {
        if !self
            .outgoing
            .as_ref()
            .is_some_and(|o| &o.session == session && o.stage == OutStage::Revealing)
        {
            return Err(ReverifyError::UnknownSession);
        }
        if let Some(ended) = self.overdue(session, now) {
            return Ok(ended);
        }
        let o = self
            .outgoing
            .as_mut()
            .filter(|o| &o.session == session && o.stage == OutStage::Revealing)
            .ok_or(ReverifyError::UnknownSession)?;
        let np = o.nonce_p.as_ref().expect("revealing");
        let code = SafetyCode::compute(&o.jcs, np, &o.nonce_r);
        o.code = Some(code);
        o.stage = OutStage::Shown;
        o.since = now;
        Ok(Step::default().notice(Notice::Words {
            session: session.clone(),
            side: Side::Initiator,
            code,
        }))
    }

    /// The relay refused the `pair.verify.reveal` push: no words are
    /// shown and the session ends here.
    pub fn reveal_refused(&mut self, session: &Uuid7) -> Step {
        if self.outgoing_session() != Some(session) {
            return Step::default();
        }
        self.outgoing = None;
        Step::default()
            .send(Step::result(session, VerifyOutcome::Cancelled))
            .notice(Notice::Ended {
                session: session.clone(),
                side: Side::Initiator,
                outcome: VerifyOutcome::Cancelled,
                by_peer: false,
            })
    }

    // ----- the clock -----

    /// End whatever is overdue at `now`: a prompt or a session nobody
    /// answered for 15 minutes (`timeout`), and a reveal that did not come
    /// within 2 minutes of the nonce push (incomplete: the pair is
    /// flagged).
    pub fn tick(&mut self, now: Timestamp) -> Step {
        let mut step = Step::default();
        if let Some(i) = &self.incoming {
            // A reveal is due only while it is awaited, so the deadline is
            // the 15 minutes alone in the other stages.
            let due = now >= i.deadline();
            if i.stage == InStage::AwaitingReveal && due {
                step = self.incomplete();
            } else if due {
                let session = i.session.clone();
                let side = Side::Responder;
                if i.stage == InStage::Shown {
                    self.finish(&session);
                }
                self.incoming = None;
                step = step
                    .send(Step::result(&session, VerifyOutcome::Timeout))
                    .notice(Notice::Ended {
                        session,
                        side,
                        outcome: VerifyOutcome::Timeout,
                        by_peer: false,
                    });
            }
        }
        if let Some(o) = &self.outgoing
            && now >= o.deadline()
        {
            let session = o.session.clone();
            if o.stage == OutStage::Shown {
                self.finish(&session);
            }
            self.outgoing = None;
            step = step
                .send(Step::result(&session, VerifyOutcome::Timeout))
                .notice(Notice::Ended {
                    session,
                    side: Side::Initiator,
                    outcome: VerifyOutcome::Timeout,
                    by_peer: false,
                });
        }
        step
    }

    /// End the incoming session as incomplete (`pair.verify_incomplete`):
    /// this device sent its nonce and no valid reveal came.
    fn incomplete(&mut self) -> Step {
        let Some(i) = self.incoming.take() else {
            return Step::default();
        };
        Step::default()
            .send(Step::result(&i.session, VerifyOutcome::Incomplete))
            .notice(Notice::Ended {
                session: i.session,
                side: Side::Responder,
                outcome: VerifyOutcome::Incomplete,
                by_peer: false,
            })
            .record(RecordChange::Unverified)
    }

    /// End the incoming session as a failed check (`pair.bad_commitment`):
    /// the pair is flagged.
    fn failed(&mut self) -> Step {
        let Some(i) = self.incoming.take() else {
            return Step::default();
        };
        Step::default()
            .send(Step::result(&i.session, VerifyOutcome::BadCommitment))
            .notice(Notice::Ended {
                session: i.session,
                side: Side::Responder,
                outcome: VerifyOutcome::BadCommitment,
                by_peer: false,
            })
            .record(RecordChange::Unverified)
    }

    // ----- the peer -----

    /// Handle a `pair.verify.*` payload from the peer (the host checked
    /// that the envelope came from it). `log` is the responder's limit; the
    /// host persists it whenever the returned step has a
    /// [`Notice::Prompt`], before showing it.
    ///
    /// # Errors
    ///
    /// [`ReverifyError::Malformed`], [`ReverifyError::UnknownSession`] or
    /// [`ReverifyError::Unexpected`]: ignore and log the message.
    pub fn handle(
        &mut self,
        kind_: &str,
        body: &Map<String, Value>,
        now: Timestamp,
        log: &mut PresentedLog,
    ) -> Result<Step, ReverifyError> {
        // The clock first: a session past its deadline has ended, and
        // what the peer sends for it comes too late, whether or not the
        // host ticked in time.
        let ended = self.tick(now);
        match self.dispatch(kind_, body, now, log) {
            Ok(step) => Ok(ended.then(step)),
            // The message itself is ignored; the ending still happened.
            Err(_) if ended != Step::default() => Ok(ended),
            Err(e) => Err(e),
        }
    }

    fn dispatch(
        &mut self,
        kind_: &str,
        body: &Map<String, Value>,
        now: Timestamp,
        log: &mut PresentedLog,
    ) -> Result<Step, ReverifyError> {
        match kind_ {
            kind::VERIFY_REQUEST => Ok(self.on_request(VerifyRequest::from_body(body)?, now, log)),
            kind::VERIFY_NONCE => self.on_nonce(&VerifyNonce::from_body(body)?),
            kind::VERIFY_REVEAL => self.on_reveal(&VerifyNonce::from_body(body)?, now),
            kind::VERIFY_RESULT => self.on_result(VerifyResult::from_body(body)?),
            _ => Err(ReverifyError::Unexpected("not a re-verification message")),
        }
    }

    fn on_request(&mut self, req: VerifyRequest, now: Timestamp, log: &mut PresentedLog) -> Step {
        let refuse = |r: VerifyOutcome| Step::default().send(Step::result(&req.session, r));
        // The same session again.
        if let Some(i) = self.incoming.as_ref().filter(|i| i.session == req.session) {
            return if i.commit == req.commit {
                Step::default()
            } else if i.stage == InStage::Prompting {
                // Before this device's nonce: the session is withdrawn,
                // nothing flagged (no input to the code exists yet).
                let session = i.session.clone();
                self.incoming = None;
                Step::default()
                    .send(Step::result(&session, VerifyOutcome::BadCommitment))
                    .notice(Notice::PromptWithdrawn {
                        session: session.clone(),
                    })
                    .notice(Notice::Ended {
                        session,
                        side: Side::Responder,
                        outcome: VerifyOutcome::BadCommitment,
                        by_peer: false,
                    })
            } else {
                self.failed()
            };
        }
        // An ID this device has seen before names no new session: its own
        // session, or one that ended (a redelivery, or an ID used again).
        if self.outgoing_session() == Some(&req.session)
            || self.finished.contains(&req.session)
            || self.seen.contains(&req.session)
        {
            return Step::default();
        }
        // 2. Key IDs.
        if req.responder_kid != self.my_kid || req.initiator_kid != self.peer_kid {
            return refuse(VerifyOutcome::StaleKey);
        }
        // One session per pair.
        if self
            .incoming
            .as_ref()
            .is_some_and(|i| i.stage != InStage::Prompting)
        {
            return refuse(VerifyOutcome::Busy);
        }
        let mut step = Step::default();
        if let Some(o) = &self.outgoing {
            if o.stage != OutStage::AwaitingNonce {
                return refuse(VerifyOutcome::Busy);
            }
            // Both users started at once, and no nonce exists for either
            // session: the request of the lower device ID wins.
            if self.me.to_bytes() < self.peer.to_bytes() {
                return refuse(VerifyOutcome::Busy);
            }
            // Over the limit, the peer's request can't be shown: keep this
            // device's own request rather than withdraw it for nothing.
            if !log.allows(&self.peer, now) {
                return refuse(VerifyOutcome::RateLimited);
            }
            let own = o.session.clone();
            self.outgoing = None;
            step = step
                .send(Step::result(&own, VerifyOutcome::Cancelled))
                .notice(Notice::Ended {
                    session: own,
                    side: Side::Initiator,
                    outcome: VerifyOutcome::Cancelled,
                    by_peer: false,
                });
        }
        if !log.allows(&self.peer, now) {
            return step.send(Step::result(&req.session, VerifyOutcome::RateLimited));
        }
        if let Some(old) = self.incoming.take() {
            step = step.notice(Notice::PromptWithdrawn {
                session: old.session,
            });
        }
        log.record(&self.peer, now);
        self.remember(&req.session);
        let jcs = self.transcript(false, &req.session).to_jcs();
        self.incoming = Some(Incoming {
            session: req.session.clone(),
            jcs,
            commit: req.commit,
            nonce_p: None,
            nonce_r: None,
            code: None,
            stage: InStage::Prompting,
            since: now,
            reveal_due: None,
        });
        step.notice(Notice::Prompt {
            session: req.session,
        })
    }

    fn on_nonce(&mut self, n: &VerifyNonce) -> Result<Step, ReverifyError> {
        let o = self
            .outgoing
            .as_mut()
            .filter(|o| o.session == n.session)
            .ok_or(ReverifyError::UnknownSession)?;
        match (&o.nonce_p, o.stage) {
            (None, OutStage::AwaitingNonce) => {
                o.nonce_p = Some(n.nonce.clone());
                o.stage = OutStage::Revealing;
                Ok(Step::default().send(Outbound::Reveal(VerifyNonce {
                    session: n.session.clone(),
                    nonce: o.nonce_r.clone(),
                })))
            }
            (Some(first), _) if *first == n.nonce => Ok(Step::default()),
            _ => {
                self.outgoing = None;
                Ok(Step::default()
                    .send(Step::result(&n.session, VerifyOutcome::BadCommitment))
                    .notice(Notice::Ended {
                        session: n.session.clone(),
                        side: Side::Initiator,
                        outcome: VerifyOutcome::BadCommitment,
                        by_peer: false,
                    }))
            }
        }
    }

    fn on_reveal(&mut self, n: &VerifyNonce, now: Timestamp) -> Result<Step, ReverifyError> {
        let i = self
            .incoming
            .as_mut()
            .filter(|i| i.session == n.session)
            .ok_or(ReverifyError::UnknownSession)?;
        match i.stage {
            InStage::Prompting => Err(ReverifyError::Unexpected(
                "a reveal before this device's nonce",
            )),
            InStage::AwaitingReveal => {
                if !i.commit.opens(&n.nonce, &i.jcs) {
                    return Ok(self.failed());
                }
                let np = i.nonce_p.as_ref().expect("sent");
                let code = SafetyCode::compute(&i.jcs, np, &n.nonce);
                i.nonce_r = Some(n.nonce.clone());
                i.code = Some(code);
                i.stage = InStage::Shown;
                i.reveal_due = None;
                // The 15 minutes for this device's user to answer run from
                // when the words appear, as on the initiator.
                i.since = now;
                Ok(Step::default().notice(Notice::Words {
                    session: n.session.clone(),
                    side: Side::Responder,
                    code,
                }))
            }
            InStage::Shown => {
                if i.nonce_r.as_ref() == Some(&n.nonce) {
                    Ok(Step::default())
                } else {
                    Ok(self.failed())
                }
            }
        }
    }

    /// The peer sent `match` for a session in which this device has not
    /// shown its words (as initiator, before the relay took its reveal; as
    /// responder, before its user answered the prompt). Nothing can have
    /// been compared, so the session ends as
    /// [`VerifyOutcome::OutOfOrder`], this device's own conclusion: never
    /// as a match, with nothing sent and no change to the record, which
    /// keeps whatever state it had. (A responder whose nonce is out ends
    /// as incomplete instead, like any session that ends there.)
    fn out_of_order(session: Uuid7, side: Side) -> Notice {
        Notice::Ended {
            session,
            side,
            outcome: VerifyOutcome::OutOfOrder,
            by_peer: false,
        }
    }

    fn on_result(&mut self, r: VerifyResult) -> Result<Step, ReverifyError> {
        let session = r.session.clone();
        if let Some(o) = self.outgoing.as_ref().filter(|o| o.session == session) {
            let shown = o.stage == OutStage::Shown;
            if shown && matches!(r.result, VerifyOutcome::Match | VerifyOutcome::Mismatch) {
                return Ok(Step::default().notice(Notice::PeerReported {
                    session,
                    result: r.result,
                }));
            }
            if shown {
                self.finish(&session);
            }
            self.outgoing = None;
            if !shown && r.result == VerifyOutcome::Match {
                return Ok(Step::default().notice(Self::out_of_order(session, Side::Initiator)));
            }
            let mut step = Step::default();
            if r.result.is_peer_warning() {
                step = step.notice(Notice::PeerReported {
                    session: session.clone(),
                    result: r.result.clone(),
                });
            }
            return Ok(step.notice(Notice::Ended {
                session,
                side: Side::Initiator,
                outcome: r.result,
                by_peer: true,
            }));
        }
        if let Some(i) = self.incoming.as_ref().filter(|i| i.session == session) {
            return Ok(match i.stage {
                InStage::Prompting => {
                    self.incoming = None;
                    if r.result == VerifyOutcome::Match {
                        // Before this device's user even answered: the
                        // prompt ends where it is shown, as out of order.
                        Step::default().notice(Self::out_of_order(session, Side::Responder))
                    } else if r.result.is_peer_warning() {
                        // A failed check reported for a session this
                        // device never answered: shown as the peer's
                        // warning, in place of the prompt.
                        Step::default()
                            .notice(Notice::PeerReported {
                                session: session.clone(),
                                result: r.result.clone(),
                            })
                            .notice(Notice::Ended {
                                session,
                                side: Side::Responder,
                                outcome: r.result,
                                by_peer: true,
                            })
                    } else {
                        // The initiator took its request back (cancelled,
                        // timed out): the prompt just goes.
                        Step::default()
                            .notice(Notice::PromptWithdrawn {
                                session: session.clone(),
                            })
                            .notice(Notice::Ended {
                                session,
                                side: Side::Responder,
                                outcome: r.result,
                                by_peer: true,
                            })
                    }
                }
                // The initiator ended it after this device's nonce went out
                // and before a valid reveal: incomplete, whatever it says.
                InStage::AwaitingReveal => self.incomplete(),
                InStage::Shown => {
                    if matches!(r.result, VerifyOutcome::Match | VerifyOutcome::Mismatch) {
                        Step::default().notice(Notice::PeerReported {
                            session,
                            result: r.result,
                        })
                    } else {
                        self.incoming = None;
                        self.finish(&session);
                        Step::default().notice(Notice::Ended {
                            session,
                            side: Side::Responder,
                            outcome: r.result,
                            by_peer: true,
                        })
                    }
                }
            });
        }
        if self.finished.contains(&session) {
            return Ok(
                if r.result.is_peer_warning() || r.result == VerifyOutcome::Match {
                    Step::default().notice(Notice::PeerReported {
                        session,
                        result: r.result,
                    })
                } else {
                    Step::default()
                },
            );
        }
        Err(ReverifyError::UnknownSession)
    }
}

#[cfg(test)]
mod initiator_tests;
#[cfg(test)]
mod tests;
