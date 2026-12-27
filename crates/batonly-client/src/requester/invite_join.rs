//! A Batonly app joining an owner's agent on an invite link: the friend's
//! side of handshake 3 in the app (C53, #1454;
//! [invite.md § Steps](../../../../docs/protocol/invite.md#steps), 2 and 5,
//! § Receiving on the friend's side).
//!
//! The friend's page does the same in a browser (`apps/friend-page`, C67);
//! here it runs on the app's own relay connection, with this computer's
//! device key, so an answer that comes hours later (the owner's computer was
//! off) is still read.
//!
//! - **One attempt per owner, kept in the store** (`invite_join/<owner>`):
//!   the link (its secret included, as the page keeps it, N9), the
//!   statement and kind the request was made with, and the sealed request
//!   itself. [`Requester::invite_join`] makes it; nothing is sent there.
//! - **Pushed by the sync** ([`Requester::push_invites`], from
//!   [`Requester::flush`]): `peers.allow(owner)`, then the request with the
//!   link's token (`pair_token`). One request per attempt: a retry pushes the
//!   same bytes, which the relay counts once. `relay.not_allowed` is
//!   `invite.used_up`.
//! - **Read by the receive path**: while an attempt waits, `invite.accept`
//!   and `invite.decline` from its owner, and its `pair.remove` (the link
//!   moved to another device, `invite.replaced`), and nothing else, are
//!   opened from that device before it is paired
//!   ([`Requester::invite_admits`]). An
//!   accept that verifies saves the pin (`joined_by_link`, never as checked)
//!   and from then on the owner is an ordinary peer: its `grant.issue` and
//!   cards follow. An accept that does not verify saves nothing
//!   (`invite.bad_accept`).
//! - **The secret goes** at a final refusal, a bad accept, when the link
//!   runs out by this computer's clock, and once this computer has passed a
//!   card to the owner ([`Requester::invite_spent`]). After `agent_busy`
//!   the link is kept: opening it again makes a new attempt.
//! - **What it never does**: use the link of this computer itself (refused
//!   before anything is sent, so the link is not spent), or join an owner
//!   this computer is already paired with (it comes back by its pin). The
//!   kind it sends is this computer's own operating system.
//!
//! Nothing here logs a link, its secret or its token.

use std::collections::HashSet;

use batonly_core::crypto::EncKeyStatement;
use batonly_core::envelope::{self, Opened, Payload, ReceiverState, SealParams};
use batonly_core::pairing::invite::{
    ACCEPT_TTL_SECS, DeclineReason, FriendEvent, FriendStage, InviteJoining, InviteLink,
    JoinerKind, Outcome, OwnerPair, RemoveReason, check_fresh, kind as invite_kind,
};
use batonly_core::pairing::{PairingError, PeerRecord, Role, SafetyCode};
use batonly_core::types::{DeviceId, Timestamp};
use batonly_relay_client::client::{Client, ClientError};
use batonly_relay_client::device_dir::StoredPeer;
use batonly_relay_client::frames::ErrorCode as RelayCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use super::{Received, Requester, RequesterError, Result, invalid, new_envelope_id, now, now_ms};

/// How many answer IDs an attempt keeps ([`Attempt::answered`]).
const ANSWERS_KEPT: usize = 16;

/// Store key prefix of an attempt, by the owner's device ID.
pub(super) const INVITE_JOIN: &str = "invite_join/";

/// What is opened from an owner whose answer is awaited: its two answers,
/// and `pair.remove`, which says the link moved to another device before
/// this one's pair was saved (invite.md § Steps, 4: "the friend's side has
/// to show that as `invite.replaced` even before its pair is saved").
const WAITING_ADMITS: &[&str] = &[invite_kind::ACCEPT, invite_kind::DECLINE, "pair.remove"];

/// How an attempt stands, as the app shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InviteJoinState {
    /// The request is made (and maybe pushed); no answer yet.
    Waiting,
    /// The owner let this computer in: the owner is paired.
    Joined,
    /// Over without a pair: `code` says why.
    Ended,
}

/// The app's view of one attempt (ui-contract.md § 2.2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InviteJoinView {
    /// The owner's device ID.
    pub owner: String,
    /// The owner's name from the link. Untrusted text; shown as text only.
    pub name: Option<String>,
    /// Where it stands.
    pub state: InviteJoinState,
    /// Why it ended (errors.md § Invite: `invite.link_used`,
    /// `invite.link_withdrawn`, `invite.removed`, `invite.link_expired`,
    /// `invite.agent_busy`, `invite.used_up`, `invite.bad_accept`).
    pub code: Option<String>,
    /// The request reached the relay.
    pub pushed: bool,
    /// Opening the link again asks again (`agent_busy`).
    pub may_ask_again: bool,
}

/// What a pasted link is, when it starts no attempt. The app words each.
pub mod refusal {
    /// Not an invite link (nor a six-word link).
    pub const NOT_A_LINK: &str = "invite.not_a_link";
    /// A six-word link (`v: 2`): the app's six-word pairing takes it.
    pub const SIX_WORDS: &str = "invite.six_word_link";
    /// Made by a version of Batonly this one can't read (`v` 1, or above 3).
    pub const UNSUPPORTED_VERSION: &str = "pair.unsupported_version";
    /// This computer's own link: nothing is sent, the link is not spent.
    pub const OWN_LINK: &str = "invite.own_link";
    /// The app can't tell whether this computer's sharing part made the
    /// link: one is set up, it doesn't answer, and its ID was never seen.
    /// Nothing is sent (fails closed; the app's own check, C53).
    pub const OWN_UNKNOWN: &str = "invite.own_unknown";
    /// Run out by this computer's clock (or less than a minute left).
    pub const LINK_EXPIRED: &str = "invite.link_expired";
    /// For another relay than the one this computer uses (one relay per
    /// device for now).
    pub const OTHER_RELAY: &str = "invite.other_relay";
}

/// One attempt as stored. The link carries the secret: it is dropped from
/// the row when the attempt no longer needs it.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    /// The link as pasted, while it may be used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    link: Option<String>,
    /// The owner's name from the link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    relay: String,
    /// When the link runs out, ms.
    expires_ms: i64,
    /// The statement and kind the request was made with, and when.
    statement: EncKeyStatement,
    kind: String,
    request_ms: i64,
    /// The sealed request, until it is answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    envelope: Option<Value>,
    /// The link's relay token (`pair_token`), until it is answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token: Option<String>,
    /// `peers.allow(owner)` done on the relay.
    #[serde(default)]
    allowed: bool,
    /// The relay took the request.
    #[serde(default)]
    pushed: bool,
    state: InviteJoinState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    #[serde(default)]
    may_ask_again: bool,
    /// The envelope IDs of the answers read for this owner's link, so a
    /// redelivered decline or `pair.remove` ends nothing (kept across
    /// asking again; the newest [`ANSWERS_KEPT`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    answered: Vec<String>,
}

impl Attempt {
    fn view(&self, owner: &str) -> InviteJoinView {
        InviteJoinView {
            owner: owner.to_owned(),
            name: self.name.clone(),
            state: self.state,
            code: self.code.clone(),
            pushed: self.pushed,
            may_ask_again: self.may_ask_again,
        }
    }

    /// Until when an answer is awaited, ms: the link's end, and for a
    /// request the relay took, the accept's lifetime after it (the owner
    /// read it in time; the accept waits at the relay while this computer
    /// is off).
    fn waits_until(&self) -> i64 {
        let accept_ms = i64::try_from(ACCEPT_TTL_SECS * 1000).unwrap_or(i64::MAX);
        if self.pushed {
            self.expires_ms.saturating_add(accept_ms)
        } else {
            self.expires_ms
        }
    }

    /// Whether the answer `o` was read already, or is older than the
    /// request (from an earlier pairing): it ends nothing.
    fn stale(&self, o: &Opened) -> bool {
        let id = o.header.id.as_str().to_owned();
        let ts = i64::try_from(o.header.ts).unwrap_or(i64::MAX);
        self.answered.contains(&id) || ts.saturating_add(envelope::SKEW_MS) < self.request_ms
    }

    /// `o` is read: a redelivery of it is [`Self::stale`].
    fn answer_read(&mut self, o: &Opened) {
        self.answered.push(o.header.id.as_str().to_owned());
        let over = self.answered.len().saturating_sub(ANSWERS_KEPT);
        self.answered.drain(..over);
    }

    /// Over: the secret, the request and the token go. `keep_link`: the
    /// link may be opened again (`agent_busy`).
    fn end(&mut self, state: InviteJoinState, code: Option<&str>, keep_link: bool) {
        self.state = state;
        self.code = code.map(str::to_owned);
        self.may_ask_again = keep_link;
        if !keep_link {
            self.link = None;
        }
        self.envelope = None;
        self.token = None;
    }
}

/// The kind of device this computer is (invite.md § The kind of device).
#[must_use]
pub fn this_computer_kind() -> JoinerKind {
    if cfg!(target_os = "macos") {
        JoinerKind::Mac
    } else if cfg!(target_os = "windows") {
        JoinerKind::Windows
    } else if cfg!(target_os = "linux") {
        JoinerKind::Linux
    } else {
        JoinerKind::Other
    }
}

/// The relay a link's attempt is pushed through, abstracted for tests.
pub(super) trait InviteRelay {
    async fn allow(&mut self, owner: &DeviceId) -> std::result::Result<(), ClientError>;
    async fn push_with_token(
        &mut self,
        env: &Value,
        token: &str,
    ) -> std::result::Result<(), ClientError>;
}

impl InviteRelay for Client {
    async fn allow(&mut self, owner: &DeviceId) -> std::result::Result<(), ClientError> {
        self.peers_allow(owner).await
    }

    async fn push_with_token(
        &mut self,
        env: &Value,
        token: &str,
    ) -> std::result::Result<(), ClientError> {
        self.push(env, Some(token)).await.map(drop)
    }
}

fn key(owner: &DeviceId) -> String {
    format!("{INVITE_JOIN}{owner}")
}

fn ended_view(code: &str) -> InviteJoinView {
    InviteJoinView {
        owner: String::new(),
        name: None,
        state: InviteJoinState::Ended,
        code: Some(code.to_owned()),
        pushed: false,
        may_ask_again: false,
    }
}

impl Requester {
    fn attempt(&self, owner: &DeviceId) -> Result<Option<Attempt>> {
        Ok(self
            .store
            .meta(&key(owner))?
            .and_then(|v| serde_json::from_str(&v).ok()))
    }

    fn put_attempt(&self, owner: &DeviceId, a: &Attempt) -> Result<()> {
        let text = Zeroizing::new(serde_json::to_string(a).map_err(|e| invalid(e.to_string()))?);
        self.store.set_meta(&key(owner), &text)?;
        Ok(())
    }

    fn attempts(&self) -> Result<Vec<(DeviceId, Attempt)>> {
        let mut out = Vec::new();
        for (k, v) in self.store.meta_prefixed(INVITE_JOIN)? {
            match (
                k[INVITE_JOIN.len()..].parse::<DeviceId>(),
                serde_json::from_str::<Attempt>(&v),
            ) {
                (Ok(id), Ok(a)) => out.push((id, a)),
                // A row that can't be read is no attempt: it goes.
                _ => self.store.delete_meta(&k)?,
            }
        }
        Ok(out)
    }

    /// Open an invite link pasted into the app: start an attempt (nothing
    /// is sent here; the next sync pushes it), or say why not. An attempt
    /// already waiting for the same owner is returned as it is, so a second
    /// paste sends nothing new; after `agent_busy` the same link asks again.
    ///
    /// # Errors
    ///
    /// The store or the data directory fails, or sealing fails. A link that
    /// starts nothing is not an error: the view is `ended` with a
    /// [`refusal`] code.
    pub fn invite_join(&mut self, text: &str) -> Result<InviteJoinView> {
        let now = now();
        let link = match InviteLink::parse_link(text) {
            Ok(l) => l,
            Err(PairingError::UnsupportedVersion { version: 2, .. }) => {
                return Ok(ended_view(refusal::SIX_WORDS));
            }
            Err(PairingError::UnsupportedVersion { .. }) => {
                return Ok(ended_view(refusal::UNSUPPORTED_VERSION));
            }
            Err(_) => return Ok(ended_view(refusal::NOT_A_LINK)),
        };
        let owner = link.device_id.clone();
        // This computer's own link: refused before anything else, so it is
        // never spent.
        if owner == self.device_id() {
            return Ok(ended_view(refusal::OWN_LINK));
        }
        // Paired with the owner already: it comes back by its pin, and the
        // link's secret is not used again (N9).
        if !self.peers.contains_key(&owner) {
            self.reload_peers()?;
        }
        if self.peers.contains_key(&owner) {
            return Ok(InviteJoinView {
                owner: owner.to_string(),
                name: link.name.clone(),
                state: InviteJoinState::Joined,
                code: None,
                pushed: true,
                may_ask_again: false,
            });
        }
        let earlier = self.attempt(&owner)?;
        if let Some(a) = &earlier
            && a.state == InviteJoinState::Waiting
        {
            return Ok(a.view(owner.as_str()));
        }
        if check_fresh(&link, now).is_err() {
            return Ok(ended_view(refusal::LINK_EXPIRED));
        }
        if let Some(mine) = self.any_relay()
            && mine != link.relay
        {
            return Ok(ended_view(refusal::OTHER_RELAY));
        }
        let kind = this_computer_kind();
        let statement = self.identity.enc_keys.current_statement().clone();
        let joining = match InviteJoining::new(
            link,
            &self.identity.device,
            &statement,
            kind,
            Vec::new(),
            now,
        ) {
            Ok(j) => j,
            Err(PairingError::Expired) => return Ok(ended_view(refusal::LINK_EXPIRED)),
            Err(_) => return Ok(ended_view(refusal::NOT_A_LINK)),
        };
        let ts = u64::try_from(now.unix_millis()).unwrap_or(0);
        let Some(ttl) = joining.request_ttl(now) else {
            return Ok(ended_view(refusal::LINK_EXPIRED));
        };
        let l = joining.link();
        // The first envelope to this owner: `seq` 1 (the pin carries it on).
        let payload = Payload::new(1, invite_kind::REQUEST, joining.request().to_body());
        let env = envelope::seal_payload(
            &SealParams {
                sender: &self.identity.device,
                to: &owner,
                recipient_enc_pk: &l.enc_pk,
                id: new_envelope_id(now).map_err(|e| RequesterError::Seal(e.to_string()))?,
                ts,
                ttl,
            },
            &payload,
        )
        .map_err(|e| RequesterError::Seal(e.to_string()))?;
        let attempt = Attempt {
            link: Some(l.to_link().to_string()),
            name: l.name.clone(),
            relay: l.relay.clone(),
            expires_ms: l.expires_at.unix_millis(),
            statement,
            kind: kind.as_str().to_owned(),
            request_ms: now.unix_millis(),
            envelope: Some(env.to_value()),
            token: Some(joining.token().to_b64u()),
            allowed: false,
            pushed: false,
            state: InviteJoinState::Waiting,
            code: None,
            may_ask_again: false,
            answered: earlier.map(|a| a.answered).unwrap_or_default(),
        };
        self.put_attempt(&owner, &attempt)?;
        Ok(attempt.view(owner.as_str()))
    }

    /// Every attempt this app made and still keeps, newest first.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub fn invite_joins(&self) -> Result<Vec<InviteJoinView>> {
        let mut v = self.attempts()?;
        v.sort_by_key(|(_, a)| std::cmp::Reverse(a.request_ms));
        Ok(v.iter().map(|(id, a)| a.view(id.as_str())).collect())
    }

    /// Forget an ended attempt (the app showed how it ended). A waiting one
    /// stays: its request may already be at the owner's.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub fn invite_dismiss(&self, owner: &DeviceId) -> Result<()> {
        if let Some(a) = self.attempt(owner)?
            && a.state != InviteJoinState::Waiting
        {
            self.store.delete_meta(&key(owner))?;
            // An end that could ask again left the owner allowed.
            if a.state == InviteJoinState::Ended && a.may_ask_again && a.allowed {
                self.queue_relay_remove(owner, &a.relay)?;
            }
        }
        Ok(())
    }

    /// The relay of a waiting attempt, so the app connects for it even with
    /// nothing paired yet.
    pub(super) fn invite_relay(&self) -> Option<String> {
        self.attempts().ok().and_then(|v| {
            v.into_iter()
                .find(|(_, a)| a.state == InviteJoinState::Waiting)
                .map(|(_, a)| a.relay)
        })
    }

    /// The owners whose answer is awaited: what the receive path opens from
    /// them before they are paired.
    pub(super) fn invite_waiting(&self) -> HashSet<DeviceId> {
        self.attempts()
            .unwrap_or_default()
            .into_iter()
            .filter(|(_, a)| a.state == InviteJoinState::Waiting)
            .map(|(id, _)| id)
            .collect()
    }

    /// What the receive path admits from `from` while it is not paired.
    pub(super) fn invite_admits(
        waiting: &HashSet<DeviceId>,
        from: &DeviceId,
    ) -> &'static [&'static str] {
        if waiting.contains(from) {
            WAITING_ADMITS
        } else {
            &[]
        }
    }

    /// Push each waiting request the relay has not taken yet, and end the
    /// attempts whose link ran out by this computer's clock.
    ///
    /// # Errors
    ///
    /// The store fails, or the connection does (what is left goes next time).
    pub(super) async fn push_invites<R: InviteRelay>(&self, relay: &mut R) -> Result<()> {
        let now = now_ms();
        for (owner, mut a) in self.attempts()? {
            if a.state != InviteJoinState::Waiting {
                continue;
            }
            // Pinned already (the app stopped between saving the pin and
            // this row): joined, and the owner stays allowed.
            if self.peers.contains_key(&owner) {
                a.state = InviteJoinState::Joined;
                a.envelope = None;
                a.token = None;
                self.put_attempt(&owner, &a)?;
                continue;
            }
            if i64::try_from(now).unwrap_or(i64::MAX) >= a.waits_until() {
                a.end(
                    InviteJoinState::Ended,
                    Some(Outcome::ExpiredHere.code()),
                    false,
                );
                self.put_attempt(&owner, &a)?;
                if a.allowed {
                    self.queue_relay_remove(&owner, &a.relay)?;
                }
                continue;
            }
            if a.pushed {
                continue;
            }
            let (Some(env), Some(token)) = (a.envelope.clone(), a.token.clone()) else {
                continue;
            };
            if !a.allowed {
                match relay.allow(&owner).await {
                    Ok(()) => {
                        a.allowed = true;
                        self.put_attempt(&owner, &a)?;
                    }
                    Err(e @ ClientError::Relay { .. }) => {
                        batonly_core::elog!(
                            "batonly: invite: allowing the owner {owner}: {}",
                            batonly_core::log::untrusted(&e.to_string())
                        );
                        continue;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            match relay.push_with_token(&env, &token).await {
                Ok(()) => {
                    a.pushed = true;
                    self.put_attempt(&owner, &a)?;
                }
                Err(e) if e.code() == Some(RelayCode::NotAllowed) => {
                    // The link's uses are gone, or it ran out at the relay.
                    a.end(InviteJoinState::Ended, Some(Outcome::UsedUp.code()), false);
                    self.put_attempt(&owner, &a)?;
                    self.queue_relay_remove(&owner, &a.relay)?;
                }
                Err(e @ ClientError::Relay { .. }) => {
                    batonly_core::elog!(
                        "batonly: invite: the request to {owner} waits: {}",
                        batonly_core::log::untrusted(&e.to_string())
                    );
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    /// An `invite.accept` or `invite.decline` opened from an owner whose
    /// answer is awaited (`o.via_pairing`). Committed here; ack it.
    ///
    /// # Errors
    ///
    /// The store or the data directory fails: nothing was committed, do not
    /// ack.
    pub(super) fn invite_answer(&mut self, o: &Opened) -> Result<Received> {
        let owner = o.header.from.clone();
        let kind = o.payload.kind.clone();
        let done = Received::Accepted {
            kind: kind.clone(),
            task: None,
            predecessor: None,
        };
        let Some(mut a) = self.attempt(&owner)? else {
            return Ok(Received::Dropped(envelope::ErrorCode::UnknownSender));
        };
        let Some(link_text) = a
            .link
            .clone()
            .filter(|_| a.state == InviteJoinState::Waiting)
        else {
            return Ok(Received::Dropped(envelope::ErrorCode::UnknownSender));
        };
        if a.stale(o) {
            return Ok(Received::Dropped(envelope::ErrorCode::Replay));
        }
        let Ok(link) = InviteLink::parse_link(&link_text) else {
            a.end(
                InviteJoinState::Ended,
                Some(Outcome::BadAccept.code()),
                false,
            );
            self.put_attempt(&owner, &a)?;
            return Ok(done);
        };
        // The link moved to another device: "Use it here" asks again on it.
        if kind == "pair.remove" {
            let out = match RemoveReason::of_body(&o.payload.body) {
                RemoveReason::Replaced => Outcome::Replaced,
                RemoveReason::Removed => Outcome::Declined(DeclineReason::Removed),
            };
            a.end(
                InviteJoinState::Ended,
                Some(out.code()),
                out.may_ask_again(),
            );
            a.answer_read(o);
            self.put_attempt(&owner, &a)?;
            if !out.may_ask_again() {
                self.queue_relay_remove(&owner, &a.relay)?;
            }
            return Ok(done);
        }
        let jk = JoinerKind::parse(&a.kind).unwrap_or(JoinerKind::Other);
        let at = Timestamp::from_unix_millis(a.request_ms);
        // The attempt as it was made: the statement and the time of the
        // request, so an answer read days later checks against the
        // transcript the request proved.
        let Ok(mut joining) =
            InviteJoining::for_device(link, &self.device_id(), &a.statement, jk, Vec::new(), at)
        else {
            a.end(
                InviteJoinState::Ended,
                Some(Outcome::BadAccept.code()),
                false,
            );
            self.put_attempt(&owner, &a)?;
            return Ok(done);
        };
        match joining.handle(&owner, &o.payload, now()) {
            Ok(FriendEvent::Paired(p)) => {
                self.pin_joined(&p, o)?;
                // Kept until the first card is passed, or the link runs out
                // (invite.md § Steps, after 5); the request is answered.
                a.state = InviteJoinState::Joined;
                a.envelope = None;
                a.token = None;
                self.put_attempt(&owner, &a)?;
                self.reload_peers()?;
                Ok(done)
            }
            Ok(FriendEvent::Declined(out)) => {
                a.end(
                    InviteJoinState::Ended,
                    Some(out.code()),
                    out.may_ask_again(),
                );
                a.answer_read(o);
                self.put_attempt(&owner, &a)?;
                if !out.may_ask_again() {
                    self.queue_relay_remove(&owner, &a.relay)?;
                }
                Ok(done)
            }
            // Another link's token, or a malformed decline: dropped, the
            // attempt goes on (the core leaves it waiting).
            Err(e) if joining.stage() == FriendStage::Waiting => {
                batonly_core::elog!("batonly: invite: dropped an answer from {owner}: {e}");
                Ok(Received::Dropped(envelope::ErrorCode::Malformed))
            }
            // Whatever is wrong with an accept for this link ends the
            // attempt, and nothing is saved.
            Err(e) => {
                batonly_core::elog!("batonly: invite: the answer from {owner} doesn't verify: {e}");
                a.end(
                    InviteJoinState::Ended,
                    Some(Outcome::BadAccept.code()),
                    false,
                );
                self.put_attempt(&owner, &a)?;
                self.queue_relay_remove(&owner, &a.relay)?;
                Ok(done)
            }
        }
    }

    /// Pin the owner that let this computer in: `joined_by_link`, never as
    /// checked, with the accept's row as seen.
    fn pin_joined(&self, p: &OwnerPair, o: &Opened) -> Result<()> {
        let owner = &o.header.from;
        let mut receiver = ReceiverState::default();
        // The accept's own row, so a redelivery is a replay.
        let _ = receiver.commit(o, now());
        let record = PeerRecord {
            device_id: p.device_id.clone(),
            name: p.name.clone(),
            enc_key: p.enc_key.clone(),
            relay: p.relay.clone(),
            versions: p.versions.clone(),
            features: p.features.clone(),
            paired_at: p.paired_at,
            // No words were compared: the owner's consent is the link
            // (N1). Never shown.
            safety_code: SafetyCode::from_hash(&[0; 64]),
            safety_code_verified: false,
            safety_code_version: 2,
            safety_code_verified_at: None,
            role: Role::Joiner,
            own_device: false,
            joined_by_link: true,
        };
        let stored = StoredPeer {
            record,
            last_seq_sent: 1,
            last_seq_received: o.payload.seq,
            seen: receiver.seen.rows().filter(|r| &r.from == owner).collect(),
            peer_paired_at_ms: Some(o.header.ts),
        };
        self.dir.save_new_peer(&stored)?;
        Ok(())
    }

    /// This computer passed a card to `owner`: the link's secret is no use
    /// any more and goes (invite.md § Steps, after 5).
    ///
    /// # Errors
    ///
    /// The store fails.
    pub(super) fn invite_spent(&self, owner: &DeviceId) -> Result<()> {
        if let Some(a) = self.attempt(owner)?
            && a.state == InviteJoinState::Joined
        {
            self.store.delete_meta(&key(owner))?;
        }
        Ok(())
    }

    /// The links that ran out: an attempt that joined goes, and one that
    /// ended keeps its row (the app shows how it ended) without the secret.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub(super) fn invite_sweep(&self) -> Result<()> {
        let now = i64::try_from(now_ms()).unwrap_or(i64::MAX);
        for (owner, mut a) in self.attempts()? {
            if now < a.expires_ms {
                continue;
            }
            match a.state {
                InviteJoinState::Joined => self.store.delete_meta(&key(&owner))?,
                InviteJoinState::Ended if a.link.is_some() => {
                    let allowed = a.may_ask_again && a.allowed;
                    a.link = None;
                    a.may_ask_again = false;
                    self.put_attempt(&owner, &a)?;
                    if allowed {
                        self.queue_relay_remove(&owner, &a.relay)?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "invite_join_tests.rs"]
mod tests;
