//! The invite record (invite.md § The invite link; N4) and the owner's
//! answer to a request on it (invite.md § The owner's answer; N3). Pure:
//! no I/O, no clock of its own. The store ([`super::InviteStore`]) keeps
//! records on disk and the secret in the key store.

use batonly_core::crypto::EncKeyStatement;
use batonly_core::types::{DeviceId, Timestamp};
use serde::{Deserialize, Serialize};

use batonly_core::pairing::invite::JoinerKind;

use super::{SECOND_DEVICE_BEFORE_FIRST_CARD, SecondDevice};

/// The record's format.
pub(super) const RECORD_V: u64 = 1;

/// Where a link stands (invite.md § The invite link: *open*, *held*,
/// *spent*, *withdrawn*), plus the moment before the relay opened its
/// token, when the link exists nowhere but here and is never handed out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Written, its relay token not opened yet. Not handed out; a record
    /// left in this state by a stop or a crash is withdrawn at the next
    /// start, so its token is closed if it was opened
    /// ([`super::InviteStore::withdraw_never_handed_out`]).
    Opening,
    /// Handed out (or ready to be), nobody in on it.
    Open,
    /// A device got in on it and has passed no card yet.
    Held,
    /// The device that holds it passed its first card.
    Spent,
    /// Ended by the owner: "Remove" on its holder, "Remove everyone's
    /// access", or the terminal's stop.
    Withdrawn,
}

impl State {
    /// The name the record and a command's result use.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Opening => "opening",
            Self::Open => "open",
            Self::Held => "held",
            Self::Spent => "spent",
            Self::Withdrawn => "withdrawn",
        }
    }
}

/// One invite link's record. The secret is not here: it is in the key
/// store ([`super::InviteStore`]). Nothing of a record is logged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InviteRecord {
    /// The format ([`RECORD_V`]).
    pub v: u64,
    /// This computer's own name for the record: random, never derived from
    /// the secret or the relay token, so it says nothing about either.
    pub id: String,
    /// The link's handshake: always 3 (invite.md § Each link is bound to
    /// its handshake).
    pub handshake: u64,
    /// When the link was made.
    pub made_at: Timestamp,
    /// When it stops working ([`batonly_core::pairing::invite::LIFETIME_SECS`]
    /// after `made_at`).
    pub expires_at: Timestamp,
    /// The relay URL the link carries, byte for byte.
    pub relay: String,
    /// The owner's device the link names.
    pub device_id: DeviceId,
    /// The owner's signed statement for the encryption key the link
    /// carries: `invite.accept` sends this one, even after a rotation.
    pub enc_key: EncKeyStatement,
    /// The owner's name the link carries, or none (N15). A name changed
    /// later does not change this link.
    pub name: Option<String>,
    /// Where the link stands.
    pub state: State,
    /// The device that holds it (*held*, *spent*) or held it when it was
    /// withdrawn.
    pub holder: Option<DeviceId>,
    /// The owner removed that device when the link was withdrawn ("Remove",
    /// "Remove everyone's access"). A link stopped from the terminal leaves
    /// its holder in, and this stays false.
    #[serde(default)]
    pub holder_removed: bool,
    /// The link was handed out to the owner. A link the connector made and
    /// nobody took (a restart came between) is deleted at the next start.
    #[serde(default)]
    pub handed_out: bool,
    /// When the link was handed out (copied): the owner's joined notice
    /// says "With the link you copied at 14:05" (C49). A record written
    /// before the field has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handed_out_at: Option<Timestamp>,
    /// The kind of device its holder said it is when it got in (invite.md §
    /// The kind of device): a hint for the owner's notice ("An iPhone
    /// joined"), never a person's name (N15). Kept from the admission; a
    /// holder asking again does not change it (row 4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_kind: Option<JoinerKind>,
    /// Its holder's admission was finished: the accept was sealed after
    /// its pin and its grant (C13). A holder asking again with no pin or
    /// no live grant is then one the owner removed or revoked, never an
    /// admission a crash cut short, and is answered `removed`, never
    /// granted again. Cleared when the holder changes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub holder_admitted: bool,
    /// When the relay closed its token (`pair.close`, C82): the owner
    /// stopped it while nobody had got in on it, so it no longer takes one
    /// of the relay's live invite tokens ([`Self::close_due`]). A record
    /// written before the field has none, so a link stopped before it is
    /// closed at the next start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_closed_at: Option<Timestamp>,
}

/// How a link is withdrawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Withdrawal {
    /// The link only: whoever it let in stays in (the terminal's stop).
    LinkOnly,
    /// With its holder, whom the owner removed ("Remove" on that device,
    /// "Remove everyone's access"; C14, C52).
    HolderRemoved,
}

/// The owner's answer to a request that passed invite.md § Receiving a
/// request (invite.md § The owner's answer, rows 1 to 8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// `invite.decline` with this reason.
    Decline(DeclineReason),
    /// Row 4: the holder again. An `invite.accept` over this request's
    /// transcript, then the current grant and card list; nothing changes.
    AcceptAgain,
    /// Row 7: admit it; the link becomes *held* by it.
    Admit,
    /// Row 8: remove `out` completely, then admit the new device.
    ReplaceThenAdmit {
        /// The device the link moves away from.
        out: DeviceId,
    },
}

/// `invite.decline`'s `reason`: the core's, the one place for the wire
/// values.
pub use batonly_core::pairing::invite::DeclineReason;

/// Why a change of state was refused. The record is left as it was.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StateError {
    /// The change does not apply to a link in this state.
    #[error("an invite link that is {0} cannot change that way")]
    Wrong(&'static str),
    /// Not the device that holds the link.
    #[error("that device does not hold this invite link")]
    NotHolder,
}

impl InviteRecord {
    /// Whether the link still works at `now` by the owner's clock.
    #[must_use]
    pub fn live_at(&self, now: Timestamp) -> bool {
        now < self.expires_at
    }

    /// Whether its relay token is to be closed at `now` (C82, #1751): the
    /// owner stopped it, nobody got in on it, it is not closed yet and it
    /// has not run out (the relay drops it by itself then). A link someone
    /// got in on keeps its token, so its holder can ask again (row 4) and
    /// others are answered `link_withdrawn` (row 3), as before.
    #[must_use]
    pub fn close_due(&self, now: Timestamp) -> bool {
        self.state == State::Withdrawn
            && self.holder.is_none()
            && self.relay_closed_at.is_none()
            && self.live_at(now)
    }

    /// Whether the record is past keeping at `now`: `clock_slack` after
    /// `expires_at` (invite.md § The invite link).
    #[must_use]
    pub fn due_for_deletion(&self, now: Timestamp) -> bool {
        now >= self
            .expires_at
            .plus_seconds(batonly_core::pairing::invite::CLOCK_SLACK_SECS)
    }

    /// The owner's answer to a request from `from` read at `now`, by the
    /// record's state and the owner's own clock (invite.md § The owner's
    /// answer; the rows are tried in order). `agent_busy`: the agent serves
    /// one friend at a time and someone other than this link's holder holds
    /// it (C17 decides; row 6).
    #[must_use]
    pub fn answer(&self, from: &DeviceId, now: Timestamp, agent_busy: bool) -> Answer {
        use DeclineReason as R;
        let is_holder = self.holder.as_ref() == Some(from);
        // 1. Read at or after `expires_at` (an *opening* link is never
        // handed out, so it is never asked on: answered as gone).
        if !self.live_at(now) || self.state == State::Opening {
            return Answer::Decline(R::LinkExpired);
        }
        match self.state {
            // 2 and 3.
            State::Withdrawn if is_holder && self.holder_removed => Answer::Decline(R::Removed),
            // 4; also a holder the owner did not remove (the link alone was
            // stopped): it is still in.
            State::Held | State::Spent | State::Withdrawn if is_holder => Answer::AcceptAgain,
            State::Withdrawn => Answer::Decline(R::LinkWithdrawn),
            // 5.
            State::Spent => Answer::Decline(R::LinkUsed),
            // 6.
            _ if agent_busy => Answer::Decline(R::AgentBusy),
            // 7.
            State::Open => Answer::Admit,
            // 8, by Sam's rule for a second device.
            State::Held => match (SECOND_DEVICE_BEFORE_FIRST_CARD, &self.holder) {
                (SecondDevice::TakesThePlace, Some(out)) => {
                    Answer::ReplaceThenAdmit { out: out.clone() }
                }
                (SecondDevice::TakesThePlace, None) => Answer::Admit,
                (SecondDevice::IsRefused, _) => Answer::Decline(R::LinkUsed),
            },
            State::Opening => Answer::Decline(R::LinkExpired),
        }
    }

    /// The relay opened the token: the link may be handed out.
    ///
    /// # Errors
    ///
    /// [`StateError::Wrong`] unless *opening*.
    pub fn opened(&mut self) -> Result<(), StateError> {
        match self.state {
            State::Opening => {
                self.state = State::Open;
                Ok(())
            }
            s => Err(StateError::Wrong(s.as_str())),
        }
    }

    /// `device` was admitted on the link (row 7), or took it from the
    /// device that held it (row 8). Returns the device pushed out, if any.
    ///
    /// # Errors
    ///
    /// [`StateError::Wrong`] for a link that is not *open* or *held*, and
    /// for a *held* link under [`SecondDevice::IsRefused`].
    pub fn admit(&mut self, device: &DeviceId) -> Result<Option<DeviceId>, StateError> {
        match self.state {
            State::Open => {
                self.state = State::Held;
                self.holder = Some(device.clone());
                Ok(None)
            }
            State::Held if self.holder.as_ref() == Some(device) => Ok(None),
            State::Held => match SECOND_DEVICE_BEFORE_FIRST_CARD {
                SecondDevice::TakesThePlace => {
                    let out = self.holder.replace(device.clone());
                    Ok(out)
                }
                SecondDevice::IsRefused => Err(StateError::Wrong(self.state.as_str())),
            },
            s => Err(StateError::Wrong(s.as_str())),
        }
    }

    /// [`Self::admit`], keeping the kind of device `device` said it is.
    /// The kind changes only when the holder changes: the holder asking
    /// again keeps the kind it got in with.
    ///
    /// # Errors
    ///
    /// As [`Self::admit`]; nothing changes then.
    pub fn admit_as(
        &mut self,
        device: &DeviceId,
        kind: JoinerKind,
    ) -> Result<Option<DeviceId>, StateError> {
        let new_holder = self.holder.as_ref() != Some(device);
        let out = self.admit(device)?;
        if new_holder {
            self.holder_kind = Some(kind);
            self.holder_admitted = false;
        }
        Ok(out)
    }

    /// The holder passed its first card: the link is *spent*. Passing
    /// another card on a spent link changes nothing.
    ///
    /// # Errors
    ///
    /// [`StateError::NotHolder`] for another device; [`StateError::Wrong`]
    /// for a link nobody holds.
    pub fn card_passed(&mut self, device: &DeviceId) -> Result<(), StateError> {
        match self.state {
            State::Held | State::Spent if self.holder.as_ref() == Some(device) => {
                self.state = State::Spent;
                Ok(())
            }
            State::Held | State::Spent => Err(StateError::NotHolder),
            s => Err(StateError::Wrong(s.as_str())),
        }
    }

    /// The owner ended the link: *withdrawn*, keeping the device that held
    /// it. Every other device is answered `link_withdrawn`; the holder
    /// `removed` when the owner removed it, else it is still in and is
    /// answered as before. Withdrawing again keeps the link withdrawn and
    /// can only add the removal.
    pub fn withdraw(&mut self, how: Withdrawal) {
        self.state = State::Withdrawn;
        if how == Withdrawal::HolderRemoved && self.holder.is_some() {
            self.holder_removed = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use batonly_core::crypto::{DeviceIdentity, DeviceKey};

    use super::*;

    fn dev(n: u8) -> DeviceId {
        DeviceKey::from_seed(&[n; 32]).device_id()
    }

    pub(crate) fn record(now: Timestamp) -> InviteRecord {
        let id = DeviceIdentity::generate(now).unwrap();
        InviteRecord {
            v: RECORD_V,
            id: "inv-test".into(),
            handshake: 3,
            made_at: now,
            expires_at: now.plus_seconds(batonly_core::pairing::invite::LIFETIME_SECS),
            relay: "wss://relay.batonly.ai/v1/ws".into(),
            device_id: id.device.device_id(),
            enc_key: id.enc_keys.current_statement().clone(),
            name: Some("Sam".into()),
            state: State::Open,
            holder: None,
            holder_removed: false,
            handed_out: true,
            handed_out_at: None,
            holder_kind: None,
            holder_admitted: false,
            relay_closed_at: None,
        }
    }

    const T0: i64 = 1_765_000_000_000;

    fn at(secs: i64) -> Timestamp {
        Timestamp::from_unix_millis(T0).plus_seconds(secs)
    }

    /// Sam's rule of 14 Dec, in its one place.
    #[test]
    fn a_second_device_takes_an_unused_links_place() {
        assert_eq!(SECOND_DEVICE_BEFORE_FIRST_CARD, SecondDevice::TakesThePlace);
    }

    /// Every row of invite.md § The owner's answer, in order.
    #[test]
    fn the_answer_table() {
        let (a, b) = (dev(1), dev(2));
        let mut r = record(at(0));
        // 7: an open link admits.
        assert_eq!(r.answer(&a, at(60), false), Answer::Admit);
        // 6: busy, the link not spent.
        assert_eq!(
            r.answer(&a, at(60), true),
            Answer::Decline(DeclineReason::AgentBusy)
        );
        assert_eq!(r.admit(&a).unwrap(), None);
        // 4: the holder again.
        assert_eq!(r.answer(&a, at(61), false), Answer::AcceptAgain);
        assert_eq!(r.answer(&a, at(61), true), Answer::AcceptAgain);
        // 8: another device before the first card takes the place.
        assert_eq!(
            r.answer(&b, at(62), false),
            Answer::ReplaceThenAdmit { out: a.clone() }
        );
        assert_eq!(r.admit(&b).unwrap(), Some(a.clone()));
        assert_eq!(r.holder, Some(b.clone()));
        // ... and back again, while no card has been passed.
        assert_eq!(r.admit(&a).unwrap(), Some(b.clone()));
        // The holder passes a card: spent.
        assert_eq!(r.card_passed(&b), Err(StateError::NotHolder));
        r.card_passed(&a).unwrap();
        assert_eq!(r.state, State::Spent);
        // 5: another device on a spent link.
        assert_eq!(
            r.answer(&b, at(63), false),
            Answer::Decline(DeclineReason::LinkUsed)
        );
        assert!(r.admit(&b).is_err());
        assert_eq!(r.answer(&a, at(63), false), Answer::AcceptAgain);
        // Withdrawn alone (the terminal's stop): the holder is still in.
        r.withdraw(Withdrawal::LinkOnly);
        assert_eq!(r.answer(&a, at(64), false), Answer::AcceptAgain);
        assert_eq!(
            r.answer(&b, at(64), false),
            Answer::Decline(DeclineReason::LinkWithdrawn)
        );
        // 2 and 3: withdrawn with its holder removed.
        r.withdraw(Withdrawal::HolderRemoved);
        assert!(r.holder_removed);
        assert_eq!(
            r.answer(&a, at(64), false),
            Answer::Decline(DeclineReason::Removed)
        );
        assert_eq!(
            r.answer(&b, at(64), false),
            Answer::Decline(DeclineReason::LinkWithdrawn)
        );
        assert!(r.admit(&b).is_err());
        // 1: expiry comes first, whatever the state.
        let end = batonly_core::pairing::invite::LIFETIME_SECS;
        assert_eq!(
            r.answer(&a, at(end), false),
            Answer::Decline(DeclineReason::LinkExpired)
        );
    }

    #[test]
    fn a_link_ends_24_hours_after_it_was_made_and_is_kept_5_minutes_more() {
        let r = record(at(0));
        let end = batonly_core::pairing::invite::LIFETIME_SECS;
        assert!(r.live_at(at(end - 1)));
        assert!(!r.live_at(at(end)));
        assert_eq!(
            r.answer(&dev(1), at(end), false),
            Answer::Decline(DeclineReason::LinkExpired)
        );
        assert!(!r.due_for_deletion(at(end + 299)));
        assert!(r.due_for_deletion(at(end + 300)));
    }

    #[test]
    fn a_withdrawn_open_link_admits_nobody() {
        let mut r = record(at(0));
        r.withdraw(Withdrawal::HolderRemoved);
        assert!(!r.holder_removed, "nobody held it");
        assert_eq!(
            r.answer(&dev(1), at(1), false),
            Answer::Decline(DeclineReason::LinkWithdrawn)
        );
        assert_eq!(r.admit(&dev(1)), Err(StateError::Wrong("withdrawn")));
    }

    #[test]
    fn an_opening_link_admits_nobody_and_opens_once() {
        let mut r = record(at(0));
        r.state = State::Opening;
        assert_eq!(
            r.answer(&dev(1), at(1), false),
            Answer::Decline(DeclineReason::LinkExpired)
        );
        assert!(r.admit(&dev(1)).is_err());
        r.opened().unwrap();
        assert_eq!(r.state, State::Open);
        assert!(r.opened().is_err());
    }

    #[test]
    fn the_record_round_trips_and_refuses_unknown_members() {
        let r = record(at(0));
        let text = serde_json::to_string(&r).unwrap();
        assert_eq!(serde_json::from_str::<InviteRecord>(&text).unwrap(), r);
        let mut v: serde_json::Value = serde_json::from_str(&text).unwrap();
        v["secret"] = "x".into();
        assert!(serde_json::from_value::<InviteRecord>(v).is_err());
    }

    /// C82: only a stopped link nobody got in on, not closed yet and not
    /// run out, has its relay token closed; a record from before the field
    /// reads not closed.
    #[test]
    fn only_a_stopped_link_nobody_used_is_closed() {
        let now = Timestamp::now();
        let mut r = record(now);
        r.state = State::Open;
        assert!(!r.close_due(now));
        r.withdraw(Withdrawal::LinkOnly);
        assert!(r.close_due(now));
        assert!(!r.close_due(r.expires_at));
        let mut held = r.clone();
        held.holder = Some(dev(2));
        assert!(!held.close_due(now));
        let mut closed = r.clone();
        closed.relay_closed_at = Some(now);
        assert!(!closed.close_due(now));
        // Written as before the field: not closed, so closed at the start.
        let v = serde_json::to_value(&r).unwrap();
        assert!(v.get("relay_closed_at").is_none());
        let old: InviteRecord = serde_json::from_value(v).unwrap();
        assert!(old.close_due(now));
        let v = serde_json::to_value(&closed).unwrap();
        assert!(v["relay_closed_at"].is_string());
    }
}
