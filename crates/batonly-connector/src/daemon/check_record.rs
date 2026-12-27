//! Why a person is paused after a six-word check, and since when (Phase
//! 2D, C49, #1450, part 2).
//!
//! The pin says only "not checked" (`safety_code_verified` false), with no
//! cause. This keeps the cause next to it, in the wire store's meta table
//! (`check/<device>`), while the person is paused:
//!
//! | How the check ended | Paused? | `said` |
//! | --- | --- | --- |
//! | This computer's owner pressed "No, different" | yes | `owner` |
//! | The other side said the words were different (its `mismatch`, ending the session or after this side's words) | yes | `friend` |
//! | The other side's reveal did not open its commitment (`bad_commitment`) | yes | `failed` |
//! | This side sent its nonce and no valid reveal came back (`incomplete`, also after a restart): cut off | yes, a deliberate exception to "an unfinished check pauses nobody": it keeps the guard against grinding the words (Bob, 15 Dec); its own row in Dee's words, not "failed" | `cut_off` |
//! | Cancelled, declined, timed out before this side's nonce, busy, rate limited, a stale key, out of order | no: nothing changes, and an earlier pause or check stays as it was | — |
//! | No check: the device moved to a new key this computer took on (`identity.update {rotate}`, pinned unchecked; a friend never checked too, since an invite link's consent does not carry over: Dee, 15 Dec) | yes, raised by the key move, not by a check | `changed` |
//! | The other side said no, and this side's owner then pressed *Match* in the same check (or the other order) | yes: a "no" from either side ends that check as failed, whichever came first (Steerer's ruling, Randy on #1665) | `friend` |
//! | The words matched (both sides, in a check where neither said no) | the pause is lifted | the record goes |
//!
//! Paused means: the pin is flagged (`RecordChange::Unverified`, which also
//! ends an invite link's consent), so new tasks and new access are
//! refused, and its open tasks end (`cancel_due`). If both sides said no,
//! the owner's own "no" is what is kept, and a `friend` notice from the
//! same check goes. A friend's "no" and a failed or
//! cut-off check raise one notice (`paused`, [`super::owner_notices`]); the owner's own
//! "no" raises none (the box closes and the row is the answer). A match
//! lifts the pause and takes the notice away; so does removing the person
//! (the record goes with the pin).

use std::path::Path;

use batonly_core::types::{DeviceId, Timestamp, Uuid7};
use serde::{Deserialize, Serialize};

use super::Shared;

/// The meta keys: `check/<device ID>`.
pub(crate) const CHECK: &str = "check/";

/// The check in which the other side said the words were different
/// (`check_no/<device ID>`: its session). A "no" from either side ends
/// that check as failed: this side's *Match* in the same check does not
/// lift the pause, whichever came first; only a new check where both sides
/// match does (Steerer's ruling on Randy's review of #1665).
const FRIEND_NO: &str = "check_no/";

/// Who said the words were different, or that the check failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Said {
    /// This computer's owner pressed "No, different".
    Owner,
    /// The other side said they were different.
    Friend,
    /// The check itself failed: nobody said anything.
    Failed,
    /// This side showed its part (sent its nonce) and the check was cut
    /// off before a valid reveal came back.
    CutOff,
    /// No check took place: the device moved to a new key this computer
    /// took on, pinned unchecked until a six-word check passes (a friend
    /// never checked as well: an invite link's consent does not carry over).
    Changed,
}

impl Said {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Friend => "friend",
            Self::Failed => "failed",
            Self::CutOff => "cut_off",
            Self::Changed => "changed",
        }
    }
}

/// A person's pause, as kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Paused {
    pub(crate) said: Said,
    pub(crate) at: Timestamp,
}

impl Paused {
    /// What is kept when `new` comes on top of `self`: the owner's own
    /// "no" stays the one shown when the other side says no as well;
    /// otherwise the newest.
    fn then(self, new: Self) -> Self {
        if self.said == Said::Owner && new.said == Said::Friend {
            Self { at: new.at, ..self }
        } else {
            new
        }
    }
}

/// Why this device's own end of a check (`outcome`, not the peer's) pauses
/// the person, or `None` when it pauses nobody. `flagged`: the step
/// flagged the pin.
pub(crate) fn said_for(
    outcome: &batonly_core::pairing::reverify::VerifyOutcome,
    flagged: bool,
) -> Option<Said> {
    use batonly_core::pairing::reverify::VerifyOutcome as O;
    if !flagged {
        return None;
    }
    match outcome {
        O::Mismatch => Some(Said::Owner),
        O::BadCommitment => Some(Said::Failed),
        O::Incomplete => Some(Said::CutOff),
        _ => None,
    }
}

/// Every pause kept, by device, read from `data_dir`'s wire store.
pub(crate) fn all(data_dir: &Path) -> Vec<(DeviceId, Paused)> {
    match super::reverify::read_meta_prefixed(data_dir, CHECK) {
        Ok(rows) => rows
            .into_iter()
            .filter_map(|(k, v)| {
                Some((
                    k[CHECK.len()..].parse().ok()?,
                    serde_json::from_str(&v).ok()?,
                ))
            })
            .collect(),
        Err(e) => {
            batonly_core::elog!("batonly-connector: reading the six-word pauses: {e}");
            Vec::new()
        }
    }
}

impl Shared {
    /// `peer` is paused because `said`: kept (see [`Paused::then`]), and
    /// the owner is told unless it was their own "no".
    pub(super) fn check_paused(&self, peer: &DeviceId, said: Said) {
        if let Some(kept) = self.keep_pause(peer, said) {
            if kept.said == Said::Owner {
                // The owner's own "no" is the answer: a friend's notice
                // from the same check goes.
                self.notices_unpause(peer);
            } else {
                self.notice_paused(peer, kept.said);
                self.unpause_if_gone(peer);
            }
        }
        self.events.peer_changed(peer.as_str(), "paused");
    }

    /// A removal that ran while the notice was written took the pin: the
    /// notice goes too, so a device paired again later never shows it.
    fn unpause_if_gone(&self, peer: &DeviceId) {
        if self.sealer.peer(peer).is_none() {
            self.notices_unpause(peer);
        }
    }

    /// `new`, the key a device moved to, was pinned unchecked: it is
    /// paused (`changed`), once. A move acted on again after a stop finds
    /// its pause kept and raises nothing new. The owner's own device (its
    /// mark was cleared by the move) is paused with no notice.
    pub(super) fn check_key_moved(&self, new: &DeviceId, was_own_device: bool) {
        let key = format!("{CHECK}{new}");
        if self.sealer.wire.meta(&key).ok().flatten().is_some() {
            return;
        }
        if self.keep_pause(new, Said::Changed).is_some() && !was_own_device {
            self.notice_paused(new, Said::Changed);
            self.unpause_if_gone(new);
        }
        self.events.peer_changed(new.as_str(), "paused");
    }

    /// Keep `said` as `peer`'s pause; what is kept, or `None` when the
    /// pin went meanwhile (nothing is kept of it then).
    fn keep_pause(&self, peer: &DeviceId, said: Said) -> Option<Paused> {
        let key = format!("{CHECK}{peer}");
        let wire = &self.sealer.wire;
        let new = Paused {
            said,
            at: self.now(),
        };
        let kept = wire
            .meta(&key)
            .ok()
            .flatten()
            .and_then(|v| serde_json::from_str::<Paused>(&v).ok())
            .map_or(new, |old| old.then(new));
        let saved = serde_json::to_string(&kept)
            .map_err(|e| e.to_string())
            .and_then(|v| wire.set_meta(&key, &v).map_err(|e| e.to_string()));
        if let Err(e) = saved {
            batonly_core::elog!("batonly-connector: the pause of {peer} was not kept: {e}");
        }
        // A removal that ran meanwhile took the pin: nothing is kept of it.
        if self.sealer.peer(peer).is_none() {
            let _ = wire.delete_meta(&key);
            return None;
        }
        Some(kept)
    }

    /// A check with `peer` matched: the pause and its notice go.
    pub(super) fn check_matched(&self, peer: &DeviceId) {
        let _ = self.sealer.wire.delete_meta(&format!("{CHECK}{peer}"));
        let _ = self.sealer.wire.delete_meta(&format!("{FRIEND_NO}{peer}"));
        self.notices_unpause(peer);
    }

    /// `peer`'s pin is gone: so is its pause.
    pub(super) fn check_forget(&self, peer: &DeviceId) {
        let _ = self.sealer.wire.delete_meta(&format!("{CHECK}{peer}"));
        let _ = self.sealer.wire.delete_meta(&format!("{FRIEND_NO}{peer}"));
    }

    /// The other side said no in `session`: kept before the pause, so a
    /// *Match* from this side in the same check never lifts it.
    pub(super) fn check_friend_no(&self, peer: &DeviceId, session: &Uuid7) {
        if let Err(e) = self
            .sealer
            .wire
            .set_meta(&format!("{FRIEND_NO}{peer}"), session.as_str())
        {
            batonly_core::elog!(
                "batonly-connector: the other side's no from {peer} was not kept: {e}"
            );
        }
    }

    /// Whether the other side said no in `session`.
    pub(super) fn friend_said_no_in(&self, peer: &DeviceId, session: &Uuid7) -> bool {
        self.sealer
            .wire
            .meta(&format!("{FRIEND_NO}{peer}"))
            .ok()
            .flatten()
            .is_some_and(|s| s == session.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: i64) -> Timestamp {
        Timestamp::from_unix_seconds(s)
    }

    /// If both said no, the owner's own "no" is the one shown; anything
    /// else, the newest.
    /// Every end of this device's own check, and whether it pauses: the
    /// table of the module's doc.
    #[test]
    fn each_end_pauses_or_not_as_the_table_says() {
        use batonly_core::pairing::reverify::VerifyOutcome as O;
        assert_eq!(said_for(&O::Mismatch, true), Some(Said::Owner));
        assert_eq!(said_for(&O::BadCommitment, true), Some(Said::Failed));
        assert_eq!(said_for(&O::Incomplete, true), Some(Said::CutOff));
        for o in [
            O::Match,
            O::Declined,
            O::Cancelled,
            O::Timeout,
            O::Busy,
            O::RateLimited,
            O::StaleKey,
            O::OutOfOrder,
            O::Other("x".into()),
        ] {
            assert_eq!(said_for(&o, true), None, "{o:?}");
        }
        // Nothing flagged, nothing paused.
        for o in [O::Mismatch, O::BadCommitment, O::Incomplete] {
            assert_eq!(said_for(&o, false), None, "{o:?}");
        }
        assert_eq!(Said::CutOff.as_str(), "cut_off");
        assert_eq!(Said::Changed.as_str(), "changed");
    }

    #[test]
    fn the_owners_no_outlasts_the_friends() {
        let owner = Paused {
            said: Said::Owner,
            at: at(1),
        };
        let friend = Paused {
            said: Said::Friend,
            at: at(2),
        };
        let failed = Paused {
            said: Said::Failed,
            at: at(3),
        };
        assert_eq!(
            owner.then(friend),
            Paused {
                said: Said::Owner,
                at: at(2)
            }
        );
        assert_eq!(friend.then(owner), owner);
        assert_eq!(owner.then(failed), failed);
        assert_eq!(failed.then(friend), friend);
        assert_eq!(
            serde_json::to_string(&owner).unwrap(),
            r#"{"said":"owner","at":"1970-01-01T00:00:01Z"}"#
        );
    }
}
