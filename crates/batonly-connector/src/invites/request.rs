//! An `invite.request` on the owner's computer, as far as C8 (#1409) takes
//! it: the core's checks (invite.md § Receiving a request, 1 to 5) against
//! the record [`InviteStore::find_by_token`] finds, then the owner's answer
//! by the record's state ([`InviteRecord::answer`], § The owner's answer).
//! What follows the answer (admission's durable steps, the swap, sending
//! `invite.accept` or `invite.decline`, the notices) is C13's and C14's:
//! [`Judged`] holds everything they need.

use batonly_core::pairing::invite::{
    CheckedRequest, InviteLink, InviteRequest, RequestRefusal, check_request,
};
use batonly_core::types::{DeviceId, Timestamp};
use serde_json::{Map, Value};

use super::{Answer, DeclineReason, InviteRecord, InviteStore, StoreError};

/// A request that passed the five checks, and the owner's answer to it.
#[derive(Debug)]
pub struct Judged {
    /// The link's record, as read.
    pub record: InviteRecord,
    /// The link, rebuilt from the record and its secret: what the accept
    /// proof is made with.
    pub link: InviteLink,
    /// The checked request: the friend's device, its pinned statement and
    /// kind, the transcript.
    pub request: CheckedRequest,
    /// The answer table's row.
    pub answer: Answer,
}

/// Why a request is dropped unanswered.
#[derive(Debug, thiserror::Error)]
pub enum Refused {
    /// One of the five checks (logged with its code, never answered).
    #[error(transparent)]
    Check(#[from] RequestRefusal),
    /// The store could not be read: nothing is answered; the friend's side
    /// waits, as for an owner whose computer is off.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Judge an opened `invite.request` body from `from` (the envelope's
/// verified sender) at `now`. `paired_otherwise`: `from` holds a pair with
/// this computer that is not this link's holding (check 5).
/// `agent_busy`: the agent serves one friend at a time and someone other
/// than this link's holder holds it (C17; row 6).
///
/// # Errors
///
/// [`Refused`]: drop the request and log it, with no reply.
pub fn judge(
    store: &InviteStore,
    from: &DeviceId,
    body: &Map<String, Value>,
    paired_otherwise: impl FnOnce(&InviteRecord) -> bool,
    agent_busy: bool,
    now: Timestamp,
) -> Result<Judged, Refused> {
    // 1. The closed body, before the store is read.
    let req = InviteRequest::from_body(body).map_err(RequestRefusal::Malformed)?;
    // 2. A record this computer holds for that token.
    let record = store
        .find_by_token(&req.token)?
        .ok_or(RequestRefusal::UnknownLink)?;
    let link = match store.link(&record.id) {
        Ok(l) => l,
        // Deleted between the two reads: as if never found.
        Err(StoreError::NotFound) => return Err(RequestRefusal::UnknownLink.into()),
        Err(e) => return Err(e.into()),
    };
    // 3 to 5, in the core. The holder of this link is not "paired
    // otherwise". A holder the owner removed who has paired again with the
    // six words passes too, and row 2 answers it `removed`: true of the
    // link, and it holds no secret worth refusing silently.
    let other_pair = record.holder.as_ref() != Some(from) && paired_otherwise(&record);
    let request = check_request(&link, from, body, other_pair, now)?;
    let answer = record.answer(from, now, agent_busy);
    Ok(Judged {
        record,
        link,
        request,
        answer,
    })
}

/// What the owner's computer does for a judged request, decided again
/// under the store's lock ([`settle`]). This, not [`Judged::answer`], is
/// what admission acts on (Randy's review of C8): the record is read again
/// there, so a link spent, withdrawn or moved after the request was judged
/// lets nobody in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Settled {
    /// Answer `invite.decline` with this reason; the record is unchanged.
    Decline(DeclineReason),
    /// Row 4: the holder again. Nothing changed.
    AcceptAgain,
    /// Rows 7 and 8: the sender now holds the link, durably. `out`: the
    /// device the link moved away from (row 8), which is removed
    /// completely before the new holder is admitted.
    Admitted {
        /// The device pushed out, if any.
        out: Option<DeviceId>,
    },
    /// The record changed since the request was judged in a way that would
    /// let someone in, or push someone out, that the judged answer did not
    /// name (another device took the link meanwhile): nobody is let in and
    /// nothing is answered. The friend's side may ask again.
    Changed,
}

/// Settle `judged` at `now`: read its record again under the store's lock,
/// answer it again by the owner's table, and apply the answer only when it
/// is the one judged (`agent_busy` as for [`judge`]). An admission is
/// durable when this returns: the link is *held* by the sender, with the
/// kind of device it said it is (invite.md § Steps, 4, "records the device
/// as the link's holder (durable first)").
///
/// # Errors
///
/// [`StoreError`]: nothing was changed. [`StoreError::NotFound`]: the
/// record went meanwhile (past keeping): drop the request unanswered.
pub fn settle(
    store: &InviteStore,
    judged: &Judged,
    now: Timestamp,
    agent_busy: bool,
) -> Result<Settled, StoreError> {
    let from = &judged.request.joiner;
    let kind = judged.request.kind;
    store.update(&judged.record.id, |r| {
        let fresh = r.answer(from, now, agent_busy);
        if fresh != judged.answer {
            return Ok(match fresh {
                Answer::Decline(reason) => Settled::Decline(reason),
                _ => Settled::Changed,
            });
        }
        Ok(match fresh {
            Answer::Decline(reason) => Settled::Decline(reason),
            Answer::AcceptAgain => Settled::AcceptAgain,
            Answer::Admit | Answer::ReplaceThenAdmit { .. } => {
                let out = r.admit_as(from, kind)?;
                Settled::Admitted { out }
            }
        })
    })
}

/// Put a link back as it was before `settled` admitted `joiner` on it, when
/// the admission could not be finished, unless it changed meanwhile (then
/// it is left alone). `back_to`: the record as judged, when the device it
/// replaced is still in (its removal failed): the link goes back to that
/// device, as it was (Randy's review of C13: never two devices in on one
/// link). Otherwise the link is *open* with nobody in: a device that was
/// pushed out was removed completely, and can ask again ("Use it here").
///
/// # Errors
///
/// [`StoreError`].
pub fn undo_admission(
    store: &InviteStore,
    id: &str,
    joiner: &DeviceId,
    back_to: Option<&InviteRecord>,
) -> Result<(), StoreError> {
    store.update(id, |r| {
        if r.state == super::State::Held && r.holder.as_ref() == Some(joiner) {
            match back_to {
                Some(before) if before.state == super::State::Held && before.holder.is_some() => {
                    r.holder.clone_from(&before.holder);
                    r.holder_kind = before.holder_kind;
                    r.holder_admitted = before.holder_admitted;
                }
                _ => {
                    r.state = super::State::Open;
                    r.holder = None;
                    r.holder_kind = None;
                    r.holder_admitted = false;
                }
            }
        }
        Ok(())
    })
}

/// `joiner`'s admission on link `id` is finished: its accept was sealed
/// after its pin and its grant ([`InviteRecord::holder_admitted`]).
///
/// # Errors
///
/// [`StoreError`].
pub fn mark_admitted(store: &InviteStore, id: &str, joiner: &DeviceId) -> Result<(), StoreError> {
    store.update(id, |r| {
        if r.holder.as_ref() == Some(joiner) {
            r.holder_admitted = true;
        }
        Ok(())
    })
}
