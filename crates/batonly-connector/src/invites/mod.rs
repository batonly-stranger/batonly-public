//! Invite links on the owner's computer (Phase 2D, C12, #1413): an invite
//! that outlives its window. The rules live here, in the connector's shared
//! code; the connector's ops (`invite.*`, `daemon::invites_ctl`) and the
//! terminal (`batonly invite`) are thin layers over it, so a link made
//! either way is the same link. Spec: [invite.md](../../../../docs/protocol/invite.md);
//! the design note's N3, N4 and N15.
//!
//! - **The values.** The lifetime, the slack and the relay token's uses are
//!   the core's ([`batonly_core::pairing::invite`]: 24 hours, 5 minutes,
//!   10), shared with the friend's side and the relay. The owner's rule for
//!   a second device is here, in [`SECOND_DEVICE_BEFORE_FIRST_CARD`].
//! - **The record** ([`InviteRecord`]) and its states, and the owner's
//!   answer to a request on it ([`InviteRecord::answer`], invite.md § The
//!   owner's answer). C13 and C14 act on the answer: admission, the swap,
//!   the notices.
//! - **The store** ([`InviteStore`]): records on disk, secrets in the key
//!   store, kept across a closed window, sleep and restart until
//!   `clock_slack` past expiry, then deleted, the secret first.
//! - **Making a link** ([`make`]): the record first, then the relay token
//!   (through the [`InviteRelay`] seam, whose relay side is C7's), and only
//!   then is the link handed out.
//! - **The owner's name** ([`name`], N15).
//! - **"Always check new people with six words"** ([`six_words`], C15):
//!   while it is on, no invite link is made.
//! - **Not admitted** ([`opens_from_not_admitted`], the core's): from a
//!   device that was not admitted, only `invite.request` is opened (N4).
//! - **A request** ([`judge`], C8): the core's checks against the record
//!   found by the request's token, then the record's answer, for C13 to act
//!   on.
//!
//! **No list of links** (Sam, 13 Dec, "Yes, drop it"): nothing here lists
//! links for a screen. A link ends by itself at expiry, with every other
//! at "Remove everyone's access" ([`InviteStore::withdraw_all`], C52), or
//! alone when the terminal is given the link itself ([`link_ref`]).

pub mod name;
#[cfg(test)]
mod name_systems_tests;
mod record;
mod request;
pub mod six_words;
mod store;

pub use record::{Answer, DeclineReason, InviteRecord, State, StateError, Withdrawal};
pub use request::{Judged, Refused, Settled, judge, mark_admitted, settle, undo_admission};
pub use store::{DIR, InviteStore, NameFrom, StoreError, Swept};

use batonly_core::crypto::EncKeyStatement;
use batonly_core::pairing::PairingSecret;
use batonly_core::pairing::invite::{
    CLOCK_SLACK_SECS, InviteLink, LIFETIME_SECS, TOKEN_USES, TOKENS_PER_DEVICE,
};
use batonly_core::types::{DeviceId, Timestamp};
use zeroize::Zeroizing;

/// What the owner's computer does when a second device opens a link whose
/// holder has passed no card (invite.md § A second device; N3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondDevice {
    /// It takes the link's place: the first device is removed completely,
    /// then the second is admitted.
    TakesThePlace,
    /// It is refused as for a used link.
    IsRefused,
}

/// Sam's rule (14 Dec): "a second device may take an unused link's place
/// before the first card". The one place it is set.
pub const SECOND_DEVICE_BEFORE_FIRST_CARD: SecondDevice = SecondDevice::TakesThePlace;

/// How long a link the connector made waits to be handed out
/// (`invite.link`): one nobody takes by then is deleted, as the six-word
/// invitation's is.
pub const LINK_TAKEN_WITHIN: std::time::Duration = std::time::Duration::from_secs(60);

/// A reference to the link with `secret` that says nothing of the secret
/// or the relay token ([`batonly_core::pairing::invite::local_ref`]). The
/// terminal sends this, never the link, to stop one link, so the link is
/// never in the connector's command queue.
#[must_use]
pub fn link_ref_of(secret: &PairingSecret) -> String {
    batonly_core::pairing::invite::local_ref(secret)
}

/// [`link_ref_of`] the secret of a pasted invite link.
///
/// # Errors
///
/// [`NOT_AN_INVITE_LINK`]: the text is not an invite link.
pub fn link_ref(link: &str) -> Result<String, &'static str> {
    let l = InviteLink::parse_link(link).map_err(|_| NOT_AN_INVITE_LINK)?;
    Ok(link_ref_of(&l.secret))
}

/// What the terminal says for pasted text that is not an invite link.
pub const NOT_AN_INVITE_LINK: &str =
    "that is not an invite link: paste the whole link, from https://batonly.ai/pair# to its end";

/// Whether an envelope of `payload_type` from a device this computer has
/// not admitted is opened at all (invite.md § Not admitted; N4): only
/// `invite.request`. The one place is the core
/// ([`batonly_core::pairing::invite::opens_from_not_admitted`]).
pub use batonly_core::pairing::invite::opens_from_not_admitted;

/// The relay side of making a link: `pair.open` with `kind: "invite"`
/// (invite.md § Steps, 1; relay.md § pair.open and pair.close). C7 builds
/// the relay's part; the connector's [`daemon`](crate::daemon) passes the
/// request to its relay connection.
pub trait InviteRelay {
    /// Open the invite token `token` (base64url) for `max_uses` pushes,
    /// expiring at `link_expires_at_ms` or earlier: the implementation caps
    /// it by the relay's own clock ([`token_expires_at`]).
    fn open_invite_token(
        &mut self,
        token: &str,
        link_expires_at_ms: i64,
        max_uses: u32,
    ) -> impl std::future::Future<Output = Result<(), OpenRefusal>> + Send;
}

/// Why the relay did not open an invite token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenRefusal {
    /// `relay.bad_request` with this computer's clock within
    /// [`CLOCK_SLACK_SECS`] of the relay's: the relay predates invite links
    /// (`invite.relay_too_old`). Further off, it is [`Self::ClockOff`]
    /// ([`bad_request_refusal`]).
    RelayTooOld,
    /// `relay.quota_exceeded`: 20 live invite tokens
    /// (`invite.too_many_links`).
    TooManyLinks,
    /// The connector is not connected to its relay, or the call did not
    /// finish.
    NotConnected,
    /// The connector is connected to another relay than the link names:
    /// nothing was sent.
    OtherRelay,
    /// This computer's clock is off the relay's: so far that the link
    /// would already have run out there (nothing was sent), or more than
    /// [`CLOCK_SLACK_SECS`] when the relay refused the token
    /// (`invite.clock_off`).
    ClockOff,
    /// Another refusal from the relay: its code.
    Other(String),
}

/// What the owner is told for a `relay.bad_request` answer to the invite
/// token's `pair.open`. The connector caps the token's `expires_at` by its
/// estimate of the relay's clock ([`token_expires_at`]), so a relay that
/// knows invite links should not refuse it; the usual cause is a relay
/// that predates them. But when this computer's clock (`owner_now_ms`) and
/// the relay's (`relay_now_ms`) are more than [`CLOCK_SLACK_SECS`] apart,
/// that is what the owner is told first ([`CLOCK_OFF`], which says only
/// that the clock is off and that no link was made, not that the clock
/// caused it): it is true, the owner can fix it, and a relay that predates
/// invites then says so on the next try. "The server needs an update" is
/// said only with the clocks together (Randy's review of C7).
#[must_use]
pub fn bad_request_refusal(owner_now_ms: i64, relay_now_ms: i64) -> OpenRefusal {
    if owner_now_ms.abs_diff(relay_now_ms) > CLOCK_SLACK_SECS.unsigned_abs() * 1000 {
        OpenRefusal::ClockOff
    } else {
        OpenRefusal::RelayTooOld
    }
}

/// The relay token's `expires_at`: the link's, capped by the relay's clock
/// (`relay_now_ms`) to [`LIFETIME_SECS`] ahead, since the relay refuses a
/// token further ahead than that plus the slack. A token that ends a little
/// before the link does no harm: the relay is what enforces it.
#[must_use]
pub fn token_expires_at(link_expires_at_ms: i64, relay_now_ms: i64) -> i64 {
    link_expires_at_ms.min(relay_now_ms.saturating_add(LIFETIME_SECS * 1000))
}

/// A link that was made: its record's ID and what may be said of it. Not
/// the link itself, which is handed out once, by [`InviteStore::link`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Made {
    /// The record's ID.
    pub id: String,
    /// When the link stops working.
    pub expires_at: Timestamp,
    /// The name it carries, or none.
    pub name: Option<String>,
}

/// Why no link was made. Nothing is kept then.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MakeError {
    /// The relay predates invite links.
    #[error("{RELAY_TOO_OLD}")]
    RelayTooOld,
    /// [`TOKENS_PER_DEVICE`] links live at the relay.
    #[error("{}", too_many_links())]
    TooManyLinks,
    /// Not connected to the relay.
    #[error("{NOT_CONNECTED}")]
    NotConnected,
    /// A stop of every link ran while the link was being made.
    #[error("{STOPPED}")]
    Stopped,
    /// Connected to another relay than the link's.
    #[error("{OTHER_RELAY}")]
    OtherRelay,
    /// The clock is off.
    #[error("{CLOCK_OFF}")]
    ClockOff,
    /// Another refusal from the relay.
    #[error("the relay did not open the link ({0}); no link was made. Try again in a moment")]
    Relay(String),
    /// The link could not be made or kept.
    #[error("{0}")]
    Store(String),
}

impl MakeError {
    /// The code a result carries (errors.md § Invite for the first two).
    #[must_use]
    pub fn code(&self) -> &'static str {
        use batonly_core::invite::code;
        match self {
            Self::RelayTooOld => code::RELAY_TOO_OLD,
            Self::TooManyLinks => code::TOO_MANY_LINKS,
            Self::NotConnected | Self::OtherRelay => code::NOT_CONNECTED,
            Self::ClockOff => code::CLOCK_OFF,
            Self::Stopped => code::STOPPED,
            Self::Relay(_) => code::RELAY_REFUSED,
            Self::Store(_) => code::NOT_KEPT,
        }
    }
}

/// `invite.relay_too_old`, to the owner.
pub const RELAY_TOO_OLD: &str = "The Batonly server this computer uses needs an update before invite links work. No link was made.";

/// `invite.too_many_links`, to the owner (Dee, 16 Dec 2026, C82). The
/// relay counts a link until it runs out, but a link stopped while nobody
/// had used it frees its place at once ([`InviteRecord::close_due`]), so
/// the sentence names the stop.
#[must_use]
pub fn too_many_links() -> String {
    format!(
        "This computer already has {} invite links at the Batonly server that have not run out, which is the most at once. No link was made. A link runs out {} hours after it was made. To make room now, stop a link that nobody has used: `batonly invite stop`. A link that someone got in on counts until it runs out, stopped or not.",
        TOKENS_PER_DEVICE,
        LIFETIME_SECS / 3600
    )
}

/// Not connected, to the owner.
pub const NOT_CONNECTED: &str = "The connector could not reach the Batonly server just now, so no link was made. Try again in a moment; if it keeps happening, check this computer's internet connection.";

/// The connector is on another relay than the one a new link would name.
pub const OTHER_RELAY: &str = "The connector is connected to another Batonly server than the one a new link would name, so no link was made. Try again in a minute.";

/// A stop ran while the link was being made.
pub const STOPPED: &str = "the link was stopped while it was being made, so it was not shown; make a new one if you still need it";

/// This computer's clock is off the relay's by more than the slack
/// (`invite.clock_off`).
pub const CLOCK_OFF: &str = "This computer's clock is more than 5 minutes off the Batonly server's. No link was made. Set the date and time right, then make the link again.";

/// The owner's computer as the link names it.
#[derive(Debug, Clone)]
pub struct Owner<'a> {
    /// The relay URL the connector uses, byte for byte.
    pub relay: &'a str,
    /// This device's ID.
    pub device_id: DeviceId,
    /// Its current encryption key statement.
    pub enc_key: &'a EncKeyStatement,
}

/// Make an invite link at `now` (invite.md § Steps, 1): draw the secret,
/// keep the record (durable first), open the relay token, and only then
/// mark the link ready to hand out. On any failure nothing is kept.
///
/// # Errors
///
/// [`MakeError`].
pub async fn make(
    store: &InviteStore,
    owner: &Owner<'_>,
    relay: &mut impl InviteRelay,
    now: Timestamp,
) -> Result<Made, MakeError> {
    let store_err = |e: StoreError| MakeError::Store(e.to_string());
    let name = store.owner_name().map_err(store_err)?;
    let enc_pk = owner
        .enc_key
        .public_key()
        .map_err(|_| MakeError::Store("this computer's encryption key could not be read".into()))?;
    let link = InviteLink::create(
        owner.relay,
        owner.device_id.clone(),
        enc_pk,
        name.clone(),
        Vec::new(),
        now,
    )
    .map_err(|e| MakeError::Store(format!("no link was made: {e}")))?;
    let r = store.create(&link, owner.enc_key, now).map_err(store_err)?;
    let token = Zeroizing::new(link.relay_token().to_b64u());
    let opened = relay
        .open_invite_token(&token, link.expires_at.unix_millis(), TOKEN_USES)
        .await;
    if let Err(refusal) = opened {
        let _ = store.discard(&r.id);
        return Err(match refusal {
            OpenRefusal::RelayTooOld => MakeError::RelayTooOld,
            OpenRefusal::TooManyLinks => MakeError::TooManyLinks,
            OpenRefusal::NotConnected => MakeError::NotConnected,
            OpenRefusal::OtherRelay => MakeError::OtherRelay,
            OpenRefusal::ClockOff => MakeError::ClockOff,
            OpenRefusal::Other(code) => MakeError::Relay(code),
        });
    }
    if let Err(e) = store.update(&r.id, InviteRecord::opened) {
        // A stop of every link ran meanwhile: the record is withdrawn, and
        // is kept so its open token is closed (C82); otherwise it goes.
        let stopped = matches!(e, StoreError::State(_));
        if !stopped {
            let _ = store.discard(&r.id);
        }
        return Err(if stopped {
            MakeError::Stopped
        } else {
            store_err(e)
        });
    }
    Ok(Made {
        id: r.id,
        expires_at: link.expires_at,
        name,
    })
}

#[cfg(test)]
mod tests;
