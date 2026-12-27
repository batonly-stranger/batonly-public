//! Run a pairing session over the relay client, for both sides
//! ([pairing.md § Handshake](../../../docs/protocol/pairing.md#handshake)).
//!
//! The protocol itself (payload, proofs, safety code, state machines) is
//! [`batonly_core::pairing`]; this module adds the relay calls, sealing and
//! opening, timeouts and the user's decision:
//!
//! - [`Inviter::open`] creates the link and opens its relay token;
//!   [`Inviter::run`] waits for the one joiner's request, answers it with
//!   `pair.nonce`, waits (2 minutes from the relay accepting that push) for
//!   its `pair.reveal`, shows the safety code once the reveal opened the
//!   commitment, accepts when the user matched and waits for `pair.confirm`.
//!   A second device answering the link ends the session as a leaked link.
//! - [`join`] commits in `pair.request`, reveals in `pair.reveal` when the
//!   inviter's nonce arrives, shows the code once the relay accepted the
//!   reveal push, and finishes when the inviter accepted and the user
//!   matched.
//!
//! Both end in [`Paired`]: the pinned [`PeerRecord`] plus the envelope
//! bookkeeping the caller's receiver continues from. [`PairingUi::persist`]
//! is called before the last pairing envelope is acked and, on the joiner,
//! before `pair.confirm` is sent, so a crash cannot lose a completed pair on
//! one side silently.
//!
//! While a session waits it pings the relay every [`Options::keepalive`],
//! so the relay doesn't close the connection as idle (90 s without traffic).
//!
//! To stop a session, resolve [`PairingUi::cancelled`]: the session then
//! declines and un-allows the peer it was talking to and closes the relay
//! token. Dropping the `run` or `join` future instead skips all of that
//! (the token then lapses on its own after at most 15 minutes, and an
//! accepted peer stays on the allowlist).
//!
//! The session expects a connection dedicated to it (the CLI, or a fresh
//! connection the app opens for pairing). Envelopes that are not part of
//! the session are left unacked, so the relay delivers them again on the
//! device's next connection.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use batonly_core::crypto::DeviceIdentity;
use batonly_core::envelope::{
    self, ErrorCode as EnvCode, OpenContext, Opened, OutboundSeq, Payload, ReceiverState,
    SealError, SealParams, SeenRow,
};
use batonly_core::pairing::{
    Abort, Confirmation, DeclineReason, Invitation, InviterEvent, JoinerEvent, JoinerStage,
    Joining, PairDecline, PairingError, PairingPayload, PeerRecord, kind,
};
use batonly_core::types::{DeviceId, Timestamp, Uuid7};
use serde_json::{Map, Value};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::client::{Client, ClientError, Delivered, Event};
use crate::frames::ErrorCode;

/// Longest a relay keeps a pairing token open (relay.md § pair.open), ms.
const PAIR_TOKEN_MAX_MS: i64 = 15 * 60 * 1000;

/// Slack under [`PAIR_TOKEN_MAX_MS`] for the round trip and for error in
/// the estimate of the relay's clock, ms.
const PAIR_TOKEN_MARGIN_MS: i64 = 5_000;

/// The longest the cleanup after a session may take: the inviter's
/// `pair.decline` pushes, `peers.remove` and `pair.close`, and the joiner's
/// `pair.decline`, final ack and removal of the inviter, share one
/// deadline of this length that starts with the first of them. The removal
/// and the close are given at least [`CLEANUP_FLOOR`] each when the
/// deadline is already used up. The user has already cancelled or the
/// session has ended, so a hung relay must not keep the process from
/// exiting. Worst cases with the defaults: [`INVITER_CLEANUP_WORST_CASE`]
/// and [`JOINER_CLEANUP_WORST_CASE`], which the desktop app keeps within
/// its own cancel grace (`CANCEL_GRACE`; both are checked at compile time
/// there).
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(6);

/// The least the allowlist removal and the token close are given, even when
/// the shared deadline is used up, so a slow relay that still answers can
/// complete them (never more than [`Options::cleanup_timeout`]).
const CLEANUP_FLOOR: Duration = Duration::from_secs(2);

/// How long a relay call inside a session may go without the connection
/// making progress ([`Options::call_limit`]).
const CALL_LIMIT: Duration = Duration::from_secs(30);

/// The most items the inviter takes from the relay after it has seen the
/// user's cancel (so that a confirm already delivered is still opened)
/// before it ends. More than the largest delivery window a client can ask
/// for (128, plus [`crate::client::DELIVERY_SLACK`]) and a few receipts, so
/// an honest relay (which keeps at most a window of items unacked and sends
/// two receipts per push) has delivered everything it had by then, while a
/// relay that keeps sending can't hold the cancel back.
const CANCEL_DRAIN_ITEMS: u32 = 256;

/// The longest the inviter takes items from the relay after it has seen the
/// user's cancel, whatever [`CANCEL_DRAIN_ITEMS`] says (and never more than
/// [`Options::call_limit`]): each item costs an open attempt, and on a slow
/// machine 256 of them would hold the cancel back too long.
const CANCEL_DRAIN_MAX: Duration = Duration::from_secs(2);

/// The most a call that ignores a cancel ([`Stop::call_saved`]) takes, in
/// call limits, whatever the connection does meanwhile (a relay that keeps
/// sending other frames can otherwise hold [`crate::client::within`] for
/// [`crate::client::WITHIN_CAP`] limits).
const SAVED_CALL_CAP_LIMITS: u32 = 3;

/// The longest the inviter's cleanup can take with the default [`Options`]:
/// the shared budget, then the floors for the allowlist removal and the
/// token close.
pub const INVITER_CLEANUP_WORST_CASE: Duration = CLEANUP_TIMEOUT
    .saturating_add(CLEANUP_FLOOR)
    .saturating_add(CLEANUP_FLOOR);

/// The longest the joiner's cleanup can take with the default [`Options`]:
/// the shared budget (decline, ack), then the floor for the removal of the
/// inviter.
pub const JOINER_CLEANUP_WORST_CASE: Duration = CLEANUP_TIMEOUT.saturating_add(CLEANUP_FLOOR);

/// Run a cleanup relay call for at most `limit`.
async fn bounded<T>(
    limit: Duration,
    call: impl Future<Output = Result<T, ClientError>>,
) -> Result<T, ClientError> {
    tokio::time::timeout(limit, call)
        .await
        .unwrap_or(Err(ClientError::Timeout(limit)))
}

/// The relay calls of a live session: each is given up when the connection
/// makes no progress for [`Options::call_limit`] (after which, as for
/// [`crate::client::within`], the connection should not be relied on; the
/// cleanup that follows is bounded either way), and [`Stop::call`] ends with
/// [`PairError::Cancelled`] as soon as the user cancels (#585). A request
/// dropped by a cancel leaves the connection usable (`Client` requests are
/// cancel safe), so the cleanup that follows still runs on it.
struct Stop<'c, F: Future<Output = ()>> {
    limit: Duration,
    cancelled: Pin<&'c mut F>,
    /// The cancel has been seen (its future is done and is never polled
    /// again): every call but those after the pair is saved is `Cancelled`.
    done: bool,
}

impl<F: Future<Output = ()>> Stop<'_, F> {
    /// Look at the cancel once, without waiting. Whether it has been seen.
    fn seen(&mut self) -> bool {
        if !self.done {
            use futures_util::FutureExt;
            self.done = self.cancelled.as_mut().now_or_never().is_some();
        }
        self.done
    }

    async fn call<T>(
        &mut self,
        client: &mut Client,
        call: impl AsyncFnOnce(&mut Client) -> Result<T, PairError>,
    ) -> Result<T, PairError> {
        if self.done {
            return Err(PairError::Cancelled);
        }
        tokio::select! {
            biased;
            () = self.cancelled.as_mut() => {
                self.done = true;
                Err(PairError::Cancelled)
            }
            r = crate::client::within(client, self.limit, call) => r,
        }
    }

    /// Like [`Self::call`], but a cancel does not end it: for what must
    /// still go out once the pair is saved (the joiner's confirm and the
    /// acks after `persist`). Bounded by the call limit and by three times
    /// it in all ([`SAVED_CALL_CAP_LIMITS`]).
    async fn call_saved<T>(
        &mut self,
        client: &mut Client,
        call: impl AsyncFnOnce(&mut Client) -> Result<T, PairError>,
    ) -> Result<T, PairError> {
        let cap = self.limit.saturating_mul(SAVED_CALL_CAP_LIMITS);
        tokio::time::timeout(cap, crate::client::within(client, self.limit, call))
            .await
            .unwrap_or(Err(PairError::Relay(ClientError::Timeout(cap))))
    }

    async fn ack(&mut self, client: &mut Client, cursor: u64) -> Result<(), PairError> {
        self.call(client, async |c| Ok(c.ack(&[cursor]).await?))
            .await
    }
}

/// The 15-minute pairing window.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_mins(15);

/// How often a session pings the relay while it waits (relay.md §
/// Connection: the client pings every 30 s; the relay closes a connection
/// that sent nothing for 90 s).
pub const DEFAULT_KEEPALIVE: Duration = Duration::from_secs(30);

/// What the user decided after comparing the words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// *Match*.
    Match,
    /// *Doesn't match*.
    NoMatch,
    /// The user gave up on pairing altogether.
    Cancel,
}

/// The user-facing side of a session: the app's screens, the CLI's prompts,
/// or a test script.
pub trait PairingUi: Sync {
    /// Show the six words (labelled with [`Confirmation::code_version`],
    /// "v2"), the peer's name and the relay host, and ask whether the words
    /// match the other screen. Called only once the words may be shown. The
    /// session may drop the future before it resolves (the peer declined,
    /// or time ran out).
    fn confirm(&self, c: Confirmation) -> impl Future<Output = Decision> + Send;

    /// Inviter: a device answered the link with a valid request and was
    /// sent this device's nonce. Show at most "a device is connecting";
    /// there is nothing to compare yet.
    fn connecting(&self, peer: &DeviceId) {
        let _ = peer;
    }

    /// Resolves when the user wants to stop pairing (a Cancel button,
    /// Ctrl-C). The session then cleans up and ends with
    /// [`PairError::Cancelled`]. The default never resolves.
    fn cancelled(&self) -> impl Future<Output = ()> + Send {
        std::future::pending()
    }

    /// A pairing message was dropped: a bad proof (`pair.bad_proof`), a
    /// statement that does not verify, a malformed body, another session's
    /// token, a stray nonce or reveal. Nothing is sent back; this is for
    /// logs and diagnostics.
    fn dropped(&self, error: &PairingError) {
        let _ = error;
    }

    /// Joiner: record that this device answers the link with relay token
    /// `token` (expiring at `expires_at`), just before its `pair.request`
    /// goes out, and refuse a link it answered before: one commitment per
    /// link. Called after connecting, so a network failure doesn't use the
    /// link up. The default records nothing.
    ///
    /// # Errors
    ///
    /// Why the link can't be answered; the session then ends with
    /// [`PairError::LinkAlreadyUsed`] before anything is sent.
    fn use_link(&self, token: &str, expires_at: Timestamp) -> Result<(), String> {
        let _ = (token, expires_at);
        Ok(())
    }

    /// Whether this device already holds a pair with `peer`. A session then
    /// refuses with [`PairError::AlreadyPaired`] before it allows, sends or
    /// uses anything, so its cleanup can never take a standing pair's
    /// allowlist entry away (#333). Default: no (an allowlist entry left
    /// behind by an unpairing is not a pair). A pair that can't be read
    /// should count as held.
    fn already_paired(&self, peer: &DeviceId) -> bool {
        let _ = peer;
        false
    }

    /// Persist the completed pair (pinned record, audit entry). Called once,
    /// before the session acks its last envelope.
    ///
    /// # Errors
    ///
    /// A message for the user; the session then ends with
    /// [`PairError::Persist`].
    fn persist(&self, paired: &Paired) -> Result<(), String>;
}

/// Session options.
#[derive(Clone)]
pub struct Options {
    /// How long to wait for the peer and the user after a request is seen
    /// (inviter) or sent (joiner). Default 15 minutes.
    pub timeout: Duration,
    /// How often to ping the relay while waiting for the peer or the user,
    /// so it doesn't close the connection as idle. Default 30 seconds; at
    /// least 10 ms is used, and it must be under the relay's idle limit
    /// (90 s) for the connection to stay open.
    pub keepalive: Duration,
    /// The longest the cleanup may take once the session has ended: the
    /// `pair.decline` pushes, `peers.remove` and `pair.close` (and the
    /// joiner's final ack) share this one budget, counted from the first of
    /// them. The joiner's removal of the inviter is under the same shared
    /// deadline, with the same floor ([`Options::cleanup_floor`]). The
    /// mid-session token close on Match is not part of it: it runs under
    /// [`Options::call_limit`] and a cancel ends it. Default 6 seconds.
    pub cleanup_timeout: Duration,
    /// The least the allowlist removal and the token close are given when
    /// the shared cleanup budget is already used up (never more than
    /// `cleanup_timeout`). Default 2 seconds.
    pub cleanup_floor: Duration,
    /// How long a relay call inside the session (a push, an ack, an
    /// allowlist change, the token close on Match, a ping) may go without
    /// the connection moving a byte either way before it is given up
    /// ([`crate::client::within`]); the user's cancel ends it at once
    /// (#585), except for the three calls after the pair is saved (the
    /// joiner's `pair.confirm` and its ack, the inviter's ack of the
    /// confirm): those ignore a cancel and stay bounded by this limit, and
    /// by a hard cap of three times it whatever the connection does
    /// meanwhile. Default 30 seconds.
    pub call_limit: Duration,
    /// The clock, for envelope timestamps and expiry checks.
    pub now: Arc<dyn Fn() -> Timestamp + Send + Sync>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_TIMEOUT,
            keepalive: DEFAULT_KEEPALIVE,
            cleanup_timeout: CLEANUP_TIMEOUT,
            cleanup_floor: CLEANUP_FLOOR,
            call_limit: CALL_LIMIT,
            now: Arc::new(Timestamp::now),
        }
    }
}

impl std::fmt::Debug for Options {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Options")
            .field("timeout", &self.timeout)
            .field("keepalive", &self.keepalive)
            .field("call_limit", &self.call_limit)
            .finish_non_exhaustive()
    }
}

/// This device, as pairing needs it.
#[derive(Debug, Clone, Copy)]
pub struct Device<'a> {
    /// Device key and encryption keys.
    pub identity: &'a DeviceIdentity,
    /// The name to give the peer.
    pub name: Option<&'a str>,
    /// Features to advertise.
    pub features: &'a [String],
}

/// A completed pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paired {
    /// The pinned peer.
    pub record: PeerRecord,
    /// The last `seq` this device used toward the peer; the next envelope
    /// uses one more.
    pub last_seq_sent: u64,
    /// The highest `seq` received from the peer.
    pub last_seq_received: u64,
    /// Seen-set rows for the peer's pairing envelopes, so a redelivery is
    /// recognised as a replay.
    pub seen: Vec<SeenRow>,
    /// When the pair was made by the **peer's** clock: the envelope `ts`
    /// (ms) of the last pairing message this device verified from it (its
    /// `pair.confirm` to an inviter, its `pair.accept` to a joiner).
    /// Anything the peer sealed for an earlier pair is older on that same
    /// clock (pairing.md § Unpairing).
    pub peer_paired_at_ms: u64,
}

/// Why a session ended without a pair.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PairError {
    /// The link or a message is invalid.
    #[error(transparent)]
    Pairing(#[from] PairingError),
    /// The relay refused the request or reveal push: the link's token is
    /// unknown, expired or used up. The relay gives one answer for all
    /// three on purpose (`relay.not_allowed`). No words were shown.
    #[error("this pairing link expired or was used up; ask for a new one")]
    LinkExpiredOrUsed,
    /// This device answered the link before ([`PairingUi::use_link`]):
    /// nothing was sent.
    #[error("{0}")]
    LinkAlreadyUsed(String),
    /// The session ended on one side for a reason of the handshake itself:
    /// a bad commitment, a late reveal, or a second device answering the
    /// link. Nothing was paired; pairing again needs a new link.
    #[error("{}", .0.message())]
    Aborted(DeclineReason),
    /// No answer in time.
    #[error("pairing timed out")]
    TimedOut,
    /// The other side declined.
    #[error("the other device declined ({})", .0.as_str())]
    Declined(DeclineReason),
    /// This device's user tapped *Doesn't match*.
    #[error("the safety code did not match")]
    Mismatch,
    /// This device's user cancelled.
    #[error("pairing cancelled")]
    Cancelled,
    /// This device already holds a pair with the other device
    /// ([`PairingUi::already_paired`]): nothing was changed, and its relay
    /// allowlist entry is left alone. Remove it first (`pair remove`), then
    /// pair again (#333). A joiner that saved its pair but whose confirm
    /// never reached the inviter holds one too, until its user removes it.
    #[error(
        "{0} is already paired with this device (a pair that was saved but never confirmed counts too); remove that entry first (`batonly pair remove {0}`, or the device list in the app), then pair again"
    )]
    AlreadyPaired(DeviceId),
    /// [`PairingUi::persist`] failed. The inviter has told the joiner to drop
    /// its pair (`pair.remove`, #333).
    #[error("could not save the pair: {0}")]
    Persist(String),
    /// The inviter's [`PairingUi::persist`] failed, and the `pair.remove`
    /// that tells the joiner to drop its pair could not be sent either: the
    /// joiner may hold a pair this device does not (#333).
    #[error("could not save the pair: {0}; and the other device could not be told to drop it")]
    PersistNotTold(String),
    /// Sealing an envelope failed.
    #[error(transparent)]
    Seal(#[from] SealError),
    /// The relay connection failed or the relay refused a call.
    #[error(transparent)]
    Relay(#[from] ClientError),
    /// The inviter's session failed after it had allowed `peer` on the
    /// relay, and removing it again failed too (typically the connection
    /// is gone). Call `peers.remove(peer)` on the next connection.
    #[error("{error}; {peer} is still on this device's relay allowlist")]
    CleanupNeeded {
        /// The joiner left on the allowlist.
        peer: DeviceId,
        /// What ended the session.
        error: Box<PairError>,
    },
}

// ---------- shared plumbing ----------

/// Envelope bookkeeping for one session.
struct Wire<'a> {
    device: Device<'a>,
    opts: &'a Options,
    receiver: ReceiverState,
    seq: OutboundSeq,
    /// The last `seq` used toward each peer.
    last_sent: std::collections::HashMap<DeviceId, u64>,
    /// End of the shared cleanup budget; set by the first cleanup call.
    cleanup_until: Option<Instant>,
    /// The `ts` of the last envelope sealed: none is sealed earlier, so a
    /// clock that steps back mid-session cannot make a later `pair.remove`
    /// older than the `pair.accept` the peer pinned (#333).
    last_ts: u64,
}

/// The shared cleanup deadline: set by the first call, then fixed. A
/// `total` too large for the clock counts as 24 hours, as for `next_ping`.
fn budget_left(until: &mut Option<Instant>, total: Duration) -> Duration {
    let now = Instant::now();
    let end = *until.get_or_insert_with(|| {
        now.checked_add(total)
            .unwrap_or_else(|| now + Duration::from_hours(24))
    });
    end.saturating_duration_since(now)
}

impl<'a> Wire<'a> {
    /// What is left of the shared cleanup budget ([`Options::cleanup_timeout`]
    /// in total, counted from the first cleanup call). Zero once it is used
    /// up: the call is then still polled once, so on a writable socket the
    /// request goes out, but its answer is not awaited.
    fn cleanup_limit(&mut self) -> Duration {
        budget_left(&mut self.cleanup_until, self.opts.cleanup_timeout)
    }

    /// Like [`Self::cleanup_limit`], but at least
    /// [`Options::cleanup_floor`] (capped at `cleanup_timeout`), for the
    /// steps that must not be starved by an earlier slow one.
    fn cleanup_limit_floored(&mut self) -> Duration {
        let floor = self.opts.cleanup_floor.min(self.opts.cleanup_timeout);
        self.cleanup_limit().max(floor)
    }

    /// Ack the joiner's held accept within the cleanup budget; a failure is
    /// logged so the session's own result stands.
    async fn ack_cleanup(&mut self, client: &mut Client, cursor: u64) {
        let limit = self.cleanup_limit();
        if let Err(e) = bounded(limit, client.ack(&[cursor])).await {
            tracing::warn!("accept not acked during cleanup: {}", logged(&e));
        }
    }

    /// When to ping the relay next ([`Options::keepalive`], at least 10 ms;
    /// far in the future if that overflows).
    fn next_ping(&self) -> Instant {
        let every = self.opts.keepalive.max(Duration::from_millis(10));
        let now = Instant::now();
        now.checked_add(every)
            .unwrap_or_else(|| now + Duration::from_hours(24))
    }

    fn new(device: Device<'a>, opts: &'a Options) -> Self {
        Self {
            device,
            opts,
            receiver: ReceiverState::default(),
            seq: OutboundSeq::default(),
            last_sent: std::collections::HashMap::new(),
            cleanup_until: None,
            last_ts: 0,
        }
    }

    fn now(&self) -> Timestamp {
        (self.opts.now)()
    }

    fn me(&self) -> DeviceId {
        self.device.identity.device.device_id()
    }

    /// Seal a pairing payload to `to` and push it, with the relay token
    /// when the recipient has not allowed this device yet.
    async fn send(
        &mut self,
        client: &mut Client,
        (to, enc_pk): (&DeviceId, &[u8; 32]),
        kind: &str,
        body: Map<String, Value>,
        reply_to: Option<Uuid7>,
        token: Option<&str>,
    ) -> Result<(), PairError> {
        let now = self.now();
        let ts = u64::try_from(now.unix_millis())
            .unwrap_or(0)
            .max(self.last_ts);
        self.last_ts = ts;
        let seq = self.seq.next(to);
        self.last_sent.insert(to.clone(), seq);
        let mut payload = Payload::new(seq, kind, body);
        payload.reply_to = reply_to;
        let env = envelope::seal_payload(
            &SealParams {
                sender: &self.device.identity.device,
                to,
                recipient_enc_pk: enc_pk,
                id: envelope::new_envelope_id(now).map_err(SealError::from)?,
                ts,
                ttl: envelope::default_ttl(kind, false).unwrap_or(900),
            },
            &payload,
        )?;
        client.push(&env.to_value(), token).await?;
        Ok(())
    }

    /// Best-effort `pair.decline`: errors are ignored (the peer may not
    /// allow this device, the link's uses may be gone, or the connection).
    async fn decline(
        &mut self,
        client: &mut Client,
        (to, enc_pk): (&DeviceId, &[u8; 32]),
        decline: &PairDecline,
        token: Option<&str>,
    ) {
        // Bounded like the other cleanup calls (#329): this runs after the
        // user cancelled, and a hung relay must not keep the process up.
        let limit = self.cleanup_limit();
        let sent = tokio::time::timeout(
            limit,
            self.send(
                client,
                (to, enc_pk),
                kind::DECLINE,
                decline.to_body(),
                None,
                token,
            ),
        )
        .await;
        match sent {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::debug!("pair.decline not delivered: {}", logged(&e)),
            Err(_) => tracing::debug!("pair.decline not delivered: no answer"),
        }
    }

    /// `pair.remove` to a peer whose pair this device could not save, tried up to
    /// twice within the cleanup budget (each try bounded by what is left of
    /// it, like [`Self::decline`]). Whether the relay took it; a failure is
    /// logged (the caller reports it).
    async fn remove(&mut self, client: &mut Client, (to, enc_pk): (&DeviceId, &[u8; 32])) -> bool {
        for attempt in 1..=2 {
            let limit = self.cleanup_limit();
            if limit.is_zero() {
                break;
            }
            let sent = tokio::time::timeout(
                limit,
                self.send(client, (to, enc_pk), "pair.remove", Map::new(), None, None),
            )
            .await;
            match sent {
                Ok(Ok(())) => return true,
                Ok(Err(e)) => {
                    tracing::warn!(
                        "pair.remove to {to} not delivered (try {attempt}): {}",
                        logged(&e)
                    );
                }
                Err(_) => {
                    tracing::warn!("pair.remove to {to} not delivered (try {attempt}): no answer");
                }
            }
        }
        false
    }

    /// Open a delivered item as a pairing envelope from a sender that is
    /// not paired, admitting exactly what `admits` says for it (receiving
    /// rule 4). `None` for anything that is not one (left unacked, except
    /// replays, which are acked).
    async fn open(
        &mut self,
        client: &mut Client,
        item: &Delivered,
        admits: &dyn Fn(&DeviceId) -> &'static [&'static str],
    ) -> Result<Option<Opened>, PairError> {
        let Some(env) = &item.env else {
            return Ok(None);
        };
        let bytes = serde_json::to_vec(env).map_err(|e| ClientError::Protocol(e.to_string()))?;
        let now = self.now();
        let me = self.me();
        // A pairing session's peer is never treated as paired: it is
        // admitted provisionally, and only for the handshake's messages.
        let not_paired = |_: &DeviceId| false;
        let cx = OpenContext {
            me: &me,
            keys: &self.device.identity.enc_keys,
            is_paired: &not_paired,
            provisional: admits,
            state: &self.receiver,
            now,
        };
        match envelope::open(&bytes, &cx) {
            Ok(opened) => {
                if self.receiver.commit(&opened, now).is_err() {
                    // Over the seen-set bound, or a replay: drop it.
                    client.ack(&[item.cursor]).await?;
                    return Ok(None);
                }
                Ok(Some(opened))
            }
            Err(r) if r.code == EnvCode::Replay => {
                client.ack(&[item.cursor]).await?;
                Ok(None)
            }
            Err(r) => {
                tracing::debug!("not a pairing envelope for this session: {}", r.code);
                Ok(None)
            }
        }
    }

    fn paired(&self, record: PeerRecord, peer_paired_at_ms: u64) -> Paired {
        let peer = record.device_id.clone();
        Paired {
            peer_paired_at_ms,
            last_seq_sent: self.last_sent.get(&peer).copied().unwrap_or(0),
            last_seq_received: self.receiver.seq.highest(&peer).unwrap_or(0),
            seen: self
                .receiver
                .seen
                .rows()
                .filter(|r| r.from == peer)
                .collect(),
            record,
        }
    }

    fn deadline_at(&self, at: Timestamp) -> Instant {
        let ms = at
            .unix_millis()
            .saturating_sub(self.now().unix_millis())
            .max(0);
        Instant::now() + Duration::from_millis(u64::try_from(ms).unwrap_or(0))
    }
}

type Pending<'u> = Pin<Box<dyn Future<Output = Decision> + Send + 'u>>;

fn is_not_allowed(e: &PairError) -> bool {
    matches!(e, PairError::Relay(c) if c.code() == Some(ErrorCode::NotAllowed))
}

/// A failure as it goes into a log line: its text can carry the relay's
/// `message`, so it is kept on one line, quoted and free of control
/// characters ([`batonly_core::log::untrusted`]).
fn logged(e: &impl std::fmt::Display) -> String {
    batonly_core::log::untrusted(&e.to_string())
}

// ---------- inviter ----------

/// The inviter's session: one link, one relay token, one joiner.
#[derive(Debug)]
pub struct Inviter {
    invitation: Invitation,
    /// The joiner allowed on the relay (on the user's *Match*).
    allowed: Option<DeviceId>,
    /// When the relay stops accepting the link's token: the link's expiry
    /// capped by the relay's 15-minute limit, on this device's clock.
    token_deadline: Instant,
}

/// The session's own end while it waits for a joiner: the link's expiry,
/// or the relay token's if that comes first (the relay refuses the link
/// from then on, so waiting longer only hides that it is dead).
fn link_deadline(link: Instant, token: Instant) -> Instant {
    link.min(token)
}

/// When a token the relay was told expires at `token_expires_ms` (relay
/// time) stops working, given the relay's clock `relay_now_ms` now. Counted
/// as a duration from `now`, so a skewed local clock does not move it.
fn token_deadline_at(now: Instant, token_expires_ms: i64, relay_now_ms: i64) -> Instant {
    let ms = token_expires_ms.saturating_sub(relay_now_ms).max(0);
    now + Duration::from_millis(u64::try_from(ms).unwrap_or(0))
}

impl Inviter {
    /// Create a link for this device on `relay_url` (the exact URL `client`
    /// is connected to, written into the link and bound by the proofs) and
    /// open its relay token. Call [`Self::run`] right away: the session
    /// keeps the connection alive only once `run` starts.
    ///
    /// # Errors
    ///
    /// [`PairError::Pairing`] for a bad relay URL, name or feature;
    /// [`PairError::Relay`] when `pair.open` fails (for example
    /// `relay.rate_limited`).
    pub async fn open(
        client: &mut Client,
        device: Device<'_>,
        relay_url: &str,
        opts: &Options,
    ) -> Result<Self, PairError> {
        let id = device.identity;
        let invitation = Invitation::new(
            &id.device,
            id.enc_keys.current_statement(),
            relay_url,
            device.name.map(str::to_owned),
            device.features.to_vec(),
            (opts.now)(),
        )?;
        // The relay refuses a token that expires more than 15 minutes after
        // its own clock; with this device's clock ahead, the link's expiry
        // would. Cap it by the relay's time (a little early is harmless:
        // the relay is what enforces the token).
        let relay_now = client.relay_now_ms();
        // Read together with the relay's clock, so the local deadline is
        // not late by the `pair_open` round trip.
        let opened_at = Instant::now();
        let relay_limit = relay_now.saturating_add(PAIR_TOKEN_MAX_MS - PAIR_TOKEN_MARGIN_MS);
        let token_expires = invitation.expires_at().unix_millis().min(relay_limit);
        client
            .pair_open(
                &invitation.token().to_b64u(),
                token_expires,
                batonly_core::pairing::MAX_USES,
            )
            .await?;
        Ok(Self {
            invitation,
            allowed: None,
            token_deadline: token_deadline_at(opened_at, token_expires, relay_now),
        })
    }

    /// The link to show as a QR code or send. It carries the pairing
    /// secret: show it only to the person pairing.
    #[must_use]
    pub fn link(&self) -> Zeroizing<String> {
        self.invitation.payload().to_link()
    }

    /// The invitation state.
    #[must_use]
    pub fn invitation(&self) -> &Invitation {
        &self.invitation
    }

    /// Run the session to the end. The relay token is closed whatever the
    /// outcome; a joiner that did not complete the pair is sent
    /// `pair.decline` and, if it was allowed, removed from the allowlist
    /// again.
    ///
    /// # Errors
    ///
    /// [`PairError::TimedOut`] when no joiner completed in time,
    /// [`PairError::Aborted`] for a bad commitment, a late reveal or a
    /// leaked link, [`PairError::Declined`] when the joiner declined,
    /// [`PairError::Mismatch`], [`PairError::Cancelled`],
    /// [`PairError::Persist`], relay and sealing failures, or
    /// [`PairError::CleanupNeeded`] when an accepted joiner could not be
    /// removed from the allowlist.
    pub async fn run(
        mut self,
        client: &mut Client,
        device: Device<'_>,
        ui: &impl PairingUi,
        opts: &Options,
    ) -> Result<Paired, PairError> {
        let mut wire = Wire::new(device, opts);
        // Boxed: the select loop's state would make every caller's future
        // large.
        let mut out = Box::pin(self.run_inner(client, &mut wire, ui)).await;
        if out.is_err() {
            // Whatever ended the session, the joiner hears it (if the
            // session had not told it already) and leaves the allowlist.
            if !self.invitation.is_over() {
                let reason = match &out {
                    Err(PairError::TimedOut) => DeclineReason::Timeout,
                    _ => DeclineReason::Cancelled,
                };
                let abort = self.invitation.decline(reason);
                Self::tell(client, &mut wire, &abort).await;
            }
            // The joiner saved the pair before it sent its confirm, so it
            // holds a pair this device could not save: it is told to drop
            // it (`pair.remove`, which lives 7 days, so a joiner that is
            // offline still hears it). Before the allowlist removal: the
            // joiner allowed this device until it does (#333).
            if matches!(&out, Err(PairError::Persist(_)))
                && let Some(joiner) = self.invitation.joiner().cloned()
                && let Some(pk) = self.invitation.joiner_enc_pk(&joiner)
                && !wire.remove(client, (&joiner, &pk)).await
                && let Err(PairError::Persist(m)) = out
            {
                out = Err(PairError::PersistNotTold(m));
            }
            if let Some(peer) = self.allowed.take()
                && let Err(e) = {
                    let limit = wire.cleanup_limit_floored();
                    bounded(limit, client.peers_remove(&peer)).await
                }
            {
                tracing::warn!("could not remove {peer} from the allowlist: {}", logged(&e));
                out = out.map_err(|error| PairError::CleanupNeeded {
                    peer,
                    error: Box::new(error),
                });
            }
        }
        let limit = wire.cleanup_limit_floored();
        if let Err(e) = bounded(limit, client.pair_close(&self.invitation.token().to_b64u())).await
        {
            tracing::debug!("pair.close failed: {}", logged(&e));
        }
        out
    }

    /// Send an abort's `pair.decline` to everyone it names (best effort:
    /// each joiner allowed this device when it sent its request).
    async fn tell(client: &mut Client, wire: &mut Wire<'_>, abort: &Abort) {
        if let Some(code) = abort.reason.error_code() {
            tracing::info!("pairing session ended: {code}");
        }
        for (peer, pk) in &abort.notify {
            wire.decline(client, (peer, pk), &abort.decline, None).await;
        }
    }

    // One select loop over the user's decision, the relay and the clock;
    // splitting it would only move the shared state into a struct.
    #[allow(clippy::too_many_lines)]
    async fn run_inner<'u>(
        &mut self,
        client: &mut Client,
        wire: &mut Wire<'_>,
        ui: &'u impl PairingUi,
    ) -> Result<Paired, PairError> {
        // The words on screen: the user's answer, and when to stop waiting.
        let mut shown: Option<(Pending<'u>, Instant)> = None;
        // The joiner accepted: when to stop waiting for its pair.confirm.
        let mut accepted_until: Option<Instant> = None;
        // The envelope ID of the joiner's reveal, for replies.
        let mut reveal_id: Option<Uuid7> = None;
        let link_deadline = link_deadline(
            wire.deadline_at(self.invitation.expires_at()),
            self.token_deadline,
        );
        let mut cancelled = std::pin::pin!(ui.cancelled());
        let mut stop = Stop {
            limit: wire.opts.call_limit,
            cancelled: cancelled.as_mut(),
            done: false,
        };
        // Items taken since the cancel was seen ([`CANCEL_DRAIN_ITEMS`]), and
        // when that stops whatever their number ([`CANCEL_DRAIN_MAX`]).
        let mut drained = 0_u32;
        let mut drain_until: Option<Instant> = None;
        let mut ping_at = wire.next_ping();

        loop {
            // Which clock ends the session next: the reveal deadline while
            // waiting for it, then the user's or the joiner's 15 minutes.
            let (deadline, reveal_due) = match (&accepted_until, &shown) {
                (Some(t), _) | (None, Some((_, t))) => (*t, None),
                (None, None) => match self.invitation.reveal_deadline() {
                    Some(due) if wire.deadline_at(due) <= link_deadline => {
                        (wire.deadline_at(due), Some(due))
                    }
                    _ => (link_deadline, None),
                },
            };

            // Biased: a confirm that is already there when the user cancels
            // is opened and saved, not dropped (#333). Ping and deadline
            // come before the relay's items so a flood of them can't hold
            // those back.
            tokio::select! {
                biased;
                d = async { shown.as_mut().expect("guarded").0.as_mut().await }, if shown.is_some() => {
                    shown = None;
                    match d {
                        Decision::Match => {
                            let body = self.invitation.accept()?.to_body();
                            let joiner = self.invitation.joiner().cloned().expect("shown");
                            let pk = self.invitation.joiner_enc_pk(&joiner).expect("shown");
                            // No new joiners: close the token, then allow
                            // the one joiner so its confirm can arrive.
                            let token = self.invitation.token().to_b64u();
                            match stop.call(client, async |c| Ok(c.pair_close(&token).await?)).await {
                                Err(PairError::Cancelled) => return Err(PairError::Cancelled),
                                Err(e) => tracing::debug!("pair.close failed: {}", logged(&e)),
                                Ok(()) => {}
                            }
                            // Noted first: an allow the relay took but
                            // never answered is removed by `run` too.
                            self.allowed = Some(joiner.clone());
                            stop.call(client, async |c| Ok(c.peers_allow(&joiner).await?)).await?;
                            let reveal = reveal_id.clone();
                            stop.call(client, async |c| wire.send(c, (&joiner, &pk), kind::ACCEPT, body, reveal, None).await).await?;
                            accepted_until = Some(Instant::now() + wire.opts.timeout);
                        }
                        Decision::NoMatch | Decision::Cancel => {
                            let (reason, err) = if d == Decision::Cancel {
                                (DeclineReason::Cancelled, PairError::Cancelled)
                            } else {
                                (DeclineReason::Mismatch, PairError::Mismatch)
                            };
                            let abort = self.invitation.decline(reason);
                            Self::tell(client, wire, &abort).await;
                            return Err(err);
                        }
                    }
                }
                () = tokio::time::sleep_until(ping_at) => {
                    // The relay would close a silent connection as idle.
                    stop.call(client, async |c| Ok(c.ping().await?)).await?;
                    ping_at = wire.next_ping();
                }
                () = tokio::time::sleep_until(deadline) => {
                    // No reveal within 2 minutes of the nonce push.
                    if let Some(due) = reveal_due
                        && let Some(abort) = self.invitation.check_reveal_deadline(due)
                    {
                        Self::tell(client, wire, &abort).await;
                        return Err(PairError::Aborted(abort.reason));
                    }
                    // The joiner is declined and removed by `run`.
                    return Err(PairError::TimedOut);
                }
                ev = client.next_event() => {
                    // The cancel is looked at on every way round, also after
                    // a receipt or an item that does not open: a relay that
                    // keeps sending must not hold it back. What is already
                    // delivered (a confirm) is still taken first, up to
                    // [`CANCEL_DRAIN_ITEMS`] items.
                    if stop.seen() {
                        drained += 1;
                        let until = *drain_until.get_or_insert_with(|| {
                            Instant::now() + CANCEL_DRAIN_MAX.min(wire.opts.call_limit)
                        });
                        if drained > CANCEL_DRAIN_ITEMS || Instant::now() >= until {
                            return Err(PairError::Cancelled);
                        }
                    }
                    let Event::Deliver(item) = ev? else { continue };
                    let inv = &self.invitation;
                    let admits = |d: &DeviceId| inv.admits(d);
                    // Waiting for the joiner's confirm: an item that is
                    // already here is opened even if the user cancelled in
                    // the same wake-up (bounded like the other after-save
                    // calls), so a confirm is never dropped unseen.
                    let opened = if accepted_until.is_some() {
                        stop.call_saved(client, async |c| wire.open(c, &item, &admits).await).await?
                    } else {
                        stop.call(client, async |c| wire.open(c, &item, &admits).await).await?
                    };
                    let Some(opened) = opened else {
                        continue;
                    };
                    let from = opened.header.from.clone();
                    let event = self.invitation.handle(&from, &opened.payload, wire.now());
                    match event {
                        Err(e) => {
                            // pair.bad_proof and friends: logged, never answered.
                            tracing::info!("dropped pairing message: {e}");
                            ui.dropped(&e);
                            stop.ack(client, item.cursor).await?;
                        }
                        Ok(InviterEvent::Ignored) => stop.ack(client, item.cursor).await?,
                        Ok(InviterEvent::SendNonce { peer, enc_pk, body }) => {
                            stop.ack(client, item.cursor).await?;
                            // Paired with it already: nothing is changed for
                            // it (the cleanup only removes what this session
                            // allowed), and the joiner is told (#333).
                            if ui.already_paired(&peer) {
                                return Err(PairError::AlreadyPaired(peer));
                            }
                            // The joiner allowed this device before its
                            // request, so no token is needed.
                            let reply = Some(opened.header.id.clone());
                            stop.call(client, async |c| wire.send(c, (&peer, &enc_pk), kind::NONCE, body.to_body(), reply, None).await).await?;
                            self.invitation.nonce_pushed(wire.now());
                            ui.connecting(&peer);
                        }
                        Ok(InviterEvent::Candidate(c)) => {
                            stop.ack(client, item.cursor).await?;
                            reveal_id = Some(opened.header.id.clone());
                            let until = Instant::now() + wire.opts.timeout;
                            shown = Some((Box::pin(ui.confirm(c)), until));
                        }
                        Ok(InviterEvent::Ended(abort)) => {
                            stop.ack(client, item.cursor).await?;
                            Self::tell(client, wire, &abort).await;
                            return Err(PairError::Aborted(abort.reason));
                        }
                        Ok(InviterEvent::Declined { peer, reason }) => {
                            stop.ack(client, item.cursor).await?;
                            if self.allowed.as_ref() == Some(&peer) {
                                self.allowed = None;
                                let limit = wire.cleanup_limit();
                                if let Err(e) = bounded(limit, client.peers_remove(&peer)).await {
                                    tracing::warn!("could not remove {peer} from the allowlist: {}", logged(&e));
                                    return Err(PairError::CleanupNeeded {
                                        peer,
                                        error: Box::new(PairError::Declined(reason)),
                                    });
                                }
                            }
                            return Err(PairError::Declined(reason));
                        }
                        Ok(InviterEvent::Confirmed(record)) => {
                            let paired = wire.paired(*record, opened.header.ts);
                            ui.persist(&paired).map_err(PairError::Persist)?;
                            // The pair is saved: from here on it stands,
                            // even if the ack is cut short (the relay
                            // delivers the item again, and it is dropped
                            // as a replay). A cancel does not end this
                            // call (only the call limit does, and no more
                            // than three times it in all).
                            if let Err(e) = stop.call_saved(client, async |c| Ok(c.ack(&[item.cursor]).await?)).await {
                                tracing::warn!("pair saved, but the confirm was not acked: {}", logged(&e));
                            }
                            self.allowed = None;
                            return Ok(paired);
                        }
                    }
                }
                () = stop.cancelled.as_mut(), if !stop.done => {
                    // Seen: what the relay has already delivered is taken
                    // first (the delivery arm is before this one, and
                    // returns once nothing is left or after
                    // [`CANCEL_DRAIN_ITEMS`] items). The joiner is declined
                    // and removed by `run`.
                    stop.done = true;
                }
                () = std::future::ready(()), if stop.done => {
                    return Err(PairError::Cancelled);
                }
            }
        }
    }
}

// ---------- joiner ----------

/// Join with a link: `client` must be connected and authenticated to the
/// link's relay (`payload.relay`).
///
/// # Errors
///
/// [`PairError::Pairing`] for an expired or invalid link (checked before
/// anything is sent) and for an accept whose key or name differs from the
/// link's; [`PairError::LinkExpiredOrUsed`] when the relay refuses the
/// token for the request or the reveal; [`PairError::Declined`] (including
/// the inviter's aborts: a bad commitment, a late reveal, a leaked link),
/// [`PairError::Aborted`], [`PairError::Mismatch`],
/// [`PairError::Cancelled`], [`PairError::TimedOut`],
/// [`PairError::Persist`], or relay and sealing failures.
pub async fn join(
    payload: PairingPayload,
    client: &mut Client,
    device: Device<'_>,
    ui: &impl PairingUi,
    opts: &Options,
) -> Result<Paired, PairError> {
    let id = device.identity;
    let mut joining = Joining::new(
        payload,
        &id.device,
        id.enc_keys.current_statement(),
        device.name.map(str::to_owned),
        device.features.to_vec(),
        (opts.now)(),
    )?;
    let inviter = joining.inviter().clone();
    let inviter_pk = joining.payload().enc_pk;
    let mut wire = Wire::new(device, opts);

    let token = joining.token().to_b64u();
    let mut cancelled = std::pin::pin!(ui.cancelled());
    let mut stop = Stop {
        limit: opts.call_limit,
        cancelled: cancelled.as_mut(),
        done: false,
    };
    // Paired with it already: nothing is changed for it, and the cleanup
    // below never removes its allowlist entry (#333).
    if ui.already_paired(&inviter) {
        return Err(PairError::AlreadyPaired(inviter));
    }
    // One commitment per link, recorded just before it goes out.
    ui.use_link(&token, joining.payload().expires_at)
        .map_err(PairError::LinkAlreadyUsed)?;
    // Whatever stops the request after the allow (the relay may have taken
    // it without answering) takes the inviter off the allowlist again.
    let allowed = stop
        .call(client, async |c| Ok(c.peers_allow(&inviter).await?))
        .await;
    let body = joining.request().to_body();
    let sent = match allowed {
        Ok(()) => {
            stop.call(client, async |c| {
                wire.send(
                    c,
                    (&inviter, &inviter_pk),
                    kind::REQUEST,
                    body,
                    None,
                    Some(&token),
                )
                .await
            })
            .await
        }
        Err(e) => Err(e),
    };
    if let Err(e) = sent {
        remove_inviter(client, &mut wire, &inviter).await;
        return Err(if is_not_allowed(&e) {
            PairError::LinkExpiredOrUsed
        } else {
            e
        });
    }

    // Boxed, as for the inviter.
    let mut accept = None;
    let out = Box::pin(join_inner(
        &mut joining,
        client,
        &mut wire,
        &mut stop,
        ui,
        &mut accept,
    ))
    .await;
    if let Err(e) = &out {
        // An error or a cancel inside a call (or a failed save) ends the
        // session without the inviter having heard: it is told now, so it
        // does not wait for the rest of its window, and a held accept is
        // acked (#333). Not when the session already ended with a decline
        // or the inviter's own.
        if joining.stage() != JoinerStage::Ended {
            let reason = if matches!(e, PairError::TimedOut) {
                DeclineReason::Timeout
            } else {
                DeclineReason::Cancelled
            };
            decline(&mut joining, client, &mut wire, accept.is_some(), reason).await;
        }
        if let Some((cursor, _, _)) = accept {
            wire.ack_cleanup(client, cursor).await;
        }
        remove_inviter(client, &mut wire, &inviter).await;
    }
    out
}

/// A joiner's `pair.decline` to the inviter. Before the inviter accepted it
/// rides on the link's token (the inviter has not allowed this device yet).
async fn decline(
    joining: &mut Joining,
    client: &mut Client,
    wire: &mut Wire<'_>,
    accepted: bool,
    reason: DeclineReason,
) {
    let to = (joining.inviter().clone(), joining.payload().enc_pk);
    let token = joining.token().to_b64u();
    let body = joining.decline(reason);
    wire.decline(
        client,
        (&to.0, &to.1),
        &body,
        (!accepted).then_some(token.as_str()),
    )
    .await;
}

/// The joiner's removal of the inviter from its allowlist, under the same
/// shared deadline and floor as the inviter's removal; a failure is logged,
/// not returned (the attempt already has its own outcome).
async fn remove_inviter(client: &mut Client, wire: &mut Wire<'_>, inviter: &DeviceId) {
    let limit = wire.cleanup_limit_floored();
    if let Err(e) = bounded(limit, client.peers_remove(inviter)).await {
        tracing::warn!(
            "could not remove {inviter} from the allowlist: {}",
            logged(&e)
        );
    }
}

// One select loop over the user's decision, the relay and the clock.
#[allow(clippy::too_many_lines)]
async fn join_inner(
    joining: &mut Joining,
    client: &mut Client,
    wire: &mut Wire<'_>,
    stop: &mut Stop<'_, impl Future<Output = ()>>,
    ui: &impl PairingUi,
    // The accept: its cursor (acked after the pair is saved), envelope ID
    // and `ts`; the caller acks it if the session ends with it held.
    accept: &mut Option<(u64, Uuid7, u64)>,
) -> Result<Paired, PairError> {
    let inviter = joining.inviter().clone();
    let inviter_pk = joining.payload().enc_pk;
    let token = joining.token().to_b64u();
    // Until the inviter's nonce: the link's expiry. Then the 15-minute
    // window for the words.
    let nonce_deadline = wire
        .deadline_at(joining.payload().expires_at)
        .min(Instant::now() + wire.opts.timeout);
    let mut deadline = nonce_deadline;
    let mut decision_fut: Option<Pending<'_>> = None;
    let mut decided: Option<Decision> = None;
    let mut ping_at = wire.next_ping();

    loop {
        if decided == Some(Decision::Match)
            && let Some((cursor, accept_id, accept_ts)) = accept.clone()
        {
            let record = joining.record(wire.now())?;
            // The confirm is about to use the next seq.
            let mut paired = wire.paired(record, accept_ts);
            paired.last_seq_sent += 1;
            ui.persist(&paired).map_err(PairError::Persist)?;
            // The pair is saved: from here on it stands, even if the confirm
            // cannot be delivered (the inviter then times out and unpairs on
            // its side). This device then holds a pair the inviter does not,
            // and refuses to pair with it again until its user removes the
            // entry ([`PairError::AlreadyPaired`]). A cancel does not end the
            // confirm or its ack (only the call limit does, and no more
            // than three times it in all).
            let confirm = joining.confirm_body();
            if let Err(e) = stop
                .call_saved(client, async |c| {
                    wire.send(
                        c,
                        (&inviter, &inviter_pk),
                        kind::CONFIRM,
                        confirm,
                        Some(accept_id),
                        None,
                    )
                    .await
                })
                .await
            {
                tracing::warn!(
                    "pair saved, but pair.confirm was not delivered: {}",
                    logged(&e)
                );
            } else if let Err(e) = stop
                .call_saved(client, async |c| Ok(c.ack(&[cursor]).await?))
                .await
            {
                tracing::warn!("pair saved, but the accept was not acked: {}", logged(&e));
            }
            return Ok(paired);
        }
        tokio::select! {
            d = async { decision_fut.as_mut().expect("guarded").as_mut().await }, if decision_fut.is_some() && decided.is_none() => {
                match d {
                    Decision::Match => decided = Some(d),
                    Decision::NoMatch | Decision::Cancel => {
                        let (reason, err) = if d == Decision::Cancel {
                            (DeclineReason::Cancelled, PairError::Cancelled)
                        } else {
                            (DeclineReason::Mismatch, PairError::Mismatch)
                        };
                        decline(joining, client, wire, accept.is_some(), reason).await;
                        // `join` acks a held accept.
                        return Err(err);
                    }
                }
            }
            ev = client.next_event() => {
                let Event::Deliver(item) = ev? else { continue };
                let admits = |d: &DeviceId| joining.admits(d);
                let Some(opened) = stop.call(client, async |c| wire.open(c, &item, &admits).await).await? else {
                    continue;
                };
                match joining.handle(&opened.header.from, &opened.payload, wire.now()) {
                    Ok(JoinerEvent::SendReveal(reveal)) => {
                        stop.ack(client, item.cursor).await?;
                        let reply = Some(opened.header.id.clone());
                        let pushed = stop
                            .call(client, async |c| {
                                wire.send(
                                    c,
                                    (&inviter, &inviter_pk),
                                    kind::REVEAL,
                                    reveal.to_body(),
                                    reply,
                                    Some(&token),
                                )
                                .await
                            })
                            .await;
                        match pushed {
                            Ok(()) => {
                                // The relay accepted the reveal: only now
                                // may the words be shown.
                                let c = joining.reveal_pushed()?;
                                decision_fut = Some(Box::pin(ui.confirm(c)));
                                deadline = Instant::now() + wire.opts.timeout;
                            }
                            Err(e) if is_not_allowed(&e) => {
                                joining.reveal_refused();
                                return Err(PairError::LinkExpiredOrUsed);
                            }
                            Err(e) => {
                                // Only an answered refusal ends the
                                // attempt here; a cancel, a limit or a lost
                                // connection leaves it open so that `join`
                                // tells the inviter (the reveal may have
                                // been taken).
                                if matches!(&e, PairError::Relay(c) if c.code().is_some()) {
                                    joining.reveal_refused();
                                }
                                return Err(e);
                            }
                        }
                    }
                    Ok(JoinerEvent::Accepted) => {
                        *accept = Some((item.cursor, opened.header.id.clone(), opened.header.ts));
                    }
                    Ok(JoinerEvent::Ignored) => stop.ack(client, item.cursor).await?,
                    Ok(JoinerEvent::Declined(reason)) => {
                        stop.ack(client, item.cursor).await?;
                        return Err(PairError::Declined(reason));
                    }
                    Ok(JoinerEvent::Ended(abort)) => {
                        if let Some(code) = abort.reason.error_code() {
                            tracing::info!("pairing attempt ended: {code}");
                        }
                        // The inviter is told first: a failed or cancelled
                        // ack must not keep the decline back.
                        wire.decline(
                            client,
                            (&inviter, &inviter_pk),
                            &abort.decline,
                            accept.is_none().then_some(token.as_str()),
                        )
                        .await;
                        let _ = stop.ack(client, item.cursor).await;
                        return Err(PairError::Aborted(abort.reason));
                    }
                    Err(e @ (PairingError::EncKeyMismatch | PairingError::NameMismatch)) => {
                        // An accept that is not the link's: the inviter is
                        // told (it has no reason of its own for this; the
                        // session is over on this side already), the ack
                        // follows.
                        decline(joining, client, wire, accept.is_some(), DeclineReason::Cancelled).await;
                        let _ = stop.ack(client, item.cursor).await;
                        return Err(e.into());
                    }
                    Err(e) => {
                        tracing::info!("dropped pairing message: {e}");
                        ui.dropped(&e);
                        stop.ack(client, item.cursor).await?;
                    }
                }
            }
            () = stop.cancelled.as_mut() => {
                if joining.stage() != JoinerStage::Ended {
                    decline(joining, client, wire, accept.is_some(), DeclineReason::Cancelled).await;
                }
                return Err(PairError::Cancelled);
            }
            () = tokio::time::sleep_until(ping_at) => {
                // The relay would close a silent connection as idle.
                stop.call(client, async |c| Ok(c.ping().await?)).await?;
                ping_at = wire.next_ping();
            }
            () = tokio::time::sleep_until(deadline) => {
                decline(joining, client, wire, accept.is_some(), DeclineReason::Timeout).await;
                return Err(PairError::TimedOut);
            }
        }
    }
}

#[cfg(test)]
mod cleanup_tests {
    use std::time::Duration;

    use tokio::time::Instant;

    use super::{ClientError, bounded, budget_left, link_deadline, token_deadline_at};

    /// The cleanup calls share one deadline: it starts with the first call
    /// and each later call gets only what is left, not a fresh budget.
    #[tokio::test(start_paused = true)]
    async fn cleanup_calls_share_one_deadline() {
        let total = Duration::from_secs(10);
        let mut until = None;
        assert_eq!(budget_left(&mut until, total), total);
        tokio::time::advance(Duration::from_secs(4)).await;
        assert_eq!(budget_left(&mut until, total), Duration::from_secs(6));
        tokio::time::advance(Duration::from_secs(5)).await;
        assert_eq!(budget_left(&mut until, total), Duration::from_secs(1));
        tokio::time::advance(Duration::from_secs(30)).await;
        assert_eq!(budget_left(&mut until, total), Duration::ZERO);
        // A budget too large for the clock counts as 24 hours, not zero.
        let huge = budget_left(&mut None, Duration::MAX);
        assert_eq!(huge, Duration::from_hours(24));
    }

    /// #329: a cleanup call the relay never answers ends at its limit
    /// instead of hanging.
    #[tokio::test(start_paused = true)]
    async fn a_cleanup_call_that_never_answers_ends_at_its_limit() {
        let limit = Duration::from_secs(10);
        let start = Instant::now();
        let out = bounded::<()>(limit, std::future::pending()).await;
        assert!(
            matches!(out, Err(ClientError::Timeout(l)) if l == limit),
            "{out:?}"
        );
        assert_eq!(start.elapsed(), limit);
        // An answer in time passes through.
        assert!(bounded(limit, async { Ok(7) }).await.is_ok());
    }

    /// #332: the session ends at the earlier of the link's expiry and the
    /// relay token's.
    #[test]
    fn link_deadline_is_the_earlier_of_link_and_token() {
        let now = Instant::now();
        let ms = Duration::from_millis;
        // The relay caps the token at 10 s from its clock, the link would
        // last 60 s: the token's end wins.
        let token = token_deadline_at(now, 1_010_000, 1_000_000);
        assert_eq!(token, now + ms(10_000));
        assert_eq!(link_deadline(now + ms(60_000), token), token);
        // A link that ends before the token: the link's end wins.
        assert_eq!(link_deadline(now + ms(5_000), token), now + ms(5_000));
        // A token already past: now.
        assert_eq!(token_deadline_at(now, 900_000, 1_000_000), now);
    }
}

#[cfg(test)]
mod log_tests {
    use super::{ClientError, ErrorCode, PairError, logged};

    #[test]
    fn relay_text_in_a_log_line_stays_on_one_line_and_inert() {
        let e = PairError::Relay(ClientError::Relay {
            code: ErrorCode::Internal,
            message: "oops\n2026-11-20T00:00:00.000Z forged line\u{1b}[2J\u{9b}31m".into(),
            retry_after_ms: None,
        });
        let line = logged(&e);
        assert!(!line.contains('\n'), "{line}");
        assert!(!line.contains('\u{1b}'), "{line}");
        assert!(!line.contains('\u{9b}'), "{line}");
        assert!(line.starts_with('"') && line.ends_with('"'), "{line}");
        // Escaped once by the relay error, and again as a whole.
        assert!(line.contains(r"oops\\n2026-11-20"), "{line}");
        assert!(line.contains(r"\\u{1b}[2J"), "{line}");
    }

    #[test]
    fn our_own_text_is_only_quoted() {
        assert_eq!(logged(&PairError::TimedOut), r#""pairing timed out""#);
    }
}
