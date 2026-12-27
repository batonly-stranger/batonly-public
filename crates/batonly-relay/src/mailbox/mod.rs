//! The durable mailbox behind the relay
//! ([relay.md](../../../../docs/protocol/relay.md)): one mailbox per device,
//! the peer allowlists, open pairing tokens, the `(from, id)` de-dup set and
//! the connection log.
//!
//! [`Mailbox`] is the seam for other backends (NATS `JetStream` later, #10);
//! [`SqliteMailbox`] is the MVP backend and [`MemoryMailbox`] serves tests.
//! Each method is one atomic step: in particular [`Mailbox::store`] checks
//! de-dup, permission and quota and stores the envelope in one transaction,
//! so concurrent pushes cannot overrun a quota or a pairing token's uses.
//!
//! The trait is synchronous; the server calls it from
//! `tokio::task::spawn_blocking`.

mod memory;
mod sqlite;

pub use memory::MemoryMailbox;
pub use sqlite::SqliteMailbox;

use batonly_core::types::DeviceId;

use batonly_relay_client::frames::Notice;

/// How long a de-dup entry outlives its envelope once the envelope left
/// its mailbox, by an ack, by `device.purge` or by expiring on the relay,
/// ms, at most (pairing-NEW-3). An hour covers a sender re-pushing an
/// envelope whose `ok` it lost with a connection: the relay's clock rule,
/// checked before de-dup, accepts those bytes for at most half an hour
/// after it first stored them. A copy pushed later is stored again; a
/// recipient that committed the first copy drops it, because its seen set
/// keeps `(from, id)` until the envelope's lifetime ends.
pub const ACKED_DEDUP_KEEP_MS: i64 = 60 * 60 * 1000;

/// The latest end of a de-dup entry whose envelope, with relay expiry
/// `expires_at`, left its mailbox at `now`: [`ACKED_DEDUP_KEEP_MS`] after
/// the earlier of the two (pairing-NEW-3). An envelope acked or purged after
/// its expiry but before the sweep counts as gone at its expiry.
#[must_use]
pub fn dedup_end(now: i64, expires_at: i64) -> i64 {
    now.min(expires_at).saturating_add(ACKED_DEDUP_KEEP_MS)
}

/// A storage failure. The relay answers `relay.internal`.
#[derive(Debug, thiserror::Error)]
#[error("mailbox storage: {0}")]
pub struct MailboxError(pub String);

impl From<rusqlite::Error> for MailboxError {
    fn from(e: rusqlite::Error) -> Self {
        Self(e.to_string())
    }
}

/// Result of a mailbox call.
pub type Result<T> = std::result::Result<T, MailboxError>;

/// Create the database file `path` readable and writable by its owner only
/// (`0600` on Unix) when nothing is there yet. `SQLite` would create it with
/// the process's umask, readable by every local user under the usual one,
/// and it gives the `-wal` and `-shm` files the database file's mode. A
/// file that exists keeps its mode: that is the operator's choice.
///
/// # Errors
///
/// The file cannot be created.
pub(crate) fn create_owner_only(path: &std::path::Path) -> Result<()> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    match o.open(path) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(MailboxError(format!(
            "cannot create {}: {e}",
            path.display()
        ))),
    }
}

/// An envelope accepted by the server's checks, ready to store.
#[derive(Debug, Clone)]
pub struct NewEnvelope<'a> {
    /// Recipient (`h.to`).
    pub to: &'a DeviceId,
    /// Sender (`h.from`), the authenticated device.
    pub from: &'a DeviceId,
    /// `h.id`.
    pub id: &'a str,
    /// The envelope JSON exactly as pushed.
    pub raw: &'a str,
    /// When the relay drops it if unacked, ms.
    pub expires_at: i64,
    /// Until when `(from, id)` stays in the de-dup set, ms (at least
    /// `expires_at`), but never more than [`ACKED_DEDUP_KEEP_MS`] after the
    /// envelope leaves the mailbox: by an ack, a purge or its expiry.
    pub dedup_until: i64,
}

/// Mailbox quotas for one store.
#[derive(Debug, Clone, Copy)]
pub struct Quota {
    /// Items in the recipient's mailbox.
    pub items: u64,
    /// Bytes in the recipient's mailbox.
    pub bytes: u64,
    /// Items from this sender in the recipient's mailbox.
    pub sender_items: u64,
    /// Bytes from this sender in the recipient's mailbox.
    pub sender_bytes: u64,
    /// Entries this sender may have in the de-dup set. An entry lives while
    /// its envelope waits (bounded per recipient by `sender_items`), then at
    /// most [`ACKED_DEDUP_KEEP_MS`] after an ack, a purge or the envelope's
    /// expiry.
    pub dedup_per_sender: u64,
}

/// What [`Mailbox::store`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreOutcome {
    /// Stored at `cursor` in the recipient's mailbox.
    Stored {
        /// The new item's cursor.
        cursor: u64,
        /// When it expires, ms.
        expires_at: i64,
        /// The sender was on the recipient's allowlist (not only a pairing
        /// token), so receipts may go to it.
        allowlisted: bool,
    },
    /// `(from, id)` was already held; nothing changed.
    Duplicate {
        /// The original's expiry, ms.
        expires_at: i64,
    },
    /// The recipient does not exist, has not allowed the sender, and the
    /// pairing token (if any) is unknown, expired or used up.
    NotAllowed,
    /// A quota would be exceeded.
    MailboxFull,
    /// The sender has too many live entries in the de-dup set.
    SenderBusy,
}

/// The body of a mailbox item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    /// An envelope, as pushed.
    Envelope(String),
    /// A notice from the relay.
    Notice(Notice),
}

/// A mailbox item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// Per-mailbox position.
    pub cursor: u64,
    /// For envelopes: sender and envelope ID, for receipts.
    pub origin: Option<(DeviceId, String)>,
    /// Envelope or notice.
    pub body: Body,
}

/// An envelope that the recipient acked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acked {
    /// The sender.
    pub from: DeviceId,
    /// The envelope ID.
    pub id: String,
}

/// An envelope that expired unacked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expired {
    /// The sender, who now has a notice.
    pub from: DeviceId,
    /// The recipient.
    pub to: DeviceId,
    /// The envelope ID.
    pub id: String,
    /// Whether a notice was stored (the sender still exists).
    pub noticed: bool,
}

/// Result of [`Mailbox::allow_peer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowOutcome {
    /// Added, or already there.
    Allowed,
    /// The allowlist is at its limit.
    Full,
}

/// Which link a pairing token is for: `pair.open`'s `kind` ([relay.md §
/// pair.open and pair.close](../../../../docs/protocol/relay.md#pairopen-and-pairclose)).
/// The relay keeps it with the token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    /// A six-word link (`kind` absent or `"pair"`).
    Pair,
    /// An invite link (`kind: "invite"`).
    Invite,
}

impl TokenKind {
    /// The stored name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pair => "pair",
            Self::Invite => "invite",
        }
    }
}

/// What [`Mailbox::open_pair_token`] opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenOpen {
    /// The link the token is for.
    pub kind: TokenKind,
    /// When it expires, ms.
    pub expires_at: i64,
    /// Pushes it allows.
    pub max_uses: u32,
    /// Live invite tokens the device may hold.
    pub max_live_invites: u32,
    /// The relay's clock, ms.
    pub now: i64,
}

/// Result of [`Mailbox::open_pair_token`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenOutcome {
    /// Opened, or an existing token re-opened (never extended).
    Opened,
    /// A new invite token, and the device already holds its limit of live
    /// ones. Nothing changed.
    TooMany,
}

/// Result of [`Mailbox::shorten_old_dedup_entries`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OldDedupPass {
    /// This many entries were shortened.
    Shortened(u64),
    /// Nothing was changed: `now` is earlier than `newest`, the latest time
    /// the store already records, so the relay's clock is behind.
    ClockBehind {
        /// The latest recorded time, ms.
        newest: i64,
    },
}

/// The two rules that remove a browser device (N12 of the Phase 2D note,
/// C11), as cutoff times for [`Mailbox::stale_browser_devices`] and
/// [`Mailbox::remove_stale_browser_device`]. Only a device whose first
/// `auth` came over a browser connection is ever removed by them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrowserCleanup {
    /// A browser device that no other device has had on its allowlist
    /// since this time or earlier, ms, is removed.
    pub unallowed_since: i64,
    /// A browser device whose last sign-in was at this time or earlier,
    /// ms, is removed.
    pub signed_in_before: i64,
}

/// A browser device that one of the [`BrowserCleanup`] rules removes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleBrowserDevice {
    /// The device.
    pub device: DeviceId,
    /// Its last sign-in, ms, as read. [`Mailbox::remove_stale_browser_device`]
    /// removes it only if it has not signed in since.
    pub signed_in_at: i64,
}

/// A device of the apps that has not signed in since a cutoff (C77,
/// #1666), as [`Mailbox::silent_app_devices`] read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SilentAppDevice {
    /// The device.
    pub device: DeviceId,
    /// Its last sign-in, ms, as read. [`Mailbox::remove_silent_app_device`]
    /// removes it only if it has not signed in since.
    pub signed_in_at: i64,
}

/// Totals across every mailbox, for the metrics endpoint (#38). Aggregates
/// only: no device is named.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MailboxTotals {
    /// Devices with a mailbox.
    pub devices: u64,
    /// Items (envelopes and notices) held, expired ones not yet swept included.
    pub items: u64,
    /// Body bytes held.
    pub bytes: u64,
    /// Items in the fullest mailbox.
    pub max_items: u64,
    /// Bytes in the fullest mailbox (by bytes).
    pub max_bytes: u64,
}

/// Storage for the relay.
pub trait Mailbox: Send + Sync + 'static {
    /// Create the device's mailbox and empty allowlist if it has none.
    /// Returns whether it was created.
    ///
    /// # Errors
    ///
    /// Storage failure.
    fn register_device(&self, device: &DeviceId, now: i64) -> Result<bool>;

    /// As [`register_device`](Self::register_device), for a device whose
    /// first `auth` came over a browser connection (N12, C11): the relay
    /// keeps that it is a browser device, and only such a device is ever
    /// removed by the [`BrowserCleanup`] rules. A device that already
    /// exists keeps what it was. Returns whether it was created.
    ///
    /// The default keeps no flag (a test wrapper that does not pass it on):
    /// the device is then treated as an app's, and never removed.
    ///
    /// # Errors
    ///
    /// Storage failure.
    fn register_browser_device(&self, device: &DeviceId, now: i64) -> Result<bool> {
        self.register_device(device, now)
    }

    /// Record that `device` signed in (a successful `auth` on `/v1/ws`) at
    /// `now`. Returns whether it still has a mailbox: `false` when it was
    /// removed after its `auth` found it, so the connection must not go on.
    ///
    /// The default records nothing and answers `true`, as before this
    /// existed: a backend that keeps no sign-in time removes no device.
    ///
    /// # Errors
    ///
    /// Storage failure.
    fn sign_in(&self, _device: &DeviceId, _now: i64) -> Result<bool> {
        Ok(true)
    }

    /// Browser devices that a [`BrowserCleanup`] rule removes, with an ID
    /// above `after` (`None`: from the start), in ID order, at most
    /// `limit`. First records, for every browser device that is on no
    /// other device's allowlist and has no time for it yet, `now` as the
    /// time since when it is on none; and clears that time for every one
    /// that is on one again. So a device taken off its last allowlist
    /// counts from the first call after that, never from earlier.
    ///
    /// The default finds none (a backend that keeps no browser flag).
    ///
    /// # Errors
    ///
    /// Storage failure.
    fn stale_browser_devices(
        &self,
        _rules: &BrowserCleanup,
        _after: Option<&DeviceId>,
        _limit: u32,
        _now: i64,
    ) -> Result<Vec<StaleBrowserDevice>> {
        Ok(Vec::new())
    }

    /// Remove `stale.device` as [`purge_device`](Self::purge_device) does,
    /// if, checked again in the same transaction, it is a browser device,
    /// has not signed in since `stale.signed_in_at`, and a rule still
    /// holds: its last sign-in is at `rules.signed_in_before` or earlier,
    /// or it is on no other device's allowlist and has been on none since
    /// `rules.unallowed_since` or earlier. Returns whether it was removed.
    ///
    /// The default removes nothing.
    ///
    /// # Errors
    ///
    /// Storage failure.
    fn remove_stale_browser_device(
        &self,
        _stale: &StaleBrowserDevice,
        _rules: &BrowserCleanup,
        _now: i64,
    ) -> Result<bool> {
        Ok(false)
    }

    /// Devices of the apps (not browser devices) whose last sign-in was at
    /// `signed_in_before` or earlier (C77, #1666), with an ID above `after`
    /// (`None`: from the start), in ID order, at most `limit`. First gives
    /// every device of the apps with no sign-in time on record (a row from
    /// before sign-ins were recorded, or one an older relay inserted)
    /// `now` as its last sign-in, so such a device counts from the first
    /// call that finds it, never from earlier.
    ///
    /// The default finds none (a backend that keeps no sign-in time).
    ///
    /// # Errors
    ///
    /// Storage failure.
    fn silent_app_devices(
        &self,
        _signed_in_before: i64,
        _after: Option<&DeviceId>,
        _limit: u32,
        _now: i64,
    ) -> Result<Vec<SilentAppDevice>> {
        Ok(Vec::new())
    }

    /// Remove `silent.device` as [`purge_device`](Self::purge_device) does,
    /// if, checked again in the same transaction, it is a device of the
    /// apps, has not signed in since `silent.signed_in_at`, and that
    /// sign-in is at `signed_in_before` or earlier. Returns whether it was
    /// removed.
    ///
    /// The default removes nothing.
    ///
    /// # Errors
    ///
    /// Storage failure.
    fn remove_silent_app_device(
        &self,
        _silent: &SilentAppDevice,
        _signed_in_before: i64,
        _now: i64,
    ) -> Result<bool> {
        Ok(false)
    }

    /// Whether the device has a mailbox.
    ///
    /// # Errors
    ///
    /// Storage failure.
    fn device_exists(&self, device: &DeviceId) -> Result<bool>;

    /// Delete the device's mailbox, allowlist, open pairing tokens and the
    /// de-dup entries of envelopes it sent, and take it off every other
    /// device's allowlist (`device.purge`). The de-dup entry of each
    /// envelope deleted from its mailbox is kept until
    /// `now + ACKED_DEDUP_KEEP_MS` at most, as after an [`ack`](Self::ack).
    ///
    /// # Errors
    ///
    /// Storage failure.
    fn purge_device(&self, device: &DeviceId, now: i64) -> Result<()>;

    /// Put `peer` on `device`'s allowlist, unless it holds `max` peers already.
    ///
    /// # Errors
    ///
    /// Storage failure.
    fn allow_peer(&self, device: &DeviceId, peer: &DeviceId, max: u32) -> Result<AllowOutcome>;

    /// Take `peer` off `device`'s allowlist. Queued envelopes stay.
    ///
    /// # Errors
    ///
    /// Storage failure.
    fn remove_peer(&self, device: &DeviceId, peer: &DeviceId) -> Result<()>;

    /// `device`'s allowlist, sorted.
    ///
    /// # Errors
    ///
    /// Storage failure.
    fn peers(&self, device: &DeviceId) -> Result<Vec<DeviceId>>;

    /// Whether `peer` is on `device`'s allowlist.
    ///
    /// # Errors
    ///
    /// Storage failure.
    fn is_peer(&self, device: &DeviceId, peer: &DeviceId) -> Result<bool>;

    /// Open a pairing token for `device`, atomically. A token it holds that
    /// no longer admits anything (expired or used up, not swept yet) is
    /// gone first, so opening it again is a new token. Re-opening a live
    /// token the device already has never extends it: the earlier expiry and the
    /// smaller number of uses win, and it keeps the kind it was opened
    /// with. A new invite token is refused ([`OpenOutcome::TooMany`],
    /// nothing stored) when the device already holds
    /// [`TokenOpen::max_live_invites`] live ones (unexpired at
    /// [`TokenOpen::now`], with uses left).
    ///
    /// # Errors
    ///
    /// Storage failure.
    fn open_pair_token(
        &self,
        device: &DeviceId,
        token: &str,
        open: &TokenOpen,
    ) -> Result<OpenOutcome>;

    /// Close a pairing token. Unknown tokens are not an error.
    ///
    /// # Errors
    ///
    /// Storage failure.
    fn close_pair_token(&self, device: &DeviceId, token: &str) -> Result<()>;

    /// Store an envelope, atomically: a known `(from, id)` is a duplicate;
    /// otherwise the sender must be on the recipient's allowlist or present
    /// an open pairing token of the recipient with uses left (one use is
    /// spent); then the quotas must hold.
    ///
    /// # Errors
    ///
    /// Storage failure.
    fn store(
        &self,
        env: &NewEnvelope<'_>,
        pair_token: Option<&str>,
        quota: &Quota,
        now: i64,
    ) -> Result<StoreOutcome>;

    /// Up to `limit` unexpired items of `device` with a cursor above `after`,
    /// in cursor order, stopping before the stored bodies would exceed
    /// `max_bytes`. The first item is always returned, whatever its size.
    ///
    /// # Errors
    ///
    /// Storage failure.
    fn fetch(
        &self,
        device: &DeviceId,
        after: u64,
        limit: u32,
        max_bytes: usize,
        now: i64,
    ) -> Result<Vec<Item>>;

    /// Whether `device` has an unexpired item with a cursor above `after`
    /// (1 if so, else 0). Reads only the index.
    ///
    /// # Errors
    ///
    /// Storage failure.
    fn count_after(&self, device: &DeviceId, after: u64, now: i64) -> Result<u64>;

    /// Unexpired items in `device`'s mailbox.
    ///
    /// # Errors
    ///
    /// Storage failure.
    fn count(&self, device: &DeviceId, now: i64) -> Result<u64>;

    /// Delete items from `device`'s mailbox. Unknown cursors are ignored.
    /// The de-dup entry of each envelope deleted is kept until
    /// `now + ACKED_DEDUP_KEEP_MS` at most. Returns the envelopes deleted,
    /// for receipts.
    ///
    /// # Errors
    ///
    /// Storage failure.
    fn ack(&self, device: &DeviceId, cursors: &[u64], now: i64) -> Result<Vec<Acked>>;

    /// Delete everything whose time is up: envelopes (leaving an `expired`
    /// notice, which itself lives `notice_ttl_ms`, in the sender's mailbox),
    /// notices, de-dup entries and pairing tokens. The de-dup entry of each
    /// expired envelope is kept until its `expires_at + ACKED_DEDUP_KEEP_MS`
    /// at most. Returns the expired envelopes.
    ///
    /// # Errors
    ///
    /// Storage failure.
    fn expire(&self, now: i64, notice_ttl_ms: i64) -> Result<Vec<Expired>>;

    /// Record a connection (device, IP, time). Returns a log ID.
    ///
    /// # Errors
    ///
    /// Storage failure.
    fn log_connect(&self, device: &DeviceId, ip: &str, at: i64) -> Result<i64>;

    /// Record when a logged connection ended.
    ///
    /// # Errors
    ///
    /// Storage failure.
    fn log_disconnect(&self, log_id: i64, at: i64) -> Result<()>;

    /// Delete connection logs that started before `before`. Returns how many.
    ///
    /// # Errors
    ///
    /// Storage failure.
    fn prune_connection_logs(&self, before: i64) -> Result<u64>;

    /// Connection logs of `device` as (IP, connected at, disconnected at),
    /// oldest first. For operators and tests.
    ///
    /// # Errors
    ///
    /// Storage failure.
    fn connection_logs(&self, device: &DeviceId) -> Result<Vec<(String, i64, Option<i64>)>>;

    /// Totals across every mailbox, for metrics.
    ///
    /// # Errors
    ///
    /// Storage failure.
    fn totals(&self) -> Result<MailboxTotals>;

    /// Bring de-dup entries written by a relay from before pairing-NEW-3 in
    /// line with it; the server calls this at each start. Every entry whose
    /// envelope has left its mailbox is kept until
    /// [`dedup_end`]`(now, expires_at)` at most: an hour from now if the
    /// relay would not have expired the envelope yet (so it was acked or
    /// purged), else an hour after its expiry. Never extends an entry. Ack,
    /// purge and the sweep apply the same end, so on a database where only
    /// relays with this rule ran, under a clock that never stepped back, it
    /// finds nothing to shorten. Changes nothing when `now` is earlier than
    /// the newest time the store already records
    /// ([`OldDedupPass::ClockBehind`]). A backend that keeps nothing across
    /// a restart has nothing to shorten.
    ///
    /// # Errors
    ///
    /// Storage failure.
    fn shorten_old_dedup_entries(&self, _now: i64) -> Result<OldDedupPass> {
        Ok(OldDedupPass::Shortened(0))
    }

    /// Stored items dropped since start because they could no longer be
    /// read (a notice whose JSON does not parse), for metrics. A backend
    /// that stores items typed never drops any.
    fn dropped_unreadable(&self) -> u64 {
        0
    }
}

/// The notice left for the sender of an expired envelope.
#[must_use]
pub fn expired_notice(id: &str, to: &DeviceId, expired_at: i64) -> Notice {
    Notice {
        kind: "expired".to_owned(),
        id: id.to_owned(),
        to: to.as_str().to_owned(),
        expired_at,
    }
}

#[cfg(test)]
mod conformance;

#[cfg(test)]
mod browser_conformance;
