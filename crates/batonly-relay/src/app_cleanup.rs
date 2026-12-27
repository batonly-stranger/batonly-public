//! The relay deletes a computer's record 12 months after it last connected
//! (C77, #1666; Sam's decision of 15 Dec 2026). A **device of the apps**
//! (one whose first `auth` came without an `Origin`: the desktop app, the
//! CLI, the connector) that has not signed in on `/v1/ws` for
//! [`APP_SILENT_DAYS`] is removed as `device.purge` removes one: its
//! mailbox (waiting envelopes are dropped without an `expired` notice),
//! allowlist, open pairing tokens, de-dup entries, streams and files, and
//! its place on every other device's allowlist. Browser devices keep their
//! own rules ([`crate::browser_cleanup`]).
//!
//! A device with a live mailbox connection is not removed: a sweep that
//! finds it silent records `now` as its last sign-in, since it is connected
//! now (the relay records a sign-in only at `auth`). Each removal checks
//! again in its own transaction that the device has not signed in since it
//! was read, so one that signs in at that moment stays; a connection whose
//! `auth` found the device just before it was removed gets
//! `relay.unavailable` at sign-in and closes. A device with no sign-in on
//! record (a row from before sign-ins were recorded) counts from the first
//! sweep that finds it, never from earlier. The times are kept in the
//! mailbox, so a restart does not reset them.
//!
//! The key is the computer's own and stays on it: when the same computer
//! signs in again, the relay makes the record again under the same key
//! (as a new device for the per-address count, with an empty mailbox). The
//! pairs are kept on the computers, not here: on each connection, each
//! side's app or connector puts back on its own allowlist the verified
//! paired devices the relay lacks (`resend_missing_allows`, #489).
//! `peers.allow` takes a device the relay has no record of, so a friend
//! that connects at any time after the removal has the computer back on
//! its allowlist before it returns. Only a friend that has not connected
//! since the removal refuses it (`relay.not_allowed`) until its next
//! connection; what the sender does with those envelopes is in relay.md
//! § Devices of the apps: 12 months.
//!
//! A clock that jumps forward by more than [`APP_SILENT_DAYS`] removes
//! every device of the apps that is offline, as it would end any other
//! lifetime here; the relay has no other clock to check against.

use batonly_core::types::DeviceId;
use batonly_relay_client::frames::close;

use crate::mailbox::{MailboxError, SilentAppDevice};
use crate::server::{Shared, Stats};

const DAY_MS: i64 = 86_400_000;

/// A device of the apps that has not signed in for this long is removed:
/// 12 months, counted as 365 days (C77, #1666).
pub const APP_SILENT_DAYS: i64 = 365;

/// Candidates read per call, and most devices removed per sweep.
const BATCH: u32 = 256;

/// The cutoff at `now`: a device of the apps whose last sign-in is at this
/// time or earlier is removed.
#[must_use]
pub fn signed_in_before(now: i64) -> i64 {
    now.saturating_sub(APP_SILENT_DAYS * DAY_MS)
}

impl Shared {
    /// Remove up to [`BATCH`] devices of the apps that have not signed in
    /// for [`APP_SILENT_DAYS`] (see the module). Returns how many were
    /// removed.
    ///
    /// # Errors
    ///
    /// Storage failure.
    pub(crate) async fn sweep_silent_app_devices(&self) -> Result<u64, MailboxError> {
        let now = self.now();
        let before = signed_in_before(now);
        let mut after: Option<DeviceId> = None;
        let mut removed = 0u64;
        while removed < u64::from(BATCH) {
            let from = after.clone();
            let page = self
                .mb(move |m| m.silent_app_devices(before, from.as_ref(), BATCH, now))
                .await?;
            let full = page.len() >= BATCH as usize;
            after = page.last().map(|s| s.device.clone());
            for silent in page {
                if self.online().contains_key(&silent.device) {
                    // Connected now, so it last connected now: its 12
                    // months start again, and a short drop after a long
                    // connection does not remove it.
                    let d = silent.device.clone();
                    self.mb(move |m| m.sign_in(&d, now).map(|_| ())).await?;
                    continue;
                }
                if self.remove_silent_app_device(silent, before, now).await? {
                    removed += 1;
                    if removed >= u64::from(BATCH) {
                        break;
                    }
                }
            }
            if !full {
                break;
            }
        }
        if removed > 0 {
            tracing::info!(
                removed,
                "app devices removed after 12 months without a sign-in"
            );
        }
        Ok(removed)
    }

    async fn remove_silent_app_device(
        &self,
        silent: SilentAppDevice,
        before: i64,
        now: i64,
    ) -> Result<bool, MailboxError> {
        let device = silent.device.clone();
        let gone = self
            .mb(move |m| m.remove_silent_app_device(&silent, before, now))
            .await?;
        if !gone {
            return Ok(false);
        }
        Stats::bump(&self.stats.app_devices_removed);
        // As `device.purge`: its streams end, and its files are doomed (the
        // blob sweep deletes them from storage).
        self.streams().purge(&device);
        if let Some(o) = self.online().get(&device) {
            let _ = o.close.send(Some(close::NORMAL));
        }
        // If this fails, the files are doomed when the same key next
        // becomes a device (conn.rs, before it is registered), or expire
        // by their own lifetime (at most `limits.blob_max_ttl`).
        let d = device.clone();
        self.bi(move |ix| ix.doom_uploader(&d))
            .await
            .unwrap_or(Ok(0))?;
        Ok(true)
    }
}
