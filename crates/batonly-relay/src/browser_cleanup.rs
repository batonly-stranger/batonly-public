//! Short-lived browser devices do not pile up (N12 of the Phase 2D note,
//! C11, #1412). Every browser that joins is a new device, so the relay
//! removes a **browser device** (one whose first `auth` came over a
//! connection with a listed `Origin`), with its mailbox, allowlist, open
//! pairing tokens, de-dup entries, streams and files, when either holds:
//!
//! - no other device has had it on its allowlist for [`UNALLOWED_DAYS`]
//!   (it never got in, was removed, or was replaced), or
//! - it has not signed in for [`SILENT_DAYS`].
//!
//! A device of the apps (no `Origin` at its first `auth`) is never touched.
//! A device with a live mailbox connection is skipped. The times are kept
//! in the mailbox, so a restart does not reset them. After a removal the
//! same key can sign in again only as a new device: within the browser
//! count of new devices per address, and with an empty mailbox.
//!
//! This is housekeeping: the relay forgets an idle browser device. It does
//! not end a friend's access. The owner's connector sends `peers.allow`
//! again for a verified paired peer that the relay's allowlist lacks
//! (`resend_missing_allows`, #489), so an owner whose app still lists the
//! pair lets the key in again. Ending a friend's access is the owner's
//! doing: the grant (it ends 90 days after the last card) and removing the
//! friend, not this sweep.

use batonly_core::types::DeviceId;
use batonly_relay_client::frames::close;

use crate::mailbox::{BrowserCleanup, MailboxError, StaleBrowserDevice};
use crate::server::{Shared, Stats};

const DAY_MS: i64 = 86_400_000;

/// A browser device that no other device has had on its allowlist for this
/// long is removed (N12). 14 days is the relay's longest hold, so a request
/// still waiting for an owner who is away is not cut short. Counted from the
/// first sweep that finds it on no allowlist (sweeps run every
/// `timeouts.sweep_ms`), so never early; a new device counts from its
/// first `auth`.
pub const UNALLOWED_DAYS: i64 = 14;

/// A browser device that has not signed in for this long is removed (N12).
pub const SILENT_DAYS: i64 = 180;

/// Candidates read per call, and most devices removed per sweep.
const BATCH: u32 = 256;

/// The cutoffs of the two rules at `now`.
#[must_use]
pub fn rules(now: i64) -> BrowserCleanup {
    BrowserCleanup {
        unallowed_since: now.saturating_sub(UNALLOWED_DAYS * DAY_MS),
        signed_in_before: now.saturating_sub(SILENT_DAYS * DAY_MS),
    }
}

impl Shared {
    /// Remove up to [`BATCH`] stale browser devices (see the module).
    /// Returns how many were removed.
    ///
    /// Each removal checks the rules again in its own transaction and only
    /// if the device has not signed in since it was read, so a device that
    /// signs in meanwhile stays. A connection whose `auth` read the device
    /// just before it was removed finds it gone at sign-in and closes
    /// (`Mailbox::sign_in`). A removed device still in the online list
    /// (online, its sign-in not recorded yet) is also closed here.
    ///
    /// # Errors
    ///
    /// Storage failure.
    pub(crate) async fn sweep_browser_devices(&self) -> Result<u64, MailboxError> {
        let now = self.now();
        let rules = rules(now);
        let mut after: Option<DeviceId> = None;
        let mut removed = 0u64;
        while removed < u64::from(BATCH) {
            let from = after.clone();
            let page = self
                .mb(move |m| m.stale_browser_devices(&rules, from.as_ref(), BATCH, now))
                .await?;
            let full = page.len() >= BATCH as usize;
            after = page.last().map(|s| s.device.clone());
            for stale in page {
                if self.online().contains_key(&stale.device) {
                    continue;
                }
                if self.remove_browser_device(stale, rules, now).await? {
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
            tracing::info!(removed, "browser devices removed by the cleanup");
        }
        Ok(removed)
    }

    async fn remove_browser_device(
        &self,
        stale: StaleBrowserDevice,
        rules: BrowserCleanup,
        now: i64,
    ) -> Result<bool, MailboxError> {
        let device = stale.device.clone();
        let gone = self
            .mb(move |m| m.remove_stale_browser_device(&stale, &rules, now))
            .await?;
        if !gone {
            return Ok(false);
        }
        Stats::bump(&self.stats.browser_devices_removed);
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
