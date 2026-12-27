//! Access lasts 90 days after the friend's last card (C13, #1414; Sam,
//! 14 Dec 2026, Question S3: `friend_idle_end`, invite.md § Values).
//!
//! A friend let in by an invite link gets the grant at admission, which
//! ends [`IDLE_END_SECS`] after it is issued. Each expiry pass, before
//! anything of an expired grant is freed or erased, looks at every such
//! friend's live grant with less than [`REISSUE_BELOW_SECS`] left: when a
//! card was taken on it in that time (`TaskStore::last_card_since`; a
//! refused card, or one still waiting for the owner, does not count), the
//! grant is re-issued with only its expiry moved, to [`IDLE_END_SECS`]
//! after that card (#392's rule: a re-issue changes only what it names, so
//! nothing widens). [`REISSUE_BELOW_SECS`] (`friend_reissue_below`,
//! invite.md § Values) equals [`IDLE_END_SECS`], so every card counts:
//! access ends [`IDLE_END_SECS`] after the last card taken (or after
//! admission, with none), and the end of access runs then (`erase_friend`,
//! C16).
//!
//! Only an end this rule set is moved ([`rule_set`]): the grant's own
//! [`IDLE_END_SECS`] after it was issued (the grant at admission), or the
//! end the last extension recorded ([`ACCESS_END`]). An end the owner set
//! otherwise is kept; a re-issue that keeps the expiry (#392) keeps it
//! moving.
//!
//! The pass runs about once a minute, so the expiry moves at most a pass
//! after the card. The card itself was admitted under the live grant. A
//! friend whose extension was due but failed is not erased in that pass
//! ([`Shared::extend_access_on_cards`] returns them); it is tried again
//! on the next.

use batonly_core::friends::{IDLE_END_SECS, REISSUE_BELOW_SECS};
use batonly_core::grant::{Grant, GrantStatus};
use batonly_core::types::{DeviceId, Timestamp};

use super::{DaemonError, IssueRun, IssueStamp, Shared};

/// The wire store's record, per grant, of the end the last extension set:
/// `access_end/<grant_id>` = the end's Unix milliseconds.
pub(super) const ACCESS_END: &str = "access_end/";

/// How often a failing extension is logged for one friend.
const FAILED_LOG_EVERY: std::time::Duration = std::time::Duration::from_secs(3600);

/// Whether `live`'s end is one this rule set: [`IDLE_END_SECS`] after the
/// revision was issued (the grant at admission, or the owner's re-issue
/// with the rule's 90 days), or the end the last extension recorded,
/// `recorded` (Unix milliseconds).
pub(super) fn rule_set(live: &Grant, recorded: Option<i64>) -> bool {
    let Some(end) = live.expires_at else {
        return false;
    };
    end == live.issued_at.plus_seconds(IDLE_END_SECS) || recorded == Some(end.unix_millis())
}

/// When the friend's access should end given `live` and the last card
/// taken on it, `last`, at `now`: `Some` only when less than
/// [`REISSUE_BELOW_SECS`] is left, the card came in that time, and the new
/// end is later than the current one and than `now` (a pass after a long
/// stop does not publish an end already past: the access ends).
pub(super) fn extended_end(
    live: &Grant,
    last: Option<Timestamp>,
    now: Timestamp,
) -> Option<Timestamp> {
    if live.status != GrantStatus::Active {
        return None;
    }
    let end = live.expires_at?;
    let window = end.plus_seconds(-REISSUE_BELOW_SECS);
    if now.unix_millis() <= window.unix_millis() {
        return None;
    }
    let last = last.filter(|t| t.unix_millis() > window.unix_millis())?;
    let new_end = last.plus_seconds(IDLE_END_SECS);
    (new_end.unix_millis() > end.unix_millis() && new_end.unix_millis() > now.unix_millis())
        .then_some(new_end)
}

/// The expiry-only revision of `live` ending at `end`, issued at `now`:
/// the next revision, everything else as it is.
pub(super) fn expiry_revision(live: &Grant, end: Timestamp, now: Timestamp) -> Grant {
    let mut g = live.clone();
    g.revision = live.revision + 1;
    g.issued_at = now;
    g.expires_at = Some(end);
    g
}

impl Shared {
    /// Each expiry pass: every friend let in by a link whose live grant
    /// has a card taken in its last [`REISSUE_BELOW_SECS`] has the grant's
    /// expiry moved to [`IDLE_END_SECS`] after that card (module docs).
    /// Returns the friends whose extension was due but failed: they are not
    /// erased in this pass.
    pub(super) async fn extend_access_on_cards(&self) -> Vec<DeviceId> {
        let now = self.now();
        let mut held = Vec::new();
        for peer in self.sealer.peer_ids() {
            if !self.link_friend(&peer) {
                continue;
            }
            let Ok(Ok(Some(live))) = self.current_grant(&peer) else {
                continue;
            };
            let Some(end) = live.expires_at else {
                continue;
            };
            let key = format!("{ACCESS_END}{}", live.grant_id);
            let recorded = self
                .sealer
                .wire
                .meta(&key)
                .ok()
                .flatten()
                .and_then(|v| v.parse::<i64>().ok());
            if !rule_set(&live, recorded) {
                continue;
            }
            let since = end.plus_seconds(-REISSUE_BELOW_SECS);
            let last = match self.orch.store().last_card_since(&live.grant_id, since) {
                Ok(l) => l,
                Err(e) => {
                    if self.failed_log_due(&peer) {
                        batonly_core::elog!(
                            "batonly-connector: {peer}'s last card could not be read ({e}); tried again on the next pass"
                        );
                    }
                    held.push(peer);
                    continue;
                }
            };
            let Some(new_end) = extended_end(&live, last, now) else {
                continue;
            };
            match self.extend_access(&peer, &live, new_end).await {
                Ok(true) => {
                    if let Err(e) = self
                        .sealer
                        .wire
                        .set_meta(&key, &new_end.unix_millis().to_string())
                    {
                        // Without the record this end is not the
                        // revision's own IDLE_END_SECS, so a later card does
                        // not move it again: the friend's access ends then.
                        batonly_core::elog!(
                            "batonly-connector: recording {peer}'s new end of access: {e}"
                        );
                    }
                    batonly_core::elog!(
                        "batonly-connector: {peer}'s access now ends at {new_end} ({} days after its last card)",
                        IDLE_END_SECS / 86_400
                    );
                }
                // Changed meanwhile: the next pass looks again.
                Ok(false) => held.push(peer),
                Err(e) => {
                    if self.failed_log_due(&peer) {
                        batonly_core::elog!(
                            "batonly-connector: {peer}'s access could not be extended now ({e}); tried again on the next pass"
                        );
                    }
                    held.push(peer);
                }
            }
        }
        held
    }

    /// Whether a failing extension for `peer` is logged now (once per
    /// [`FAILED_LOG_EVERY`]).
    fn failed_log_due(&self, peer: &DeviceId) -> bool {
        self.sealer.reactions.once_per(
            peer.as_str(),
            "access not extended",
            FAILED_LOG_EVERY,
            std::time::Instant::now(),
        )
    }

    /// Re-issue `live` for `peer` ending at `end`, with the issue's checks
    /// (as [`Shared::issue_grant_noting`]'s). `false` when the live grant
    /// is no longer the revision seen: nothing is issued.
    async fn extend_access(
        &self,
        peer: &DeviceId,
        live: &Grant,
        end: Timestamp,
    ) -> Result<bool, DaemonError> {
        self.rotation_refuse_grant_change(peer)?;
        let baseline = IssueStamp {
            epoch: self.peer_epoch(peer),
            replay_from_ms: None,
        };
        self.reload_peers_for(peer);
        if self.sealer.key_invalid(peer) {
            return Err(self.issue_key_invalid(peer));
        }
        let ops = crate::instances::GrantOps::new(self.grant_ops.lock().await);
        self.reload_peers_for(peer);
        self.issue_peer_refusal(peer)?;
        if let Some(why) = self.issue_overtaken(peer, baseline)? {
            return Err(Self::superseded_error(why));
        }
        // Only the revision read is extended: a change meanwhile (the
        // owner's re-issue, a revoke) is the next pass's to look at.
        match self.current_grant(peer)? {
            Ok(Some(g)) if g.grant_id == live.grant_id && g.revision == live.revision => {}
            _ => return Ok(false),
        }
        let grant = expiry_revision(live, end, self.now())
            .sign(self.keys.device().signing_key())
            .map_err(|e| DaemonError::Grant(e.to_string()))?;
        let g = self
            .publish_grant(&ops, peer, grant, &[], None, IssueRun::new(None, baseline))
            .await?;
        // Item 865: an extension keeps a grant at admission following the
        // switches.
        self.carry_switch_mark(live, &g);
        Ok(true)
    }
}

#[cfg(test)]
mod tests;
