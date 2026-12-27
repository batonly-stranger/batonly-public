//! The grant at admission follows the owner's switches (item 865).
//!
//! A friend let in by an invite link or paired with the six words gets the
//! grant at admission, built from the owner's switches alone
//! ([`super::invite_admit::admission_spec`]). The policy check refuses a
//! skill switched off, or a plain question with "Something else" off, at
//! each card, but the grant (and so the friend's Agent Card and page) kept
//! listing it. Now, when the owner switches a skill off (`skill.switch_off`)
//! or turns "Something else" off (`sharing.something_else_off`), every live
//! grant at admission is re-issued as its next revision built from the
//! switches as they are ([`switched_revision`]): through
//! `publish_grant`, so the one-requester rule and the revision rules hold,
//! `grant.issue` goes through the outbox (a friend offline gets it later)
//! and the cards follow (`card.update`).
//!
//! It only narrows (#392: a re-issue changes only what it names, so nothing
//! widens): a skill switched off leaves the grant, "Something else" off
//! makes `plain_chat` `never`; nothing is added, and the expiry, caps,
//! modes and everything else are kept. Switch-on never widens a live grant
//! (Sam, 16 Dec 2026): a skill switched on later, or "Something else" on
//! again, does not reach a friend already joined; only a new grant at
//! admission has it.
//!
//! Only a grant this rule set is re-issued: the wire store records, per
//! grant at admission, the revision Batonly's own rules issued last
//! ([`SWITCH_GRANT`]: the admission, the 90-day extension of
//! `grant_reissue`, a key change's re-issue, and this re-issue). A grant
//! the owner issued from the terminal (`grant issue`, a newer revision or a
//! new grant) is never touched, and neither is a grant from before this
//! record (no record: not narrowed; its cards are still refused one by
//! one).
//!
//! The re-issue runs inside the op, before it answers (one publish per
//! friend), and again each expiry pass (about once a minute), so a switch
//! changed in the terminal, or a re-issue that failed, is made then. A
//! grant past its end is not re-issued: its access has ended.

use std::collections::BTreeMap;

use batonly_core::grant::{Grant, GrantStatus, SkillPolicy};
use batonly_core::types::{DeviceId, Timestamp};

use crate::owner_skills::OwnerView;

use super::{DaemonError, IssueRun, IssueStamp, Shared};

/// The wire store's record of a grant at admission that follows the
/// switches: `switch_grant/<grant_id>` = the revision Batonly's own rules
/// issued last.
pub(super) const SWITCH_GRANT: &str = "switch_grant/";

/// How often a failing re-issue, or switches that can't be read, is logged
/// (for one friend, or one agent).
const FAILED_LOG_EVERY: std::time::Duration = std::time::Duration::from_secs(3600);

fn mark_key(grant: &Grant) -> String {
    format!("{SWITCH_GRANT}{}", grant.grant_id)
}

/// The next revision of `live` narrowed to the owner's switches as they
/// are (`views`, by agent), issued at `now`; `None` when nothing would
/// change. A skill not switched on leaves an agent's skills, and
/// "Something else" off makes its plain questions `never`; nothing is ever
/// added (switch-on never widens a live grant). An agent with no view (its
/// switches can't be read) is left as it is; one with no approval record
/// has no skill switched on, so its skills all leave. An agent whose
/// unnamed skills are not refused is not one the admission made, and
/// nothing of that grant changes.
pub(super) fn switched_revision(
    live: &Grant,
    views: &BTreeMap<String, OwnerView>,
    now: Timestamp,
) -> Option<Grant> {
    if live.status != GrantStatus::Active || live.is_expired_at(now) {
        return None;
    }
    let mut g = live.clone();
    for a in &mut g.agents {
        let Some(v) = views.get(a.agent_id.as_str()) else {
            continue;
        };
        if a.default_skill_policy != SkillPolicy::Never {
            return None;
        }
        a.skills.retain(|k, _| v.on.contains(k));
        if v.something_else == Some(false) {
            a.plain_chat = Some(SkillPolicy::Never);
        }
    }
    if g.agents == live.agents {
        return None;
    }
    g.revision = live.revision + 1;
    g.issued_at = now;
    Some(g)
}

impl Shared {
    /// Record `grant` as a grant at admission that follows the switches,
    /// at its revision. A record that can't be written is logged: that
    /// grant is not narrowed later (its cards still are, one by one).
    pub(super) fn mark_switch_grant(&self, grant: &Grant) {
        if let Err(e) = self
            .sealer
            .wire
            .set_meta(&mark_key(grant), &grant.revision.to_string())
        {
            batonly_core::elog!(
                "batonly-connector: recording that {}'s grant follows the switches: {e}",
                grant.requester
            );
        }
    }

    /// Whether `live` is a grant at admission at the revision Batonly's
    /// own rules issued last.
    pub(super) fn follows_switches(&self, live: &Grant) -> bool {
        self.sealer
            .wire
            .meta(&mark_key(live))
            .ok()
            .flatten()
            .is_some_and(|v| v == live.revision.to_string())
    }

    /// `new` replaces `old` by Batonly's own rule (the extension, a key
    /// change): it follows the switches if `old` did.
    pub(super) fn carry_switch_mark(&self, old: &Grant, new: &Grant) {
        if self.follows_switches(old) {
            self.mark_switch_grant(new);
        }
    }

    /// The grant at admission for `peer` from `spec`, recorded as one that
    /// follows the switches.
    pub(super) async fn issue_at_admission(
        &self,
        peer: &DeviceId,
        spec: &super::config::GrantSpec,
    ) -> Result<Grant, DaemonError> {
        let g = self.issue_grant(peer, spec).await?;
        self.mark_switch_grant(&g);
        Ok(g)
    }

    /// Write `live`'s end as the end its last extension set
    /// (`access_end/<grant_id>`) when the 90-day rule set it and no record
    /// says so yet.
    fn keep_rule_end(&self, live: &Grant) -> Result<(), DaemonError> {
        let key = format!("{}{}", super::grant_reissue::ACCESS_END, live.grant_id);
        let recorded = self
            .sealer
            .wire
            .meta(&key)?
            .and_then(|v| v.parse::<i64>().ok());
        if let Some(end) = live.expires_at
            && recorded.is_none()
            && super::grant_reissue::rule_set(live, None)
        {
            self.sealer
                .wire
                .set_meta(&key, &end.unix_millis().to_string())?;
        }
        Ok(())
    }

    /// The owner's switches per agent shared here, as the policy check
    /// reads them; an agent whose switches can't be read is left out (its
    /// grants stay as they are until the next pass).
    async fn switch_views(&self) -> BTreeMap<String, OwnerView> {
        if self.owner_skills.is_none() {
            return BTreeMap::new();
        }
        let cdir = super::connector_dir(&self.data_dir);
        let agents: Vec<String> = self.agents.iter().map(|a| a.id.clone()).collect();
        let (views, unreadable) = tokio::task::spawn_blocking(move || {
            let mut views = BTreeMap::new();
            let mut unreadable = Vec::new();
            for a in agents {
                match crate::owner_skills::view(&cdir, &a) {
                    Ok(v) => {
                        views.insert(a, v);
                    }
                    Err(e) => unreadable.push((a, e)),
                }
            }
            (views, unreadable)
        })
        .await
        .unwrap_or_default();
        for (a, e) in unreadable {
            if self.sealer.reactions.once_per(
                &a,
                "switches not read",
                FAILED_LOG_EVERY,
                std::time::Instant::now(),
            ) {
                batonly_core::elog!(
                    "batonly-connector: the switches of agent {a} can't be read ({e}); its friends' grants are looked at again on the next pass"
                );
            }
        }
        views
    }

    /// Re-issue every live grant at admission whose switches changed
    /// (module docs). One that fails is tried again by the next pass.
    pub(super) async fn reissue_on_switches(&self) {
        let views = self.switch_views().await;
        if views.is_empty() {
            return;
        }
        for peer in self.sealer.peer_ids() {
            let Ok(Ok(Some(live))) = self.current_grant(&peer) else {
                continue;
            };
            if !self.follows_switches(&live)
                || switched_revision(&live, &views, self.now()).is_none()
            {
                continue;
            }
            match self.reissue_switched(&peer, &live, &views).await {
                Ok(Some(g)) => batonly_core::elog!(
                    "batonly-connector: {peer}'s grant now follows the switches (revision {})",
                    g.revision
                ),
                // Changed meanwhile: the next pass looks again.
                Ok(None) => {}
                Err(e) => {
                    if self.sealer.reactions.once_per(
                        peer.as_str(),
                        "grant not narrowed",
                        FAILED_LOG_EVERY,
                        std::time::Instant::now(),
                    ) {
                        batonly_core::elog!(
                            "batonly-connector: {peer}'s grant could not follow the switches now ({e}); tried again on the next pass"
                        );
                    }
                }
            }
        }
    }

    /// Re-issue `live` for `peer` from `views`, with the issue's checks (as
    /// `grant_reissue`'s extension). `None` when the live grant is no
    /// longer the revision seen, or nothing changes: nothing is issued.
    async fn reissue_switched(
        &self,
        peer: &DeviceId,
        live: &Grant,
        views: &BTreeMap<String, OwnerView>,
    ) -> Result<Option<Grant>, DaemonError> {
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
        // Only the revision read: a change meanwhile (the owner's
        // re-issue, a revoke, an extension) is the next pass's to look at.
        match self.current_grant(peer)? {
            Ok(Some(g)) if g.grant_id == live.grant_id && g.revision == live.revision => {}
            _ => return Ok(None),
        }
        let Some(next) = switched_revision(live, views, self.now()) else {
            return Ok(None);
        };
        // The new revision is issued now and keeps the end, so the 90 days
        // after the last card (`grant_reissue::rule_set`) go on only by the
        // end's record: written first, and a record that can't be written
        // stops this re-issue (the next pass tries again).
        self.keep_rule_end(live)?;
        let grant = next
            .sign(self.keys.device().signing_key())
            .map_err(|e| DaemonError::Grant(e.to_string()))?;
        let g = self
            .publish_grant(&ops, peer, grant, &[], None, IssueRun::new(None, baseline))
            .await?;
        self.mark_switch_grant(&g);
        Ok(Some(g))
    }
}

#[cfg(test)]
mod tests;
