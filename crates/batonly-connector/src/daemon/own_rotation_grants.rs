//! B's own key change and the grants (#279, PR 3, second half;
//! `docs/protocol/provider-key-rotation.md` § 4.3 6a and the journal rules).
//!
//! * **6a, supersede** ([`Shared::rotation_supersede`]): with the old key
//!   still loaded, every grant that is not revoked (expired ones too) gets
//!   its revoked revision signed with the old key (reason
//!   `provider_key_rotated`, so no grant that is not revoked ever names a
//!   key that is gone). Only unexpired grants get a journal row (`owed`,
//!   with the new grant's ID allocated now) for the re-issue of step 8. This
//!   is **not** the normal revocation: nothing is sent to A (it forgets the
//!   old key's grant itself), the runtime token stays, and the requester's
//!   copies are held. It is idempotent per grant: the journal (wire store)
//!   and the grants (tasks store) are two stores, so a repeat reuses the
//!   journal row and its ID, skips a revision already stored and writes only
//!   a missing audit record.
//! * **The journal** ([`JournalRow`]): `owed`, `issued` or `dropped`. When a
//!   peer goes away its `owed` row becomes `dropped`
//!   ([`Shared::rotation_journal_drop`], R2-7).
//!
//! No key material is logged or put in an error: IDs only.

use batonly_core::grant::{Grant, GrantStatus};
use batonly_core::types::{DeviceId, Uuid7};
use serde::{Deserialize, Serialize};

use super::own_rotation::{load, refused};
use super::{DaemonError, Shared};
use crate::instances::GrantOps;
use crate::orchestrator::Replacing;
use crate::revocation::{PROVIDER_KEY_ROTATED, plan_revocation};

/// Where one journal row stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalStatus {
    /// The new grant is still to be issued (step 8).
    Owed,
    /// The new grant was issued under the new key.
    Issued,
    /// Never issued: the peer went away, or the grant expired first.
    Dropped,
}

/// One requester's grant that the key change replaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalRow {
    /// The requester.
    pub peer: DeviceId,
    /// The grant the old key signed.
    pub old_grant: String,
    /// The grant to issue under the new key, its ID allocated at 6a so that
    /// a repeat after a kill never issues twice.
    pub new_grant: String,
    /// Where it stands.
    pub status: JournalStatus,
    /// Why the last try of the re-issue failed (an owed row), for
    /// `connector doctor`: "grant for <peer> waiting to be re-issued".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// What step 8 dropped, in rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dropped {
    /// Wire-outbox envelopes the old key sealed and no peer had taken.
    pub outbox: usize,
    /// The orchestrator's queued payloads of tasks admitted under the old
    /// identity.
    pub orchestrator: usize,
    /// Inbox payloads received under the old identity, not acted on.
    pub inbox: usize,
}

/// One grant of the device-level record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordGrant {
    /// The requester.
    pub peer: DeviceId,
    /// The grant the old key signed.
    pub old: String,
    /// The grant under the new key (empty for an expired one).
    pub new: String,
    /// `owed`, `issued`, `dropped` or `expired`.
    pub outcome: String,
}

/// The device-level record of a key change (plan step 9): kept after the
/// rotation ends, shown by `identity rotation` and `connector doctor`. Who
/// confirmed it at a terminal is the CLI's to fill (PR 4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRecord {
    /// The device ID replaced.
    pub old: DeviceId,
    /// The device ID now.
    pub new: DeviceId,
    /// When the key change was made (unix ms).
    pub at: i64,
    /// Who confirmed it at a terminal, when the CLI says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_by: Option<String>,
    /// Each peer and how its notice went: `accepted`, `excluded`,
    /// `refused_unknown`, `applied`.
    pub peers: Vec<(DeviceId, String)>,
    /// `done`, or `old_id_not_purged` when the wipe failed.
    pub wipe: String,
    /// The grants superseded.
    pub grants: Vec<RecordGrant>,
}

impl Shared {
    /// `grant issue` and any change of a grant (a narrowing, a renewal) are
    /// refused with `rotation_under_way` while B's own key change has
    /// serving stopped (from step 3a until step 8 reopens it), and for a
    /// peer whose grant is still owed its re-issue. `grant revoke` is never
    /// refused here. An unreadable key change record refuses (fail closed).
    ///
    /// # Errors
    ///
    /// `rotation_under_way`, or `rotation_unreadable`.
    pub(super) fn rotation_refuse_grant_change(&self, peer: &DeviceId) -> Result<(), DaemonError> {
        let st = load(&self.sealer.wire).map_err(|e| refused("rotation_unreadable", e))?;
        let Some(st) = st else {
            return Ok(());
        };
        if st.wrap.serving_stopped
            || st
                .wrap
                .journal
                .iter()
                .any(|r| &r.peer == peer && r.status == JournalStatus::Owed)
        {
            return Err(refused(
                "rotation_under_way",
                "this computer is changing its device key, so no grant is issued or changed until it has finished; revoking a grant still works",
            ));
        }
        Ok(())
    }

    /// `grant revoke` for `peer` between 6a and the re-issue (S-7b): the
    /// grant the old key signed is already revoked, so its `owed` journal
    /// row becomes `dropped` (it is never re-issued, and nothing is signed
    /// with the new key for it) and the revoked grant is the answer. `None`
    /// when no owed row stands for the peer's current grant: the revoke is
    /// the normal one.
    ///
    /// # Errors
    ///
    /// The rows or the grant cannot be read.
    pub(super) async fn rotation_revoke_owed(
        &self,
        peer: &DeviceId,
    ) -> Result<Option<Grant>, DaemonError> {
        let io = |e: String| refused("rotation_unreadable", e);
        // A look without the lock: with nothing owed for this peer (no key
        // change, the usual case) the revoke is the normal one and must not
        // queue behind another grant operation.
        let owed = load(&self.sealer.wire).map_err(io)?.is_some_and(|st| {
            st.wrap
                .journal
                .iter()
                .any(|r| &r.peer == peer && r.status == JournalStatus::Owed)
        });
        if !owed {
            return Ok(None);
        }
        // Under `grant_ops`, as the re-issue is: a re-issue that is
        // publishing finishes first and the revoke then revokes what it
        // issued, never the other way round (SF-5). Read again under it.
        let _ops = GrantOps::new(self.grant_ops.lock().await);
        let Some(st) = load(&self.sealer.wire).map_err(io)? else {
            return Ok(None);
        };
        let Ok(Ok(Some(current))) = self.current_grant(peer) else {
            return Ok(None);
        };
        let Some(row) = st.wrap.journal.iter().find(|r| {
            &r.peer == peer
                && r.status == JournalStatus::Owed
                && r.old_grant == current.grant_id.as_str()
        }) else {
            return Ok(None);
        };
        let old = row.old_grant.clone();
        // Only the superseded revision counts: a current grant that is
        // still active is the normal revoke's.
        if current.status != GrantStatus::Revoked {
            return Ok(None);
        }
        self.rotation_update(|_c, w, _p| {
            for r in &mut w.journal {
                if r.old_grant == old && r.status == JournalStatus::Owed {
                    r.status = JournalStatus::Dropped;
                }
            }
            Ok(((), true))
        })
        .map_err(io)?;
        batonly_core::elog!(
            "batonly-connector: {peer}'s grant was revoked during the device key change: it is not re-issued"
        );
        Ok(Some(current))
    }

    /// Step 6a: supersede every grant that is not revoked with the old key.
    /// `Ok(true)`: done, `supersede_done` is recorded. `Ok(false)`: a lock is
    /// busy (a pairing session runs); nothing irreversible was done and the
    /// next tick tries again.
    ///
    /// # Errors
    ///
    /// The rows, the key store or the grant store cannot be read or written,
    /// or a task is still open under a grant (nothing is half-done: a repeat
    /// finishes what is missing).
    #[allow(clippy::too_many_lines)] // the journal, then each grant, in one locked pass
    pub(super) async fn rotation_supersede(&self) -> Result<bool, DaemonError> {
        let io = |e: String| refused("rotation_unreadable", e);
        // The order of every grant operation: grant_ops, then admission.
        let Ok(_pairing) = self.sealer.dir.pairing_guard() else {
            return Ok(false);
        };
        let ops = GrantOps::new(self.grant_ops.lock().await);
        let _admission = self.orch.admission_lock().await;
        let st = load(&self.sealer.wire)
            .map_err(io)?
            .ok_or_else(|| refused("no_rotation", "the rotation went away"))?;
        let key = self.keys.device();
        if &key.device_id() != st.core.old() {
            return Err(refused(
                "rotation_mismatch",
                "this connector does not hold the key change's old device key; nothing was superseded",
            ));
        }
        let now = self.now();
        let grants = self.orch.store().grants().map_err(|e| io(e.to_string()))?;

        // The journal first: a kill after it and before the revisions is
        // finished by the repeat, with the same IDs.
        let mut ids: Vec<(String, String)> = Vec::new();
        for g in grants.iter().filter(|g| g.status == GrantStatus::Active) {
            ids.push((g.grant_id.as_str().to_owned(), crate::ids::new_id()));
        }
        self.rotation_update(|core, w, _p| {
            let mut changed = false;
            for g in grants.iter().filter(|g| g.status == GrantStatus::Active) {
                let old = g.grant_id.as_str();
                if g.expires_at.is_some() && g.is_expired_at(now) {
                    if !w.superseded_expired.iter().any(|x| x == old) {
                        w.superseded_expired.push(old.to_owned());
                        changed = true;
                    }
                    if !w.superseded_expired_by.contains_key(old) {
                        w.superseded_expired_by
                            .insert(old.to_owned(), g.requester.clone());
                        changed = true;
                    }
                    continue;
                }
                if w.journal.iter().any(|r| r.old_grant == old) {
                    continue;
                }
                let new = ids
                    .iter()
                    .find(|(o, _)| o == old)
                    .map(|(_, n)| n.clone())
                    .unwrap_or_default();
                // A peer excluded before its notice was ever queued is not
                // waited for, and nothing is re-issued to it.
                let never_told = core.excluded().contains(&g.requester)
                    && !core.peers().get(&g.requester).is_some_and(|p| p.queued);
                w.journal.push(JournalRow {
                    error: None,
                    peer: g.requester.clone(),
                    old_grant: old.to_owned(),
                    new_grant: new,
                    status: if never_told {
                        JournalStatus::Dropped
                    } else {
                        JournalStatus::Owed
                    },
                });
                changed = true;
            }
            Ok(((), changed))
        })
        .map_err(io)?;
        self.rotation_point("rotation_supersede_journal").await;

        // The grants. A grant already revoked by an earlier run is skipped,
        // but its record is written if it is missing.
        let wrap = load(&self.sealer.wire).map_err(io)?.map(|l| l.wrap);
        let wrap = wrap.ok_or_else(|| refused("no_rotation", "the rotation went away"))?;
        for g in &grants {
            let old = g.grant_id.as_str();
            let row = wrap.journal.iter().find(|r| r.old_grant == old);
            let ours = row.is_some() || wrap.superseded_expired.iter().any(|x| x == old);
            if g.status == GrantStatus::Revoked && !ours {
                continue;
            }
            let replaced_by = row
                .filter(|r| r.status != JournalStatus::Dropped)
                .map(|r| r.new_grant.as_str());
            let revoked = if g.status == GrantStatus::Revoked {
                g.clone()
            } else {
                if !self
                    .orch
                    .store()
                    .open_tasks_for_grant(&g.grant_id)
                    .map_err(|e| io(e.to_string()))?
                    .is_empty()
                {
                    return Err(refused(
                        "rotation_tasks_open",
                        "a task is still open under a grant; serving was stopped, so it is ended first",
                    ));
                }
                plan_revocation(g, &[], PROVIDER_KEY_ROTATED, now, key.signing_key())
                    .map_err(|e| refused("rotation_failed", e.to_string()))?
                    .revoked
            };
            self.orch
                .supersede_store(&revoked)
                .map_err(|e| io(e.to_string()))?;
            self.rotation_point("rotation_supersede_grant_revoked")
                .await;
            self.orch
                .supersede_audit(&revoked, replaced_by)
                .map_err(|e| io(e.to_string()))?;
            // The requester's copies are held, so the sweep does not end
            // them as those of a revoked grant before the re-issue
            // reattaches them. The runtime token is not touched.
            if row.is_some()
                && let Some(c) = &self.copies
            {
                c.hold(&ops, &g.requester).await;
            }
        }
        self.rotation_update(|_c, w, _p| {
            w.supersede_done = true;
            Ok(((), true))
        })
        .map_err(io)?;
        self.rotation_point("rotation_supersede_done").await;
        Ok(true)
    }

    /// R2-7: `peer` is gone (unpaired by B or by A, or its key moved by its
    /// own key change, and its pin is forgotten): its `owed` journal row is
    /// `dropped`, so step 8 never re-issues a grant to a device that is
    /// gone. Nothing without a key change.
    pub(super) fn rotation_journal_drop(&self, peer: &DeviceId) {
        let r = self.rotation_update(|_c, w, _p| {
            let mut changed = false;
            for row in &mut w.journal {
                if &row.peer == peer && row.status == JournalStatus::Owed {
                    row.status = JournalStatus::Dropped;
                    changed = true;
                }
            }
            Ok(((), changed))
        });
        if let Err(e) = r {
            batonly_core::elog!("batonly-connector: key change: {e}");
        }
    }
}

impl Shared {
    /// Step 8, the part that runs before anything else (before the relay
    /// loop, the inbox and admission start): on the first start under the
    /// new key, what the old key sealed is dropped (the wire outbox, the
    /// orchestrator's queued payloads of tasks admitted under the old
    /// identity, and the inbox payloads received under it and not acted
    /// on), each peer's sequence numbers start at 1 and each peer is
    /// recorded as already sent the new encryption key (the notice carried
    /// it). Done once. Nothing without a promoted key change.
    pub(super) fn rotation_cleanup_at_start(&self) {
        let wire = &self.sealer.wire;
        let r = (|| -> Result<(), String> {
            let Some(st) = load(wire)? else {
                return Ok(());
            };
            if &self.keys.device_id() != st.core.new_id() || st.wrap.step8_cleaned {
                return Ok(());
            }
            let now = self.now();
            let mut peers: std::collections::BTreeSet<DeviceId> =
                self.sealer.peer_ids().into_iter().collect();
            peers.extend(st.core.peers().keys().cloned());
            peers.extend(st.wrap.journal.iter().map(|r| r.peer.clone()));
            let mut dropped = Dropped {
                outbox: 0,
                orchestrator: 0,
                inbox: 0,
            };
            for p in &peers {
                dropped.outbox += wire.drop_unpushed(p, now).map_err(|e| e.to_string())?;
                wire.reset_seq_out(p).map_err(|e| e.to_string())?;
                if self.sealer.peer(p).is_some() {
                    self.sealer.mark_enc_key_sent(p);
                }
            }
            dropped.orchestrator = self
                .orch
                .store()
                .clear_outbound()
                .map_err(|e| e.to_string())?;
            // R2-7: a revocation committed before the key changed and not
            // finished is finished here, locally, without sending.
            self.orch
                .finish_pending_revocations_locally()
                .map_err(|e| e.to_string())?;
            for row in wire.pending_inbox().map_err(|e| e.to_string())? {
                wire.finish_inbox(row.n, now).map_err(|e| e.to_string())?;
                dropped.inbox += 1;
            }
            self.rotation_update(|_c, w, _p| {
                w.step8_cleaned = true;
                w.step8_dropped = Some(dropped);
                Ok(((), true))
            })?;
            batonly_core::elog!(
                "batonly-connector: started on the new device key: what the old key sealed was dropped"
            );
            Ok(())
        })();
        if let Err(e) = r {
            batonly_core::elog!("batonly-connector: key change: {e}");
        }
    }

    /// Step 8, the rest, on the key change task of the process that holds
    /// the new key: the re-issue of every owed grant (by its pre-allocated
    /// ID), the device-level record, and the reopening of serving.
    pub(super) async fn rotation_step8_tick(&self) {
        let st = match load(&self.sealer.wire) {
            Ok(Some(st)) => st,
            Ok(None) => return,
            Err(e) => {
                batonly_core::elog!("batonly-connector: key change: {e}");
                return;
            }
        };
        if &self.keys.device_id() != st.core.new_id() || !st.wrap.step8_cleaned {
            return;
        }
        let r = {
            let _run = self.rotation_run.lock().await;
            self.rotation_step8().await
        };
        if let Err(e) = r {
            let text = e.to_string();
            let mut last = super::lock(&self.rotation_error);
            if last.as_deref() != Some(text.as_str()) {
                batonly_core::elog!("batonly-connector: key change: {text}");
                *last = Some(text);
            }
        }
    }

    #[allow(clippy::too_many_lines)] // the rows, the record, serving: one pass
    async fn rotation_step8(&self) -> Result<(), DaemonError> {
        let io = |e: String| refused("rotation_unreadable", e);
        let st = load(&self.sealer.wire)
            .map_err(io)?
            .ok_or_else(|| refused("no_rotation", "the rotation went away"))?;
        let at = st.core.at().unix_millis();
        let old_dev = st.core.old().to_string();
        for row in st
            .wrap
            .journal
            .iter()
            .filter(|r| r.status == JournalStatus::Owed)
        {
            let outcome = self.rotation_reissue_row(row, &old_dev, at).await;
            let (status, error) = match outcome {
                Ok(s) => (s, None),
                Err(e) => (JournalStatus::Owed, Some(e.to_string())),
            };
            self.rotation_update(|_c, w, _p| {
                let mut changed = false;
                for r in &mut w.journal {
                    // A peer that went away meanwhile is dropped, not
                    // overwritten by an old read.
                    if r.old_grant == row.old_grant && r.status == JournalStatus::Owed {
                        if r.status != status || r.error != error {
                            changed = true;
                        }
                        r.status = status;
                        r.error.clone_from(&error);
                    }
                }
                Ok(((), changed))
            })
            .map_err(io)?;
        }
        self.rotation_write_record()?;
        // Serving reopens only with no task of the old identity open and no
        // grant that is not revoked naming another provider (the guard): a
        // row that is still owed does not hold it (its grant is revoked).
        let open = self
            .orch
            .store()
            .open_tasks()
            .map_err(|e| io(e.to_string()))?;
        let foreign = self
            .orch
            .store()
            .grants()
            .map_err(|e| io(e.to_string()))?
            .iter()
            .any(|g| g.status != GrantStatus::Revoked && g.provider != self.signing_device());
        let stopped = load(&self.sealer.wire)
            .map_err(io)?
            .is_some_and(|l| l.wrap.serving_stopped);
        if stopped && open.is_empty() && !foreign {
            let admission = self.orch.admission_lock().await;
            self.rotation_update(|_c, w, _p| {
                w.serving_stopped = false;
                Ok(((), true))
            })
            .map_err(io)?;
            self.orch.set_rotation_stopped(false);
            drop(admission);
            batonly_core::elog!(
                "batonly-connector: key change finished its start: serving is open"
            );
        }
        Ok(())
    }

    /// Re-issue the grant of one owed row under the new key.
    #[allow(clippy::too_many_lines)] // the checks, in the order they run, then the publish
    async fn rotation_reissue_row(
        &self,
        row: &JournalRow,
        old_dev: &str,
        at: i64,
    ) -> Result<JournalStatus, DaemonError> {
        let bad = |what: &str| refused("rotation_unreadable", format!("the journal's {what}"));
        let old_id: Uuid7 = row.old_grant.parse().map_err(|_| bad("old grant ID"))?;
        let new_id: Uuid7 = row.new_grant.parse().map_err(|_| bad("new grant ID"))?;
        let store = self.orch.store();
        // Already issued by an earlier run (a kill after the publish): the
        // pre-allocated ID makes it once.
        if store
            .grant(&new_id)
            .map_err(|e| refused("rotation_unreadable", e.to_string()))?
            .is_some()
        {
            // A kill between the publish and the carry left A's contexts on
            // the old grant: carried now (idempotent).
            store
                .carry_contexts(&old_id, &new_id)
                .map_err(|e| refused("rotation_unreadable", e.to_string()))?;
            // A kill between the store and the queue left `grant.issue`
            // unsent (#980): queued now unless its row is there.
            self.orch
                .resume_grant_issue(&new_id)
                .await
                .map_err(|e| refused("rotation_unreadable", e.to_string()))?;
            return Ok(JournalStatus::Issued);
        }
        let Some(old) = store
            .grant(&old_id)
            .map_err(|e| refused("rotation_unreadable", e.to_string()))?
        else {
            return Ok(JournalStatus::Dropped);
        };
        // An old grant that ran out while the row waited is never
        // re-issued (L2).
        if old.is_expired_at(self.now()) {
            return Ok(JournalStatus::Dropped);
        }
        let peer = &row.peer;
        self.reload_peers_for(peer);
        if self.sealer.peer(peer).is_none() {
            return Err(refused(
                "rotation_peer_unavailable",
                "the peer is not paired",
            ));
        }
        // What this re-issue began under (5a): a revoke or an unpair that
        // commits after this makes it lose, inside `publish_grant`'s guard.
        let baseline = super::IssueStamp {
            epoch: self.peer_epoch(peer),
            replay_from_ms: None,
        };
        // The model check may fetch: before `grant_ops`.
        let model_check = if super::has_mode2(&old) {
            self.mode2_model_check().await
        } else {
            None
        };
        self.rotation_point("rotation_reissue_checked").await;
        let ops = GrantOps::new(self.grant_ops.lock().await);
        // The row is read again now that nothing else can change it: a
        // `grant revoke` that dropped it while this waited (the model check,
        // the lock) is not undone by a grant issued anyway (SF-5).
        let still_owed = load(&self.sealer.wire)
            .map_err(|e| refused("rotation_unreadable", e))?
            .is_some_and(|l| {
                l.wrap
                    .journal
                    .iter()
                    .any(|r| r.old_grant == row.old_grant && r.status == JournalStatus::Owed)
            });
        if !still_owed {
            return Ok(JournalStatus::Dropped);
        }
        self.rotation_point("rotation_reissue_reread").await;
        // Checked again under `grant_ops`, as a grant issue does, for the
        // typed refusals; the guard inside `publish_grant` (epoch, paired,
        // unpairing, pending revocation, in the admission-lock section
        // before the store write) is what stops a grant a revoke or an
        // unpairing overtook, and undoes what it did.
        self.reload_peers_for(peer);
        match self.sealer.peer(peer) {
            None => return Err(DaemonError::UnknownPeer(peer.clone())),
            Some(r) if r.enc_key_invalid() => return Err(self.key_invalid_error(peer)),
            Some(_) if super::peers::unpairing_pending(&self.sealer.wire, peer) => {
                return Err(DaemonError::Peer(super::peers::unpairing_refusal(
                    &self.sealer.wire,
                    peer,
                )));
            }
            Some(_) => {}
        }
        if self.sealer.unverified(peer) {
            return Err(DaemonError::Peer(format!(
                "{peer} is unverified (its safety code check failed or did not finish, or its device key changed); the grant waits until it is re-verified"
            )));
        }
        let was = old.clone();
        let mut g = old;
        g.grant_id = new_id.clone();
        g.revision = 1;
        g.status = GrantStatus::Active;
        g.provider = self.signing_device();
        g.issued_at = self.now();
        // A grant never promises a mode this connector can no longer serve
        // (the sandbox config may have gone since): refused before it is
        // signed, the row owed.
        if let Some(why) = super::mode3_not_ready(&g, &self.mode3_sandboxes) {
            return Err(DaemonError::Grant(why));
        }
        let g = g
            .sign(self.keys.device().signing_key())
            .map_err(|e| DaemonError::Grant(e.to_string()))?;
        // The same requester: its own old grant does not count as another's.
        let published = self
            .publish_grant(
                &ops,
                peer,
                g,
                &[],
                Some(peer),
                super::IssueRun::new(model_check, baseline).replacing(Replacing {
                    grant: row.old_grant.clone(),
                    device: old_dev.to_owned(),
                    at,
                }),
            )
            .await?;
        // Item 865: the owner's key change keeps a grant at admission
        // following the switches.
        self.carry_switch_mark(&was, &published);
        self.rotation_point("rotation_reissue_published").await;
        // The conversations carry on under the new grant.
        store
            .carry_contexts(&old_id, &new_id)
            .map_err(|e| refused("rotation_unreadable", e.to_string()))?;
        Ok(JournalStatus::Issued)
    }

    /// The device-level record, from the core state and the journal, kept in
    /// the wrapper (it outlives the core row, which a new key change
    /// replaces).
    pub(super) fn rotation_write_record(&self) -> Result<(), DaemonError> {
        self.rotation_update(|core, w, _p| {
            let peers = core
                .peers()
                .iter()
                .map(|(p, prog)| {
                    let o = if core.excluded().contains(p) {
                        "excluded"
                    } else if core.applied(p) {
                        "applied"
                    } else if prog.accepted {
                        "accepted"
                    } else if prog.old_id_refused_unknown {
                        "refused_unknown"
                    } else {
                        "queued"
                    };
                    (p.clone(), o.to_owned())
                })
                .collect();
            let mut grants: Vec<RecordGrant> = w
                .journal
                .iter()
                .map(|r| RecordGrant {
                    peer: r.peer.clone(),
                    old: r.old_grant.clone(),
                    new: r.new_grant.clone(),
                    outcome: match r.status {
                        JournalStatus::Owed => "owed",
                        JournalStatus::Issued => "issued",
                        JournalStatus::Dropped => "dropped",
                    }
                    .to_owned(),
                })
                .collect();
            grants.extend(w.superseded_expired.iter().map(|g| {
                RecordGrant {
                    // The requester kept with the grant, else the stored grant's;
                    // B's own old ID only when neither is there.
                    peer: w
                        .superseded_expired_by
                        .get(g)
                        .cloned()
                        .or_else(|| {
                            let id: Uuid7 = g.parse().ok()?;
                            self.orch
                                .store()
                                .grant(&id)
                                .ok()
                                .flatten()
                                .map(|x| x.requester)
                        })
                        .unwrap_or_else(|| core.old().clone()),
                    old: g.clone(),
                    new: String::new(),
                    outcome: "expired".to_owned(),
                }
            }));
            let rec = DeviceRecord {
                old: core.old().clone(),
                new: core.new_id().clone(),
                at: core.at().unix_millis(),
                confirmed_by: w.confirmed_by.clone(),
                peers,
                // This key change's own old ID: IDs left by earlier ones
                // are `RotationStatus::old_id_not_purged`'s, not this record's.
                wipe: if w.not_purged.contains(core.old()) {
                    "old_id_not_purged".to_owned()
                } else {
                    "done".to_owned()
                },
                grants,
            };
            let changed = w.device_record.as_ref() != Some(&rec);
            w.device_record = Some(rec);
            Ok(((), changed))
        })
        .map(|_| ())
        .map_err(|e| refused("rotation_unreadable", e))
    }
}
