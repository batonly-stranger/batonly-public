//! Resubmitting an interrupted task (task-lifecycle.md § Resubmission).
//!
//! **By A.** [`Requester::resubmit_task_minting`] sends a new attempt of a
//! task B ended `FAILED` with `resubmittable: true`: the same `contextId`,
//! `referenceTaskIds: [old]`, the original text and files (uploaded again,
//! because A deletes its uploads once a task ends), and a sidecar with only
//! `resubmit_of` and, for Mode 2, a fresh key. B works out the new
//! attempt's caps from what earlier attempts consumed. An attempt B's
//! connector could not take at all (`connector_fault`, no task on B) goes
//! out again the same way: a first attempt as a new task, a resubmission
//! as a resubmission of its predecessor.
//!
//! **By B's connector.** An automatic resubmission arrives as the old
//! task's `FAILED` event with `resubmitted_as`, then events for a task A
//! never sent, whose metadata carries `resubmit_of`. The first of those
//! creates the new attempt's local task ([`Requester::seed_resubmission`]),
//! only if the old task is a resubmittable failure with no newer attempt
//! yet and the grant allows that many automatic attempts. B's caps for it
//! are never above the old attempt's.
//!
//! Either way the new attempt's `resubmit_of` is the old attempt's local
//! ID, and the old attempt is marked `resubmitted`. A task that has a newer
//! attempt is never resubmitted again, even if marking it failed, unless
//! every newer attempt is REJECTED or undelivered: B keeps the task
//! resubmittable then (#139), so every commit that stores a newer attempt
//! also sets `resubmitted` to match ([`relink_predecessor`]).

use batonly_core::a2a::{Credential, TaskSidecar};
use batonly_core::grant::{Caps, Grant, GrantStatus};
use batonly_core::types::{DeviceId, Usd};
use serde_json::{Map, Value};

use super::{Requester, Result, SendTask, invalid, new_uuid, now, now_ms};
use crate::blobs::SentFile;
use crate::model::{DeliveryState, DisplayStatus, Speaker, TaskState, TaskView, TimelineEntry};

/// Attempts per resubmission chain, the first included
/// (task-lifecycle.md § On restart): B's limit, which A applies to its own
/// resubmissions too ([`attempts_used_up`]).
const MAX_ATTEMPTS: usize = 4;
/// Most `resubmit_of` links [`Requester::remaining_caps`] follows.
pub(super) const CHAIN_WALK_LIMIT: usize = 64;
/// Most attempts off the chain [`Requester::remaining_caps`] and
/// [`spend_used_up`] look at. Past it nothing is left: a tree that large is
/// corrupt, and no attempt of it is dropped from the count unseen.
const TREE_WALK_LIMIT: usize = CHAIN_WALK_LIMIT * 4;

/// What [`Requester::tree_budget_pico`] found.
pub(super) enum TreeBudget {
    /// What the tree leaves a renewal, in picodollars.
    Left(u128),
    /// The attempt names a parent whose task record is gone: no key.
    ParentGone,
}

/// A resubmission: the new attempt, and the old one as now stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resubmitted {
    /// The new attempt.
    pub task: TaskView,
    /// The attempt it resubmits, marked `resubmitted`.
    pub old: TaskView,
}

/// How a resubmittable task goes out again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// B has the task: a `SendMessage` with `resubmit_of` naming it.
    OnB,
    /// A first attempt B's connector never took: a new task.
    Again,
    /// A resubmission B's connector never took: its predecessor is
    /// resubmitted again.
    Retry,
}

/// What an event for an unknown task does ([`Requester::seed_resubmission`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Seed {
    /// Nothing: not a resubmission A follows.
    Ignore,
    /// It is A's own resubmission, whose `SendMessage` response hasn't
    /// arrived yet: that local task.
    Adopt(String),
    /// B's automatic resubmission: a new local task.
    New(Box<TaskView>),
}

impl Requester {
    /// The task `local_id` if it can be resubmitted now, else why not. The
    /// caller uploads its files again (their paths are in `attachments`)
    /// and passes them to [`Self::resubmit_task_minting`].
    ///
    /// # Errors
    ///
    /// Not found, not resubmittable, already resubmitted, the device is
    /// not paired and verified, or the grant is gone.
    pub fn resubmit_check(&self, local_id: &str) -> Result<TaskView> {
        let old = self
            .store
            .task(local_id)?
            .ok_or_else(|| invalid("no such task"))?;
        Self::kind(&old, &self.newer_attempts(&old)?)?;
        let peer = Self::task_peer(&old)?;
        // As for a send, in any mode: nothing goes to a device that is not
        // paired and verified (a flagged pair, a key rotation waiting for
        // A's re-check), and no key is minted for it.
        self.refuse_unverified(&peer)?;
        // Already refused above on an unreadable row (`newer_attempts`), so
        // the attempt count below never undercounts either (#811).
        let tasks = self.store.tasks_all_readable()?;
        // The conversation went on without it (a follow-up was sent): a
        // resubmission would replay its prompt after the follow-up, in the
        // same session.
        if super::actions::conversation_moved_on(&tasks, &old, &peer) {
            return Err(invalid(
                "the conversation went on with a follow-up since; send what you need as a new follow-up instead",
            ));
        }
        // A task that never started behind an open earlier one would only
        // wait and time out again while the conversation is still busy.
        if old.reason.as_deref() == Some(crate::model::reason::CONTEXT_BUSY_TIMEOUT)
            && super::actions::conversation_busy(&tasks, &old, &peer)
        {
            return Err(invalid(
                "another task in this conversation hasn't ended yet; resubmit this one once it has",
            ));
        }
        // B refuses another attempt past its limit.
        if attempts_used_up(&tasks, &old) {
            return Err(invalid(format!(
                "this task already ran {MAX_ATTEMPTS} times, the most B allows; send it again as a new task instead"
            )));
        }
        let grant = self.grant(&peer)?.ok_or_else(|| {
            invalid(super::mode3::ask_for_grant(
                "this device no longer has a grant from that peer",
                old.mode == 3,
                true,
            ))
        })?;
        if grant.status == GrantStatus::Revoked {
            return Err(invalid(super::mode3::ask_for_grant(
                "the grant from that peer was revoked",
                old.mode == 3,
                true,
            )));
        }
        if grant.is_expired_at(now()) {
            return Err(invalid(super::mode3::ask_for_grant(
                "the grant from that peer has expired",
                old.mode == 3,
                true,
            )));
        }
        let agent = agent_of(&old);
        let Some(shared) = grant.agent(agent) else {
            return Err(invalid(super::mode3::ask_for_grant(
                &format!("the grant no longer shares agent {agent}"),
                old.mode == 3,
                false,
            )));
        };
        // A Mode 3 task is resubmitted only between own devices, whatever
        // the grant says of the mode: checked here, before a key is minted
        // for the new attempt.
        if old.mode == 3 {
            self.mode3_send_allowed(&peer, agent)?;
        }
        // The new attempt goes in the old one's mode: not one the grant
        // dropped since (checked before any key is minted).
        // A free task (sent without a key to an agent that has no Mode 1)
        // is not a mode the grant lists; its new attempt is admitted like
        // a new free task, so it needs a free unit (starter-tasks.md § 4.6)
        // and says so, with nothing changed, when there is none.
        let free = old.mode == 1
            && self.starter_sent_of(&old.local_id).is_some()
            && super::starter::is_candidate(shared, batonly_core::types::Mode::BHosts);
        if free {
            self.starter_unit_left(&peer, agent)?;
        } else if !super::own_caps::mode_allowed(shared, old.mode) {
            return Err(super::own_caps::mode_not_allowed(old.mode));
        }
        Ok(old)
    }

    /// The resubmission chain that ends at `t` ([`Self::chain_of`]), and
    /// with each of its attempts the attempts of it that B rejected or
    /// never took ([`rejected`], [`undelivered`]): they are not on the way
    /// back from `t`, but B received their keys all the same (it may have
    /// run an attempt it reported as rejected, #150). What is counted
    /// once per chain (renewals, a `missing` renewal at B's word) counts
    /// over these too, as their spend does ([`Self::remaining_caps`]);
    /// otherwise B could reject an attempt and be counted afresh on A's
    /// next one. Each attempt once.
    pub(super) fn chain_with_siblings(&self, t: &TaskView) -> Result<Vec<TaskView>> {
        let mut all = self.chain_of(t)?;
        let on_chain = all.len();
        for i in 0..on_chain {
            for sibling in self.newer_attempts(&all[i])? {
                if (rejected(&sibling) || undelivered(&sibling))
                    && all.iter().all(|a| a.local_id != sibling.local_id)
                {
                    all.push(sibling);
                }
            }
        }
        Ok(all)
    }

    /// The attempts that name `old` in `resubmit_of`.
    pub(super) fn newer_attempts(&self, old: &TaskView) -> Result<Vec<TaskView>> {
        // An attempt that can't be read is not known to be absent: its
        // spend and its link would go uncounted (#811).
        Ok(self
            .store
            .tasks_all_readable()?
            .into_iter()
            .filter(|t| t.resubmit_of.as_deref() == Some(old.local_id.as_str()))
            .collect())
    }

    /// How `old` goes out again, given `newer`, the attempts that name it.
    /// A task with a newer attempt is resubmitted again only when every
    /// one of them was rejected (B's connector refused it, and B keeps the
    /// old task resubmittable, #139) or never reached B (`undelivered`); a
    /// rejected one's spend still counts ([`Self::remaining_caps`]).
    /// Whether [`Self::kind`] lets `old` go out again (for tests outside
    /// this module).
    #[cfg(test)]
    pub(super) fn may_resubmit(old: &TaskView, newer: &[TaskView]) -> bool {
        Self::kind(old, newer).is_ok()
    }

    fn kind(old: &TaskView, newer: &[TaskView]) -> Result<Kind> {
        if (old.resubmitted || !newer.is_empty()) && !all_rejected(newer) {
            return Err(invalid("this task was already resubmitted"));
        }
        if old.resubmittable != Some(true) {
            return Err(invalid("B did not mark this task as one to resubmit"));
        }
        match (old.state, old.task_id.is_some()) {
            (Some(TaskState::Failed), true) => Ok(Kind::OnB),
            (None, _) if old.reason.as_deref() == Some(crate::model::reason::CONNECTOR_FAULT) => {
                Ok(if old.resubmit_of.is_some() {
                    Kind::Retry
                } else {
                    Kind::Again
                })
            }
            _ => Err(invalid("only a failed task can be resubmitted")),
        }
    }

    /// B's ID of the task a resubmission of `old` names in `resubmit_of`.
    fn b_task_for(&self, old: &TaskView, kind: Kind) -> Result<String> {
        let named = match kind {
            Kind::OnB => old.task_id.clone(),
            Kind::Retry => match &old.resubmit_of {
                Some(p) => self.store.task(p)?.and_then(|t| t.task_id),
                None => None,
            },
            Kind::Again => None,
        };
        named.ok_or_else(|| invalid("B never named the task to resubmit"))
    }

    /// [`Self::resubmit_task_minting`] for a task that needs no key (not
    /// Mode 2): it only queues, so it works offline.
    ///
    /// # Errors
    ///
    /// As [`Self::resubmit_task_minting`]; a Mode 2 task.
    pub fn resubmit_task(&mut self, local_id: &str, files: Vec<SentFile>) -> Result<Resubmitted> {
        let old = self.resubmit_check(local_id)?;
        // A mode A pays for (2, and 3 on the same credential) needs a key.
        if super::own_caps::a_pays_mode(old.mode) {
            return Err(invalid(format!(
                "mode {} needs a new model key: resubmit it with a key provider set up",
                old.mode
            )));
        }
        check_same_files(&old, &files)?;
        let peer = Self::task_peer(&old)?;
        let task = match Self::kind(&old, &self.newer_attempts(&old)?)? {
            Kind::Again => {
                let req = SendTask {
                    card: self.card_of(&old.local_id)?,
                    ..again(&old, files)
                };
                self.send_task(&peer, &req)?
            }
            k => {
                let named = self.b_task_for(&old, k)?;
                self.resubmit_on_b(&peer, &old, &named, &files, None, old.caps.clone())?
            }
        };
        Ok(self.link(old, task))
    }

    /// Resubmit `local_id` with `files`, the original attachments uploaded
    /// again (same names, sizes and contents, in order). For Mode 2 a new
    /// key is minted first, capped at what the old attempt left of its
    /// spend cap.
    ///
    /// # Errors
    ///
    /// As [`Self::resubmit_check`]; the files don't match; Mode 2 without
    /// a credential provider, with nothing left to spend or no way to tell
    /// what was spent, or a failed mint; or the store fails.
    pub async fn resubmit_task_minting(
        &mut self,
        local_id: &str,
        files: Vec<SentFile>,
    ) -> Result<Resubmitted> {
        let old = self.resubmit_check(local_id)?;
        if !super::own_caps::a_pays_mode(old.mode) {
            return self.resubmit_task(local_id, files);
        }
        check_same_files(&old, &files)?;
        let peer = Self::task_peer(&old)?;
        let kind = Self::kind(&old, &self.newer_attempts(&old)?)?;
        let provider = self.credentials.clone().ok_or_else(|| {
            invalid("mode 2 needs a model key provider (an OpenRouter management key)")
        })?;
        // Every kind is capped at what is left: B received the old
        // attempt's key even when it said it never took the task (#150).
        let caps = self.remaining_caps(&provider, &old, None).await?;
        let limit = caps
            .spend_usd
            .clone()
            .filter(super::mode2::mintable)
            .ok_or_else(|| {
                invalid("the task's spend cap is used up; nothing is left to resubmit with")
            })?;
        if kind == Kind::Again {
            let req = SendTask {
                caps,
                ..again(&old, files)
            };
            let task = self.send_task_minting(&peer, &req).await?;
            return Ok(self.link(old, task));
        }
        let named = self.b_task_for(&old, kind)?;
        // A Mode 3 resubmission: A's approval and the battery question
        // before the key is minted, as for a send (R2).
        if old.mode == 3 {
            self.check_mode3_resubmit(&peer, &old)?;
        }
        // The new attempt keeps the first attempt's start (task-lifecycle.md
        // § Resubmission), so once a start is known its wall clock ends at
        // that start plus the cap, and the key lives no longer than that
        // plus the grace (#612). The end is the new attempt's own, as it
        // will be read later: its start is the raw one it inherits, not
        // `old`'s start held to old's arrival plus the delivery allowance,
        // which would cut the key short after a start reported late; its
        // cap is the tighter of A's own and the one B named for `old` (B's
        // connector ends the task at that one). With no start known the
        // attempt counts from its own arrival, which the key's own life
        // already covers.
        let ends = old.wall_clock_started_at.is_some().then(|| {
            let mut attempt = next_attempt(&old);
            attempt.b_caps.clone_from(&old.b_caps);
            attempt.created_at = crate::clock::rfc3339(now_ms());
            super::mode2::wall_clock_end_ms(&attempt)
        });
        let message_id = new_uuid()?;
        let cred = self
            .mint_for(
                &provider,
                &message_id,
                &peer,
                &limit,
                &caps,
                false,
                false,
                ends,
            )
            .await?;
        let cid = cred.credential_id.as_str().to_owned();
        match self.resubmit_on_b(&peer, &old, &named, &files, Some((message_id, cred)), caps) {
            Ok(task) => Ok(self.link(old, task)),
            Err(e) => {
                self.abandon_key(&cid).await;
                Err(e)
            }
        }
    }

    /// Queue a new attempt of `old`, resubmitting B's task `named`.
    fn resubmit_on_b(
        &mut self,
        peer: &DeviceId,
        old: &TaskView,
        named: &str,
        files: &[SentFile],
        mode2: Option<(String, Credential)>,
        caps: Caps,
    ) -> Result<TaskView> {
        let agent = agent_of(old).to_owned();
        if !files.is_empty() {
            self.check_files(peer, &agent, files)?;
        }
        let (message_id, credential) = match mode2 {
            Some((m, c)) => (m, Some(c)),
            None if super::own_caps::a_pays_mode(old.mode) => {
                return Err(invalid(format!("mode {} needs a new model key", old.mode)));
            }
            None => (new_uuid()?, None),
        };
        // Only `resubmit_of` and a Mode 2 key: B takes the rest from the
        // old attempt, and works out the caps left.
        let sidecar = TaskSidecar {
            grant_id: None,
            grant_revision: None,
            agent_id: None,
            skill_id: None,
            mode: None,
            caps: None,
            credential,
            mode3: None,
            resubmit_of: Some(named.to_owned()),
            card: None,
        };
        // B keeps the old attempt's sandbox block: so does A, for the new
        // attempt (its approval was checked before the key was minted).
        let mut extra: Vec<(String, String)> = if old.mode == 3 {
            crate::mode3::record::sent(&self.store, &old.local_id)?
                .iter()
                .map(|b| b.row(&message_id))
                .collect()
        } else {
            Vec::new()
        };
        // A new attempt of a free task is a free task too: A's own record,
        // so B's `starter_used_up` for it is noted and its label is gated.
        if old.mode == 1
            && self.starter_sent_of(&old.local_id).is_some()
            && let Some((of, rev)) = self.starter_facts(peer, &agent)?
        {
            extra.push(super::starter::sent_row(&message_id, of, rev));
        }
        let at = crate::clock::rfc3339(now_ms());
        let view = TaskView {
            local_id: message_id,
            task_id: None,
            delivery: DeliveryState::Sending,
            caps,
            // The same files: the new uploads' references.
            attachments: old
                .attachments
                .iter()
                .zip(files)
                .map(|(a, f)| crate::model::Attachment {
                    sha256: Some(f.blob.sha256.clone()),
                    ..a.clone()
                })
                .collect(),
            trimmed: crate::bounds::Trimmed::default(),
            timeline: vec![TimelineEntry {
                at: at.clone(),
                speaker: Speaker::Me,
                text: old.prompt.clone(),
            }],
            created_at: at.clone(),
            updated_at: at,
            ..next_attempt(old)
        };
        self.queue_send(peer, view, &[named.to_owned()], files, sidecar, extra)
    }

    /// After `task` (which points at `old`) was queued: keep where its
    /// files came from, and mark `old` resubmitted. The new attempt is
    /// queued by now, so a failure here is only logged: a task with a newer
    /// attempt is never resubmitted again anyway (unless B rejects it,
    /// [`relink_predecessor`]).
    fn link(&self, mut old: TaskView, mut task: TaskView) -> Resubmitted {
        if task.attachments.len() == old.attachments.len()
            && task.attachments.iter().any(|a| a.path.is_empty())
        {
            for (n, o) in task.attachments.iter_mut().zip(&old.attachments) {
                n.path.clone_from(&o.path);
            }
            task.touch();
            if let Err(e) = self.store.put_task(&task) {
                batonly_core::elog!("batonly: keeping the files of task {}: {e}", task.local_id);
            }
        }
        old.resubmitted = true;
        old.touch();
        if let Err(e) = self.store.put_task(&old) {
            batonly_core::elog!("batonly: marking task {} resubmitted: {e}", old.local_id);
        }
        Resubmitted { task, old }
    }

    /// The caps a resubmission of the Mode 2 task `old` may still use: the
    /// spend cap left over the whole chain of attempts that ends at `old`.
    /// From the first attempt on, each attempt's cap is the smaller of its
    /// own and what earlier attempts left, minus what it spent (the larger
    /// of B's last usage record and the provider's figure for its keys).
    /// An attempt's own cap counts at no more than A's key ceiling as it
    /// is now (an ended attempt's stored cap is not lowered with the
    /// ceiling), so the new attempt's cap, and the chain's spend with it,
    /// stays within the ceiling.
    /// The whole chain counts, not only `old`: an attempt that never got a
    /// key still carries the cap B named for it, and would otherwise make
    /// A forget what the attempts before it spent (#37). `spend_usd` is
    /// `None` when nothing is left.
    ///
    /// Every attempt of the task counts, not only the chain that ends at
    /// `old` (#625): an attempt hanging off an attempt of the chain (A
    /// resubmitted a task twice, or B started an attempt while one of A's
    /// was still in flight and answered late) took its own key, and the
    /// task's spend, over all of them, stays within its cap (renewals are
    /// sized from the tree too, [`Self::tree_budget_pico`], #742). Such an
    /// attempt counts at what it spent plus what its keys that are not
    /// deleted yet may still be charged (their limits less what is noted
    /// as spent), and does not make the call wait ([`Self::tree_charge`]). `skip` is an
    /// attempt left out with what hangs off it: the one the key is for.
    pub(super) async fn remaining_caps(
        &self,
        provider: &std::sync::Arc<dyn crate::credentials::CredentialProvider>,
        old: &TaskView,
        skip: Option<&str>,
    ) -> Result<Caps> {
        // Delete the finished keys first (every earlier attempt has ended),
        // so each one's spend is final; a key still live refuses below.
        if let Err(e) = self
            .delete_released_with(std::sync::Arc::clone(provider))
            .await
        {
            batonly_core::elog!("batonly: model keys: {e}");
        }
        let ceiling = self.key_ceiling()?;
        let chain = self.chain_of(old)?;
        let all = self.store.tasks_all_readable()?;
        let mut left: Option<Option<Usd>> = None; // None: no cap seen yet
        for attempt in chain.iter().rev() {
            let spent = self.attempt_spend(provider, attempt).await?;
            // What held for the attempt: B may have set a lower cap (#230),
            // and A's ceiling may be below it since.
            if let Some(own) = attempt
                .effective_caps()
                .spend_usd
                .map(|own| ceiling.clamp_limit(&own))
            {
                let cap = match left {
                    None => Some(own),
                    Some(None) => None,
                    Some(Some(l)) => Some(if l.picodollars() <= own.picodollars() {
                        l
                    } else {
                        own
                    }),
                };
                left = Some(cap.and_then(|c| match &spent {
                    Some(s) => super::mode2::usd_minus(&c, s),
                    None => Some(c),
                }));
            }
            // Attempts of this one B rejected: B still received their keys,
            // and may have reported an attempt it ran as rejected (#150).
            // Undelivered ones too: the relay's notice is only a hint.
            for r in self
                .newer_attempts(attempt)?
                .iter()
                .filter(|t| rejected(t) || undelivered(t))
            {
                let spent = self.attempt_spend(provider, r).await?;
                if let (Some(Some(l)), Some(s)) = (&left, &spent) {
                    left = Some(super::mode2::usd_minus(l, s));
                }
            }
            // The other attempts of the task that hang off this one (and
            // what hangs off the rejected ones): the tree, not only the
            // chain.
            if let Some(Some(l)) = &left {
                let charge = self
                    .tree_charge(provider, &all, &chain, attempt, skip)
                    .await?;
                if charge > 0 {
                    left = Some(super::mode2::usd_minus(
                        l,
                        &super::mode2::usd_at_most(charge),
                    ));
                }
            }
        }
        let mut caps = old.caps.clone();
        if let Some(l) = left {
            caps.spend_usd = l;
        }
        caps.spend_usd = caps.spend_usd.map(|s| ceiling.clamp_limit(&s));
        Ok(caps)
    }

    /// What a renewal of a key of `view` may be sized from, in picodollars,
    /// before `view`'s own spend and its keys' headroom come off: `cap_pico`
    /// (the attempt's cap, at no more than the ceiling), and no more than
    /// the rest of the task's tree leaves (#742). That is what the attempt
    /// it follows and everything else under it leaves (its spend, the
    /// other attempts' and their live keys: [`Self::remaining_caps`] with
    /// `view` left out), less what the attempts that hang off `view` count
    /// for ([`Self::tree_charge`]). An attempt with nothing before it
    /// counts only the second. Attempts B rejected or never took, directly
    /// under `view`, count at their spend as in [`Self::remaining_caps`]
    /// (what hangs off them is in the second). Nothing is left past
    /// [`TREE_WALK_LIMIT`] attempts, and nothing is left for an attempt
    /// whose `resubmit_of` row is gone (as `first_key` refuses). An error
    /// means a figure is not known yet: the renewal waits. That wait has no
    /// bound of its own; it ends when the figure is known, or when the
    /// renewal window closes and the key runs out (fails closed).
    pub(super) async fn tree_budget_pico(
        &self,
        provider: &std::sync::Arc<dyn crate::credentials::CredentialProvider>,
        view: &TaskView,
        cap_pico: u128,
    ) -> Result<TreeBudget> {
        let mut budget = cap_pico;
        let parent = view
            .resubmit_of
            .as_deref()
            .map(|p| self.store.task(p))
            .transpose()?
            .flatten();
        if view.resubmit_of.is_some() && parent.is_none() {
            return Ok(TreeBudget::ParentGone);
        }
        if let Some(parent) = parent {
            let left = self
                .remaining_caps(provider, &parent, Some(&view.local_id))
                .await?;
            // `None`: nothing left of a cap that was seen.
            budget = budget.min(left.spend_usd.map_or(0, |u| u.picodollars()));
        }
        let all = self.store.tasks_all_readable()?;
        let chain = [view.clone()];
        let mut below = self.tree_charge(provider, &all, &chain, view, None).await?;
        // The rejected and undelivered attempts directly under `view`:
        // `tree_charge` counts what hangs off them, not them. B received
        // their keys. A live key of theirs makes the renewal wait.
        for r in self
            .newer_attempts(view)?
            .iter()
            .filter(|t| rejected(t) || undelivered(t))
        {
            let spent = self.attempt_spend(provider, r).await?;
            below = below.saturating_add(spent.map_or(0, |u| u.picodollars()));
        }
        Ok(TreeBudget::Left(budget.saturating_sub(below)))
    }

    /// What the attempts of the task off the chain count for, among those
    /// that hang off `parent` (an attempt of `chain`), in picodollars:
    /// every attempt under `parent` that is not on the chain, nor `skip`,
    /// nor one B rejected or never took (counted by [`Self::remaining_caps`]
    /// itself, where a live key makes it wait), and what hangs off any of
    /// them (the rejected ones' too). An attempt counts at what it spent
    /// plus what a key of it that is not deleted yet may still be charged:
    /// its limit less what is noted as spent. It does not wait (only the
    /// rejected ones directly off the chain do): a spend that can't be read counts every key at its full
    /// limit, so the sum only ever errs high; past [`TREE_WALK_LIMIT`]
    /// attempts it is the largest sum, nothing left (#625).
    pub(super) async fn tree_charge(
        &self,
        provider: &std::sync::Arc<dyn crate::credentials::CredentialProvider>,
        all: &[TaskView],
        chain: &[TaskView],
        parent: &TaskView,
        skip: Option<&str>,
    ) -> Result<u128> {
        let on_chain = |id: &str| chain.iter().any(|c| c.local_id == id);
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut total: u128 = 0;
        // (attempt, whether it is counted itself)
        let mut todo: Vec<(&TaskView, bool)> = Vec::new();
        let children = |p: &str| {
            all.iter()
                .filter(move |t| t.resubmit_of.as_deref() == Some(p))
                .collect::<Vec<_>>()
        };
        for c in children(&parent.local_id) {
            if on_chain(&c.local_id) || skip == Some(c.local_id.as_str()) {
                continue;
            }
            todo.push((c, !(rejected(c) || undelivered(c))));
        }
        while let Some((t, counted)) = todo.pop() {
            if seen.contains(t.local_id.as_str()) {
                continue;
            }
            if seen.len() >= TREE_WALK_LIMIT {
                // Too many to count: nothing is left, never a short sum.
                return Ok(u128::MAX);
            }
            seen.insert(t.local_id.as_str());
            if counted {
                total = total.saturating_add(self.tree_attempt_charge(provider, t).await?);
            }
            for c in children(&t.local_id) {
                if !on_chain(&c.local_id) && skip != Some(c.local_id.as_str()) {
                    todo.push((c, true));
                }
            }
        }
        Ok(total)
    }

    /// What the attempt `t` of a task counts for in the task's budget
    /// ([`Self::tree_charge`]), in picodollars.
    async fn tree_attempt_charge(
        &self,
        provider: &std::sync::Arc<dyn crate::credentials::CredentialProvider>,
        t: &TaskView,
    ) -> Result<u128> {
        // A key that never reached B spent nothing and is never counted.
        let keys: Vec<_> = self
            .ledger()?
            .into_iter()
            .filter(|e| e.local_id == t.local_id && !e.unsent)
            .collect();
        let spent = self.spent_by(provider, t, &keys).await?;
        let mut total = spent.usd.map_or(0, |u| u.picodollars());
        let final_record = t.usage.as_ref().is_some_and(|u| u.is_final);
        for e in &keys {
            // Still able to spend, or spent that is not known to the end:
            // what is left of its limit is still to be charged.
            let open =
                e.state != "deleted" || spent.unknown || (e.usage_usd.is_none() && !final_record);
            if !open {
                continue;
            }
            let noted = super::mode2::noted_usage(e).map_or(0, |u| u.picodollars());
            match self.full_limit(e)? {
                Some(limit) => total = total.saturating_add(limit.saturating_sub(noted)),
                // No limit on record, and no cap of its task: nothing
                // bounds it.
                None => return Ok(u128::MAX),
            }
        }
        Ok(total)
    }

    /// The resubmission chain that ends at `t`, newest first, along
    /// `resubmit_of`.
    pub(super) fn chain_of(&self, t: &TaskView) -> Result<Vec<TaskView>> {
        let mut chain = vec![t.clone()];
        // The bound only stops a corrupt `resubmit_of` cycle: real chains
        // hold at most MAX_ATTEMPTS counted attempts plus the few B never
        // took, far below it.
        while chain.len() <= CHAIN_WALK_LIMIT {
            let Some(prev) = chain
                .last()
                .and_then(|t| t.resubmit_of.clone())
                .map(|p| self.store.task(&p))
                .transpose()?
                .flatten()
            else {
                break;
            };
            chain.push(prev);
        }
        Ok(chain)
    }

    /// When the wall clock of `view`'s resubmission chain ends by A's own
    /// clock (ms): `view`'s own end
    /// ([`super::mode2::wall_clock_end_ms`]), and no later than the end of
    /// the attempt it resubmits, for as long as the attempts were started
    /// by B's connector itself (task-lifecycle.md § Resubmission: the
    /// wall clock runs from the first attempt's start). Such an attempt
    /// that reports no start would otherwise count from its own arrival,
    /// with a delivery allowance of its own, and a B that resubmits by
    /// itself would stretch how long A's keys pay. The walk ends at the
    /// newest attempt A itself sent: that send is where A's own count for
    /// it begins (an attempt B did start carries the first attempt's start
    /// in its own view).
    ///
    /// An attempt is B's own while it has no key, or when its first key
    /// answered B's request ([`super::LedgerEntry::auto_attempt_ms`]).
    pub(super) fn chain_wall_clock_end_ms(&self, view: &TaskView) -> Result<u64> {
        let ledger = self.ledger()?;
        let mut end = super::mode2::wall_clock_end_ms(view);
        let mut at = view.clone();
        for _ in 0..CHAIN_WALK_LIMIT {
            let mut keys = ledger
                .iter()
                .filter(|e| e.local_id == at.local_id && !e.unsent)
                .peekable();
            let by_b = keys.peek().is_none() || keys.any(|e| e.auto_attempt_ms.is_some());
            if !by_b {
                break;
            }
            let Some(prev) = at
                .resubmit_of
                .as_deref()
                .map(|p| self.store.task(p))
                .transpose()?
                .flatten()
            else {
                break;
            };
            end = end.min(super::mode2::wall_clock_end_ms(&prev));
            at = prev;
        }
        Ok(end)
    }

    /// What attempt `t` spent ([`Self::spent_by`] over its keys).
    ///
    /// # Errors
    ///
    /// Unknown: a key has no figure from the provider and B sent no final
    /// usage record (not zero); or the store fails.
    async fn attempt_spend(
        &self,
        provider: &std::sync::Arc<dyn crate::credentials::CredentialProvider>,
        t: &TaskView,
    ) -> Result<Option<Usd>> {
        let keys: Vec<_> = self
            .ledger()?
            .into_iter()
            .filter(|e| e.local_id == t.local_id)
            .collect();
        // A key still live can still spend: its figure isn't final, and a
        // new key next to it would let B spend both (#153).
        if keys.iter().any(|e| e.state != "deleted") {
            return Err(invalid(
                "the earlier attempt's model key is still being deleted; try again in a few minutes",
            ));
        }
        let spent = self.spent_by(provider, t, &keys).await?;
        // A key that couldn't be asked about: what it spent isn't known,
        // and nothing is offered on a figure that may be short.
        if spent.unknown {
            return Err(invalid(
                "couldn't find out what the interrupted attempt spent; try again in a few minutes",
            ));
        }
        let spent = spent.usd;
        // `spent_by` notes each key's figure. Without B's final record, a
        // key with no figure makes what was spent unknown, not zero.
        let all_noted = self
            .ledger()?
            .iter()
            .filter(|e| e.local_id == t.local_id && !e.unsent)
            .all(|e| e.usage_usd.is_some());
        let final_record = t.usage.as_ref().is_some_and(|u| u.is_final);
        if !keys.is_empty() && !all_noted && !final_record {
            return Err(invalid(
                "couldn't find out what the interrupted attempt spent; try again later",
            ));
        }
        Ok(spent)
    }

    /// The grant's `restart.auto_resubmit_max` from `peer`; 0 without a
    /// grant or under a revoked or expired one: no automatic attempt is
    /// followed then (#142, F6).
    fn auto_resubmit_max(&self, peer: &DeviceId) -> Result<u64> {
        Ok(auto_resubmit_max_of(self.grant(peer)?.as_ref()))
    }

    /// Whether B's connector may still send `t` again by itself, so A
    /// waits for that attempt, and for how much longer: `t` is an attempt
    /// B ended interrupted not long ago ([`awaits_auto_resubmit`]), no
    /// stored attempt names it yet, B's connector would take it (no files,
    /// wall clock left, at most one retry after `runtime_not_ready`), and
    /// the grant allows another automatic attempt of its chain (the limit
    /// [`plan_seed`] applies). `t` may be marked `resubmitted` already: B
    /// sends the old task's `resubmitted_as` before the new task. A
    /// follow-up in its conversation waits for it, and so does following
    /// `t` (#250).
    ///
    /// # Errors
    ///
    /// The store fails or holds an unreadable grant.
    pub fn b_may_resubmit(&self, t: &TaskView) -> Result<Option<std::time::Duration>> {
        let Ok(peer) = Self::task_peer(t) else {
            return Ok(None);
        };
        if awaits_auto_resubmit(t).is_none() {
            return Ok(None);
        }
        let auto = self.auto_resubmit_max(&peer)?;
        if auto == 0 {
            return Ok(None);
        }
        Ok(b_may_resubmit_in(&self.store.tasks()?, t, auto))
    }

    /// The newest attempt that resubmits `local_id` (names it in
    /// `resubmit_of`), by B's connector or by A, if one is stored. Not one
    /// B rejected or never got: that one has nothing to follow, and the
    /// task it names is the one to report (#139).
    ///
    /// # Errors
    ///
    /// The store fails.
    pub fn resubmitted_as(&self, local_id: &str) -> Result<Option<TaskView>> {
        Ok(self
            .store
            .tasks()?
            .into_iter()
            .filter(|t| {
                t.resubmit_of.as_deref() == Some(local_id) && !rejected(t) && !undelivered(t)
            })
            .max_by(|x, y| (&x.created_at, &x.local_id).cmp(&(&y.created_at, &y.local_id))))
    }

    /// What to do with an event about `task_id`, a task A doesn't know,
    /// from `peer` ([`Seed`]). `fields` are the event's Batonly metadata.
    pub(super) fn seed_resubmission(
        &self,
        peer: &DeviceId,
        task_id: &str,
        fields: &Map<String, Value>,
    ) -> Result<Seed> {
        let Some(old_id) = fields.get("resubmit_of").and_then(Value::as_str) else {
            return Ok(Seed::Ignore);
        };
        // Only for an attempt A holds; then only its conversation (every
        // attempt of a chain stays in it), not every task's view.
        let Some(old) = self
            .task_of(peer, old_id)?
            .and_then(|l| self.store.task(&l).ok().flatten())
        else {
            return Ok(Seed::Ignore);
        };
        let tasks: Vec<TaskView> = self
            .store
            .task_skeletons(Some(&[old.context_id.as_str()]))?
            .into_iter()
            .filter(|t| Self::task_peer(t).ok().as_ref() == Some(peer))
            .map(|t| {
                if t.local_id == old.local_id {
                    old.clone()
                } else {
                    t
                }
            })
            .collect();
        let auto = self.auto_resubmit_max(peer)?;
        Ok(plan_seed(&tasks, task_id, fields, auto, new_uuid()?))
    }
}

/// How long A still waits for B's connector to resubmit `t` by itself
/// (#43), if the grant allows it: B ended it `FAILED` interrupted (or its
/// runtime not ready) and resubmittable less than
/// [`super::AUTO_RESUBMIT_WAIT_MS`] ago (A's `updated_at`, set when A
/// applied B's last event about it), its agent can't still finish the
/// turn, it had no files (B's connector leaves those to A: A deleted its
/// uploads) and its wall clock has not run out. `None`: B won't.
fn awaits_auto_resubmit(t: &TaskView) -> Option<u64> {
    let eligible = t.state == Some(TaskState::Failed)
        && t.resubmittable == Some(true)
        && t.runtime_may_continue != Some(true)
        && t.attachments.is_empty()
        && matches!(
            t.reason.as_deref(),
            Some("interrupted" | "runtime_not_ready")
        )
        && t.wall_clock_ends_at()
            .is_none_or(|end| super::ms_since(&end).is_none_or(|past| past == 0));
    if !eligible {
        return None;
    }
    let since = super::ms_since(&t.updated_at)?;
    (since < super::AUTO_RESUBMIT_WAIT_MS).then(|| super::AUTO_RESUBMIT_WAIT_MS - since)
}

/// [`Requester::b_may_resubmit`] over `tasks` (at least `t`'s
/// conversation: its attempts share it), under a grant whose
/// `restart.auto_resubmit_max` is `auto` (0 under a revoked or expired
/// grant, or none).
pub(super) fn b_may_resubmit_in(
    tasks: &[TaskView],
    t: &TaskView,
    auto: u64,
) -> Option<std::time::Duration> {
    let left = awaits_auto_resubmit(t)?;
    if auto == 0
        || tasks
            .iter()
            .any(|n| n.resubmit_of.as_deref() == Some(t.local_id.as_str()))
        || attempt_number(tasks, t) >= allowed_attempts(auto)
        || (t.reason.as_deref() == Some("runtime_not_ready") && not_ready_before(tasks, t))
    {
        return None;
    }
    Some(std::time::Duration::from_millis(left))
}

/// The grant's `restart.auto_resubmit_max`, 0 under a revoked or expired
/// grant or none ([`Requester::auto_resubmit_max`]).
pub(super) fn auto_resubmit_max_of(grant: Option<&Grant>) -> u64 {
    grant
        .filter(|g| g.status != GrantStatus::Revoked && !g.is_expired_at(now()))
        .map_or(0, |g| g.restart.auto_resubmit_max)
}

/// Whether an earlier attempt in `t`'s chain ended `runtime_not_ready`:
/// B's connector retries that once per chain. A can't always tell B's
/// retry from its own resubmission, so any such attempt counts (A then
/// doesn't wait, as before #250).
fn not_ready_before(tasks: &[TaskView], t: &TaskView) -> bool {
    let mut at = t;
    for _ in 0..CHAIN_WALK_LIMIT {
        let Some(prev) = at
            .resubmit_of
            .as_deref()
            .and_then(|p| tasks.iter().find(|x| x.local_id == p))
        else {
            return false;
        };
        if prev.reason.as_deref() == Some("runtime_not_ready") {
            return true;
        }
        at = prev;
    }
    false
}

/// Attempt `t`'s number in its chain, as A knows it: 1 plus the attempts
/// before it (those B never took left out).
fn attempt_number(tasks: &[TaskView], t: &TaskView) -> usize {
    let mut known = 1;
    let mut at = t;
    // Bounded by links too: attempts B never took don't count, so a
    // corrupt cycle of them would not end otherwise.
    for _ in 0..CHAIN_WALK_LIMIT {
        let Some(prev) = at
            .resubmit_of
            .as_deref()
            .and_then(|p| tasks.iter().find(|t| t.local_id == p))
        else {
            break;
        };
        if !b_took_no_task(prev) {
            known += 1;
        }
        at = prev;
        if known > MAX_ATTEMPTS {
            break;
        }
    }
    known
}

/// Whether a resubmission of `t` would pass B's attempt limit
/// ([`MAX_ATTEMPTS`] per chain, the first included; task-lifecycle.md § On
/// restart), counting the attempts B took that A knows of in `tasks` (at
/// least `t`'s conversation). One B never took (`connector_fault`) goes out
/// again in its own place, so it needs no new number.
pub(super) fn attempts_used_up(tasks: &[TaskView], t: &TaskView) -> bool {
    let n = attempt_number(tasks, t);
    if b_took_no_task(t) {
        n > MAX_ATTEMPTS
    } else {
        n >= MAX_ATTEMPTS
    }
}

/// Whether nothing is left of the Mode 2 task `old`'s spend cap over its
/// tree of attempts, by what A last noted its keys spent (`spent`:
/// picodollars by local ID, [`super::actions::spent_by_task`]) and what the
/// keys not deleted yet may still be charged (`held`: their limits less
/// what is noted, [`super::actions::held_by_task`]): the rule of
/// [`Requester::remaining_caps`], without asking the provider and without
/// B's usage records (`tasks` may be skeletons). A key with no figure
/// counts as nothing spent, so a figure not read yet never blocks.
/// Attempts off the chain count at `spent` plus `held`, those on it and the
/// rejected or undelivered ones directly off it at `spent`, as there.
/// `tasks` holds at least `old`'s conversation: an attempt in another
/// conversation (one A sent as a new task) is not seen here, so the app
/// may still offer a resubmission that is then refused for the cap.
pub(super) fn spend_used_up(
    tasks: &[TaskView],
    old: &TaskView,
    spent: &std::collections::HashMap<String, u128>,
    held: &std::collections::HashMap<String, u128>,
) -> bool {
    if !super::own_caps::a_pays_mode(old.mode) {
        return false;
    }
    let spent_of = |t: &TaskView| spent.get(&t.local_id).copied().unwrap_or(0);
    let tree_of =
        |t: &TaskView| spent_of(t).saturating_add(held.get(&t.local_id).copied().unwrap_or(0));
    // The chain, newest first, along `resubmit_of`.
    let mut chain = vec![old];
    while chain.len() <= CHAIN_WALK_LIMIT {
        let Some(prev) = chain
            .last()
            .and_then(|t| t.resubmit_of.as_deref())
            .and_then(|p| tasks.iter().find(|t| t.local_id == p))
        else {
            break;
        };
        chain.push(prev);
    }
    let on_chain = |t: &TaskView| chain.iter().any(|c| c.local_id == t.local_id);
    // None: no cap seen yet; Some(0): nothing left.
    let mut left: Option<u128> = None;
    for attempt in chain.iter().rev() {
        if let Some(own) = attempt.effective_caps().spend_usd {
            let cap = left.map_or(own.picodollars(), |l| l.min(own.picodollars()));
            left = Some(cap.saturating_sub(spent_of(attempt)));
        }
        let children = |p: &TaskView| {
            tasks
                .iter()
                .filter(|t| t.resubmit_of.as_deref() == Some(p.local_id.as_str()) && !on_chain(t))
                .collect::<Vec<_>>()
        };
        // Attempts off this one that B rejected or never took count at
        // their spend; every attempt under them, and every other one off
        // this one, at spend plus what their live keys may be charged
        // (#625, as [`Requester::tree_charge`]).
        let mut todo: Vec<&TaskView> = Vec::new();
        for c in children(attempt) {
            if rejected(c) || undelivered(c) {
                left = left.map(|l| l.saturating_sub(spent_of(c)));
                todo.extend(children(c));
            } else {
                todo.push(c);
            }
        }
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        while let Some(t) = todo.pop() {
            if seen.contains(t.local_id.as_str()) {
                continue;
            }
            if seen.len() >= TREE_WALK_LIMIT {
                return true;
            }
            seen.insert(t.local_id.as_str());
            left = left.map(|l| l.saturating_sub(tree_of(t)));
            todo.extend(children(t));
        }
    }
    left.is_some_and(|l| l < super::mode2::MIN_LIMIT_PICO)
}

/// How many attempts a chain may have, the first included, under a grant
/// whose `restart.auto_resubmit_max` is `auto`.
fn allowed_attempts(auto: u64) -> usize {
    (usize::try_from(auto.min(3)).unwrap_or(0) + 1).min(MAX_ATTEMPTS)
}

/// Whether B never took attempt `t` as a task: A recorded `connector_fault`
/// itself (B answered the `SendMessage` with an internal error) and B never
/// named a task for it. B did receive the request, and in Mode 2 its key,
/// so this says nothing about spend (#150); it only means the attempt does
/// not count towards the attempt limit. The reason alone is not enough: B's
/// own status metadata can carry any `reason` string, and an attempt B ran
/// and then labelled `connector_fault` must still count, or B could chain
/// automatic resubmissions (each with a fresh key) without limit (#37).
fn b_took_no_task(t: &TaskView) -> bool {
    t.task_id.is_none() && t.reason.as_deref() == Some(crate::model::reason::CONNECTOR_FAULT)
}

/// Whether attempt `t` was rejected: B's connector refused it (A-local
/// `request_refused`, or B's `REJECTED`). A may resubmit its predecessor
/// again; its key's spend still counts.
pub(super) fn rejected(t: &TaskView) -> bool {
    t.state == Some(TaskState::Rejected)
}

/// Whether attempt `t` never reached B, as far as A knows: the relay
/// expired its request (A-local `undelivered`), so B should still have its
/// predecessor resubmittable. The relay's notice is only a hint (B may
/// have fetched the request without acking it), so its key's spend still
/// counts, as a rejected attempt's does.
pub(super) fn undelivered(t: &TaskView) -> bool {
    // Once B names it, B's word counts, not the hint.
    crate::store::only_undelivered(t)
}

/// Whether `newer`, the attempts naming a task, are all REJECTED or
/// undelivered (and there is at least one): that task may be resubmitted
/// again, as if it had none ([`Requester::kind`]; B keeps it
/// resubmittable, #139). Their spend still counts
/// ([`Requester::remaining_caps`]).
fn all_rejected(newer: &[TaskView]) -> bool {
    !newer.is_empty() && newer.iter().all(|t| rejected(t) || undelivered(t))
}

/// `old` as it should be stored once one of `newer`, the attempts naming
/// it, is stored: marked `resubmitted` unless every one of them was
/// rejected or undelivered, when the views offer it again ([`all_rejected`],
/// the rule [`Requester::kind`] applies). Both ways: an attempt the relay
/// called undelivered that B then answers marks it again. `None`: nothing
/// to change.
pub(super) fn relink_predecessor(mut old: TaskView, newer: &[TaskView]) -> Option<TaskView> {
    let resubmitted = !all_rejected(newer);
    if old.resubmitted == resubmitted {
        return None;
    }
    old.resubmitted = resubmitted;
    old.touch();
    Some(old)
}

/// Whether `t` was refused before B named a task for it (A-local
/// `request_refused`). Only these are left out when following B's
/// automatic resubmissions: B can move a task it ran to `REJECTED`, and
/// such an attempt must still count, or B could start attempts without
/// limit (#153).
fn refused_unnamed(t: &TaskView) -> bool {
    rejected(t) && t.task_id.is_none()
}

/// [`Requester::seed_resubmission`] over `tasks`, the peer's tasks. `auto`
/// is the grant's `restart.auto_resubmit_max`.
pub(super) fn plan_seed(
    tasks: &[TaskView],
    task_id: &str,
    fields: &Map<String, Value>,
    auto: u64,
    local_id: String,
) -> Seed {
    let Some(old_id) = fields.get("resubmit_of").and_then(Value::as_str) else {
        return Seed::Ignore;
    };
    let Some(old) = tasks.iter().find(|t| t.task_id.as_deref() == Some(old_id)) else {
        return Seed::Ignore;
    };
    // The newer attempts, oldest first, along the `resubmit_of` links.
    let mut newer: Vec<&TaskView> = Vec::new();
    let mut at = old;
    // A's attempts B refused before naming a task, or never received, are
    // left out: B may start another attempt of `old` after one (#139).
    while let Some(next) = tasks.iter().find(|t| {
        t.resubmit_of.as_deref() == Some(at.local_id.as_str())
            && !refused_unnamed(t)
            && !undelivered(t)
    }) {
        newer.push(next);
        at = next;
        if newer.len() > MAX_ATTEMPTS {
            break;
        }
    }
    if let Some(newest) = newer.last() {
        // A's own resubmission, still waiting for its response (not one
        // B's connector never took): that one. Otherwise B can't start
        // another attempt of `old`.
        // Only if every attempt in between never reached B: one that did
        // already resubmitted `old` there.
        let between_never_ran = newer[..newer.len() - 1].iter().all(|t| b_took_no_task(t));
        return if newest.task_id.is_none() && !b_took_no_task(newest) && between_never_ran {
            Seed::Adopt(newest.local_id.clone())
        } else {
            Seed::Ignore
        };
    }
    if old.state != Some(TaskState::Failed) || old.resubmittable != Some(true) {
        return Seed::Ignore;
    }
    // This attempt's number: B's, but never below the attempts A knows of
    // (those B never took left out).
    let attempt = fields
        .get("attempt")
        .and_then(Value::as_u64)
        .and_then(|a| usize::try_from(a).ok())
        .unwrap_or(0)
        .max(attempt_number(tasks, old) + 1);
    if attempt > allowed_attempts(auto) {
        return Seed::Ignore;
    }
    Seed::New(Box::new(seeded(old, task_id, fields, local_id)))
}

/// B's automatic resubmission of `old` as `task_id`, as A's local task
/// `local_id`. `fields` are its first event's Batonly metadata.
fn seeded(
    old: &TaskView,
    task_id: &str,
    fields: &Map<String, Value>,
    local_id: String,
) -> TaskView {
    let at = crate::clock::rfc3339(now_ms());
    // B's caps for the new attempt (what earlier attempts left), never
    // above what held for the old attempt: they budget a later key. The
    // wall clock stays A's own: B's (its ceiling, say) holds through
    // `b_caps`, and a follow-up of this attempt doesn't ask for it (#230).
    let b_caps = super::reported_caps(fields);
    let caps = match &b_caps {
        Some(b) => Caps {
            wall_clock_s: old.caps.wall_clock_s,
            ..b.tighter(&old.effective_caps())
        },
        None => old.caps.clone(),
    };
    TaskView {
        local_id,
        task_id: Some(task_id.to_owned()),
        delivery: DeliveryState::Acked,
        caps,
        b_caps,
        timeline: vec![TimelineEntry {
            at: at.clone(),
            speaker: Speaker::System,
            text: "B's connector resubmitted this task after it was interrupted.".into(),
        }],
        created_at: at.clone(),
        updated_at: at,
        ..next_attempt(old)
    }
}

/// `old`'s request as a new task (B's connector never took it).
fn again(old: &TaskView, files: Vec<SentFile>) -> SendTask {
    SendTask {
        text: old.prompt.clone(),
        agent_id: Some(agent_of(old).to_owned()),
        skill_id: old.skill_id.clone(),
        mode: Some(old.mode),
        caps: old.caps.clone(),
        files,
        resubmit_of: Some(old.local_id.clone()),
        // A follow-up B never took stays in its conversation.
        follow_up_of: old.follow_up_of.clone(),
        // B never took it: sending it again changes nothing in the session
        // that the first send's check (or override) allowed.
        even_if_running: old.follow_up_of.is_some(),
        notices_shown_ms: None,
        mode3: None,
        paid_instead: None,
        paid_claim: None,
        // The card goes again with it, read by the caller (`card_of`).
        card: None,
    }
}

/// The agent ID of a task (`<device id>/<agent id>`).
fn agent_of(t: &TaskView) -> &str {
    t.agent_key.split_once('/').map_or("", |(_, a)| a)
}

/// A new attempt of `old`: the same request and context, no outcome yet.
pub(super) fn next_attempt(old: &TaskView) -> TaskView {
    TaskView {
        local_id: String::new(),
        task_id: None,
        context_id: old.context_id.clone(),
        agent_key: old.agent_key.clone(),
        agent_name: old.agent_name.clone(),
        peer_name: old.peer_name.clone(),
        skill_id: old.skill_id.clone(),
        mode: old.mode,
        caps: old.caps.clone(),
        b_caps: None,
        wall_clock_started_at: old.wall_clock_started_at.clone(),
        title: old.title.clone(),
        prompt: old.prompt.clone(),
        attachments: old.attachments.clone(),
        delivery: DeliveryState::Sending,
        state: None,
        reason: None,
        waiting_on: None,
        status_message: None,
        resubmittable: None,
        runtime_may_continue: None,
        may_continue_until: None,
        context_restarted: false,
        last_sign_of_life_at: None,
        turn_ended: false,
        // B's own resubmission runs where its predecessor did, as far as
        // A knows; A's own takes the card's when it is sent.
        conversation_epoch: old.conversation_epoch.clone(),
        isolation: old.isolation,
        // A new admission: B labels it on its first event (spec 4.6).
        starter: None,
        paid_instead: None,
        auto_pay_note: None,
        grant_id: old.grant_id.clone(),
        waiting_until: None,
        follow_up_of: old.follow_up_of.clone(),
        resubmit_of: Some(old.local_id.clone()),
        resubmitted: false,
        artifacts: Vec::new(),
        usage: None,
        provider_figure: None,
        trimmed: crate::bounds::Trimmed::default(),
        timeline: Vec::new(),
        results_dir: None,
        created_at: String::new(),
        updated_at: String::new(),
        version: 0,
        status: DisplayStatus::Sending,
        status_label: String::new(),
        reason_params: serde_json::Map::new(),
        actions: crate::model::TaskActions::default(),
        actions_rev: 0,
        actions_version: 0,
        mode3: None,
    }
}

/// `files` must be `old`'s attachments again: a resubmission repeats the
/// request, it doesn't change it.
fn check_same_files(old: &TaskView, files: &[SentFile]) -> Result<()> {
    if files.len() != old.attachments.len() {
        return Err(invalid(format!(
            "the task had {} file(s); upload the same ones again",
            old.attachments.len()
        )));
    }
    for (a, f) in old.attachments.iter().zip(files) {
        let same = a.name == f.filename
            && a.size == f.blob.size
            && a.sha256.as_ref().is_none_or(|h| *h == f.blob.sha256);
        if !same {
            return Err(invalid(format!(
                "{} changed since the task was sent; send a new task instead",
                a.name
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blobs::SentFile;
    use crate::model::Attachment;
    use crate::store::Store;
    use serde_json::json;

    fn failed() -> TaskView {
        let mut v = next_attempt(&TaskView {
            local_id: "old".into(),
            task_id: Some("t1".into()),
            context_id: "ctx".into(),
            agent_key: "peer/agent".into(),
            agent_name: "agent".into(),
            peer_name: "B".into(),
            skill_id: None,
            mode: 1,
            caps: Caps::default(),
            b_caps: None,
            wall_clock_started_at: None,
            title: "t".into(),
            prompt: "do it".into(),
            attachments: vec![Attachment {
                path: "/x/a.txt".into(),
                name: "a.txt".into(),
                size: 3,
                sha256: Some("h".into()),
            }],
            delivery: DeliveryState::Acked,
            state: None,
            reason: None,
            waiting_on: None,
            status_message: None,
            resubmittable: None,
            runtime_may_continue: None,
            may_continue_until: None,
            context_restarted: false,
            last_sign_of_life_at: None,
            turn_ended: false,
            conversation_epoch: None,
            starter: None,
            paid_instead: None,
            auto_pay_note: None,
            isolation: None,
            grant_id: None,
            waiting_until: None,
            follow_up_of: None,
            resubmit_of: None,
            resubmitted: false,
            artifacts: Vec::new(),
            usage: None,
            provider_figure: None,
            trimmed: crate::bounds::Trimmed::default(),
            timeline: Vec::new(),
            results_dir: None,
            created_at: String::new(),
            updated_at: String::new(),
            version: 0,
            status: DisplayStatus::Sending,
            status_label: String::new(),
            reason_params: serde_json::Map::new(),
            actions: crate::model::TaskActions::default(),
            actions_rev: 0,
            actions_version: 0,
            mode3: None,
        });
        v.local_id = "old".into();
        v.task_id = Some("t1".into());
        v.resubmit_of = None;
        v.state = Some(TaskState::Failed);
        v.reason = Some("interrupted".into());
        v.resubmittable = Some(true);
        v
    }

    fn sent(name: &str, size: u64, sha256: &str) -> SentFile {
        SentFile {
            blob: batonly_core::blob::BlobRef {
                id: "b".into(),
                size,
                sha256: sha256.into(),
                key: String::new(),
                alg: batonly_core::blob::ALG.into(),
                chunk: batonly_core::blob::CHUNK as u64,
                expires_at: batonly_core::types::Timestamp::from_unix_millis(0),
            },
            filename: name.into(),
            media_type: "text/plain".into(),
        }
    }

    #[test]
    fn only_a_resubmittable_failure_not_yet_resubmitted_goes_again() {
        let v = failed();
        assert_eq!(Requester::kind(&v, &[]).unwrap(), Kind::OnB);
        let mut done = v.clone();
        done.resubmitted = true;
        assert!(Requester::kind(&done, &[]).is_err());
        let mut no = v.clone();
        no.resubmittable = Some(false);
        assert!(Requester::kind(&no, &[]).is_err());
        let mut working = v.clone();
        working.state = Some(TaskState::Working);
        assert!(Requester::kind(&working, &[]).is_err());
        // B's connector never took it: a new task with the same request.
        let mut fault = v;
        fault.state = None;
        fault.task_id = None;
        fault.reason = Some(crate::model::reason::CONNECTOR_FAULT.into());
        assert_eq!(Requester::kind(&fault, &[]).unwrap(), Kind::Again);
        // ... and a resubmission it never took resubmits its predecessor.
        fault.resubmit_of = Some("earlier".into());
        assert_eq!(Requester::kind(&fault, &[]).unwrap(), Kind::Retry);
    }

    /// #425 (task-lifecycle.md rule 1b): a resubmission B refuses with
    /// `grant_outdated` is a refusal like any other, so the original is
    /// offered again: across a change back to `per_requester` B accepts a
    /// resubmission under the new revision. Where B refuses every later
    /// one (a change to `shared`), B sends the original's `FAILED` again
    /// with `resubmittable: false`, which A never turns back.
    #[test]
    fn an_attempt_refused_grant_outdated_offers_the_original_again() {
        let old = failed();
        let mut newer = next_attempt(&old);
        newer.local_id = "r1".into();
        newer.state = Some(TaskState::Rejected);
        newer.reason = Some(crate::model::reason::GRANT_OUTDATED.into());
        assert!(Requester::kind(&old, std::slice::from_ref(&newer)).is_ok());
        assert!(relink_predecessor(old.clone(), std::slice::from_ref(&newer)).is_none());
        // After a change to `shared`: B's re-sent `FAILED` withdrew it.
        let mut withdrawn = old;
        withdrawn.resubmittable = Some(false);
        assert!(Requester::kind(&withdrawn, std::slice::from_ref(&newer)).is_err());
    }

    /// #139: A resubmits, B rejects the attempt: the same commit that stores
    /// the REJECTED clears the old task's `resubmitted`, so the views offer
    /// it again, by the rule `kind` applies. A second attempt B takes links
    /// it for good.
    #[test]
    fn a_rejected_attempt_reopens_the_old_task_in_the_same_commit() {
        let store = Store::open_in_memory().unwrap();
        // `link` after A's first resubmission went out.
        let mut old = failed();
        old.resubmitted = true;
        old.version = 1;
        store.put_task(&old).unwrap();
        let mut first = next_attempt(&old);
        first.local_id = "r1".into();
        first.version = 1;
        store.put_task(&first).unwrap();
        assert!(Requester::kind(&old, std::slice::from_ref(&first)).is_err());

        // B's response: REJECTED.
        let receive = |seq: u64, id: &str, state: TaskState| {
            store
                .receive_linked(
                    "p",
                    seq,
                    1,
                    None,
                    &[],
                    Some(id),
                    |_, _, current| {
                        let mut v = current?;
                        v.task_id = Some(format!("b-{id}"));
                        v.state = Some(state);
                        v.touch();
                        Some(v)
                    },
                    Some(&relink_predecessor),
                )
                .unwrap()
                .unwrap()
        };
        assert!(receive(1, "r1", TaskState::Rejected).stored);
        let reopened = store.task("old").unwrap().unwrap();
        assert!(!reopened.resubmitted, "every newer attempt was rejected");
        let newer: Vec<TaskView> = store
            .tasks()
            .unwrap()
            .into_iter()
            .filter(|t| t.resubmit_of.as_deref() == Some("old"))
            .collect();
        assert_eq!(Requester::kind(&reopened, &newer).unwrap(), Kind::OnB);

        // A resubmits again (`link` marks it); B takes this one.
        let mut old = reopened;
        old.resubmitted = true;
        old.touch();
        store.put_task(&old).unwrap();
        let mut second = next_attempt(&old);
        second.local_id = "r2".into();
        second.version = 1;
        store.put_task(&second).unwrap();
        assert!(receive(2, "r2", TaskState::Working).stored);
        let linked = store.task("old").unwrap().unwrap();
        assert!(linked.resubmitted, "an attempt B took keeps it linked");
        // A rejected one among them does not reopen it either.
        let r1 = store.task("r1").unwrap().unwrap();
        let r2 = store.task("r2").unwrap().unwrap();
        assert_eq!(r1.state, Some(TaskState::Rejected));
        assert!(relink_predecessor(linked, &[r1, r2]).is_none());
    }

    fn meta(v: &Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn only_a_resubmittable_failure_without_a_newer_attempt_is_followed() {
        let old = failed();
        let f = meta(&json!({"resubmit_of": "t1"}));
        let plan = |tasks: &[TaskView], auto: u64| plan_seed(tasks, "t2", &f, auto, "new".into());
        let new = |s: Seed| match s {
            Seed::New(v) => *v,
            other => panic!("{other:?}"),
        };
        // Within the grant's automatic attempts.
        let v = new(plan(std::slice::from_ref(&old), 1));
        assert_eq!(v.resubmit_of.as_deref(), Some("old"));
        assert_eq!(
            plan(std::slice::from_ref(&old), 0),
            Seed::Ignore,
            "the grant allows none"
        );
        // Not a resubmission, or of a task A doesn't have.
        assert_eq!(
            plan_seed(std::slice::from_ref(&old), "t2", &Map::new(), 3, "n".into()),
            Seed::Ignore
        );
        let other = meta(&json!({"resubmit_of": "t9"}));
        assert_eq!(
            plan_seed(std::slice::from_ref(&old), "t2", &other, 3, "n".into()),
            Seed::Ignore
        );
        // Only a resubmittable failure.
        for change in [
            |t: &mut TaskView| t.state = Some(TaskState::Completed),
            |t: &mut TaskView| t.resubmittable = Some(false),
        ] {
            let mut o = old.clone();
            change(&mut o);
            assert_eq!(plan(&[o], 3), Seed::Ignore);
        }
        // A newer attempt exists: B can't start another...
        let mut next = v.clone();
        next.local_id = "n2".into();
        assert_eq!(plan(&[old.clone(), next.clone()], 3), Seed::Ignore);
        // ... unless it is A's own, still waiting for B's response.
        next.task_id = None;
        assert_eq!(plan(&[old.clone(), next], 3), Seed::Adopt("n2".into()));
        // At most 4 attempts in a chain, and the grant's count.
        let mut chain = vec![old.clone()];
        for i in 0..3 {
            let mut n = chain.last().unwrap().clone();
            n.resubmit_of = Some(n.local_id.clone());
            n.local_id = format!("a{i}");
            n.task_id = Some(format!("b{i}"));
            chain.push(n);
        }
        // `chain` holds attempts 1 to 4; following the 3rd makes the 4th.
        let third = meta(&json!({"resubmit_of": "b1"}));
        let upto3 = &chain[..3];
        assert!(matches!(
            plan_seed(upto3, "t5", &third, 3, "x".into()),
            Seed::New(_)
        ));
        assert_eq!(plan_seed(upto3, "t5", &third, 2, "x".into()), Seed::Ignore);
        let fourth = meta(&json!({"resubmit_of": "b2"}));
        assert_eq!(
            plan_seed(&chain, "t6", &fourth, 3, "x".into()),
            Seed::Ignore
        );
    }

    /// #139: the relay expires A's resubmission before B fetched it. The
    /// write that marks it `undelivered` (as `expired` does) offers the old
    /// task again; A may resubmit it, and B's own attempt of it is followed
    /// as new, not adopted as the expired one.
    #[test]
    fn an_undelivered_resubmission_reopens_the_old_task() {
        let store = Store::open_in_memory().unwrap();
        let mut old = failed();
        old.resubmitted = true;
        old.version = 1;
        store.put_task(&old).unwrap();
        let mut r1 = next_attempt(&old);
        r1.local_id = "r1".into();
        r1.version = 1;
        store.put_task(&r1).unwrap();
        assert!(Requester::kind(&old, std::slice::from_ref(&r1)).is_err());

        // `expired`: the same write.
        r1.delivery = DeliveryState::Expired;
        r1.reason = Some(crate::model::reason::UNDELIVERED.into());
        r1.touch();
        assert!(undelivered(&r1));
        assert!(store.put_task_linked(&r1, &relink_predecessor).unwrap());
        let reopened = store.task("old").unwrap().unwrap();
        assert!(!reopened.resubmitted, "no attempt reached B");
        assert_eq!(
            Requester::kind(&reopened, std::slice::from_ref(&r1)).unwrap(),
            Kind::OnB,
            "A may resubmit it again"
        );
        // The expired attempt itself can't go again; its predecessor does.
        assert!(Requester::kind(&r1, &[]).is_err());

        // A's next attempt is out: refused again until B answers it.
        let mut r2 = next_attempt(&reopened);
        r2.local_id = "r2".into();
        let mut marked = reopened.clone();
        marked.resubmitted = true;
        assert!(Requester::kind(&marked, &[r1.clone(), r2.clone()]).is_err());
        assert!(relink_predecessor(marked, &[r1.clone(), r2]).is_none());

        // B's connector resubmits the old task by itself meanwhile: a new
        // local task, not the expired request.
        let fields = meta(&json!({"resubmit_of": "t1"}));
        assert!(matches!(
            plan_seed(&[reopened, r1], "t2", &fields, 3, "x".into()),
            Seed::New(_)
        ));
    }

    #[test]
    fn rejected_attempts_and_following_b() {
        let p = failed();
        let fields = meta(&json!({"resubmit_of": "t1"}));
        // A's resubmission B refused before naming a task, then A's next
        // one, still waiting: the waiting one is adopted, not the refused.
        let mut refused = next_attempt(&p);
        refused.local_id = "R1".into();
        refused.state = Some(TaskState::Rejected);
        let mut pending = next_attempt(&p);
        pending.local_id = "R2".into();
        for tasks in [
            [p.clone(), refused.clone(), pending.clone()],
            [p.clone(), pending.clone(), refused.clone()],
        ] {
            assert_eq!(
                plan_seed(&tasks, "t2", &fields, 3, "x".into()),
                Seed::Adopt("R2".into())
            );
        }
        // Only the refused one: B may start another attempt of `old`.
        assert!(matches!(
            plan_seed(&[p.clone(), refused.clone()], "t2", &fields, 3, "x".into()),
            Seed::New(_)
        ));
        // An attempt B named and then called REJECTED still counts: no
        // further automatic attempt after it (#153).
        let mut ran = next_attempt(&p);
        ran.local_id = "N1".into();
        ran.task_id = Some("t5".into());
        ran.state = Some(TaskState::Rejected);
        assert_eq!(
            plan_seed(&[p.clone(), ran.clone()], "t6", &fields, 3, "x".into()),
            Seed::Ignore
        );
        // A itself may resubmit after a rejected attempt, either kind.
        let mut old = p.clone();
        old.state = Some(TaskState::Failed);
        old.resubmittable = Some(true);
        old.resubmitted = true;
        assert_eq!(
            Requester::kind(&old, &[refused.clone(), ran.clone()]).unwrap(),
            Kind::OnB
        );
        assert!(Requester::kind(&old, &[refused, pending]).is_err());
        assert!(
            Requester::kind(&old, &[]).is_err(),
            "resubmitted, no attempt here"
        );
    }

    #[test]
    fn after_a_retry_the_retry_is_adopted_not_the_attempt_b_never_took() {
        let p = failed();
        let mut f = next_attempt(&p);
        f.local_id = "F".into();
        f.reason = Some(crate::model::reason::CONNECTOR_FAULT.into());
        f.resubmittable = Some(true);
        let mut r = next_attempt(&f);
        r.local_id = "R".into();
        let fields = meta(&json!({"resubmit_of": "t1"}));
        let tasks = [p.clone(), f.clone(), r.clone()];
        assert_eq!(
            plan_seed(&tasks, "t2", &fields, 3, "x".into()),
            Seed::Adopt("R".into())
        );
        // Not past an attempt that ran on B.
        let mut ran = next_attempt(&p);
        ran.local_id = "F".into();
        ran.task_id = Some("t9".into());
        let mut s2 = next_attempt(&ran);
        s2.local_id = "S".into();
        assert_eq!(
            plan_seed(&[p.clone(), ran, s2], "t2", &fields, 3, "x".into()),
            Seed::Ignore
        );
        // With only the faulted attempt, nothing is waiting for B.
        assert_eq!(
            plan_seed(&[p.clone(), f], "t2", &fields, 3, "x".into()),
            Seed::Ignore
        );
        // B's attempt number counts, when it is higher.
        let high = meta(&json!({"resubmit_of": "t1", "attempt": 4}));
        assert_eq!(plan_seed(&[p], "t2", &high, 1, "x".into()), Seed::Ignore);
    }

    #[test]
    fn attempts_b_ran_count_whatever_reason_b_gives() {
        // B ends each attempt it ran with `reason: "connector_fault"` (an
        // A-local reason) to make A forget them: they still count.
        let mut chain = vec![failed()];
        for i in 0..3 {
            let mut n = chain.last().unwrap().clone();
            n.resubmit_of = Some(n.local_id.clone());
            n.local_id = format!("a{i}");
            n.task_id = Some(format!("b{i}"));
            n.reason = Some(crate::model::reason::CONNECTOR_FAULT.into());
            chain.push(n);
        }
        for t in &mut chain {
            t.reason = Some(crate::model::reason::CONNECTOR_FAULT.into());
        }
        // `chain` holds attempts 1 to 4; following the 4th is refused.
        let fifth = meta(&json!({"resubmit_of": "b2", "attempt": 2}));
        assert_eq!(plan_seed(&chain, "t6", &fifth, 3, "x".into()), Seed::Ignore);
        // Following the 3rd would make the 4th: refused under a grant that
        // allows one automatic resubmission (`auto` = 1, two attempts).
        let third = meta(&json!({"resubmit_of": "b1", "attempt": 2}));
        assert_eq!(
            plan_seed(&chain[..3], "t5", &third, 1, "x".into()),
            Seed::Ignore
        );
    }

    #[test]
    fn b_never_raises_the_caps_of_its_resubmission() {
        let mut old = failed();
        old.caps = Caps {
            spend_usd: Some("0.50".parse().unwrap()),
            wall_clock_s: Some(600),
            turns: None,
        };
        let f = meta(
            &json!({"resubmit_of": "t1", "caps": {"spend_usd": "100.00", "wall_clock_s": 60, "turns": 5}}),
        );
        let v = seeded(&old, "t2", &f, "new".into());
        let caps = v.effective_caps();
        assert_eq!(caps.spend_usd, Some("0.50".parse().unwrap()));
        assert_eq!(caps.wall_clock_s, Some(60));
        assert_eq!(caps.turns, Some(5));
        // A's own wall clock stays the old attempt's: B's holds through
        // `b_caps`, and a follow-up doesn't ask for it.
        assert_eq!(v.caps.wall_clock_s, Some(600));
        assert_eq!(v.caps.spend_usd, Some("0.50".parse().unwrap()));
        assert_eq!(v.caps.turns, Some(5), "B's budget for the attempt");
    }

    #[test]
    fn the_files_must_be_the_original_ones() {
        let v = failed();
        assert!(check_same_files(&v, &[sent("a.txt", 3, "h")]).is_ok());
        assert!(check_same_files(&v, &[]).is_err());
        assert!(
            check_same_files(&v, &[sent("a.txt", 4, "h")]).is_err(),
            "resized"
        );
        assert!(
            check_same_files(&v, &[sent("a.txt", 3, "g")]).is_err(),
            "edited"
        );
        assert!(check_same_files(&v, &[sent("b.txt", 3, "h")]).is_err());
    }

    #[test]
    fn a_resubmission_by_b_becomes_a_new_local_task_linked_to_the_old() {
        let old = failed();
        let fields = json!({"resubmit_of": "t1", "attempt": 2, "caps": {"wall_clock_s": 60}});
        let v = seeded(&old, "t2", fields.as_object().unwrap(), "new".into());
        assert_eq!(v.local_id, "new");
        assert_eq!(v.task_id.as_deref(), Some("t2"));
        assert_eq!(v.resubmit_of.as_deref(), Some("old"));
        assert_eq!(v.context_id, "ctx");
        assert_eq!(v.prompt, "do it");
        assert_eq!(
            v.effective_caps().wall_clock_s,
            Some(60),
            "B's caps for the attempt"
        );
        assert_eq!(v.state, None);
        assert!(!v.resubmitted);
        assert_eq!(v.attachments, old.attachments);

        // Stored by the event that created it, which also orders later
        // events after it.
        let store = Store::open_in_memory().unwrap();
        let r = store
            .receive_checked("p", 5, 1, None, &[], Some("new"), |_, effect, current| {
                assert!(current.is_none());
                assert_eq!(effect, crate::store::EventEffect::Ignore);
                Some(v.clone())
            })
            .unwrap()
            .unwrap();
        assert!(r.stored);
        let r = store
            .receive_checked("p", 4, 1, None, &[], Some("new"), |_, effect, _| {
                assert_eq!(
                    effect,
                    crate::store::EventEffect::ContentOnly,
                    "older than its first event"
                );
                None
            })
            .unwrap()
            .unwrap();
        assert!(!r.stored);
    }

    /// Stores a grant from `peer` with `restart.auto_resubmit_max` = `auto`.
    fn grant_auto_resubmit(req: &Requester, peer: &DeviceId, auto: u64) {
        let mut g: Value = serde_json::from_str(include_str!(
            "../../../../docs/protocol/examples/grant.valid.json"
        ))
        .unwrap();
        g["expires_at"] = json!("2099-01-01T00:00:00Z");
        g["restart"]["auto_resubmit_max"] = json!(auto);
        req.store
            .set_meta(&format!("{}{peer}", super::super::GRANT), &g.to_string())
            .unwrap();
    }

    /// #250: following an interrupted task waits for B's own resubmission
    /// only while B's connector can still send it: the grant allows it and
    /// has an attempt left, the end is recent, B's connector would take it,
    /// and no stored attempt resubmits it yet (it may be marked
    /// `resubmitted` already: B sends that before the new task).
    #[test]
    fn b_may_resubmit_only_while_its_connector_still_can() {
        let dir = tempfile::tempdir().unwrap();
        let req = Requester::open(dir.path()).unwrap();
        let peer = req.device_id().clone();
        let mut old = failed();
        old.attachments.clear();
        old.agent_key = format!("{peer}/agent");
        old.updated_at = now().to_string();
        req.store.put_task(&old).unwrap();
        let may = |t: &TaskView| req.b_may_resubmit(t).unwrap().is_some();
        assert!(!may(&old), "no grant");
        grant_auto_resubmit(&req, &peer, 0);
        assert!(!may(&old), "auto-resubmit 0");
        grant_auto_resubmit(&req, &peer, 1);
        let left = req.b_may_resubmit(&old).unwrap().unwrap();
        assert!(left.as_millis() <= u128::from(super::super::AUTO_RESUBMIT_WAIT_MS));
        assert!(left.as_secs() > 60, "{left:?}");
        assert_eq!(req.resubmitted_as("old").unwrap(), None);

        let mut long_ago = old.clone();
        long_ago.updated_at = "2020-01-01T00:00:00Z".into();
        assert!(!may(&long_ago), "bounded wait");
        let mut may_continue = old.clone();
        may_continue.runtime_may_continue = Some(true);
        assert!(!may(&may_continue));
        let mut other = old.clone();
        other.reason = Some("runtime_error".into());
        assert!(!may(&other));
        // B's connector leaves a task with files to A.
        let mut files = old.clone();
        files.attachments = failed().attachments;
        assert_eq!(files.attachments.len(), 1);
        assert!(!may(&files), "files");
        let mut timed_out = old.clone();
        timed_out.caps.wall_clock_s = Some(60);
        timed_out.wall_clock_started_at = Some("2020-01-01T00:00:00Z".into());
        assert!(!may(&timed_out), "wall clock used up");
        // B's `resubmitted_as` arrives before its new task.
        let mut marked = old.clone();
        marked.resubmitted = true;
        assert!(may(&marked), "the new attempt is on its way");

        // B's attempt 2 arrives: the old one is resubmitted, the new one is
        // what a follow goes on with. Interrupted again, it is the last
        // attempt auto-resubmit 1 allows.
        let mut new = seeded(
            &old,
            "t2",
            json!({"resubmit_of": "t1", "attempt": 2})
                .as_object()
                .unwrap(),
            "new".into(),
        );
        req.store.put_task(&new).unwrap();
        assert!(!may(&marked));
        assert_eq!(
            req.resubmitted_as("old").unwrap().map(|t| t.local_id),
            Some("new".into())
        );
        new.state = Some(TaskState::Failed);
        new.reason = Some("interrupted".into());
        new.resubmittable = Some(true);
        new.updated_at = now().to_string();
        assert!(!may(&new), "no attempt left");
        grant_auto_resubmit(&req, &peer, 2);
        assert!(may(&new));
        // B retries `runtime_not_ready` once per chain.
        new.reason = Some("runtime_not_ready".into());
        assert!(may(&new));
        let mut not_ready = old.clone();
        not_ready.reason = Some("runtime_not_ready".into());
        not_ready.version += 1;
        req.store.put_task(&not_ready).unwrap();
        assert!(!may(&new), "a second runtime_not_ready retry");

        // A rejected attempt is passed over for one B took.
        let mut rejected = new.clone();
        rejected.local_id = "zz-rejected".into();
        rejected.task_id = None;
        rejected.state = Some(TaskState::Rejected);
        rejected.reason = None;
        req.store.put_task(&rejected).unwrap();
        assert_eq!(
            req.resubmitted_as("old").unwrap().map(|t| t.local_id),
            Some("new".into())
        );
        // Only a rejected one: nothing to follow; the follow stays put.
        rejected.local_id = "zz-rejected-2".into();
        rejected.resubmit_of = Some("new".into());
        req.store.put_task(&rejected).unwrap();
        assert_eq!(req.resubmitted_as("new").unwrap(), None);
    }

    /// #250 review: a task that ran for long before B restarted. Its
    /// `updated_at` is when A last heard of it, set by applying B's event,
    /// so the wait counts from the `FAILED`, not from when it was sent.
    #[test]
    fn the_wait_counts_from_when_a_got_the_interrupted_end() {
        let dir = tempfile::tempdir().unwrap();
        let req = Requester::open(dir.path()).unwrap();
        let peer = req.device_id().clone();
        grant_auto_resubmit(&req, &peer, 1);
        let mut v = failed();
        v.attachments.clear();
        v.agent_key = format!("{peer}/agent");
        v.state = Some(TaskState::Working);
        v.reason = None;
        v.resubmittable = None;
        v.created_at = "2020-01-01T00:00:00Z".into();
        v.updated_at = "2020-01-01T00:00:00Z".into();
        let ext = batonly_core::a2a::TASK_EXTENSION;
        let ev: batonly_core::a2a::StreamResponse =
            serde_json::from_value(json!({"statusUpdate": {
                "taskId": "t1", "contextId": "ctx",
                "status": {"state": "TASK_STATE_FAILED", "timestamp": "2020-01-01T03:00:00Z"},
                "metadata": {ext: {
                    "reason": "interrupted", "resubmittable": true,
                }},
            }}))
            .unwrap();
        assert!(super::super::apply(
            &mut v,
            super::super::Change::Event(Box::new(ev)),
            crate::store::EventEffect::State,
        ));
        assert_eq!(v.state, Some(TaskState::Failed));
        assert_eq!(v.reason.as_deref(), Some("interrupted"));
        assert_eq!(v.created_at, "2020-01-01T00:00:00Z");
        req.store.put_task(&v).unwrap();
        let stored = req.store.task("old").unwrap().unwrap();
        assert!(req.b_may_resubmit(&stored).unwrap().is_some());
    }
}
