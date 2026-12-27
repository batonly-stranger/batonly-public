//! What A can do with each task now, beyond what the task itself says
//! (ui-contract.md § 2.5.8): the pair, the grant and the conversation.
//!
//! [`crate::model::TaskView::actions_with`] holds the `why_not` table and
//! its order; this module gathers the [`ActionFacts`] it needs. The same
//! conversation rules decide `send_task`'s follow-ups and
//! `resubmit_task` (they call the functions here), so an action the view
//! allows is one the command takes.
//!
//! Every fact is filled in. Three come from outside the tasks: the
//! attempt limit is B's (task-lifecycle.md § On restart; A has none of its
//! own and applies B's), `spend_used_up` reads the figures A last noted in
//! its key ledger (never the provider: the actions are computed on every
//! publish), and `offline` is the relay backend worker's connection state,
//! which it passes in ([`ActionWorld::with_offline`]).

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use batonly_core::grant::{Grant, GrantStatus};
use batonly_core::types::DeviceId;
use batonly_relay_client::device_dir::DataDir;

use super::peers::{PeerStanding, PeerStandings, peer_standings};
use super::resubmit::{attempts_used_up, auto_resubmit_max_of, b_may_resubmit_in, spend_used_up};
use super::{LedgerEntry, MAY_CONTINUE_FOR_MS, Requester, Result, ms_since, now, stored_grant};
use crate::cards::InstanceTerms;
use crate::model::{ActionFacts, TaskState, TaskView, reason};
use crate::store::Store;

/// The tasks in `t`'s conversation with `peer`, `t` included. The peer is
/// compared as the `agent_key` prefix (`<device ID>/<agent>`), so no ID is
/// parsed per task.
pub(super) fn in_conversation<'a>(
    tasks: &'a [TaskView],
    t: &'a TaskView,
    peer: &'a DeviceId,
) -> impl Iterator<Item = &'a TaskView> {
    tasks.iter().filter(move |o| {
        o.context_id == t.context_id && o.agent_key.split('/').next() == Some(peer.as_str())
    })
}

/// Whether the conversation went on without `old`: a follow-up (not an
/// attempt) was sent in it since. A resubmission of `old` would replay its
/// prompt after the follow-up, in the same session.
pub(super) fn conversation_moved_on(tasks: &[TaskView], old: &TaskView, peer: &DeviceId) -> bool {
    in_conversation(tasks, old, peer).any(|o| {
        o.local_id != old.local_id
            && o.resubmit_of.is_none()
            && (&o.created_at, &o.local_id) > (&old.created_at, &old.local_id)
    })
}

/// Whether another task in `t`'s conversation hasn't ended: B runs a
/// context's turns in one runtime session, where two at once can mix
/// their replies. One B never took (`connector_fault`, `undelivered`, or
/// a Mode 3 task A ended before sending it) doesn't count.
pub(super) fn conversation_busy(tasks: &[TaskView], t: &TaskView, peer: &DeviceId) -> bool {
    in_conversation(tasks, t, peer).any(|o| {
        o.local_id != t.local_id
            && !o.state.is_some_and(TaskState::is_terminal)
            && o.reason.as_deref() != Some(reason::CONNECTOR_FAULT)
            && o.reason.as_deref() != Some(reason::UNDELIVERED)
            && !(o.state.is_none() && o.reason.as_deref() == Some(reason::MODE3_NEEDS_OWN_DEVICE))
    })
}

/// Whether B said its agent may still run a turn in `t`'s conversation
/// (it couldn't stop a canceled or interrupted one): a follow-up soon
/// after would land on it. Only the conversation's newest task counts,
/// only for those reasons (a cap or key stop can't go on), and only for
/// [`MAY_CONTINUE_FOR_MS`] after its last change: B never says when such
/// a turn ends.
pub(super) fn runtime_may_continue(tasks: &[TaskView], t: &TaskView, peer: &DeviceId) -> bool {
    runtime_may_continue_for(tasks, t, peer).is_some()
}

/// [`runtime_may_continue`], and for how much longer A treats B's agent as
/// possibly running.
fn runtime_may_continue_for(tasks: &[TaskView], t: &TaskView, peer: &DeviceId) -> Option<u64> {
    // Local IDs are UUIDv7s (millisecond order); created_at is to the
    // second.
    let newest = in_conversation(tasks, t, peer)
        .max_by(|x, y| (&x.created_at, &x.local_id).cmp(&(&y.created_at, &y.local_id)))?;
    let may = newest.may_still_run_turn();
    let since = ms_since(&newest.updated_at)?;
    (may && since < MAY_CONTINUE_FOR_MS).then(|| MAY_CONTINUE_FOR_MS - since)
}

/// Whether B ran `t` in its copy of the agent: a Mode 1 or 2 task B
/// took and didn't refuse (not `REJECTED`, `undelivered` or
/// `connector_fault`), and that didn't end `grant_outdated` (a task that
/// never started when the agent became shared, instances.md § 6.1).
fn ran_in_copy(t: &TaskView) -> bool {
    matches!(t.mode, 1 | 2)
        && t.state.is_some()
        && t.state != Some(TaskState::Rejected)
        && t.reason.as_deref() != Some(reason::CONNECTOR_FAULT)
        && t.reason.as_deref() != Some(reason::UNDELIVERED)
        && t.reason.as_deref() != Some(reason::GRANT_OUTDATED)
}

/// Whether a follow-up in `t`'s conversation would start fresh on B
/// (instances.md § 6.1): the card's `current` terms differ from those
/// the conversation's newest task B ran ([`ran_in_copy`]) was sent under,
/// in `isolation` (a flip either way) or, both `per_requester`, in
/// `conversation_epoch`. Only for Modes 1 and 2 (`t` in Mode 3 never
/// is). Unknown (no card now, no task B ran, a task sent before A
/// recorded them, an epoch missing on either side) is not.
pub(super) fn starts_fresh(
    tasks: &[TaskView],
    t: &TaskView,
    peer: &DeviceId,
    current: Option<&InstanceTerms>,
) -> bool {
    use crate::model::Isolation;
    let Some(now) = current.filter(|_| matches!(t.mode, 1 | 2)) else {
        return false;
    };
    let Some(newest) = in_conversation(tasks, t, peer)
        .chain(std::iter::once(t))
        .filter(|o| ran_in_copy(o))
        .max_by(|x, y| (&x.created_at, &x.local_id).cmp(&(&y.created_at, &y.local_id)))
    else {
        return false;
    };
    match newest.isolation {
        Some(sent) if sent != now.isolation => true,
        Some(Isolation::PerRequester) => matches!(
            (newest.conversation_epoch.as_deref(), now.conversation_epoch.as_deref()),
            (Some(sent), Some(cur)) if sent != cur
        ),
        _ => false,
    }
}

/// The ledger's figures by local ID: spent, and still chargeable to live keys.
type Figures = (HashMap<String, u128>, HashMap<String, u128>);

/// What the actions of A's tasks depend on beyond each task, read once
/// for a batch of views ([`Self::apply`]): the tasks of their
/// conversations (as skeletons, [`Store::task_skeletons`]), the pairs, and
/// the grants (read when first needed).
///
/// Cost: one pass over the tasks table in SQLite and Rust work bounded by
/// the conversations asked for (each task's peer is compared as a string,
/// never parsed), not by every task A holds.
pub(crate) struct ActionWorld<'a> {
    store: &'a Store,
    /// The tasks of the conversations asked for, by conversation.
    by_context: HashMap<String, Vec<TaskView>>,
    peers: HashMap<DeviceId, PeerStanding>,
    /// The paired devices whose pinned encryption key can't be used.
    key_unusable: std::collections::HashSet<DeviceId>,
    /// The paired devices this device holds as own-device.
    own_device: std::collections::HashSet<DeviceId>,
    /// The agents whose latest verified card says B holds the pair as
    /// own-device, by `agent_key`, read when a Mode 3 task first needs it.
    card_marks: RefCell<HashMap<String, bool>>,
    grants: RefCell<HashMap<DeviceId, Option<Grant>>>,
    /// What the key ledger noted each task's keys spent (picodollars, by
    /// local ID), read when a Mode 2 task first needs it.
    spent: RefCell<Option<Figures>>,
    /// The `actions_rev` the views this world fills take ([`Self::with_rev`]).
    rev: u64,
    /// A has no relay connection ([`Self::with_offline`]).
    offline: bool,
    /// What the card of each (device, agent) says about B's copies, read
    /// when first needed.
    terms: RefCell<HashMap<(DeviceId, String), Option<InstanceTerms>>>,
}

impl<'a> ActionWorld<'a> {
    /// The world of the conversations `contexts` (every conversation with
    /// `None`).
    ///
    /// # Errors
    ///
    /// The store fails.
    pub(crate) fn load(dir: &DataDir, store: &'a Store, contexts: Option<&[&str]>) -> Result<Self> {
        let tasks = store.task_skeletons(contexts)?;
        Self::build(dir, store, tasks)
    }

    /// The world of the conversations of `views`.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub(crate) fn for_views(dir: &DataDir, store: &'a Store, views: &[TaskView]) -> Result<Self> {
        let mut contexts: Vec<&str> = views.iter().map(|v| v.context_id.as_str()).collect();
        contexts.sort_unstable();
        contexts.dedup();
        Self::load(dir, store, Some(&contexts))
    }

    /// The world of `tasks`, every task in `store`, already read in full.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub(crate) fn with_tasks(dir: &DataDir, store: &'a Store, tasks: &[TaskView]) -> Result<Self> {
        Self::build(dir, store, tasks.iter().map(skeleton).collect())
    }

    fn build(dir: &DataDir, store: &'a Store, tasks: Vec<TaskView>) -> Result<Self> {
        let mut by_context: HashMap<String, Vec<TaskView>> = HashMap::new();
        for t in tasks {
            by_context.entry(t.context_id.clone()).or_default().push(t);
        }
        let PeerStandings {
            by_device: peers,
            key_unusable,
            own_device,
        } = peer_standings(dir, store)?;
        Ok(Self {
            store,
            by_context,
            peers,
            key_unusable,
            own_device,
            card_marks: RefCell::new(HashMap::new()),
            grants: RefCell::new(HashMap::new()),
            spent: RefCell::new(None),
            rev: 0,
            offline: false,
            terms: RefCell::new(HashMap::new()),
        })
    }

    /// The world, with A offline (no relay connection) or not. Unknown
    /// (a backend without a connection of its own) is online: no blocker.
    #[must_use]
    pub(crate) fn with_offline(mut self, offline: bool) -> Self {
        self.offline = offline;
        self
    }

    /// The world, with `rev` as the `actions_rev` of the views it fills: a
    /// number the caller took before reading anything for it, so a world
    /// read later never has a lower one.
    #[must_use]
    pub(crate) fn with_rev(mut self, rev: u64) -> Self {
        self.rev = rev;
        self
    }

    /// The `actions_rev` of the views this world fills.
    #[must_use]
    pub(crate) fn rev(&self) -> u64 {
        self.rev
    }

    /// Every task this world holds (as a skeleton).
    pub(crate) fn tasks(&self) -> impl Iterator<Item = &TaskView> {
        self.by_context.values().flatten()
    }

    /// The grant from `peer`, read once. An unreadable grant counts as
    /// none.
    fn grant(&self, peer: &DeviceId) -> Option<Grant> {
        self.grants
            .borrow_mut()
            .entry(peer.clone())
            .or_insert_with(|| stored_grant(self.store, peer).ok().flatten())
            .clone()
    }

    /// Whether the latest verified card for `view`'s agent says B holds
    /// the pair as own-device (read once per agent). No usable grant, no
    /// card, or a store that can't be read: no.
    fn card_marks(&self, peer: &DeviceId, view: &TaskView, usable: Option<&Grant>) -> bool {
        let Some(grant) = usable else {
            return false;
        };
        *self
            .card_marks
            .borrow_mut()
            .entry(view.agent_key.clone())
            .or_insert_with(|| {
                let agent = view.agent_key.split_once('/').map_or("", |(_, a)| a);
                super::own_device::card_marks_in(self.store, grant, peer, agent)
            })
    }

    /// Whether `view`'s spend cap is used up by the ledger's last figures
    /// (read once per world; an unreadable ledger counts as empty).
    fn spend_used_up(&self, conversation: &[TaskView], view: &TaskView) -> bool {
        if !super::own_caps::a_pays_mode(view.mode) {
            return false;
        }
        let mut spent = self.spent.borrow_mut();
        let spent = spent.get_or_insert_with(|| {
            let rows: Vec<LedgerEntry> = self
                .store
                .meta_prefixed(super::mode2::LEDGER)
                .map(|rows| {
                    rows.into_iter()
                        .filter_map(|(_, v)| serde_json::from_str(&v).ok())
                        .collect()
                })
                .unwrap_or_default();
            (spent_by_task(&rows), held_by_task(&rows))
        });
        spend_used_up(conversation, view, &spent.0, &spent.1)
    }

    /// What the card of `peer`'s agent `agent` says about B's copies,
    /// read once.
    fn terms(&self, peer: &DeviceId, agent: &str) -> Option<InstanceTerms> {
        self.terms
            .borrow_mut()
            .entry((peer.clone(), agent.to_owned()))
            .or_insert_with(|| super::card_terms(self.store, peer, agent))
            .clone()
    }

    fn conversation(&self, view: &TaskView) -> &[TaskView] {
        self.by_context
            .get(&view.context_id)
            .map_or(&[], Vec::as_slice)
    }

    /// The facts for `view`.
    #[must_use]
    pub(crate) fn facts(&self, view: &TaskView) -> ActionFacts {
        let Ok(peer) = Requester::task_peer(view) else {
            return ActionFacts::default();
        };
        let grant = self.grant(&peer);
        let grant = grant.as_ref();
        let conversation = self.conversation(view);
        let auto = auto_resubmit_max_of(grant);
        let usable = grant.filter(|g| g.status != GrantStatus::Revoked && !g.is_expired_at(now()));
        // The attempt-limit, time and spend rows come after
        // `not_resubmittable` and `already_resubmitted`: only an attempt
        // that may be re-run needs them.
        let rerunnable = rerunnable(view);
        ActionFacts {
            peer_unpaired: !self.peers.contains_key(&peer),
            peer_unverified: self.peers.get(&peer) == Some(&PeerStanding::Unverified),
            // As every send to it refuses (`key_unusable`): an answer and a
            // cancel too.
            peer_key_unusable: self.key_unusable.contains(&peer),
            grant_revoked: grant.is_some_and(|g| g.status == GrantStatus::Revoked),
            grant_expired: grant.is_some_and(|g| g.is_expired_at(now())),
            // As `send_task` and `resubmit_check` refuse: no grant, or one
            // that doesn't share the agent any more.
            agent_not_shared: grant.is_none()
                || usable.is_some_and(|g| g.agent(&view.agent_name).is_none()),
            // As `resubmit_check` refuses: the agent is shared, but not in
            // the task's mode any more.
            mode_not_allowed: usable
                .and_then(|g| g.agent(&view.agent_name))
                .is_some_and(|a| !super::own_caps::mode_allowed(a, view.mode)),
            // As `send_task` and `resubmit_check` refuse a Mode 3 task:
            // both devices must have marked the pair as the user's own.
            mode3_needs_own_device: view.mode == 3
                && !(self.own_device.contains(&peer) && self.card_marks(&peer, view, usable)),
            conversation_moved_on: conversation_moved_on(conversation, view, &peer),
            max_attempts: rerunnable && attempts_used_up(conversation, view),
            wall_clock_used_up: rerunnable && wall_clock_used_up(view),
            spend_used_up: rerunnable && self.spend_used_up(conversation, view),
            b_may_resubmit: in_conversation(conversation, view, &peer)
                .any(|o| b_may_resubmit_in(conversation, o, auto).is_some()),
            conversation_busy: conversation_busy(conversation, view, &peer),
            runtime_may_continue: runtime_may_continue(conversation, view, &peer),
            offline: self.offline,
            follow_up_starts_fresh: starts_fresh(
                conversation,
                view,
                &peer,
                self.terms(&peer, &view.agent_name).as_ref(),
            ),
        }
    }

    /// Recompute `view.actions` with its facts.
    pub(crate) fn apply(&self, view: &mut TaskView) {
        let facts = self.facts(view);
        view.refresh_actions(&facts);
        view.actions_rev = self.rev;
        view.mode3 = crate::mode3::view::TaskMode3::of(self.store, view);
    }

    /// When `view`'s facts next change by the clock alone, if they do: B's
    /// own resubmission or a turn B's agent may still run stops being
    /// possible, the grant expires, or the time cap of an attempt A could
    /// re-run runs out.
    #[must_use]
    pub(crate) fn changes_in(&self, view: &TaskView) -> Option<Duration> {
        let peer = Requester::task_peer(view).ok()?;
        let grant = self.grant(&peer);
        let conversation = self.conversation(view);
        let auto = auto_resubmit_max_of(grant.as_ref());
        let resubmit = in_conversation(conversation, view, &peer)
            .filter_map(|o| b_may_resubmit_in(conversation, o, auto))
            .min();
        let running =
            runtime_may_continue_for(conversation, view, &peer).map(Duration::from_millis);
        let expiry = grant
            .and_then(|g| g.expires_at)
            .and_then(|at| u64::try_from(at.unix_millis() - now().unix_millis()).ok())
            .filter(|ms| *ms > 0)
            .map(Duration::from_millis);
        // Only an ended attempt that may be re-run looks at its time cap.
        let time_cap = rerunnable(view)
            .then(|| wall_clock_left_ms(view))
            .flatten()
            .filter(|ms| *ms > 0)
            .map(Duration::from_millis);
        [resubmit, running, expiry, time_cap]
            .into_iter()
            .flatten()
            .min()
    }
}

/// Whether `view` is an attempt that may be re-run, newer attempts and
/// the facts aside: the only kind the resubmit facts are read for.
fn rerunnable(view: &TaskView) -> bool {
    view.is_resubmittable_kind() && !view.resubmitted
}

/// What each task's keys spent by the ledger's noted figures, in
/// picodollars by local ID. A key that never reached B (`unsent`) spent
/// nothing; one with no figure counts as nothing yet.
pub(super) fn spent_by_task(ledger: &[LedgerEntry]) -> HashMap<String, u128> {
    let mut spent: HashMap<String, u128> = HashMap::new();
    for e in ledger.iter().filter(|e| !e.unsent) {
        let pico = e
            .usage_usd
            .as_deref()
            .and_then(|u| u.parse::<batonly_core::types::Usd>().ok())
            .map_or(0, |u| u.picodollars());
        let sum = spent.entry(e.local_id.clone()).or_default();
        *sum = sum.saturating_add(pico);
    }
    spent
}

/// What each task's keys that are not deleted yet may still be charged,
/// in picodollars by local ID: each one's limit less what is noted as
/// spent (a key that never reached B, `unsent`, is left out). A key with
/// no limit on record counts as unbounded.
pub(super) fn held_by_task(ledger: &[LedgerEntry]) -> HashMap<String, u128> {
    let mut held: HashMap<String, u128> = HashMap::new();
    for e in ledger.iter().filter(|e| !e.unsent && e.state != "deleted") {
        let pico = |v: &Option<String>| {
            v.as_deref()
                .and_then(|u| u.parse::<batonly_core::types::Usd>().ok())
                .map(|u| u.picodollars())
        };
        let left = pico(&e.limit_usd).map_or(u128::MAX, |l| {
            l.saturating_sub(pico(&e.usage_usd).unwrap_or(0))
        });
        let sum = held.entry(e.local_id.clone()).or_default();
        *sum = sum.saturating_add(left);
    }
    held
}

/// Milliseconds until `view`'s wall clock runs out (0 once it has), if a
/// wall-clock cap holds and the clock started.
fn wall_clock_left_ms(view: &TaskView) -> Option<u64> {
    let end = view
        .wall_clock_ends_at()?
        .parse::<batonly_core::types::Timestamp>()
        .ok()?;
    Some(u64::try_from(end.unix_millis() - now().unix_millis()).unwrap_or(0))
}

/// Whether nothing is left of `view`'s time cap (A's clock): the wall
/// clock runs from the chain's first start, so a re-run has none.
fn wall_clock_used_up(view: &TaskView) -> bool {
    wall_clock_left_ms(view) == Some(0)
}

/// `t` without what the actions never look at (as
/// [`Store::task_skeletons`] reads it).
fn skeleton(t: &TaskView) -> TaskView {
    TaskView {
        trimmed: crate::bounds::Trimmed::default(),
        timeline: Vec::new(),
        artifacts: Vec::new(),
        prompt: String::new(),
        title: String::new(),
        status_message: None,
        usage: None,
        ..t.clone()
    }
}

/// Fill the actions of `views` with what the pairs, grants and
/// conversations in `data_dir` and `store` say (ui-contract.md § 2.5.8).
/// For a backend that reads the store itself (the desktop app's stand-in
/// when the real one can't start).
///
/// # Errors
///
/// The store fails; the views keep the actions the task alone decides.
pub fn apply_actions(data_dir: &Path, store: &Store, views: &mut [TaskView]) -> Result<()> {
    let world = ActionWorld::for_views(&DataDir::new(data_dir), store, views)?;
    for v in views {
        world.apply(v);
    }
    Ok(())
}
