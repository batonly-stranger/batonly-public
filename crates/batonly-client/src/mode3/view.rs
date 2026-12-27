//! What A's app shows of Mode 3 (ui-contract.md § 2.6): the agent's offer
//! ([`Mode3Offer`], `AgentSummary.mode3`) and the send request's Mode 3
//! fields ([`Mode3Send`]), and a task's Mode 3 state ([`TaskMode3`],
//! `TaskView.mode3`), read from A's attempt records. Codes and data only,
//! no words.

use batonly_core::mode3::{CardResources, CardSandbox, EgressEntry, Platform, Resources};
use serde::{Deserialize, Serialize};

use super::approval::{Approval, Mode3Settings, backend_can_build, granted, host_platform};
use super::outputs::OutputsView;
use super::record::{self, AttemptRecord, AttemptState, SlotHolder};

/// `AgentSummary.mode3` (ui-contract.md § 2.6.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mode3Offer {
    /// Whether A can use Mode 3 with this agent now.
    pub available: bool,
    /// Why not: `relay_no_stream`, `platform_unsupported`,
    /// `resources_unsupported`, `backend_missing`, `home_path_too_long`,
    /// `too_many_sandboxes` (every slot is taken now: said before a send;
    /// a task already sent that then finds no slot waits, and ends with
    /// `mode3_no_sandbox_slot`), `needs_reapproval`.
    pub unavailable_reason: Option<String>,
    /// The image, pinned by digest (B's text: show verbatim).
    pub image: String,
    /// The registry the image comes from (B's text).
    pub registry_host: String,
    /// Uncompressed size, MiB.
    pub size_mib: u64,
    /// The card's platforms.
    pub platforms: Vec<Platform>,
    /// What B asks for.
    pub resources_requested: CardResources,
    /// The card's request capped by A's settings: the most A can approve.
    pub resources_granted: Resources,
    /// The card's egress list (B's text).
    pub egress: Vec<String>,
    /// Always `ssh`.
    pub tool_tunnel: String,
    /// The current card's revision.
    pub card_revision: u64,
    /// The revision A approved, while the approval holds.
    pub approved_revision: Option<u64>,
    /// What A approved, while it holds.
    pub approved: Option<ApprovedTerms>,
    /// `microsandbox` (E2B is #21).
    pub backend: String,
}

/// `TaskView.mode3` (ui-contract.md § 2.6.5, § 2.6.6): where the task's
/// newest Mode 3 attempt stands. Derived from A's attempt records on each
/// read; never stored with the task.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskMode3 {
    /// A turn of this task runs in the sandbox now (the attempt serves and
    /// the task works): this task's share of `power_status.running_turns`.
    pub turn_running: bool,
    /// The newest attempt's sandbox.
    pub sandbox: Option<SandboxView>,
    /// The offer to run the task again in its kept sandbox.
    pub wake_offer: Option<WakeOffer>,
    /// What copy-out brought back (the newest attempt that has any).
    pub outputs: Option<OutputsView>,
    /// Seconds the newest attempt's sandbox ran, measured by A.
    pub sandbox_s: u64,
    /// The same over every attempt of the task.
    pub chain_sandbox_s: u64,
}

/// `power_status()` (ui-contract.md § 2.6.4): the app-wide keep-awake
/// state, with how many Mode 3 turns run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowerStatus {
    /// `held`, `not_held` or `unsupported`.
    pub keep_awake: String,
    /// Turns running now, over every Mode 3 task.
    pub running_turns: u32,
    /// `None`: not known (don't ask).
    pub on_battery: Option<bool>,
}

impl PowerStatus {
    /// Nothing runs and nothing is held: what an app that doesn't run
    /// Mode 3 reports.
    #[must_use]
    pub fn idle() -> Self {
        Self::from_parts(false, 0, 0, None)
    }

    /// The status from what the app knows: whether this platform can hold
    /// the assertion, how many attempts hold it, the turns running.
    #[must_use]
    pub fn from_parts(
        supported: bool,
        held: usize,
        running_turns: u32,
        on_battery: Option<bool>,
    ) -> Self {
        let keep_awake = if !supported {
            "unsupported"
        } else if held > 0 {
            "held"
        } else {
            "not_held"
        };
        Self {
            keep_awake: keep_awake.to_owned(),
            running_turns,
            on_battery,
        }
    }

    /// Whether the computer may sleep during a task: a turn runs and the
    /// assertion isn't held.
    #[must_use]
    pub fn awake_lost(&self) -> bool {
        self.running_turns > 0 && self.keep_awake != "held"
    }
}

/// A sandbox as the UI shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxView {
    /// `waiting_for_slot`, `preparing`, `running`, `stopping`, `kept`,
    /// `kept_for_inspection` or `gone` (destroyed, or never made).
    pub state: String,
    /// When a kept sandbox is destroyed (RFC 3339).
    pub keep_until: Option<String>,
    /// For `waiting_for_slot`: the sandboxes that hold A's slots
    /// (`max_sandboxes`), by their task, each `in_use`, `kept` or
    /// `kept_for_inspection`. Empty in any other state.
    #[serde(default)]
    pub slot_holders: Vec<SlotHolder>,
    /// For `waiting_for_slot`: when the wait ends the attempt (RFC 3339).
    #[serde(default)]
    pub slot_wait_until: Option<String>,
    /// For `gone`: `mode3_no_sandbox_slot` when the attempt ended because
    /// no slot came free in time. `None` otherwise (A's other codes are
    /// not in the view yet).
    #[serde(default)]
    pub error_code: Option<String>,
}

/// `SandboxView.error_code` of an attempt that ended waiting for a slot.
pub const NO_SANDBOX_SLOT: &str = "mode3_no_sandbox_slot";

/// The offer to resubmit into a kept sandbox (§ 2.6.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeOffer {
    /// When the attempt ended.
    pub offered_at: Option<String>,
    /// A turned on resubmission on wake: the app does it by itself.
    pub auto: bool,
    pub keep_until: Option<String>,
}

impl TaskMode3 {
    /// The Mode 3 state of `task` from `recs`, its attempts. `None` for a
    /// task of another mode or one with no attempt.
    #[must_use]
    pub fn from_records(
        task: &super::super::model::TaskView,
        recs: &[AttemptRecord],
        now_ms: u64,
    ) -> Option<Self> {
        if task.mode != 3 {
            return None;
        }
        let newest = recs
            .iter()
            .max_by_key(|r| (r.requested_at.as_str(), r.updated_ms))?;
        // Requested with every slot taken: the host wrote who holds them.
        let waiting = (newest.state == AttemptState::Requested)
            .then_some(newest.slot_wait.as_ref())
            .flatten();
        let state = match newest.state {
            AttemptState::Requested if waiting.is_some() => "waiting_for_slot",
            AttemptState::Requested | AttemptState::Preparing => "preparing",
            AttemptState::Offered | AttemptState::Serving => "running",
            AttemptState::Ending => "stopping",
            AttemptState::Kept => "kept",
            AttemptState::KeptForInspection => "kept_for_inspection",
            AttemptState::Destroyed | AttemptState::Failed => "gone",
        };
        let kept = matches!(
            newest.state,
            AttemptState::Kept | AttemptState::KeptForInspection
        );
        let interrupted = task.reason.as_deref() == Some("sandbox_unavailable")
            || newest.end_cause.as_deref() == Some("unreachable");
        let wake_offer = (newest.state == AttemptState::Kept
            && interrupted
            && !newest.wake_dismissed)
            .then(|| WakeOffer {
                offered_at: newest.ended_at.clone(),
                auto: newest.auto_resubmitted,
                keep_until: newest.keep_until.clone(),
            });
        Some(Self {
            turn_running: newest.state == AttemptState::Serving
                && task.state == Some(crate::model::TaskState::Working),
            sandbox: Some(SandboxView {
                state: state.to_owned(),
                keep_until: kept.then(|| newest.keep_until.clone()).flatten(),
                slot_holders: waiting.map(|w| w.holders.clone()).unwrap_or_default(),
                slot_wait_until: waiting.map(|w| w.until.clone()),
                error_code: (newest.state == AttemptState::Failed
                    && newest.error_code.as_deref()
                        == Some(batonly_core::mode3::detail::NO_SANDBOX_SLOT))
                .then(|| NO_SANDBOX_SLOT.to_owned()),
            }),
            wake_offer,
            // Without `dir`: an absolute path in A's data folder, which has
            // the user's name in it, is nothing the view needs.
            outputs: recs
                .iter()
                .filter(|r| r.outputs.is_some())
                .max_by_key(|r| (r.requested_at.as_str(), r.updated_ms))
                .and_then(|r| r.outputs.clone())
                .map(|mut o| {
                    o.dir = None;
                    o
                }),
            sandbox_s: newest.sandbox_s(now_ms),
            chain_sandbox_s: recs.iter().map(|r| r.sandbox_s(now_ms)).sum(),
        })
    }

    /// [`Self::from_records`] with the records read from `store` (the
    /// attempts of the task and of the tasks it was resubmitted from).
    /// `None` when they can't be read.
    #[must_use]
    pub fn of(store: &crate::store::Store, task: &super::super::model::TaskView) -> Option<Self> {
        if task.mode != 3 {
            return None;
        }
        let recs = record::for_local(store, &task.local_id).ok()?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        Self::from_records(task, &recs, now)
    }
}

/// The resources and egress A approved for an agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedTerms {
    /// The most a task may use.
    pub resources: Resources,
    /// The most a task may reach.
    pub egress: Vec<EgressEntry>,
}

/// What decides whether Mode 3 is available on this machine now.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Mode3Env {
    /// The relay advertises the `stream` feature (`None`: not known yet,
    /// e.g. never connected).
    pub relay_stream: Option<bool>,
    /// Why the sandbox backend can't run, as an `unavailable_reason` code
    /// (`backend_missing`, `home_path_too_long`); `None` when it runs.
    pub backend_problem: Option<String>,
    /// Sandboxes running now.
    pub running_sandboxes: u32,
}

impl Mode3Offer {
    /// The offer for `card` (current revision `card_revision`), with A's
    /// approval if any, A's settings and the machine's state.
    #[must_use]
    pub fn new(
        card: &CardSandbox,
        card_revision: u64,
        approval: Option<&Approval>,
        settings: &Mode3Settings,
        env: &Mode3Env,
    ) -> Self {
        // An approval above what the card offers or A's settings allow now
        // (a card that narrowed its egress, settings that were lowered)
        // does not hold: the offer shows it as `needs_reapproval` (R3).
        let approval = approval
            .filter(|a| a.holds_for(card))
            .filter(|a| a.within_offer(card, settings).is_ok());
        let reason = if env.relay_stream == Some(false) {
            Some("relay_no_stream")
        } else if !host_platform().is_some_and(|p| card.platforms.contains(&p)) {
            Some("platform_unsupported")
        } else if !backend_can_build(&granted(card, settings)) {
            // The card asks for less than the backend can build.
            Some("resources_unsupported")
        } else if let Some(p) = &env.backend_problem {
            Some(p.as_str())
        } else if env.running_sandboxes >= settings.max_sandboxes {
            Some("too_many_sandboxes")
        } else {
            None
        };
        Self {
            available: reason.is_none(),
            unavailable_reason: reason.map(str::to_owned),
            image: card.image.to_string(),
            registry_host: registry_host(card.image.as_str()).to_owned(),
            size_mib: card.size_mib,
            platforms: card.platforms.clone(),
            resources_requested: card.resources,
            resources_granted: granted(card, settings),
            egress: card.egress.iter().map(ToString::to_string).collect(),
            tool_tunnel: "ssh".into(),
            card_revision,
            approved_revision: approval.map(|a| a.card_revision),
            approved: approval.map(|a| ApprovedTerms {
                resources: a.resources,
                egress: a.egress.clone(),
            }),
            backend: "microsandbox".into(),
        }
    }

    /// Whether A holds an approval that is no longer valid (the image
    /// changed): shown as `needs_reapproval`.
    #[must_use]
    pub fn mark_reapproval(mut self, had_approval: bool) -> Self {
        if had_approval && self.approved.is_none() && self.unavailable_reason.is_none() {
            self.available = false;
            self.unavailable_reason = Some("needs_reapproval".into());
        }
        self
    }
}

/// The registry host of an image reference: its first component when that
/// has a `.` or `:` or is `localhost`, else Docker Hub.
#[must_use]
pub fn registry_host(image: &str) -> &str {
    match image.split_once('/') {
        Some((first, _)) if first.contains(['.', ':']) || first == "localhost" => first,
        _ => "docker.io",
    }
}

/// The Mode 3 part of a send (`SendTaskRequest.mode3`,
/// [`crate::requester::SendTask::mode3`]): what A chose within its
/// approval, and A-local options that are never sent to B.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mode3Send {
    /// Resources for the sidecar block. Absent: the approval's.
    #[serde(default)]
    pub resources: Option<Resources>,
    /// Egress for the sidecar block, a subset of the approval's. Absent:
    /// the approval's.
    #[serde(default)]
    pub egress: Option<Vec<EgressEntry>>,
    /// `keep_s`. Absent: [`DEFAULT_KEEP_S`].
    #[serde(default)]
    pub keep_s: Option<u64>,
    /// A-local: keep the sandbox paused 24 h after a failure.
    #[serde(default)]
    pub keep_for_inspection: bool,
    /// A-local: A confirmed starting a Mode 3 task on battery.
    #[serde(default)]
    pub battery_ok: bool,
}

/// The default `keep_s` (spec § 4.4).
pub const DEFAULT_KEEP_S: u64 = 3600;

#[cfg(test)]
mod tests {
    use super::*;

    const IMG: &str =
        "ghcr.io/x/tools@sha256:1829893486be257df5049ab3b7fc95afbd0fc09d89803cbc580bda1ba5386b29";

    fn card(resources: &serde_json::Value) -> CardSandbox {
        CardSandbox::from_card(&serde_json::json!({
            "image": IMG, "size_mib": 100,
            "platforms": ["linux/arm64", "linux/amd64"],
            "resources": resources,
            "egress": ["pypi.org:443"]
        }))
        .unwrap()
    }

    fn task(
        mode: u8,
        state: Option<crate::model::TaskState>,
        reason: Option<&str>,
    ) -> crate::model::TaskView {
        serde_json::from_value(serde_json::json!({
            "local_id": "l1", "task_id": null, "context_id": "c1",
            "agent_key": "peer/agent", "agent_name": "agent", "peer_name": "B",
            "skill_id": null, "mode": mode, "caps": {}, "title": "t", "prompt": "p",
            "attachments": [], "delivery": "sending", "state": state,
            "reason": reason, "waiting_on": null, "status_message": null,
            "resubmittable": null, "artifacts": [], "usage": null, "timeline": [],
            "results_dir": null, "created_at": "2026-11-18T00:00:00Z",
            "updated_at": "2026-11-18T00:00:00Z", "version": 0,
            "status": "sending", "status_label": ""
        }))
        .unwrap()
    }

    fn attempt(tunnel: &str, state: AttemptState, requested: &str) -> AttemptRecord {
        serde_json::from_value(serde_json::json!({
            "tunnel_id": tunnel, "local_id": "l1", "task_id": "t1", "peer": "p",
            "sandbox": "bt-0123456789", "state": state,
            "client_key": "U1TDw55SP0x13ArCbIsZAvRHsG878VBGHDp-nHErxX4",
            "secret_ref": "m3ss-x", "requested_at": requested
        }))
        .unwrap()
    }

    /// #761: a requested attempt with no slot says so, with who holds the
    /// slots; one that gave up says why.
    #[test]
    fn a_wait_for_a_slot_and_its_end_are_in_the_view() {
        let t = task(3, None, None);
        let mut a = attempt("a", AttemptState::Requested, "2026-11-19T00:00:00Z");
        let m = TaskMode3::from_records(&t, std::slice::from_ref(&a), 0).unwrap();
        let s = m.sandbox.unwrap();
        assert_eq!(s.state, "preparing");
        assert!(s.slot_holders.is_empty() && s.slot_wait_until.is_none());
        let holders = vec![
            SlotHolder {
                local_id: "l2".into(),
                state: "kept".into(),
                keep_until: Some("2026-11-19T01:00:00Z".into()),
            },
            SlotHolder {
                local_id: "l3".into(),
                state: "in_use".into(),
                keep_until: None,
            },
        ];
        a.slot_wait = Some(record::SlotWait {
            until: "2026-11-19T00:55:00Z".into(),
            holders: holders.clone(),
        });
        let m = TaskMode3::from_records(&t, std::slice::from_ref(&a), 0).unwrap();
        let s = m.sandbox.unwrap();
        assert_eq!(s.state, "waiting_for_slot");
        assert_eq!(s.slot_holders, holders);
        assert_eq!(s.slot_wait_until.as_deref(), Some("2026-11-19T00:55:00Z"));
        assert_eq!(s.error_code, None);
        assert_eq!(
            serde_json::to_value(&s).unwrap()["slot_holders"][0],
            serde_json::json!({"local_id": "l2", "state": "kept", "keep_until": "2026-11-19T01:00:00Z"})
        );
        // A slot came free: the old wait is not shown.
        a.state = AttemptState::Preparing;
        let s = TaskMode3::from_records(&t, std::slice::from_ref(&a), 0)
            .unwrap()
            .sandbox
            .unwrap();
        assert_eq!(s.state, "preparing");
        assert!(s.slot_holders.is_empty() && s.slot_wait_until.is_none());
        // The wait ended the attempt.
        a.state = AttemptState::Failed;
        a.error_code = Some("no_sandbox_slot".into());
        let s = TaskMode3::from_records(&t, std::slice::from_ref(&a), 0)
            .unwrap()
            .sandbox
            .unwrap();
        assert_eq!(s.state, "gone");
        assert_eq!(s.error_code.as_deref(), Some("mode3_no_sandbox_slot"));
        assert_eq!(s.slot_holders, []);
        // Another failure has no code in the view yet.
        a.error_code = Some("pull_failed".into());
        let s = TaskMode3::from_records(&t, &[a], 0)
            .unwrap()
            .sandbox
            .unwrap();
        assert_eq!(s.error_code, None);
    }

    #[test]
    fn a_tasks_mode3_state_follows_its_newest_attempt() {
        use crate::model::TaskState::Working;
        let t = task(3, Some(Working), None);
        // Not Mode 3, or no attempt: nothing.
        assert!(
            TaskMode3::from_records(
                &task(2, None, None),
                &[attempt("a", AttemptState::Serving, "1")],
                0
            )
            .is_none()
        );
        assert!(TaskMode3::from_records(&t, &[], 0).is_none());
        // A turn runs while the attempt serves and the task works.
        let mut a = attempt("a", AttemptState::Serving, "2026-11-19T00:00:00Z");
        a.sandbox_ms = 4_000;
        let m = TaskMode3::from_records(&t, std::slice::from_ref(&a), 0).unwrap();
        assert!(m.turn_running);
        assert_eq!(m.sandbox.as_ref().unwrap().state, "running");
        assert_eq!(m.sandbox_s, 4);
        assert!(
            !TaskMode3::from_records(&task(3, None, None), std::slice::from_ref(&a), 0)
                .unwrap()
                .turn_running
        );
        for (st, want) in [
            (AttemptState::Requested, "preparing"),
            (AttemptState::Preparing, "preparing"),
            (AttemptState::Offered, "running"),
            (AttemptState::Ending, "stopping"),
            (AttemptState::Kept, "kept"),
            (AttemptState::KeptForInspection, "kept_for_inspection"),
            (AttemptState::Destroyed, "gone"),
            (AttemptState::Failed, "gone"),
        ] {
            let a = attempt("a", st, "1");
            let m = TaskMode3::from_records(&t, &[a], 0).unwrap();
            assert_eq!(m.sandbox.unwrap().state, want);
        }
    }

    #[test]
    fn the_wake_offer_is_a_kept_sandbox_of_an_interrupted_task() {
        let t = task(
            3,
            Some(crate::model::TaskState::Failed),
            Some("sandbox_unavailable"),
        );
        let mut a = attempt("a", AttemptState::Kept, "1");
        a.keep_until = Some("2026-11-20T00:00:00Z".into());
        a.ended_at = Some("2026-11-19T00:00:00Z".into());
        let m = TaskMode3::from_records(&t, std::slice::from_ref(&a), 0).unwrap();
        let w = m.wake_offer.expect("an offer");
        assert_eq!(w.keep_until.as_deref(), Some("2026-11-20T00:00:00Z"));
        assert!(!w.auto);
        assert_eq!(
            m.sandbox.unwrap().keep_until.as_deref(),
            Some("2026-11-20T00:00:00Z")
        );
        // Dismissed, kept for another reason, or already gone: none.
        a.wake_dismissed = true;
        assert!(
            TaskMode3::from_records(&t, std::slice::from_ref(&a), 0)
                .unwrap()
                .wake_offer
                .is_none()
        );
        a.wake_dismissed = false;
        let done = task(3, Some(crate::model::TaskState::Completed), None);
        assert!(
            TaskMode3::from_records(&done, std::slice::from_ref(&a), 0)
                .unwrap()
                .wake_offer
                .is_none()
        );
        a.state = AttemptState::Destroyed;
        assert!(
            TaskMode3::from_records(&t, &[a], 0)
                .unwrap()
                .wake_offer
                .is_none()
        );
    }

    #[test]
    fn seconds_and_outputs_add_up_over_the_attempts() {
        let t = task(3, None, None);
        let mut old = attempt("a", AttemptState::Destroyed, "2026-11-19T00:00:00Z");
        old.sandbox_ms = 10_000;
        old.outputs = Some(OutputsView {
            partial: true,
            dir: Some("/home/someone/.batonly/mode3/outputs/x".into()),
            ..OutputsView::default()
        });
        let mut new = attempt("b", AttemptState::Serving, "2026-11-19T01:00:00Z");
        new.sandbox_ms = 5_000;
        let m = TaskMode3::from_records(&t, &[old, new], 0).unwrap();
        assert_eq!(m.sandbox_s, 5);
        assert_eq!(m.chain_sandbox_s, 15);
        let o = m.outputs.unwrap();
        assert!(o.partial, "the newest that has any");
        assert!(o.dir.is_none(), "no path of A's data folder in the view");
    }

    #[test]
    fn power_status_says_what_the_assertion_does() {
        let p =
            |supported, held, turns| PowerStatus::from_parts(supported, held, turns, Some(true));
        assert_eq!(p(false, 0, 0).keep_awake, "unsupported");
        assert_eq!(p(true, 0, 0).keep_awake, "not_held");
        assert_eq!(p(true, 2, 2).keep_awake, "held");
        assert!(!p(true, 2, 2).awake_lost());
        assert!(
            p(true, 0, 1).awake_lost(),
            "a turn runs and nothing is held"
        );
        assert!(!p(true, 0, 0).awake_lost(), "nothing runs");
        assert_eq!(PowerStatus::idle().running_turns, 0);
        assert_eq!(p(true, 0, 1).on_battery, Some(true));
    }

    #[test]
    fn registry_hosts() {
        assert_eq!(registry_host("ghcr.io/x/y@sha256:1"), "ghcr.io");
        assert_eq!(registry_host("localhost/x@sha256:1"), "localhost");
        assert_eq!(registry_host("alpine@sha256:1"), "docker.io");
        assert_eq!(registry_host("library/alpine@sha256:1"), "docker.io");
    }

    #[test]
    fn the_offer_says_why_it_is_unavailable() {
        let s = Mode3Settings::default();
        let c = card(&serde_json::json!({}));
        let env = Mode3Env::default();
        let o = Mode3Offer::new(&c, 3, None, &s, &env);
        assert_eq!(o.card_revision, 3);
        assert_eq!(o.image, IMG);
        assert!(o.approved.is_none());
        // On a platform the sandbox can run on, nothing else is missing.
        if host_platform().is_some() {
            assert!(o.available, "{o:?}");
        } else {
            assert_eq!(
                o.unavailable_reason.as_deref(),
                Some("platform_unsupported")
            );
        }
        let no_stream = Mode3Env {
            relay_stream: Some(false),
            ..Mode3Env::default()
        };
        assert_eq!(
            Mode3Offer::new(&c, 3, None, &s, &no_stream)
                .unavailable_reason
                .as_deref(),
            Some("relay_no_stream")
        );
        // A card that asks for less than the backend can build.
        let small = card(&serde_json::json!({"memory_mib": 128}));
        let o = Mode3Offer::new(&small, 3, None, &s, &env);
        if host_platform().is_some() {
            assert_eq!(
                o.unavailable_reason.as_deref(),
                Some("resources_unsupported")
            );
        }
    }

    #[test]
    fn a_lost_approval_needs_reapproval() {
        let s = Mode3Settings::default();
        let c = card(&serde_json::json!({}));
        let o = Mode3Offer::new(&c, 3, None, &s, &Mode3Env::default());
        let o2 = o.clone().mark_reapproval(false);
        assert_eq!(o2, o);
        let o3 = o.mark_reapproval(true);
        if host_platform().is_some() {
            assert!(!o3.available);
            assert_eq!(o3.unavailable_reason.as_deref(), Some("needs_reapproval"));
        }
    }
}
