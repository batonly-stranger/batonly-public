//! A stand-in for the network: simulated peers whose tasks move through the
//! protocol's states on a clock (#15, until #10 and #11 land).
//!
//! The agents are built from the spec's signed example card and grant
//! (`docs/protocol/examples/`), plus one hand-made Hermes agent, through the
//! same [`crate::cards::summarize`] the real backend will use.
//!
//! Words in the prompt choose what B's side does, so every display status can
//! be shown and tested:
//!
//! | Prompt contains | What happens |
//! | --- | --- |
//! | (nothing special) | Sending → … → Working → Done, with a result |
//! | `?` at the end, or `ask me` | the agent asks A a question (*Needs your answer*) |
//! | an `ask` skill (e.g. *Send email*) | B approves at start; `decline` makes B decline |
//! | `fail` | the agent fails (`runtime_error`, resubmittable) |
//! | `restart` | B's computer restarts mid-task (`interrupted`) |
//! | `offline` | B's computer stays offline; the request expires (*Not delivered*) |
//! | Mode 2 with a spend cap under $0.05 | the spend cap is hit (`cap_spend`) |
//!
//! Time is virtual: [`MockBackend::advance`] moves it, and
//! [`MockBackend::start_clock`] drives it in real time for the app.

use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};

use batonly_core::grant::{Grant, SkillPolicy};
use batonly_core::jws::{self, DocumentType};
use batonly_core::types::{DeviceId, Mode, Timestamp};
use ed25519_dalek::SigningKey;

use crate::backend::{AppBackend, BackendError, BackendResult, EventSink};
use crate::model::{
    AgentSummary, Artifact, Caps, DeliveryState, DisplayStatus, SendTaskRequest, Speaker,
    TaskState, TaskView, TimelineEntry, Usage, reason,
};
use crate::store::Store;
use crate::{cards, clock, results, validate};

const PEER_NAME: &str = "Sam";
const EXAMPLE_CARD: &str = include_str!("../../../docs/protocol/examples/agent-card.valid.json");
const EXAMPLE_GRANT: &str = include_str!("../../../docs/protocol/examples/grant.valid.json");
/// Device B's Ed25519 seed from the spec's **public test vectors**
/// (`docs/protocol/validate.py`: blake2b-256 of "batonly test vector: device B").
/// It signs the mock's second card and the re-issued grant. Never a real key.
pub(crate) const TEST_SEED_DEVICE_B: [u8; 32] = [
    0x7b, 0x79, 0x90, 0x72, 0x0f, 0xe3, 0x7e, 0xbd, 0x6d, 0x12, 0xfd, 0x66, 0xe1, 0x65, 0x53, 0xa1,
    0xe4, 0x4d, 0x7d, 0x33, 0xa1, 0x92, 0x53, 0xba, 0xbc, 0x39, 0xf4, 0x4c, 0xc8, 0x93, 0x1f, 0x31,
];

/// One change B's side makes to a task.
#[derive(Debug, Clone)]
enum Change {
    Delivery(DeliveryState),
    State {
        state: TaskState,
        reason: Option<&'static str>,
        waiting_on: Option<&'static str>,
        message: Option<String>,
        resubmittable: Option<bool>,
    },
    Artifact(Artifact),
    Usage(Usage),
    TaskId(String),
}

#[derive(Debug)]
struct Step {
    at_ms: u64,
    change: Change,
}

struct Inner {
    agents: Vec<AgentSummary>,
    /// Notices about the demo agents, until dismissed: one that the
    /// research agent became shared, so the UI has one to show.
    notices: Vec<crate::model::AgentNotice>,
    /// Newest first.
    tasks: Vec<TaskView>,
    plans: HashMap<String, VecDeque<Step>>,
    /// Virtual milliseconds since the backend started.
    now_ms: u64,
    epoch_ms: u64,
    counter: u64,
    /// State changes that broke the lifecycle diagram. Always 0 unless the mock has a bug.
    violations: u64,
    /// A's Mode 2 key ceiling (in memory only).
    ceiling: crate::requester::KeyCeiling,
}

/// The mock backend. Cheap to share: wrap it in an [`Arc`].
pub struct MockBackend {
    inner: Mutex<Inner>,
    sink: Mutex<Option<Arc<dyn EventSink>>>,
    results_base: Option<PathBuf>,
    /// Where every task change is saved, if anywhere.
    store: Option<Arc<Store>>,
    /// Tasks whose latest change failed to save, with the error. An entry
    /// clears only when that same task saves successfully.
    save_errors: Mutex<HashMap<String, String>>,
}

fn state(state: TaskState) -> Change {
    Change::State {
        state,
        reason: None,
        waiting_on: None,
        message: None,
        resubmittable: None,
    }
}

fn usage(
    seq: u64,
    is_final: bool,
    wall_clock_s: u64,
    turns: u64,
    mode: u8,
    cost: &str,
    cap_hit: Option<&str>,
) -> Change {
    let mode2 = mode == 2;
    Change::Usage(Usage {
        seq,
        is_final,
        wall_clock_s,
        turns,
        cost_usd: mode2.then(|| cost.to_owned()),
        cost_source: if mode2 {
            "provider_reported"
        } else {
            "unknown"
        }
        .to_owned(),
        cap_hit: cap_hit.map(str::to_owned),
        payer: if mode2 {
            crate::model::Payer::Requester
        } else {
            crate::model::Payer::Provider
        },
    })
}

/// The second demo agent: a Hermes "Ops helper", signed like a real card.
fn ops_card(provider: &DeviceId, grant: &Grant, key: &SigningKey) -> Value {
    let mut card = json!({
        "name": "Ops helper",
        "description": "Checks services, reads logs and drafts fixes. Shared by Sam.",
        "version": "1",
        "supportedInterfaces": [{"url": format!("batonly:{}/agents/ops", provider.as_str()),
                                 "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}],
        "capabilities": {"extensions": [
            {"uri": "https://batonly.ai/ext/compute/v1", "params": {
                "v": 1, "agent_id": "ops", "provider": provider.as_str(), "grant_id": grant.grant_id.as_str(),
                "grant_revision": grant.revision, "card_revision": 1, "issued_at": "2026-11-12T14:05:00Z",
                "runtime": {"kind": "hermes"}, "modes": [{"mode": 1}], "default_mode": 1,
                "caps": {"wall_clock_s": 7200, "turns": 200},
                "limits": {"accepts_files": true, "max_file_bytes": 10_485_760},
                "behaviour": {"progress": "messages", "cancel_stops_runtime": true},
                "isolation": "per_requester", "conversation_epoch": "5f0c1a2b3d4e",
                "retention": {"after_revoke_days": 0, "after_expiry_days": 30}}},
            {"uri": "https://batonly.ai/ext/task/v1", "required": true}]},
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain", "text/markdown"],
        "skills": [
            {"id": "triage", "name": "Triage", "description": "Read logs and explain what broke"},
            {"id": "draft-fix", "name": "Draft a fix", "description": "Propose a patch (B approves each task)"}
        ]
    });
    let sig = jws::sign(&card, key, DocumentType::AgentCard).expect("mock card signs");
    card["signatures"] = json!([sig]);
    card
}

/// The demo agents, built the way the real backend will: verify the grant
/// against the pinned peer, then verify each card and apply the grant.
fn demo_agents() -> Vec<AgentSummary> {
    let card: Value = serde_json::from_str(EXAMPLE_CARD).expect("spec example card is JSON");
    let raw_grant: Value = serde_json::from_str(EXAMPLE_GRANT).expect("spec example grant is JSON");
    let key = SigningKey::from_bytes(&TEST_SEED_DEVICE_B);
    let provider = DeviceId::from_verifying_key(&key.verifying_key());
    let mut grant =
        Grant::verify(&raw_grant, &provider).expect("spec example grant verifies against device B");

    // Re-issue the grant with the ops agent added, as B's connector would, and a
    // fresh expiry: the example's own (2027-02-12) would end the demo on that date.
    let now = Timestamp::now();
    let mut ops = grant.agents[0].clone();
    ops.agent_id = "ops".parse().expect("slug");
    ops.skills = [
        ("triage".to_owned(), SkillPolicy::Auto),
        ("draft-fix".to_owned(), SkillPolicy::Ask),
    ]
    .into_iter()
    .collect();
    ops.modes = vec![Mode::BHosts];
    ops.default_mode = Mode::BHosts;
    ops.caps = Some(Caps {
        spend_usd: None,
        wall_clock_s: Some(7200),
        turns: Some(200),
    });
    grant.agents.push(ops);
    grant.revision += 1;
    grant.issued_at = now;
    grant.expires_at = Some(now.plus_seconds(90 * 86_400));
    let grant = grant.sign(&key).expect("re-issued grant signs");
    let grant = Grant::verify(&grant.to_value(), &provider).expect("re-issued grant verifies");

    vec![
        cards::summarize(&card, &grant, &provider, PEER_NAME, now)
            .expect("spec example card verifies"),
        cards::summarize(
            &ops_card(&provider, &grant, &key),
            &grant,
            &provider,
            PEER_NAME,
            now,
        )
        .expect("ops card verifies"),
    ]
}

/// The research agent's copy became shared (instances.md § 6.2).
fn demo_notices() -> Vec<crate::model::AgentNotice> {
    let key = SigningKey::from_bytes(&TEST_SEED_DEVICE_B);
    let provider = DeviceId::from_verifying_key(&key.verifying_key());
    let mut params = serde_json::Map::new();
    params.insert("device_id".into(), json!(provider.as_str()));
    params.insert("agent_id".into(), json!("research"));
    vec![crate::model::AgentNotice {
        code: crate::model::notice::AGENT_BECAME_SHARED.to_owned(),
        params,
        at: clock::rfc3339(clock::now_ms()),
    }]
}

fn title_from(prompt: &str) -> String {
    let first = prompt
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("Task")
        .trim();
    if first.chars().count() > 60 {
        format!("{}…", first.chars().take(59).collect::<String>())
    } else {
        first.to_owned()
    }
}

impl MockBackend {
    /// Start a task for `request`, with what B does planned from
    /// `plan_as`; `resubmit_of` links a resubmission to the old attempt.
    fn start(
        &self,
        request: &SendTaskRequest,
        plan_as: &SendTaskRequest,
        resubmit_of: Option<String>,
    ) -> BackendResult<TaskView> {
        let view = {
            let mut inner = self.lock();
            let agent = inner
                .agents
                .iter()
                .find(|a| a.key == request.agent_key)
                .cloned()
                .ok_or_else(|| BackendError::UnknownAgent(request.agent_key.clone()))?;
            validate::spend_present(request)?;
            validate::check_send_coded(&agent, &inner.ceiling, request)?;
            inner.counter += 1;
            let n = inner.counter;
            let now = Self::now_iso(&inner);
            let local_id = format!("local-{:012x}", inner.epoch_ms * 1000 + n);
            // A follow-up keeps the conversation of the task it follows.
            let context_id = match request.follow_up_of.as_deref() {
                None => format!("ctx-{:012x}", inner.epoch_ms * 1000 + n),
                Some(o) => {
                    let t = inner
                        .tasks
                        .iter()
                        .find(|t| t.local_id == o)
                        .ok_or_else(|| {
                            BackendError::Invalid("there is no such task to follow up".into())
                        })?;
                    if t.agent_key != request.agent_key
                        || !t.state.is_some_and(TaskState::is_terminal)
                    {
                        return Err(BackendError::Invalid(
                            "a follow-up goes to the same agent, once its task has ended".into(),
                        ));
                    }
                    t.context_id.clone()
                }
            };
            let mut view = TaskView {
                local_id: local_id.clone(),
                task_id: None,
                context_id,
                agent_key: agent.key.clone(),
                agent_name: agent.name.clone(),
                peer_name: agent.peer_name.clone(),
                skill_id: request.skill_id.clone(),
                mode: request.mode,
                caps: request.caps.clone(),
                b_caps: None,
                wall_clock_started_at: None,
                title: title_from(&request.prompt),
                prompt: request.prompt.clone(),
                attachments: request.attachments.clone(),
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
                conversation_epoch: None,
                starter: None,
                paid_instead: None,
                auto_pay_note: None,
                isolation: None,
                grant_id: None,
                waiting_until: None,
                follow_up_of: request.follow_up_of.clone(),
                resubmit_of,
                resubmitted: false,
                artifacts: vec![],
                usage: None,
                provider_figure: None,
                trimmed: crate::bounds::Trimmed::default(),
                timeline: vec![TimelineEntry {
                    at: now.clone(),
                    speaker: Speaker::Me,
                    text: request.prompt.clone(),
                }],
                results_dir: None,
                created_at: now.clone(),
                updated_at: now,
                version: 0,
                status: DisplayStatus::Sending,
                status_label: String::new(),
                reason_params: serde_json::Map::new(),
                actions: crate::model::TaskActions::default(),
                actions_rev: 0,
                actions_version: 0,
                mode3: None,
            };
            view.touch();
            let steps = Self::plan(&agent, plan_as, format!("tsk_{n:06x}"));
            inner.tasks.insert(0, view.clone());
            Self::schedule(&mut inner, &local_id, steps);
            view
        };
        self.emit(None, &view);
        Ok(view)
    }

    /// A backend with the demo agents and no tasks.
    #[must_use]
    pub fn new(results_base: Option<PathBuf>) -> Self {
        Self {
            inner: Mutex::new(Inner {
                notices: demo_notices(),
                agents: demo_agents(),
                tasks: Vec::new(),
                plans: HashMap::new(),
                now_ms: 0,
                epoch_ms: clock::now_ms(),
                counter: 0,
                violations: 0,
                ceiling: crate::requester::KeyCeiling::default(),
            }),
            sink: Mutex::new(None),
            results_base,
            store: None,
            save_errors: Mutex::new(HashMap::new()),
        }
    }

    /// A backend that saves every task change to `store`, and starts with the
    /// tasks already in it. Tasks that weren't finished are reconciled the way
    /// the real backend will (`GetTask` on start): here, the simulated peer
    /// carries them on to the end; a question waiting for A stays as it is.
    ///
    /// # Errors
    ///
    /// When the store can't be read.
    pub fn with_store(
        results_base: Option<PathBuf>,
        store: Arc<Store>,
    ) -> Result<Self, crate::store::StoreError> {
        let mut me = Self::new(results_base);
        let saved = store.tasks()?;
        {
            let mut inner = me.lock();
            let now = Self::now_iso(&inner);
            inner.counter = saved.len() as u64;
            for mut t in saved {
                let plan = Self::restore_plan(&inner, &t);
                if let Some(steps) = plan.filter(|p| !p.is_empty()) {
                    t.timeline.push(TimelineEntry {
                        at: now.clone(),
                        speaker: Speaker::System,
                        text: format!(
                            "Checked with {PEER_NAME}'s computer after a restart (simulated)"
                        ),
                    });
                    inner.counter += 1;
                    Self::schedule(&mut inner, &t.local_id, steps);
                }
                inner.tasks.push(t);
            }
        }
        me.store = Some(store);
        Ok(me)
    }

    /// With two finished tasks already in the inbox, so a first run isn't empty.
    #[must_use]
    pub fn with_demo_tasks(results_base: Option<PathBuf>) -> Self {
        let me = Self::new(results_base);
        me.add_demo_tasks();
        me
    }

    /// Add two finished tasks, so a first run's inbox isn't empty.
    pub fn add_demo_tasks(&self) {
        let me = self;
        let agent = me.lock().agents[0].key.clone();
        let demo = [
            "Summarise the attached Q3 report in five bullet points.",
            "Find recent papers on agent-to-agent protocols and restart halfway.",
        ];
        for prompt in demo {
            let req = SendTaskRequest {
                agent_key: agent.clone(),
                skill_id: Some("summarise".into()),
                mode: 1,
                caps: Caps {
                    spend_usd: None,
                    wall_clock_s: Some(1800),
                    turns: None,
                },
                prompt: prompt.into(),
                attachments: vec![],
                follow_up_of: None,
                notices_shown_ms: None,
                mode3: None,
                card: None,
            };
            let _ = me.send(req);
            me.advance(60_000);
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn emit(&self, previous: Option<&TaskView>, current: &TaskView) {
        if let Some(store) = &self.store {
            // A save failure doesn't stop the task; the next change saves again.
            // Until one succeeds, A sees a warning (warnings()).
            let result = store.put_task(current);
            let mut errors = self
                .save_errors
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match result {
                // Saved, or skipped as older than what's stored: either way the
                // stored copy is at least as new as this one.
                Ok(_) => {
                    errors.remove(&current.local_id);
                }
                Err(e) => {
                    batonly_core::elog!("batonly: couldn't save task {}: {e}", current.local_id);
                    errors.insert(current.local_id.clone(), e.to_string());
                }
            }
        }
        let sink = self
            .sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(sink) = sink {
            sink.task_updated(previous, current);
        }
    }

    /// Drive the virtual clock in real time, every `tick`. Stops when the backend is dropped.
    pub fn start_clock(self: &Arc<Self>, tick: Duration) {
        let weak: Weak<Self> = Arc::downgrade(self);
        let ms = u64::try_from(tick.as_millis()).unwrap_or(100);
        thread::spawn(move || {
            while let Some(me) = weak.upgrade() {
                me.advance(ms);
                drop(me);
                thread::sleep(tick);
            }
        });
    }

    /// Move virtual time forward and apply every step that came due.
    pub fn advance(&self, ms: u64) {
        let mut updates = Vec::new();
        {
            let mut inner = self.lock();
            let target = inner.now_ms + ms;
            loop {
                // The earliest due step across all tasks, so changes apply in time order.
                let next = inner
                    .plans
                    .iter()
                    .filter_map(|(id, q)| q.front().map(|s| (s.at_ms, id.clone())))
                    .filter(|(at, _)| *at <= target)
                    .min();
                let Some((at, id)) = next else { break };
                inner.now_ms = at;
                let step = inner.plans.get_mut(&id).and_then(VecDeque::pop_front);
                if inner.plans.get(&id).is_some_and(VecDeque::is_empty) {
                    inner.plans.remove(&id);
                }
                if let Some(update) = step.and_then(|s| self.apply(&mut inner, &id, s.change)) {
                    updates.push(update);
                }
            }
            inner.now_ms = target;
        }
        for (prev, cur) in &updates {
            self.emit(Some(prev), cur);
        }
    }

    /// Number of lifecycle violations seen. Tests assert it stays 0.
    #[must_use]
    pub fn violations(&self) -> u64 {
        self.lock().violations
    }

    fn now_iso(inner: &Inner) -> String {
        clock::rfc3339(inner.epoch_ms + inner.now_ms)
    }

    fn apply(&self, inner: &mut Inner, id: &str, change: Change) -> Option<(TaskView, TaskView)> {
        let now = Self::now_iso(inner);
        let now_abs = inner.epoch_ms + inner.now_ms;
        let idx = inner.tasks.iter().position(|t| t.local_id == id)?;
        let prev = inner.tasks[idx].clone();
        let mut violation = false;
        {
            let t = &mut inner.tasks[idx];
            match change {
                Change::Delivery(d) => {
                    t.delivery = d;
                    let note = match d {
                        DeliveryState::Queued => {
                            Some(format!("Waiting in {PEER_NAME}'s mailbox on the relay"))
                        }
                        DeliveryState::Delivered => {
                            Some(format!("Delivered to {PEER_NAME}'s computer"))
                        }
                        DeliveryState::Expired => {
                            t.reason = Some(reason::UNDELIVERED.into());
                            Some(format!(
                                "{PEER_NAME}'s computer stayed offline; the request expired unread"
                            ))
                        }
                        DeliveryState::Sending | DeliveryState::Acked => None,
                    };
                    if let Some(text) = note {
                        t.timeline.push(TimelineEntry {
                            at: now.clone(),
                            speaker: Speaker::System,
                            text,
                        });
                    }
                }
                Change::TaskId(task_id) => t.task_id = Some(task_id),
                Change::State {
                    state,
                    reason,
                    waiting_on,
                    message,
                    resubmittable,
                } => {
                    let ok = match t.state {
                        Some(from) => from.can_move_to(state),
                        None => state.is_initial(),
                    };
                    if !ok {
                        violation = true;
                    }
                    t.state = Some(state);
                    t.reason = reason.map(str::to_owned);
                    t.waiting_on = waiting_on.map(str::to_owned);
                    t.resubmittable = resubmittable;
                    if let Some(m) = &message {
                        let speaker = if state == TaskState::InputRequired {
                            Speaker::Agent
                        } else {
                            Speaker::Peer
                        };
                        t.timeline.push(TimelineEntry {
                            at: now.clone(),
                            speaker,
                            text: m.clone(),
                        });
                    }
                    t.status_message = message;
                }
                Change::Artifact(a) => {
                    t.timeline.push(TimelineEntry {
                        at: now.clone(),
                        speaker: Speaker::Agent,
                        text: format!("Result: {}", a.name),
                    });
                    t.artifacts.push(a);
                }
                Change::Usage(u) => {
                    // Records are cumulative: the highest seq wins (usage.md).
                    if t.usage.as_ref().is_none_or(|old| u.seq > old.seq) {
                        t.usage = Some(u);
                    }
                }
            }
            t.updated_at = now;
            t.touch();
        }
        if violation {
            inner.violations += 1;
        }
        let t = &mut inner.tasks[idx];
        self.save_if_done(t, now_abs);
        Some((prev, t.clone()))
    }

    /// Save results to the task folder the first time a task completes.
    fn save_if_done(&self, t: &mut TaskView, now_abs: u64) {
        let Some(base) = &self.results_base else {
            return;
        };
        if t.state != Some(TaskState::Completed) {
            return;
        }
        let saved = match t.results_dir.clone() {
            // Already saved: refresh it, e.g. when the final usage record arrives.
            Some(dir) => results::save_into(t, std::path::Path::new(&dir), now_abs).map(|()| None),
            None => results::save(t, base, now_abs).map(Some),
        };
        match saved {
            Ok(Some(dir)) => t.results_dir = Some(dir.display().to_string()),
            Ok(None) => {}
            Err(e) => t.timeline.push(TimelineEntry {
                at: t.updated_at.clone(),
                speaker: Speaker::System,
                text: format!("Couldn't save the results: {e}"),
            }),
        }
    }

    fn schedule(inner: &mut Inner, id: &str, steps: Vec<(u64, Change)>) {
        let mut at = inner.now_ms;
        let queue = inner.plans.entry(id.to_owned()).or_default();
        for (delay, change) in steps {
            at += delay;
            queue.push_back(Step { at_ms: at, change });
        }
    }

    /// What the simulated peer does with a task found in the store at start:
    /// carry an unfinished task on to its end, send a final usage record a
    /// finished task is missing, and leave a question waiting for A alone.
    fn restore_plan(inner: &Inner, t: &TaskView) -> Option<Vec<(u64, Change)>> {
        let agent = inner.agents.iter().find(|a| a.key == t.agent_key)?;
        let next_usage = t.usage.as_ref().map_or(1, |u| u.seq + 1);
        let finished = t.state.is_some_and(TaskState::is_terminal)
            || t.reason.as_deref() == Some(reason::UNDELIVERED);
        if finished {
            // Restarted between COMPLETED and the final usage record: send it now.
            let u = t.usage.as_ref().filter(|u| !u.is_final)?;
            let final_usage = Change::Usage(Usage {
                seq: u.seq + 1,
                is_final: true,
                ..u.clone()
            });
            return Some(vec![(500, final_usage)]);
        }
        if t.status == DisplayStatus::NeedsAnswer {
            return None;
        }
        let has_result = !t.artifacts.is_empty();
        let mut steps = match t.state {
            None if t.prompt.to_lowercase().contains("offline") => {
                // Still offline: the request expires unread, as it would have.
                return Some(vec![(6000, Change::Delivery(DeliveryState::Expired))]);
            }
            None => {
                let mut v = vec![(500, Change::Delivery(DeliveryState::Delivered))];
                if t.task_id.is_none() {
                    // A task ID unique across restarts: the local ID's tail.
                    v.push((
                        200,
                        Change::TaskId(format!(
                            "tsk_{}",
                            &t.local_id[t.local_id.len().saturating_sub(8)..]
                        )),
                    ));
                }
                v.extend([
                    (200, state(TaskState::Submitted)),
                    (300, state(TaskState::Working)),
                ]);
                v
            }
            Some(TaskState::Submitted) => vec![(300, state(TaskState::Working))],
            Some(TaskState::AuthRequired) => vec![(
                1000,
                Change::State {
                    state: TaskState::Working,
                    reason: None,
                    waiting_on: None,
                    message: Some(format!("{PEER_NAME} approved")),
                    resubmittable: None,
                },
            )],
            Some(_) => vec![],
        };
        let mut tail = Self::completion(agent, t.mode, &t.prompt, None, next_usage);
        if has_result {
            // The result already arrived before the restart; don't add it twice.
            tail.retain(|(_, c)| !matches!(c, Change::Artifact(_)));
        }
        steps.extend(tail);
        Some(steps)
    }

    fn completion(
        agent: &AgentSummary,
        mode: u8,
        prompt: &str,
        answer: Option<&str>,
        first_seq: u64,
    ) -> Vec<(u64, Change)> {
        let mut text = format!(
            "**Mock result from {}** (shared by {}). The real result arrives here once the relay and \
             envelopes (#10, #11) are connected.\n\nYou asked:\n\n> {}\n",
            agent.name,
            agent.peer_name,
            prompt.trim().replace('\n', "\n> ")
        );
        if let Some(a) = answer {
            let _ = write!(text, "\nYou answered: *{}*\n", a.trim());
        }
        text.push_str("\n- Point one of the summary\n- Point two\n- Point three\n");
        let size = text.len() as u64;
        vec![
            (1500, usage(first_seq, false, 4, 3, mode, "0.004120", None)),
            (
                2000,
                Change::Artifact(Artifact {
                    name: "result.md".into(),
                    media_type: "text/markdown".into(),
                    text: Some(text),
                    local_path: None,
                    size,
                    renamed: false,
                    unavailable: false,
                }),
            ),
            (300, state(TaskState::Completed)),
            (
                100,
                usage(first_seq + 1, true, 7, 5, mode, "0.006877", None),
            ),
        ]
    }

    // One flat table of scenarios reads better than splitting it.
    #[allow(clippy::too_many_lines)]
    fn plan(agent: &AgentSummary, req: &SendTaskRequest, task_id: String) -> Vec<(u64, Change)> {
        let lower = req.prompt.to_lowercase();
        let mut steps = vec![(300, Change::Delivery(DeliveryState::Queued))];
        if lower.contains("offline") {
            steps.push((6000, Change::Delivery(DeliveryState::Expired)));
            return steps;
        }
        steps.push((700, Change::Delivery(DeliveryState::Delivered)));
        steps.push((200, Change::TaskId(task_id)));
        let skill = req
            .skill_id
            .as_ref()
            .and_then(|id| agent.skills.iter().find(|s| &s.id == id));
        if let Some(skill) = skill.filter(|s| s.needs_approval) {
            steps.push((
                200,
                Change::State {
                    state: TaskState::AuthRequired,
                    reason: Some(reason::AWAITING_PROVIDER_APPROVAL),
                    waiting_on: Some("provider"),
                    message: Some(format!(
                        "Waiting for {} to approve {}",
                        agent.peer_name, skill.name
                    )),
                    resubmittable: None,
                },
            ));
            if lower.contains("decline") {
                steps.push((
                    3000,
                    Change::State {
                        state: TaskState::Rejected,
                        reason: Some(reason::APPROVAL_DENIED),
                        waiting_on: None,
                        message: Some(format!("{} declined this task", agent.peer_name)),
                        resubmittable: None,
                    },
                ));
                return steps;
            }
            steps.push((
                3000,
                Change::State {
                    state: TaskState::Working,
                    reason: None,
                    waiting_on: None,
                    message: Some(format!("{} approved", agent.peer_name)),
                    resubmittable: None,
                },
            ));
        } else {
            steps.push((200, state(TaskState::Submitted)));
            steps.push((600, state(TaskState::Working)));
        }

        // $0.05 in picodollars.
        let low_spend = req.mode == 2
            && req
                .caps
                .spend_usd
                .as_ref()
                .is_some_and(|v| v.picodollars() < 50_000_000_000);
        let failed = |reason: &'static str, message: String, resubmittable: bool| Change::State {
            state: TaskState::Failed,
            reason: Some(reason),
            waiting_on: None,
            message: Some(message),
            resubmittable: Some(resubmittable),
        };
        if lower.contains("fail") {
            steps.push((1200, usage(1, false, 2, 2, req.mode, "0.002100", None)));
            steps.push((
                1500,
                failed(
                    reason::RUNTIME_ERROR,
                    format!(
                        "{}'s agent failed: the mock was asked to fail",
                        agent.peer_name
                    ),
                    true,
                ),
            ));
            steps.push((100, usage(2, true, 3, 2, req.mode, "0.002100", None)));
        } else if lower.contains("restart") {
            steps.push((1200, usage(1, false, 2, 2, req.mode, "0.001900", None)));
            steps.push((
                2000,
                failed(
                    reason::INTERRUPTED,
                    format!(
                        "{}'s computer restarted while the task ran",
                        agent.peer_name
                    ),
                    true,
                ),
            ));
            steps.push((100, usage(2, true, 4, 2, req.mode, "0.001900", None)));
        } else if low_spend {
            let cap = req
                .caps
                .spend_usd
                .as_ref()
                .map(|u| u.as_str().to_owned())
                .unwrap_or_default();
            steps.push((1000, usage(1, false, 1, 4, req.mode, &cap, None)));
            steps.push((
                800,
                failed(
                    reason::CAP_SPEND,
                    format!("Stopped at your spend cap of ${cap}"),
                    false,
                ),
            ));
            steps.push((
                100,
                usage(2, true, 2, 4, req.mode, &cap, Some(reason::CAP_SPEND)),
            ));
        } else if req.prompt.trim_end().ends_with('?') || lower.contains("ask me") {
            steps.push((
                1500,
                Change::State {
                    state: TaskState::InputRequired,
                    reason: Some(reason::AWAITING_REQUESTER_INPUT),
                    waiting_on: Some("requester"),
                    message: Some(
                        "Should the answer be a short list of bullets, or a table with sources?"
                            .into(),
                    ),
                    resubmittable: None,
                },
            ));
        } else {
            steps.extend(Self::completion(agent, req.mode, &req.prompt, None, 1));
        }
        steps
    }
}

impl AppBackend for MockBackend {
    fn agents(&self) -> BackendResult<Vec<AgentSummary>> {
        Ok(self.lock().agents.clone())
    }

    fn key_limits(&self) -> BackendResult<(crate::requester::KeyCeiling, bool)> {
        Ok((self.lock().ceiling.clone(), false))
    }

    fn set_key_limits(
        &self,
        ceiling: crate::requester::KeyCeiling,
    ) -> BackendResult<(crate::requester::KeyCeiling, usize)> {
        ceiling
            .check()
            .map_err(|e| BackendError::Invalid(e.to_string()))?;
        self.lock().ceiling = ceiling.clone();
        // Simulated tasks have no keys.
        Ok((ceiling, 0))
    }

    fn preview_key_limits(
        &self,
        ceiling: crate::requester::KeyCeiling,
    ) -> BackendResult<(crate::requester::KeyCeiling, usize)> {
        ceiling
            .check()
            .map_err(|e| BackendError::Invalid(e.to_string()))?;
        Ok((ceiling, 0))
    }

    fn tasks(&self) -> BackendResult<Vec<TaskView>> {
        Ok(self.lock().tasks.clone())
    }

    fn task(&self, local_id: &str) -> BackendResult<TaskView> {
        self.lock()
            .tasks
            .iter()
            .find(|t| t.local_id == local_id)
            .cloned()
            .ok_or_else(|| BackendError::UnknownTask(local_id.to_owned()))
    }

    fn send(&self, request: SendTaskRequest) -> BackendResult<TaskView> {
        self.start(&request, &request, None)
    }

    fn resubmit(&self, local_id: &str) -> BackendResult<TaskView> {
        let wrong = |status: &str| BackendError::WrongState {
            action: "resubmitted",
            status: status.to_owned(),
        };
        // Checked and marked under one lock, so two calls can't both go.
        let (old, prev, marked) = {
            let mut inner = self.lock();
            let t = inner
                .tasks
                .iter_mut()
                .find(|t| t.local_id == local_id)
                .ok_or_else(|| BackendError::UnknownTask(local_id.to_owned()))?;
            if t.resubmitted {
                return Err(wrong("Resubmitted"));
            }
            if t.resubmittable != Some(true) {
                return Err(wrong(&t.status_label));
            }
            let prev = t.clone();
            t.resubmitted = true;
            t.touch();
            (prev.clone(), prev, t.clone())
        };
        let request = SendTaskRequest {
            agent_key: old.agent_key.clone(),
            skill_id: old.skill_id.clone(),
            mode: old.mode,
            caps: old.caps.clone(),
            prompt: old.prompt.clone(),
            attachments: old.attachments.clone(),
            follow_up_of: None,
            notices_shown_ms: None,
            mode3: None,
            card: None,
        };
        // B's computer is back: the new attempt runs normally.
        let plan_as = SendTaskRequest {
            prompt: "resubmitted".into(),
            ..request.clone()
        };
        match self.start(&request, &plan_as, Some(old.local_id.clone())) {
            Ok(new) => {
                self.emit(Some(&prev), &marked);
                Ok(new)
            }
            Err(e) => {
                let mut inner = self.lock();
                if let Some(t) = inner.tasks.iter_mut().find(|t| t.local_id == local_id) {
                    t.resubmitted = false;
                    t.touch();
                }
                Err(e)
            }
        }
    }

    fn answer(&self, local_id: &str, text: &str) -> BackendResult<TaskView> {
        if text.trim().is_empty() {
            return Err(BackendError::Invalid("write an answer first".into()));
        }
        let (prev, cur) = {
            let mut inner = self.lock();
            let now = Self::now_iso(&inner);
            let idx = inner
                .tasks
                .iter()
                .position(|t| t.local_id == local_id)
                .ok_or_else(|| BackendError::UnknownTask(local_id.to_owned()))?;
            let prev = inner.tasks[idx].clone();
            if !prev.can_answer() {
                return Err(BackendError::WrongState {
                    action: "answered",
                    status: prev.status_label.clone(),
                });
            }
            let agent = inner
                .agents
                .iter()
                .find(|a| a.key == prev.agent_key)
                .cloned()
                .ok_or_else(|| BackendError::UnknownAgent(prev.agent_key.clone()))?;
            {
                let t = &mut inner.tasks[idx];
                t.timeline.push(TimelineEntry {
                    at: now.clone(),
                    speaker: Speaker::Me,
                    text: text.to_owned(),
                });
                t.updated_at = now;
                t.touch();
            }
            let mut steps = vec![(
                500,
                Change::State {
                    state: TaskState::Working,
                    reason: None,
                    waiting_on: None,
                    message: None,
                    resubmittable: None,
                },
            )];
            steps.extend(Self::completion(
                &agent,
                prev.mode,
                &prev.prompt,
                Some(text),
                1,
            ));
            Self::schedule(&mut inner, local_id, steps);
            (prev, inner.tasks[idx].clone())
        };
        self.emit(Some(&prev), &cur);
        Ok(cur)
    }

    fn relay_erase_preview(&self) -> BackendResult<crate::requester::RelayErasePreview> {
        let open = self.lock().tasks.iter().filter(|t| t.can_cancel()).count();
        Ok(crate::requester::RelayErasePreview {
            pairs: 0,
            open_tasks: open,
            queued_messages: 0,
            relays: Vec::new(),
            relay_assumed: false,
            // Stable, so the confirmation's fresh look matches the sheet's.
            plan_id: "mock-plan".to_owned(),
        })
    }

    fn relay_erase(
        &self,
        confirmed: bool,
        _plan_id: &str,
    ) -> BackendResult<crate::requester::RelayEraseResult> {
        if !confirmed {
            return Err(BackendError::Coded {
                code: crate::requester::ERASE_NOT_CONFIRMED,
                params: serde_json::Map::new(),
            });
        }
        // The simulated peers hold no relay data: only the open tasks end.
        let open: Vec<String> = self
            .lock()
            .tasks
            .iter()
            .filter(|t| t.can_cancel())
            .map(|t| t.local_id.clone())
            .collect();
        let mut ended = 0;
        for id in open {
            if self.cancel(&id).is_ok() {
                ended += 1;
            }
        }
        Ok(crate::requester::RelayEraseResult {
            pairs_removed: 0,
            tasks_ended: ended,
            peers_told: 0,
            keys_pending: false,
            relays_erased: Vec::new(),
        })
    }

    fn cancel(&self, local_id: &str) -> BackendResult<TaskView> {
        let (prev, cur) = {
            let mut inner = self.lock();
            let now = Self::now_iso(&inner);
            let idx = inner
                .tasks
                .iter()
                .position(|t| t.local_id == local_id)
                .ok_or_else(|| BackendError::UnknownTask(local_id.to_owned()))?;
            let prev = inner.tasks[idx].clone();
            if !prev.can_cancel() {
                return Err(BackendError::WrongState {
                    action: "canceled",
                    status: prev.status_label.clone(),
                });
            }
            let stops = inner
                .agents
                .iter()
                .find(|a| a.key == prev.agent_key)
                .is_some_and(|a| a.cancel_stops_runtime);
            inner.plans.remove(local_id);
            let t = &mut inner.tasks[idx];
            // Before B answered, A cancels by message ID and B's connector resolves it
            // (task-lifecycle.md § Cancel); in the mock the task simply ends canceled.
            t.state = Some(TaskState::Canceled);
            t.reason = Some(reason::CANCELED_BY_REQUESTER.into());
            t.waiting_on = None;
            let msg = if stops || prev.state.is_none() {
                "You canceled this task.".to_owned()
            } else {
                format!(
                    "You canceled this task. {}'s agent may finish its current step; that output is discarded.",
                    prev.peer_name
                )
            };
            t.timeline.push(TimelineEntry {
                at: now.clone(),
                speaker: Speaker::System,
                text: msg.clone(),
            });
            t.status_message = Some(msg);
            t.updated_at = now;
            t.touch();
            (prev, t.clone())
        };
        self.emit(Some(&prev), &cur);
        Ok(cur)
    }

    fn warnings(&self) -> Vec<String> {
        let errors = self
            .save_errors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(example) = errors.values().next() else {
            return Vec::new();
        };
        let n = errors.len();
        vec![format!(
            "Changes to {n} task{} aren't saved on this computer ({example}). They'll be lost if the app quits.",
            if n == 1 { "" } else { "s" }
        )]
    }

    fn agent_notices(&self) -> BackendResult<Vec<crate::model::AgentNotice>> {
        Ok(self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .notices
            .clone())
    }

    fn dismiss_agent_notice(
        &self,
        device_id: &str,
        agent_id: &str,
        code: &str,
    ) -> BackendResult<()> {
        let is = |n: &crate::model::AgentNotice, k: &str, v: &str| {
            n.params.get(k).and_then(Value::as_str) == Some(v)
        };
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .notices
            .retain(|n| {
                !(n.code == code && is(n, "device_id", device_id) && is(n, "agent_id", agent_id))
            });
        let sink = self
            .sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(sink) = sink {
            sink.agents_changed();
        }
        Ok(())
    }

    fn set_sink(&self, sink: Arc<dyn EventSink>) {
        *self
            .sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(sink);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_demo_erase_preview_has_a_real_stable_plan() {
        let b = MockBackend::new(None);
        let a = b.relay_erase_preview().unwrap().plan_id;
        assert_ne!(a, "");
        assert_eq!(a, b.relay_erase_preview().unwrap().plan_id);
    }

    #[derive(Default)]
    struct Recorder(Mutex<Vec<(Option<DisplayStatus>, DisplayStatus)>>);
    impl EventSink for Recorder {
        fn task_updated(&self, previous: Option<&TaskView>, current: &TaskView) {
            self.0
                .lock()
                .unwrap()
                .push((previous.map(|p| p.status), current.status));
        }
    }

    fn setup(results: Option<PathBuf>) -> (MockBackend, Arc<Recorder>, Vec<AgentSummary>) {
        let b = MockBackend::new(results);
        let rec = Arc::new(Recorder::default());
        b.set_sink(rec.clone());
        let agents = b.agents().unwrap();
        (b, rec, agents)
    }

    fn req(
        agent: &AgentSummary,
        skill: &str,
        mode: u8,
        spend: Option<&str>,
        prompt: &str,
    ) -> SendTaskRequest {
        SendTaskRequest {
            agent_key: agent.key.clone(),
            skill_id: Some(skill.into()),
            mode,
            caps: Caps {
                spend_usd: spend.map(|s| s.parse().unwrap()),
                wall_clock_s: Some(600),
                turns: None,
            },
            prompt: prompt.into(),
            attachments: vec![],
            follow_up_of: None,
            notices_shown_ms: None,
            mode3: None,
            card: None,
        }
    }

    fn statuses(rec: &Recorder) -> Vec<DisplayStatus> {
        let mut out: Vec<DisplayStatus> = Vec::new();
        for (_, s) in rec.0.lock().unwrap().iter() {
            if out.last() != Some(s) {
                out.push(*s);
            }
        }
        out
    }

    #[test]
    fn agents_come_from_the_spec_example() {
        let (_, _, agents) = setup(None);
        assert_eq!(agents.len(), 2);
        assert_eq!(agents[0].name, "Research assistant");
        assert!(
            agents[0]
                .skills
                .iter()
                .any(|s| s.id == "send-email" && s.needs_approval)
        );
        assert_eq!(agents[1].runtime.as_deref(), Some("hermes"));
    }

    #[test]
    fn happy_path_reaches_done_and_saves_results() {
        use DisplayStatus as S;
        let dir = tempfile::tempdir().unwrap();
        let (b, rec, agents) = setup(Some(dir.path().to_path_buf()));
        let t = b
            .send(req(
                &agents[0],
                "summarise",
                2,
                Some("0.50"),
                "Summarise the report",
            ))
            .unwrap();
        assert_eq!(t.status, DisplayStatus::Sending);
        b.advance(30_000);
        assert_eq!(
            statuses(&rec),
            vec![
                S::Sending,
                S::WaitingForB,
                S::Delivered,
                S::QueuedAtB,
                S::Working,
                S::Done
            ]
        );
        let done = b.task(&t.local_id).unwrap();
        assert!(done.task_id.is_some());
        assert_eq!(done.artifacts.len(), 1);
        let u = done.usage.unwrap();
        assert!(u.is_final);
        assert_eq!(u.cost_usd.as_deref(), Some("0.006877"));
        let saved = PathBuf::from(done.results_dir.unwrap());
        let md = std::fs::read_to_string(saved.join("result.md")).unwrap();
        assert!(
            md.contains("5 turns, 7 s, $0.006877"),
            "final usage is in the saved summary: {md}"
        );
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            1,
            "rewritten in place, not a second folder"
        );
        assert_eq!(b.violations(), 0);
    }

    #[test]
    fn input_required_then_answer() {
        let (b, rec, agents) = setup(None);
        let t = b
            .send(req(&agents[0], "summarise", 1, None, "What changed in Q3?"))
            .unwrap();
        b.advance(10_000);
        assert_eq!(
            b.task(&t.local_id).unwrap().status,
            DisplayStatus::NeedsAnswer
        );
        assert!(b.cancel("nope").is_err());
        b.answer(&t.local_id, "Bullets please").unwrap();
        b.advance(10_000);
        let done = b.task(&t.local_id).unwrap();
        assert_eq!(done.status, DisplayStatus::Done);
        assert!(
            done.artifacts[0]
                .text
                .as_deref()
                .unwrap()
                .contains("Bullets please")
        );
        assert!(statuses(&rec).contains(&DisplayStatus::NeedsAnswer));
        assert_eq!(b.violations(), 0);
    }

    #[test]
    fn answering_a_task_that_is_not_waiting_is_refused() {
        let (b, _, agents) = setup(None);
        let t = b
            .send(req(&agents[0], "summarise", 1, None, "Do it"))
            .unwrap();
        assert!(matches!(
            b.answer(&t.local_id, "hi"),
            Err(BackendError::WrongState { .. })
        ));
    }

    #[test]
    fn approval_and_decline() {
        let (b, _, agents) = setup(None);
        let ok = b
            .send(req(
                &agents[0],
                "send-email",
                1,
                None,
                "Email the summary to Alex",
            ))
            .unwrap();
        let no = b
            .send(req(
                &agents[0],
                "send-email",
                1,
                None,
                "Email it, but decline please",
            ))
            .unwrap();
        b.advance(2_000);
        assert_eq!(
            b.task(&ok.local_id).unwrap().status,
            DisplayStatus::WaitingForApproval
        );
        assert_eq!(
            b.task(&ok.local_id).unwrap().waiting_on.as_deref(),
            Some("provider")
        );
        b.advance(30_000);
        assert_eq!(b.task(&ok.local_id).unwrap().status, DisplayStatus::Done);
        let declined = b.task(&no.local_id).unwrap();
        assert_eq!(declined.status, DisplayStatus::DeclinedByB);
        assert_eq!(declined.reason.as_deref(), Some("approval_denied"));
        assert_eq!(b.violations(), 0);
    }

    #[test]
    fn failure_scenarios() {
        let (b, _, agents) = setup(None);
        let fail = b
            .send(req(&agents[0], "summarise", 1, None, "Please fail"))
            .unwrap();
        let restart = b
            .send(req(
                &agents[0],
                "summarise",
                1,
                None,
                "Run long and restart",
            ))
            .unwrap();
        let offline = b
            .send(req(&agents[0], "summarise", 1, None, "B is offline"))
            .unwrap();
        let cap = b
            .send(req(&agents[0], "summarise", 2, Some("0.01"), "Spend a lot"))
            .unwrap();
        b.advance(60_000);
        let f = b.task(&fail.local_id).unwrap();
        assert_eq!(
            (f.status, f.resubmittable),
            (DisplayStatus::Failed, Some(true))
        );
        assert_eq!(
            b.task(&restart.local_id).unwrap().status,
            DisplayStatus::Interrupted
        );
        let o = b.task(&offline.local_id).unwrap();
        assert_eq!(
            (o.status, o.reason.as_deref(), o.state),
            (DisplayStatus::NotDelivered, Some("undelivered"), None)
        );
        let c = b.task(&cap.local_id).unwrap();
        assert_eq!(
            (c.reason.as_deref(), c.resubmittable),
            (Some("cap_spend"), Some(false))
        );
        assert_eq!(c.usage.unwrap().cap_hit.as_deref(), Some("cap_spend"));
        assert_eq!(b.violations(), 0);
    }

    #[test]
    fn an_interrupted_task_is_sent_again_once() {
        let (b, _, agents) = setup(None);
        let t = b
            .send(req(
                &agents[0],
                "summarise",
                1,
                None,
                "Run long and restart",
            ))
            .unwrap();
        assert!(b.resubmit(&t.local_id).is_err(), "still running");
        b.advance(60_000);
        assert_eq!(
            b.task(&t.local_id).unwrap().status,
            DisplayStatus::Interrupted
        );
        let again = b.resubmit(&t.local_id).unwrap();
        assert_eq!(again.resubmit_of.as_deref(), Some(t.local_id.as_str()));
        assert_eq!(again.prompt, t.prompt);
        assert!(b.task(&t.local_id).unwrap().resubmitted);
        b.advance(60_000);
        assert_eq!(b.task(&again.local_id).unwrap().status, DisplayStatus::Done);
        assert!(b.resubmit(&t.local_id).is_err(), "once only");
        let cap = b
            .send(req(&agents[0], "summarise", 2, Some("0.01"), "Spend a lot"))
            .unwrap();
        b.advance(60_000);
        assert!(b.resubmit(&cap.local_id).is_err(), "not resubmittable");
        assert_eq!(b.violations(), 0);
    }

    #[test]
    fn earlier_tasks_give_a_cost_estimate() {
        let (b, _, agents) = setup(None);
        let key = agents[0].key.clone();
        assert_eq!(b.estimate(&key, Some("summarise")).unwrap(), None);
        for i in 0..3 {
            b.send(req(
                &agents[0],
                "summarise",
                2,
                Some("1.00"),
                &format!("Task {i}"),
            ))
            .unwrap();
        }
        b.advance(120_000);
        let e = b
            .estimate(&key, Some("summarise"))
            .unwrap()
            .expect("an estimate");
        assert_eq!(e.samples, 3);
        assert!(e.spend_median_usd.is_some(), "{e:?}");
        assert!(e.wall_clock_median_s > 0, "{e:?}");
        assert_eq!(b.estimate(&key, Some("another")).unwrap(), None);
    }

    #[test]
    fn cancel_before_and_after_b_answers() {
        let (b, _, agents) = setup(None);
        let early = b
            .send(req(&agents[0], "summarise", 1, None, "Cancel me early"))
            .unwrap();
        let c = b.cancel(&early.local_id).unwrap();
        assert_eq!(
            (c.status, c.reason.as_deref()),
            (DisplayStatus::Canceled, Some("canceled_by_requester"))
        );
        b.advance(30_000);
        assert_eq!(
            b.task(&early.local_id).unwrap().status,
            DisplayStatus::Canceled,
            "no steps run after cancel"
        );
        assert!(
            b.cancel(&early.local_id).is_err(),
            "terminal tasks can't be canceled"
        );

        let late = b
            .send(req(
                &agents[0],
                "summarise",
                1,
                None,
                "Cancel me while working",
            ))
            .unwrap();
        b.advance(2_500);
        assert_eq!(
            b.task(&late.local_id).unwrap().status,
            DisplayStatus::Working
        );
        let c = b.cancel(&late.local_id).unwrap();
        assert!(
            c.status_message
                .unwrap()
                .contains("may finish its current step"),
            "OpenClaw can't stop the runtime"
        );
    }

    #[test]
    fn send_validates_against_the_card() {
        let (b, _, agents) = setup(None);
        // Mode 2 without a spend cap: a code the window words.
        assert!(matches!(
            b.send(req(&agents[0], "summarise", 2, None, "x")),
            Err(BackendError::Coded {
                code: "spend_cap_missing",
                ..
            })
        ));
        assert!(matches!(
            b.send(req(&agents[1], "triage", 2, Some("0.10"), "x")),
            Err(BackendError::Invalid(_))
        ));
        let mut r = req(&agents[0], "summarise", 1, None, "x");
        r.agent_key = "nobody/none".into();
        assert!(matches!(b.send(r), Err(BackendError::UnknownAgent(_))));
        // Above A's own ceiling: a code with the cap asked for and the
        // ceiling, for the window to word.
        b.set_key_limits(crate::requester::KeyCeiling {
            spend_usd: "0.05".parse().unwrap(),
            ..crate::requester::KeyCeiling::default()
        })
        .unwrap();
        match b.send(req(&agents[0], "summarise", 2, Some("0.10"), "x")) {
            Err(BackendError::Coded { code, params }) => {
                assert_eq!(code, "spend_over_ceiling");
                assert_eq!(
                    Value::Object(params),
                    json!({"field": "caps.spend_usd", "value": "0.10", "limit": "0.05"})
                );
            }
            other => panic!("{other:?}"),
        }
        assert!(
            b.send(req(&agents[0], "summarise", 2, Some("0.05"), "x"))
                .is_ok()
        );
    }

    #[test]
    fn demo_tasks_are_finished() {
        let b = MockBackend::with_demo_tasks(None);
        let tasks = b.tasks().unwrap();
        assert_eq!(tasks.len(), 2);
        assert_eq!(tasks[0].status, DisplayStatus::Interrupted, "newest first");
        assert_eq!(tasks[1].status, DisplayStatus::Done);
    }

    #[test]
    fn every_update_has_a_higher_version() {
        #[derive(Default)]
        struct Versions(Mutex<Vec<u64>>);
        impl EventSink for Versions {
            fn task_updated(&self, _previous: Option<&TaskView>, current: &TaskView) {
                self.0.lock().unwrap().push(current.version);
            }
        }
        let b = MockBackend::new(None);
        let v = Arc::new(Versions::default());
        b.set_sink(v.clone());
        let agents = b.agents().unwrap();
        let t = b
            .send(req(&agents[0], "summarise", 1, None, "What changed?"))
            .unwrap();
        b.advance(10_000);
        b.answer(&t.local_id, "bullets").unwrap();
        b.advance(10_000);
        let seen = v.0.lock().unwrap().clone();
        assert!(seen.len() > 5);
        assert!(seen.windows(2).all(|w| w[1] > w[0]), "{seen:?}");
    }

    #[test]
    fn tasks_survive_a_restart_and_unfinished_ones_carry_on() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.db");
        let (done_id, working_id, question_id) = {
            let store = Arc::new(Store::open(&path).unwrap());
            let b = MockBackend::with_store(None, store).unwrap();
            let agents = b.agents().unwrap();
            let done = b
                .send(req(&agents[0], "summarise", 1, None, "Finish me"))
                .unwrap();
            b.advance(30_000);
            let working = b
                .send(req(&agents[0], "summarise", 1, None, "Still going"))
                .unwrap();
            b.advance(2_500);
            let question = b
                .send(req(&agents[0], "summarise", 1, None, "What now?"))
                .unwrap();
            b.advance(10_000);
            assert_eq!(
                b.task(&working.local_id).unwrap().status,
                DisplayStatus::Done,
                "advance ran it to the end"
            );
            (done.local_id, working.local_id, question.local_id)
        };
        // Reopen: same tasks, newest first; the question still waits for A.
        let store = Arc::new(Store::open(&path).unwrap());
        let b = MockBackend::with_store(None, store.clone()).unwrap();
        let ids: Vec<String> = b.tasks().unwrap().into_iter().map(|t| t.local_id).collect();
        assert_eq!(ids, vec![question_id.clone(), working_id, done_id]);
        assert_eq!(
            b.task(&question_id).unwrap().status,
            DisplayStatus::NeedsAnswer
        );
        b.answer(&question_id, "bullets").unwrap();
        b.advance(10_000);
        assert_eq!(
            store.task(&question_id).unwrap().unwrap().status,
            DisplayStatus::Done,
            "saved as it changes"
        );
    }

    #[test]
    fn an_interrupted_session_is_reconciled_on_start() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.db");
        let id = {
            let store = Arc::new(Store::open(&path).unwrap());
            let b = MockBackend::with_store(None, store).unwrap();
            let agents = b.agents().unwrap();
            let t = b
                .send(req(&agents[0], "summarise", 1, None, "Long job"))
                .unwrap();
            b.advance(2_500);
            assert_eq!(b.task(&t.local_id).unwrap().status, DisplayStatus::Working);
            t.local_id
        };
        let b = MockBackend::with_store(None, Arc::new(Store::open(&path).unwrap())).unwrap();
        assert_eq!(b.task(&id).unwrap().status, DisplayStatus::Working);
        b.advance(30_000);
        let t = b.task(&id).unwrap();
        assert_eq!(t.status, DisplayStatus::Done);
        assert!(
            t.timeline
                .iter()
                .any(|e| e.text.contains("after a restart"))
        );
        assert_eq!(b.violations(), 0);
    }

    #[test]
    fn restarts_at_awkward_moments_end_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.db");
        // Stop each task at a different point, then restart.
        let ids = {
            let b = MockBackend::with_store(None, Arc::new(Store::open(&path).unwrap())).unwrap();
            let agents = b.agents().unwrap();
            let offline = b
                .send(req(&agents[0], "summarise", 1, None, "B is offline"))
                .unwrap();
            let unsent = b
                .send(req(&agents[0], "summarise", 1, None, "Not delivered yet"))
                .unwrap();
            b.advance(400); // queued, no task ID yet
            let approval = b
                .send(req(&agents[0], "send-email", 1, None, "Email it"))
                .unwrap();
            b.advance(2_000); // waiting for B's approval
            let with_result = b
                .send(req(
                    &agents[0],
                    "summarise",
                    1,
                    None,
                    "Result arrives first",
                ))
                .unwrap();
            b.advance(5_500); // the artifact arrived, not COMPLETED yet
            assert_eq!(b.task(&with_result.local_id).unwrap().artifacts.len(), 1);
            assert_eq!(
                b.task(&with_result.local_id).unwrap().status,
                DisplayStatus::Working
            );
            [
                offline.local_id,
                unsent.local_id,
                approval.local_id,
                with_result.local_id,
            ]
        };
        let b = MockBackend::with_store(None, Arc::new(Store::open(&path).unwrap())).unwrap();
        b.advance(60_000);
        let [offline, unsent, approval, with_result] = ids.map(|id| b.task(&id).unwrap());
        assert_eq!(
            offline.status,
            DisplayStatus::NotDelivered,
            "still offline: expires unread"
        );
        assert_eq!(unsent.status, DisplayStatus::Done);
        assert!(unsent.task_id.is_some(), "B assigns a task ID");
        assert_eq!(approval.status, DisplayStatus::Done);
        assert_eq!(with_result.status, DisplayStatus::Done);
        assert_eq!(
            with_result.artifacts.len(),
            1,
            "the result isn't added twice"
        );
        assert!(with_result.usage.as_ref().unwrap().is_final);
        assert_eq!(b.violations(), 0);
    }

    #[test]
    fn a_missing_final_usage_record_arrives_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.db");
        let id = {
            let b = MockBackend::with_store(None, Arc::new(Store::open(&path).unwrap())).unwrap();
            let agents = b.agents().unwrap();
            let t = b
                .send(req(&agents[0], "summarise", 1, None, "Almost done"))
                .unwrap();
            // Stop right after COMPLETED, before the final usage record (100 ms later).
            // Queued 0.3 s, delivered 1.0, task ID 1.2, submitted 1.4, working 2.0,
            // usage 3.5, artifact 5.5, COMPLETED 5.8, final usage 5.9.
            b.advance(5_850);
            let t = b.task(&t.local_id).unwrap();
            assert_eq!(t.status, DisplayStatus::Done);
            assert!(!t.usage.as_ref().unwrap().is_final);
            t.local_id
        };
        let b = MockBackend::with_store(None, Arc::new(Store::open(&path).unwrap())).unwrap();
        b.advance(5_000);
        assert!(b.task(&id).unwrap().usage.unwrap().is_final);
    }
}
