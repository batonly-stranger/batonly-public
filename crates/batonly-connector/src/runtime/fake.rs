//! A fully in-memory [`RuntimeAdapter`] with scriptable behaviour, for tests
//! of the connector core and, later, contract tests (#45).
//!
//! Each submission takes the next [`Behaviour`] from the script (or the
//! default). Behaviours advance one step per [`RuntimeAdapter::status`]
//! call, so a test controls progress by how often the core polls.
//! [`FakeAdapter::restart`] simulates the runtime restarting, with the
//! [`RestartBehaviour`] the runtime would show.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use async_trait::async_trait;
use batonly_core::a2a::{Artifact, Message, Part};
use batonly_core::types::DeviceId;
use tokio::sync::mpsc;

use super::{
    AdapterCapabilities, AdapterError, CancelOutcome, CancelSupport, Readiness, RuntimeAdapter,
    RuntimeFailure, RuntimeHandle, RuntimeInfo, RuntimeProtocol, RuntimeState, RuntimeSubmission,
    RuntimeUpdate, SessionRecovery, TaskPresence,
};
use crate::clock::Clock;

/// What one runtime task does.
#[derive(Debug, Clone, PartialEq)]
pub enum Behaviour {
    /// `WORKING` for `after_polls` status calls, then `COMPLETED` with
    /// `artifacts`.
    Complete {
        /// Polls before completing.
        after_polls: u32,
        /// The result.
        artifacts: Vec<Artifact>,
    },
    /// `WORKING` for `after_polls` polls, then `FAILED`.
    Fail {
        /// Polls before failing.
        after_polls: u32,
        /// Why.
        failure: RuntimeFailure,
    },
    /// `WORKING` until canceled (or forever).
    Block,
    /// `WORKING` until canceled (or forever), every update carrying
    /// `artifacts` as partial output.
    WorkingWith {
        /// The partial result.
        artifacts: Vec<Artifact>,
    },
    /// `WORKING` for `after_polls` polls, then `INPUT_REQUIRED` asking
    /// `question`.
    AskInput {
        /// Polls before asking.
        after_polls: u32,
        /// The question.
        question: String,
    },
    /// [`Behaviour::AskInput`] with `message` as the runtime sends it.
    AskInputWith {
        /// Polls before asking.
        after_polls: u32,
        /// The runtime's message.
        message: Message,
    },
    /// `COMPLETED` at once with no artifacts (Hermes warm-up race).
    EmptyCompleted,
    /// `WORKING` for `after_polls` polls, then `CANCELED` nobody asked for
    /// (Hermes graceful shutdown).
    CancelUnrequested {
        /// Polls before canceling.
        after_polls: u32,
    },
    /// `REJECTED` at once.
    Reject,
    /// The submit itself ends [`AdapterError::SubmitOutcomeUnknown`]: the
    /// runtime may be running the turn.
    SubmitOutcomeUnknown,
    /// `WORKING` for `after_polls` polls, then `AUTH_REQUIRED` (a mid-task
    /// approval) until canceled.
    AskApproval {
        /// Polls before asking.
        after_polls: u32,
    },
    /// [`Behaviour::AskApproval`], saying what it asks to do.
    AskApprovalFor {
        /// Polls before asking.
        after_polls: u32,
        /// What the runtime asks B to approve.
        request: String,
    },
}

impl Behaviour {
    /// Complete after one poll with one text artifact.
    #[must_use]
    pub fn complete_text(text: &str) -> Self {
        Self::Complete {
            after_polls: 1,
            artifacts: vec![text_artifact("result", text)],
        }
    }
}

/// A text artifact, with runtime metadata the core must strip.
#[must_use]
pub fn text_artifact(id: &str, text: &str) -> Artifact {
    let mut meta = serde_json::Map::new();
    meta.insert("runtime_host".into(), "b-macbook.local".into());
    Artifact {
        artifact_id: id.into(),
        name: Some(id.into()),
        description: None,
        parts: vec![Part::text(text)],
        metadata: Some(meta),
        extensions: vec!["https://runtime.example/ext".into()],
    }
}

/// What the runtime does with its tasks when it restarts.
#[derive(Debug, Clone, PartialEq)]
pub enum RestartBehaviour {
    /// Forget every task, finished or not (OpenClaw 2026.11.3, Hermes
    /// `b5f15a6`), and do not resume anything.
    Vanish,
    /// Forget every task, but resume each unfinished turn in its session
    /// (OpenClaw session recovery); the resumed turn then does `then`.
    /// [`RuntimeAdapter::follow_session`] finds it.
    Rerun {
        /// What the resumed turn does.
        then: Behaviour,
    },
    /// Forget every task and resume unfinished turns, but the adapter cannot
    /// follow them ([`SessionRecovery::Unknown`]).
    RerunUnfollowable,
    /// Keep every task (a runtime with a durable task store).
    Keep,
}

#[derive(Debug)]
struct FakeTask {
    handle: RuntimeHandle,
    behaviour: Behaviour,
    polls: u32,
    canceled: bool,
}

#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)] // independent test switches
struct State {
    caps: AdapterCapabilities,
    tasks: HashMap<String, FakeTask>,
    script: VecDeque<Behaviour>,
    default: Behaviour,
    submissions: Vec<RuntimeSubmission>,
    resumed: HashMap<String, RuntimeHandle>,
    unfollowable: bool,
    restart: RestartBehaviour,
    ready_since: batonly_core::types::Timestamp,
    warmup_left: u32,
    unavailable: bool,
    /// Readiness refuses with the lockdown prefix and this reason.
    refused: Option<String>,
    dropped_peers: Vec<DeviceId>,
    provisioned_peers: Vec<DeviceId>,
    provision_fails: bool,
    /// [`RuntimeAdapter::provision_restarts`] answers true for a peer not
    /// provisioned yet.
    provision_restarts: bool,
    file_limits: Option<super::FileLimits>,
    stops: u32,
    cancel_calls: Vec<String>,
    next_id: u64,
    session_keys: bool,
    one_turn_per_context: bool,
    lost_turn_blocks: bool,
    context_idle: Option<bool>,
    context_idle_calls: u32,
    submit_hangs: bool,
    submit_gate: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Semaphore>)>,
    cancel_panics: u32,
    cancel_gate: Option<Arc<tokio::sync::Semaphore>>,
    provision_gate: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Semaphore>)>,
    in_file_turns: bool,
    cancel_delay: Duration,
    cancels_in_flight: u32,
    peak_cancels_in_flight: u32,
    subscription: super::subscription::Detection,
    subscription_checks: u32,
    readiness_calls: u32,
    /// #409: what [`RuntimeAdapter::clean_shared_agent`] answers.
    cleanable: bool,
    clean_fails: bool,
    clean_calls: Vec<String>,
    /// A clean waits here (reached, go) before it looks at the agent.
    clean_gate: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Semaphore>)>,
    /// How many tasks the agent held at each clean, after the gate.
    held_at_clean: Vec<usize>,
    /// The shared agents' state: the tasks each one has served, in order
    /// (what a later requester could read back), emptied by a clean.
    agent_memory: HashMap<String, Vec<String>>,
    /// What each task found in its agent's state when it was submitted.
    memory_seen: HashMap<String, Vec<String>>,
}

/// The in-memory runtime. Clones share state.
#[derive(Clone)]
pub struct FakeAdapter {
    state: Arc<Mutex<State>>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for FakeAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeAdapter").finish_non_exhaustive()
    }
}

/// Capabilities of a fake that looks like OpenClaw: no streaming, no cancel,
/// no continuation, 64 KiB inline text, poll every 1 ms.
#[must_use]
pub fn openclaw_like() -> AdapterCapabilities {
    AdapterCapabilities {
        protocol: RuntimeProtocol::A2aV1_0,
        streaming: false,
        push: false,
        cancel: CancelSupport::None,
        file_parts: false,
        task_continuation: false,
        max_inline_text_bytes: 64 * 1024,
        keeps_tasks_across_restart: false,
        may_resume_after_restart: true,
        poll_interval: Duration::from_millis(1),
    }
}

impl FakeAdapter {
    /// A ready runtime with `caps`, started now, whose tasks complete with
    /// "ok" unless scripted otherwise and which forgets tasks on restart.
    #[must_use]
    pub fn new(caps: AdapterCapabilities, clock: Arc<dyn Clock>) -> Self {
        let now = clock.now();
        Self {
            state: Arc::new(Mutex::new(State {
                caps,
                tasks: HashMap::new(),
                script: VecDeque::new(),
                default: Behaviour::complete_text("ok"),
                submissions: Vec::new(),
                resumed: HashMap::new(),
                unfollowable: false,
                restart: RestartBehaviour::Vanish,
                ready_since: now,
                warmup_left: 0,
                unavailable: false,
                refused: None,
                dropped_peers: Vec::new(),
                provisioned_peers: Vec::new(),
                provision_fails: false,
                provision_restarts: false,
                file_limits: Some(super::FileLimits {
                    max_file_bytes: 100 * 1024 * 1024,
                    media_types: Vec::new(),
                    max_total_bytes: None,
                    turn_bytes: None,
                }),
                stops: 0,
                cancel_calls: Vec::new(),
                next_id: 1,
                session_keys: true,
                one_turn_per_context: false,
                lost_turn_blocks: false,
                context_idle: Some(true),
                context_idle_calls: 0,
                submit_hangs: false,
                submit_gate: None,
                cancel_panics: 0,
                cancel_gate: None,
                provision_gate: None,
                in_file_turns: false,
                cancel_delay: Duration::ZERO,
                cancels_in_flight: 0,
                peak_cancels_in_flight: 0,
                subscription: super::subscription::Detection::default(),
                subscription_checks: 0,
                readiness_calls: 0,
                cleanable: false,
                clean_fails: false,
                clean_calls: Vec::new(),
                clean_gate: None,
                held_at_clean: Vec::new(),
                agent_memory: HashMap::new(),
                memory_seen: HashMap::new(),
            })),
            clock,
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// #409: whether [`RuntimeAdapter::clean_shared_agent`] can clean (it
    /// empties the agent's state) or says it cannot. Default: cannot.
    pub fn set_cleanable(&self, on: bool) {
        self.lock().cleanable = on;
    }

    /// #409: [`RuntimeAdapter::clean_shared_agent`] fails.
    pub fn set_clean_fails(&self, on: bool) {
        self.lock().clean_fails = on;
    }

    /// #409: make every clean wait for [`Self::release_clean`], and say
    /// when one has begun to wait (a slow runtime).
    #[must_use]
    pub fn gate_clean(&self) -> Arc<tokio::sync::Notify> {
        let reached = Arc::new(tokio::sync::Notify::new());
        self.lock().clean_gate = Some((
            Arc::clone(&reached),
            Arc::new(tokio::sync::Semaphore::new(0)),
        ));
        reached
    }

    /// #409: let one gated clean go on.
    pub fn release_clean(&self) {
        if let Some((_, go)) = &self.lock().clean_gate {
            go.add_permits(1);
        }
    }

    /// #409: how many tasks the agent held when each clean ran (after its
    /// gate): a clean over a running task shows as more than 0.
    #[must_use]
    pub fn held_at_clean(&self) -> Vec<usize> {
        self.lock().held_at_clean.clone()
    }

    /// #409: the agents [`RuntimeAdapter::clean_shared_agent`] was asked
    /// about, in order.
    #[must_use]
    pub fn clean_calls(&self) -> Vec<String> {
        self.lock().clean_calls.clone()
    }

    /// #409: the tasks that were in `task_id`'s agent's state when it was
    /// submitted (what its requester could have read of earlier ones).
    #[must_use]
    pub fn memory_seen_by(&self, task_id: &str) -> Vec<String> {
        self.lock()
            .memory_seen
            .get(task_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Queue the behaviour of the next submission.
    pub fn script(&self, b: Behaviour) {
        self.lock().script.push_back(b);
    }

    /// The behaviour of submissions when the script is empty.
    pub fn set_default(&self, b: Behaviour) {
        self.lock().default = b;
    }

    /// What a restart does.
    pub fn set_restart_behaviour(&self, r: RestartBehaviour) {
        self.lock().restart = r;
    }

    /// How many running tasks hold as [`Behaviour::Block`] (not canceled):
    /// what [`Self::release_blocked`] would let go now. A test that acts as
    /// the agent waits for the runtime to hold its card before it releases
    /// it, since a release before that changes nothing.
    #[must_use]
    pub fn blocked(&self) -> usize {
        self.lock()
            .tasks
            .values()
            .filter(|t| t.behaviour == Behaviour::Block && !t.canceled)
            .count()
    }

    /// Let every running [`Behaviour::Block`] task go on as `then`, from its
    /// next poll (a test that acts as the agent decides when it is done).
    pub fn release_blocked(&self, then: &Behaviour) {
        for t in self.lock().tasks.values_mut() {
            if t.behaviour == Behaviour::Block && !t.canceled {
                t.behaviour = then.clone();
                t.polls = 0;
            }
        }
    }

    /// Let every running task that was not canceled go on as `then`, from
    /// its next poll, whatever it does now (a test that acts as the agent
    /// changes its mind mid-task).
    pub fn rescript_running(&self, then: &Behaviour) {
        for t in self.lock().tasks.values_mut() {
            if !t.canceled {
                t.behaviour = then.clone();
                t.polls = 0;
            }
        }
    }

    /// Readiness refuses the runtime (a lockdown refusal, with
    /// [`super::LOCKDOWN_PREFIX`]) while set; submissions still work.
    pub fn set_refused(&self, why: Option<&str>) {
        self.lock().refused = why.map(str::to_owned);
    }

    /// Make the runtime unreachable (or reachable again).
    pub fn set_unavailable(&self, unavailable: bool) {
        self.lock().unavailable = unavailable;
    }

    /// Make [`RuntimeAdapter::provision_peer`] fail (or work again).
    pub fn set_provision_fails(&self, fails: bool) {
        self.lock().provision_fails = fails;
    }

    /// Make [`RuntimeAdapter::provision_restarts`] answer true for a peer
    /// not provisioned yet (as a Hermes gateway restarts for a new token).
    pub fn set_provision_restarts(&self, restarts: bool) {
        self.lock().provision_restarts = restarts;
    }

    /// Whether the runtime has session keys (OpenClaw does; a runtime
    /// without them cannot be followed after a restart).
    pub fn set_session_keys(&self, on: bool) {
        self.lock().session_keys = on;
    }

    /// Whether the core must run one task at a time per runtime context
    /// ([`RuntimeAdapter::one_turn_per_context`], OpenClaw); off by default.
    pub fn set_one_turn_per_context(&self, on: bool) {
        self.lock().one_turn_per_context = on;
    }

    /// [`RuntimeAdapter::lost_turn_blocks_context`] (default false).
    pub fn set_lost_turn_blocks_context(&self, on: bool) {
        self.lock().lost_turn_blocks = on;
    }

    /// What [`RuntimeAdapter::context_idle`] answers (idle by default).
    pub fn set_context_idle(&self, idle: Option<bool>) {
        self.lock().context_idle = idle;
    }

    /// How often [`RuntimeAdapter::context_idle`] was asked.
    #[must_use]
    pub fn context_idle_calls(&self) -> u32 {
        self.lock().context_idle_calls
    }

    /// Make `submit` record the submission and then never return, as if the
    /// connector died while the runtime was accepting the message.
    pub fn set_submit_hangs(&self, on: bool) {
        self.lock().submit_hangs = on;
    }

    /// Make every `submit` notify `reached`, then wait for a permit of
    /// `go`, before it goes on as usual (a start held inside the runtime
    /// call while the test acts). `None` removes the gate.
    pub fn set_submit_gate(
        &self,
        gate: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Semaphore>)>,
    ) {
        self.lock().submit_gate = gate;
    }

    /// Make `submit` record the submission and then wait, as an adapter
    /// sending file turns does, until the task is no longer live
    /// ([`RuntimeSubmission::still_live`]), then return
    /// [`AdapterError::Stopped`].
    pub fn set_submit_in_file_turns(&self, on: bool) {
        self.lock().in_file_turns = on;
    }

    /// Make every `cancel` wait for a permit of `gate` before it answers
    /// (a stop held open while the test looks). `None` removes it.
    pub fn set_cancel_gate(&self, gate: Option<Arc<tokio::sync::Semaphore>>) {
        self.lock().cancel_gate = gate;
    }

    /// Make every `provision_peer` notify `reached`, then wait for a permit
    /// of `go` (a grant issue held inside the runtime call while the test
    /// acts). `None` removes the gate.
    pub fn set_provision_gate(
        &self,
        gate: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Semaphore>)>,
    ) {
        self.lock().provision_gate = gate;
    }

    /// Make the next `n` `cancel` calls panic (a stop job that dies).
    pub fn set_cancel_panics(&self, n: u32) {
        self.lock().cancel_panics = n;
    }

    /// Make `cancel` take this long (a runtime slow to answer).
    pub fn set_cancel_delay(&self, d: Duration) {
        self.lock().cancel_delay = d;
    }

    /// The most `cancel` calls that were running at the same time.
    #[must_use]
    pub fn peak_cancels_in_flight(&self) -> u32 {
        self.lock().peak_cancels_in_flight
    }

    /// Every submission so far, as the adapter received it.
    #[must_use]
    pub fn submissions(&self) -> Vec<RuntimeSubmission> {
        self.lock().submissions.clone()
    }

    /// Runtime task IDs `cancel` was called for.
    #[must_use]
    pub fn cancel_calls(&self) -> Vec<String> {
        self.lock().cancel_calls.clone()
    }

    /// Peers whose token was dropped.
    #[must_use]
    pub fn dropped_peers(&self) -> Vec<DeviceId> {
        self.lock().dropped_peers.clone()
    }

    /// How often [`RuntimeAdapter::stop`] was called.
    #[must_use]
    pub fn stops(&self) -> u32 {
        self.lock().stops
    }

    /// What [`RuntimeAdapter::file_limits`] reports (default: 100 MiB, any
    /// type).
    pub fn set_file_limits(&self, limits: Option<super::FileLimits>) {
        self.lock().file_limits = limits;
    }

    /// Peers [`RuntimeAdapter::provision_peer`] was called for.
    #[must_use]
    pub fn provisioned_peers(&self) -> Vec<DeviceId> {
        self.lock().provisioned_peers.clone()
    }

    /// Report `d` as the shared agent's subscription logins (#525).
    pub fn set_subscription_logins(&self, d: super::subscription::Detection) {
        self.lock().subscription = d;
    }

    /// How often the subscription logins were asked for.
    #[must_use]
    pub fn subscription_checks(&self) -> u32 {
        self.lock().subscription_checks
    }

    /// How many times [`RuntimeAdapter::readiness`] was called.
    #[must_use]
    pub fn readiness_calls(&self) -> u32 {
        self.lock().readiness_calls
    }

    /// Runtime tasks currently known.
    #[must_use]
    pub fn known_tasks(&self) -> usize {
        self.lock().tasks.len()
    }

    /// Simulate a runtime restart: apply the [`RestartBehaviour`], set the
    /// start time to now, and report [`Readiness::WarmingUp`] for the next
    /// `warmup_checks` readiness calls.
    pub fn restart(&self, warmup_checks: u32) {
        let now = self.clock.now();
        let mut s = self.lock();
        s.ready_since = now;
        s.warmup_left = warmup_checks;
        s.resumed.clear();
        s.unfollowable = false;
        match s.restart.clone() {
            RestartBehaviour::Keep => {}
            RestartBehaviour::Vanish => s.tasks.clear(),
            RestartBehaviour::RerunUnfollowable => {
                s.tasks.clear();
                s.unfollowable = true;
            }
            RestartBehaviour::Rerun { then } => {
                let unfinished: Vec<RuntimeHandle> = s
                    .tasks
                    .values()
                    .filter(|t| !t.canceled && !current(t).state.is_final())
                    .map(|t| t.handle.clone())
                    .collect();
                s.tasks.clear();
                for old in unfinished {
                    let Some(key) = old.session_key.clone() else {
                        continue;
                    };
                    let id = format!("rt-{}", s.next_id);
                    s.next_id += 1;
                    let handle = RuntimeHandle {
                        task_id: id.clone(),
                        context_id: old.context_id.clone(),
                        session_key: Some(key.clone()),
                    };
                    s.tasks.insert(
                        id,
                        FakeTask {
                            handle: handle.clone(),
                            behaviour: then.clone(),
                            polls: 0,
                            canceled: false,
                        },
                    );
                    s.resumed.insert(key, handle);
                }
            }
        }
    }
}

/// The state a task shows now, without advancing it.
fn current(t: &FakeTask) -> RuntimeUpdate {
    if t.canceled {
        return RuntimeUpdate::state(RuntimeState::Canceled);
    }
    match &t.behaviour {
        Behaviour::Complete {
            after_polls,
            artifacts,
        } if t.polls >= *after_polls => RuntimeUpdate {
            state: RuntimeState::Completed,
            message: None,
            artifacts: artifacts.clone(),
        },
        Behaviour::Fail {
            after_polls,
            failure,
        } if t.polls >= *after_polls => RuntimeUpdate {
            state: RuntimeState::Failed(*failure),
            message: Some(Message::agent_text("rt-msg", "runtime failed")),
            artifacts: Vec::new(),
        },
        Behaviour::AskInput {
            after_polls,
            question,
        } if t.polls >= *after_polls => RuntimeUpdate {
            state: RuntimeState::InputRequired,
            message: Some(Message::agent_text("rt-question", question.clone())),
            artifacts: Vec::new(),
        },
        Behaviour::AskInputWith {
            after_polls,
            message,
        } if t.polls >= *after_polls => RuntimeUpdate {
            state: RuntimeState::InputRequired,
            message: Some(message.clone()),
            artifacts: Vec::new(),
        },
        Behaviour::CancelUnrequested { after_polls } if t.polls >= *after_polls => {
            RuntimeUpdate::state(RuntimeState::Canceled)
        }
        Behaviour::AskApproval { after_polls } if t.polls >= *after_polls => {
            RuntimeUpdate::state(RuntimeState::AuthRequired)
        }
        Behaviour::AskApprovalFor {
            after_polls,
            request,
        } if t.polls >= *after_polls => RuntimeUpdate {
            state: RuntimeState::AuthRequired,
            message: Some(Message::agent_text("rt-request", request.clone())),
            artifacts: Vec::new(),
        },
        Behaviour::WorkingWith { artifacts } => RuntimeUpdate {
            state: RuntimeState::Working,
            message: None,
            artifacts: artifacts.clone(),
        },
        Behaviour::EmptyCompleted => RuntimeUpdate::state(RuntimeState::Completed),
        Behaviour::Reject => RuntimeUpdate::state(RuntimeState::Rejected),
        _ => RuntimeUpdate::state(RuntimeState::Working),
    }
}

#[async_trait]
impl RuntimeAdapter for FakeAdapter {
    fn info(&self) -> RuntimeInfo {
        RuntimeInfo {
            kind: "fake".into(),
            version: "0".into(),
        }
    }

    fn capabilities(&self) -> AdapterCapabilities {
        self.lock().caps.clone()
    }

    async fn readiness(&self) -> Readiness {
        let mut s = self.lock();
        s.readiness_calls += 1;
        if s.unavailable {
            return Readiness::Unavailable("fake runtime is down".into());
        }
        if let Some(why) = &s.refused {
            return Readiness::Unavailable(format!("{}{why}", super::LOCKDOWN_PREFIX));
        }
        if s.warmup_left > 0 {
            s.warmup_left -= 1;
            return Readiness::WarmingUp;
        }
        Readiness::Ready {
            since: s.ready_since,
        }
    }

    fn subscription_check(&self) -> Option<super::SubscriptionCheck> {
        let me = self.clone();
        Some(Box::new(move || {
            let mut s = me.lock();
            s.subscription_checks += 1;
            s.subscription.clone()
        }))
    }

    fn one_turn_per_context(&self) -> bool {
        self.lock().one_turn_per_context
    }

    fn lost_turn_blocks_context(&self) -> bool {
        self.lock().lost_turn_blocks
    }

    async fn context_idle(
        &self,
        _session_key: Option<&str>,
        _handle: Option<&RuntimeHandle>,
    ) -> Option<bool> {
        let mut s = self.lock();
        s.context_idle_calls += 1;
        s.context_idle
    }

    fn session_key(&self, sub: &RuntimeSubmission) -> Option<String> {
        if !self.lock().session_keys {
            return None;
        }
        Some(format!(
            "agent:{}:a2a:default:direct:{}:{}",
            sub.agent_id, sub.peer, sub.runtime_context_id
        ))
    }

    async fn clean_shared_agent(&self, agent_id: &str) -> Result<bool, AdapterError> {
        let gate = {
            let mut s = self.lock();
            s.clean_calls.push(agent_id.to_owned());
            s.clean_gate.clone()
        };
        if let Some((reached, go)) = gate {
            reached.notify_one();
            if let Ok(p) = go.acquire().await {
                p.forget();
            }
        }
        let mut s = self.lock();
        let held = s.agent_memory.get(agent_id).map_or(0, Vec::len);
        s.held_at_clean.push(held);
        if s.clean_fails {
            return Err(AdapterError::Unavailable("fake clean failed".into()));
        }
        if s.cleanable {
            s.agent_memory.remove(agent_id);
        }
        Ok(s.cleanable)
    }

    async fn submit(&self, sub: RuntimeSubmission) -> Result<RuntimeHandle, AdapterError> {
        let key = self.session_key(&sub);
        let hang = {
            let mut s = self.lock();
            if s.submit_hangs {
                s.submissions.push(sub.clone());
            }
            s.submit_hangs
        };
        if hang {
            return std::future::pending().await;
        }
        let gate = self.lock().submit_gate.clone();
        if let Some((reached, go)) = gate {
            reached.notify_one();
            if let Ok(p) = go.acquire().await {
                p.forget();
            }
        }
        if self.lock().in_file_turns {
            self.lock().submissions.push(sub.clone());
            while sub.still_live.is_live() {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            return Err(AdapterError::Stopped);
        }
        let mut s = self.lock();
        if s.unavailable {
            return Err(AdapterError::Unavailable("fake runtime is down".into()));
        }
        let mem = s.agent_memory.entry(sub.agent_id.clone()).or_default();
        let seen = mem.clone();
        mem.push(sub.task_id.clone());
        s.memory_seen.insert(sub.task_id.clone(), seen);
        let behaviour = s.script.pop_front().unwrap_or_else(|| s.default.clone());
        if behaviour == Behaviour::SubmitOutcomeUnknown {
            return Err(AdapterError::SubmitOutcomeUnknown(
                "fake runtime went silent after the send".into(),
            ));
        }
        let handle = match (&sub.continues, s.caps.task_continuation) {
            (Some(h), true) if s.tasks.contains_key(&h.task_id) => h.clone(),
            _ => {
                let id = format!("rt-{}", s.next_id);
                s.next_id += 1;
                RuntimeHandle {
                    task_id: id,
                    context_id: sub.runtime_context_id.clone(),
                    session_key: key,
                }
            }
        };
        s.tasks.insert(
            handle.task_id.clone(),
            FakeTask {
                handle: handle.clone(),
                behaviour,
                polls: 0,
                canceled: false,
            },
        );
        s.submissions.push(sub);
        Ok(handle)
    }

    async fn status(&self, handle: &RuntimeHandle) -> Result<RuntimeUpdate, AdapterError> {
        let mut s = self.lock();
        if s.unavailable {
            return Err(AdapterError::Unavailable("fake runtime is down".into()));
        }
        let Some(t) = s.tasks.get_mut(&handle.task_id) else {
            return Err(AdapterError::NotFound);
        };
        t.polls = t.polls.saturating_add(1);
        Ok(current(t))
    }

    async fn subscribe(
        &self,
        handle: &RuntimeHandle,
    ) -> Result<Option<mpsc::Receiver<RuntimeUpdate>>, AdapterError> {
        if !self.lock().caps.streaming {
            return Ok(None);
        }
        let (tx, rx) = mpsc::channel(16);
        let me = self.clone();
        let handle = handle.clone();
        tokio::spawn(async move {
            loop {
                let Ok(u) = me.status(&handle).await else {
                    return;
                };
                let done = u.state.is_final();
                if tx.send(u).await.is_err() || done {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        });
        Ok(Some(rx))
    }

    async fn cancel(&self, handle: &RuntimeHandle) -> Result<CancelOutcome, AdapterError> {
        let dies = {
            let mut s = self.lock();
            let dies = s.cancel_panics > 0;
            s.cancel_panics = s.cancel_panics.saturating_sub(1);
            dies
        };
        assert!(!dies, "injected: the runtime cancel panicked");
        let delay = {
            let mut s = self.lock();
            s.cancels_in_flight += 1;
            s.peak_cancels_in_flight = s.peak_cancels_in_flight.max(s.cancels_in_flight);
            s.cancel_delay
        };
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        let gate = self.lock().cancel_gate.clone();
        if let Some(g) = gate
            && let Ok(p) = g.acquire().await
        {
            p.forget();
        }
        let mut s = self.lock();
        s.cancels_in_flight -= 1;
        s.cancel_calls.push(handle.task_id.clone());
        let support = s.caps.cancel;
        let Some(t) = s.tasks.get_mut(&handle.task_id) else {
            return Err(AdapterError::NotFound);
        };
        match support {
            CancelSupport::None => Err(AdapterError::Unsupported("CancelTask")),
            CancelSupport::StateOnly => {
                t.canceled = true;
                Ok(CancelOutcome::NOT_STOPPED)
            }
            CancelSupport::Stops => {
                t.canceled = true;
                Ok(CancelOutcome {
                    runtime_stopped: true,
                    runtime_may_continue: false,
                })
            }
        }
    }

    async fn lookup(&self, handle: &RuntimeHandle) -> Result<TaskPresence, AdapterError> {
        let s = self.lock();
        Ok(s.tasks
            .get(&handle.task_id)
            .map_or(TaskPresence::Unknown, |t| TaskPresence::Known(current(t))))
    }

    async fn follow_session(&self, session_key: &str) -> Result<SessionRecovery, AdapterError> {
        let s = self.lock();
        if let Some(h) = s.resumed.get(session_key) {
            return Ok(SessionRecovery::Following(h.clone()));
        }
        if s.unfollowable {
            return Ok(SessionRecovery::Unknown);
        }
        Ok(SessionRecovery::NotRunning)
    }

    async fn drop_peer(&self, peer: &DeviceId) -> Result<(), AdapterError> {
        self.lock().dropped_peers.push(peer.clone());
        Ok(())
    }

    async fn provision_peer(&self, peer: &DeviceId) -> Result<(), AdapterError> {
        let gate = self.lock().provision_gate.clone();
        if let Some((reached, go)) = gate {
            reached.notify_one();
            if let Ok(p) = go.acquire().await {
                p.forget();
            }
        }
        let mut s = self.lock();
        if s.provision_fails {
            return Err(AdapterError::Unavailable("fake provisioning fails".into()));
        }
        s.provisioned_peers.push(peer.clone());
        Ok(())
    }

    fn provision_restarts(&self, peer: &DeviceId) -> bool {
        let s = self.lock();
        s.provision_restarts && !s.provisioned_peers.contains(peer)
    }

    fn file_limits(&self) -> Option<super::FileLimits> {
        self.lock().file_limits.clone()
    }

    async fn stop(&self) {
        self.lock().stops += 1;
    }
}

#[cfg(test)]
#[allow(clippy::assert_is_empty)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;
    use batonly_core::a2a::Role;
    use batonly_core::types::{Mode, Timestamp};

    fn sub(ctx: &str) -> RuntimeSubmission {
        RuntimeSubmission {
            task_id: "t1".into(),
            agent_id: "research".into(),
            peer: "_BgVrUQAQABSoFL7u3fE4uRoh1nd585rFQanIXZMFt4"
                .parse()
                .unwrap(),
            mode: Mode::BHosts,
            runtime_context_id: ctx.into(),
            message: Message {
                message_id: "m".into(),
                context_id: Some(ctx.into()),
                task_id: None,
                role: Role::User,
                parts: vec![Part::text("hi")],
                metadata: None,
                extensions: vec![],
                reference_task_ids: vec![],
            },
            files: vec![],
            accepted_output_modes: vec![],
            still_live: crate::runtime::LiveCheck::default(),
            continues: None,
        }
    }

    fn fake(caps: AdapterCapabilities) -> FakeAdapter {
        FakeAdapter::new(
            caps,
            Arc::new(ManualClock::new(Timestamp::from_unix_seconds(1000))),
        )
    }

    #[tokio::test]
    async fn completes_after_polls() {
        let f = fake(openclaw_like());
        f.script(Behaviour::Complete {
            after_polls: 2,
            artifacts: vec![text_artifact("a", "done")],
        });
        let h = f.submit(sub("c")).await.unwrap();
        assert_eq!(f.status(&h).await.unwrap().state, RuntimeState::Working);
        let u = f.status(&h).await.unwrap();
        assert_eq!(u.state, RuntimeState::Completed);
        assert_eq!(u.artifacts.len(), 1);
    }

    #[tokio::test]
    async fn cancel_support_levels() {
        let f = fake(openclaw_like());
        f.script(Behaviour::Block);
        let h = f.submit(sub("c")).await.unwrap();
        assert!(matches!(
            f.cancel(&h).await,
            Err(AdapterError::Unsupported(_))
        ));
        assert_eq!(f.status(&h).await.unwrap().state, RuntimeState::Working);

        let f = fake(AdapterCapabilities {
            cancel: CancelSupport::StateOnly,
            ..openclaw_like()
        });
        let h = f.submit(sub("c")).await.unwrap();
        assert_eq!(f.cancel(&h).await.unwrap(), CancelOutcome::NOT_STOPPED);
        assert_eq!(f.status(&h).await.unwrap().state, RuntimeState::Canceled);
    }

    #[tokio::test]
    async fn restart_vanish_rerun_keep() {
        let f = fake(openclaw_like());
        f.set_default(Behaviour::Block);
        let h = f.submit(sub("c1")).await.unwrap();
        f.restart(0);
        assert_eq!(f.lookup(&h).await.unwrap(), TaskPresence::Unknown);
        assert_eq!(
            f.follow_session(h.session_key.as_ref().unwrap())
                .await
                .unwrap(),
            SessionRecovery::NotRunning
        );

        f.set_restart_behaviour(RestartBehaviour::Rerun {
            then: Behaviour::complete_text("resumed"),
        });
        let h = f.submit(sub("c2")).await.unwrap();
        f.restart(0);
        assert_eq!(f.lookup(&h).await.unwrap(), TaskPresence::Unknown);
        let SessionRecovery::Following(h2) = f
            .follow_session(h.session_key.as_ref().unwrap())
            .await
            .unwrap()
        else {
            panic!("expected a resumed turn");
        };
        assert_eq!(f.status(&h2).await.unwrap().state, RuntimeState::Completed);

        f.set_restart_behaviour(RestartBehaviour::Keep);
        let h = f.submit(sub("c3")).await.unwrap();
        f.restart(0);
        assert!(matches!(
            f.lookup(&h).await.unwrap(),
            TaskPresence::Known(_)
        ));
    }

    #[tokio::test]
    async fn warm_up_and_empty_completed() {
        let f = fake(openclaw_like());
        f.restart(2);
        assert_eq!(f.readiness().await, Readiness::WarmingUp);
        assert_eq!(f.readiness().await, Readiness::WarmingUp);
        assert!(matches!(f.readiness().await, Readiness::Ready { .. }));
        f.script(Behaviour::EmptyCompleted);
        let h = f.submit(sub("c")).await.unwrap();
        let u = f.status(&h).await.unwrap();
        assert_eq!(u.state, RuntimeState::Completed);
        assert!(u.artifacts.is_empty());
    }

    #[tokio::test]
    async fn streams_when_capable() {
        let f = fake(AdapterCapabilities {
            streaming: true,
            ..openclaw_like()
        });
        let h = f.submit(sub("c")).await.unwrap();
        let mut rx = f.subscribe(&h).await.unwrap().unwrap();
        let mut last = None;
        while let Some(u) = rx.recv().await {
            last = Some(u.state);
        }
        assert_eq!(last, Some(RuntimeState::Completed));
    }
}
