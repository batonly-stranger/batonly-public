//! The adapter the orchestrator holds when Mode 3 is wired: B's own runtime
//! for every other task, and for a Mode 3 task only the adapter of its own
//! attempt (12e). A Mode 3 task never reaches B's shared runtime: with no
//! attempt registered for it, every call that would submit it fails closed.
//!
//! A runtime handle belongs to the attempt that returned it, so calls
//! that carry a handle go to that attempt; a handle the router does not know
//! (an ended attempt's, or one from before a restart) goes to B's own
//! runtime for a Mode 1 or Mode 2 task, as before, and answers "not found"
//! for a Mode 3 attempt that was here and is gone.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use batonly_core::types::{DeviceId, Mode};
use tokio::sync::mpsc;

use super::{
    AdapterCapabilities, AdapterError, CancelOutcome, FileLimits, Readiness, RuntimeAdapter,
    RuntimeHandle, RuntimeInfo, RuntimeSubmission, RuntimeUpdate, SessionRecovery,
    SubscriptionCheck, TaskPresence,
};

/// How many ended attempts' runtime task IDs the router remembers, so a
/// late call about one is answered "not found" and never reaches B's own
/// runtime.
const RETIRED_HANDLES: usize = 4096;

#[derive(Default)]
struct State {
    /// Each open Mode 3 task's attempt adapter, by A-facing task ID.
    attempts: HashMap<String, Arc<dyn RuntimeAdapter>>,
    /// The runtime task IDs an attempt's submissions returned, by that
    /// ID, with the A-facing task ID they belong to.
    handles: HashMap<String, String>,
    /// Runtime task IDs of attempts that ended (oldest first).
    retired: VecDeque<String>,
    retired_set: HashSet<String>,
}

impl State {
    /// Remember `handle` as an ended attempt's (the oldest are forgotten
    /// past [`RETIRED_HANDLES`]).
    fn retire(&mut self, handle: String) {
        if self.retired_set.insert(handle.clone()) {
            self.retired.push_back(handle);
        }
        while self.retired.len() > RETIRED_HANDLES {
            if let Some(old) = self.retired.pop_front() {
                self.retired_set.remove(&old);
            }
        }
    }
}

/// See the module docs.
pub struct Mode3Router {
    base: Arc<dyn RuntimeAdapter>,
    state: Mutex<State>,
}

impl std::fmt::Debug for Mode3Router {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mode3Router").finish_non_exhaustive()
    }
}

/// Where a call about a handle goes.
enum Target {
    Attempt(Arc<dyn RuntimeAdapter>),
    Gone,
    Base,
}

impl Mode3Router {
    /// Wrap B's own runtime adapter.
    #[must_use]
    pub fn new(base: Arc<dyn RuntimeAdapter>) -> Self {
        Self {
            base,
            state: Mutex::new(State::default()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// B's own runtime adapter.
    #[must_use]
    pub fn base(&self) -> &Arc<dyn RuntimeAdapter> {
        &self.base
    }

    /// Give Mode 3 task `task_id` its attempt's adapter. Submissions of that
    /// task go to it from now on.
    pub fn register(&self, task_id: &str, adapter: Arc<dyn RuntimeAdapter>) {
        self.lock().attempts.insert(task_id.to_owned(), adapter);
    }

    /// The attempt of `task_id` ended: its adapter is dropped (the caller
    /// stops it), and its handles are answered "not found" from now on.
    /// Returns the adapter.
    pub fn unregister(&self, task_id: &str) -> Option<Arc<dyn RuntimeAdapter>> {
        let mut s = self.lock();
        let adapter = s.attempts.remove(task_id);
        let gone: Vec<String> = s
            .handles
            .iter()
            .filter(|(_, t)| t.as_str() == task_id)
            .map(|(h, _)| h.clone())
            .collect();
        for h in gone {
            s.handles.remove(&h);
            s.retire(h);
        }
        adapter
    }

    /// Whether `task_id` has an attempt adapter now.
    #[must_use]
    pub fn has_attempt(&self, task_id: &str) -> bool {
        self.lock().attempts.contains_key(task_id)
    }

    fn target(&self, h: &RuntimeHandle) -> Target {
        let s = self.lock();
        if let Some(task) = s.handles.get(&h.task_id) {
            return match s.attempts.get(task) {
                Some(a) => Target::Attempt(Arc::clone(a)),
                None => Target::Gone,
            };
        }
        if s.retired_set.contains(&h.task_id) {
            return Target::Gone;
        }
        Target::Base
    }

    /// Where a submission goes: a Mode 3 task to its attempt (`Gone` with
    /// none: the submit refuses), any other to the base.
    fn route(&self, sub: &RuntimeSubmission) -> Target {
        if sub.mode != Mode::AHostsExecution {
            return Target::Base;
        }
        self.lock()
            .attempts
            .get(&sub.task_id)
            .map_or(Target::Gone, |a| Target::Attempt(Arc::clone(a)))
    }
}

#[async_trait]
impl RuntimeAdapter for Mode3Router {
    fn info(&self) -> RuntimeInfo {
        self.base.info()
    }

    fn capabilities(&self) -> AdapterCapabilities {
        self.base.capabilities()
    }

    async fn readiness(&self) -> Readiness {
        self.base.readiness().await
    }

    fn warm_up_detail(&self) -> Option<String> {
        self.base.warm_up_detail()
    }

    fn subscription_check(&self) -> Option<SubscriptionCheck> {
        self.base.subscription_check()
    }

    fn session_key(&self, sub: &RuntimeSubmission) -> Option<String> {
        match self.route(sub) {
            Target::Attempt(a) => a.session_key(sub),
            // Mode 3 with no attempt: nothing (the submit refuses).
            Target::Gone => None,
            Target::Base => self.base.session_key(sub),
        }
    }

    async fn submit(&self, sub: RuntimeSubmission) -> Result<RuntimeHandle, AdapterError> {
        match self.route(&sub) {
            Target::Attempt(a) => {
                let task_id = sub.task_id.clone();
                let h = a.submit(sub).await?;
                let mut s = self.lock();
                if s.attempts.contains_key(&task_id) {
                    s.handles.insert(h.task_id.clone(), task_id);
                } else {
                    // The attempt ended while it submitted: its handle is
                    // retired at once, so no later call about it reaches
                    // B's own runtime.
                    s.retire(h.task_id.clone());
                }
                Ok(h)
            }
            Target::Gone => Err(AdapterError::Unavailable(
                "no sandbox attempt for this Mode 3 task".to_owned(),
            )),
            Target::Base => self.base.submit(sub).await,
        }
    }

    async fn status(&self, h: &RuntimeHandle) -> Result<RuntimeUpdate, AdapterError> {
        match self.target(h) {
            Target::Attempt(a) => a.status(h).await,
            Target::Gone => Err(AdapterError::NotFound),
            Target::Base => self.base.status(h).await,
        }
    }

    async fn subscribe(
        &self,
        h: &RuntimeHandle,
    ) -> Result<Option<mpsc::Receiver<RuntimeUpdate>>, AdapterError> {
        match self.target(h) {
            Target::Attempt(a) => a.subscribe(h).await,
            Target::Gone => Err(AdapterError::NotFound),
            Target::Base => self.base.subscribe(h).await,
        }
    }

    async fn cancel(&self, h: &RuntimeHandle) -> Result<CancelOutcome, AdapterError> {
        match self.target(h) {
            Target::Attempt(a) => a.cancel(h).await,
            Target::Gone => Err(AdapterError::NotFound),
            Target::Base => self.base.cancel(h).await,
        }
    }

    async fn lookup(&self, h: &RuntimeHandle) -> Result<TaskPresence, AdapterError> {
        match self.target(h) {
            Target::Attempt(a) => a.lookup(h).await,
            Target::Gone => Ok(TaskPresence::Unknown),
            Target::Base => self.base.lookup(h).await,
        }
    }

    async fn follow_session(&self, key: &str) -> Result<SessionRecovery, AdapterError> {
        self.base.follow_session(key).await
    }

    async fn follow_task(
        &self,
        key: &str,
        h: Option<&RuntimeHandle>,
    ) -> Result<SessionRecovery, AdapterError> {
        if let Some(h) = h {
            match self.target(h) {
                Target::Attempt(a) => return a.follow_task(key, Some(h)).await,
                Target::Gone => return Ok(SessionRecovery::Unknown),
                Target::Base => {}
            }
        }
        self.base.follow_task(key, h).await
    }

    async fn after_unrequested_cancel(
        &self,
        h: &RuntimeHandle,
    ) -> Result<SessionRecovery, AdapterError> {
        match self.target(h) {
            Target::Attempt(a) => a.after_unrequested_cancel(h).await,
            Target::Gone => Ok(SessionRecovery::NotRunning),
            Target::Base => self.base.after_unrequested_cancel(h).await,
        }
    }

    fn lost_turn_blocks_context(&self) -> bool {
        self.base.lost_turn_blocks_context()
    }

    fn one_turn_per_context(&self) -> bool {
        self.base.one_turn_per_context()
    }

    async fn context_idle(
        &self,
        session_key: Option<&str>,
        h: Option<&RuntimeHandle>,
    ) -> Option<bool> {
        if let Some(h) = h {
            match self.target(h) {
                Target::Attempt(a) => return a.context_idle(session_key, Some(h)).await,
                Target::Gone => return None,
                Target::Base => {}
            }
        }
        self.base.context_idle(session_key, h).await
    }

    async fn drop_peer(&self, peer: &DeviceId) -> Result<(), AdapterError> {
        self.base.drop_peer(peer).await
    }
    async fn erase_friend_sessions(
        &self,
        peer: &DeviceId,
        session_keys: &[String],
        whole_peer: bool,
    ) -> Result<(), AdapterError> {
        self.base
            .erase_friend_sessions(peer, session_keys, whole_peer)
            .await
    }

    async fn provision_peer(&self, peer: &DeviceId) -> Result<(), AdapterError> {
        self.base.provision_peer(peer).await
    }

    fn provision_restarts(&self, peer: &DeviceId) -> bool {
        self.base.provision_restarts(peer)
    }

    fn file_limits(&self) -> Option<FileLimits> {
        self.base.file_limits()
    }

    fn routes_mode3(&self) -> bool {
        true
    }

    fn has_mode3_attempt(&self, task_id: &str) -> bool {
        self.has_attempt(task_id)
    }

    async fn stop(&self) {
        self.base.stop().await;
    }
}

#[cfg(test)]
#[allow(clippy::assert_is_empty)]
mod tests {
    use batonly_core::a2a::{Message, Part, Role};
    use batonly_core::types::Timestamp;
    use tokio::sync::Notify;

    use super::*;
    use crate::clock::{Clock, ManualClock};
    use crate::runtime::LiveCheck;
    use crate::runtime::fake::{FakeAdapter, openclaw_like};

    fn fake() -> FakeAdapter {
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(Timestamp::from_unix_seconds(
            1_800_000_000,
        )));
        FakeAdapter::new(
            AdapterCapabilities {
                cancel: crate::runtime::CancelSupport::Stops,
                ..openclaw_like()
            },
            clock,
        )
    }

    fn sub(task: &str, mode: Mode) -> RuntimeSubmission {
        RuntimeSubmission {
            task_id: task.into(),
            agent_id: "research".into(),
            peer: "_BgVrUQAQABSoFL7u3fE4uRoh1nd585rFQanIXZMFt4"
                .parse()
                .unwrap(),
            mode,
            runtime_context_id: format!("ctx-{task}"),
            message: Message {
                message_id: "m".into(),
                context_id: Some(format!("ctx-{task}")),
                task_id: None,
                role: Role::User,
                parts: vec![Part::text("hi")],
                metadata: None,
                extensions: vec![],
                reference_task_ids: vec![],
            },
            files: vec![],
            accepted_output_modes: vec![],
            continues: None,
            still_live: LiveCheck::default(),
        }
    }

    /// An attempt adapter whose `submit` waits until it is let through.
    struct Gated {
        inner: FakeAdapter,
        entered: Notify,
        go: Notify,
    }

    #[async_trait]
    impl RuntimeAdapter for Gated {
        fn info(&self) -> RuntimeInfo {
            self.inner.info()
        }
        fn capabilities(&self) -> AdapterCapabilities {
            self.inner.capabilities()
        }
        async fn readiness(&self) -> Readiness {
            self.inner.readiness().await
        }
        async fn submit(&self, sub: RuntimeSubmission) -> Result<RuntimeHandle, AdapterError> {
            self.entered.notify_one();
            self.go.notified().await;
            self.inner.submit(sub).await
        }
        async fn status(&self, h: &RuntimeHandle) -> Result<RuntimeUpdate, AdapterError> {
            self.inner.status(h).await
        }
        async fn cancel(&self, h: &RuntimeHandle) -> Result<CancelOutcome, AdapterError> {
            self.inner.cancel(h).await
        }
    }

    /// The router says it routes Mode 3; a runtime adapter by itself does
    /// not (the orchestrator refuses a Mode 3 submit through one).
    #[test]
    fn only_the_router_routes_mode3() {
        let base = fake();
        assert!(!base.routes_mode3());
        assert!(Mode3Router::new(Arc::new(base)).routes_mode3());
    }

    /// With no attempt registered, a Mode 3 submission is refused and B's
    /// own runtime sees nothing; every other mode goes to it as before.
    #[tokio::test]
    async fn a_mode3_submission_with_no_attempt_is_refused() {
        let base = fake();
        let r = Mode3Router::new(Arc::new(base.clone()));
        let s = sub("t3", Mode::AHostsExecution);
        assert!(r.session_key(&s).is_none());
        let err = r.submit(s).await.unwrap_err();
        assert!(matches!(err, AdapterError::Unavailable(_)), "{err:?}");
        assert!(base.submissions().is_empty());
        assert!(!r.has_attempt("t3"));

        for mode in [Mode::BHosts, Mode::APaysTokens] {
            r.submit(sub("t1", mode)).await.unwrap();
        }
        assert_eq!(base.submissions().len(), 2);
    }

    /// A Mode 3 submission goes to its own task's attempt only, and calls
    /// about its handle go there too, even when B's own runtime has a task
    /// with the same runtime ID.
    #[tokio::test]
    async fn a_mode3_task_reaches_only_its_own_attempt() {
        let base = fake();
        let (a, b) = (fake(), fake());
        let r = Mode3Router::new(Arc::new(base.clone()));
        // B's own runtime has a task of its own.
        let own = r.submit(sub("t1", Mode::BHosts)).await.unwrap();
        r.register("ta", Arc::new(a.clone()));
        r.register("tb", Arc::new(b.clone()));
        let ha = r.submit(sub("ta", Mode::AHostsExecution)).await.unwrap();
        assert_eq!(a.submissions().len(), 1);
        assert!(b.submissions().is_empty());
        assert_eq!(base.submissions().len(), 1, "only its own task");
        // The fakes count from the same number: the IDs collide.
        assert_eq!(ha.task_id, own.task_id);
        r.cancel(&ha).await.unwrap();
        assert_eq!(a.cancel_calls(), vec![ha.task_id.clone()]);
        assert!(base.cancel_calls().is_empty() && b.cancel_calls().is_empty());
        // Another task's submission never lands in this attempt.
        assert!(r.submit(sub("tc", Mode::AHostsExecution)).await.is_err());
        assert_eq!(a.submissions().len(), 1);
    }

    /// Once the attempt is gone its handles answer "not found" and never
    /// reach B's own runtime, which may know a task by the same ID.
    #[tokio::test]
    async fn a_retired_handle_never_reaches_the_base() {
        let base = fake();
        let a = fake();
        let r = Mode3Router::new(Arc::new(base.clone()));
        let own = r.submit(sub("t1", Mode::BHosts)).await.unwrap();
        r.register("ta", Arc::new(a.clone()));
        let h = r.submit(sub("ta", Mode::AHostsExecution)).await.unwrap();
        assert_eq!(h.task_id, own.task_id, "the IDs collide");
        assert!(r.unregister("ta").is_some());
        assert!(!r.has_attempt("ta"));
        assert!(r.unregister("ta").is_none(), "once");

        assert!(matches!(r.status(&h).await, Err(AdapterError::NotFound)));
        assert!(matches!(r.cancel(&h).await, Err(AdapterError::NotFound)));
        assert!(matches!(r.subscribe(&h).await, Err(AdapterError::NotFound)));
        assert!(matches!(r.lookup(&h).await, Ok(TaskPresence::Unknown)));
        assert!(matches!(
            r.follow_task("k", Some(&h)).await,
            Ok(SessionRecovery::Unknown)
        ));
        assert!(matches!(
            r.after_unrequested_cancel(&h).await,
            Ok(SessionRecovery::NotRunning)
        ));
        assert_eq!(r.context_idle(None, Some(&h)).await, None);
        assert!(base.cancel_calls().is_empty(), "the base was never asked");
        assert!(a.cancel_calls().is_empty());
        // And the task cannot be submitted again without a new attempt.
        assert!(r.submit(sub("ta", Mode::AHostsExecution)).await.is_err());
        assert_eq!(base.submissions().len(), 1);
    }

    /// An attempt unregistered while its submission is in flight: the
    /// handle that comes back is retired at once, so a cancel of it is "not
    /// found" instead of a call to B's own runtime.
    #[tokio::test]
    async fn a_handle_returned_after_unregister_is_retired() {
        let base = fake();
        let own = {
            let r = Mode3Router::new(Arc::new(base.clone()));
            r.submit(sub("t1", Mode::BHosts)).await.unwrap()
        };
        let r = Arc::new(Mode3Router::new(Arc::new(base.clone())));
        let gated = Arc::new(Gated {
            inner: fake(),
            entered: Notify::new(),
            go: Notify::new(),
        });
        r.register("ta", gated.clone());
        let submit = tokio::spawn({
            let r = Arc::clone(&r);
            async move { r.submit(sub("ta", Mode::AHostsExecution)).await }
        });
        gated.entered.notified().await;
        assert!(r.unregister("ta").is_some());
        gated.go.notify_one();
        let h = submit.await.unwrap().unwrap();
        assert_eq!(h.task_id, own.task_id, "the IDs collide");
        assert!(matches!(r.cancel(&h).await, Err(AdapterError::NotFound)));
        assert!(matches!(r.lookup(&h).await, Ok(TaskPresence::Unknown)));
        assert!(base.cancel_calls().is_empty());
    }

    /// The memory of retired handles is bounded; the newest are kept.
    #[test]
    fn retired_handles_are_bounded() {
        let mut s = State::default();
        for i in 0..=RETIRED_HANDLES {
            s.retire(format!("h{i}"));
        }
        assert_eq!(s.retired.len(), RETIRED_HANDLES);
        assert!(!s.retired_set.contains("h0"));
        assert!(s.retired_set.contains(&format!("h{RETIRED_HANDLES}")));
        s.retire("h5".to_owned());
        assert_eq!(s.retired.len(), RETIRED_HANDLES);
    }
}
