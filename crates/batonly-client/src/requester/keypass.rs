//! One pass of Mode 2 key housekeeping, bounded: the provider as the
//! pass sees it. Once a call finds the provider unreachable or unanswering,
//! or the pass's time is up, every later call in the pass is skipped, so a
//! dead network costs one failed call, not one per key.
//!
//! - A mint is never cut once sent (its own timeout bounds it): a key
//!   minted but never recorded would use up one of the task's renewals.
//! - A listing is cut only at the end of the pass (each page has the
//!   provider's own timeout), so a slow provider with many keys still
//!   gets a sweep done.
//! - A disable is cut only at [`KEY_DISABLE_LIMIT`] (past the provider's
//!   own call timeouts) or at the pass's hard end, never at
//!   [`KEY_CALL_LIMIT`] or its budget: a finished task's key must not be
//!   left live because OpenRouter is slow to answer. So are the spend read
//!   and the delete that replace a disable that keeps failing
//!   ([`Pass::urgent`]). A disable runs past the budget, but never past
//!   the hard end ([`KEY_PASS_LIMIT`] for a housekeeping pass, the end of
//!   the wait for `settle_keys`).
//! - Any other call is cut at [`KEY_CALL_LIMIT`] and at the end of the
//!   budget. That is safe: a read or delete cut off midway leaves the
//!   ledger row as it was (not deleted), and the next pass reads the key
//!   again and finishes it.
//! - A connection that failed after connecting ([`CredentialError::Dropped`]:
//!   reset or closed, often at once from a stale pooled connection after
//!   sleep, sometimes late) doesn't stop the pass; a disable is tried again
//!   at once, on a new connection.
//!
//! Only a connection failure ([`CredentialError::Unreachable`]) in a pass
//! the provider answered nothing in makes the next passes wait
//! ([`KEY_RETRY_AFTER`]), and only for spend reads, mints, deletes and
//! sweeps: every pass still disables the finished keys first. Any call the
//! provider answers ends that wait.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use batonly_core::grant::{Mode2Format, Mode2Provider};
use batonly_core::types::Usd;
use tokio::time::Instant;

use crate::credentials::{CredentialError, CredentialProvider, KeyInfo, MintRequest, MintedKey};

/// Longest one housekeeping pass (`service_credentials`) calls the
/// provider. What is left is done on the next pass.
pub const KEY_PASS_BUDGET: Duration = Duration::from_secs(20);
/// Longest one housekeeping call (not a mint or a listing) may go
/// unanswered; the pass stops there.
pub const KEY_CALL_LIMIT: Duration = Duration::from_secs(10);
/// Longest a disable (or the read or delete that replaces one) may take:
/// past the provider's own call timeout, for each of the two calls an
/// OpenRouter disable makes (read the key, then disable it). Never cut
/// sooner: a slow provider must not leave a finished key live.
pub const KEY_DISABLE_LIMIT: Duration =
    Duration::from_secs(2 * crate::credentials::CALL_TIMEOUT.as_secs() + 5);
/// Longest one housekeeping pass may take at all, its disables included:
/// one disable's full time.
pub const KEY_PASS_LIMIT: Duration = KEY_DISABLE_LIMIT;
/// After a pass could not connect to the provider, everything but
/// disables is skipped for this long (unless a call gets through
/// meanwhile), so a sync that runs one per event doesn't wait on each.
pub const KEY_RETRY_AFTER: Duration = Duration::from_secs(60);

/// Why a pass stopped calling the provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Stop {
    /// The provider could not be reached (the connection failed).
    Unreachable(String),
    /// A call went unanswered.
    NoAnswer(String),
    /// The pass used up its time.
    OutOfTime,
}

/// How a call may be cut.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cut {
    /// Never, once sent.
    Never,
    /// At the end of the pass.
    AtEnd,
    /// At the call limit or the end of the pass.
    AtLimit,
    /// At the disable limit or the hard end, not at the end of the budget.
    Slow,
}

/// The provider for one pass; see the module docs.
pub(super) struct Pass {
    inner: Arc<dyn CredentialProvider>,
    end: Instant,
    hard_end: Instant,
    call_limit: Duration,
    disable_limit: Duration,
    stop: Mutex<Option<Stop>>,
    answered: AtomicBool,
    /// Keys whose disable this pass tried and did not get done, by handle
    /// (see [`Self::note_disable`]).
    disables: Mutex<HashMap<String, Tried>>,
    /// The task whose keys this pass is for ([`Self::set_own_task`]).
    own_task: std::sync::OnceLock<String>,
}

/// How a key's disable went, in a pass that didn't get it done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Tried {
    /// To be deleted without (the provider can't disable, or disabling has
    /// failed for the settle time).
    Delete,
    /// The provider answered with a failure.
    Failed,
    /// No answer: not reached, timed out, or the connection dropped.
    Unanswered,
}

impl Pass {
    /// A pass over `inner` whose budget ends at `end` and which ends for
    /// good at `hard_end` (disables included), calls cut at `call_limit`,
    /// disables at `disable_limit`.
    pub(super) fn new(
        inner: Arc<dyn CredentialProvider>,
        end: Instant,
        hard_end: Instant,
        call_limit: Duration,
        disable_limit: Duration,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner,
            end: end.min(hard_end),
            hard_end,
            call_limit,
            disable_limit,
            stop: Mutex::new(None),
            answered: AtomicBool::new(false),
            disables: Mutex::new(HashMap::new()),
            own_task: std::sync::OnceLock::new(),
        })
    }

    /// Why the pass stopped, if it did.
    pub(super) fn stopped(&self) -> Option<Stop> {
        self.stop.lock().map_or(None, |s| s.clone())
    }

    /// Whether the pass stopped because the provider could not be reached
    /// (the next passes wait).
    pub(super) fn unreachable(&self) -> bool {
        matches!(self.stopped(), Some(Stop::Unreachable(_)))
    }

    /// Whether the provider answered a call in this pass (it is reachable).
    pub(super) fn answered(&self) -> bool {
        self.answered.load(Ordering::SeqCst)
    }

    /// Key `handle`'s disable was tried in this pass and did not get done,
    /// as `how`. A pass tries each key's disable once.
    pub(super) fn note_disable(&self, handle: &str, how: Tried) {
        if let Ok(mut d) = self.disables.lock() {
            d.insert(handle.to_owned(), how);
        }
    }

    /// What [`Self::note_disable`] noted for `handle`, if anything.
    pub(super) fn disable_tried(&self, handle: &str) -> Option<Tried> {
        self.disables.lock().ok()?.get(handle).copied()
    }

    /// This pass waits for task `local_id`'s keys (`settle_keys`): their
    /// disables are tried whatever an earlier pass got.
    pub(super) fn set_own_task(&self, local_id: &str) {
        let _ = self.own_task.set(local_id.to_owned());
    }

    /// The task set with [`Self::set_own_task`].
    pub(super) fn own_task(&self) -> Option<&str> {
        self.own_task.get().map(String::as_str)
    }

    /// The same pass, every call of it cut only at the disable limit: for
    /// the spend read and delete of a finished key that could not be
    /// disabled (the key is live until they are done).
    pub(super) fn urgent(self: &Arc<Self>) -> Arc<dyn CredentialProvider> {
        Arc::new(Urgent(Arc::clone(self)))
    }

    /// What to report for a stopped pass.
    pub(super) fn report(&self) -> Option<String> {
        self.stopped().map(|s| match s {
            Stop::Unreachable(why) => {
                format!("{why}; key housekeeping stopped and tries again shortly")
            }
            Stop::NoAnswer(why) => {
                format!("{why}; key housekeeping stopped, the rest is retried on the next pass")
            }
            Stop::OutOfTime => {
                "key housekeeping ran out of time; the rest is done on the next pass".into()
            }
        })
    }

    fn halt(&self, s: Stop) {
        if let Ok(mut g) = self.stop.lock()
            && g.is_none()
        {
            *g = Some(s);
        }
    }

    /// The answer to a call the pass didn't make, or cut off itself: not
    /// a failure of the provider.
    fn skipped(&self) -> CredentialError {
        CredentialError::Skipped(match self.stopped() {
            Some(Stop::Unreachable(why) | Stop::NoAnswer(why)) => {
                format!("not tried: {why}")
            }
            _ => "not tried: key housekeeping ran out of time".into(),
        })
    }

    /// Run one call: not at all once the pass stopped or its time is up;
    /// cut as `cut` says.
    async fn call<T, F>(&self, cut: Cut, f: F) -> Result<T, CredentialError>
    where
        F: Future<Output = Result<T, CredentialError>> + Send,
    {
        if self.stopped().is_some() {
            return Err(self.skipped());
        }
        let now = Instant::now();
        let left = self.end.saturating_duration_since(now);
        let hard_left = self.hard_end.saturating_duration_since(now);
        if (if cut == Cut::Slow { hard_left } else { left }).is_zero() {
            self.halt(Stop::OutOfTime);
            return Err(self.skipped());
        }
        let (limit, own) = match cut {
            Cut::Never => (None, None),
            Cut::AtEnd => (Some(left), None),
            Cut::AtLimit => (Some(left.min(self.call_limit)), Some(self.call_limit)),
            Cut::Slow => (
                Some(hard_left.min(self.disable_limit)),
                Some(self.disable_limit),
            ),
        };
        let r = match limit {
            None => f.await,
            Some(limit) => match tokio::time::timeout(limit, f).await {
                Ok(r) => r,
                // Cut by its own limit: the provider isn't answering.
                Err(_) if own == Some(limit) => Err(CredentialError::NoAnswer(format!(
                    "OpenRouter did not answer within {} s",
                    limit.as_secs_f32()
                ))),
                // Cut by the end of the pass.
                Err(_) => {
                    self.halt(Stop::OutOfTime);
                    return Err(self.skipped());
                }
            },
        };
        match &r {
            Ok(_) | Err(CredentialError::Provider(_) | CredentialError::Passing { .. }) => {
                self.answered.store(true, Ordering::SeqCst);
            }
            Err(CredentialError::Unreachable(why)) => self.halt(Stop::Unreachable(why.clone())),
            Err(CredentialError::NoAnswer(why)) => self.halt(Stop::NoAnswer(why.clone())),
            // An enclosing pass stopped: so does this one.
            Err(CredentialError::Skipped(_)) => self.halt(Stop::OutOfTime),
            // A connection that failed after connecting (`Dropped`, often
            // a stale pooled one): the pass goes on.
            Err(_) => {}
        }
        r
    }
}

#[async_trait]
impl CredentialProvider for Pass {
    fn provider(&self) -> Mode2Provider {
        self.inner.provider()
    }

    fn format(&self) -> Mode2Format {
        self.inner.format()
    }

    fn base_url(&self) -> String {
        self.inner.base_url()
    }

    async fn mint(&self, req: &MintRequest) -> Result<MintedKey, CredentialError> {
        self.call(Cut::Never, self.inner.mint(req)).await
    }

    async fn renew(&self, req: &MintRequest) -> Result<MintedKey, CredentialError> {
        self.call(Cut::Never, self.inner.renew(req)).await
    }

    async fn revoke(&self, handle: &str) -> Result<(), CredentialError> {
        self.call(Cut::AtLimit, self.inner.revoke(handle)).await
    }

    async fn disable(&self, handle: &str) -> Result<bool, CredentialError> {
        // A connection that failed after connecting (often a stale pooled
        // one, after sleep) is tried again at once, on a new one.
        match self.call(Cut::Slow, self.inner.disable(handle)).await {
            Err(CredentialError::Dropped(_)) => {
                self.call(Cut::Slow, self.inner.disable(handle)).await
            }
            r => r,
        }
    }

    async fn set_limit(&self, handle: &str, limit: &Usd) -> Result<Option<Usd>, CredentialError> {
        self.call(Cut::AtLimit, self.inner.set_limit(handle, limit))
            .await
    }

    async fn usage(&self, handle: &str) -> Result<Option<Usd>, CredentialError> {
        self.call(Cut::AtLimit, self.inner.usage(handle)).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<KeyInfo>, CredentialError> {
        self.call(Cut::AtEnd, self.inner.list(prefix)).await
    }

    fn fingerprint(&self) -> Option<String> {
        self.inner.fingerprint()
    }

    async fn knows(&self, handle: &str) -> Result<bool, CredentialError> {
        self.call(Cut::AtLimit, self.inner.knows(handle)).await
    }
}

/// [`Pass::urgent`]: the pass's provider, every call cut only at the
/// disable limit.
struct Urgent(Arc<Pass>);

#[async_trait]
impl CredentialProvider for Urgent {
    fn provider(&self) -> Mode2Provider {
        self.0.provider()
    }

    fn format(&self) -> Mode2Format {
        self.0.format()
    }

    fn base_url(&self) -> String {
        self.0.base_url()
    }

    async fn mint(&self, req: &MintRequest) -> Result<MintedKey, CredentialError> {
        self.0.mint(req).await
    }

    async fn renew(&self, req: &MintRequest) -> Result<MintedKey, CredentialError> {
        self.0.renew(req).await
    }

    async fn revoke(&self, handle: &str) -> Result<(), CredentialError> {
        self.0.call(Cut::Slow, self.0.inner.revoke(handle)).await
    }

    async fn disable(&self, handle: &str) -> Result<bool, CredentialError> {
        self.0.disable(handle).await
    }

    async fn set_limit(&self, handle: &str, limit: &Usd) -> Result<Option<Usd>, CredentialError> {
        self.0.set_limit(handle, limit).await
    }

    async fn usage(&self, handle: &str) -> Result<Option<Usd>, CredentialError> {
        self.0.call(Cut::Slow, self.0.inner.usage(handle)).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<KeyInfo>, CredentialError> {
        self.0.list(prefix).await
    }

    fn fingerprint(&self) -> Option<String> {
        self.0.fingerprint()
    }

    async fn knows(&self, handle: &str) -> Result<bool, CredentialError> {
        self.0.knows(handle).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::requester::Requester;
    use batonly_core::grant::Caps;
    use batonly_proxy::Secret;

    /// A provider whose calls take `delay` and then succeed, or fail with
    /// `fail`.
    struct Slow {
        delay: Duration,
        fail: Option<fn() -> CredentialError>,
    }

    impl Slow {
        async fn answer<T>(&self, v: T) -> Result<T, CredentialError> {
            tokio::time::sleep(self.delay).await;
            match self.fail {
                Some(f) => Err(f()),
                None => Ok(v),
            }
        }
    }

    #[async_trait]
    impl CredentialProvider for Slow {
        fn provider(&self) -> Mode2Provider {
            Mode2Provider::OpenRouter
        }
        fn format(&self) -> Mode2Format {
            Mode2Format::OpenAiChatCompletions
        }
        fn base_url(&self) -> String {
            "http://127.0.0.1:9/api/v1".into()
        }
        async fn mint(&self, _: &MintRequest) -> Result<MintedKey, CredentialError> {
            self.answer(MintedKey {
                key: Secret::new("sk-or-v1-slow"),
                handle: "hslow".into(),
            })
            .await
        }
        async fn revoke(&self, _: &str) -> Result<(), CredentialError> {
            self.answer(()).await
        }
        async fn disable(&self, _: &str) -> Result<bool, CredentialError> {
            self.answer(true).await
        }
        async fn list(&self, _: &str) -> Result<Vec<KeyInfo>, CredentialError> {
            self.answer(Vec::new()).await
        }
    }

    fn pass(delay: Duration, end: Duration, limit: Duration) -> Arc<Pass> {
        Pass::new(
            Arc::new(Slow { delay, fail: None }),
            Instant::now() + end,
            Instant::now() + Duration::from_secs(60),
            limit,
            limit,
        )
    }

    /// A mint slower than the call limit and the whole pass still
    /// completes, and its key is recorded in the ledger.
    ///
    /// On tokio's paused clock: time passes only while the mock mint is
    /// in flight, so the store work before it is sent (the ledger row)
    /// can't use up the budget on a slow machine. A mint not started
    /// because the budget ran out is a different outcome (checked last).
    #[tokio::test(start_paused = true)]
    async fn a_mint_is_never_cut() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = Requester::open(dir.path()).unwrap();
        // A key is minted only for a paired, verified device.
        r.pin_in_memory(&r.device_id());
        let sent = Instant::now();
        let p = pass(
            Duration::from_millis(400),
            Duration::from_millis(150),
            Duration::from_millis(100),
        );
        let provider: Arc<dyn CredentialProvider> = p.clone();
        let cred = r
            .mint_for(
                &provider,
                "local-1",
                &r.device_id(),
                &"0.50".parse().unwrap(),
                &Caps::default(),
                false,
                false,
                None,
            )
            .await
            .unwrap();
        // It was sent within the budget and answered past both limits.
        assert!(p.end > sent);
        assert!(Instant::now() >= sent + Duration::from_millis(400));
        assert!(Instant::now() > p.end);
        assert!(p.stopped().is_none());
        assert!(p.answered());
        let row = r
            .ledger_entry(cred.credential_id.as_str())
            .unwrap()
            .unwrap();
        assert_eq!(row.state, "live");
        assert_eq!(row.handle.as_deref(), Some("hslow"));
        // Past the end of the pass, a new mint isn't started.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let e = p
            .mint(&MintRequest {
                name: "batonly-x-1".into(),
                limit_usd: "0.50".parse().unwrap(),
                expires_at: batonly_core::types::Timestamp::now(),
            })
            .await
            .unwrap_err();
        assert!(matches!(e, CredentialError::Skipped(_)), "{e}");
    }

    /// A call cut at the call limit is unanswered (the pass stops, the next
    /// passes don't wait); one cut by the end of the pass is skipped.
    #[tokio::test]
    async fn cut_calls_are_told_apart() {
        let p = pass(
            Duration::from_secs(5),
            Duration::from_secs(10),
            Duration::from_millis(100),
        );
        let e = p.revoke("h1").await.unwrap_err();
        assert!(matches!(e, CredentialError::NoAnswer(_)), "{e}");
        assert!(matches!(p.stopped(), Some(Stop::NoAnswer(_))));
        assert!(!p.unreachable());
        // Every later call is skipped, not tried, a disable too.
        let e = p.disable("h2").await.unwrap_err();
        assert!(matches!(e, CredentialError::Skipped(_)), "{e}");

        let p = pass(
            Duration::from_secs(5),
            Duration::from_millis(100),
            Duration::from_secs(10),
        );
        let e = p.revoke("h1").await.unwrap_err();
        assert!(matches!(e, CredentialError::Skipped(_)), "{e}");
        assert_eq!(p.stopped(), Some(Stop::OutOfTime));

        // A listing is cut only at the end of the pass, not the call limit.
        let p = pass(
            Duration::from_millis(300),
            Duration::from_secs(10),
            Duration::from_millis(100),
        );
        assert!(p.list("batonly-x-").await.is_ok());
        assert!(p.stopped().is_none());
    }

    /// A disable slower than both the call limit and the whole pass still
    /// gets done: a slow provider must not leave a finished key live. So
    /// do the read and delete of a key that could not be disabled. Once
    /// the pass is out of time, no new one starts.
    #[tokio::test]
    async fn a_disable_is_cut_only_at_its_own_limit() {
        let p = Pass::new(
            Arc::new(Slow {
                delay: Duration::from_millis(400),
                fail: None,
            }),
            Instant::now() + Duration::from_millis(150),
            Instant::now() + Duration::from_secs(60),
            Duration::from_millis(100),
            Duration::from_secs(10),
        );
        assert!(p.disable("h1").await.unwrap());
        assert!(p.stopped().is_none());
        assert!(p.answered());
        // Past the budget: the delete of a key that could not be disabled
        // still runs, any other call doesn't.
        assert!(p.urgent().revoke("h1").await.is_ok());
        let e = p.revoke("h1").await.unwrap_err();
        assert!(matches!(e, CredentialError::Skipped(_)), "{e}");
        assert_eq!(p.stopped(), Some(Stop::OutOfTime));

        let p = Pass::new(
            Arc::new(Slow {
                delay: Duration::from_millis(400),
                fail: None,
            }),
            Instant::now() + Duration::from_secs(10),
            Instant::now() + Duration::from_secs(60),
            Duration::from_millis(100),
            Duration::from_secs(10),
        );
        assert!(p.urgent().revoke("h1").await.is_ok());
        assert!(p.stopped().is_none());
        // The same call, not urgent: cut at the call limit.
        let e = p.revoke("h1").await.unwrap_err();
        assert!(matches!(e, CredentialError::NoAnswer(_)), "{e}");
    }

    /// A disable never runs past the pass's hard end: cut there, it is
    /// out of time, not a failure; past it, none starts.
    #[tokio::test]
    async fn a_disable_never_runs_past_the_hard_end() {
        let now = Instant::now();
        let p = Pass::new(
            Arc::new(Slow {
                delay: Duration::from_secs(5),
                fail: None,
            }),
            now + Duration::from_millis(100),
            now + Duration::from_millis(300),
            Duration::from_millis(100),
            Duration::from_secs(10),
        );
        let started = std::time::Instant::now();
        let e = p.disable("h1").await.unwrap_err();
        assert!(matches!(e, CredentialError::Skipped(_)), "{e}");
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(p.stopped(), Some(Stop::OutOfTime));
        assert!(!p.unreachable());
    }

    /// A disable unanswered for all of its own limit stops the pass, but
    /// is not a provider out of reach: the next passes don't wait.
    #[tokio::test]
    async fn an_unanswered_disable_is_not_unreachable() {
        let p = Pass::new(
            Arc::new(Slow {
                delay: Duration::from_secs(5),
                fail: None,
            }),
            Instant::now() + Duration::from_secs(10),
            Instant::now() + Duration::from_secs(10),
            Duration::from_millis(100),
            Duration::from_millis(300),
        );
        let e = p.disable("h1").await.unwrap_err();
        assert!(matches!(e, CredentialError::NoAnswer(_)), "{e}");
        assert!(matches!(p.stopped(), Some(Stop::NoAnswer(_))));
        assert!(!p.unreachable());
    }

    /// A provider whose disables drop the connection at once, `drops`
    /// times, then answer.
    struct Drops(std::sync::atomic::AtomicUsize);

    #[async_trait]
    impl CredentialProvider for Drops {
        fn provider(&self) -> Mode2Provider {
            Mode2Provider::OpenRouter
        }
        fn format(&self) -> Mode2Format {
            Mode2Format::OpenAiChatCompletions
        }
        fn base_url(&self) -> String {
            "http://127.0.0.1:9/api/v1".into()
        }
        async fn mint(&self, _: &MintRequest) -> Result<MintedKey, CredentialError> {
            Err(CredentialError::Provider("no".into()))
        }
        async fn revoke(&self, _: &str) -> Result<(), CredentialError> {
            Ok(())
        }
        async fn disable(&self, _: &str) -> Result<bool, CredentialError> {
            let left = self.0.load(Ordering::SeqCst);
            if left > 0 {
                self.0.store(left - 1, Ordering::SeqCst);
                return Err(CredentialError::Dropped("reset (test)".into()));
            }
            Ok(true)
        }
        async fn list(&self, _: &str) -> Result<Vec<KeyInfo>, CredentialError> {
            Ok(Vec::new())
        }
    }

    /// A connection dropped at once (a stale pooled one) doesn't stop the
    /// pass, and a disable is tried again at once.
    #[tokio::test]
    async fn a_dropped_connection_does_not_stop_the_pass() {
        let now = Instant::now();
        let new = |drops| {
            Pass::new(
                Arc::new(Drops(std::sync::atomic::AtomicUsize::new(drops))),
                now + Duration::from_secs(10),
                now + Duration::from_secs(10),
                Duration::from_secs(1),
                Duration::from_secs(1),
            )
        };
        let p = new(1);
        assert!(p.disable("h1").await.unwrap());
        assert!(p.stopped().is_none());
        let p = new(5);
        let e = p.disable("h1").await.unwrap_err();
        assert!(matches!(e, CredentialError::Dropped(_)), "{e}");
        assert!(p.stopped().is_none());
        assert!(!p.unreachable());
        assert!(p.revoke("h2").await.is_ok());
    }

    /// Only a failed connection makes the pass unreachable.
    #[tokio::test]
    async fn only_a_failed_connection_is_unreachable() {
        let p = Pass::new(
            Arc::new(Slow {
                delay: Duration::ZERO,
                fail: Some(|| CredentialError::Unreachable("refused".into())),
            }),
            Instant::now() + Duration::from_secs(10),
            Instant::now() + Duration::from_secs(60),
            Duration::from_secs(1),
            Duration::from_secs(1),
        );
        assert!(p.revoke("h1").await.is_err());
        assert!(p.unreachable());
        assert!(!p.answered());

        let p = Pass::new(
            Arc::new(Slow {
                delay: Duration::ZERO,
                fail: Some(|| CredentialError::Provider("HTTP 500".into())),
            }),
            Instant::now() + Duration::from_secs(10),
            Instant::now() + Duration::from_secs(60),
            Duration::from_secs(1),
            Duration::from_secs(1),
        );
        assert!(p.revoke("h1").await.is_err());
        assert!(p.stopped().is_none());
        assert!(p.answered());
    }
}
