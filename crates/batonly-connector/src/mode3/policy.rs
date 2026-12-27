//! The master's bounded restarts (§ 7.5).
//!
//! The connector restarts the master as soon as it exits. A master that ran
//! for at least [`RestartPolicy::quick_window`] (30 s) after it started
//! successfully counts as healthy: the next one starts at once and the count
//! of quick failures resets. A master that exits within 30 s of its
//! successful start, and **every failed start however long it took** (the
//! supervisor passes a zero lifetime), is a quick failure; the next try waits 1 s, 2 s, 4 s, then 8 s for every later one. More than 5
//! quick failures in a row end the attempt (`FAILED`, `sandbox_unavailable`):
//! a host-key mismatch, an authentication failure or an sshd that refuses
//! won't be fixed by trying again.

use std::time::Duration;

/// The restart rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestartPolicy {
    /// A master that lives less than this is a quick failure (30 s).
    pub quick_window: Duration,
    /// More quick failures in a row than this give up (5).
    pub max_quick_failures: u32,
    /// The waits after the 1st, 2nd, 3rd, … quick failure; the last repeats
    /// (1, 2, 4, 8 s).
    pub backoff: Vec<Duration>,
}

impl Default for RestartPolicy {
    fn default() -> Self {
        Self {
            quick_window: Duration::from_secs(30),
            max_quick_failures: 5,
            backoff: [1, 2, 4, 8].map(Duration::from_secs).to_vec(),
        }
    }
}

/// What to do after a master ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartDecision {
    /// Start the next master (`conn + 1`) after this wait.
    RestartAfter(Duration),
    /// Too many quick failures: end the attempt `sandbox_unavailable`.
    GiveUp,
}

/// The restart state of one attempt.
#[derive(Debug, Clone)]
pub struct RestartState {
    policy: RestartPolicy,
    quick_failures: u32,
}

impl RestartState {
    /// A fresh state.
    #[must_use]
    pub fn new(policy: RestartPolicy) -> Self {
        Self {
            policy,
            quick_failures: 0,
        }
    }

    /// The quick failures in a row so far.
    #[must_use]
    pub fn quick_failures(&self) -> u32 {
        self.quick_failures
    }

    /// A master ended (or failed to start) after living `lived`.
    pub fn on_master_end(&mut self, lived: Duration) -> RestartDecision {
        if lived >= self.policy.quick_window {
            self.quick_failures = 0;
            return RestartDecision::RestartAfter(Duration::ZERO);
        }
        self.quick_failures += 1;
        if self.quick_failures > self.policy.max_quick_failures {
            return RestartDecision::GiveUp;
        }
        let i = usize::try_from(self.quick_failures - 1).unwrap_or(usize::MAX);
        let wait = self
            .policy
            .backoff
            .get(i)
            .or(self.policy.backoff.last())
            .copied()
            .unwrap_or_default();
        RestartDecision::RestartAfter(wait)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const QUICK: Duration = Duration::from_secs(1);
    const LONG: Duration = Duration::from_secs(30);

    fn after(s: u64) -> RestartDecision {
        RestartDecision::RestartAfter(Duration::from_secs(s))
    }

    #[test]
    fn backs_off_then_gives_up_after_five_quick_failures() {
        let mut st = RestartState::new(RestartPolicy::default());
        let got: Vec<_> = (0..6).map(|_| st.on_master_end(QUICK)).collect();
        assert_eq!(
            got,
            [
                after(1),
                after(2),
                after(4),
                after(8),
                after(8),
                RestartDecision::GiveUp
            ]
        );
    }

    #[test]
    fn a_healthy_master_restarts_at_once_and_resets_the_count() {
        let mut st = RestartState::new(RestartPolicy::default());
        assert_eq!(st.on_master_end(LONG), after(0));
        for _ in 0..5 {
            st.on_master_end(QUICK);
        }
        assert_eq!(st.quick_failures(), 5);
        assert_eq!(st.on_master_end(LONG), after(0));
        assert_eq!(st.quick_failures(), 0);
        assert_eq!(st.on_master_end(QUICK), after(1));
        assert_eq!(st.on_master_end(Duration::from_millis(29_999)), after(2));
    }
}
