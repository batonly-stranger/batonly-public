//! Request budgets toward OpenClaw.
//!
//! OpenClaw limits each peer to `rateLimitPerMinute` requests in a sliding
//! minute (30 by default), and `GetTask` polls count (spike #1, finding 8).
//! [`PeerLimiter`] keeps every peer under a budget below that limit, shared
//! by all of the peer's tasks, and pauses a peer for a full window when
//! OpenClaw reports the limit anyway. [`PollBackoff`] spaces the polls of one
//! task: short at first, longer while nothing changes.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::Duration;

use tokio::time::Instant;

const WINDOW: Duration = Duration::from_secs(60);

#[derive(Debug, Default)]
struct PeerWindow {
    sent: VecDeque<Instant>,
    paused_until: Option<Instant>,
}

/// A sliding-window budget per peer.
#[derive(Debug)]
pub(crate) struct PeerLimiter {
    budget: usize,
    max_wait: Duration,
    peers: Mutex<HashMap<String, PeerWindow>>,
}

impl PeerLimiter {
    /// `budget` requests per peer per minute; a caller waits at most
    /// `max_wait` for a slot.
    pub(crate) fn new(budget: usize, max_wait: Duration) -> Self {
        Self {
            budget: budget.max(1),
            max_wait,
            peers: Mutex::new(HashMap::new()),
        }
    }

    /// Wait for a slot for `peer` and take it. `false` if none came within
    /// the maximum wait.
    pub(crate) async fn acquire(&self, peer: &str) -> bool {
        let deadline = Instant::now() + self.max_wait;
        loop {
            let Err(wake) = self.take(peer) else {
                return true;
            };
            if wake > deadline {
                return false;
            }
            tokio::time::sleep_until(wake).await;
        }
    }

    /// Take a slot for `peer` if one is free now, without waiting (a
    /// read's retry, which is skipped rather than waited for).
    pub(crate) fn try_acquire(&self, peer: &str) -> bool {
        self.take(peer).is_ok()
    }

    /// Take a free slot for `peer`, or say when one may come.
    fn take(&self, peer: &str) -> Result<(), Instant> {
        let mut peers = self
            .peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let w = peers.entry(peer.to_owned()).or_default();
        let now = Instant::now();
        while w
            .sent
            .front()
            .is_some_and(|t| now.duration_since(*t) >= WINDOW)
        {
            w.sent.pop_front();
        }
        match w.paused_until {
            Some(p) if p > now => Err(p),
            _ => {
                w.paused_until = None;
                if w.sent.len() < self.budget {
                    w.sent.push_back(now);
                    return Ok(());
                }
                // The oldest request leaves the window first.
                Err(w.sent.front().map_or(now, |t| *t + WINDOW))
            }
        }
    }

    /// OpenClaw said the peer is rate limited: send nothing for it for a
    /// full window.
    pub(crate) fn pause(&self, peer: &str) {
        let mut peers = self
            .peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        peers.entry(peer.to_owned()).or_default().paused_until = Some(Instant::now() + WINDOW);
    }
}

/// Per task: when it may be polled next, the interval that led there, and
/// what the last poll saw.
type Next = (Instant, Duration, Option<String>);

/// When each runtime task may be polled next.
#[derive(Debug)]
pub(crate) struct PollBackoff {
    initial: Duration,
    max: Duration,
    tasks: Mutex<HashMap<String, Next>>,
}

impl PollBackoff {
    pub(crate) fn new(initial: Duration, max: Duration) -> Self {
        Self {
            initial,
            max: max.max(initial),
            tasks: Mutex::new(HashMap::new()),
        }
    }

    /// Wait until `task` may be polled again (no wait on the first poll).
    pub(crate) async fn wait(&self, task: &str) {
        let at = {
            let tasks = self
                .tasks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            tasks.get(task).map(|(at, _, _)| *at)
        };
        if let Some(at) = at {
            tokio::time::sleep_until(at).await;
        }
    }

    /// Record a poll's result: `observed` is what the poll saw (its state).
    /// The next poll comes after the initial interval if it changed, else
    /// after one and a half times the last interval, up to the maximum.
    pub(crate) fn observed(&self, task: &str, observed: &str) {
        let mut tasks = self
            .tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let next = match tasks.get(task) {
            Some((_, last, Some(seen))) if seen == observed => (*last * 3 / 2).min(self.max),
            _ => self.initial,
        };
        tasks.insert(
            task.to_owned(),
            (Instant::now() + next, next, Some(observed.to_owned())),
        );
    }

    /// Forget a finished task.
    pub(crate) fn forget(&self, task: &str) {
        let mut tasks = self
            .tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tasks.remove(task);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn budget_is_per_peer_and_slides() {
        let l = PeerLimiter::new(3, Duration::from_secs(120));
        let t0 = Instant::now();
        for _ in 0..3 {
            assert!(l.acquire("a").await);
        }
        // Another peer is not affected.
        assert!(l.acquire("b").await);
        assert_eq!(Instant::now(), t0);
        // No slot now: a try without waiting gets none.
        assert!(!l.try_acquire("a"));
        assert!(l.try_acquire("c"));
        // The fourth waits for the first to leave the window.
        assert!(l.acquire("a").await);
        assert_eq!(Instant::now() - t0, WINDOW);
    }

    #[tokio::test(start_paused = true)]
    async fn pause_blocks_a_full_window_and_max_wait_gives_up() {
        let l = PeerLimiter::new(30, Duration::from_secs(10));
        l.pause("a");
        assert!(!l.acquire("a").await, "60 s pause is over the 10 s wait");
        let l = PeerLimiter::new(30, Duration::from_secs(90));
        let t0 = Instant::now();
        l.pause("a");
        assert!(l.acquire("a").await);
        assert_eq!(Instant::now() - t0, WINDOW);
    }

    #[tokio::test(start_paused = true)]
    async fn backoff_grows_while_unchanged() {
        let b = PollBackoff::new(Duration::from_secs(2), Duration::from_secs(10));
        let t0 = Instant::now();
        b.wait("t").await;
        assert_eq!(Instant::now(), t0);
        let mut gaps = Vec::new();
        for _ in 0..6 {
            b.observed("t", "working");
            let s = Instant::now();
            b.wait("t").await;
            gaps.push((Instant::now() - s).as_millis());
        }
        assert_eq!(gaps, vec![2000, 3000, 4500, 6750, 10000, 10000]);
        b.observed("t", "input");
        let s = Instant::now();
        b.wait("t").await;
        assert_eq!((Instant::now() - s).as_millis(), 2000);
    }
}
