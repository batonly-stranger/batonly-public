//! The connector's clock, injectable so tests control time.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use batonly_core::types::Timestamp;

/// A source of the current time.
pub trait Clock: Send + Sync + 'static {
    /// Now.
    fn now(&self) -> Timestamp;
}

/// The system clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        Timestamp::now()
    }
}

/// A clock that moves only when told to. Clones share the same time.
#[derive(Debug, Clone)]
pub struct ManualClock(Arc<AtomicI64>);

impl ManualClock {
    /// A clock stopped at `t`.
    #[must_use]
    pub fn new(t: Timestamp) -> Self {
        Self(Arc::new(AtomicI64::new(t.unix_millis())))
    }

    /// Move forward by `secs` seconds.
    pub fn advance(&self, secs: i64) {
        self.0.fetch_add(secs * 1000, Ordering::SeqCst);
    }

    /// Jump to `t`.
    pub fn set(&self, t: Timestamp) {
        self.0.store(t.unix_millis(), Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_millis(self.0.load(Ordering::SeqCst))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_clock_advances_for_all_clones() {
        let c = ManualClock::new(Timestamp::from_unix_seconds(100));
        let d = c.clone();
        c.advance(5);
        assert_eq!(d.now(), Timestamp::from_unix_seconds(105));
        d.set(Timestamp::from_unix_seconds(1));
        assert_eq!(c.now(), Timestamp::from_unix_seconds(1));
    }
}
