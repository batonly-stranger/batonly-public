//! Keep-awake for one Mode 3 attempt (mode3.md § 5.1; spec § 2 step 6).
//!
//! A's computer must not sleep while a turn runs, since the tools run on
//! it. One [`AttemptAwake`] per attempt holds one [`KeepAwakeGuard`] while
//! the task is `WORKING` and the attempt is live ([`wanted`]), and none
//! between turns (`INPUT_REQUIRED`, `AUTH_REQUIRED`) or after the end. The
//! orchestrator calls [`AttemptAwake::set`] whenever the task's state or
//! the attempt's state changes, and [`AttemptAwake::set`] again on a timer
//! so an assertion that died on its own (Linux: `systemd-inhibit` ended)
//! is noticed and taken again.
//!
//! [`KeepAwake::acquire`] can block (up to about 300 ms on Linux): call
//! [`AttemptAwake::set`] from `spawn_blocking`, not from an async task.

use crate::power::{self, KeepAwake, KeepAwakeGuard, State};

use super::record::AttemptState;

/// Whether the computer must stay awake: the task is `WORKING` (a turn
/// reached B's runtime) and the attempt's tunnel is live.
#[must_use]
pub fn wanted(task_working: bool, attempt: AttemptState) -> bool {
    task_working && attempt.is_live()
}

/// What [`AttemptAwake::set`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// Nothing to do: already as wanted.
    Same,
    /// The assertion is now held for this attempt.
    Held,
    /// This attempt let go (the assertion stays while another attempt
    /// holds it).
    Released,
    /// A turn runs but the computer may sleep: the assertion could not be
    /// taken, or died. Show `mode3_awake_lost` (once per change).
    Lost(power::Error),
}

/// One attempt's hold on the assertion.
#[derive(Debug)]
pub struct AttemptAwake {
    awake: KeepAwake,
    guard: Option<KeepAwakeGuard>,
    /// The last `set` wanted the computer awake but could not.
    lost: bool,
}

impl AttemptAwake {
    /// For one attempt, over the app's shared [`KeepAwake`].
    #[must_use]
    pub fn new(awake: KeepAwake) -> Self {
        Self {
            awake,
            guard: None,
            lost: false,
        }
    }

    /// Takes or drops the hold to match `wanted`. A hold whose assertion
    /// died is taken again. Blocking: see the module docs.
    pub fn set(&mut self, wanted: bool) -> Change {
        if !wanted {
            self.lost = false;
            return if self.guard.take().is_some() {
                Change::Released
            } else {
                Change::Same
            };
        }
        if self.guard.is_some() && self.awake.state() == State::Held {
            return Change::Same;
        }
        // Dead or never taken: drop what we have and try again.
        self.guard = None;
        match self.awake.acquire(power::MODE3_REASON) {
            Ok(g) => {
                self.guard = Some(g);
                self.lost = false;
                Change::Held
            }
            Err(e) => {
                let first = !self.lost;
                self.lost = true;
                if first { Change::Lost(e) } else { Change::Same }
            }
        }
    }

    /// Whether this attempt holds the assertion now.
    #[must_use]
    pub fn held(&self) -> bool {
        self.guard.is_some()
    }

    /// Whether a turn runs without a working assertion.
    #[must_use]
    pub fn lost(&self) -> bool {
        self.lost
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::power::{Assertion, Backend, Error, Support};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct Fake {
        fail: Arc<AtomicBool>,
        alive: Arc<AtomicBool>,
        made: Arc<AtomicUsize>,
    }
    struct A(Arc<AtomicBool>);
    impl Assertion for A {
        fn is_alive(&mut self) -> bool {
            self.0.load(Ordering::SeqCst)
        }
    }
    impl Backend for Fake {
        fn support(&self) -> Support {
            Support::Supported
        }
        fn hold(&self, _: &str) -> Result<Box<dyn Assertion>, Error> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(Error::Failed("no".into()));
            }
            self.made.fetch_add(1, Ordering::SeqCst);
            self.alive.store(true, Ordering::SeqCst);
            Ok(Box::new(A(self.alive.clone())))
        }
    }

    fn fake() -> (
        KeepAwake,
        Arc<AtomicBool>,
        Arc<AtomicBool>,
        Arc<AtomicUsize>,
    ) {
        let (fail, alive, made) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicUsize::new(0)),
        );
        let k = KeepAwake::with_backend(Box::new(Fake {
            fail: fail.clone(),
            alive: alive.clone(),
            made: made.clone(),
        }));
        (k, fail, alive, made)
    }

    #[test]
    fn held_only_while_working_and_live() {
        use AttemptState::*;
        assert!(wanted(true, Offered) && wanted(true, Serving));
        assert!(!wanted(false, Serving), "between turns");
        for s in [
            Requested,
            Preparing,
            Ending,
            Kept,
            KeptForInspection,
            Destroyed,
            Failed,
        ] {
            assert!(!wanted(true, s), "{s:?}");
        }
    }

    #[test]
    fn the_hold_follows_the_task_and_is_shared() {
        let (k, _, _, made) = fake();
        let mut a = AttemptAwake::new(k.clone());
        let mut b = AttemptAwake::new(k.clone());
        assert_eq!(a.set(false), Change::Same);
        assert_eq!(a.set(true), Change::Held);
        assert_eq!(a.set(true), Change::Same);
        assert_eq!(b.set(true), Change::Held);
        assert_eq!(made.load(Ordering::SeqCst), 1, "one shared assertion");
        assert_eq!(a.set(false), Change::Released);
        assert_eq!(k.state(), State::Held, "b still holds it");
        assert_eq!(b.set(false), Change::Released);
        assert_eq!(k.state(), State::NotHeld);
        assert!(!a.held() && !b.held());
    }

    #[test]
    fn a_failed_or_dead_assertion_is_reported_once_and_retaken() {
        let (k, fail, alive, made) = fake();
        let mut a = AttemptAwake::new(k);
        fail.store(true, Ordering::SeqCst);
        assert!(matches!(a.set(true), Change::Lost(_)));
        assert!(a.lost() && !a.held());
        assert_eq!(a.set(true), Change::Same, "reported once");
        fail.store(false, Ordering::SeqCst);
        assert_eq!(a.set(true), Change::Held);
        assert!(!a.lost());
        // The assertion dies on its own: the next set takes a new one.
        alive.store(false, Ordering::SeqCst);
        assert_eq!(a.set(true), Change::Held);
        assert_eq!(made.load(Ordering::SeqCst), 2);
        assert_eq!(a.set(false), Change::Released);
    }
}
