//! The restart rule, for the sharing part that starts the icon (#1316 PR 3).
//!
//! * A clean end (code 0: the parent closed the input, or there is no tray
//!   on this desktop) is not restarted.
//! * [`crate::lock::EXIT_HELD`] (another icon holds the lock) is not
//!   restarted and not counted: restarting would only meet the same lock,
//!   and counting it would let a program that holds the lock use up the
//!   budget.
//! * Any other end (a crash, a failed start) is restarted at most
//!   [`MAX_RESTARTS`] times in any [`WINDOW`]; when that is used up the
//!   sharing part logs and waits until the oldest restart is [`WINDOW`]
//!   old before it tries again. Sharing is not affected.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Restarts allowed within [`WINDOW`].
pub const MAX_RESTARTS: usize = 3;
/// The window the restarts are counted in.
pub const WINDOW: Duration = Duration::from_mins(10);

/// How the icon ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// Its exit code.
    Code(i32),
    /// Ended by a signal, or the code could not be read.
    Killed,
}

/// What the sharing part does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    Restart,
    /// Nothing to do (clean end, or the lock is held).
    Leave,
    /// The budget is spent for now: log, and do not restart.
    GiveUp,
}

/// The restarts made, newest last.
#[derive(Debug, Default)]
pub struct Restarts {
    at: VecDeque<Instant>,
}

impl Restarts {
    /// Decide after the icon `ended` at `now`; a restart is recorded.
    pub fn after(&mut self, ended: Ended, now: Instant) -> Next {
        match ended {
            Ended::Code(0) => return Next::Leave,
            Ended::Code(c) if c == i32::from(crate::lock::EXIT_HELD) => return Next::Leave,
            _ => {}
        }
        while self
            .at
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= WINDOW)
        {
            self.at.pop_front();
        }
        if self.at.len() >= MAX_RESTARTS {
            return Next::GiveUp;
        }
        self.at.push_back(now);
        Next::Restart
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_input_that_could_not_be_read_is_restarted_like_a_crash() {
        let mut r = Restarts::default();
        let code = i32::from(crate::state::EXIT_INPUT_ERROR);
        assert_eq!(r.after(Ended::Code(code), Instant::now()), Next::Restart);
    }

    #[test]
    fn a_clean_end_and_a_held_lock_are_left_and_not_counted() {
        let mut r = Restarts::default();
        let t = Instant::now();
        for _ in 0..10 {
            assert_eq!(r.after(Ended::Code(0), t), Next::Leave);
            assert_eq!(r.after(Ended::Code(3), t), Next::Leave);
        }
        assert_eq!(r.after(Ended::Code(1), t), Next::Restart);
    }

    #[test]
    fn three_restarts_in_ten_minutes_then_it_gives_up_until_the_window_moves() {
        let mut r = Restarts::default();
        let t = Instant::now();
        let min = Duration::from_secs(60);
        assert_eq!(r.after(Ended::Killed, t), Next::Restart);
        assert_eq!(r.after(Ended::Code(101), t + min), Next::Restart);
        assert_eq!(r.after(Ended::Code(-1), t + 2 * min), Next::Restart);
        assert_eq!(r.after(Ended::Killed, t + 3 * min), Next::GiveUp);
        assert_eq!(r.after(Ended::Killed, t + 9 * min), Next::GiveUp);
        // Ten minutes after the first restart, one slot is free again.
        assert_eq!(r.after(Ended::Killed, t + WINDOW), Next::Restart);
        assert_eq!(r.after(Ended::Killed, t + WINDOW), Next::GiveUp);
    }
}
