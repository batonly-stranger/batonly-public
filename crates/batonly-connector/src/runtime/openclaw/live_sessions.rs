//! The live check's reads of the journaled sessions, side by side (issue #1811, "Should; security review").
//!
//! The check asks up to [`super::EFFECTIVE_SESSION_TRIES`] sessions twice: `chat_history` for each (Mode 2's model
//! check) and `tools.effective` for each, with a `chat_history` to tell an unknown session from a refused one. Each
//! ask is its own `openclaw gateway call`, 5 to 7 s on a small VM, and they went one after another (78 s for five
//! sessions on Tess's first card).
//!
//! What changes: the asks of one check run at most [`PARALLEL`] at once, and each session's `chat_history` of a known session is asked at
//! most once per check ([`LiveReads::history`]). What does not: which sessions are asked, what is read from them,
//! and the verdict. The callers get every result back **in the sessions' order** and decide on them in that order,
//! one decision per result, exactly as the one-after-another loops did: the first session that decides (an answer, a
//! mismatch, an error) still decides, and a later session's failure is still ignored when an earlier one decided. The
//! extra asks are reads. A call the gateway rate-limits is asked again alone, and every later ask of that check goes
//! one at a time. `first_read_gate` (the card's own new session) is not part of this and is not changed.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::Value;

use super::OpenClawControl;
use crate::runtime::AdapterError;

/// How many asks of one check run at once. Each is a Node process (2 to 6 s of CPU on a 2-core VM), so more would
/// not be faster.
pub(super) const PARALLEL: usize = 3;

/// What one run of the live check has asked so far.
#[derive(Default)]
pub(super) struct LiveReads {
    /// Each known session's `chat_history` (1 message), kept for the rest of the check. An unknown session (no
    /// answer), an error and a rate limit are not kept: they are asked again.
    histories: Mutex<HashMap<String, Result<Option<Value>, AdapterError>>>,
    /// A call was rate limited: the rest of this check asks one at a time.
    one_at_a_time: AtomicBool,
}

impl LiveReads {
    pub(super) fn new() -> Self {
        Self::default()
    }

    fn width(&self) -> usize {
        if self.one_at_a_time.load(Ordering::Relaxed) {
            1
        } else {
            PARALLEL
        }
    }

    /// `chat_history(key, 1)`, asked at most once in this check.
    pub(super) async fn history(
        &self,
        control: &dyn OpenClawControl,
        key: &str,
    ) -> Result<Option<Value>, AdapterError> {
        if let Some(r) = self
            .histories
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(key)
        {
            return r.clone();
        }
        let r = control.chat_history(key, 1).await;
        // Only a session OpenClaw knows is kept: "not known" is asked again when something else
        // needs it, so a session OpenClaw learns meanwhile is never read as unknown from an old answer.
        if matches!(r, Ok(Some(_))) {
            self.histories
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(key.to_owned(), r.clone());
        }
        r
    }

    /// `read` for every key, at most [`PARALLEL`] at once, the results in the keys' order. A result that `limited`
    /// says the gateway rate limited is asked again, alone, after the rest, and from then on this check asks one at a
    /// time.
    pub(super) async fn ask_in_order<T, F>(
        &self,
        keys: &[String],
        read: impl Fn(String) -> F,
        // A function pointer, not a closure: a closure over `&T` makes the future's `Send` unprovable.
        limited: fn(&T) -> bool,
    ) -> Vec<T>
    where
        F: std::future::Future<Output = T>,
    {
        // In rounds of `width` asks (the futures are made first, so no iterator is held across an await).
        let mut out: Vec<T> = Vec::with_capacity(keys.len());
        for round in keys.chunks(self.width()) {
            let asks: Vec<F> = round.iter().map(|k| read(k.clone())).collect();
            out.extend(futures_util::future::join_all(asks).await);
        }
        if out.iter().any(limited) {
            self.one_at_a_time.store(true, Ordering::Relaxed);
            for (i, k) in keys.iter().enumerate() {
                if limited(&out[i]) {
                    out[i] = read(k.clone()).await;
                }
            }
        }
        out
    }
}

#[cfg(test)]
#[path = "live_sessions_tests.rs"]
mod tests;
