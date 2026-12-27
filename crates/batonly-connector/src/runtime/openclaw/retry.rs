//! Short retries of OpenClaw read-only calls that got no answer (#528).
//!
//! Under load the gateway can be slow: the CLI reports `UNKNOWN` or times
//! out, and an A2A exchange times out, or is refused or closed while the
//! gateway reloads. A read-only call that got no answer (the live config,
//! `status`, `chat.history` and the other gateway reads, a `GetTask` poll,
//! the Agent Card) is tried again, at most twice, after [`BACKOFF`], before
//! its failure is reported. An answered error is never retried, and nothing
//! that writes (`config patch`, `sessions.abort`, `sessions.delete`,
//! `SendMessage`) is retried here.
//!
//! The retries fit in the call's own time budget (the CLI's
//! `call_timeout`, the HTTP `request_timeout`): every try runs within what
//! is left of it, and a retry is made only when at least [`MIN_TRY`] is
//! left after its pause. A read-only call so takes no longer than one
//! call's own limit, which bounds the readiness and live-check timings as
//! before. A first try slower than [`SLOW_TRY`] gets one retry, not two,
//! so a loaded machine does not start more CLI processes than it must.
//!
//! Code that must not wait on retries runs its reads in
//! [`without_retries`]: the cancel and stop path (it holds up the loops
//! that wait for it), and the live check's second pass over a pending
//! peer set.

use std::fmt::Display;
use std::future::Future;
use std::time::Duration;

use tokio::time::Instant;

use crate::runtime::AdapterError;

/// The pauses before the first and the second retry.
pub(crate) const BACKOFF: [Duration; 2] = [Duration::from_millis(250), Duration::from_secs(1)];

/// A retry is made only with at least this much of the budget left once
/// its pause is over.
pub(crate) const MIN_TRY: Duration = Duration::from_millis(500);

/// A first try that took longer than this gets one retry at most.
pub(crate) const SLOW_TRY: Duration = Duration::from_secs(5);

tokio::task_local! {
    /// Set inside [`without_retries`].
    static NO_RETRIES: ();
}

/// Run `f` with every read in it ([`read_with_retry`]) tried once.
pub(crate) async fn without_retries<F: Future>(f: F) -> F::Output {
    NO_RETRIES.scope((), f).await
}

/// What one try gave.
#[derive(Debug)]
pub(crate) enum Try<T, E> {
    /// An answer: a result, or an error that trying again will not fix.
    Done(Result<T, E>),
    /// No answer from OpenClaw: worth trying again.
    NoAnswer(E),
}

/// Run `attempt` until it is [`Try::Done`], retrying a try with no answer
/// after each pause of [`BACKOFF`] while `budget` (counted from now) leaves
/// time and `may_retry` agrees (asked before each retry; the A2A polls take
/// a rate-limit slot there). `attempt` gets the time left in the budget,
/// to bound its try with. A failure is the last try's error and how many
/// tries were made. Retries are logged at debug level ([`batonly_core::dlog`]).
pub(crate) async fn read_with_retry<T, E, F, Fut>(
    what: &str,
    budget: Duration,
    mut may_retry: impl FnMut() -> bool,
    mut attempt: F,
) -> Result<T, (E, usize)>
where
    E: Display,
    F: FnMut(Duration) -> Fut,
    Fut: Future<Output = Try<T, E>>,
{
    let started = Instant::now();
    let deadline = started + budget;
    let once = NO_RETRIES.try_with(|()| ()).is_ok();
    let mut most = if once { 1 } else { BACKOFF.len() + 1 };
    let mut tries = 0;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        tries += 1;
        let result = attempt(left).await;
        if tries == 1 && started.elapsed() > SLOW_TRY {
            most = most.min(2);
        }
        let e = match result {
            Try::Done(r) => {
                if tries > 1 && r.is_ok() {
                    batonly_core::dlog!(
                        "batonly-connector: debug: OpenClaw {what} answered on try {tries}"
                    );
                }
                return r.map_err(|e| (e, tries));
            }
            Try::NoAnswer(e) => e,
        };
        let left = deadline.saturating_duration_since(Instant::now());
        let pause = BACKOFF.get(tries - 1).copied().filter(|_| tries < most);
        match pause {
            Some(p) if left >= p + MIN_TRY && may_retry() => {
                batonly_core::dlog!(
                    "batonly-connector: debug: OpenClaw {what}: no answer on try {tries} ({}); trying again in {} ms",
                    batonly_core::log::untrusted(&e.to_string()),
                    p.as_millis()
                );
                tokio::time::sleep(p).await;
            }
            _ => {
                if tries > 1 {
                    batonly_core::dlog!(
                        "batonly-connector: debug: OpenClaw {what}: no answer after {tries} tries; the last: {}",
                        batonly_core::log::untrusted(&e.to_string())
                    );
                }
                return Err((e, tries));
            }
        }
    }
}

/// A failed read's error as reported: the last try's, naming the number
/// of tries when there was more than one.
pub(crate) fn after_tries((e, tries): (AdapterError, usize)) -> AdapterError {
    match e {
        AdapterError::Unavailable(m) if tries > 1 => {
            AdapterError::Unavailable(format!("{m} (no answer to {tries} tries)"))
        }
        e => e,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// A read that answers with `answers[i]` on try `i` (the last one
    /// repeats), counting the tries.
    async fn run(
        answers: &[Try<u32, &'static str>],
        budget: Duration,
        may_retry: bool,
    ) -> (Result<u32, (&'static str, usize)>, usize) {
        let n = AtomicUsize::new(0);
        let r = read_with_retry(
            "test",
            budget,
            || may_retry,
            |_| {
                let i = n.fetch_add(1, Ordering::SeqCst);
                let a = match &answers[i.min(answers.len() - 1)] {
                    Try::Done(r) => Try::Done(*r),
                    Try::NoAnswer(e) => Try::NoAnswer(*e),
                };
                async move { a }
            },
        )
        .await;
        (r, n.load(Ordering::SeqCst))
    }

    #[tokio::test(start_paused = true)]
    async fn no_answer_once_then_an_answer_succeeds() {
        let t0 = Instant::now();
        let (r, n) = run(
            &[Try::NoAnswer("UNKNOWN"), Try::Done(Ok(7))],
            Duration::from_secs(60),
            true,
        )
        .await;
        assert_eq!(r, Ok(7));
        assert_eq!(n, 2);
        assert_eq!(t0.elapsed(), BACKOFF[0]);
    }

    #[tokio::test(start_paused = true)]
    async fn no_answer_every_time_gives_the_last_error_after_three_tries() {
        let t0 = Instant::now();
        let (r, n) = run(&[Try::NoAnswer("UNKNOWN")], Duration::from_secs(60), true).await;
        assert_eq!(r, Err(("UNKNOWN", 3)));
        assert_eq!(n, 3);
        assert_eq!(t0.elapsed(), BACKOFF[0] + BACKOFF[1]);
    }

    #[tokio::test(start_paused = true)]
    async fn an_answered_error_is_not_retried() {
        let (r, n) = run(
            &[Try::Done(Err("UNAUTHORIZED"))],
            Duration::from_secs(60),
            true,
        )
        .await;
        assert_eq!(r, Err(("UNAUTHORIZED", 1)));
        assert_eq!(n, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn retries_stay_inside_the_budget() {
        // Room for the first retry only (250 ms + 500 ms), not the second.
        let (r, n) = run(&[Try::NoAnswer("x")], Duration::from_millis(1000), true).await;
        assert_eq!((r, n), (Err(("x", 2)), 2));
        // No room for any.
        let (r, n) = run(&[Try::NoAnswer("x")], Duration::from_millis(700), true).await;
        assert_eq!((r, n), (Err(("x", 1)), 1));
        // A try that used the whole budget (a timeout) is not retried.
        let t0 = Instant::now();
        let r = read_with_retry::<u32, _, _, _>(
            "test",
            Duration::from_secs(5),
            || true,
            |left| async move {
                tokio::time::sleep(left).await;
                Try::NoAnswer("timed out")
            },
        )
        .await;
        assert_eq!(r, Err(("timed out", 1)));
        assert_eq!(t0.elapsed(), Duration::from_secs(5));
        // The caller may refuse a retry (no rate-limit slot).
        let (r, n) = run(&[Try::NoAnswer("x")], Duration::from_secs(60), false).await;
        assert_eq!((r, n), (Err(("x", 1)), 1));
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_first_try_gets_one_retry() {
        let n = AtomicUsize::new(0);
        let r = read_with_retry::<u32, _, _, _>(
            "test",
            Duration::from_secs(60),
            || true,
            |_| {
                let first = n.fetch_add(1, Ordering::SeqCst) == 0;
                async move {
                    if first {
                        tokio::time::sleep(SLOW_TRY + Duration::from_secs(1)).await;
                    }
                    Try::NoAnswer("UNKNOWN")
                }
            },
        )
        .await;
        assert_eq!(r, Err(("UNKNOWN", 2)));
        assert_eq!(n.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn reads_without_retries_are_tried_once() {
        let (r, n) = without_retries(run(
            &[Try::NoAnswer("UNKNOWN"), Try::Done(Ok(7))],
            Duration::from_secs(60),
            true,
        ))
        .await;
        assert_eq!((r, n), (Err(("UNKNOWN", 1)), 1));
        // Outside the scope, retries again.
        let (r, _) = run(
            &[Try::NoAnswer("UNKNOWN"), Try::Done(Ok(7))],
            Duration::from_secs(60),
            true,
        )
        .await;
        assert_eq!(r, Ok(7));
    }

    #[test]
    fn the_reported_error_names_the_tries() {
        let e = after_tries((AdapterError::Unavailable("no answer: UNKNOWN".into()), 3));
        assert_eq!(
            e,
            AdapterError::Unavailable("no answer: UNKNOWN (no answer to 3 tries)".into())
        );
        assert!(super::super::is_unreachable(&e));
        let once = after_tries((AdapterError::Unavailable("x".into()), 1));
        assert_eq!(once, AdapterError::Unavailable("x".into()));
    }
}
