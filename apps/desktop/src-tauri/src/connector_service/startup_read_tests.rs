//! #1890 (Tess, Windows 11: "service call refused: 2 still running (limit 2)" at app start): several window parts
//! read the state at mount before any read has answered. The second and later reads wait for the running one, at
//! most a bound, and take its answer: one read, no refusal. A read that never answers holds them no longer than the
//! bound; then they read themselves.

use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};

use super::*;

fn st(state: State) -> ConnectorState {
    ConnectorState::bare(state)
}

fn one_read() -> &'static OneRead {
    Box::leak(Box::new(OneRead::new()))
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
}

/// Three reads at mount, no answer yet, a slow first read: one read runs and all three get its answer.
#[test]
fn three_reads_at_mount_run_one_read() {
    let one = one_read();
    let reads = AtomicUsize::new(0);
    let slow = || async {
        reads.fetch_add(1, SeqCst);
        tokio::time::sleep(Duration::from_millis(200)).await;
        Ok(st(State::NoService))
    };
    let (a, b, c) = rt().block_on(async {
        tokio::join!(
            one.read_within(Duration::from_secs(10), slow),
            one.read_within(Duration::from_secs(10), slow),
            one.read_within(Duration::from_secs(10), slow)
        )
    });
    assert_eq!(reads.load(SeqCst), 1, "one read ran");
    for r in [a, b, c] {
        assert_eq!(r.unwrap().state, State::NoService);
    }
}

/// The first read fails: the ones that waited read themselves (there is no answer to give them).
#[test]
fn a_failed_first_read_lets_the_waiting_ones_read() {
    let one = one_read();
    let reads = AtomicUsize::new(0);
    let (a, b) = rt().block_on(async {
        tokio::join!(
            one.read_within(Duration::from_secs(10), || async {
                reads.fetch_add(1, SeqCst);
                tokio::time::sleep(Duration::from_millis(100)).await;
                Err(DecideError::code("service_call_timeout"))
            }),
            one.read_within(Duration::from_secs(10), || async {
                reads.fetch_add(1, SeqCst);
                Ok(st(State::NotSetUp))
            })
        )
    });
    assert_eq!(a.unwrap_err().code, "service_call_timeout");
    assert_eq!(b.unwrap().state, State::NotSetUp);
    assert_eq!(reads.load(SeqCst), 2);
}

/// The first read fails with three waiting: one of them becomes the read, the other two wait for it and take its
/// answer (they do not all read at once and fill the read places again).
#[test]
fn after_a_failed_read_one_waiting_read_reads_for_the_others() {
    let one = one_read();
    let reads = AtomicUsize::new(0);
    let next = || async {
        reads.fetch_add(1, SeqCst);
        tokio::time::sleep(Duration::from_millis(150)).await;
        Ok(st(State::NotSetUp))
    };
    let wait = Duration::from_secs(10);
    let (a, b, c, d) = rt().block_on(async {
        tokio::join!(
            one.read_within(wait, || async {
                reads.fetch_add(1, SeqCst);
                tokio::time::sleep(Duration::from_millis(100)).await;
                Err(DecideError::code("service_call_timeout"))
            }),
            one.read_within(wait, next),
            one.read_within(wait, next),
            one.read_within(wait, next)
        )
    });
    assert_eq!(a.unwrap_err().code, "service_call_timeout");
    for r in [b, c, d] {
        assert_eq!(r.unwrap().state, State::NotSetUp);
    }
    assert_eq!(reads.load(SeqCst), 2, "the failed read and one more");
}

/// A first read that never answers holds the others no longer than the bound; then they read themselves.
#[test]
fn a_read_that_never_answers_holds_the_others_only_for_the_bound() {
    let one = one_read();
    let bound = Duration::from_millis(300);
    let started = Instant::now();
    let (first, second) = rt().block_on(async {
        tokio::join!(
            // Never answers (given up by the test after 3 s).
            tokio::time::timeout(
                Duration::from_secs(3),
                one.read_within(bound, std::future::pending)
            ),
            async {
                let r = one
                    .read_within(bound, || async { Ok(st(State::NotSetUp)) })
                    .await;
                (r, started.elapsed())
            }
        )
    });
    assert!(first.is_err(), "the first never answered");
    let (r, took) = second;
    assert_eq!(r.unwrap().state, State::NotSetUp, "it read itself");
    assert!(took >= bound, "it waited: {took:?}");
    assert!(
        took < Duration::from_secs(2),
        "no longer than the bound: {took:?}"
    );
}
