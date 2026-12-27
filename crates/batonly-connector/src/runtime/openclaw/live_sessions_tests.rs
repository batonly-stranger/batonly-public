//! The live check's side-by-side asks (issue #1811): the results come back in the sessions' order, at most
//! [`PARALLEL`] run at once, and a rate-limited ask is asked again alone, after which the check asks one at a time.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use super::{LiveReads, PARALLEL};

fn keys(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("k{i}")).collect()
}

/// An ask that takes `ms` and counts how many run at once.
async fn slow(running: &AtomicUsize, most: &AtomicUsize, ms: u64, answer: u32) -> u32 {
    let now = running.fetch_add(1, Ordering::SeqCst) + 1;
    most.fetch_max(now, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(ms)).await;
    running.fetch_sub(1, Ordering::SeqCst);
    answer
}

#[tokio::test]
async fn results_come_back_in_the_sessions_order_and_never_more_than_the_cap_run_at_once() {
    let reads = LiveReads::new();
    let (running, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let (running, most) = (&running, &most);
    let k = keys(5);
    let started = Instant::now();
    // The first asks take longest: finishing order is the reverse of the order asked.
    let out = reads
        .ask_in_order(
            &k,
            |key: String| async move {
                let i: u32 = key[1..].parse().unwrap();
                slow(running, most, u64::from(5 - i) * 20, i).await
            },
            |_: &u32| false,
        )
        .await;
    assert_eq!(out, [0, 1, 2, 3, 4], "the order of the sessions");
    assert!(most.load(Ordering::SeqCst) <= PARALLEL);
    assert!(most.load(Ordering::SeqCst) >= 2, "they ran side by side");
    // Five asks one after another take 300 ms here; side by side, well under.
    assert!(
        started.elapsed() < Duration::from_millis(250),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn a_rate_limited_ask_is_asked_again_alone_and_the_rest_of_the_check_goes_one_at_a_time() {
    let reads = LiveReads::new();
    let (running, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let limited_once = AtomicUsize::new(0);
    let (running, most, limited_once) = (&running, &most, &limited_once);
    let k = keys(4);
    let out = reads
        .ask_in_order(
            &k,
            |key: String| async move {
                // `k1` is rate limited the first time (answer 999), then answers.
                let first = key == "k1" && limited_once.fetch_add(1, Ordering::SeqCst) == 0;
                let a = slow(running, most, 10, if first { 999 } else { 1 }).await;
                (key, a)
            },
            |r: &(String, u32)| r.1 == 999,
        )
        .await;
    let answers: Vec<u32> = out.iter().map(|(_, a)| *a).collect();
    assert_eq!(answers, [1, 1, 1, 1], "the limited ask was asked again");
    assert_eq!(
        limited_once.load(Ordering::SeqCst),
        2,
        "k1 asked twice, nothing else"
    );

    // The next asks of the same check are one at a time.
    most.store(0, Ordering::SeqCst);
    let again = reads
        .ask_in_order(
            &keys(4),
            |_k: String| slow(running, most, 5, 1),
            |_: &u32| false,
        )
        .await;
    assert_eq!(again.len(), 4);
    assert_eq!(
        most.load(Ordering::SeqCst),
        1,
        "one at a time after a rate limit"
    );
}

#[tokio::test]
async fn no_sessions_ask_nothing() {
    let reads = LiveReads::new();
    let out: Vec<u32> = reads
        .ask_in_order(&[], |_k: String| async { 1 }, |_| false)
        .await;
    assert_eq!(out, Vec::<u32>::new());
}
