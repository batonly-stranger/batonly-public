//! #1811 (C96, Petra's ruling; Tess, Mac, tip 72d82dc8): a read of the connector state that ends after a newer one
//! never replaces the newer answer, and a caller arriving during a read gets that read's answer, not an older one.

use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::Duration;

use super::*;

fn st(state: State) -> ConnectorState {
    ConnectorState::bare(state)
}

fn one_read() -> &'static OneRead {
    Box::leak(Box::new(OneRead::new()))
}

/// The older read (started first) ends last: its answer is dropped, the newer one stays.
#[test]
fn an_answer_that_ends_late_never_replaces_a_newer_one() {
    let one = one_read();
    let older = one.ticket();
    let newer = one.ticket();
    assert!(newer > older);
    one.remember(newer, &st(State::NoService));
    one.remember(older, &st(State::NotSetUp));
    assert_eq!(
        one.answer_since(0).unwrap().state,
        State::NoService,
        "the newer answer stays"
    );
    // A read that started later still replaces it.
    one.remember(one.ticket(), &st(State::NotSetUp));
    assert_eq!(one.answer_since(0).unwrap().state, State::NotSetUp);
}

/// A caller arriving while a read runs waits for it and gets its answer, not the older last answer (which may be
/// from before the event that made the window ask). One read runs.
#[test]
fn a_caller_during_a_read_gets_that_reads_answer() {
    let one = one_read();
    one.remember(one.ticket(), &st(State::NotSetUp));
    let reads = AtomicUsize::new(0);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let (first, second) = rt.block_on(async {
        tokio::join!(
            one.read_within(Duration::from_secs(10), || async {
                reads.fetch_add(1, SeqCst);
                tokio::time::sleep(Duration::from_millis(150)).await;
                Ok(st(State::NoService))
            }),
            one.read_within(Duration::from_secs(10), || async {
                reads.fetch_add(1, SeqCst);
                Ok(st(State::NotSetUp))
            })
        )
    });
    assert_eq!(reads.load(SeqCst), 1, "one read ran");
    assert_eq!(first.unwrap().state, State::NoService);
    assert_eq!(
        second.unwrap().state,
        State::NoService,
        "the running read's answer, not the older one"
    );
}

/// A caller arriving during a read whose answer ends behind a newer one (the watch loop's, say) gets the newer one.
#[test]
fn a_caller_during_a_read_may_get_a_newer_answer() {
    let one = one_read();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let (first, second) = rt.block_on(async {
        tokio::join!(
            one.read_within(Duration::from_secs(10), || async {
                // A read that started after this one answers first.
                one.remember(one.ticket(), &st(State::NoService));
                tokio::time::sleep(Duration::from_millis(100)).await;
                Ok(st(State::NotSetUp))
            }),
            one.read_within(Duration::from_secs(10), || async {
                Ok(st(State::NotSetUp))
            })
        )
    });
    assert_eq!(
        first.unwrap().state,
        State::NotSetUp,
        "the read itself answers what it read"
    );
    assert_eq!(second.unwrap().state, State::NoService, "the newest answer");
    assert_eq!(
        one.answer_since(0).unwrap().state,
        State::NoService,
        "kept: the late, older answer is dropped"
    );
}
