//! The lane executor alone, under tokio's paused clock, with gated fakes.
//! No wall clock: `settle` advances virtual time only when every task is
//! idle.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::future::BoxFuture;
use tokio::sync::Semaphore;

use super::{
    Handler, Header, Lane, LaneExecutor, Limits, MAX_PANICS, Outcome, PanicVerdict, PassView,
    Queue, Refusal,
};

type Read = (usize, BTreeSet<i64>, Vec<i64>);

/// How long one lane test may take in real time: they run on the paused
/// clock and take milliseconds (the multi-thread ones some seconds); the
/// bound is far past a loaded runner and far short of the hour a hung
/// mutant held the build lock for.
const HANG_LIMIT: Duration = Duration::from_secs(60);

#[derive(Default)]
struct Fake {
    rows: Mutex<BTreeMap<i64, Header>>,
    reads: Mutex<Vec<Read>>,
    gates: Mutex<HashMap<i64, Arc<Semaphore>>>,
    auto: AtomicBool,
    started: Mutex<Vec<i64>>,
    completed: Mutex<Vec<i64>>,
    active: Mutex<(usize, usize)>,
    peer_active: Mutex<HashMap<String, (usize, usize)>>,
    runs: Mutex<HashMap<i64, usize>>,
    panics_left: Mutex<HashMap<i64, u32>>,
    panic_reports: Mutex<Vec<(i64, u32)>>,
    verdict: Mutex<Option<PanicVerdict>>,
    max_retries: u32,
    refusals: Mutex<Vec<(i64, Refusal, bool)>>,
    zeroised: Mutex<Vec<i64>>,
    keep: Mutex<BTreeSet<i64>>,
    first_seen: Mutex<Vec<i64>>,
    passes: Mutex<Vec<(usize, usize)>>,
    ignore_exclude: AtomicBool,
    panic_pending: AtomicUsize,
    panic_finish: Mutex<HashMap<i64, usize>>,
    fail_finish: Mutex<HashMap<i64, usize>>,
    panic_refused: AtomicBool,
    finish_calls: Mutex<Vec<i64>>,
    /// Called by `first_seen` (a probe that reads the executor's stats).
    first_seen_probe: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

thread_local! {
    /// The watchdog senders of the fakes this test thread made. They drop
    /// when the test thread ends, which ends the watchdog threads. They must
    /// not hang on the `Fake` itself: a probe that holds the executor makes
    /// a cycle (fake -> probe -> executor -> handler -> fake) and the fake
    /// then never drops, so its watchdog fired in a long test run, long
    /// after the test had passed (#883).
    static WATCHDOGS: std::cell::RefCell<Vec<std::sync::mpsc::Sender<()>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

struct ActiveGuard<'a>(&'a Fake, String);
impl Drop for ActiveGuard<'_> {
    fn drop(&mut self) {
        self.0.active.lock().unwrap().0 -= 1;
        self.0
            .peer_active
            .lock()
            .unwrap()
            .get_mut(&self.1)
            .unwrap()
            .0 -= 1;
    }
}

impl Fake {
    /// A fresh fake, with a wall-clock bound on the test that makes it: a
    /// test that hangs (a mutant of the executor can spin the paused clock
    /// for ever) ends the test binary with a message instead of holding the
    /// build lock for hours.
    fn new() -> Arc<Self> {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let test = std::thread::current().name().unwrap_or("?").to_owned();
        std::thread::spawn(move || {
            if rx.recv_timeout(HANG_LIMIT) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
                // Straight to the process's stderr: the test harness
                // discards what a test thread prints.
                use std::io::Write as _;
                let _ = writeln!(
                    std::io::stderr(),
                    "lane test {test} ran past {HANG_LIMIT:?} and its thread is still running: it is hung \
                     (a test that finished ends this watchdog); ending the test run"
                );
                std::process::exit(101);
            }
        });
        // Replaces the sender of the test this thread ran before (with
        // `--test-threads=1` the tests share the main thread).
        WATCHDOGS.with(|w| *w.borrow_mut() = vec![tx]);
        Arc::new(Self {
            max_retries: 3,
            ..Self::default()
        })
    }
    fn add(&self, n: i64, kind: &str, peer: &str) {
        self.rows.lock().unwrap().insert(
            n,
            Header {
                n,
                envelope_id: format!("env-{n}"),
                kind: kind.into(),
                method: None,
                peer: peer.into(),
            },
        );
    }
    fn add_method(&self, n: i64, kind: &str, method: &str, peer: &str) {
        self.add(n, kind, peer);
        self.rows.lock().unwrap().get_mut(&n).unwrap().method = Some(method.into());
    }
    fn gate(&self, n: i64) -> Arc<Semaphore> {
        let auto = self.auto.load(Ordering::SeqCst);
        Arc::clone(
            self.gates
                .lock()
                .unwrap()
                .entry(n)
                .or_insert_with(|| Arc::new(Semaphore::new(if auto { 1 << 20 } else { 0 }))),
        )
    }
    fn open(&self, n: i64) {
        self.gate(n).add_permits(1);
    }
    fn open_all(&self) {
        self.auto.store(true, Ordering::SeqCst);
        for g in self.gates.lock().unwrap().values() {
            g.add_permits(1 << 20);
        }
    }
    fn started(&self) -> Vec<i64> {
        self.started.lock().unwrap().clone()
    }
    fn completed(&self) -> Vec<i64> {
        self.completed.lock().unwrap().clone()
    }
    fn max_active(&self) -> usize {
        self.active.lock().unwrap().1
    }
    fn max_peer_active(&self, peer: &str) -> usize {
        self.peer_active
            .lock()
            .unwrap()
            .get(peer)
            .map_or(0, |p| p.1)
    }
    fn durable(&self) -> Vec<i64> {
        self.rows.lock().unwrap().keys().copied().collect()
    }
    fn panic_n(&self, n: i64, times: u32) {
        self.panics_left.lock().unwrap().insert(n, times);
    }
}

/// The queue face of the fake.
struct Q(Arc<Fake>);
/// The handler face of the fake.
struct H(Arc<Fake>);

/// The lane of a row: what the real store's lane column would hold.
fn lane_of(h: &Header) -> Lane {
    match (h.kind.as_str(), h.method.as_deref()) {
        ("cancel" | "get", _) | ("a2a.request", Some("CancelTask")) => Lane::Fast,
        _ => Lane::Slow,
    }
}

impl Queue for Q {
    fn pending(
        &self,
        exclude: &BTreeSet<i64>,
        held_slow: &BTreeSet<String>,
        held_fast: &BTreeSet<String>,
        limit: usize,
    ) -> Result<Vec<Header>, String> {
        let f = &self.0;
        if f.panic_pending.load(Ordering::SeqCst) > 0 {
            f.panic_pending.fetch_sub(1, Ordering::SeqCst);
            panic!("pending");
        }
        let ignore = f.ignore_exclude.load(Ordering::SeqCst);
        let out: Vec<Header> = f
            .rows
            .lock()
            .unwrap()
            .values()
            .filter(|h| ignore || !exclude.contains(&h.n))
            .filter(|h| match lane_of(h) {
                Lane::Slow => !held_slow.contains(&h.peer),
                Lane::Fast => !held_fast.contains(&h.peer),
            })
            .take(limit)
            .cloned()
            .collect();
        f.reads
            .lock()
            .unwrap()
            .push((limit, exclude.clone(), out.iter().map(|h| h.n).collect()));
        Ok(out)
    }
    fn finish(&self, n: i64) -> bool {
        let f = &self.0;
        f.finish_calls.lock().unwrap().push(n);
        let boom = {
            let mut m = f.panic_finish.lock().unwrap();
            match m.get_mut(&n) {
                Some(k) if *k > 0 => {
                    *k -= 1;
                    true
                }
                _ => false,
            }
        };
        assert!(!boom, "finish");
        if let Some(k) = f.fail_finish.lock().unwrap().get_mut(&n)
            && *k > 0
        {
            *k -= 1;
            return false;
        }
        f.rows.lock().unwrap().remove(&n);
        true
    }
}

impl Handler for H {
    fn classify(&self, row: &Header) -> Lane {
        assert!(row.kind != "boom_classify", "classify");
        lane_of(row)
    }
    fn first_seen(&self, row: &Header) {
        self.0.first_seen.lock().unwrap().push(row.n);
        let probe = self.0.first_seen_probe.lock().unwrap().clone();
        if let Some(p) = probe {
            p();
        }
    }
    fn on_pass(&self, view: &PassView) {
        self.0
            .passes
            .lock()
            .unwrap()
            .push((view.queued.len(), view.running.len()));
    }
    fn never_drop(&self, row: &Header) -> bool {
        matches!(row.kind.as_str(), "identity.update" | "reverify")
    }
    fn run(&self, row: Header) -> BoxFuture<'static, Outcome> {
        let me = Arc::clone(&self.0);
        Box::pin(async move {
            me.started.lock().unwrap().push(row.n);
            *me.runs.lock().unwrap().entry(row.n).or_default() += 1;
            {
                let mut a = me.active.lock().unwrap();
                a.0 += 1;
                a.1 = a.1.max(a.0);
                let mut p = me.peer_active.lock().unwrap();
                let e = p.entry(row.peer.clone()).or_default();
                e.0 += 1;
                e.1 = e.1.max(e.0);
            }
            let _guard = ActiveGuard(&me, row.peer.clone());
            {
                let mut left = me.panics_left.lock().unwrap();
                if let Some(k) = left.get_mut(&row.n)
                    && *k > 0
                {
                    *k -= 1;
                    drop(left);
                    panic!("boom {}", row.n);
                }
            }
            me.gate(row.n).acquire().await.unwrap().forget();
            me.completed.lock().unwrap().push(row.n);
            if me.keep.lock().unwrap().contains(&row.n) {
                Outcome::Keep
            } else {
                Outcome::Done
            }
        })
    }
    fn refused(&self, row: &Header, why: Refusal, kept: bool) {
        self.0.refusals.lock().unwrap().push((row.n, why, kept));
        // The held secret is zeroised on a refusal.
        self.0.zeroised.lock().unwrap().push(row.n);
        assert!(!self.0.panic_refused.load(Ordering::SeqCst), "hook panic");
    }
    fn on_panic(&self, row: &Header, panics: u32) -> PanicVerdict {
        self.0.panic_reports.lock().unwrap().push((row.n, panics));
        if let Some(v) = *self.0.verdict.lock().unwrap() {
            return v;
        }
        if panics >= self.0.max_retries {
            PanicVerdict::Finish
        } else {
            PanicVerdict::Retry
        }
    }
}

type Exec = LaneExecutor<Q, H>;

fn small(per_peer: usize, total: usize, running: usize) -> Limits {
    Limits {
        per_peer_queued: per_peer,
        total_queued: total,
        running,
        poll: Duration::from_millis(100),
        ..Limits::default()
    }
}

fn start(fake: &Arc<Fake>, limits: Limits) -> Exec {
    LaneExecutor::start(
        Arc::new(Q(Arc::clone(fake))),
        Arc::new(H(Arc::clone(fake))),
        limits,
    )
}

/// Let every task run until all are idle (virtual time only).
async fn settle() {
    tokio::time::sleep(Duration::from_secs(1)).await;
}

/// A tiny seeded generator (no clock, no rand): the same shuffle every run.
fn shuffled(mut v: Vec<i64>, mut seed: u64) -> Vec<i64> {
    for i in (1..v.len()).rev() {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        let j = usize::try_from((seed >> 33) % (i as u64 + 1)).unwrap();
        v.swap(i, j);
    }
    v
}

#[tokio::test(start_paused = true)]
async fn one_peer_runs_one_item_at_a_time_in_row_order() {
    let f = Fake::new();
    for n in 1..=5 {
        f.add(n, "req", "a");
    }
    let ex = start(&f, Limits::default());
    settle().await;
    assert_eq!(f.started(), vec![1], "only the first starts");
    for n in 1..=5 {
        f.open(n);
        settle().await;
    }
    assert_eq!(f.started(), vec![1, 2, 3, 4, 5]);
    assert_eq!(f.max_peer_active("a"), 1);
    assert_eq!(f.durable(), Vec::<i64>::new());
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn order_within_each_peer_holds_when_gates_open_in_random_order() {
    let f = Fake::new();
    let mut n = 0;
    for _ in 0..8 {
        for peer in ["a", "b", "c"] {
            n += 1;
            f.add(n, "req", peer);
        }
    }
    let ex = start(&f, small(16, 64, 3));
    settle().await;
    for g in shuffled((1..=n).collect(), 7) {
        f.open(g);
        settle().await;
    }
    f.open_all();
    settle().await;
    for peer in ["a", "b", "c"] {
        let order: Vec<i64> = f
            .started()
            .into_iter()
            .filter(|k| {
                f.rows.lock().unwrap().get(k).is_none()
                    && (k - 1) % 3 == i64::from(peer.as_bytes()[0] - b'a')
            })
            .collect();
        let mut sorted = order.clone();
        sorted.sort_unstable();
        assert_eq!(order, sorted, "peer {peer} ran out of order");
        assert_eq!(f.max_peer_active(peer), 1);
    }
    assert_eq!(f.started().len(), 24);
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn different_peers_run_at_the_same_time() {
    let f = Fake::new();
    for (n, p) in [(1, "a"), (2, "b"), (3, "c")] {
        f.add(n, "req", p);
    }
    let ex = start(&f, Limits::default());
    settle().await;
    assert_eq!(f.max_active(), 3);
    assert_eq!(ex.stats().slow_running, 3);
    f.open_all();
    settle().await;
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn at_most_the_running_bound_run_and_the_next_waits_its_turn() {
    let f = Fake::new();
    for n in 1..=6 {
        f.add(n, "req", &format!("p{n}"));
    }
    let ex = start(&f, small(16, 64, 4));
    settle().await;
    assert_eq!(f.started(), vec![1, 2, 3, 4]);
    assert_eq!(ex.stats().slow_queued, 2);
    f.open(2);
    settle().await;
    assert_eq!(f.started(), vec![1, 2, 3, 4, 5], "the next peer in turn");
    assert_eq!(f.max_active(), 4);
    f.open_all();
    settle().await;
    assert_eq!(f.started().len(), 6);
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn the_per_peer_queue_bound_refuses_the_rest_and_finishes_them() {
    let f = Fake::new();
    // 1 running + 2 queued fit; rows 4 and 5 do not.
    for n in 1..=5 {
        f.add(n, "req", "a");
    }
    let ex = start(&f, small(2, 64, 4));
    settle().await;
    assert_eq!(
        *f.refusals.lock().unwrap(),
        vec![(4, Refusal::PeerSlow, false), (5, Refusal::PeerSlow, false)]
    );
    assert_eq!(
        f.durable(),
        vec![1, 2, 3],
        "refused droppable rows are finished"
    );
    assert_eq!(ex.stats().slow_queued, 2);
    f.open_all();
    settle().await;
    assert_eq!(f.started(), vec![1, 2, 3]);
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn the_total_queue_bound_is_overall_not_per_peer() {
    let f = Fake::new();
    // 2 may run; 3 more wait overall; peer c's second row is over the total.
    for (n, p) in [(1, "a"), (2, "b"), (3, "a"), (4, "b"), (5, "c"), (6, "c")] {
        f.add(n, "req", p);
    }
    let ex = start(&f, small(16, 3, 2));
    settle().await;
    assert_eq!(f.started(), vec![1, 2]);
    assert_eq!(
        *f.refusals.lock().unwrap(),
        vec![(6, Refusal::TotalSlow, false)]
    );
    assert_eq!(ex.stats().slow_queued, 3);
    f.open_all();
    settle().await;
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn the_fast_lane_is_not_held_back_by_a_full_slow_lane() {
    let f = Fake::new();
    for n in 1..=6 {
        f.add(n, "req", "a");
    }
    f.add(7, "cancel", "a");
    f.add(8, "cancel", "b");
    f.open(7);
    f.open(8);
    let ex = start(&f, small(2, 2, 1));
    settle().await;
    let mut st = f.started();
    st.sort_unstable();
    assert_eq!(
        st,
        vec![1, 7, 8],
        "both fast rows ran while the slow lane is full"
    );
    assert!(f.completed().contains(&7) && f.completed().contains(&8));
    assert_eq!(f.completed().len(), 2, "slow item 1 is still gated");
    f.open_all();
    settle().await;
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn fast_rows_are_taken_round_robin_across_peers() {
    let f = Fake::new();
    f.open_all();
    // a has a burst of three, b and c one each.
    for (n, p) in [(1, "a"), (2, "a"), (3, "a"), (4, "b"), (5, "c")] {
        f.add(n, "cancel", p);
    }
    let ex = start(&f, Limits::default());
    settle().await;
    assert_eq!(f.started(), vec![1, 4, 5, 2, 3]);
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn slow_peers_are_started_round_robin_when_a_slot_frees() {
    let f = Fake::new();
    // One slot; peer a holds it, then b, c, a again in turn.
    for (n, p) in [(1, "a"), (2, "a"), (3, "b"), (4, "c"), (5, "a")] {
        f.add(n, "req", p);
    }
    let ex = start(&f, small(16, 64, 1));
    settle().await;
    f.open_all();
    settle().await;
    assert_eq!(f.started(), vec![1, 3, 4, 2, 5]);
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn a_panicking_item_is_retried_through_the_hook_and_others_go_on() {
    let f = Fake::new();
    f.open_all();
    f.panic_n(1, 1);
    f.add(1, "req", "a");
    f.add(2, "req", "b");
    let ex = start(&f, Limits::default());
    settle().await;
    assert_eq!(*f.panic_reports.lock().unwrap(), vec![(1, 1)]);
    assert_eq!(
        f.started().iter().filter(|n| **n == 1).count(),
        2,
        "retried once"
    );
    assert_eq!(f.durable(), Vec::<i64>::new());
    // The dispatcher and both lanes are alive: a later row still runs.
    f.add(3, "req", "a");
    f.add(4, "cancel", "a");
    ex.wake();
    settle().await;
    assert!(f.completed().contains(&3) && f.completed().contains(&4));
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn a_row_that_keeps_panicking_is_finished_by_the_hook_and_does_not_stop_the_lane() {
    let f = Fake::new();
    f.open_all();
    f.panic_n(1, 99);
    f.add(1, "req", "a");
    f.add(2, "req", "a");
    f.add(3, "cancel", "a");
    f.add(4, "cancel", "a");
    f.panic_n(3, 99);
    let ex = start(&f, Limits::default());
    settle().await;
    let reports = f.panic_reports.lock().unwrap().clone();
    assert!(reports.contains(&(1, 3)) && reports.contains(&(3, 3)));
    assert!(f.completed().contains(&2) && f.completed().contains(&4));
    assert!(
        f.durable().is_empty(),
        "the hook said Finish for the third panic"
    );
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn a_leave_verdict_keeps_the_row_durable_and_is_not_read_again() {
    let f = Fake::new();
    f.open_all();
    f.panic_n(1, 99);
    *f.verdict.lock().unwrap() = Some(PanicVerdict::Leave);
    f.add(1, "req", "a");
    f.add(2, "req", "a");
    let ex = start(&f, Limits::default());
    settle().await;
    settle().await;
    assert_eq!(f.durable(), vec![1]);
    assert_eq!(f.started().iter().filter(|n| **n == 1).count(), 1);
    assert!(
        f.completed().contains(&2),
        "the next item of the peer still runs"
    );
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn a_keep_outcome_leaves_the_row_durable() {
    let f = Fake::new();
    f.open_all();
    f.keep.lock().unwrap().insert(1);
    f.add(1, "req", "a");
    let ex = start(&f, Limits::default());
    settle().await;
    settle().await;
    assert_eq!(f.durable(), vec![1]);
    assert_eq!(f.started(), vec![1], "not read again");
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn a_panic_in_classify_sends_the_row_to_the_slow_lane() {
    let f = Fake::new();
    f.open_all();
    f.add(1, "boom_classify", "a");
    f.add(2, "req", "a");
    let ex = start(&f, Limits::default());
    settle().await;
    assert_eq!(f.completed(), vec![1, 2]);
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn never_drop_rows_stay_durable_zeroise_and_block_later_rows_of_that_peer() {
    let f = Fake::new();
    // a: row 1 runs, row 2 queues, row 3 (identity.update) does not fit,
    // row 4 (req) must not overtake it, and peer b is not affected.
    f.add(1, "req", "a");
    f.add(2, "req", "a");
    f.add(3, "identity.update", "a");
    f.add(4, "reverify", "a");
    f.add(5, "req", "b");
    let ex = start(&f, small(1, 64, 4));
    settle().await;
    assert_eq!(
        *f.refusals.lock().unwrap(),
        vec![(3, Refusal::PeerSlow, true)]
    );
    assert_eq!(
        *f.zeroised.lock().unwrap(),
        vec![3],
        "secrets zeroised on refusal"
    );
    assert_eq!(f.durable(), vec![1, 2, 3, 4, 5], "nothing dropped");
    assert_eq!(f.started(), vec![1, 5], "b is not held up");
    f.open_all();
    settle().await;
    assert_eq!(
        f.started(),
        vec![1, 5, 2, 3, 4],
        "3 runs before 4: no overtaking"
    );
    assert_eq!(f.durable(), Vec::<i64>::new());
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn reverify_rows_are_never_dropped_at_the_total_bound_either() {
    let f = Fake::new();
    f.add(1, "req", "a");
    f.add(2, "req", "b");
    f.add(3, "req", "c");
    f.add(4, "reverify", "d");
    let ex = start(&f, small(16, 1, 1));
    settle().await;
    assert!(
        f.refusals
            .lock()
            .unwrap()
            .contains(&(4, Refusal::TotalSlow, true))
    );
    assert!(f.durable().contains(&4));
    // Droppable rows 3 was refused (finished), never-drop 4 waits.
    assert!(!f.durable().contains(&3));
    f.open_all();
    settle().await;
    assert!(f.completed().contains(&4), "it ran once there was room");
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn a_handler_that_never_finishes_blocks_only_its_own_peer() {
    let f = Fake::new();
    f.add(1, "req", "stuck");
    f.add(2, "req", "stuck");
    for n in 3..=6 {
        f.add(n, "req", "free");
    }
    f.add(7, "cancel", "stuck");
    let ex = start(&f, Limits::default());
    settle().await;
    for n in 3..=6 {
        f.open(n);
        settle().await;
    }
    f.open(7);
    settle().await;
    assert_eq!(f.completed(), vec![3, 4, 5, 6, 7]);
    assert_eq!(f.durable(), vec![1, 2], "the stuck peer's rows stay put");
    f.open_all();
    settle().await;
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn a_row_in_flight_is_never_handed_out_twice() {
    let f = Fake::new();
    f.add(1, "req", "a");
    f.add(2, "req", "a");
    let ex = start(&f, Limits::default());
    for _ in 0..20 {
        ex.wake();
        settle().await;
    }
    assert_eq!(*f.runs.lock().unwrap().get(&1).unwrap(), 1);
    let reads = f.reads.lock().unwrap().clone();
    assert!(reads.len() > 5, "the dispatcher kept polling");
    for (i, (_, exclude, returned)) in reads.iter().enumerate().skip(1) {
        assert!(
            exclude.contains(&1) && exclude.contains(&2),
            "read {i} asked for held rows"
        );
        assert_eq!(returned, &Vec::<i64>::new());
    }
    f.open_all();
    settle().await;
    assert_eq!(*f.runs.lock().unwrap().get(&2).unwrap(), 1);
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn the_queue_is_read_with_a_limit_in_pages() {
    let f = Fake::new();
    f.open_all();
    for n in 1..=100 {
        f.add(n, "cancel", &format!("p{}", n % 7));
    }
    let l = Limits {
        read_limit: 10,
        fast_queued: 1000,
        per_peer_queued: 1000,
        ..Limits::default()
    };
    let ex = start(&f, l);
    settle().await;
    assert_eq!(f.completed().len(), 100);
    let reads = f.reads.lock().unwrap().clone();
    assert!(
        reads
            .iter()
            .all(|(limit, _, got)| *limit == 10 && got.len() <= 10)
    );
    assert!(reads.len() >= 10);
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn shutdown_waits_for_a_running_item_and_aborts_nothing() {
    let f = Fake::new();
    f.add(1, "req", "a");
    f.add(2, "req", "a");
    f.add(3, "req", "b");
    let ex = start(&f, small(16, 64, 2));
    settle().await;
    assert_eq!(ex.stats().slow_running, 2);
    let (report, ()) = tokio::join!(ex.shutdown(Duration::from_secs(5)), async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        f.open(1);
        f.open(3);
    });
    assert_eq!(report.still_running, 0, "waited for both within the grace");
    assert_eq!(report.left_queued, 1);
    assert_eq!(f.completed(), vec![1, 3]);
    assert_eq!(f.durable(), vec![2], "the queued row stays durable");
    assert_eq!(f.started(), vec![1, 3], "queued rows are not started");
}

#[tokio::test(start_paused = true)]
async fn shutdown_past_the_grace_reports_the_item_and_it_still_finishes_by_itself() {
    let f = Fake::new();
    f.add(1, "req", "a");
    let ex = start(&f, Limits::default());
    settle().await;
    let report = ex.shutdown(Duration::from_secs(5)).await;
    assert_eq!(report.still_running, 1);
    assert!(
        f.completed().is_empty(),
        "not finished, and not aborted either"
    );
    assert_eq!(f.active.lock().unwrap().0, 1, "its future is alive");
    f.open(1);
    settle().await;
    assert_eq!(f.completed(), vec![1], "it ran to its end");
    assert_eq!(f.durable(), Vec::<i64>::new());
}

#[tokio::test(start_paused = true)]
async fn after_shutdown_nothing_new_is_admitted() {
    let f = Fake::new();
    f.open_all();
    f.add(1, "req", "a");
    let ex = start(&f, Limits::default());
    settle().await;
    let report = ex.shutdown(Duration::from_secs(1)).await;
    assert_eq!(report.still_running, 0);
    f.add(2, "req", "a");
    f.add(3, "cancel", "a");
    settle().await;
    assert_eq!(f.started(), vec![1]);
    assert_eq!(f.durable(), vec![2, 3]);
}

#[test]
fn the_default_bounds_are_the_notes() {
    let l = Limits::default();
    assert_eq!(
        (l.per_peer_queued, l.total_queued, l.running),
        (16, 64, 4),
        "plan 5.6"
    );
    assert_eq!((l.fast_per_peer, l.fast_queued, l.read_limit), (16, 64, 64));
    assert_eq!(l.fast_warn, Duration::from_secs(1));
    assert_eq!(l.fast_deadline, Duration::from_secs(2));
}

async fn long_settle() {
    tokio::time::sleep(Duration::from_secs(10)).await;
}

#[tokio::test(start_paused = true)]
async fn a_flood_of_never_drop_rows_does_not_hold_back_fast_rows() {
    let f = Fake::new();
    // Peer a: row 1 runs (gated), row 2 queues, then 300 identity.update
    // (10x the old held-back cap of 4 x 5) that do not fit.
    f.add(1, "req", "a");
    f.add(2, "req", "a");
    for n in 3..=302 {
        f.add(n, "identity.update", "a");
    }
    // Fast rows behind the flood: the same peer's and another peer's.
    f.add(303, "cancel", "a");
    f.add(304, "cancel", "b");
    f.add(305, "req", "b");
    f.open(303);
    f.open(304);
    f.open(305);
    let l = Limits {
        read_limit: 5,
        poll: Duration::from_millis(100),
        ..small(1, 64, 4)
    };
    let ex = start(&f, l);
    settle().await;
    assert!(
        f.completed().contains(&303),
        "the flooder's own cancel runs"
    );
    assert!(f.completed().contains(&304), "another peer's cancel runs");
    assert!(f.completed().contains(&305), "another peer's slow row runs");
    assert!(
        !f.completed().contains(&1),
        "the flooder's slow item is still gated"
    );
    assert!(ex.stats().held <= 2, "one held head row per peer and lane");
    assert_eq!(
        f.durable().len(),
        305 - 3,
        "nothing dropped; only the three fast/open rows ran"
    );
    f.open_all();
    long_settle().await;
    assert_eq!(f.durable(), Vec::<i64>::new(), "every row ran in the end");
    let started: Vec<i64> = f.started().into_iter().filter(|n| *n <= 302).collect();
    let mut sorted = started.clone();
    sorted.sort_unstable();
    assert_eq!(started, sorted, "the flooder's slow rows ran in row order");
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn the_refusal_hook_runs_once_per_kept_row_however_often_it_is_read_again() {
    let f = Fake::new();
    f.add(1, "req", "a");
    f.add(2, "req", "a");
    f.add(3, "identity.update", "a");
    f.add(4, "req", "b");
    let ex = start(&f, small(1, 64, 4));
    settle().await;
    f.open(4);
    settle().await;
    f.open(1);
    settle().await;
    assert_eq!(
        f.refusals
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.0 == 3)
            .count(),
        1,
        "once, though b's completion and a's completion read it again"
    );
    f.open_all();
    settle().await;
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn a_fast_row_that_did_not_fit_is_never_overtaken_by_the_peers_next_fast_row() {
    let f = Fake::new();
    for n in 1..=4 {
        f.add(n, "cancel", "a");
    }
    f.add(5, "cancel", "b");
    let l = Limits {
        fast_per_peer: 2,
        ..small(16, 64, 4)
    };
    let ex = start(&f, l);
    settle().await;
    assert_eq!(
        *f.refusals.lock().unwrap(),
        vec![(3, Refusal::FastLane, true)],
        "row 4 is held behind row 3, not refused on its own"
    );
    assert_eq!(f.started(), vec![1], "the worker waits on a's first item");
    f.open_all();
    settle().await;
    let a: Vec<i64> = f.started().into_iter().filter(|n| *n <= 4).collect();
    assert_eq!(a, vec![1, 2, 3, 4]);
    assert!(f.completed().contains(&5));
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn a_peers_first_fast_row_is_always_admitted_when_the_total_is_full() {
    let f = Fake::new();
    f.add(1, "cancel", "p1");
    f.add(2, "cancel", "p1");
    f.add(3, "cancel", "p2");
    f.add(4, "cancel", "p3");
    let l = Limits {
        fast_queued: 1,
        ..small(16, 64, 4)
    };
    let ex = start(&f, l);
    tokio::task::yield_now().await;
    settle().await;
    let refusals = f.refusals.lock().unwrap().clone();
    assert_eq!(refusals, vec![(2, Refusal::FastLane, true)]);
    assert!(refusals.iter().all(|r| r.2), "kept, never dropped");
    assert!(f.durable().contains(&2), "the refused row is still durable");
    f.open_all();
    settle().await;
    assert_eq!(f.completed().len(), 4, "all ran; none dropped");
    assert_eq!(f.durable(), Vec::<i64>::new());
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn a_fast_item_that_never_ends_stops_only_its_own_peer() {
    let f = Fake::new();
    f.add(1, "cancel", "stuck");
    f.add(2, "cancel", "stuck");
    f.add(3, "cancel", "free");
    f.add(4, "cancel", "free");
    f.open(3);
    f.open(4);
    let ex = start(&f, Limits::default());
    long_settle().await;
    assert!(f.completed().contains(&3) && f.completed().contains(&4));
    assert_eq!(
        f.started(),
        vec![3, 1, 4],
        "the stuck peer's next row waits its turn"
    );
    let st = ex.stats();
    assert_eq!(st.fast_overdue, 1);
    assert_eq!(st.fast_running, 1);
    assert_eq!(f.durable(), vec![1, 2]);
    // Nothing was aborted: when it ends, the lane goes on in order.
    f.open(1);
    f.open(2);
    long_settle().await;
    assert_eq!(f.started(), vec![3, 1, 4, 2]);
    assert_eq!(f.durable(), Vec::<i64>::new());
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn the_fast_lane_drains_at_shutdown() {
    let f = Fake::new();
    for n in 1..=3 {
        f.add(n, "cancel", "a");
    }
    let ex = start(&f, Limits::default());
    settle().await;
    assert_eq!(
        f.started(),
        vec![1],
        "row 1 is gated; 2 and 3 wait behind it"
    );
    let (report, ()) = tokio::join!(ex.shutdown(Duration::from_secs(10)), async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        f.open_all();
    });
    assert_eq!(report.still_running, 0);
    assert_eq!(f.completed(), vec![1, 2, 3], "the queued fast rows ran");
    assert_eq!(f.durable(), Vec::<i64>::new());
}

#[tokio::test(start_paused = true)]
async fn a_cancel_method_of_an_a2a_request_is_fast_and_send_message_is_slow() {
    let f = Fake::new();
    // Row 1 (SendMessage, slow) is gated; row 2 (CancelTask, fast) is open
    // and must complete first, even with the slow lane's only slot taken.
    f.add_method(1, "a2a.request", "SendMessage", "a");
    f.add_method(2, "a2a.request", "CancelTask", "a");
    f.open(2);
    let ex = start(&f, small(1, 1, 1));
    settle().await;
    assert_eq!(f.completed(), vec![2]);
    assert_eq!(
        ex.stats().slow_running,
        1,
        "the SendMessage is in the slow lane"
    );
    f.open(1);
    settle().await;
    assert_eq!(f.completed(), vec![2, 1]);
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn a_panicking_queue_read_does_not_end_the_dispatcher() {
    let f = Fake::new();
    f.open_all();
    f.panic_pending.store(3, Ordering::SeqCst);
    f.add(1, "req", "a");
    let ex = start(&f, Limits::default());
    settle().await;
    assert_eq!(f.completed(), vec![1], "read again after the panics");
    let h = ex.health();
    assert!(!h.dispatcher_down && !h.fast_down);
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn a_panicking_finish_releases_the_lane_and_is_retried() {
    let f = Fake::new();
    f.open_all();
    f.panic_finish.lock().unwrap().insert(1, 2);
    f.add(1, "req", "a");
    f.add(2, "req", "a");
    f.add(3, "cancel", "b");
    f.panic_finish.lock().unwrap().insert(3, 1);
    let ex = start(&f, Limits::default());
    settle().await;
    assert!(f.completed().contains(&2), "the peer's lane went on");
    assert!(f.completed().contains(&3));
    assert_eq!(
        f.durable(),
        Vec::<i64>::new(),
        "the finish was retried at the poll"
    );
    assert_eq!(
        f.runs.lock().unwrap().get(&1).copied(),
        Some(1),
        "not run twice"
    );
    let h = ex.health();
    assert!(!h.dispatcher_down && !h.fast_down);
    f.add(4, "cancel", "b");
    ex.wake();
    settle().await;
    assert!(f.completed().contains(&4), "the fast worker is alive");
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn a_failing_finish_is_retried_and_does_not_park_the_row_for_good() {
    let f = Fake::new();
    f.open_all();
    f.fail_finish.lock().unwrap().insert(1, 3);
    f.add(1, "req", "a");
    let ex = start(&f, Limits::default());
    settle().await;
    settle().await;
    assert_eq!(f.durable(), Vec::<i64>::new());
    assert_eq!(*f.runs.lock().unwrap().get(&1).unwrap(), 1);
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn a_row_is_skipped_if_the_store_returns_it_while_it_is_held() {
    let f = Fake::new();
    f.ignore_exclude.store(true, Ordering::SeqCst);
    f.add(1, "req", "a");
    f.add(2, "req", "b");
    let ex = start(&f, Limits::default());
    for _ in 0..10 {
        settle().await;
    }
    assert_eq!(*f.runs.lock().unwrap().get(&1).unwrap(), 1);
    assert_eq!(*f.runs.lock().unwrap().get(&2).unwrap(), 1);
    // The store keeps handing the held rows back while they run; once they
    // end, no row has run twice (a duplicate would have queued behind its
    // own running copy and started when that ended).
    f.open_all();
    for _ in 0..5 {
        settle().await;
    }
    assert_eq!(*f.runs.lock().unwrap().get(&1).unwrap(), 1);
    assert_eq!(*f.runs.lock().unwrap().get(&2).unwrap(), 1);
    ex.shutdown(Duration::from_secs(1)).await;
}

/// A simulated process death (`abort_all`) aborts the running items; the
/// queued rows behind them must not start from the aborted items' guards.
#[tokio::test(start_paused = true)]
async fn after_abort_all_no_queued_row_starts() {
    let f = Fake::new();
    for n in 1..=4 {
        f.add(n, "req", "a");
    }
    f.add(5, "req", "b");
    let ex = start(&f, Limits::default());
    settle().await;
    assert_eq!(f.started(), vec![1, 5], "one item per peer is running");
    ex.abort_all();
    f.open_all();
    for _ in 0..5 {
        settle().await;
    }
    assert_eq!(f.started(), vec![1, 5], "nothing started after the abort");
    assert!(f.completed().is_empty(), "the running items were aborted");
    assert_eq!(f.durable(), vec![1, 2, 3, 4, 5], "every row stays durable");
}

#[tokio::test(start_paused = true)]
async fn retry_has_a_hard_ceiling() {
    let f = Fake::new();
    f.open_all();
    f.panic_n(1, 1000);
    *f.verdict.lock().unwrap() = Some(PanicVerdict::Retry);
    f.add(1, "req", "a");
    f.add(2, "req", "a");
    let ex = start(&f, Limits::default());
    settle().await;
    assert_eq!(
        f.panic_reports.lock().unwrap().len(),
        MAX_PANICS as usize,
        "stopped at the ceiling"
    );
    assert_eq!(f.durable(), vec![1], "left durable");
    assert!(f.completed().contains(&2));
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn a_panicking_refusal_hook_is_contained_and_the_row_is_still_finished() {
    let f = Fake::new();
    f.panic_refused.store(true, Ordering::SeqCst);
    for n in 1..=3 {
        f.add(n, "req", "a");
    }
    let ex = start(&f, small(1, 64, 4));
    settle().await;
    assert_eq!(
        f.durable(),
        vec![1, 2],
        "row 3 refused and finished despite the panic"
    );
    f.open_all();
    settle().await;
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn first_seen_runs_once_per_row_in_row_order_and_on_pass_sees_the_queue() {
    let f = Fake::new();
    f.add(1, "req", "a");
    f.add(2, "req", "a");
    f.add(3, "identity.update", "a");
    f.add(4, "req", "a");
    let ex = start(&f, small(1, 64, 4));
    settle().await;
    f.open_all();
    settle().await;
    let seen = f.first_seen.lock().unwrap().clone();
    assert_eq!(
        seen,
        vec![1, 2, 3, 4],
        "each once, in row order, though 3 and 4 were read again"
    );
    let passes = f.passes.lock().unwrap().clone();
    assert!(
        passes.contains(&(1, 1)),
        "a pass saw one queued and one running row: {passes:?}"
    );
    ex.shutdown(Duration::from_secs(1)).await;
}

// The runtime the daemon uses: tasks really interleave. Real gates, real
// (short) waits, every wait bounded.

async fn until(mut ok: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(20), async {
        while !ok() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("the condition came true in time");
}

fn fast_poll() -> Limits {
    Limits {
        poll: Duration::from_millis(3),
        ..Limits::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn on_a_multi_thread_runtime_a_never_drop_row_is_never_overtaken() {
    for round in 0..20 {
        let f = Fake::new();
        f.open_all();
        // Alternating droppable and never-drop rows of one peer, a queue of
        // one: rows are refused and held while earlier items complete on
        // other threads. Order within the peer must hold for every row that
        // ran, and no never-drop row may be lost.
        let mut never_drop = Vec::new();
        for n in 1..=60 {
            if n % 3 == 0 {
                f.add(n, "identity.update", "a");
                never_drop.push(n);
            } else {
                f.add(n, "req", "a");
            }
            f.add(1000 + n, "cancel", "b");
        }
        let l = Limits {
            per_peer_queued: 1,
            ..fast_poll()
        };
        let ex = start(&f, l);
        until(|| f.durable().is_empty() || f.started().len() >= 120).await;
        ex.wake();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let started: Vec<i64> = f.started().into_iter().filter(|n| *n < 1000).collect();
        let mut sorted = started.clone();
        sorted.sort_unstable();
        assert_eq!(started, sorted, "round {round}: order within the peer");
        for n in &never_drop {
            assert!(
                started.contains(n) || f.durable().contains(n),
                "round {round}: never-drop row {n} lost"
            );
        }
        let fast_b: Vec<i64> = f.started().into_iter().filter(|n| *n > 1000).collect();
        let mut sorted_b = fast_b.clone();
        sorted_b.sort_unstable();
        assert_eq!(
            fast_b, sorted_b,
            "round {round}: fast order within the peer"
        );
        ex.shutdown(Duration::from_secs(5)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn on_a_multi_thread_runtime_nothing_starts_after_shutdown_returns() {
    for round in 0..20 {
        let f = Fake::new();
        f.open_all();
        for n in 1..=200 {
            f.add(n, "req", &format!("p{}", n % 7));
        }
        let ex = Arc::new(start(&f, fast_poll()));
        let writer = {
            let f = Arc::clone(&f);
            tokio::spawn(async move {
                for n in 201..=400 {
                    f.add(n, "req", &format!("p{}", n % 7));
                    tokio::task::yield_now().await;
                }
            })
        };
        tokio::time::sleep(Duration::from_millis(u64::try_from(round % 5).unwrap())).await;
        let report = ex.shutdown(Duration::from_secs(5)).await;
        assert_eq!(report.still_running, 0);
        let at_return = f.started().len();
        let _ = writer.await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(
            f.started().len(),
            at_return,
            "round {round}: an item started after shutdown returned"
        );
        assert_eq!(f.started().len(), f.completed().len(), "none was aborted");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn on_a_multi_thread_runtime_a_gated_item_and_a_fast_lane_go_on_together() {
    let f = Fake::new();
    f.add(1, "req", "a");
    f.add(2, "cancel", "a");
    f.open(2);
    let ex = start(&f, fast_poll());
    until(|| f.completed().contains(&2)).await;
    assert!(!f.completed().contains(&1));
    f.open(1);
    until(|| f.completed().contains(&1)).await;
    ex.shutdown(Duration::from_secs(5)).await;
}

#[tokio::test(start_paused = true)]
async fn a_failed_read_does_not_make_the_executor_forget_held_rows() {
    let f = Fake::new();
    f.add(1, "req", "a");
    f.add(2, "req", "a");
    f.add(3, "identity.update", "a");
    f.add(4, "req", "b");
    let ex = start(&f, small(1, 64, 4));
    settle().await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    f.panic_pending.store(1, Ordering::SeqCst);
    f.open(4);
    settle().await;
    settle().await;
    let seen3 = f
        .first_seen
        .lock()
        .unwrap()
        .iter()
        .filter(|n| **n == 3)
        .count();
    let refused3 = f
        .refusals
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.0 == 3)
        .count();
    assert_eq!((seen3, refused3), (1, 1), "once, though a read failed");
    f.open_all();
    settle().await;
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn health_turns_true_when_the_dispatcher_or_the_fast_worker_ends() {
    let f = Fake::new();
    let ex = start(&f, Limits::default());
    settle().await;
    let h = ex.health();
    assert!(!h.dispatcher_down && !h.fast_down);
    lock_abort(&ex.dispatcher);
    settle().await;
    let h = ex.health();
    assert!(h.dispatcher_down && !h.fast_down);
    lock_abort(&ex.fast);
    settle().await;
    assert!(ex.health().fast_down);
    ex.shutdown(Duration::from_secs(1)).await;
}

fn lock_abort(h: &Mutex<Option<tokio::task::JoinHandle<()>>>) {
    h.lock().unwrap().as_ref().unwrap().abort();
}

#[tokio::test(start_paused = true)]
async fn shutdown_with_an_overdue_fast_item_leaves_the_rows_behind_it_durable() {
    let f = Fake::new();
    f.add(1, "cancel", "stuck");
    f.add(2, "cancel", "stuck");
    let ex = start(&f, Limits::default());
    long_settle().await;
    assert_eq!(ex.stats().fast_overdue, 1);
    let report = ex.shutdown(Duration::from_secs(3)).await;
    assert_eq!(
        report.still_running, 1,
        "the overdue item is reported, not aborted"
    );
    assert_eq!(f.durable(), vec![1, 2], "the row behind it stays durable");
    assert_eq!(f.started(), vec![1]);
    f.open_all();
    settle().await;
    assert_eq!(
        f.completed(),
        vec![1],
        "it finished by itself; row 2 never started"
    );
}

/// `first_seen` is a store write in the daemon: it must not run under the
/// executor's lock. A probe that asks for `stats()` from another thread
/// (which takes the lock) and waits for the answer fails, in bounded real
/// time, if the hook is called with the lock held (the PR 3a carry-over).
#[tokio::test(start_paused = true)]
async fn first_seen_does_not_run_under_the_executors_lock() {
    let f = Fake::new();
    f.add(1, "req", "a");
    f.add(2, "req", "b");
    f.add(3, "cancel", "a");
    f.open_all();
    let ex = Arc::new(start(&f, Limits::default()));
    let answered = Arc::new(AtomicUsize::new(0));
    // Weak: the probe lives in the fake, which the executor holds.
    let probe_ex = Arc::downgrade(&ex);
    let probe_answered = Arc::clone(&answered);
    *f.first_seen_probe.lock().unwrap() = Some(Arc::new(move || {
        let (tx, rx) = std::sync::mpsc::channel();
        let Some(e) = probe_ex.upgrade() else { return };
        std::thread::spawn(move || {
            let _ = tx.send(e.stats());
        });
        if rx.recv_timeout(Duration::from_secs(5)).is_ok() {
            probe_answered.fetch_add(1, Ordering::SeqCst);
        }
    }));
    settle().await;
    assert_eq!(
        answered.load(Ordering::SeqCst),
        3,
        "stats() answered from inside every first_seen call"
    );
    assert_eq!(f.durable(), Vec::<i64>::new());
    ex.shutdown(Duration::from_secs(1)).await;
}

/// A flood of droppable rows from one peer is refused, finished and logged
/// without the dispatcher holding the runtime for the whole backlog: the
/// sweep gives other tasks a turn between pages. On a current-thread
/// runtime a task that only yields runs between the pages.
#[tokio::test(start_paused = true)]
async fn a_backlog_of_droppable_rows_does_not_hold_the_runtime() {
    let f = Fake::new();
    for n in 1..=600 {
        f.add(n, "req", "a");
    }
    let turns = Arc::new(AtomicUsize::new(0));
    let seen_at = Arc::new(Mutex::new(BTreeSet::new()));
    let (t, s) = (Arc::clone(&turns), Arc::clone(&seen_at));
    *f.first_seen_probe.lock().unwrap() = Some(Arc::new(move || {
        s.lock().unwrap().insert(t.load(Ordering::SeqCst));
    }));
    let ex = start(&f, small(1, 64, 4));
    let t = Arc::clone(&turns);
    // Bounded, so the paused clock can go on once it ends.
    let ticker = tokio::spawn(async move {
        for _ in 0..200 {
            t.fetch_add(1, Ordering::SeqCst);
            tokio::task::yield_now().await;
        }
    });
    settle().await;
    ticker.abort();
    // 600 rows are read in pages of 64: the ticker had a turn between pages.
    let distinct = seen_at.lock().unwrap().len();
    assert!(
        distinct >= 5,
        "the runtime was shared between pages: {distinct}"
    );
    f.open_all();
    settle().await;
    ex.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn refusals_are_logged_once_per_peer_per_ten_seconds_with_a_count() {
    use super::{REFUSAL_LOG_EVERY, refusal_log_due};
    let mut log = BTreeMap::new();
    let t0 = tokio::time::Instant::now();
    assert_eq!(refusal_log_due(&mut log, "a", t0), Some(0));
    // A thousand more from the same peer inside the window: none logged.
    for i in 1..=1000_u32 {
        assert_eq!(
            refusal_log_due(&mut log, "a", t0 + Duration::from_millis(i.into())),
            None
        );
    }
    // Another peer has its own line.
    assert_eq!(refusal_log_due(&mut log, "b", t0), Some(0));
    // After the window the next one is logged, with the count left out.
    assert_eq!(
        refusal_log_due(&mut log, "a", t0 + REFUSAL_LOG_EVERY),
        Some(1000)
    );
    assert_eq!(refusal_log_due(&mut log, "a", t0 + REFUSAL_LOG_EVERY), None);
    // The map does not grow without bound.
    for i in 0..400 {
        let _ = refusal_log_due(&mut log, &format!("p{i}"), t0 + REFUSAL_LOG_EVERY * 5);
    }
    assert!(log.len() <= 401, "{}", log.len());
}
