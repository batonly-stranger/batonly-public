//! The generic lane executor for the inbox (#289 PR 3a). Not wired into the
//! daemon: PR 3b does that. It is built and tested alone, over a [`Queue`]
//! (the durable inbox) and a [`Handler`] (what an item does).
//!
//! # Shape
//!
//! The durable inbox row is the queue. The executor holds only caches of it:
//! per-peer in-memory queues of row headers (row number, envelope ID, kind,
//! method, peer; never a body, never a secret). A **dispatcher** task reads
//! headers from the [`Queue`] with a `LIMIT`, skips every row it already
//! holds (the in-flight set, keyed by row number), classifies each row and
//! admits it to a lane:
//!
//! * the **fast lane**: one worker, round robin across peers, each item run
//!   as its own task under a deadline;
//! * the **slow lanes**: one FIFO per peer, one item running per peer, at
//!   most [`Limits::running`] items running overall.
//!
//! A row is finished (through [`Queue::finish`]) only after its handler
//! returned [`Outcome::Done`], and it leaves the in-flight set only after
//! that, so a row is never handed out twice while it is held. `admit` also
//! skips a row already held, so this does not depend on the store honouring
//! `exclude`.
//!
//! # The store half (for PR 3b)
//!
//! [`Queue::pending`] receives the peers whose rows are held in each lane
//! and must not return their rows of that lane. The store needs the lane of
//! a row to do that: `a2a.request` carries both `CancelTask` (fast) and
//! `SendMessage` (slow), told apart by `rpc.method` in the body (mod.rs
//! `dispatch`). Either write a `lane` column at `commit_inbound`, or compute
//! it with `json_extract(payload, '$.rpc.method')`; then
//! `... AND NOT (peer IN (:held_slow) AND lane = 'slow')
//!      AND NOT (peer IN (:held_fast) AND lane = 'fast')`.
//! [`Header::method`] carries the method so `classify` sees the same facts.
//!
//! The store, `classify` and `never_drop` must agree on the lane of a row:
//! use one function for the stored column and for `classify`, and test it
//! against the real store. If they disagree, rows of a held peer come back
//! on every read, a full page of them makes no progress, and the sweep stops
//! for that pass (fail-safe, not a spin) with nothing behind them read.
//!
//! # Known limits
//!
//! * The fast worker waits inline up to [`Limits::fast_deadline`] for each
//!   fast item, so a peer whose fast items each run just under it delays
//!   other peers' fast items by up to that per turn. True only while fast
//!   handlers are store-only.
//! * The store calls of a sweep run on the runtime's thread; the sweep
//!   yields between pages of [`Limits::read_limit`] rows.
//! * Refusals are logged once per peer per ten seconds, with a count of the
//!   lines left out.
//!
//! # Guarantees (all tested)
//!
//! * **Order within a peer.** Slow items of one peer run one at a time, in
//!   row-number order; so do fast items. A row that cannot be admitted (never
//!   drop, or a fast row that did not fit) holds its peer in that lane: no
//!   later row of the peer in that lane is admitted until it is. This is
//!   kept on any runtime: the held sets belong to the dispatcher alone.
//! * **No order between lanes** of one peer, nor across peers. Rows that must
//!   not overtake each other (`tunnel.offer`, `tunnel.close`) must be
//!   classified into the same lane.
//! * **Fairness.** Both lanes pick the next peer round robin in peer order,
//!   so one peer's burst delays another peer by at most one item of each
//!   other peer, in either lane.
//! * **Bounds.** Per peer, at most [`Limits::per_peer_queued`] slow items
//!   wait (not started); overall at most [`Limits::total_queued`] wait; at
//!   most [`Limits::running`] run. The fast lane holds at most
//!   [`Limits::fast_per_peer`] per peer and [`Limits::fast_queued`] overall
//!   (a peer's first fast row is always admitted, so the total is bounded by
//!   paired peers). Held rows: at most ONE per held peer and lane (the head
//!   row), so memory is bounded by two per paired peer. The dispatcher reads
//!   at most [`Limits::read_limit`] rows per read and never stops reading
//!   for a flood: the store skips the rows of held peers.
//! * **Queue full.** A slow row that does not fit is refused in constant
//!   time: [`Handler::refused`] runs (once per row), then the row is
//!   finished. A [`Handler::never_drop`] row is never finished by a refusal:
//!   it stays durable as its peer's held head and is read again after any
//!   item completes. A fast row that does not fit is likewise left durable.
//! * **Fast deadline.** A fast item running past [`Limits::fast_warn`] is
//!   logged; past [`Limits::fast_deadline`] its peer's fast lane is held (the
//!   item stays in flight, nothing is aborted) and the fast worker goes on
//!   with the other peers. A peer can stall only itself.
//! * **Panics.** A panic in an item, in a [`Queue`] call or in a hook is
//!   caught. The panic in an item is handed to [`Handler::on_panic`], which
//!   holds the durable attempt-count policy (PR 1's panic policy, `Shared::panic_verdict`);
//!   this module has no policy of its own beyond a hard ceiling of
//!   [`MAX_PANICS`] runs of one item. [`LaneExecutor::health`] tells a
//!   supervisor if the dispatcher or the fast worker ended.
//! * **Shutdown.** [`LaneExecutor::shutdown`] stops admitting, does not start
//!   queued slow items (their rows stay durable and replay at the next
//!   start), lets the fast lane drain, and waits for running items and the
//!   dispatcher up to one grace. It aborts nothing.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use futures_util::FutureExt as _;
use futures_util::future::BoxFuture;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::Instant;

/// Runs of one item (first run plus retries) after which the executor stops
/// retrying whatever the handler says and leaves the row durable. A backstop
/// only: PR 1's policy allows three.
pub(crate) const MAX_PANICS: u32 = 16;

/// What the executor knows about a row: enough to route it. The body is read
/// by the handler when the item starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Header {
    /// The durable row number.
    pub n: i64,
    /// The envelope ID (the key of `held_keys`).
    pub envelope_id: String,
    /// The row's kind (`a2a.request`, `pair.remove`, ...).
    pub kind: String,
    /// `rpc.method` of an `a2a.request` (`CancelTask`, `SendMessage`, ...).
    pub method: Option<String>,
    /// The sending peer; the key of the per-peer lanes.
    pub peer: String,
}

/// Which lane a row takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lane {
    /// Short, store-only work.
    Fast,
    /// Work that waits on a runtime, a download or a lock. Also the lane of
    /// anything that cannot be classified.
    Slow,
}

/// How an item ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The row's commit point is done: finish the row.
    Done,
    /// Leave the row durable and do not read it again until the executor
    /// restarts. For "the daemon is stopping" only: it is NOT "try later",
    /// there is no retry and no signal, such a row would wait for a restart
    /// unseen.
    Keep,
}

/// What to do after a panic in an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PanicVerdict {
    /// Run the item again at once.
    Retry,
    /// Finish the row (PR 1's policy maps its set-aside here).
    Finish,
    /// Leave the row durable and go on. No user yet.
    Leave,
}

/// Why a row was not admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The peer's slow queue is full.
    PeerSlow,
    /// The overall slow queue is full.
    TotalSlow,
    /// The fast lane is full for this peer or overall.
    FastLane,
}

/// The bounds. Names follow plan 5.6.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    /// Slow items waiting (not started) per peer.
    pub per_peer_queued: usize,
    /// Slow items waiting (not started) overall.
    pub total_queued: usize,
    /// Slow items running overall (one per peer at most). Two documented
    /// figures follow this value: `docs/dev/connector.md` (admission: at most
    /// this many `SendMessage` admissions wait on `REGISTER_TIMEOUT`, so a
    /// revoke's commit waits at most this many timeouts) and the residual of a
    /// stuck `proxy.stop`. Change them together.
    pub running: usize,
    /// Fast items waiting per peer.
    pub fast_per_peer: usize,
    /// Fast items waiting overall (a peer's first row is always admitted).
    pub fast_queued: usize,
    /// Rows per read of the durable queue.
    pub read_limit: usize,
    /// The wait between reads when nothing wakes the dispatcher.
    pub poll: Duration,
    /// A fast item running this long is logged.
    pub fast_warn: Duration,
    /// A fast item running this long holds its peer's fast lane.
    pub fast_deadline: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            per_peer_queued: 16,
            total_queued: 64,
            running: 4,
            fast_per_peer: 16,
            fast_queued: 64,
            read_limit: 64,
            poll: Duration::from_millis(250),
            fast_warn: Duration::from_secs(1),
            fast_deadline: Duration::from_secs(2),
        }
    }
}

/// The durable queue (the inbox table).
pub(crate) trait Queue: Send + Sync + 'static {
    /// Up to `limit` unfinished rows, lowest row number first, none of them
    /// in `exclude`, no slow row of a peer in `held_slow`, no fast row of a
    /// peer in `held_fast` (see the module doc for the store half).
    ///
    /// # Errors
    ///
    /// A text for the log; the dispatcher tries again at the next poll.
    fn pending(
        &self,
        exclude: &BTreeSet<i64>,
        held_slow: &BTreeSet<String>,
        held_fast: &BTreeSet<String>,
        limit: usize,
    ) -> Result<Vec<Header>, String>;

    /// Mark row `n` finished. `false` if that could not be done: the row
    /// stays durable and the dispatcher tries again at each poll.
    fn finish(&self, n: i64) -> bool;
}

/// What the dispatcher sees at the end of a pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PassView {
    /// Rows queued in a lane and not started, per lane order.
    pub queued: Vec<Header>,
    /// Rows running.
    pub running: Vec<Header>,
}

/// What an item does, and the hooks that keep policy out of this module.
///
/// `classify` and `never_drop` must be pure and cheap: they run again each
/// time a held row is read again, and a panic in either is contained (a
/// panicking `classify` means slow, a panicking `never_drop` means never
/// drop).
pub(crate) trait Handler: Send + Sync + 'static {
    /// The lane of a row.
    fn classify(&self, row: &Header) -> Lane;

    /// Rows that must never be dropped for want of room.
    fn never_drop(&self, row: &Header) -> bool;

    /// Called once per row, the first time the dispatcher considers it (after
    /// `classify` and `never_drop`, before the admission decision; not while
    /// the row waits behind a held row of its peer), in row order per peer,
    /// with no executor lock held. Where per-row accounting that must follow
    /// row order (the reaction budget) goes.
    fn first_seen(&self, _row: &Header) {}

    /// Called at the end of each dispatcher pass with the rows queued and
    /// running (bounded by the limits). Where per-pass work (renewing a
    /// cancel mark while its `SendMessage` is queued) goes.
    fn on_pass(&self, _view: &PassView) {}

    /// Run the item. Its first durable step is its commit; it reads its own
    /// body.
    fn run(&self, row: Header) -> BoxFuture<'static, Outcome>;

    /// A row was not admitted. Runs once per row. `kept` is true when the row
    /// stays in the durable queue AND WILL RUN LATER: the handler decides
    /// whether a secret held for it can be zeroised (a row dropped, `kept`
    /// false, always can). Rows held behind another row of their peer, and
    /// rows left queued at shutdown, get no call.
    fn refused(&self, row: &Header, why: Refusal, kept: bool);

    /// An item panicked; `panics` counts the panics of this item in this
    /// run of the executor (1 for the first). The durable attempt-count
    /// policy lives here.
    fn on_panic(&self, row: &Header, panics: u32) -> PanicVerdict;
}

/// A snapshot for tests.
#[cfg(test)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Stats {
    /// Rows held by the executor (queued or running).
    pub in_flight: usize,
    /// Fast rows waiting.
    pub fast_queued: usize,
    /// Slow rows waiting.
    pub slow_queued: usize,
    /// Slow items running.
    pub slow_running: usize,
    /// Fast items running (including overdue ones).
    pub fast_running: usize,
    /// Peers whose fast lane is held by an overdue item.
    pub fast_overdue: usize,
    /// Held head rows (left durable, waiting for room), both lanes.
    pub held: usize,
}

/// What a supervisor needs to see.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Health {
    /// The dispatcher task ended without a shutdown.
    pub dispatcher_down: bool,
    /// The fast worker task ended without a shutdown.
    pub fast_down: bool,
}

/// What [`LaneExecutor::shutdown`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ShutdownReport {
    /// Items still running at the end of the grace (not aborted).
    pub still_running: usize,
    /// Slow rows that were queued and not started (left durable).
    pub left_queued: usize,
}

#[derive(Default)]
struct State {
    stopping: bool,
    in_flight: BTreeSet<i64>,
    /// Rows not read again in this run: kept, or whose finish failed.
    kept: BTreeSet<i64>,
    /// Rows whose finish failed: retried at each poll.
    retry_finish: BTreeSet<i64>,
    fast: BTreeMap<String, VecDeque<Header>>,
    fast_total: usize,
    fast_cursor: Option<String>,
    fast_done: bool,
    /// Peers with a fast item running, and the subset past its deadline.
    fast_active: BTreeMap<String, Header>,
    fast_overdue: BTreeSet<String>,
    slow: BTreeMap<String, VecDeque<Header>>,
    slow_total: usize,
    slow_cursor: Option<String>,
    running: BTreeMap<String, Header>,
}

/// What belongs to the dispatcher alone.
#[derive(Default)]
struct Disp {
    /// Head rows that did not fit, per peer and lane (the held peers).
    held_slow: BTreeMap<String, i64>,
    held_fast: BTreeMap<String, i64>,
    /// Rows `first_seen` ran for.
    seen: BTreeSet<i64>,
    /// Rows `refused` ran for.
    refused: BTreeSet<i64>,
    /// Per peer: when a refusal was last logged, and how many were not
    /// logged since.
    refusal_log: BTreeMap<String, (Instant, u64)>,
}

/// The least time between two log lines about rows refused for one peer.
const REFUSAL_LOG_EVERY: Duration = Duration::from_secs(10);

/// Whether a refusal for `peer` at `now` is logged: `Some(n)` when it is,
/// with `n` the refusals left out since the last line, `None` when it is
/// left out (and counted).
fn refusal_log_due(
    log: &mut BTreeMap<String, (Instant, u64)>,
    peer: &str,
    now: Instant,
) -> Option<u64> {
    match log.get_mut(peer) {
        Some((at, count)) if now.duration_since(*at) < REFUSAL_LOG_EVERY => {
            *count += 1;
            None
        }
        Some((at, count)) => {
            *at = now;
            Some(std::mem::take(count))
        }
        None => {
            if log.len() > 256 {
                log.retain(|_, (at, _)| now.duration_since(*at) < REFUSAL_LOG_EVERY);
            }
            log.insert(peer.to_owned(), (now, 0));
            Some(0)
        }
    }
}

/// The peer after `cursor` (wrapping) whose queue has work and passes `ok`.
fn next_peer(
    queues: &BTreeMap<String, VecDeque<Header>>,
    cursor: Option<&String>,
    ok: impl Fn(&String) -> bool,
) -> Option<String> {
    use std::ops::Bound::{Excluded, Unbounded};
    let usable = |(p, q): &(&String, &VecDeque<Header>)| !q.is_empty() && ok(p);
    let after = match cursor {
        Some(c) => queues.range::<String, _>((Excluded(c), Unbounded)),
        None => queues.range::<String, _>(..),
    };
    after
        .filter(|e| usable(e))
        .map(|(p, _)| p.clone())
        .next()
        .or_else(|| {
            queues
                .iter()
                .filter(|e| usable(e))
                .map(|(p, _)| p.clone())
                .next()
        })
}

struct Inner<Q, H> {
    queue: Arc<Q>,
    handler: Arc<H>,
    limits: Limits,
    /// The runtime item tasks are spawned on (a drop guard may run outside
    /// a runtime context).
    rt: tokio::runtime::Handle,
    state: Mutex<State>,
    /// Set by anything that made room; the dispatcher clears its held sets
    /// at the start of its next sweep.
    room: AtomicBool,
    held_count: AtomicUsize,
    /// Wakes the dispatcher.
    wake: Notify,
    /// Wakes the fast worker.
    fast_wake: Notify,
    /// Something finished (shutdown waits on it).
    idle: Notify,
    /// Abort handles of the item tasks, for [`LaneExecutor::abort_all`]
    /// only (a simulated process death). Nothing else aborts an item.
    items: Mutex<Vec<tokio::task::AbortHandle>>,
}

/// The executor. Dropping it does not stop anything: call
/// [`LaneExecutor::shutdown`].
pub(crate) struct LaneExecutor<Q, H> {
    inner: Arc<Inner<Q, H>>,
    dispatcher: Mutex<Option<JoinHandle<()>>>,
    fast: Mutex<Option<JoinHandle<()>>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl<Q: Queue, H: Handler> LaneExecutor<Q, H> {
    /// Start the dispatcher and the fast worker.
    pub(crate) fn start(queue: Arc<Q>, handler: Arc<H>, limits: Limits) -> Self {
        let inner = Arc::new(Inner {
            queue,
            handler,
            limits,
            rt: tokio::runtime::Handle::current(),
            state: Mutex::new(State::default()),
            room: AtomicBool::new(false),
            held_count: AtomicUsize::new(0),
            wake: Notify::new(),
            fast_wake: Notify::new(),
            idle: Notify::new(),
            items: Mutex::new(Vec::new()),
        });
        let dispatcher = tokio::spawn(Arc::clone(&inner).dispatch_loop());
        let fast = tokio::spawn(Arc::clone(&inner).fast_loop());
        Self {
            inner,
            dispatcher: Mutex::new(Some(dispatcher)),
            fast: Mutex::new(Some(fast)),
        }
    }

    /// Ask the dispatcher to read now (a new row was committed).
    pub(crate) fn wake(&self) {
        self.inner.wake.notify_one();
    }

    /// A snapshot of the counters.
    #[cfg(test)]
    pub(crate) fn stats(&self) -> Stats {
        let s = lock(&self.inner.state);
        Stats {
            in_flight: s.in_flight.len(),
            fast_queued: s.fast_total,
            slow_queued: s.slow_total,
            slow_running: s.running.len(),
            fast_running: s.fast_active.len(),
            fast_overdue: s.fast_overdue.len(),
            held: self.inner.held_count.load(Ordering::SeqCst),
        }
    }

    /// Whether the dispatcher or the fast worker ended while the executor
    /// was not shut down (a panic outside every guard). For 3b's supervisor.
    pub(crate) fn health(&self) -> Health {
        let stopping = lock(&self.inner.state).stopping;
        let down = |h: &Mutex<Option<JoinHandle<()>>>| {
            !stopping && lock(h).as_ref().is_some_and(JoinHandle::is_finished)
        };
        Health {
            dispatcher_down: down(&self.dispatcher),
            fast_down: down(&self.fast),
        }
    }

    /// Abort the dispatcher, the fast worker and every running item, at
    /// once and without a grace: a simulated process death (`Daemon::kill`)
    /// and nothing else. Every row stays durable.
    pub(crate) fn abort_all(&self) {
        lock(&self.inner.state).stopping = true;
        self.abort_loops();
        for h in lock(&self.inner.items).drain(..) {
            h.abort();
        }
    }

    /// Abort the dispatcher and the fast worker only, so that
    /// [`Self::health`] reports them down (tests of a supervisor).
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn abort_workers(&self) {
        self.abort_loops();
    }

    fn abort_loops(&self) {
        if let Some(h) = lock(&self.dispatcher).as_ref() {
            h.abort();
        }
        if let Some(h) = lock(&self.fast).as_ref() {
            h.abort();
        }
    }

    /// Stop admitting, leave queued slow rows durable, let the fast lane
    /// drain, wait up to `grace` for running items and the dispatcher.
    /// Aborts nothing.
    pub(crate) async fn shutdown(&self, grace: Duration) -> ShutdownReport {
        let left_queued = {
            let mut s = lock(&self.inner.state);
            s.stopping = true;
            let left = s.slow_total;
            let queued: Vec<i64> = s.slow.values().flatten().map(|h| h.n).collect();
            for n in queued {
                s.in_flight.remove(&n);
            }
            s.slow.clear();
            s.slow_total = 0;
            left
        };
        self.inner.wake.notify_one();
        self.inner.fast_wake.notify_one();
        let deadline = Instant::now() + grace;
        let waited = tokio::time::timeout_at(deadline, async {
            loop {
                let notified = self.inner.idle.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                {
                    let s = lock(&self.inner.state);
                    if s.running.is_empty() && s.fast_done && s.fast_active.is_empty() {
                        return;
                    }
                }
                notified.await;
            }
        })
        .await;
        let still_running = {
            let s = lock(&self.inner.state);
            s.running.len() + s.fast_active.len()
        };
        // A handle that is dropped detaches its task; it is never aborted.
        let dispatcher = lock(&self.dispatcher).take();
        if let Some(mut d) = dispatcher {
            let _ = tokio::time::timeout_at(deadline, &mut d).await;
        }
        let fast = lock(&self.fast).take();
        if let (Some(f), true) = (fast, waited.is_ok()) {
            let _ = f.await;
        }
        ShutdownReport {
            still_running,
            left_queued,
        }
    }
}

/// What the dispatcher decided for one row.
enum Admission {
    Admitted,
    /// Did not fit: run the hook; finish the row unless `kept`.
    Refused {
        why: Refusal,
        kept: bool,
    },
    /// Held back behind its peer's head row, already held, or stopping.
    Skipped,
}

/// Removes a peer's fast marks when the item task ends, however it ends.
struct FastGuard<Q: Queue, H: Handler> {
    inner: Arc<Inner<Q, H>>,
    peer: String,
}

impl<Q: Queue, H: Handler> Drop for FastGuard<Q, H> {
    fn drop(&mut self) {
        {
            let mut s = lock(&self.inner.state);
            s.fast_active.remove(&self.peer);
            s.fast_overdue.remove(&self.peer);
        }
        self.inner.fast_wake.notify_one();
        self.inner.idle.notify_waiters();
    }
}

/// Frees a peer's slow slot when the item task ends, however it ends.
struct SlowGuard<Q: Queue, H: Handler> {
    inner: Arc<Inner<Q, H>>,
    peer: String,
}

impl<Q: Queue, H: Handler> Drop for SlowGuard<Q, H> {
    fn drop(&mut self) {
        let next = {
            let mut s = lock(&self.inner.state);
            s.running.remove(&self.peer);
            self.inner.pick_slow(&mut s)
        };
        self.inner.room.store(true, Ordering::SeqCst);
        for r in next {
            self.inner.spawn_slow(r);
        }
        self.inner.wake.notify_one();
        self.inner.idle.notify_waiters();
    }
}

impl<Q: Queue, H: Handler> Inner<Q, H> {
    fn q_pending(
        &self,
        exclude: &BTreeSet<i64>,
        held_slow: &BTreeSet<String>,
        held_fast: &BTreeSet<String>,
    ) -> Result<Vec<Header>, String> {
        std::panic::catch_unwind(AssertUnwindSafe(|| {
            self.queue
                .pending(exclude, held_slow, held_fast, self.limits.read_limit)
        }))
        .unwrap_or_else(|_| Err("the queue read panicked".to_owned()))
    }

    fn q_finish(&self, n: i64) -> bool {
        std::panic::catch_unwind(AssertUnwindSafe(|| self.queue.finish(n))).unwrap_or_else(|_| {
            batonly_core::elog!("batonly-connector: finishing inbox row {n} panicked");
            false
        })
    }

    fn spawn_slow(self: &Arc<Self>, row: Header) {
        let inner = Arc::clone(self);
        let task = self.rt.spawn(async move {
            let _guard = SlowGuard {
                inner: Arc::clone(&inner),
                peer: row.peer.clone(),
            };
            let outcome = inner.run_item(&row).await;
            inner.complete(&row, outcome);
        });
        self.track(&task);
    }

    /// Remember an item task's abort handle (for `abort_all` only).
    fn track(&self, task: &JoinHandle<()>) {
        let mut items = lock(&self.items);
        items.retain(|h| !h.is_finished());
        items.push(task.abort_handle());
    }

    /// Run one item, containing panics, until it ends or is left.
    async fn run_item(&self, row: &Header) -> Outcome {
        let mut panics = 0u32;
        loop {
            let handler = Arc::clone(&self.handler);
            let item = row.clone();
            let ran = AssertUnwindSafe(async move { handler.run(item).await })
                .catch_unwind()
                .await;
            if let Ok(outcome) = ran {
                return outcome;
            }
            panics += 1;
            batonly_core::elog!(
                "batonly-connector: lane item {} ({}) panicked (panic {panics})",
                row.n,
                row.kind
            );
            let verdict =
                std::panic::catch_unwind(AssertUnwindSafe(|| self.handler.on_panic(row, panics)))
                    .unwrap_or(PanicVerdict::Leave);
            match verdict {
                PanicVerdict::Retry if panics < MAX_PANICS => {
                    if lock(&self.state).stopping {
                        return Outcome::Keep;
                    }
                    tokio::task::yield_now().await;
                }
                PanicVerdict::Retry | PanicVerdict::Leave => return Outcome::Keep,
                PanicVerdict::Finish => return Outcome::Done,
            }
        }
    }

    /// An item ended: finish its row (before it leaves the in-flight set),
    /// and tell the dispatcher there is room. Releasing the lane slot is the
    /// guard's job.
    fn complete(&self, row: &Header, outcome: Outcome) {
        let finished = match outcome {
            Outcome::Done => self.q_finish(row.n),
            Outcome::Keep => false,
        };
        {
            let mut s = lock(&self.state);
            s.in_flight.remove(&row.n);
            if !finished {
                s.kept.insert(row.n);
                if outcome == Outcome::Done {
                    s.retry_finish.insert(row.n);
                }
            }
        }
        self.room.store(true, Ordering::SeqCst);
        self.wake.notify_one();
        self.idle.notify_waiters();
    }

    /// Start as many waiting slow items as the bounds allow.
    fn pick_slow(&self, s: &mut State) -> Vec<Header> {
        let mut out = Vec::new();
        while !s.stopping && s.running.len() < self.limits.running {
            let running = &s.running;
            let Some(peer) = next_peer(&s.slow, s.slow_cursor.as_ref(), |p| {
                !running.contains_key(p)
            }) else {
                break;
            };
            let q = s.slow.get_mut(&peer).expect("peer has a queue");
            let row = q.pop_front().expect("queue has an item");
            if q.is_empty() {
                s.slow.remove(&peer);
            }
            s.slow_total -= 1;
            s.running.insert(peer.clone(), row.clone());
            s.slow_cursor = Some(peer);
            out.push(row);
        }
        out
    }

    fn admit(self: &Arc<Self>, row: &Header, d: &mut Disp) -> Admission {
        let lane = std::panic::catch_unwind(AssertUnwindSafe(|| self.handler.classify(row)))
            .unwrap_or(Lane::Slow);
        let never_drop =
            std::panic::catch_unwind(AssertUnwindSafe(|| self.handler.never_drop(row)))
                .unwrap_or(true);
        let lim = &self.limits;
        // Behind a held row of its peer in this lane: not considered yet.
        let held = match lane {
            Lane::Fast => d.held_fast.contains_key(&row.peer),
            Lane::Slow => d.held_slow.contains_key(&row.peer),
        };
        if held {
            return Admission::Skipped;
        }
        {
            let s = lock(&self.state);
            if s.stopping || s.in_flight.contains(&row.n) || s.kept.contains(&row.n) {
                return Admission::Skipped;
            }
        }
        // The hook runs with no lock held: in 3b it is a store write.
        self.note_seen(row, d);
        let (verdict, start) = {
            let mut s = lock(&self.state);
            // Only the dispatcher admits, but shutdown may have come between.
            if s.stopping {
                return Admission::Skipped;
            }
            match lane {
                Lane::Fast => {
                    let peer_q = s.fast.get(&row.peer).map_or(0, VecDeque::len);
                    let full = peer_q >= lim.fast_per_peer
                        || (peer_q > 0 && s.fast_total >= lim.fast_queued);
                    if full {
                        d.held_fast.insert(row.peer.clone(), row.n);
                        (
                            Admission::Refused {
                                why: Refusal::FastLane,
                                kept: true,
                            },
                            Vec::new(),
                        )
                    } else {
                        s.in_flight.insert(row.n);
                        s.fast
                            .entry(row.peer.clone())
                            .or_default()
                            .push_back(row.clone());
                        s.fast_total += 1;
                        self.fast_wake.notify_one();
                        (Admission::Admitted, Vec::new())
                    }
                }
                Lane::Slow => {
                    let peer_q = s.slow.get(&row.peer).map_or(0, VecDeque::len);
                    if peer_q >= lim.per_peer_queued || s.slow_total >= lim.total_queued {
                        let why = if peer_q >= lim.per_peer_queued {
                            Refusal::PeerSlow
                        } else {
                            Refusal::TotalSlow
                        };
                        if never_drop {
                            d.held_slow.insert(row.peer.clone(), row.n);
                        }
                        (
                            Admission::Refused {
                                why,
                                kept: never_drop,
                            },
                            Vec::new(),
                        )
                    } else {
                        s.in_flight.insert(row.n);
                        s.slow
                            .entry(row.peer.clone())
                            .or_default()
                            .push_back(row.clone());
                        s.slow_total += 1;
                        let start = self.pick_slow(&mut s);
                        (Admission::Admitted, start)
                    }
                }
            }
        };
        for r in start {
            self.spawn_slow(r);
        }
        verdict
    }

    /// `first_seen`, once per row, when the row is actually considered (not
    /// while it waits behind a held row of its peer).
    fn note_seen(&self, row: &Header, d: &mut Disp) {
        if d.seen.insert(row.n) {
            let _ = std::panic::catch_unwind(AssertUnwindSafe(|| self.handler.first_seen(row)));
        }
    }

    fn refuse(&self, row: &Header, why: Refusal, kept: bool, d: &mut Disp) {
        if d.refused.insert(row.n) {
            // One line per peer per [`REFUSAL_LOG_EVERY`]: a peer that
            // sends droppable rows without end does not write the log
            // without end.
            let suppressed = refusal_log_due(&mut d.refusal_log, &row.peer, Instant::now());
            if let Some(more) = suppressed {
                batonly_core::elog!(
                    "batonly-connector: inbox row {} ({}) refused: {why:?}{}{}",
                    row.n,
                    row.kind,
                    if kept { " (left in the queue)" } else { "" },
                    if more > 0 {
                        format!("; {more} more refused for this device since the last line")
                    } else {
                        String::new()
                    }
                );
            }
            if std::panic::catch_unwind(AssertUnwindSafe(|| {
                self.handler.refused(row, why, kept);
            }))
            .is_err()
            {
                batonly_core::elog!(
                    "batonly-connector: the refusal hook panicked for inbox row {}",
                    row.n
                );
            }
        }
        if !kept && !self.q_finish(row.n) {
            let mut s = lock(&self.state);
            s.kept.insert(row.n);
            s.retry_finish.insert(row.n);
        }
    }

    /// One read-and-admit sweep. Ends when the queue has no more rows to
    /// give.
    async fn sweep(self: &Arc<Self>, d: &mut Disp) {
        if self.room.swap(false, Ordering::SeqCst) {
            // The held sets belong to this task: they are cleared here and
            // nowhere else, so a head row is read again before any later
            // row of its peer.
            d.held_slow.clear();
            d.held_fast.clear();
        }
        let retry: Vec<i64> = lock(&self.state).retry_finish.iter().copied().collect();
        for n in retry {
            if self.q_finish(n) {
                let mut s = lock(&self.state);
                s.retry_finish.remove(&n);
                s.kept.remove(&n);
            }
        }
        let mut read_ok = true;
        loop {
            let exclude = {
                let s = lock(&self.state);
                if s.stopping {
                    return;
                }
                s.in_flight
                    .iter()
                    .chain(&s.kept)
                    .copied()
                    .collect::<BTreeSet<i64>>()
            };
            let held_slow: BTreeSet<String> = d.held_slow.keys().cloned().collect();
            let held_fast: BTreeSet<String> = d.held_fast.keys().cloned().collect();
            let rows = match self.q_pending(&exclude, &held_slow, &held_fast) {
                Ok(rows) => rows,
                Err(e) => {
                    read_ok = false;
                    batonly_core::elog!("batonly-connector: reading the inbox failed: {e}");
                    break;
                }
            };
            let got = rows.len();
            let mut progress = false;
            for row in rows.iter().take(self.limits.read_limit) {
                if lock(&self.state).stopping {
                    return;
                }
                match self.admit(row, d) {
                    Admission::Refused { why, kept } => {
                        progress = true;
                        self.refuse(row, why, kept, d);
                    }
                    Admission::Admitted => progress = true,
                    Admission::Skipped => {}
                }
            }
            // A store that ignores the filters must not make this loop spin.
            if got < self.limits.read_limit || !progress {
                break;
            }
            // The store calls of a page run on the runtime's thread: give
            // the other tasks their turn between pages, so a backlog of
            // droppable rows does not hold a worker for all of it.
            tokio::task::yield_now().await;
        }
        // Forget what is no longer held, and publish the count.
        let view = {
            let s = lock(&self.state);
            let live: BTreeSet<i64> = s
                .in_flight
                .iter()
                .chain(&s.kept)
                .chain(d.held_slow.values())
                .chain(d.held_fast.values())
                .copied()
                .collect();
            // After a failed read the held sets may have been cleared and not
            // refilled: forgetting then would run the hooks again.
            if read_ok {
                d.seen.retain(|n| live.contains(n));
                d.refused.retain(|n| live.contains(n));
            }
            PassView {
                queued: s
                    .slow
                    .values()
                    .flatten()
                    .chain(s.fast.values().flatten())
                    .cloned()
                    .collect(),
                running: s
                    .running
                    .values()
                    .chain(s.fast_active.values())
                    .cloned()
                    .collect(),
            }
        };
        self.held_count
            .store(d.held_slow.len() + d.held_fast.len(), Ordering::SeqCst);
        let _ = std::panic::catch_unwind(AssertUnwindSafe(|| self.handler.on_pass(&view)));
    }

    async fn dispatch_loop(self: Arc<Self>) {
        let mut d = Disp::default();
        loop {
            self.sweep(&mut d).await;
            if lock(&self.state).stopping {
                return;
            }
            let _ = tokio::time::timeout(self.limits.poll, self.wake.notified()).await;
            if lock(&self.state).stopping {
                return;
            }
        }
    }

    async fn fast_loop(self: Arc<Self>) {
        loop {
            let notified = self.fast_wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let next = {
                let mut s = lock(&self.state);
                let peer = {
                    let overdue = &s.fast_overdue;
                    let active = &s.fast_active;
                    next_peer(&s.fast, s.fast_cursor.as_ref(), |p| {
                        !overdue.contains(p) && !active.contains_key(p)
                    })
                };
                match peer {
                    Some(peer) => {
                        let q = s.fast.get_mut(&peer).expect("peer has a queue");
                        let row = q.pop_front().expect("queue has an item");
                        if q.is_empty() {
                            s.fast.remove(&peer);
                        }
                        s.fast_total -= 1;
                        s.fast_cursor = Some(peer.clone());
                        s.fast_active.insert(peer, row.clone());
                        Some(row)
                    }
                    None if s.stopping => {
                        // Rows queued behind an overdue item stay durable.
                        let left: Vec<i64> = s.fast.values().flatten().map(|h| h.n).collect();
                        for n in left {
                            s.in_flight.remove(&n);
                        }
                        s.fast.clear();
                        s.fast_total = 0;
                        s.fast_done = true;
                        drop(s);
                        self.idle.notify_waiters();
                        return;
                    }
                    None => None,
                }
            };
            let Some(row) = next else {
                notified.await;
                continue;
            };
            let inner = Arc::clone(&self);
            let item = row.clone();
            let mut task = self.rt.spawn(async move {
                let _guard = FastGuard {
                    inner: Arc::clone(&inner),
                    peer: item.peer.clone(),
                };
                let outcome = inner.run_item(&item).await;
                inner.complete(&item, outcome);
            });
            self.track(&task);
            let lim = self.limits;
            if tokio::time::timeout(lim.fast_warn, &mut task).await.is_ok() {
                continue;
            }
            batonly_core::elog!(
                "batonly-connector: fast item {} ({}) has run over {} ms",
                row.n,
                row.kind,
                lim.fast_warn.as_millis()
            );
            let rest = lim.fast_deadline.saturating_sub(lim.fast_warn);
            if tokio::time::timeout(rest, &mut task).await.is_err() {
                batonly_core::elog!(
                    "batonly-connector: fast item {} ({}) is past its deadline; its peer's fast lane is held",
                    row.n,
                    row.kind
                );
                lock(&self.state).fast_overdue.insert(row.peer.clone());
                // The task is not aborted; dropping the handle detaches it.
            }
        }
    }
}

#[cfg(test)]
mod tests;
