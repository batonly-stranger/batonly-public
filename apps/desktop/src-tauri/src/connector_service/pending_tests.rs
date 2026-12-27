//! #1842 (Tess, Windows 11: "Batonly stopped at: `service_calls_pending`" after "Turn on"): a service call gives its
//! place back on every path (an answer, an error, a panic, and a call the app stopped waiting for, once it ends), and
//! the main window's polled reads run one at a time: a read asked meanwhile waits for the running read (at most 45 s,
//! #1890; `startup_read_tests.rs`) and gets its answer or a newer one (#1811, `read_order_tests.rs`).

use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use super::*;

/// The counter is back to `0` (the place is given back on the call's own thread, just after its answer).
fn back_to_zero(counter: &AtomicUsize) -> bool {
    for _ in 0..200 {
        if counter.load(SeqCst) == 0 {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    false
}

/// A call that fails gives its place back: the next one runs.
#[test]
fn a_failed_call_gives_its_place_back() {
    static C: AtomicUsize = AtomicUsize::new(0);
    let r = tauri::async_runtime::block_on(off_main_counted(&C, 1, Duration::from_secs(5), || {
        Err::<(), _>(DecideError::code("service_manager_failed"))
    }));
    assert_eq!(r.unwrap().unwrap_err().code, "service_manager_failed");
    assert!(back_to_zero(&C));
    let next =
        tauri::async_runtime::block_on(off_main_counted(&C, 1, Duration::from_secs(5), || 7));
    assert_eq!(next.unwrap(), 7);
}

/// A call that panics gives its place back too.
#[test]
fn a_call_that_panics_gives_its_place_back() {
    static C: AtomicUsize = AtomicUsize::new(0);
    let r = tauri::async_runtime::block_on(off_main_counted(
        &C,
        1,
        Duration::from_secs(5),
        || -> u8 { panic!("a fake service call that panics") },
    ));
    assert_eq!(r.unwrap_err().code, "internal");
    assert!(back_to_zero(&C));
}

/// A call the app stopped waiting for keeps its place while it runs (the bound is on calls running, #1473), and
/// gives it back when it ends: then the next one runs.
#[test]
fn a_timed_out_call_gives_its_place_back_when_it_ends() {
    static C: AtomicUsize = AtomicUsize::new(0);
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let r = tauri::async_runtime::block_on(off_main_counted(
        &C,
        1,
        Duration::from_millis(50),
        move || {
            let _ = wait.recv();
        },
    ));
    assert_eq!(r.unwrap_err().code, code::SERVICE_CALL_TIMEOUT);
    let full =
        tauri::async_runtime::block_on(off_main_counted(&C, 1, Duration::from_secs(5), || ()));
    assert_eq!(full.unwrap_err().code, code::SERVICE_CALLS_PENDING);
    // The slow call ends.
    go.send(()).unwrap();
    assert!(back_to_zero(&C));
    let next =
        tauri::async_runtime::block_on(off_main_counted(&C, 1, Duration::from_secs(5), || 1));
    assert_eq!(next.unwrap(), 1);
}

/// A host whose lookup notes, while it runs inside the read, how many places each pool holds; no service manager is
/// asked (no platform, a folder never set up).
fn counting_host(seen: Arc<std::sync::Mutex<Vec<(usize, usize)>>>) -> Host<SystemManager> {
    Host {
        platform: Err(service::no_service_manager()),
        home: None,
        xdg_config_home: None,
        runner: SystemManager,
        locate: Arc::new(move || {
            seen.lock()
                .unwrap()
                .push((READS_IN_FLIGHT.load(SeqCst), IN_FLIGHT.load(SeqCst)));
            Ok(Found {
                dir: PathBuf::from("/nowhere/1842"),
                set_up: false,
                running: false,
                source: Source::Default,
                notes: Vec::new(),
            })
        }),
        program_dirs: Vec::new(),
    }
}

/// The real pools: the window's polled read (`connector_state`, `current_in(.., true)`) takes its place from
/// `READS_IN_FLIGHT`, and every other read (`current`: the watch loop, `republish`, the tray; an action's own reads
/// share `off_main` with it) from `IN_FLIGHT`, the actions' places. Nothing else in the tests reads over
/// `READS_IN_FLIGHT`, so its count is exact; `IN_FLIGHT` is shared with tests running at the same time, so only
/// "at least this read" is checked there.
#[test]
fn the_reads_do_not_take_the_turn_ons_places() {
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let host = counting_host(Arc::clone(&seen));
    let polled = tauri::async_runtime::block_on(current_in(&host, None, true));
    assert_eq!(polled.unwrap().state, State::NotSetUp);
    // Its place is given back on its own thread just after the answer.
    assert!(back_to_zero(&READS_IN_FLIGHT));
    let other = tauri::async_runtime::block_on(current(&host, None));
    assert_eq!(other.unwrap().state, State::NotSetUp);
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2, "{seen:?}");
    // The polled read: one read place (its own), and the actions' count is whatever other tests hold.
    assert_eq!(seen[0].0, 1, "the polled read holds a read place: {seen:?}");
    // The other read: no read place, and at least its own action place.
    assert_eq!(seen[1].0, 0, "the other read holds no read place: {seen:?}");
    assert!(
        seen[1].1 >= 1,
        "the other read holds an action place: {seen:?}"
    );
    assert!(back_to_zero(&READS_IN_FLIGHT));
}

/// `connector_state` (the window's command) reads through `OneRead` with `polled = true`; nothing else does.
#[test]
fn only_the_windows_command_is_a_polled_read() {
    let src = include_str!("../connector_service.rs");
    let polled: Vec<&str> = src
        .lines()
        .filter(|l| l.contains("current_in(") && !l.contains("fn current_in"))
        .map(str::trim)
        .collect();
    assert_eq!(
        polled,
        [
            "current_in(host, client, false).await",
            ".read(|| current_in(&host, c.as_ref(), true))"
        ]
    );
    let command = src.split("pub async fn connector_state(").nth(1).unwrap();
    let command = &command[..command.find("\n}\n").unwrap()];
    assert!(command.contains("ONE_READ"), "{command}");
}

fn st(state: State) -> ConnectorState {
    ConnectorState::bare(state)
}

/// Two polled reads at once run one read: the second waits for it and gets its answer, not the older last one
/// (#1811), and does not read.
#[test]
fn two_reads_at_once_run_one() {
    let one: &'static OneRead = Box::leak(Box::new(OneRead::new()));
    one.remember(one.ticket(), &st(State::NotSetUp));
    let reads = AtomicUsize::new(0);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let (first, second) = rt.block_on(async {
        let first = one.read(|| async {
            reads.fetch_add(1, SeqCst);
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            Ok(st(State::NoService))
        });
        // Runs while the first sleeps.
        let second = one.read(|| async {
            reads.fetch_add(1, SeqCst);
            Ok(st(State::NotSetUp))
        });
        tokio::join!(first, second)
    });
    assert_eq!(reads.load(SeqCst), 1, "one read ran");
    assert_eq!(
        second.unwrap().state,
        State::NoService,
        "the running read's answer"
    );
    assert_eq!(first.unwrap().state, State::NoService);
    // The next read runs again.
    let third = rt.block_on(one.read(|| async { Ok(st(State::NotSetUp)) }));
    assert_eq!(third.unwrap().state, State::NotSetUp);
}

/// A read that fails ends the run too: the next read runs. (A read asked meanwhile waits for the running one, #1890
/// and #1811: `startup_read_tests.rs`, `read_order_tests.rs`.)
#[test]
fn a_failed_read_ends_the_run() {
    let one: &'static OneRead = Box::leak(Box::new(OneRead::new()));
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let r = rt.block_on(one.read(|| async { Err(DecideError::code("service_call_timeout")) }));
    assert_eq!(r.unwrap_err().code, "service_call_timeout");
    let next = rt.block_on(one.read(|| async { Ok(st(State::NotSetUp)) }));
    assert_eq!(next.unwrap().state, State::NotSetUp, "the next read ran");
}
