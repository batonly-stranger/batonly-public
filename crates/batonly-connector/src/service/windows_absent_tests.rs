//! #1842 (Tess, Windows 11): the polled state read lists every scheduled task at most once a minute while the
//! sign-in task is missing; outside a polled read (install, turn-off, delete, and the reads they make first) an
//! absence is confirmed every time.

use super::*;

/// `schtasks` with no sign-in task: `/Query /TN` fails, the list of all tasks does not name it.
#[derive(Default)]
struct NoTask {
    calls: Vec<String>,
}

impl Runner for NoTask {
    fn run(&mut self, cmd: &Cmd) -> Result<CmdOutput, String> {
        self.calls.push(cmd.args.join(" "));
        Ok(if cmd.args.get(1).map(String::as_str) == Some("/FO") {
            CmdOutput {
                ok: true,
                text: "\"\\Other\"".to_owned(),
            }
        } else {
            CmdOutput {
                ok: false,
                text: "ERROR".to_owned(),
            }
        })
    }
}

fn lists(r: &NoTask) -> usize {
    r.calls
        .iter()
        .filter(|c| c.starts_with("/Query /FO"))
        .count()
}

fn task(me: &str) -> Task {
    Task {
        me: me.to_owned(),
        name: task_name(me),
    }
}

/// The first read confirms the absence with the list; the next reads within the minute do not list again.
#[test]
fn a_missing_task_is_listed_once_for_the_polled_reads() {
    let t = task("S-1-5-21-1842-1");
    let mut r = NoTask::default();
    assert_eq!(polled_read(|| query_for_state(&mut r, &t)).unwrap(), None);
    assert_eq!(lists(&r), 1);
    for _ in 0..5 {
        assert_eq!(polled_read(|| query_for_state(&mut r, &t)).unwrap(), None);
    }
    assert_eq!(lists(&r), 1, "{:?}", r.calls);
}

/// Another account's task name is not covered by the first one's absence.
#[test]
fn an_absence_counts_for_its_own_task_only() {
    let mut r = NoTask::default();
    polled_read(|| query_for_state(&mut r, &task("S-1-5-21-1842-2"))).unwrap();
    polled_read(|| query_for_state(&mut r, &task("S-1-5-21-1842-3"))).unwrap();
    assert_eq!(lists(&r), 2);
}

/// Outside a polled read an absence is confirmed every time, also by the state read an action makes first (its
/// `fresh` read, the turn-off's "already stopped"), and by the actions' own query.
#[test]
fn outside_a_polled_read_an_absence_is_always_confirmed() {
    let t = task("S-1-5-21-1842-4");
    let mut r = NoTask::default();
    polled_read(|| query_for_state(&mut r, &t)).unwrap();
    assert_eq!(lists(&r), 1);
    assert_eq!(query_for_state(&mut r, &t).unwrap(), None);
    assert_eq!(query(&mut r, &t).unwrap(), None);
    assert_eq!(lists(&r), 3);
}

/// The flag is off again after a polled read, a panicking one included.
#[test]
fn the_polled_flag_ends_with_the_read() {
    assert!(!absent_cache_on());
    polled_read(|| assert!(absent_cache_on()));
    assert!(!absent_cache_on());
    let _ = std::panic::catch_unwind(|| polled_read(|| panic!("a read that panics")));
    assert!(!absent_cache_on());
}

/// A task that is there is read at once, cache or not.
#[test]
fn a_task_that_is_there_is_read() {
    struct Has;
    impl Runner for Has {
        fn run(&mut self, _: &Cmd) -> Result<CmdOutput, String> {
            Ok(CmdOutput {
                ok: true,
                text: "<Task/>".to_owned(),
            })
        }
    }
    assert_eq!(
        polled_read(|| query_for_state(&mut Has, &task("S-1-5-21-1842-5"))).unwrap(),
        Some("<Task/>".to_owned())
    );
}

/// The app's install forgets an absence it cached: the next polled read confirms with the list again (Randy).
#[test]
fn a_forgotten_absence_is_confirmed_again() {
    let t = task("S-1-5-21-1842-6");
    let mut r = NoTask::default();
    polled_read(|| query_for_state(&mut r, &t)).unwrap();
    polled_read(|| query_for_state(&mut r, &t)).unwrap();
    assert_eq!(lists(&r), 1, "trusted for the polled read");
    forget_absent(&t.name);
    polled_read(|| query_for_state(&mut r, &t)).unwrap();
    assert_eq!(lists(&r), 2, "confirmed again after it was forgotten");
}

/// Forgetting one task's absence leaves another's.
#[test]
fn forgetting_is_for_its_own_task_only() {
    let (a, b) = (task("S-1-5-21-1842-7"), task("S-1-5-21-1842-8"));
    let mut r = NoTask::default();
    polled_read(|| query_for_state(&mut r, &a)).unwrap();
    polled_read(|| query_for_state(&mut r, &b)).unwrap();
    forget_absent(&a.name);
    polled_read(|| query_for_state(&mut r, &b)).unwrap();
    assert_eq!(lists(&r), 2, "b is still trusted");
}

/// Install forgets the task's absence right after Task Scheduler took the task (`/Create` passed), on that path
/// only: a failed `/Create` returns before it.
#[test]
fn install_forgets_the_absence_after_the_create() {
    let src = include_str!("windows.rs");
    let create = src
        .find("must(env.runner, \"create\", &args)?;")
        .expect("the install's create");
    let after = src[create..].lines().nth(1).unwrap().trim();
    assert_eq!(after, "forget_absent(&t.name);");
    assert_eq!(src.matches("forget_absent(&t.name)").count(), 1);
}
