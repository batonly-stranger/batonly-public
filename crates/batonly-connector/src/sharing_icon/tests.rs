//! The keeper with made-up icons: one that reads, hangs, crashes at once,
//! never reads, or can't be started. Sharing (here: [`beat`]) must never
//! wait on any of them, and the keeper must end each within [`END_WAIT`].

use super::*;
use std::sync::Condvar;

/// [`BEATS`] is one for the process: these tests take turns.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn turn() -> std::sync::MutexGuard<'static, ()> {
    ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a made-up icon does.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    /// Reads its input and ends at its end (the real icon).
    Reads,
    /// Ignores the end of its input; ends only when killed.
    Hangs,
    /// Ends with this code right after it starts.
    EndsAt(i32),
    /// Never reads: every write blocks until it is killed.
    NeverReads,
}

#[derive(Default)]
struct Shared {
    started: usize,
    killed: usize,
    got: Vec<u8>,
    ended: bool,
    input_closed: bool,
    writes_blocked: usize,
}

#[derive(Clone)]
struct World(Arc<(Mutex<Shared>, Condvar)>);

impl World {
    fn new() -> Self {
        Self(Arc::new((Mutex::new(Shared::default()), Condvar::new())))
    }
    fn get(&self) -> std::sync::MutexGuard<'_, Shared> {
        self.0.0.lock().unwrap()
    }
    fn wait_until(&self, what: &str, f: impl Fn(&Shared) -> bool) {
        let until = Instant::now() + Duration::from_secs(10);
        let mut s = self.get();
        while !f(&s) {
            let left = until.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "timed out waiting for {what}");
            s = self.0.1.wait_timeout(s, left).unwrap().0;
        }
    }
    fn poke(&self) {
        self.0.1.notify_all();
    }
}

struct FakeChild {
    world: World,
    kind: Kind,
}

impl Child for FakeChild {
    fn try_wait(&mut self) -> io::Result<Option<i32>> {
        let s = self.world.get();
        if s.ended {
            return Ok(Some(match self.kind {
                Kind::EndsAt(c) => c,
                _ => 0,
            }));
        }
        Ok(None)
    }
    fn kill(&mut self) {
        let mut s = self.world.get();
        s.killed += 1;
        s.ended = true;
        drop(s);
        self.world.poke();
    }
}

struct FakeInput {
    world: World,
    kind: Kind,
}

impl Write for FakeInput {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let mut s = self.world.get();
        if self.kind == Kind::NeverReads {
            s.writes_blocked += 1;
            drop(s);
            self.world.poke();
            // Blocks until the icon is killed (its pipe then breaks).
            let mut s = self.world.get();
            while !s.ended {
                s = self.world.0.1.wait(s).unwrap();
            }
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if s.ended {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        s.got.extend_from_slice(b);
        drop(s);
        self.world.poke();
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for FakeInput {
    fn drop(&mut self) {
        let mut s = self.world.get();
        s.input_closed = true;
        // The real icon ends at the end of its input.
        if self.kind == Kind::Reads {
            s.ended = true;
        }
        drop(s);
        self.world.poke();
    }
}

struct FakeStart {
    world: World,
    kind: Kind,
    fails: bool,
}

impl Start for FakeStart {
    type Child = FakeChild;
    type Input = FakeInput;
    fn start(&mut self) -> io::Result<(FakeChild, FakeInput)> {
        let mut s = self.world.get();
        s.started += 1;
        if self.fails {
            return Err(io::Error::other("no such program"));
        }
        s.ended = matches!(self.kind, Kind::EndsAt(_));
        s.input_closed = false;
        drop(s);
        self.world.poke();
        Ok((
            FakeChild {
                world: self.world.clone(),
                kind: self.kind,
            },
            FakeInput {
                world: self.world.clone(),
                kind: self.kind,
            },
        ))
    }
}

fn keeper(kind: Kind, fails: bool) -> (World, Keeper) {
    let world = World::new();
    let k = Keeper::new(FakeStart {
        world: world.clone(),
        kind,
        fails,
    })
    .unwrap();
    (world, k)
}

/// Beats, as the sharing loop sends them, never take long whatever the icon
/// does.
fn beats_never_wait() {
    let t = Instant::now();
    for i in 0..10_000 {
        beat(if i % 2 == 0 { Beat::On } else { Beat::Starting });
    }
    assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
}

#[test]
fn the_icon_gets_the_loops_beats_and_ends_at_the_end_of_its_input() {
    let _t = turn();
    let (world, k) = keeper(Kind::Reads, false);
    world.wait_until("a start", |s| s.started == 1);
    // The keeper makes up nothing: no beat from the loop, no line.
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(world.get().got, b"");
    // A beat reaches the icon (the channel may still be being set up).
    let until = Instant::now() + Duration::from_secs(10);
    while world.get().got.is_empty() {
        assert!(Instant::now() < until);
        beat(Beat::On);
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(world.get().got.starts_with(b"on\n"));
    let t = Instant::now();
    k.stop();
    assert!(
        t.elapsed() < Duration::from_secs(1),
        "an icon that reads ends at once"
    );
    let s = world.get();
    assert!(s.input_closed);
    assert_eq!(s.killed, 0);
}

#[test]
fn an_icon_that_hangs_is_ended_by_force_after_three_seconds() {
    let _t = turn();
    let (world, k) = keeper(Kind::Hangs, false);
    world.wait_until("a start", |s| s.started == 1);
    beats_never_wait();
    let t = Instant::now();
    k.stop();
    let took = t.elapsed();
    assert!(took >= Duration::from_millis(2_800), "{took:?}");
    assert!(took < END_WAIT + Duration::from_secs(2), "{took:?}");
    let s = world.get();
    assert!(s.input_closed, "its input was closed first");
    assert_eq!(s.killed, 1);
}

#[test]
fn an_icon_that_never_reads_slows_nothing_and_is_ended() {
    let _t = turn();
    let (world, k) = keeper(Kind::NeverReads, false);
    world.wait_until("a start", |s| s.started == 1);
    // The writer gets stuck on the first line; beats after it are dropped.
    let until = Instant::now() + Duration::from_secs(10);
    while world.get().writes_blocked == 0 {
        assert!(Instant::now() < until);
        beat(Beat::On);
        std::thread::sleep(Duration::from_millis(20));
    }
    beats_never_wait();
    let t = Instant::now();
    k.stop();
    assert!(t.elapsed() < END_WAIT + Duration::from_secs(2));
    assert_eq!(world.get().killed, 1);
}

#[test]
fn an_icon_that_crashes_at_once_is_started_again_three_times_then_left() {
    let _t = turn();
    let (world, k) = keeper(Kind::EndsAt(101), false);
    world.wait_until("four starts", |s| s.started == 4);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(world.get().started, 4, "1 start and 3 restarts, no more");
    beats_never_wait();
    let t = Instant::now();
    k.stop();
    assert!(t.elapsed() < Duration::from_secs(1));
}

#[test]
fn an_icon_that_cant_be_started_counts_like_a_crash() {
    let _t = turn();
    let (world, k) = keeper(Kind::Reads, true);
    world.wait_until("four tries", |s| s.started == 4);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(world.get().started, 4);
    beats_never_wait();
    k.stop();
}

#[test]
fn a_clean_end_and_a_held_lock_are_not_restarted() {
    let _t = turn();
    for code in [0, 3] {
        let (world, k) = keeper(Kind::EndsAt(code), false);
        world.wait_until("a start", |s| s.started == 1);
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(world.get().started, 1, "code {code}");
        k.stop();
    }
}

#[test]
fn beats_without_an_icon_go_nowhere_and_never_wait() {
    let _t = turn();
    set_beats(None);
    beats_never_wait();
}

#[test]
fn the_icon_gets_only_the_allowed_variables() {
    let o = |s: &str| OsString::from(s);
    let vars = vec![
        (o("SystemRoot"), o(r"C:\Windows")),
        (o("SYSTEMROOT"), o(r"C:\Windows")),
        (o("USERPROFILE"), o(r"C:\Users\a")),
        (o("Path"), o(r"C:\x")),
        (o("BATONLY_STARTER_KEY"), o("secret")),
        (o("OPENAI_API_KEY"), o("secret")),
        (o("TEMP"), o(r"C:\t")),
    ];
    let names: Vec<String> = icon_env(vars)
        .into_iter()
        .map(|(k, _)| k.into_string().unwrap())
        .collect();
    assert_eq!(names, ["SystemRoot", "SYSTEMROOT", "USERPROFILE", "TEMP"]);
}

#[test]
fn the_installer_ends_only_this_accounts_icons() {
    let me = "S-1-5-21-1-2-3-1001";
    assert!(is_own_icon("batonly-sharing.exe", Some(me), me));
    assert!(is_own_icon(
        "BATONLY-SHARING.EXE",
        Some("s-1-5-21-1-2-3-1001"),
        me
    ));
    assert!(
        !is_own_icon("batonly-sharing.exe", Some("S-1-5-21-1-2-3-1002"), me),
        "another account's"
    );
    assert!(
        !is_own_icon("batonly-sharing.exe", None, me),
        "an owner that can't be read"
    );
    assert!(!is_own_icon("batonly-connectorw.exe", Some(me), me));
    assert!(
        !is_own_icon("batonly-sharing.exe", Some(""), ""),
        "an account that can't be read"
    );
}

#[test]
fn it_starts_only_in_a_desktop_session_with_the_icon_beside() {
    assert!(should_start(Some(1), true));
    assert!(should_start(Some(7), true));
    assert!(
        !should_start(Some(0), true),
        "session 0: services, no desktop"
    );
    assert!(!should_start(None, true), "can't tell: no");
    assert!(!should_start(Some(1), false), "no icon program");
}

#[test]
fn the_rule_and_the_numbers_are_the_icons() {
    use batonly_sharing_icon::restart as icon;
    assert_eq!(HEARTBEAT, batonly_sharing_icon::state::HEARTBEAT);
    assert_eq!(MAX_RESTARTS, icon::MAX_RESTARTS);
    assert_eq!(RESTART_WINDOW, icon::WINDOW);
    assert_eq!(EXIT_HELD, i32::from(batonly_sharing_icon::lock::EXIT_HELD));
    // The same answers on the same ends.
    let mut ours = Restarts::default();
    let mut theirs = icon::Restarts::default();
    let t = Instant::now();
    let ends = [
        (Some(101), 0),
        (None, 1),
        (Some(0), 2),
        (Some(3), 3),
        (Some(-1), 4),
        (None, 5),
        (Some(2), 11),
        (None, 13),
    ];
    for (code, min) in ends {
        let now = t + Duration::from_secs(60 * min);
        let a = ours.after(code.map_or(Ended::Killed, Ended::Code), now);
        let b = theirs.after(code.map_or(icon::Ended::Killed, icon::Ended::Code), now);
        let b = match b {
            icon::Next::Restart => Next::Restart,
            icon::Next::Leave => Next::Leave,
            icon::Next::GiveUp => Next::GiveUp,
        };
        assert_eq!(a, b, "{code:?} at {min} min");
    }
}

#[test]
fn the_lines_are_the_icons_words() {
    assert_eq!(Beat::On.line(), b"on\n");
    assert_eq!(Beat::Starting.line(), b"starting\n");
    for b in [Beat::On, Beat::Starting] {
        let text = std::str::from_utf8(b.line()).unwrap().trim_end();
        let line = batonly_sharing_icon::state::Line::Text(text.as_bytes().to_vec());
        assert_ne!(
            batonly_sharing_icon::state::parse(&line),
            batonly_sharing_icon::state::Sharing::CantTell
        );
    }
}

#[test]
fn after_giving_up_it_tries_again_once_the_oldest_restart_is_ten_minutes_old() {
    let mut r = Restarts::default();
    let t = Instant::now();
    assert_eq!(r.free_at(), None);
    for i in 0..3 {
        assert_eq!(
            r.after(Ended::Killed, t + Duration::from_secs(i)),
            Next::Restart
        );
    }
    assert_eq!(
        r.after(Ended::Killed, t + Duration::from_secs(5)),
        Next::GiveUp
    );
    assert_eq!(r.free_at(), Some(t + RESTART_WINDOW));
    assert_eq!(r.after(Ended::Killed, t + RESTART_WINDOW), Next::Restart);
}

#[test]
fn the_sharing_loops_close_ends_the_icon_without_waiting_for_the_keepers_end() {
    let _t = turn();
    let (world, k) = keeper(Kind::Hangs, false);
    world.wait_until("a start", |s| s.started == 1);
    let t = Instant::now();
    close();
    // Far below END_WAIT (3 s), which a close that waited would take; 1 s,
    // not less, for a busy runner (a Windows thread may be descheduled for
    // a tick or more).
    assert!(t.elapsed() < Duration::from_secs(1), "close never waits");
    world.wait_until("its input closed and then a kill", |s| {
        s.input_closed && s.killed == 1
    });
    assert!(t.elapsed() < END_WAIT + Duration::from_secs(2));
    // The keeper has nothing left to do.
    let t = Instant::now();
    k.stop();
    assert!(t.elapsed() < Duration::from_secs(1));
    assert_eq!(world.get().started, 1, "not started again");
}
