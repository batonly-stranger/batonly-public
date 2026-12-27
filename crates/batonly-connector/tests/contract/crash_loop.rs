//! A runtime that keeps crashing must fail the contract test within a few
//! minutes with its own last log lines, never leave it waiting.
//!
//! [`CrashLoop`] counts the start line a runtime writes to its log each
//! time it starts and fails when more than [`MAX_STARTS`] fall within
//! [`WINDOW`]. A start is dated when the harness first reads it (the line
//! has no time of its own). Two kinds of reader see the watched log
//! ([`check_watched`]): every [`super::Stages::run`] stage checks it once a
//! second for as long as the stage runs, whatever it waits on, and the
//! harness's shared waits and the gateway's start check it on each poll
//! (0.2-2 s). A good OpenClaw run starts its gateway 7 times in about 30
//! minutes (the test's own restarts and config changes), at least 40 s
//! apart (train 138, 15 Dec), so 5 starts in 2 minutes is a loop.

use std::collections::VecDeque;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// The line an OpenClaw gateway writes each time it starts: the harness's
/// own start, a restart it asks for (a config change, the restart stage),
/// or a restart after a crash. `contract_openclaw` checks that the pinned
/// release still writes it, so a changed line can't switch the check off.
pub const OPENCLAW_START: &str = "[gateway] startup phase: entry.run-main-import starting";
/// More starts than this within [`WINDOW`] is a crash loop.
pub const MAX_STARTS: usize = 4;
/// See [`MAX_STARTS`].
pub const WINDOW: Duration = Duration::from_secs(120);
/// How many of the log's last lines the failure shows.
pub const TAIL_LINES: usize = 40;

/// Counts a runtime's starts in its log; see the module.
pub struct CrashLoop {
    log: PathBuf,
    start_line: &'static str,
    /// Bytes of the log already read.
    pos: u64,
    /// The last line read, while it has no newline yet.
    partial: Vec<u8>,
    starts: VecDeque<Instant>,
}

impl CrashLoop {
    /// Counts the starts written to `log` from now on: what it already
    /// holds is history, not a loop.
    pub fn new(log: impl Into<PathBuf>, start_line: &'static str) -> Self {
        let log = log.into();
        let pos = std::fs::metadata(&log).map_or(0, |m| m.len());
        Self {
            log,
            start_line,
            pos,
            partial: Vec::new(),
            starts: VecDeque::new(),
        }
    }

    pub fn log(&self) -> &Path {
        &self.log
    }

    /// Read what the log gained: `Err` with its last lines when the runtime
    /// is in a crash loop. A log that can't be read changes nothing.
    pub fn check(&mut self) -> Result<(), String> {
        let Some(new) = self.read_new() else {
            return Ok(());
        };
        match self.observe(new, Instant::now()) {
            Ok(()) => Ok(()),
            Err(n) => {
                let text = std::fs::read(&self.log)
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                    .unwrap_or_default();
                Err(format!(
                    "crash loop: the runtime started {n} times within {}s (more than {MAX_STARTS}); \
                     last {TAIL_LINES} lines of {}, newest first:\n{}",
                    WINDOW.as_secs(),
                    self.log.display(),
                    tail(&text, TAIL_LINES)
                ))
            }
        }
    }

    /// The start lines among the whole lines appended since the last read,
    /// or `None` when the log can't be read (nothing is changed then). A
    /// log shorter than what was read is a new file: its starts count from
    /// its beginning and the old file's are forgotten.
    fn read_new(&mut self) -> Option<usize> {
        let mut f = std::fs::File::open(&self.log).ok()?;
        let len = f.metadata().ok()?.len();
        if len < self.pos {
            self.pos = 0;
            self.partial.clear();
            self.starts.clear();
        }
        f.seek(SeekFrom::Start(self.pos)).ok()?;
        let mut buf = Vec::new();
        f.take(len - self.pos).read_to_end(&mut buf).ok()?;
        self.pos += buf.len() as u64;
        self.partial.extend_from_slice(&buf);
        let whole = self
            .partial
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |i| i + 1);
        let lines: Vec<u8> = self.partial.drain(..whole).collect();
        Some(
            String::from_utf8_lossy(&lines)
                .lines()
                .filter(|l| l.contains(self.start_line))
                .count(),
        )
    }

    /// `new` starts were read at `now`: date them `now`, forget those older
    /// than [`WINDOW`], and `Err(starts)` when more than [`MAX_STARTS`] are
    /// left.
    pub fn observe(&mut self, new: usize, now: Instant) -> Result<(), usize> {
        self.starts.extend(std::iter::repeat_n(now, new));
        while self
            .starts
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) > WINDOW)
        {
            self.starts.pop_front();
        }
        if self.starts.len() > MAX_STARTS {
            Err(self.starts.len())
        } else {
            Ok(())
        }
    }
}

/// The last `n` lines of `text`, newest first (the report keeps a note's
/// first 2000 characters, the breakage issue its first 400), each cut to
/// 400 characters.
pub fn tail(text: &str, n: usize) -> String {
    text.lines()
        .rev()
        .take(n)
        .map(|l| l.chars().take(400).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n")
}

/// The runtime log a thread's waits check (one at a time per thread: each
/// shard of a suite runs on its own thread with its own runtime).
pub struct Watched(Mutex<Option<CrashLoop>>);

impl Watched {
    pub const fn new() -> Self {
        Self(Mutex::new(None))
    }

    /// Check `log` from now on. Watching the same log again (a restart the
    /// test asks for) keeps its count; another log starts afresh.
    pub fn watch(&self, log: &Path, start_line: &'static str) {
        let mut w = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if w.as_ref().is_none_or(|c| c.log() != log) {
            *w = Some(CrashLoop::new(log, start_line));
        }
    }

    /// The watched log's [`CrashLoop::check`]; `Ok` when none is watched.
    pub fn check(&self) -> Result<(), String> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
            .map_or(Ok(()), CrashLoop::check)
    }
}

thread_local! {
    /// Per thread: a test's stages are polled on the thread that runs its
    /// runtime's `block_on`, so each shard sees only its own gateway.
    static WATCHED: Watched = const { Watched::new() };
}

/// Check `log` in this thread's stages and shared waits from now on; see
/// [`Watched::watch`].
pub fn watch(log: &Path, start_line: &'static str) {
    WATCHED.with(|w| w.watch(log, start_line));
}

/// This thread's watched log's check, for a stage's watcher.
pub fn check() -> Result<(), String> {
    WATCHED.with(Watched::check)
}

/// Panic (fail the stage) when the watched runtime is in a crash loop; a
/// no-op when no log is watched.
pub fn check_watched() {
    if let Err(e) = check() {
        panic!("{e}");
    }
}

#[cfg(test)]
fn start_lines(n: usize, tag: &str) -> String {
    (0..n)
        .map(|i| format!("{OPENCLAW_START} total=150ms\n[gateway] fatal: {tag} {i}\n"))
        .collect::<Vec<_>>()
        .concat()
}

#[cfg(test)]
fn append(log: &Path, text: &str) {
    use std::io::Write as _;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)
        .unwrap();
    f.write_all(text.as_bytes()).unwrap();
}

#[test]
fn a_good_run_is_not_a_loop() {
    // Train 138's main sandbox: starts at these seconds from the first.
    let t0 = Instant::now();
    let mut c = CrashLoop::new("unused", OPENCLAW_START);
    for s in [0u64, 395, 763, 907, 990, 1542, 1582] {
        assert_eq!(c.observe(1, t0 + Duration::from_secs(s)), Ok(()));
    }
    // Four quick restarts are still not a loop.
    let mut c = CrashLoop::new("unused", OPENCLAW_START);
    for i in 1..=MAX_STARTS {
        assert_eq!(
            c.observe(1, t0 + Duration::from_secs(i as u64 * 10)),
            Ok(())
        );
    }
}

#[test]
fn five_starts_in_two_minutes_are_a_loop() {
    let t0 = Instant::now();
    let mut c = CrashLoop::new("unused", OPENCLAW_START);
    for i in 1..=MAX_STARTS {
        assert_eq!(
            c.observe(1, t0 + Duration::from_secs(i as u64 * 20)),
            Ok(())
        );
    }
    assert_eq!(c.observe(1, t0 + Duration::from_secs(110)), Err(5));
    // Starts that fall out of the window stop counting.
    let mut c = CrashLoop::new("unused", OPENCLAW_START);
    for i in 1..=MAX_STARTS {
        assert_eq!(
            c.observe(1, t0 + Duration::from_secs(i as u64 * 40)),
            Ok(())
        );
    }
    assert_eq!(c.observe(1, t0 + Duration::from_secs(200)), Ok(()));
}

#[test]
fn the_failure_shows_the_logs_last_lines_newest_first() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("gateway.log");
    let mut c = CrashLoop::new(&log, OPENCLAW_START);
    // No log yet is no start; four starts read at once are not a loop.
    assert_eq!(c.check(), Ok(()));
    append(&log, &start_lines(4, "boom"));
    assert_eq!(c.check(), Ok(()));
    append(&log, &start_lines(1, "last"));
    let e = c.check().unwrap_err();
    assert!(
        e.starts_with("crash loop: the runtime started 5 times"),
        "{e}"
    );
    let lines: Vec<&str> = e.lines().collect();
    assert_eq!(lines[1], "[gateway] fatal: last 0", "{e}");
    assert_eq!(
        lines.last(),
        Some(&format!("{OPENCLAW_START} total=150ms").as_str())
    );
}

#[test]
fn only_starts_written_while_watched_count() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("gateway.log");
    // A long healthy log already there is history.
    append(&log, &start_lines(9, "earlier"));
    let mut c = CrashLoop::new(&log, OPENCLAW_START);
    assert_eq!(c.check(), Ok(()));
    // A read that fails (the log moved away) changes nothing, and the
    // log's starts are not counted again once it is back.
    let moved = dir.path().join("moved.log");
    std::fs::rename(&log, &moved).unwrap();
    assert_eq!(c.check(), Ok(()));
    std::fs::rename(&moved, &log).unwrap();
    assert_eq!(c.check(), Ok(()));
    assert!(c.starts.is_empty());
    // A start line still being written counts once its line is whole.
    append(&log, "[gateway] startup phase: entry.run-main");
    assert_eq!(c.check(), Ok(()));
    assert!(c.starts.is_empty());
    append(&log, "-import starting total=1ms\n");
    assert_eq!(c.check(), Ok(()));
    assert_eq!(c.starts.len(), 1);
    // A new, shorter file counts its own starts and forgets the old ones.
    std::fs::write(&log, start_lines(2, "fresh")).unwrap();
    assert_eq!(c.check(), Ok(()));
    assert_eq!(c.starts.len(), 2);
}

#[test]
fn watching_the_same_log_keeps_its_count() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (dir.path().join("a.log"), dir.path().join("b.log"));
    let w = Watched::new();
    assert_eq!(w.check(), Ok(()), "nothing watched");
    w.watch(&a, OPENCLAW_START);
    append(&a, &start_lines(3, "a"));
    assert_eq!(w.check(), Ok(()));
    // The test restarts the gateway on the same log: still 3, then 5.
    w.watch(&a, OPENCLAW_START);
    append(&a, &start_lines(2, "a again"));
    assert!(w.check().unwrap_err().contains("started 5 times"));
    // Another sandbox's log starts afresh.
    w.watch(&b, OPENCLAW_START);
    append(&b, &start_lines(1, "b"));
    assert_eq!(w.check(), Ok(()));
}

/// The dry run: a stand-in gateway that crashes and restarts every 0.2 s
/// (it writes the start line and a crash line) under a wait that would
/// otherwise wait 10 minutes; the wait fails within seconds with the
/// stand-in's last lines.
#[cfg(unix)]
#[tokio::test]
async fn a_wait_on_a_crash_looping_runtime_fails_within_seconds() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("gateway.log");
    let script = format!(
        "i=0; while :; do i=$((i+1)); echo '{OPENCLAW_START} total=150ms'; \
         echo \"[gateway] fatal: stand-in crash $i\"; sleep 0.2; done >> '{}'",
        log.display()
    );
    let mut child = std::process::Command::new("sh")
        .args(["-c", &script])
        .spawn()
        .unwrap();
    let mut c = CrashLoop::new(&log, OPENCLAW_START);
    let t0 = Instant::now();
    let within = Duration::from_secs(600);
    let r = loop {
        if let Err(e) = c.check() {
            break Err(e);
        }
        if t0.elapsed() >= within {
            break Ok(());
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    let _ = child.kill();
    let _ = child.wait();
    let e = r.expect_err("the wait must fail on the crash loop");
    assert!(
        t0.elapsed() < Duration::from_secs(10),
        "took {:?}",
        t0.elapsed()
    );
    assert!(e.contains("stand-in crash"), "{e}");
}
