//! Keep A's computer awake while a Mode 3 turn runs (`docs/protocol/mode3.md`
//! § 5.1, #20).
//!
//! Tools run on A in Mode 3, so a turn can't progress while A's machine
//! sleeps. While at least one Mode 3 turn runs, the app holds one no-idle-sleep
//! power assertion through [`KeepAwake`]; every running task takes a
//! [`KeepAwakeGuard`], and the assertion goes when the last guard drops.
//!
//! # Per platform
//!
//! | Platform | Assertion | Released if the app crashes |
//! |---|---|---|
//! | macOS | `PreventUserIdleSystemSleep` (`IOPMAssertionCreateWithName`), named with the reason; `pmset -g assertions` shows it | yes: `powerd` drops a dead process's assertions |
//! | Windows | `SetThreadExecutionState(ES_CONTINUOUS \| ES_SYSTEM_REQUIRED)` on a thread of ours that lives as long as the assertion; `powercfg /requests` shows it | yes: the state belongs to the thread |
//! | Linux | `systemd-inhibit --what=idle:sleep --mode=block` running `cat` on a pipe from us | yes: the pipe closes, `cat` ends, the inhibitor goes |
//! | elsewhere, or Linux without `systemd-inhibit` | none: [`Support::Unsupported`] | n/a |
//!
//! On macOS and Windows the assertion doesn't stop sleep on lid close or a
//! manual sleep. On Linux the `sleep` block lock also holds off a manual
//! suspend (where logind lets a user take one; lid close is configured
//! separately), so the Linux UI text should say that suspending waits until
//! the Mode 3 task ends.
//!
//! ## Open risk: Windows Modern Standby
//!
//! On a Modern Standby (S0 Low Power Idle) machine, Windows may enter standby
//! when the display turns off for idleness even with `ES_SYSTEM_REQUIRED` set.
//! Checked on a Windows 11 Modern Standby device (`powercfg /a`: "Standby (S0
//! Low Power Idle)" is the only standby), but not whether the request holds
//! standby off: that needs a display timeout on the current power source and
//! admin rights for `powercfg /requests`. Alternatives for the Windows profile
//! work: `keepawake`'s `display(true)` (`ES_DISPLAY_REQUIRED`, keeps the screen
//! on, which Modern Standby honours), or `PowerSetRequest`
//! (`PowerRequestExecutionRequired`), which needs `unsafe` or a crate wrapping it.
//!
//! # What the UI shows
//!
//! - **Held** ([`State::Held`]): a Mode 3 turn runs and the assertion is in
//!   place. Show "Mode 3 task running: keep this computer awake and on power".
//! - **Not held** ([`State::NotHeld`]): no Mode 3 turn runs; nothing to show.
//!   Also the state after [`KeepAwake::acquire`] failed on a supported
//!   platform ([`Error::Failed`]), or after the assertion died on its own
//!   (Linux: `systemd-inhibit` ended): the task may still run, but the UI
//!   should say the computer may sleep during it. A later
//!   [`KeepAwake::acquire`] takes a new assertion.
//! - **Unsupported** ([`State::Unsupported`], from [`Support::Unsupported`]):
//!   this platform can't hold an assertion. Before a Mode 3 task, tell A to
//!   keep the computer awake themselves.
//! - **On battery** ([`on_battery`] is `Some(true)`): ask A to confirm before
//!   starting a Mode 3 task. `None` means unknown: don't ask.
//!
//! # Blocking
//!
//! [`KeepAwake::state`] and dropping a guard take a lock only briefly. The
//! first [`KeepAwake::acquire`] starts a thread (macOS, Windows) or a process
//! it watches for 300 ms (Linux); other `acquire` calls wait for it, but
//! `state` and guard drops don't. From async code, call `acquire` (and
//! [`on_battery`]) on `spawn_blocking`: on Linux one `acquire` blocks for
//! 300 ms, and concurrent ones queue behind it. [`on_battery`] runs `pmset` on
//! macOS (at most 2 s).

use std::fmt;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

/// The reason the app gives the OS while a Mode 3 turn runs.
pub const MODE3_REASON: &str = "Batonly: Mode 3 task running";

/// What this platform can do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Support {
    /// A no-idle-sleep assertion can be held.
    Supported,
    /// It can't; the string says why, for logs and the UI's detail text.
    Unsupported(String),
}

/// Whether the assertion is in place right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// At least one guard is alive and the assertion is held.
    Held,
    /// No assertion is held (no guard, acquiring it failed, or it died).
    NotHeld,
    /// This platform can't hold one.
    Unsupported,
}

/// Why [`KeepAwake::acquire`] failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("keeping the computer awake is not supported here: {0}")]
    Unsupported(String),
    #[error("could not keep the computer awake: {0}")]
    Failed(String),
}

/// A held OS assertion; dropping it releases the assertion. Dropping must
/// not block for long.
pub trait Assertion: Send {
    /// Whether the assertion still holds (Linux: `systemd-inhibit` is still
    /// running). Called under a lock: must be quick.
    fn is_alive(&mut self) -> bool;
}

/// How assertions are made: the real platform, or a fake in tests.
pub trait Backend: Send + Sync {
    /// What this backend can do.
    fn support(&self) -> Support;
    /// Takes a new assertion, named `reason` where the OS shows one.
    ///
    /// # Errors
    /// [`Error::Unsupported`] or [`Error::Failed`].
    fn hold(&self, reason: &str) -> Result<Box<dyn Assertion>, Error>;
}

struct Inner {
    backend: Box<dyn Backend>,
    shared: Mutex<Shared>,
    /// Signalled when `busy` clears.
    idle: Condvar,
}

#[derive(Default)]
struct Shared {
    guards: usize,
    assertion: Option<Box<dyn Assertion>>,
    /// An assertion is being made or released outside the lock; `acquire`
    /// waits, so at most one live assertion exists at a time. (A dead one,
    /// found by `state`, may still be dropping while a new one is made: it
    /// holds nothing.)
    busy: bool,
}

/// One shared no-idle-sleep assertion, reference-counted across Mode 3 tasks.
///
/// Cheap to clone; clones share the assertion. Make one per app with
/// [`KeepAwake::system`].
#[derive(Clone)]
pub struct KeepAwake {
    inner: Arc<Inner>,
}

impl fmt::Debug for KeepAwake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // One snapshot, and no side effects (`state` may drop a dead assertion).
        let shared = self.lock();
        f.debug_struct("KeepAwake")
            .field("assertion", &shared.assertion.is_some())
            .field("busy", &shared.busy)
            .field("guards", &shared.guards)
            .finish()
    }
}

/// Clears `busy` and wakes waiters when dropped, panics included.
struct Busy<'a>(&'a Inner);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        lock(self.0).busy = false;
        self.0.idle.notify_all();
    }
}

fn lock(inner: &Inner) -> MutexGuard<'_, Shared> {
    inner.shared.lock().unwrap_or_else(PoisonError::into_inner)
}

impl KeepAwake {
    /// The real platform's assertion.
    #[must_use]
    pub fn system() -> Self {
        Self::with_backend(Box::new(sys::System))
    }

    /// A custom backend (tests, or a UI preview).
    #[must_use]
    pub fn with_backend(backend: Box<dyn Backend>) -> Self {
        Self {
            inner: Arc::new(Inner {
                backend,
                shared: Mutex::new(Shared::default()),
                idle: Condvar::new(),
            }),
        }
    }

    /// What this platform can do.
    #[must_use]
    pub fn support(&self) -> Support {
        self.inner.backend.support()
    }

    /// Whether the assertion is held now. Never waits for an `acquire` in
    /// progress (that reads as not held yet).
    #[must_use]
    pub fn state(&self) -> State {
        if self.held_alive() {
            State::Held
        } else if matches!(self.support(), Support::Unsupported(_)) {
            State::Unsupported
        } else {
            State::NotHeld
        }
    }

    /// Whether a live assertion is held; drops a dead one so the next
    /// `acquire` makes a new one.
    fn held_alive(&self) -> bool {
        let dead = {
            let mut shared = self.lock();
            match shared.assertion.as_mut().map(|a| a.is_alive()) {
                None => return false,
                Some(true) => return true,
                Some(false) => shared.assertion.take(),
            }
        };
        drop(dead);
        false
    }

    /// Keeps the computer awake until the returned guard (and every other
    /// live guard) is dropped. The first guard takes the assertion with its
    /// `reason`; later ones share it. If the assertion died on its own, this
    /// takes a new one.
    ///
    /// Blocks: up to about 300 ms on Linux, longer while other `acquire`
    /// calls queue (see the module docs). From async code, call it on
    /// `spawn_blocking`.
    ///
    /// # Errors
    /// [`Error::Unsupported`] where no assertion is possible, or
    /// [`Error::Failed`] if the OS refused; no guard is counted then.
    pub fn acquire(&self, reason: &str) -> Result<KeepAwakeGuard, Error> {
        let mut shared = self.lock();
        loop {
            while shared.busy {
                shared = self
                    .inner
                    .idle
                    .wait(shared)
                    .unwrap_or_else(PoisonError::into_inner);
            }
            match shared.assertion.as_mut().map(|a| a.is_alive()) {
                Some(true) => {
                    shared.guards += 1;
                    return Ok(self.guard());
                }
                Some(false) => {
                    // Dead: release it outside the lock, then make a new one.
                    let dead = shared.assertion.take();
                    shared.busy = true;
                    drop(shared);
                    let busy = Busy(&self.inner);
                    drop(dead);
                    drop(busy);
                    shared = self.lock();
                }
                None => break,
            }
        }
        shared.busy = true;
        drop(shared);
        let busy = Busy(&self.inner);
        let made = self.inner.backend.hold(reason)?;
        let mut shared = self.lock();
        shared.assertion = Some(made);
        shared.guards += 1;
        drop(shared);
        drop(busy);
        Ok(self.guard())
    }

    fn guard(&self) -> KeepAwakeGuard {
        KeepAwakeGuard {
            owner: self.clone(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Shared> {
        lock(&self.inner)
    }
}

/// Keeps the assertion alive; dropping the last one releases it.
#[must_use = "the assertion is released when the guard is dropped"]
pub struct KeepAwakeGuard {
    owner: KeepAwake,
}

impl fmt::Debug for KeepAwakeGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeepAwakeGuard").finish_non_exhaustive()
    }
}

impl Drop for KeepAwakeGuard {
    fn drop(&mut self) {
        let inner = &self.owner.inner;
        let released = {
            let mut shared = lock(inner);
            shared.guards = shared.guards.saturating_sub(1);
            if shared.guards > 0 || shared.assertion.is_none() {
                return;
            }
            // Released outside the lock, with `busy` set so no new assertion
            // overlaps this one.
            shared.busy = true;
            shared.assertion.take()
        };
        let busy = Busy(inner);
        drop(released);
        drop(busy);
    }
}

/// Whether A's computer runs on battery now: `Some(true)` on battery (on
/// macOS also on a UPS), `Some(false)` on mains power or with no battery,
/// `None` if unknown. On Windows a UPS that reports its charge only as a
/// percentage isn't seen, so a desktop on a UPS reads `Some(false)`.
///
/// Blocks briefly (macOS runs `pmset`, at most 2 s); call it when A starts a
/// Mode 3 task.
#[must_use]
pub fn on_battery() -> Option<bool> {
    sys::on_battery()
}

/// `pmset -g batt`'s first line names the power source:
/// `Now drawing from 'Battery Power'`, `'UPS Power'` or `'AC Power'`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_pmset_batt(out: &str) -> Option<bool> {
    let line = out.lines().find(|l| l.contains("drawing from"))?;
    let source = line.split('\'').nth(1)?;
    Some(matches!(source, "Battery Power" | "UPS Power"))
}

/// Linux: `/sys/class/power_supply/<name>/{type,online,status}`. On battery
/// if no mains supply is online and a battery is discharging; on mains if a
/// mains supply is online or no battery exists; `None` if the directory
/// can't be read.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn power_supply_on_battery(dir: &std::path::Path) -> Option<bool> {
    let read = |p: std::path::PathBuf| {
        std::fs::read_to_string(p)
            .map(|s| s.trim().to_owned())
            .unwrap_or_default()
    };
    let mut mains_online = false;
    let mut battery = false;
    let mut discharging = false;
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let path = entry.path();
        match read(path.join("type")).as_str() {
            "Mains" | "USB" => mains_online |= read(path.join("online")) == "1",
            "Battery" => {
                // Peripherals (a mouse) report `scope` = Device; skip them.
                if read(path.join("scope")) == "Device" {
                    continue;
                }
                battery = true;
                discharging |= read(path.join("status")) == "Discharging";
            }
            _ => {}
        }
    }
    Some(battery && !mains_online && discharging)
}

/// The Linux inhibitor as a child process. Unix-wide so its tests run on
/// macOS too, with a stand-in for `systemd-inhibit`.
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod inhibit {
    use super::{Assertion, Backend, Error, Support};
    use std::ffi::OsStr;
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, ChildStderr, ChildStdin, Command, Stdio};
    use std::time::{Duration, Instant};

    const NOT_INSTALLED: &str = "systemd-inhibit is not installed";

    /// systemd-inhibit exits at once if logind refuses; this long to see it.
    pub(super) const WATCH: Duration = Duration::from_millis(300);

    fn executable(p: &Path) -> bool {
        p.metadata()
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    }

    /// The fixed places looked in before `$PATH`.
    const FIXED: [&str; 2] = ["/usr/bin/systemd-inhibit", "/bin/systemd-inhibit"];

    /// `systemd-inhibit` in `/usr/bin`, then `/bin`, then `path` (`$PATH`).
    pub(super) fn find(path: Option<&OsStr>) -> Option<PathBuf> {
        find_in(&FIXED, path)
    }

    /// [`find`] with the fixed places given, so tests can leave them out.
    pub(super) fn find_in(fixed: &[&str], path: Option<&OsStr>) -> Option<PathBuf> {
        let fixed = fixed.iter().map(PathBuf::from);
        let searched = path
            .map(|p| std::env::split_paths(p).collect::<Vec<_>>())
            .unwrap_or_default()
            .into_iter()
            .filter(|d| d.is_absolute())
            .map(|d| d.join("systemd-inhibit"));
        fixed.chain(searched).find(|p| executable(p))
    }

    /// `systemd-inhibit` from the system, found when needed.
    pub(super) struct System;

    impl Backend for System {
        fn support(&self) -> Support {
            if find(std::env::var_os("PATH").as_deref()).is_some() {
                Support::Supported
            } else {
                Support::Unsupported(NOT_INSTALLED.into())
            }
        }

        fn hold(&self, reason: &str) -> Result<Box<dyn Assertion>, Error> {
            let program = find(std::env::var_os("PATH").as_deref())
                .ok_or_else(|| Error::Unsupported(NOT_INSTALLED.into()))?;
            Inhibit {
                program,
                watch: WATCH,
            }
            .hold(reason)
        }
    }

    /// A given `systemd-inhibit` (or a stand-in in tests).
    pub(super) struct Inhibit {
        pub(super) program: PathBuf,
        /// How long to watch for an early exit (a refusal).
        pub(super) watch: Duration,
    }

    /// `systemd-inhibit … cat`, with `cat` reading a pipe from us: dropping
    /// the pipe (release, or our exit or crash) ends `cat`, and with it the
    /// inhibitor.
    struct ChildAssertion {
        child: Option<Child>,
        stdin: Option<ChildStdin>,
        /// Kept open: closing it would kill systemd-inhibit with SIGPIPE if
        /// it ever wrote to stderr. Never read.
        _stderr: Option<ChildStderr>,
    }

    impl Assertion for ChildAssertion {
        fn is_alive(&mut self) -> bool {
            self.child
                .as_mut()
                .is_some_and(|c| matches!(c.try_wait(), Ok(None)))
        }
    }

    impl Drop for ChildAssertion {
        fn drop(&mut self) {
            drop(self.stdin.take());
            let Some(mut child) = self.child.take() else {
                return;
            };
            // Reaped on a detached thread, so a release never blocks.
            let _ = std::thread::Builder::new()
                .name("batonly-keep-awake-reap".into())
                .spawn(move || {
                    let deadline = Instant::now() + Duration::from_secs(2);
                    while Instant::now() < deadline {
                        if !matches!(child.try_wait(), Ok(None)) {
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                });
        }
    }

    impl Backend for Inhibit {
        fn support(&self) -> Support {
            Support::Supported
        }

        fn hold(&self, reason: &str) -> Result<Box<dyn Assertion>, Error> {
            let why = format!("--why={reason}");
            let spawn = || {
                Command::new(&self.program)
                    .args([
                        "--no-ask-password",
                        "--what=idle:sleep",
                        "--who=Batonly",
                        &why,
                        "--mode=block",
                        "cat",
                    ])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .spawn()
            };
            // "Text file busy" (ETXTBSY) means the program file is still
            // open for writing somewhere, typically a just-written file
            // whose descriptor a concurrently forked process briefly holds.
            // It clears by itself; a few short retries ride it out.
            let mut tries = 0;
            let mut child = loop {
                match spawn() {
                    Err(e) if e.raw_os_error() == Some(26) && tries < 10 => {
                        tries += 1;
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    r => break r,
                }
            }
            .map_err(|e| Error::Failed(format!("starting systemd-inhibit: {e}")))?;
            let stdin = child.stdin.take();
            let deadline = Instant::now() + self.watch;
            while Instant::now() < deadline {
                if let Ok(Some(status)) = child.try_wait() {
                    let mut err = String::new();
                    if let Some(mut e) = child.stderr.take() {
                        let _ = e.read_to_string(&mut err);
                    }
                    return Err(Error::Failed(format!(
                        "systemd-inhibit exited ({status}): {}",
                        err.trim()
                    )));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            let stderr = child.stderr.take();
            Ok(Box::new(ChildAssertion {
                child: Some(child),
                stdin,
                _stderr: stderr,
            }))
        }
    }
}

#[cfg(any(target_os = "macos", windows))]
mod sys {
    use super::{Assertion, Backend, Error, Support};
    use std::sync::mpsc;
    use std::thread::JoinHandle;

    pub(super) struct System;

    /// The assertion lives on a thread of its own: Windows keeps the
    /// execution state per thread, so the thread that sets it must be the
    /// one that clears it, and it must outlive any task thread.
    struct ThreadAssertion {
        stop: Option<mpsc::Sender<()>>,
        thread: Option<JoinHandle<()>>,
    }

    impl Assertion for ThreadAssertion {
        fn is_alive(&mut self) -> bool {
            self.thread.as_ref().is_some_and(|t| !t.is_finished())
        }
    }

    impl Drop for ThreadAssertion {
        fn drop(&mut self) {
            // The thread releases the assertion and ends as soon as the
            // sender drops; the join is short.
            drop(self.stop.take());
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    impl Backend for System {
        fn support(&self) -> Support {
            Support::Supported
        }

        fn hold(&self, reason: &str) -> Result<Box<dyn Assertion>, Error> {
            let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<(), String>>(1);
            let (stop_tx, stop_rx) = mpsc::channel::<()>();
            let reason = reason.to_owned();
            let thread = std::thread::Builder::new()
                .name("batonly-keep-awake".into())
                .spawn(move || {
                    match keepawake::Builder::default()
                        .idle(true)
                        .reason(reason)
                        .app_name("Batonly")
                        .app_reverse_domain("ai.batonly.desktop")
                        .create()
                    {
                        Ok(awake) => {
                            let _ = ready_tx.send(Ok(()));
                            // Until the sender drops (release, or our exit).
                            let _ = stop_rx.recv();
                            drop(awake);
                        }
                        Err(e) => {
                            let _ = ready_tx.send(Err(e.to_string()));
                        }
                    }
                })
                .map_err(|e| Error::Failed(format!("starting the keep-awake thread: {e}")))?;
            let held = ThreadAssertion {
                stop: Some(stop_tx),
                thread: Some(thread),
            };
            match ready_rx.recv() {
                Ok(Ok(())) => Ok(Box::new(held)),
                Ok(Err(e)) => Err(Error::Failed(e)),
                Err(_) => Err(Error::Failed("the keep-awake thread ended".into())),
            }
        }
    }

    #[cfg(target_os = "macos")]
    pub(super) fn on_battery() -> Option<bool> {
        use std::io::Read;
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};

        let mut child = Command::new("/usr/bin/pmset")
            .args(["-g", "batt"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        // The output is a few lines: it fits the pipe, so waiting first is safe.
        let deadline = Instant::now() + Duration::from_secs(2);
        let status = loop {
            let waited = child.try_wait();
            if let Ok(Some(status)) = waited {
                break status;
            }
            if waited.is_err() || Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        if !status.success() {
            return None;
        }
        let mut out = String::new();
        child.stdout.take()?.read_to_string(&mut out).ok()?;
        super::parse_pmset_batt(&out)
    }

    #[cfg(windows)]
    pub(super) fn on_battery() -> Option<bool> {
        use starship_battery::State;

        let manager = starship_battery::Manager::new().ok()?;
        // Any battery known to be discharging answers "on battery". Without
        // one, a battery that couldn't be read or reports Unknown leaves the
        // answer unknown: the caller then asks, which is the safe side.
        let (mut unsure, mut on_battery) = (false, false);
        for battery in manager.batteries().ok()? {
            let Ok(battery) = battery else {
                unsure = true;
                continue;
            };
            match battery.state() {
                // starship-battery reports a critical battery as Empty before
                // Discharging; Charging comes first, so Empty isn't charging.
                State::Discharging | State::Empty => on_battery = true,
                State::Unknown => unsure = true,
                _ => {}
            }
        }
        if on_battery {
            Some(true)
        } else if unsure {
            None
        } else {
            Some(false)
        }
    }
}

#[cfg(target_os = "linux")]
mod sys {
    use std::path::Path;

    pub(super) use super::inhibit::System;

    pub(super) fn on_battery() -> Option<bool> {
        let dir = Path::new("/sys/class/power_supply");
        if !dir.is_dir() {
            return None;
        }
        super::power_supply_on_battery(dir)
    }
}

#[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
mod sys {
    use super::{Assertion, Backend, Error, Support};

    pub(super) struct System;

    const WHY: &str = "this operating system has no supported keep-awake";

    impl Backend for System {
        fn support(&self) -> Support {
            Support::Unsupported(WHY.into())
        }

        fn hold(&self, _reason: &str) -> Result<Box<dyn Assertion>, Error> {
            Err(Error::Unsupported(WHY.into()))
        }
    }

    pub(super) fn on_battery() -> Option<bool> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[derive(Default)]
    struct Counts {
        held: AtomicUsize,
        most_held: AtomicUsize,
        taken: AtomicUsize,
        dead: AtomicBool,
        reasons: Mutex<Vec<String>>,
    }

    struct Fake {
        counts: Arc<Counts>,
        fail: bool,
        panic: bool,
        support: Support,
    }

    struct FakeAssertion(Arc<Counts>);
    impl Assertion for FakeAssertion {
        fn is_alive(&mut self) -> bool {
            !self.0.dead.load(Ordering::SeqCst)
        }
    }
    impl Drop for FakeAssertion {
        fn drop(&mut self) {
            self.0.held.fetch_sub(1, Ordering::SeqCst);
        }
    }

    impl Backend for Fake {
        fn support(&self) -> Support {
            self.support.clone()
        }
        fn hold(&self, reason: &str) -> Result<Box<dyn Assertion>, Error> {
            if let Support::Unsupported(why) = &self.support {
                return Err(Error::Unsupported(why.clone()));
            }
            assert!(!self.panic, "backend panicked");
            if self.fail {
                return Err(Error::Failed("refused".into()));
            }
            let now = self.counts.held.fetch_add(1, Ordering::SeqCst) + 1;
            self.counts.most_held.fetch_max(now, Ordering::SeqCst);
            self.counts.taken.fetch_add(1, Ordering::SeqCst);
            self.counts.dead.store(false, Ordering::SeqCst);
            self.counts.reasons.lock().unwrap().push(reason.to_owned());
            // Widen the window in which a second assertion could appear.
            std::thread::yield_now();
            Ok(Box::new(FakeAssertion(self.counts.clone())))
        }
    }

    fn fake_with(fail: bool, panic: bool, support: Support) -> (KeepAwake, Arc<Counts>) {
        let counts = Arc::new(Counts::default());
        let awake = KeepAwake::with_backend(Box::new(Fake {
            counts: counts.clone(),
            fail,
            panic,
            support,
        }));
        (awake, counts)
    }

    fn fake(fail: bool, support: Support) -> (KeepAwake, Arc<Counts>) {
        fake_with(fail, false, support)
    }

    #[test]
    fn one_assertion_shared_by_guards_released_with_the_last() {
        let (awake, counts) = fake(false, Support::Supported);
        assert_eq!(awake.state(), State::NotHeld);
        let a = awake.acquire("first").unwrap();
        let b = awake.clone().acquire("second").unwrap();
        assert_eq!(counts.held.load(Ordering::SeqCst), 1);
        assert_eq!(counts.taken.load(Ordering::SeqCst), 1);
        assert_eq!(*counts.reasons.lock().unwrap(), ["first"]);
        assert_eq!(awake.state(), State::Held);
        drop(a);
        assert_eq!(counts.held.load(Ordering::SeqCst), 1);
        assert_eq!(awake.state(), State::Held);
        drop(b);
        assert_eq!(counts.held.load(Ordering::SeqCst), 0);
        assert_eq!(awake.state(), State::NotHeld);
    }

    #[test]
    fn a_new_guard_after_release_takes_a_new_assertion() {
        let (awake, counts) = fake(false, Support::Supported);
        drop(awake.acquire("one").unwrap());
        let g = awake.acquire("two").unwrap();
        assert_eq!(counts.taken.load(Ordering::SeqCst), 2);
        assert_eq!(counts.held.load(Ordering::SeqCst), 1);
        assert_eq!(*counts.reasons.lock().unwrap(), ["one", "two"]);
        drop(g);
        assert_eq!(counts.held.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_failed_acquire_counts_no_guard() {
        let (awake, counts) = fake(true, Support::Supported);
        assert_eq!(
            awake.acquire("x").unwrap_err(),
            Error::Failed("refused".into())
        );
        assert_eq!(awake.state(), State::NotHeld);
        assert_eq!(counts.held.load(Ordering::SeqCst), 0);
        assert_eq!(awake.lock().guards, 0);
        assert!(!awake.lock().busy);
    }

    #[test]
    fn a_panicking_backend_leaves_the_state_consistent() {
        let (awake, counts) = fake_with(false, true, Support::Supported);
        let other = awake.clone();
        let panicked = std::thread::spawn(move || other.acquire("x"))
            .join()
            .is_err();
        assert!(panicked);
        assert_eq!(awake.state(), State::NotHeld);
        assert_eq!(awake.lock().guards, 0);
        assert!(!awake.lock().busy);
        assert_eq!(counts.held.load(Ordering::SeqCst), 0);
        // Not wedged: another acquire returns (and panics again) instead of
        // waiting forever on `busy`.
        let other = awake.clone();
        assert!(
            std::thread::spawn(move || other.acquire("y"))
                .join()
                .is_err()
        );
    }

    #[test]
    fn a_dead_assertion_reads_not_held_and_is_replaced() {
        let (awake, counts) = fake(false, Support::Supported);
        let a = awake.acquire("one").unwrap();
        counts.dead.store(true, Ordering::SeqCst);
        assert_eq!(awake.state(), State::NotHeld);
        // `state` dropped the dead one.
        assert_eq!(counts.held.load(Ordering::SeqCst), 0);
        let b = awake.acquire("two").unwrap();
        assert_eq!(awake.state(), State::Held);
        assert_eq!(counts.taken.load(Ordering::SeqCst), 2);
        // A dead one found by `acquire` is replaced too.
        counts.dead.store(true, Ordering::SeqCst);
        let c = awake.acquire("three").unwrap();
        assert_eq!(counts.taken.load(Ordering::SeqCst), 3);
        assert_eq!(counts.held.load(Ordering::SeqCst), 1);
        drop((a, b));
        assert_eq!(awake.state(), State::Held);
        drop(c);
        assert_eq!(counts.held.load(Ordering::SeqCst), 0);
        assert_eq!(counts.most_held.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn unsupported_reports_unsupported() {
        let (awake, _) = fake(false, Support::Unsupported("nope".into()));
        assert_eq!(awake.state(), State::Unsupported);
        assert_eq!(
            awake.acquire("x").unwrap_err(),
            Error::Unsupported("nope".into())
        );
    }

    #[test]
    fn guards_from_many_threads_never_overlap_assertions() {
        let (awake, counts) = fake(false, Support::Supported);
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let awake = awake.clone();
                std::thread::spawn(move || {
                    for _ in 0..200 {
                        let g = awake.acquire("t").unwrap();
                        assert_eq!(awake.state(), State::Held);
                        drop(g);
                        let _ = awake.state();
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(counts.held.load(Ordering::SeqCst), 0);
        assert_eq!(counts.most_held.load(Ordering::SeqCst), 1);
        assert_eq!(awake.state(), State::NotHeld);
    }

    #[test]
    fn pmset_batt_source() {
        let battery = "Now drawing from 'Battery Power'\n -InternalBattery-0 (id=1)\t80%; discharging; 4:00 remaining present: true\n";
        let ac = "Now drawing from 'AC Power'\n -InternalBattery-0 (id=1)\t100%; charged; 0:00 remaining present: true\n";
        let desktop = "Now drawing from 'AC Power'\n";
        let ups = "Now drawing from 'UPS Power'\n";
        assert_eq!(parse_pmset_batt(battery), Some(true));
        assert_eq!(parse_pmset_batt(ups), Some(true));
        assert_eq!(parse_pmset_batt(ac), Some(false));
        assert_eq!(parse_pmset_batt(desktop), Some(false));
        assert_eq!(parse_pmset_batt(""), None);
    }

    #[test]
    fn linux_power_supply() {
        fn supply(dir: &std::path::Path, name: &str, files: &[(&str, &str)]) {
            let d = dir.join(name);
            std::fs::create_dir_all(&d).unwrap();
            for (f, v) in files {
                std::fs::write(d.join(f), format!("{v}\n")).unwrap();
            }
        }
        let t = tempfile::tempdir().unwrap();
        assert_eq!(power_supply_on_battery(t.path()), Some(false));
        supply(
            t.path(),
            "BAT0",
            &[("type", "Battery"), ("status", "Discharging")],
        );
        supply(t.path(), "AC", &[("type", "Mains"), ("online", "0")]);
        // A wireless mouse's battery doesn't count.
        supply(
            t.path(),
            "hid-mouse",
            &[("type", "Battery"), ("scope", "Device"), ("status", "Full")],
        );
        assert_eq!(power_supply_on_battery(t.path()), Some(true));
        supply(t.path(), "AC", &[("type", "Mains"), ("online", "1")]);
        assert_eq!(power_supply_on_battery(t.path()), Some(false));
    }

    /// The Linux inhibitor child, with a shell script standing in for
    /// `systemd-inhibit`.
    #[cfg(unix)]
    mod inhibitor {
        use super::super::inhibit::{Inhibit, WATCH, find_in};
        use super::super::*;
        use std::os::unix::fs::PermissionsExt;
        use std::path::{Path, PathBuf};
        use std::process::Command;
        use std::time::{Duration, Instant};

        fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
            let p = dir.join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        }

        fn running(pid: &str) -> bool {
            Command::new("kill")
                .args(["-0", pid])
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        }

        fn until(what: impl Fn() -> bool) -> bool {
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if what() {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            false
        }

        #[test]
        fn holds_until_released_then_the_child_ends() {
            let t = tempfile::tempdir().unwrap();
            let pidfile = t.path().join("pid");
            let args = t.path().join("args");
            let program = script(
                t.path(),
                "systemd-inhibit",
                &format!(
                    "echo \"$@\" > '{}'\necho $$ > '{}'\nexec cat",
                    args.display(),
                    pidfile.display()
                ),
            );
            let awake = KeepAwake::with_backend(Box::new(Inhibit {
                program,
                watch: WATCH,
            }));
            let g = awake.acquire("Batonly test").unwrap();
            assert_eq!(awake.state(), State::Held);
            // The stand-in may start slowly on a loaded machine.
            assert!(until(
                || std::fs::read_to_string(&pidfile).is_ok_and(|p| p.ends_with('\n'))
            ));
            let pid = std::fs::read_to_string(&pidfile).unwrap();
            let pid = pid.trim();
            assert!(running(pid));
            let args = std::fs::read_to_string(&args).unwrap();
            assert!(args.starts_with("--no-ask-password --what=idle:sleep --who=Batonly"));
            assert!(args.contains("--why=Batonly test --mode=block cat"));
            let started = Instant::now();
            drop(g);
            assert!(
                started.elapsed() < Duration::from_millis(500),
                "release blocked"
            );
            assert_eq!(awake.state(), State::NotHeld);
            assert!(until(|| !running(pid)), "child outlived its release");
        }

        #[test]
        fn an_early_exit_is_a_failure_with_its_message() {
            let t = tempfile::tempdir().unwrap();
            let program = script(
                t.path(),
                "systemd-inhibit",
                "echo 'Failed to inhibit: Access denied' >&2\nexit 1",
            );
            let awake = KeepAwake::with_backend(Box::new(Inhibit {
                program,
                // Long enough for a loaded test machine; it ends at the exit.
                watch: Duration::from_secs(10),
            }));
            match awake.acquire("x") {
                Err(Error::Failed(m)) => assert!(m.contains("Access denied"), "{m}"),
                other => panic!("{other:?}"),
            }
            assert_eq!(awake.state(), State::NotHeld);
            assert_eq!(awake.lock().guards, 0);
        }

        #[test]
        fn a_child_that_dies_later_reads_not_held() {
            let t = tempfile::tempdir().unwrap();
            let program = script(t.path(), "systemd-inhibit", "sleep 2\nexit 0");
            let awake = KeepAwake::with_backend(Box::new(Inhibit {
                program,
                watch: WATCH,
            }));
            let g = awake.acquire("x").unwrap();
            assert_eq!(awake.state(), State::Held);
            assert!(until(|| awake.state() == State::NotHeld));
            drop(g);
            assert_eq!(awake.state(), State::NotHeld);
        }

        #[test]
        fn find_needs_an_executable_and_an_absolute_path_entry() {
            // The fixed places are left out, so this runs the same on a
            // Linux host that has a real systemd-inhibit.
            let t = tempfile::tempdir().unwrap();
            let dir = t.path().join("bin");
            std::fs::create_dir(&dir).unwrap();
            let p = dir.join("systemd-inhibit");
            std::fs::write(&p, "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(find_in(&[], Some(dir.as_os_str())), None, "not executable");
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(find_in(&[], Some(dir.as_os_str())), Some(p));
            assert_eq!(
                find_in(&[], Some(std::ffi::OsStr::new("bin"))),
                None,
                "relative"
            );
            assert_eq!(find_in(&[], None), None);
        }
    }

    /// Real platform: `BATONLY_POWER_LIVE=1 cargo test -p batonly-client power::tests::live`.
    #[cfg(target_os = "macos")]
    mod live {
        use super::super::*;
        use std::process::Command;
        use std::time::{Duration, Instant};

        fn enabled() -> bool {
            std::env::var_os("BATONLY_POWER_LIVE").is_some_and(|v| v == "1")
        }

        /// Whether `pmset -g assertions` lists a no-idle-sleep assertion named `name`.
        fn listed(name: &str) -> bool {
            let out = Command::new("/usr/bin/pmset")
                .args(["-g", "assertions"])
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .any(|l| l.contains("PreventUserIdleSystemSleep") && l.contains(name))
        }

        fn eventually(want: bool, name: &str) -> bool {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if listed(name) == want {
                    return true;
                }
                if Instant::now() > deadline {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }

        #[test]
        fn live_assertion_held_and_released() {
            if !enabled() {
                return;
            }
            let name = format!("Batonly live test {}", std::process::id());
            let awake = KeepAwake::system();
            assert_eq!(awake.support(), Support::Supported);
            assert!(!listed(&name));
            let a = awake.acquire(&name).unwrap();
            let b = awake.acquire(&name).unwrap();
            assert_eq!(awake.state(), State::Held);
            assert!(eventually(true, &name), "assertion not listed while held");
            drop(a);
            assert!(listed(&name), "released while a guard is alive");
            drop(b);
            assert_eq!(awake.state(), State::NotHeld);
            assert!(
                eventually(false, &name),
                "assertion still listed after drop"
            );
            assert!(on_battery().is_some());
        }

        /// The child half of `live_assertion_dies_with_the_process`.
        #[test]
        fn live_child_holds() {
            let Some(name) = std::env::var_os("BATONLY_POWER_LIVE_CHILD") else {
                return;
            };
            let _g = KeepAwake::system()
                .acquire(&name.to_string_lossy())
                .unwrap();
            std::thread::sleep(Duration::from_secs(60));
        }

        #[test]
        fn live_assertion_dies_with_the_process() {
            if !enabled() {
                return;
            }
            let name = format!("Batonly crash test {}", std::process::id());
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "power::tests::live::live_child_holds"])
                .env("BATONLY_POWER_LIVE_CHILD", &name)
                .env_remove("BATONLY_POWER_LIVE")
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let held = eventually(true, &name);
            child.kill().unwrap(); // SIGKILL: no destructors run.
            child.wait().unwrap();
            assert!(held, "the child's assertion was never listed");
            assert!(
                eventually(false, &name),
                "assertion outlived its killed process"
            );
        }
    }
}
