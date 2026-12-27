//! The sharing icon's keeper (#1316 PR 3): while this program shares, it
//! starts the icon (`batonly-sharing.exe`, `crates/batonly-sharing-icon`),
//! tells it the state every [`HEARTBEAT`], and ends it.
//!
//! **The icon can never stop, slow or crash sharing.**
//! - [`beat`] never waits: it hands the newest state to a writer thread over
//!   a channel of one and drops it when that is full. A writer stuck on an
//!   icon that does not read waits alone.
//! - Everything the keeper does runs on its own thread. A child that can't
//!   start, crashes, hangs or never reads costs that thread only.
//! - Ending takes at most [`END_WAIT`], then the icon is ended by force.
//!
//! **The beats come from the sharing loop itself** (`daemon::serve`: while
//! the runtime gets ready, "starting"; once the daemon runs, "on"). When that
//! loop hangs, no beat comes, and the icon says "Batonly can't tell" after
//! its 5 s. The keeper never makes up a beat.
//!
//! **Restarts** follow the icon's own rule (`batonly_sharing_icon::restart`;
//! a copy here, compared with it by the tests: the connector does not link
//! the icon crate, which would bring its tray code into the program that
//! holds the key): at most 3 in 10 minutes; a clean end (code 0) and a held
//! lock (code 3) are not restarted. A program that can't be started counts
//! like a crash.
//!
//! **When it starts** (Windows, [`should_start`]): only in the sign-in
//! task's windowless program (not its installer steps), only in a desktop
//! session (not session 0), and only when the icon program is beside this
//! one. The child is started by that fixed path, with a cleared environment
//! that keeps only [`ICON_ENV`], its input a pipe, its output and error
//! none, and no other handle of this process (`batonly_winpipe::spawn_isolated`).

use std::ffi::OsString;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// How often the sharing loop beats (the icon's `state::HEARTBEAT`).
pub const HEARTBEAT: Duration = Duration::from_secs(2);
/// Restarts allowed within [`RESTART_WINDOW`] (the icon's `restart` rule).
const MAX_RESTARTS: usize = 3;
const RESTART_WINDOW: Duration = Duration::from_mins(10);
/// The icon's code when another icon holds its lock (`lock::EXIT_HELD`).
const EXIT_HELD: i32 = 3;

/// How long the keeper waits for the icon to end once its input is closed,
/// before it ends it by force.
pub const END_WAIT: Duration = Duration::from_secs(3);
/// How often the keeper looks at the child.
const LOOK_EVERY: Duration = Duration::from_millis(100);
/// The pause before a restart (short in tests).
const RESTART_PAUSE: Duration = if cfg!(test) {
    Duration::from_millis(20)
} else {
    Duration::from_secs(2)
};
/// How long the installer's stop step waits for this account's icons to
/// end before it ends them.
pub const INSTALLER_WAIT: Duration = Duration::from_secs(5);
/// The icon program's name beside this one.
pub const ICON_EXE: &str = "batonly-sharing.exe";
/// The only variables the icon gets: what a Windows program needs to run
/// and to find the user's folders. Nothing of the starter key or of a
/// runtime's settings.
pub const ICON_ENV: [&str; 6] = [
    "SystemRoot",
    "windir",
    "USERPROFILE",
    "LOCALAPPDATA",
    "TEMP",
    "TMP",
];

/// What the sharing loop says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Beat {
    Starting,
    On,
}

impl Beat {
    fn line(self) -> &'static [u8] {
        match self {
            Self::Starting => b"starting\n",
            Self::On => b"on\n",
        }
    }
}

/// How the icon ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    Code(i32),
    /// Ended by force, or its state could not be read, or it never started.
    Killed,
}

/// What the keeper does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    Restart,
    /// Nothing to do (clean end, or the lock is held).
    Leave,
    /// The budget is spent for now.
    GiveUp,
}

/// The restarts made, newest last.
#[derive(Debug, Default)]
pub struct Restarts {
    at: std::collections::VecDeque<Instant>,
}

impl Restarts {
    /// Decide after the icon `ended` at `now`; a restart is recorded.
    pub fn after(&mut self, ended: Ended, now: Instant) -> Next {
        if matches!(ended, Ended::Code(0 | EXIT_HELD)) {
            return Next::Leave;
        }
        while self
            .at
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= RESTART_WINDOW)
        {
            self.at.pop_front();
        }
        if self.at.len() >= MAX_RESTARTS {
            return Next::GiveUp;
        }
        self.at.push_back(now);
        Next::Restart
    }

    /// When the next restart is allowed again after [`Next::GiveUp`]: once
    /// the oldest counted restart is [`RESTART_WINDOW`] old.
    #[must_use]
    pub fn free_at(&self) -> Option<Instant> {
        (self.at.len() >= MAX_RESTARTS)
            .then(|| self.at.front().map(|t| *t + RESTART_WINDOW))
            .flatten()
    }
}

/// The running keeper's stop flag, for [`close`].
static ACTIVE: Mutex<Option<Arc<AtomicBool>>> = Mutex::new(None);

/// Sharing is stopping (the sharing loop's own stop, before it lets go of
/// its lock): start ending the icon now, on the keeper's thread, so it
/// takes itself away before the program ends. Never waits.
pub fn close() {
    if let Ok(active) = ACTIVE.try_lock()
        && let Some(flag) = active.as_ref()
    {
        flag.store(true, Ordering::Release);
    }
}

/// Where [`beat`] sends, while an icon runs.
static BEATS: Mutex<Option<SyncSender<Beat>>> = Mutex::new(None);

/// The sharing loop's state, for the icon. Never waits: when the keeper is
/// busy, or no icon runs, the beat is dropped.
pub fn beat(b: Beat) {
    let Ok(beats) = BEATS.try_lock() else {
        return;
    };
    if let Some(tx) = beats.as_ref() {
        match tx.try_send(b) {
            Ok(()) | Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {}
        }
    }
}

fn set_beats(tx: Option<SyncSender<Beat>>) {
    *BEATS.lock().unwrap_or_else(PoisonError::into_inner) = tx;
}

/// The variables of `vars` that the icon gets ([`ICON_ENV`], by name
/// without regard to case).
#[must_use]
pub fn icon_env(vars: impl IntoIterator<Item = (OsString, OsString)>) -> Vec<(OsString, OsString)> {
    vars.into_iter()
        .filter(|(k, _)| {
            k.to_str()
                .is_some_and(|k| ICON_ENV.iter().any(|a| a.eq_ignore_ascii_case(k)))
        })
        .collect()
}

/// Whether to start the icon: a desktop session (not session 0, and known)
/// and the icon program present.
#[must_use]
pub fn should_start(session: Option<u32>, icon_present: bool) -> bool {
    icon_present && session.is_some_and(|s| s != 0)
}

/// Whether a running program is this account's sharing icon: its name, and
/// an owner that is positively `me` (one whose owner can't be read is left
/// alone, as another account's).
#[must_use]
pub fn is_own_icon(name: &str, owner: Option<&str>, me: &str) -> bool {
    !me.is_empty()
        && name.eq_ignore_ascii_case(ICON_EXE)
        && owner.is_some_and(|o| o.eq_ignore_ascii_case(me))
}

/// A started icon, as the keeper sees it.
pub trait Child: Send {
    /// Its exit code once ended; `None` while it runs.
    ///
    /// # Errors
    /// The state can't be read (taken as ended).
    fn try_wait(&mut self) -> io::Result<Option<i32>>;
    /// End it by force.
    fn kill(&mut self);
}

/// How the keeper starts an icon.
pub trait Start: Send + 'static {
    type Child: Child + 'static;
    type Input: Write + Send + 'static;
    /// Start one: the child and the write end of its input.
    ///
    /// # Errors
    /// It could not be started.
    fn start(&mut self) -> io::Result<(Self::Child, Self::Input)>;
}

/// The keeper: a thread of its own. Dropping it (or [`Keeper::stop`]) ends
/// the icon within [`END_WAIT`] and a little more.
pub struct Keeper {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Keeper {
    /// Start keeping an icon started by `start`.
    ///
    /// # Errors
    /// The keeper's thread could not be made (no icon then).
    pub fn new<S: Start>(start: S) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name("batonly-sharing-icon".into())
            .spawn(move || keep(start, &flag))?;
        *ACTIVE.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&stop));
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }

    /// End the icon and the keeper.
    pub fn stop(mut self) {
        self.end();
    }

    fn end(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        let mut active = ACTIVE.lock().unwrap_or_else(PoisonError::into_inner);
        if active.as_ref().is_some_and(|a| Arc::ptr_eq(a, &self.stop)) {
            *active = None;
        }
    }
}

impl Drop for Keeper {
    fn drop(&mut self) {
        self.end();
    }
}

/// Sleep up to `d`, waking early when `stop` is set; whether it was.
fn nap(stop: &AtomicBool, d: Duration) -> bool {
    let until = Instant::now() + d;
    while Instant::now() < until {
        if stop.load(Ordering::Acquire) {
            return true;
        }
        std::thread::sleep(LOOK_EVERY.min(until.saturating_duration_since(Instant::now())));
    }
    stop.load(Ordering::Acquire)
}

fn keep<S: Start>(mut start: S, stop: &AtomicBool) {
    let mut restarts = Restarts::default();
    while !stop.load(Ordering::Acquire) {
        let ended = match start.start() {
            Ok((child, input)) => run_one(child, input, stop),
            Err(e) => {
                batonly_core::elog!(
                    "batonly-connector: the sharing icon could not be started: {e}"
                );
                Some(Ended::Killed)
            }
        };
        let Some(ended) = ended else {
            return; // Stopping: the icon has been ended.
        };
        match restarts.after(ended, Instant::now()) {
            Next::Restart => {
                if nap(stop, RESTART_PAUSE) {
                    return;
                }
            }
            Next::Leave => {
                // Ended on its own (no tray here, or another icon holds the
                // lock): nothing to do until sharing stops.
                while !nap(stop, Duration::from_secs(3600)) {}
                return;
            }
            Next::GiveUp => {
                // Tried again once the oldest counted restart is 10 minutes
                // old, as the icon's own rule says.
                let wait = restarts.free_at().map_or(RESTART_WINDOW, |t| {
                    t.saturating_duration_since(Instant::now())
                });
                batonly_core::elog!(
                    "batonly-connector: the sharing icon ended too often; trying again in {} s",
                    wait.as_secs()
                );
                if nap(stop, wait) {
                    return;
                }
            }
        }
    }
}

/// Run one icon until it ends (`Some(how)`) or the keeper stops (`None`,
/// after ending it).
fn run_one<C: Child, I: Write + Send + 'static>(
    mut child: C,
    input: I,
    stop: &AtomicBool,
) -> Option<Ended> {
    let (tx, rx) = sync_channel::<Beat>(1);
    set_beats(Some(tx));
    // The writer owns the input: when the channel closes, it ends and the
    // input is closed with it (the icon reads its end). A write that blocks
    // (an icon that does not read) blocks only this thread; ending the
    // icon breaks the pipe and frees it.
    let writer = std::thread::Builder::new()
        .name("batonly-sharing-icon-input".into())
        .spawn(move || {
            let mut input = input;
            for b in rx {
                if input
                    .write_all(b.line())
                    .and_then(|()| input.flush())
                    .is_err()
                {
                    break;
                }
            }
        });
    if writer.is_err() {
        set_beats(None);
        child.kill();
        return if stop.load(Ordering::Acquire) {
            None
        } else {
            Some(Ended::Killed)
        };
    }
    let ended = loop {
        if stop.load(Ordering::Acquire) {
            break None;
        }
        match child.try_wait() {
            Ok(Some(code)) => break Some(Ended::Code(code)),
            Ok(None) => std::thread::sleep(LOOK_EVERY),
            Err(_) => {
                // Its state can't be read: end it rather than leave it.
                child.kill();
                break Some(Ended::Killed);
            }
        }
    };
    // Closes the channel: the writer ends and closes the input.
    set_beats(None);
    if ended.is_some() {
        return ended;
    }
    let until = Instant::now() + END_WAIT;
    while Instant::now() < until {
        match child.try_wait() {
            Ok(Some(_)) => return None,
            Err(_) => break,
            Ok(None) => {}
        }
        std::thread::sleep(LOOK_EVERY);
    }
    child.kill();
    None
}

/// The real icon on Windows.
#[cfg(windows)]
pub mod windows {
    use super::{Child, ICON_EXE, Start, icon_env};
    use std::fs::File;
    use std::io;
    use std::path::{Path, PathBuf};

    /// `batonly-sharing.exe --data-dir <dir>`, beside this program.
    pub struct Icon {
        exe: PathBuf,
        data_dir: PathBuf,
    }

    impl Icon {
        /// The icon beside `own_exe`, for `data_dir`, if it is there.
        #[must_use]
        pub fn beside(own_exe: &Path, data_dir: &Path) -> Option<Self> {
            let exe = own_exe.parent()?.join(ICON_EXE);
            exe.is_file().then(|| Self {
                exe,
                data_dir: data_dir.to_path_buf(),
            })
        }
    }

    pub struct Running(batonly_winpipe::IsolatedChild);

    impl Child for Running {
        fn try_wait(&mut self) -> io::Result<Option<i32>> {
            // An exit code is a u32 bit pattern; kept as is.
            Ok(self
                .0
                .try_wait()?
                .map(|c| i32::from_ne_bytes(c.to_ne_bytes())))
        }

        fn kill(&mut self) {
            self.0.kill();
        }
    }

    impl Start for Icon {
        type Child = Running;
        type Input = File;

        fn start(&mut self) -> io::Result<(Running, File)> {
            let dir = self
                .exe
                .parent()
                .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
            let data_dir = self
                .data_dir
                .to_str()
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "the data folder's path is not text",
                    )
                })?
                .to_owned();
            let env = icon_env(std::env::vars_os());
            let env: Vec<(&std::ffi::OsStr, &std::ffi::OsStr)> = env
                .iter()
                .map(|(k, v)| (k.as_os_str(), v.as_os_str()))
                .collect();
            let (child, input) = batonly_winpipe::spawn_isolated(
                &self.exe,
                &["--data-dir", data_dir.as_str()],
                &env,
                &dir,
            )?;
            Ok((Running(child), input))
        }
    }

    /// This process's Windows session (`None`: can't tell).
    #[must_use]
    pub fn own_session() -> Option<u32> {
        use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
        let own = Pid::from_u32(std::process::id());
        let mut system = System::new();
        system.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[own]),
            true,
            ProcessRefreshKind::nothing(),
        );
        system
            .process(own)
            .and_then(sysinfo::Process::session_id)
            .map(Pid::as_u32)
    }

    /// The installer's stop step: wait up to `wait` for this account's icons
    /// to end, then end those left. Another account's are never touched;
    /// nothing here fails the step.
    pub fn end_own_icons(wait: std::time::Duration) {
        use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
        let own = Pid::from_u32(std::process::id());
        let refresh = |system: &mut System| {
            system.refresh_processes_specifics(
                ProcessesToUpdate::All,
                true,
                ProcessRefreshKind::nothing().with_user(UpdateKind::Always),
            );
        };
        let mut system = System::new();
        refresh(&mut system);
        let Some(me) = system
            .process(own)
            .and_then(sysinfo::Process::user_id)
            .map(|u| u.to_string())
        else {
            return;
        };
        let mine = |system: &System| -> Vec<Pid> {
            system
                .processes()
                .iter()
                .filter(|(pid, p)| {
                    **pid != own
                        && super::is_own_icon(
                            &p.name().to_string_lossy(),
                            p.user_id().map(|u| u.to_string()).as_deref(),
                            &me,
                        )
                })
                .map(|(pid, _)| *pid)
                .collect()
        };
        let until = std::time::Instant::now() + wait;
        loop {
            let left = mine(&system);
            if left.is_empty() {
                return;
            }
            if std::time::Instant::now() >= until {
                // The list is from the refresh just made (name and owner
                // checked there); then waited for, so no file is still in
                // use when the installer goes on.
                for pid in &left {
                    if let Some(p) = system.process(*pid) {
                        let _ = p.kill();
                    }
                }
                batonly_core::elog!(
                    "batonly-connector: a sharing icon was still running after the stop; it was ended"
                );
                let gone_by = std::time::Instant::now() + std::time::Duration::from_secs(2);
                while std::time::Instant::now() < gone_by {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    refresh(&mut system);
                    if mine(&system).is_empty() {
                        break;
                    }
                }
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
            refresh(&mut system);
        }
    }

    /// The keeper for the sign-in task's program, when [`super::should_start`]
    /// says so; logged when it can't.
    #[must_use]
    pub fn keep_for(data_dir: &Path) -> Option<super::Keeper> {
        let own = std::env::current_exe().ok()?;
        let icon = Icon::beside(&own, data_dir);
        if !super::should_start(own_session(), icon.is_some()) {
            return None;
        }
        match super::Keeper::new(icon?) {
            Ok(k) => Some(k),
            Err(e) => {
                batonly_core::elog!("batonly-connector: no sharing icon ({e})");
                None
            }
        }
    }
}

#[cfg(test)]
mod tests;
