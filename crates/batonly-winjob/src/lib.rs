//! Windows process cleanup for tests (#438). **Test support only**: a
//! dev-dependency of the crates whose tests start real processes, never a
//! dependency of anything that ships.
//!
//! The contract tests start a Hermes gateway (a launcher that starts Python)
//! and must leave nothing running, also when the test process is killed.
//! Windows has no process groups to signal; what it has is the job object:
//!
//! - [`end_children_with_this_process`] puts the calling process in a new
//!   job with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. Every process it starts
//!   from then on is in the job too (the job allows no breakaway), and
//!   Windows ends them all when the job's last handle closes, which is when
//!   this process ends, however it ends.
//! - [`terminate`] ends one process, only if it still is the process that
//!   was listed (same pid and start time) and, when asked ([`Scope`]), only
//!   if it is in that job: all checked and done through one handle, so the
//!   pid cannot come to mean another process in between.
//! - [`is_running`] says whether a pid is a running process, and [`Held`]
//!   keeps one process open so its pid stays its own.
//! - [`rename_plain`] renames with `MoveFileExW` and no flags, which
//!   Windows refuses for a directory while a file in it is open: the
//!   harness's proof that a sandbox is unused before it removes it.
//!   (`std::fs::rename` is not that call: it may go on to a rename with
//!   POSIX semantics where the plain one is refused.)
//!
//! These need Win32 calls without a safe binding. The workspace forbids
//! `unsafe`; the shipped crates that may use it are `batonly-winpipe`,
//! `batonly-sharing-icon`, `batonly-mac-notices` and `batonly-core-wasm`,
//! and this crate is the one for tests. On other platforms it
//! holds only [`filetime_unix_secs`].

/// Seconds since the Unix epoch of a Windows `FILETIME` (`ticks`: 100 ns
/// units since 1601-01-01), as `sysinfo` reports a process's start time.
/// `None` before 1970.
#[must_use]
pub fn filetime_unix_secs(ticks: u64) -> Option<u64> {
    (ticks / 10_000_000).checked_sub(11_644_473_600)
}

#[cfg(windows)]
mod imp {
    use std::io;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::sync::OnceLock;

    use windows_sys::Win32::Foundation::{
        ERROR_INVALID_PARAMETER, FILETIME, HANDLE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Storage::FileSystem::MoveFileExW;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectExtendedLimitInformation, SetInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, TerminateProcess, WaitForSingleObject,
    };

    /// The job this process was put in, or the OS error that prevented it.
    /// A static is never dropped, so the handle stays open until the process
    /// ends: closing it earlier would end this process too.
    static JOB: OnceLock<Result<OwnedHandle, i32>> = OnceLock::new();

    fn make_job() -> io::Result<OwnedHandle> {
        // SAFETY: both pointers may be null: default security (the handle is
        // not inherited by child processes) and no name.
        #[allow(unsafe_code)]
        let raw = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a valid handle this function just created and
        // nothing else holds, so `OwnedHandle` may own (and close) it.
        #[allow(unsafe_code)]
        let job = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        // No breakaway flag: a child cannot leave the job.
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let len = u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
            .expect("the structure's size fits a u32");
        // SAFETY: `job` is a valid job handle. `info` is a live, initialised
        // structure of the class named, `len` is its size, and Windows only
        // reads it during the call.
        #[allow(unsafe_code)]
        let ok = unsafe {
            SetInformationJobObject(
                job.as_raw_handle().cast(),
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                len,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `job` is a valid job handle; `GetCurrentProcess` returns
        // the pseudo-handle of this process, valid here and never closed.
        #[allow(unsafe_code)]
        let ok =
            unsafe { AssignProcessToJobObject(job.as_raw_handle().cast(), GetCurrentProcess()) };
        if ok == 0 {
            // Dropping `job` here closes an empty job: nothing is ended.
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }

    /// Put this process in a new job object that Windows ends, with every
    /// process in it, when this process ends (normally, by a panic, or
    /// killed): `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, with this process
    /// holding the job's only handle. Processes started afterwards are in
    /// the job, and so are theirs; the job allows no breakaway, so a child
    /// that asks to leave it (`CREATE_BREAKAWAY_FROM_JOB`) fails to start.
    /// Processes started before the call are not in it: call it first.
    ///
    /// Once per process; later calls return the first call's result. A
    /// process already in a job (cargo's, a CI runner's) gets a nested job
    /// (Windows 8 and later).
    ///
    /// # Errors
    ///
    /// Windows's error when the job cannot be made or joined (a parent job
    /// that does not allow nesting, for one).
    pub fn end_children_with_this_process() -> io::Result<()> {
        match JOB.get_or_init(|| make_job().map_err(|e| e.raw_os_error().unwrap_or(0))) {
            Ok(_) => Ok(()),
            Err(code) => Err(io::Error::from_raw_os_error(*code)),
        }
    }

    /// Whether `process` (a process handle, such as a
    /// [`std::process::Child`]) is in the job
    /// [`end_children_with_this_process`] made. `false` before that call.
    ///
    /// # Errors
    ///
    /// Windows's error when the handle may not be queried.
    pub fn in_job(process: &impl AsRawHandle) -> io::Result<bool> {
        let Some(Ok(job)) = JOB.get() else {
            return Ok(false);
        };
        raw_in_job(process.as_raw_handle().cast(), job)
    }

    /// Whether this process is in the job
    /// [`end_children_with_this_process`] made.
    ///
    /// # Errors
    ///
    /// Windows's error from the query.
    pub fn this_process_in_job() -> io::Result<bool> {
        let Some(Ok(job)) = JOB.get() else {
            return Ok(false);
        };
        // SAFETY: no arguments; the pseudo-handle of this process is always
        // valid here.
        #[allow(unsafe_code)]
        let me = unsafe { GetCurrentProcess() };
        raw_in_job(me, job)
    }

    fn raw_in_job(process: HANDLE, job: &OwnedHandle) -> io::Result<bool> {
        let mut result = 0;
        // SAFETY: `process` is a process handle its caller keeps open for the
        // call (borrowed from a live owner, or this process's pseudo-handle);
        // `job` is a valid job handle; `result` is a live `BOOL` on this
        // stack frame, the only memory Windows writes.
        #[allow(unsafe_code)]
        let ok = unsafe { IsProcessInJob(process, job.as_raw_handle().cast(), &raw mut result) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(result != 0)
    }

    /// Open `pid` with `access`; the handle is closed when dropped.
    fn open(access: u32, pid: u32) -> io::Result<OwnedHandle> {
        // SAFETY: no pointers are passed; a null return is the failure.
        #[allow(unsafe_code)]
        let raw = unsafe { OpenProcess(access, 0, pid) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a valid handle `OpenProcess` just returned to
        // this function alone, so `OwnedHandle` may own (and close) it.
        #[allow(unsafe_code)]
        Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
    }

    /// `p` as a NUL-terminated wide string, for a Win32 call.
    fn wide(p: &std::path::Path) -> io::Result<Vec<u16>> {
        use std::os::windows::ffi::OsStrExt as _;
        let mut w: Vec<u16> = p.as_os_str().encode_wide().collect();
        if w.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a path with a NUL in it",
            ));
        }
        w.push(0);
        Ok(w)
    }

    /// Rename `from` to `to` (both absolute, on one volume) with
    /// `MoveFileExW` and no flags: it replaces nothing, copies nothing, and
    /// has Windows's own rename rules, not POSIX ones. So for a directory
    /// it fails while a file in it (or in a directory under it) is open, or
    /// a process works in it; a caller takes its success as "nothing uses
    /// this directory".
    ///
    /// # Errors
    ///
    /// Windows's error: the directory is in use, `to` exists, or the paths
    /// are not ones it takes (longer than `MAX_PATH`, for one).
    pub fn rename_plain(from: &std::path::Path, to: &std::path::Path) -> io::Result<()> {
        let (from, to) = (wide(from)?, wide(to)?);
        // SAFETY: both pointers are to live, NUL-terminated wide strings
        // owned by this stack frame for the whole call; Windows only reads
        // them.
        #[allow(unsafe_code)]
        let ok = unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), 0) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Whether the process behind `h` (opened with `SYNCHRONIZE`) has not
    /// ended. Only a signalled handle means ended: a wait that fails says
    /// nothing, so the process counts as running.
    fn handle_running(h: &OwnedHandle) -> bool {
        // SAFETY: `h` is a valid process handle, alive for the call; a zero
        // timeout only polls.
        #[allow(unsafe_code)]
        let waited = unsafe { WaitForSingleObject(h.as_raw_handle().cast(), 0) };
        waited != WAIT_OBJECT_0
    }

    /// Whether `pid` is a process that has not ended. Only two answers mean
    /// it has: Windows knows no such pid (`ERROR_INVALID_PARAMETER`), or the
    /// process is open and signalled. Anything else (another account's
    /// process, any other error) counts as running: a caller that takes
    /// "not running" as leave to clean up must not get it by mistake.
    #[must_use]
    pub fn is_running(pid: u32) -> bool {
        match open(PROCESS_SYNCHRONIZE, pid) {
            Ok(h) => handle_running(&h),
            Err(e) => e.raw_os_error() != i32::try_from(ERROR_INVALID_PARAMETER).ok(),
        }
    }

    /// One process, kept open: while this lives, its pid is not given to
    /// another process, so [`Held::is_running`] and [`in_job`] speak of the
    /// process that was opened.
    #[derive(Debug)]
    pub struct Held {
        pid: u32,
        handle: OwnedHandle,
    }

    impl Held {
        /// Open the process that has `pid` now.
        ///
        /// # Errors
        ///
        /// Windows's error when there is no such process or it may not be
        /// opened.
        pub fn open(pid: u32) -> io::Result<Self> {
            let handle = open(PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, pid)?;
            Ok(Self { pid, handle })
        }

        /// Its pid.
        #[must_use]
        pub fn pid(&self) -> u32 {
            self.pid
        }

        /// Whether it has not ended.
        #[must_use]
        pub fn is_running(&self) -> bool {
            handle_running(&self.handle)
        }
    }

    impl AsRawHandle for Held {
        fn as_raw_handle(&self) -> std::os::windows::io::RawHandle {
            self.handle.as_raw_handle()
        }
    }

    /// Which processes [`terminate`] may end.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Scope {
        /// Only a process in the job [`end_children_with_this_process`]
        /// made (or in a job nested in it): one this process started,
        /// directly or not.
        ThisJob,
        /// Any process that may be opened.
        Any,
    }

    /// Whether the process behind `h` started at `started_unix_secs`.
    fn started_at(h: &OwnedHandle, started_unix_secs: u64) -> io::Result<bool> {
        let zero = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
        // SAFETY: `h` is a valid process handle opened with the query right,
        // alive for the call; the four pointers are to live `FILETIME`s on
        // this stack frame, the only memory Windows writes.
        #[allow(unsafe_code)]
        let ok = unsafe {
            GetProcessTimes(
                h.as_raw_handle().cast(),
                &raw mut created,
                &raw mut exited,
                &raw mut kernel,
                &raw mut user,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let ticks = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
        Ok(super::filetime_unix_secs(ticks) == Some(started_unix_secs))
    }

    /// Whether the process behind `h` is in this process's job. `false`
    /// before [`end_children_with_this_process`].
    fn handle_in_job(h: &OwnedHandle) -> io::Result<bool> {
        match JOB.get() {
            Some(Ok(job)) => raw_in_job(h.as_raw_handle().cast(), job),
            _ => Ok(false),
        }
    }

    /// Whether the process `pid` that started at `started_unix_secs` is in
    /// the job [`end_children_with_this_process`] made. `Ok(false)` when
    /// the pid is another process's now, or before that call.
    ///
    /// # Errors
    ///
    /// Windows's error when the process cannot be opened or queried.
    pub fn pid_in_job(pid: u32, started_unix_secs: u64) -> io::Result<bool> {
        let h = open(PROCESS_QUERY_LIMITED_INFORMATION, pid)?;
        Ok(started_at(&h, started_unix_secs)? && handle_in_job(&h)?)
    }

    /// End the process `pid` (exit code 1) if it started at
    /// `started_unix_secs` (seconds since the Unix epoch, as `sysinfo`'s
    /// `start_time`) and is within `scope`. The start time, the job and the
    /// end all go through one handle, so the pid cannot have come to mean
    /// another process. `Ok(false)`, and nothing ended, when it started at
    /// another time or is outside `scope`.
    ///
    /// # Errors
    ///
    /// Windows's error when the process cannot be opened (it is gone, or
    /// another account's), queried or ended.
    pub fn terminate(pid: u32, started_unix_secs: u64, scope: Scope) -> io::Result<bool> {
        let h = open(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, pid)?;
        if !started_at(&h, started_unix_secs)? {
            return Ok(false);
        }
        if scope == Scope::ThisJob && !handle_in_job(&h)? {
            return Ok(false);
        }
        // SAFETY: `h` is a valid process handle opened with the terminate
        // right, alive for the call.
        #[allow(unsafe_code)]
        let ok = unsafe { TerminateProcess(h.as_raw_handle().cast(), 1) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(true)
    }
}

#[cfg(windows)]
pub use imp::{
    Held, Scope, end_children_with_this_process, in_job, is_running, pid_in_job, rename_plain,
    terminate, this_process_in_job,
};

#[cfg(test)]
mod tests {
    #[test]
    fn filetime_to_unix_seconds() {
        // 1970-01-01T00:00:00Z as a FILETIME.
        let epoch = 116_444_736_000_000_000_u64;
        assert_eq!(super::filetime_unix_secs(epoch), Some(0));
        assert_eq!(super::filetime_unix_secs(epoch + 9_999_999), Some(0));
        assert_eq!(super::filetime_unix_secs(epoch + 10_000_000), Some(1));
        // 2026-11-19T00:00:00Z.
        assert_eq!(
            super::filetime_unix_secs(epoch + 1_795_046_400 * 10_000_000),
            Some(1_795_046_400)
        );
        assert_eq!(super::filetime_unix_secs(0), None);
        assert_eq!(super::filetime_unix_secs(epoch - 1), None);
    }
}

/// These run only on Windows (the first run there is what proves them).
#[cfg(all(test, windows))]
mod windows_tests {
    use std::os::windows::process::CommandExt as _;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant, SystemTime};

    /// Set (to a file path) only in the process
    /// `a_killed_process_takes_its_children_with_it` starts.
    const HELPER: &str = "BATONLY_WINJOB_TEST_HELPER";

    /// Set only in the process
    /// `only_a_process_in_the_job_is_ended_when_asked_so` starts.
    const HELPER_SCOPE: &str = "BATONLY_WINJOB_TEST_HELPER_SCOPE";

    /// A process that runs for five minutes unless ended.
    fn sleeper() -> Command {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        let mut c = Command::new(PathBuf::from(root).join("System32").join("ping.exe"));
        c.args(["-n", "300", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        c
    }

    fn eventually(what: &str, limit: Duration, mut done: impl FnMut() -> bool) {
        let t0 = Instant::now();
        while !done() {
            assert!(t0.elapsed() < limit, "timed out: {what}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn unix_now() -> u64 {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    #[test]
    fn children_are_in_the_job_however_they_are_started() {
        super::end_children_with_this_process().unwrap();
        // A second call is the first one's result.
        super::end_children_with_this_process().unwrap();
        assert!(super::this_process_in_job().unwrap());
        let mut plain = sleeper().spawn().unwrap();
        // As the connector starts the Hermes gateway: a console process
        // group of its own, no window.
        let mut grouped = sleeper()
            .creation_flags(0x0000_0200 | 0x0800_0000)
            .spawn()
            .unwrap();
        assert!(super::in_job(&plain).unwrap());
        assert!(super::in_job(&grouped).unwrap());
        // A child that asks to leave the job (`CREATE_BREAKAWAY_FROM_JOB`)
        // does not get out: it fails to start, or it starts in the job.
        if let Ok(mut asked) = sleeper().creation_flags(0x0100_0000).spawn() {
            let inside = super::in_job(&asked);
            let _ = asked.kill();
            let _ = asked.wait();
            assert!(
                matches!(inside, Ok(true)),
                "a CREATE_BREAKAWAY_FROM_JOB child left the job: {inside:?}"
            );
        }
        plain.kill().unwrap();
        grouped.kill().unwrap();
        plain.wait().unwrap();
        grouped.wait().unwrap();
    }

    #[test]
    fn terminate_takes_only_the_process_listed() {
        use super::Scope;
        let before = unix_now();
        let mut child = sleeper().spawn().unwrap();
        let after = unix_now();
        let pid = child.id();
        assert!(super::is_running(pid));
        // Another start time: not that process, nothing ended.
        assert!(!super::terminate(pid, before - 3600, Scope::Any).unwrap());
        assert!(super::is_running(pid));
        // Its own start time (one of these seconds): ended.
        let ended = (before..=after).any(|s| super::terminate(pid, s, Scope::Any).unwrap_or(false));
        assert!(ended, "pid {pid} did not start in {before}..={after}");
        child.wait().unwrap();
        // `child` is still open, so the pid is still this process's: ended,
        // not running.
        assert!(!super::is_running(pid));
        // A pid Windows does not know.
        assert!(!super::is_running(u32::MAX - 3));
        drop(child);
    }

    #[test]
    fn a_directory_with_an_open_file_in_it_is_not_renamed() {
        use std::os::windows::fs::OpenOptionsExt as _;
        let base = tempfile::tempdir().unwrap();
        let base = base.path();
        for (name, share) in [
            // As Rust opens a file: others may read, write and delete it.
            ("shared", 0x7),
            // As a C runtime does (Python's log file): read and write only.
            ("unshared", 0x3),
        ] {
            let (from, to) = (base.join(name), base.join(format!("{name}-renamed")));
            std::fs::create_dir_all(from.join("logs")).unwrap();
            std::fs::write(from.join("logs").join("gateway.log"), "x").unwrap();
            let open = std::fs::OpenOptions::new()
                .read(true)
                .share_mode(share)
                .open(from.join("logs").join("gateway.log"))
                .unwrap();
            let refused = super::rename_plain(&from, &to);
            assert!(
                refused.is_err() && from.is_dir() && !to.exists(),
                "{name}: renamed with a file open in it ({refused:?})"
            );
            drop(open);
            super::rename_plain(&from, &to).unwrap();
            assert!(!from.exists() && to.join("logs").join("gateway.log").is_file());
            // It replaces nothing.
            std::fs::create_dir(&from).unwrap();
            assert!(super::rename_plain(&from, &to).is_err());
        }
    }

    /// Not a test of its own: with [`HELPER_SCOPE`] set, this process
    /// starts one child before it joins its job and one after, and checks
    /// that [`super::Scope::ThisJob`] takes only the second.
    #[test]
    fn helper_scope() {
        use super::Scope;
        if std::env::var_os(HELPER_SCOPE).is_none() {
            return;
        }
        let before = unix_now();
        let mut outside = sleeper().spawn().unwrap();
        super::end_children_with_this_process().unwrap();
        let mut inside = sleeper().spawn().unwrap();
        let after = unix_now();
        let any = |f: &dyn Fn(u64) -> std::io::Result<bool>| {
            (before..=after).any(|s| f(s).unwrap_or(false))
        };
        assert!(!super::in_job(&outside).unwrap());
        assert!(super::in_job(&inside).unwrap());
        assert!(!any(&|s| super::pid_in_job(outside.id(), s)));
        assert!(any(&|s| super::pid_in_job(inside.id(), s)));
        // Outside the job: left alone, whatever start time is given.
        assert!(!any(&|s| super::terminate(outside.id(), s, Scope::ThisJob)));
        assert!(super::is_running(outside.id()));
        // Inside it: ended.
        assert!(any(&|s| super::terminate(inside.id(), s, Scope::ThisJob)));
        inside.wait().unwrap();
        assert!(!super::is_running(inside.id()));
        outside.kill().unwrap();
        outside.wait().unwrap();
    }

    #[test]
    fn only_a_process_in_the_job_is_ended_when_asked_so() {
        let done = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "windows_tests::helper_scope", "--nocapture"])
            .env(HELPER_SCOPE, "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(done.success(), "the helper's checks failed: {done:?}");
    }

    /// Not a test of its own: with [`HELPER`] set, this process joins a job,
    /// starts a child, writes the child's pid to the file [`HELPER`] names
    /// and waits to be killed.
    #[test]
    #[allow(clippy::zombie_processes)] // the point: the child is left to the job
    fn helper() {
        let Some(out) = std::env::var_os(HELPER) else {
            return;
        };
        super::end_children_with_this_process().unwrap();
        let child = sleeper().spawn().unwrap();
        let out = PathBuf::from(out);
        let partial = out.with_extension("partial");
        std::fs::write(&partial, child.id().to_string()).unwrap();
        std::fs::rename(&partial, &out).unwrap();
        std::thread::sleep(Duration::from_secs(300));
    }

    #[test]
    fn a_killed_process_takes_its_children_with_it() {
        // As the contract harness is when it starts anything: in a job
        // itself, so the helper's job is nested in this one.
        super::end_children_with_this_process().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("child.pid");
        let mut helper = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "windows_tests::helper", "--nocapture"])
            .env(HELPER, &file)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        eventually(
            "the helper wrote its child's pid",
            Duration::from_secs(60),
            || file.is_file(),
        );
        let pid: u32 = std::fs::read_to_string(&file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        // Held open from here on: the pid stays this process's until the
        // last assertion.
        let child = super::Held::open(pid).unwrap();
        assert!(
            child.is_running(),
            "the helper's child (pid {pid}) is not running"
        );
        // Killed outright, as a cancelled CI job kills the test process: no
        // destructor or handler of the helper runs.
        helper.kill().unwrap();
        helper.wait().unwrap();
        eventually(
            "the killed helper's child ended with it",
            Duration::from_secs(30),
            || !child.is_running(),
        );
    }
}
