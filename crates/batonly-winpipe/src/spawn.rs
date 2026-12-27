//! Start a program that gets exactly one handle of ours: the read end of
//! its standard input (#1316, the sharing icon).
//!
//! `std::process::Command` on Windows starts every child with
//! `bInheritHandles = TRUE`, so any handle of the parent that happens to be
//! inheritable (another child's pipe end, a file) goes along. Naming the
//! handles to inherit (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`) is unstable in
//! `std`, so it is done here: the child gets its input pipe and nothing
//! else; its standard output and error are none at all (writes to them go
//! nowhere); its environment is exactly the one given.

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::windows::io::FromRawHandle as _;
use std::path::Path;

use windows_sys::Win32::Foundation::{
    CloseHandle, HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, InitializeProcThreadAttributeList,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
};

use crate::cmdline::{command_line, env_block};

fn wide_z(s: &OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt as _;
    s.encode_wide().chain(Some(0)).collect()
}

/// A child started by [`spawn_isolated`]. Dropping it closes its process
/// handle; it does not end the child.
#[derive(Debug)]
pub struct IsolatedChild {
    process: usize,
    pid: u32,
}

impl IsolatedChild {
    /// The child's process id.
    #[must_use]
    pub fn id(&self) -> u32 {
        self.pid
    }

    /// Its exit code once it has ended; `None` while it runs.
    ///
    /// # Errors
    ///
    /// Windows's error when the state can't be read.
    pub fn try_wait(&self) -> io::Result<Option<u32>> {
        // SAFETY: `self.process` is the process handle CreateProcessW gave,
        // owned by this value and open until it is dropped; `code` is a live
        // local the call writes.
        #[allow(unsafe_code)]
        unsafe {
            if WaitForSingleObject(self.process as HANDLE, 0) != WAIT_OBJECT_0 {
                return Ok(None);
            }
            let mut code = 0u32;
            if GetExitCodeProcess(self.process as HANDLE, &raw mut code) == 0 {
                return Err(io::Error::last_os_error());
            }
            // The wait was signalled, so the process has ended: whatever the
            // code (even 259, STILL_ACTIVE), it is the exit code.
            Ok(Some(code))
        }
    }

    /// End the child (exit code 1). Ending one that has ended already is
    /// not an error.
    pub fn kill(&self) {
        // SAFETY: as in `try_wait`; TerminateProcess on an ended process
        // fails harmlessly.
        #[allow(unsafe_code)]
        unsafe {
            TerminateProcess(self.process as HANDLE, 1);
        }
    }
}

impl Drop for IsolatedChild {
    fn drop(&mut self) {
        // SAFETY: the handle is owned by this value and closed once, here.
        #[allow(unsafe_code)]
        unsafe {
            CloseHandle(self.process as HANDLE);
        }
    }
}

/// Closes a handle when dropped (the error paths below).
struct Owned(HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: a handle this module made and owns, closed once.
            #[allow(unsafe_code)]
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// Start `program` with `args`, exactly the environment `env`, in `dir`,
/// with no window. Its standard input is a new pipe whose write end is
/// returned (not inheritable); its standard output and error are none; and
/// it inherits no other handle of this process, whatever is inheritable
/// here.
///
/// # Errors
///
/// Windows's error from making the pipe or starting the program.
pub fn spawn_isolated(
    program: &Path,
    args: &[&str],
    env: &[(&OsStr, &OsStr)],
    dir: &Path,
) -> io::Result<(IsolatedChild, File)> {
    let program_text = program.to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "the program's path is not text",
        )
    })?;
    let mut line: Vec<u16> = command_line(program_text, args)
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let block = env_block(env);
    let program_z = wide_z(program.as_os_str());
    let dir_z = wide_z(dir.as_os_str());

    // The pipe: made not inheritable, so a child another thread starts
    // (std's Command inherits whatever is inheritable) can't take either end.
    // The read end is made inheritable only right around CreateProcessW,
    // which needs that for the handle list, and not inheritable again after.
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 0,
    };
    let mut read: HANDLE = std::ptr::null_mut();
    let mut write: HANDLE = std::ptr::null_mut();
    // SAFETY: `read` and `write` are live locals the call writes; `sa` lives
    // across the call.
    #[allow(unsafe_code)]
    let ok = unsafe { CreatePipe(&raw mut read, &raw mut write, &raw const sa, 0) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let read = Owned(read);
    let write = Owned(write);

    // The list of handles the child may inherit: the read end only.
    let handles: [HANDLE; 1] = [read.0];
    let mut size = 0usize;
    // SAFETY: the first call only asks for the size (null list, live
    // `size`); it fails with "insufficient buffer" by design.
    #[allow(unsafe_code)]
    unsafe {
        InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &raw mut size);
    }
    if size == 0 {
        return Err(io::Error::last_os_error());
    }
    // Pointer-aligned, as Windows expects of the list.
    let mut list_mem = vec![0usize; size.div_ceil(size_of::<usize>())];
    let list = list_mem.as_mut_ptr().cast::<core::ffi::c_void>();
    // SAFETY: `list` points at at least `size` writable, pointer-aligned
    // bytes that outlive every use
    // of the list below; `handles` lives until after CreateProcessW; the
    // list is deleted once, after the start, on every path.
    #[allow(unsafe_code)]
    let started = unsafe {
        if InitializeProcThreadAttributeList(list, 1, 0, &raw mut size) == 0 {
            return Err(io::Error::last_os_error());
        }
        let result = (|| {
            if UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                handles.as_ptr().cast(),
                size_of_val(&handles),
                std::ptr::null_mut(),
                std::ptr::null(),
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            let mut si: STARTUPINFOEXW = std::mem::zeroed();
            si.StartupInfo.cb = u32::try_from(size_of::<STARTUPINFOEXW>()).unwrap_or(0);
            si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            si.StartupInfo.hStdInput = read.0;
            si.StartupInfo.hStdOutput = std::ptr::null_mut();
            si.StartupInfo.hStdError = std::ptr::null_mut();
            si.lpAttributeList = list;
            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
            // The handle list needs the read end inheritable, so during this
            // one call a child that another thread starts (std's Command
            // inherits everything inheritable) can take a useless copy of
            // it; the write end is never inheritable, so the icon still sees
            // the end of its input. The only cost needs both that moment and
            // an icon that hangs until its pipe is full: the writer thread's
            // write then never fails, leaving one stuck thread and one handle
            // in the connector while sharing goes on (accepted: std gives no
            // way to share its spawn lock).
            if SetHandleInformation(read.0, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) == 0 {
                return Err(io::Error::last_os_error());
            }
            let created = CreateProcessW(
                program_z.as_ptr(),
                line.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
                block.as_ptr().cast(),
                dir_z.as_ptr(),
                (&raw const si).cast(),
                &raw mut pi,
            );
            let err = io::Error::last_os_error();
            // Not inheritable again at once (see above): the window closes
            // with this call, whether the start worked or not.
            SetHandleInformation(read.0, HANDLE_FLAG_INHERIT, 0);
            if created == 0 {
                return Err(err);
            }
            CloseHandle(pi.hThread);
            Ok((pi.hProcess as usize, pi.dwProcessId))
        })();
        DeleteProcThreadAttributeList(list);
        result
    };
    drop(list_mem);
    let (process, pid) = started?;
    // The child has its copy of the read end; ours goes now, so the child
    // sees the end of its input once the write end is closed.
    drop(read);
    let write_handle = write.0;
    std::mem::forget(write);
    // SAFETY: `write_handle` is an open handle this function owns and hands
    // over to the File, which closes it once.
    #[allow(unsafe_code)]
    let stdin = unsafe { File::from_raw_handle(write_handle) };
    Ok((IsolatedChild { process, pid }, stdin))
}

#[cfg(test)]
mod tests {
    //! The child half is this test binary run again for one test, with
    //! [`CHECK`] set: it reports by its exit code (its output goes nowhere).
    use super::*;
    use std::io::{Read as _, Write as _};
    use std::os::windows::io::AsRawHandle as _;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;

    /// `<handle value>|<path of the file it should not be>`.
    const CHECK: &str = "BATONLY_WINPIPE_SPAWN_CHECK";

    /// The final path of `h`, if it is an open file handle in this process.
    fn path_of(h: usize) -> Option<String> {
        let mut buf = vec![0u16; 1024];
        // SAFETY: `buf` is writable for its length; an invalid handle makes
        // the call fail, it is not dereferenced by us.
        #[allow(unsafe_code)]
        let n = unsafe { GetFinalPathNameByHandleW(h as HANDLE, buf.as_mut_ptr(), 1024, 0) };
        (n > 0 && (n as usize) < buf.len()).then(|| String::from_utf16_lossy(&buf[..n as usize]))
    }

    /// The child half: exit 0 when the planted handle is not ours, the input
    /// arrived and the environment is only what was given.
    #[test]
    fn child_half_checks_what_it_inherited() {
        let Ok(spec) = std::env::var(CHECK) else {
            return; // A normal test run.
        };
        let (h, path) = spec.split_once('|').unwrap();
        let h: usize = h.parse().unwrap();
        let code = if path_of(h).is_some_and(|p| p.eq_ignore_ascii_case(path)) {
            3 // The planted handle came along.
        } else {
            let mut input = String::new();
            let _ = std::io::stdin().read_to_string(&mut input);
            if input != "hello\n" {
                4
            } else if std::env::var_os("PATH").is_some()
                || std::env::var_os("EXTRA").as_deref() != Some(OsStr::new("x y"))
            {
                5
            } else {
                0
            }
        };
        std::process::exit(code);
    }

    #[test]
    fn the_child_gets_its_input_and_not_a_planted_inheritable_handle() {
        let dir = tempfile::tempdir().unwrap();
        let file = std::fs::File::create(dir.path().join("planted")).unwrap();
        let h = file.as_raw_handle();
        // SAFETY: `h` is the open handle `file` owns, alive for this test.
        #[allow(unsafe_code)]
        unsafe {
            assert_ne!(
                SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT),
                0
            );
        }
        let planted = path_of(h as usize).unwrap();
        let spec = format!("{}|{planted}", h as usize);
        let exe = std::env::current_exe().unwrap();
        let root = std::env::var_os("SystemRoot").unwrap();
        let env = [
            (OsStr::new("SystemRoot"), root.as_os_str()),
            (OsStr::new(CHECK), OsStr::new(&spec)),
            (OsStr::new("EXTRA"), OsStr::new("x y")),
        ];
        let (child, mut stdin) = spawn_isolated(
            &exe,
            &[
                "--exact",
                "spawn::tests::child_half_checks_what_it_inherited",
                "--test-threads=1",
            ],
            &env,
            dir.path(),
        )
        .unwrap();
        stdin.write_all(b"hello\n").unwrap();
        drop(stdin);
        let until = Instant::now() + Duration::from_secs(60);
        let code = loop {
            if let Some(code) = child.try_wait().unwrap() {
                break code;
            }
            assert!(Instant::now() < until, "the child half did not end");
            std::thread::sleep(Duration::from_millis(50));
        };
        assert_eq!(
            code, 0,
            "3: the planted handle was inherited; 4: no input; 5: other environment"
        );
        drop(file);
    }

    #[test]
    fn a_child_is_ended_by_kill_and_its_end_is_seen() {
        let dir = tempfile::tempdir().unwrap();
        let exe = std::env::current_exe().unwrap();
        let root = std::env::var_os("SystemRoot").unwrap();
        // The child half without CHECK set returns at once; ask for a test
        // that does not exist and the harness ends quickly too. Here: one
        // that waits on its input, which is never closed until the kill.
        let env = [
            (OsStr::new("SystemRoot"), root.as_os_str()),
            (OsStr::new(CHECK), OsStr::new("0|none")),
        ];
        let (child, stdin) = spawn_isolated(
            &exe,
            &[
                "--exact",
                "spawn::tests::child_half_checks_what_it_inherited",
                "--test-threads=1",
            ],
            &env,
            dir.path(),
        )
        .unwrap();
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(child.try_wait().unwrap(), None, "it waits on its input");
        child.kill();
        let until = Instant::now() + Duration::from_secs(30);
        while child.try_wait().unwrap().is_none() {
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(20));
        }
        drop(stdin);
    }
}
