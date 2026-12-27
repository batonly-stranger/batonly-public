//! End the desktop app's process (C109 #1943, follow-up): the installer's
//! `stop` step ends an older app that has no close event, once nothing is in
//! the way of the stop (sharing off). The app's own window-close hides it
//! (`keep_running`, the default) instead of quitting, so the step ends the
//! process behind the app's windows. The windows are found with
//! `EnumWindows`, which sees only this session's desktop, each is matched by
//! its process's full image path — this install's desktop app, not some other
//! program — and the process is ended with `TerminateProcess` — the same end
//! the app's own Quit brings about, after the caller has checked that no
//! connector is in the way (#1494).

use std::collections::HashSet;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, HWND, LPARAM};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
    QueryFullProcessImageNameW, TerminateProcess,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{EnumWindows, GetWindowThreadProcessId};

use crate::image_path::same_image_path;

/// The full image path of the process behind the open handle `h`, in the
/// Win32 path form; `None` when it cannot be read.
fn image_path_of(h: HANDLE) -> Option<String> {
    // A full image path of up to 32767 characters and its NUL, as much as
    // the install folder can be (profiles.rs `install_folder`), on the heap:
    // larger than a stack array may be.
    let mut path = vec![0u16; 32_768];
    let mut len = u32::try_from(path.len()).unwrap_or(0);
    // SAFETY: `h` is open with PROCESS_QUERY_LIMITED_INFORMATION; `path`
    // holds `len` characters and `len` is a live local.
    #[allow(unsafe_code)]
    let ok = unsafe {
        QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, path.as_mut_ptr(), &raw mut len)
    };
    if ok == 0 {
        return None;
    }
    let n = usize::try_from(len).unwrap_or(0).min(path.len());
    Some(String::from_utf16_lossy(&path[..n]))
}

/// End every top-level window's process whose full image path is
/// `process_path` (this install's app exe; the compare is case-insensitive,
/// and a `\\?\` prefix or a `/` for `\` is the same), each once; whether at
/// least one was ended. Nothing is stopped politely — this is the end of the
/// app's own process, reached only when the caller has seen that no connector
/// is in the way.
#[must_use]
pub fn terminate_by_image(process_path: &str) -> bool {
    extern "system" fn each(hwnd: HWND, state: LPARAM) -> windows_sys::core::BOOL {
        // SAFETY: `state` is the address of the caller's live local, which
        // outlives `EnumWindows`; only this callback touches it meanwhile.
        #[allow(unsafe_code)]
        let (target, ended, seen) = unsafe { &mut *(state as *mut (&str, bool, HashSet<u32>)) };
        let mut pid = 0u32;
        // SAFETY: `hwnd` is the window Windows is enumerating; `pid` is a
        // live local written by the call.
        #[allow(unsafe_code)]
        unsafe {
            GetWindowThreadProcessId(hwnd, &raw mut pid);
        }
        if pid == 0 || !seen.insert(pid) {
            return 1;
        }
        // One open handle for the read and the end: the process object stays
        // pinned by the handle, so a pid used again between the two can not
        // put another process in the way of this one's end.
        // SAFETY: a plain call with no pointers; the handle it returns is
        // closed below, once.
        #[allow(unsafe_code)]
        let h = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
                0,
                pid,
            )
        };
        if h.is_null() {
            return 1;
        }
        if image_path_of(h).is_some_and(|p| same_image_path(&p, target)) {
            // SAFETY: `h` is the open handle above; 0 is the process's own
            // exit code (the app was asked to end).
            #[allow(unsafe_code)]
            let ok = unsafe { TerminateProcess(h, 0) };
            *ended |= ok != 0;
        }
        // SAFETY: `h` was returned open above and is closed exactly once.
        #[allow(unsafe_code)]
        unsafe {
            CloseHandle(h);
        }
        1
    }
    let mut state = (process_path, false, HashSet::<u32>::new());
    // SAFETY: `each` matches WNDENUMPROC; the parameter is the address of
    // `state`, a live local for the whole call.
    #[allow(unsafe_code)]
    unsafe {
        EnumWindows(Some(each), (&raw mut state) as LPARAM);
    }
    state.1
}
