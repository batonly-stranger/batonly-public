//! A named mutex as a "this program runs" sign (#1316): the desktop app
//! holds `Local\ai.batonly.desktop.running` for its whole life, and the
//! sharing icon only looks whether it exists (it opens and closes it, never
//! holds it), to stay hidden while the app shows its own icon.
//!
//! Nobody waits on or owns the mutex: its existence is the sign. Windows
//! removes it when the last handle is closed, so the sign ends with the
//! program, also when it crashes. A name in the `Local\` namespace is the
//! session's own: another signed-in session's app is not this one.

use std::io;

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, GetLastError};
use windows_sys::Win32::System::Threading::{
    CreateMutexW, OpenMutexW, SYNCHRONIZATION_SYNCHRONIZE,
};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// A named mutex this process keeps open; dropping it closes it.
#[derive(Debug)]
pub struct NamedMutex(usize);

impl NamedMutex {
    /// Create (or open, when it exists) the mutex `name` and keep it open.
    ///
    /// # Errors
    ///
    /// Windows's error, for example a name that is taken by another kind
    /// of object, or one this user may not open.
    pub fn hold(name: &str) -> io::Result<Self> {
        let name = wide(name);
        // SAFETY: `name` is NUL-terminated and lives for the whole call. No
        // security attributes are given, so the mutex gets the default
        // access list of this process's token (on an interactive app: the
        // user, SYSTEM and Administrators); `Local\` keeps it to this
        // session. It is not owned by this thread: only its existence
        // counts.
        #[allow(unsafe_code)]
        let h = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(h as usize))
    }
}

impl Drop for NamedMutex {
    fn drop(&mut self) {
        // SAFETY: the handle came from CreateMutexW above, is owned by this
        // value only, and is closed exactly once, here.
        #[allow(unsafe_code)]
        unsafe {
            CloseHandle(self.0 as _);
        }
    }
}

/// Whether a mutex named `name` exists in reach of this process. One that
/// exists but may not be opened by this user still counts.
#[must_use]
pub fn mutex_exists(name: &str) -> bool {
    let name = wide(name);
    // SAFETY: `name` is NUL-terminated and lives for the whole call; a
    // returned handle is closed once, right away; the error is read right
    // after the call that set it.
    #[allow(unsafe_code)]
    unsafe {
        let h = OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, 0, name.as_ptr());
        if h.is_null() {
            return GetLastError() == ERROR_ACCESS_DENIED;
        }
        CloseHandle(h);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique() -> String {
        format!(
            "Local\\batonly-winpipe-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        )
    }

    #[test]
    fn the_sign_exists_while_held_and_ends_with_the_last_handle() {
        let name = unique();
        assert!(!mutex_exists(&name));
        let first = NamedMutex::hold(&name).unwrap();
        assert!(mutex_exists(&name));
        // A second holder (an update's new process before the old ends).
        let second = NamedMutex::hold(&name).unwrap();
        drop(first);
        assert!(mutex_exists(&name), "still held by the second");
        drop(second);
        assert!(!mutex_exists(&name));
    }
}
