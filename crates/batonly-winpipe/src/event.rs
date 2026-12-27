//! A named event the desktop app waits on, so the installer can ask it to
//! close (C109, #1943): the app holds [`NamedEvent`] for its whole life, a
//! thread of its own waits on it, and the installer's `stop` step signals it
//! by name ([`signal`]) to ask the app to stop sharing and end. Nothing is
//! read or written over it: the signal is the whole message, and any program
//! of this user can send it (it can already stop the connector itself).
//!
//! The event is auto-reset, so one signal wakes exactly one waiter and is
//! then cleared: the app the signal is for stops and ends, and a new app
//! started right after an install (which opens the same event) is not told
//! to close by the old signal. A name in the `Local\` namespace is the
//! session's own: another signed-in session's app is not this one.

use std::io;

use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{
    CreateEventW, EVENT_MODIFY_STATE, OpenEventW, SetEvent, WaitForSingleObject,
};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// A named event this process keeps open; dropping it closes it.
#[derive(Debug)]
pub struct NamedEvent(usize);

impl NamedEvent {
    /// Create (or open, when it exists) the auto-reset event `name`,
    /// unsignaled, and keep it open. One process holds it while its waiter
    /// thread waits on it.
    ///
    /// # Errors
    ///
    /// Windows's error, for example a name that is taken by another kind of
    /// object, or one this user may not open.
    pub fn hold(name: &str) -> io::Result<Self> {
        let name = wide(name);
        // SAFETY: `name` is NUL-terminated and lives for the whole call. No
        // security attributes are given, so the event gets the default access
        // list of this process's token; `Local\` keeps it to this session.
        // It is auto-reset and starts unsignaled: one signal wakes one waiter
        // and is cleared.
        #[allow(unsafe_code)]
        let h = unsafe { CreateEventW(std::ptr::null(), 0, 0, name.as_ptr()) };
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(h as usize))
    }

    /// Wait until the event is signaled, consuming the signal (the event is
    /// auto-reset). Returns false only if the wait failed (the handle is
    /// gone), which the caller may treat as "not asked".
    #[must_use]
    pub fn wait(&self) -> bool {
        // SAFETY: the handle came from CreateEventW above and is open. The
        // wait is infinite: the thread's whole job is to wait for the signal.
        #[allow(unsafe_code)]
        unsafe {
            WaitForSingleObject(self.0 as _, u32::MAX) == WAIT_OBJECT_0
        }
    }
}

impl Drop for NamedEvent {
    fn drop(&mut self) {
        // SAFETY: the handle came from CreateEventW above, is owned by this
        // value only, and is closed exactly once, here.
        #[allow(unsafe_code)]
        unsafe {
            CloseHandle(self.0 as _);
        }
    }
}

/// Signal the event named `name` (the installer's ask). False when no such
/// event exists, or it cannot be opened: nothing is listening, and the
/// caller goes on (there is no app to close).
#[must_use]
pub fn signal(name: &str) -> bool {
    let name = wide(name);
    // SAFETY: `name` is NUL-terminated and lives for the whole call; a
    // returned handle is closed once, right away; the error is read right
    // after the call that set it.
    #[allow(unsafe_code)]
    unsafe {
        let h = OpenEventW(EVENT_MODIFY_STATE, 0, name.as_ptr());
        if h.is_null() {
            return false;
        }
        let set = SetEvent(h) != 0;
        CloseHandle(h);
        set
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
    fn a_signal_wakes_a_waiter_and_is_consumed() {
        let name = unique();
        let event = NamedEvent::hold(&name).unwrap();
        assert!(signal(&name));
        assert!(event.wait(), "the signal wakes the waiter");
        drop(event);
        assert!(!signal(&name), "closed: nobody is listening");
    }

    #[test]
    fn a_waiter_blocks_until_signaled() {
        let name = unique();
        let event = NamedEvent::hold(&name).unwrap();
        let (ready, start) = std::sync::mpsc::channel::<()>();
        let waiter = std::thread::spawn(move || {
            ready.send(()).unwrap();
            event.wait()
        });
        // The waiter is at `WaitForSingleObject`: signal it from here.
        start.recv().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(signal(&name));
        assert!(waiter.join().unwrap());
    }
}
