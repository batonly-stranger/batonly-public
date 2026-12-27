//! Typing that is not shown (C102, #1822): `batonly connector key add` and
//! `web-search add` without a file ask for the key at the console with its
//! echo off, so it never shows on screen. `SetConsoleMode` has no safe
//! binding.
//!
//! A Ctrl-C (or Ctrl-Break, or the console closing) while the echo is off
//! ends the process through the console's own handler, which runs no
//! `Drop`: a handler of ours ([`on_ctrl`]) runs first and puts the mode
//! back, then lets the default handler end the process (#1899, Randy).

use std::io;
use std::sync::{Mutex, PoisonError};

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Console::{
    CONSOLE_MODE, ENABLE_ECHO_INPUT, GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE,
    SetConsoleCtrlHandler, SetConsoleMode,
};
use windows_sys::core::BOOL;

/// The console input handle (as a number: a handle is not `Send`) and the
/// mode to put back while the echo is off; `None` otherwise.
static SAVED: Mutex<Option<(usize, CONSOLE_MODE)>> = Mutex::new(None);

/// [`on_ctrl`] as the handler type Windows takes.
const HANDLER: unsafe extern "system" fn(u32) -> BOOL = on_ctrl;

/// Put back the mode [`SAVED`] holds, if any.
fn restore_saved() {
    let saved = *SAVED.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((handle, mode)) = saved {
        // SAFETY: the process's own standard input handle, which it keeps
        // open; a mode value only.
        #[allow(unsafe_code)]
        let _ = unsafe { SetConsoleMode(handle as HANDLE, mode) };
    }
}

/// The console control handler: the mode back, then `FALSE`, so the next
/// handler (the default one, which ends the process) runs as before. A
/// safe function, given to Windows as the handler type ([`HANDLER`]).
extern "system" fn on_ctrl(_ctrl_type: u32) -> BOOL {
    restore_saved();
    0
}

/// The console's input with its echo off until this is dropped, when the
/// mode it had is put back.
#[derive(Debug)]
pub struct EchoOff {
    handle: HANDLE,
    before: CONSOLE_MODE,
}

/// Turn the echo of the console's input off.
///
/// # Errors
///
/// Standard input is not a console, or Windows refused the change.
pub fn echo_off() -> io::Result<EchoOff> {
    // SAFETY: no pointer is passed; the handle returned is the process's
    // own standard input (not owned here, never closed).
    #[allow(unsafe_code)]
    let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::from(io::ErrorKind::Unsupported));
    }
    let mut before: CONSOLE_MODE = 0;
    // SAFETY: `handle` is the valid standard input handle above and
    // `before` a live local the call writes once.
    #[allow(unsafe_code)]
    let ok = unsafe { GetConsoleMode(handle, &raw mut before) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    *SAVED.lock().unwrap_or_else(PoisonError::into_inner) = Some((handle as usize, before));
    // SAFETY: `on_ctrl` is a function of this program that lives as long as
    // the process; it only reads `SAVED` and sets a mode.
    #[allow(unsafe_code)]
    let ok = unsafe { SetConsoleCtrlHandler(Some(HANDLER), 1) };
    if ok == 0 {
        *SAVED.lock().unwrap_or_else(PoisonError::into_inner) = None;
        return Err(io::Error::last_os_error());
    }
    // SAFETY: as above; a mode value only.
    #[allow(unsafe_code)]
    let ok = unsafe { SetConsoleMode(handle, before & !ENABLE_ECHO_INPUT) };
    if ok == 0 {
        let e = io::Error::last_os_error();
        remove_handler();
        return Err(e);
    }
    Ok(EchoOff { handle, before })
}

/// Take the handler and the saved mode away again.
fn remove_handler() {
    *SAVED.lock().unwrap_or_else(PoisonError::into_inner) = None;
    // SAFETY: the same function `echo_off` added.
    #[allow(unsafe_code)]
    let _ = unsafe { SetConsoleCtrlHandler(Some(HANDLER), 0) };
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        // The mode first, then the handler: a Ctrl-C in between still
        // finds the handler, which only sets the same mode again (Randy on
        // 1899).
        // SAFETY: the standard input handle read in `echo_off`, which the
        // process keeps open; a mode value only.
        #[allow(unsafe_code)]
        let _ = unsafe { SetConsoleMode(self.handle, self.before) };
        remove_handler();
    }
}
