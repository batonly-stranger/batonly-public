//! The warning box an installer step shows (#1480, #1494).
//!
//! An installer's custom action has no window of its own, and Windows does
//! not let a background process take the foreground, so a plain box can
//! open behind the installer's own "Please wait" window. The box is owned
//! by the installer's window instead: Windows keeps an owned window above
//! its owner. That window is either one of the dialogs a package authors
//! (classes `MsiDialogCloseClass`, `MsiDialogNoCloseClass`) or, when the
//! uninstall runs with Windows Installer's built-in basic interface
//! (`msiexec /x`, "Are you sure you want to uninstall this product?"), a
//! plain dialog of `msiexec.exe` itself; #1480 knew only the first kind.
//! Once shown, the box is also lifted to the top of the topmost windows for
//! a few seconds, for the case no installer window is found.

/// Whether a window class is one of Windows Installer's own authored
/// dialogs.
#[must_use]
pub fn installer_class(class: &str) -> bool {
    matches!(class, "MsiDialogCloseClass" | "MsiDialogNoCloseClass")
}

/// Whether a program path is Windows Installer's own `msiexec.exe`, whose
/// windows (its built-in "Please wait while Windows configures ..." among
/// them) the box may be owned by. Only the file name counts; Windows file
/// names ignore case.
#[must_use]
pub fn installer_image(path: &str) -> bool {
    path.rsplit(['\\', '/'])
        .next()
        .is_some_and(|name| name.eq_ignore_ascii_case("msiexec.exe"))
}

/// One shown top-level window, as the owner search sees it.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Seen {
    /// Its class is one of the installer's authored dialogs.
    pub(crate) authored: bool,
    /// It belongs to an `msiexec.exe` process.
    pub(crate) msiexec: bool,
}

/// Which of the shown windows (topmost first) owns the box: the first
/// authored installer dialog, else the first window of `msiexec.exe`, else
/// none.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn pick_owner(windows: &[Seen]) -> Option<usize> {
    windows
        .iter()
        .position(|w| w.authored)
        .or_else(|| windows.iter().position(|w| w.msiexec))
}

#[cfg(windows)]
mod imp {
    use super::{Seen, installer_class, installer_image, pick_owner};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{CloseHandle, HWND, LPARAM};
    use windows_sys::Win32::System::Threading::{
        GetCurrentThreadId, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumThreadWindows, EnumWindows, GetClassNameW, GetWindowThreadProcessId, HWND_TOPMOST,
        IDRETRY, IsWindowVisible, MB_ICONWARNING, MB_OK, MB_RETRYCANCEL, MB_SETFOREGROUND,
        MB_TOPMOST, MESSAGEBOX_STYLE, MessageBoxW, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE,
        SetWindowPos,
    };

    /// How long after it shows the box is lifted to the top again, and how
    /// often: in case the installer's window is raised above it meanwhile.
    const LIFT_FOR: Duration = Duration::from_secs(10);
    const LIFT_EVERY: Duration = Duration::from_millis(250);

    /// Show `text` in a warning box on this desktop and wait until it is
    /// closed. For an installer's action, which has no window of its own:
    /// the box is owned by the installer's own window where one is shown,
    /// is topmost, and is lifted to the top once shown.
    pub fn show_warning(title: &str, text: &str) {
        let _ = message_box(title, text, MB_OK | MB_ICONWARNING);
    }

    /// Ask the owner, with "Retry" and "Cancel", whether to try again; true
    /// for Retry (C109 #1943, follow-up: the stop step asks the owner of an
    /// older app to turn sharing off and close Batonly, then try again).
    /// Shown and lifted as [`show_warning`] is; the two buttons are
    /// Windows's own, so nothing here is Batonly's wording.
    #[must_use]
    pub fn ask_retry(title: &str, text: &str) -> bool {
        message_box(title, text, MB_RETRYCANCEL | MB_ICONWARNING) == IDRETRY
    }

    /// [`show_warning`]'s and [`ask_retry`]'s box: `flags` carries the
    /// buttons and the icon, and the call adds topmost and foreground, and
    /// the lift.
    fn message_box(title: &str, text: &str, mut flags: MESSAGEBOX_STYLE) -> i32 {
        let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(Some(0)).collect() };
        let (title, text) = (wide(title), wide(text));
        let owner = installer_window();
        // SAFETY: a plain call with no arguments.
        #[allow(unsafe_code)]
        let thread = unsafe { GetCurrentThreadId() };
        // Detached: it ends by itself, or with the process once the box is
        // closed.
        std::thread::spawn(move || lift(thread));
        flags |= MB_SETFOREGROUND | MB_TOPMOST;
        // SAFETY: both strings are NUL-terminated and live for the whole
        // call; the owner is a window handle just found, or none. A window
        // that closed meanwhile is an invalid owner, which Windows refuses
        // with an error (no box) rather than undefined behaviour; it is then
        // shown unowned.
        #[allow(unsafe_code)]
        let shown = unsafe { MessageBoxW(owner, text.as_ptr(), title.as_ptr(), flags) };
        if shown != 0 || owner.is_null() {
            return shown;
        }
        // SAFETY: as above, with no owner.
        #[allow(unsafe_code)]
        unsafe {
            MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), flags)
        }
    }

    /// The class of `hwnd`, as far as 64 characters go.
    fn class_of(hwnd: HWND) -> String {
        let mut class = [0u16; 64];
        // SAFETY: `hwnd` is a window Windows is enumerating (a stale one
        // gives 0); `class` is a writable buffer of 64 characters owned by
        // this frame.
        #[allow(unsafe_code)]
        let n = unsafe { GetClassNameW(hwnd, class.as_mut_ptr(), 64) };
        let n = usize::try_from(n).unwrap_or(0).min(class.len());
        String::from_utf16_lossy(&class[..n])
    }

    /// Whether the process that made `hwnd` runs `msiexec.exe`. `false`
    /// when it can't be read.
    fn of_msiexec(hwnd: HWND) -> bool {
        let mut pid = 0u32;
        // SAFETY: `hwnd` as above; `pid` is a live local.
        #[allow(unsafe_code)]
        unsafe {
            GetWindowThreadProcessId(hwnd, &raw mut pid);
        }
        if pid == 0 {
            return false;
        }
        // SAFETY: a plain call with no pointers; the handle it returns is
        // closed below, once.
        #[allow(unsafe_code)]
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return false;
        }
        let mut path = [0u16; 1024];
        let mut len = 1024u32;
        // SAFETY: `h` is the open handle above, with
        // PROCESS_QUERY_LIMITED_INFORMATION; `path` holds `len` characters
        // and `len` is a live local.
        #[allow(unsafe_code)]
        let ok = unsafe {
            QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, path.as_mut_ptr(), &raw mut len)
        };
        // SAFETY: `h` was returned open above and is closed exactly once.
        #[allow(unsafe_code)]
        unsafe {
            CloseHandle(h);
        }
        let n = usize::try_from(len).unwrap_or(0).min(path.len());
        ok != 0 && installer_image(&String::from_utf16_lossy(&path[..n]))
    }

    /// The installer's window on this desktop that owns the box (see
    /// [`pick_owner`]); none when there is none.
    fn installer_window() -> HWND {
        extern "system" fn each(hwnd: HWND, found: LPARAM) -> windows_sys::core::BOOL {
            // SAFETY: `hwnd` is the window Windows is enumerating.
            #[allow(unsafe_code)]
            let visible = unsafe { IsWindowVisible(hwnd) != 0 };
            if visible {
                let seen = Seen {
                    authored: installer_class(&class_of(hwnd)),
                    msiexec: of_msiexec(hwnd),
                };
                if seen.authored || seen.msiexec {
                    // SAFETY: `found` is the address of the caller's live
                    // local Vec, which outlives `EnumWindows`; only this
                    // callback touches it meanwhile.
                    #[allow(unsafe_code)]
                    let list = unsafe { &mut *(found as *mut Vec<(HWND, Seen)>) };
                    list.push((hwnd, seen));
                }
            }
            1
        }
        let mut found: Vec<(HWND, Seen)> = Vec::new();
        // SAFETY: `each` matches WNDENUMPROC; the parameter is the address
        // of `found`, a live local for the whole call.
        #[allow(unsafe_code)]
        unsafe {
            EnumWindows(Some(each), (&raw mut found) as LPARAM);
        }
        let seen: Vec<Seen> = found.iter().map(|(_, s)| *s).collect();
        pick_owner(&seen).map_or(std::ptr::null_mut(), |i| found[i].0)
    }

    /// The box `thread` shows (a shown `#32770` window of that thread), if
    /// it is up.
    fn box_of(thread: u32) -> HWND {
        extern "system" fn each(hwnd: HWND, found: LPARAM) -> windows_sys::core::BOOL {
            // SAFETY: `hwnd` is the window Windows is enumerating.
            #[allow(unsafe_code)]
            let visible = unsafe { IsWindowVisible(hwnd) != 0 };
            if visible && class_of(hwnd) == "#32770" {
                // SAFETY: `found` is the address of the caller's live local
                // HWND, which outlives `EnumThreadWindows`; it is written
                // once and the enumeration stops.
                #[allow(unsafe_code)]
                unsafe {
                    *(found as *mut HWND) = hwnd;
                }
                return 0;
            }
            1
        }
        let mut found: HWND = std::ptr::null_mut();
        // SAFETY: `each` matches WNDENUMPROC; the parameter is the address
        // of `found`, a live local for the whole call.
        #[allow(unsafe_code)]
        unsafe {
            EnumThreadWindows(thread, Some(each), (&raw mut found) as LPARAM);
        }
        found
    }

    /// Put the box `thread` shows at the top of the topmost windows, again
    /// and again for [`LIFT_FOR`] from when it is first seen. Only its
    /// place in the stack changes: it is not activated, moved or resized,
    /// which a background process may do without the foreground.
    fn lift(thread: u32) {
        let start = Instant::now();
        let mut first: Option<Instant> = None;
        // Wait up to a minute for the box to show, then lift it while it is
        // up, for LIFT_FOR.
        while start.elapsed() < Duration::from_secs(60)
            && first.is_none_or(|t| t.elapsed() < LIFT_FOR)
        {
            let hwnd = box_of(thread);
            if hwnd.is_null() {
                if first.is_some() {
                    return;
                }
            } else {
                first.get_or_insert_with(Instant::now);
                // SAFETY: `hwnd` is the box just found (a stale handle
                // makes the call fail, nothing more).
                #[allow(unsafe_code)]
                unsafe {
                    SetWindowPos(
                        hwnd,
                        HWND_TOPMOST,
                        0,
                        0,
                        0,
                        0,
                        SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
                    );
                }
            }
            std::thread::sleep(LIFT_EVERY);
        }
    }
}

#[cfg(windows)]
pub use imp::{ask_retry, show_warning};

#[cfg(test)]
mod tests {
    use super::{Seen, installer_class, installer_image, pick_owner};

    #[test]
    fn only_windows_installers_own_dialogs_are_authored_installer_windows() {
        assert!(installer_class("MsiDialogCloseClass"));
        assert!(installer_class("MsiDialogNoCloseClass"));
        for other in [
            "",
            "msidialogcloseclass",
            "MsiDialogCloseClass ",
            "#32770",
            "Batonly",
        ] {
            assert!(!installer_class(other), "{other}");
        }
    }

    #[test]
    fn only_msiexec_itself_is_the_installer_program() {
        for yes in [
            r"C:\Windows\System32\msiexec.exe",
            r"C:\Windows\SysWOW64\MSIEXEC.EXE",
            r"\\?\C:\Windows\System32\MsiExec.exe",
            "msiexec.exe",
        ] {
            assert!(installer_image(yes), "{yes}");
        }
        for no in [
            "",
            r"C:\Windows\System32\msiexec.exe.bak",
            r"C:\Users\x\Downloads\notmsiexec.exe",
            r"C:\Windows\System32\msiexec",
            r"C:\msiexec.exe\explorer.exe",
            r"C:\Program Files\Batonly\batonly-connectorw.exe",
        ] {
            assert!(!installer_image(no), "{no}");
        }
    }

    /// #1494: the basic interface's "Please wait" window is a plain dialog
    /// of msiexec.exe; it owns the box when no authored dialog is shown.
    #[test]
    fn the_box_is_owned_by_an_authored_dialog_else_by_msiexec_else_by_none() {
        let other = Seen {
            authored: false,
            msiexec: false,
        };
        let basic = Seen {
            authored: false,
            msiexec: true,
        };
        let authored = Seen {
            authored: true,
            msiexec: true,
        };
        assert_eq!(pick_owner(&[]), None);
        assert_eq!(pick_owner(&[other, other]), None);
        assert_eq!(pick_owner(&[other, basic, other]), Some(1));
        assert_eq!(pick_owner(&[basic, other, authored]), Some(2));
        assert_eq!(pick_owner(&[authored, basic]), Some(0));
        let authored_elsewhere = Seen {
            authored: true,
            msiexec: false,
        };
        assert_eq!(pick_owner(&[basic, authored_elsewhere]), Some(1));
    }
}
