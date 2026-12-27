//! The hint about the hidden icon (Windows), and the other short messages
//! the icon shows as a notification.
//!
//! Windows 11 puts a new tray icon under the arrow next to the clock, and no
//! program can move itself out (the person does, in the taskbar settings).
//! Sam's rule (#1316): after each time the app is closed, the icon shows the
//! hint, until the person has put the icon on the taskbar. Whether it is
//! there is read from `HKCU\Control Panel\NotifyIconSettings` (a layout
//! Windows does not document); when that can't be read, the hint shows
//! once per start of the icon (the icon starts with sharing: at sign-in,
//! and again after a restart of sharing or of the icon).
//!
//! The hint says "is sharing" only while the state line says so.

use crate::state::Sharing;

/// The notification's title.
pub const TITLE: &str = "Batonly";
/// The hint.
pub const HIDDEN_ICON: &str = "Batonly is sharing in the background. To see its icon, select the up arrow next to the clock. To check whether sharing is on, open Batonly, Settings, Sharing.";
/// When the app could not be started from the icon without tying it to the
/// sharing part (so that turning sharing off could end it too).
pub const CANT_OPEN: &str = "Batonly could not be opened from here. Open it from the Start menu.";
/// The program's file name, as `NotifyIconSettings` records it.
pub const EXE_NAME: &str = "batonly-sharing.exe";

/// Whether this program's icon is on the taskbar, from the text of
/// `reg query "HKCU\Control Panel\NotifyIconSettings" /s` (`None`: the
/// query failed, or its text is not what this expects).
///
/// Each icon Windows has seen is a key with `ExecutablePath` (a path, maybe
/// starting with a known-folder id) and, once the person chose, `IsPromoted`
/// (`0x1` on the taskbar). An entry whose path ends in [`EXE_NAME`] counts;
/// none at all means not on the taskbar yet.
#[must_use]
pub fn promoted(query: Option<&str>) -> Option<bool> {
    let text = query?;
    let mut saw_root = false;
    let mut ours = false;
    let mut found_ours = false;
    let mut promoted = false;
    let mut flush = |ours: bool, this_promoted: bool| {
        if ours {
            found_ours = true;
            promoted |= this_promoted;
        }
    };
    let mut this_promoted = false;
    for raw in text.lines() {
        let line = raw.trim_end();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("HKEY_") {
            flush(ours, this_promoted);
            ours = false;
            this_promoted = false;
            if line
                .to_ascii_lowercase()
                .contains(r"\control panel\notifyiconsettings")
            {
                saw_root = true;
            }
            continue;
        }
        if !raw.starts_with(' ') {
            // Not a value line: not the text this expects.
            return None;
        }
        let mut parts = line.trim_start().splitn(3, "    ");
        let (Some(name), Some(kind), Some(data)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        match (name, kind) {
            ("ExecutablePath", "REG_SZ") => {
                let d = data.trim().to_ascii_lowercase();
                ours = d == EXE_NAME || d.ends_with(&format!("\\{EXE_NAME}"));
            }
            ("IsPromoted", "REG_DWORD") => this_promoted = data.trim() == "0x1",
            _ => {}
        }
    }
    flush(ours, this_promoted);
    if !saw_root {
        return None;
    }
    Some(found_ours && promoted)
}

/// When to show the hint. Two steps, so that the slow look at the taskbar
/// setting runs off the tray's thread: [`HintRule::check_due`] says when to
/// look, [`HintRule::decide`] what the answer means.
#[derive(Debug, Default)]
pub struct HintRule {
    app_was_running: bool,
    pending: bool,
    shown_unknown: bool,
}

impl HintRule {
    /// The app is (or is not) running now.
    pub fn app(&mut self, running: bool) {
        if self.app_was_running && !running {
            self.pending = true;
        }
        if running {
            self.pending = false;
        }
        self.app_was_running = running;
    }

    /// Whether to look now whether the icon is on the taskbar: after a quit
    /// of the app, once the icon is visible with a line that says sharing.
    pub fn check_due(&mut self, sharing: Sharing) -> bool {
        if !self.pending || !sharing.is_sharing() {
            return false;
        }
        self.pending = false;
        true
    }

    /// The look answered, but the icon can't show the hint now (hidden
    /// again, or its line no longer says sharing): keep it due for this
    /// quit, without using up anything.
    pub fn retry(&mut self) {
        self.pending = true;
    }

    /// Whether to show the hint, given what the look found. Call it only
    /// when the hint can be shown now ([`HintRule::retry`] otherwise).
    pub fn decide(&mut self, promoted: Option<bool>) -> bool {
        match promoted {
            Some(true) => false,
            Some(false) => true,
            None if self.shown_unknown => false,
            None => {
                self.shown_unknown = true;
                true
            }
        }
    }

    /// Both steps at once (for tests and simple callers).
    pub fn due(&mut self, sharing: Sharing, promoted: impl FnOnce() -> Option<bool>) -> bool {
        self.check_due(sharing) && self.decide(promoted())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const QUERY: &str = r"
HKEY_CURRENT_USER\Control Panel\NotifyIconSettings

HKEY_CURRENT_USER\Control Panel\NotifyIconSettings\1111
    ExecutablePath    REG_SZ    C:\Windows\explorer.exe
    IsPromoted    REG_DWORD    0x1

HKEY_CURRENT_USER\Control Panel\NotifyIconSettings\2222
    ExecutablePath    REG_SZ    {6D809377-6AF0-444B-8957-A3773F02200E}\Batonly\batonly-sharing.exe
    InitialTooltip    REG_SZ    Batonly: sharing is on
    IconSnapshot    REG_BINARY    89504E47
";

    #[test]
    fn our_entry_without_promotion_is_not_on_the_taskbar() {
        assert_eq!(promoted(Some(QUERY)), Some(false));
    }

    #[test]
    fn our_entry_promoted_is_on_the_taskbar_and_others_dont_count() {
        let q = format!("{QUERY}    IsPromoted    REG_DWORD    0x1\n");
        assert_eq!(promoted(Some(&q)), Some(true));
        let q = QUERY.replace("batonly-sharing.exe", "batonly-desktop.exe");
        assert_eq!(promoted(Some(&q)), Some(false), "the app's own icon");
        let q = format!("{QUERY}    IsPromoted    REG_DWORD    0x0\n");
        assert_eq!(promoted(Some(&q)), Some(false));
        let q = q.replace(
            r"\Batonly\batonly-sharing.exe",
            r"\Batonly\not-batonly-sharing.exe",
        );
        assert_eq!(promoted(Some(&q)), Some(false), "only the exact file name");
    }

    #[test]
    fn no_entry_yet_is_not_on_the_taskbar_and_odd_text_is_unknown() {
        assert_eq!(
            promoted(Some(
                "HKEY_CURRENT_USER\\Control Panel\\NotifyIconSettings\n"
            )),
            Some(false)
        );
        assert_eq!(promoted(None), None);
        assert_eq!(promoted(Some("")), None);
        assert_eq!(promoted(Some("ERROR: something\n")), None);
    }

    #[test]
    fn the_hint_shows_after_each_quit_until_the_icon_is_on_the_taskbar() {
        let mut h = HintRule::default();
        // Sign-in with the app never open: no quit, no hint.
        h.app(false);
        assert!(!h.due(Sharing::On, || Some(false)));
        for _ in 0..3 {
            h.app(true);
            assert!(!h.due(Sharing::On, || Some(false)), "app running");
            h.app(false);
            assert!(h.due(Sharing::On, || Some(false)));
            assert!(!h.due(Sharing::On, || Some(false)), "once per quit");
        }
        h.app(true);
        h.app(false);
        assert!(!h.due(Sharing::On, || Some(true)), "on the taskbar");
    }

    #[test]
    fn the_hint_waits_for_a_line_that_says_sharing() {
        let mut h = HintRule::default();
        h.app(true);
        h.app(false);
        assert!(!h.due(Sharing::CantTell, || Some(false)));
        assert!(h.due(Sharing::Starting, || Some(false)));
    }

    #[test]
    fn a_hint_that_could_not_be_shown_stays_due_and_uses_nothing_up() {
        let mut h = HintRule::default();
        h.app(true);
        h.app(false);
        assert!(h.check_due(Sharing::On));
        h.retry();
        assert!(h.check_due(Sharing::On));
        assert!(h.decide(None), "the one unknown hint is still there");
        assert!(!h.check_due(Sharing::On));
    }

    #[test]
    fn unknown_shows_once_only() {
        let mut h = HintRule::default();
        for expect in [true, false, false] {
            h.app(true);
            h.app(false);
            assert_eq!(h.due(Sharing::On, || None), expect);
        }
    }

    #[test]
    fn the_messages_fit_windows_and_say_nothing_false() {
        // NOTIFYICONDATAW: szInfoTitle 64, szInfo 256 UTF-16 units with the nul.
        assert!(TITLE.encode_utf16().count() < 64);
        for m in [HIDDEN_ICON, CANT_OPEN] {
            assert!(m.encode_utf16().count() < 256);
            let l = m.to_lowercase();
            for bad in ["off", "install", "service", "connector"] {
                assert!(!l.contains(bad), "{m:?} says {bad:?}");
            }
        }
        // Each text about the icon points to the one proof (#1316).
        assert!(HIDDEN_ICON.contains("Settings, Sharing"));
    }
}
