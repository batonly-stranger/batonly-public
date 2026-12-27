//! The sharing icon's way in (#1316 PR 2): the launch argument that opens
//! Settings, Sharing, and the "it runs" sign the icon looks for.
//!
//! **The argument.** The sharing icon (`crates/batonly-sharing-icon`) starts
//! this app with exactly one argument, [`OPEN_SHARING`]. Only that exact
//! argument, alone, counts ([`asks_sharing`]): anything else (another
//! value, more arguments, a long or odd one) opens the app as usual. It
//! opens a page and nothing more: it turns nothing on or off and answers no
//! question. Any program of this user can start the app with it; that
//! gains it nothing it lacks (it can start the app anyway, and the page
//! changes nothing until the person acts on it).
//!
//! **Turn sharing off (C52).** The icon's "Turn sharing off" starts the
//! app with exactly one other argument, [`OPEN_SHARING_OFF`], a fixed
//! string with no value ([`asks_sharing_off`], the same exact-and-alone
//! rule). It only asks: the app turns sharing off through the tray's own
//! turn-off, and only while sharing is on and the app's tray is up to
//! offer it (`Background::ask_sharing_off`); otherwise it is dropped. It
//! can only narrow: nothing it starts turns anything on. A program of this
//! user could start it, as it could stop the service itself. A restart
//! of the app keeps its arguments (see below), so the app's own restarts
//! leave a note first ([`restart`]) and a start that finds a fresh one
//! ignores the argument ([`restarted_just_now`]): only the icon's own
//! start asks.
//!
//! **The sign.** On Windows the app holds the named mutex [`APP_MUTEX`] from
//! its start to its end ([`hold_running_sign`]), so the sharing icon stays
//! hidden while the app's own icon speaks. When it can't be made, the app
//! starts anyway. Through an update it may drop for a moment (on Windows
//! the installer ends the app and starts the new one later): that can only
//! show the sharing icon, which says nothing false, and the installer stops
//! the sharing part, and with it the icon, before it replaces any file
//! (#1316 PR 3). The new app makes the sign again at its start.
//!
//! **Restarts.** A restart of the app (accepting new terms; on macOS and
//! Linux, an update) starts it with the same arguments, so an app the icon
//! started opens Settings, Sharing again afterwards. That is the page the
//! person asked for; it changes nothing. (#1348 looks at it again for macOS
//! and Linux, where the icon does not exist yet.)

use std::ffi::OsStr;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

/// The shortest time between two openings of Settings, Sharing from second
/// launches: more often only brings the window to the front.
pub const SHARING_EVERY: Duration = Duration::from_secs(3);

/// The one argument that opens Settings, Sharing.
pub const OPEN_SHARING: &str = "--open=sharing";

/// The app's "it runs" sign on Windows. The sharing icon has the same name
/// (`crates/batonly-sharing-icon/src/launch.rs`, `APP_MUTEX`); a test here
/// keeps the two the same whenever both are in the tree.
#[cfg_attr(not(windows), allow(dead_code))]
pub const APP_MUTEX: &str = "Local\\ai.batonly.desktop.running";

/// The one argument that asks the app to turn sharing off (C52). A fixed
/// string: no value goes after it.
pub const OPEN_SHARING_OFF: &str = "--open=sharing-off";

/// Whether the arguments after the program's own name are exactly
/// [`OPEN_SHARING`], alone.
#[must_use]
pub fn asks_sharing<I, S>(after_program: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    exactly(after_program, OPEN_SHARING)
}

/// Whether the arguments after the program's own name are exactly
/// [`OPEN_SHARING_OFF`], alone.
#[must_use]
pub fn asks_sharing_off<I, S>(after_program: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    exactly(after_program, OPEN_SHARING_OFF)
}

fn exactly<I, S>(after_program: I, arg: &str) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut it = after_program.into_iter();
    matches!(
        (it.next(), it.next()),
        (Some(a), None) if a.as_ref() == OsStr::new(arg)
    )
}

/// The note the app leaves in its data folder just before it restarts
/// itself ([`restart`]).
const RESTART_NOTE: &str = "restarting.note";

/// How long a restart note counts: a restart starts the new app at once.
pub const RESTART_NOTE_FOR: Duration = Duration::from_mins(2);

/// Restart the app as Tauri does (the same arguments), leaving a note in
/// `dir` first, so the new start knows its `--open=sharing-off`, if any,
/// is the old start's, not a new ask. A note that can't be written is
/// logged and the restart goes on.
pub fn restart<R: tauri::Runtime>(app: &tauri::AppHandle<R>, dir: &Path) -> ! {
    note_restart(dir);
    app.restart()
}

fn note_restart(dir: &Path) {
    if let Err(e) = std::fs::write(dir.join(RESTART_NOTE), b"") {
        batonly_core::elog!("batonly: the restart note was not written: {e}");
    }
}

/// Whether this start is the app's own restart: a note at most
/// [`RESTART_NOTE_FOR`] old (or dated ahead of `now`) is in `dir`. The
/// note is taken away either way, so it counts for one start only.
#[must_use]
pub fn restarted_just_now(dir: &Path, now: SystemTime) -> bool {
    let path = dir.join(RESTART_NOTE);
    let Ok(at) = std::fs::metadata(&path).and_then(|m| m.modified()) else {
        return false;
    };
    let _ = std::fs::remove_file(&path);
    now.duration_since(at)
        .map_or(true, |age| age <= RESTART_NOTE_FOR)
}

/// What a second launch of the app asks of the running one (Windows,
/// Linux: the single-instance plugin hands over its arguments, the
/// program's own name first).
// macOS keeps its own one-copy guard (`instance.rs`).
#[cfg_attr(target_os = "macos", allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondLaunch {
    /// The sharing icon's "See why…" (C52): open Settings, Sharing.
    SharingSettings,
    /// The sharing icon's "Turn sharing off": ask the running app's tray
    /// to turn it off, and nothing else.
    SharingOff,
    /// One `batonly:` link: the deep-link plugin handles it.
    Link,
    /// Anything else: bring the window back, as always.
    Show,
}

/// The second launch's arguments, read as above.
// macOS keeps its own one-copy guard (`instance.rs`).
#[cfg_attr(target_os = "macos", allow(dead_code))]
#[must_use]
pub fn second_launch(args: &[String]) -> SecondLaunch {
    let after = args.get(1..).unwrap_or_default();
    if asks_sharing(after) {
        return SecondLaunch::SharingSettings;
    }
    if asks_sharing_off(after) {
        return SecondLaunch::SharingOff;
    }
    // The deep-link plugin's own rule: exactly one argument, a batonly: URL.
    if after.len() == 1 && tauri::Url::parse(&after[0]).is_ok_and(|u| u.scheme() == "batonly") {
        return SecondLaunch::Link;
    }
    SecondLaunch::Show
}

/// Whether a second launch's Settings, Sharing may open now (at most once
/// per [`SHARING_EVERY`]); `last` is when it last did.
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub fn sharing_due(last: &Mutex<Option<Instant>>, now: Instant) -> bool {
    let mut last = last
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if last.is_some_and(|t| now.saturating_duration_since(t) < SHARING_EVERY) {
        return false;
    }
    *last = Some(now);
    true
}

/// Hold [`APP_MUTEX`] for the rest of the process's life (Windows). A
/// failure is logged and the app starts anyway: without the sign, the
/// sharing icon may show beside the app's own, which says nothing false.
pub fn hold_running_sign() {
    #[cfg(windows)]
    {
        static SIGN: std::sync::OnceLock<batonly_winpipe::NamedMutex> = std::sync::OnceLock::new();
        if let Some(m) = hold_sign(APP_MUTEX) {
            let _ = SIGN.set(m);
        }
    }
}

#[cfg(windows)]
fn hold_sign(name: &str) -> Option<batonly_winpipe::NamedMutex> {
    batonly_winpipe::NamedMutex::hold(name)
        .map_err(|e| batonly_core::elog!("batonly: the app's running sign was not made: {e}"))
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_exact_argument_alone_opens_sharing() {
        assert!(asks_sharing(["--open=sharing"]));
        let long = format!("--open=sharing{}", "x".repeat(100_000));
        let hostile: Vec<Vec<&str>> = vec![
            vec![],
            vec!["--open=Sharing"],
            vec!["--open=sharing "],
            vec![" --open=sharing"],
            vec!["--open=sharing\n"],
            vec!["--open=sharing\0"],
            vec!["--open=sharing\u{1b}[2J"],
            vec!["--open=settings"],
            vec!["--open"],
            vec!["--open", "sharing"],
            vec!["--open=sharing", "--open=sharing"],
            vec!["--open=sharing", "batonly://pair#abc"],
            vec!["batonly://pair#abc", "--open=sharing"],
            vec![long.as_str()],
        ];
        for args in hostile {
            assert!(!asks_sharing(&args), "{args:?}");
        }
    }

    #[test]
    fn a_second_launch_opens_sharing_only_for_the_exact_argument() {
        let v = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            second_launch(&v(&["batonly-desktop.exe", "--open=sharing"])),
            SecondLaunch::SharingSettings
        );
        assert_eq!(
            second_launch(&v(&["batonly-desktop.exe", "batonly://pair#abc"])),
            SecondLaunch::Link
        );
        for odd in [
            v(&[]),
            v(&["batonly-desktop.exe"]),
            v(&["batonly-desktop.exe", "--open=sharing", "--open=sharing"]),
            v(&[
                "batonly-desktop.exe",
                "--open=sharing",
                "batonly://pair#abc",
            ]),
            v(&["batonly-desktop.exe", "--open=sharing\u{7}"]),
            v(&["batonly-desktop.exe", &"--open=sharing".repeat(10_000)]),
            v(&["--open=sharing"]),
        ] {
            assert_eq!(second_launch(&odd), SecondLaunch::Show, "{odd:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn an_argument_that_is_not_text_opens_the_app_as_usual() {
        use std::os::unix::ffi::OsStrExt as _;
        assert!(!asks_sharing([OsStr::from_bytes(b"--open=sharing\xff")]));
    }

    #[test]
    fn the_icon_looks_for_the_same_sign_and_starts_us_with_the_same_argument() {
        // Whichever of the two pull requests merges first, this holds once
        // both are in: the icon's constants are these, character for
        // character.
        let icon = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../crates/batonly-sharing-icon/src/launch.rs");
        let Ok(text) = std::fs::read_to_string(&icon) else {
            return; // The icon is not in this tree yet.
        };
        let lit = |s: &str| format!("\"{}\"", s.replace('\\', "\\\\"));
        assert!(
            text.contains(&format!("pub const APP_MUTEX: &str = {};", lit(APP_MUTEX))),
            "the icon's APP_MUTEX differs from the app's"
        );
        assert!(
            text.contains(&format!(
                "pub const OPEN_SHARING: &str = {};",
                lit(OPEN_SHARING)
            )),
            "the icon's OPEN_SHARING differs from the app's"
        );
        assert!(
            text.contains(&format!(
                "pub const SHARING_OFF: &str = {};",
                lit(OPEN_SHARING_OFF)
            )),
            "the icon's SHARING_OFF differs from the app's"
        );
    }

    /// Condition 1 (C52): `--open=sharing-off` is a fixed string with no
    /// value; a value after it, or anything near it, is refused.
    #[test]
    fn sharing_off_is_a_fixed_argument_and_a_value_after_it_is_refused() {
        assert!(asks_sharing_off(["--open=sharing-off"]));
        let long = format!("--open=sharing-off{}", "x".repeat(100_000));
        let hostile: Vec<Vec<&str>> = vec![
            vec![],
            vec!["--open=sharing-off=1"],
            vec!["--open=sharing-off=all"],
            vec!["--open=sharing-off", "1"],
            vec!["--open=sharing-off", "--open=sharing-off"],
            vec!["--open=sharing-off", "--open=sharing"],
            vec!["--open=sharing", "--open=sharing-off"],
            vec!["--open=sharing-off", "batonly://pair#abc"],
            vec!["--open=Sharing-Off"],
            vec!["--open=sharing-off "],
            vec![" --open=sharing-off"],
            vec!["--open=sharing-off\n"],
            vec!["--open=sharing-off\0"],
            vec!["--open=sharing-on"],
            vec!["--open=sharing"],
            vec!["--open", "sharing-off"],
            vec![long.as_str()],
        ];
        for args in hostile {
            assert!(!asks_sharing_off(&args), "{args:?}");
        }
        let v = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            second_launch(&v(&["batonly-desktop.exe", "--open=sharing-off"])),
            SecondLaunch::SharingOff
        );
        for odd in [
            v(&["batonly-desktop.exe", "--open=sharing-off=1"]),
            v(&["batonly-desktop.exe", "--open=sharing-off", "1"]),
            v(&["--open=sharing-off"]),
        ] {
            assert_eq!(second_launch(&odd), SecondLaunch::Show, "{odd:?}");
        }
    }

    /// Condition 4 (C52), the argument's half: nothing near it reads as a
    /// request; there is no "on" reading at all (`SecondLaunch` has none).
    #[test]
    fn no_launch_argument_turns_sharing_on() {
        let v = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        for odd in [
            "--open=sharing-on",
            "--open=turn-on",
            "--open=sharing-off-on",
            "--sharing=on",
            "--open=sharing",
        ] {
            let got = second_launch(&v(&["batonly-desktop.exe", odd]));
            assert_ne!(got, SecondLaunch::SharingOff, "{odd}");
        }
    }

    #[test]
    fn a_restart_note_counts_once_and_only_while_fresh() {
        let dir = tempfile::tempdir().unwrap();
        let now = SystemTime::now();
        assert!(!restarted_just_now(dir.path(), now));
        note_restart(dir.path());
        assert!(restarted_just_now(dir.path(), now));
        // Taken: the next start is not a restart.
        assert!(!restarted_just_now(dir.path(), now));
        // An old note (a restart that never came back) counts for nothing,
        // and goes.
        note_restart(dir.path());
        let old = now - RESTART_NOTE_FOR - Duration::from_secs(1);
        std::fs::File::options()
            .write(true)
            .open(dir.path().join(RESTART_NOTE))
            .unwrap()
            .set_modified(old)
            .unwrap();
        assert!(!restarted_just_now(dir.path(), now));
        assert!(!dir.path().join(RESTART_NOTE).exists());
    }

    #[test]
    fn a_second_launch_opens_sharing_at_most_every_three_seconds() {
        let last = Mutex::new(None);
        let t = Instant::now();
        assert!(sharing_due(&last, t));
        assert!(!sharing_due(&last, t + Duration::from_secs(1)));
        assert!(!sharing_due(&last, t + Duration::from_millis(2_999)));
        assert!(sharing_due(&last, t + SHARING_EVERY));
    }

    #[cfg(windows)]
    #[test]
    fn the_sign_is_held_until_dropped() {
        // A name of its own, not the app's: a test must not hide a real icon.
        let name = format!("Local\\batonly-desktop-test-{}", std::process::id());
        let sign = hold_sign(&name).unwrap();
        assert!(batonly_winpipe::mutex_exists(&name));
        drop(sign);
        assert!(!batonly_winpipe::mutex_exists(&name));
    }
}
