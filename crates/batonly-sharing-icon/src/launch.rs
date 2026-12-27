//! Opening the app from the icon: which program, with which argument, and
//! the environment it gets.
//!
//! The app is started by its fixed path beside this program, with a fixed
//! argument list, its standard streams null and a fresh environment of the
//! signed-in user (not the icon's, which came from the sharing part).
//!
//! Handles: the icon makes its own standard handles not inheritable, and
//! opens nothing inheritable itself. Windows hands a new program every
//! inheritable handle of its parent, so any *other* inheritable handle the
//! sharing part passed to the icon would reach the app too: the sharing part
//! starts the icon with none (#1316 PR 3, a requirement on that PR).
//!
//! On Windows the app is started outside the sharing part's job, so turning
//! sharing off (which ends that job) can't end it. Two ways, in this order
//! ([`WAYS`], [`open`]):
//!
//! 1. [`Way::OutsideJob`]: started directly, asking to leave the job
//!    (`CREATE_BREAKAWAY_FROM_JOB`). Windows refuses this with "access
//!    denied" when the job does not allow it, and the sign-in task's job on
//!    Windows 10 and later does not (#1481).
//! 2. [`Way::Shell`]: Explorer's shell starts it (the desktop's
//!    `IShellDispatch2::ShellExecute`), so it is Explorer's child, never in
//!    the job, with Explorer's (the signed-in user's) environment.
//!
//! There is deliberately no third way "inside the job": the job is ended
//! when sharing is turned off (`schtasks /End`), which would end the app
//! while it turns sharing off. When both ways fail, the icon says to open
//! Batonly from the Start menu. Every failure is written to the icon's log
//! ([`crate::log`]).
//!
//! The app reads `--open=sharing` from #1316 PR 2 on, and
//! `--open=sharing-off` from C52 on (it acts on it only while sharing is
//! on and its own menu is there, and then does exactly what that menu's
//! "Turn sharing off" does); an older app opens as usual.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

use crate::menu::Action;

/// The app's program name beside this one.
#[cfg(windows)]
pub const APP_EXE: &str = "batonly-desktop.exe";
/// The app's program name beside this one.
#[cfg(not(windows))]
pub const APP_EXE: &str = "batonly-desktop";

/// The argument that opens Settings, Sharing (#1316 PR 2): "See why…".
pub const OPEN_SHARING: &str = "--open=sharing";

/// The argument that asks the app to turn sharing off as its own menu's
/// "Turn sharing off" does (C52): fixed, with no value.
pub const SHARING_OFF: &str = "--open=sharing-off";

/// The named mutex the app holds while it runs (#1316 PR 2 creates it).
/// In the session's own namespace: another session's app is not this one.
pub const APP_MUTEX: &str = "Local\\ai.batonly.desktop.running";

/// The app's path: beside this program, never through `PATH`.
#[must_use]
pub fn app_path(own_exe: &Path) -> Option<PathBuf> {
    Some(own_exe.parent()?.join(APP_EXE))
}

/// The arguments for `action`: none, or exactly one fixed argument.
#[must_use]
pub fn args(action: Action) -> &'static [&'static str] {
    match action {
        Action::OpenBatonly => &[],
        Action::SeeWhy => &[OPEN_SHARING],
        Action::TurnSharingOff => &[SHARING_OFF],
    }
}

/// The arguments for `action` as one command line (for the shell, which
/// takes them as text). None of them needs quoting.
#[must_use]
pub fn command_line(action: Action) -> String {
    args(action).join(" ")
}

/// A way to start the app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// Directly, outside the sharing part's job.
    OutsideJob,
    /// Through Explorer's shell.
    Shell,
}

impl Way {
    /// For the log.
    #[must_use]
    pub fn words(self) -> &'static str {
        match self {
            Self::OutsideJob => "directly, outside the sharing task's job",
            Self::Shell => "through Explorer",
        }
    }
}

/// The ways, in the order they are tried.
pub const WAYS: [Way; 2] = [Way::OutsideJob, Way::Shell];

/// What starts the app one way (the real one is Windows's; tests fake it).
pub trait Starter {
    /// Start the app `way`.
    ///
    /// # Errors
    /// The app was not started that way.
    fn start(&mut self, way: Way) -> io::Result<()>;
}

/// Open the app for `action`: try each of [`WAYS`] in order until one
/// starts it. Every failure, and a start that needed more than the first
/// way, is written with `log`. The way that worked, or `None` when none
/// did (then the icon says so on screen).
pub fn open(action: Action, starter: &mut impl Starter, mut log: impl FnMut(&str)) -> Option<Way> {
    let what = match action {
        Action::OpenBatonly => "Open Batonly",
        Action::SeeWhy => "See why",
        Action::TurnSharingOff => "Turn sharing off",
    };
    for (i, way) in WAYS.into_iter().enumerate() {
        match starter.start(way) {
            Ok(()) => {
                if i > 0 {
                    // Explorer takes the request; if it then can't start
                    // the program, it says so on screen itself.
                    log(&format!(
                        "{what}: Batonly was handed to be started {}",
                        way.words()
                    ));
                }
                return Some(way);
            }
            Err(e) => log(&format!(
                "{what}: Batonly could not be started {}: {e}",
                way.words()
            )),
        }
    }
    log(&format!("{what}: Batonly was not opened: every way failed"));
    None
}

/// The variables in a Windows environment block (`CreateEnvironmentBlock`):
/// `NAME=value` strings, each ended by a nul, the block by one more. Entries
/// whose name is empty (the `=C:=C:\` kind Windows keeps for drive folders)
/// and anything after the closing nul are left out; `None` when the block
/// does not end where it should.
#[must_use]
pub fn env_block(block: &[u16]) -> Option<Vec<(OsString, OsString)>> {
    let mut vars = Vec::new();
    let mut rest = block;
    loop {
        let end = rest.iter().position(|&c| c == 0)?;
        if end == 0 {
            return Some(vars);
        }
        let entry = &rest[..end];
        // The name may start with '=': look for '=' after the first unit.
        if let Some(eq) = entry.iter().skip(1).position(|&c| c == u16::from(b'=')) {
            let eq = eq + 1;
            if !entry[..1].contains(&u16::from(b'=')) {
                vars.push((os_from_wide(&entry[..eq]), os_from_wide(&entry[eq + 1..])));
            }
        }
        rest = &rest[end + 1..];
    }
}

#[cfg(windows)]
fn os_from_wide(w: &[u16]) -> OsString {
    use std::os::windows::ffi::OsStringExt as _;
    OsString::from_wide(w)
}

#[cfg(not(windows))]
fn os_from_wide(w: &[u16]) -> OsString {
    OsString::from(String::from_utf16_lossy(w))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn the_app_is_beside_this_program_and_gets_fixed_arguments() {
        let own = Path::new("folder").join("batonly-sharing.exe");
        assert_eq!(app_path(&own), Some(Path::new("folder").join(APP_EXE)));
        assert_eq!(app_path(Path::new("")), None);
        assert_eq!(args(Action::OpenBatonly), [] as [&str; 0]);
        assert_eq!(args(Action::SeeWhy), &["--open=sharing"]);
        // C52 condition 1: one fixed argument with no value.
        assert_eq!(args(Action::TurnSharingOff), &["--open=sharing-off"]);
    }

    /// Records the ways tried; fails the ones listed, with "access denied".
    struct Fake {
        fail: Vec<Way>,
        tried: Vec<Way>,
    }

    impl Starter for Fake {
        fn start(&mut self, way: Way) -> io::Result<()> {
            self.tried.push(way);
            if self.fail.contains(&way) {
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            } else {
                Ok(())
            }
        }
    }

    fn run(action: Action, fail: &[Way]) -> (Option<Way>, Vec<Way>, Vec<String>) {
        let mut fake = Fake {
            fail: fail.to_vec(),
            tried: Vec::new(),
        };
        let mut lines = Vec::new();
        let got = open(action, &mut fake, |l| lines.push(l.to_owned()));
        (got, fake.tried, lines)
    }

    #[test]
    fn outside_the_job_first_and_nothing_else_when_it_works() {
        let (got, tried, lines) = run(Action::OpenBatonly, &[]);
        assert_eq!(got, Some(Way::OutsideJob));
        assert_eq!(tried, [Way::OutsideJob]);
        assert!(lines.is_empty(), "{lines:?}");
    }

    #[test]
    fn a_refused_breakaway_goes_on_through_explorer_and_is_logged() {
        // #1481: the sign-in task's job does not allow breakaway.
        let (got, tried, lines) = run(Action::SeeWhy, &[Way::OutsideJob]);
        assert_eq!(got, Some(Way::Shell));
        assert_eq!(tried, [Way::OutsideJob, Way::Shell]);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].starts_with("See why: Batonly could not be started directly"));
        assert!(lines[0].contains(&io::Error::from(io::ErrorKind::PermissionDenied).to_string()));
        assert_eq!(
            lines[1],
            "See why: Batonly was handed to be started through Explorer"
        );
    }

    #[test]
    fn when_every_way_fails_each_failure_is_logged_and_none_is_returned() {
        let (got, tried, lines) = run(Action::OpenBatonly, &WAYS);
        assert_eq!(got, None);
        assert_eq!(tried, WAYS);
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(lines[0].contains("directly"));
        assert!(lines[1].contains("through Explorer"));
        assert_eq!(
            lines[2],
            "Open Batonly: Batonly was not opened: every way failed"
        );
    }

    #[test]
    fn there_is_no_way_inside_the_job() {
        // Starting it inside the job would let turning sharing off end it.
        assert_eq!(WAYS, [Way::OutsideJob, Way::Shell]);
    }

    #[test]
    fn the_shell_gets_the_same_arguments_as_one_line() {
        assert_eq!(command_line(Action::OpenBatonly), "");
        assert_eq!(command_line(Action::SeeWhy), "--open=sharing");
        assert_eq!(command_line(Action::TurnSharingOff), "--open=sharing-off");
        for a in [Action::OpenBatonly, Action::SeeWhy, Action::TurnSharingOff] {
            for arg in args(a) {
                assert!(
                    !arg.contains([' ', '"', '\t']),
                    "{arg:?} would need quoting"
                );
            }
        }
    }

    #[test]
    fn an_environment_block_is_read_to_its_double_nul() {
        let b = wide("=C:=C:\\x\0PATH=C:\\Windows;C:\\b\0EMPTY=\0A=b=c\0\0JUNK=1\0\0");
        let v = env_block(&b).unwrap();
        let v: Vec<(String, String)> = v
            .into_iter()
            .map(|(k, v)| (k.into_string().unwrap(), v.into_string().unwrap()))
            .collect();
        assert_eq!(
            v,
            [
                ("PATH".into(), "C:\\Windows;C:\\b".into()),
                ("EMPTY".into(), String::new()),
                ("A".into(), "b=c".into()),
            ]
        );
        assert_eq!(env_block(&wide("\0")).unwrap(), []);
        // No closing nul: not a block.
        assert_eq!(env_block(&wide("A=b")), None);
        assert_eq!(env_block(&wide("A=b\0")), None);
        // An entry without '=' is skipped, not taken as a name.
        assert_eq!(env_block(&wide("NOEQUALS\0\0")).unwrap(), []);
    }
}
