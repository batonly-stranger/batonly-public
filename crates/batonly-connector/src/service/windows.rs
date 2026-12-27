//! The Windows per-user sign-in task (Phase 2B, G7 #1177).
//!
//! The connector runs as a Task Scheduler task of the signed-in user: it
//! starts at that user's sign-in, runs as the user with the least
//! privileges (nothing asks for an administrator), has no window (the
//! windowless entry point is the program it runs), and is stopped
//! politely first (the connector's own stop, G4a), then ended after a
//! grace period.
//!
//! Everything here goes through [`Runner`] and plain text, so it is
//! tested on every platform with a fake `schtasks`; only the real
//! `schtasks` call is Windows-only. The public service operations
//! ([`super::install`] and the rest) come here for
//! [`super::Platform::Windows`].
//!
//! Task Scheduler holds the task. A one-line record of its data folder
//! ([`super::unit_path`]) lets [`crate::discovery`] find the folder
//! without running anything.
//!
//! Nothing reads `schtasks`' words, which are in Windows' language: what
//! is registered comes from the exported XML, and whether the connector
//! runs comes from its own lock ([`crate::daemon::is_running`]).

use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::json;

use super::{
    Action, COPIED_VARS, Cmd, CmdOutput, Code, Env, MARKER, NotInstalledReason, RESTART_DELAY_S,
    Resumed, Runner, STOP_TIMEOUT_S, ServiceError, ServiceSpec, SetupState, Status, UnitProblem,
    UpdateStop, Windowless, is_set_up, lock_op, log_path, marker_data_dir, prepare_log,
    write_private, xml,
};
use crate::daemon::{self, Ended};

/// The start of the task's name in Task Scheduler's root folder, which is
/// one for the whole computer: each account's task carries its own account
/// id ([`task_name`]).
pub const TASK_NAME: &str = "Batonly Connector";

/// The task's name for the account `sid`.
#[must_use]
pub fn task_name(sid: &str) -> String {
    format!("{TASK_NAME} ({sid})")
}

/// `SYSTEM` and the two service accounts: they share nothing, so the
/// installer does nothing as one of them.
const SYSTEM_ACCOUNTS: [&str; 3] = ["S-1-5-18", "S-1-5-19", "S-1-5-20"];

/// Windows's own installer account, which may write under Program Files.
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// The mark of one installation, beside the program: kept by an update, new
/// after a new installation or a deletion by hand. The MSI writes it; for a
/// zip copy `install` does.
const MARK_FILE: &str = "install-mark.ini";

/// The line of the record that holds the mark sharing was switched on for.
const MARK_LINE: &str = "install-mark=";

/// Whether one of the running programs is positively this account's. This is
/// what the person's own stop waits for: another account's cannot be read
/// without administrator rights and must not hold up their switch.
fn own_program(seen: &Windowless, me: &str) -> bool {
    seen.others.iter().any(|p| {
        p.owner
            .as_deref()
            .is_some_and(|o| o.eq_ignore_ascii_case(me))
    })
}

/// Whether a running program is in the way of the installer: this account's,
/// or one it can read that is in this Windows session (an installation run
/// with an administrator's password). Every one counts for a system account,
/// in session 0 (a service or a remote shell, where other people's programs
/// would otherwise be replaced under them), when the account is not known,
/// and when the step runs `elevated`: an administrator's installation from
/// their own session (signed in over Remote Desktop, or by switching user)
/// would otherwise go on past another account's sharing in its own session,
/// remove its task and end at Windows's "files in use" box (#1494).
#[must_use]
pub fn in_the_way(seen: &Windowless, me: &str, elevated: bool) -> bool {
    let everything =
        elevated || me.is_empty() || SYSTEM_ACCOUNTS.contains(&me) || seen.own_session == Some(0);
    seen.others.iter().any(|p| {
        everything
            || p.owner.as_deref().is_some_and(|o| {
                o.eq_ignore_ascii_case(me) || (p.session.is_some() && p.session == seen.own_session)
            })
    })
}

/// Who is sharing, as the installer's "stop" saw it when it refused: what
/// the refusal in the app's own update says (Dee's words, #1494).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sharers {
    /// Only the account the installer runs as.
    Own,
    /// Only another account (one whose owner cannot be read counts as
    /// another account).
    Other,
    /// This account and another.
    Both,
    /// It cannot be told whether another account shares (not elevated, so
    /// other accounts' programs cannot be read), or nothing is known.
    Unknown,
}

impl Sharers {
    /// Its name in the refusal's `params` and the log.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Own => "own",
            Self::Other => "other",
            Self::Both => "both",
            Self::Unknown => "unknown",
        }
    }
}

/// [`Sharers`] from the same scan that [`in_the_way`] refused on. Without
/// administrator rights another account's program cannot be read, so a
/// refusal by this account's own is [`Sharers::Unknown`].
#[must_use]
pub fn sharers(seen: &Windowless, me: &str, elevated: bool) -> Sharers {
    if me.is_empty() || SYSTEM_ACCOUNTS.contains(&me) {
        return Sharers::Unknown;
    }
    let own = |p: &super::OtherProgram| {
        p.owner
            .as_deref()
            .is_some_and(|o| o.eq_ignore_ascii_case(me))
    };
    let mine = seen.others.iter().any(own);
    let theirs = seen.others.iter().any(|p| {
        !own(p)
            && (elevated
                || seen.own_session == Some(0)
                || p.owner.is_some() && p.session.is_some() && p.session == seen.own_session)
    });
    match (mine, theirs) {
        (true, true) => Sharers::Both,
        (false, true) => Sharers::Other,
        (true, false) if elevated => Sharers::Own,
        _ => Sharers::Unknown,
    }
}

/// The mark beside `exe`, as hex of what the file holds; `None` when there is
/// no such file.
///
/// # Errors
///
/// A file that is there and cannot be read.
fn mark_beside(exe: &Path) -> Result<Option<String>, ServiceError> {
    use std::io::Read as _;
    let path = exe.with_file_name(MARK_FILE);
    let mut bytes = Vec::new();
    let read = std::fs::File::open(&path).and_then(|f| f.take(512).read_to_end(&mut bytes));
    match read {
        Ok(0) => Ok(None),
        Ok(_) => Ok(Some(bytes.iter().fold(String::new(), |mut hex, b| {
            let _ = write!(hex, "{b:02x}");
            hex
        }))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(ServiceError::io(&path, &e)),
    }
}

/// The mark beside `exe`; a copy that no installer marked gets one now.
///
/// # Errors
///
/// No mark and none can be written there: sharing is not switched on, since
/// a later copy at the same path could not be told from this one.
fn marked(exe: &Path) -> Result<String, ServiceError> {
    use std::io::Write as _;
    if let Some(mark) = mark_beside(exe)? {
        return Ok(mark);
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let _ = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(exe.with_file_name(MARK_FILE))
        .and_then(|mut f| write!(f, "[Install]\r\nMark={now}-{}\r\n", std::process::id()));
    mark_beside(exe)?.ok_or_else(|| {
        ServiceError::bad_path(
            exe,
            "has no installation mark beside it and none can be written there; unpack Batonly into a folder you can write, or use the installer",
        )
    })
}

/// The mark in the record.
fn recorded_mark(record: &Path) -> Option<String> {
    std::fs::read_to_string(record)
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix(MARK_LINE))
        .map(str::to_owned)
}

/// The program the definition file names.
fn defined_program(data_dir: &Path) -> Option<PathBuf> {
    leaves(&written_definition(data_dir)?)
        .into_iter()
        .find(|(path, _)| path == "Task/Actions/Exec/Command")
        .map(|(_, program)| PathBuf::from(program))
}

/// The person switched sharing on: for the installation that is there now.
fn rearm<R: Runner>(env: &Env<'_, R>, data_dir: &Path) -> Result<(), ServiceError> {
    let program = defined_program(data_dir).ok_or_else(|| {
        ServiceError::bad_path(
            &definition_path(data_dir),
            "does not name the program; install it again",
        )
    })?;
    let mark = marked(&program)?;
    let first = std::fs::read_to_string(env.unit())
        .ok()
        .and_then(|t| t.lines().next().map(str::to_owned))
        .unwrap_or_else(|| {
            ServiceSpec {
                exe: program,
                data_dir: data_dir.to_path_buf(),
                env: Vec::new(),
            }
            .marker()
        });
    write_record_lines(env, &first, Some(&mark))
}

/// Seconds the connector gets to be gone after the task was ended.
const END_WAIT_S: u32 = 10;

/// This account's task.
struct Task {
    /// The account, as its id.
    me: String,
    name: String,
}

/// The program that starts the app and the connector's commands, beside
/// the windowless one.
const COMMAND_LINE: &str = "batonly.exe";

/// The desktop app's program, beside `batonly.exe` (C109 #1943): the one
/// whose windows the installer's stop step finds and ends when an older app
/// has no close event, and which holds [`APP_MUTEX`].
#[cfg_attr(not(windows), allow(dead_code))]
const DESKTOP_APP: &str = "batonly-desktop.exe";

/// The windowless program, beside `batonly.exe`.
pub const WINDOWLESS: &str = "batonly-connectorw.exe";

/// The desktop app's "it runs" sign (C109, #1943): the named mutex it holds
/// while it runs (`apps/desktop/src-tauri/src/open_arg.rs` `APP_MUTEX`), so
/// the installer's `stop` step can tell whether the app is open.
#[cfg_attr(not(windows), allow(dead_code))]
pub const APP_MUTEX: &str = "Local\\ai.batonly.desktop.running";

/// The named event the app waits on to be asked to close for an install
/// (C109, #1943): the installer's `stop` step signals it, and the app then
/// stops sharing and ends.
#[cfg_attr(not(windows), allow(dead_code))]
pub const APP_STOP_EVENT: &str = "Local\\ai.batonly.desktop.stop";

/// How long the installer's `stop` step waits for the app it asked to close
/// to end. The app stops the connector first (its polite stop waits up to
/// [`STOP_TIMEOUT_S`]), then ends; past this, the step goes on to its own
/// stop, as before.
#[cfg_attr(not(windows), allow(dead_code))]
const CLOSE_APP_WAIT_S: u32 = STOP_TIMEOUT_S + 30;

/// What the stop step does about a running app (C109 #1943, and its
/// follow-up for an older app that has no close event).
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppClose {
    /// No app is running (no mutex).
    NotRunning,
    /// A newer app that waits on the event: signal it and wait for it to
    /// stop sharing and end.
    Signal,
    /// An older app (no event), and nothing is in the way of the stop (the
    /// connector is not running): end its process and wait for it to end.
    Close,
    /// An older app (no event), and a connector is still in the way (the
    /// app is sharing): the owner must turn sharing off and close Batonly;
    /// the step shows the refusal's words and asks to try again, then, once
    /// the connector is out of the way, closes the app.
    Ask,
}

/// [`AppClose`] from what the step sees: whether the app is running (its
/// mutex), whether signaling the event reached a newer app, and whether a
/// connector is in the way of the stop.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
#[must_use]
pub fn app_close(app_running: bool, signal_reached: bool, in_the_way: bool) -> AppClose {
    if !app_running {
        return AppClose::NotRunning;
    }
    if signal_reached {
        return AppClose::Signal;
    }
    if in_the_way {
        AppClose::Ask
    } else {
        AppClose::Close
    }
}

/// The program that runs the Task Scheduler.
const SCHTASKS: &str = "schtasks";

/// `schtasks.exe` in the system folder, never from `PATH`.
pub(super) fn schtasks_path(
    test_dir: Option<&Path>,
    system_root: Option<OsString>,
) -> Result<PathBuf, String> {
    if let Some(d) = test_dir.filter(|d| d.is_absolute()) {
        return Ok(d.join(SCHTASKS));
    }
    let program = system_root
        .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from)
        .join("System32")
        .join("schtasks.exe");
    if program.is_absolute() && program.is_file() {
        Ok(program)
    } else {
        Err(format!(
            "could not run {SCHTASKS}: not found at {}",
            program.display()
        ))
    }
}

/// What a task of this name is, for a data folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Existing {
    /// No such task.
    Absent,
    /// Ours, for this data folder.
    Ours,
    /// Ours, for another data folder.
    OtherDataDir(String),
    /// Not written by this code.
    Foreign,
}

/// One argument as the Windows command line holds it
/// (`CommandLineToArgvW` rules): quoted when it has a space, a tab or a
/// quote, with backslashes before a quote doubled. Never empty.
#[must_use]
pub fn quote_arg(s: &str) -> String {
    if !s.is_empty() && !s.contains([' ', '\t', '"']) {
        return s.to_owned();
    }
    let mut out = String::from("\"");
    let mut slashes = 0usize;
    for c in s.chars() {
        match c {
            '\\' => slashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(slashes * 2 + 1));
                out.push('"');
                slashes = 0;
            }
            _ => {
                out.push_str(&"\\".repeat(slashes));
                out.push(c);
                slashes = 0;
            }
        }
    }
    // Backslashes before the closing quote are doubled.
    out.push_str(&"\\".repeat(slashes * 2));
    out.push('"');
    out
}

/// The task's arguments, which [`entry_data_dir`] reads: `--data-dir <dir>`.
#[must_use]
pub fn task_arguments(spec: &ServiceSpec) -> String {
    format!("--data-dir {}", quote_arg(&spec.data_dir.to_string_lossy()))
}

/// The task definition (Task Scheduler XML, schema 1.2). `exe` is the
/// windowless program, `user` is the signed-in account's id (`S-1-…`).
///
/// The defaults are set explicitly, since Task Scheduler's own would
/// stop the connector: no execution time limit (the default ends a task
/// after 3 days); start and keep running on battery; one instance at a
/// time; restart after a failure; no idle conditions; listed in Task
/// Scheduler, not hidden. The least privileges, run only when this user is
/// signed in.
#[must_use]
pub fn task_xml(spec: &ServiceSpec, exe: &Path, user: &str) -> String {
    let user = xml(user);
    let mut s = String::new();
    s.push_str("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n");
    s.push_str(
        "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n",
    );
    s.push_str("  <RegistrationInfo>\n");
    let _ = writeln!(s, "    <Description>{}</Description>", xml(&spec.marker()));
    s.push_str("  </RegistrationInfo>\n");
    s.push_str("  <Triggers>\n    <LogonTrigger>\n      <Enabled>true</Enabled>\n");
    let _ = writeln!(s, "      <UserId>{user}</UserId>");
    s.push_str("    </LogonTrigger>\n  </Triggers>\n");
    s.push_str("  <Principals>\n    <Principal id=\"Author\">\n");
    let _ = writeln!(s, "      <UserId>{user}</UserId>");
    s.push_str("      <LogonType>InteractiveToken</LogonType>\n");
    s.push_str("      <RunLevel>LeastPrivilege</RunLevel>\n    </Principal>\n  </Principals>\n");
    s.push_str("  <Settings>\n");
    s.push_str("    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n");
    s.push_str("    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n");
    s.push_str("    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n");
    s.push_str("    <AllowHardTerminate>true</AllowHardTerminate>\n");
    s.push_str("    <StartWhenAvailable>true</StartWhenAvailable>\n");
    s.push_str("    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\n");
    s.push_str("    <AllowStartOnDemand>true</AllowStartOnDemand>\n");
    s.push_str("    <RunOnlyIfIdle>false</RunOnlyIfIdle>\n");
    s.push_str("    <IdleSettings>\n      <StopOnIdleEnd>false</StopOnIdleEnd>\n");
    s.push_str("      <RestartOnIdle>false</RestartOnIdle>\n    </IdleSettings>\n");
    s.push_str("    <Enabled>true</Enabled>\n    <Hidden>false</Hidden>\n");
    s.push_str("    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n");
    // A task's own default is below normal, with background disk reads.
    s.push_str("    <Priority>5</Priority>\n");
    let _ = writeln!(
        s,
        "    <RestartOnFailure>\n      <Interval>PT{}S</Interval>\n      <Count>999</Count>\n    </RestartOnFailure>",
        RESTART_DELAY_S.max(60)
    );
    s.push_str("  </Settings>\n");
    s.push_str("  <Actions Context=\"Author\">\n    <Exec>\n");
    let _ = writeln!(
        s,
        "      <Command>{}</Command>",
        xml(&exe.to_string_lossy())
    );
    let _ = writeln!(
        s,
        "      <Arguments>{}</Arguments>",
        xml(&task_arguments(spec))
    );
    let wd = daemon::connector_dir(&spec.data_dir);
    let _ = writeln!(
        s,
        "      <WorkingDirectory>{}</WorkingDirectory>",
        xml(&wd.to_string_lossy())
    );
    s.push_str("    </Exec>\n  </Actions>\n</Task>\n");
    s
}

/// The task file's bytes: UTF-16 little-endian with a byte-order mark,
/// which `schtasks /XML` reads whatever the text holds.
#[must_use]
pub fn encode_task_file(xml_text: &str) -> Vec<u8> {
    let mut out = vec![0xFF, 0xFE];
    for u in xml_text.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

/// The elements of a task definition that have no element inside them, as
/// `(path, text)`: `Task/Actions/Exec/Command`.
fn leaves(xml_text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut open: Vec<(&str, bool)> = Vec::new();
    let mut rest = xml_text;
    let mut text = "";
    while let Some(at) = rest.find('<') {
        text = if at > 0 { &rest[..at] } else { text };
        if let Some(comment) = rest[at..].strip_prefix("<!--") {
            rest = comment.find("-->").map_or("", |end| &comment[end + 3..]);
            continue;
        }
        let Some(end) = rest[at..].find('>') else {
            break;
        };
        let tag = &rest[at + 1..at + end];
        rest = &rest[at + end + 1..];
        if tag.starts_with(['?', '!']) {
            continue;
        }
        let path =
            |open: &[(&str, bool)]| open.iter().map(|(n, _)| *n).collect::<Vec<_>>().join("/");
        if tag.starts_with('/') {
            if open.last().is_some_and(|(_, has_children)| !has_children) {
                out.push((path(&open), unescape(text.trim())));
            }
            open.pop();
        } else {
            let name = tag
                .trim_end_matches('/')
                .split_whitespace()
                .next()
                .unwrap_or("");
            if let Some(parent) = open.last_mut() {
                parent.1 = true;
            }
            open.push((name, false));
            if tag.ends_with('/') {
                out.push((path(&open), String::new()));
                open.pop();
            }
        }
        text = "";
    }
    out
}

/// XML text as written, with the five predefined entities read back.
fn unescape(text: &str) -> String {
    text.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// Whether the task in `export` runs as the account `me`, and no other.
#[must_use]
pub fn runs_as(export: &str, me: &str) -> bool {
    let users: Vec<String> = leaves(export)
        .into_iter()
        .filter(|(path, _)| {
            path.starts_with("Task/Principals/")
                && (path.ends_with("/UserId") || path.ends_with("/GroupId"))
        })
        .map(|(_, user)| user)
        .collect();
    matches!(users.as_slice(), [user] if user.eq_ignore_ascii_case(me))
}

/// What `schtasks /Query /XML` showed, for the account `me` and `data_dir`.
#[must_use]
pub fn classify(query: Option<&str>, data_dir: &Path, me: &str) -> Existing {
    let Some(current) = query else {
        return Existing::Absent;
    };
    if !current.contains(MARKER) || !runs_as(current, me) {
        return Existing::Foreign;
    }
    match marker_data_dir(current) {
        Some(d) if Path::new(&d) == data_dir => Existing::Ours,
        Some(d) => Existing::OtherDataDir(d),
        None => Existing::Foreign,
    }
}

/// Whether the exported task is switched on (`<Enabled>` under
/// `<Settings>`). Absent is on, which is Task Scheduler's default; any value
/// but a clear yes is off.
#[must_use]
pub fn enabled_in(query: &str) -> bool {
    !leaves(query)
        .iter()
        .any(|(path, v)| path == "Task/Settings/Enabled" && v != "true" && v != "1")
}

/// One exported value against the written one. `schtasks` prints in the
/// console's code page, so a letter outside ASCII may come back as other
/// characters: each such run may differ, but only by characters outside
/// ASCII, `?`, or one ASCII byte after one of them (the second byte of a
/// double-byte code page). Every ASCII part must be there, in place.
fn same_text(exported: &str, written: &str) -> bool {
    let written: Vec<char> = written.chars().collect();
    let exported: Vec<char> = exported.chars().collect();
    let mut seen = std::collections::HashSet::new();
    let mut todo = vec![(0usize, 0usize)];
    while let Some((e, w)) = todo.pop() {
        if !seen.insert((e, w)) {
            continue;
        }
        match written.get(w) {
            None if e == exported.len() => return true,
            None => {}
            Some(c) if c.is_ascii() => {
                if exported.get(e) == Some(c) {
                    todo.push((e + 1, w + 1));
                }
            }
            Some(_) => {
                let after = written[w..]
                    .iter()
                    .position(char::is_ascii)
                    .map_or(written.len(), |n| w + n);
                let mut wide = false;
                for (n, c) in exported[e..].iter().enumerate() {
                    let other = !c.is_ascii() || *c == '?';
                    if !other && !wide {
                        break;
                    }
                    wide = !c.is_ascii();
                    todo.push((e + n + 1, after));
                }
            }
        }
    }
    false
}

/// Settings Task Scheduler may add on its own, with the only value taken
/// (`None`: any, they do nothing without the settings Batonly turns off).
const ADDED_SETTINGS: [(&str, Option<&str>); 6] = [
    ("IdleSettings/Duration", None),
    ("IdleSettings/WaitTimeout", None),
    ("WakeToRun", Some("false")),
    ("Volatile", Some("false")),
    ("DisallowStartOnRemoteAppSession", Some("false")),
    ("UseUnifiedSchedulingEngine", None),
];

/// Whether what Task Scheduler holds is what was written (`written` is the
/// definition file): the same triggers, account and actions, nothing added
/// to them, and no setting that differs, is repeated or is unknown. Whether
/// it is switched on is not part of this.
#[must_use]
pub fn unchanged(export: &str, written: &str) -> bool {
    let (export, written) = (leaves(export), leaves(written));
    // What Task Scheduler may leave out because it is the default.
    let strict = |all: &[(String, String)]| {
        let mut v: Vec<(String, String)> = all
            .iter()
            .filter(|(path, _)| {
                ["Task/Triggers/", "Task/Principals/", "Task/Actions/"]
                    .iter()
                    .any(|s| path.starts_with(s))
            })
            .filter(|(path, v)| {
                let default = (path.ends_with("Trigger/Enabled") && v == "true")
                    || (path.ends_with("/RunLevel") && v == "LeastPrivilege");
                !default
            })
            .cloned()
            .collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    };
    let (held, ours) = (strict(&export), strict(&written));
    let same_parts = held.len() == ours.len()
        && held
            .iter()
            .zip(&ours)
            .all(|(h, o)| h.0 == o.0 && same_text(&h.1, &o.1));
    let mut settings = std::collections::HashSet::new();
    let same_settings = export
        .iter()
        .filter_map(|(path, v)| Some((path.strip_prefix("Task/Settings/")?, path, v)))
        .all(|(name, path, v)| {
            // Each at most once: the written one, or a known addition.
            settings.insert(name)
                && (name == "Enabled"
                    || match written.iter().find(|(p, _)| p == path) {
                        Some((_, w)) => w == v,
                        None => ADDED_SETTINGS
                            .iter()
                            .any(|(n, only)| *n == name && only.is_none_or(|o| o == v)),
                    })
        });
    !ours.is_empty() && same_parts && same_settings
}

/// What a task holds that matters: its triggers, account, actions and
/// settings but whether it is switched on, one line each.
fn parts(export: &str) -> Vec<String> {
    leaves(export)
        .into_iter()
        .filter(|(path, _)| {
            path != "Task/Settings/Enabled" && !path.starts_with("Task/RegistrationInfo/")
        })
        .map(|(path, v)| format!("{path}={}", v.replace(['\r', '\n'], " ")))
        .collect()
}

/// Where what Task Scheduler gave back at registration is kept.
#[must_use]
pub fn registered_path(data_dir: &Path) -> PathBuf {
    daemon::connector_dir(data_dir).join("service-task.registered")
}

/// Whether the task is still as Batonly left it: as Task Scheduler gave it
/// back right after it was registered (which holds whatever this Windows adds
/// or prints differently, so installing again always heals), or else as
/// written ([`unchanged`]).
///
/// # Errors
///
/// The first element that differs, for the person.
fn as_left(export: &str, data_dir: &Path) -> Result<(), String> {
    let now = parts(export);
    let registered = std::fs::read_to_string(registered_path(data_dir)).ok();
    if registered
        .as_deref()
        .is_some_and(|r| r.lines().eq(now.iter().map(String::as_str)))
        || written_definition(data_dir).is_some_and(|w| unchanged(export, &w))
    {
        return Ok(());
    }
    let before: Vec<String> = match &registered {
        Some(r) => r.lines().map(str::to_owned).collect(),
        None => written_definition(data_dir).map_or_else(Vec::new, |w| parts(&w)),
    };
    let differs = now
        .iter()
        .find(|l| !before.contains(l))
        .or_else(|| before.iter().find(|l| !now.contains(l)));
    Err(differs
        .and_then(|l| l.split('=').next())
        .map_or_else(|| "its definition".to_owned(), super::clean))
}

/// The definition as it was written, if it can be read.
fn written_definition(data_dir: &Path) -> Option<String> {
    let bytes = std::fs::read(definition_path(data_dir)).ok()?;
    let units: Vec<u16> = bytes
        .strip_prefix(&[0xFF, 0xFE])?
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| u16::from_le_bytes(*b))
        .collect();
    String::from_utf16(&units).ok()
}

/// `\\?\C:\…` as `C:\…`: the long form a canonical path has, which a task
/// is not given.
#[must_use]
pub fn plain_path(path: &Path) -> PathBuf {
    match path.to_str().and_then(|p| p.strip_prefix(r"\\?\")) {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => PathBuf::from(rest),
        _ => path.to_path_buf(),
    }
}

/// A folder's access list without Windows's own installer account, which
/// every folder under Program Files lets write.
#[must_use]
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub fn without_installer_account(sddl: &str) -> String {
    let mut parts = sddl.split('(');
    let mut out = parts.next().unwrap_or_default().to_owned();
    for entry in parts {
        // Only an entry that is exactly one whole entry for the installer
        // account (six fields, the account last) is dropped; anything else,
        // even one that mentions it, stays for the reader to judge.
        let installer_only = entry.trim_end().strip_suffix(')').is_some_and(|e| {
            let f: Vec<&str> = e.split(';').collect();
            f.len() == 6 && f[5].trim().eq_ignore_ascii_case(TRUSTED_INSTALLER)
        });
        if !installer_only {
            out.push('(');
            out.push_str(entry);
        }
    }
    out
}

/// How a stop ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stopped {
    /// No connector was running.
    NotRunning,
    /// It stopped itself after the polite stop.
    Politely,
    /// It had not stopped within the grace period, so the task was ended
    /// (logged).
    Ended,
}

fn tasks_failed(what: &str, out: &CmdOutput) -> ServiceError {
    ServiceError::manager(
        SCHTASKS,
        what,
        format!("schtasks {what} failed: {}", super::clean(out.text.trim())),
    )
}

fn run<R: Runner>(runner: &mut R, args: &[&str]) -> Result<CmdOutput, ServiceError> {
    runner
        .run(&Cmd::new(SCHTASKS, args))
        .map_err(|e| ServiceError::manager(SCHTASKS, "start", e))
}

fn must<R: Runner>(runner: &mut R, what: &str, args: &[&str]) -> Result<(), ServiceError> {
    let out = run(runner, args)?;
    if out.ok {
        Ok(())
    } else {
        Err(tasks_failed(what, &out))
    }
}

/// This account's task.
fn task<R: Runner>(runner: &mut R) -> Result<Task, ServiceError> {
    let fail = |e: String| ServiceError::new(Code::Io, json!({"path": TASK_NAME}), e);
    let me = runner.user().map_err(fail)?;
    if !me.starts_with("S-1-") || !me.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err(fail("this Windows account could not be read".to_owned()));
    }
    let name = task_name(&me);
    Ok(Task { me, name })
}

/// The task's definition as Task Scheduler holds it, if there is one.
///
/// A query that fails is not taken to mean "no task": the list of all tasks
/// must be readable and not name it (names are not translated).
fn query<R: Runner>(runner: &mut R, t: &Task) -> Result<Option<String>, ServiceError> {
    let out = run(runner, &["/Query", "/TN", &t.name, "/XML"])?;
    if out.ok {
        return Ok(Some(out.text));
    }
    confirm_absent(runner, t, &out)
}

/// How long a polled state read ([`state`]) trusts an absence it confirmed
/// with the list of all tasks (#1842).
const ABSENT_FOR: std::time::Duration = std::time::Duration::from_secs(60);

/// The task names [`state`] confirmed absent, and when (#1842): one per
/// account the process reads, so in the app one.
static ABSENT_SEEN: std::sync::Mutex<Vec<(String, std::time::Instant)>> =
    std::sync::Mutex::new(Vec::new());

thread_local! {
    /// Set by [`polled_read`] while the app's polled state read runs on this
    /// thread: only then is [`ABSENT_SEEN`] used.
    static POLLED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Run `f`, a polled read of the state (the app's window asking again and
/// again), with [`query_for_state`]'s cache on (#1842). Every other caller
/// (install, turn-off, delete, the doctor) confirms an absence each time.
pub fn polled_read<T>(f: impl FnOnce() -> T) -> T {
    struct Off;
    impl Drop for Off {
        fn drop(&mut self) {
            POLLED.with(|p| p.set(false));
        }
    }
    POLLED.with(|p| p.set(true));
    let _off = Off;
    f()
}

fn absent_cache_on() -> bool {
    POLLED.with(std::cell::Cell::get)
}

/// The app wrote the task: an absence seen before no longer counts.
fn forget_absent(name: &str) {
    ABSENT_SEEN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .retain(|(n, _)| n != name);
}

/// [`query`] for the polled state read only (#1842, Tess, Windows 11). Before
/// a sign-in task exists every read failed `/Query /TN` and then listed every
/// scheduled task, which is slow, and the app reads on each focus and state
/// event. The list is still how an absence is confirmed (a failed query may
/// be another error: names are not translated, error texts are), but here
/// a confirmed absence is trusted for [`ABSENT_FOR`]: within it a failed
/// `/Query /TN` answers "no task" without the list. A task that appears
/// meanwhile is seen at once (`/Query /TN` then passes). Only inside
/// [`polled_read`]: install, turn-off, delete and the other actions, and
/// the reads they make first, always confirm.
fn query_for_state<R: Runner>(runner: &mut R, t: &Task) -> Result<Option<String>, ServiceError> {
    let lock = || {
        ABSENT_SEEN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    let out = run(runner, &["/Query", "/TN", &t.name, "/XML"])?;
    if out.ok {
        return Ok(Some(out.text));
    }
    let cache = absent_cache_on();
    if cache {
        let mut seen = lock();
        seen.retain(|(_, at)| at.elapsed() < ABSENT_FOR);
        if seen.iter().any(|(name, _)| *name == t.name) {
            return Ok(None);
        }
    }
    let found = confirm_absent(runner, t, &out);
    if cache && matches!(found, Ok(None)) {
        lock().push((t.name.clone(), std::time::Instant::now()));
    }
    found
}

/// After `/Query /TN` failed (`out`): `None` only when the list of all tasks
/// is readable and does not name the task; else the query's failure.
fn confirm_absent<R: Runner>(
    runner: &mut R,
    t: &Task,
    out: &CmdOutput,
) -> Result<Option<String>, ServiceError> {
    let all = run(runner, &["/Query", "/FO", "CSV", "/NH"])?;
    let listed = all
        .text
        .to_ascii_lowercase()
        .contains(&t.name.to_ascii_lowercase());
    if all.ok && !listed {
        Ok(None)
    } else {
        Err(tasks_failed("query", out))
    }
}

fn other_data_dir(t: &Task, dir: &str) -> ServiceError {
    let (name, dir) = (&t.name, super::clean(dir));
    ServiceError::new(
        Code::UnitOtherDataDir,
        json!({"path": name, "data_dir": dir}),
        format!("the task \"{name}\" serves another data folder ({dir}); uninstall that first"),
    )
}

fn foreign(t: &Task) -> ServiceError {
    let name = &t.name;
    ServiceError::new(
        Code::UnitForeign,
        json!({"path": name}),
        format!(
            "a task named \"{name}\" exists that Batonly did not write for this account; it is left alone"
        ),
    )
}

/// Refuse a task that is not ours, or serves another data folder.
fn refuse_not_ours(t: &Task, existing: &Existing) -> Result<(), ServiceError> {
    match existing {
        Existing::Absent | Existing::Ours => Ok(()),
        Existing::OtherDataDir(d) => Err(other_data_dir(t, d)),
        Existing::Foreign => Err(foreign(t)),
    }
}

/// Our installed task for `data_dir`: its exported definition.
fn ours<R: Runner>(runner: &mut R, t: &Task, data_dir: &Path) -> Result<String, ServiceError> {
    let text = query(runner, t)?;
    let existing = classify(text.as_deref(), data_dir, &t.me);
    refuse_not_ours(t, &existing)?;
    text.ok_or_else(|| {
        ServiceError::new(
            Code::NotInstalled,
            json!({"path": t.name}),
            format!("the task \"{}\" is not installed", t.name),
        )
    })
}

/// [`ours`], refused when it has been changed since: for the operations
/// that start it.
fn startable<R: Runner>(runner: &mut R, t: &Task, data_dir: &Path) -> Result<String, ServiceError> {
    let text = ours(runner, t, data_dir)?;
    match as_left(&text, data_dir) {
        Ok(()) => Ok(text),
        Err(element) => Err(ServiceError::new(
            Code::UnitChanged,
            json!({"path": t.name}),
            format!(
                "the task \"{}\" has been changed since Batonly wrote it ({element}); install it again",
                t.name
            ),
        )),
    }
}

fn set_enabled<R: Runner>(runner: &mut R, t: &Task, on: bool) -> Result<(), ServiceError> {
    let flag = if on { "/ENABLE" } else { "/DISABLE" };
    must(runner, "change", &["/Change", "/TN", &t.name, flag])
}

fn run_now<R: Runner>(runner: &mut R, t: &Task) -> Result<(), ServiceError> {
    must(runner, "run", &["/Run", "/TN", &t.name])
}

/// Whether `still` turns false within [`END_WAIT_S`].
fn gone<R: Runner>(runner: &mut R, mut still: impl FnMut(&mut R) -> bool) -> bool {
    for _ in 0..END_WAIT_S {
        if !still(runner) {
            return true;
        }
        runner.sleep(Duration::from_secs(1));
    }
    !still(runner)
}

fn still_running() -> ServiceError {
    ServiceError::manager(
        SCHTASKS,
        "still_stopping",
        "a connector is still running. It may have been started outside the sign-in task (for example `batonly connector run` in a terminal), or for another Windows account: stop it there, then run this again"
            .to_owned(),
    )
}

/// [`still_running`] of the installer's "stop", with who it saw sharing
/// (`params.sharing`, [`Sharers::as_str`]): no account is named.
fn still_running_for(who: Sharers) -> ServiceError {
    let mut e = still_running();
    if let Some(params) = e.params.as_object_mut() {
        params.insert("sharing".to_owned(), who.as_str().into());
    }
    e
}

/// Who [`still_running_for`] saw sharing; [`Sharers::Unknown`] for any other
/// error.
#[must_use]
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub fn sharers_of(e: &ServiceError) -> Sharers {
    match e.params.get("sharing").and_then(serde_json::Value::as_str) {
        Some("own") => Sharers::Own,
        Some("other") => Sharers::Other,
        Some("both") => Sharers::Both,
        _ => Sharers::Unknown,
    }
}

/// Stop: first the connector's own polite stop, then wait up to the grace
/// period for it to be gone, and only then end a connector that still runs.
/// Success only once its lock is free and its program has gone: between
/// restarts the program holds no lock and would start the connector again.
///
/// The task is ended in every case: between restarts the entry point waits
/// with no connector running, and would start one again.
fn stop_task<R: Runner>(
    runner: &mut R,
    t: &Task,
    data_dir: &Path,
) -> Result<Stopped, ServiceError> {
    let was_running = runner.connector_running(data_dir);
    // Queued only for a running connector; a refused one is not waited for.
    if was_running && runner.polite_stop(data_dir) {
        for _ in 0..STOP_TIMEOUT_S {
            if !runner.connector_running(data_dir) {
                break;
            }
            runner.sleep(Duration::from_secs(1));
        }
    }
    let still = runner.connector_running(data_dir);
    let out = run(runner, &["/End", "/TN", &t.name])?;
    if !gone(runner, |r| r.connector_running(data_dir))
        || !gone(runner, |r| own_program(&r.windowless(), &t.me))
    {
        return Err(if out.ok {
            still_running()
        } else {
            tasks_failed("end", &out)
        });
    }
    if runner.windowless().others.iter().any(|p| p.owner.is_none()) {
        batonly_core::elog!(
            "batonly-connector: a connector program runs whose account cannot be read (another Windows account's); it was left alone"
        );
    }
    Ok(match (was_running, still) {
        (_, true) => {
            batonly_core::elog!(
                "batonly-connector: it had not stopped, so the sign-in task was ended"
            );
            Stopped::Ended
        }
        (true, false) => Stopped::Politely,
        (false, false) => Stopped::NotRunning,
    })
}

/// Queue `connector.stop` (G4a) for the running connector; whether it was
/// taken.
pub(super) fn queue_stop(data_dir: &Path) -> bool {
    let data_dir = data_dir.to_path_buf();
    // Its own thread and runtime: the service operations are blocking, and
    // may be called from inside the app's runtime.
    std::thread::spawn(move || {
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return false;
        };
        let body = daemon::control::connector_stop_body();
        let wait = Duration::from_secs(5);
        match runtime.block_on(daemon::submit_command(&data_dir, &body, wait)) {
            Ok(daemon::CommandOutcome::Done(answer)) => answer["ok"] == true,
            Ok(daemon::CommandOutcome::Queued(state)) => state != daemon::CommandState::NotRunning,
            Err(_) => false,
        }
    })
    .join()
    .unwrap_or(false)
}

/// A task has no environment of its own: it gets the user's. So a variable
/// the caller asked to be copied can't be honoured.
fn refuse_variables(spec: &ServiceSpec) -> Result<(), ServiceError> {
    let extra = spec
        .env
        .iter()
        .map(|(k, _)| k.as_str())
        .find(|k| !["BATONLY_DATA_DIR", "PATH"].contains(k) && !COPIED_VARS.contains(k));
    match extra {
        None => Ok(()),
        Some(k) => Err(ServiceError::bad_env(
            k,
            "not_on_windows",
            format!(
                "--env {k}: a Windows sign-in task has no variables of its own; keep a key in a file (api_key_file)"
            ),
        )),
    }
}

/// Whether `owner` may own the program or its folder: an owner can rewrite
/// the access list, so it must be this account or one that could anyway.
#[must_use]
pub fn trusted_owner(owner: &str, me: &str) -> bool {
    [me, "S-1-5-18", "S-1-5-32-544", TRUSTED_INSTALLER]
        .iter()
        .any(|t| t.eq_ignore_ascii_case(owner))
}

/// The program and its folder must be closed to other accounts: the task
/// runs whatever is at that path at each sign-in. Their owners are checked,
/// and the folder's access list.
fn closed_folder<R: Runner>(
    runner: &mut R,
    exe: &Path,
    data_dir: &Path,
) -> Result<(), ServiceError> {
    let folder = exe.parent().unwrap_or(exe);
    let me = task(runner)?.me;
    let checked = [folder, exe]
        .into_iter()
        .try_for_each(|path| match runner.owner(path)? {
            owner if trusted_owner(&owner, &me) => Ok(()),
            owner => Err(format!(
                "{owner} owns it or its folder; install with the installer, or have an administrator give both to the Administrators group"
            )),
        })
        .and_then(|()| {
            // The folder's access list, and the program's own.
            let scratch = daemon::connector_dir(data_dir);
            runner.folder_closed(folder, &scratch)?;
            runner.folder_closed(exe, &scratch)
        });
    checked.map_err(|why| {
        ServiceError::bad_path(exe, &format!("is in a folder others can change ({why})"))
    })
}

/// Register the task, record its data folder, and start it unless
/// `no_start`. An existing task of ours is replaced; a foreign one, or one
/// for another data folder, is refused.
pub(super) fn install<R: Runner>(
    env: &mut Env<'_, R>,
    spec: &ServiceSpec,
    no_start: bool,
) -> Result<(), ServiceError> {
    let _lock = lock_op(env, &spec.data_dir, true)?;
    let t = task(env.runner)?;
    let held = query(env.runner, &t)?;
    let existing = classify(held.as_deref(), &spec.data_dir, &t.me);
    refuse_not_ours(&t, &existing)?;
    refuse_variables(spec)?;
    let exe = plain_path(&env.runner.real_path(&spec.exe.with_file_name(WINDOWLESS)));
    if !exe.is_file() {
        return Err(ServiceError::bad_path(&exe, "is not there"));
    }
    // Task Scheduler reads `%NAME%` as a variable, with no way to write a
    // plain `%`.
    for path in [&exe, &spec.data_dir] {
        if path.to_string_lossy().contains('%') {
            return Err(ServiceError::bad_path(path, "holds a % sign"));
        }
    }
    closed_folder(env.runner, &exe, &spec.data_dir)?;
    // Before anything is registered, so a refusal changes nothing.
    let mark = marked(&exe)?;
    for (name, _) in &spec.env {
        if COPIED_VARS.contains(&name.as_str()) {
            env.say(format!(
                "Note: the sign-in task does not copy {name} from this window; it gets your account's own value, if there is one."
            ));
        }
    }
    let before = std::fs::read(definition_path(&spec.data_dir)).ok();
    let def = write_definition(spec, &exe, &t.me)?;
    let changed = existing != Existing::Ours || std::fs::read(&def).ok() != before;
    let def = def.to_string_lossy().into_owned();
    let mut args = vec!["/Create", "/TN", &t.name, "/XML", &def];
    // Forced only over a task read as ours.
    if existing == Existing::Ours {
        args.push("/F");
    }
    must(env.runner, "create", &args)?;
    forget_absent(&t.name);
    // What it holds now is what it is compared with from here on.
    let registered = registered_path(&spec.data_dir);
    // A look that fails leaves the written definition to compare with.
    match query(env.runner, &t).ok().flatten() {
        Some(now) => write_private(&registered, &(parts(&now).join("\n") + "\n"))?,
        None => remove_if_there(&registered)?,
    }
    write_record_lines(env, &spec.marker(), Some(&mark))?;
    forget_update_note(env);
    env.say(format!("Registered the sign-in task \"{}\".", t.name));
    if no_start {
        // A switched-off task stays off.
        if existing == Existing::Ours && held.is_some_and(|h| !enabled_in(&h)) {
            set_enabled(env.runner, &t, false)?;
        }
        env.say("Not started (--no-start).");
        return Ok(());
    }
    if env.runner.connector_running(&spec.data_dir) {
        if !changed {
            env.say("The connector is already running.");
            return Ok(());
        }
        stop_task(env.runner, &t, &spec.data_dir)?;
    }
    run_now(env.runner, &t)?;
    env.say(format!("Log: {}", log_path(&spec.data_dir).display()));
    Ok(())
}

fn write_record_lines<R: Runner>(
    env: &Env<'_, R>,
    first: &str,
    mark: Option<&str>,
) -> Result<(), ServiceError> {
    let record = env.unit();
    if let Some(folder) = record.parent() {
        std::fs::create_dir_all(folder).map_err(|e| ServiceError::io(folder, &e))?;
    }
    let mark = mark.map_or_else(String::new, |m| format!("{MARK_LINE}{m}\n"));
    write_private(&record, &format!("{first}\n{mark}"))
}

fn remove_if_there(path: &Path) -> Result<(), ServiceError> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(ServiceError::io(path, &e)),
        _ => Ok(()),
    }
}

/// The record, and its folder when nothing else is in it.
fn remove_record<R: Runner>(env: &Env<'_, R>) -> Result<(), ServiceError> {
    let record = env.unit();
    remove_if_there(&record)?;
    if let Some(folder) = record.parent() {
        let _ = std::fs::remove_dir(folder);
    }
    Ok(())
}

/// The data folder this account's own task serves: what the record in its
/// own profile says. With no record, the task's word is taken only for a
/// folder inside that profile. Nothing else is touched on a task's say-so.
fn own_data_dir<R: Runner>(
    env: &Env<'_, R>,
    t: &Task,
    export: &str,
) -> Result<PathBuf, ServiceError> {
    let named = marker_data_dir(export)
        .map(PathBuf::from)
        .filter(|_| export.contains(MARKER) && runs_as(export, &t.me));
    let Some(named) = named else {
        return Err(foreign(t));
    };
    let recorded = crate::discovery::recorded_data_dir(&env.unit());
    let ours = match &recorded {
        Some(recorded) => Path::new(recorded) == named,
        None => {
            named.starts_with(&env.home)
                && !named
                    .components()
                    .any(|c| c == std::path::Component::ParentDir)
        }
    };
    if ours {
        Ok(named)
    } else {
        let mut e = other_data_dir(t, &named.to_string_lossy());
        if recorded.is_none() {
            e.message = format!(
                "there is no record of the task \"{}\"; run `batonly connector --data-dir <its folder> service install`, then uninstall",
                t.name
            );
        }
        Err(e)
    }
}

/// Stop the connector and remove this account's task. Nothing there is
/// fine; a task that is not this account's own is left.
pub(super) fn uninstall<R: Runner>(env: &mut Env<'_, R>) -> Result<(), ServiceError> {
    let t = task(env.runner)?;
    let Some(text) = query(env.runner, &t)? else {
        // The record is kept: it goes with a task that was seen to go.
        env.say(
            "Nothing to remove: there is no sign-in task (the note of its data folder is kept).",
        );
        return Ok(());
    };
    let data_dir = own_data_dir(env, &t, &text)?;
    let _lock = lock_op(env, &data_dir, false)?;
    // Again, now that nothing else changes it.
    let Some(text) = query(env.runner, &t)? else {
        return Ok(());
    };
    let data_dir = own_data_dir(env, &t, &text)?;
    // Off first, so no sign-in between the two starts it again. Only a
    // safeguard: a change rewrites the whole registration, which Task
    // Scheduler refuses the uninstaller where it still lets it delete the
    // task (#1318), so a refusal here does not hold up the removal.
    if let Err(e) = set_enabled(env.runner, &t, false) {
        batonly_core::elog!(
            "batonly-connector: the sign-in task could not be switched off before its removal ({e}); removing it"
        );
    }
    stop_task(env.runner, &t, &data_dir)?;
    delete(env, &t, &data_dir)
}

/// Delete the task, then its files and the record. A task that has gone by
/// itself meanwhile is removed too; a refusal keeps the record, so a later
/// run finds what is left.
fn delete<R: Runner>(env: &mut Env<'_, R>, t: &Task, data_dir: &Path) -> Result<(), ServiceError> {
    let out = run(env.runner, &["/Delete", "/TN", &t.name, "/F"])?;
    // Only a task seen to be gone counts; the refusal's own reason is kept.
    if !out.ok && !matches!(query(env.runner, t), Ok(None)) {
        return Err(tasks_failed("delete", &out));
    }
    remove_if_there(&definition_path(data_dir))?;
    remove_if_there(&registered_path(data_dir))?;
    forget_update_note(env);
    remove_record(env)?;
    env.say(format!("Removed the sign-in task \"{}\".", t.name));
    Ok(())
}

/// What the windowless program is to do, from [`may_run`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// Serve.
    Run,
    /// The rest of Batonly is gone from beside it: the task was removed.
    Gone,
    /// This is not the installation sharing was switched on for: the task was
    /// removed.
    OtherInstallation,
}

/// The windowless program's own check before it serves anything. With the
/// rest of Batonly gone from beside it, or in an installation other than the
/// one sharing was switched on for (removed and installed again, by whichever
/// account), it removes its task and does not run; from a folder others can
/// change it does not run.
///
/// # Errors
///
/// Why it does not run, or why the task could not be removed.
pub(super) fn may_run<R: Runner>(
    env: &mut Env<'_, R>,
    exe: &Path,
    data_dir: &Path,
) -> Result<Start, ServiceError> {
    // First: in a folder others can change nothing is believed, and nothing
    // is removed on its word.
    closed_folder(env.runner, exe, data_dir)?;
    let gone = !exe.with_file_name(COMMAND_LINE).is_file();
    // Two missing marks are no match. A mark that cannot be read serves
    // nothing and removes nothing.
    let same = matches!(
        (recorded_mark(&env.unit()), mark_beside(exe)?),
        (Some(recorded), Some(there)) if recorded == there
    );
    if gone || !same {
        let _lock = lock_op(env, data_dir, false)?;
        let t = task(env.runner)?;
        ours(env.runner, &t, data_dir)?;
        delete(env, &t, data_dir)?;
        return Ok(if gone {
            Start::Gone
        } else {
            Start::OtherInstallation
        });
    }
    Ok(Start::Run)
}

pub(super) fn start<R: Runner>(
    env: &mut Env<'_, R>,
    data_dir: &Path,
) -> Result<Action, ServiceError> {
    let _lock = lock_op(env, data_dir, false)?;
    let t = task(env.runner)?;
    startable(env.runner, &t, data_dir)?;
    rearm(env, data_dir)?;
    if env.runner.connector_running(data_dir) {
        env.say("The connector is already running.");
        return Ok(Action::AlreadyRunning);
    }
    // A switched-off task cannot be run.
    set_enabled(env.runner, &t, true)?;
    run_now(env.runner, &t)?;
    forget_update_note(env);
    env.say("Started the connector.");
    Ok(Action::Started)
}

/// [`super::unload`] on Windows: Task Scheduler reads a task anew when it is
/// registered, so there is nothing to take out; the task must be ours. With no
/// task this is an error, so do not call it before a first install.
pub(super) fn unload<R: Runner>(env: &mut Env<'_, R>, data_dir: &Path) -> Result<(), ServiceError> {
    let _lock = lock_op(env, data_dir, false)?;
    let t = task(env.runner)?;
    ours(env.runner, &t, data_dir).map(drop)
}

/// [`super::resume`] on Windows, by the same rules as on macOS: under the
/// lock, a task that is switched off is left off and nothing is run or
/// switched on; otherwise what is left of the old run is stopped and seen to
/// be gone, the task and its switch are read again, and only then is it run.
pub(super) fn resume<R: Runner>(
    env: &mut Env<'_, R>,
    data_dir: &Path,
) -> Result<Resumed, ServiceError> {
    let _lock = lock_op(env, data_dir, false)?;
    let t = task(env.runner)?;
    let text = startable(env.runner, &t, data_dir)?;
    resume_read(env, &t, data_dir, &text)
}

/// [`resume`] once the lock is held and the task has been read as `text`.
fn resume_read<R: Runner>(
    env: &mut Env<'_, R>,
    t: &Task,
    data_dir: &Path,
    text: &str,
) -> Result<Resumed, ServiceError> {
    if !enabled_in(text) {
        env.say("The connector is switched off; leaving it off.");
        return Ok(Resumed::SwitchedOff);
    }
    stop_task(env.runner, t, data_dir)?;
    // The wait can be long: the person's switch is asked again, under the
    // same lock (as the macOS arm of [`super::resume`] does).
    let text = startable(env.runner, t, data_dir)?;
    if !enabled_in(&text) {
        env.say("The connector was switched off meanwhile; leaving it off.");
        return Ok(Resumed::SwitchedOff);
    }
    run_now(env.runner, t)?;
    env.say("Started the connector again.");
    Ok(Resumed::Started)
}

/// Start the connector again after the installer's `stop` step. The restart
/// note says it ran before the close ask, so when the owner's answer to the
/// Retry switched it off, the task is switched on again before it is run
/// (C109 #1943); with no note, a switched-off task is never switched on.
fn start_stopped<R: Runner>(
    env: &mut Env<'_, R>,
    data_dir: &Path,
    restart_was_on: bool,
) -> Result<(), ServiceError> {
    let _lock = lock_op(env, data_dir, false)?;
    let t = task(env.runner)?;
    let text = startable(env.runner, &t, data_dir)?;
    let on = enabled_in(&text);
    // The owner's "turn sharing off" to answer the Retry disables the task.
    if restart_was_on && !on {
        set_enabled(env.runner, &t, true)?;
    }
    if (on || restart_was_on) && !env.runner.connector_running(data_dir) {
        run_now(env.runner, &t)?;
        // Accepted is not started: with no connector seen the note stays.
        if !gone(env.runner, |r| !r.connector_running(data_dir)) {
            return Ok(());
        }
    }
    // Still under the lock: a start that failed keeps the app's note, so the
    // app's next look brings sharing back or says that it did not.
    forget_update_note(env);
    Ok(())
}

pub(super) fn stop<R: Runner>(
    env: &mut Env<'_, R>,
    data_dir: &Path,
) -> Result<Action, ServiceError> {
    let done = stop_keeping_note(env, data_dir)?;
    forget_update_note(env);
    Ok(done)
}

/// [`stop`] for the installer's step, which must not drop the app's note: its
/// `start` step reads it.
fn stop_keeping_note<R: Runner>(
    env: &mut Env<'_, R>,
    data_dir: &Path,
) -> Result<Action, ServiceError> {
    let _lock = lock_op(env, data_dir, false)?;
    let t = task(env.runner)?;
    // A changed task is still stopped.
    ours(env.runner, &t, data_dir)?;
    if stop_task(env.runner, &t, data_dir)? == Stopped::NotRunning {
        env.say("The connector is not running; nothing to stop.");
        return Ok(Action::AlreadyStopped);
    }
    env.say("Stopped the connector. It starts again when you next sign in.");
    Ok(Action::Stopped)
}

pub(super) fn disable<R: Runner>(
    env: &mut Env<'_, R>,
    data_dir: &Path,
) -> Result<Action, ServiceError> {
    let _lock = lock_op(env, data_dir, false)?;
    let t = task(env.runner)?;
    ours(env.runner, &t, data_dir)?;
    forget_update_note(env);
    // Off first, so no sign-in between the two starts it again.
    set_enabled(env.runner, &t, false)?;
    stop_task(env.runner, &t, data_dir)?;
    env.say("Switched the connector off. It stays off, also after you sign in again.");
    Ok(Action::Disabled)
}

pub(super) fn enable<R: Runner>(
    env: &mut Env<'_, R>,
    data_dir: &Path,
) -> Result<Action, ServiceError> {
    let _lock = lock_op(env, data_dir, false)?;
    let t = task(env.runner)?;
    startable(env.runner, &t, data_dir)?;
    rearm(env, data_dir)?;
    set_enabled(env.runner, &t, true)?;
    if env.runner.connector_running(data_dir) {
        env.say("The connector is already running.");
        return Ok(Action::AlreadyRunning);
    }
    run_now(env.runner, &t)?;
    forget_update_note(env);
    env.say("Switched the connector on and started it.");
    Ok(Action::Enabled)
}

pub(super) fn restart<R: Runner>(
    env: &mut Env<'_, R>,
    data_dir: &Path,
) -> Result<Action, ServiceError> {
    let _lock = lock_op(env, data_dir, false)?;
    let t = task(env.runner)?;
    let text = startable(env.runner, &t, data_dir)?;
    let was_running = env.runner.connector_running(data_dir);
    // A restart (for example after an update) does not switch sharing on.
    if !enabled_in(&text) {
        if was_running {
            stop_task(env.runner, &t, data_dir)?;
        }
        env.say("The connector is switched off and stays off.");
        return Ok(Action::Disabled);
    }
    stop_task(env.runner, &t, data_dir)?;
    set_enabled(env.runner, &t, true)?;
    run_now(env.runner, &t)?;
    if was_running {
        env.say("Restarted the connector.");
        Ok(Action::Restarted)
    } else {
        env.say("Started the connector (it was not running).");
        Ok(Action::Started)
    }
}

pub(super) fn state<R: Runner>(
    env: &mut Env<'_, R>,
    data_dir: &Path,
) -> Result<SetupState, ServiceError> {
    if !is_set_up(data_dir)? {
        return Ok(SetupState::NotSetUp);
    }
    let t = task(env.runner)?;
    // #1842: the polled read; see `query_for_state`.
    let text = query_for_state(env.runner, &t)?;
    let reason = match classify(text.as_deref(), data_dir, &t.me) {
        Existing::Ours => None,
        Existing::Absent => Some(NotInstalledReason::Absent),
        Existing::Foreign => Some(NotInstalledReason::Foreign),
        Existing::OtherDataDir(_) => Some(NotInstalledReason::OtherDataDir),
    };
    if let Some(reason) = reason {
        return Ok(SetupState::NotInstalled { reason });
    }
    let text = text.unwrap_or_default();
    let unit_problem = as_left(&text, data_dir)
        .is_err()
        .then_some(UnitProblem::Changed);
    let running = env.runner.connector_running(data_dir);
    Ok(if !running && !enabled_in(&text) {
        SetupState::Disabled { unit_problem }
    } else {
        SetupState::Installed {
            running,
            unit_problem,
        }
    })
}

pub(super) fn status<R: Runner>(env: &mut Env<'_, R>) -> Result<Status, ServiceError> {
    let t = task(env.runner)?;
    let text = query(env.runner, &t)?;
    let data_dir = text
        .as_deref()
        .filter(|x| x.contains(MARKER) && runs_as(x, &t.me))
        .and_then(marker_data_dir);
    let mut s = Status::blank(env.unit());
    s.installed = match (&text, &data_dir) {
        (None, _) => "none",
        (Some(_), Some(_)) => "batonly",
        (Some(_), None) => "foreign",
    };
    if let (Some(text), Some(dir)) = (&text, &data_dir) {
        let running = env.runner.connector_running(Path::new(dir));
        s.loaded = enabled_in(text) || running;
        // systemd's words, which [`Status::running`] reads.
        s.state = Some(if running { "active" } else { "inactive" }.to_owned());
        s.log = Some(log_path(Path::new(dir)));
    }
    s.data_dir = data_dir;
    Ok(s)
}

/// What the installer asks of the task (G16w, #1188):
/// `batonly-connectorw --installer stop|fresh|start|remove`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallerStep {
    /// Before the files are replaced or removed.
    Stop,
    /// A new installation, not an update: a task left over from an earlier
    /// one is switched off, so that sharing does not come back by itself.
    Fresh,
    /// After they are.
    Start,
    /// On uninstall (not on an upgrade).
    Remove,
}

/// Windows Installer's `UILevel` from the third argument: 3 and up is an
/// installation the person watches, 2 is quiet.
#[must_use]
pub fn ui_level(args: &[OsString]) -> u32 {
    args.get(2)
        .and_then(|a| a.to_str()?.parse().ok())
        .unwrap_or(0)
}

/// The installer's step, from `--installer <word>`; after the word, only
/// numbers may follow (the `UILevel`, and for `stop` the close-app flag).
#[must_use]
pub fn installer_step(args: &[OsString]) -> Option<InstallerStep> {
    // Strip at most the two trailing numbers: the `UILevel`, and for `stop`
    // the close-app flag (C109). A trailing word that is not a number ends
    // the strip, so `--installer stop x` is nothing, and a third number is
    // nothing too.
    let mut args = args;
    for _ in 0..2 {
        match args {
            [rest @ .., last] if last.to_str().is_some_and(|s| s.parse::<u32>().is_ok()) => {
                args = rest;
            }
            _ => break,
        }
    }
    match args {
        [flag, word] if flag.as_os_str() == "--installer" => match word.to_str()? {
            "stop" => Some(InstallerStep::Stop),
            "fresh" => Some(InstallerStep::Fresh),
            "start" => Some(InstallerStep::Start),
            "remove" => Some(InstallerStep::Remove),
            _ => None,
        },
        _ => None,
    }
}

/// Whether the installer's `stop` step may ask the running app to close
/// first (C109): its last argument, `1` on a manual install, `0` on the
/// app's own update (`BATONLY_APP_UPDATE=1`, which already stopped sharing
/// and must not be asked to close).
#[must_use]
pub fn close_app(args: &[OsString]) -> bool {
    args.get(3).and_then(|a| a.to_str()) == Some("1")
}

/// Left beside the record when the installer stopped a running connector, so
/// only such a one is started again.
#[must_use]
pub fn restart_note(record: &Path) -> PathBuf {
    record.with_file_name("restart-after-install")
}

/// Left by the app when it stopped a running connector for its own update
/// (G10w). Apart from [`restart_note`], which the installer's `stop` step
/// clears before it looks: by then the app has already stopped it.
fn update_note(record: &Path) -> PathBuf {
    record.with_file_name("restart-after-update")
}

/// Stop for an app update. Under one lock: first the note that makes the
/// installer's `start` step, or the app's next start, bring the connector
/// back, then the stop (politely first, as [`stop`]). The app does this
/// itself, before the installer, so that a connector that will not stop
/// refuses the update. A note that cannot be saved stops nothing.
pub(super) fn stop_for_update<R: Runner>(
    env: &mut Env<'_, R>,
    data_dir: &Path,
) -> Result<UpdateStop, ServiceError> {
    let _lock = lock_op(env, data_dir, false)?;
    let t = task(env.runner)?;
    ours(env.runner, &t, data_dir)?;
    let note = update_note(&env.unit());
    let saved = note
        .parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|()| std::fs::write(&note, ""));
    if saved.is_err() {
        return Ok(UpdateStop::NoteNotSaved);
    }
    stop_task(env.runner, &t, data_dir)?;
    Ok(UpdateStop::Stopped)
}

pub(super) fn stopped_by_update<R: Runner>(env: &Env<'_, R>) -> bool {
    update_note(&env.unit()).exists()
}

/// The person acted on the connector since: the app's note says nothing any
/// more. Best effort: a note left behind never switches anything on.
fn forget_update_note<R: Runner>(env: &Env<'_, R>) {
    let _ = remove_if_there(&update_note(&env.unit()));
}

/// No installer is going to run: run the task again unless it is switched
/// off, and drop the note once that has worked.
pub(super) fn resume_after_stop<R: Runner>(
    env: &mut Env<'_, R>,
    data_dir: &Path,
) -> Result<Resumed, ServiceError> {
    let done = resume(env, data_dir)?;
    forget_update_note(env);
    Ok(done)
}

/// The app's start after an update it stopped the connector for, and whose
/// installer never ran its `start` step (declined, cancelled, failed, or run
/// with another account's profile). `None`: there is no note, or nothing to
/// bring back. The installer starts the app around its own `start` step, so
/// the note and the connector are looked at again under the lock, and nothing
/// is stopped when either says there is nothing to do. The note goes once the
/// outcome is seen (running, switched off, no task), or after one refusal that
/// waiting cannot change.
pub(super) fn resume_left_by_update<R: Runner>(
    env: &mut Env<'_, R>,
    data_dir: &Path,
) -> Result<Option<Resumed>, ServiceError> {
    if !update_note(&env.unit()).exists() {
        return Ok(None);
    }
    match resume_if_still_due(env, data_dir) {
        Ok(None) => Ok(None),
        Ok(Some(Resumed::Started)) => {
            if gone(env.runner, |r| !r.connector_running(data_dir)) {
                forget_update_note(env);
                Ok(Some(Resumed::Started))
            } else {
                Err(ServiceError::manager(
                    SCHTASKS,
                    "not_started",
                    "the task was run but no connector was seen".to_owned(),
                ))
            }
        }
        Ok(off) => {
            forget_update_note(env);
            Ok(off)
        }
        Err(e) if e.code == Code::NotInstalled => {
            forget_update_note(env);
            Ok(None)
        }
        Err(e) => {
            if !passing(e.code) {
                forget_update_note(env);
            }
            Err(e)
        }
    }
}

/// [`resume`] for the app's note, under one lock. `None` when the note is
/// gone or a connector runs by now.
fn resume_if_still_due<R: Runner>(
    env: &mut Env<'_, R>,
    data_dir: &Path,
) -> Result<Option<Resumed>, ServiceError> {
    let _lock = lock_op(env, data_dir, false)?;
    if !still_due(env, data_dir) {
        return Ok(None);
    }
    let t = task(env.runner)?;
    let text = startable(env.runner, &t, data_dir)?;
    // The installer's start may have finished while the task was read.
    if !still_due(env, data_dir) {
        return Ok(None);
    }
    resume_read(env, &t, data_dir, &text).map(Some)
}

/// Whether the app's note still asks for something. A note beside a running
/// connector is dropped here.
fn still_due<R: Runner>(env: &mut Env<'_, R>, data_dir: &Path) -> bool {
    if !update_note(&env.unit()).exists() {
        return false;
    }
    let runs = env.runner.connector_running(data_dir);
    if runs {
        forget_update_note(env);
    }
    !runs
}

/// A connector holds the folder, or this account's program runs and may be
/// about to start one.
pub(super) fn runs_or_may_start<R: Runner>(env: &mut Env<'_, R>, data_dir: &Path) -> bool {
    env.runner.connector_running(data_dir)
        || task(env.runner).is_ok_and(|t| own_program(&env.runner.windowless(), &t.me))
}

/// [`super::may_be_sharing`] on Windows.
pub(super) fn may_be_sharing<R: Runner>(env: &mut Env<'_, R>) -> super::MayShare {
    let Ok(t) = task(env.runner) else {
        return super::MayShare::Unknown;
    };
    let found = query(env.runner, &t);
    if matches!(found, Ok(Some(_))) || own_program(&env.runner.windowless(), &t.me) {
        super::MayShare::Yes
    } else if found.is_err() {
        super::MayShare::Unknown
    } else {
        super::MayShare::No
    }
}

/// [`in_the_way`] for the programs running now, as this process sees them.
fn in_the_way_now<R: Runner>(runner: &mut R, me: &str) -> bool {
    let elevated = runner.elevated();
    in_the_way(&runner.windowless(), me, elevated)
}

/// Do the installer's `step` for this account's task. No task is nothing to
/// do; a task Batonly did not write is left alone (the operations refuse it).
///
/// # Errors
///
/// What the service operation refused or could not do. For `stop`, only a
/// connector that is still running: the installer then stops with an error.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn installer<R: Runner>(
    env: &mut Env<'_, R>,
    step: InstallerStep,
) -> Result<(), ServiceError> {
    installer_impl(env, step, None)
}

/// [`installer`] after the step already asked the app to close: `Stop` writes
/// its restart note from `was_running_before` — whether this account's
/// connector ran before that ask — because the ask may have had the app or
/// its owner stop it (the Retry path). The other steps ignore the value.
pub(super) fn installer_after_close<R: Runner>(
    env: &mut Env<'_, R>,
    step: InstallerStep,
    was_running_before: bool,
) -> Result<(), ServiceError> {
    installer_impl(env, step, Some(was_running_before))
}

fn installer_impl<R: Runner>(
    env: &mut Env<'_, R>,
    step: InstallerStep,
    was_running_before: Option<bool>,
) -> Result<(), ServiceError> {
    // As the system nobody's task is touched, but files are still not
    // replaced under a running connector.
    let me = task(env.runner).map(|t| t.me).unwrap_or_default();
    if SYSTEM_ACCOUNTS.contains(&me.as_str()) {
        return match step {
            InstallerStep::Stop if !gone(env.runner, |r| in_the_way_now(r, &me)) => {
                Err(still_running())
            }
            _ => Ok(()),
        };
    }
    let record = env.unit();
    let note = restart_note(&record);
    let data_dir = crate::discovery::recorded_data_dir(&record).map(PathBuf::from);
    match step {
        InstallerStep::Remove => {
            remove_if_there(&note)?;
            remove_if_there(&update_note(&record))?;
            super::uninstall(env)
        }
        InstallerStep::Stop => {
            // One left by an installation that did not finish.
            remove_if_there(&note)?;
            let was_running = match was_running_before {
                Some(running) => running,
                None => data_dir
                    .as_ref()
                    .is_some_and(|data_dir| env.runner.connector_running(data_dir)),
            };
            if let Some(data_dir) = &data_dir
                && let Err(e) = stop_keeping_note(env, data_dir)
                && env.runner.connector_running(data_dir)
            {
                return Err(e);
            }
            // Also this person's when the installer runs as an administrator,
            // and then every other account's too, in any session (#1494).
            // Who shares is read from the scan that refused.
            let mut last = Sharers::Unknown;
            if !gone(env.runner, |r| {
                let elevated = r.elevated();
                let seen = r.windowless();
                last = sharers(&seen, &me, elevated);
                in_the_way(&seen, &me, elevated)
            }) {
                return Err(still_running_for(last));
            }
            if was_running {
                std::fs::write(&note, "").map_err(|e| ServiceError::io(&note, &e))?;
            }
            Ok(())
        }
        InstallerStep::Fresh => {
            remove_if_there(&note)?;
            remove_if_there(&update_note(&record))?;
            match data_dir {
                Some(data_dir) => match super::disable(env, &data_dir) {
                    Err(e) if e.code != Code::NotInstalled => Err(e),
                    _ => Ok(()),
                },
                None => Ok(()),
            }
        }
        InstallerStep::Start => {
            let by_app = update_note(&record);
            let restart_was_on = note.exists();
            let Some(data_dir) = data_dir.filter(|_| restart_was_on || by_app.exists()) else {
                return Ok(());
            };
            remove_if_there(&note)?;
            start_stopped(env, &data_dir, restart_was_on)
        }
    }
}

/// Whether a start refused for `code` may succeed a little later.
pub(super) fn passing(code: Code) -> bool {
    matches!(code, Code::Busy | Code::Io | Code::ManagerFailed)
}

/// This account's service surroundings on the real computer.
fn real_env(runner: &mut super::SystemRunner) -> Option<Env<'_, super::SystemRunner>> {
    Some(Env {
        platform: super::Platform::Windows,
        home: super::service_home()?,
        xdg_config_home: None,
        runner,
        log: Vec::new(),
    })
}

/// Whether `s` is a SID in text and nothing else: `S-1-`, then at most 16
/// groups of decimal digits (the authority and up to 15 sub-authorities),
/// each 1 to 10 digits, joined by single dashes.
#[must_use]
pub fn plain_sid(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("S-1-") else {
        return false;
    };
    let groups: Vec<&str> = rest.split('-').collect();
    (1..=16).contains(&groups.len())
        && groups
            .iter()
            .all(|g| (1..=10).contains(&g.len()) && g.bytes().all(|b| b.is_ascii_digit()))
}

/// The account of a task in the list `schtasks /Query /FO CSV /NH` prints,
/// from one line of it: only for a task in the root folder whose name is
/// exactly [`task_name`] of a [`plain_sid`]. Anything else, in any folder or
/// with anything more or less in its name, is not Batonly's.
#[must_use]
pub fn listed_task_sid(line: &str) -> Option<&str> {
    let name = line.trim_end().strip_prefix('"')?;
    let name = &name[..name.find('"')?];
    let sid = name
        .strip_prefix('\\')?
        .strip_prefix(TASK_NAME)?
        .strip_prefix(" (")?
        .strip_suffix(')')?;
    plain_sid(sid).then_some(sid)
}

/// The accounts with a Batonly task in `list` (the output of
/// `schtasks /Query /FO CSV /NH`), each once.
#[must_use]
pub fn listed_task_sids(list: &str) -> Vec<String> {
    let mut sids: Vec<String> = Vec::new();
    for sid in list.lines().filter_map(listed_task_sid) {
        if !sids.iter().any(|s| s.eq_ignore_ascii_case(sid)) {
            sids.push(sid.to_owned());
        }
    }
    sids
}

/// A profile's folder from its `ProfileImagePath` as stored: taken as it is
/// when absolute, with a leading `%SystemRoot%` (Windows's own accounts)
/// read as the Windows folder `windows`. Any other variable, a relative path
/// or a `..` in it is no profile folder of ours.
#[must_use]
pub fn profile_home(stored: &std::ffi::OsStr, windows: &Path) -> Option<PathBuf> {
    let text = stored.to_str()?;
    let home = match text.get(..12) {
        Some(head) if head.eq_ignore_ascii_case("%SystemRoot%") => {
            windows.join(text[12..].trim_start_matches(['\\', '/']))
        }
        _ => PathBuf::from(text),
    };
    let plain = !home.to_string_lossy().contains('%')
        && !home
            .components()
            .any(|c| c == std::path::Component::ParentDir);
    (plain && home.is_absolute()).then_some(home)
}

/// The user profiles of this computer, from the registry's list: each
/// account's [`plain_sid`] and its folder ([`profile_home`]); every other
/// entry is left out.
///
/// # Errors
///
/// The list could not be read.
pub fn profiles<R: Runner>(runner: &mut R) -> Result<Vec<(String, PathBuf)>, String> {
    let (list, windows) = runner.profile_list()?;
    Ok(list
        .into_iter()
        .filter(|(sid, _)| plain_sid(sid))
        .filter_map(|(sid, stored)| Some((sid, profile_home(&stored, &windows)?)))
        .collect())
}

/// The profile folder of the account this process runs as, from the
/// registry's list (#1480): in the Windows Installer service `USERPROFILE`
/// is `C:\Users\Default`, which is no one's.
pub(super) fn own_profile<R: Runner>(runner: &mut R) -> Option<PathBuf> {
    let me = runner.user().ok().filter(|me| plain_sid(me))?;
    profiles(runner)
        .ok()?
        .into_iter()
        .find_map(|(sid, home)| sid.eq_ignore_ascii_case(&me).then_some(home))
}

/// On uninstall, run elevated, after this account's own removal: the
/// sign-in task of every other account and each profile's record of it
/// (#1480), which an administrator's uninstall otherwise leaves behind.
///
/// Only what Batonly wrote goes: a task in the root folder named exactly
/// [`task_name`] of an account, whose definition carries Batonly's mark and
/// runs as that account; and, in each profile from the registry's list, the
/// one file [`super::unit_path`] names, removed only once that account has
/// no task left, and only as a plain file reached through no link. Nothing
/// is ended, switched off or removed besides. This account's own task is
/// [`uninstall`]'s, with its own checks and box.
///
/// What is left, one line each, for the installer's log.
pub(super) fn remove_every_account<R: Runner>(runner: &mut R) -> Vec<String> {
    let mut left = Vec::new();
    if !runner.elevated() {
        return left;
    }
    let me = runner.user().unwrap_or_default();
    let listed = |runner: &mut R| -> Result<Vec<String>, String> {
        let out = run(runner, &["/Query", "/FO", "CSV", "/NH"]).map_err(|e| e.to_string())?;
        if out.ok {
            Ok(listed_task_sids(&out.text))
        } else {
            Err(format!(
                "the list of tasks could not be read: {}",
                super::clean(out.text.trim())
            ))
        }
    };
    match listed(runner) {
        Ok(sids) => {
            // Windows's own accounts never set sharing up.
            let others = sids
                .iter()
                .filter(|s| !s.eq_ignore_ascii_case(&me) && !SYSTEM_ACCOUNTS.contains(&s.as_str()));
            for sid in others {
                if let Err(why) = remove_account_task(runner, sid) {
                    left.push(why);
                }
            }
        }
        Err(why) => {
            left.push(why);
            return left;
        }
    }
    // Read again: a record goes only with a task seen to be gone.
    let still = match listed(runner) {
        Ok(sids) => sids,
        Err(why) => {
            left.push(why);
            return left;
        }
    };
    let homes = match profiles(runner) {
        Ok(homes) => homes,
        Err(why) => {
            left.push(why);
            return left;
        }
    };
    for (sid, home) in homes {
        // Windows's own accounts never set sharing up.
        if sid.eq_ignore_ascii_case(&me)
            || SYSTEM_ACCOUNTS.contains(&sid.as_str())
            || still.iter().any(|s| s.eq_ignore_ascii_case(&sid))
        {
            continue;
        }
        let record = super::unit_path(super::Platform::Windows, &home, None);
        if let Err(why) = runner.remove_plain_file(&record) {
            left.push(format!("the record of {sid}'s task was left: {why}"));
        }
    }
    left
}

/// Delete the task of the account `sid`, if Batonly wrote it for that
/// account; a task gone meanwhile is fine.
fn remove_account_task<R: Runner>(runner: &mut R, sid: &str) -> Result<(), String> {
    let t = Task {
        me: sid.to_owned(),
        name: task_name(sid),
    };
    let what = |e: &dyn std::fmt::Display| format!("the task \"{}\" was left: {e}", t.name);
    let text = match query(runner, &t) {
        Ok(Some(text)) => text,
        Ok(None) => return Ok(()),
        Err(e) => return Err(what(&e)),
    };
    if !text.contains(MARKER) || !runs_as(&text, sid) {
        return Err(what(&"Batonly did not write it for that account"));
    }
    let out = run(runner, &["/Delete", "/TN", &t.name, "/F"]).map_err(|e| what(&e))?;
    match query(runner, &t) {
        Ok(None) => Ok(()),
        _ if out.ok => Err(what(&"it is still there after its removal")),
        _ => Err(what(&tasks_failed("delete", &out))),
    }
}

/// Whether every folder from `home` down to `path`'s own is a plain folder
/// or not there yet: none is a link or junction (which the elevated
/// installer steps would otherwise write or delete through, into a folder
/// that is not this profile's). `path` must be inside `home`.
#[must_use]
pub fn plain_below(home: &Path, path: &Path) -> bool {
    let Some(rest) = path.parent().and_then(|p| p.strip_prefix(home).ok()) else {
        return false;
    };
    let mut at = home.to_path_buf();
    for part in rest.components() {
        let std::path::Component::Normal(part) = part else {
            return false;
        };
        at.push(part);
        match std::fs::symlink_metadata(&at) {
            // `is_symlink` is also true for a junction or mount point.
            Ok(m) if m.file_type().is_symlink() || !m.is_dir() => return false,
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return true,
            Err(_) => return false,
        }
    }
    true
}

/// Why an installer step failed, and what the uninstaller left of other
/// accounts ([`remove_every_account`]) after it, in a new file: whatever was
/// at the name is removed, never written through. Nothing is written when a
/// folder between `home` and the log is a link ([`plain_below`]).
pub(super) fn write_installer_notes(
    home: &Path,
    log: &Path,
    step: InstallerStep,
    e: Option<&ServiceError>,
    left: &[String],
) {
    use std::io::Write as _;
    if !plain_below(home, log) {
        return;
    }
    if let Some(folder) = log.parent() {
        let _ = std::fs::create_dir_all(folder);
    }
    let _ = std::fs::remove_file(log);
    let _ = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(log)
        .and_then(|mut f| {
            if let Some(e) = e {
                writeln!(f, "{step:?}: {e}")?;
            }
            left.iter().try_for_each(|l| writeln!(f, "{step:?}: {l}"))
        });
}

/// Ask the running desktop app to stop sharing and close (C109, #1943), by
/// signaling the named event it waits on ([`APP_STOP_EVENT`]), then waiting
/// for it to end ([`APP_MUTEX`] goes away). The app stops the connector
/// first through its own unelevated update-stop path — the same one its own
/// update runs, which writes the note the installer's `start` step reads to
/// bring sharing back.
///
/// An app without the event — the pre-C109 beta, so the first rollout — is
/// ended by hand instead ([`AppClose`]): with nothing in the way of the stop
/// its process is ended, found by the full path of this install's desktop
/// app ([`DESKTOP_APP`], [`batonly_winpipe::terminate_by_image`]) so no other
/// program is ended, and the step waits for the sign to end; with a connector
/// still in the way (sharing on), the step shows the
/// refusal's own words in a Retry box ([`batonly_winpipe::ask_retry`]) and
/// waits for the owner to turn sharing off and close Batonly, then ends it.
/// If the owner does not, or cancels, the step's usual stop still refuses in
/// those same words, so a connector that is sharing is never stopped by force
/// (#1494).
///
/// Windows only; on another platform nothing runs.
#[cfg(windows)]
fn ask_app_to_close(runner: &mut super::SystemRunner, home: &Path) {
    let log =
        super::unit_path(super::Platform::Windows, home, None).with_file_name("installer.log");
    loop {
        let app_running = batonly_winpipe::mutex_exists(APP_MUTEX);
        let signal_reached = app_running && batonly_winpipe::signal_event(APP_STOP_EVENT);
        let me = runner.user().unwrap_or_default();
        let elevated = runner.elevated();
        let seen = runner.windowless();
        match app_close(
            app_running,
            signal_reached,
            in_the_way(&seen, &me, elevated),
        ) {
            AppClose::NotRunning => return,
            AppClose::Signal => {
                for _ in 0..CLOSE_APP_WAIT_S {
                    if !batonly_winpipe::mutex_exists(APP_MUTEX) {
                        return;
                    }
                    runner.sleep(Duration::from_secs(1));
                }
                batonly_core::elog!(
                    "batonly-connector: the app did not close within {CLOSE_APP_WAIT_S} s; the installer goes on to its own stop"
                );
                return;
            }
            AppClose::Close => {
                // Nothing in the way: end the old app's process and wait for
                // its running sign to end. The process is found by the full
                // path of this install's desktop app (the registry's install
                // folder plus `DESKTOP_APP`), so only Batonly's own app is
                // ended, never another program.
                match batonly_winpipe::profiles::install_folder() {
                    Ok(folder) => {
                        let app =
                            batonly_winpipe::app_exe_path(&folder.to_string_lossy(), DESKTOP_APP);
                        if !batonly_winpipe::terminate_by_image(&app) {
                            batonly_core::elog!(
                                "batonly-connector: no process of the older app was found to end"
                            );
                        }
                    }
                    Err(e) => batonly_core::elog!(
                        "batonly-connector: the app's install folder could not be read, so no process was ended: {e}"
                    ),
                }
                for _ in 0..CLOSE_APP_WAIT_S {
                    if !batonly_winpipe::mutex_exists(APP_MUTEX) {
                        return;
                    }
                    runner.sleep(Duration::from_secs(1));
                }
                batonly_core::elog!(
                    "batonly-connector: the older app did not end within {CLOSE_APP_WAIT_S} s; the installer goes on to its own stop"
                );
                return;
            }
            AppClose::Ask => {
                // A connector is in the way (sharing on): the owner must turn
                // sharing off and close Batonly; say the refusal's own words
                // and ask to try again.
                let who = sharers(&seen, &me, elevated);
                if !batonly_winpipe::ask_retry("Batonly", &stop_refusal(who, &log)) {
                    return; // The owner cancelled; the usual stop refuses (1722).
                }
            }
        }
    }
}

#[cfg(not(windows))]
fn ask_app_to_close(_runner: &mut super::SystemRunner, _home: &Path) {}

/// [`installer`] for the real computer. The installer checks the code of
/// `stop` only; why it failed is written beside the record. In an
/// installation the person watches, a failed `stop` is told by Windows
/// Installer's own message 1722, which connector-task.wxs words as Batonly's
/// refusal with this log's path (#1494), or, in the app's own update (which
/// shows no installer error box), by a box of ours; a failed `remove` by a
/// box of ours.
///
/// The record and the log are in the profile of the account the step runs
/// as, found in the registry's list ([`own_profile`]): the steps run in the
/// Windows Installer service, whose `USERPROFILE` is the template profile
/// (`C:\Users\Default`, #1480).
fn run_installer_step(step: InstallerStep, ui: u32, close_app: bool) -> u8 {
    let mut runner = super::SystemRunner;
    let Some(home) = own_profile(&mut runner) else {
        return 2;
    };
    // C109: whether this account's connector (sharing) runs must be read
    // before the close ask: the ask may have the app or its owner stop it,
    // and the note the `start` step reads must say what ran then.
    let record = super::unit_path(super::Platform::Windows, &home, None);
    let was_running = crate::discovery::recorded_data_dir(&record)
        .map(PathBuf::from)
        .is_some_and(|data_dir| runner.connector_running(&data_dir));
    // C109: on a manual install (not the app's own update), ask the running
    // app to stop sharing and close first. The app runs unelevated and stops
    // the connector through its own, working path, so this step then finds
    // nothing in the way, and no app process of the old build is left. An
    // older app without the close event has its process ended, or its owner
    // is asked to turn sharing off and close it.
    if step == InstallerStep::Stop && close_app {
        ask_app_to_close(&mut runner, &home);
    }
    let mut env = Env {
        platform: super::Platform::Windows,
        home,
        xdg_config_home: None,
        runner: &mut runner,
        log: Vec::new(),
    };
    let log = env.unit().with_file_name("installer.log");
    let home = env.home.clone();
    // An old reason is not left for a later reader.
    if step == InstallerStep::Stop && plain_below(&home, &log) {
        let _ = std::fs::remove_file(&log);
    }
    let result = installer_after_close(&mut env, step, was_running);
    // The sharing icon (#1316) of this account ends with the connector this
    // step stopped; one still there after 5 s is ended. Never a failure, and
    // never another account's.
    #[cfg(windows)]
    if step == InstallerStep::Stop {
        crate::sharing_icon::windows::end_own_icons(crate::sharing_icon::INSTALLER_WAIT);
    }
    // Every other account's task and record (#1480): never a failure, and
    // never a box; what is left is in the log.
    let left = if step == InstallerStep::Remove {
        remove_every_account(env.runner)
    } else {
        Vec::new()
    };
    let Err(e) = result else {
        if step == InstallerStep::Remove {
            if !left.is_empty() {
                write_installer_notes(&home, &log, step, None, &left);
                return 0;
            }
            // Nothing is left to explain: the folder goes with its last file.
            if plain_below(&home, &log) {
                let _ = std::fs::remove_file(&log);
                if let Some(folder) = log.parent() {
                    let _ = std::fs::remove_dir(folder);
                }
            }
        }
        return 0;
    };
    write_installer_notes(&home, &log, step, Some(&e), &left);
    #[cfg(windows)]
    if ui >= 3 {
        let system = env
            .runner
            .user()
            .is_ok_and(|me| SYSTEM_ACCOUNTS.contains(&me.as_str()));
        let text = installer_box(step, &e, &mut env, &log);
        if let Some(text) = text.filter(|_| !system) {
            batonly_winpipe::show_warning("Batonly", &text);
        }
    }
    #[cfg(not(windows))]
    let _ = ui;
    1
}

/// The words a failed installer step shows a person who watches it, if
/// any. A test runs it as the step does, with a fake Task Scheduler.
#[cfg(windows)]
pub(super) fn installer_box<R: Runner>(
    step: InstallerStep,
    e: &ServiceError,
    env: &mut Env<'_, R>,
    log: &Path,
) -> Option<String> {
    match step {
        // Only the app's own update (msiexec /passive, which shows no error
        // box) passes a watched UILevel here; any other run passes 2, and
        // Windows Installer's message 1722 says the same words
        // (connector-task.wxs, #1494).
        InstallerStep::Stop => Some(stop_refusal(sharers_of(e), log)),
        InstallerStep::Remove => remove_warning(e, task_left(env), token_account().as_deref(), log),
        _ => None,
    }
}

/// The refusal of a failed `stop` in the app's own update box, by who it
/// saw sharing (Dee's words, #1494), the log's path last. No account is
/// named. A full-UI installation shows [`STOP_REFUSAL_ANY`] instead, in
/// message 1722 (#1538 is the per-case version there).
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(super) fn stop_refusal(who: Sharers, log: &Path) -> String {
    let words = match who {
        Sharers::Other => {
            "Batonly can't be removed or updated yet, because another account on this computer is sharing an agent with it. Sign in to that account, or ask the person who uses it, and turn sharing off in Batonly there. Then try again."
        }
        Sharers::Own => {
            "Batonly is still sharing an agent, so it can't be removed or updated yet. Open Batonly, turn sharing off, then try again."
        }
        Sharers::Both => {
            "Batonly is still sharing an agent, so it can't be removed or updated yet. Open Batonly, turn sharing off, then try again. Another account on this computer is sharing too, and has to turn it off there as well."
        }
        Sharers::Unknown => {
            "Batonly is still sharing an agent, so it can't be removed or updated yet.\nOpen Batonly, turn sharing off, then try again. If another account on this computer shares too, turn it off there as well."
        }
    };
    format!("{words}\n\nDetails: {}", log.display())
}

/// The refusal in Windows Installer's message 1722 (a full-UI installation),
/// whoever shares: the words connector-task.wxs sets (Dee's, #1494).
#[cfg_attr(not(test), allow(dead_code))]
pub(super) const STOP_REFUSAL_ANY: &str = "Batonly is still sharing an agent on this computer, so it can't be removed or updated yet. Turn sharing off in Batonly in every account on this computer that shares, then try again. For another account, sign in to it or ask the person who uses it.";

/// This process's account as Windows names it, for the box: from the
/// token, as the task is, never from the surroundings, which an elevated
/// uninstall may give another account's names. `None` when it can't be
/// looked up or shown plainly.
#[cfg(windows)]
pub(super) fn token_account() -> Option<String> {
    batonly_winpipe::current_user()
        .and_then(|sid| batonly_winpipe::account_name(&sid))
        .ok()
        .and_then(|(domain, name)| account_label(Some(domain.as_str()), Some(name.as_str())))
}

/// What is known of this account's task after a failed removal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Left {
    /// Seen to be gone.
    Gone,
    /// There, and confirmed as the one this profile's record names (the
    /// check the removal itself makes): the account in this process's
    /// surroundings is its owner.
    Own,
    /// There or unreadable, and not confirmed as this profile's.
    Unsure,
}

/// Whether this account's task may still be there after a failed removal,
/// and whether it is confirmed as this profile's own: only then may the box
/// name the account.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(super) fn task_left<R: Runner>(env: &mut Env<'_, R>) -> Left {
    let Ok(t) = task(env.runner) else {
        return Left::Unsure;
    };
    match query(env.runner, &t) {
        Ok(None) => Left::Gone,
        Ok(Some(text)) if own_data_dir(env, &t, &text).is_ok() => Left::Own,
        _ => Left::Unsure,
    }
}

/// This account as Task Scheduler shows it, `COMPUTER\name` for a local
/// account or `DOMAIN\name` for a domain one, from the parts the process
/// token's SID looks up to: unique on the computer, and the same in every
/// language of Windows. `None` when either part is missing or holds anything a
/// Windows account name cannot.
#[must_use]
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub fn account_label(domain: Option<&str>, name: Option<&str>) -> Option<String> {
    let plain = |p: &&str| {
        !p.is_empty()
            // Counted as Windows counts an account name (`UNLEN`): in
            // UTF-16 characters, as `account_name` reads it.
            && p.encode_utf16().count() <= 256
            && !p
                .chars()
                .any(|c| c.is_control() || "\\/\"[]:;|=,+*?<>".contains(c))
    };
    Some(format!(
        "{}\\{}",
        domain.filter(plain)?,
        name.filter(plain)?
    ))
}

/// What the uninstaller shows when it could not remove the sign-in task
/// (#1318): Windows Installer still reports the removal as done, so this is
/// the one place the person learns that the task is left. Nothing when the
/// task is seen to be gone (only a file after it failed), or for a task
/// Batonly did not write, which is never Batonly's to remove.
///
/// The program cannot finish the removal itself (the box comes from the
/// refused step, and then Batonly's files are gone), so the person is told
/// how, in no words Windows translates: the task's name start and, only
/// for a task confirmed as this profile's own, `account`, the token's
/// account as Task Scheduler shows it. Never the account id. The step runs
/// before any file is removed, so the words speak of after.
#[must_use]
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub fn remove_warning(
    e: &ServiceError,
    left: Left,
    account: Option<&str>,
    log: &Path,
) -> Option<String> {
    // The account is named only for a task confirmed as this profile's.
    let account = account.filter(|_| left == Left::Own);
    (left != Left::Gone && e.code != Code::UnitForeign).then(|| {
        let whose = account.map_or_else(
            || "names the account you are signed in with now".to_owned(),
            |a| format!("names your account, {a}"),
        );
        format!(
            "Batonly could not remove its sign-in task. Once Batonly's files are removed the task has nothing to start. Its entry stays until it is deleted.\n\nTo remove it: press Windows+R, type taskschd.msc and press Enter. In the first folder on the left, find the entry whose name starts with \"{TASK_NAME}\" and whose details {whose}. Delete only that entry. An entry that names another account belongs to that account: leave it.\n\nYour Batonly data stays where it was, by default in the .config folder in your user folder (batonly and batonly-provider).\n\nDetails: {}",
            log.display()
        )
    })
}

/// Where the definition file is written: inside the connector folder.
#[must_use]
pub fn definition_path(data_dir: &Path) -> PathBuf {
    daemon::connector_dir(data_dir).join("service-task.xml")
}

/// Write the definition for `schtasks /Create /XML`: in the connector
/// folder, owner-only, put in place by a rename.
fn write_definition(spec: &ServiceSpec, exe: &Path, user: &str) -> Result<PathBuf, ServiceError> {
    use batonly_relay_client::device_dir::{DataDir, private_dir};
    use std::io::Write as _;
    let folder = daemon::connector_dir(&spec.data_dir);
    DataDir::new(&spec.data_dir)
        .ensure_root()
        .and_then(|()| private_dir(&folder))
        .map_err(|e| {
            ServiceError::new(
                Code::Io,
                json!({"path": folder.to_string_lossy()}),
                e.to_string(),
            )
        })?;
    let path = definition_path(&spec.data_dir);
    let tmp = path.with_extension("batonly-tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut open = std::fs::OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
    let bytes = encode_task_file(&task_xml(spec, exe, user));
    let done = open
        .open(&tmp)
        .and_then(|mut f| {
            f.write_all(&bytes)?;
            f.sync_all()
        })
        .and_then(|()| std::fs::rename(&tmp, &path));
    if let Err(e) = done {
        let _ = std::fs::remove_file(&tmp);
        return Err(ServiceError::io(&path, &e));
    }
    Ok(path)
}

/// The data folder from the windowless program's own arguments, which are
/// exactly [`task_arguments`]'. A relative folder is refused: a task's
/// working folder is not the user's choice.
///
/// # Errors
///
/// Anything else, in words for the log.
pub fn entry_data_dir(args: impl IntoIterator<Item = OsString>) -> Result<PathBuf, String> {
    let args: Vec<OsString> = args.into_iter().collect();
    match args.as_slice() {
        [flag, dir] if flag == "--data-dir" && Path::new(dir).is_absolute() => Ok(dir.into()),
        _ => Err("expected --data-dir <absolute folder>".to_owned()),
    }
}

/// Run the connector until it is asked to stop. Task Scheduler does not
/// start a program again because it exited with a failure, so this does
/// what launchd's `KeepAlive` does on macOS: after a key change (#279) or
/// an error it waits [`RESTART_DELAY_S`] and runs again.
pub fn keep_running(
    mut run_once: impl FnMut() -> Result<Ended, String>,
    mut wait: impl FnMut(Duration),
    mut said: impl FnMut(&str),
) {
    loop {
        match run_once() {
            Ok(Ended::Stopped) => return,
            // C19: skills changed; start again at once.
            Ok(Ended::Reload) => continue,
            Ok(Ended::Rotated) => {}
            Err(e) => said(&e),
        }
        wait(Duration::from_secs(u64::from(RESTART_DELAY_S)));
    }
}

/// What `tracing` writes, as lines of the connector's log. `tracing` makes
/// one of these for each event and drops it when the event is written, so
/// nothing is held from one event to the next.
pub(super) struct LogLines {
    buf: Vec<u8>,
    out: fn(&str),
}

impl LogLines {
    pub(super) fn to(out: fn(&str)) -> Self {
        Self {
            buf: Vec::new(),
            out,
        }
    }
}

impl std::io::Write for LogLines {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for LogLines {
    fn drop(&mut self) {
        for line in String::from_utf8_lossy(&self.buf).lines() {
            (self.out)(line);
        }
    }
}

/// The windowless program (`batonly-connectorw`): log to the connector's
/// file, since there is no console, then [`keep_running`]. Returns the
/// exit code.
#[must_use]
pub fn run_windowless() -> u8 {
    batonly_core::panic_hook::install_location_only();
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if let Some(step) = installer_step(&args) {
        return run_installer_step(step, ui_level(&args), close_app(&args));
    }
    // With no log yet there is nowhere to say why: the code is all.
    let Ok(data_dir) = entry_data_dir(args) else {
        return 2;
    };
    // A data folder that was deleted is not made again.
    if !data_dir.is_dir() {
        return 0;
    }
    let log = log_path(&data_dir);
    if prepare_log(&data_dir, &log).is_err()
        || batonly_core::log::install_file(&log, batonly_core::log::CONNECTOR_ROTATION, false)
            .is_err()
    {
        return 2;
    }
    // The filter of `batonly-connector` itself (#345).
    let filter = tracing_subscriber::EnvFilter::try_from_env("BATONLY_CONNECTOR_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn,batonly_proxy=info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false)
        .with_writer(|| LogLines::to(|line| batonly_core::elog!("{line}")))
        .try_init();
    let mut runner = super::SystemRunner;
    let checked = match (std::env::current_exe(), real_env(&mut runner)) {
        (Ok(exe), Some(mut env)) => may_run(&mut env, &plain_path(&exe), &data_dir)
            .map_err(|e| (passing(e.code), e.to_string())),
        _ => Err((
            false,
            "this program's own path or profile could not be read".to_owned(),
        )),
    };
    match checked {
        Ok(Start::Run) => {}
        Ok(why) => {
            batonly_core::elog!(
                "batonly-connector: the sign-in task was removed ({}); sharing is off until it is switched on again",
                if why == Start::Gone {
                    "the rest of Batonly is gone"
                } else {
                    "Batonly was installed again"
                }
            );
            return 0;
        }
        // A refusal is success to Task Scheduler (it does not heal by running
        // again each minute); something that may pass is a failure, which is
        // tried again.
        Err((again, e)) => {
            batonly_core::elog!("error: {e}");
            return u8::from(again);
        }
    }
    daemon::init_key_store();
    // The sharing icon (#1316), in a desktop session when its program is
    // here: kept on a thread of its own, ended when this program ends.
    #[cfg(windows)]
    let _icon = crate::sharing_icon::windows::keep_for(&data_dir);
    keep_running(
        || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("could not start: {e}"))?;
            runtime.block_on(daemon::run_from_config(&data_dir, None, None))
        },
        std::thread::sleep,
        // C79: the terms refusal once, then at most once an hour.
        |e| {
            if e != crate::terms::NOT_AGREED {
                batonly_core::elog!("error: {e}");
            } else if crate::terms::refusal_due(&data_dir, crate::terms::now_s()) {
                batonly_core::elog!("{e}");
            }
        },
    );
    0
}

#[cfg(test)]
mod stop_refusal_tests {
    /// Message 1722 says Dee's words for any account sharing (#1494), with
    /// the log's path where the update box puts its own.
    #[test]
    fn message_1722_says_the_words_for_any_account() {
        let wxs = include_str!("../../../../apps/desktop/src-tauri/windows/connector-task.wxs");
        let id =
            r#"<CustomAction Id="BatonlyStopRefusalWords" Property="BATONLY_ERROR_1722" Value=""#;
        let at = wxs.find(id).expect("the action that sets the words") + id.len();
        let value = &wxs[at..at + wxs[at..].find('"').expect("its end")];
        let log =
            std::path::Path::new(r"C:\Users\tadmin\AppData\Local\BatonlyConnector\installer.log");
        let installer = value
            .replace("&#13;&#10;", "\n")
            .replace(r"[LocalAppDataFolder]", r"C:\Users\tadmin\AppData\Local\");
        assert_eq!(
            installer,
            format!("{}\n\nDetails: {}", super::STOP_REFUSAL_ANY, log.display())
        );
    }

    /// The sequencing of the installer's steps (#1494): "remove", which
    /// deletes every account's task and cannot be undone, runs only once the
    /// uninstallation is committed, and never on an upgrade; "stop" and
    /// "fresh" before Windows Installer looks for files in use.
    #[test]
    fn remove_runs_only_after_the_uninstallation_is_committed() {
        let wxs = include_str!("../../../../apps/desktop/src-tauri/windows/connector-task.wxs");
        let row = |action: &str| -> &str {
            let start = format!(r#"<Custom Action="{action}" "#);
            let at = wxs
                .find(&start)
                .unwrap_or_else(|| panic!("{action} is sequenced"));
            assert_eq!(wxs.matches(&start).count(), 1, "{action} once");
            let rest = &wxs[at..];
            &rest[..rest.find("</Custom>").expect("its end")]
        };
        let remove = row("BatonlyTaskRemove");
        assert!(remove.contains(r#"After="InstallFinalize""#), "{remove}");
        assert!(
            remove.ends_with(r#">(REMOVE="ALL") AND (NOT UPGRADINGPRODUCTCODE)"#),
            "only a real uninstallation, never the old product's removal in an upgrade: {remove}"
        );
        assert!(
            wxs.contains(
                r#"<CustomAction Id="BatonlyTaskRemove" BinaryKey="BatonlyConnectorW" ExeCommand="--installer remove [UILevel]" Execute="immediate" Return="ignore" />"#
            ),
            "remove stays immediate: as the person, not as the system"
        );
        // Nothing else is placed relative to it, which would move with it.
        assert!(
            !wxs.contains(r#"="BatonlyTaskRemove">"#)
                && !wxs.contains(r#"Before="BatonlyTaskRemove""#)
        );
        assert!(row("BatonlyTaskFresh").contains(r#"Before="InstallValidate""#));
        assert!(row("BatonlyTaskStop").contains(r#"Before="BatonlyTaskFresh""#));
        assert!(row("BatonlyTaskStop").ends_with(">NOT UPGRADINGPRODUCTCODE"));
        // No action of ours is deferred or a rollback: nothing between the
        // two places changes another account's sharing.
        assert!(!wxs.contains("Execute=\"deferred\"") && !wxs.contains("Execute=\"rollback\""));
    }
}

#[cfg(test)]
#[path = "windows_absent_tests.rs"]
mod absent_tests;
