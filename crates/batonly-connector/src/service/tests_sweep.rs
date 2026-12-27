//! The uninstaller's clean-up of every account (#1480), with a fake Task
//! Scheduler, registry list and file removal: it runs on every platform.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use super::windows::{
    InstallerStep, installer, listed_task_sid, listed_task_sids, own_profile, plain_sid,
    profile_home, profiles, remove_every_account, task_name, task_xml, write_installer_notes,
};
use super::*;

/// The administrator who runs the uninstaller.
const ADMIN: &str = "S-1-5-21-10-20-30-500";
/// An ordinary account that set sharing up.
const PERSON: &str = "S-1-5-21-10-20-30-1000";
/// An account with a task of the same name that Batonly did not write.
const STRANGER: &str = "S-1-5-21-10-20-30-1001";
/// An account with a profile and no task.
const QUIET: &str = "S-1-5-21-10-20-30-1002";

fn spec() -> ServiceSpec {
    ServiceSpec {
        exe: PathBuf::from("/Program Files/Batonly/batonly.exe"),
        data_dir: PathBuf::from("/Users/person/.config/batonly-provider"),
        env: Vec::new(),
    }
}

fn ours_for(sid: &str) -> String {
    task_xml(
        &spec(),
        Path::new("/Program Files/Batonly/batonly-connectorw.exe"),
        sid,
    )
}

fn home(name: &str) -> PathBuf {
    root().join("Users").join(name)
}

/// The top of the disk, so that a profile path is absolute where the tests
/// run (`/Users/x` is not absolute on Windows).
fn root() -> PathBuf {
    PathBuf::from(if cfg!(windows) { "C:\\" } else { "/" })
}

fn windows_dir() -> PathBuf {
    root().join("Windows")
}

fn record(name: &str) -> PathBuf {
    unit_path(Platform::Windows, &home(name), None)
}

/// A computer: Task Scheduler's tasks by full name, the registry's profile
/// list, and the files there are.
struct Machine {
    me: &'static str,
    elevated: bool,
    /// Full names (with their folder) and definitions.
    tasks: BTreeMap<String, String>,
    /// Names whose removal Task Scheduler refuses.
    refused: Vec<String>,
    list_broken: bool,
    profiles: Vec<(String, OsString)>,
    files: Vec<PathBuf>,
    calls: Vec<String>,
    removed: Vec<PathBuf>,
    /// Another account's connector, in this session.
    other_running: bool,
}

impl Machine {
    fn new() -> Self {
        let mut tasks = BTreeMap::new();
        tasks.insert(format!("\\{}", task_name(PERSON)), ours_for(PERSON));
        tasks.insert(format!("\\{}", task_name(ADMIN)), ours_for(ADMIN));
        // Batonly's name, but not Batonly's definition for that account.
        tasks.insert(
            format!("\\{}", task_name(STRANGER)),
            ours_for(PERSON).replace(MARKER, "something else"),
        );
        // Look-alikes: another folder, more in the name, another case.
        tasks.insert(format!("\\Other\\{}", task_name(QUIET)), ours_for(QUIET));
        tasks.insert(format!("\\{} old", task_name(QUIET)), ours_for(QUIET));
        tasks.insert(
            format!("\\{}", task_name(QUIET).to_ascii_lowercase()),
            ours_for(QUIET),
        );
        tasks.insert("\\Microsoft\\Windows\\Defrag".to_owned(), String::new());
        let profiles = [
            ("S-1-5-18", "%SystemRoot%\\system32\\config\\systemprofile"),
            (ADMIN, "admin"),
            (PERSON, "person"),
            (STRANGER, "stranger"),
            (QUIET, "quiet"),
            // Windows's leftover of a broken profile, and a key that is no
            // account.
            ("S-1-5-21-10-20-30-1003.bak", "bak"),
            (".DEFAULT", "default"),
        ]
        .map(|(s, p)| {
            let stored = if p.starts_with('%') {
                OsString::from(p)
            } else {
                home(p).into_os_string()
            };
            (s.to_owned(), stored)
        })
        .to_vec();
        let files = ["admin", "person", "stranger", "quiet", "bak", "default"]
            .map(record)
            .to_vec();
        Self {
            me: ADMIN,
            elevated: true,
            tasks,
            refused: Vec::new(),
            list_broken: false,
            profiles,
            files,
            calls: Vec::new(),
            removed: Vec::new(),
            other_running: false,
        }
    }

    fn has(&self, sid: &str) -> bool {
        self.tasks.contains_key(&format!("\\{}", task_name(sid)))
    }

    fn deletes(&self) -> Vec<&str> {
        self.calls
            .iter()
            .filter(|c| !c.starts_with("/Query"))
            .map(String::as_str)
            .collect()
    }
}

impl Runner for Machine {
    fn run(&mut self, cmd: &Cmd) -> Result<CmdOutput, String> {
        assert_eq!(cmd.program, "schtasks");
        let line = cmd.args.join(" ");
        self.calls.push(line.clone());
        let out = |ok, text: String| Ok(CmdOutput { ok, text });
        match cmd.args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
            ["/Query", "/FO", "CSV", "/NH"] => {
                if self.list_broken {
                    return out(false, "ERROR: Access is denied.".to_owned());
                }
                let rows: Vec<String> = self
                    .tasks
                    .keys()
                    .map(|n| format!("\"{n}\",\"N/A\",\"Disabled\""))
                    .collect();
                out(true, rows.join("\r\n"))
            }
            ["/Query", "/TN", name, "/XML"] => match self.tasks.get(&format!("\\{name}")) {
                Some(xml) => out(true, xml.clone()),
                None => out(false, "ERROR".to_owned()),
            },
            ["/Delete", "/TN", name, "/F"] => {
                if self.refused.iter().any(|r| r == name) {
                    return out(false, "ERROR: Access is denied.".to_owned());
                }
                self.tasks.remove(&format!("\\{name}"));
                out(true, String::new())
            }
            _ => panic!("not expected: {line}"),
        }
    }

    fn sleep(&mut self, _d: std::time::Duration) {}

    fn user(&mut self) -> Result<String, String> {
        Ok(self.me.to_owned())
    }

    fn elevated(&mut self) -> bool {
        self.elevated
    }

    fn profile_list(&mut self) -> Result<(Vec<(String, OsString)>, PathBuf), String> {
        Ok((self.profiles.clone(), windows_dir()))
    }

    fn remove_plain_file(&mut self, path: &Path) -> Result<bool, String> {
        self.removed.push(path.to_path_buf());
        let before = self.files.len();
        self.files.retain(|f| f != path);
        Ok(self.files.len() != before)
    }

    fn windowless(&mut self) -> Windowless {
        Windowless {
            own_session: Some(4),
            others: if self.other_running {
                vec![OtherProgram {
                    owner: Some(PERSON.to_owned()),
                    session: Some(4),
                }]
            } else {
                Vec::new()
            },
        }
    }

    fn connector_running(&mut self, _data_dir: &Path) -> bool {
        false
    }
}

#[test]
fn only_a_root_task_named_exactly_for_an_account_is_batonlys() {
    let sid = "S-1-5-21-3557209847-2219206658-3998830519-1000";
    let row = format!("\"\\Batonly Connector ({sid})\",\"N/A\",\"Disabled\"");
    assert_eq!(listed_task_sid(&row), Some(sid));
    assert_eq!(listed_task_sid(&format!("{row}\r")), Some(sid));
    for other in [
        format!("\"\\Folder\\Batonly Connector ({sid})\",\"N/A\",\"Ready\""),
        format!("\"\\Batonly Connector ({sid}) old\",\"N/A\",\"Ready\""),
        format!("\"\\Batonly Connector ({sid})x\",\"N/A\",\"Ready\""),
        format!("\"\\Batonly Connector  ({sid})\",\"N/A\",\"Ready\""),
        format!("\"\\batonly connector ({sid})\",\"N/A\",\"Ready\""),
        format!("\"Batonly Connector ({sid})\",\"N/A\",\"Ready\""),
        format!("\\Batonly Connector ({sid})"),
        "\"\\Batonly Connector (S-1-5-21-1-)\"".to_owned(),
        "\"\\Batonly Connector (S-1-5-21--1)\"".to_owned(),
        "\"\\Batonly Connector (S-1-5-21-1 )\"".to_owned(),
        "\"\\Batonly Connector (S-1-5-21-1\\..\\x)\"".to_owned(),
        "\"\\Batonly Connector (S-1-5-21-1) (S-1-5-21-2)\"".to_owned(),
        "\"\\Batonly Connector ()\"".to_owned(),
        "\"\\Batonly Connector (*)\"".to_owned(),
        "INFO: There are no scheduled tasks presently available.".to_owned(),
    ] {
        assert_eq!(listed_task_sid(&other), None, "{other}");
    }
    let list = format!("{row}\r\n{row}\r\n\"\\Microsoft\\X\",\"N/A\",\"Ready\"\r\n");
    assert_eq!(listed_task_sids(&list), [sid]);
}

#[test]
fn a_sid_is_only_digits_in_dashed_groups() {
    for good in ["S-1-5-18", "S-1-5-21-1-2-3-1000", "S-1-12-1-4294967295"] {
        assert!(plain_sid(good), "{good}");
    }
    for bad in [
        "",
        "S-1-",
        "S-1-5-",
        "S-2-5-21",
        "s-1-5-21",
        "S-1-5-21-1.bak",
        "S-1-5-21-12345678901",
        "S-1-5-21-a",
        "S-1-5-21-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16",
        "S-1-5-21-1/..",
    ] {
        assert!(!plain_sid(bad), "{bad}");
    }
}

#[test]
fn a_profile_folder_is_the_registrys_path_and_nothing_else() {
    let windows = windows_dir();
    let at = |s: &str| profile_home(s.as_ref(), &windows);
    assert_eq!(at(&home("person").to_string_lossy()), Some(home("person")));
    assert_eq!(
        at("%systemroot%\\system32"),
        Some(windows.join("system32")),
        "Windows's own accounts"
    );
    for refused in [
        "%USERPROFILE%",
        "%SystemDrive%\\Users\\x",
        &home("%USERNAME%").to_string_lossy(),
        "Users/person",
        &root()
            .join("Users")
            .join("..")
            .join("Windows")
            .to_string_lossy(),
        "",
    ] {
        assert_eq!(at(refused), None, "{refused}");
    }
}

#[test]
fn profiles_are_read_from_the_registry_list_only() {
    let mut m = Machine::new();
    let found = profiles(&mut m).unwrap();
    let sids: Vec<&str> = found.iter().map(|(s, _)| s.as_str()).collect();
    assert_eq!(sids, ["S-1-5-18", ADMIN, PERSON, STRANGER, QUIET]);
    assert_eq!(found[2].1, home("person"));
    // The account the step runs as: its own entry, whatever its
    // surroundings say.
    m.me = PERSON;
    assert_eq!(own_profile(&mut m), Some(home("person")));
    m.me = "S-1-5-21-10-20-30-4242";
    assert_eq!(own_profile(&mut m), None, "no entry is no profile");
}

#[test]
fn the_uninstaller_removes_every_accounts_task_and_record_and_nothing_else() {
    let mut m = Machine::new();
    let left = remove_every_account(&mut m);
    // Only the person's task: the administrator's own is `uninstall`'s, the
    // stranger's is not Batonly's, the look-alikes are not named so.
    assert_eq!(
        m.deletes(),
        [format!("/Delete /TN {} /F", task_name(PERSON))]
    );
    assert!(!m.has(PERSON) && m.has(ADMIN) && m.has(STRANGER));
    assert_eq!(m.tasks.len(), 6, "{:?}", m.tasks.keys());
    // Records: of accounts with no task left, never the administrator's own,
    // never one whose task stays, never an entry that is no account.
    assert_eq!(m.removed, [record("person"), record("quiet")]);
    assert_eq!(
        m.files,
        [
            record("admin"),
            record("stranger"),
            record("bak"),
            record("default")
        ]
    );
    assert_eq!(left.len(), 1, "{left:?}");
    assert!(left[0].contains(STRANGER) && left[0].contains("did not write"));
}

#[test]
fn a_task_that_is_not_removed_keeps_its_record() {
    let mut m = Machine::new();
    m.refused.push(task_name(PERSON));
    let left = remove_every_account(&mut m);
    assert!(m.has(PERSON));
    assert!(m.files.contains(&record("person")));
    assert!(!m.removed.contains(&record("person")));
    assert!(left.iter().any(|l| l.contains(PERSON)), "{left:?}");
}

#[test]
fn nothing_of_another_account_is_touched_without_the_list_or_elevation() {
    let mut m = Machine::new();
    m.list_broken = true;
    let left = remove_every_account(&mut m);
    assert!(m.deletes().is_empty() && m.removed.is_empty());
    assert_eq!(left.len(), 1);
    let mut m = Machine::new();
    m.elevated = false;
    assert_eq!(remove_every_account(&mut m), Vec::<String>::new());
    assert!(m.calls.is_empty() && m.removed.is_empty());
}

#[test]
fn as_the_system_every_persons_task_goes() {
    let mut m = Machine::new();
    m.me = "S-1-5-18";
    remove_every_account(&mut m);
    assert!(!m.has(PERSON) && !m.has(ADMIN) && m.has(STRANGER));
    assert!(m.removed.contains(&record("admin")));
}

/// Tess's U1: an administrator uninstalls while the person's connector
/// runs in this session. The refusal stays as it was, and nothing is
/// removed.
#[test]
fn the_refusal_while_sharing_is_on_is_unchanged() {
    let base = tempfile::tempdir().unwrap();
    let mut m = Machine::new();
    m.other_running = true;
    let mut env = Env {
        platform: Platform::Windows,
        home: base.path().to_owned(),
        xdg_config_home: None,
        runner: &mut m,
        log: Vec::new(),
    };
    let e = installer(&mut env, InstallerStep::Stop).unwrap_err();
    assert_eq!(e.code, Code::ManagerFailed);
    assert_eq!(e.params["status"], "still_stopping");
    assert_eq!(
        e.message,
        "a connector is still running. It may have been started outside the sign-in task (for example `batonly connector run` in a terminal), or for another Windows account: stop it there, then run this again"
    );
    assert!(m.deletes().is_empty() && m.removed.is_empty());
    assert!(m.has(PERSON) && m.files.contains(&record("person")));
}

#[test]
fn what_is_left_of_other_accounts_is_written_after_the_steps_own_reason() {
    let d = tempfile::tempdir().unwrap();
    let log = d.path().join("BatonlyConnector").join("installer.log");
    let left = ["the task \"x\" was left: why".to_owned()];
    write_installer_notes(d.path(), &log, InstallerStep::Remove, None, &left);
    assert_eq!(
        std::fs::read_to_string(&log).unwrap(),
        "Remove: the task \"x\" was left: why\n"
    );
    let e = super::no_service_manager();
    write_installer_notes(d.path(), &log, InstallerStep::Remove, Some(&e), &left);
    let text = std::fs::read_to_string(&log).unwrap();
    assert_eq!(text.lines().count(), 2);
    assert!(text.starts_with(&format!("Remove: {e}\n")));
}

/// The log is never written or removed through a link or junction in the
/// profile, into a folder that is not the profile's.
#[cfg(unix)]
#[test]
fn the_log_is_not_written_through_a_link_in_the_profile() {
    use super::windows::plain_below;
    let d = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let home = d.path().join("admin");
    std::fs::create_dir_all(home.join("AppData")).unwrap();
    let log = unit_path(Platform::Windows, &home, None).with_file_name("installer.log");
    assert!(plain_below(&home, &log), "folders not there yet are made");
    std::os::unix::fs::symlink(elsewhere.path(), home.join("AppData").join("Local")).unwrap();
    assert!(!plain_below(&home, &log));
    let planted = elsewhere
        .path()
        .join("BatonlyConnector")
        .join("installer.log");
    std::fs::create_dir_all(planted.parent().unwrap()).unwrap();
    std::fs::write(&planted, "theirs").unwrap();
    write_installer_notes(&home, &log, InstallerStep::Remove, None, &["x".to_owned()]);
    assert_eq!(std::fs::read_to_string(&planted).unwrap(), "theirs");
    assert!(!plain_below(&home, Path::new("/elsewhere/installer.log")));
}

#[test]
fn a_task_of_windows_own_accounts_is_left() {
    let mut m = Machine::new();
    m.tasks
        .insert(format!("\\{}", task_name("S-1-5-18")), ours_for("S-1-5-18"));
    remove_every_account(&mut m);
    assert!(m.has("S-1-5-18"));
}
