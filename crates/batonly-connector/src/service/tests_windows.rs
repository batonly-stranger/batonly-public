//! Tests of the Windows task (Phase 2B, G7 #1177), with a fake `schtasks`:
//! they run on every platform, through the public service operations.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};

use super::stop_for_update as stop_for_update_anywhere;
#[cfg(windows)]
use super::windows::installer_box;
use super::windows::{
    APP_MUTEX, APP_STOP_EVENT, AppClose, Existing, InstallerStep, Left, LogLines, Sharers, Start,
    WINDOWLESS, account_label, app_close, classify, close_app, definition_path, enabled_in,
    encode_task_file, entry_data_dir, in_the_way, installer, installer_after_close, installer_step,
    keep_running, may_run, passing, plain_path, quote_arg, registered_path, remove_warning,
    restart_note, runs_as, sharers, sharers_of, stop_for_update, stop_refusal, task_arguments,
    task_left, task_name, task_xml, trusted_owner, ui_level, unchanged, without_installer_account,
    write_installer_notes,
};
use super::*;

/// Records `schtasks` calls and answers from a script; says whether a
/// connector runs.
#[derive(Default)]
// Each switch is one thing the stand-in computer does.
#[allow(clippy::struct_excessive_bools)]
struct Fake {
    calls: Vec<String>,
    /// What `/Query /XML` finds.
    task: Option<String>,
    /// The person switches the task off while it is being ended.
    off_on_end: bool,
    /// `/Query` fails although there may be a task.
    query_broken: bool,
    /// `/Query` starts to fail once the task has been ended.
    broken_after_end: bool,
    /// The task cannot be read, and the list names it in capitals.
    listed_in_capitals: bool,
    /// The account, when not [`USER`].
    account: Option<&'static str>,
    /// Why the program's folder is open to others.
    open_folder: bool,
    /// Who owns the program and its folder, when not [`USER`].
    owned_by: Option<&'static str>,
    /// The owner cannot be read.
    owner_unread: bool,
    /// What Task Scheduler gives back once a task is registered.
    registers_as: Option<String>,
    /// Whose the other `batonly-connectorw.exe` that run are, where it can
    /// be read.
    programs: Vec<Option<&'static str>>,
    /// A command that fails, by its switch (`/End`).
    fails: Option<&'static str>,
    /// The task goes while `/Delete` runs, whatever that answers.
    gone_on_delete: bool,
    /// Whether a connector runs, in turn (the last repeats).
    running: VecDeque<bool>,
    /// A file someone else removes while the task is being read.
    takes_on_query: Option<PathBuf>,
    /// Whether the polite stop is taken.
    takes_stop: bool,
    stops_asked: u32,
    /// The waits counted: every one of a second or more. Shorter ones are
    /// the service lock's 100 ms waits, which are waited for real and left
    /// out (#1115), unless `no_real_wait`.
    sleeps: u32,
    /// Count the lock's short waits too, without waiting: for a test that
    /// holds the lock and expects `Busy`.
    no_real_wait: bool,
    /// The short waits done for real (the lock's), not in `sleeps`.
    lock_waits: u32,
    /// What the program's path resolves to, when not itself.
    resolves_to: Option<PathBuf>,
    /// The step runs with administrator rights.
    elevated: bool,
}

impl Runner for Fake {
    fn run(&mut self, cmd: &Cmd) -> Result<CmdOutput, String> {
        assert_eq!(cmd.program, "schtasks");
        self.calls.push(cmd.args.join(" "));
        let ok = |ok, text: String| Ok(CmdOutput { ok, text });
        if cmd.args[0] == "/Query" {
            if let Some(path) = &self.takes_on_query {
                let _ = std::fs::remove_file(path);
            }
            if self.query_broken {
                return ok(false, "ERROR".to_owned());
            }
            if self.listed_in_capitals {
                let listed = format!("\"\\{}\"", task_name(USER).to_ascii_uppercase());
                return ok(cmd.args[1] == "/FO", listed);
            }
            if cmd.args[1] == "/FO" {
                // The list of all tasks, by name.
                let mine = self
                    .task
                    .as_ref()
                    .map(|_| format!("\"\\{}\"", task_name(USER)));
                return ok(true, mine.unwrap_or_else(|| "\"\\Other\"".to_owned()));
            }
            return match &self.task {
                Some(t) => ok(true, t.clone()),
                None => ok(false, "ERROR".to_owned()),
            };
        }
        if cmd.args[0] == "/End" && self.broken_after_end {
            self.query_broken = true;
        }
        if cmd.args[0] == "/End" && self.off_on_end {
            self.task = self.task.as_deref().map(disabled);
        }
        if cmd.args[0] == "/Delete" && self.gone_on_delete {
            self.task = None;
        }
        if cmd.args[0] == "/Create" && self.registers_as.is_some() {
            self.task = self.registers_as.clone();
        }
        ok(self.fails != Some(cmd.args[0].as_str()), String::new())
    }

    /// Never the machine's own answer: it respells a path as the disk has
    /// it (a temporary folder named `C:\WINDOWS\…` comes back as
    /// `C:\Windows\…`), and the expected task would differ by that alone.
    fn real_path(&mut self, path: &Path) -> PathBuf {
        self.resolves_to
            .clone()
            .unwrap_or_else(|| path.to_path_buf())
    }

    fn sleep(&mut self, d: std::time::Duration) {
        // The only wait under a second the product asks the runner for is
        // the service lock's 100 ms (`lock_file`); a new short one would be
        // waited for real and left out of `sleeps` here too.
        if !self.no_real_wait && d < std::time::Duration::from_secs(1) {
            // Waited for real and left out of `sleeps`, as in tests.rs
            // (#1092, #1115): a wait that takes no time turns a lock held for
            // a moment into Busy. The holder is inferred, not observed, to be
            // a parallel test's child between its fork and its exec (each
            // test has its own folder and the lock file is close-on-exec;
            // with real waits, container runs went from 1 Busy in 15 to 0
            // in 30).
            self.lock_waits += 1;
            std::thread::sleep(d);
            return;
        }
        self.sleeps += 1;
    }

    fn user(&mut self) -> Result<String, String> {
        Ok(self.account.unwrap_or(USER).to_owned())
    }

    fn owner(&mut self, _path: &Path) -> Result<String, String> {
        if self.owner_unread {
            return Err("it is a link to another place".to_owned());
        }
        Ok(self.owned_by.unwrap_or(USER).to_owned())
    }

    fn folder_closed(&mut self, _folder: &Path, _scratch: &Path) -> Result<(), String> {
        if self.open_folder {
            Err("others may write there".to_owned())
        } else {
            Ok(())
        }
    }

    fn windowless(&mut self) -> Windowless {
        Windowless {
            own_session: Some(1),
            others: self
                .programs
                .iter()
                .map(|owner| OtherProgram {
                    owner: owner.map(str::to_owned),
                    session: owner.map(|_| 7),
                })
                .collect(),
        }
    }

    fn elevated(&mut self) -> bool {
        self.elevated
    }

    fn connector_running(&mut self, _data_dir: &Path) -> bool {
        if self.running.len() > 1 {
            self.running.pop_front().unwrap()
        } else {
            self.running.front().copied().unwrap_or(false)
        }
    }

    fn polite_stop(&mut self, _data_dir: &Path) -> bool {
        self.stops_asked += 1;
        self.takes_stop
    }
}

impl Fake {
    /// The commands that changed something, as their switches.
    fn changes(&self) -> Vec<String> {
        self.calls
            .iter()
            .filter(|c| !c.starts_with("/Query"))
            .map(|c| {
                let words: Vec<&str> = c.split(' ').collect();
                match words[0] {
                    "/Change" => (*words.last().unwrap()).to_owned(),
                    w => w.to_owned(),
                }
            })
            .collect()
    }
}

fn spec_in(data: &str) -> ServiceSpec {
    // `ServiceSpec::new` wants an absolute path of this system; build the
    // value directly so these tests run anywhere.
    ServiceSpec {
        exe: PathBuf::from(r"C:\Program Files\Batonly\batonly.exe"),
        data_dir: PathBuf::from(data),
        env: vec![("BATONLY_DATA_DIR".to_owned(), String::new())],
    }
}

const EXE: &str = r"C:\Program Files\Batonly\batonly-connectorw.exe";
const USER: &str = "S-1-5-21-1-2-3-1001";
const OTHER: &str = "S-1-5-21-1-2-3-1002";

fn ours_xml(spec: &ServiceSpec) -> String {
    task_xml(spec, Path::new(EXE), USER)
}

/// A computer with both programs installed and a data folder.
struct Computer {
    base: tempfile::TempDir,
    spec: ServiceSpec,
}

impl Computer {
    fn new() -> Self {
        let base = tempfile::tempdir().unwrap();
        let programs = base.path().join("Program Files");
        std::fs::create_dir_all(&programs).unwrap();
        std::fs::write(programs.join(WINDOWLESS), "").unwrap();
        let data_dir = base.path().join("data é");
        let spec = ServiceSpec {
            exe: programs.join("batonly.exe"),
            data_dir,
            env: vec![("PATH".to_owned(), "p".to_owned())],
        };
        Self { base, spec }
    }

    fn data(&self) -> &Path {
        &self.spec.data_dir
    }

    fn env<'a>(&self, fake: &'a mut Fake) -> Env<'a, Fake> {
        Env {
            platform: Platform::Windows,
            home: self.base.path().join("home"),
            xdg_config_home: None,
            runner: fake,
            log: Vec::new(),
        }
    }

    /// The task as it is once installed, with the definition file beside
    /// it as `install` leaves it.
    fn installed(&self) -> String {
        let xml = task_xml(&self.spec, &self.spec.exe.with_file_name(WINDOWLESS), USER);
        let file = definition_path(self.data());
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, encode_task_file(&xml)).unwrap();
        xml
    }

    fn record(&self) -> PathBuf {
        unit_path(Platform::Windows, &self.base.path().join("home"), None)
    }

    fn set_up(&self) {
        let config = crate::daemon::config_path(self.data());
        std::fs::create_dir_all(config.parent().unwrap()).unwrap();
        std::fs::write(config, "").unwrap();
    }
}

fn disabled(xml: &str) -> String {
    xml.replace(
        "<Enabled>true</Enabled>\n    <Hidden>",
        "<Enabled>false</Enabled>\n    <Hidden>",
    )
}

#[test]
fn arguments_are_quoted_for_spaces_and_non_ascii() {
    assert_eq!(quote_arg("plain"), "plain");
    assert_eq!(quote_arg(r"C:\a b\c"), r#""C:\a b\c""#);
    assert_eq!(quote_arg("data é 中"), "\"data é 中\"");
    // A quote is escaped; backslashes before it are doubled; backslashes
    // before the closing quote are doubled.
    assert_eq!(quote_arg(r#"a"b"#), r#""a\"b""#);
    assert_eq!(quote_arg(r#"a\"b"#), r#""a\\\"b""#);
    assert_eq!(quote_arg(r"C:\my dir\"), r#""C:\my dir\\""#);
    assert_eq!(quote_arg(""), "\"\"");
    let s = spec_in(r"C:\Users\Zoë Q\AppData\Roaming\batonly");
    assert_eq!(
        task_arguments(&s),
        r#"--data-dir "C:\Users\Zoë Q\AppData\Roaming\batonly""#
    );
}

#[test]
fn the_definition_carries_each_default() {
    let x = ours_xml(&spec_in(r"C:\d"));
    for want in [
        "<LogonTrigger>",
        "<RunLevel>LeastPrivilege</RunLevel>",
        "<LogonType>InteractiveToken</LogonType>",
        "<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>",
        "<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>",
        "<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>",
        "<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>",
        "<RestartOnFailure>",
        "<Hidden>false</Hidden>",
        "<RunOnlyIfIdle>false</RunOnlyIfIdle>",
        "<StopOnIdleEnd>false</StopOnIdleEnd>",
        "<Priority>5</Priority>",
        "<UserId>S-1-5-21-1-2-3-1001</UserId>",
        "<Command>C:\\Program Files\\Batonly\\batonly-connectorw.exe</Command>",
    ] {
        assert!(x.contains(want), "missing {want}\n{x}");
    }
    // Never the highest privileges, and no password.
    assert!(!x.contains("HighestAvailable"));
    assert!(!x.contains("<Password>"));
    assert!(x.contains(super::MARKER));
}

#[test]
fn the_definition_escapes_what_it_holds() {
    let s = spec_in(r"C:\a&b <c>");
    let x = ours_xml(&s);
    assert!(x.contains("a&amp;b &lt;c&gt;"), "{x}");
    assert!(!x.contains("a&b"));
}

#[test]
fn the_definition_file_is_utf16_with_a_mark() {
    let b = encode_task_file("é<");
    assert_eq!(&b[..2], &[0xFF, 0xFE]);
    assert_eq!(&b[2..], &[0xE9, 0x00, 0x3C, 0x00]);
}

#[test]
fn a_task_is_classified_by_its_marker() {
    let s = spec_in(r"C:\d");
    let d = s.data_dir.as_path();
    assert_eq!(classify(None, d, USER), Existing::Absent);
    assert_eq!(classify(Some(&ours_xml(&s)), d, USER), Existing::Ours);
    // The same text registered to run as someone else is not this account's.
    assert_eq!(classify(Some(&ours_xml(&s)), d, OTHER), Existing::Foreign);
    assert!(runs_as(&ours_xml(&s), USER) && !runs_as(&ours_xml(&s), OTHER));
    assert_ne!(task_name(USER), task_name(OTHER));
    assert_eq!(
        classify(
            Some("<Task><Description>mine</Description></Task>"),
            d,
            USER
        ),
        Existing::Foreign
    );
    let other = spec_in(r"C:\other");
    assert_eq!(
        classify(Some(&ours_xml(&other)), d, USER),
        Existing::OtherDataDir(r"C:\other".to_owned())
    );
}

#[test]
fn install_registers_records_and_starts_without_asking_for_more() {
    let c = Computer::new();
    let mut fake = Fake::default();
    install(&mut c.env(&mut fake), &c.spec, false).unwrap();
    assert_eq!(fake.changes(), ["/Create", "/Run"]);
    let def = definition_path(c.data());
    assert!(
        fake.calls.contains(&format!(
            "/Create /TN {} /XML {}",
            task_name(USER),
            def.display()
        )),
        "no /F over a task that was not read as ours: {:?}",
        fake.calls
    );
    assert_eq!(
        std::fs::read(&def).unwrap(),
        encode_task_file(&c.installed())
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&def), 0o600);
        assert_eq!(mode(def.parent().unwrap()), 0o700);
    }
    // The record is what discovery reads.
    assert_eq!(
        crate::discovery::recorded_data_dir(&c.record()).as_deref(),
        c.data().to_str()
    );
    // No administrator-only switch, no other user, no password.
    for call in &fake.calls {
        for no in ["/RU ", "/RP ", "/SC ", "/RL ", "runas"] {
            assert!(!call.contains(no), "{call}");
        }
    }
}

#[test]
fn install_names_the_program_by_the_path_it_resolves_to() {
    let c = Computer::new();
    let real = c.base.path().join("real").join(WINDOWLESS);
    std::fs::create_dir_all(real.parent().unwrap()).unwrap();
    std::fs::write(&real, "").unwrap();
    let mut fake = Fake {
        resolves_to: Some(real.clone()),
        ..Fake::default()
    };
    install(&mut c.env(&mut fake), &c.spec, true).unwrap();
    assert_eq!(
        std::fs::read(definition_path(c.data())).unwrap(),
        encode_task_file(&task_xml(&c.spec, &real, USER))
    );
}

#[test]
fn installing_again_restarts_only_a_changed_task() {
    let c = Computer::new();
    let mut fake = Fake::default();
    install(&mut c.env(&mut fake), &c.spec, true).unwrap();
    assert_eq!(fake.changes(), ["/Create"]);
    let mut fake = Fake {
        task: Some(c.installed()),
        running: [true].into(),
        ..Fake::default()
    };
    install(&mut c.env(&mut fake), &c.spec, false).unwrap();
    assert_eq!(fake.changes(), ["/Create"]);
    assert!(fake.calls[1].ends_with(" /F"));
    assert_eq!(fake.stops_asked, 0);
}

#[test]
fn install_refuses_a_foreign_task_another_folder_a_variable_or_no_program() {
    let mut c = Computer::new();
    let other = spec_in(r"C:\other");
    for (task, code) in [
        ("<Task>someone else's</Task>".to_owned(), Code::UnitForeign),
        (ours_xml(&other), Code::UnitOtherDataDir),
    ] {
        let mut fake = Fake {
            task: Some(task),
            ..Fake::default()
        };
        let e = install(&mut c.env(&mut fake), &c.spec, false).unwrap_err();
        assert_eq!(e.code, code);
        assert_eq!(fake.changes(), Vec::<String>::new());
    }
    c.spec.env.push(("MY_KEY".to_owned(), "v".to_owned()));
    let mut fake = Fake::default();
    let e = install(&mut c.env(&mut fake), &c.spec, false).unwrap_err();
    assert_eq!(e.code, Code::BadEnv);
    assert_eq!(e.params["problem"], "not_on_windows");
    c.spec.env.pop();
    std::fs::remove_file(c.spec.exe.with_file_name(WINDOWLESS)).unwrap();
    let e = install(&mut c.env(&mut fake), &c.spec, false).unwrap_err();
    assert_eq!(e.code, Code::BadPath);
    assert_eq!(fake.changes(), Vec::<String>::new());
}

#[test]
fn uninstall_stops_then_removes_ours_and_leaves_a_foreign_task() {
    let c = Computer::new();
    let mut fake = Fake::default();
    install(&mut c.env(&mut fake), &c.spec, true).unwrap();
    let mut fake = Fake {
        task: Some("<Task/>".to_owned()),
        ..Fake::default()
    };
    let e = uninstall(&mut c.env(&mut fake)).unwrap_err();
    assert_eq!(e.code, Code::UnitForeign);
    assert_eq!(fake.changes(), Vec::<String>::new());
    let mut fake = Fake {
        task: Some(c.installed()),
        running: [true, false].into(),
        takes_stop: true,
        ..Fake::default()
    };
    uninstall(&mut c.env(&mut fake)).unwrap();
    assert_eq!(fake.changes(), ["/DISABLE", "/End", "/Delete"]);
    assert_eq!(fake.stops_asked, 1);
    assert!(!c.record().exists() && !definition_path(c.data()).exists());
    // Nothing there: fine.
    let mut fake = Fake::default();
    uninstall(&mut c.env(&mut fake)).unwrap();
    assert_eq!(fake.changes(), Vec::<String>::new());
}

#[test]
fn start_enable_disable_and_restart_run_the_task_in_order() {
    let c = Computer::new();
    let of = |running: &[bool]| Fake {
        task: Some(c.installed()),
        running: running.iter().copied().collect(),
        takes_stop: true,
        ..Fake::default()
    };
    let mut fake = of(&[false]);
    assert_eq!(
        start(&mut c.env(&mut fake), c.data()).unwrap(),
        Action::Started
    );
    assert_eq!(fake.changes(), ["/ENABLE", "/Run"]);
    let mut fake = of(&[true]);
    assert_eq!(
        start(&mut c.env(&mut fake), c.data()).unwrap(),
        Action::AlreadyRunning
    );
    assert_eq!(fake.changes(), Vec::<String>::new());
    let mut fake = of(&[true, false]);
    assert_eq!(
        disable(&mut c.env(&mut fake), c.data()).unwrap(),
        Action::Disabled
    );
    assert_eq!(fake.changes(), ["/DISABLE", "/End"]);
    let mut fake = of(&[false]);
    assert_eq!(
        enable(&mut c.env(&mut fake), c.data()).unwrap(),
        Action::Enabled
    );
    assert_eq!(fake.changes(), ["/ENABLE", "/Run"]);
    let mut fake = of(&[true, true, false]);
    assert_eq!(
        restart(&mut c.env(&mut fake), c.data()).unwrap(),
        Action::Restarted
    );
    assert_eq!(fake.changes(), ["/End", "/ENABLE", "/Run"]);
    // Not installed.
    let mut fake = Fake::default();
    let e = start(&mut c.env(&mut fake), c.data()).unwrap_err();
    assert_eq!(e.code, Code::NotInstalled);
}

#[test]
fn a_changed_task_is_stopped_but_not_started() {
    let c = Computer::new();
    for changed in [
        c.installed().replace("LeastPrivilege", "HighestAvailable"),
        c.installed().replace(WINDOWLESS, "other.exe"),
        // Pointed at another folder by hand, its marker left alone.
        c.installed()
            .replace("<Arguments>--data-dir ", "<Arguments>--data-dir other"),
        c.installed()
            .replace("</Exec>", "</Exec><Exec><Command>more.exe</Command></Exec>"),
    ] {
        assert!(!unchanged(&changed, &c.installed()));
        let mut fake = Fake {
            task: Some(changed),
            ..Fake::default()
        };
        for e in [
            start(&mut c.env(&mut fake), c.data()).unwrap_err(),
            enable(&mut c.env(&mut fake), c.data()).unwrap_err(),
            restart(&mut c.env(&mut fake), c.data()).unwrap_err(),
        ] {
            assert_eq!(e.code, Code::UnitChanged);
        }
        assert_eq!(fake.changes(), Vec::<String>::new());
        stop(&mut c.env(&mut fake), c.data()).unwrap();
        assert_eq!(fake.changes(), ["/End"]);
    }
}

/// `stop` of an installed task with a scripted `running`.
fn stop_with(running: &[bool], takes_stop: bool) -> (Fake, Result<Action, ServiceError>) {
    let c = Computer::new();
    let mut fake = Fake {
        task: Some(c.installed()),
        running: running.iter().copied().collect(),
        takes_stop,
        ..Fake::default()
    };
    let how = stop(&mut c.env(&mut fake), c.data());
    (fake, how)
}

#[test]
fn stop_asks_politely_first_and_waits_for_the_connector() {
    let (fake, how) = stop_with(&[true, true, false], true);
    assert_eq!(how.unwrap(), Action::Stopped);
    assert_eq!((fake.stops_asked, fake.sleeps), (1, 1));
}

#[test]
fn stop_ends_the_task_only_after_the_whole_wait() {
    // Running for the first look, the whole wait and the look before the
    // end; gone only once the task has been ended.
    let mut running = vec![true; STOP_TIMEOUT_S as usize + 2];
    running.push(false);
    let (fake, how) = stop_with(&running, true);
    assert_eq!(how.unwrap(), Action::Stopped);
    assert_eq!((fake.stops_asked, fake.sleeps), (1, STOP_TIMEOUT_S));
    assert_eq!(fake.changes(), ["/End"]);
}

#[test]
fn stop_does_not_wait_when_the_polite_stop_is_refused() {
    let (fake, how) = stop_with(&[true, true, false], false);
    assert_eq!(how.unwrap(), Action::Stopped);
    assert_eq!(fake.sleeps, 0);
}

#[test]
fn stop_ends_a_task_waiting_between_restarts() {
    let (fake, how) = stop_with(&[false], true);
    assert_eq!(how.unwrap(), Action::AlreadyStopped);
    assert_eq!(fake.stops_asked, 0);
    assert_eq!(fake.changes(), ["/End"]);
}

#[test]
fn stop_fails_when_a_running_connector_cannot_be_ended() {
    let c = Computer::new();
    let mut fake = Fake {
        task: Some(c.installed()),
        running: [true].into(),
        fails: Some("/End"),
        ..Fake::default()
    };
    let e = stop(&mut c.env(&mut fake), c.data()).unwrap_err();
    assert_eq!(e.code, Code::ManagerFailed);
}

#[test]
fn state_and_status_come_from_the_task_and_the_lock() {
    let c = Computer::new();
    let mut fake = Fake::default();
    assert_eq!(
        state(&mut c.env(&mut fake), c.data()).unwrap(),
        SetupState::NotSetUp
    );
    c.set_up();
    assert_eq!(
        state(&mut c.env(&mut fake), c.data()).unwrap(),
        SetupState::NotInstalled {
            reason: NotInstalledReason::Absent
        }
    );
    assert_eq!(status(&mut c.env(&mut fake)).unwrap().installed, "none");
    let off = disabled(&c.installed());
    assert!(enabled_in(&c.installed()) && !enabled_in(&off));
    let mut fake = Fake {
        task: Some(off),
        ..Fake::default()
    };
    assert_eq!(
        state(&mut c.env(&mut fake), c.data()).unwrap(),
        SetupState::Disabled { unit_problem: None }
    );
    let mut fake = Fake {
        task: Some(c.installed()),
        running: [true].into(),
        ..Fake::default()
    };
    assert_eq!(
        state(&mut c.env(&mut fake), c.data()).unwrap(),
        SetupState::Installed {
            running: true,
            unit_problem: None
        }
    );
    let s = status(&mut c.env(&mut fake)).unwrap();
    assert!(s.running() && s.loaded && s.installed == "batonly");
    assert_eq!(s.data_dir.as_deref(), c.data().to_str());
}

#[test]
fn the_installer_takes_exactly_its_words() {
    let of = |args: &[&str]| {
        let args: Vec<std::ffi::OsString> = args.iter().map(Into::into).collect();
        installer_step(&args)
    };
    assert_eq!(of(&["--installer", "stop"]), Some(InstallerStep::Stop));
    assert_eq!(of(&["--installer", "start"]), Some(InstallerStep::Start));
    assert_eq!(of(&["--installer", "remove"]), Some(InstallerStep::Remove));
    assert_eq!(of(&["--installer", "fresh"]), Some(InstallerStep::Fresh));
    assert_eq!(of(&["--installer", "stop", "3"]), Some(InstallerStep::Stop));
    assert_eq!(of(&["--installer", "stop", "x"]), None);
    // At most the UILevel and the close-app flag follow the word.
    assert_eq!(
        of(&["--installer", "stop", "3", "0"]),
        Some(InstallerStep::Stop)
    );
    assert_eq!(of(&["--installer", "stop", "3", "0", "1"]), None);
    assert_eq!(of(&["--installer", "other"]), None);
    assert_eq!(of(&["--installer"]), None);
    assert_eq!(of(&["--data-dir", "stop"]), None);
}

/// C109 (#1943): the stop step's close-app flag is its last argument, `1`
/// on a manual install, `0` on the app's own update. The step word is still
/// read through the `UILevel` and the flag.
#[test]
fn stop_reads_its_close_app_flag() {
    let of = |args: &[&str]| {
        let args: Vec<std::ffi::OsString> = args.iter().map(Into::into).collect();
        (installer_step(&args), close_app(&args))
    };
    assert_eq!(
        of(&["--installer", "stop", "3", "1"]),
        (Some(InstallerStep::Stop), true)
    );
    assert_eq!(
        of(&["--installer", "stop", "3", "0"]),
        (Some(InstallerStep::Stop), false)
    );
    // Without the flag (an older installer): never close the app.
    assert_eq!(
        of(&["--installer", "stop", "3"]),
        (Some(InstallerStep::Stop), false)
    );
    // The other steps have no flag, and never close the app.
    assert_eq!(
        of(&["--installer", "start"]),
        (Some(InstallerStep::Start), false)
    );
}

/// C109 (#1943): the event and mutex names the app and the connector agree
/// on, character for character, so the installer's signal reaches the app.
#[test]
fn the_app_and_the_connector_agree_on_the_close_names() {
    let app_src =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../apps/desktop/src-tauri/src");
    let lit = |s: &str| format!("\"{}\"", s.replace('\\', "\\\\"));
    let read = |file: &str| -> String {
        std::fs::read_to_string(app_src.join(file))
            .unwrap_or_else(|e| panic!("read the app's {file}: {e}"))
    };
    let stop = read("install_stop.rs");
    assert!(
        stop.contains(&format!(
            "pub const INSTALL_STOP_EVENT: &str = {};",
            lit(APP_STOP_EVENT)
        )),
        "the app's INSTALL_STOP_EVENT differs from the connector's"
    );
    let open = read("open_arg.rs");
    assert!(
        open.contains(&format!("pub const APP_MUTEX: &str = {};", lit(APP_MUTEX))),
        "the app's APP_MUTEX differs from the connector's"
    );
}

/// C109 follow-up: the close ends only this install's own app process, found
/// by the full path — the install folder the installer writes to
/// `HKLM\Software\Batonly\Installer` `Folder` (connector-task.wxs), plus the
/// desktop app's name. The connector reads the same value the installer
/// writes, so the close reaches the app and no other program.
#[test]
fn the_close_targets_this_installs_app_by_its_folder() {
    let wxs = include_str!("../../../../apps/desktop/src-tauri/windows/connector-task.wxs");
    assert!(
        wxs.contains(
            r#"<RegistryValue Root="HKLM" Key="Software\Batonly\Installer" Name="Folder""#
        ),
        "the installer writes its install folder to the registry"
    );
    let profiles = include_str!("../../../../crates/batonly-winpipe/src/profiles.rs");
    assert!(
        profiles.contains(r"Software\\Batonly\\Installer") && profiles.contains(r#""Folder""#),
        "the connector reads that install folder"
    );
}

/// C109 follow-up: the close ends the desktop app — the program the sharing
/// icon launches (`APP_EXE`), not the `batonly.exe` command-line program — so
/// the end reaches the app whose windows are up. The two names stay the same,
/// character for character.
#[test]
fn the_close_targets_the_desktop_app_the_icon_launches() {
    let windows = include_str!("windows.rs");
    assert!(
        windows.contains(r#"const DESKTOP_APP: &str = "batonly-desktop.exe";"#),
        "the connector names the desktop app it closes"
    );
    let icon = include_str!("../../../../crates/batonly-sharing-icon/src/launch.rs");
    assert!(
        icon.contains(r#"pub const APP_EXE: &str = "batonly-desktop.exe";"#),
        "the sharing icon launches the same desktop app"
    );
}

/// C109 follow-up: the stop step's restart note says whether the connector
/// ran before the close ask, not after — the owner turning sharing off to
/// answer the Retry still brings sharing back afterwards.
#[test]
fn the_close_ask_still_restores_sharing_after_the_owner_turned_it_off() {
    // The connector is gone by the time the step runs (the owner turned
    // sharing off), but it ran before the close ask.
    let c = installed_computer();
    let mut fake = Fake {
        task: Some(c.installed()),
        ..Fake::default()
    };
    installer_after_close(&mut c.env(&mut fake), InstallerStep::Stop, true).unwrap();
    assert!(
        restart_note(&c.record()).exists(),
        "the note that brings sharing back is written"
    );
    // With nothing running before the ask, nothing is started again.
    let c = installed_computer();
    let mut fake = Fake {
        task: Some(c.installed()),
        ..Fake::default()
    };
    installer_after_close(&mut c.env(&mut fake), InstallerStep::Stop, false).unwrap();
    assert!(!restart_note(&c.record()).exists());
}

/// C109 follow-up: what the stop step does about a running app is decided by
/// whether the app runs, whether signaling the event reached a newer app, and
/// whether a connector is in the way (sharing on). An older app's process is
/// ended only when nothing is in the way; with a connector in the way the
/// owner is asked, never a forced stop of the connector (#1494).
#[test]
fn the_close_ask_is_decided_by_the_app_and_what_is_in_the_way() {
    use AppClose::{Ask, Close, NotRunning, Signal};
    assert_eq!(app_close(false, false, false), NotRunning);
    assert_eq!(app_close(false, true, true), NotRunning);
    // A newer app: the event reaches it whatever is in the way.
    assert_eq!(app_close(true, true, false), Signal);
    assert_eq!(app_close(true, true, true), Signal);
    // An older app (no event): close it, or ask the owner, by what is in
    // the way.
    assert_eq!(app_close(true, false, false), Close);
    assert_eq!(app_close(true, false, true), Ask);
}

/// C109 follow-up: the Ask prompt says Dee's own refusal words, character for
/// character — the owner is told to turn sharing off and try again, and the
/// Retry button the step offers is that "try again". Nothing new is said.
#[test]
fn the_ask_prompt_says_dees_words() {
    let log = Path::new(r"C:\Users\tadmin\AppData\Local\BatonlyConnector\installer.log");
    let words = stop_refusal(Sharers::Own, log);
    assert_eq!(
        words.strip_suffix(&format!("\n\nDetails: {}", log.display())),
        Some(
            "Batonly is still sharing an agent, so it can't be removed or updated yet. Open Batonly, turn sharing off, then try again."
        )
    );
}

/// A computer with the task installed, and a fake that sees `running`.
fn installed_computer() -> Computer {
    let c = Computer::new();
    let mut fake = Fake::default();
    install(&mut c.env(&mut fake), &c.spec, true).unwrap();
    c
}

/// Another open file of the service lock, locked: it conflicts as another
/// process's lock does.
fn hold_the_lock(c: &Computer) -> std::fs::File {
    let lock = lock_path(c.data());
    assert!(lock.is_file(), "install made the lock file");
    let other = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock)
        .unwrap();
    other.try_lock().unwrap();
    other
}

/// #1115: a lock someone else holds for a moment (here another thread, for
/// 500 ms; in CI, inferred, a parallel test's child between its fork and its
/// exec) is waited for, and the operation then goes through. With a fake
/// whose waits take no time this was Busy.
#[test]
fn a_service_lock_held_for_a_moment_is_waited_for() {
    let c = installed_computer();
    let other = hold_the_lock(&c);
    let holder = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(500));
        drop(other);
    });
    let mut fake = Fake {
        task: Some(c.installed()),
        ..Fake::default()
    };
    let started = std::time::Instant::now();
    let r = stop(&mut c.env(&mut fake), c.data());
    holder.join().unwrap();
    r.unwrap();
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(400),
        "the stop waited for the lock: {:?}",
        started.elapsed()
    );
    // It waited through the runner's lock wait.
    assert!(fake.lock_waits >= 1, "{}", fake.lock_waits);
}

/// A lock held for the whole wait is Busy, after the product's 10 s of
/// 100 ms tries (counted here, not waited).
#[test]
fn a_service_lock_held_throughout_is_busy() {
    let c = installed_computer();
    let other = hold_the_lock(&c);
    let mut fake = Fake {
        task: Some(c.installed()),
        no_real_wait: true,
        ..Fake::default()
    };
    let err = stop(&mut c.env(&mut fake), c.data()).unwrap_err();
    assert_eq!(err.code, Code::Busy, "{err:?}");
    assert_eq!(fake.sleeps, LOCK_WAIT_S * 10);
    drop(other);
}

fn step(c: &Computer, step: InstallerStep, task: String, running: &[bool]) -> Fake {
    let mut fake = Fake {
        task: Some(task),
        running: running.iter().copied().collect(),
        takes_stop: true,
        ..Fake::default()
    };
    installer(&mut c.env(&mut fake), step).unwrap();
    fake
}

#[test]
fn the_installer_starts_again_only_what_it_stopped() {
    let c = installed_computer();
    let note = restart_note(&c.record());
    // Not running before the install: not started after it.
    step(&c, InstallerStep::Stop, c.installed(), &[false]);
    assert!(!note.exists());
    let after = step(&c, InstallerStep::Start, c.installed(), &[false]);
    assert_eq!(after.changes(), Vec::<String>::new());
    // Running: stopped politely, then started once.
    let before = step(&c, InstallerStep::Stop, c.installed(), &[true, true, false]);
    assert_eq!(
        (before.stops_asked, before.changes()),
        (1, vec!["/End".to_owned()])
    );
    assert!(note.exists());
    let after = step(&c, InstallerStep::Start, c.installed(), &[false]);
    // Run, never switched on.
    assert_eq!(after.changes(), ["/Run"]);
    assert!(!note.exists());
}

/// G10w: the app stops it before the installer runs, so the installer's own
/// stop finds nothing running. It is still started afterwards, once, and not
/// if it was switched off meanwhile.
#[test]
fn a_connector_the_app_stopped_for_an_update_is_started_by_the_installer() {
    for switched_off in [false, true] {
        let c = installed_computer();
        let mut app = Fake {
            task: Some(c.installed()),
            running: [true, true, false].into_iter().collect(),
            takes_stop: true,
            ..Fake::default()
        };
        stop_for_update(&mut c.env(&mut app), c.data()).unwrap();
        step(&c, InstallerStep::Stop, c.installed(), &[false]);
        let task = if switched_off {
            disabled(&c.installed())
        } else {
            c.installed()
        };
        // It comes up once run.
        let after = step(&c, InstallerStep::Start, task.clone(), &[false, true]);
        let expected: &[&str] = if switched_off { &[] } else { &["/Run"] };
        assert_eq!(after.changes(), expected);
        let again = step(&c, InstallerStep::Start, task, &[false]);
        assert_eq!(again.changes(), Vec::<String>::new());
    }
}

#[test]
fn the_installer_start_switches_on_a_task_the_retry_turned_off() {
    let c = installed_computer();
    std::fs::write(restart_note(&c.record()), "").unwrap();
    c.set_up();
    // The restart note says sharing ran before the close ask: the owner's
    // "turn sharing off" disabled the task, so the start step re-enables and
    // runs it.
    let after = step(
        &c,
        InstallerStep::Start,
        disabled(&c.installed()),
        &[false, true],
    );
    assert_eq!(after.changes(), ["/ENABLE", "/Run"]);
    assert!(!restart_note(&c.record()).exists());
}

#[test]
fn the_installer_removes_the_task_and_does_nothing_without_one() {
    let c = installed_computer();
    std::fs::write(restart_note(&c.record()), "").unwrap();
    let fake = step(&c, InstallerStep::Remove, c.installed(), &[false]);
    assert_eq!(fake.changes().last().map(String::as_str), Some("/Delete"));
    assert!(!c.record().exists() && !restart_note(&c.record()).exists());
    let none = Computer::new();
    for s in [
        InstallerStep::Stop,
        InstallerStep::Fresh,
        InstallerStep::Start,
        InstallerStep::Remove,
    ] {
        let mut fake = Fake::default();
        installer(&mut none.env(&mut fake), s).unwrap();
        assert_eq!(fake.changes(), Vec::<String>::new());
    }
}

#[test]
fn a_task_is_unchanged_as_exported_with_escapes_or_a_code_page() {
    let s = spec_in(r"C:\Users\a b\d");
    let written = ours_xml(&s);
    assert!(unchanged(&written, &written));
    // Quotes may come back as characters, and defaults may be left out or
    // added.
    let printed = written
        .replace("&quot;", "\"")
        .replace("      <RunLevel>LeastPrivilege</RunLevel>\n", "")
        .replace(
            "      <Enabled>true</Enabled>\n      <UserId>",
            "      <UserId>",
        )
        .replace(
            "<Settings>\n",
            "<Settings>\n    <WakeToRun>false</WakeToRun>\n",
        );
    assert!(unchanged(&printed, &written), "{printed}");
    assert!(unchanged(&disabled(&written), &written), "switched off");
    // A path that is not ASCII may be printed in another code page.
    let s = spec_in("C:\\Users\\Jos\u{e9}\\d");
    let written = ours_xml(&s);
    assert!(unchanged(&written.replace('\u{e9}', "\u{fffd}"), &written));
}

#[test]
fn anything_added_or_set_otherwise_is_a_change() {
    let written = ours_xml(&spec_in(r"C:\d"));
    for (from, to) in [
        // Another program of the same name.
        ("<Command>C:\\Program Files", "<Command>D:\\elsewhere"),
        ("</Triggers>", "<BootTrigger/></Triggers>"),
        ("<LogonType>InteractiveToken", "<LogonType>Password"),
        (
            "</Principals>",
            "<Principal><GroupId>S-1-5-32-545</GroupId></Principal></Principals>",
        ),
        (
            "</Actions>",
            "<ComHandler><ClassId>x</ClassId></ComHandler></Actions>",
        ),
        ("<RunOnlyIfIdle>false", "<RunOnlyIfIdle>true"),
        ("<ExecutionTimeLimit>PT0S", "<ExecutionTimeLimit>PT1H"),
    ] {
        assert!(written.contains(from), "{from}");
        assert!(!unchanged(&written.replacen(from, to, 1), &written), "{to}");
    }
    assert!(!unchanged(&written, ""), "no definition file");
}

#[test]
fn uninstall_never_acts_on_another_accounts_task_or_folder() {
    let c = installed_computer();
    // A task of this name that runs as someone else.
    let theirs = c.installed().replace(USER, OTHER);
    // A task for a folder this account never recorded.
    let mut elsewhere = spec_in(r"C:\ProgramData\chosen");
    elsewhere.exe = c.spec.exe.clone();
    let bait = c.base.path().join("bait");
    elsewhere.data_dir = bait.clone();
    std::fs::create_dir_all(definition_path(&bait).parent().unwrap()).unwrap();
    std::fs::write(definition_path(&bait), "keep").unwrap();
    for (task, code) in [
        (theirs, Code::UnitForeign),
        (ours_xml(&elsewhere), Code::UnitOtherDataDir),
    ] {
        let mut fake = Fake {
            task: Some(task.clone()),
            ..Fake::default()
        };
        assert_eq!(uninstall(&mut c.env(&mut fake)).unwrap_err().code, code);
        assert!(installer(&mut c.env(&mut fake), InstallerStep::Remove).is_err());
        assert_eq!(fake.changes(), Vec::<String>::new());
        // With no record either: outside the profile, still refused.
        std::fs::remove_file(c.record()).unwrap();
        assert_eq!(uninstall(&mut c.env(&mut fake)).unwrap_err().code, code);
        assert_eq!(fake.changes(), Vec::<String>::new());
        install(&mut c.env(&mut Fake::default()), &c.spec, true).unwrap();
    }
    assert!(definition_path(&bait).is_file());
}

#[test]
fn as_the_system_no_task_is_touched_but_a_running_connector_refuses() {
    let c = installed_computer();
    let of = |programs| Fake {
        task: Some(c.installed()),
        account: Some("S-1-5-18"),
        programs,
        ..Fake::default()
    };
    // Even one whose account cannot be read.
    let mut fake = of(vec![None]);
    assert!(installer(&mut c.env(&mut fake), InstallerStep::Stop).is_err());
    installer(&mut c.env(&mut fake), InstallerStep::Remove).unwrap();
    assert!(fake.calls.is_empty() && c.record().exists());
    installer(&mut c.env(&mut of(Vec::new())), InstallerStep::Stop).unwrap();
}

#[test]
fn a_query_that_fails_is_not_taken_for_no_task() {
    let c = installed_computer();
    c.set_up();
    let mut fake = Fake {
        query_broken: true,
        ..Fake::default()
    };
    for e in [
        uninstall(&mut c.env(&mut fake)).unwrap_err(),
        install(&mut c.env(&mut fake), &c.spec, false).unwrap_err(),
        state(&mut c.env(&mut fake), c.data()).unwrap_err(),
        stop(&mut c.env(&mut fake), c.data()).unwrap_err(),
    ] {
        assert_eq!(e.code, Code::ManagerFailed);
    }
    assert_eq!(fake.changes(), Vec::<String>::new());
    assert!(c.record().exists(), "the record stays");
}

#[test]
fn nothing_is_reported_stopped_while_a_connector_still_runs() {
    let c = installed_computer();
    // `/End` succeeds and the connector runs on: started outside the task.
    let still = || Fake {
        task: Some(c.installed()),
        running: [true].into(),
        ..Fake::default()
    };
    let mut fake = still();
    let e = stop(&mut c.env(&mut fake), c.data()).unwrap_err();
    assert_eq!(e.code, Code::ManagerFailed);
    assert_eq!(e.params["status"], "still_stopping");
    assert!(disable(&mut c.env(&mut still()), c.data()).is_err());
    assert!(restart(&mut c.env(&mut still()), c.data()).is_err());
    let mut fake = still();
    assert!(uninstall(&mut c.env(&mut fake)).is_err());
    assert_eq!(fake.changes(), ["/DISABLE", "/End"], "not deleted");
    assert!(c.record().exists());
}

#[test]
fn the_installer_stop_fails_only_for_a_connector_that_still_runs() {
    let c = installed_computer();
    let note = restart_note(&c.record());
    let run = |fake: &mut Fake| installer(&mut c.env(fake), InstallerStep::Stop);
    // A note left by an installation that did not finish is dropped.
    std::fs::write(&note, "").unwrap();
    run(&mut Fake::default()).unwrap();
    assert!(!note.exists());
    // A task that is not ours, nothing running: nothing to stop.
    run(&mut Fake {
        task: Some("<Task/>".to_owned()),
        ..Fake::default()
    })
    .unwrap();
    // A connector that will not stop.
    let mut fake = Fake {
        task: Some(c.installed()),
        running: [true].into(),
        ..Fake::default()
    };
    assert!(run(&mut fake).is_err());
    assert!(!note.exists());
    // This account's own program, still there.
    assert!(
        run(&mut Fake {
            programs: vec![Some(USER)],
            ..Fake::default()
        })
        .is_err()
    );
}

#[test]
fn a_new_installation_switches_a_leftover_task_off() {
    let c = installed_computer();
    std::fs::write(restart_note(&c.record()), "").unwrap();
    let fake = step(&c, InstallerStep::Fresh, c.installed(), &[false]);
    assert_eq!(fake.changes(), ["/DISABLE", "/End"]);
    assert!(!restart_note(&c.record()).exists());
}

#[test]
fn a_switched_off_task_is_not_switched_on_by_restart_or_a_quiet_install() {
    let c = installed_computer();
    let of = || Fake {
        task: Some(disabled(&c.installed())),
        ..Fake::default()
    };
    let mut fake = of();
    assert_eq!(
        restart(&mut c.env(&mut fake), c.data()).unwrap(),
        Action::Disabled
    );
    assert_eq!(fake.changes(), Vec::<String>::new());
    let mut fake = of();
    install(&mut c.env(&mut fake), &c.spec, true).unwrap();
    assert_eq!(fake.changes(), ["/Create", "/DISABLE"]);
}

#[test]
fn install_refuses_a_percent_sign_or_a_folder_others_can_change() {
    let mut c = Computer::new();
    let mut fake = Fake {
        open_folder: true,
        ..Fake::default()
    };
    let e = install(&mut c.env(&mut fake), &c.spec, false).unwrap_err();
    assert_eq!(e.code, Code::BadPath);
    c.spec.data_dir = c.base.path().join("%TEMP%");
    let mut fake = Fake::default();
    let e = install(&mut c.env(&mut fake), &c.spec, false).unwrap_err();
    assert_eq!(e.code, Code::BadPath);
    assert_eq!(fake.changes(), Vec::<String>::new());
}

#[test]
fn the_program_removes_its_task_when_the_rest_of_batonly_is_gone() {
    let c = installed_computer();
    c.installed();
    let exe = c.spec.exe.with_file_name(WINDOWLESS);
    std::fs::write(&c.spec.exe, "").unwrap();
    let of = || Fake {
        task: Some(c.installed()),
        ..Fake::default()
    };
    let mut fake = of();
    assert_eq!(
        may_run(&mut c.env(&mut fake), &exe, c.data()).unwrap(),
        Start::Run
    );
    assert_eq!(fake.changes(), Vec::<String>::new());
    let mut fake = Fake {
        open_folder: true,
        ..of()
    };
    assert!(may_run(&mut c.env(&mut fake), &exe, c.data()).is_err());
    std::fs::remove_file(&c.spec.exe).unwrap();
    let mut fake = of();
    assert_eq!(
        may_run(&mut c.env(&mut fake), &exe, c.data()).unwrap(),
        Start::Gone
    );
    assert_eq!(fake.changes(), ["/Delete"]);
    assert!(!c.record().exists());
}

#[test]
fn a_program_another_account_owns_is_refused_whatever_its_access_list_says() {
    let c = Computer::new();
    let mut fake = Fake {
        owned_by: Some(OTHER),
        ..Fake::default()
    };
    let e = install(&mut c.env(&mut fake), &c.spec, false).unwrap_err();
    assert_eq!(e.code, Code::BadPath);
    assert_eq!(fake.changes(), Vec::<String>::new());
    for owner in [
        USER,
        "S-1-5-18",
        "S-1-5-32-544",
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
    ] {
        assert!(trusted_owner(owner, USER), "{owner}");
    }
    assert!(!trusted_owner(OTHER, USER) && !trusted_owner("S-1-5-32-545", USER));
}

#[test]
fn the_record_stays_when_no_task_is_found() {
    let c = installed_computer();
    let mut fake = Fake::default();
    uninstall(&mut c.env(&mut fake)).unwrap();
    assert!(c.record().exists());
}

#[test]
fn a_changed_letter_in_a_path_with_other_letters_is_seen() {
    let written = ours_xml(&spec_in("C:\\Users\\Jos\u{e9}\\a\\Andr\u{e9}"));
    let as_printed = |from: &str, to: &str| unchanged(&written.replace(from, to), &written);
    // One byte of a single-byte code page, or two of a double-byte one.
    assert!(as_printed("\u{e9}", "\u{fffd}"));
    assert!(as_printed("\u{e9}", "\u{fffd}@"));
    assert!(as_printed("\u{e9}", "?"));
    // Between the two such letters, and in their place.
    assert!(!as_printed("\\a\\", "\\b\\"));
    assert!(!as_printed("\u{e9}", "e"));
    assert!(!as_printed("\u{e9}", "\u{fffd}\\other"));
}

#[test]
fn an_unknown_or_repeated_setting_is_a_change() {
    let written = ours_xml(&spec_in(r"C:\d"));
    let with = |extra: &str| {
        unchanged(
            &written.replacen("<Settings>", &format!("<Settings>{extra}"), 1),
            &written,
        )
    };
    assert!(with("<WakeToRun>false</WakeToRun>"));
    assert!(!with("<WakeToRun>true</WakeToRun>"));
    assert!(!with(
        "<DeleteExpiredTaskAfter>PT0S</DeleteExpiredTaskAfter>"
    ));
    assert!(!with("<Priority>5</Priority>"), "twice");
}

#[test]
fn resume_follows_the_switch_and_never_switches_on() {
    let c = installed_computer();
    // Switched off: nothing is run, stopped or switched on.
    let mut fake = Fake {
        task: Some(disabled(&c.installed())),
        ..Fake::default()
    };
    assert_eq!(
        resume(&mut c.env(&mut fake), c.data()).unwrap(),
        Resumed::SwitchedOff
    );
    assert_eq!(fake.changes(), Vec::<String>::new());
    // On: what is left of the old run is ended, then it is run.
    for running in [&[false][..], &[true, false]] {
        let mut fake = Fake {
            task: Some(c.installed()),
            running: running.iter().copied().collect(),
            takes_stop: true,
            ..Fake::default()
        };
        assert_eq!(
            resume(&mut c.env(&mut fake), c.data()).unwrap(),
            Resumed::Started
        );
        assert_eq!(fake.changes(), ["/End", "/Run"]);
    }
    // Switched off while the old run was ending.
    let mut fake = Fake {
        task: Some(c.installed()),
        off_on_end: true,
        ..Fake::default()
    };
    assert_eq!(
        resume(&mut c.env(&mut fake), c.data()).unwrap(),
        Resumed::SwitchedOff
    );
    assert_eq!(fake.changes(), ["/End"]);
}

/// #1222 W-N1: what `resume` and `unload` do when the switch is off under a
/// running connector, when Task Scheduler cannot be read, and for a task of
/// another data folder.
#[test]
fn resume_and_unload_act_on_nothing_they_could_not_read() {
    let c = installed_computer();
    let off = disabled(&c.installed());
    let mut fake = Fake {
        task: Some(off),
        running: [true].into(),
        ..Fake::default()
    };
    assert_eq!(
        resume(&mut c.env(&mut fake), c.data()).unwrap(),
        Resumed::SwitchedOff
    );
    assert_eq!((fake.changes(), fake.stops_asked), (Vec::new(), 0));

    let mut fake = Fake {
        task: Some(c.installed()),
        query_broken: true,
        ..Fake::default()
    };
    // The failed query's own code: "no task" would be an error too.
    let failed = Code::ManagerFailed;
    assert_eq!(
        resume(&mut c.env(&mut fake), c.data()).unwrap_err().code,
        failed
    );
    assert_eq!(
        unload(&mut c.env(&mut fake), c.data()).unwrap_err().code,
        failed
    );
    assert_eq!(fake.changes(), Vec::<String>::new());

    let mut fake = Fake {
        task: Some(c.installed()),
        broken_after_end: true,
        ..Fake::default()
    };
    assert_eq!(
        resume(&mut c.env(&mut fake), c.data()).unwrap_err().code,
        failed
    );
    assert_eq!(fake.changes(), ["/End"], "nothing is run");

    let mut elsewhere = spec_in(r"C:\other");
    elsewhere.exe = c.spec.exe.clone();
    let mut fake = Fake {
        task: Some(ours_xml(&elsewhere)),
        ..Fake::default()
    };
    let code = Code::UnitOtherDataDir;
    assert_eq!(
        resume(&mut c.env(&mut fake), c.data()).unwrap_err().code,
        code
    );
    assert_eq!(
        unload(&mut c.env(&mut fake), c.data()).unwrap_err().code,
        code
    );
    assert_eq!(fake.changes(), Vec::<String>::new());
}

#[test]
fn resume_reports_what_it_cannot_bring_back() {
    let c = installed_computer();
    let failing = |fake: &mut Fake| resume(&mut c.env(fake), c.data()).unwrap_err().code;
    // Still running after the wait, or the run itself refused.
    let mut fake = Fake {
        task: Some(c.installed()),
        running: [true].into(),
        ..Fake::default()
    };
    assert_eq!(failing(&mut fake), Code::ManagerFailed);
    assert_eq!(fake.changes(), ["/End"]);
    let mut fake = Fake {
        task: Some(c.installed()),
        fails: Some("/Run"),
        ..Fake::default()
    };
    assert_eq!(failing(&mut fake), Code::ManagerFailed);
    // Changed, gone, or not ours: refused with nothing run.
    for (task, code) in [
        (
            Some(c.installed().replace("LeastPrivilege", "HighestAvailable")),
            Code::UnitChanged,
        ),
        (None, Code::NotInstalled),
        (Some("<Task/>".to_owned()), Code::UnitForeign),
    ] {
        let mut fake = Fake {
            task,
            ..Fake::default()
        };
        assert_eq!(failing(&mut fake), code);
        assert_eq!(fake.changes(), Vec::<String>::new());
    }
}

#[test]
fn a_task_switched_on_for_another_installation_removes_itself() {
    let c = installed_computer();
    let exe = c.spec.exe.with_file_name(WINDOWLESS);
    let mark = exe.with_file_name("install-mark.ini");
    std::fs::write(&c.spec.exe, "").unwrap();
    // A copy no installer marked got a mark at install, and an update that
    // replaces the programs leaves it.
    assert!(mark.is_file());
    std::fs::write(&exe, "newer").unwrap();
    let of = || Fake {
        task: Some(c.installed()),
        ..Fake::default()
    };
    assert_eq!(
        may_run(&mut c.env(&mut of()), &exe, c.data()).unwrap(),
        Start::Run
    );
    // Installed again (another mark), or unpacked again (none): whichever
    // account did it, this task does not serve.
    for again in [Some("[Install]\r\nMark=another\r\n"), None] {
        install(&mut c.env(&mut Fake::default()), &c.spec, true).unwrap();
        match again {
            Some(text) => std::fs::write(&mark, text).unwrap(),
            None => std::fs::remove_file(&mark).unwrap(),
        }
        let mut fake = of();
        assert_eq!(
            may_run(&mut c.env(&mut fake), &exe, c.data()).unwrap(),
            Start::OtherInstallation
        );
        assert_eq!(fake.changes(), ["/Delete"]);
        assert!(!c.record().exists());
    }
}

#[test]
fn switching_sharing_on_takes_the_installation_that_is_there() {
    let c = installed_computer();
    let exe = c.spec.exe.with_file_name(WINDOWLESS);
    std::fs::write(&c.spec.exe, "").unwrap();
    let of = || Fake {
        task: Some(c.installed()),
        ..Fake::default()
    };
    for switch_on in [start::<Fake>, enable::<Fake>] {
        std::fs::write(exe.with_file_name("install-mark.ini"), "new").unwrap();
        switch_on(&mut c.env(&mut of()), c.data()).unwrap();
        assert_eq!(
            may_run(&mut c.env(&mut of()), &exe, c.data()).unwrap(),
            Start::Run
        );
        std::fs::write(exe.with_file_name("install-mark.ini"), "older").unwrap();
        install(&mut c.env(&mut Fake::default()), &c.spec, true).unwrap();
    }
    // Bringing it back after an update, or the installer's own start, does not.
    std::fs::write(exe.with_file_name("install-mark.ini"), "other").unwrap();
    resume(&mut c.env(&mut of()), c.data()).unwrap();
    std::fs::write(restart_note(&c.record()), "").unwrap();
    installer(&mut c.env(&mut of()), InstallerStep::Start).unwrap();
    assert_eq!(
        may_run(&mut c.env(&mut of()), &exe, c.data()).unwrap(),
        Start::OtherInstallation
    );
}

#[test]
fn a_program_that_lives_on_after_the_task_was_ended_is_a_failure() {
    let c = installed_computer();
    // Between restarts: no lock held, and `/End` fails or does nothing.
    for fails in [Some("/End"), None] {
        let of = || Fake {
            task: Some(c.installed()),
            programs: vec![Some(USER)],
            fails,
            ..Fake::default()
        };
        assert!(stop(&mut c.env(&mut of()), c.data()).is_err());
        assert!(disable(&mut c.env(&mut of()), c.data()).is_err());
        let mut fake = of();
        assert!(uninstall(&mut c.env(&mut fake)).is_err());
        assert!(!fake.changes().contains(&"/Delete".to_owned()));
        assert!(restart(&mut c.env(&mut of()), c.data()).is_err());
        let mut fake = of();
        assert!(resume(&mut c.env(&mut fake), c.data()).is_err());
        assert!(!fake.changes().contains(&"/Run".to_owned()));
    }
}

#[test]
fn another_accounts_program_never_holds_up_the_persons_own_switch() {
    let c = installed_computer();
    // One whose account cannot be read (the usual case without administrator
    // rights), and one that can and is someone else's.
    for programs in [vec![None], vec![Some(OTHER)]] {
        let of = || Fake {
            task: Some(c.installed()),
            programs: programs.clone(),
            ..Fake::default()
        };
        stop(&mut c.env(&mut of()), c.data()).unwrap();
        disable(&mut c.env(&mut of()), c.data()).unwrap();
        let mut fake = of();
        assert_eq!(
            resume(&mut c.env(&mut fake), c.data()).unwrap(),
            Resumed::Started
        );
        let mut fake = of();
        restart(&mut c.env(&mut fake), c.data()).unwrap();
        assert!(fake.changes().contains(&"/Run".to_owned()));
        // The installer of this account is not held up by them either.
        installer(&mut c.env(&mut of()), InstallerStep::Stop).unwrap();
    }
    let mut fake = Fake {
        task: Some(c.installed()),
        programs: vec![None],
        ..Fake::default()
    };
    uninstall(&mut c.env(&mut fake)).unwrap();
    assert!(fake.changes().contains(&"/Delete".to_owned()));
}

#[test]
fn what_is_in_the_installers_way() {
    let seen = |own_session, owner: Option<&str>, session| Windowless {
        own_session,
        others: vec![OtherProgram {
            owner: owner.map(str::to_owned),
            session,
        }],
    };
    let me = Some(1);
    let not_up = |seen: &Windowless, who: &str| in_the_way(seen, who, false);
    assert!(not_up(&seen(me, Some(USER), Some(7)), USER), "this account");
    assert!(not_up(&seen(me, Some(OTHER), me), USER), "this session");
    assert!(!not_up(&seen(me, Some(OTHER), Some(7)), USER), "elsewhere");
    assert!(!not_up(&seen(me, None, None), USER), "not readable");
    assert!(!not_up(&seen(None, Some(OTHER), None), USER), "no session");
    // A system account, session 0 or an unknown own account count all.
    for (own, who) in [(me, "S-1-5-18"), (Some(0), USER), (me, "")] {
        assert!(not_up(&seen(own, None, None), who), "{own:?} {who:?}");
    }
    assert!(!not_up(&Windowless::default(), "S-1-5-18"));
    // #1494: with administrator rights every one counts, whatever its
    // account or session (an administrator signed in over Remote Desktop
    // while another account shares in a disconnected session).
    for (other, session) in [
        (Some(OTHER), Some(7)),
        (Some(OTHER), None),
        (None, Some(7)),
        (None, None),
    ] {
        assert!(
            in_the_way(&seen(me, other, session), USER, true),
            "{other:?} {session:?}"
        );
    }
    assert!(!in_the_way(&Windowless::default(), USER, true));
}

/// #1494: who the refusal says is sharing comes from the scan that refused.
/// An unreadable owner is another account; without administrator rights it
/// cannot be told whether another account shares beside this one.
#[test]
fn who_shares_is_read_from_the_refusing_scan() {
    let seen = |owners: &[(Option<&str>, Option<u32>)]| Windowless {
        own_session: Some(1),
        others: owners
            .iter()
            .map(|(o, session)| OtherProgram {
                owner: o.map(str::to_owned),
                session: *session,
            })
            .collect(),
    };
    let mine = (Some(USER), Some(1));
    let theirs = (Some(OTHER), Some(2));
    let unreadable = (None, Some(2));
    for (owners, elevated, who) in [
        (vec![mine], true, Sharers::Own),
        (vec![theirs], true, Sharers::Other),
        (vec![unreadable], true, Sharers::Other),
        (vec![mine, theirs], true, Sharers::Both),
        (vec![mine, unreadable], true, Sharers::Both),
        // Without administrator rights: another account's elsewhere is not
        // seen, so this account's alone can't tell.
        (vec![mine], false, Sharers::Unknown),
        (vec![mine, unreadable], false, Sharers::Unknown),
        // One in this session that can be read is.
        (vec![mine, (Some(OTHER), Some(1))], false, Sharers::Both),
        (vec![(Some(OTHER), Some(1))], false, Sharers::Other),
        (vec![], true, Sharers::Unknown),
    ] {
        assert_eq!(
            sharers(&seen(&owners), USER, elevated),
            who,
            "{owners:?} {elevated}"
        );
    }
    // As the system nobody is told anything.
    assert_eq!(sharers(&seen(&[mine]), "S-1-5-18", true), Sharers::Unknown);
}

/// #1494: the app's own update box says Dee's words for who shares, with
/// the log below, and names no account.
#[test]
fn the_update_box_says_who_shares() {
    let c = installed_computer();
    let log = Path::new(r"C:\Users\tadmin\AppData\Local\BatonlyConnector\installer.log");
    let words = |programs: Vec<Option<&'static str>>, elevated: bool| {
        let mut fake = Fake {
            task: Some(c.installed()),
            programs,
            elevated,
            ..Fake::default()
        };
        let e = installer(&mut c.env(&mut fake), InstallerStep::Stop).unwrap_err();
        let text = stop_refusal(sharers_of(&e), log);
        assert!(
            text.ends_with(&format!("\n\nDetails: {}", log.display())),
            "{text}"
        );
        assert!(
            !text.contains("S-1-5") && !e.to_string().contains("S-1-5"),
            "{text} {e}"
        );
        text.split("\n\nDetails: ").next().unwrap().to_owned()
    };
    assert_eq!(
        words(vec![Some(OTHER)], true),
        "Batonly can't be removed or updated yet, because another account on this computer is sharing an agent with it. Sign in to that account, or ask the person who uses it, and turn sharing off in Batonly there. Then try again."
    );
    // An owner that cannot be read is another account.
    assert_eq!(words(vec![None], true), words(vec![Some(OTHER)], true));
    assert_eq!(
        words(vec![Some(USER)], true),
        "Batonly is still sharing an agent, so it can't be removed or updated yet. Open Batonly, turn sharing off, then try again."
    );
    assert_eq!(
        words(vec![Some(USER), Some(OTHER)], true),
        "Batonly is still sharing an agent, so it can't be removed or updated yet. Open Batonly, turn sharing off, then try again. Another account on this computer is sharing too, and has to turn it off there as well."
    );
    // Not elevated: whether another account shares can't be told.
    assert_eq!(
        words(vec![Some(USER)], false),
        "Batonly is still sharing an agent, so it can't be removed or updated yet.\nOpen Batonly, turn sharing off, then try again. If another account on this computer shares too, turn it off there as well."
    );
}

/// #1494: an administrator's installation from their own session is refused
/// while another account shares in another session, and nothing of that
/// account's is touched; without administrator rights it is not held up.
#[test]
fn an_administrators_stop_is_refused_by_another_accounts_sharing_in_another_session() {
    let c = installed_computer();
    let mut fake = Fake {
        task: Some(c.installed()),
        programs: vec![Some(OTHER)],
        elevated: true,
        ..Fake::default()
    };
    let e = installer(&mut c.env(&mut fake), InstallerStep::Stop).unwrap_err();
    assert!(e.to_string().contains("still running"), "{e}");
    assert!(
        !fake.changes().iter().any(|c| c == "/Delete"),
        "{:?}",
        fake.changes()
    );
    let mut fake = Fake {
        task: Some(c.installed()),
        programs: vec![None],
        elevated: true,
        ..Fake::default()
    };
    installer(&mut c.env(&mut fake), InstallerStep::Stop).unwrap_err();
    let mut fake = Fake {
        task: Some(c.installed()),
        programs: vec![Some(OTHER)],
        ..Fake::default()
    };
    installer(&mut c.env(&mut fake), InstallerStep::Stop).unwrap();
}

#[test]
fn no_mark_is_never_a_match() {
    let c = installed_computer();
    let exe = c.spec.exe.with_file_name(WINDOWLESS);
    let mark = exe.with_file_name("install-mark.ini");
    std::fs::write(&c.spec.exe, "").unwrap();
    let of = || Fake {
        task: Some(c.installed()),
        ..Fake::default()
    };
    // None recorded and none there: the task does not serve.
    let record = std::fs::read_to_string(c.record()).unwrap();
    std::fs::write(c.record(), record.lines().next().unwrap()).unwrap();
    std::fs::remove_file(&mark).unwrap();
    let mut fake = of();
    assert_eq!(
        may_run(&mut c.env(&mut fake), &exe, c.data()).unwrap(),
        Start::OtherInstallation
    );
    assert_eq!(fake.changes(), ["/Delete"]);
}

#[test]
fn where_no_mark_can_be_written_sharing_is_not_switched_on() {
    let c = installed_computer();
    let exe = c.spec.exe.with_file_name(WINDOWLESS);
    // A file is at the name and holds nothing, so none can be written.
    std::fs::write(exe.with_file_name("install-mark.ini"), "").unwrap();
    let mut fake = Fake {
        task: Some(c.installed()),
        ..Fake::default()
    };
    let e = install(&mut c.env(&mut fake), &c.spec, true).unwrap_err();
    assert!(e.message.contains("no installation mark"), "{}", e.message);
    assert!(start(&mut c.env(&mut fake), c.data()).is_err());
    assert!(enable(&mut c.env(&mut fake), c.data()).is_err());
    assert_eq!(fake.changes(), Vec::<String>::new());
}

#[test]
fn a_mark_that_cannot_be_read_serves_and_removes_nothing() {
    let c = installed_computer();
    let exe = c.spec.exe.with_file_name(WINDOWLESS);
    let mark = exe.with_file_name("install-mark.ini");
    std::fs::write(&c.spec.exe, "").unwrap();
    std::fs::remove_file(&mark).unwrap();
    std::fs::create_dir(&mark).unwrap();
    let mut fake = Fake {
        task: Some(c.installed()),
        ..Fake::default()
    };
    assert!(may_run(&mut c.env(&mut fake), &exe, c.data()).is_err());
    assert_eq!(fake.changes(), Vec::<String>::new());
    assert!(c.record().exists());
}

#[test]
fn another_mark_removes_only_a_task_that_is_ours_from_a_closed_folder() {
    let c = installed_computer();
    let exe = c.spec.exe.with_file_name(WINDOWLESS);
    std::fs::write(&c.spec.exe, "").unwrap();
    std::fs::write(exe.with_file_name("install-mark.ini"), "other").unwrap();
    for (task, open_folder) in [
        (Some("<Task/>".to_owned()), false),
        (Some(c.installed()), true),
    ] {
        let mut fake = Fake {
            task,
            open_folder,
            ..Fake::default()
        };
        assert!(may_run(&mut c.env(&mut fake), &exe, c.data()).is_err());
        assert_eq!(fake.changes(), Vec::<String>::new());
    }
}

#[test]
fn only_what_may_pass_is_tried_again_and_the_log_is_a_new_file() {
    for code in [Code::Busy, Code::Io, Code::ManagerFailed] {
        assert!(passing(code), "{code:?}");
    }
    for code in [Code::BadPath, Code::UnitForeign, Code::NotInstalled] {
        assert!(!passing(code), "{code:?}");
    }
    let args = |a: &[&str]| a.iter().map(|a| (*a).into()).collect::<Vec<_>>();
    assert_eq!(ui_level(&args(&["--installer", "stop", "5"])), 5);
    assert_eq!(ui_level(&args(&["--installer", "stop"])), 0);
    let d = tempfile::tempdir().unwrap();
    let log = d.path().join("new").join("installer.log");
    let error = super::no_service_manager();
    write_installer_notes(d.path(), &log, InstallerStep::Stop, Some(&error), &[]);
    write_installer_notes(d.path(), &log, InstallerStep::Stop, Some(&error), &[]);
    assert_eq!(std::fs::read_to_string(&log).unwrap().lines().count(), 1);
}

#[test]
fn a_task_with_no_record_is_removed_only_inside_the_profile() {
    let mut c = Computer::new();
    let home = c.base.path().join("home");
    c.spec.data_dir = home.join("data");
    let xml = c.installed();
    let mut fake = Fake {
        task: Some(xml),
        ..Fake::default()
    };
    uninstall(&mut c.env(&mut fake)).unwrap();
    assert_eq!(fake.changes(), ["/DISABLE", "/End", "/Delete"]);
    c.spec.data_dir = home.join("..").join("data");
    let mut fake = Fake {
        task: Some(c.installed()),
        ..Fake::default()
    };
    let e = uninstall(&mut c.env(&mut fake)).unwrap_err();
    assert_eq!(e.code, Code::UnitOtherDataDir);
    assert!(e.message.contains("service install"), "{}", e.message);
    assert_eq!(fake.changes(), Vec::<String>::new());
}

#[test]
fn a_new_installation_leaves_a_foreign_task_and_comments_are_not_elements() {
    let c = installed_computer();
    let mut fake = Fake {
        task: Some("<Task/>".to_owned()),
        ..Fake::default()
    };
    assert!(installer(&mut c.env(&mut fake), InstallerStep::Fresh).is_err());
    assert_eq!(fake.changes(), Vec::<String>::new());
    let written = c.installed();
    let commented = written.replace("<Actions", "<!-- <Exec> a > b --><Actions");
    assert!(unchanged(&commented, &written));
}

#[test]
fn installing_again_heals_whatever_this_windows_prints() {
    let c = installed_computer();
    // A setting not on the list, and a letter printed as a plain one: the
    // two ways a real export may differ from what was written.
    let printed = c
        .installed()
        .replacen("<Settings>", "<Settings><SomethingNew>1</SomethingNew>", 1)
        .replace("data \u{e9}", "data e");
    let holding = || Fake {
        task: Some(printed.clone()),
        ..Fake::default()
    };
    let e = start(&mut c.env(&mut holding()), c.data()).unwrap_err();
    assert_eq!(e.code, Code::UnitChanged);
    assert!(
        e.message.contains("Task/"),
        "says what differs: {}",
        e.message
    );
    let mut fake = Fake {
        registers_as: Some(printed.clone()),
        ..Fake::default()
    };
    install(&mut c.env(&mut fake), &c.spec, true).unwrap();
    start(&mut c.env(&mut holding()), c.data()).unwrap();
    // A later change is still seen, and switching off is not one.
    start(
        &mut c.env(&mut Fake {
            task: Some(disabled(&printed)),
            ..Fake::default()
        }),
        c.data(),
    )
    .unwrap();
    let edited = printed.replace("<Command>", "<Command>x");
    let mut fake = Fake {
        task: Some(edited),
        ..Fake::default()
    };
    assert!(start(&mut c.env(&mut fake), c.data()).is_err());
    uninstall(&mut c.env(&mut holding())).unwrap();
    assert!(!registered_path(c.data()).exists());
}

#[test]
fn an_owner_that_is_another_account_or_unreadable_refuses_the_start_too() {
    let c = installed_computer();
    let exe = c.spec.exe.with_file_name(WINDOWLESS);
    std::fs::write(&c.spec.exe, "").unwrap();
    for (owned_by, owner_unread) in [(Some(OTHER), false), (None, true)] {
        let mut fake = Fake {
            task: Some(c.installed()),
            owned_by,
            owner_unread,
            ..Fake::default()
        };
        assert!(may_run(&mut c.env(&mut fake), &exe, c.data()).is_err());
        assert!(install(&mut c.env(&mut fake), &c.spec, true).is_err());
        assert_eq!(fake.changes(), Vec::<String>::new());
    }
}

#[test]
fn unload_has_nothing_to_take_out_and_refuses_a_foreign_task() {
    let c = installed_computer();
    let mut fake = Fake {
        task: Some(c.installed()),
        ..Fake::default()
    };
    unload(&mut c.env(&mut fake), c.data()).unwrap();
    assert_eq!(fake.changes(), Vec::<String>::new());
    fake.task = Some("<Task/>".to_owned());
    assert!(unload(&mut c.env(&mut fake), c.data()).is_err());
}

#[test]
fn only_a_clear_yes_or_nothing_reads_as_switched_on() {
    let task = |settings: &str| format!("<Task><Settings>{settings}</Settings></Task>");
    for on in ["", "<Enabled>true</Enabled>", "<Enabled>1</Enabled>"] {
        assert!(enabled_in(&task(on)), "{on}");
    }
    for off in ["false", "0", "False", ""] {
        assert!(
            !enabled_in(&task(&format!("<Enabled>{off}</Enabled>"))),
            "{off:?}"
        );
    }
}

#[test]
fn program_files_is_closed_and_a_folder_in_the_drive_root_is_not() {
    let closed = |sddl: &str| {
        crate::neutral_path::sddl_writable_by_others(&without_installer_account(sddl), USER)
            .is_none()
    };
    let installer = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    // As a folder under Program Files has it.
    assert!(closed(&format!(
        "D:AI(A;ID;FA;;;{installer})(A;CIIOID;GA;;;{installer})(A;ID;FA;;;SY)(A;OICIIOID;GA;;;SY)(A;ID;FA;;;BA)(A;ID;0x1200a9;;;BU)(A;OICIIOID;GXGR;;;BU)(A;OICIIOID;GA;;;CO)"
    )));
    assert!(!closed("D:AI(A;OICIID;FA;;;BA)(A;OICIID;0x1301bf;;;AU)"));
    assert_eq!(
        plain_path(Path::new(r"\\?\C:\a\b.exe")),
        Path::new(r"C:\a\b.exe")
    );
    assert_eq!(
        plain_path(Path::new(r"\\?\UNC\host\b")),
        Path::new(r"\\?\UNC\host\b")
    );
}

#[test]
fn every_logged_event_is_written_at_once() {
    static SEEN: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    fn keep(line: &str) {
        SEEN.lock().unwrap().push(line.to_owned());
    }
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(|| LogLines::to(keep))
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        for (n, word) in ["one", "two", "three"].into_iter().enumerate() {
            tracing::warn!("{word}");
            let seen = SEEN.lock().unwrap();
            assert_eq!(seen.len(), n + 1, "{seen:?}");
            assert!(seen[n].ends_with(word), "{seen:?}");
        }
    });
}

#[test]
fn the_entry_point_takes_only_an_absolute_data_folder() {
    let dir = std::env::temp_dir().join("a b");
    let args = |a: &[&std::ffi::OsStr]| entry_data_dir(a.iter().map(|s| s.to_os_string()));
    let flag = std::ffi::OsStr::new("--data-dir");
    assert_eq!(args(&[flag, dir.as_os_str()]).unwrap(), dir);
    assert!(args(&[flag, "relative".as_ref()]).is_err());
    assert!(args(&[flag]).is_err());
    assert!(args(&["--config".as_ref(), dir.as_os_str()]).is_err());
    assert!(args(&[flag, dir.as_os_str(), "more".as_ref()]).is_err());
}

#[test]
fn the_entry_point_runs_again_until_it_is_asked_to_stop() {
    let mut answers = VecDeque::from([
        Err("relay".to_owned()),
        Ok(crate::daemon::Ended::Rotated),
        // C19: a reload runs again at once, with no wait.
        Ok(crate::daemon::Ended::Reload),
        Ok(crate::daemon::Ended::Stopped),
    ]);
    let mut waits = Vec::new();
    keep_running(
        || answers.pop_front().unwrap(),
        |d| waits.push(d.as_secs()),
        |_| {},
    );
    assert!(answers.is_empty());
    assert_eq!(waits, [u64::from(RESTART_DELAY_S); 2]);
}

fn app_note(c: &Computer) -> PathBuf {
    c.record().with_file_name("restart-after-update")
}

/// #1280 G10w-N8: the connector ended between the app's look and its stop:
/// the stop still counts, and the note stays for the start that follows.
#[test]
fn a_stop_that_finds_nothing_running_still_leaves_the_note() {
    let c = installed_computer();
    let mut fake = Fake {
        task: Some(c.installed()),
        running: [false].into_iter().collect(),
        ..Fake::default()
    };
    let done = stop_for_update(&mut c.env(&mut fake), c.data()).unwrap();
    assert_eq!(done, UpdateStop::Stopped);
    assert!(app_note(&c).exists());
}

/// An installed task whose connector the app stopped for an update.
fn stopped_for_an_update() -> Computer {
    let c = installed_computer();
    let mut fake = Fake {
        task: Some(c.installed()),
        running: [true, true, false].into_iter().collect(),
        takes_stop: true,
        ..Fake::default()
    };
    let done = stop_for_update(&mut c.env(&mut fake), c.data()).unwrap();
    assert_eq!(done, UpdateStop::Stopped);
    assert!(app_note(&c).exists());
    c
}

/// A connector that is not running until the task is run.
fn comes_up(task: String) -> Fake {
    Fake {
        task: Some(task),
        running: [false, false, false, false, false, true]
            .into_iter()
            .collect(),
        ..Fake::default()
    }
}

/// G10w-B1: the installer never reaches its `start` step. The app's next
/// start runs the task, switches nothing on, and only then drops the note.
#[test]
fn an_update_that_never_starts_it_again_is_made_good_at_the_apps_start() {
    for scenario in ["declined", "cancelled", "failed"] {
        let c = stopped_for_an_update();
        match scenario {
            // The permission prompt: no installer step runs at all.
            "declined" => {}
            // Cancelled after the installer's own stop.
            "cancelled" => drop(step(&c, InstallerStep::Stop, c.installed(), &[false])),
            // The installer's stop refuses: this account's program is still
            // in the way. (Another account's is G7b's own test.)
            _ => {
                let mut other = Fake {
                    task: Some(c.installed()),
                    programs: vec![Some(USER)],
                    ..Fake::default()
                };
                installer(&mut c.env(&mut other), InstallerStep::Stop).unwrap_err();
            }
        }
        assert!(app_note(&c).exists(), "{scenario}");
        let mut fake = comes_up(c.installed());
        let done = resume_left_by_update(&mut c.env(&mut fake), c.data()).unwrap();
        assert_eq!(done, Some(Resumed::Started), "{scenario}");
        assert_eq!(fake.changes(), ["/End", "/Run"], "{scenario}");
        assert!(!app_note(&c).exists(), "{scenario}");
    }
}

#[test]
fn the_apps_start_leaves_off_what_is_off_and_does_nothing_without_a_note() {
    let c = stopped_for_an_update();
    let mut fake = Fake {
        task: Some(disabled(&c.installed())),
        ..Fake::default()
    };
    let done = resume_left_by_update(&mut c.env(&mut fake), c.data()).unwrap();
    assert_eq!(done, Some(Resumed::SwitchedOff));
    assert_eq!(fake.changes(), Vec::<String>::new());
    assert!(!app_note(&c).exists());
    // No note: nothing is even asked.
    let mut fake = comes_up(c.installed());
    assert_eq!(
        resume_left_by_update(&mut c.env(&mut fake), c.data()).unwrap(),
        None
    );
    assert_eq!(fake.calls, Vec::<String>::new());
    // Already running (a sign-in came first): not stopped and run again.
    let c = stopped_for_an_update();
    let mut fake = Fake {
        task: Some(c.installed()),
        running: [true].into(),
        ..Fake::default()
    };
    assert_eq!(
        resume_left_by_update(&mut c.env(&mut fake), c.data()).unwrap(),
        None
    );
    assert_eq!(fake.changes(), Vec::<String>::new());
    assert!(!app_note(&c).exists());
}

/// The installer's `start` step takes the note while the app is looking at the
/// task, or its connector comes up: nothing is ended or run a second time.
#[test]
fn the_apps_start_gives_way_to_the_installers_start() {
    let c = stopped_for_an_update();
    let mut fake = Fake {
        task: Some(c.installed()),
        takes_on_query: Some(app_note(&c)),
        ..Fake::default()
    };
    let done = resume_left_by_update(&mut c.env(&mut fake), c.data()).unwrap();
    assert_eq!(done, None);
    assert_eq!(fake.changes(), Vec::<String>::new());
    let c = stopped_for_an_update();
    let mut fake = Fake {
        task: Some(c.installed()),
        running: [false, true].into_iter().collect(),
        ..Fake::default()
    };
    let done = resume_left_by_update(&mut c.env(&mut fake), c.data()).unwrap();
    assert_eq!(done, None);
    assert_eq!(fake.changes(), Vec::<String>::new());
    assert!(!app_note(&c).exists());
}

/// This account's program between two runs counts; another account's does not.
#[test]
fn sharing_is_not_called_off_while_the_program_may_start_it() {
    let c = installed_computer();
    for (programs, expected) in [
        (vec![], false),
        (vec![Some(USER)], true),
        (vec![Some("S-1-5-21-9-9-9-1009")], false),
    ] {
        let mut fake = Fake {
            programs,
            ..Fake::default()
        };
        let runs = runs_or_may_start(&mut c.env(&mut fake), c.data());
        assert_eq!(runs, expected);
    }
}

/// G10w2-N2: an installer start that does not work leaves the app's note.
#[test]
fn the_installers_start_keeps_the_note_until_it_has_worked() {
    let c = stopped_for_an_update();
    let mut fake = Fake {
        task: Some(c.installed()),
        fails: Some("/Run"),
        ..Fake::default()
    };
    installer(&mut c.env(&mut fake), InstallerStep::Start).unwrap_err();
    assert!(app_note(&c).exists());
    // Run accepted, but no connector comes up.
    let after = step(&c, InstallerStep::Start, c.installed(), &[false]);
    assert_eq!(after.changes(), ["/Run"]);
    assert!(app_note(&c).exists());
    step(&c, InstallerStep::Start, c.installed(), &[false, true]);
    assert!(!app_note(&c).exists());
}

/// G10w3-S1: what can be told without a folder.
#[test]
fn what_can_be_told_about_sharing_without_a_folder() {
    let c = installed_computer();
    let told = |mut fake: Fake| may_be_sharing(&mut c.env(&mut fake));
    let task = Some(c.installed());
    assert_eq!(
        told(Fake {
            task,
            ..Fake::default()
        }),
        MayShare::Yes
    );
    assert_eq!(told(Fake::default()), MayShare::No);
    let running = Fake {
        programs: vec![Some(USER)],
        ..Fake::default()
    };
    assert_eq!(told(running), MayShare::Yes);
    let broken = Fake {
        query_broken: true,
        ..Fake::default()
    };
    assert_eq!(told(broken), MayShare::Unknown);
    // G10w4-S2: a list that cannot be read never hides this account's own
    // running program.
    let broken_but_running = Fake {
        query_broken: true,
        programs: vec![Some(USER)],
        ..Fake::default()
    };
    assert_eq!(told(broken_but_running), MayShare::Yes);
    let nobody = Fake {
        account: Some("not an account"),
        ..Fake::default()
    };
    assert_eq!(told(nobody), MayShare::Unknown);
}

/// The note stays while a later try may succeed.
#[test]
fn the_note_stays_while_the_outcome_is_not_good() {
    let c = stopped_for_an_update();
    // Run, but no connector seen.
    let mut fake = Fake {
        task: Some(c.installed()),
        ..Fake::default()
    };
    resume_left_by_update(&mut c.env(&mut fake), c.data()).unwrap_err();
    assert!(app_note(&c).exists());
    // A changed task is refused, said once and not asked again.
    let changed = c.installed().replace("LeastPrivilege", "HighestAvailable");
    let mut fake = Fake {
        task: Some(changed),
        ..Fake::default()
    };
    resume_left_by_update(&mut c.env(&mut fake), c.data()).unwrap_err();
    assert!(!app_note(&c).exists());
    // No task: nothing to bring back.
    let c = stopped_for_an_update();
    let mut fake = Fake::default();
    assert_eq!(
        resume_left_by_update(&mut c.env(&mut fake), c.data()).unwrap(),
        None
    );
    assert!(!app_note(&c).exists());
}

/// What the person (or an uninstall) does afterwards drops the note.
#[test]
fn a_later_action_drops_the_apps_note() {
    type Act = fn(&mut Env<'_, Fake>, &Path);
    let acts: [(&str, Act); 4] = [
        ("stop", |e, d| {
            stop(e, d).unwrap();
        }),
        ("disable", |e, d| {
            disable(e, d).unwrap();
        }),
        ("remove", |e, _| {
            installer(e, InstallerStep::Remove).unwrap();
        }),
        ("fresh", |e, _| {
            installer(e, InstallerStep::Fresh).unwrap();
        }),
    ];
    for (name, act) in acts {
        let c = stopped_for_an_update();
        let mut fake = Fake {
            task: Some(c.installed()),
            ..Fake::default()
        };
        act(&mut c.env(&mut fake), c.data());
        assert!(!app_note(&c).exists(), "{name}");
    }
}

#[test]
fn a_note_that_cannot_be_saved_stops_nothing() {
    let c = installed_computer();
    std::fs::create_dir_all(app_note(&c)).unwrap();
    let mut fake = Fake {
        task: Some(c.installed()),
        running: [true].into(),
        ..Fake::default()
    };
    let done = stop_for_update(&mut c.env(&mut fake), c.data()).unwrap();
    assert_eq!(done, UpdateStop::NoteNotSaved);
    assert_eq!(fake.changes(), Vec::<String>::new());
    assert_eq!(fake.stops_asked, 0);
}

#[test]
fn only_windows_stops_for_an_update_this_way() {
    let c = installed_computer();
    let mut fake = Fake::default();
    let mut env = c.env(&mut fake);
    env.platform = Platform::Launchd;
    assert_eq!(
        stop_for_update_anywhere(&mut env, c.data())
            .unwrap_err()
            .code,
        Code::UnsupportedOs
    );
    assert_eq!(resume_left_by_update(&mut env, c.data()).unwrap(), None);
    assert_eq!(sign_in_task_name(&mut env), None);
}

/// G7d-S1: the real `real_path`, on Windows only. Compared with its own
/// answer for the direct name, so the machine's spelling does not matter.
#[cfg(windows)]
#[test]
fn the_default_real_path_follows_a_junction() {
    let base = tempfile::tempdir().unwrap();
    let real = base.path().join("real");
    std::fs::create_dir(&real).unwrap();
    std::fs::write(real.join(WINDOWLESS), "").unwrap();
    let link = base.path().join("link");
    // A junction needs no special right, unlike a symbolic link.
    let made = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&link)
        .arg(&real)
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
    let through = SystemRunner.real_path(&link.join(WINDOWLESS));
    assert_eq!(through, SystemRunner.real_path(&real.join(WINDOWLESS)));
}

/// #1222 R3-N4: a task listed under the name in another case is there (never
/// "no task"), and a record left behind does not let an uninstall act on a
/// task that names another folder, inside the profile too.
#[test]
fn another_case_and_a_stale_record_change_nothing() {
    let c = installed_computer();
    let mut fake = Fake {
        listed_in_capitals: true,
        ..Fake::default()
    };
    let err = resume(&mut c.env(&mut fake), c.data()).unwrap_err();
    assert_eq!(err.code, Code::ManagerFailed, "{err:?}");
    assert_eq!(fake.changes(), Vec::<String>::new());

    let mut other = spec_in(r"C:\other");
    other.exe = c.spec.exe.clone();
    other.data_dir = c.base.path().join("home").join("other data");
    let mut fake = Fake {
        task: Some(ours_xml(&other)),
        ..Fake::default()
    };
    let err = uninstall(&mut c.env(&mut fake)).unwrap_err();
    assert_eq!(err.code, Code::UnitOtherDataDir, "{err:?}");
    assert_eq!(fake.changes(), Vec::<String>::new());
}

/// #1278: the stop before an update is not held up by a program of another
/// account, or one whose account cannot be read.
#[test]
fn another_accounts_program_never_holds_up_the_stop_for_an_update() {
    for programs in [vec![None], vec![Some(OTHER)]] {
        // Its own computer, so the note seen below is this round's.
        let c = installed_computer();
        let mut fake = Fake {
            task: Some(c.installed()),
            programs,
            ..Fake::default()
        };
        let done = stop_for_update(&mut c.env(&mut fake), c.data()).unwrap();
        assert_eq!(done, UpdateStop::Stopped);
        assert_eq!(fake.changes(), ["/End"]);
        assert!(app_note(&c).exists());
    }
}

#[test]
fn only_a_whole_installer_entry_is_dropped() {
    let installer = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    let sddl = format!("D:AI(A;ID;FA;;;SY)(A;ID;FA;;;{installer})");
    assert_eq!(without_installer_account(&sddl), "D:AI(A;ID;FA;;;SY)");
    // The account field is compared trimmed, as the reader compares it.
    let sddl = format!("D:AI(A;ID;FA;;;SY)(A;ID;FA;;; {installer} )");
    assert_eq!(without_installer_account(&sddl), "D:AI(A;ID;FA;;;SY)");
    // An entry that only mentions the installer account (here as a seventh
    // field, after the Users group) is kept, and the reader refuses it.
    let sddl = format!("D:AI(A;ID;FA;;;SY)(A;;FA;;;BU;{installer})");
    let kept = without_installer_account(&sddl);
    assert_eq!(kept, sddl);
    assert!(crate::neutral_path::sddl_writable_by_others(&kept, USER).is_some());
}

/// #1319 (Sam's choice, 10 Dec 2026): the installer registers no task. With
/// sharing set up before (a record, no task) or never, no step of it makes
/// one; the first "Turn on" in each account does.
#[test]
fn no_installer_step_registers_a_task() {
    let set_up = installed_computer();
    for c in [&set_up, &Computer::new()] {
        for s in [
            InstallerStep::Stop,
            InstallerStep::Fresh,
            InstallerStep::Start,
            InstallerStep::Remove,
        ] {
            let mut fake = Fake::default();
            let _ = installer(&mut c.env(&mut fake), s);
            assert!(
                !fake.calls.iter().any(|call| call.starts_with("/Create")),
                "{s:?}: {:?}",
                fake.calls
            );
        }
    }
    // With a task there and the note that asks for a start, every step
    // works on that task (the start runs it) and still makes none.
    for s in [
        InstallerStep::Stop,
        InstallerStep::Fresh,
        InstallerStep::Start,
        InstallerStep::Remove,
    ] {
        let c = installed_computer();
        std::fs::write(restart_note(&c.record()), "").unwrap();
        let fake = step(&c, s, c.installed(), &[false]);
        assert!(
            !fake.calls.iter().any(|call| call.starts_with("/Create")),
            "{s:?}: {:?}",
            fake.calls
        );
        if s == InstallerStep::Start {
            assert_eq!(fake.changes(), ["/Run"]);
        }
    }
}
/// #1318: Task Scheduler refused the uninstaller the switch-off (a change)
/// and the removal stopped there, leaving the task, its record and the
/// folder. The removal goes on to the delete, which is what removes it.
#[test]
fn the_uninstaller_removes_a_task_it_may_not_switch_off() {
    let c = installed_computer();
    let mut fake = Fake {
        task: Some(c.installed()),
        fails: Some("/Change"),
        ..Fake::default()
    };
    installer(&mut c.env(&mut fake), InstallerStep::Remove).unwrap();
    assert_eq!(fake.changes(), ["/DISABLE", "/End", "/Delete"]);
    assert!(!c.record().exists() && !definition_path(c.data()).exists());
    assert!(!registered_path(c.data()).exists());
    // The command line's removal does the same.
    let c = installed_computer();
    let mut fake = Fake {
        task: Some(c.installed()),
        fails: Some("/Change"),
        ..Fake::default()
    };
    uninstall(&mut c.env(&mut fake)).unwrap();
    assert_eq!(fake.changes(), ["/DISABLE", "/End", "/Delete"]);
    assert!(!c.record().exists());
}

/// A refused delete is a failure: the record stays for a later run, and the
/// uninstaller has words for it, which never show the account id.
#[test]
fn a_task_that_cannot_be_deleted_keeps_its_record_and_is_told() {
    let c = installed_computer();
    let mut fake = Fake {
        task: Some(c.installed()),
        fails: Some("/Delete"),
        ..Fake::default()
    };
    let e = installer(&mut c.env(&mut fake), InstallerStep::Remove).unwrap_err();
    assert_eq!(e.code, Code::ManagerFailed);
    assert!(e.message.contains("delete"), "{}", e.message);
    assert!(c.record().exists() && definition_path(c.data()).exists());
    let left = task_left(&mut c.env(&mut fake));
    assert_eq!(left, Left::Own);
    let log = c.record().with_file_name("installer.log");
    let words = remove_warning(&e, left, Some("PC\\ada"), &log).unwrap();
    assert!(
        words.contains("could not remove its sign-in task"),
        "{words}"
    );
    assert!(words.contains("taskschd.msc"));
    assert!(words.contains(super::windows::TASK_NAME));
    // Only the person's own entry, told apart by the account as Task
    // Scheduler shows it, which no language changes and no two accounts
    // share; never by Task Scheduler's own (translated) words.
    assert!(words.contains("names your account, PC\\ada"), "{words}");
    assert!(words.contains("Delete only that entry"), "{words}");
    for translated in [
        "At log on of",
        "Triggers",
        "Task Scheduler Library",
        "Task Scheduler",
    ] {
        assert!(!words.contains(translated), "{translated}: {words}");
    }
    // No comma splice: each fact is its own sentence.
    assert!(!words.contains(", but it stays listed"), "{words}");
    assert!(words.contains(&log.display().to_string()));
    assert!(words.contains("batonly-provider"));
    assert!(!words.contains("S-1-"), "{words}");
    // With no account name, the account signed in now.
    let unnamed = remove_warning(&e, left, None, &log).unwrap();
    assert!(unnamed.contains("names the account you are signed in with now"));
    // A task Batonly did not write is not Batonly's to remove.
    let foreign = ServiceError::new(Code::UnitForeign, serde_json::json!({}), String::new());
    assert_eq!(remove_warning(&foreign, Left::Own, None, &log), None);
    // A task seen to be gone is not reported left, whatever failed after it.
    assert_eq!(remove_warning(&e, Left::Gone, None, &log), None);
    let mut gone = Fake::default();
    assert_eq!(task_left(&mut c.env(&mut gone)), Left::Gone);
    // A task not confirmed as this profile's: the box, but no name from
    // this process's surroundings, which might be another account's.
    let unsure = remove_warning(&e, Left::Unsure, Some("PC\\ada"), &log).unwrap();
    assert!(!unsure.contains("PC\\ada"), "{unsure}");
    assert!(unsure.contains("names the account you are signed in with now"));
    let mut other_folder = Fake {
        task: Some(task_xml(&spec_in(r"C:\elsewhere"), Path::new(EXE), USER)),
        ..Fake::default()
    };
    assert_eq!(task_left(&mut c.env(&mut other_folder)), Left::Unsure);
    // One that cannot be read may be there.
    let mut unread = Fake {
        query_broken: true,
        ..Fake::default()
    };
    assert_eq!(task_left(&mut c.env(&mut unread)), Left::Unsure);
    // A delete refused and then a look that fails keeps the delete's reason.
    let c = installed_computer();
    let mut fake = Fake {
        task: Some(c.installed()),
        fails: Some("/Delete"),
        broken_after_end: true,
        ..Fake::default()
    };
    let e = installer(&mut c.env(&mut fake), InstallerStep::Remove).unwrap_err();
    assert!(e.message.contains("delete"), "{}", e.message);
    assert!(c.record().exists());
}

/// A refused switch-off with a connector that will not stop: nothing is
/// deleted and the record stays.
#[test]
fn a_refused_switch_off_and_a_connector_that_stays_remove_nothing() {
    let c = installed_computer();
    let mut fake = Fake {
        task: Some(c.installed()),
        fails: Some("/Change"),
        running: [true].into(),
        ..Fake::default()
    };
    assert!(installer(&mut c.env(&mut fake), InstallerStep::Remove).is_err());
    assert!(!fake.changes().contains(&"/Delete".to_owned()));
    assert!(c.record().exists() && definition_path(c.data()).exists());
}

/// A delete that answers with a failure while the task is gone (another
/// removal got there first) is a removal: "not there" is done.
#[test]
fn a_task_gone_by_the_delete_is_removed() {
    let c = installed_computer();
    let mut fake = Fake {
        task: Some(c.installed()),
        fails: Some("/Delete"),
        gone_on_delete: true,
        ..Fake::default()
    };
    installer(&mut c.env(&mut fake), InstallerStep::Remove).unwrap();
    assert!(!c.record().exists() && !definition_path(c.data()).exists());
}

/// #1318 item 3: what an uninstall left behind is a task whose program is
/// missing (the files are installed after this step). A new installation
/// still switches it off.
#[test]
fn a_new_installation_switches_off_a_task_whose_program_is_missing() {
    let c = installed_computer();
    let task = c.installed();
    std::fs::remove_file(c.spec.exe.with_file_name(WINDOWLESS)).unwrap();
    let fake = step(&c, InstallerStep::Fresh, task, &[false]);
    assert_eq!(fake.changes(), ["/DISABLE", "/End"]);
    assert!(c.record().exists());
}

/// The account as Task Scheduler shows it, from the two names; nothing for
/// a part that is missing or could not be an account's.
#[test]
fn the_account_is_named_as_task_scheduler_shows_it() {
    assert_eq!(
        account_label(Some("PC"), Some("Zoë Q")).as_deref(),
        Some("PC\\Zoë Q")
    );
    // The Windows CI runner's account, with a space in each part.
    assert_eq!(
        account_label(Some("NT AUTHORITY"), Some("NETWORK SERVICE")).as_deref(),
        Some("NT AUTHORITY\\NETWORK SERVICE")
    );
    for (d, n) in [
        (None, Some("ada")),
        (Some("PC"), None),
        (Some(""), Some("ada")),
        (Some("PC"), Some("a\nb")),
        (Some("PC"), Some("a\\b")),
        (Some("P\"C"), Some("ada")),
    ] {
        assert_eq!(account_label(d, n), None, "{d:?} {n:?}");
    }
}

/// An account name is as long as Windows allows (256 UTF-16 characters)
/// whatever its letters: a non-ASCII name at the limit (two bytes each in
/// UTF-8) is named, one character more is not.
#[test]
fn an_account_name_is_measured_in_windows_characters() {
    let at_limit = "é".repeat(256);
    assert_eq!(
        account_label(Some("PC"), Some(&at_limit)),
        Some(format!("PC\\{at_limit}"))
    );
    let over = "é".repeat(257);
    assert_eq!(account_label(Some("PC"), Some(&over)), None);
    // A character outside the basic plane counts two, as in UTF-16.
    let wide = "𝒜".repeat(128);
    assert!(account_label(Some("PC"), Some(&wide)).is_some());
    let wider = "𝒜".repeat(129);
    assert_eq!(account_label(Some("PC"), Some(&wider)), None);
}

/// The installer step names the account only from the process token,
/// never from environment variables, which an elevated uninstall may give
/// another account's names (#1318 round 3). Shown by behaviour, wherever
/// the code lives: the test program runs this test again as a child whose
/// account variables are invented, and the box it makes, through the
/// step's own path ([`installer_box`], with a fake Task Scheduler that
/// refuses the delete), names the same account as here and none of the
/// invented values.
#[cfg(windows)]
#[test]
fn the_box_names_the_token_account_whatever_the_environment_says() {
    const CHILD: &str = "BATONLY_TEST_BOX_CHILD";
    const MARK: &str = "box-words:";
    const INVENTED: &str = "Qz7Invented";
    let c = installed_computer();
    let mut fake = Fake {
        task: Some(c.installed()),
        fails: Some("/Delete"),
        ..Fake::default()
    };
    let e = installer(&mut c.env(&mut fake), InstallerStep::Remove).unwrap_err();
    let log = c.record().with_file_name("installer.log");
    let words = installer_box(InstallerStep::Remove, &e, &mut c.env(&mut fake), &log).unwrap();
    if std::env::var_os(CHILD).is_some() {
        println!("{MARK}{}", words.replace('\n', " "));
        return;
    }
    let me = super::windows::token_account().expect("this process's account is looked up");
    assert!(
        words.contains(&format!("names your account, {me}")),
        "{words}"
    );
    let invented = [
        ("USERNAME", format!("{INVENTED}Name")),
        ("USERDOMAIN", format!("{INVENTED}Domain")),
        ("USERDNSDOMAIN", format!("{INVENTED}.example")),
        ("USERDOMAIN_ROAMINGPROFILE", format!("{INVENTED}Roaming")),
        ("USERPROFILE", format!(r"C:\{INVENTED}\Profile")),
        ("HOMEDRIVE", "Q:".to_owned()),
        ("HOMEPATH", format!(r"\{INVENTED}Home")),
        ("APPDATA", format!(r"C:\{INVENTED}\Roaming")),
        ("LOCALAPPDATA", format!(r"C:\{INVENTED}\Local")),
        ("COMPUTERNAME", format!("{INVENTED}PC").to_uppercase()),
        ("LOGONSERVER", format!(r"\\{INVENTED}Server")),
    ];
    // A scrubbed environment: only the invented values, the temporary
    // folder the fake computer is made in, and `SystemRoot`, which Windows
    // itself needs to look an account up.
    let mut child = std::process::Command::new(std::env::current_exe().unwrap());
    child.env_clear();
    for keep in ["SystemRoot", "TMP", "TEMP"] {
        if let Some(v) = std::env::var_os(keep) {
            child.env(keep, v);
        }
    }
    for (k, v) in &invented {
        child.env(k, v);
    }
    child.env(CHILD, "1").args([
        "service::tests_windows::the_box_names_the_token_account_whatever_the_environment_says",
        "--exact",
        "--nocapture",
        "--test-threads=1",
    ]);
    let out = child.output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let theirs = stdout
        .lines()
        // With one thread the harness prints "test <name> ... " with no
        // newline before the test runs: the mark comes mid-line.
        .find_map(|l| l.split_once(MARK).map(|(_, words)| words))
        .unwrap_or_else(|| panic!("the child ran the test: {stdout}"));
    assert!(
        theirs.contains(&format!("names your account, {me}")),
        "{theirs}"
    );
    assert!(
        !theirs.to_uppercase().contains(&INVENTED.to_uppercase()),
        "{theirs}"
    );
}

/// #1362: the installed program's real files, the whole way "Keep sharing"
/// reads them: the bytes as text, whole, the `D:` line, without the installer
/// account, and judged. Each part was tested alone before; together they
/// refused every real file.
#[test]
fn the_installed_programs_real_files_pass_the_whole_way() {
    use crate::neutral_path::icacls_fixtures::{self as fx, Captured};
    use crate::neutral_path::{icacls_saved_dacl, sddl_writable_by_others};
    let judged = |bytes: &[u8]| -> Result<(), String> {
        let line = icacls_saved_dacl(bytes).map_err(str::to_owned)?;
        sddl_writable_by_others(&without_installer_account(&line), fx::ME).map_or(Ok(()), Err)
    };
    for f in [&fx::PROGRAM_FOLDER, &fx::PROGRAM] {
        for with_mark in [false, true] {
            assert_eq!(judged(&f.bytes(with_mark)), Ok(()), "{}", f.name);
        }
        // Cut short anywhere: refused.
        let bytes = f.bytes(false);
        for cut in 0..bytes.len() {
            assert!(judged(&bytes[..cut]).is_err(), "{} cut at {cut}", f.name);
        }
    }
    // The same folder open to Users is refused, the same way.
    let open = Captured {
        name: "Batonly",
        dacl: "D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;OICIID;0x1301bf;;;BU)",
        size: None,
    };
    assert!(
        judged(&open.bytes(false))
            .unwrap_err()
            .contains("BU may write there")
    );
}

/// #1362 and #1313: the real `icacls`, through the real `folder_closed` that
/// "Keep sharing" calls. A folder and a program closed to this account,
/// SYSTEM and Administrators pass; the same folder opened to Users is
/// refused; `C:\Program Files` is read and judged. A failure prints the
/// bytes `icacls /save` wrote.
#[cfg(windows)]
#[test]
fn the_real_icacls_files_are_read_and_judged() {
    use std::process::Command;
    let icacls = |args: &[&std::ffi::OsStr]| {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        let out = Command::new(Path::new(&root).join(r"System32\icacls.exe"))
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "icacls {args:?}: {out:?}");
    };
    // What `icacls /save` wrote for `path`, as bytes, for a failure message.
    let saved = |path: &Path, scratch: &Path| {
        let file = scratch.join("shown.acl");
        let _ = std::fs::remove_file(&file);
        icacls(&[path.as_os_str(), "/save".as_ref(), file.as_os_str()]);
        let bytes = std::fs::read(&file).unwrap_or_default();
        let hex: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
        format!("{} bytes: {}", bytes.len(), hex.join(" "))
    };
    let mut runner = SystemRunner;
    let me = runner.user().unwrap();
    // The built-in Administrator (SID ends in -500), as on GitHub hosted
    // Windows: icacls writes LA for it, which `is_me` never matches on
    // purpose (#1362), so a folder closed to this account is refused here.
    // Skip with a note; self-hosted machines still run it.
    if me.ends_with("-500") {
        eprintln!(
            "skipped: this account is the built-in Administrator (SID ends in -500); \
             icacls writes LA for it, which is never treated as this account (#1362)"
        );
        return;
    }
    let base = tempfile::tempdir().unwrap();
    let scratch = base.path().join("scratch");
    std::fs::create_dir(&scratch).unwrap();
    let folder = base.path().join("Batonly");
    std::fs::create_dir(&folder).unwrap();
    // Closed: no inherited entries, only this account, SYSTEM and
    // Administrators; the program made after, so it inherits that.
    icacls(&[
        folder.as_os_str(),
        "/inheritance:r".as_ref(),
        "/grant:r".as_ref(),
        "*S-1-5-18:(OI)(CI)F".as_ref(),
        "*S-1-5-32-544:(OI)(CI)F".as_ref(),
        format!("*{me}:(OI)(CI)F").as_ref(),
    ]);
    let exe = folder.join(WINDOWLESS);
    std::fs::write(&exe, b"not a program").unwrap();
    for path in [&folder, &exe] {
        assert_eq!(
            runner.folder_closed(path, &scratch),
            Ok(()),
            "{}: {}",
            path.display(),
            saved(path.as_path(), &scratch)
        );
    }
    // Opened to Users: refused for that, the folder and the program in it.
    icacls(&[
        folder.as_os_str(),
        "/grant".as_ref(),
        "*S-1-5-32-545:(OI)(CI)M".as_ref(),
    ]);
    for path in [&folder, &exe] {
        let why = runner.folder_closed(path, &scratch).unwrap_err();
        assert!(
            why.contains("BU may write there"),
            "{}: {why}: {}",
            path.display(),
            saved(path.as_path(), &scratch)
        );
    }
    // Program Files: read whole, and closed once its installer account is
    // set aside, as the folder of an installed program is.
    let program_files = std::env::var_os("ProgramFiles")
        .map_or_else(|| PathBuf::from(r"C:\Program Files"), PathBuf::from);
    assert_eq!(
        runner.folder_closed(&program_files, &scratch),
        Ok(()),
        "{}",
        saved(program_files.as_path(), &scratch)
    );
}
