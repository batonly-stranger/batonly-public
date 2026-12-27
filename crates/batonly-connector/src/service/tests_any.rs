//! Tests that build on every system, Windows included (#387 (d)).

use super::*;

#[test]
fn log_tail_reads_and_escapes_on_any_system() {
    let data = tempfile::tempdir().unwrap();
    assert_eq!(log_tail(data.path(), 5).unwrap(), Vec::<String>::new());
    let log = log_path(data.path());
    std::fs::create_dir_all(log.parent().unwrap()).unwrap();
    std::fs::write(&log, "a\nb \u{1b}[1m\nc\n").unwrap();
    assert_eq!(log_tail(data.path(), 2).unwrap(), ["b \\u{1b}[1m", "c"]);
}

/// Windows has the sign-in task: set up and no task is `NotInstalled`.
/// The runner is a stand-in: the real `schtasks` is not run here.
#[cfg(windows)]
#[test]
fn setup_state_on_windows_asks_the_task_scheduler() {
    struct NoTask;
    impl Runner for NoTask {
        fn run(&mut self, cmd: &Cmd) -> Result<CmdOutput, String> {
            // The query by name fails; the list of all tasks works and
            // does not name it.
            Ok(CmdOutput {
                ok: cmd.args.iter().any(|a| a == "/FO"),
                text: String::new(),
            })
        }
    }
    let home = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let state = |runner: &mut NoTask| {
        setup_state_with(data.path(), Platform::current(), home.path(), None, runner).unwrap()
    };
    assert_eq!(state(&mut NoTask), SetupState::NotSetUp);
    let c = daemon::config_path(data.path());
    std::fs::create_dir_all(c.parent().unwrap()).unwrap();
    std::fs::write(&c, "").unwrap();
    assert_eq!(
        state(&mut NoTask),
        SetupState::NotInstalled {
            reason: NotInstalledReason::Absent
        }
    );
}

/// #1598: the service manager (`launchctl`, `systemctl`, `loginctl`,
/// `schtasks`) is started without B's Mode 1 model key's variables.
#[test]
fn the_service_manager_gets_no_model_key() {
    crate::starter::model_key_check::assert_scrubbed(|| {
        manager_command(Path::new("service-manager"))
    });
}
