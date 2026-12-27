//! "Remove key" and a key save while sharing is on and can't start again
//! (#1641 review): the answer is never a plain `{removed: true}`.

use std::path::Path;

use batonly_connector::service::{NotInstalledReason, SetupState, UnitProblem};
use serde_json::json;

use super::{Kept, KeptAfter, Restart, mark, sharing_started, still_kept};
use crate::connector_service::{State, startable};

/// The states `connector_service::restart` refuses through `startable`
/// before it acts: no service manager (Windows), no service of ours (a
/// connector run by hand reports running), an unsafe unit, a changed one.
fn refused() -> Vec<(SetupState, &'static str)> {
    vec![
        (SetupState::NoService, "service_unsupported_os"),
        (
            SetupState::NotInstalled {
                reason: NotInstalledReason::Absent,
            },
            "service_not_installed",
        ),
        (
            SetupState::Installed {
                running: true,
                unit_problem: Some(UnitProblem::Unsafe("world_writable".to_owned())),
            },
            "service_unit_unsafe",
        ),
        (
            SetupState::Installed {
                running: true,
                unit_problem: Some(UnitProblem::Changed),
            },
            "service_unit_changed",
        ),
    ]
}

#[test]
fn ai_key_remove_says_when_sharing_could_not_start_again() {
    for (st, want) in refused() {
        let restart = Restart::of(startable(&st, Path::new("/u/ai.batonly.connector.plist")));
        assert_eq!(restart, Restart::Failed(want.to_owned()), "{st:?}");
        let mut removed = json!({"removed": true});
        restart.add_to(&mut removed);
        assert_eq!(
            removed,
            json!({"removed": true, "restarted": false, "restartCode": want}),
            "{st:?}"
        );
        assert_ne!(removed, json!({"removed": true}));
        // A Change save goes the same way.
        let mut saved = json!({"saved": true});
        restart.add_to(&mut saved);
        assert_eq!(saved["restarted"], json!(false), "{st:?}");
    }
}

#[test]
fn ai_key_remove_is_plain_when_sharing_restarted_or_was_off() {
    let ok = SetupState::Installed {
        running: true,
        unit_problem: None,
    };
    assert_eq!(Restart::of(startable(&ok, Path::new("/u"))), Restart::Done);
    for restart in [Restart::Done, Restart::NotOn] {
        let mut removed = json!({"removed": true});
        restart.add_to(&mut removed);
        assert_eq!(removed, json!({"removed": true}));
    }
}

/// Dee's line stays while the run that kept the old key may still run, and
/// goes once sharing is off or started again (a new `boot`): no press.
#[test]
fn ai_key_kept_line_goes_once_sharing_is_off_or_restarted() {
    let running = State::Running {
        restart_needed: false,
        unit_problem: None,
        paused: None,
    };
    // The same run.
    assert!(still_kept(Some("b1"), &running, Some("b1")));
    // Started again (by the owner, off then on).
    assert!(!still_kept(Some("b1"), &running, Some("b2")));
    // Not known now: kept.
    assert!(still_kept(Some("b1"), &running, None));
    assert!(still_kept(None, &running, Some("b2")));
    // On its way, or its socket not reached: kept.
    for st in [State::Starting, State::NeedsRestart, State::ConnectFailed] {
        assert!(still_kept(Some("b1"), &st, None), "{st:?}");
    }
    // Off, or gone: the line goes.
    for st in [
        State::InstalledStopped {
            unit_problem: None,
            last_exit: None,
        },
        State::Disabled { unit_problem: None },
        State::NotSetUp,
        State::NoService,
        State::NotInstalled {
            reason: NotInstalledReason::Absent,
        },
    ] {
        assert!(!still_kept(Some("b1"), &st, None), "{st:?}");
    }
}

/// A failed restart names the run that held the key before it, read before
/// the restart: one that timed out (`service_call_timeout`) and finished in
/// the background is a new run, and the line goes.
#[test]
fn ai_key_a_failed_restart_marks_the_run_from_before() {
    let mut k = None;
    let timeout = Restart::Failed("service_call_timeout".to_owned());
    mark(
        &mut k,
        &timeout,
        Some(KeptAfter::Changed),
        Some("old".to_owned()),
    );
    assert_eq!(
        k,
        Some(Kept {
            after: KeptAfter::Changed,
            boot: Some("old".to_owned())
        })
    );
    let running = State::Running {
        restart_needed: false,
        unit_problem: None,
        paused: None,
    };
    let kept_boot = k.as_ref().and_then(|m| m.boot.as_deref());
    assert!(!still_kept(kept_boot, &running, Some("new")));
    assert!(still_kept(kept_boot, &running, Some("old")));
    // No removal or change asked for a line: none.
    let mut none = None;
    mark(&mut none, &timeout, None, Some("old".to_owned()));
    assert_eq!(none, None);
}

/// A restart that works takes the mark away, a boot-less one too; and so
/// does sharing started, restarted or installed from the app, but not a
/// start that found it already running.
#[test]
fn ai_key_a_restart_that_works_takes_the_line_away() {
    for boot in [None, Some("old".to_owned())] {
        let mut k = Some(Kept {
            after: KeptAfter::Removed,
            boot,
        });
        mark(&mut k, &Restart::Done, Some(KeptAfter::Changed), None);
        assert_eq!(k, None);
    }
    let mut k = Some(Kept {
        after: KeptAfter::Removed,
        boot: None,
    });
    mark(&mut k, &Restart::NotOn, Some(KeptAfter::Changed), None);
    assert!(k.is_some(), "nothing was restarted");

    let set = || {
        *super::kept() = Some(Kept {
            after: KeptAfter::Removed,
            boot: None,
        });
    };
    let answer = |action: &str| -> Result<serde_json::Map<String, serde_json::Value>, ()> {
        Ok(json!({"action": action}).as_object().unwrap().clone())
    };
    for action in ["started", "enabled", "restarted", "installed"] {
        set();
        sharing_started(&answer(action));
        assert_eq!(*super::kept(), None, "{action}");
    }
    set();
    sharing_started(&answer("already_running"));
    assert!(super::kept().is_some());
    sharing_started::<()>(&Err(()));
    assert!(super::kept().is_some());
    *super::kept() = None;
}
