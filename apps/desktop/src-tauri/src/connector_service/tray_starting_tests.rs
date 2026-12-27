//! C106 (#1853, Petra's Must; Tess, Windows, 1909 MSI, 17 Dec): 12 s after
//! a restart the tray said "Sharing isn't working" while the window said
//! "Sharing is starting". The sign-in task runs but its socket does not
//! answer yet (`connect_failed`): the tray says the tray's own "Sharing is
//! starting" for at most the start watch, as the window does. With no task
//! running, `connect_failed` is not a start.

use std::time::{Duration, Instant};

use super::*;

fn at(state: State, running: bool) -> ConnectorState {
    ConnectorState {
        setup: Some(SetupState::Installed {
            running,
            unit_problem: None,
        }),
        ..ConnectorState::bare(state)
    }
}

fn said(st: &ConnectorState, up: Option<Duration>) -> Option<Sharing> {
    tray_line_after(st, up).map(|l| l.sharing)
}

#[test]
fn a_task_that_runs_with_its_socket_not_up_yet_is_starting() {
    let st = at(State::ConnectFailed, true);
    assert!(socket_not_up_yet(&st));
    assert_eq!(said(&st, Some(Duration::ZERO)), Some(Sharing::Starting));
    assert_eq!(
        said(
            &st,
            Some(START_WATCH.saturating_sub(Duration::from_secs(1)))
        ),
        Some(Sharing::Starting)
    );
    // Past the start watch: the start may have failed.
    assert_eq!(said(&st, Some(START_WATCH)), Some(Sharing::CantTell));
    // Never on, and the tray still offers to turn it off.
    assert!(tray_line_after(&st, Some(Duration::ZERO)).is_some_and(|l| l.can_turn_off));
}

#[test]
fn with_no_task_running_it_is_not_a_start() {
    let st = at(State::ConnectFailed, false);
    assert!(!socket_not_up_yet(&st));
    let mut since = None;
    let up = not_up_for(&st, Instant::now(), &mut since);
    assert_eq!(up, None);
    assert_eq!(said(&st, up), Some(Sharing::CantTell));
    // And `tray_line` (no clock) is unchanged.
    assert_eq!(
        tray_line(&at(State::ConnectFailed, true)).map(|l| l.sharing),
        Some(Sharing::CantTell)
    );
}

#[test]
fn the_clock_runs_over_reads_in_a_row_and_any_other_state_resets_it() {
    let not_up = at(State::ConnectFailed, true);
    let t0 = Instant::now();
    let mut since = None;
    assert_eq!(not_up_for(&not_up, t0, &mut since), Some(Duration::ZERO));
    let later = t0 + Duration::from_secs(90);
    assert_eq!(
        not_up_for(&not_up, later, &mut since),
        Some(Duration::from_secs(90))
    );
    // Another state (here: running) ends the run; the next start counts anew.
    let running = at(
        State::Running {
            restart_needed: false,
            unit_problem: None,
            paused: None,
        },
        true,
    );
    assert_eq!(not_up_for(&running, later, &mut since), None);
    assert_eq!(since, None);
    let much_later = later + START_WATCH * 2;
    assert_eq!(
        not_up_for(&not_up, much_later, &mut since),
        Some(Duration::ZERO)
    );
}
