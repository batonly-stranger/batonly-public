//! C94 (#1802): a running service whose copies for friends wait for OpenClaw says so in its state; once they are in
//! use, and for a running service with no problem, it says nothing.

use super::*;

fn state(state: State) -> ConnectorState {
    ConnectorState::bare(state)
}

fn running() -> State {
    State::Running {
        restart_needed: false,
        unit_problem: None,
        paused: None,
    }
}

fn codes(st: &ConnectorState) -> Vec<&'static str> {
    st.notes.iter().map(|n| n.code).collect()
}

#[test]
fn waiting_copies_add_the_note_to_a_running_service() {
    let mut st = state(running());
    note_copies_wait(&mut st, true);
    assert_eq!(codes(&st), [COPIES_WAITING_FOR_OPENCLAW]);
}

#[test]
fn copies_in_use_leave_no_note() {
    // The connector removes its record when the copies are in use: the next look has no wait, so no note.
    let mut st = state(running());
    note_copies_wait(&mut st, true);
    let mut later = state(running());
    note_copies_wait(&mut later, false);
    assert_eq!(codes(&later), Vec::<&str>::new());
    assert_ne!(st, later, "the change is sent to the window");
}

#[test]
fn a_running_service_with_no_problem_has_no_note() {
    let mut st = state(running());
    note_copies_wait(&mut st, false);
    assert_eq!(codes(&st), Vec::<&str>::new());
}

#[test]
fn a_service_that_does_not_run_never_gets_the_note() {
    let mut st = state(State::NotSetUp);
    note_copies_wait(&mut st, true);
    assert_eq!(codes(&st), Vec::<&str>::new());
}

#[test]
fn a_starting_or_stopped_service_never_gets_the_note() {
    for st in [
        State::Starting,
        State::InstalledStopped {
            unit_problem: None,
            last_exit: None,
        },
    ] {
        let mut st = state(st);
        note_copies_wait(&mut st, true);
        assert_eq!(codes(&st), Vec::<&str>::new());
    }
}
