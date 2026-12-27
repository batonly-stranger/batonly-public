//! C87 (#1772): a running service whose OpenClaw gateway has not answered for a while says so in its state, with
//! whether the friends' copies are on; the tray reads the same note ("Waiting for OpenClaw"). Not running, or the
//! gateway answering again: nothing.

use super::*;

fn running() -> State {
    State::Running {
        restart_needed: false,
        unit_problem: None,
        paused: None,
    }
}

fn noted(gateway: Option<bool>) -> ConnectorState {
    let mut st = ConnectorState::bare(running());
    note_gateway(&mut st, gateway);
    st
}

#[test]
fn the_note_says_whether_copies_are_on() {
    for copies in [true, false] {
        let st = noted(Some(copies));
        assert_eq!(st.notes.len(), 1);
        assert_eq!(st.notes[0].code, OPENCLAW_NOT_ANSWERING);
        assert_eq!(st.notes[0].params["copies"], json!(copies));
    }
}

#[test]
fn the_gateway_answering_again_leaves_no_note() {
    assert_eq!(noted(None).notes, Vec::new());
    assert_ne!(
        noted(Some(true)),
        noted(None),
        "the change is sent to the window"
    );
}

#[test]
fn a_service_that_does_not_run_never_gets_the_note() {
    for state in [State::NotSetUp, State::Starting, State::NeedsRestart] {
        let mut st = ConnectorState::bare(state);
        note_gateway(&mut st, Some(true));
        assert_eq!(st.notes, Vec::new());
    }
}

#[test]
fn the_tray_says_waiting_for_openclaw_only_while_the_note_stands() {
    let waiting = tray_line(&noted(Some(true))).unwrap();
    assert_eq!(waiting.sharing, Sharing::WaitingForOpenClaw);
    assert_eq!(waiting.sharing.line(), "Waiting for OpenClaw");
    assert_eq!(tray_line(&noted(None)).unwrap().sharing, Sharing::On);
}
