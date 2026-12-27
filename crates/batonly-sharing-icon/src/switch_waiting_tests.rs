//! C87 (#1772): the app's menu says "Waiting for OpenClaw" while the gateway does not answer, with the same item as
//! "Sharing is on": turn it off, where there is a service to turn off.

use super::*;

#[test]
fn the_menu_says_waiting_for_openclaw_and_keeps_turn_off() {
    assert_eq!(Reading::WaitingForOpenClaw.line(), "Waiting for OpenClaw");
    assert_eq!(
        Reading::WaitingForOpenClaw.item(true, true),
        Some(Item::TurnOff)
    );
    assert_eq!(Reading::WaitingForOpenClaw.item(false, false), None);
    // The words of the other readings are as they were.
    assert_eq!(Reading::On.line(), "Sharing is on");
    assert_eq!(Reading::NotRunning.line(), "Sharing isn't working");
}
