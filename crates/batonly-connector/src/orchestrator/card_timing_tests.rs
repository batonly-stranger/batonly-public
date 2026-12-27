//! The card timing lines' words (C101): fixed words and numbers only.

use super::answer_word;
use crate::runtime::{RuntimeFailure, RuntimeState};

#[test]
fn how_the_agent_ended_is_a_fixed_word() {
    assert_eq!(
        answer_word(RuntimeState::Completed).as_deref(),
        Some("completed")
    );
    assert_eq!(
        answer_word(RuntimeState::Failed(RuntimeFailure::RateLimited)).as_deref(),
        Some("failed, runtime_rate_limited")
    );
    assert_eq!(
        answer_word(RuntimeState::Rejected).as_deref(),
        Some("rejected")
    );
    assert_eq!(
        answer_word(RuntimeState::Canceled).as_deref(),
        Some("canceled")
    );
    assert_eq!(
        answer_word(RuntimeState::InputRequired).as_deref(),
        Some("input required")
    );
}

#[test]
fn a_turn_still_going_is_not_an_answer() {
    for s in [
        RuntimeState::Submitted,
        RuntimeState::Working,
        RuntimeState::AuthRequired,
    ] {
        assert_eq!(answer_word(s), None);
    }
}
