//! C100 (#1818): the one line `batonly pair remove` says while it ends the
//! friend's copy of the agent (Dee, 17 Dec).

use super::COPY_STEP_LINE;

#[test]
fn the_copy_step_line_is_dees_and_names_nobody() {
    assert_eq!(
        COPY_STEP_LINE,
        "Removing the friend's copy of your agent and erasing their cards. This can take a minute or two."
    );
}
