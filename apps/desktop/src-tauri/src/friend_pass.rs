// "Use a friend's agent" (C53, #1454): a press of "Pass to your friend's
// agent" that failed in the app's web view writes one line to app.log, so a
// press that does nothing on screen still leaves a trace (Tess, Mac, 17 Dec:
// no line at all). The page sends a code only: never a card's words, a
// file's name, an ID or a key. Anything that is not a plain code is logged
// as `other`.

/// The longest code written as it is; a longer one is `other`.
const CODE_MAX: usize = 64;

/// The code as app.log names it: lowercase ASCII letters, digits and `_`,
/// 1 to [`CODE_MAX`] long, else `other`.
pub(crate) fn plain_code(code: &str) -> &str {
    let plain = !code.is_empty()
        && code.len() <= CODE_MAX
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if plain { code } else { "other" }
}

/// The line app.log gets for a failed press.
pub(crate) fn line(code: &str) -> String {
    format!(
        "batonly: use a friend's agent: pass failed: {}",
        plain_code(code)
    )
}

/// A press of "Pass to your friend's agent" failed with `code`: one line in
/// app.log. Answers nothing and never fails.
// Tauri hands the argument over by value.
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub fn friend_pass_failed(code: String) {
    batonly_core::elog!("{}", line(&code));
}

#[cfg(test)]
#[path = "friend_pass_tests.rs"]
mod tests;
