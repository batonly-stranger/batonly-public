//! The words the owner reads about the copy of OpenClaw's settings the
//! removal keeps first (#1605): "copy", not "backup", as the terminal step
//! says. Dee's exact words (14-15 Dec); they follow a lead-in on a terminal
//! line, so they start in lower case. Internal names, logs for developers and
//! the JSON key `backup` keep the word.

/// `{}` is the copy's ID. Follows the cause and `; `.
pub const NOT_RESTORED: &str =
    "OpenClaw's settings could not be put back as they were (the copy {}, taken first, holds them)";
/// Follows `: ` and the cause.
pub const COPY_FAILED: &str = "the copy couldn't be made, so nothing was changed";
/// `RestoreError::NotOurs`.
pub const NOT_OURS: &str = "not a copy taken before removing OpenClaw's setup settings";

/// The `NotRestored` sentence: `why`, then the copy `id` that holds the file.
pub(super) fn not_restored(why: &str, id: &str) -> String {
    format!("{why}; {}", NOT_RESTORED.replace("{}", id))
}

/// The failure when the copy could not be made: `e` is the cause.
pub(super) fn copy_failed(e: &dyn std::fmt::Display) -> String {
    format!("{COPY_FAILED}: {e}")
}

/// `RestoreError::NotOurs`.
pub(super) fn not_ours() -> &'static str {
    NOT_OURS
}

#[cfg(test)]
mod tests;
