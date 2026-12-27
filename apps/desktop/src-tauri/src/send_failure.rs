// A `send_task` that fails writes one line to app.log naming why, by code
// or by the error's kind, never its text (C53, #1454; Tess, Mac, 17 Dec:
// every press failed, and the page could log only `send_failed`, its name
// for a refusal with no code). The text can carry a name or a path; the
// kinds are fixed names (`BackendError::kind`, `RequesterError::kind`).

/// The longest kind written as it is; a longer one is `other_kind`.
const KIND_MAX: usize = 64;

/// The kind as app.log names it: lowercase ASCII letters, digits, `_` and
/// `.` (codes such as `file.too_large`), 1 to [`KIND_MAX`] long, else
/// `other_kind`.
pub(crate) fn plain(kind: &str) -> &str {
    let ok = !kind.is_empty()
        && kind.len() <= KIND_MAX
        && kind
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.');
    if ok { kind } else { "other_kind" }
}

/// The line app.log gets for a failed `send_task`.
pub(crate) fn line(kind: &str) -> String {
    format!("batonly: send_task failed: {}", plain(kind))
}

/// Write [`line`] to app.log.
pub(crate) fn note(kind: &str) {
    batonly_core::elog!("{}", line(kind));
}

#[cfg(test)]
#[path = "send_failure_tests.rs"]
mod tests;
