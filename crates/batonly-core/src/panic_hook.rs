//! A panic hook that prints where a panic happened and never what it said
//! (#865). A panic message can quote data (a body, a path, a key name), and
//! the process now keeps running after a caught panic, so the default hook's
//! message would end up in the log for good.

use std::panic::PanicHookInfo;

/// The one line the hook prints: the location only, never the payload.
/// It takes no message, so a message has no way into the line.
#[must_use]
pub fn panic_line(location: Option<(&str, u32, u32)>) -> String {
    match location {
        Some((file, line, col)) => format!("a panic at {file}:{line}:{col} (message not printed)"),
        None => "a panic at an unknown place (message not printed)".to_owned(),
    }
}

fn hook(info: &PanicHookInfo<'_>) {
    let at = info
        .location()
        .map(|l| (l.file().to_owned(), l.line(), l.column()));
    crate::elog!(
        "{}",
        panic_line(at.as_ref().map(|(f, l, c)| (f.as_str(), *l, *c)))
    );
}

/// Replace the process's panic hook with the location-only one. Call it
/// first thing in a binary's `main`.
pub fn install_location_only() {
    std::panic::set_hook(Box::new(hook));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The formatting is tested alone: a hook is global, so no test here
    /// installs one. The function takes a location and nothing else.
    #[test]
    fn the_line_names_the_place_and_nothing_else() {
        let line = panic_line(Some(("src/daemon/relay.rs", 42, 7)));
        assert_eq!(
            line,
            "a panic at src/daemon/relay.rs:42:7 (message not printed)"
        );
        assert_eq!(
            panic_line(None),
            "a panic at an unknown place (message not printed)"
        );
    }
}
