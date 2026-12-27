//! The state lines from the parent and their time rules.
//!
//! The sharing part writes one line every [`HEARTBEAT`] from its own
//! sharing loop: `on`, `starting` or `needs_restart`. The icon believes a
//! line for [`STALE_AFTER`] at most:
//!
//! * no line for [`STALE_AFTER`] (the pipe still open): "can't tell";
//! * a line it does not know, or one longer than [`MAX_LINE`]: "can't tell";
//! * before the first line: nothing is shown, until [`STALE_AFTER`] has
//!   passed since the start, then "can't tell".
//!
//! There is no "off": when sharing is off, the sharing part has stopped and
//! the icon has gone with it. A missing icon is never a statement.

use std::io::{self, Read};
use std::time::{Duration, Instant};

use crate::switch::Reading;

/// How often the sharing part writes its line (#1316 PR 3).
pub const HEARTBEAT: Duration = Duration::from_secs(2);
/// How long a line is believed.
pub const STALE_AFTER: Duration = Duration::from_secs(5);
/// The exit code when the input could not be read (not its end): the
/// sharing part counts it like a crash.
pub const EXIT_INPUT_ERROR: u8 = 4;
/// The longest line read; a longer one reads as "can't tell".
pub const MAX_LINE: usize = 256;

/// What the icon says about sharing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sharing {
    On,
    Starting,
    OnNeedsRestart,
    /// No fresh line, or a line the icon does not know.
    CantTell,
}

impl Sharing {
    /// The same state in the one answer both menus give (C52,
    /// [`crate::switch`]).
    #[must_use]
    pub fn reading(self) -> Reading {
        match self {
            Self::On => Reading::On,
            Self::Starting => Reading::Starting,
            Self::OnNeedsRestart => Reading::OnNeedsRestart,
            Self::CantTell => Reading::CantTell,
        }
    }

    /// The line in the menu: the app's own words ([`crate::switch`]).
    #[must_use]
    pub fn words(self) -> &'static str {
        self.reading().line()
    }

    /// The icon's tooltip.
    #[must_use]
    pub fn tooltip(self) -> &'static str {
        match self {
            Self::On | Self::OnNeedsRestart => "Batonly: sharing is on",
            Self::Starting => "Batonly: sharing is starting",
            Self::CantTell => "Batonly: sharing isn't working",
        }
    }

    /// Whether the line says sharing is running (on, starting, or on and
    /// waiting for a restart). Only then may the hint say "is sharing".
    #[must_use]
    pub fn is_sharing(self) -> bool {
        !matches!(self, Self::CantTell)
    }
}

/// One line as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Line {
    Text(Vec<u8>),
    /// More than [`MAX_LINE`] bytes before the end of the line.
    TooLong,
}

/// The meaning of one line: the exact words `on`, `starting`,
/// `needs_restart` (a `\r` before the newline is allowed), else "can't
/// tell".
#[must_use]
pub fn parse(line: &Line) -> Sharing {
    let Line::Text(bytes) = line else {
        return Sharing::CantTell;
    };
    let bytes = bytes.strip_suffix(b"\r").unwrap_or(bytes);
    match bytes {
        b"on" => Sharing::On,
        b"starting" => Sharing::Starting,
        b"needs_restart" => Sharing::OnNeedsRestart,
        _ => Sharing::CantTell,
    }
}

/// What the icon believes, from the lines and the clock.
#[derive(Debug, Clone)]
pub struct Belief {
    started: Instant,
    last: Option<(Sharing, Instant)>,
}

impl Belief {
    #[must_use]
    pub fn new(now: Instant) -> Self {
        Self {
            started: now,
            last: None,
        }
    }

    /// A line arrived at `now`.
    pub fn line(&mut self, line: &Line, now: Instant) {
        self.last = Some((parse(line), now));
    }

    /// What to show at `now`: `None` before the first line while the start
    /// is fresh (nothing shown yet), else the state with the time rule.
    #[must_use]
    pub fn shown(&self, now: Instant) -> Option<Sharing> {
        match self.last {
            Some((s, at)) if now.saturating_duration_since(at) <= STALE_AFTER => Some(s),
            None if now.saturating_duration_since(self.started) <= STALE_AFTER => None,
            Some(_) | None => Some(Sharing::CantTell),
        }
    }
}

/// Reads lines of at most [`MAX_LINE`] bytes from `R`; the rest of a
/// longer line is read and dropped, so this reader holds at most
/// [`MAX_LINE`] plus one read's bytes. (The tray keeps only the newest
/// line's meaning and time, never a queue of lines.)
pub struct Lines<R> {
    inner: R,
    buf: Vec<u8>,
    pending: Vec<u8>,
}

impl<R: Read> Lines<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            buf: vec![0; 512],
            pending: Vec::new(),
        }
    }

    /// The next line; `Ok(None)` at the end of input (the parent closed
    /// it, or ended). A last line without a newline is dropped: the parent
    /// is gone, and nothing it said is believed any more.
    ///
    /// # Errors
    /// A read error other than an interruption.
    pub fn next_line(&mut self) -> io::Result<Option<Line>> {
        let mut too_long = false;
        loop {
            if let Some(pos) = self.pending.iter().position(|&b| b == b'\n') {
                let rest = self.pending.split_off(pos + 1);
                let mut line = std::mem::replace(&mut self.pending, rest);
                line.pop();
                if too_long || line.len() > MAX_LINE {
                    return Ok(Some(Line::TooLong));
                }
                return Ok(Some(Line::Text(line)));
            }
            if self.pending.len() > MAX_LINE {
                // Keep nothing of an over-long line.
                too_long = true;
                self.pending.clear();
            }
            let n = match self.inner.read(&mut self.buf) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            if n == 0 {
                return Ok(None);
            }
            self.pending.extend_from_slice(&self.buf[..n]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(s: &str) -> Line {
        Line::Text(s.as_bytes().to_vec())
    }

    #[test]
    fn only_the_exact_words_mean_something() {
        assert_eq!(parse(&text("on")), Sharing::On);
        assert_eq!(parse(&text("on\r")), Sharing::On);
        assert_eq!(parse(&text("starting")), Sharing::Starting);
        assert_eq!(parse(&text("needs_restart")), Sharing::OnNeedsRestart);
        for odd in ["", "On", " on", "on ", "off", "stopped", "on\r\r", "onx"] {
            assert_eq!(parse(&text(odd)), Sharing::CantTell, "{odd:?}");
        }
        assert_eq!(parse(&Line::TooLong), Sharing::CantTell);
    }

    #[test]
    fn a_line_is_believed_for_five_seconds_then_it_cant_tell() {
        let t0 = Instant::now();
        let mut b = Belief::new(t0);
        b.line(&text("on"), t0);
        assert_eq!(b.shown(t0 + STALE_AFTER), Some(Sharing::On));
        assert_eq!(
            b.shown(t0 + STALE_AFTER + Duration::from_millis(1)),
            Some(Sharing::CantTell)
        );
        // A fresh line makes it believed again.
        let t1 = t0 + Duration::from_secs(9);
        b.line(&text("starting"), t1);
        assert_eq!(b.shown(t1 + HEARTBEAT), Some(Sharing::Starting));
        // An unknown line replaces what was believed.
        b.line(&text("bogus"), t1);
        assert_eq!(b.shown(t1), Some(Sharing::CantTell));
    }

    #[test]
    fn nothing_is_shown_before_the_first_line_until_five_seconds_pass() {
        let t0 = Instant::now();
        let b = Belief::new(t0);
        assert_eq!(b.shown(t0), None);
        assert_eq!(b.shown(t0 + STALE_AFTER), None);
        assert_eq!(
            b.shown(t0 + STALE_AFTER + Duration::from_millis(1)),
            Some(Sharing::CantTell)
        );
    }

    #[test]
    fn the_heartbeat_is_well_inside_the_time_a_line_is_believed() {
        assert!(HEARTBEAT * 2 <= STALE_AFTER);
    }

    #[test]
    fn the_states_lines_name_no_machinery_and_none_says_off() {
        for s in [
            Sharing::On,
            Sharing::Starting,
            Sharing::OnNeedsRestart,
            Sharing::CantTell,
        ] {
            for w in [s.words(), s.tooltip()] {
                let l = w.to_lowercase();
                for bad in ["off", "install", "service", "connector"] {
                    assert!(!l.contains(bad), "{w:?} says {bad:?}");
                }
            }
        }
        assert!(!Sharing::CantTell.is_sharing());
        assert!(Sharing::OnNeedsRestart.is_sharing());
    }

    /// A reader that hands out its bytes in small pieces.
    struct Chunks(Vec<u8>, usize);
    impl Read for Chunks {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let n = self.1.min(out.len()).min(self.0.len());
            out[..n].copy_from_slice(&self.0[..n]);
            self.0.drain(..n);
            Ok(n)
        }
    }

    #[test]
    fn lines_are_split_capped_and_the_end_is_seen() {
        let mut long = vec![b'x'; MAX_LINE + 1];
        long.push(b'\n');
        let mut input = b"on\nstarting\r\n".to_vec();
        input.extend_from_slice(&long);
        input.extend_from_slice(&vec![b'y'; 10 * MAX_LINE]);
        input.extend_from_slice(b"\non\nhalf");
        for chunk in [1, 7, 4096] {
            let mut r = Lines::new(Chunks(input.clone(), chunk));
            assert_eq!(r.next_line().unwrap(), Some(text("on")));
            assert_eq!(r.next_line().unwrap(), Some(text("starting\r")));
            assert_eq!(r.next_line().unwrap(), Some(Line::TooLong));
            assert_eq!(r.next_line().unwrap(), Some(Line::TooLong));
            assert_eq!(r.next_line().unwrap(), Some(text("on")));
            // "half" has no newline: dropped at the end of input.
            assert_eq!(r.next_line().unwrap(), None, "chunk {chunk}");
            assert!(r.pending.len() <= MAX_LINE + 512);
        }
        let mut exact = vec![b'z'; MAX_LINE];
        exact.push(b'\n');
        let mut r = Lines::new(Chunks(exact, 3));
        assert!(matches!(r.next_line().unwrap(), Some(Line::Text(t)) if t.len() == MAX_LINE));
    }
}
