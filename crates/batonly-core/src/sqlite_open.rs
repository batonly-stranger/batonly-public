//! Opening a Batonly SQLite store beside another connection to it: the
//! connector's stores beside a running connector, and the asking side's
//! store beside the app or `batonly task` (#1337, #1340). Built with the
//! `sqlite` feature.
//!
//! On Windows, a store whose file opened can still fail its first read with
//! a plain `SQLITE_CANTOPEN` (14, "unable to open database file"): that read
//! is where SQLite opens the `-wal` and `-shm` files, and the bundled SQLite
//! (3.54.1) opens `-shm` with one `CreateFileW` and no retry of its own, so
//! one refusal by Windows ends the open. (Before it, SQLite retries reading
//! the file's attributes for about 1.4 s, which rides out a delete-pending
//! file for that long, but not one held open without sharing, whose
//! attributes still read.) Seen once in CI beside a running connector. What
//! refused it is not known.
//!
//! [`open_retrying`] tries such an open again, from a new connection, for a
//! bounded time ([`RETRY_FOR`]), and only in that one case: the connection
//! opened, and a later statement of the store's setup failed with exactly
//! `SQLITE_CANTOPEN`. A failure of the open itself (a missing folder, a main
//! file this account may not open) and every other error is returned at
//! once, as before. A `-wal` or `-shm` file this account can never open
//! (another account's) gives the same error as one refused for a moment, so
//! it is reported after the bound, with a message that says both. A setup is
//! safe to run again: it writes nothing but idempotent settings and whole
//! migration steps, each in its own transaction, and nothing a caller
//! queues is written before it has finished.

use std::time::{Duration, Instant};

use rusqlite::Connection;

/// How long an open is tried again for. The bound is checked between tries,
/// so a try's own setup (which may wait up to its busy timeout of 5 s) can
/// end after it; a step that started before the bound gets a second try
/// even then. Worst case for one step: two slow tries and a 10 ms wait,
/// about 10 s with the 5 s busy timeout (Windows tries of 2.8 s and 6.1 s
/// have been seen: about 12 s), instead of the first try alone. Only an open that is failing waits: every caller can wait
/// this long (the stores' setups already wait up to 5 s for a busy store;
/// the Windows service stop runs on its own thread within a 60 s stop).
pub const RETRY_FOR: Duration = Duration::from_secs(2);

/// The first wait between tries; it doubles up to [`MAX_GAP`].
const FIRST_GAP: Duration = Duration::from_millis(10);
const MAX_GAP: Duration = Duration::from_millis(250);

/// The clock and the sleep of [`open_retrying`] (tests stand in, so they do
/// not wait for real).
pub trait Pace {
    /// Now.
    fn now(&self) -> Instant;
    /// Wait `d`.
    fn sleep(&self, d: Duration);
}

/// The real clock and sleep.
pub struct RealPace;

impl Pace for RealPace {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn sleep(&self, d: Duration) {
        std::thread::sleep(d);
    }
}

/// Why a store still can't be opened, in the connector's log and the terminal (#1573, C50's pattern: cause, then
/// fix; Dee's words, 14 Dec). The one place for it: the stores' messages and the desktop's reading of the connector
/// log both use it.
pub const UNOPENABLE_CAUSE: &str =
    "Another program is using a file next to it, or this account isn't allowed to open it.";

/// The message of a store that can't be opened, for the log and the terminal: which store, its full path and its
/// folder, so whoever fixes the ownership knows where. Never for the app's window, a wire message or anything sent
/// off the computer: those carry [`UNOPENABLE_APP_TEXT`] or nothing.
#[must_use]
pub fn unopenable_text(store: &str, path: &std::path::Path) -> String {
    let folder = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    format!(
        "{store}: {} could not be opened. {UNOPENABLE_CAUSE} Try again. If it keeps failing, make sure this account owns the files in {}.",
        path.display(),
        folder.display()
    )
}

/// What the app's window says when its own store can't be opened (Dee, 14 Dec): no path, no file name. The
/// desktop's failure box (`failure.ts`, `store_unopenable`) opens with the same two sentences.
pub const UNOPENABLE_APP_TEXT: &str = "Batonly couldn't open its own files. Another program may be using one, or this account may not be allowed to open them.";

/// How long to try again for, and with which clock.
pub struct Retry<'a> {
    /// How long to try again for.
    pub within: Duration,
    /// The clock and the sleep.
    pub pace: &'a dyn Pace,
}

/// [`RETRY_FOR`] on the real clock.
pub const DEFAULT: Retry<'static> = Retry {
    within: RETRY_FOR,
    pace: &RealPace,
};

impl<'a> Retry<'a> {
    /// The deadline of an open that starts now: shared by all its steps
    /// ([`open_retrying_by`]), so several steps (a check, then the setup;
    /// one open, then another) wait [`Retry::within`] in all, not each.
    #[must_use]
    pub fn deadline(&self) -> Deadline<'a> {
        Deadline {
            end: self.pace.now() + self.within,
            pace: self.pace,
        }
    }
}

/// When the tries of one open (all its steps) stop waiting, and its clock.
/// A step that starts after it still makes one try, without waiting; one
/// that starts before it makes at least two tries when the first fails with
/// `SQLITE_CANTOPEN`, however slow the first was.
#[derive(Clone, Copy)]
pub struct Deadline<'a> {
    end: Instant,
    pace: &'a dyn Pace,
}

impl Deadline<'_> {
    /// Whether the time to try again is over.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.pace.now() >= self.end
    }
}

/// Whether `e` is exactly `SQLITE_CANTOPEN` (extended code 14, none of its
/// named variants such as `SQLITE_CANTOPEN_ISDIR`).
#[must_use]
pub fn is_plain_cantopen(e: &rusqlite::Error) -> bool {
    matches!(
        e,
        rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error {
                code: rusqlite::ErrorCode::CannotOpen,
                extended_code: rusqlite::ffi::SQLITE_CANTOPEN,
            },
            _,
        )
    )
}

/// Open with `open`, then set the store up with `setup`. When `open`
/// succeeded and `setup` failed with plain `SQLITE_CANTOPEN` (read from the
/// error by `sqlite`), the connection is dropped and both run again, with a
/// growing wait, while `retry.within` lasts; then `gave_up` makes the error
/// returned from the last one. Any other failure is returned at once.
///
/// # Errors
///
/// `open`'s error, `setup`'s, or `gave_up`'s.
pub fn open_retrying<T, E: From<rusqlite::Error>>(
    retry: &Retry<'_>,
    open: impl FnMut() -> rusqlite::Result<Connection>,
    setup: impl FnMut(Connection) -> Result<T, E>,
    sqlite: impl Fn(&E) -> Option<&rusqlite::Error>,
    gave_up: impl FnOnce(E) -> E,
) -> Result<T, E> {
    open_retrying_by(&retry.deadline(), open, setup, sqlite, gave_up)
}

/// [`open_retrying`] until `deadline`, shared with the open's other steps:
/// tries again only before it, except that a step that started before it
/// and whose first try ended after it (a slow try) still makes a second.
/// A step that starts after it makes one try.
///
/// # Errors
///
/// As [`open_retrying`].
pub fn open_retrying_by<T, E: From<rusqlite::Error>>(
    deadline: &Deadline<'_>,
    mut open: impl FnMut() -> rusqlite::Result<Connection>,
    mut setup: impl FnMut(Connection) -> Result<T, E>,
    sqlite: impl Fn(&E) -> Option<&rusqlite::Error>,
    gave_up: impl FnOnce(E) -> E,
) -> Result<T, E> {
    let mut gap = FIRST_GAP;
    // A first try that itself used up the time (it started before the
    // deadline) is owed one more: the refusal it met may be long gone.
    let mut second_owed = !deadline.passed();
    loop {
        let e = match setup(open()?) {
            Ok(t) => return Ok(t),
            Err(e) if sqlite(&e).is_some_and(is_plain_cantopen) => e,
            Err(e) => return Err(e),
        };
        let now = deadline.pace.now();
        if now >= deadline.end {
            if !std::mem::take(&mut second_owed) {
                return Err(gave_up(e));
            }
            deadline.pace.sleep(gap);
            gap = (gap * 2).min(MAX_GAP);
            continue;
        }
        second_owed = false;
        deadline.pace.sleep(gap.min(deadline.end - now));
        gap = (gap * 2).min(MAX_GAP);
    }
}

/// A read-write connection to the store at `path` (created if missing),
/// for [`open_retrying`] to try. The stores of the crates that use this
/// module are opened only here and in [`connect_read_only`]: their
/// `clippy.toml` refuses every `Connection` open that takes a path anywhere
/// else (the in-memory ones, which have no `-wal` or `-shm`, are allowed).
///
/// # Errors
///
/// SQLite's, when the file can't be opened (a missing folder, no
/// permission): never tried again.
pub fn connect(path: &std::path::Path) -> rusqlite::Result<Connection> {
    Connection::open(path)
}

/// A read-only connection to the existing store at `path`, for
/// [`open_retrying`] to try.
///
/// # Errors
///
/// As [`connect`]; also when the file is missing.
pub fn connect_read_only(path: &std::path::Path) -> rusqlite::Result<Connection> {
    Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
}

/// Open the existing store at `path` read-only (never created, nothing
/// written beside it but what SQLite needs) with a busy timeout of 5 s,
/// and run `read` on it; tried again as [`open_retrying`] is, and the last
/// SQLite error returned as it was. For the connector's own stores, read
/// beside a running connector.
///
/// # Errors
///
/// SQLite's.
pub fn read_only<T>(
    path: &std::path::Path,
    retry: &Retry<'_>,
    mut read: impl FnMut(&Connection) -> rusqlite::Result<T>,
) -> rusqlite::Result<T> {
    open_retrying(
        retry,
        || connect_read_only(path),
        |conn| {
            conn.busy_timeout(Duration::from_secs(5))?;
            read(&conn)
        },
        |e: &rusqlite::Error| Some(e),
        |e| e,
    )
}

/// The name of the store's file, for a test or a short label (not for the person's message: that names the full
/// path, see [`unopenable_text`]).
#[must_use]
pub fn file_name(path: &std::path::Path) -> String {
    path.file_name().map_or_else(
        || "the store".to_owned(),
        |n| n.to_string_lossy().into_owned(),
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_unopenable_text_names_the_path_and_its_folder() {
        let t = super::unopenable_text("wire store", std::path::Path::new("/d/b/wire.sqlite"));
        assert!(
            t.starts_with("wire store: /d/b/wire.sqlite could not be opened. "),
            "{t}"
        );
        assert!(
            t.contains(super::UNOPENABLE_CAUSE) && t.ends_with("owns the files in /d/b."),
            "{t}"
        );
        // A bare name has its folder in the working folder.
        let t = super::unopenable_text("task store", std::path::Path::new("tasks.sqlite"));
        assert!(t.ends_with("owns the files in .."), "{t}"); // the folder "." and the full stop
    }

    #[cfg(windows)]
    #[test]
    fn the_unopenable_text_folder_of_a_windows_path() {
        let t = super::unopenable_text(
            "wire store",
            std::path::Path::new(r"C:\Users\a\wire.sqlite"),
        );
        assert!(t.ends_with(r"owns the files in C:\Users\a."), "{t}");
    }

    use super::*;
    use std::cell::{Cell, RefCell};

    /// A clock that moves only when slept on.
    struct FakePace {
        start: Instant,
        slept: Cell<Duration>,
        sleeps: RefCell<Vec<Duration>>,
    }

    impl FakePace {
        fn new() -> Self {
            Self {
                start: Instant::now(),
                slept: Cell::new(Duration::ZERO),
                sleeps: RefCell::default(),
            }
        }
    }

    impl Pace for FakePace {
        fn now(&self) -> Instant {
            self.start + self.slept.get()
        }

        fn sleep(&self, d: Duration) {
            self.slept.set(self.slept.get() + d);
            self.sleeps.borrow_mut().push(d);
        }
    }

    fn cantopen() -> rusqlite::Error {
        rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CANTOPEN),
            Some("unable to open database file".to_owned()),
        )
    }

    fn mem() -> rusqlite::Result<Connection> {
        Connection::open_in_memory()
    }

    #[derive(Debug)]
    enum E {
        Db(rusqlite::Error),
        GaveUp,
    }

    impl From<rusqlite::Error> for E {
        fn from(e: rusqlite::Error) -> Self {
            Self::Db(e)
        }
    }

    /// Run `open_retrying` with a setup failing with `fail(try)` (`None`:
    /// succeeds); the result and the number of tries.
    fn run(
        pace: &FakePace,
        open: impl FnMut() -> rusqlite::Result<Connection>,
        fail: impl Fn(u32) -> Option<rusqlite::Error>,
    ) -> (Result<u32, E>, u32) {
        let tries = Cell::new(0);
        let r = open_retrying(
            &Retry {
                within: RETRY_FOR,
                pace,
            },
            open,
            |_c| {
                let n = tries.get() + 1;
                tries.set(n);
                fail(n).map_or(Ok(n), |e| Err(E::Db(e)))
            },
            |e| match e {
                E::Db(s) => Some(s),
                E::GaveUp => None,
            },
            |_| E::GaveUp,
        );
        (r, tries.get())
    }

    #[test]
    fn a_cantopen_after_the_open_is_tried_again_and_succeeds() {
        let pace = FakePace::new();
        let (r, tries) = run(&pace, mem, |n| (n < 4).then(cantopen));
        assert!(matches!(r, Ok(4)), "{r:?}");
        assert_eq!(tries, 4);
        // The waits grow: 10, 20, 40 ms.
        assert_eq!(
            *pace.sleeps.borrow(),
            [10, 20, 40].map(Duration::from_millis)
        );
    }

    /// Steps sharing one deadline wait [`RETRY_FOR`] in all, not each: a
    /// step after it makes one try, without waiting. A step whose trouble
    /// passes still has the rest of the time.
    #[test]
    fn steps_sharing_a_deadline_wait_the_bound_in_all() {
        let pace = FakePace::new();
        let deadline = Retry {
            within: RETRY_FOR,
            pace: &pace,
        }
        .deadline();
        let failing = |tries: &Cell<u32>| {
            open_retrying_by(
                &deadline,
                mem,
                |_c| {
                    tries.set(tries.get() + 1);
                    Err::<(), E>(E::Db(cantopen()))
                },
                |e| match e {
                    E::Db(s) => Some(s),
                    E::GaveUp => None,
                },
                |_| E::GaveUp,
            )
        };
        let (first, second) = (Cell::new(0), Cell::new(0));
        assert!(matches!(failing(&first), Err(E::GaveUp)));
        assert!(first.get() > 5, "the first step tried again");
        assert_eq!(pace.slept.get(), RETRY_FOR);
        assert!(deadline.passed());
        assert!(matches!(failing(&second), Err(E::GaveUp)));
        assert_eq!(second.get(), 1, "one try after the deadline");
        assert_eq!(pace.slept.get(), RETRY_FOR, "and no more waiting");
        // A trouble of a moment in the first step leaves the second its
        // share.
        let pace = FakePace::new();
        let deadline = Retry {
            within: RETRY_FOR,
            pace: &pace,
        }
        .deadline();
        let n = Cell::new(0);
        let once = open_retrying_by(
            &deadline,
            mem,
            |_c| {
                n.set(n.get() + 1);
                if n.get() < 3 {
                    Err(E::Db(cantopen()))
                } else {
                    Ok(())
                }
            },
            |e| match e {
                E::Db(s) => Some(s),
                E::GaveUp => None,
            },
            |_| E::GaveUp,
        );
        assert!(once.is_ok());
        assert!(!deadline.passed(), "time left for the next step");
    }

    /// A first try slower than the whole bound is followed by a second,
    /// which succeeds when the lock is free; if that is slow and refused too
    /// it gives up after exactly two tries, so the wait stays bounded.
    #[test]
    fn a_first_try_slower_than_the_bound_is_followed_by_a_second() {
        let pace = FakePace::new();
        let slow = |n: u32| {
            if n == 1 {
                pace.sleep(RETRY_FOR * 3);
            }
        };
        let tries = Cell::new(0);
        let r = open_retrying(
            &Retry {
                within: RETRY_FOR,
                pace: &pace,
            },
            mem,
            |_c| {
                tries.set(tries.get() + 1);
                slow(tries.get());
                if tries.get() < 2 {
                    Err(E::Db(cantopen()))
                } else {
                    Ok(tries.get())
                }
            },
            |e| match e {
                E::Db(s) => Some(s),
                E::GaveUp => None,
            },
            |_| E::GaveUp,
        );
        assert!(matches!(r, Ok(2)), "{r:?}");

        let pace = FakePace::new();
        let tries = Cell::new(0);
        let r = open_retrying(
            &Retry {
                within: RETRY_FOR,
                pace: &pace,
            },
            mem,
            |_c| {
                tries.set(tries.get() + 1);
                pace.sleep(RETRY_FOR * 3);
                Err::<(), E>(E::Db(cantopen()))
            },
            |e| match e {
                E::Db(s) => Some(s),
                E::GaveUp => None,
            },
            |_| E::GaveUp,
        );
        assert!(matches!(r, Err(E::GaveUp)), "{r:?}");
        assert_eq!(tries.get(), 2);
        assert_eq!(pace.slept.get(), RETRY_FOR * 6 + FIRST_GAP);
    }

    #[test]
    fn it_gives_up_at_the_bound_with_the_callers_error() {
        let pace = FakePace::new();
        let (r, tries) = run(&pace, mem, |_| Some(cantopen()));
        assert!(matches!(r, Err(E::GaveUp)), "{r:?}");
        assert!(tries > 5, "{tries}");
        // Waited exactly up to the bound, never past it.
        assert_eq!(pace.slept.get(), RETRY_FOR);
        assert!(pace.sleeps.borrow().iter().all(|d| *d <= MAX_GAP));
    }

    #[test]
    fn a_failed_open_is_returned_at_once() {
        let pace = FakePace::new();
        let opens = Cell::new(0);
        let (r, tries) = run(
            &pace,
            || {
                opens.set(opens.get() + 1);
                Err(cantopen())
            },
            |_| None,
        );
        assert!(matches!(r, Err(E::Db(_))), "{r:?}");
        assert_eq!((opens.get(), tries), (1, 0));
        assert_eq!(pace.slept.get(), Duration::ZERO);
    }

    #[test]
    fn other_errors_are_returned_at_once() {
        let other = [
            rusqlite::ffi::SQLITE_BUSY,
            rusqlite::ffi::SQLITE_READONLY,
            rusqlite::ffi::SQLITE_IOERR,
            rusqlite::ffi::SQLITE_CANTOPEN_ISDIR,
            rusqlite::ffi::SQLITE_CANTOPEN_FULLPATH,
            rusqlite::ffi::SQLITE_CORRUPT,
        ];
        for code in other {
            let pace = FakePace::new();
            let (r, tries) = run(&pace, mem, |_| {
                Some(rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(code),
                    None,
                ))
            });
            assert!(matches!(r, Err(E::Db(_))), "{code}: {r:?}");
            assert_eq!(tries, 1, "{code}");
            assert_eq!(pace.slept.get(), Duration::ZERO, "{code}");
        }
        // Not an SQLite error at all.
        let pace = FakePace::new();
        let (r, tries) = run(&pace, mem, |_| Some(rusqlite::Error::InvalidQuery));
        assert!(matches!(r, Err(E::Db(_))));
        assert_eq!(tries, 1);
    }

    #[test]
    fn only_plain_cantopen_counts() {
        assert!(is_plain_cantopen(&cantopen()));
        assert!(!is_plain_cantopen(&rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CANTOPEN_ISDIR),
            None,
        )));
        assert!(!is_plain_cantopen(&rusqlite::Error::InvalidQuery));
    }

    #[test]
    fn the_name_is_the_files_alone() {
        let p = std::path::Path::new("/home/someone/.config/x/connector/wire.sqlite");
        assert_eq!(file_name(p), "wire.sqlite");
    }
}
