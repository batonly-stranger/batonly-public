//! Renames, removes and reads of state files that Windows can briefly
//! refuse (#521).
//!
//! On Windows a rename or delete fails with "Access is denied" (error 5) or
//! a sharing violation (error 32) while another handle has the file open:
//! a reader in another Batonly process, an atomic replace in flight, an
//! antivirus or indexer scan. A file deleted while such a handle is open
//! stays "delete pending" until that handle closes, and opening it fails
//! with error 5 meanwhile. Each of these clears in a moment, so the
//! operations here try again a few times, about a second in all, then
//! return the error and write a line to the log (once a minute at most
//! for one file).
//!
//! Elsewhere they run once: on Unix the same codes mean other things
//! (`EIO`, `EPIPE`) that waiting doesn't fix, and nothing is retried.
//!
//! The data directory's peer files and state files
//! (`batonly_relay_client::device_dir`) and the file key store
//! ([`crate::crypto::FileKeyStore`]) go through these.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The waits between tries on Windows: five more tries, 910 ms in all.
pub const DELAYS: [Duration; 5] = [
    Duration::from_millis(10),
    Duration::from_millis(50),
    Duration::from_millis(100),
    Duration::from_millis(250),
    Duration::from_millis(500),
];

/// `ERROR_ACCESS_DENIED`: also what opening a delete-pending file gives.
pub const ERROR_ACCESS_DENIED: i32 = 5;
/// `ERROR_SHARING_VIOLATION`.
pub const ERROR_SHARING_VIOLATION: i32 = 32;

/// Whether a Windows error code is one that another open handle causes
/// and that a short wait can clear.
#[must_use]
pub const fn is_windows_busy_code(code: i32) -> bool {
    matches!(code, ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION)
}

/// Whether `e` is worth a retry on this platform: a Windows busy code
/// ([`is_windows_busy_code`]) on Windows, never anywhere else.
#[must_use]
pub fn is_busy(e: &io::Error) -> bool {
    cfg!(windows) && e.raw_os_error().is_some_and(is_windows_busy_code)
}

/// Run `op`; while it fails with an error `busy` accepts, wait the next of
/// `delays` and run it again. Returns the first success, the first error
/// `busy` refuses, or the last error once `delays` run out.
///
/// # Errors
///
/// As above: `op`'s error.
pub fn retry_with<T>(
    delays: &[Duration],
    busy: impl Fn(&io::Error) -> bool,
    mut op: impl FnMut() -> io::Result<T>,
) -> io::Result<T> {
    let mut waits = delays.iter();
    loop {
        match op() {
            Err(e) if busy(&e) => match waits.next() {
                Some(d) => std::thread::sleep(*d),
                None => return Err(e),
            },
            done => return done,
        }
    }
}

/// How often a busy error that outlasts the retries is logged for one
/// path: a file held open for good must not write a line on every try.
pub const LOG_EVERY: Duration = Duration::from_secs(60);

/// Whether a busy failure on `path` at `now` should be logged: the first
/// one, then at most once per [`LOG_EVERY`]. `last` remembers when each
/// path was last logged; it is cleared when it grows past a few hundred
/// paths, so it stays small.
fn log_due(last: &mut HashMap<PathBuf, Instant>, path: &Path, now: Instant) -> bool {
    if let Some(t) = last.get(path)
        && now.saturating_duration_since(*t) < LOG_EVERY
    {
        return false;
    }
    if last.len() >= 256 {
        last.clear();
    }
    last.insert(path.to_path_buf(), now);
    true
}

/// [`retry_with`] with this platform's retries ([`DELAYS`] and
/// [`is_busy`] on Windows; one try elsewhere). A busy error that outlasts
/// them is returned, and logged with `what` and `path` (at most once per
/// [`LOG_EVERY`] for a path).
///
/// # Errors
///
/// `op`'s error.
pub fn retry<T>(what: &str, path: &Path, op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    static LOGGED: Mutex<Option<HashMap<PathBuf, Instant>>> = Mutex::new(None);
    let done = retry_with(&DELAYS, is_busy, op);
    if let Err(e) = &done
        && is_busy(e)
        && log_due(
            LOGGED
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get_or_insert_with(HashMap::new),
            path,
            Instant::now(),
        )
    {
        crate::elog!(
            "batonly: {what} {}: still refused after {} tries over {} ms ({e}); another \
             program (an antivirus scan, another Batonly process) may be holding the file open",
            path.display(),
            DELAYS.len() + 1,
            DELAYS.iter().map(Duration::as_millis).sum::<u128>()
        );
    }
    done
}

/// [`fs::rename`], retried while another handle blocks it ([`retry`]).
///
/// # Errors
///
/// As [`fs::rename`].
pub fn rename(from: &Path, to: &Path) -> io::Result<()> {
    retry("rename to", to, || fs::rename(from, to))
}

/// [`fs::remove_file`], retried while another handle blocks it
/// ([`retry`]). A missing file is still [`io::ErrorKind::NotFound`], at
/// once.
///
/// # Errors
///
/// As [`fs::remove_file`].
pub fn remove_file(path: &Path) -> io::Result<()> {
    retry("remove", path, || fs::remove_file(path))
}

/// Open `path` for reading. On Windows the handle shares reading, writing
/// and deleting, so it never blocks a rename or remove of the file, and
/// the open is retried while the file is delete pending ([`retry`]): once
/// the last handle closes the file is gone and this is
/// [`io::ErrorKind::NotFound`].
///
/// # Errors
///
/// As [`fs::File::open`].
pub fn open_read(path: &Path) -> io::Result<fs::File> {
    retry("open", path, || read_options().open(path))
}

/// [`fs::OpenOptions`] for reading, with the delete-sharing of
/// [`open_read`] on Windows. For callers that add their own flags.
#[must_use]
pub fn read_options() -> fs::OpenOptions {
    let mut o = fs::OpenOptions::new();
    o.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE. Also
        // std's default; spelled out because a rename or remove depends
        // on it.
        o.share_mode(0x1 | 0x2 | 0x4);
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn raw(code: i32) -> io::Error {
        io::Error::from_raw_os_error(code)
    }

    #[test]
    fn only_access_denied_and_sharing_violation_are_busy_codes() {
        assert!(is_windows_busy_code(5));
        assert!(is_windows_busy_code(32));
        for other in [0, 2, 3, 6, 17, 31, 33, 80, 183] {
            assert!(!is_windows_busy_code(other), "{other}");
        }
    }

    /// Windows only: the same numbers are other errors on Unix (EIO,
    /// EPIPE), which are never retried there.
    #[test]
    fn busy_is_those_codes_on_windows_and_nothing_elsewhere() {
        assert_eq!(is_busy(&raw(5)), cfg!(windows));
        assert_eq!(is_busy(&raw(32)), cfg!(windows));
        assert!(!is_busy(&raw(2)));
        assert!(!is_busy(&io::Error::new(
            io::ErrorKind::PermissionDenied,
            "x"
        )));
        assert!(!is_busy(&io::Error::from(io::ErrorKind::NotFound)));
    }

    const NO_WAIT: [Duration; 5] = [Duration::ZERO; 5];

    #[test]
    fn a_busy_error_is_retried_until_it_clears() {
        let tries = Cell::new(0);
        let r = retry_with(
            &NO_WAIT,
            |e| e.raw_os_error() == Some(32),
            || {
                tries.set(tries.get() + 1);
                if tries.get() < 3 { Err(raw(32)) } else { Ok(7) }
            },
        );
        assert_eq!(r.unwrap(), 7);
        assert_eq!(tries.get(), 3);
    }

    #[test]
    fn a_busy_error_that_outlasts_the_delays_is_returned() {
        let tries = Cell::new(0);
        let r: io::Result<()> = retry_with(
            &NO_WAIT,
            |_| true,
            || {
                tries.set(tries.get() + 1);
                Err(raw(5))
            },
        );
        assert_eq!(r.unwrap_err().raw_os_error(), Some(5));
        assert_eq!(
            tries.get(),
            NO_WAIT.len() + 1,
            "one try, then one per delay"
        );
    }

    #[test]
    fn any_other_error_or_a_success_returns_at_once() {
        let tries = Cell::new(0);
        let r: io::Result<()> = retry_with(
            &NO_WAIT,
            |e| e.raw_os_error() == Some(5),
            || {
                tries.set(tries.get() + 1);
                Err(io::Error::from(io::ErrorKind::NotFound))
            },
        );
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::NotFound);
        assert_eq!(tries.get(), 1);
        tries.set(0);
        let r = retry_with(
            &NO_WAIT,
            |_| true,
            || {
                tries.set(tries.get() + 1);
                Ok(())
            },
        );
        assert!(r.is_ok());
        assert_eq!(tries.get(), 1);
    }

    /// The platform's retry: off Windows, one try, even for code 5.
    #[test]
    fn retry_tries_once_off_windows() {
        let tries = Cell::new(0);
        let r: io::Result<()> = retry("test", Path::new("x"), || {
            tries.set(tries.get() + 1);
            Err(raw(if cfg!(windows) { 2 } else { 5 }))
        });
        assert!(r.is_err());
        assert_eq!(tries.get(), 1);
    }

    /// A file that stays busy is logged once, then not again for a
    /// minute; another file is logged on its own.
    #[test]
    fn a_lasting_busy_file_is_logged_once_a_minute() {
        let mut last = HashMap::new();
        let t0 = Instant::now();
        let (a, b) = (Path::new("a"), Path::new("b"));
        assert!(log_due(&mut last, a, t0));
        assert!(!log_due(&mut last, a, t0 + Duration::from_secs(2)));
        assert!(log_due(&mut last, b, t0 + Duration::from_secs(2)));
        assert!(!log_due(&mut last, a, t0 + Duration::from_secs(59)));
        assert!(log_due(&mut last, a, t0 + LOG_EVERY));
        for i in 0..300 {
            log_due(&mut last, Path::new(&format!("p{i}")), t0);
        }
        assert!(last.len() <= 256, "{}", last.len());
    }

    #[test]
    fn the_delays_stay_under_a_second() {
        let total: Duration = DELAYS.iter().sum();
        assert!(total < Duration::from_secs(1), "{total:?}");
    }

    #[test]
    fn the_helpers_do_their_plain_operation() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        fs::write(&a, "one").unwrap();
        rename(&a, &b).unwrap();
        let mut text = String::new();
        io::Read::read_to_string(&mut open_read(&b).unwrap(), &mut text).unwrap();
        assert_eq!(text, "one");
        remove_file(&b).unwrap();
        assert_eq!(remove_file(&b).unwrap_err().kind(), io::ErrorKind::NotFound);
        assert_eq!(open_read(&b).unwrap_err().kind(), io::ErrorKind::NotFound);
    }
}
