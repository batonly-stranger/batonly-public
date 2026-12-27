//! One icon only: a lock in the sharing part's own folder.
//!
//! At start the icon takes `connector/sharing-icon.lock` under the data
//! folder it was given, waiting at most [`WAIT`]. If it is still held, the
//! icon ends with [`EXIT_HELD`]; the sharing part neither restarts it for
//! that nor counts it ([`crate::restart`]). After a hard stop of the
//! sharing part the old icon reads the end of its input, ends, and the OS
//! frees the lock for the next one.
//!
//! The file is empty and stays; it holds nothing. The folder is the sharing
//! part's owner-only folder, which the icon never creates.

use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// How long the icon waits for the lock.
pub const WAIT: Duration = Duration::from_secs(5);
/// How often it tries.
pub const EVERY: Duration = Duration::from_millis(100);
/// The exit code when another icon holds it.
pub const EXIT_HELD: u8 = 3;

/// The lock's path for the data folder `data_dir`.
#[must_use]
pub fn path(data_dir: &Path) -> PathBuf {
    data_dir.join("connector").join("sharing-icon.lock")
}

/// Why the lock was not taken.
#[derive(Debug)]
pub enum NotTaken {
    /// Another holder kept it for the whole wait.
    Held,
    /// The file could not be opened or locked.
    Io(io::Error),
}

/// Take the lock at `path`, trying every [`EVERY`] for at most `wait`.
/// The returned file holds it until it is dropped or the process ends.
///
/// # Errors
/// [`NotTaken::Held`] after `wait`; [`NotTaken::Io`] when the file can't be
/// opened (the folder is missing) or locked.
pub fn take(path: &Path, wait: Duration) -> Result<File, NotTaken> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)
        .map_err(NotTaken::Io)?;
    let until = Instant::now() + wait;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Error(e)) => return Err(NotTaken::Io(e)),
        }
        if Instant::now() >= until {
            return Err(NotTaken::Held);
        }
        std::thread::sleep(EVERY);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lock_is_in_the_sharing_parts_folder() {
        assert_eq!(
            path(Path::new("d")),
            Path::new("d").join("connector").join("sharing-icon.lock")
        );
    }

    #[test]
    fn a_second_icon_waits_then_gives_up_and_takes_it_once_free() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("connector")).unwrap();
        let p = path(dir.path());
        let first = take(&p, Duration::ZERO).unwrap();
        let t = Instant::now();
        let wait = Duration::from_millis(300);
        assert!(matches!(take(&p, wait), Err(NotTaken::Held)));
        assert!(t.elapsed() >= wait, "it waited");
        drop(first);
        let again = take(&p, Duration::ZERO).unwrap();
        // The file stays empty.
        assert_eq!(again.metadata().unwrap().len(), 0);
    }

    #[test]
    fn a_missing_folder_is_not_created() {
        let dir = tempfile::tempdir().unwrap();
        let p = path(dir.path());
        assert!(matches!(take(&p, Duration::ZERO), Err(NotTaken::Io(_))));
        assert!(!dir.path().join("connector").exists());
    }

    #[test]
    fn the_wait_and_its_code_are_the_designs() {
        assert_eq!(WAIT, Duration::from_secs(5));
        assert_eq!(EXIT_HELD, 3);
    }
}
