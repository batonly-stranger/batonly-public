//! The asking side's store opened beside another connection to it (#1340),
//! with its `-shm` file made unopenable as Windows refused the connector's
//! in #1337 (delete-pending, or held unshared) and, on Unix, by its
//! permissions. The helper's own tests are `batonly_core::sqlite_open`'s;
//! these hold the files (the same holds as the connector's tests).

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use std::cell::{Cell, RefCell};

use batonly_core::sqlite_open::{self, Pace, RETRY_FOR, RealPace, Retry};

use super::{Store, StoreError};

/// How the `-shm` file is made unopenable.
#[derive(Clone, Copy, Debug)]
enum Block {
    /// No permission for anyone (Unix).
    #[cfg(unix)]
    Mode000,
    /// Delete-pending: marked for deletion while another handle stays open,
    /// so every open is refused until that handle closes (Windows). Made
    /// with a delete-on-close handle: `DeleteFileW` deletes at once (POSIX
    /// semantics) on current NTFS.
    #[cfg(windows)]
    DeletePending,
    /// Held open without sharing.
    #[cfg(windows)]
    Unshared,
}

impl Block {
    /// Whether SQLite itself waits on this block before a try fails (it
    /// retries reading a delete-pending file's attributes for about 1.4 s,
    /// twice per try).
    fn sqlite_waits_itself(self) -> bool {
        #[cfg(windows)]
        {
            matches!(self, Self::DeletePending)
        }
        #[cfg(not(windows))]
        {
            let _ = self;
            false
        }
    }
}

/// The ways this system can block the file; none (the reason printed) as
/// root, whom permissions don't stop.
fn blocks() -> Vec<Block> {
    #[cfg(unix)]
    {
        if rustix::process::geteuid().is_root() {
            eprintln!(
                "skipped: running as root, whom file permissions do not stop, so the file can't be made unopenable"
            );
            return Vec::new();
        }
        vec![Block::Mode000]
    }
    #[cfg(windows)]
    {
        vec![Block::DeletePending, Block::Unshared]
    }
}

/// Until dropped, `path` can't be opened.
struct Held {
    path: PathBuf,
    #[cfg(windows)]
    _file: std::fs::File,
}

impl Drop for Held {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o600));
        }
        #[cfg(windows)]
        let _ = &self.path;
    }
}

fn hold_unchecked(path: &Path, how: Block) -> Held {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let Block::Mode000 = how;
        std::fs::write(path, b"").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap();
        Held {
            path: path.to_path_buf(),
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        const SHARE_ALL: u32 = 1 | 2 | 4; // read, write, delete
        const GENERIC_READ: u32 = 0x8000_0000;
        const DELETE: u32 = 0x0001_0000;
        const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
        let held = match how {
            Block::DeletePending => {
                let keep = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .share_mode(SHARE_ALL)
                    .open(path)
                    .unwrap();
                // Closed at once: the file is now delete-pending while
                // `keep` is open.
                drop(
                    std::fs::OpenOptions::new()
                        .access_mode(GENERIC_READ | DELETE)
                        .share_mode(SHARE_ALL)
                        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
                        .open(path)
                        .unwrap(),
                );
                keep
            }
            Block::Unshared => std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .share_mode(0)
                .open(path)
                .unwrap(),
        };
        Held {
            path: path.to_path_buf(),
            _file: held,
        }
    }
}

/// [`hold_unchecked`], checked: the file really can't be opened now.
fn hold(path: &Path, how: Block) -> Held {
    let held = hold_unchecked(path, how);
    let open = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path);
    assert!(
        open.is_err(),
        "{how:?}: {} can still be opened, so this test would test nothing",
        path.display()
    );
    held
}

fn release_after(held: Held, after: Duration) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        std::thread::sleep(after);
        drop(held);
    })
}

fn beside(db: &Path, suffix: &str) -> PathBuf {
    let mut s = db.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

/// A data directory with A's store made and closed (no `-wal` or `-shm`
/// left).
fn made() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = crate::requester::store_path(dir.path());
    drop(Store::open(&path).unwrap());
    for suffix in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(beside(&path, suffix));
    }
    (dir, path)
}

const NO_RETRY: Retry<'static> = Retry {
    within: Duration::ZERO,
    pace: &RealPace,
};

/// Without the retry, one refusal of the `-shm` open is #1337's error:
/// the file opened, then a first read failed with plain `SQLITE_CANTOPEN`.
/// The message (for the log and the terminal) is Dee's whole sentence: the
/// full path, the cause, what to do and the folder (#1573).
#[test]
fn a_blocked_shm_fails_the_first_read_with_plain_cantopen() {
    for how in blocks() {
        let (dir, path) = made();
        let _held = hold(&beside(&path, "-shm"), how);
        let e = Store::open_paced(&path, &NO_RETRY).err().unwrap();
        assert!(
            matches!(&e, StoreError::Unopenable { file, cause, .. }
                if file == "requester.sqlite" && sqlite_open::is_plain_cantopen(cause)),
            "{how:?}: {e:?}"
        );
        let shown = e.to_string();
        let folder = dir.path().display();
        assert_eq!(
            shown,
            format!(
                "database: {} could not be opened. Another program is using a file next to it, or this account isn't allowed to open it. Try again. If it keeps failing, make sure this account owns the files in {folder}.",
                path.display()
            ),
            "{how:?}"
        );
    }
}

/// Released after a moment, the store opens, for the app, `batonly task`
/// and the listing (`open_store`) alike.
#[test]
fn a_shm_released_after_a_moment_is_opened() {
    // The real clock with a bound no test waits out: it ends as soon as the
    // file is free, however slow a try is (on Windows SQLite holds its
    // process-wide shared-memory mutex while it waits on a delete-pending
    // `-shm`, about 2.8 s a try, and the tests run in parallel: #1360's first
    // Windows leg had an unshared try of 6.1 s). The default bound has its
    // own test.
    let long = Retry {
        within: Duration::from_secs(60),
        pace: &RealPace,
    };
    for how in blocks() {
        let (dir, path) = made();
        let moment = Duration::from_millis(200);
        let started = Instant::now();
        let t = release_after(hold(&beside(&path, "-shm"), how), moment);
        let r = crate::requester::open_store_by(dir.path(), &long.deadline()).map(drop);
        t.join().unwrap();
        assert!(r.is_ok(), "{how:?}: {r:?}");
        assert!(started.elapsed() >= moment, "{how:?}: it waited");
    }
}

/// Held for good, the open gives up at its bound: on the real clock it
/// waited the bound, and what it slept between tries adds up to no more
/// than the bound (measured by the clock it slept on, not by real time,
/// which load stretches, #1340).
#[test]
fn a_shm_held_for_good_fails_at_the_bound() {
    for how in blocks() {
        let (_dir, path) = made();
        let _held = hold(&beside(&path, "-shm"), how);
        let within = Duration::from_millis(300);
        let pace = Recorded::default();
        let started = Instant::now();
        let e = Store::open_paced(
            &path,
            &Retry {
                within,
                pace: &pace,
            },
        )
        .err()
        .unwrap();
        let took = started.elapsed();
        assert!(matches!(e, StoreError::Unopenable { .. }), "{how:?}: {e:?}");
        assert!(took >= within, "{how:?}: gave up after {took:?}");
        // Never slept past the bound. Whether it tried again in between
        // depends on how long one real try takes (a try can outlast the bound
        // under load), so that is shown on the stand-in clock
        // (`a_start_whose_store_never_opens_waits_the_bound_in_all`).
        let slept: Duration = pace.sleeps.borrow().iter().sum();
        assert!(slept <= within, "{how:?}: slept {:?}", pace.sleeps.borrow());
    }
}

/// The real clock, with every sleep on it recorded.
#[derive(Default)]
struct Recorded {
    sleeps: RefCell<Vec<Duration>>,
}

impl Pace for Recorded {
    fn now(&self) -> Instant {
        RealPace.now()
    }

    fn sleep(&self, d: Duration) {
        self.sleeps.borrow_mut().push(d);
        RealPace.sleep(d);
    }
}

/// A store whose file this account may not open (Unix, not root) is
/// reported at once, as before: not the retried error. Measured on the
/// stand-in clock with the real bound, not by real time (which any load can
/// stretch, #1340): the open sleeps before every new try and the clock
/// starts before the bound, so no sleep is one try.
#[test]
fn a_failed_open_of_the_file_itself_is_not_retried() {
    #[cfg(unix)]
    if !blocks().is_empty() {
        let (_dir, path) = made();
        let _held = hold(&path, Block::Mode000);
        let pace = FakePace::new();
        let e = Store::open_paced(
            &path,
            &Retry {
                within: RETRY_FOR,
                pace: &pace,
            },
        )
        .err()
        .unwrap();
        assert!(matches!(e, StoreError::Db(_)), "{e:?}");
        assert!(
            pace.sleeps.borrow().is_empty(),
            "tried again after {:?}",
            pace.sleeps.borrow()
        );
    }
}

/// The app's start (and `batonly task host`'s) that still can't open the
/// store says how to try again. The app's window gets words with no path;
/// `batonly task host`'s terminal names the path and its folder (Dee, 14 Dec).
#[test]
fn a_start_that_still_cannot_open_the_store_says_how_to_try_again() {
    use crate::relay_backend::{ModelKeys, RelayBackend};
    use crate::requester::Holder;
    for how in blocks() {
        for (holder, next) in [
            (Holder::DesktopApp, "quit Batonly and open it again"),
            (Holder::Host, "start `batonly task host` again"),
        ] {
            if how.sqlite_waits_itself() && matches!(holder, Holder::Host) {
                continue; // the same, slower
            }
            let (dir, path) = made();
            let _held = hold(&beside(&path, "-shm"), how);
            let keys = ModelKeys {
                file: dir.path().join("no-key"),
                api_base: "http://127.0.0.1:9/api/v1".into(),
            };
            let Err(e) = RelayBackend::start_configured(dir.path(), None, keys, holder, |_| {})
            else {
                panic!("{how:?} {holder:?}: started");
            };
            let shown = e.to_string();
            let folder = dir.path().to_string_lossy().into_owned();
            if matches!(holder, Holder::DesktopApp) {
                assert!(
                    shown.contains(sqlite_open::UNOPENABLE_APP_TEXT) && shown.contains(next),
                    "{how:?} {holder:?}: {shown}"
                );
                assert!(
                    !shown.contains(&folder) && !shown.contains("requester.sqlite"),
                    "the app's text holds a path: {shown}"
                );
            } else {
                assert!(
                    shown.contains(&path.display().to_string())
                        && shown.contains("could not be opened. ")
                        && shown.contains(sqlite_open::UNOPENABLE_CAUSE)
                        && shown.contains(&format!("owns the files in {folder}"))
                        && shown.contains(next),
                    "{how:?} {holder:?}: {shown}"
                );
            }
        }
    }
}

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

/// The app's start whose store never opens waits [`RETRY_FOR`] in all, on
/// the stand-in clock: its steps (the read-only check, the setup) and its
/// two opens (the worker's and the reading one) share one deadline. With a
/// `-wal` beside the store the read-only check reads through `-shm` and
/// meets the refusal; without one the setup does. Any later open on the
/// same deadline makes one try, without waiting.
#[test]
fn a_start_whose_store_never_opens_waits_the_bound_in_all() {
    use crate::relay_backend::{ModelKeys, RelayBackend};
    use crate::requester::Holder;
    for how in blocks().into_iter().filter(|b| !b.sqlite_waits_itself()) {
        for pending_wal in [false, true] {
            let (dir, path) = made();
            if pending_wal {
                std::fs::write(beside(&path, "-wal"), b"").unwrap();
            }
            let _held = hold(&beside(&path, "-shm"), how);
            let pace = FakePace::new();
            let deadline = Retry {
                within: RETRY_FOR,
                pace: &pace,
            }
            .deadline();
            let keys = ModelKeys {
                file: dir.path().join("no-key"),
                api_base: "http://127.0.0.1:9/api/v1".into(),
            };
            let r = RelayBackend::start_inner(
                dir.path(),
                None,
                keys,
                Holder::DesktopApp,
                |_| {},
                &deadline,
            );
            assert!(r.is_err(), "{how:?} wal {pending_wal}: started");
            // Every wait went through the stand-in clock, which never
            // sleeps: the bound was reached on it, not in real time (a
            // real-time ceiling here would only measure the machine's load,
            // #1340).
            assert_eq!(pace.slept.get(), RETRY_FOR, "{how:?} wal {pending_wal}");
            assert!(
                pace.sleeps.borrow().len() > 5,
                "{how:?} wal {pending_wal}: tried again"
            );
            assert!(deadline.passed());
            // The next open on the same deadline: one try, no wait.
            let tries = pace.sleeps.borrow().len();
            assert!(crate::requester::open_store_by(dir.path(), &deadline).is_err());
            assert_eq!(
                pace.sleeps.borrow().len(),
                tries,
                "{how:?}: no more waiting"
            );
        }
    }
}
