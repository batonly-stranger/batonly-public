//! The stores' opens beside a running connector (#1337): the shared
//! helper, [`batonly_core::sqlite_open`], used by [`crate::daemon::wire`],
//! [`crate::store`] and the read-only looks. Its tests here open the
//! connector's real stores.

pub(crate) use batonly_core::sqlite_open::{
    DEFAULT, Retry, connect, connect_read_only, file_name, open_retrying, read_only,
};
#[cfg(test)]
pub(crate) use batonly_core::sqlite_open::{Pace, RETRY_FOR, RealPace, is_plain_cantopen};

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::time::{Duration, Instant};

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

    /// The stores' opens against real files: the `-shm` file made
    /// unopenable as Windows refused it in #1337 (delete-pending, or held
    /// unshared) and, on Unix, by its permissions.
    mod files {
        use super::super::{DEFAULT, RETRY_FOR, RealPace, Retry};
        use super::FakePace;
        use crate::daemon::wire::{WireError, WireStore};
        use crate::store::{StoreError, TaskStore};
        use std::path::{Path, PathBuf};
        use std::time::{Duration, Instant};

        /// How the `-shm` file is made unopenable.
        #[derive(Clone, Copy, Debug)]
        enum Block {
            /// No permission for anyone (Unix).
            #[cfg(unix)]
            Mode000,
            /// Delete-pending: marked for deletion while another handle
            /// stays open, so every open is refused (`ERROR_ACCESS_DENIED`)
            /// until that handle closes (Windows). Made with a handle opened
            /// delete-on-close, since `DeleteFileW` deletes at once (POSIX
            /// semantics) on current NTFS.
            #[cfg(windows)]
            DeletePending,
            /// Held open without sharing (`ERROR_SHARING_VIOLATION`).
            #[cfg(windows)]
            Unshared,
        }

        impl Block {
            /// Whether SQLite itself waits on this block before it fails a
            /// try: before each `-shm` open it reads the file's attributes,
            /// retrying a refusal for about 1.4 s (`winIsDir`), twice per
            /// try (read-write, then read-only), and a delete-pending file
            /// refuses that read. It waits holding its process-wide
            /// shared-memory mutex, so other connections in the process wait
            /// too. An unshared file's attributes still read: no wait.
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

        /// The ways this system can block the file; none (with the reason
        /// printed) when it can't, as root, whom permissions don't stop.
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
                    let _ = std::fs::set_permissions(
                        &self.path,
                        std::fs::Permissions::from_mode(0o600),
                    );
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
                        // Closed at once: the file is now delete-pending
                        // while `keep` is open.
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

        /// Release `held` after `after`, on another thread.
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

        /// A wire store and a task store, made and closed (so no `-wal` or
        /// `-shm` is left), in a fresh folder.
        fn stores() -> (tempfile::TempDir, PathBuf, PathBuf) {
            let dir = tempfile::tempdir().unwrap();
            let wire = dir.path().join("wire.sqlite");
            let tasks = dir.path().join("tasks.sqlite");
            drop(WireStore::open(&wire).unwrap());
            drop(TaskStore::open(&tasks).unwrap());
            // Closed: whatever SQLite left of its working files goes.
            for p in [&wire, &tasks] {
                for suffix in ["-wal", "-shm"] {
                    let _ = std::fs::remove_file(beside(p, suffix));
                }
            }
            (dir, wire, tasks)
        }

        /// One way of opening the stores, for a loop over them.
        type Try = Box<dyn Fn(&Path, &Path) -> Result<(), String>>;

        /// One read-only look at a data directory, for a loop over them.
        type Look = Box<dyn Fn(&Path) -> Result<(), String>>;

        const NO_RETRY: Retry<'static> = Retry {
            within: Duration::ZERO,
            pace: &RealPace,
        };

        /// The real clock with a bound no test waits out: an open that must
        /// succeed once the file is free ends then, however slow a try is.
        /// A try can be slow for real here: on Windows SQLite holds its
        /// process-wide shared-memory mutex while it waits on a
        /// delete-pending `-shm` (about 2.8 s a try), and the tests run in
        /// parallel (#1360's first Windows leg: an unshared try took 6.1 s
        /// behind another test's). So no real-time ceiling is safe here.
        const LONG: Retry<'static> = Retry {
            within: Duration::from_secs(60),
            pace: &RealPace,
        };

        /// Without the retry, one refusal of the `-shm` open is the error of
        /// #1337: the file opened, then its first read failed with plain
        /// `SQLITE_CANTOPEN`. The message (for the log and the
        /// terminal) names the full path and its folder, the cause and what
        /// to do (#1573, Dee's words).
        #[test]
        fn a_blocked_shm_fails_the_first_read_with_plain_cantopen() {
            for how in blocks() {
                let (dir, wire, tasks) = stores();
                let held = hold(&beside(&wire, "-shm"), how);
                let e = WireStore::open_paced(&wire, &NO_RETRY).err().unwrap();
                assert!(
                    matches!(&e, WireError::Unopenable { file, cause, .. } if file == "wire.sqlite" && super::super::is_plain_cantopen(cause)),
                    "{how:?}: {e:?}"
                );
                let shown = e.to_string();
                assert!(
                    shown.contains(&wire.display().to_string())
                        && shown.contains("could not be opened. ")
                        && shown.contains(batonly_core::sqlite_open::UNOPENABLE_CAUSE)
                        && shown.contains(&format!("owns the files in {}", dir.path().display()))
                        && !shown.contains("unable to open database file"),
                    "{shown}"
                );
                drop(held);
                let held = hold(&beside(&tasks, "-shm"), how);
                let e = TaskStore::open_paced(&tasks, &NO_RETRY).err().unwrap();
                assert!(
                    matches!(&e, StoreError::Unopenable { file, cause, .. } if file == "tasks.sqlite" && super::super::is_plain_cantopen(cause)),
                    "{how:?}: {e:?}"
                );
                drop(held);
            }
        }

        /// Released after a moment, every open of the stores succeeds: the
        /// wire store's, its schema check, and the task store's, read-write
        /// and read-only. On the real clock with a long bound ([`LONG`]): it
        /// ends as soon as the file is free, and no load makes it give up
        /// (the default bound has its own test).
        #[test]
        fn a_shm_released_after_a_moment_is_opened() {
            for how in blocks() {
                let (_dir, wire, tasks) = stores();
                let moment = Duration::from_millis(200);
                let tries: [(&str, Try); 4] = [
                    (
                        "wire open",
                        Box::new(|w, _| {
                            WireStore::open_paced(w, &LONG)
                                .map(drop)
                                .map_err(|e| e.to_string())
                        }),
                    ),
                    (
                        "wire schema",
                        Box::new(|w, _| {
                            WireStore::check_schema_paced(w, &LONG).map_err(|e| e.to_string())
                        }),
                    ),
                    (
                        "task open",
                        Box::new(|_, t| {
                            TaskStore::open_paced(t, &LONG)
                                .map(drop)
                                .map_err(|e| e.to_string())
                        }),
                    ),
                    (
                        "task read-only",
                        Box::new(|_, t| {
                            TaskStore::open_read_only_paced(t, &LONG)
                                .map(drop)
                                .map_err(|e| e.to_string())
                        }),
                    ),
                ];
                for (what, open) in tries {
                    let db = if what.starts_with("wire") {
                        &wire
                    } else {
                        &tasks
                    };
                    let shm = beside(db, "-shm");
                    let _ = std::fs::remove_file(&shm);
                    let started = Instant::now();
                    let t = release_after(hold(&shm, how), moment);
                    let r = open(&wire, &tasks);
                    t.join().unwrap();
                    assert!(r.is_ok(), "{how:?} {what}: {r:?}");
                    assert!(started.elapsed() >= moment, "{how:?} {what}: it waited");
                }
            }
        }

        /// Held for good, the open gives up at its bound with the plain
        /// message: on the real clock it waited the bound, and what it slept
        /// between tries adds up to no more than the bound (measured by the
        /// clock it slept on, not by real time, which load stretches, #1340).
        #[test]
        fn a_shm_held_for_good_fails_at_the_bound() {
            for how in blocks() {
                let (_dir, wire, _tasks) = stores();
                let _held = hold(&beside(&wire, "-shm"), how);
                let within = Duration::from_millis(300);
                let pace = Recorded::default();
                let started = Instant::now();
                let e = WireStore::open_paced(
                    &wire,
                    &Retry {
                        within,
                        pace: &pace,
                    },
                )
                .err()
                .unwrap();
                let took = started.elapsed();
                assert!(matches!(e, WireError::Unopenable { .. }), "{how:?}: {e:?}");
                assert!(took >= within, "{how:?}: gave up after {took:?}");
                // Never slept past the bound. Whether it tried again in between
                // depends on how long one real try takes (a try can outlast the
                // bound under load), so that is shown on the stand-in clock
                // (`a_real_store_gives_up_at_the_bound_on_the_stand_in_clock`).
                let slept: Duration = pace.sleeps.borrow().iter().sum();
                assert!(slept <= within, "{how:?}: slept {:?}", pace.sleeps.borrow());
            }
        }

        /// The real clock, with every sleep on it recorded.
        #[derive(Default)]
        struct Recorded {
            sleeps: std::cell::RefCell<Vec<Duration>>,
        }

        impl super::super::Pace for Recorded {
            fn now(&self) -> Instant {
                RealPace.now()
            }

            fn sleep(&self, d: Duration) {
                self.sleeps.borrow_mut().push(d);
                RealPace.sleep(d);
            }
        }

        /// On the stand-in clock, a real store whose `-shm` is held for good
        /// is tried again until the bound, then reported: the waits are the
        /// clock's, not real. Not with a block SQLite waits on itself: every
        /// try would wait for real (and hold SQLite's mutex meanwhile).
        #[test]
        fn a_real_store_gives_up_at_the_bound_on_the_stand_in_clock() {
            for how in blocks().into_iter().filter(|b| !b.sqlite_waits_itself()) {
                let (_dir, wire, _tasks) = stores();
                let _held = hold(&beside(&wire, "-shm"), how);
                let pace = FakePace::new();
                let e = WireStore::open_paced(
                    &wire,
                    &Retry {
                        within: RETRY_FOR,
                        pace: &pace,
                    },
                )
                .err()
                .unwrap();
                assert!(matches!(e, WireError::Unopenable { .. }), "{how:?}: {e:?}");
                // Every wait went through the stand-in clock, which never
                // sleeps: the bound was reached on it, not in real time (a
                // real-time ceiling here would only measure the machine's
                // load, #1340).
                assert_eq!(pace.slept.get(), RETRY_FOR, "{how:?}");
                assert!(pace.sleeps.borrow().len() > 5, "{how:?}: tried again");
            }
        }

        /// A store that can't be opened at all is reported at once, as
        /// before: a missing folder, and (Unix, not root) a file this
        /// account may not open. Neither is the retried error. Measured on
        /// the stand-in clock with the real bound, not by real time (which
        /// any load can stretch, #1340): the open sleeps before every new
        /// try and the clock starts before the bound, so no sleep is one
        /// try.
        #[test]
        fn a_failed_open_of_the_file_itself_is_not_retried() {
            let tried_once = |pace: &FakePace, what: &str| {
                assert!(
                    pace.sleeps.borrow().is_empty(),
                    "{what}: tried again after {:?}",
                    pace.sleeps.borrow()
                );
            };
            let dir = tempfile::tempdir().unwrap();
            let missing = dir.path().join("missing").join("wire.sqlite");
            let pace = FakePace::new();
            let retry = Retry {
                within: RETRY_FOR,
                pace: &pace,
            };
            let e = WireStore::open_paced(&missing, &retry).err().unwrap();
            assert!(matches!(e, WireError::Db(_)), "{e:?}");
            tried_once(&pace, "wire open, missing folder");
            let e = TaskStore::open_read_only_paced(&missing, &retry)
                .err()
                .unwrap();
            assert!(matches!(e, StoreError::Sqlite(_)), "{e:?}");
            tried_once(&pace, "task read-only open, missing folder");
            #[cfg(unix)]
            if !blocks().is_empty() {
                let (_dir, wire, _tasks) = stores();
                let _held = hold(&wire, Block::Mode000);
                let e = WireStore::open_paced(&wire, &retry).err().unwrap();
                assert!(matches!(e, WireError::Db(_)), "{e:?}");
                tried_once(&pace, "wire open, file not ours to open");
            }
        }

        /// Windows: SQLite rides out a `-wal` held unshared for a moment by
        /// itself (it retries that open for about 1.4 s), which the `-shm`
        /// open does not: the gap #1337 fell into.
        #[cfg(windows)]
        #[test]
        fn windows_sqlite_itself_rides_out_a_wal_held_for_a_moment() {
            let (_dir, wire, _tasks) = stores();
            let wal = beside(&wire, "-wal");
            std::fs::write(&wal, b"").unwrap();
            let t = release_after(hold(&wal, Block::Unshared), Duration::from_millis(200));
            let r = WireStore::check_schema_paced(&wire, &NO_RETRY);
            t.join().unwrap();
            assert!(r.is_ok(), "{r:?}");
        }

        /// A command queued through an open that had to be tried again is
        /// queued once. On the long bound ([`LONG`]), not the product's two
        /// seconds: on Windows a try can outlast that behind another test's
        /// wait on SQLite's process-wide shared-memory mutex, and the open
        /// then gives up with the file long free (#1556).
        #[test]
        fn a_retried_open_queues_the_command_once() {
            for how in blocks() {
                let data = tempfile::tempdir().unwrap();
                let cdir = crate::daemon::connector_dir(data.path());
                std::fs::create_dir_all(&cdir).unwrap();
                let wire = cdir.join("wire.sqlite");
                drop(WireStore::open(&wire).unwrap());
                let t = release_after(
                    hold(&beside(&wire, "-shm"), how),
                    Duration::from_millis(200),
                );
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let out = rt
                    .block_on(crate::daemon::submit_command_paced(
                        data.path(),
                        &serde_json::json!({"op": "instance.list"}),
                        Duration::ZERO,
                        |_| {},
                        LONG.within,
                    ))
                    .unwrap();
                t.join().unwrap();
                assert!(
                    matches!(out, crate::daemon::CommandOutcome::Queued(_)),
                    "{how:?}: {out:?}"
                );
                // The retried open did queue it (without the retry, the
                // submit fails), and one row is ours.
                let rows = WireStore::open(&wire).unwrap().pending_commands().unwrap();
                assert_eq!(rows.len(), 1, "{how:?}: {rows:?}");
                assert_eq!(rows[0].body["op"], "instance.list", "{how:?}");
            }
        }

        /// The connector's read-only looks at its wire store (the
        /// supervisor's health, re-verification views, the pause and the
        /// doctor's key change rows) ride out a `-shm` refused for a
        /// moment; held for good, the health read and the doctor say they
        /// could not read it, never that all is well.
        #[test]
        fn the_read_only_looks_ride_out_a_moment_and_say_when_they_cannot_read() {
            for how in blocks() {
                let data = tempfile::tempdir().unwrap();
                let cdir = crate::daemon::connector_dir(data.path());
                std::fs::create_dir_all(&cdir).unwrap();
                let wire = cdir.join("wire.sqlite");
                drop(WireStore::open(&wire).unwrap());
                let _ = std::fs::remove_file(beside(&wire, "-shm"));
                let shm = beside(&wire, "-shm");
                let dir = data.path();
                let looks: [(&str, Look); 4] = [
                    (
                        "health",
                        Box::new(|d| {
                            crate::daemon::supervise::health(d)
                                .map(drop)
                                .map_err(|e| e.to_string())
                        }),
                    ),
                    (
                        "views",
                        Box::new(|d| {
                            crate::daemon::reverify::views(d)
                                .map(drop)
                                .map_err(|e| e.to_string())
                        }),
                    ),
                    (
                        "paused",
                        Box::new(|d| {
                            crate::daemon::activity::sharing_paused(d)
                                .map(drop)
                                .map_err(|e| e.to_string())
                        }),
                    ),
                    (
                        "doctor",
                        Box::new(|d| {
                            let rows = crate::daemon::own_rotation_doctor::checks(d, 0);
                            match rows.iter().find(|c| c.detail.contains("cannot be read")) {
                                Some(c) => Err(c.detail.clone()),
                                None => Ok(()),
                            }
                        }),
                    ),
                ];
                for (what, look) in &looks {
                    let _ = std::fs::remove_file(&shm);
                    let t = release_after(hold(&shm, how), Duration::from_millis(200));
                    let r = look(dir);
                    t.join().unwrap();
                    assert!(r.is_ok(), "{how:?} {what}: {r:?}");
                }
                // Held for good: no clean report.
                if how.sqlite_waits_itself() {
                    continue; // the same answer, slower
                }
                let _ = std::fs::remove_file(&shm);
                let _held = hold(&shm, how);
                let health = crate::daemon::supervise::health(dir);
                assert!(health.is_err(), "{how:?}: {health:?}");
                let rows = crate::daemon::own_rotation_doctor::checks(dir, 0);
                assert!(
                    rows.iter().any(|c| c.detail.contains("cannot be read")),
                    "{how:?}: {:?}",
                    rows.iter().map(|c| &c.detail).collect::<Vec<_>>()
                );
            }
        }

        #[test]
        fn the_default_bound_is_two_seconds_on_the_real_clock() {
            assert_eq!(DEFAULT.within, Duration::from_secs(2));
        }
    }
}
