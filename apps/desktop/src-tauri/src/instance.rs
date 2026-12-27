//! One copy of the app at a time on macOS (audit AD-04).
//!
//! A second launch asks the running copy to show its window and exits, so
//! the same local store is never opened twice. Everything this needs is in
//! a folder of the user's own, which no other account can enter:
//!
//! * `lock`: held (an advisory file lock) for as long as the app runs.
//!   Whoever holds it is the one copy.
//! * `sock`: where the one copy listens. A second launch connects and says
//!   `show`.
//!
//! The folder is used only when it is this user's and closed to everyone
//! else. If that can't be had, the app starts without the guard.
//!
//! macOS only: there, links reach the running copy as Apple Events, and a
//! launch from Finder or the Dock already brings it forward. Windows and
//! Linux use `tauri-plugin-single-instance` (a per-session mutex and the
//! session bus), which also hands a link of a second launch to the first.

use std::fs::{self, File, TryLockError};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// What a second launch says to the first.
const SHOW: &[u8] = b"show\n";
/// How long a second launch keeps trying to reach the first (which may be
/// between taking the lock and listening) or to take its place (it may be
/// going away).
const REACH_FOR: Duration = Duration::from_secs(2);
const REACH_EVERY: Duration = Duration::from_millis(100);
/// What the first answers.
const SHOWN: &[u8] = b"ok\n";
/// How long a second launch waits for that answer.
const ANSWER_WITHIN: Duration = Duration::from_millis(500);
/// How long after the answer the lock is tried once more, before this
/// launch steps aside.
const STILL_THERE_AFTER: Duration = Duration::from_millis(300);

/// How this launch stands.
#[derive(Debug)]
pub enum Start {
    /// The only copy. Keep the guard for as long as the app runs.
    First(Guard),
    /// Another copy of this user's runs and was asked to show its window.
    Second,
    /// The guard can't be set up here (why): run without it.
    Unguarded(String),
}

/// Held by the one copy: the lock, and where it listens.
#[derive(Debug)]
pub struct Guard {
    lock: File,
    listener: Option<UnixListener>,
}

/// The lock held while the app runs (kept in the app's state).
#[derive(Debug)]
pub struct Held(#[allow(dead_code)] File);

/// The folder for the guard under the app's own data folder, from the
/// user's home: `~/Library/Application Support/<identifier>/instance`.
/// `None` without a home directory: there is then no folder of the user's
/// own to use, and the shared temporary folder is never one.
#[must_use]
pub fn dir(home: Option<&std::ffi::OsStr>, identifier: &str) -> Option<PathBuf> {
    let home = Path::new(home?);
    home.is_absolute().then(|| {
        home.join("Library")
            .join("Application Support")
            .join(identifier)
            .join("instance")
    })
}

/// Make `dir` a folder of this user's that nobody else can enter, or say
/// why it isn't one.
fn private(dir: &Path) -> Result<(), String> {
    let at = |e: &dyn std::fmt::Display| format!("{}: {e}", dir.display());
    let mut b = fs::DirBuilder::new();
    b.recursive(true).mode(0o700);
    b.create(dir).map_err(|e| at(&e))?;
    let meta = fs::symlink_metadata(dir).map_err(|e| at(&e))?;
    if !meta.file_type().is_dir() {
        return Err(at(&"not a folder"));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|e| at(&e))?;
    }
    let meta = fs::symlink_metadata(dir).map_err(|e| at(&e))?;
    if !meta.file_type().is_dir() || meta.permissions().mode() & 0o077 != 0 {
        return Err(at(&"open to other users"));
    }
    // Whose it is: compared with a file made here and now, which is this
    // user's for certain.
    let probe = dir.join(format!(".probe-{}", std::process::id()));
    let _ = fs::remove_file(&probe);
    let made = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&probe)
        .and_then(|f| f.metadata());
    let _ = fs::remove_file(&probe);
    let mine = made.map_err(|e| at(&e))?.uid();
    if meta.uid() != mine {
        return Err(at(&"another user's folder"));
    }
    Ok(())
}

/// Take the place of the one copy in `dir`, or reach the copy that has it.
#[must_use]
pub fn start(dir: &Path) -> Start {
    if let Err(why) = private(dir) {
        return Start::Unguarded(why);
    }
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join("lock"));
    let lock = match lock {
        Ok(f) => f,
        Err(e) => return Start::Unguarded(format!("{}: {e}", dir.join("lock").display())),
    };
    let sock = dir.join("sock");
    let began = std::time::Instant::now();
    // The copy that holds the lock answered: it is asked once more, a
    // moment later, whether it still does.
    let mut answered = false;
    loop {
        match lock.try_lock() {
            Ok(()) => return Start::First(first(lock, &sock)),
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Error(e)) => {
                return Start::Unguarded(format!("{}: {e}", dir.display()));
            }
        }
        // Another copy has the lock. It may be on its way out (it restarts
        // itself after an update): so this launch steps aside only for a
        // copy that answers and still holds the lock a moment later, and
        // keeps trying for the lock meanwhile.
        if answered {
            return Start::Second;
        }
        if ask_to_show(&sock) {
            answered = true;
            std::thread::sleep(STILL_THERE_AFTER);
            continue;
        }
        if began.elapsed() >= REACH_FOR {
            // It holds the lock and doesn't answer: still the one copy.
            return Start::Second;
        }
        std::thread::sleep(REACH_EVERY);
    }
}

/// The lock is ours: listen where a second launch will ask.
fn first(lock: File, sock: &Path) -> Guard {
    // Whatever is at the path is left over.
    let _ = fs::remove_file(sock);
    let listener = UnixListener::bind(sock)
        .and_then(|l| {
            fs::set_permissions(sock, fs::Permissions::from_mode(0o600))?;
            Ok(l)
        })
        .map_err(|e| batonly_core::elog!("batonly: a second launch can't raise this window: {e}"))
        .ok();
    Guard { lock, listener }
}

/// Ask the copy listening at `sock` to show its window. True when it
/// answered.
fn ask_to_show(sock: &Path) -> bool {
    let Ok(mut s) = UnixStream::connect(sock) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(ANSWER_WITHIN));
    let _ = s.set_write_timeout(Some(ANSWER_WITHIN));
    if s.write_all(SHOW).is_err() {
        return false;
    }
    let mut answer = [0_u8; 8];
    let n = s.read(&mut answer).unwrap_or(0);
    answer[..n].starts_with(SHOWN)
}

impl Guard {
    /// Call `show` whenever a second launch asks for the window, on a
    /// thread of its own. Returns the lock to keep.
    pub fn serve(self, show: impl Fn() + Send + 'static) -> Held {
        if let Some(listener) = self.listener {
            let _ = std::thread::Builder::new()
                .name("batonly-instance".into())
                .spawn(move || {
                    for conn in listener.incoming() {
                        let Ok(mut conn) = conn else { continue };
                        let _ = conn.set_read_timeout(Some(Duration::from_secs(1)));
                        let mut said = [0_u8; 8];
                        let n = conn.read(&mut said).unwrap_or(0);
                        if said[..n].starts_with(b"show") {
                            show();
                            let _ = conn.set_write_timeout(Some(Duration::from_secs(1)));
                            let _ = conn.write_all(SHOWN);
                        }
                    }
                });
        }
        Held(self.lock)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    // Socket paths are short (104 bytes on macOS): a folder under /tmp,
    // as the user's own folder is in real use.
    fn folder() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("bi")
            .tempdir_in("/tmp")
            .unwrap()
    }

    #[test]
    fn a_second_launch_raises_the_first_and_steps_aside() {
        let tmp = folder();
        let dir = tmp.path().join("instance");
        let Start::First(guard) = start(&dir) else {
            panic!("the first launch is the one copy");
        };
        let (tx, rx) = mpsc::channel();
        let held = guard.serve(move || {
            let _ = tx.send(());
        });
        assert!(matches!(start(&dir), Start::Second));
        rx.recv_timeout(Duration::from_secs(5))
            .expect("the first copy was asked to show its window");
        // Once the first copy is gone, the next launch is the one copy.
        drop(held);
        assert!(matches!(start(&dir), Start::First(_)));
    }

    #[test]
    fn a_launch_while_the_first_copy_is_going_away_takes_its_place() {
        let tmp = folder();
        let dir = tmp.path().join("instance");
        // A copy that still answers, and goes away right after.
        let Start::First(guard) = start(&dir) else {
            panic!("the first launch is the one copy");
        };
        let (tx, rx) = mpsc::channel();
        let held = guard.serve(move || {
            let _ = tx.send(());
        });
        let leaving = std::thread::spawn(move || {
            rx.recv_timeout(Duration::from_secs(5)).unwrap();
            drop(held);
        });
        assert!(matches!(start(&dir), Start::First(_)), "nothing would run");
        leaving.join().unwrap();

        // A copy that holds the lock but is past answering, and goes away
        // while the launch still tries.
        let dir = tmp.path().join("other");
        let Start::First(guard) = start(&dir) else {
            panic!("the first launch is the one copy");
        };
        let leaving = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(400));
            drop(guard);
        });
        assert!(matches!(start(&dir), Start::First(_)), "nothing would run");
        leaving.join().unwrap();
    }

    #[test]
    fn the_folder_is_closed_to_other_users_and_so_are_its_files() {
        let tmp = folder();
        let dir = tmp.path().join("instance");
        // Left open by something earlier: closed before it is used.
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
        let Start::First(_guard) = start(&dir) else {
            panic!("the first launch is the one copy");
        };
        let mode = |p: &Path| fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join("lock")), 0o600);
        assert_eq!(mode(&dir.join("sock")), 0o600);
    }

    #[test]
    fn a_listener_nobody_holds_the_lock_for_does_not_stop_the_app() {
        let tmp = folder();
        let dir = tmp.path().join("instance");
        fs::create_dir(&dir).unwrap();
        // Something listens at the path, but holds no lock: not a copy of
        // the app. A launch is not turned away by it and tells it nothing.
        let other = UnixListener::bind(dir.join("sock")).unwrap();
        other.set_nonblocking(true).unwrap();
        assert!(matches!(start(&dir), Start::First(_)));
        assert!(other.accept().is_err(), "nothing was sent to it");
    }

    #[test]
    fn without_a_folder_of_the_users_own_the_app_starts_unguarded() {
        // No home: no folder, and never the shared temporary one.
        assert_eq!(dir(None, "ai.batonly.desktop"), None);
        assert_eq!(dir(Some("relative".as_ref()), "ai.batonly.desktop"), None);
        let d = dir(Some("/Users/a".as_ref()), "ai.batonly.desktop").unwrap();
        assert_eq!(
            d,
            Path::new("/Users/a/Library/Application Support/ai.batonly.desktop/instance")
        );
        // A path that can't be a folder: the app runs, without the guard.
        let tmp = folder();
        let file = tmp.path().join("file");
        fs::write(&file, b"").unwrap();
        assert!(matches!(start(&file.join("instance")), Start::Unguarded(_)));
        // A link in the folder's place is not followed.
        let real = tmp.path().join("real");
        fs::create_dir(&real).unwrap();
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(matches!(start(&link), Start::Unguarded(_)));
        assert!(!real.join("lock").exists());
    }
}
