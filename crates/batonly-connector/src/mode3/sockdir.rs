//! The attempt's short socket directory, `/tmp/bt-<8 random>/` (§ 7.3).
//!
//! `ControlPath` and the attach socket live here, not in the attempt's data
//! directory: a path under `<data>/mode3/<uuid>/` is about 87 bytes, and
//! `ssh` appends a 17-byte temporary suffix while it creates the control
//! socket, past macOS's 104-byte `sun_path` limit.

use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};

use super::registry::{ATTACH_SOCKET, CONTROL_SOCKET};

/// Where socket directories go. Fixed, not `$TMPDIR` (which is long on macOS).
pub const SOCKET_ROOT: &str = "/tmp";

/// The prefix of a socket directory's name.
pub const SOCKET_DIR_PREFIX: &str = "bt-";

/// macOS's `sun_path` size; Linux's is 108.
pub const SUN_PATH_MAX: usize = 104;

/// What `ssh` appends to `ControlPath` for the temporary socket it binds
/// before renaming it into place: `.` and 16 random characters.
pub const SSH_TEMP_SUFFIX: usize = 17;

/// How many names to try before giving up.
const ATTEMPTS: usize = 32;

/// One attempt's socket directory: created `0700` and owned by this user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketDir {
    path: PathBuf,
}

impl SocketDir {
    /// Creates a new directory under [`SOCKET_ROOT`].
    ///
    /// # Errors
    ///
    /// No free name after 32 tries, or the directory can't be created or
    /// isn't safe.
    pub fn create() -> io::Result<Self> {
        Self::create_in(Path::new(SOCKET_ROOT))
    }

    /// Creates a new directory under `root` (tests).
    ///
    /// # Errors
    ///
    /// As [`SocketDir::create`].
    pub fn create_in(root: &Path) -> io::Result<Self> {
        for _ in 0..ATTEMPTS {
            let path = root.join(format!("{SOCKET_DIR_PREFIX}{}", random_name()));
            // `mkdir` with the mode, never `create_dir_all`: an existing name
            // (anyone's, or a symlink planted in /tmp) is skipped, not reused.
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => {
                    let dir = Self { path };
                    dir.check()?;
                    return Ok(dir);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "no free Mode 3 socket directory name",
        ))
    }

    /// An existing directory, after [`SocketDir::check`] (the wrapper and the
    /// teardown use this).
    ///
    /// # Errors
    ///
    /// The directory isn't safe.
    pub fn open(path: impl Into<PathBuf>) -> io::Result<Self> {
        let dir = Self { path: path.into() };
        dir.check()?;
        Ok(dir)
    }

    /// The directory must be a real directory (not a symlink), owned by this
    /// user, with no group or other access.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::PermissionDenied`] when it isn't.
    pub fn check(&self) -> io::Result<()> {
        let m = fs::symlink_metadata(&self.path)?;
        let uid = rustix::process::geteuid().as_raw();
        if m.is_dir() && m.uid() == uid && m.mode().trailing_zeros() >= 6 {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("unsafe Mode 3 socket directory {}", self.path.display()),
            ))
        }
    }

    /// The directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The master's `ControlPath`.
    #[must_use]
    pub fn control_path(&self) -> PathBuf {
        self.path.join(CONTROL_SOCKET)
    }

    /// The attach socket.
    #[must_use]
    pub fn attach_socket(&self) -> PathBuf {
        self.path.join(ATTACH_SOCKET)
    }

    /// Removes the directory and everything in it, after checking it is
    /// still ours.
    ///
    /// # Errors
    ///
    /// It isn't safe, or can't be removed. A missing directory is fine.
    pub fn remove(&self) -> io::Result<()> {
        match self.check() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            r => r?,
        }
        fs::remove_dir_all(&self.path)
    }
}

fn random_name() -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).expect("OS random source");
    b.iter()
        .map(|x| char::from(ALPHABET[usize::from(*x) % ALPHABET.len()]))
        .collect()
}

/// The longest socket path an attempt uses, plus `ssh`'s temporary suffix,
/// for a directory at `dir`.
#[must_use]
pub fn longest_socket_path(dir: &Path) -> usize {
    let longest = CONTROL_SOCKET.len().max(ATTACH_SOCKET.len());
    dir.as_os_str().len() + 1 + longest + SSH_TEMP_SUFFIX
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn creates_a_private_short_directory_and_removes_it() {
        let d = SocketDir::create().unwrap();
        let name = d.path().file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with("bt-") && name.len() == 11, "{name}");
        assert!(d.path().starts_with("/tmp"));
        let m = fs::metadata(d.path()).unwrap();
        assert_eq!(m.permissions().mode() & 0o777, 0o700);
        // `/tmp/bt-xxxxxxxx/ctl` + ssh's suffix: 37 bytes, far below 104.
        let n = longest_socket_path(d.path());
        assert_eq!(n, "/tmp/bt-xxxxxxxx/ctl".len() + SSH_TEMP_SUFFIX);
        assert!(n < SUN_PATH_MAX / 2, "{n}");
        assert!(d.control_path().as_os_str().len() + SSH_TEMP_SUFFIX < SUN_PATH_MAX);
        fs::write(d.path().join("f"), b"x").unwrap();
        d.remove().unwrap();
        assert!(!d.path().exists());
        d.remove().unwrap();
    }

    #[test]
    fn the_data_directory_would_be_too_long() {
        // Why the sockets don't live in <data>/mode3/<task_id>/ (review P4).
        let data = Path::new("/Users/someone/Library/Application Support/batonly");
        let dir = data
            .join("mode3")
            .join("0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b");
        assert!(longest_socket_path(&dir) > SUN_PATH_MAX);
    }

    #[test]
    fn unsafe_directories_are_refused() {
        let root = tempfile::tempdir().unwrap();
        let d = SocketDir::create_in(root.path()).unwrap();
        fs::set_permissions(d.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(SocketDir::open(d.path()).is_err());
        assert!(d.remove().is_err());
        fs::set_permissions(d.path(), fs::Permissions::from_mode(0o700)).unwrap();
        SocketDir::open(d.path()).unwrap();
        // A symlink to a private directory isn't one.
        let link = root.path().join("bt-link");
        std::os::unix::fs::symlink(d.path(), &link).unwrap();
        assert!(SocketDir::open(&link).is_err());
        d.remove().unwrap();
    }

    #[test]
    fn each_directory_is_new() {
        let root = tempfile::tempdir().unwrap();
        let a = SocketDir::create_in(root.path()).unwrap();
        let b = SocketDir::create_in(root.path()).unwrap();
        assert_ne!(a, b);
    }
}
