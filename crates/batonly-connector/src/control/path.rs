//! Where the control socket lives, the folder checks, the bind and the
//! pointer file (ui-contract.md § 5.1); on Windows, the pipe's name.
//!
//! The socket is `<data dir>/connector/control.sock` when that path fits
//! in [`PATH_MAX_BYTES`]; otherwise `<base>/batonly-<h>/control.sock`, where
//! `<base>` is the per-user temporary folder (macOS: `$TMPDIR`, the
//! `/var/folders/…/T/` folder; Linux: `$XDG_RUNTIME_DIR`) and `<h>` the
//! first 16 hex digits of the SHA-256 of the absolute data dir path. Never
//! the shared `/tmp`, never Linux's abstract namespace. The connector and
//! its clients must see the same `$TMPDIR` (a documented limit: macOS's
//! `confstr` would need `unsafe`).
//!
//! On Windows (PR E2c) there is no folder: the endpoint is the named pipe
//! `\\.\pipe\batonly-connector-<h>`, the same `<h>` ([`pipe_name`]).
//! The pointer file is the same on both.

#[cfg(unix)]
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write as _};
#[cfg(unix)]
use std::os::unix::fs::{
    DirBuilderExt as _, FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _,
};
#[cfg(unix)]
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use crate::daemon::DaemonLock;
#[cfg(unix)]
use rustix::fs::{FileType, Mode, OFlags};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

/// The longest socket path, in bytes: `sun_path` holds 104 bytes on macOS
/// and 108 on Linux, its NUL included; 100 leaves room on both.
#[cfg(unix)]
pub(crate) const PATH_MAX_BYTES: usize = 100;

/// The socket's file name.
#[cfg(unix)]
pub(crate) const SOCKET_NAME: &str = "control.sock";

/// The control pipe's name before `<h>` (Windows).
pub(crate) const PIPE_PREFIX: &str = r"\\.\pipe\batonly-connector-";

/// The pointer file's name, in `<data dir>/connector/`.
pub(crate) const POINTER_NAME: &str = "control.path";

/// The pointer file codes (ui-contract.md § 5.8, family `connector`).
pub(crate) mod code {
    /// The socket's folder or path fails the checks.
    pub(crate) const CONTROL_PATH_UNSAFE: &str = "control_path_unsafe";
    /// The default path is too long and there is no usable per-user folder.
    pub(crate) const CONTROL_PATH_UNAVAILABLE: &str = "control_path_unavailable";
    /// Every code the pointer file can carry.
    #[cfg(all(test, unix))]
    pub(crate) const ALL: &[&str] = &[CONTROL_PATH_UNSAFE, CONTROL_PATH_UNAVAILABLE];
}

/// What is wrong with a folder, the socket path or the pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Problem {
    /// A symbolic link.
    #[cfg(unix)]
    Link,
    /// Owned by another user.
    #[cfg(unix)]
    NotOwner,
    /// Group or other permission bits are set.
    #[cfg(unix)]
    OpenToOthers,
    /// Something other than a socket is at the socket's path.
    #[cfg(unix)]
    NotSocket,
    /// The folder is not a folder.
    #[cfg(unix)]
    NotFolder,
    /// The per-user folder is the shared `/tmp` (or under it).
    #[cfg(unix)]
    SharedTemp,
    /// Windows: a pipe of that name exists already (another process made
    /// it first); it is refused, never joined.
    #[cfg(any(windows, test))]
    PipeTaken,
}

impl Problem {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            #[cfg(unix)]
            Self::Link => "link",
            #[cfg(unix)]
            Self::NotOwner => "not_owner",
            #[cfg(unix)]
            Self::OpenToOthers => "open_to_others",
            #[cfg(unix)]
            Self::NotSocket => "not_socket",
            #[cfg(unix)]
            Self::NotFolder => "not_folder",
            #[cfg(unix)]
            Self::SharedTemp => "shared_temp",
            #[cfg(any(windows, test))]
            Self::PipeTaken => "pipe_taken",
        }
    }
}

/// Why there is no socket.
#[derive(Debug)]
pub(crate) enum NoSocket {
    /// `control_path_unsafe`.
    Unsafe { path: PathBuf, problem: Problem },
    /// `control_path_unavailable`.
    #[cfg(unix)]
    Unavailable,
    /// `control_path_unavailable` with `problem: path_not_utf8`: the data
    /// dir's path is not UTF-8, so the pointer file could not name it as
    /// it is.
    NotUtf8,
    /// Making the folder or binding failed.
    Io(io::Error),
}

impl NoSocket {
    /// The pointer file's `{"code", "params"}`.
    pub(crate) fn pointer(&self) -> Value {
        let (code, params) = self.coded();
        json!({"code": code, "params": params})
    }

    /// The code and its params, as the pointer file carries them (and a
    /// client that derives the path itself reports them,
    /// [`crate::control_client::expected_socket`]).
    pub(crate) fn coded(&self) -> (&'static str, Value) {
        match self {
            Self::Unsafe { path, problem } => (
                code::CONTROL_PATH_UNSAFE,
                json!({"path": path.to_string_lossy(), "problem": problem.as_str()}),
            ),
            Self::NotUtf8 => (
                code::CONTROL_PATH_UNAVAILABLE,
                json!({"problem": "path_not_utf8"}),
            ),
            #[cfg(unix)]
            Self::Unavailable => (code::CONTROL_PATH_UNAVAILABLE, json!({})),
            Self::Io(_) => (code::CONTROL_PATH_UNAVAILABLE, json!({})),
        }
    }
}

impl std::fmt::Display for NoSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsafe { path, problem } => write!(
                f,
                "{} is not safe to use ({})",
                path.display(),
                problem.as_str()
            ),
            Self::NotUtf8 => f.write_str("the data directory's path is not UTF-8"),
            #[cfg(unix)]
            Self::Unavailable => f.write_str(
                "the socket path is too long and there is no private per-user folder to use instead",
            ),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

/// The first 16 hex digits of the SHA-256 of `data_dir` made absolute
/// (links are not resolved). The bytes hashed are the path's own: on Unix
/// its bytes, on Windows its UTF-8 (the socket and the pipe exist only
/// for a UTF-8 path, so both hash the same text the same way).
pub(crate) fn data_dir_hash(data_dir: &Path) -> String {
    let abs = std::path::absolute(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
    let digest = Sha256::digest(abs.as_os_str().as_encoded_bytes());
    digest[..8].iter().fold(String::new(), |mut s, b| {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The control pipe's name for the connector on `data_dir` (Windows,
/// ui-contract.md § 5.1): `\\.\pipe\batonly-connector-<h>`, `<h>` as in
/// the Unix fallback path ([`data_dir_hash`]). A data folder whose absolute
/// path is not UTF-8 has no pipe (`path_not_utf8`), as on Unix: the pointer
/// file could not name the folder it was derived from.
pub(crate) fn pipe_name(data_dir: &Path) -> Result<String, NoSocket> {
    let abs = std::path::absolute(data_dir).map_err(NoSocket::Io)?;
    if abs.to_str().is_none() {
        return Err(NoSocket::NotUtf8);
    }
    Ok(format!("{PIPE_PREFIX}{}", data_dir_hash(&abs)))
}

/// Why the pipe's first instance could not be made: `ERROR_ACCESS_DENIED`
/// (5; what `FILE_FLAG_FIRST_PIPE_INSTANCE` gives when a pipe of that name
/// exists) means another process made it first: `control_path_unsafe`
/// with `pipe_taken`, and it is never joined. Anything else (among them
/// `ERROR_PIPE_BUSY`, which a first-instance create does not give) is
/// `control_path_unavailable`.
#[cfg(any(windows, test))]
pub(crate) fn pipe_refused(name: &str, e: io::Error) -> NoSocket {
    const ERROR_ACCESS_DENIED: i32 = 5;
    match e.raw_os_error() {
        Some(ERROR_ACCESS_DENIED) => NoSocket::Unsafe {
            path: PathBuf::from(name),
            problem: Problem::PipeTaken,
        },
        _ => NoSocket::Io(e),
    }
}

/// The per-user temporary folder's variable on this OS.
#[cfg(unix)]
fn base_var() -> Option<&'static str> {
    if cfg!(target_os = "macos") {
        Some("TMPDIR")
    } else if cfg!(target_os = "linux") {
        Some("XDG_RUNTIME_DIR")
    } else {
        None
    }
}

/// Where the socket goes: the default path, or the fallback in the
/// per-user folder (`env` reads the environment; tests pass their own).
/// `Ok((socket, fallback_folder))`; the fallback folder is to be made.
#[cfg(unix)]
pub(crate) fn socket_path(
    data_dir: &Path,
    uid: u32,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<(PathBuf, Option<PathBuf>), NoSocket> {
    let abs = std::path::absolute(data_dir).map_err(NoSocket::Io)?;
    // The pointer file names the path in JSON text: a path that is not
    // UTF-8 would be written mangled, so there is no socket instead. The
    // fallback is UTF-8 too (its base is checked below, the rest is ours).
    if abs.to_str().is_none() {
        return Err(NoSocket::NotUtf8);
    }
    let default = crate::daemon::connector_dir(&abs).join(SOCKET_NAME);
    if default.as_os_str().len() <= PATH_MAX_BYTES {
        return Ok((default, None));
    }
    let base = base_var()
        .and_then(env)
        .map(PathBuf::from)
        .ok_or(NoSocket::Unavailable)?;
    // Trailing slashes off, so the no-follow open applies to the folder
    // itself. A base that is not UTF-8 is refused, never converted.
    let base = PathBuf::from(
        base.to_str()
            .ok_or(NoSocket::Unavailable)?
            .trim_end_matches('/'),
    );
    if !base.is_absolute() || base.as_os_str().is_empty() {
        return Err(NoSocket::Unavailable);
    }
    // Never the shared temporary folder, even when the variable names it,
    // and no `..` that could lead there. A courtesy on the text only: the
    // guard is `check_folder` below (the user's own folder, no group or
    // other bits), which the shared `/tmp` never passes.
    if base
        .components()
        .any(|c| c == std::path::Component::ParentDir)
        || ["/tmp", "/private/tmp"]
            .iter()
            .any(|shared| base.starts_with(shared))
    {
        return Err(NoSocket::Unsafe {
            path: base,
            problem: Problem::SharedTemp,
        });
    }
    // The base must be the user's own private folder, or there is no
    // fallback.
    if check_folder(&base, uid).is_err() {
        return Err(NoSocket::Unavailable);
    }
    let folder = base.join(format!("batonly-{}", data_dir_hash(&abs)));
    let socket = folder.join(SOCKET_NAME);
    if socket.as_os_str().len() > PATH_MAX_BYTES {
        return Err(NoSocket::Unavailable);
    }
    Ok((socket, Some(folder)))
}

/// Check a folder through a handle opened without following a link: a
/// real folder, owned by `uid`, with no group or other bits.
///
/// The bind and the stale-socket check then use the folder's path, not this
/// handle (std binds by path). That is safe here: once the folder passed,
/// only `uid` (or root) can change what is in it or swap it, and its
/// parents are the data directory, which `DataDir::ensure_root` refuses
/// under an others-writable parent, or the per-user folder, itself checked
/// the same way; a process of the same user is inside the trust boundary
/// (threat-model.md CN-13).
#[cfg(unix)]
pub(crate) fn check_folder(dir: &Path, uid: u32) -> Result<(), Problem> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = match rustix::fs::open(dir, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::LOOP) => return Err(Problem::Link),
        Err(rustix::io::Errno::NOTDIR) => {
            // O_NOFOLLOW on a link to a folder gives ENOTDIR on macOS.
            return Err(match fs::symlink_metadata(dir) {
                Ok(m) if m.file_type().is_symlink() => Problem::Link,
                _ => Problem::NotFolder,
            });
        }
        Err(_) => return Err(Problem::NotFolder),
    };
    let st = rustix::fs::fstat(&fd).map_err(|_| Problem::NotFolder)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return Err(Problem::NotFolder);
    }
    if st.st_uid != uid {
        return Err(Problem::NotOwner);
    }
    if st.st_mode & 0o077 != 0 {
        return Err(Problem::OpenToOthers);
    }
    Ok(())
}

/// Make the fallback folder (mode 0700) when it is missing; an existing
/// one is checked, never changed.
#[cfg(unix)]
pub(crate) fn make_fallback(folder: &Path, uid: u32) -> Result<(), NoSocket> {
    match fs::DirBuilder::new().mode(0o700).create(folder) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(NoSocket::Io(e)),
    }
    check_folder(folder, uid).map_err(|problem| NoSocket::Unsafe {
        path: folder.to_path_buf(),
        problem,
    })
}

/// What is at the socket's path before the bind: nothing, or a socket of
/// `uid` (a stale one, removed here); anything else is left alone.
#[cfg(unix)]
fn clear_stale(path: &Path, uid: u32) -> Result<(), NoSocket> {
    let unsafe_ = |problem| NoSocket::Unsafe {
        path: path.to_path_buf(),
        problem,
    };
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(NoSocket::Io(e)),
    };
    let ft = meta.file_type();
    if ft.is_symlink() {
        return Err(unsafe_(Problem::Link));
    }
    if !ft.is_socket() {
        return Err(unsafe_(Problem::NotSocket));
    }
    if meta.uid() != uid {
        return Err(unsafe_(Problem::NotOwner));
    }
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(NoSocket::Io(e)),
    }
}

/// Whether `name` is one of the bind's private folders: `.c` and 8 hex
/// digits.
#[cfg(unix)]
fn is_bind_folder(name: &str) -> bool {
    name.len() == 10 && name.starts_with(".c") && name[2..].bytes().all(|b| b.is_ascii_hexdigit())
}

/// Remove private bind folders a stopped bind left (a crash between the
/// bind and the rename): only real folders of `uid`, older than a minute.
#[cfg(unix)]
fn sweep_bind_folders(folder: &Path, uid: u32) {
    let Ok(entries) = fs::read_dir(folder) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name();
        if !name.to_str().is_some_and(is_bind_folder) {
            continue;
        }
        let p = e.path();
        let Ok(m) = fs::symlink_metadata(&p) else {
            continue;
        };
        let old = m
            .modified()
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age >= std::time::Duration::from_secs(60));
        if m.file_type().is_dir() && m.uid() == uid && old {
            // Does not follow links inside it.
            let _ = fs::remove_dir_all(&p);
        }
    }
}

/// The socket as bound: its path and identity, for removing it at a clean
/// stop only if it is still this one.
#[cfg(unix)]
#[derive(Debug)]
pub(crate) struct Bound {
    pub path: PathBuf,
    dev: u64,
    ino: u64,
    fallback: Option<PathBuf>,
}

#[cfg(unix)]
impl Bound {
    /// Remove the socket if the path still holds this one, and the fallback
    /// folder if it is empty.
    pub(crate) fn remove(&self) {
        if let Ok(m) = fs::symlink_metadata(&self.path)
            && m.dev() == self.dev
            && m.ino() == self.ino
        {
            let _ = fs::remove_file(&self.path);
        }
        if let Some(f) = &self.fallback {
            let _ = fs::remove_dir(f);
        }
    }
}

/// Bind the socket at `path`, whose folder has passed [`check_folder`].
/// Only a connector that holds `daemon.lock` may call it (the guard is the
/// proof): a stale socket of the same user is replaced, anything else at
/// the path is left alone.
///
/// The socket is bound inside a fresh private (0700) folder beside the
/// path, set to 0600, and only then renamed into place, so it is never
/// reachable while looser than 0600. The process umask is not touched.
#[cfg(unix)]
pub(crate) fn bind(
    path: &Path,
    uid: u32,
    fallback: Option<PathBuf>,
    _lock: &DaemonLock,
) -> Result<(UnixListener, Bound), NoSocket> {
    use std::os::unix::fs::PermissionsExt as _;
    let folder = path.parent().ok_or(NoSocket::Unavailable)?;
    check_folder(folder, uid).map_err(|problem| NoSocket::Unsafe {
        path: folder.to_path_buf(),
        problem,
    })?;
    clear_stale(path, uid)?;
    sweep_bind_folders(folder, uid);
    let rand = uuid::Uuid::now_v7().simple().to_string();
    let private = folder.join(format!(".c{}", &rand[rand.len() - 8..]));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&private)
        .map_err(NoSocket::Io)?;
    let inner = private.join("s");
    let bound = (|| {
        let listener = UnixListener::bind(&inner)?;
        fs::set_permissions(&inner, fs::Permissions::from_mode(0o600))?;
        fs::rename(&inner, path)?;
        Ok::<_, io::Error>(listener)
    })();
    let _ = fs::remove_file(&inner);
    let _ = fs::remove_dir(&private);
    let listener = bound.map_err(NoSocket::Io)?;
    let meta = fs::symlink_metadata(path).map_err(NoSocket::Io)?;
    Ok((
        listener,
        Bound {
            path: path.to_path_buf(),
            dev: meta.dev(),
            ino: meta.ino(),
            fallback,
        },
    ))
}

/// `<data dir>/connector/control.path`.
pub(crate) fn pointer_path(data_dir: &Path) -> PathBuf {
    crate::daemon::connector_dir(data_dir).join(POINTER_NAME)
}

/// Write the pointer file (0600, temp file then rename). On Windows there
/// is no mode: the file takes the owner-only access list of `connector/`
/// (made so by `private_dir`, #20 R2).
pub(crate) fn write_pointer(data_dir: &Path, value: &Value) -> io::Result<()> {
    let target = pointer_path(data_dir);
    let rand = uuid::Uuid::now_v7().simple().to_string();
    let tmp = target.with_file_name(format!("{POINTER_NAME}.{}.tmp", &rand[rand.len() - 8..]));
    let write = || -> io::Result<()> {
        let mut open = fs::OpenOptions::new();
        open.write(true).create_new(true);
        #[cfg(unix)]
        open.mode(0o600);
        let mut f = open.open(&tmp)?;
        f.write_all(value.to_string().as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()?;
        fs::rename(&tmp, &target)?;
        // The rename made durable too, where the OS allows it.
        if let Some(dir) = target.parent()
            && let Ok(d) = fs::File::open(dir)
        {
            let _ = d.sync_all();
        }
        Ok(())
    };
    let r = write();
    if r.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    r
}

/// Remove the pointer file (a missing one is fine).
pub(crate) fn remove_pointer(data_dir: &Path) {
    let _ = fs::remove_file(pointer_path(data_dir));
}
