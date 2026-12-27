//! What a client of the control socket needs from the connector (#387 PR
//! F3a; ui-contract.md § 5.1, § 5.2): the socket path rule, the folder
//! check, where the pointer file is, the line limits, and a line stream
//! whose server's user can be checked before a byte is sent. These are the
//! connector's own rules ([`crate::control`]), shared, never copied: B's
//! app builds its client on them (`apps/desktop/src-tauri/src/control_client.rs`).
//!
//! On Windows (PR E2c) the endpoint is the named pipe, named by the
//! connector's own rule ([`expected_endpoint`]); it has no folder to
//! check, and the server's user is that of the process that made the pipe
//! instance ([`Stream::server_user`]). The line stream is the same code.

#[cfg(unix)]
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{Map, Value};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
#[cfg(unix)]
use tokio::net::UnixStream;
#[cfg(windows)]
use tokio::net::windows::named_pipe::NamedPipeClient;

use crate::control::{frame, path};
use crate::discovery::Coded;

/// Who a process runs as: on Unix its effective uid, on Windows its
/// token's user SID. The server and the client compare these.
#[cfg(unix)]
pub type User = u32;
/// Who a process runs as: on Unix its effective uid, on Windows its
/// token's user SID. The server and the client compare these.
#[cfg(windows)]
pub type User = batonly_winpipe::UserSid;

/// The API versions this build speaks (`hello {versions}`).
pub const API_VERSIONS: &[u64] = frame::API_VERSIONS;

/// The longest request line the connector reads, without its `\n`.
pub const REQUEST_MAX_BYTES: usize = frame::REQUEST_MAX_BYTES;

/// The longest response line a client reads, without its `\n` (64 MiB:
/// the connector's unsent output per connection, so one maximal answer
/// fits).
pub const RESPONSE_MAX_BYTES: usize = frame::OUTPUT_MAX_BYTES;

/// This process's effective uid: the user the socket's folder and server
/// must belong to.
#[cfg(unix)]
#[must_use]
pub fn effective_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// The user this process runs as ([`User`]).
///
/// # Errors
///
/// Windows: its token could not be read. Never on Unix.
#[cfg_attr(unix, allow(clippy::unnecessary_wraps))]
pub fn current_user() -> io::Result<User> {
    #[cfg(unix)]
    {
        Ok(effective_uid())
    }
    #[cfg(windows)]
    {
        batonly_winpipe::current_user()
    }
}

/// `<path>`'s `{code, params}` as a client reports it.
fn coded(why: &path::NoSocket) -> Coded {
    let (code, params) = why.coded();
    Coded {
        code,
        params: params.as_object().cloned().unwrap_or_default(),
    }
}

/// The endpoint the connector on `data_dir` serves, by the connector's own
/// rule: on Unix the socket path ([`expected_socket`], `env` naming the
/// per-user folder of its fallback), on Windows the pipe's name
/// (`\\.\pipe\batonly-connector-<h>`; `user` and `env` are not used). A
/// client derives it itself and accepts the pointer file's `path` only
/// when it is this one.
///
/// # Errors
///
/// No usable endpoint: `control_path_unsafe {path, problem}` or
/// `control_path_unavailable {problem?}`, as the connector would write in
/// its pointer file.
#[cfg(unix)]
pub fn expected_endpoint(
    data_dir: &Path,
    user: &User,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<PathBuf, Coded> {
    expected_socket(data_dir, *user, env)
}

/// The endpoint the connector on `data_dir` serves, by the connector's own
/// rule: on Windows the pipe's name, `\\.\pipe\batonly-connector-<h>`
/// (`user` and `env` are not used: a pipe has no folder and no fallback).
/// A client accepts the pointer file's `path` only when it is this one.
///
/// # Errors
///
/// `control_path_unavailable` (`path_not_utf8`, or the folder's absolute
/// path could not be made).
#[cfg(windows)]
pub fn expected_endpoint(
    data_dir: &Path,
    _user: &User,
    _env: &dyn Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<PathBuf, Coded> {
    expected_pipe(data_dir)
}

/// The control pipe's name for the connector on `data_dir`, by the
/// connector's own rule: `\\.\pipe\batonly-connector-<h>`, `<h>` the first 16
/// hex digits of the SHA-256 of the folder's absolute path as UTF-8. The
/// endpoint on Windows ([`expected_endpoint`]); a function of the path's
/// text only, so it is derived, and tested, on every platform.
///
/// # Errors
///
/// `control_path_unavailable` (`path_not_utf8`, or the folder's absolute
/// path could not be made).
pub fn expected_pipe(data_dir: &Path) -> Result<PathBuf, Coded> {
    path::pipe_name(data_dir)
        .map(PathBuf::from)
        .map_err(|why| coded(&why))
}

/// The checks before connecting that need no connection: on Unix the
/// socket's folder ([`check_folder`]: the folder and its problem when it
/// fails); on Windows none (a pipe has no folder: the server's user is
/// checked once connected).
///
/// # Errors
///
/// The folder and the problem's code.
#[cfg_attr(windows, allow(clippy::unnecessary_wraps))]
pub fn check_endpoint(endpoint: &Path, user: &User) -> Result<(), (PathBuf, &'static str)> {
    #[cfg(unix)]
    {
        let folder = endpoint.parent().ok_or((PathBuf::new(), "not_folder"))?;
        check_folder(folder, *user).map_err(|p| (folder.to_path_buf(), p))
    }
    #[cfg(windows)]
    {
        let _ = (endpoint, user);
        Ok(())
    }
}

/// The socket path the connector on `data_dir` binds, by the connector's
/// own rule (`<data dir>/connector/control.sock`, or the fallback in the
/// per-user folder `env` names). A client derives it itself and accepts
/// the pointer file's `path` only when it is this one.
///
/// # Errors
///
/// No usable path: `control_path_unsafe {path, problem}` or
/// `control_path_unavailable {problem?}`, as the connector would write in
/// its pointer file.
#[cfg(unix)]
pub fn expected_socket(
    data_dir: &Path,
    uid: u32,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<PathBuf, Coded> {
    path::socket_path(data_dir, uid, env)
        .map(|(socket, _)| socket)
        .map_err(|why| coded(&why))
}

/// Check the socket's folder as the connector does before it binds: opened
/// without following a link, a real folder, owned by `uid`, no group or
/// other bits.
///
/// # Errors
///
/// The problem's code: `link`, `not_owner`, `open_to_others`,
/// `not_folder`.
#[cfg(unix)]
pub fn check_folder(dir: &Path, uid: u32) -> Result<(), &'static str> {
    path::check_folder(dir, uid).map_err(path::Problem::as_str)
}

/// `<data dir>/connector/control.path`: the pointer file (a hint only).
#[must_use]
pub fn pointer_path(data_dir: &Path) -> PathBuf {
    path::pointer_path(data_dir)
}

/// Why no line was read.
#[derive(Debug)]
pub enum RecvError {
    /// The connection ended (no partial line is taken).
    Closed,
    /// Nothing whole came within the time given.
    TimedOut,
    /// A line over [`RESPONSE_MAX_BYTES`]; the stream is no longer usable.
    TooLarge,
    /// A line that is not one JSON object.
    NotJson,
    /// The read failed.
    Io(io::Error),
}

/// One connection to the socket: JSON objects, one per line.
#[derive(Debug)]
pub struct Stream {
    #[cfg(unix)]
    inner: UnixStream,
    #[cfg(windows)]
    inner: NamedPipeClient,
    buf: Vec<u8>,
    /// How much of `buf` holds no `\n`.
    scanned: usize,
}

impl Stream {
    /// Connect to `socket` (on Windows the pipe's name), within `within`.
    /// Nothing is sent: check [`Self::server_user`] before the first line.
    ///
    /// # Errors
    ///
    /// The connect failed or took longer than `within`.
    pub async fn connect(socket: &Path, within: Duration) -> io::Result<Self> {
        #[cfg(unix)]
        let connecting = UnixStream::connect(socket);
        #[cfg(windows)]
        let connecting = open_pipe(socket);
        let inner = tokio::time::timeout(within, connecting)
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        Ok(Self {
            inner,
            buf: Vec::new(),
            scanned: 0,
        })
    }

    /// The uid of the process that serves the socket (`getpeereid` on
    /// macOS, `SO_PEERCRED` on Linux).
    ///
    /// # Errors
    ///
    /// The OS could not say.
    #[cfg(unix)]
    pub fn peer_uid(&self) -> io::Result<u32> {
        self.inner.peer_cred().map(|c| c.uid())
    }

    /// The user of the process that serves this connection: on Unix the
    /// peer's uid ([`Self::peer_uid`]); on Windows the token user of the
    /// process that made the pipe instance, read while that process is held
    /// open ([`batonly_winpipe::server_user`]).
    ///
    /// # Errors
    ///
    /// The OS could not say (on Windows also: the process has ended, or
    /// may not be opened by this user).
    pub fn server_user(&self) -> io::Result<User> {
        #[cfg(unix)]
        {
            self.peer_uid()
        }
        #[cfg(windows)]
        {
            batonly_winpipe::server_user(&self.inner)
        }
    }

    /// Send `v` as one line.
    ///
    /// # Errors
    ///
    /// A line over [`REQUEST_MAX_BYTES`] is not sent (`InvalidInput`); the
    /// write failed.
    pub async fn send(&mut self, v: &Value) -> io::Result<()> {
        let mut line = serde_json::to_vec(v).map_err(io::Error::other)?;
        if line.len() > REQUEST_MAX_BYTES {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        line.push(b'\n');
        self.inner.write_all(&line).await?;
        self.inner.flush().await
    }

    /// The next line as a JSON object, waiting at most `within` (`None`:
    /// as long as it takes).
    ///
    /// # Errors
    ///
    /// [`RecvError`].
    pub async fn recv(
        &mut self,
        within: Option<Duration>,
    ) -> Result<Map<String, Value>, RecvError> {
        match within {
            Some(d) => tokio::time::timeout(d, self.next_line())
                .await
                .map_err(|_| RecvError::TimedOut)?,
            None => self.next_line().await,
        }
    }

    async fn next_line(&mut self) -> Result<Map<String, Value>, RecvError> {
        loop {
            if let Some(i) = self.buf[self.scanned..].iter().position(|b| *b == b'\n') {
                let end = self.scanned + i;
                if end > RESPONSE_MAX_BYTES {
                    return Err(RecvError::TooLarge);
                }
                let line: Vec<u8> = self.buf.drain(..=end).collect();
                self.scanned = 0;
                return match serde_json::from_slice::<Value>(&line[..end]) {
                    Ok(Value::Object(m)) => Ok(m),
                    _ => Err(RecvError::NotJson),
                };
            }
            self.scanned = self.buf.len();
            if self.buf.len() > RESPONSE_MAX_BYTES {
                return Err(RecvError::TooLarge);
            }
            self.buf.reserve(65_536);
            let n = self
                .inner
                .read_buf(&mut self.buf)
                .await
                .map_err(RecvError::Io)?;
            if n == 0 {
                return Err(RecvError::Closed);
            }
        }
    }
}

/// Open the pipe `name` (Windows): with identification only
/// ([`batonly_winpipe::open_client`]), waiting while every instance is
/// busy (`ERROR_PIPE_BUSY`; the connector makes the next one at once). The
/// caller bounds the whole wait.
#[cfg(windows)]
async fn open_pipe(name: &Path) -> io::Result<NamedPipeClient> {
    const ERROR_PIPE_BUSY: i32 = 231;
    let name = name
        .to_str()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    loop {
        match batonly_winpipe::open_client(name) {
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            r => return r,
        }
    }
}
