//! B's starter key in a key file (12Q-B-02, starter-tasks.md § 4.1): the
//! preferred place for the key, because a file leaves nothing in the
//! connector's environment, the service unit or a process listing.
//!
//! The rules are those of A's management key file
//! (`batonly_client::credentials::management_key`): a regular file that is
//! not a symbolic link (opened without following one), owned by this user,
//! readable by nobody else, with no second name (Unix), checked on the open
//! file so what is checked is what is read; a size cap; the text trimmed.
//! On top of those the key must be an OpenRouter key (`sk-or-`) and
//! header-safe. The writer replaces the file in one step (a private
//! temporary file in the same folder, then a rename).
//!
//! Nothing here ever returns, prints or formats the key or any of the
//! file's contents: [`Problem`] carries a kind and, for the mode, the
//! permission bits, never text from the file. **Windows:** no owner or
//! mode check is made, and the file is as private as the folder it is in.
//! The data directory is owner-only (#668: this user and SYSTEM, inherited
//! by files created in it); a file that predates that keeps its own list. The reader opens the
//! file without following a link and checks, after a second ordinary open,
//! that its size and modified time are unchanged (std has no file index
//! without `unsafe`).

use std::fmt::Write as _;
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};

use batonly_proxy::Secret;
use zeroize::Zeroizing;

/// The longest key file read. A key is a few dozen characters; a bigger
/// file is a mistake (a wrong file), refused rather than cut.
pub const MAX_FILE_BYTES: usize = 4096;

/// The longest key accepted.
const MAX_KEY_CHARS: usize = 512;

/// What a key file is called when `batonly starter key set` chooses the
/// place: in the data directory.
pub const DEFAULT_FILE_NAME: &str = "starter-key";

/// Why a key file cannot be used (or written). Never holds the key or any
/// of the file's contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Problem {
    /// There is no such file.
    #[error("the file does not exist")]
    Missing,
    /// It is a symbolic link.
    #[error("the file is a symbolic link; put the key in the file itself")]
    Symlink,
    /// It is not a regular file (a folder, a device).
    #[error("it is not a regular file")]
    NotRegularFile,
    /// It belongs to another user (Unix).
    #[error("the file belongs to another user; it must be yours")]
    WrongOwner,
    /// Other users can read it (Unix).
    #[error("the file can be read by other users (mode {mode:o}); run `chmod 600` on it")]
    LoosePermissions {
        /// The permission bits.
        mode: u32,
    },
    /// It has a second name (a hard link, Unix).
    #[error("the file has a hard link (a second name); put the key in a file of its own")]
    HardLinked,
    /// It is larger than [`MAX_FILE_BYTES`].
    #[error("the file is larger than a key file can be ({MAX_FILE_BYTES} bytes)")]
    TooLarge,
    /// Nothing in it.
    #[error("the file is empty")]
    Empty,
    /// Text that cannot be a key: whitespace inside, control characters,
    /// non-ASCII, or too long.
    #[error("what the file holds cannot be a key (whitespace, non-ASCII or too long)")]
    BadFormat,
    /// Not an OpenRouter key.
    #[error("what the file holds is not an OpenRouter key (they start with sk-or-)")]
    NotAnOpenRouterKey,
    /// It could not be read.
    #[error("the file could not be read: {0}")]
    Unreadable(io::ErrorKind),
    /// It could not be written.
    #[error("the file could not be written: {0}")]
    WriteFailed(io::ErrorKind),
}

impl Problem {
    /// A stable code for `--json` and the doctor.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Symlink => "symlink",
            Self::NotRegularFile => "not_regular_file",
            Self::WrongOwner => "wrong_owner",
            Self::LoosePermissions { .. } => "loose_permissions",
            Self::HardLinked => "hard_linked",
            Self::TooLarge => "too_large",
            Self::Empty => "empty",
            Self::BadFormat => "bad_format",
            Self::NotAnOpenRouterKey => "not_an_openrouter_key",
            Self::Unreadable(_) => "unreadable",
            Self::WriteFailed(_) => "write_failed",
        }
    }
}

/// Is `key` something to use as B's starter key: an OpenRouter key
/// (`sk-or-`, which the scans and the redaction know it by) made of visible
/// ASCII only (it becomes a header value).
///
/// # Errors
///
/// [`Problem::Empty`], [`Problem::NotAnOpenRouterKey`] or
/// [`Problem::BadFormat`]; the error never holds the text.
pub fn check_key(key: &str) -> Result<(), Problem> {
    if key.is_empty() {
        return Err(Problem::Empty);
    }
    if key.len() > MAX_KEY_CHARS || !key.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Problem::BadFormat);
    }
    if !key.starts_with("sk-or-") {
        return Err(Problem::NotAnOpenRouterKey);
    }
    Ok(())
}

/// The key in the file at `path`, under the rules in the module's
/// documentation.
///
/// # Errors
///
/// The [`Problem`]; a missing file is [`Problem::Missing`].
pub fn read(path: &Path) -> Result<Secret, Problem> {
    let text = read_text(path)?;
    check_key(&text)?;
    Ok(Secret::new(text.as_str()))
}

/// [`read`] for a check that only wants to know whether the file is usable:
/// the key is read, checked and dropped (wiped).
///
/// # Errors
///
/// As [`read`].
pub fn check_file(path: &Path) -> Result<(), Problem> {
    read_text(path).and_then(|t| check_key(&t))
}

/// The trimmed text of a key file the owner gave by its path, under the
/// rules in the module's documentation (a regular file, not a link, yours,
/// readable by nobody else, one name, at most [`MAX_FILE_BYTES`]), with no
/// check of what it holds: the terminal's `batonly connector key add` and
/// `web-search add` read their key this way (C102, #1822). Wiped when
/// dropped.
///
/// # Errors
///
/// The [`Problem`]; a missing file is [`Problem::Missing`].
pub fn read_private(path: &Path) -> Result<Zeroizing<String>, Problem> {
    read_text(path)
}

/// The owner, mode and link-count rules of a key file (Unix), apart from the
/// system calls so a test can give a file of another user without root.
///
/// # Errors
///
/// [`Problem::WrongOwner`], [`Problem::LoosePermissions`] or
/// [`Problem::HardLinked`].
#[cfg(unix)]
pub(crate) fn check_unix_file(
    file_uid: u32,
    my_uid: u32,
    mode: u32,
    nlink: u64,
) -> Result<(), Problem> {
    if file_uid != my_uid {
        return Err(Problem::WrongOwner);
    }
    if mode & 0o077 != 0 {
        return Err(Problem::LoosePermissions { mode: mode & 0o777 });
    }
    if nlink > 1 {
        return Err(Problem::HardLinked);
    }
    Ok(())
}

/// The trimmed text of the file: never more than [`MAX_FILE_BYTES`], in
/// one buffer sized from the file and wiped when dropped.
pub(crate) fn read_text(path: &Path) -> Result<Zeroizing<String>, Problem> {
    let unreadable = |e: &io::Error| {
        if e.kind() == io::ErrorKind::NotFound {
            Problem::Missing
        } else {
            Problem::Unreadable(e.kind())
        }
    };
    let before = std::fs::symlink_metadata(path).map_err(|e| unreadable(&e))?;
    if before.file_type().is_symlink() {
        return Err(Problem::Symlink);
    }
    if !before.file_type().is_file() {
        return Err(Problem::NotRegularFile);
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // Never a link put there since the check above, never a FIFO that
        // would block the open.
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        // FILE_FLAG_OPEN_REPARSE_POINT: a link or junction is opened as
        // itself, never followed.
        opts.custom_flags(0x0020_0000);
    }
    #[cfg_attr(windows, allow(unused_mut))] // reopened below on Windows
    let mut file = opts.open(path).map_err(|e| {
        // ELOOP: a link appeared between the check and the open.
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return Problem::Symlink;
        }
        unreadable(&e)
    })?;
    let meta = file.metadata().map_err(|e| unreadable(&e))?;
    if !meta.file_type().is_file() {
        return Err(Problem::NotRegularFile);
    }
    // Windows (as A's `localfs::open_regular`): the handle above is the path
    // itself, never a link's target; open again normally (a cloud
    // placeholder's data comes through a filter driver only that way) and
    // check it is still the same file. std has no file index without
    // `unsafe`, so "the same" is the size and the modified time: it guards
    // against another file swapped in, not against every replacement.
    #[cfg(windows)]
    let (mut file, meta) = {
        let same = |a: &std::fs::Metadata, b: &std::fs::Metadata| {
            a.len() == b.len() && a.modified().ok() == b.modified().ok()
        };
        if !same(&before, &meta) {
            return Err(Problem::NotRegularFile);
        }
        let normal = std::fs::File::open(path).map_err(|e| unreadable(&e))?;
        let again = normal.metadata().map_err(|e| unreadable(&e))?;
        if !again.file_type().is_file() || !same(&meta, &again) {
            return Err(Problem::NotRegularFile);
        }
        (normal, again)
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        check_unix_file(
            meta.uid(),
            rustix::process::geteuid().as_raw(),
            meta.permissions().mode(),
            meta.nlink(),
        )?;
    }
    let len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
    if len > MAX_FILE_BYTES {
        return Err(Problem::TooLarge);
    }
    // One allocation, never regrown, so no smaller copy of the key is freed
    // unwiped. One byte more than the file says: a file that grew since is
    // seen as too large.
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_FILE_BYTES + 1));
    (&mut file)
        .take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| unreadable(&e))?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err(Problem::TooLarge);
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| Problem::BadFormat)?;
    let key = text.trim_start_matches('\u{feff}').trim();
    let mut out = Zeroizing::new(String::with_capacity(key.len()));
    out.push_str(key);
    Ok(out)
}

/// Write `key` to the file at `path`, replacing what was there in one step:
/// a new file (created here, mode `0600` on Unix, never an existing file or
/// a link) in the same folder, written, synced and renamed over `path`. On
/// failure the temporary file is deleted and `path` is as it was. A missing
/// folder is created (mode `0700`). A symlink or another user's file at
/// `path` is refused.
///
/// # Errors
///
/// The key is not an OpenRouter key ([`check_key`]), or the write failed.
pub fn write(path: &Path, key: &str) -> Result<(), Problem> {
    write_with(path, key, &check_key, &|from, to| std::fs::rename(from, to))
}

/// Is `key` something to use as B's model key (`[runtime.model]
/// api_key_file`): one token of visible ASCII, at most 512 characters. Not
/// an OpenRouter key's shape (a `custom` endpoint's key is whatever it
/// issues). The error never holds the text.
///
/// # Errors
///
/// [`Problem::Empty`] or [`Problem::BadFormat`].
pub fn check_model_key(key: &str) -> Result<(), Problem> {
    if key.is_empty() {
        return Err(Problem::Empty);
    }
    if key.len() > MAX_KEY_CHARS || !key.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Problem::BadFormat);
    }
    Ok(())
}

/// [`write`] for B's model key: the same one-step, owner-only replacement,
/// checked as [`check_model_key`] says.
///
/// # Errors
///
/// The key is not usable, or the write failed.
pub fn write_model_key(path: &Path, key: &str) -> Result<(), Problem> {
    write_with(path, key, &check_model_key, &|from, to| {
        std::fs::rename(from, to)
    })
}

/// How old a leftover temporary file must be before [`write`] removes it:
/// a writer in another process may be between its create and its rename.
const STALE_TEMP_AFTER: std::time::Duration = std::time::Duration::from_secs(60);

/// Remove the temporary files an earlier [`write`] left in `dir` (it was
/// killed between creating one and renaming it): each holds a whole key.
/// Only regular files named exactly `.<name>.<16 hex digits>.tmp`, owned by
/// this user, with no group or other bit (Unix), and older than
/// [`STALE_TEMP_AFTER`]; never a link, never followed. Returns how many.
#[must_use]
pub fn sweep_temp_files(dir: &Path, name: &str) -> usize {
    let prefix = format!(".{name}.");
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0;
    for e in entries.flatten() {
        let file_name = e.file_name();
        let Some(f) = file_name.to_str() else {
            continue;
        };
        let Some(hex) = f.strip_prefix(&prefix).and_then(|r| r.strip_suffix(".tmp")) else {
            continue;
        };
        if hex.len() != 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let Ok(m) = std::fs::symlink_metadata(e.path()) else {
            continue;
        };
        if !m.file_type().is_file() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
            if m.uid() != rustix::process::geteuid().as_raw() || m.permissions().mode() & 0o077 != 0
            {
                continue;
            }
        }
        let old = m
            .modified()
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age >= STALE_TEMP_AFTER);
        if old && std::fs::remove_file(e.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// [`write`] with the final rename given (a test makes it fail).
fn write_with(
    path: &Path,
    key: &str,
    check: &dyn Fn(&str) -> Result<(), Problem>,
    rename: &dyn Fn(&Path, &Path) -> io::Result<()>,
) -> Result<(), Problem> {
    check(key)?;
    let failed = |e: &io::Error| Problem::WriteFailed(e.kind());
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if !dir.exists() {
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
        b.create(dir).map_err(|e| failed(&e))?;
    }
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(Problem::Unreadable(e.kind())),
        Ok(m) if m.file_type().is_symlink() => return Err(Problem::Symlink),
        Ok(m) if !m.file_type().is_file() => return Err(Problem::NotRegularFile),
        Ok(m) => {
            #[cfg(unix)]
            if std::os::unix::fs::MetadataExt::uid(&m) != rustix::process::geteuid().as_raw() {
                return Err(Problem::WrongOwner);
            }
            let _ = m;
        }
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(DEFAULT_FILE_NAME);
    let _ = sweep_temp_files(
        dir,
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(DEFAULT_FILE_NAME),
    );
    let mut tmp: Option<(std::fs::File, PathBuf)> = None;
    for _ in 0..4 {
        // Not guessable, so nobody can put a file in its way.
        let mut r = [0u8; 8];
        getrandom::fill(&mut r).map_err(|_| Problem::WriteFailed(io::ErrorKind::Other))?;
        let t = dir.join(format!(".{name}.{:016x}.tmp", u64::from_le_bytes(r)));
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            o.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        match o.open(&t) {
            Ok(f) => {
                tmp = Some((f, t));
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(failed(&e)),
        }
    }
    let Some((mut file, tmp)) = tmp else {
        return Err(Problem::WriteFailed(io::ErrorKind::AlreadyExists));
    };
    let done = (|| {
        // Whatever the umask or the folder did: private before the key goes in.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| failed(&e))?;
        }
        let mut line = Zeroizing::new(String::with_capacity(key.len() + 1));
        line.push_str(key);
        line.push('\n');
        file.write_all(line.as_bytes()).map_err(|e| failed(&e))?;
        file.sync_all().map_err(|e| failed(&e))?;
        Ok(())
    })();
    drop(file);
    let done = done.and_then(|()| rename(&tmp, path).map_err(|e| failed(&e)));
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return done;
    }
    #[cfg(unix)]
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// What `batonly connector doctor` and `batonly starter key status` say of
/// the configured source: which one, and whether it can be used. Never the
/// key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The source in use: the file when one is configured.
    pub source: crate::daemon::config::StarterKeySource,
    /// Whether it can be used.
    pub state: State,
    /// The variable named in the config but not used because a file is
    /// configured.
    pub env_ignored: Option<String>,
    /// With a usable key file: the inherited variables that hold the same
    /// key (names only), left behind after the key moved to the file.
    pub leftover_env: Vec<String>,
}

/// Whether a source can be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// The file (or the variable's value) passes every check.
    Usable,
    /// The variable is not set (or not text).
    EnvNotSet,
    /// The file or the variable's value fails a check.
    Unusable(Problem),
}

impl Report {
    /// One line, no value: `key file <path>: readable, owner-only`, the
    /// problem, or the variable's state.
    #[must_use]
    pub fn describe(&self) -> String {
        use crate::daemon::config::StarterKeySource as S;
        let mut t = match (&self.source, self.state) {
            (S::File(p), State::Usable) => {
                format!(
                    "key file {}: readable, owner-only, holds an OpenRouter key",
                    p.display()
                )
            }
            (S::File(p), State::Unusable(e)) => format!("key file {}: {e}", p.display()),
            (S::File(p), State::EnvNotSet) => format!("key file {}: not usable", p.display()),
            (S::Env(v), State::Usable) => format!(
                "environment variable {v}: set (a key file keeps the key out of the process environment and the service unit)"
            ),
            (S::Env(v), State::EnvNotSet) => {
                format!("environment variable {v}: not set in this shell")
            }
            (S::Env(v), State::Unusable(e)) => {
                format!("environment variable {v}: {}", env_words(e))
            }
        };
        if !self.leftover_env.is_empty() {
            let _ = write!(
                t,
                "; the key is also in the environment variable(s) {} of this shell: unset them (and run `batonly connector service install` again if the service was installed with `--env`)",
                self.leftover_env.join(", ")
            );
        }
        if let Some(v) = &self.env_ignored {
            let _ = write!(t, "; {v} is also named but not read (the file wins)");
        }
        t
    }
}

/// What is wrong with a variable's value, in words that do not speak of a
/// file.
fn env_words(p: Problem) -> &'static str {
    match p {
        Problem::Empty => "its value is empty",
        Problem::NotAnOpenRouterKey => {
            "its value is not an OpenRouter key (they start with sk-or-)"
        }
        Problem::BadFormat => "its value cannot be a key (whitespace, non-ASCII or too long)",
        _ => "its value is unusable",
    }
}

/// Check the configured source without keeping or showing the key. `env` is
/// the environment (`std::env::var(..).ok()`); `inherited` all of it, to
/// find a variable left behind that still holds a key that moved to a file.
#[must_use]
pub fn report(
    sc: &crate::daemon::config::StarterConfig,
    env: &dyn Fn(&str) -> Option<String>,
    inherited: &dyn Fn() -> Vec<(std::ffi::OsString, std::ffi::OsString)>,
) -> Option<Report> {
    use crate::daemon::config::StarterKeySource as S;
    let source = sc.source()?;
    let env_ignored = match (&sc.api_key_file, &sc.api_key_env) {
        (Some(_), Some(v)) => Some(v.clone()),
        _ => None,
    };
    let state = match &source {
        S::File(p) => check_file(p).map_or_else(State::Unusable, |()| State::Usable),
        S::Env(v) => match env(v).map(Zeroizing::new) {
            None => State::EnvNotSet,
            Some(raw) => check_key(&raw).map_or_else(State::Unusable, |()| State::Usable),
        },
    };
    let leftover_env = match (&source, state) {
        (S::File(p), State::Usable) => read(p)
            .map(|k| crate::starter::leftover_key_vars(k.expose(), inherited().into_iter()))
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    Some(Report {
        source,
        state,
        env_ignored,
        leftover_env,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A distinctive fake key: a leak is found by searching for it.
    const FAKE: &str = "sk-or-v1-FAKEKEYFILE-0123456789abcdef-DISTINCTIVE";

    fn put(dir: &Path, name: &str, text: &str, mode: u32) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        let _ = mode;
        p
    }

    fn problem(r: Result<Secret, Problem>) -> Problem {
        r.expect_err("expected a refusal")
    }

    #[test]
    fn a_private_regular_file_is_read_and_the_newline_trimmed() {
        let d = tempfile::tempdir().unwrap();
        for text in [format!("{FAKE}\n"), format!("{FAKE}\r\n"), FAKE.to_owned()] {
            let p = put(d.path(), "k", &text, 0o600);
            assert_eq!(read(&p).unwrap().expose(), FAKE);
        }
    }

    #[test]
    fn a_missing_empty_or_wrong_file_is_refused_without_its_text() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(problem(read(&d.path().join("none"))), Problem::Missing);
        for blank in ["", "\n", "  \n"] {
            let p = put(d.path(), "e", blank, 0o600);
            assert_eq!(problem(read(&p)), Problem::Empty);
        }
        let p = put(d.path(), "w", "not-an-openrouter-key-LEAKCHECK\n", 0o600);
        let e = problem(read(&p));
        assert_eq!(e, Problem::NotAnOpenRouterKey);
        assert!(!format!("{e} {e:?}").contains("LEAKCHECK"));
        let p = put(d.path(), "m", &format!("{FAKE}\nsecond line\n"), 0o600);
        assert_eq!(problem(read(&p)), Problem::BadFormat);
        let p = put(d.path(), "big", &"x".repeat(MAX_FILE_BYTES + 1), 0o600);
        assert_eq!(problem(read(&p)), Problem::TooLarge);
        assert_eq!(problem(read(d.path())), Problem::NotRegularFile);
    }

    #[cfg(unix)]
    #[test]
    fn a_loose_mode_a_symlink_and_a_hard_link_are_refused() {
        let d = tempfile::tempdir().unwrap();
        for mode in [0o644, 0o640, 0o604, 0o660] {
            let p = put(d.path(), "loose", FAKE, mode);
            assert_eq!(
                problem(read(&p)),
                Problem::LoosePermissions { mode },
                "{mode:o}"
            );
        }
        let real = put(d.path(), "real", FAKE, 0o600);
        let link = d.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(problem(read(&link)), Problem::Symlink);
        assert_eq!(write(&link, FAKE), Err(Problem::Symlink));
        let hard = d.path().join("hard");
        std::fs::hard_link(&real, &hard).unwrap();
        assert_eq!(problem(read(&hard)), Problem::HardLinked);
    }

    /// The file's owner is checked against this process's user; a file of
    /// another user needs root to make, so it is skipped for a normal run.
    #[cfg(unix)]
    #[test]
    fn a_file_of_another_user_is_refused() {
        if !rustix::process::geteuid().is_root() {
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let p = put(d.path(), "k", FAKE, 0o600);
        std::os::unix::fs::chown(&p, Some(4242), None).unwrap();
        // Root reads anything, but the owner is not root's.
        assert_eq!(problem(read(&p)), Problem::WrongOwner);
    }

    #[test]
    fn write_replaces_atomically_with_a_private_file_and_leaves_no_temp_file() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("sub").join("starter-key");
        write(&p, FAKE).unwrap();
        assert_eq!(read(&p).unwrap().expose(), FAKE);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), format!("{FAKE}\n"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let other = "sk-or-v1-FAKEKEYFILE-SECOND-DISTINCTIVE";
        write(&p, other).unwrap();
        assert_eq!(read(&p).unwrap().expose(), other);
        let names: Vec<_> = std::fs::read_dir(p.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1, "{names:?}");
        // A wrong key is refused and the old one stays.
        assert_eq!(write(&p, "nope"), Err(Problem::NotAnOpenRouterKey));
        assert_eq!(read(&p).unwrap().expose(), other);
    }

    /// 826-08: a rename that fails leaves the old key and no temp file; a
    /// stale temp file (exact pattern, private, old enough) is swept at the
    /// next write, and nothing else in the folder is touched.
    #[test]
    fn a_failed_write_leaves_no_temp_file_and_a_stale_one_is_swept() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("starter-key");
        write(&p, FAKE).unwrap();
        let e = write_with(&p, "sk-or-v1-FAKEKEYFILE-NEW", &check_key, &|_, _| {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        });
        assert_eq!(
            e,
            Err(Problem::WriteFailed(io::ErrorKind::PermissionDenied))
        );
        assert_eq!(read(&p).unwrap().expose(), FAKE);
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 1);
        // Stale leftovers.
        let stale = d.path().join(".starter-key.0123456789abcdef.tmp");
        let other = d.path().join(".starter-key.not-hex-at-all-x.tmp");
        let unrelated = d.path().join("notes.txt");
        for f in [&stale, &other, &unrelated] {
            std::fs::write(f, FAKE).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
        // Too new: kept.
        write(&p, FAKE).unwrap();
        assert!(stale.exists());
        // Old enough: removed; the others stay.
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        for f in [&stale, &other, &unrelated] {
            std::fs::File::options()
                .write(true)
                .open(f)
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
        write(&p, FAKE).unwrap();
        assert!(!stale.exists());
        assert!(other.exists() && unrelated.exists());
    }

    /// 826-07: a failing variable is not described in the file's words, and
    /// a key left in another variable is named (never its value).
    #[test]
    fn a_report_says_variable_for_a_variable_and_names_leftovers() {
        use crate::daemon::config::{StarterConfig, StarterKeySource};
        let d = tempfile::tempdir().unwrap();
        let sc = |file: Option<PathBuf>, env: Option<&str>| StarterConfig {
            api_key_file: file,
            api_key_env: env.map(str::to_owned),
            daily_budget_usd: "2.00".parse().unwrap(),
        };
        let none = || Vec::new();
        let r = report(&sc(None, Some("V")), &|_| Some(String::new()), &none).unwrap();
        let t = r.describe();
        assert!(
            t.contains("environment variable V") && t.contains("empty"),
            "{t}"
        );
        assert!(!t.contains("file"), "{t}");
        let r = report(
            &sc(None, Some("V")),
            &|_| Some("nope-LEAKCHECK".into()),
            &none,
        )
        .unwrap();
        let t = r.describe();
        assert!(
            t.contains("not an OpenRouter key") && !t.contains("LEAKCHECK"),
            "{t}"
        );
        let file = d.path().join("k");
        write(&file, FAKE).unwrap();
        let inherited = || {
            vec![
                ("OLD_KEY_VAR".into(), FAKE.into()),
                ("UNRELATED".into(), "x".into()),
            ]
        };
        let r = report(&sc(Some(file.clone()), None), &|_| None, &inherited).unwrap();
        assert_eq!(r.source, StarterKeySource::File(file));
        assert_eq!(r.leftover_env, ["OLD_KEY_VAR"]);
        let t = r.describe();
        assert!(
            t.contains("OLD_KEY_VAR") && !t.contains("DISTINCTIVE"),
            "{t}"
        );
    }

    #[test]
    fn problems_never_hold_the_key() {
        for p in [
            Problem::Missing,
            Problem::Symlink,
            Problem::HardLinked,
            Problem::TooLarge,
            Problem::Empty,
            Problem::BadFormat,
            Problem::NotAnOpenRouterKey,
            Problem::LoosePermissions { mode: 0o644 },
        ] {
            let t = format!("{p} {p:?} {}", p.code());
            assert!(!t.contains("sk-or-v1"), "{t}");
        }
    }
}
