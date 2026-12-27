//! Local files A reads or writes for a task, opened without following
//! links, and result files marked as coming from elsewhere (#143, threat
//! model AP-1).

use std::fs;
use std::io::{self, Read as _};
use std::path::Path;

/// Open for reading without following a final symlink, and without blocking
/// on a FIFO or device someone swapped in (the type check after open rejects
/// those).
///
/// - **Unix:** `O_NOFOLLOW | O_NONBLOCK`. The flag values come from `libc`:
///   they differ by OS and by architecture (`aarch64` Linux uses different
///   values from `x86_64`).
/// - **Windows:** `FILE_FLAG_OPEN_REPARSE_POINT`, so a symlink or junction
///   is opened as itself, and its handle's type is not a regular file. Use
///   [`open_regular`] to read: this handle bypasses filter drivers (cloud
///   placeholders such as `OneDrive`'s would read as their stub).
pub(crate) fn open_no_follow(path: &Path) -> io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        /// `FILE_FLAG_OPEN_REPARSE_POINT` (winbase.h).
        const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(OPEN_REPARSE_POINT);
    }
    opts.open(path)
}

/// Create `dir` and its missing parents for this user only (`0700` on
/// Unix): results and downloads hold the task's request and what came
/// back. A folder that exists keeps its mode, since the user may have
/// chosen and shared it.
pub(crate) fn create_private_dir_all(dir: &Path) -> io::Result<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(dir)
}

/// Create the folder `dir` (in a folder that exists) for this user only, or
/// take one that exists only if it is a real folder of this user's and
/// owner-only already (`0700` on Unix): never one someone else made, or
/// left open, where they could swap what is put in it. The created one is
/// checked the same way (a disk that keeps no permissions fails here).
///
/// # Errors
///
/// It can't be created, or the folder there is not one this user alone
/// controls.
pub(crate) fn own_private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    let b = {
        let mut b = fs::DirBuilder::new();
        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
        b
    };
    #[cfg(not(unix))]
    let b = fs::DirBuilder::new();
    match b.create(dir) {
        Ok(()) => {}
        // There already (some systems say "no access" first, in a folder
        // this user can't write): judged below.
        Err(_) if fs::symlink_metadata(dir).is_ok() => {}
        Err(e) => return Err(io::Error::new(e.kind(), format!("{}: {e}", dir.display()))),
    }
    let m = fs::symlink_metadata(dir)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", dir.display())))?;
    let refuse = |why: &str| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{}: {why}", dir.display()),
        )
    };
    if !m.file_type().is_dir() {
        return Err(refuse("not a folder (or a symlink)"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if m.uid() != rustix::process::geteuid().as_raw() {
            return Err(refuse("belongs to another user"));
        }
        // The permission bits only: a folder made in a setgid folder
        // inherits setgid on Linux (`2700`), and setgid, setuid or sticky
        // on a folder only this user can open give no one else access.
        if m.mode() & 0o777 != 0o700 {
            return Err(refuse("is not owner-only (0700)"));
        }
    }
    Ok(())
}

/// Open `path`, which must be a regular file, without following links.
///
/// The path is checked with `lstat`, then opened, then the open handle is
/// checked to be that same regular file (same device and inode on Unix). A
/// symlink swapped in between the check and the open is caught, instead of
/// followed.
///
/// # Errors
///
/// `InvalidInput` when the path is not a regular file, or changed between
/// the check and the open; otherwise the I/O error.
pub(crate) fn open_regular(path: &Path) -> io::Result<fs::File> {
    let not_regular = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        )
    };
    let before = fs::symlink_metadata(path)?;
    if !before.file_type().is_file() {
        return Err(not_regular());
    }
    let file = open_no_follow(path)?;
    let opened = file.metadata()?;
    if !opened.file_type().is_file() || !same_file(&before, &opened) {
        return Err(not_regular());
    }
    // Windows: the handle above is the path itself, never what a symlink or
    // junction points to (those are refused just above). Other reparse
    // points, such as `OneDrive` placeholders and deduplicated files, are
    // regular files whose data their filter driver supplies, and only an
    // ordinary open goes through it. So open again normally and check that
    // it is still the same file.
    #[cfg(windows)]
    let file = {
        let normal = fs::File::open(path)?;
        let again = normal.metadata()?;
        if !again.file_type().is_file() || !same_file(&opened, &again) {
            return Err(not_regular());
        }
        normal
    };
    Ok(file)
}

/// The contents of the regular file `path`, read through [`open_regular`],
/// and at most `limit + 1` bytes of it (so a caller can tell "too large").
///
/// # Errors
///
/// As [`open_regular`], or a read error.
pub(crate) fn read_regular(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let file = open_regular(path)?;
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    Ok(bytes)
}

#[cfg(unix)]
fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    // Windows: std has no stable file index, and reading one needs `unsafe`
    // (forbidden here). The open itself never follows a reparse point, so
    // this only guards against a different regular file swapped in.
    a.len() == b.len() && a.modified().ok() == b.modified().ok()
}

/// Mark `file` (open for writing at `path`) as downloaded from elsewhere,
/// so the OS warns before running or opening it:
///
/// - **macOS:** the `com.apple.quarantine` attribute, which Gatekeeper and
///   Launch Services check.
/// - **Windows:** a `Zone.Identifier` stream with `ZoneId=3` (Internet),
///   the Mark of the Web that Windows Defender `SmartScreen` and Office check.
/// - **Elsewhere:** nothing. Linux has no such mark; names are
///   renamed instead (`results::result_name`: off the allow list, `.txt`).
///
/// Best effort: a volume without extended attributes or alternate streams
/// (FAT, some network shares) can't hold the mark.
///
/// # Errors
///
/// When the mark can't be written.
#[allow(clippy::unnecessary_wraps)] // Ok(()) on platforms with no mark
pub(crate) fn mark_downloaded(file: &fs::File, path: &Path) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use xattr::FileExt as _;
        let _ = path;
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        // flags;time (hex);agent;event UUID. 0081: downloaded, not yet
        // approved by the user, as browsers write it.
        let value = format!("0081;{secs:08x};Batonly;");
        file.set_xattr(QUARANTINE, value.as_bytes())
    }
    #[cfg(windows)]
    {
        let _ = file;
        let mut stream = path.as_os_str().to_owned();
        stream.push(":Zone.Identifier");
        fs::write(stream, b"[ZoneTransfer]\r\nZoneId=3\r\n")
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = (file, path);
        Ok(())
    }
}

/// The macOS quarantine attribute's name.
#[cfg(target_os = "macos")]
pub(crate) const QUARANTINE: &str = "com.apple.quarantine";

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_symlink_is_never_read_through() {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("id_ed25519");
        fs::write(&secret, b"secret").unwrap();
        let link = dir.path().join("notes.txt");
        std::os::unix::fs::symlink(&secret, &link).unwrap();
        // Refused by the open itself, not only by the lstat check.
        assert!(open_no_follow(&link).is_err());
        assert_eq!(
            read_regular(&link, 100).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(read_regular(&secret, 100).unwrap(), b"secret");
        // At most limit + 1 bytes.
        assert_eq!(read_regular(&secret, 2).unwrap(), b"sec");
    }

    /// A staging folder is made new for this user only; one already there
    /// is taken only when it is a real folder of this user's, owner-only.
    #[cfg(unix)]
    #[test]
    fn an_own_private_dir_is_new_or_owner_only_already() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().unwrap();
        let mode = |p: &Path| fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777;
        let dir = root.path().join(".incoming-x");
        own_private_dir(&dir).unwrap();
        assert_eq!(mode(&dir), 0o700);
        own_private_dir(&dir).unwrap();
        // Setgid (passed on by a setgid folder on Linux) or sticky on an
        // owner-only folder: still owner-only.
        for owner_only in [0o2700, 0o1700] {
            fs::set_permissions(&dir, fs::Permissions::from_mode(owner_only)).unwrap();
            own_private_dir(&dir).unwrap();
            assert_eq!(mode(&dir), owner_only);
        }
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        // Left open (as another user's in a folder with the sticky bit
        // would be): refused, and left as it is.
        for open in [0o755, 0o777, 0o1777, 0o770, 0o2770] {
            fs::set_permissions(&dir, fs::Permissions::from_mode(open)).unwrap();
            let e = own_private_dir(&dir).unwrap_err();
            assert!(e.to_string().contains("not owner-only"), "{open:o}: {e}");
            assert_eq!(mode(&dir), open);
        }
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        // A link (even to a private folder of ours) or a file: refused.
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(own_private_dir(&link).is_err());
        let file = root.path().join("file");
        fs::write(&file, b"x").unwrap();
        assert!(own_private_dir(&file).is_err());
        // The folder it goes in must exist.
        assert!(own_private_dir(&root.path().join("a").join("b")).is_err());
    }
}
