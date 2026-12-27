//! Directory-fd access for the Mode 3 Hermes home checks
//! ([`super::hermes_home`], #858).
//!
//! The home checks used to walk by path: `read_dir(path)`, `lstat(path)`,
//! `fs::read(path)`. Between the `lstat` and the read, Hermes (or anything
//! running as it) could plant a symbolic link at the path (the read then
//! followed it), and a parent directory could be swapped for another one
//! while the walk was below it (the walk then mixed two directories, and
//! nothing noticed until the next check).
//!
//! A [`Pinned`] directory is an open directory file descriptor, opened
//! without following a link ([`OFlags::NOFOLLOW`] | [`OFlags::DIRECTORY`])
//! from its parent's descriptor:
//! - its entries are listed through the descriptor, so the listing is of
//!   the directory the walk entered, whatever the path means by then;
//! - a file is read through it with `openat(O_NOFOLLOW)` and then checked
//!   with `fstat` on the opened descriptor ([`Pinned::read`]): a link
//!   planted since the `lstat` is refused, and so is anything that is no
//!   longer a regular file;
//! - a child directory is entered with `openat(O_NOFOLLOW | O_DIRECTORY)`
//!   and must be the very directory the walk's `lstat` saw
//!   ([`Pinned::child`]);
//! - [`Pinned::held`] stats an entry through the descriptor
//!   (`fstatat(AT_SYMLINK_NOFOLLOW)`): the walks compare it with the entry
//!   they read by path and read again until the two are the same inode of
//!   the same type, or refuse; an entry the directory no longer holds, or
//!   (on Linux) holds as a file whose last link is being removed
//!   ([`Held::Unlinking`]), is gone. What a walk judges is therefore always what
//!   the pinned directory itself holds: a directory renamed away mid-walk
//!   (its paths no longer lead to it), swapped for another, or toggled in
//!   and out, is refused, never read as "gone".
//!
//! What this does not change: the check is still a point in time (Hermes
//! opens by path afterwards, so a swap after the check is caught by the
//! next one, before every gateway start and every turn); an entry's
//! metadata (link count, size, mode) is still the path `lstat`'s, because
//! `std::fs::Metadata` cannot be built from an `fstatat` result and
//! `Reads` stays injectable, but it is only used once the descriptor says
//! the path led to the same inode; the root of the home is opened by path
//! (without following a link at its last component), once per check, and
//! the directories above it are the connector's own private ones.
//!
//! Windows: this module, like the whole of [`super::hermes_home`] (and
//! every Mode 3 host), is `cfg(unix)`; no Windows build checks a Hermes
//! home, so there is no Windows walk to harden or to fall back to. When one
//! is added it is path-based (the data folder it walks is owner-only on
//! Windows since #668, but the walk is not handle-based), and must say so
//! where it is built.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read as _};
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;

use super::hermes_home::shown_name;

/// An open directory ([module](self)).
pub(super) struct Pinned {
    fd: OwnedFd,
    /// Where the walk reached it by path (for the entries' `lstat`s and for
    /// [`Pinned::path`]).
    path: PathBuf,
    /// The device of the directory the walk started at ([`Pinned::open`]),
    /// inherited by every directory below it: a file is [`Held::Unlinking`]
    /// only on that device, so a mount of another device anywhere inside
    /// the home stays checked.
    root_dev: u64,
}

/// The file type bits of a mode.
const S_IFMT: u32 = 0o170_000;

/// A (device, inode) from `fstat`/`fstatat`.
// The integer types of `stat` differ by platform (and `Metadata::dev` makes
// the same cast).
#[allow(
    clippy::unnecessary_cast,
    clippy::cast_sign_loss,
    clippy::cast_lossless
)]
fn stat_id(st: &Stat) -> (u64, u64) {
    (st.st_dev as u64, st.st_ino as u64)
}

/// What a directory holds under a name ([`Pinned::held`]).
pub(super) enum Held {
    Nothing,
    /// Linux only: a regular file with no link left, on the device of the
    /// home's root (where the walk started): its name is being removed (`unlink` drops the link
    /// count before the name goes, and may sleep in between, so the
    /// directory shows it for a while). A named file whose last link is
    /// gone has no other name and can never get one back (an unlinked inode
    /// can't be linked again), so it holds nothing to judge: it is gone.
    /// Elsewhere (macOS never shows a name with no link left, and its
    /// 16-bit link count could read 0 for a file with many links), and on
    /// another device than the home's root (a mount anywhere inside the
    /// home: some FUSE file systems report 0 links for live files), such an
    /// entry is an [`Held::Entry`] and refused. A home whose root is itself
    /// on such a file system is not told apart. On a file system that gives
    /// files another device than their directory (overlayfs across file
    /// systems without `xino`), nothing is `Unlinking`: the check then
    /// refuses a side file caught mid-unlink once its re-reads are spent,
    /// as before.
    Unlinking,
    Entry(Stat),
}

/// [`Held`] for an `fstatat` result, in a walk that started on the device
/// `root_dev`.
#[allow(clippy::unnecessary_cast, clippy::cast_lossless)] // by platform
fn held_of(st: Stat, root_dev: u64) -> Held {
    if cfg!(target_os = "linux")
        && is_regular(&st)
        && st.st_nlink as u64 == 0
        && stat_id(&st).0 == root_dev
    {
        Held::Unlinking
    } else {
        Held::Entry(st)
    }
}

/// Whether `st` is a regular file's.
pub(super) fn is_regular(st: &Stat) -> bool {
    FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
}

/// Whether `st` (the directory's) and `m` (read by path) are the same
/// inode of the same type.
/// Link count and size are not compared: they change under a running
/// Hermes.
#[allow(clippy::unnecessary_cast, clippy::cast_lossless)] // by platform
pub(super) fn same_inode(st: &Stat, m: &fs::Metadata) -> bool {
    stat_id(st) == (m.dev(), m.ino()) && (st.st_mode as u32 & S_IFMT) == (m.mode() & S_IFMT)
}

/// What a swapped entry is refused as.
fn swapped(name: &OsStr, why: &str) -> io::Error {
    io::Error::other(format!(
        "{} changed while the home was checked ({why})",
        shown_name(name)
    ))
}

/// `openat` for a file or directory `name` in `dir`, never following a link.
fn open_in(dir: BorrowedFd<'_>, name: &OsStr, flags: OFlags) -> rustix::io::Result<OwnedFd> {
    rustix::fs::openat(
        dir,
        name,
        flags | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

impl Pinned {
    /// The directory at `path`, not following a link at its last component.
    ///
    /// # Errors
    ///
    /// It is not there, or not a directory, or not readable.
    pub(super) fn open(path: &Path) -> io::Result<Self> {
        let fd = rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let root_dev = stat_id(&rustix::fs::fstat(&fd)?).0;
        Ok(Self {
            fd,
            path: path.to_owned(),
            root_dev,
        })
    }

    /// The path the walk reached this directory by.
    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    /// The names in the directory, as it is now (`.` and `..` left out; an
    /// entry or a directory removed while it is read is not listed).
    pub(super) fn names(&self) -> io::Result<Vec<OsString>> {
        let dir = match Dir::read_from(&self.fd) {
            Err(Errno::NOENT) => return Ok(Vec::new()),
            r => r?,
        };
        let mut out = Vec::new();
        for e in dir {
            let e = match e {
                Err(Errno::NOENT) => break,
                e => e?,
            };
            let n = e.file_name().to_bytes();
            if n != b"." && n != b".." {
                out.push(OsStr::from_bytes(n).to_owned());
            }
        }
        Ok(out)
    }

    /// The child directory `name`, opened without following a link and
    /// required to be the one `seen` (the walk's `lstat` of it) describes.
    /// `None` when it is gone.
    ///
    /// # Errors
    ///
    /// It is a link or another kind of entry now, or another directory than
    /// the one the walk saw.
    pub(super) fn child(&self, name: &OsStr, seen: &fs::Metadata) -> io::Result<Option<Self>> {
        let fd = match open_in(self.fd.as_fd(), name, OFlags::RDONLY | OFlags::DIRECTORY) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(Errno::LOOP | Errno::NOTDIR) => {
                return Err(swapped(name, "it is no longer a directory"));
            }
            Err(e) => return Err(e.into()),
        };
        let id = stat_id(&rustix::fs::fstat(&fd)?);
        if id != (seen.dev(), seen.ino()) {
            return Err(swapped(name, "it is not the directory the walk saw"));
        }
        Ok(Some(Self {
            fd,
            root_dev: self.root_dev,
            path: self.path.join(name),
        }))
    }

    /// The directory at the `/`-separated `rel` below this one, every
    /// directory on the way opened without following a link. `None` when
    /// it is not there.
    ///
    /// # Errors
    ///
    /// A link or another kind of entry is on the way.
    pub(super) fn dir_rel(&self, rel: &str) -> io::Result<Option<Self>> {
        let mut held: Option<OwnedFd> = None;
        for name in rel.split('/').filter(|c| !c.is_empty()) {
            let name = OsStr::new(name);
            let at = held.as_ref().map_or(self.fd.as_fd(), |fd| fd.as_fd());
            held = Some(
                match open_in(at, name, OFlags::RDONLY | OFlags::DIRECTORY) {
                    Ok(fd) => fd,
                    Err(Errno::NOENT) => return Ok(None),
                    Err(Errno::LOOP | Errno::NOTDIR) => {
                        return Err(swapped(name, "it is not a directory"));
                    }
                    Err(e) => return Err(e.into()),
                },
            );
        }
        let Some(fd) = held else {
            return Ok(None);
        };
        Ok(Some(Self {
            fd,
            root_dev: self.root_dev,
            path: self.path.join(rel),
        }))
    }

    /// What this directory holds under `name` (`fstatat`, no link
    /// followed), read once: nothing, (on Linux, on the device the walk
    /// started on) a regular file whose last link is being removed
    /// ([`Held::Unlinking`]), or an entry.
    pub(super) fn held(&self, name: &OsStr) -> io::Result<Held> {
        match rustix::fs::statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => Ok(held_of(st, self.root_dev)),
            Err(Errno::NOENT) => Ok(Held::Nothing),
            Err(e) => Err(e.into()),
        }
    }

    /// The regular file `name` in this directory, read through the
    /// directory: opened without following a link, and checked on the open
    /// descriptor. `None` when it is gone, or has no link left (unlinked
    /// since the walk saw it). With `one_link` it must have exactly one.
    ///
    /// # Errors
    ///
    /// It is a symbolic link or anything but a regular file now, has another
    /// link count than `one_link` asks for, or is longer than `max` bytes.
    pub(super) fn read(
        &self,
        name: &OsStr,
        max: u64,
        one_link: bool,
    ) -> io::Result<Option<Vec<u8>>> {
        read_in(self.fd.as_fd(), name, max, one_link)
    }

    /// [`Pinned::read`] for the file at the `/`-separated `rel` below this
    /// directory, every directory on the way opened without following a
    /// link.
    pub(super) fn read_rel(
        &self,
        rel: &str,
        max: u64,
        one_link: bool,
    ) -> io::Result<Option<Vec<u8>>> {
        let mut names = rel.split('/').filter(|c| !c.is_empty()).peekable();
        let mut held: Option<OwnedFd> = None;
        while let Some(name) = names.next() {
            let name = OsStr::new(name);
            let at = held.as_ref().map_or(self.fd.as_fd(), |fd| fd.as_fd());
            if names.peek().is_none() {
                return read_in(at, name, max, one_link);
            }
            let next = match open_in(at, name, OFlags::RDONLY | OFlags::DIRECTORY) {
                Ok(fd) => fd,
                Err(Errno::NOENT) => return Ok(None),
                Err(Errno::LOOP | Errno::NOTDIR) => {
                    return Err(swapped(name, "it is no longer a directory"));
                }
                Err(e) => return Err(e.into()),
            };
            held = Some(next);
        }
        Ok(None)
    }
}

fn read_in(
    dir: BorrowedFd<'_>,
    name: &OsStr,
    max: u64,
    one_link: bool,
) -> io::Result<Option<Vec<u8>>> {
    // `O_NONBLOCK`: a FIFO planted since the walk's `lstat` opens (and is
    // refused below) instead of blocking the check until a writer comes.
    let fd = match open_in(
        dir,
        name,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY,
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => return Err(swapped(name, "it is now a symbolic link")),
        Err(e) => return Err(e.into()),
    };
    let st = rustix::fs::fstat(&fd)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(swapped(name, "it is no longer a regular file"));
    }
    #[allow(clippy::unnecessary_cast, clippy::cast_lossless)] // the type differs by platform
    let links = st.st_nlink as u64;
    if links == 0 {
        return Ok(None);
    }
    if one_link && links != 1 {
        return Err(swapped(name, "it has more than one link now"));
    }
    let mut bytes = Vec::new();
    fs::File::from(fd).take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(io::Error::other(format!(
            "{} is larger than {max} bytes",
            shown_name(name)
        )));
    }
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    fn name(s: &str) -> &OsStr {
        OsStr::new(s)
    }

    fn refused(r: io::Result<Option<Vec<u8>>>, what: &str) {
        let e = r.unwrap_err().to_string();
        assert!(e.contains("changed while the home was checked"), "{e}");
        assert!(e.contains(what), "{what}: {e}");
    }

    #[test]
    fn reads_a_regular_file_and_nothing_else() {
        let d = tempfile::tempdir().unwrap();
        let outside = d.path().join("outside");
        fs::write(&outside, "secret").unwrap();
        let home = d.path().join("home");
        fs::create_dir_all(home.join("sub/deep")).unwrap();
        fs::write(home.join("a"), "hello").unwrap();
        fs::write(home.join("sub/deep/b"), "deep").unwrap();
        let pin = Pinned::open(&home).unwrap();
        let read = |n: &str| pin.read(name(n), 1024, true);
        assert_eq!(read("a").unwrap().unwrap(), b"hello");
        assert_eq!(read("missing").unwrap(), None);
        assert_eq!(
            pin.read_rel("sub/deep/b", 1024, true).unwrap().unwrap(),
            b"deep"
        );
        assert_eq!(pin.read_rel("sub/none/b", 1024, true).unwrap(), None);
        // A symbolic link, to a file or a directory, anywhere on the way.
        symlink(&outside, home.join("link")).unwrap();
        refused(read("link"), "symbolic link");
        symlink(d.path(), home.join("dirlink")).unwrap();
        refused(read("dirlink"), "symbolic link");
        symlink(&home, home.join("sub/up")).unwrap();
        refused(
            pin.read_rel("sub/up/a", 1024, true),
            "no longer a directory",
        );
        // A directory, a FIFO (opened without blocking, then refused).
        refused(read("sub"), "regular file");
        let status = std::process::Command::new("mkfifo")
            .arg(home.join("fifo"))
            .status()
            .unwrap();
        assert!(status.success());
        refused(read("fifo"), "regular file");
        // Links: two is refused when one is asked for, read when not.
        fs::hard_link(home.join("a"), home.join("a2")).unwrap();
        refused(read("a"), "more than one link");
        assert_eq!(pin.read(name("a"), 1024, false).unwrap().unwrap(), b"hello");
        // Too long.
        let e = pin.read(name("a"), 4, false).unwrap_err().to_string();
        assert!(e.contains("larger than 4 bytes"), "{e}");
        assert_eq!(pin.read(name("a"), 5, false).unwrap().unwrap(), b"hello");
    }

    #[test]
    fn the_listing_and_stats_are_of_the_directory_opened_not_of_what_the_path_means_now() {
        let d = tempfile::tempdir().unwrap();
        let (dir, moved, other) = (
            d.path().join("dir"),
            d.path().join("moved"),
            d.path().join("other"),
        );
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("real"), "").unwrap();
        fs::create_dir_all(&other).unwrap();
        fs::write(other.join("planted"), "").unwrap();
        let pin = Pinned::open(&dir).unwrap();
        let real = fs::symlink_metadata(dir.join("real")).unwrap();
        assert!(same(&pin, name("real"), Some(&real)));
        assert!(same(&pin, name("none"), None));
        // Renamed away (the path now leads nowhere) and swapped for a link:
        // the entry is still the directory's own, and what the path shows
        // ("gone", or another file) is not.
        fs::rename(&dir, &moved).unwrap();
        assert_eq!(pin.names().unwrap(), vec![OsString::from("real")]);
        assert!(!same(&pin, name("real"), None));
        symlink(&other, &dir).unwrap();
        let planted = fs::symlink_metadata(dir.join("planted")).unwrap();
        assert!(!same(&pin, name("real"), Some(&planted)));
        assert!(!same(&pin, name("planted"), Some(&planted)));
        assert!(same(&pin, name("planted"), None));
        // Same inode, other type: no.
        let dir_meta = fs::symlink_metadata(&moved).unwrap();
        assert!(!same(&pin, name("real"), Some(&dir_meta)));
        // Reads still go to the directory opened.
        assert_eq!(pin.read(name("real"), 8, true).unwrap().unwrap(), b"");
        assert_eq!(pin.read(name("planted"), 8, true).unwrap(), None);
    }

    /// Whether what `pin` holds under `n` is the entry `m` read by path
    /// describes: both gone, or the same inode and type.
    fn same(pin: &Pinned, n: &OsStr, m: Option<&fs::Metadata>) -> bool {
        match (pin.held(n).unwrap(), m) {
            (Held::Nothing, None) => true,
            (Held::Entry(st), Some(m)) => same_inode(&st, m),
            _ => false,
        }
    }

    /// On Linux, a regular file with no link left on the home's device is
    /// held as "being unlinked"; elsewhere, on another device, or anything
    /// but a regular file, it is an entry.
    #[test]
    #[allow(clippy::cast_possible_truncation)] // the modes fit every platform's mode_t
    fn a_file_with_no_link_left_is_held_as_being_unlinked_only_on_linux() {
        let d = tempfile::tempdir().unwrap();
        let dev = stat_id(&rustix::fs::stat(d.path()).unwrap()).0;
        let p = d.path().join("f");
        let f = fs::File::create(&p).unwrap();
        let held = |fd: &fs::File, dev| held_of(rustix::fs::fstat(fd).unwrap(), dev);
        assert!(matches!(held(&f, dev), Held::Entry(_)));
        fs::remove_file(&p).unwrap();
        // Linux only: elsewhere a name never shows a file with no link left,
        // so one that does is judged as an entry (and refused).
        if cfg!(target_os = "linux") {
            assert!(matches!(held(&f, dev), Held::Unlinking));
        } else {
            assert!(matches!(held(&f, dev), Held::Entry(_)));
        }
        // On another device than the home root's (a mount of another device
        // inside the home): an entry, whatever its link count says.
        assert!(matches!(held(&f, dev.wrapping_add(1)), Held::Entry(_)));
        // Only a regular file: the same 0-link stat as a directory, a FIFO
        // or a symbolic link is an entry (meaningful on Linux, where a
        // regular file's would be Unlinking).
        let mut dead = rustix::fs::fstat(&f).unwrap();
        dead.st_nlink = 0;
        for mode in [0o040_700_u32, 0o010_600, 0o120_777] {
            let mut st = dead;
            st.st_mode = mode as _;
            assert!(matches!(held_of(st, dev), Held::Entry(_)), "{mode:o}");
        }
        // The walk's device is the root's, inherited below it.
        fs::create_dir(d.path().join("sub")).unwrap();
        let root = Pinned::open(d.path()).unwrap();
        let sub = root
            .child(
                name("sub"),
                &fs::symlink_metadata(d.path().join("sub")).unwrap(),
            )
            .unwrap()
            .unwrap();
        let rel = root.dir_rel("sub").unwrap().unwrap();
        assert_eq!((root.root_dev, sub.root_dev, rel.root_dev), (dev, dev, dev));
        let pin = Pinned::open(d.path()).unwrap();
        assert!(matches!(pin.held(name("f")).unwrap(), Held::Nothing));
    }

    #[test]
    fn a_child_must_be_the_directory_the_walk_saw() {
        let d = tempfile::tempdir().unwrap();
        let home = d.path().join("home");
        fs::create_dir_all(home.join("sub")).unwrap();
        fs::create_dir_all(home.join("other")).unwrap();
        fs::write(home.join("file"), "").unwrap();
        let pin = Pinned::open(&home).unwrap();
        let seen = fs::symlink_metadata(home.join("sub")).unwrap();
        let sub = pin.child(name("sub"), &seen).unwrap().unwrap();
        assert_eq!(sub.path(), home.join("sub"));
        // Another directory under the name, a link, a file, nothing.
        let other = fs::symlink_metadata(home.join("other")).unwrap();
        for (n, seen) in [("sub", &other), ("file", &seen)] {
            let e = pin.child(name(n), seen).err().unwrap().to_string();
            assert!(e.contains("changed"), "{n}: {e}");
        }
        symlink(home.join("other"), home.join("link")).unwrap();
        assert!(pin.child(name("link"), &other).is_err());
        assert!(pin.child(name("none"), &seen).unwrap().is_none());
    }
}
