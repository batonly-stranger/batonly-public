//! Where instances live on disk (instances.md § 2.3, § 4.9 step 4): one
//! directory per instance under a namespace root the caller gives
//! (`batonly-shared/instances/<runtime>/` or the OpenClaw workspace root),
//! and a quarantine for orphans next to it (`batonly-shared/orphans/`).
//!
//! Every path here is built from a parsed [`InstanceId`] or a timestamp,
//! never from other text, and every one is checked before use: it stays
//! inside the namespace (no `..`), and no component from the namespace root
//! down is a symlink ([`Namespace::check_no_symlinks`]). Directories are
//! created `0700` on Unix. Names in the root that are not instance IDs are
//! never touched (§ 4.9 step 5).
//!
//! **Scope:** these are path-based checks, not file-descriptor-based ones
//! (no `openat`/`O_NOFOLLOW` walk). Between a check and its use, a process
//! of B's own user could swap a component for a symlink. That attacker
//! already reads and writes everything of B's user, instances included
//! (§ 10.3: instances isolate agent state, not the OS), so the checks guard
//! against mistakes and stale state, not against B's user.

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use batonly_core::types::Timestamp;

use super::ids::InstanceId;

/// The instance directories and the orphan quarantine.
#[derive(Debug, Clone)]
pub struct Namespace {
    root: PathBuf,
    orphans: PathBuf,
}

/// An orphan set aside by the sweep (§ 4.9 step 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quarantined {
    /// When it was moved aside (the directory's name).
    pub at: Timestamp,
    /// `<orphans>/<at>/`.
    pub path: PathBuf,
}

impl Namespace {
    /// Instances under `root`, orphans moved to `orphans` (a sibling of
    /// `root` on the same volume, so a move is a rename). Both must be
    /// absolute, made of plain components, and disjoint (neither inside the
    /// other), and neither may be a symlink.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for a relative, non-plain or overlapping pair;
    /// `PermissionDenied` for a symlink; I/O errors reading metadata.
    pub fn new(root: impl Into<PathBuf>, orphans: impl Into<PathBuf>) -> io::Result<Self> {
        let (root, orphans) = (root.into(), orphans.into());
        let invalid = |what: &str| io::Error::new(io::ErrorKind::InvalidInput, what.to_owned());
        for p in [&root, &orphans] {
            if !p.is_absolute() {
                return Err(invalid("the instance namespace must be an absolute path"));
            }
            if p.components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
            {
                return Err(invalid("the instance namespace must have plain components"));
            }
        }
        if root.starts_with(&orphans) || orphans.starts_with(&root) {
            return Err(invalid(
                "the instance root and the orphan quarantine must not overlap",
            ));
        }
        check_one(&root)?;
        check_one(&orphans)?;
        Ok(Self { root, orphans })
    }

    /// Instances under `root`, orphans in `<root>/../orphans/`.
    ///
    /// # Errors
    ///
    /// As [`Self::new`]; `InvalidInput` for a root without a parent.
    pub fn with_sibling_orphans(root: impl Into<PathBuf>) -> io::Result<Self> {
        let root = root.into();
        let orphans = root
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no parent"))?
            .join("orphans");
        Self::new(root, orphans)
    }

    /// The namespace root.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The quarantine root.
    #[must_use]
    pub fn orphans_root(&self) -> &Path {
        &self.orphans
    }

    /// The instance's directory: `<root>/<instance id>`.
    #[must_use]
    pub fn dir_for(&self, id: &InstanceId) -> PathBuf {
        self.root.join(id.as_str())
    }

    /// The quarantine directory for orphans found at `at`:
    /// `<orphans>/<unix ms>/`.
    #[must_use]
    pub fn orphans_dir(&self, at: Timestamp) -> PathBuf {
        self.orphans.join(at.unix_millis().to_string())
    }

    /// Refuse `path` unless it lies inside the namespace root or the
    /// quarantine, has only plain components below it, and no component
    /// from that root down (the root included) is a symlink. Components
    /// that don't exist yet end the check.
    ///
    /// # Errors
    ///
    /// `PermissionDenied` for a path outside, a `..` or `.` component, or a
    /// symlink; I/O errors reading metadata.
    pub fn check_no_symlinks(&self, path: &Path) -> io::Result<()> {
        let base = [&self.root, &self.orphans]
            .into_iter()
            .find(|b| path.starts_with(b))
            .ok_or_else(|| denied(path, "is outside the instance namespace"))?;
        let rest = path
            .strip_prefix(base)
            .map_err(|_| denied(path, "is outside the instance namespace"))?;
        let mut at = base.clone();
        if !check_one(&at)? {
            return Ok(());
        }
        for c in rest.components() {
            match c {
                Component::Normal(n) => at.push(n),
                _ => return Err(denied(path, "has a component that is not a plain name")),
            }
            if !check_one(&at)? {
                return Ok(());
            }
        }
        Ok(())
    }

    /// Create the namespace root (`0700`) if needed.
    ///
    /// # Errors
    ///
    /// I/O errors, or the root is a symlink or not a directory.
    pub fn ensure_root(&self) -> io::Result<()> {
        make_private_dir(&self.root, true)?;
        self.check_no_symlinks(&self.root)
    }

    /// Create the instance's directory (`0700`), or accept it if it is
    /// already a private directory of ours (a create re-run after a crash
    /// converges). Returns its path.
    ///
    /// # Errors
    ///
    /// I/O errors, or a symlink on the way.
    pub fn create_instance_dir(&self, id: &InstanceId) -> io::Result<PathBuf> {
        self.ensure_root()?;
        let dir = self.dir_for(id);
        self.check_no_symlinks(&dir)?;
        match make_private_dir(&dir, false) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                self.check_no_symlinks(&dir)?;
                if !fs::symlink_metadata(&dir)?.is_dir() {
                    return Err(denied(&dir, "is not a directory"));
                }
            }
            Err(e) => return Err(e),
        }
        Ok(dir)
    }

    /// Delete the instance's directory and everything in it. Gone already
    /// is success. Symlinks inside are removed, never followed.
    ///
    /// # Errors
    ///
    /// I/O errors, or a symlink on the way.
    pub fn remove_instance_dir(&self, id: &InstanceId) -> io::Result<()> {
        self.remove_tree(&self.dir_for(id))
    }

    /// Refuse `dir` unless, resolved, it lies **directly** under the
    /// resolved namespace root or quarantine root, or is an entry in a
    /// quarantine folder (`<orphans>/<ms>/<id>`, whose folder must in turn
    /// lie directly under the resolved quarantine root): the same
    /// canonical-parent rule every other delete under `batonly-shared/` has,
    /// on top of [`Self::check_no_symlinks`] (which a swap between its
    /// look and the delete would beat). A path that does not exist passes
    /// (there is nothing to act on).
    ///
    /// # Errors
    ///
    /// `PermissionDenied` for a path that is none of those, or resolves
    /// elsewhere; I/O errors.
    pub(crate) fn check_canonical_parent(&self, dir: &Path) -> io::Result<()> {
        // A direct child of the root or of the quarantine, or an entry in a
        // quarantine folder (`<orphans>/<ms>/<id>`).
        let parent = dir
            .parent()
            .filter(|p| {
                *p == self.root.as_path()
                    || *p == self.orphans.as_path()
                    || p.parent() == Some(self.orphans.as_path())
            })
            .ok_or_else(|| denied(dir, "is not directly under the instance namespace"))?;
        let canonical = match fs::canonicalize(dir) {
            Ok(c) => c,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        let canonical_parent = fs::canonicalize(parent)?;
        let base_ok = if parent == self.root.as_path() || parent == self.orphans.as_path() {
            true
        } else {
            // The quarantine folder itself must sit directly under the
            // resolved quarantine root.
            canonical_parent.parent() == Some(fs::canonicalize(&self.orphans)?.as_path())
        };
        if base_ok && canonical.parent() == Some(canonical_parent.as_path()) {
            Ok(())
        } else {
            Err(denied(
                dir,
                "does not resolve to a place directly under the namespace",
            ))
        }
    }

    fn remove_tree(&self, dir: &Path) -> io::Result<()> {
        self.check_no_symlinks(dir)?;
        after_symlink_look(dir);
        self.check_canonical_parent(dir)?;
        match fs::remove_dir_all(dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            other => other,
        }
    }

    /// The instance directories in the root: only entries named exactly as
    /// an instance ID. Anything else is not ours and is left out.
    ///
    /// # Errors
    ///
    /// I/O errors (a missing root is an empty list).
    pub fn instance_dirs(&self) -> io::Result<Vec<(InstanceId, PathBuf)>> {
        let mut out = Vec::new();
        let entries = match fs::read_dir(&self.root) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(e),
        };
        for entry in entries {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if let Ok(id) = name.parse::<InstanceId>() {
                out.push((id, entry.path()));
            }
        }
        out.sort();
        Ok(out)
    }

    /// Move an unrecorded instance directory to `<orphans>/<at>/<id>`
    /// (never deleted at once, § 4.9 step 4). Returns the quarantine
    /// directory.
    ///
    /// # Errors
    ///
    /// I/O errors, or a symlink on the way.
    pub fn quarantine(&self, id: &InstanceId, at: Timestamp) -> io::Result<PathBuf> {
        let from = self.dir_for(id);
        self.check_no_symlinks(&from)?;
        after_symlink_look(&from);
        self.check_canonical_parent(&from)?;
        let to_dir = self.orphans_dir(at);
        self.check_no_symlinks(&to_dir)?;
        make_private_dir(&self.orphans, true)?;
        match make_private_dir(&to_dir, false) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
        self.check_no_symlinks(&to_dir)?;
        after_symlink_look(&to_dir);
        self.check_canonical_parent(&to_dir)?;
        let to = to_dir.join(id.as_str());
        self.check_no_symlinks(&to)?;
        fs::rename(&from, &to)?;
        Ok(to_dir)
    }

    /// The quarantine directories: only entries named as a whole number of
    /// milliseconds; anything else is left alone.
    ///
    /// # Errors
    ///
    /// I/O errors (a missing quarantine is an empty list).
    pub fn quarantined(&self) -> io::Result<Vec<Quarantined>> {
        let mut out = Vec::new();
        let entries = match fs::read_dir(&self.orphans) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(e),
        };
        for entry in entries {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if name.is_empty() || !name.bytes().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let Ok(ms) = name.parse::<i64>() else {
                continue;
            };
            out.push(Quarantined {
                at: Timestamp::from_unix_millis(ms),
                path: self.orphans.join(&name),
            });
        }
        out.sort_by_key(|q| q.at);
        Ok(out)
    }

    /// Delete copy `id`'s directory from quarantine folder `q` once its time
    /// is up, and the folder itself if that leaves it empty (never
    /// recursively: whatever else is in it is not the connector's and
    /// stays). The caller deletes only entries its records say it
    /// quarantined.
    ///
    /// # Errors
    ///
    /// I/O errors, a path outside the quarantine, or a link on the way.
    /// `Ok(true)`: the entry is gone and so is the folder; `Ok(false)`: the
    /// entry is gone and the folder stays (something else is in it).
    pub fn remove_quarantined_entry(&self, q: &Quarantined, id: &InstanceId) -> io::Result<bool> {
        if q.path.parent() != Some(self.orphans.as_path()) {
            return Err(denied(&q.path, "is not a quarantine directory"));
        }
        self.remove_tree(&q.path.join(id.as_str()))?;
        // Best effort: a folder that is not empty stays.
        let _ = fs::remove_dir(&q.path);
        Ok(!q.path.exists())
    }
}

// Tests: runs between the symlink look and the canonical check of every
// delete and move, so a test can swap a path in that gap.
#[cfg(test)]
type LookHook = Box<dyn Fn(&Path)>;

#[cfg(test)]
thread_local! {
    static AFTER_LOOK: std::cell::RefCell<Option<LookHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn after_symlink_look(p: &Path) {
    AFTER_LOOK.with(|h| {
        if let Some(f) = h.borrow().as_ref() {
            f(p);
        }
    });
}

#[cfg(not(test))]
#[inline]
fn after_symlink_look(_p: &Path) {}

/// Whether `p` exists (and is not a symlink); `Err` for a symlink.
fn check_one(p: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(p) {
        Ok(m) if m.file_type().is_symlink() => Err(denied(p, "is a symlink")),
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn denied(p: &Path, what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("{} {what}", p.display()),
    )
}

/// A directory, `0700` on Unix. Non-recursive creation fails with
/// `AlreadyExists` when it is there.
#[cfg(unix)]
pub(crate) fn make_private_dir(dir: &Path, recursive: bool) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    fs::DirBuilder::new()
        .recursive(recursive)
        .mode(0o700)
        .create(dir)?;
    let m = fs::symlink_metadata(dir)?;
    if !m.is_dir() {
        return Err(denied(dir, "is not a directory"));
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

/// A directory. Windows: under the connector's data directory, whose ACL
/// it inherits.
#[cfg(not(unix))]
pub(crate) fn make_private_dir(dir: &Path, recursive: bool) -> io::Result<()> {
    if recursive {
        fs::create_dir_all(dir)
    } else {
        fs::create_dir(dir)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn ns(dir: &Path) -> Namespace {
        Namespace::with_sibling_orphans(dir.join("batonly-shared/instances")).unwrap()
    }

    #[test]
    fn dirs_are_private_and_inside() {
        let t = tempfile::tempdir().unwrap();
        let n = ns(t.path());
        let id = InstanceId::mint();
        let d = n.create_instance_dir(&id).unwrap();
        assert_eq!(d, n.root().join(id.as_str()));
        assert_eq!(n.create_instance_dir(&id).unwrap(), d, "idempotent");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                fs::metadata(&d).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        fs::create_dir(n.root().join("not-ours")).unwrap();
        assert_eq!(n.instance_dirs().unwrap(), vec![(id.clone(), d.clone())]);
        n.remove_instance_dir(&id).unwrap();
        n.remove_instance_dir(&id).unwrap();
        assert!(n.root().join("not-ours").exists());
    }

    #[test]
    fn a_namespace_must_be_absolute_plain_and_disjoint() {
        let t = tempfile::tempdir().unwrap();
        let a = t.path().join("a");
        assert!(Namespace::new("rel", t.path().join("o")).is_err());
        assert!(Namespace::new(&a, "rel").is_err());
        assert!(
            Namespace::new(&a, a.join("orphans")).is_err(),
            "orphans inside root"
        );
        assert!(
            Namespace::new(a.join("inner"), &a).is_err(),
            "root inside orphans"
        );
        assert!(Namespace::new(&a, &a).is_err());
        assert!(Namespace::new(t.path().join("x/../a"), t.path().join("o")).is_err());
        assert!(Namespace::new(&a, t.path().join("o")).is_ok());
        #[cfg(unix)]
        {
            let real = t.path().join("real");
            fs::create_dir(&real).unwrap();
            let link = t.path().join("link");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            assert!(
                Namespace::new(&link, t.path().join("o")).is_err(),
                "symlinked root"
            );
            assert!(Namespace::new(&a, &link).is_err(), "symlinked quarantine");
        }
    }

    #[test]
    fn outside_and_dotdot_are_refused() {
        let t = tempfile::tempdir().unwrap();
        let n = ns(t.path());
        n.ensure_root().unwrap();
        assert!(n.check_no_symlinks(t.path()).is_err());
        assert!(n.check_no_symlinks(&n.root().join("../../etc")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_never_followed() {
        let t = tempfile::tempdir().unwrap();
        let n = ns(t.path());
        n.ensure_root().unwrap();
        let outside = t.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("keep"), "B's file").unwrap();
        let id = InstanceId::mint();
        std::os::unix::fs::symlink(&outside, n.dir_for(&id)).unwrap();
        assert!(n.create_instance_dir(&id).is_err());
        assert!(n.remove_instance_dir(&id).is_err());
        assert!(n.quarantine(&id, Timestamp::from_unix_seconds(1)).is_err());
        assert!(outside.join("keep").exists());
        // A symlinked root is refused too.
        let t2 = tempfile::tempdir().unwrap();
        fs::create_dir_all(t2.path().join("batonly-shared")).unwrap();
        std::os::unix::fs::symlink(&outside, t2.path().join("batonly-shared/instances")).unwrap();
        assert!(
            Namespace::with_sibling_orphans(t2.path().join("batonly-shared/instances")).is_err()
        );
        // Swapped for a symlink after the namespace was made.
        let t3 = tempfile::tempdir().unwrap();
        let n3 = ns(t3.path());
        fs::create_dir_all(n3.root().parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&outside, n3.root()).unwrap();
        assert!(n3.ensure_root().is_err());
        assert!(n3.create_instance_dir(&InstanceId::mint()).is_err());
    }

    /// The canonical-parent rule on its own: a directory that resolves
    /// somewhere else than directly under the namespace is refused even when
    /// the symlink look was passed (a swap between the look and the delete),
    /// and a purge, a quarantine and a quarantine delete through such a path
    /// delete and move nothing.
    #[cfg(unix)]
    #[test]
    fn a_path_that_resolves_elsewhere_is_refused_by_every_delete() {
        let t = tempfile::tempdir().unwrap();
        let n = ns(t.path());
        n.ensure_root().unwrap();
        let outside = t.path().join("outside");
        fs::create_dir_all(outside.join("inner")).unwrap();
        fs::write(outside.join("inner/keep"), "B's file").unwrap();
        let id = InstanceId::mint();
        let child = n.dir_for(&id);
        // The swap: after any symlink look, the child is a link.
        std::os::unix::fs::symlink(&outside, &child).unwrap();
        assert!(n.check_no_symlinks(&child).is_err(), "the first line");
        let e = n.check_canonical_parent(&child).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "the second line");
        // A quarantine directory swapped the same way.
        n.ensure_root().unwrap();
        fs::create_dir_all(n.orphans_root()).unwrap();
        let q = n.orphans_root().join("123");
        std::os::unix::fs::symlink(&outside, &q).unwrap();
        assert!(n.check_canonical_parent(&q).is_err());
        assert!(
            n.remove_quarantined_entry(
                &Quarantined {
                    at: Timestamp::from_unix_seconds(0),
                    path: q.clone()
                },
                &id
            )
            .is_err()
        );
        assert!(n.remove_instance_dir(&id).is_err());
        assert!(outside.join("inner/keep").exists(), "nothing was deleted");
        // A path that is not a direct child is never accepted.
        assert!(n.check_canonical_parent(&outside).is_err());
        assert!(
            n.check_canonical_parent(&n.root().join("a").join("b"))
                .is_err()
        );
        // A real child passes, and so does one that is not there.
        let ok = InstanceId::mint();
        n.create_instance_dir(&ok).unwrap();
        n.check_canonical_parent(&n.dir_for(&ok)).unwrap();
        n.check_canonical_parent(&n.dir_for(&InstanceId::mint()))
            .unwrap();
    }

    /// B5I SF-B: the canonical-parent check alone refuses at each call site.
    /// The hook swaps the path for a link to a place outside **after** the
    /// symlink look passed and before the check, so only the canonical
    /// check can refuse; with the call removed from a site, that site's
    /// operation goes through (these assert the refusal and its message).
    #[cfg(unix)]
    #[test]
    fn the_canonical_check_alone_refuses_a_swap_at_each_call_site() {
        fn swap_to(outside: &Path, only: PathBuf) {
            let outside = outside.to_owned();
            AFTER_LOOK.with(|h| {
                *h.borrow_mut() = Some(Box::new(move |p: &Path| {
                    if p == only {
                        let _ = fs::remove_dir_all(p);
                        let _ = std::os::unix::fs::symlink(&outside, p);
                    }
                }));
            });
        }
        fn clear() {
            AFTER_LOOK.with(|h| *h.borrow_mut() = None);
        }
        let refused = |e: io::Error| {
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
            assert!(e.to_string().contains("does not resolve"), "{e}");
        };
        let t = tempfile::tempdir().unwrap();
        let n = ns(t.path());
        n.ensure_root().unwrap();
        let outside = t.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("keep"), "B's file").unwrap();
        // 1. remove_tree (purge of a recorded copy).
        let id = InstanceId::mint();
        n.create_instance_dir(&id).unwrap();
        swap_to(&outside, n.dir_for(&id));
        refused(n.remove_instance_dir(&id).unwrap_err());
        clear();
        assert!(
            fs::symlink_metadata(n.dir_for(&id))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(outside.join("keep").exists());
        fs::remove_file(n.dir_for(&id)).unwrap();
        // 2. the quarantine's source.
        let id2 = InstanceId::mint();
        n.create_instance_dir(&id2).unwrap();
        swap_to(&outside, n.dir_for(&id2));
        refused(
            n.quarantine(&id2, Timestamp::from_unix_seconds(5))
                .unwrap_err(),
        );
        clear();
        assert!(
            !n.orphans_dir(Timestamp::from_unix_seconds(5))
                .join(id2.as_str())
                .exists()
        );
        fs::remove_file(n.dir_for(&id2)).unwrap();
        // 3. the quarantine's target folder.
        let id3 = InstanceId::mint();
        let d3 = n.create_instance_dir(&id3).unwrap();
        fs::write(d3.join("f"), "copy text").unwrap();
        let at = Timestamp::from_unix_seconds(6);
        swap_to(&outside, n.orphans_dir(at));
        refused(n.quarantine(&id3, at).unwrap_err());
        clear();
        assert!(d3.join("f").exists(), "nothing was moved");
        assert!(
            !outside.join(id3.as_str()).exists(),
            "nothing landed outside"
        );
    }

    #[test]
    fn quarantine_moves_and_lists() {
        let t = tempfile::tempdir().unwrap();
        let n = ns(t.path());
        let id = InstanceId::mint();
        let d = n.create_instance_dir(&id).unwrap();
        fs::write(d.join("f"), "x").unwrap();
        let at = Timestamp::from_unix_seconds(1_000);
        let q = n.quarantine(&id, at).unwrap();
        assert_eq!(q, t.path().join("batonly-shared/orphans/1000000"));
        assert!(!d.exists());
        assert!(q.join(id.as_str()).join("f").exists());
        fs::create_dir_all(n.orphans_root().join("keep-me")).unwrap();
        let listed = n.quarantined().unwrap();
        assert_eq!(
            listed,
            vec![Quarantined {
                at,
                path: q.clone()
            }]
        );
        assert!(n.remove_quarantined_entry(&listed[0], &id).unwrap());
        assert!(!q.exists(), "the emptied folder goes");
        assert!(n.orphans_root().join("keep-me").exists());
    }

    proptest! {
        /// Every path the namespace builds is inside its root, made only of
        /// plain components, and never through a symlink.
        #[test]
        fn built_paths_stay_inside(seed in proptest::collection::vec(any::<u8>(), 6), ms in 0i64..4_102_444_800_000) {
            let t = tempfile::tempdir().unwrap();
            let n = ns(t.path());
            let hex = seed.iter().fold(String::new(), |mut s, b| {
                use std::fmt::Write as _;
                let _ = write!(s, "{b:02x}");
                s
            });
            let id: InstanceId = format!("rh-req-{hex}").parse().unwrap();
            for p in [n.dir_for(&id), n.orphans_dir(Timestamp::from_unix_millis(ms))] {
                let base = if p.starts_with(n.root()) { n.root() } else { n.orphans_root() };
                let rest = p.strip_prefix(base).unwrap();
                prop_assert!(rest.components().all(|c| matches!(c, Component::Normal(_))));
                prop_assert_eq!(rest.components().count(), 1);
                prop_assert!(n.check_no_symlinks(&p).is_ok());
            }
            let d = n.create_instance_dir(&id).unwrap();
            prop_assert!(d.starts_with(n.root()));
            prop_assert!(fs::canonicalize(&d).unwrap().starts_with(fs::canonicalize(n.root()).unwrap()));
        }
    }
}
