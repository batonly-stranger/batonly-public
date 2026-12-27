//! What the wrapper and `tunnel attach` may trust (§ 7.3).
//!
//! Both run inside the runtime's environment, and for Hermes `$HOME` is the
//! throwaway home that the sandbox's sync-back writes into. So nothing that
//! decides which program runs or which files are used comes from the
//! runtime's environment or from data a runtime could have written:
//!
//! - the data directory is `$BATONLY_DATA_DIR`, else the passwd entry's
//!   home (`getpwuid(geteuid())`), **never `$HOME`**. Wiring requirement:
//!   the Hermes shims export it themselves (after the inherited environment,
//!   so a planted `.env` can't override it), and B sets it for OpenClaw's
//!   gateway when the connector uses a non-default data directory. Wherever
//!   it comes from, it may not lie inside a Hermes home or an attempt's
//!   directory, which sync-back can write ([`check_data_dir`]);
//! - the attempt record, its directory and every ancestor must be owned by
//!   this user or root and writable by no one else ([`check_chain`]);
//! - the wrapper runs no program but `/usr/bin/ssh` (its fallback
//!   `ProxyCommand` is `/bin/sh` printing an error), so nothing names a
//!   program for it;
//! - the paths in a record are validated against where they must be
//!   ([`check_socket_dir`], [`check_attempt_file`], [`check_local_root`]).

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path, PathBuf};

use super::sockdir::{SOCKET_DIR_PREFIX, SOCKET_ROOT, SocketDir};

fn denied(what: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, what.to_string())
}

fn uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// This user's home directory from the passwd entry (not `$HOME`).
///
/// # Errors
///
/// No passwd entry.
pub fn passwd_home() -> io::Result<PathBuf> {
    let user = nix::unistd::User::from_uid(nix::unistd::Uid::effective())
        .map_err(io::Error::from)?
        .ok_or_else(|| denied("no passwd entry for this user"))?;
    Ok(user.dir)
}

/// The data directory the wrapper and `tunnel attach` trust:
/// `$BATONLY_DATA_DIR` (absolute), else [`default_data_dir`].
///
/// # Errors
///
/// `$BATONLY_DATA_DIR` is relative, or there is no passwd entry.
pub fn trusted_data_dir() -> io::Result<PathBuf> {
    let p = match std::env::var_os("BATONLY_DATA_DIR") {
        Some(d) => PathBuf::from(d),
        None => default_data_dir()?,
    };
    if !p.is_absolute() {
        return Err(denied("BATONLY_DATA_DIR is not absolute"));
    }
    check_data_dir(&p)?;
    Ok(p)
}

/// The connector's default data directory under the passwd home (#396):
/// `<passwd home>/.config/batonly-provider`, or the old
/// `<passwd home>/.config/batonly` when only that holds connector state.
/// The same choice [`batonly_relay_client::device_dir::DataDir::default_provider_root`]
/// makes, but from the passwd home and with no environment override.
///
/// # Errors
///
/// No passwd entry, or [`default_data_dir_in`]'s.
pub fn default_data_dir() -> io::Result<PathBuf> {
    default_data_dir_in(&passwd_home()?)
}

/// [`default_data_dir`] for a given home.
///
/// # Errors
///
/// Both the old root and `batonly-provider` hold connector state, or one
/// can't be looked at.
pub fn default_data_dir_in(home: &Path) -> io::Result<PathBuf> {
    use batonly_relay_client::device_dir::{has_connector_state, resolve_provider_root};
    resolve_provider_root(None, home, has_connector_state)
        .map(|r| r.root)
        .map_err(|e| denied(e.0))
}

/// The directory of attempt shims under a data directory (outside every
/// attempt's directory, so sync-back can't reach it).
pub const SHIM_ROOT: &str = "mode3-bin";

/// A data directory may not lie where a Hermes sync-back could have put it.
/// Refused, after resolving links:
/// - anything under the default data directory's `mode3/` or `mode3-bin/`;
/// - anything under a `mode3/` whose parent holds a `connector/` directory
///   (an attempt directory of any data directory);
/// - anything at or under a directory holding both `.env` and `config.yaml`
///   (a Hermes home).
///
/// # Errors
///
/// It doesn't resolve, or lies in one of those places.
pub fn check_data_dir(p: &Path) -> io::Result<()> {
    let real = fs::canonicalize(p)?;
    let inside = |why: &str| denied(format!("data directory {} is {why}", p.display()));
    // Either default root (the old shared one and `batonly-provider`), so
    // the rule doesn't depend on which one the connector uses today.
    if let Ok(home) = passwd_home() {
        let old = home.join(".config").join("batonly");
        let new = batonly_relay_client::device_dir::provider_dir_under(&home);
        for def in [old, new]
            .into_iter()
            .filter_map(|d| fs::canonicalize(d).ok())
        {
            if real.starts_with(def.join("mode3")) || real.starts_with(def.join(SHIM_ROOT)) {
                return Err(inside("inside the Mode 3 attempt directories"));
            }
        }
    }
    for a in real.ancestors() {
        let has = |n: &str| fs::symlink_metadata(a.join(n)).is_ok();
        if has(".env") && has("config.yaml") {
            return Err(inside("inside a Hermes home"));
        }
        if a.file_name() == Some(OsStr::new("mode3"))
            && a.parent().is_some_and(|d| d.join("connector").is_dir())
            && a != real
        {
            return Err(inside("inside an attempt directory"));
        }
    }
    Ok(())
}

/// The directory `scp`'s local operands must be in (the attempt's Hermes
/// home, from the record) must be inside `<data>/mode3/` with a safe chain.
///
/// # Errors
///
/// It isn't.
pub fn check_local_root(data_dir: &Path, root: &Path) -> io::Result<PathBuf> {
    let base = data_dir.join("mode3");
    let plain = root
        .components()
        .all(|c| matches!(c, Component::Normal(_) | Component::RootDir));
    if !plain || !root.starts_with(&base) || root == base {
        return Err(denied(format!(
            "not an attempt directory: {}",
            root.display()
        )));
    }
    check_chain(root)?;
    fs::canonicalize(root)
}

/// Mode bits nobody but the owner may have for write.
const GROUP_OTHER_WRITE: u32 = 0o022;
const STICKY: u32 = 0o1000;

/// Checks `path` and every ancestor:
/// - in the path as given, a symbolic link is allowed only if root owns it
///   (macOS's `/tmp` and `/var`);
/// - in the resolved path, every component is owned by this user or root and
///   writable by no one else; a root-owned sticky directory (`/tmp`) may be
///   world-writable, since no one else can replace entries in it.
///
/// # Errors
///
/// A component fails a check, or doesn't exist.
pub fn check_chain(path: &Path) -> io::Result<()> {
    if !path.is_absolute() {
        return Err(denied(format!("not absolute: {}", path.display())));
    }
    let mut cur = PathBuf::from("/");
    for c in path.components().skip(1) {
        let Component::Normal(name) = c else {
            return Err(denied(format!("not a plain path: {}", path.display())));
        };
        cur.push(name);
        let m = fs::symlink_metadata(&cur)?;
        if m.file_type().is_symlink() && m.uid() != 0 {
            return Err(denied(format!(
                "symbolic link in the path: {}",
                cur.display()
            )));
        }
    }
    let real = fs::canonicalize(path)?;
    let me = uid();
    for p in real.ancestors() {
        let m = fs::metadata(p)?;
        let owner_ok = m.uid() == me || m.uid() == 0;
        let mode = m.mode();
        let write_ok =
            mode & GROUP_OTHER_WRITE == 0 || (m.uid() == 0 && m.is_dir() && mode & STICKY != 0);
        if !owner_ok || !write_ok {
            return Err(denied(format!(
                "unsafe owner or permissions: {}",
                p.display()
            )));
        }
    }
    Ok(())
}

/// A socket directory from a record must be `/tmp/bt-<8 of a-z0-9>`, owned
/// by this user, `0700`, not a link.
///
/// # Errors
///
/// It isn't.
pub fn check_socket_dir(path: &Path) -> io::Result<SocketDir> {
    let name_ok = path.parent() == Some(Path::new(SOCKET_ROOT))
        && path
            .file_name()
            .and_then(OsStr::to_str)
            .and_then(|n| n.strip_prefix(SOCKET_DIR_PREFIX))
            .is_some_and(|r| {
                r.len() == 8
                    && r.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            });
    if !name_ok {
        return Err(denied(format!(
            "not a Mode 3 socket directory: {}",
            path.display()
        )));
    }
    SocketDir::open(path)
}

/// A file a record names (the key, `known_hosts`) must be inside
/// `<data>/mode3/`, with a safe chain, a regular file owned by this user,
/// with no group or other access.
///
/// # Errors
///
/// It isn't.
pub fn check_attempt_file(data_dir: &Path, path: &Path) -> io::Result<()> {
    let root = data_dir.join("mode3");
    let inside = path.starts_with(&root)
        && path.components().count() > root.components().count()
        && path
            .components()
            .all(|c| matches!(c, Component::Normal(_) | Component::RootDir));
    if !inside {
        return Err(denied(format!(
            "not in the Mode 3 data directory: {}",
            path.display()
        )));
    }
    check_chain(path)?;
    let m = fs::symlink_metadata(path)?;
    if !m.is_file() || m.uid() != uid() || m.mode() & 0o077 != 0 {
        return Err(denied(format!("unsafe attempt file {}", path.display())));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    fn mode(p: &Path, m: u32) {
        fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
    }

    #[test]
    fn data_dir_is_never_home() {
        // passwd home, independent of $HOME (not changed here: tests share
        // the process environment); just check it resolves to a directory.
        let h = passwd_home().unwrap();
        assert!(h.is_absolute());
    }

    fn state_in(root: &Path) {
        let c = batonly_relay_client::device_dir::connector_config_path(root);
        fs::create_dir_all(c.parent().unwrap()).unwrap();
        fs::write(c, b"").unwrap();
    }

    #[test]
    fn the_default_data_dir_follows_the_shared_resolver() {
        let h = tempfile::tempdir().unwrap();
        let old = h.path().join(".config").join("batonly");
        let new = h.path().join(".config").join("batonly-provider");
        // Fresh: the sibling, never nested in the old root.
        assert_eq!(default_data_dir_in(h.path()).unwrap(), new);
        // An old connector keeps the old root, even with an empty new one.
        state_in(&old);
        fs::create_dir_all(&new).unwrap();
        assert_eq!(default_data_dir_in(h.path()).unwrap(), old);
        // Both: refused, no guess.
        state_in(&new);
        let e = default_data_dir_in(h.path()).unwrap_err();
        assert!(e.to_string().contains("won't pick one"), "{e}");
    }

    #[test]
    fn chain_checks() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path().join("a/b");
        fs::create_dir_all(&d).unwrap();
        let f = d.join("f");
        fs::write(&f, b"x").unwrap();
        mode(&f, 0o600);
        check_chain(&f).unwrap();
        // A group-writable ancestor, or file.
        mode(&t.path().join("a"), 0o775);
        assert!(check_chain(&f).is_err());
        mode(&t.path().join("a"), 0o755);
        mode(&f, 0o666);
        assert!(check_chain(&f).is_err());
        mode(&f, 0o600);
        // A symlink of ours in the chain.
        let link = t.path().join("l");
        std::os::unix::fs::symlink(&d, &link).unwrap();
        assert!(check_chain(&link.join("f")).is_err());
        assert!(check_chain(Path::new("relative")).is_err());
        assert!(check_chain(&d.join("../b/f")).is_err());
        // /tmp (root, sticky, maybe through macOS's root-owned link) is fine.
        check_chain(Path::new("/tmp")).unwrap();
    }

    #[test]
    fn data_dirs_inside_a_hermes_home_or_an_attempt_are_refused() {
        let t = tempfile::tempdir().unwrap();
        let data = t.path().join("data");
        fs::create_dir_all(data.join("connector")).unwrap();
        check_data_dir(&data).unwrap();
        // A fake data directory planted in an attempt's Hermes home.
        let home = data.join("mode3/t1/hermes");
        let fake = home.join("fake");
        fs::create_dir_all(fake.join("connector")).unwrap();
        assert!(check_data_dir(&fake).is_err(), "under mode3/ of a data dir");
        // The same layout elsewhere, recognised by the Hermes home marker.
        let h2 = t.path().join("h2");
        fs::create_dir_all(h2.join("x/y")).unwrap();
        check_data_dir(&h2.join("x/y")).unwrap();
        fs::write(h2.join(".env"), b"").unwrap();
        check_data_dir(&h2.join("x/y")).unwrap(); // `.env` alone is no marker
        fs::write(h2.join("config.yaml"), b"").unwrap();
        assert!(check_data_dir(&h2.join("x/y")).is_err(), "Hermes home");
        assert!(check_data_dir(&h2).is_err(), "the home itself");
        assert!(check_data_dir(&t.path().join("missing")).is_err());
    }

    #[test]
    fn local_roots_must_be_attempt_directories() {
        let t = tempfile::tempdir().unwrap();
        let data = t.path();
        let home = data.join("mode3/t1/hermes");
        fs::create_dir_all(&home).unwrap();
        check_local_root(data, &home).unwrap();
        assert!(check_local_root(data, &data.join("mode3")).is_err());
        assert!(check_local_root(data, Path::new("/etc")).is_err());
        assert!(check_local_root(data, &data.join("mode3/t1/../../x")).is_err());
    }

    #[test]
    fn socket_dirs_must_be_ours_in_tmp() {
        let d = SocketDir::create().unwrap();
        check_socket_dir(d.path()).unwrap();
        for bad in [
            "/tmp",
            "/tmp/bt-ABCDEFGH",
            "/tmp/bt-abc",
            "/var/tmp/bt-abcdefgh",
            "/tmp/x/bt-abcdefgh",
        ] {
            assert!(check_socket_dir(Path::new(bad)).is_err(), "{bad}");
        }
        let t = tempfile::tempdir().unwrap();
        let elsewhere = SocketDir::create_in(t.path()).unwrap();
        assert!(check_socket_dir(elsewhere.path()).is_err());
        d.remove().unwrap();
    }

    #[test]
    fn attempt_files_must_be_in_the_data_dir() {
        let t = tempfile::tempdir().unwrap();
        let data = t.path();
        let adir = data.join("mode3/t1");
        fs::create_dir_all(&adir).unwrap();
        let k = adir.join("id");
        fs::write(&k, b"k").unwrap();
        mode(&k, 0o600);
        check_attempt_file(data, &k).unwrap();
        mode(&k, 0o640);
        assert!(check_attempt_file(data, &k).is_err());
        mode(&k, 0o600);
        assert!(check_attempt_file(data, &data.join("mode3/t1/../../x")).is_err());
        assert!(check_attempt_file(data, Path::new("/etc/hosts")).is_err());
        assert!(check_attempt_file(data, &data.join("mode3")).is_err());
    }
}
