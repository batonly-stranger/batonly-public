//! The account's own Hermes folders during a contract run (#438).
//!
//! The connector's gateway keeps everything in the connector's home: its
//! environment names no other place ([`windows_gateway_env`]). This module
//! checks that from the outside. It lists what the account running the
//! tests has in the folders Hermes would use by itself, before anything
//! starts and again at the end; any difference is a failed stage.
//!
//! The folders are only listed (names, sizes, modification times, of
//! directories too, so a file that appeared and went again still shows as
//! its directory's change): no file in them is opened. Run the suite where no other Hermes of the account is
//! working (the CI job's account), or that one's writes show up here.
//!
//! [`windows_gateway_env`]: batonly_connector::runtime::hermes::profile::windows_gateway_env

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// The folders Hermes uses for an account on Windows when nothing redirects
/// it, from the account's variables `get` returns (the pinned Hermes:
/// `hermes_constants.py` `_platform_default_hermes_home`, `gateway/status.py`
/// `_get_lock_dir`, `hermes_platform/resolver/known_dirs.py`):
/// `%LOCALAPPDATA%\hermes`, `%APPDATA%\hermes`, `%USERPROFILE%\.hermes`,
/// `%USERPROFILE%\.local\state\hermes` and `%LOCALAPPDATA%\Nous Research`
/// (the machine identity, `known_dirs.py`). Without `LOCALAPPDATA` or
/// `APPDATA` the ones under `%USERPROFILE%\AppData`, as Hermes falls back to
/// them. Suffixed homes (`HERMES_DATA_DIR_SUFFIX`) are
/// [`windows_hermes_prefixed`].
pub fn windows_hermes_folders(get: impl Fn(&str) -> Option<OsString>) -> Vec<PathBuf> {
    let dir = |k: &str| get(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    let profile = dir("USERPROFILE");
    let app = |k: &str, leaf: &str| {
        dir(k).or_else(|| profile.as_ref().map(|p| p.join("AppData").join(leaf)))
    };
    let mut out: Vec<PathBuf> = Vec::new();
    let mut add = |p: Option<PathBuf>| {
        if let Some(p) = p
            && !out.contains(&p)
        {
            out.push(p);
        }
    };
    add(app("LOCALAPPDATA", "Local").map(|d| d.join("hermes")));
    add(app("APPDATA", "Roaming").map(|d| d.join("hermes")));
    add(profile.as_ref().map(|p| p.join(".hermes")));
    add(profile
        .as_ref()
        .map(|p| p.join(".local").join("state").join("hermes")));
    add(app("LOCALAPPDATA", "Local").map(|d| d.join("Nous Research")));
    out
}

/// Folders whose entries named with a prefix are watched too, as they are
/// when the listing is taken (so one that appears is seen): every
/// `%LOCALAPPDATA%\hermes*` (a home with `HERMES_DATA_DIR_SUFFIX`,
/// `hermes_constants.py`) and `%LOCALAPPDATA%\Packages\NousResearch*` (the
/// packaged app's, `known_dirs.py`). The prefix is matched without regard
/// to case, as Windows names are.
pub fn windows_hermes_prefixed(
    get: impl Fn(&str) -> Option<OsString>,
) -> Vec<(PathBuf, &'static str)> {
    let local = get("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            get("USERPROFILE")
                .filter(|v| !v.is_empty())
                .map(|p| PathBuf::from(p).join("AppData").join("Local"))
        });
    local
        .map(|l| vec![(l.clone(), "hermes"), (l.join("Packages"), "nousresearch")])
        .unwrap_or_default()
}

/// The entries of `dir` whose names start with `prefix` (any case).
fn prefixed(dir: &Path, prefix: &str) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .to_ascii_lowercase()
                .starts_with(prefix)
        })
        .map(|e| e.path())
        .collect()
}

/// One entry of a listed folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// A directory: its modification time, which changes when an entry
    /// is added, removed or renamed in it (a lock file created and removed
    /// again included).
    Dir {
        /// Last change of its entries, when the file system tells.
        modified: Option<SystemTime>,
    },
    /// A file: its size and modification time.
    File {
        /// Bytes.
        len: u64,
        /// Last write, when the file system tells.
        modified: Option<SystemTime>,
    },
    /// A link or anything else: listed, never followed.
    Other,
}

/// Everything under some folders, by path. A folder that does not exist has
/// no entry.
pub type Listing = BTreeMap<PathBuf, Entry>;

/// List `folders` and everything in them. Links are not followed and
/// nothing is opened; what cannot be listed is left out.
pub fn list(folders: &[PathBuf]) -> Listing {
    let mut out = Listing::new();
    let mut stack: Vec<PathBuf> = folders.to_vec();
    while let Some(p) = stack.pop() {
        let Ok(m) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        let t = m.file_type();
        if t.is_symlink() {
            out.insert(p, Entry::Other);
        } else if t.is_dir() {
            if let Ok(rd) = std::fs::read_dir(&p) {
                stack.extend(rd.flatten().map(|e| e.path()));
            }
            out.insert(
                p,
                Entry::Dir {
                    modified: m.modified().ok(),
                },
            );
        } else if t.is_file() {
            out.insert(
                p,
                Entry::File {
                    len: m.len(),
                    modified: m.modified().ok(),
                },
            );
        } else {
            out.insert(p, Entry::Other);
        }
    }
    out
}

/// What differs between two listings, one line each (`appeared`, `changed`
/// or `removed`, and the path), in path order.
pub fn changes(before: &Listing, after: &Listing) -> Vec<String> {
    let mut out = Vec::new();
    for (p, now) in after {
        match before.get(p) {
            None => out.push(format!("appeared: {}", p.display())),
            Some(was) if was != now => out.push(format!("changed: {}", p.display())),
            Some(_) => {}
        }
    }
    for p in before.keys().filter(|p| !after.contains_key(*p)) {
        out.push(format!("removed: {}", p.display()));
    }
    out.sort_by_key(|line| line.split_once(": ").map(|(_, p)| p.to_owned()));
    out
}

/// The account's Hermes folders as they were when a run began.
#[derive(Debug)]
pub struct Watch {
    folders: Vec<PathBuf>,
    prefixed: Vec<(PathBuf, &'static str)>,
    before: Listing,
}

impl Watch {
    /// List `folders` now.
    pub fn of(folders: Vec<PathBuf>) -> Self {
        Self::with_prefixed(folders, Vec::new())
    }

    /// List `folders` now, and in each `(dir, prefix)` of `prefixed` every
    /// entry whose name starts with `prefix` (lowercase; matched without
    /// regard to case), found again at every listing.
    pub fn with_prefixed(folders: Vec<PathBuf>, prefixed: Vec<(PathBuf, &'static str)>) -> Self {
        let mut w = Self {
            folders,
            prefixed,
            before: Listing::new(),
        };
        w.before = w.list_now();
        w
    }

    fn list_now(&self) -> Listing {
        let mut all = self.folders.clone();
        for (dir, prefix) in &self.prefixed {
            for p in prefixed(dir, prefix) {
                if !all.contains(&p) {
                    all.push(p);
                }
            }
        }
        list(&all)
    }

    /// The folders watched.
    pub fn folders(&self) -> &[PathBuf] {
        &self.folders
    }

    /// How many of them existed when the run began.
    pub fn present_before(&self) -> usize {
        self.folders
            .iter()
            .filter(|f| self.before.contains_key(Path::new(f)))
            .count()
    }

    /// What changed in them since.
    pub fn changes(&self) -> Vec<String> {
        changes(&self.before, &self.list_now())
    }
}

/// Start watching the account's own Hermes folders: on Windows, from this
/// process's (the account's) variables; `None` elsewhere, where a person's
/// own Hermes commonly runs beside the tests.
pub fn watch() -> Option<Watch> {
    cfg!(windows).then(|| {
        Watch::with_prefixed(
            windows_hermes_folders(|k| std::env::var_os(k)),
            windows_hermes_prefixed(|k| std::env::var_os(k)),
        )
    })
}
