//! The setup screen's search for OpenClaw and the Node.js it runs on, on
//! macOS (#1351). An app opened from Finder has only the system folders on
//! its `PATH`, so the usual places are looked in too. Each program is
//! checked before anything runs (#1342's trust check, as a new find: any
//! finding refuses it): the OpenClaw program and its package folder once,
//! then each Node.js by itself. The connector does not search: what this
//! finds is written into `connector.toml` (`openclaw_bin`, and `node_bin`
//! for an `env node` script), and a start uses only that.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::runtime::program_trust::{
    MAX_WALK_TIME, Problem, Report, check_node, check_openclaw,
    openclaw::{Shape, executable, on_path},
};

/// The most `openclaw` programs looked at.
pub const MAX_OPENCLAW_PROGRAMS: usize = 5;

/// The most Node.js programs tried for one `env node` script.
pub const MAX_NODES: usize = 5;

/// Why a program found cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Issue {
    /// An `env node` script, and no Node.js in the usual places.
    NodeNotFound,
    /// The trust check found this (the time running out included:
    /// [`Problem::Unfinished`]).
    NotAllowed(Problem),
}

/// One `openclaw` program judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    /// The program, as found (a link is kept: it is what `openclaw_bin`
    /// names).
    pub program: PathBuf,
    /// The Node.js for an `env node` script (`node_bin`), as found.
    pub node: Option<PathBuf>,
    /// What it is.
    pub shape: Shape,
    /// `None`: it may run.
    pub issue: Option<Issue>,
}

/// The usual folders an `openclaw` program is in, besides `PATH`.
#[must_use]
pub fn usual_openclaw_dirs(home: Option<&Path>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(h) = home {
        out.push(h.join(".openclaw").join("bin"));
        out.push(h.join(".local").join("bin"));
    }
    out.push(PathBuf::from("/opt/homebrew/bin"));
    out.push(PathBuf::from("/usr/local/bin"));
    out.push(PathBuf::from(MACPORTS_BIN));
    if let Some(h) = home {
        out.push(h.join(".npm-global").join("bin"));
        out.extend(own_node_dirs(h));
        out.extend(nvm_bins(h));
    }
    out
}

/// The usual folders of a Node.js, after the one beside the program and
/// `PATH`: Homebrew's, `/opt/local/bin`, the owner's own Node folders, then
/// nvm's.
#[must_use]
pub fn usual_node_dirs(home: Option<&Path>) -> Vec<PathBuf> {
    let mut out = vec![
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/usr/local/bin"),
        PathBuf::from(MACPORTS_BIN),
    ];
    if let Some(h) = home {
        out.extend(own_node_dirs(h));
        out.extend(nvm_bins(h));
    }
    out
}

/// The programs folder of the Mac ports collection.
const MACPORTS_BIN: &str = "/opt/local/bin";

/// Node.js folders an owner's own shell profile puts on `PATH`, which an
/// app opened from Finder never sees (Tess, item 895: `openclaw` and
/// `node` in `~/node/bin`): a Node unpacked into `~/node`, Volta's, and
/// fnm's default version (its newer folder, then its older macOS one).
/// Fixed folders only: nothing of the owner's shell is run or read. What is
/// found here goes through the same trust check as every other find.
fn own_node_dirs(home: &Path) -> Vec<PathBuf> {
    vec![
        home.join("node").join("bin"),
        home.join(".volta").join("bin"),
        home.join(".local/share/fnm/aliases/default/bin"),
        home.join("Library/Application Support/fnm/aliases/default/bin"),
    ]
}

/// `~/.nvm/versions/node/v*/bin`, newest version first (at most 8).
fn nvm_bins(home: &Path) -> Vec<PathBuf> {
    let version = |name: &str| -> Option<Vec<u32>> {
        name.strip_prefix('v')?
            .split('.')
            .map(|p| p.parse().ok())
            .collect()
    };
    let root = home.join(".nvm").join("versions").join("node");
    let mut found: Vec<(Vec<u32>, PathBuf)> = std::fs::read_dir(&root)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|e| Some((version(e.file_name().to_str()?)?, e.path().join("bin"))))
        .collect();
    found.sort_by(|a, b| b.0.cmp(&a.0));
    found.into_iter().take(8).map(|(_, p)| p).collect()
}

/// The Node.js programs to try for the `env node` script `program`, in
/// order, each once by real path: the one beside it, the first on
/// `path_env`, then `dirs`.
#[must_use]
pub fn node_candidates(program: &Path, path_env: Option<&OsStr>, dirs: &[PathBuf]) -> Vec<PathBuf> {
    let places = program
        .parent()
        .map(|d| d.join("node"))
        .into_iter()
        .chain(on_path("node", path_env))
        .chain(dirs.iter().map(|d| d.join("node")));
    let mut seen = Vec::new();
    let mut out = Vec::new();
    for n in places.filter(|n| executable(n)) {
        let key = std::fs::canonicalize(&n).unwrap_or_else(|_| n.clone());
        if !seen.contains(&key) {
            seen.push(key);
            out.push(n);
        }
        if out.len() == MAX_NODES {
            break;
        }
    }
    out
}

/// The issue a refusing report gives.
fn refused(r: &Report) -> Option<Issue> {
    r.worst().map(|f| Issue::NotAllowed(f.problem))
}

/// Judge `program` as a new find: checked (any finding refuses it), and
/// for an `env node` script the first Node.js that passes its own check.
/// Nothing runs here. `deadline` bounds it all: time running out is
/// "couldn't finish", never "not found".
#[must_use]
pub fn judge(
    program: &Path,
    path_env: Option<&OsStr>,
    node_dirs: &[PathBuf],
    scratch: &Path,
    deadline: Instant,
) -> Judged {
    let left = || deadline.saturating_duration_since(Instant::now());
    let (shape, report) = check_openclaw(program, None, scratch, MAX_WALK_TIME.min(left()));
    let mut judged = Judged {
        program: program.to_path_buf(),
        node: None,
        shape,
        issue: refused(&report),
    };
    if judged.issue.is_some() || shape != Shape::EnvNode {
        return judged;
    }
    let mut first_refusal = None;
    let mut ran_out = false;
    for node in node_candidates(program, path_env, node_dirs) {
        if left() < Duration::from_secs(1) {
            ran_out = true;
            break;
        }
        let r = check_node(&node, scratch, MAX_WALK_TIME.min(left()));
        match refused(&r) {
            None => {
                judged.node = Some(node);
                return judged;
            }
            Some(i) => {
                first_refusal.get_or_insert(i);
            }
        }
    }
    judged.issue = Some(first_refusal.unwrap_or(if ran_out {
        Issue::NotAllowed(Problem::Unfinished)
    } else {
        Issue::NodeNotFound
    }));
    judged
}

#[cfg(all(test, unix))]
mod own_node_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    fn exe(p: &Path, mode: u32) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, "").unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn each_node_once_and_executable_only() {
        let d = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(d.path()).unwrap();
        let bin = root.join("brew/bin");
        exe(&root.join("brew/Cellar/node/26/bin/node"), 0o755);
        std::fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink(root.join("brew/Cellar/node/26/bin/node"), bin.join("node"))
            .unwrap();
        let program = bin.join("openclaw");
        exe(&program, 0o755);
        let plain = root.join("plain/bin");
        exe(&plain.join("node"), 0o644);
        let other = root.join("other/bin");
        exe(&other.join("node"), 0o755);
        let path = std::env::join_paths([plain.clone(), bin.clone()]).unwrap();
        let found = node_candidates(&program, Some(&path), &[bin.clone(), other.clone()]);
        assert_eq!(found, vec![bin.join("node"), other.join("node")]);
    }

    #[test]
    fn the_usual_places() {
        let d = tempfile::tempdir().unwrap();
        for v in ["v24.16.0", "v26.1.0", "v9.0.0", "not-a-version"] {
            std::fs::create_dir_all(d.path().join(".nvm/versions/node").join(v).join("bin"))
                .unwrap();
        }
        let nvm = |v: &str| d.path().join(".nvm/versions/node").join(v).join("bin");
        assert_eq!(
            usual_openclaw_dirs(Some(d.path())),
            vec![
                d.path().join(".openclaw/bin"),
                d.path().join(".local/bin"),
                PathBuf::from("/opt/homebrew/bin"),
                PathBuf::from("/usr/local/bin"),
                PathBuf::from("/opt/local/bin"),
                d.path().join(".npm-global/bin"),
                d.path().join("node/bin"),
                d.path().join(".volta/bin"),
                d.path().join(".local/share/fnm/aliases/default/bin"),
                d.path()
                    .join("Library/Application Support/fnm/aliases/default/bin"),
                nvm("v26.1.0"),
                nvm("v24.16.0"),
                nvm("v9.0.0"),
            ]
        );
        assert_eq!(
            usual_node_dirs(None),
            vec![
                PathBuf::from("/opt/homebrew/bin"),
                PathBuf::from("/usr/local/bin"),
                PathBuf::from("/opt/local/bin")
            ]
        );
    }

    /// An npm install in a folder of the test's own.
    fn npm(root: &Path) -> PathBuf {
        let pkg = root.join("lib/node_modules/openclaw");
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::write(pkg.join("package.json"), r#"{"name":"openclaw"}"#).unwrap();
        std::fs::write(pkg.join("openclaw.mjs"), "#!/usr/bin/env node\n").unwrap();
        std::fs::set_permissions(
            pkg.join("openclaw.mjs"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let bin = root.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink(pkg.join("openclaw.mjs"), bin.join("openclaw")).unwrap();
        bin.join("openclaw")
    }

    /// The first Node.js that passes its check; none: "not found"; one
    /// anyone can change: refused, and never run; time run out before a
    /// Node.js was tried: "couldn't finish", not "not found".
    #[test]
    fn an_env_node_script_gets_the_first_node_that_passes() {
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let root = std::fs::canonicalize(d.path()).unwrap();
        let program = npm(&root);
        let soon = || Instant::now() + Duration::from_secs(60);
        let none = Some(OsStr::new("/nowhere"));
        let j = judge(&program, none, &[], &root, soon());
        assert_eq!(
            (j.shape, j.issue),
            (Shape::EnvNode, Some(Issue::NodeNotFound))
        );
        let good = root.join("n26/bin");
        exe(&good.join("node"), 0o755);
        let j = judge(&program, none, std::slice::from_ref(&good), &root, soon());
        assert_eq!((j.issue, j.node), (None, Some(good.join("node"))));
        // A Node.js anyone can change, beside the program, is passed over
        // for one that passes; with none passing, the refusal is said.
        let marker = root.join("ran");
        std::fs::write(
            root.join("bin/node"),
            format!("#!/bin/sh\ntouch {}\n", marker.display()),
        )
        .unwrap();
        std::fs::set_permissions(
            root.join("bin/node"),
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        let j = judge(&program, none, std::slice::from_ref(&good), &root, soon());
        assert_eq!(j.node, Some(good.join("node")));
        let j = judge(&program, none, &[], &root, soon());
        assert_eq!(j.issue, Some(Issue::NotAllowed(Problem::Anyone)));
        assert!(!marker.exists(), "nothing is run");
        // The time ran out before a Node.js was tried.
        std::fs::set_permissions(
            root.join("bin/node"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let j = judge(&program, none, &[], &root, Instant::now());
        assert_eq!(j.issue, Some(Issue::NotAllowed(Problem::Unfinished)));
        // A program that is no `env node` script names no Node.js.
        let sh = root.join("bin/openclaw-sh");
        std::fs::write(&sh, "#!/bin/sh\nexec /x/bun /x/openclaw.mjs \"$@\"\n").unwrap();
        std::fs::set_permissions(&sh, std::fs::Permissions::from_mode(0o755)).unwrap();
        let j = judge(&sh, none, std::slice::from_ref(&good), &root, soon());
        assert_eq!((j.shape, j.issue, j.node), (Shape::Other, None, None));
    }
}
