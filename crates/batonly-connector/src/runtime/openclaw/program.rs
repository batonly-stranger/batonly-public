//! Which `openclaw` the connector starts on macOS, and how (#1351).
//!
//! The paths `connector.toml` names (`openclaw_bin`, `node_bin`) are the
//! only ones used: missing or refused, the start fails and says which, and
//! no other program is looked for. Without `openclaw_bin`, `openclaw` is
//! looked up on the connector's own `PATH`, as before. Before every start
//! the trust check ([`check_openclaw`]) looks at the files Batonly starts:
//! refused only when anyone on this computer can change them or a third
//! account owns them; a group with other members, or what can't be told,
//! is a warning until
//! [`GREY_REFUSED`](crate::runtime::program_trust::GREY_REFUSED).
//!
//! With `node_bin` (written by the setup screen for an `env node` script),
//! the connector starts `<node_bin> <openclaw_bin>` itself, both as they
//! were found, with `node_bin`'s folder first on the child's `PATH`: an
//! app opened from Finder has no folder of Node.js on its `PATH`.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use crate::runtime::program_trust::{
    self as trust, Finding, MAX_WALK_TIME_RUNNING, Report, check_openclaw,
    openclaw::{Shape, executable, on_path},
};

/// How a checked OpenClaw is started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Start {
    /// What is run.
    pub program: PathBuf,
    /// The script given to `program` first (`node_bin` setups).
    pub script: Option<PathBuf>,
    /// Variables set for the program, besides the caller's.
    pub env: Vec<(String, String)>,
    /// The real `openclaw` file.
    pub real: Option<PathBuf>,
    /// A grey finding: warned at every start until it is refused.
    pub warning: Option<Finding>,
}

/// Why a start is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// `openclaw_bin` names nothing.
    ProgramMissing(PathBuf),
    /// `node_bin` names nothing.
    NodeMissing(PathBuf),
    /// The trust check refused it.
    NotAllowed(Finding),
}

impl Refused {
    /// The code (logs, doctor) without a path.
    #[must_use]
    pub fn code(&self) -> String {
        match self {
            Self::ProgramMissing(_) => "openclaw_program_missing".to_owned(),
            Self::NodeMissing(_) => "openclaw_node_missing".to_owned(),
            Self::NotAllowed(f) => format!("openclaw_{}", f.problem.code()),
        }
    }

    /// For the person, in logs and `connector doctor` (no path).
    #[must_use]
    pub fn words(&self) -> String {
        match self {
            Self::ProgramMissing(_) => {
                "openclaw_program_missing: the OpenClaw program connector.toml names (openclaw_bin) is no longer there; Batonly does not start another one".to_owned()
            }
            Self::NodeMissing(_) => {
                "openclaw_node_missing: the Node.js connector.toml names (node_bin) is no longer there; Batonly does not start another one".to_owned()
            }
            Self::NotAllowed(f) => {
                format!("openclaw_{f}; Batonly does not start OpenClaw with it")
            }
        }
    }
}

/// The warning for a grey finding of a setup that runs.
#[must_use]
pub fn grey_warning(f: &Finding) -> String {
    format!(
        "WARNING: openclaw_{f}. {}. From version {}, Batonly will not start sharing with this OpenClaw while that is so",
        trust::GREY_NEW_IS_REFUSED,
        trust::GREY_REFUSED_FROM
    )
}

/// The program to start for `openclaw_bin` and `node_bin` (absolute, or a
/// bare name looked up on `path_env`, the connector's `PATH`), checked now
/// as a setup that runs. `None`: none on `path_env`: nothing to check, the
/// start fails as before.
///
/// # Errors
///
/// A named path is gone, or the trust check refuses ([`Refused`]).
pub fn resolve(
    openclaw_bin: Option<&Path>,
    node_bin: Option<&Path>,
    path_env: Option<&OsStr>,
    scratch: &Path,
) -> Result<Option<Start>, Refused> {
    resolve_with(openclaw_bin, node_bin, path_env, |bin, node| {
        check_openclaw(bin, node, scratch, MAX_WALK_TIME_RUNNING)
    })
}

/// [`resolve`] with the check given (tests).
pub(crate) fn resolve_with(
    openclaw_bin: Option<&Path>,
    node_bin: Option<&Path>,
    path_env: Option<&OsStr>,
    check: impl FnOnce(&Path, Option<&Path>) -> (Shape, Report),
) -> Result<Option<Start>, Refused> {
    let bare = |name: &Path| name.components().count() == 1 && !name.is_absolute();
    let bin = match openclaw_bin {
        Some(b) if bare(b) => b.to_str().and_then(|n| on_path(n, path_env)),
        Some(b) if b.is_file() => Some(b.to_path_buf()),
        Some(b) => return Err(Refused::ProgramMissing(b.to_path_buf())),
        None => on_path("openclaw", path_env),
    };
    let Some(bin) = bin else {
        return Ok(None);
    };
    let node = match node_bin {
        Some(n) if executable(n) => Some(n.to_path_buf()),
        Some(n) => return Err(Refused::NodeMissing(n.to_path_buf())),
        // A setup without `node_bin` starts as before: `env` finds the
        // first `node` on the connector's `PATH`, so that one is checked.
        None => on_path("node", path_env),
    };
    let (shape, mut report) = check(&bin, node.as_deref());
    if !report.allows_running() {
        // Every finding with its path, once, in the local log (#1383).
        for l in report.refusal_lines() {
            batonly_core::elog!("batonly-connector: OpenClaw refused: openclaw_{l}");
        }
        return Err(Refused::NotAllowed(report.findings.remove(0)));
    }
    let warning = report.worst().cloned();
    let real = std::fs::canonicalize(&bin).ok();
    let start = match node_bin {
        // `node_bin` is written only for an `env node` script.
        Some(n) if shape == Shape::EnvNode => {
            let path = n
                .parent()
                .and_then(Path::to_str)
                .filter(|d| !d.contains(':'))
                .map(|d| match path_env.and_then(OsStr::to_str) {
                    Some(rest) if !rest.is_empty() => format!("{d}:{rest}"),
                    _ => d.to_owned(),
                });
            Start {
                program: n.to_path_buf(),
                script: Some(bin),
                env: path.map(|p| ("PATH".to_owned(), p)).into_iter().collect(),
                real,
                warning,
            }
        }
        _ => Start {
            program: bin,
            script: None,
            env: Vec::new(),
            real,
            warning,
        },
    };
    Ok(Some(start))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::program_trust::{Problem, Role};
    use std::os::unix::fs::PermissionsExt as _;

    fn exe(p: &Path) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, "").unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn report(problems: &[Problem]) -> Report {
        let mut r = Report::default();
        for p in problems {
            r.findings.push(Finding {
                problem: *p,
                role: Role::Program,
                path: PathBuf::from("/x"),
            });
        }
        r
    }

    fn ok(_: &Path, _: Option<&Path>) -> (Shape, Report) {
        (Shape::EnvNode, Report::default())
    }

    #[test]
    fn named_paths_are_the_only_ones_used() {
        let d = tempfile::tempdir().unwrap();
        let path_env = d.path().join("bin");
        exe(&path_env.join("openclaw"));
        exe(&path_env.join("node"));
        let gone = d.path().join("gone/openclaw");
        assert_eq!(
            resolve_with(Some(&gone), None, Some(path_env.as_os_str()), ok),
            Err(Refused::ProgramMissing(gone.clone())),
            "never the one on PATH instead"
        );
        let bin = path_env.join("openclaw");
        assert_eq!(
            resolve_with(Some(&bin), Some(&gone), Some(path_env.as_os_str()), ok),
            Err(Refused::NodeMissing(gone)),
        );
        assert_eq!(
            resolve_with(None, None, Some(OsStr::new("/nowhere")), ok),
            Ok(None)
        );
        // A bare openclaw_bin is looked up on PATH, as a start does.
        let found = resolve_with(
            Some(Path::new("openclaw")),
            None,
            Some(path_env.as_os_str()),
            ok,
        );
        assert_eq!(found.unwrap().unwrap().program, path_env.join("openclaw"));
    }

    #[test]
    fn node_bin_starts_as_written_with_its_folder_first() {
        let d = tempfile::tempdir().unwrap();
        let real_node = d.path().join("Cellar/node/26/bin/node");
        exe(&real_node);
        let bin = d.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink(&real_node, bin.join("node")).unwrap();
        let script = d.path().join("lib/openclaw.mjs");
        exe(&script);
        std::os::unix::fs::symlink(&script, bin.join("openclaw")).unwrap();
        let mut seen = None;
        let start = resolve_with(
            Some(&bin.join("openclaw")),
            Some(&bin.join("node")),
            Some(OsStr::new("/usr/bin:/bin")),
            |b, n| {
                seen = Some((b.to_path_buf(), n.map(Path::to_path_buf)));
                (Shape::EnvNode, Report::default())
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(seen, Some((bin.join("openclaw"), Some(bin.join("node")))));
        assert_eq!(start.program, bin.join("node"), "as written");
        assert_eq!(start.script, Some(bin.join("openclaw")), "as found");
        assert_eq!(start.real, Some(std::fs::canonicalize(&script).unwrap()));
        assert_eq!(
            start.env,
            vec![(
                "PATH".to_owned(),
                format!("{}:/usr/bin:/bin", bin.display())
            )]
        );
    }

    #[test]
    fn a_setup_without_node_bin_starts_as_before_and_is_checked() {
        let d = tempfile::tempdir().unwrap();
        let first = d.path().join("first");
        let second = d.path().join("second");
        // Not executable: a start skips it, so the check does too.
        std::fs::create_dir_all(&first).unwrap();
        std::fs::write(first.join("openclaw"), "").unwrap();
        std::fs::write(first.join("node"), "").unwrap();
        exe(&second.join("openclaw"));
        exe(&second.join("node"));
        let path = std::env::join_paths([&first, &second]).unwrap();
        let mut seen = None;
        let start = resolve_with(None, None, Some(&path), |b, n| {
            seen = Some((b.to_path_buf(), n.map(Path::to_path_buf)));
            (Shape::EnvNode, report(&[Problem::Group]))
        })
        .unwrap()
        .unwrap();
        assert_eq!(
            seen,
            Some((second.join("openclaw"), Some(second.join("node")))),
            "the first executable ones, as a start finds them"
        );
        assert_eq!(start.program, second.join("openclaw"));
        assert_eq!(
            (start.script, start.env),
            (None, vec![]),
            "started as before"
        );
        assert_eq!(
            start.warning.map(|f| f.problem),
            if trust::GREY_REFUSED {
                None
            } else {
                Some(Problem::Group)
            }
        );
        // Hard findings refuse a running setup at once.
        for hard in [Problem::Anyone, Problem::OtherAccount] {
            let r = resolve_with(None, None, Some(&path), |_, _| {
                (Shape::EnvNode, report(&[hard, Problem::Group]))
            });
            assert!(
                matches!(r, Err(Refused::NotAllowed(f)) if f.problem == hard),
                "{hard:?}"
            );
        }
    }

    #[test]
    fn refusals_say_no_path() {
        let f = Finding {
            problem: Problem::OtherAccount,
            role: Role::Interpreter,
            path: PathBuf::from("/Users/secret/node"),
        };
        for r in [
            Refused::ProgramMissing("/Users/secret/openclaw".into()),
            Refused::NodeMissing("/Users/secret/node".into()),
            Refused::NotAllowed(f.clone()),
        ] {
            assert!(!r.words().contains("secret"), "{}", r.words());
            assert!(r.words().starts_with(&r.code()), "{}", r.words());
        }
        assert!(!grey_warning(&f).contains("secret"));
        assert!(grey_warning(&f).contains(trust::GREY_REFUSED_FROM));
        assert!(grey_warning(&f).contains("found or chosen now is refused at once"));
    }
}
