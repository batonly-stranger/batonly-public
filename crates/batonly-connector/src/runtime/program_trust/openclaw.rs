//! What an `openclaw` program is (#1351), read from its first line and
//! never run, for the trust check ([`super::check_openclaw`]).
//!
//! npm's global install links `openclaw.mjs`, whose first line is
//! `#!/usr/bin/env node` (OpenClaw 2026.11.3, the release Batonly serves):
//! Node.js is looked up on `PATH` then, so the connector names the Node.js
//! it checked ([`Shape::EnvNode`]). Anything else (a shell script, a
//! program file) is started as itself ([`Shape::Other`]). Batonly checks
//! the files it starts, their links and their folders, and an `env node`
//! script's package folder; not what OpenClaw itself goes on to start.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use super::python::Found;

/// The most bytes of a first line.
const MAX_FIRST_LINE: usize = 512;

/// What an `openclaw` program is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// `#!/usr/bin/env node`, or `#!/usr/bin/env -S node` with no other
    /// word: Node.js is looked up on `PATH`.
    EnvNode,
    /// Anything else: started as itself.
    Other,
}

/// Read what `bin` is (links followed). Nothing is run.
#[must_use]
pub fn shape(bin: &Path) -> Shape {
    use std::io::Read as _;
    let mut head = Vec::new();
    let read =
        std::fs::File::open(bin).and_then(|f| f.take(MAX_FIRST_LINE as u64).read_to_end(&mut head));
    if read.is_err() || !head.contains(&b'\n') {
        return Shape::Other;
    }
    let first = head
        .split(|b| *b == b'\n')
        .next()
        .and_then(|l| std::str::from_utf8(l).ok())
        .unwrap_or_default();
    let words: Vec<&str> = first.split_ascii_whitespace().collect();
    match words.as_slice() {
        ["#!/usr/bin/env", "node"] | ["#!/usr/bin/env", "-S", "node"] => Shape::EnvNode,
        _ => Shape::Other,
    }
}

/// The package folder of the `env node` script `script`: its real folder,
/// when that holds OpenClaw's `package.json` (`"name": "openclaw"`), as npm
/// installs it. `None` otherwise: then only the file and its folders are
/// checked.
#[must_use]
pub fn package_root(script: &Path) -> Option<PathBuf> {
    let folder = std::fs::canonicalize(script).ok()?.parent()?.to_path_buf();
    let text = std::fs::read(folder.join("package.json")).ok()?;
    if text.len() > 4 * 1024 * 1024 {
        return None;
    }
    let v: serde_json::Value = serde_json::from_slice(&text).ok()?;
    (v.get("name")?.as_str()? == "openclaw").then_some(folder)
}

/// The first executable file called `name` in `path_env`'s absolute
/// folders, as a start finds it.
#[must_use]
pub fn on_path(name: &str, path_env: Option<&OsStr>) -> Option<PathBuf> {
    std::env::split_paths(path_env?)
        .filter(|d| d.is_absolute())
        .map(|d| d.join(name))
        .find(|p| executable(p))
}

/// A regular file with an execute bit (links followed).
#[must_use]
pub fn executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// What the check reads for `bin` of `shape`: for an `env node` script the
/// Node.js given (if any) and its package folder (walked).
pub(super) fn discover(bin: &Path, shape: Shape, node: Option<&Path>) -> Found {
    let mut found = Found::default();
    if shape == Shape::EnvNode {
        found.interpreter = node.map(Path::to_path_buf);
        found.install_dirs.extend(package_root(bin));
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    fn file(dir: &Path, name: &str, text: &[u8], mode: u32) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    #[test]
    fn an_env_node_script_is_told_from_everything_else() {
        let d = tempfile::tempdir().unwrap();
        let s = |text: &str| shape(&file(d.path(), "openclaw", text.as_bytes(), 0o755));
        assert_eq!(s("#!/usr/bin/env node\nimport x;\n"), Shape::EnvNode);
        assert_eq!(s("#!/usr/bin/env -S node\n"), Shape::EnvNode);
        // Everything else is started as itself: options, another runtime, a
        // shell script, no line end.
        for other in [
            "#!/usr/bin/env -S node --no-warnings\n",
            "#!/usr/bin/env nodejs\n",
            "#!/opt/n/bin/node\n",
            "#!/bin/sh\nexec '/r/bun' '/r/openclaw.mjs' \"$@\"\n",
            "#!/usr/bin/env bash\nset -euo pipefail\nexec /n/node /x/entry.js \"$@\"\n",
            "#!/usr/bin/env node",
        ] {
            assert_eq!(s(other), Shape::Other, "{other}");
        }
        assert_eq!(
            shape(&file(
                d.path(),
                "m",
                &[0xcf, 0xfa, 0xed, 0xfe, b'\n'],
                0o755
            )),
            Shape::Other
        );
        assert_eq!(shape(&d.path().join("none")), Shape::Other);
    }

    #[test]
    fn the_package_folder_is_openclaws_own() {
        let d = tempfile::tempdir().unwrap();
        let pkg = d.path().join("lib/node_modules/openclaw");
        std::fs::create_dir_all(&pkg).unwrap();
        let script = file(&pkg, "openclaw.mjs", b"#!/usr/bin/env node\n", 0o755);
        let bin = d.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink(&script, bin.join("openclaw")).unwrap();
        let link = bin.join("openclaw");
        assert_eq!(package_root(&link), None, "no package.json");
        std::fs::write(pkg.join("package.json"), r#"{"name":"something-else"}"#).unwrap();
        assert_eq!(package_root(&link), None, "another package's");
        std::fs::write(
            pkg.join("package.json"),
            r#"{"name":"openclaw","version":"2026.11.3"}"#,
        )
        .unwrap();
        let real = std::fs::canonicalize(&pkg).unwrap();
        assert_eq!(package_root(&link), Some(real.clone()));
        let node = Path::new("/n/bin/node");
        let f = discover(&link, Shape::EnvNode, Some(node));
        assert_eq!(
            (f.interpreter.as_deref(), f.install_dirs),
            (Some(node), vec![real])
        );
        let f = discover(&link, Shape::Other, Some(node));
        assert_eq!(
            (f.interpreter, f.install_dirs),
            (None, Vec::<PathBuf>::new())
        );
    }

    #[test]
    fn the_first_executable_file_on_the_path() {
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("a");
        let b = d.path().join("b");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        file(&a, "node", b"", 0o644);
        let good = file(&b, "node", b"", 0o755);
        let path = std::env::join_paths([&a, &b]).unwrap();
        assert_eq!(on_path("node", Some(&path)), Some(good));
        assert_eq!(on_path("node", Some(OsStr::new("relative:/nowhere"))), None);
    }
}
