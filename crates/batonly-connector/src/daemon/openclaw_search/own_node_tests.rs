//! Item 895 (Tess, finding 5): OpenClaw and its Node.js in the owner's own
//! Node folder (`~/node/bin`), which only the owner's shell profile puts on
//! `PATH`, are found from fixed folders, and still go through the trust
//! check.

use std::os::unix::fs::PermissionsExt as _;

use super::*;

/// `~/node`, as a Node.js tarball unpacked there and `npm i -g openclaw`
/// leave it: `bin/node`, and `bin/openclaw` linking into the package.
fn own_node(home: &Path, mode: u32) -> PathBuf {
    let pkg = home.join("node/lib/node_modules/openclaw");
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(pkg.join("package.json"), r#"{"name":"openclaw"}"#).unwrap();
    std::fs::write(pkg.join("openclaw.mjs"), "#!/usr/bin/env node\n").unwrap();
    std::fs::set_permissions(
        pkg.join("openclaw.mjs"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let bin = home.join("node/bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(bin.join("node"), "").unwrap();
    std::fs::set_permissions(bin.join("node"), std::fs::Permissions::from_mode(mode)).unwrap();
    std::os::unix::fs::symlink(pkg.join("openclaw.mjs"), bin.join("openclaw")).unwrap();
    bin.join("openclaw")
}

fn home() -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let root = std::fs::canonicalize(d.path()).unwrap();
    (d, root)
}

#[test]
fn the_owners_node_folder_is_looked_in_for_both_programs() {
    let (_d, h) = home();
    for dir in [
        "node/bin",
        ".volta/bin",
        ".local/share/fnm/aliases/default/bin",
        "Library/Application Support/fnm/aliases/default/bin",
    ] {
        assert!(
            usual_openclaw_dirs(Some(&h)).contains(&h.join(dir)),
            "{dir}"
        );
        assert!(usual_node_dirs(Some(&h)).contains(&h.join(dir)), "{dir}");
    }
    assert!(usual_openclaw_dirs(None).contains(&PathBuf::from("/opt/local/bin")));
    assert!(usual_node_dirs(None).contains(&PathBuf::from("/opt/local/bin")));
}

/// Tess's computer: an app opened from Finder (`PATH` without `~/node/bin`)
/// finds the program there, and the Node.js beside it.
#[test]
fn openclaw_in_the_owners_node_folder_is_found_with_its_node() {
    let (_d, h) = home();
    let program = own_node(&h, 0o755);
    let finder = Some(OsStr::new("/usr/bin:/bin:/usr/sbin:/sbin"));
    let j = judge(
        &program,
        finder,
        &usual_node_dirs(Some(&h)),
        &h,
        Instant::now() + Duration::from_secs(60),
    );
    assert_eq!(j.shape, Shape::EnvNode);
    assert_eq!((j.issue, j.node), (None, Some(h.join("node/bin/node"))));
}

/// A Node.js there that anyone can change is refused like any other find.
#[test]
fn the_same_trust_check_refuses_a_node_anyone_can_change() {
    let (_d, h) = home();
    let program = own_node(&h, 0o777);
    let j = judge(
        &program,
        Some(OsStr::new("/nowhere")),
        &[h.join("node/bin")],
        &h,
        Instant::now() + Duration::from_secs(60),
    );
    assert_eq!(j.issue, Some(Issue::NotAllowed(Problem::Anyone)));
}
