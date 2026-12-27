//! 12q F-4 (12Q-A-10): the raw `agents[].starter` field is read only by the
//! grant tooling. `AgentGrant::starter` is private, so what is left to
//! scan for is its public accessor: admission, the ledger, the card and the
//! orchestrator go through `starter_policy()`.

use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

#[test]
fn the_raw_starter_accessor_is_used_only_by_the_grant_tooling() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    // The grant tooling, as paths relative to `crates/`.
    let allowed = [
        "batonly-core/src/grant.rs",
        "batonly-connector/src/daemon/config.rs",
        // B's CLI builds a re-issue's spec from the grant it starts from
        // (what to keep) and pins it to the grant shown (12q PR C).
        "batonly-cli/src/connector.rs",
    ];
    let mut files = Vec::new();
    for krate in [
        "batonly-connector",
        "batonly-client",
        "batonly-cli",
        "batonly-core",
    ] {
        rust_files(&root.join(krate).join("src"), &mut files);
    }
    let mut found = Vec::new();
    for f in files {
        let rel = f
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let text = std::fs::read_to_string(&f).unwrap();
        if text.contains("starter_raw(") && !allowed.contains(&rel.as_str()) {
            found.push(rel);
        }
    }
    assert!(
        found.is_empty(),
        "starter_raw( outside the grant tooling: {found:?}"
    );
}
