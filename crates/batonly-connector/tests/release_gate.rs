//! #359: what keeps the fake runtime out of a release binary.
//!
//! The stand-in is built for `cfg(any(test, debug_assertions, feature =
//! "test-util"))`. A release build leaves out all three, so these checks
//! fail if a manifest would turn one back on: the `test-util` feature in a
//! normal (shipped) dependency, in a default feature list, or a release
//! profile with `debug-assertions`.
//!
//! The connector's `lib.rs` has a `compile_error!` for `test-util` without
//! debug assertions, which closes every way the feature could get into a
//! release build. The checks here add what it cannot: a shipped crate naming
//! the feature in a normal dependency or default feature list (also in the
//! root `[workspace.dependencies]`), and a release-like profile that turns
//! debug assertions on (in its own table or a `package` sub-table), which
//! would keep the fake runtime in without any feature.
//!
//! The release build itself is a manual, release-time check: no CI job runs
//! `cargo check --release` for the connector or CLI (see
//! docs/dev/connector.md).

use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("the workspace root")
        .to_path_buf()
}

fn manifest(p: &Path) -> toml::Table {
    std::fs::read_to_string(p)
        .unwrap_or_else(|e| panic!("{}: {e}", p.display()))
        .parse()
        .unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn manifests() -> Vec<PathBuf> {
    let r = root();
    let mut out = vec![r.join("apps/desktop/src-tauri/Cargo.toml")];
    for d in std::fs::read_dir(r.join("crates")).unwrap() {
        let p = d.unwrap().path().join("Cargo.toml");
        if p.exists() {
            out.push(p);
        }
    }
    out
}

fn names_test_util(v: &toml::Value) -> bool {
    v.to_string().contains("test-util")
}

#[test]
fn no_shipped_dependency_turns_on_test_util_for_the_connector() {
    for p in manifests() {
        let m = manifest(&p);
        let own_name = m["package"]["name"].as_str().unwrap().to_owned();
        // Normal and build dependencies, plain and per target.
        let mut tables: Vec<&toml::Table> = Vec::new();
        for k in ["dependencies", "build-dependencies"] {
            if let Some(t) = m.get(k).and_then(|v| v.as_table()) {
                tables.push(t);
            }
        }
        if let Some(t) = m.get("target").and_then(|v| v.as_table()) {
            for cfg in t.values() {
                for k in ["dependencies", "build-dependencies"] {
                    if let Some(t) = cfg.get(k).and_then(|v| v.as_table()) {
                        tables.push(t);
                    }
                }
            }
        }
        for t in tables {
            if let Some(dep) = t.get("batonly-connector") {
                assert!(
                    !names_test_util(dep),
                    "{}: a normal dependency on batonly-connector turns on `test-util`, which brings the fake runtime into release builds (#359)",
                    p.display()
                );
            }
        }
        // A feature list of a shipped crate that forwards to it.
        if let Some(f) = m.get("features").and_then(|v| v.as_table()) {
            for (name, list) in f {
                if own_name != "batonly-connector" || name == "default" {
                    assert!(
                        !(name == "default" && names_test_util(list)),
                        "{}: the default features name `test-util` (#359)",
                        p.display()
                    );
                    if own_name != "batonly-connector" {
                        assert!(
                            !names_test_util(list),
                            "{}: feature `{name}` forwards `test-util` (#359)",
                            p.display()
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn the_workspace_dependency_on_the_connector_leaves_test_util_out() {
    let m = manifest(&root().join("Cargo.toml"));
    let dep = &m["workspace"]["dependencies"]["batonly-connector"];
    assert!(
        !names_test_util(dep),
        "[workspace.dependencies] batonly-connector turns on `test-util` for every member (#359)"
    );
}

#[test]
fn the_connectors_own_default_features_leave_test_util_out() {
    let m = manifest(&root().join("crates/batonly-connector/Cargo.toml"));
    let f = m["features"].as_table().unwrap();
    assert!(f.get("default").is_none_or(|d| !names_test_util(d)));
}

fn debug_assertions_on(v: &toml::Value) -> bool {
    match v {
        toml::Value::Table(t) => t.iter().any(|(k, v)| {
            (k == "debug-assertions" && v.as_bool() == Some(true)) || debug_assertions_on(v)
        }),
        _ => false,
    }
}

#[test]
fn no_release_like_profile_turns_debug_assertions_on() {
    let m = manifest(&root().join("Cargo.toml"));
    let Some(profiles) = m.get("profile").and_then(|v| v.as_table()) else {
        return;
    };
    // Every profile but the two meant for debugging; this covers `package`
    // sub-tables and custom profile names.
    for (name, p) in profiles {
        if name == "dev" || name == "test" {
            continue;
        }
        assert!(
            !debug_assertions_on(p),
            "[profile.{name}] turns debug-assertions on, which keeps the fake runtime in (#359)"
        );
    }
}
