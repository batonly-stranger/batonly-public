//! The built `batonly` binary is the one this test build was made for.
//!
//! On a shared Windows target folder cargo can count the `batonly-cli` units
//! as fresh while `debug\batonly.exe` was overwritten by another branch's
//! build (another version), and every test that spawns the binary then runs
//! the wrong one. This test fails first, with the cause and the fix.

use std::process::Command;

#[test]
fn binary_version_matches_this_build() {
    let exe = env!("CARGO_BIN_EXE_batonly");
    let out = Command::new(exe)
        .arg("--version")
        .output()
        .unwrap_or_else(|e| panic!("could not run {exe} --version: {e}"));
    assert!(
        out.status.success(),
        "{exe} --version failed: {:?}",
        out.status
    );
    let text = String::from_utf8_lossy(&out.stdout);
    // clap prints "batonly <version>".
    let reported = text.split_whitespace().nth(1).unwrap_or("");
    let built = env!("CARGO_PKG_VERSION");
    assert_eq!(
        reported, built,
        "the binary at {exe} reports version {reported:?} but this test was built for {built:?}: \
         a stale binary from another branch in a shared target folder. Clean it with \
         `cargo clean -p batonly-cli` and see docs/dev/ci-runners.md"
    );
}
