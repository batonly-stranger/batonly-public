//! Smoke test: the binary runs and reports its version.

use std::process::Command;

#[test]
fn prints_version() {
    let output = Command::new(env!("CARGO_BIN_EXE_batonly"))
        .env("BATONLY_KEY_STORE", "file")
        .arg("--version")
        .output()
        .expect("failed to run binary");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("stdout is not UTF-8");
    assert_eq!(
        stdout.trim(),
        format!("batonly {}", env!("CARGO_PKG_VERSION"))
    );
}
