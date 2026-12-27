//! Smoke test: the public API links and reports the package version.

#[test]
fn exposes_version_and_error() {
    assert_eq!(batonly_core::VERSION, env!("CARGO_PKG_VERSION"));
    let result: batonly_core::Result<()> = Err(batonly_core::Error::NotImplemented("smoke"));
    assert!(result.is_err());
}
