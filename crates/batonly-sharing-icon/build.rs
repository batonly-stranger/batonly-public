//! The program's Windows version resource (#1316, `src/version_res.rs`):
//! written as a `.res` file and given to the MSVC linker, so taskbar settings
//! list the icon as "Batonly sharing". Nothing on any other target. A file
//! that can't be written fails the build; so does a link that can't take it.
//! No crate and no resource compiler: the icon's dependencies stay exactly
//! `ALLOWED_CRATES`.

#[path = "src/version_res.rs"]
#[allow(dead_code)]
mod version_res;

fn main() {
    println!("cargo:rerun-if-changed=src/version_res.rs");
    let windows = std::env::var("CARGO_CFG_TARGET_OS").is_ok_and(|v| v == "windows");
    let msvc = std::env::var("CARGO_CFG_TARGET_ENV").is_ok_and(|v| v == "msvc");
    if !(windows && msvc) {
        return;
    }
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"));
    let res = out.join("batonly-sharing.res");
    let version = std::env::var("CARGO_PKG_VERSION").expect("cargo sets CARGO_PKG_VERSION");
    if let Err(e) = std::fs::write(&res, version_res::res_file(&version)) {
        panic!(
            "the version resource could not be written to {}: {e}",
            res.display()
        );
    }
    // link.exe takes a .res file as an input of its own.
    println!("cargo:rustc-link-arg-bins={}", res.display());
}
