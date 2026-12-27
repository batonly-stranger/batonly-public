//! Fixes the update channel (#404): `BATONLY_UPDATE_CHANNEL`, `stable`
//! (the default, also when unset or empty) or `beta`, sets the
//! `batonly_beta_channel` cfg `updates::Channel::BUILT` reads. Any other
//! value fails the build.
//!
//! The release public keys are not embedded here: the updater uses the
//! set `crates/batonly-update/build.rs` embeds (`minisign.pub` and the
//! standby `minisign-next.pub`, #263), the same one `batonly update`
//! trusts, and warns about when it is missing.

use std::path::Path;

include!("src/app_commands.rs");

fn main() {
    update_channel();
    build_time();
    windows_manifest();
}

/// On Windows the app needs the common-controls v6 manifest. tauri-build
/// embeds it only into the app binary, so test binaries (which link the
/// same plugins) fail to start with `STATUS_ENTRYPOINT_NOT_FOUND`. Embed
/// the same manifest through the linker for every target instead.
///
/// Both paths declare the app manifest (C47, finding F1): with it, Tauri
/// checks the app's own commands against each window's capability file,
/// as it does a plugin's. Without it any window could call any command.
fn windows_manifest() {
    println!("cargo:rerun-if-changed=src/app_commands.rs");
    let attrs = tauri_build::Attributes::new()
        .app_manifest(tauri_build::AppManifest::new().commands(APP_COMMANDS));
    let windows_msvc = std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc");
    if !windows_msvc {
        tauri_build::try_build(attrs).expect("tauri-build failed");
        return;
    }
    let attrs =
        attrs.windows_attributes(tauri_build::WindowsAttributes::new_without_app_manifest());
    tauri_build::try_build(attrs).expect("tauri-build failed");
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("windows-app-manifest.xml");
    println!("cargo:rerun-if-changed={}", manifest.display());
    println!("cargo:rustc-link-arg=/MANIFEST:EMBED");
    println!("cargo:rustc-link-arg=/MANIFESTINPUT:{}", manifest.display());
}

fn update_channel() {
    println!("cargo::rustc-check-cfg=cfg(batonly_beta_channel)");
    println!("cargo:rerun-if-env-changed=BATONLY_UPDATE_CHANNEL");
    let value = std::env::var_os("BATONLY_UPDATE_CHANNEL").unwrap_or_default();
    match value.to_str() {
        Some("" | "stable") => {}
        Some("beta") => println!("cargo:rustc-cfg=batonly_beta_channel"),
        _ => panic!(
            "BATONLY_UPDATE_CHANNEL must be `stable` or `beta`, not `{}`",
            value.display()
        ),
    }
}

/// `BATONLY_BUILT_AT` (unix seconds): `SOURCE_DATE_EPOCH` when set (a
/// reproducible build), else the time of this build. The updater's floor
/// for "never verified an update check" (#878): a copy with no record of
/// any release seen warns once it is older than 90 days.
fn build_time() {
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    let epoch = std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        });
    println!("cargo:rustc-env=BATONLY_BUILT_AT={epoch}");
}
