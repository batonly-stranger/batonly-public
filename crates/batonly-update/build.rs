//! Embeds the release public keys for the updater (`src/keys.rs`):
//! `scripts/release/minisign.pub`, the current release key, and
//! `scripts/release/minisign-next.pub`, the standby key every build carries
//! (#263; docs/dev/releases.md, "Key rotation"). They are written,
//! concatenated, to `$OUT_DIR/release-keys.txt`; a build without any key
//! embeds an empty file and `batonly update` refuses to run.
//!
//! Two other key files in that folder are never embedded:
//! `minisign-retired.pub` (keys rotated out or believed compromised) and
//! `signing.pub` (the key a release run signs with, when it isn't
//! `minisign.pub`). The build stops if an embedded file doesn't hold
//! exactly one key, if a retired key is also an embedded one, or if a key
//! file that is there can't be read (`build_keys.rs`;
//! `scripts/release/keyset.py check` makes the full check).
//!
//! It also fixes the update channel (#404): `BATONLY_UPDATE_CHANNEL`,
//! `stable` (the default, also when unset or empty) or `beta`, sets the
//! `batonly_beta_channel` cfg that `Channel::BUILT` reads. Any other value
//! fails the build, so a typo can't ship a stable build on the wrong feed.

use std::path::Path;

#[path = "build_keys.rs"]
mod build_keys;

const KEY_FILES: &[&str] = &["minisign.pub", "minisign-next.pub"];
const NEVER_EMBEDDED: &str = "minisign-retired.pub";

/// The text of `scripts/release/<name>`, or None when there is no such
/// file. A file that is there but can't be read as UTF-8 stops the build:
/// skipping it would drop a check (or a key) without a word.
fn read(dir: &Path, name: &str) -> Option<String> {
    let p = dir.join(name);
    if !p.exists() {
        return None;
    }
    println!("cargo:rerun-if-changed={}", p.display());
    match std::fs::read_to_string(&p) {
        Ok(text) => Some(text),
        Err(e) => panic!("scripts/release/{name} can't be read: {e}"),
    }
}

fn main() {
    channel();
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/release");
    // The folder watch notices a key file being created; a file watch only
    // once it exists (a missing file would rebuild every time).
    println!("cargo:rerun-if-changed={}", dir.display());
    let texts: Vec<(&str, String)> = KEY_FILES
        .iter()
        .filter_map(|name| read(&dir, name).map(|t| (*name, t)))
        .collect();
    let embedded: Vec<(&str, &str)> = texts.iter().map(|(n, t)| (*n, t.as_str())).collect();
    let retired = read(&dir, NEVER_EMBEDDED);
    let keys =
        build_keys::embedded_keys(&embedded, retired.as_deref()).unwrap_or_else(|e| panic!("{e}"));
    if keys.is_empty() {
        println!(
            "cargo:warning=scripts/release/minisign.pub is missing: this build can't verify updates, and `batonly update` refuses to run"
        );
    } else if !dir.join(KEY_FILES[1]).exists() {
        println!(
            "cargo:warning=scripts/release/minisign-next.pub is missing: this build has no standby release key (docs/dev/releases.md, Key rotation)"
        );
    }
    let out = Path::new(&std::env::var_os("OUT_DIR").expect("OUT_DIR")).join("release-keys.txt");
    std::fs::write(out, keys).expect("write release-keys.txt");
}

fn channel() {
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
