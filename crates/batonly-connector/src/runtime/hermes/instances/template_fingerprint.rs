//! The release rule for the Hermes copy template (#425, B5f; docs/dev/connector.md
//! "The Hermes copy template and an upgrade").
//!
//! A copy's home is written once, when the copy is made, by
//! [`HermesHome::write_instance`]. A connector start does not write it again: it
//! checks the home it finds ([`super::check_home`]). So a release that changes
//! what `write_instance` writes, or what the check requires, meets every copy an
//! older release made. This test fingerprints the template so such a change cannot
//! pass unnoticed.
//!
//! It covers what `write_instance` writes: `config.yaml`, the `.env`, and every file and
//! directory of the home with its mode (a subdirectory's owner bits only: its other bits are the
//! process umask's, under the 0700 root) and content (`SOUL.md` as written blank, the empty
//! `.git`), and the model record. The walk reads file text lossily and does not tell a
//! symlink from a file, and it does not record owners; `write_instance` writes none of these, so
//! extend the walk if that changes.
//! It does not cover `SOUL.md`'s skills text and the `<id>.soul.sha256` record:
//! `write_shared_skills` writes those at a copy's creation and again when its skills
//! change, from what the owner approved, not from a template.
//!
//! It is gated to non-Windows, as per-requester copies are until #668; lifting that gate
//! belongs to #668, or the rule is not enforced on Windows (the mode bits it records
//! are Unix's, so #668 also decides what the snapshot holds there).
//!
//! It is its own module on purpose, outside `instances::tests` (whose process-group
//! tests need named runs): `cargo test -p batonly-connector --lib --
//! runtime::hermes::instances::template_fingerprint` runs only this.

use super::super::profile::{
    CONNECTOR_PEER_NAME, GatewayEnv, HERMES_PROVIDER_CUSTOM, HermesHome, LISTENER_NAME_PREFIX,
    ModelEndpoint, PeerToken, SharedProfile, is_listener_name,
};
use super::sha256_hex;
use crate::instances::InstanceId;
use std::fmt::Write as _;
use std::os::unix::fs::PermissionsExt;

/// The fingerprint of what a copy's home holds when it is made. When it changes,
/// follow [`RULE`], then replace this with the new value the failure prints.
const TEMPLATE_FINGERPRINT: &str =
    "2218a25038af1edb41047c1005620ccf98a29287a67cce45bb4e9082f366c07a";

/// The rule, as the failure says it.
const RULE: &str = "\
The Hermes copy template changed: what `HermesHome::write_instance` writes for a copy \
(config.yaml, the `.env` keys, the files of the home, the model record) is not what the previous \
release wrote. Copies that release made are not written again at a connector start; their homes \
are only checked. In the same change, do one of these, with a test that runs the OLD shape \
through it: (a) keep the check accepting the old shape, as `A2A_HINT_APPEND_EARLIER` does for the \
hint; or (b) rewrite the existing homes before the start's check. Without one, every existing \
copy fails its start check after the upgrade and does not serve until it is retried \
(`batonly-connector instance retry <peer>`, or the next start's retry of a failed copy). Then replace \
TEMPLATE_FINGERPRINT in this file and say which of (a) or (b) was done in the PR. \
Rule: docs/dev/connector.md, \"The Hermes copy template and an upgrade\".";

const PORT: u16 = 40_123;

/// The listener name with its random part marked and its scheme left: the prefix
/// and the length are what `check_dotenv` requires ([`is_listener_name`]), so a
/// change to either changes the fingerprint. A value that is not of that scheme
/// stays as it is (and the two-run test then fails on it).
fn marked_listener(v: &str) -> String {
    if is_listener_name(v) {
        format!(
            "{LISTENER_NAME_PREFIX}<{} hex>",
            v.len() - LISTENER_NAME_PREFIX.len()
        )
    } else {
        v.to_owned()
    }
}

/// The permission bits of `p` in octal: the modes (0700 directories, 0600 files) are what keep the
/// tokens in a copy's home from other local users, so a relaxed one must change the fingerprint.
fn mode(p: &std::path::Path) -> String {
    format!(
        "{:04o}",
        std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777
    )
}

/// The mode of a directory inside the home, owner bits only. `write_instance` forces the home
/// root to 0700 and every file to 0600, but makes the directories below the root with the process
/// umask (0755 at umask 022, 0700 at 077), and the 0700 root is what keeps other users out of
/// them. The group and other bits there are the umask's, so they stay out of the fingerprint.
fn inner_dir_mode(p: &std::path::Path) -> String {
    format!(
        "{:04o}",
        std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o700
    )
}

/// The names in `p`, sorted, with whether each is a directory or a file, and its mode.
fn names(p: &std::path::Path, marked: &dyn Fn(&str) -> String) -> String {
    let mut v: Vec<String> = std::fs::read_dir(p)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            let kind = if e.file_type().unwrap().is_dir() {
                "dir"
            } else {
                "file"
            };
            format!(
                "{} {kind} {}",
                marked(&e.file_name().to_string_lossy()),
                mode(&e.path())
            )
        })
        .collect();
    v.sort();
    v.join("\n")
}

/// Every entry under `p`, sorted, a directory by its name and a file by its name
/// and its content (`SOUL.md`, the `.git` files). `config.yaml` and `.env` are
/// left to their own parts, where the run's random values are marked.
fn tree(p: &std::path::Path, at: &str, marked: &dyn Fn(&str) -> String) -> String {
    let mut entries: Vec<_> = std::fs::read_dir(p).unwrap().map(|e| e.unwrap()).collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    let mut out = String::new();
    for e in entries {
        let name = e.file_name().to_string_lossy().into_owned();
        let path = format!("{at}{name}");
        if e.file_type().unwrap().is_dir() {
            writeln!(out, "{} dir {}", marked(&path), inner_dir_mode(&e.path())).unwrap();
            out.push_str(&tree(&e.path(), &format!("{path}/"), marked));
        } else if at.is_empty() && (name == "config.yaml" || name == ".env") {
            writeln!(out, "{path} file {} (own part)", mode(&e.path())).unwrap();
        } else {
            let content = std::fs::read(e.path()).unwrap();
            writeln!(
                out,
                "{} file {}:\n{}",
                marked(&path),
                mode(&e.path()),
                marked(&String::from_utf8_lossy(&content))
            )
            .unwrap();
        }
    }
    out
}

/// What a copy's home holds when `write_instance` has made it, with everything
/// that differs from one run to the next (the copy's ID, the listener's random
/// name) replaced by a marker. Fixed fake values stand in for the tokens and the key.
fn template_snapshot() -> String {
    let dir = tempfile::tempdir().unwrap();
    // `write_instance` refuses a data folder that is group- or world-writable, which a loose
    // umask (002, 000) would make of the temporary one.
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let id = InstanceId::mint();
    let profile = SharedProfile {
        name: id.as_str().to_owned(),
        model: ModelEndpoint {
            provider: HERMES_PROVIDER_CUSTOM.into(),
            model: "fixed/model".into(),
            base_url: Some("http://127.0.0.1:9/v1".into()),
            api_key: Some("fixed-proxy-token-not-a-real-key".into()),
        },
        extra_toolsets: Vec::new(),
        lookup: None,
    };
    let env = GatewayEnv {
        port: PORT,
        connector: PeerToken {
            name: CONNECTOR_PEER_NAME.into(),
            token: "a".repeat(64),
        },
        peers: Vec::new(),
        max_turns: super::super::profile::HERMES_MAX_TURNS_CAP,
        reply_timeout_s: super::REPLY_TIMEOUT_S,
        drain_timeout_s: super::DRAIN_TIMEOUT_S,
    };
    let home = HermesHome::write_instance(dir.path(), &profile, &env).unwrap();
    let marked = |s: &str| s.replace(id.as_str(), "<id>");

    let config = std::fs::read_to_string(home.config_path()).unwrap();
    let dotenv = std::fs::read_to_string(home.dotenv_path()).unwrap();
    let dotenv = dotenv
        .lines()
        .map(|l| match l.split_once('=') {
            Some(("A2A_AGENT_NAME", v)) => format!("A2A_AGENT_NAME={}", marked_listener(v)),
            _ => l.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("\n");
    let pin = std::fs::read_to_string(home.model_pin_path().unwrap()).unwrap();
    format!(
        "--- config.yaml ---\n{}\n--- .env ---\n{dotenv}\n--- the home (mode {}), every entry with its mode and content ---\n{}\n--- beside the home ---\n{}\n--- model record ---\n{}\n",
        marked(&config),
        mode(home.root()),
        tree(home.root(), "", &marked),
        names(home.root().parent().unwrap(), &marked),
        marked(&pin),
    )
}

#[test]
fn the_hermes_copy_template_is_fingerprinted_and_a_change_names_the_release_rule() {
    let snapshot = template_snapshot();
    let got = sha256_hex(snapshot.as_bytes());
    assert_eq!(
        got, TEMPLATE_FINGERPRINT,
        "\n{RULE}\n\nnew fingerprint: {got}\n\nwhat is fingerprinted now:\n{snapshot}"
    );
}

/// The fingerprint is of the template, not of a run: two copies made in turn
/// (different IDs, different listener names) give the same snapshot.
#[test]
fn the_snapshot_does_not_depend_on_the_run() {
    assert_eq!(template_snapshot(), template_snapshot());
}
