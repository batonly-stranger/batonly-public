//! C89 (#1777; Dee, 17 Dec): the words for a key store that no longer holds the device's identity say to restore it
//! from a backup and never tell the owner to delete `keys/key-location.key` or the data folder.

use std::path::{Path, PathBuf};

use batonly_core::crypto::{IDENTITY_MISSING_CAUSE, KeyStoreError, is_identity_missing};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn the_message_says_restore_from_a_backup_and_not_to_delete() {
    let m = KeyStoreError::IdentityMissing.to_string();
    assert!(m.starts_with(IDENTITY_MISSING_CAUSE), "{m}");
    assert!(is_identity_missing(&m));
    assert!(m.contains("restore the key store from a backup"), "{m}");
    assert!(
        m.contains("Do not delete keys/key-location.key or the data folder"),
        "{m}"
    );
    assert!(
        m.contains("a new identity, and every pairing is lost"),
        "{m}"
    );
    assert!(!m.contains("re-pair") && !m.contains("pair again"), "{m}");
    assert!(!is_identity_missing("OS key store: platform failure"));
}

fn shipped(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        if p.is_dir() {
            if !matches!(
                name.as_str(),
                "target" | "node_modules" | ".git" | "tests" | "test" | "phase2d-notes"
            ) {
                shipped(&p, out);
            }
        } else if matches!(
            p.extension().and_then(|x| x.to_str()),
            Some("rs" | "ts" | "svelte" | "md")
        ) && !name.contains("test")
        {
            out.push(p);
        }
    }
}

/// Text of the shipped code and the docs that tell the owner what to do.
#[test]
fn no_shipped_text_tells_the_owner_to_delete_the_key_record_or_the_data_folder() {
    let mut files = Vec::new();
    for d in [
        "crates",
        "apps/desktop/src",
        "apps/desktop/src-tauri/src",
        "docs/dev",
    ] {
        shipped(&root().join(d), &mut files);
    }
    assert!(files.len() > 100, "found {} files", files.len());
    let mut bad = Vec::new();
    for f in files {
        let Ok(text) = std::fs::read_to_string(&f) else {
            continue;
        };
        for (i, line) in text.lines().enumerate() {
            let l = line.to_lowercase();
            // An instruction to delete the record: "delete keys/key-location.key", "delete `keys/key-location.key`".
            let mut from = 0;
            while let Some(at) = l[from..].find("delete") {
                let at = from + at;
                let before = &l[at.saturating_sub(12)..at];
                let after = &l[at..(at + 90).min(l.len())];
                let named = after.contains("key-location")
                    || after.contains("data directory")
                    || after.contains("data folder");
                let negated =
                    before.contains("not ") || before.contains("never ") || before.contains("n't ");
                if named && !negated {
                    bad.push(format!("{}:{}: {}", f.display(), i + 1, line.trim()));
                }
                from = at + 6;
            }
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}
