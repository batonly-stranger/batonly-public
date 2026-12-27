//! `batonly connector config list|diff|undo` (#393): the backups the
//! connector takes before it edits B's `openclaw.json`.

use std::path::Path;
use std::process::{Command, Output};

use batonly_connector::config_backup::Store;
use serde_json::Value;

fn batonly(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_batonly"))
        // Never the login keychain or another OS key store (#285).
        .env("BATONLY_KEY_STORE", "file")
        .arg("connector")
        .arg("--data-dir")
        .arg(dir)
        .arg("config")
        .args(args)
        .output()
        .unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn list_diff_and_undo_work_on_the_connectors_backups() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let file = tmp.path().join("openclaw.json");

    let o = batonly(&data, &["list"]);
    assert!(o.status.success(), "{o:?}");
    assert!(stdout(&o).contains("No backups"), "{}", stdout(&o));

    // What the connector does around a write.
    std::fs::write(&file, r#"{"mine": 1}"#).unwrap();
    let store = Store::open(&data).unwrap();
    let b = store
        .take(&file, "config patch: agents.entries")
        .unwrap()
        .unwrap();
    std::fs::write(
        &file,
        r#"{"mine": 1, "channels": {"a2a": {"token": "tok-secret"}}}"#,
    )
    .unwrap();
    store.written(&b).unwrap();

    let o = batonly(&data, &["list"]);
    assert!(stdout(&o).contains(&b.id), "{}", stdout(&o));
    assert!(stdout(&o).contains("config patch: agents.entries"));

    // Without an ID: since the first backup.
    let o = batonly(&data, &["diff"]);
    assert!(o.status.success(), "{o:?}");
    assert_eq!(
        stdout(&o).trim(),
        r#"+ channels = {"a2a":{"token":"<hidden>"}}"#
    );
    assert!(!String::from_utf8_lossy(&o.stdout).contains("tok-secret"));

    let o = batonly(&data, &["--json", "undo", "1-zzzz"]);
    assert_eq!(o.status.code(), Some(2), "{o:?}");
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["error"], "config_backup_unknown");

    let o = batonly(&data, &["undo", &b.id]);
    assert!(o.status.success(), "{o:?}");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), r#"{"mine": 1}"#);
    assert!(stdout(&o).contains("config undo"), "{}", stdout(&o));
}
