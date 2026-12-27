use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::super::backups;
use super::{OP_UNDO, OP_UPDATE, command};

/// A data directory with `connector/connector.toml` holding `text`.
fn data(text: &str) -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let c = crate::daemon::connector_dir(d.path());
    std::fs::create_dir_all(&c).unwrap();
    let p = c.join("connector.toml");
    std::fs::write(&p, text).unwrap();
    (d, p)
}

std::thread_local! {
    static BEFORE_RENAME: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Run what a test left for the moment between the temp file and the rename.
pub(super) fn before_rename() {
    if let Some(f) = BEFORE_RENAME.with(|h| h.borrow_mut().take()) {
        f();
    }
}

const PLAIN: &str = "# B's own note\n[runtime]\nkind = \"fake\"\n[[agents]]\nid = \"research\"\n[mode3]\nmax_concurrent = 3 # keep low\nkeep_failure_logs = false\n";

/// `config.diff`'s `preview_id` for `patch` on the file as it is now.
fn preview(dir: &Path, patch: &Value) -> String {
    let v = super::super::diff(dir, patch)
        .map_err(|e| format!("{e:?}"))
        .unwrap();
    v["preview_id"].as_str().unwrap().to_owned()
}

/// `config.update` of `patch`, previewed first.
fn update(dir: &Path, patch: &Value) -> Value {
    let id = preview(dir, patch);
    command(
        dir,
        OP_UPDATE,
        &json!({"op": OP_UPDATE, "patch": patch, "preview_id": id, "confirmed": true}),
    )
}

fn undo(dir: &Path, id: &str) -> Value {
    command(
        dir,
        OP_UNDO,
        &json!({"op": OP_UNDO, "backup_id": id, "confirmed": true}),
    )
}

fn assert_code(v: &Value, code: &str) {
    assert_eq!(v["ok"], false, "{v}");
    assert_eq!(v["code"], code, "{v}");
}

fn backups_dir(dir: &Path) -> PathBuf {
    backups::dir(dir)
}

/// Every name under `dir`, recursively.
fn names(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_dir() {
                todo.push(e.path());
            }
            out.push(e.file_name().to_string_lossy().into_owned());
        }
    }
    out
}

/// The previewed change is written in place (B's comments and the other
/// keys kept), a backup is listed by `config.get`, and the result says a
/// restart is needed with nothing live.
#[test]
fn config_update_writes_the_previewed_change() {
    let (d, p) = data(PLAIN);
    let v = update(
        d.path(),
        &json!({"mode3": {"max_concurrent": 4, "call_timeout_s": 30}, "sharing": {"multiple_requesters": true}}),
    );
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["restart_needed"], true);
    assert_eq!(v["live"], json!([]));
    let id = v["backup_id"].as_str().unwrap();
    let text = std::fs::read_to_string(&p).unwrap();
    assert!(text.starts_with("# B's own note\n"), "{text}");
    assert!(text.contains("max_concurrent = 4 # keep low"), "{text}");
    assert!(text.contains("call_timeout_s = 30"), "{text}");
    assert!(text.contains("keep_failure_logs = false"), "{text}");
    assert!(text.contains("[sharing]"), "{text}");
    let cfg = crate::daemon::config::ConnectorConfig::parse(&text).unwrap();
    let _ = cfg;
    let got = super::super::get(d.path())
        .map_err(|e| format!("{e:?}"))
        .unwrap();
    assert_eq!(got["backups"].as_array().unwrap().len(), 1, "{got}");
    assert_eq!(got["backups"][0]["backup_id"], id);
    assert!(got["backups"][0]["at"].as_str().unwrap().ends_with('Z'));
    assert_eq!(
        got["backups"][0].as_object().unwrap().len(),
        2,
        "ID and time only"
    );
    // A patch that changes nothing writes nothing.
    let before = std::fs::read(&p).unwrap();
    let v = update(d.path(), &json!({"mode3": {"max_concurrent": 4}}));
    assert_eq!(
        v,
        json!({"ok": true, "backup_id": null, "restart_needed": false, "live": []})
    );
    assert_eq!(std::fs::read(&p).unwrap(), before);
    assert_eq!(backups::list(d.path()).unwrap().len(), 1);
}

/// The file edited by hand between the preview and the update:
/// `preview_changed`, nothing written (the file is byte-identical to the
/// hand edit) and no backup made.
#[test]
fn config_update_preview_changed_when_the_file_was_edited() {
    let (d, p) = data(PLAIN);
    let patch = json!({"mode3": {"max_concurrent": 4}});
    let id = preview(d.path(), &patch);
    let edited = format!("{PLAIN}# edited by hand\n");
    std::fs::write(&p, &edited).unwrap();
    let v = command(
        d.path(),
        OP_UPDATE,
        &json!({"op": OP_UPDATE, "patch": patch, "preview_id": id, "confirmed": true}),
    );
    assert_code(&v, "preview_changed");
    assert_eq!(std::fs::read_to_string(&p).unwrap(), edited);
    assert!(!backups_dir(d.path()).exists());
    // Another patch than the one previewed is the same refusal.
    let v = command(
        d.path(),
        OP_UPDATE,
        &json!({"op": OP_UPDATE, "patch": {"mode3": {"max_concurrent": 5}},
            "preview_id": preview(d.path(), &patch), "confirmed": true}),
    );
    assert_code(&v, "preview_changed");
    assert_eq!(std::fs::read_to_string(&p).unwrap(), edited);
}

/// A value shaped like a secret, a key the app may not change, a value of
/// the wrong kind and a current value shaped like a secret are refused and
/// leave the file byte-identical, with no backup.
#[test]
fn config_update_refusals_leave_the_file_byte_identical() {
    let text = format!("{PLAIN}[mode2]\nmodel = \"sk-or-v1-DISTINCTIVEKEY0123456789\"\n");
    let (d, p) = data(&text);
    for (patch, code) in [
        (
            json!({"mode2": {"cancel_routing": "sk-or-v1-DISTINCTIVEKEY0123456789"}}),
            "config_secret_refused",
        ),
        (
            json!({"relay": "wss://other.example"}),
            "config_key_refused",
        ),
        (
            json!({"starter": {"api_key_env": "OTHER"}}),
            "config_key_refused",
        ),
        (json!({"mode3": {"max_concurrent": "x"}}), "config_invalid"),
        (
            json!({"mode2": {"model": "openai/gpt"}}),
            "config_secret_refused",
        ),
    ] {
        // A preview of the file and the patch where one can be made; the
        // refusal comes first either way.
        let id = super::super::diff(d.path(), &patch)
            .ok()
            .and_then(|v| v["preview_id"].as_str().map(str::to_owned))
            .unwrap_or_else(|| "x".repeat(64));
        let v = command(
            d.path(),
            OP_UPDATE,
            &json!({"op": OP_UPDATE, "patch": patch, "preview_id": id, "confirmed": true}),
        );
        assert_code(&v, code);
        assert!(!v.to_string().contains("DISTINCTIVE"), "{v}");
        assert_eq!(std::fs::read_to_string(&p).unwrap(), text, "{patch}");
    }
    assert!(!backups_dir(d.path()).exists());
    // A body without its members: `bad_request {member}`.
    for (body, member) in [
        (json!({"op": OP_UPDATE, "preview_id": "x"}), "patch"),
        (
            json!({"op": OP_UPDATE, "patch": 3, "preview_id": "x"}),
            "patch",
        ),
        (json!({"op": OP_UPDATE, "patch": {}}), "preview_id"),
    ] {
        let v = command(d.path(), OP_UPDATE, &body);
        assert_code(&v, "bad_request");
        assert_eq!(v["params"], json!({"member": member}));
    }
    assert_eq!(std::fs::read_to_string(&p).unwrap(), text);
}

/// The write goes through a temp file and a rename: none is left in the
/// file's folder or in the backups' folder.
#[test]
fn config_update_atomic_write_leaves_no_temp_file() {
    let (d, p) = data(PLAIN);
    for n in 4..7 {
        let v = update(d.path(), &json!({"mode3": {"max_concurrent": n}}));
        assert_eq!(v["ok"], true, "{v}");
    }
    let all = names(&crate::daemon::connector_dir(d.path()));
    assert!(
        all.iter()
            .all(|n| !n.contains("batonly-tmp") && !n.starts_with('.')),
        "{all:?}"
    );
    assert!(
        std::fs::read_to_string(&p)
            .unwrap()
            .contains("max_concurrent = 6")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&p), 0o600);
        assert_eq!(mode(&backups_dir(d.path())), 0o700);
        assert_eq!(
            mode(&crate::daemon::connector_dir(d.path()).join("config-backups")),
            0o700
        );
        for b in backups::list(d.path()).unwrap() {
            assert_eq!(
                mode(&backups_dir(d.path()).join(format!("{}.json", b.id))),
                0o600
            );
        }
    }
}

/// A backup holds only the diff of the writable keys the write applied:
/// never the file, never a secret member.
#[test]
fn config_backup_holds_only_the_diff_and_no_secret() {
    let key_file = if cfg!(windows) {
        r"C:\keys\DISTINCTIVE-starter-file"
    } else {
        "/keys/DISTINCTIVE-starter-file"
    };
    let text = format!(
        "{PLAIN}[mode2]\n[starter]\napi_key_file = '{key_file}'\napi_key_env = \"DISTINCTIVE_STARTER_VAR\"\ndaily_budget_usd = \"3.00\"\n"
    );
    let (d, _) = data(&text);
    let v = update(
        d.path(),
        &json!({"mode3": {"max_concurrent": 5}, "starter": {"daily_budget_usd": "4.00"}}),
    );
    assert_eq!(v["ok"], true, "{v}");
    let id = v["backup_id"].as_str().unwrap();
    let files = names(&backups_dir(d.path()));
    assert_eq!(files, [format!("{id}.json")]);
    let raw = std::fs::read_to_string(backups_dir(d.path()).join(format!("{id}.json"))).unwrap();
    assert!(!raw.contains("DISTINCTIVE"), "{raw}");
    assert!(!raw.contains("api_key"), "{raw}");
    assert!(!raw.contains("research"), "{raw}");
    let b: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(b["backup_id"], id);
    assert_eq!(
        b["changes"],
        json!([
            {"key": "mode3.max_concurrent", "from": 3, "to": 5},
            {"key": "starter.daily_budget_usd", "from": "3.00", "to": "4.00"},
        ])
    );
    assert_eq!(b.as_object().unwrap().len(), 3, "{b}");
    // #393's store is not touched.
    assert!(
        !crate::daemon::connector_dir(d.path())
            .join("config-backups")
            .join("files")
            .exists()
    );
}

/// Undo puts back the keys the write changed, keeps a key changed by hand
/// since, makes its own backup (an undo can be undone), and touches nothing
/// else of the file.
#[test]
fn config_undo_reverses_and_keeps_a_hand_changed_key() {
    let (d, p) = data(PLAIN);
    let v = update(
        d.path(),
        &json!({"mode3": {"max_concurrent": 5, "call_timeout_s": 30}}),
    );
    let id = v["backup_id"].as_str().unwrap().to_owned();
    // B changes one of the two by hand.
    let text = std::fs::read_to_string(&p)
        .unwrap()
        .replace("call_timeout_s = 30", "call_timeout_s = 45");
    std::fs::write(&p, &text).unwrap();
    let v = undo(d.path(), &id);
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["restart_needed"], true);
    let undo_id = v["backup_id"].as_str().unwrap().to_owned();
    assert_ne!(undo_id, id);
    let now = std::fs::read_to_string(&p).unwrap();
    assert!(now.contains("max_concurrent = 3 # keep low"), "{now}");
    assert!(now.contains("call_timeout_s = 45"), "{now}");
    assert!(now.starts_with("# B's own note\n"), "{now}");
    // The undo's own backup undoes it.
    let v = undo(d.path(), &undo_id);
    assert_eq!(v["ok"], true, "{v}");
    assert!(
        std::fs::read_to_string(&p)
            .unwrap()
            .contains("max_concurrent = 5")
    );
    // A key the write added is taken out again by its undo.
    let (d, p) = data(PLAIN);
    let v = update(d.path(), &json!({"caps": {"default_wall_clock_s": 600}}));
    let id = v["backup_id"].as_str().unwrap().to_owned();
    assert!(
        std::fs::read_to_string(&p)
            .unwrap()
            .contains("default_wall_clock_s = 600")
    );
    assert_eq!(undo(d.path(), &id)["ok"], true);
    let now = std::fs::read_to_string(&p).unwrap();
    assert!(!now.contains("default_wall_clock_s"), "{now}");
    // Every key changed by hand since: nothing to undo, nothing written.
    let v = update(d.path(), &json!({"mode3": {"max_concurrent": 7}}));
    let id = v["backup_id"].as_str().unwrap().to_owned();
    let hand = std::fs::read_to_string(&p)
        .unwrap()
        .replace("max_concurrent = 7", "max_concurrent = 8");
    std::fs::write(&p, &hand).unwrap();
    assert_eq!(
        undo(d.path(), &id),
        json!({"ok": true, "backup_id": null, "restart_needed": false, "live": []})
    );
    assert_eq!(std::fs::read_to_string(&p).unwrap(), hand);
}

/// A `backup_id` that is not one the connector lists is `bad_request
/// {member: "backup_id"}` and changes nothing, whatever its shape (a path
/// included: it is never joined into one).
#[test]
fn config_undo_bad_backup_id_is_bad_request() {
    let (d, p) = data(PLAIN);
    let v = update(d.path(), &json!({"mode3": {"max_concurrent": 5}}));
    assert_eq!(v["ok"], true, "{v}");
    // A file next to the backups that is not one of them.
    std::fs::write(backups_dir(d.path()).join("notes.json"), "{}").unwrap();
    let before = std::fs::read(&p).unwrap();
    for id in [
        "nope",
        "../connector",
        "../../connector/connector.toml",
        "notes",
        "0000000000001-00000000",
        "",
    ] {
        let v = undo(d.path(), id);
        assert_code(&v, "bad_request");
        assert_eq!(v["params"], json!({"member": "backup_id"}), "{id}");
    }
    let v = command(d.path(), OP_UNDO, &json!({"op": OP_UNDO, "backup_id": 5}));
    assert_code(&v, "bad_request");
    assert_eq!(std::fs::read(&p).unwrap(), before);
}

/// A backup that is a link is skipped, never read or undone.
#[cfg(unix)]
#[test]
fn config_backup_that_is_a_link_is_not_followed() {
    let (d, _) = data(PLAIN);
    let v = update(d.path(), &json!({"mode3": {"max_concurrent": 5}}));
    let id = v["backup_id"].as_str().unwrap().to_owned();
    let real = backups_dir(d.path()).join(format!("{id}.json"));
    let outside = d.path().join("elsewhere.json");
    std::fs::rename(&real, &outside).unwrap();
    std::os::unix::fs::symlink(&outside, &real).unwrap();
    assert_eq!(backups::list(d.path()).unwrap().len(), 0);
    assert_code(&undo(d.path(), &id), "bad_request");
}

/// The last ten backups are kept; older ones are removed.
#[test]
fn config_backups_keep_the_last_ten() {
    let (d, _) = data(PLAIN);
    let mut ids = Vec::new();
    for n in 0..12 {
        let v = update(d.path(), &json!({"mode3": {"call_timeout_s": 100 + n}}));
        ids.push(v["backup_id"].as_str().unwrap().to_owned());
    }
    let kept: Vec<String> = backups::list(d.path())
        .unwrap()
        .into_iter()
        .map(|b| b.id)
        .collect();
    assert_eq!(kept.len(), backups::KEEP);
    assert_eq!(kept, ids[2..]);
    assert_eq!(names(&backups_dir(d.path())).len(), backups::KEEP);
    assert_code(&undo(d.path(), &ids[0]), "bad_request");
}

/// SF-2: 3 → 4 (B1) → 5 (B2) → 4 (B3): the file holds B1's `to` again, but
/// undoing B1 would put 3 over B3's change, so it is refused; the newest
/// can be undone, and a backup of other keys is not held back.
#[test]
fn config_undo_refuses_a_backup_a_later_one_overtook() {
    let (d, p) = data(PLAIN);
    let id = |v: &Value| v["backup_id"].as_str().unwrap().to_owned();
    let other = id(&update(d.path(), &json!({"mode3": {"call_timeout_s": 30}})));
    let b1 = id(&update(d.path(), &json!({"mode3": {"max_concurrent": 4}})));
    let b2 = id(&update(d.path(), &json!({"mode3": {"max_concurrent": 5}})));
    let b3 = id(&update(d.path(), &json!({"mode3": {"max_concurrent": 4}})));
    let before = std::fs::read_to_string(&p).unwrap();
    for old in [&b1, &b2] {
        let v = undo(d.path(), old);
        assert_code(&v, "config_invalid");
        assert_eq!(
            v["params"],
            json!({"key": "mode3.max_concurrent", "problem": "newer_change"})
        );
    }
    assert_eq!(std::fs::read_to_string(&p).unwrap(), before);
    assert_eq!(backups::list(d.path()).unwrap().len(), 4);
    assert_eq!(undo(d.path(), &b3)["ok"], true);
    assert_eq!(undo(d.path(), &other)["ok"], true);
    let now = std::fs::read_to_string(&p).unwrap();
    assert!(now.contains("max_concurrent = 5"), "{now}");
    assert!(!now.contains("call_timeout_s"), "{now}");
}

/// SF-3: until the file is renamed into place the backup is pending, not
/// listed; afterwards it is listed and nothing is left over.
#[test]
fn config_backup_is_listed_only_once_the_file_is_written() {
    let (d, _) = data(PLAIN);
    let dir = d.path().to_path_buf();
    let seen = std::rc::Rc::new(std::cell::RefCell::new(None));
    let out = std::rc::Rc::clone(&seen);
    BEFORE_RENAME.with(|h| {
        *h.borrow_mut() = Some(Box::new(move || {
            *out.borrow_mut() = Some((
                backups::list(&dir).unwrap().len(),
                names(&backups::dir(&dir)),
            ));
        }));
    });
    let v = update(d.path(), &json!({"mode3": {"max_concurrent": 5}}));
    let id = v["backup_id"].as_str().unwrap();
    let (listed, files) = seen.borrow_mut().take().unwrap();
    assert_eq!(listed, 0);
    assert_eq!(files, [format!("{id}.pending")]);
    assert_eq!(names(&backups_dir(d.path())), [format!("{id}.json")]);
}

/// A pending backup of `max_concurrent` 3 → `to` and the temp files a
/// write cut off leaves, with a file of B's own next to each.
fn cut_off(dir: &Path, to: u64) -> (String, Vec<PathBuf>, Vec<PathBuf>) {
    let b = backups::Backup {
        id: backups::new_id(),
        at: "2026-12-04T10:00:00Z".to_owned(),
        changes: vec![backups::Changed {
            key: "mode3.max_concurrent".to_owned(),
            from: json!(3),
            to: json!(to),
        }],
    };
    backups::save_pending(dir, &b).unwrap();
    let c = crate::daemon::connector_dir(dir);
    let stale = vec![
        c.join(format!(".connector.toml.{}.batonly-tmp", b.id)),
        backups_dir(dir).join(format!(".{}.pending.batonly-tmp", b.id)),
    ];
    let kept = vec![
        c.join(".connector.toml.mine.batonly-tmp"),
        c.join("connector.toml.bak"),
    ];
    for f in stale.iter().chain(&kept) {
        std::fs::write(f, "x").unwrap();
    }
    (b.id, stale, kept)
}

/// SF-3: the start's sweep removes the temp files and the pending backup of
/// a write that never reached the file, and commits the one of a write that
/// did; other files stay.
#[test]
fn config_recover_settles_a_write_that_was_cut_off() {
    // The file still says 3: the rename never happened.
    for (to, listed) in [(5, false), (3, true)] {
        // `to` 3 stands for a file that already holds what the write set.
        let (d, p) = data(PLAIN);
        let (id, stale, kept) = cut_off(d.path(), to);
        super::recover(d.path());
        let ids: Vec<String> = backups::list(d.path())
            .unwrap()
            .into_iter()
            .map(|b| b.id)
            .collect();
        assert_eq!(ids, if listed { vec![id] } else { Vec::new() });
        assert_eq!(names(&backups_dir(d.path())).len(), usize::from(listed));
        for f in &stale {
            assert!(!f.exists(), "{}", f.display());
        }
        for f in &kept {
            assert!(f.exists(), "{}", f.display());
        }
        assert_eq!(std::fs::read_to_string(&p).unwrap(), PLAIN);
    }
}

/// SF-4: `connector.toml` as a link is written only into a folder nobody
/// else can open; otherwise nothing is written and no temp or backup is left.
#[cfg(unix)]
#[test]
fn config_update_through_a_link_needs_an_owner_only_folder() {
    use std::os::unix::fs::PermissionsExt as _;
    let (d, p) = data(PLAIN);
    let folder = d.path().join("dotfiles");
    std::fs::create_dir(&folder).unwrap();
    let target = folder.join("connector.toml");
    std::fs::rename(&p, &target).unwrap();
    std::os::unix::fs::symlink(&target, &p).unwrap();
    let mode = |m| std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(m)).unwrap();
    mode(0o755);
    let patch = json!({"mode3": {"max_concurrent": 5}});
    let v = update(d.path(), &patch);
    assert_code(&v, "config_invalid");
    assert_eq!(v["params"], json!({"problem": "link_not_private"}));
    assert_eq!(std::fs::read_to_string(&target).unwrap(), PLAIN);
    assert_eq!(names(&folder), ["connector.toml"]);
    assert_eq!(names(&backups_dir(d.path())), Vec::<String>::new());
    mode(0o700);
    assert_eq!(update(d.path(), &patch)["ok"], true);
    assert!(p.symlink_metadata().unwrap().file_type().is_symlink());
    assert!(
        std::fs::read_to_string(&target)
            .unwrap()
            .contains("max_concurrent = 5")
    );
}

/// SF-2 across a restart with the clock set back: B1's ID is an hour ahead
/// of the clock, as one made before the clock moved. B2 and B3 still sort
/// after it, so its undo is refused.
#[test]
fn config_backup_ids_stay_in_order_when_the_clock_is_set_back() {
    let (d, p) = data(PLAIN);
    let v = update(d.path(), &json!({"mode3": {"max_concurrent": 4}}));
    let made = v["backup_id"].as_str().unwrap().to_owned();
    let ahead = batonly_core::types::Timestamp::now().unix_millis() + 3_600_000;
    let b1 = format!("{ahead:013}-0000abcd");
    let folder = backups_dir(d.path());
    let text = std::fs::read_to_string(folder.join(format!("{made}.json")))
        .unwrap()
        .replace(&made, &b1);
    std::fs::write(folder.join(format!("{b1}.json")), text).unwrap();
    std::fs::remove_file(folder.join(format!("{made}.json"))).unwrap();
    let mut ids = vec![b1.clone()];
    for n in [5, 4] {
        let v = update(d.path(), &json!({"mode3": {"max_concurrent": n}}));
        ids.push(v["backup_id"].as_str().unwrap().to_owned());
    }
    let listed: Vec<String> = backups::list(d.path())
        .unwrap()
        .into_iter()
        .map(|b| b.id)
        .collect();
    assert_eq!(listed, ids);
    let before = std::fs::read_to_string(&p).unwrap();
    let v = undo(d.path(), &b1);
    assert_code(&v, "config_invalid");
    assert_eq!(v["params"]["problem"], "newer_change");
    assert_eq!(std::fs::read_to_string(&p).unwrap(), before);
}

/// The file is written but its backup cannot be listed (here a folder takes
/// its name): the answer names the backup and says it is not listed, the
/// older backup of the same key stays refused, and the next start lists it.
#[test]
fn config_update_says_when_its_backup_is_not_listed_yet() {
    let (d, p) = data(PLAIN);
    let first = update(d.path(), &json!({"mode3": {"max_concurrent": 4}}));
    assert!(first.get("backup_listed").is_none(), "{first}");
    let first = first["backup_id"].as_str().unwrap().to_owned();
    let dir = d.path().to_path_buf();
    BEFORE_RENAME.with(|h| {
        *h.borrow_mut() = Some(Box::new(move || {
            let folder = backups::dir(&dir);
            let pending = names(&folder)
                .into_iter()
                .find_map(|n| n.strip_suffix(".pending").map(str::to_owned))
                .unwrap();
            std::fs::create_dir(folder.join(format!("{pending}.json"))).unwrap();
        }));
    });
    let v = update(d.path(), &json!({"mode3": {"max_concurrent": 5}}));
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["backup_listed"], false, "{v}");
    let id = v["backup_id"].as_str().unwrap().to_owned();
    assert!(
        std::fs::read_to_string(&p)
            .unwrap()
            .contains("max_concurrent = 5")
    );
    // Put the key back by hand to the first write's value: the unlisted
    // write still came after it.
    let now = std::fs::read_to_string(&p).unwrap();
    std::fs::write(&p, now.replace("max_concurrent = 5", "max_concurrent = 4")).unwrap();
    assert_eq!(undo(d.path(), &first)["params"]["problem"], "newer_change");
    std::fs::write(&p, &now).unwrap();
    std::fs::remove_dir(backups_dir(d.path()).join(format!("{id}.json"))).unwrap();
    super::recover(d.path());
    assert!(backups::find(d.path(), &id).unwrap().is_some());
    assert_eq!(undo(d.path(), &id)["ok"], true);
}

/// #1342: the app's one write of a program, `[runtime] hermes_bin`.
mod hermes_bin {
    use std::path::Path;

    use super::super::{HermesBinError, HermesBinWrite, set_hermes_bin};
    use super::{BEFORE_RENAME, backups, data, undo};

    const HERMES: &str = "# my notes stay\n[runtime]\nkind = \"hermes\"   # the runtime\n# hermes_bin = \"/Users/alex/hermes-pinned/bin/hermes\"   # an example\n[runtime.model]\nprovider = \"custom\"\nmodel = \"m\"\nbase_url = \"https://models.example/v1\"\n[[agents]]\nid = \"research\"\n";

    fn bin(d: &Path) -> std::path::PathBuf {
        d.join("my folder").join("bin").join("hermes")
    }

    #[test]
    fn it_sets_one_key_and_keeps_the_rest() {
        let (d, p) = data(HERMES);
        let b = bin(d.path());
        assert_eq!(
            set_hermes_bin(d.path(), &b).unwrap(),
            HermesBinWrite::Written
        );
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(
            text.starts_with("# my notes stay\n[runtime]\nkind = \"hermes\"   # the runtime\n"),
            "{text}"
        );
        assert!(
            text.contains("# hermes_bin = \"/Users/alex/hermes-pinned/bin/hermes\"   # an example"),
            "{text}"
        );
        let cfg = crate::daemon::config::ConnectorConfig::parse(&text).unwrap();
        let crate::daemon::config::RuntimeConfig::Hermes { hermes_bin, .. } = cfg.runtime else {
            panic!("not hermes");
        };
        assert_eq!(hermes_bin.as_deref(), Some(b.as_path()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(&p).unwrap().permissions().mode() & 0o077,
                0
            );
        }
        // The same again writes nothing; another replaces it in place.
        assert_eq!(
            set_hermes_bin(d.path(), &b).unwrap(),
            HermesBinWrite::Unchanged
        );
        let other = d.path().join("other").join("hermes");
        set_hermes_bin(d.path(), &other).unwrap();
        let text = std::fs::read_to_string(&p).unwrap();
        assert_eq!(text.matches("\nhermes_bin = ").count(), 1, "{text}");
        // No backup entry: `config.undo` may not set a program.
        assert_eq!(backups::list(d.path()).unwrap().len(), 0);
        let _ = undo;
    }

    #[test]
    fn it_refuses_what_it_cannot_write_and_writes_nothing() {
        let (d, p) = data(HERMES);
        let before = std::fs::read(&p).unwrap();
        for bad in [
            std::path::PathBuf::from("relative/hermes"),
            d.path().join("line\nbreak").join("hermes"),
        ] {
            assert_eq!(
                set_hermes_bin(d.path(), &bad),
                Err(HermesBinError::NotEditable),
                "{bad:?}"
            );
        }
        assert_eq!(std::fs::read(&p).unwrap(), before);
        // Not a Hermes setup.
        let (d2, p2) = data("[runtime]\nkind = \"fake\"\n[[agents]]\nid = \"research\"\n");
        let before2 = std::fs::read(&p2).unwrap();
        assert_eq!(
            set_hermes_bin(d2.path(), &bin(d2.path())),
            Err(HermesBinError::NotHermes)
        );
        assert_eq!(std::fs::read(&p2).unwrap(), before2);
        // A file that does not load, or none.
        std::fs::write(&p2, "not toml [").unwrap();
        assert_eq!(
            set_hermes_bin(d2.path(), &bin(d2.path())),
            Err(HermesBinError::Unreadable)
        );
        std::fs::remove_file(&p2).unwrap();
        assert_eq!(
            set_hermes_bin(d2.path(), &bin(d2.path())),
            Err(HermesBinError::Unreadable)
        );
        assert!(!p2.exists());
    }

    /// A hand edit between the read and the rename: nothing written, and
    /// no backup left behind.
    #[test]
    fn a_change_meanwhile_writes_nothing() {
        let (d, p) = data(HERMES);
        let edited = format!("{HERMES}# edited meanwhile\n");
        let path = p.clone();
        let edit = edited.clone();
        BEFORE_RENAME.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || std::fs::write(&path, &edit).unwrap()));
        });
        assert_eq!(
            set_hermes_bin(d.path(), &bin(d.path())),
            Err(HermesBinError::Changed)
        );
        assert_eq!(std::fs::read_to_string(&p).unwrap(), edited);
        assert_eq!(backups::list(d.path()).unwrap().len(), 0);
    }
}

/// C16 part 2: the app's AI key box sets `[runtime.model]` to pay for
/// friends' cards.
mod friends_key {
    use super::super::{FriendsKeyError, put_back_friends_key, set_friends_key};
    use super::data;

    const HERMES: &str = "# my notes stay\n[runtime]\nkind = \"hermes\"\n[runtime.model]\nprovider = \"openrouter\"\nmodel = \"openai/gpt-4o-mini\"   # the template's\napi_key_env = \"OPENROUTER_API_KEY\"\n[[agents]]\nid = \"research\"\n";

    fn hermes_model(text: &str) -> crate::daemon::config::HermesModel {
        let cfg = crate::daemon::config::ConnectorConfig::parse(text).unwrap();
        let crate::daemon::config::RuntimeConfig::Hermes { model: Some(m), .. } = cfg.runtime
        else {
            panic!("not hermes");
        };
        m
    }

    #[test]
    fn it_sets_the_model_the_switch_and_the_key_file_and_keeps_the_rest() {
        let (d, p) = data(HERMES);
        let key = crate::daemon::connector_dir(d.path()).join("model-key");
        let w = set_friends_key(d.path(), &key).unwrap().unwrap();
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(text.starts_with("# my notes stay\n"), "{text}");
        assert!(
            text.contains("api_key_env = \"OPENROUTER_API_KEY\""),
            "{text}"
        );
        let m = hermes_model(&text);
        assert!(m.friends);
        assert_eq!(m.model, batonly_proxy::friends::FRIENDS_MODELS[0]);
        assert_eq!(m.api_key_file.as_deref(), Some(key.as_path()));
        // The same again writes nothing.
        assert_eq!(set_friends_key(d.path(), &key).unwrap(), None);
        // Put back: the file as it was.
        put_back_friends_key(d.path(), &w).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), HERMES);
    }

    #[test]
    fn a_model_of_batonly_s_list_is_kept() {
        let second = batonly_proxy::friends::FRIENDS_MODELS[1];
        let (d, p) = data(&HERMES.replace("openai/gpt-4o-mini", second));
        let key = crate::daemon::connector_dir(d.path()).join("model-key");
        set_friends_key(d.path(), &key).unwrap().unwrap();
        assert_eq!(
            hermes_model(&std::fs::read_to_string(&p).unwrap()).model,
            second
        );
    }

    #[test]
    fn another_provider_or_runtime_or_a_changed_file_writes_nothing() {
        let custom = HERMES.replace(
            "provider = \"openrouter\"",
            "provider = \"custom\"\nbase_url = \"https://models.example/v1\"",
        );
        let (d, p) = data(&custom);
        let key = crate::daemon::connector_dir(d.path()).join("model-key");
        assert_eq!(
            set_friends_key(d.path(), &key),
            Err(FriendsKeyError::NotOpenRouter)
        );
        assert_eq!(std::fs::read_to_string(&p).unwrap(), custom);
        let fake = "[runtime]\nkind = \"fake\"\n[[agents]]\nid = \"research\"\n";
        let (d, _) = data(fake);
        let key = crate::daemon::connector_dir(d.path()).join("model-key");
        assert_eq!(
            set_friends_key(d.path(), &key),
            Err(FriendsKeyError::NotHermes)
        );
        // A relative path is not written.
        let (d, p) = data(HERMES);
        assert_eq!(
            set_friends_key(d.path(), std::path::Path::new("model-key")),
            Err(FriendsKeyError::NotEditable)
        );
        assert_eq!(std::fs::read_to_string(&p).unwrap(), HERMES);
        // A key file of the owner's own, elsewhere, is not replaced.
        let own = d.path().join("my-key");
        let with_own = HERMES.replace(
            "api_key_env = \"OPENROUTER_API_KEY\"",
            &format!(
                "api_key_file = \"{}\"",
                own.display().to_string().replace('\\', "\\\\")
            ),
        );
        std::fs::write(&p, &with_own).unwrap();
        let key = crate::daemon::connector_dir(d.path()).join("model-key");
        assert_eq!(
            set_friends_key(d.path(), &key),
            Err(FriendsKeyError::NotEditable)
        );
        assert_eq!(std::fs::read_to_string(&p).unwrap(), with_own);
        std::fs::write(&p, HERMES).unwrap();
        // Put back refuses a file changed since the write.
        let key = crate::daemon::connector_dir(d.path()).join("model-key");
        let w = set_friends_key(d.path(), &key).unwrap().unwrap();
        let mine = format!("{}# mine\n", std::fs::read_to_string(&p).unwrap());
        std::fs::write(&p, &mine).unwrap();
        assert_eq!(
            put_back_friends_key(d.path(), &w),
            Err(FriendsKeyError::Changed)
        );
        assert_eq!(std::fs::read_to_string(&p).unwrap(), mine);
    }
}
