use super::*;
use serde_json::json;

struct Rig {
    _tmp: tempfile::TempDir,
    data: PathBuf,
    file: PathBuf,
    store: Store,
}

fn rig() -> Rig {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let file = tmp.path().join("openclaw.json");
    let store = Store::open(&data).unwrap();
    Rig {
        _tmp: tmp,
        data,
        file,
        store,
    }
}

/// Batonly's write as the daemon does it: take, write, written.
fn batonly_writes(r: &Rig, text: &str) -> Option<Backup> {
    let b = r.store.take(&r.file, "share agent main").unwrap();
    std::fs::write(&r.file, text).unwrap();
    if let Some(b) = &b {
        r.store.written(b).unwrap();
    }
    b
}

#[test]
fn the_file_as_b_had_it_is_kept_and_an_unchanged_file_is_not_copied_again() {
    let r = rig();
    std::fs::write(&r.file, r#"{"agents": {}}"#).unwrap();
    let first = batonly_writes(&r, r#"{"agents": {"main": {}}}"#).unwrap();
    assert_eq!(
        std::fs::read(r.store.copy_path(&first.id)).unwrap(),
        br#"{"agents": {}}"#
    );
    // Batonly writes again over its own write: nothing new to keep.
    assert!(batonly_writes(&r, r#"{"agents": {"main": {"x": 1}}}"#).is_none());
    // B edits the file: the next write keeps B's edit.
    std::fs::write(&r.file, r#"{"agents": {"main": {"x": 1}, "mine": {}}}"#).unwrap();
    let second = batonly_writes(&r, r#"{"agents": {"main": {"x": 2}, "mine": {}}}"#).unwrap();
    let ids: Vec<_> = r.store.list().unwrap().into_iter().map(|b| b.id).collect();
    assert_eq!(ids, [first.id, second.id]);
}

#[test]
fn a_file_that_did_not_exist_is_recorded_as_absent() {
    let r = rig();
    let b = batonly_writes(&r, "{}").unwrap();
    assert_eq!(b.before, None);
    assert!(!r.store.copy_path(&b.id).exists());
    assert_eq!(
        r.store.diff(&b.id).unwrap(),
        [Change::Added {
            path: "(file)".into(),
            now: "{}".into()
        }]
    );
}

#[cfg(unix)]
#[test]
fn backups_are_owner_only() {
    use std::os::unix::fs::PermissionsExt as _;
    let r = rig();
    std::fs::write(&r.file, "{}").unwrap();
    let b = batonly_writes(&r, r#"{"a": 1}"#).unwrap();
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&r.store.dir), 0o700);
    assert_eq!(mode(&r.store.copy_path(&b.id)), 0o600);
    assert_eq!(mode(&r.store.meta_path(&b.id)), 0o600);
}

#[test]
fn the_diff_names_each_path_and_never_shows_a_secret() {
    let r = rig();
    std::fs::write(
        &r.file,
        r#"{"agents": {"mine": {"model": "a"}}, "gone": 1}"#,
    )
    .unwrap();
    let b = batonly_writes(
        &r,
        r#"{"agents": {"mine": {"model": "b"}, "rh-main": {"token": "tok-123"}},
            "channels": {"a2a": {"auth": {"bearerToken": "tok-456"}, "port": 1}}}"#,
    )
    .unwrap();
    let lines: Vec<String> = r
        .store
        .diff(&b.id)
        .unwrap()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        lines,
        [
            r#"~ agents.mine.model: "a" -> "b""#,
            r#"+ agents.rh-main = {"token":"<hidden>"}"#,
            "- gone (was 1)",
            r#"+ channels = {"a2a":{"auth":"<hidden>","port":1}}"#,
        ]
    );
    assert!(!lines.join("\n").contains("tok-"));
}

#[test]
fn json5_is_read_as_openclaw_reads_it() {
    let r = rig();
    std::fs::write(&r.file, "// B's comment\n{agents: {mine: {},},}").unwrap();
    let b = batonly_writes(&r, r#"{"agents": {"mine": {}, "rh": {}}}"#).unwrap();
    assert_eq!(r.store.diff(&b.id).unwrap().len(), 1);
}

#[test]
fn the_preview_applies_the_patch_as_openclaw_does() {
    let current = json!({
        "agents": {"list": [{"id": "mine"}], "keep": true, "drop": 1},
        "tools": {"agentToAgent": {"allow": ["mine"], "x": 1}}
    });
    let patch = json!({
        "agents": {"list": [{"id": "mine"}, {"id": "rh"}], "drop": null},
        "tools": {"agentToAgent": {"allow": ["mine", "rh"]}},
        "channels": {"a2a": {"apiKey": "sk-1"}}
    });
    let lines: Vec<String> = preview(&current, &patch, &["tools.agentToAgent".to_owned()])
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        lines,
        [
            "- agents.drop (was 1)",
            r#"~ agents.list: [{"id":"mine"}] -> [{"id":"mine"},{"id":"rh"}]"#,
            r#"~ tools.agentToAgent.allow: ["mine"] -> ["mine","rh"]"#,
            // A replace path is set whole: its other keys go.
            "- tools.agentToAgent.x (was 1)",
            r#"+ channels = {"a2a":{"apiKey":"<hidden>"}}"#,
        ]
    );
}

#[test]
fn undo_puts_the_file_back_and_can_itself_be_undone() {
    let r = rig();
    std::fs::write(&r.file, "{\"mine\": 1}\n").unwrap();
    let b = batonly_writes(&r, r#"{"mine": 1, "rh": 2}"#).unwrap();
    let saved = r.store.undo(&b.id, false).unwrap();
    assert_eq!(std::fs::read_to_string(&r.file).unwrap(), "{\"mine\": 1}\n");
    // The undo kept what it replaced, and that is the newest record.
    r.store.undo(&saved.id, false).unwrap();
    assert_eq!(
        std::fs::read_to_string(&r.file).unwrap(),
        r#"{"mine": 1, "rh": 2}"#
    );
}

#[test]
fn undo_to_a_file_that_did_not_exist_removes_it() {
    let r = rig();
    let b = batonly_writes(&r, "{}").unwrap();
    r.store.undo(&b.id, false).unwrap();
    assert!(!r.file.exists());
}

#[test]
fn undo_refuses_over_edits_made_since_unless_forced() {
    let r = rig();
    std::fs::write(&r.file, "{}").unwrap();
    let b = batonly_writes(&r, r#"{"rh": 1}"#).unwrap();
    std::fs::write(&r.file, r#"{"rh": 1, "b_edit": 1}"#).unwrap();
    assert!(matches!(
        r.store.undo(&b.id, false),
        Err(BackupError::ChangedSince(_))
    ));
    assert_eq!(
        std::fs::read_to_string(&r.file).unwrap(),
        r#"{"rh": 1, "b_edit": 1}"#
    );
    let saved = r.store.undo(&b.id, true).unwrap();
    assert_eq!(std::fs::read_to_string(&r.file).unwrap(), "{}");
    // B's edit is in the backup the forced undo took first.
    assert_eq!(
        std::fs::read_to_string(r.store.copy_path(&saved.id)).unwrap(),
        r#"{"rh": 1, "b_edit": 1}"#
    );
}

#[test]
fn undo_refuses_while_the_connector_runs() {
    let r = rig();
    std::fs::write(&r.file, "{}").unwrap();
    let b = batonly_writes(&r, r#"{"rh": 1}"#).unwrap();
    let lock = batonly_relay_client::device_dir::lock_file(
        &batonly_relay_client::device_dir::DataDir::new(&r.data).daemon_lock_path(),
    )
    .unwrap()
    .expect("no one else holds the lock");
    assert!(matches!(
        r.store.undo(&b.id, true),
        Err(BackupError::Running)
    ));
    assert_eq!(std::fs::read_to_string(&r.file).unwrap(), r#"{"rh": 1}"#);
    drop(lock);
    r.store.undo(&b.id, false).unwrap();
}

#[test]
fn an_id_never_names_a_path_outside_the_store() {
    let r = rig();
    for id in [
        "../openclaw",
        "1-abcd/../../x",
        "",
        "1-ABCD",
        "1-abcde",
        "x-abcd",
        "1-ab-cd",
    ] {
        assert!(
            matches!(r.store.get(id), Err(BackupError::NoSuch(_))),
            "{id}"
        );
    }
    assert!(valid_id(&new_id()));
}

#[test]
fn the_oldest_and_the_newest_are_kept() {
    let r = rig();
    let mut ids = Vec::new();
    for i in 0..KEEP + 5 {
        // B edits between Batonly's writes, so each write takes a backup.
        std::fs::write(&r.file, format!("{{\"b\": {i}}}")).unwrap();
        ids.push(
            batonly_writes(&r, &format!("{{\"b\": {i}, \"rh\": 1}}"))
                .unwrap()
                .id,
        );
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    let kept: Vec<_> = r.store.list().unwrap().into_iter().map(|b| b.id).collect();
    let mut want = vec![ids[0].clone()];
    want.extend_from_slice(&ids[ids.len() - KEEP..]);
    assert_eq!(kept, want);
    for gone in &ids[1..ids.len() - KEEP] {
        assert!(!r.store.copy_path(gone).exists());
    }
}

/// Fable #1: an undo's own backup never prunes the backup it puts back.
#[test]
fn undo_of_an_old_backup_survives_its_own_prune() {
    let r = rig();
    let mut ids = Vec::new();
    for i in 0..=KEEP {
        std::fs::write(&r.file, format!("{{\"b\": {i}}}")).unwrap();
        ids.push(
            batonly_writes(&r, &format!("{{\"b\": {i}, \"rh\": 1}}"))
                .unwrap()
                .id,
        );
    }
    assert_eq!(r.store.list().unwrap().len(), KEEP + 1);
    r.store.undo(&ids[1], false).unwrap();
    assert_eq!(std::fs::read_to_string(&r.file).unwrap(), "{\"b\": 1}");
    // And the backup put back is still there to undo to again.
    assert!(r.store.get(&ids[1]).is_ok());
}

/// Fable #2: a value below a secret-named key is hidden even when the
/// leaf's own name says nothing; so is a URL with a password.
#[test]
fn a_secret_below_a_secret_key_or_in_a_url_is_never_shown() {
    let was = serde_json::json!({
        "secrets": {"github": "ghp_a"},
        "auth": {"profiles": {"x": {"value": "v1"}}},
        "hooks": {"url": "https://u:pw-1@example.com/x", "plain": "https://example.com/a"},
        "list": ["Bearer abc"]
    });
    let now = serde_json::json!({
        "secrets": {"github": "ghp_b"},
        "auth": {"profiles": {"x": {"value": "v2"}}},
        "hooks": {"url": "https://u:pw-2@example.com/x", "plain": "https://example.com/b"},
        "list": ["Bearer def"]
    });
    let text: Vec<String> = changes(&was, &now)
        .iter()
        .map(ToString::to_string)
        .collect();
    let all = text.join("\n");
    for secret in ["ghp_", "v1", "v2", "pw-1", "pw-2", "abc", "def"] {
        assert!(!all.contains(secret), "{secret} in {all}");
    }
    assert!(
        all.contains(r#"~ hooks.plain: "https://example.com/a" -> "https://example.com/b""#),
        "{all}"
    );
    assert!(
        all.contains("~ secrets.github: <hidden> -> <hidden>"),
        "{all}"
    );
}

/// Fable #3 and #4: a record that cannot be read, or that names another
/// backup, is skipped: it neither stops the connector's writes nor is used.
#[test]
fn a_bad_record_is_skipped_and_never_trusted() {
    let r = rig();
    std::fs::write(&r.file, "{}").unwrap();
    let b = batonly_writes(&r, r#"{"rh": 1}"#).unwrap();
    std::fs::write(r.store.meta_path("1-0000"), "not json").unwrap();
    let mut forged = b.clone();
    forged.id = "../../elsewhere".into();
    std::fs::write(
        r.store.meta_path("2-0000"),
        serde_json::to_vec(&forged).unwrap(),
    )
    .unwrap();
    let ids: Vec<_> = r.store.list().unwrap().into_iter().map(|b| b.id).collect();
    assert_eq!(ids, std::slice::from_ref(&b.id));
    assert!(r.store.get("2-0000").is_err());
    // The connector can still write.
    std::fs::write(&r.file, r#"{"rh": 1, "b": 1}"#).unwrap();
    assert!(batonly_writes(&r, r#"{"rh": 2, "b": 1}"#).is_some());
}

/// Fable #5: an undo writes through a symlinked config, keeping the link.
#[cfg(unix)]
#[test]
fn undo_keeps_a_symlinked_config_a_link() {
    let r = rig();
    let real = r.file.with_file_name("real.json");
    std::fs::write(&real, "{}").unwrap();
    std::os::unix::fs::symlink(&real, &r.file).unwrap();
    let b = r.store.take(&r.file, "share").unwrap().unwrap();
    std::fs::write(&real, r#"{"rh": 1}"#).unwrap();
    r.store.written(&b).unwrap();
    r.store.undo(&b.id, false).unwrap();
    assert!(
        std::fs::symlink_metadata(&r.file)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(std::fs::read_to_string(&real).unwrap(), "{}");
}

/// Leftovers of a crash (a temp file, a copy without its record) are
/// swept when the store is opened, once they are a minute old.
#[test]
fn leftovers_of_a_crash_are_swept() {
    let r = rig();
    let tmp = r.store.dir.join(".x.json.1-0000.batonly-tmp");
    let orphan = r.store.copy_path("1-0001");
    for p in [&tmp, &orphan] {
        std::fs::write(p, "tok").unwrap();
        let f = std::fs::File::options().write(true).open(p).unwrap();
        f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(120))
            .unwrap();
    }
    let fresh = r.store.copy_path("1-0002");
    std::fs::write(&fresh, "tok").unwrap();
    Store::open(&r.data).unwrap();
    assert!(!tmp.exists());
    assert!(!orphan.exists());
    assert!(fresh.exists(), "a copy being written now is left alone");
}

#[test]
fn ids_made_in_one_millisecond_still_sort_in_order() {
    let ids: Vec<String> = (0..50).map(|_| new_id()).collect();
    let mut sorted = ids.clone();
    sorted.sort();
    assert_eq!(ids, sorted);
}

/// Fable round 2, S2: credentials in other shapes are hidden too.
#[test]
fn credentials_in_urls_headers_and_flags_are_never_shown() {
    let was = serde_json::json!({});
    let now = serde_json::json!({
        "remote": "https://ghp_user_only@github.com/o/r.git",
        "callback": "https://example.com/cb?state=1&access_token=qs-secret",
        "headers": ["Authorization: Bearer hdr-secret", "X-Plain: yes"],
        "args": ["--model", "m1", "--api-token", "flag-secret", "--key=eq-secret"],
        "slackWebhook": "https://hooks.example.com/services/T/B/wh-secret",
        "plain": "https://example.com/docs?page=2"
    });
    let all: Vec<String> = changes(&was, &now)
        .iter()
        .map(ToString::to_string)
        .collect();
    let all = all.join("\n");
    for secret in [
        "ghp_user_only",
        "qs-secret",
        "hdr-secret",
        "flag-secret",
        "eq-secret",
        "wh-secret",
    ] {
        assert!(!all.contains(secret), "{secret} in {all}");
    }
    for shown in [
        "X-Plain: yes",
        "\"--model\",\"m1\"",
        "https://example.com/docs?page=2",
    ] {
        assert!(all.contains(shown), "{shown} missing from {all}");
    }
}

/// Fable round 2, S3: a bad record is set aside once, so its copy is
/// swept like any copy without a record, and it is not warned about again.
#[test]
fn a_bad_record_is_set_aside_once() {
    let r = rig();
    std::fs::write(r.store.meta_path("1-0000"), "not json").unwrap();
    std::fs::write(r.store.copy_path("1-0000"), "tok").unwrap();
    assert_eq!(r.store.list().unwrap(), []);
    assert!(!r.store.meta_path("1-0000").exists());
    assert!(r.store.dir.join("1-0000.meta.bad").exists());
    let f = std::fs::File::options()
        .write(true)
        .open(r.store.copy_path("1-0000"))
        .unwrap();
    f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(120))
        .unwrap();
    Store::open(&r.data).unwrap();
    // Kept: a damaged first backup must not be lost.
    assert!(r.store.copy_path("1-0000").exists());
}

/// Fable round 3, S-a: pairs, fragments, second URLs and command lines.
#[test]
fn secrets_in_pairs_fragments_and_command_lines_are_never_shown() {
    let now = serde_json::json!({
        "env": ["OPENAI_API_KEY=sk-env", "PATH=/usr/bin"],
        "headers": ["X-Api-Key: hk-secret", "Cookie: sid=ck-secret", "Authorization: token gh-secret"],
        "cb": "https://x.example/cb#access_token=frag-secret",
        "cmd": "git clone https://a.example/b && git push https://pt-secret@host.example/r",
        "db": "postgres://u:pa/ss-secret@host.example/db",
        "run": "agent --token tok-secret --verbose"
    });
    let all: Vec<String> = changes(&serde_json::json!({}), &now)
        .iter()
        .map(ToString::to_string)
        .collect();
    let all = all.join("\n");
    for secret in [
        "sk-env",
        "hk-secret",
        "ck-secret",
        "gh-secret",
        "frag-secret",
        "pt-secret",
        "ss-secret",
        "tok-secret",
    ] {
        assert!(!all.contains(secret), "{secret} in {all}");
    }
    assert!(all.contains("PATH=/usr/bin"), "{all}");
}

/// Fable round 3, M1 and S-b: a record that only failed to read is skipped,
/// never set aside, and a read-only listing changes nothing.
#[test]
fn only_a_record_that_will_never_parse_is_set_aside_and_never_by_a_listing() {
    let r = rig();
    std::fs::write(r.store.meta_path("1-0000"), "not json").unwrap();
    // A listing opened to read leaves it.
    let ro = Store::open_existing(&r.data).unwrap().unwrap();
    assert_eq!(ro.list().unwrap(), []);
    assert!(r.store.meta_path("1-0000").exists());
    // A record that cannot be read (here: a folder) is skipped, not set aside.
    std::fs::create_dir(r.store.meta_path("2-0000")).unwrap();
    assert_eq!(r.store.list().unwrap(), []);
    assert!(r.store.meta_path("2-0000").exists());
    assert!(!r.store.dir.join("2-0000.meta.bad").exists());
    // The connector's store sets the unparsable one aside.
    assert!(r.store.dir.join("1-0000.meta.bad").exists());
}

/// Fable round 4: every pair in a string, and a scheme glued to punctuation.
#[test]
fn every_named_value_and_a_glued_scheme_are_hidden() {
    let now = serde_json::json!({
        "conn": "Server=db;User Id=u;Password=cs-secret",
        "q": "a=1&token=amp-secret",
        "csv": "user=bob,password=csv-secret",
        "json": "{\"a\":1,\"token\":\"js-secret\"}",
        "h1": "X-Custom:Bearer glued-secret",
        "h2": "(Bearer paren-secret)",
        "ok": "host:8080 agent:main"
    });
    let all: Vec<String> = changes(&serde_json::json!({}), &now)
        .iter()
        .map(ToString::to_string)
        .collect();
    let all = all.join("\n");
    for secret in [
        "cs-secret",
        "amp-secret",
        "csv-secret",
        "js-secret",
        "glued-secret",
        "paren-secret",
    ] {
        assert!(!all.contains(secret), "{secret} in {all}");
    }
    assert!(all.contains("host:8080 agent:main"), "{all}");
}

/// Fable round 5: labels of several words, `Basic:`, `pass=`, escaped JSON,
/// and text that is not ASCII (no panic, nothing shown).
#[test]
fn labels_escaped_json_and_non_ascii_text_are_handled() {
    let now = serde_json::json!({
        "a": "Secret phrase: lbl-secret",
        "b": "api key (live) = sk-live-secret",
        "c": "Basic: b64-secret",
        "d": "user=bob;pass=pw-secret",
        "e": "[{\\\"id\\\":1,\\\"token\\\":\\\"esc-secret\\\"}]",
        "f": "密码=cjk-secret café: ok",
        "g": "café: au lait"
    });
    let all: Vec<String> = changes(&serde_json::json!({}), &now)
        .iter()
        .map(ToString::to_string)
        .collect();
    let all = all.join("\n");
    for secret in [
        "lbl-secret",
        "sk-live-secret",
        "b64-secret",
        "pw-secret",
        "esc-secret",
    ] {
        assert!(!all.contains(secret), "{secret} in {all}");
    }
    assert!(all.contains("café: au lait"), "{all}");
}

/// Fable round 6: a label of several words after another pair, closing
/// punctuation on a scheme word, and token counts left readable.
#[test]
fn later_labels_and_closed_schemes_are_hidden_and_token_counts_shown() {
    let now = serde_json::json!({
        "a": "user: bob, secret phrase: later-secret",
        "b": "line one\nsecret phrase: line-secret",
        "c": "(Bearer) paren-secret",
        "d": "Bearer; semi-secret",
        "models": {"m": {"maxTokens": 4096}}
    });
    let all: Vec<String> = changes(&serde_json::json!({}), &now)
        .iter()
        .map(ToString::to_string)
        .collect();
    let all = all.join("\n");
    for secret in ["later-secret", "line-secret", "paren-secret", "semi-secret"] {
        assert!(!all.contains(secret), "{secret} in {all}");
    }
    assert!(all.contains("\"maxTokens\":4096"), "{all}");
}

fn age(p: &Path) {
    let f = std::fs::File::options().write(true).open(p).unwrap();
    f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(120))
        .unwrap();
}

/// kimi3 K1: the first backup is recorded as first, so it is kept even
/// when a clock set back makes later backups sort before it.
#[test]
fn the_first_backup_is_kept_after_the_clock_is_set_back() {
    let r = rig();
    std::fs::write(&r.file, "{\"b\": -1}").unwrap();
    let first = batonly_writes(&r, "{\"b\": -1, \"rh\": 1}").unwrap();
    assert!(first.first);
    // Taken while the clock was ten years ahead.
    let mut ahead = r.store.get(&first.id).unwrap();
    ahead.taken_ms += 10 * 365 * 24 * 3600 * 1000;
    r.store.write_meta(&ahead).unwrap();
    let mut ids = Vec::new();
    for i in 0..KEEP + 5 {
        std::fs::write(&r.file, format!("{{\"b\": {i}}}")).unwrap();
        let b = batonly_writes(&r, &format!("{{\"b\": {i}, \"rh\": 1}}")).unwrap();
        assert!(!b.first);
        ids.push(b.id);
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    let kept: Vec<_> = r.store.list().unwrap().into_iter().map(|b| b.id).collect();
    assert!(kept.contains(&first.id), "{kept:?}");
    assert!(r.store.copy_path(&first.id).exists());
    assert_eq!(r.store.first(&r.file).unwrap().unwrap().id, first.id);
    for newest in &ids[ids.len() - KEEP..] {
        assert!(kept.contains(newest));
    }
    assert_eq!(kept.len(), KEEP + 1);
}

/// kimi3 K2: other kinds of backup record in `config-backups/` (the
/// `connector.toml` changes of ui-contract § 5.5) are never read, set
/// aside or swept as this store's.
#[test]
fn records_of_another_kind_beside_the_store_are_left_alone() {
    let r = rig();
    let parent = crate::daemon::connector_dir(&r.data).join("config-backups");
    let meta = parent.join("1-0001.meta.json");
    let copy = parent.join("1-0002.json");
    std::fs::write(&meta, "{\"kind\": \"toml-change\"}").unwrap();
    std::fs::write(&copy, "{}").unwrap();
    age(&copy);
    let _store = Store::open(&r.data).unwrap();
    std::fs::write(&r.file, "{}").unwrap();
    batonly_writes(&r, "{\"rh\": 1}").unwrap();
    assert_eq!(r.store.list().unwrap().len(), 1);
    assert!(meta.exists() && copy.exists());
    assert!(!parent.join("1-0001.meta.bad").exists());
}

/// kimi3 K7: a temp file an undo left next to the config when it crashed
/// is removed by the next undo; other files there are not.
#[test]
fn an_undo_removes_the_temp_files_an_earlier_undo_left() {
    let r = rig();
    std::fs::write(&r.file, "{\"mine\": 1}").unwrap();
    let b = batonly_writes(&r, "{\"mine\": 1, \"rh\": 2}").unwrap();
    let dir = r.file.parent().unwrap();
    let left = dir.join(".openclaw.json.1-0001.batonly-tmp");
    let fresh = dir.join(".openclaw.json.1-0002.batonly-tmp");
    let not_ours = dir.join(".openclaw.json.notes.batonly-tmp");
    let other_file = dir.join(".other.json.1-0003.batonly-tmp");
    for p in [&left, &fresh, &not_ours, &other_file] {
        std::fs::write(p, "tok").unwrap();
    }
    for p in [&left, &not_ours, &other_file] {
        age(p);
    }
    r.store.undo(&b.id, false).unwrap();
    assert!(!left.exists());
    assert!(fresh.exists(), "one being written now is left alone");
    assert!(not_ours.exists() && other_file.exists());
}

/// kimi3 K8: an undo to a file that did not exist removes a crashed undo's
/// temp file too.
#[test]
fn an_undo_to_an_absent_file_removes_the_temp_files_too() {
    let r = rig();
    let b = batonly_writes(&r, "{\"rh\": 1}").unwrap();
    assert!(b.before.is_none());
    let left = r
        .file
        .parent()
        .unwrap()
        .join(".openclaw.json.1-0001.batonly-tmp");
    std::fs::write(&left, "tok").unwrap();
    age(&left);
    r.store.undo(&b.id, false).unwrap();
    assert!(!r.file.exists());
    assert!(!left.exists());
}
