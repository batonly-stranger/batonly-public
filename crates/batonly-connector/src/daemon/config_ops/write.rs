//! `config.update` and `config.undo` (#387 PR H2; ui-contract.md § 5.5
//! *Config*): the executor's commands that write `connector.toml`.
//!
//! Both are queued, slow and [`crate::daemon::Confirm::Dialog`]: the
//! executor refuses them `not_confirmed` without `confirmed: true` before
//! anything here runs, and `lapsed` after 5 minutes in the queue.
//!
//! **`config.update {patch, preview_id}`.** Inside the command the file is
//! read again and the preview recomputed exactly as `config.diff` does
//! ([`super::diff`]); a `preview_id` that is not this file's and this
//! patch's is `preview_changed` and nothing is written. The patch is
//! checked as `config.diff` checks it (`config_key_refused`,
//! `config_secret_refused`, `config_invalid`), and the file with it applied
//! must load ([`crate::daemon::config::ConnectorConfig::parse`]).
//!
//! **`config.undo {backup_id}`.** `backup_id` is compared with the IDs of
//! [`super::backups::list`], never joined into a path (anything else is
//! `bad_request {member: "backup_id"}`). The reverse of the backup's diff
//! is applied to the file as it is now, as `config.update` applies a patch
//! (the same checks and refusals): only the keys whose value is still the
//! one that write set; a key changed by hand since stays as it is. A whole
//! file is never put back.
//!
//! **The write.** The file is edited in place (`toml_edit`: comments,
//! order and layout are kept; only the changed keys are touched), and the
//! result must read back as exactly the planned change. A backup of the
//! diff is written first ([`super::backups`]); then the new text goes to a
//! temp file (0600) in the file's own folder, the file is read once more
//! (a hand edit since the command read it is `preview_changed`, nothing
//! written), and the temp file is renamed over it. A failed write takes its
//! backup out again: `config_write_failed {path}`, `path` being
//! `connector/connector.toml` or `connector/config-backups` (relative to
//! the data folder; never a value of the file). A change whose current
//! value is shaped like a secret is `config_secret_refused` (a backup would
//! hold it).
//!
//! When the file is written and its backup cannot then be listed, the
//! result also has `backup_listed: false`: the backup is listed after the
//! next start ([`recover`]), if the file still holds what it set.
//!
//! The result is `{backup_id, restart_needed, live}`: `live` is empty (the
//! connector reads the file only when it starts, [`super::LIVE`]) and
//! `restart_needed` is true when any key changed. A patch that changes
//! nothing writes nothing: `backup_id` is `null`.

use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use super::backups::{self, Backup, Changed};
use super::{Change, File, OpError, code, file_hash, leaves, plan, read_file, secret_shaped};
use crate::daemon::{cmd_code, command_refusal};

/// `config.update`'s op.
pub(crate) const OP_UPDATE: &str = "config.update";
/// `config.undo`'s op.
pub(crate) const OP_UNDO: &str = "config.undo";

/// The file changed since the preview (errors.md § B command results).
const PREVIEW_CHANGED: &str = "preview_changed";

/// `config_write_failed`'s `path` for the file.
const FILE_PATH: &str = "connector/connector.toml";
/// `config_write_failed`'s `path` for the backups.
const BACKUPS_PATH: &str = "connector/config-backups";

/// What a write applies.
enum What<'a> {
    /// `config.update`: the patch and the preview it was shown as.
    Update {
        patch: &'a Value,
        preview_id: &'a str,
    },
    /// `config.undo`: the reverse of this backup.
    Undo(Backup),
}

fn bad_request(member: &str, error: &str) -> Value {
    command_refusal(cmd_code::BAD_REQUEST, error, json!({"member": member}))
}

fn refusal_of(e: OpError) -> Value {
    match e {
        OpError::Refused(v) => v,
        OpError::Store(detail) => {
            batonly_core::elog!("batonly-connector: config: {detail}");
            command_refusal(
                "store_error",
                "connector.toml or its backups could not be read",
                json!({}),
            )
        }
    }
}

fn write_failed(path: &str) -> Value {
    command_refusal(
        code::CONFIG_WRITE_FAILED,
        "the settings could not be written, so nothing was changed; the connector's log says why",
        json!({"path": path}),
    )
}

fn preview_changed() -> Value {
    command_refusal(
        PREVIEW_CHANGED,
        "connector.toml changed since the preview (edited by hand?), so nothing was written; look at the change again",
        json!({}),
    )
}

/// The command `op` with `body` (the executor's body: `op`, its members
/// and `confirmed`, already checked): its result, `ok: true` or a refusal.
/// Blocks (file I/O): the daemon runs it off the async threads.
pub(crate) fn command(data_dir: &Path, op: &str, body: &Value) -> Value {
    let what = match op {
        OP_UPDATE => {
            let Some(patch) = body.get("patch").filter(|p| p.is_object()) else {
                return bad_request("patch", "`config.update` needs `patch`, an object");
            };
            let Some(preview_id) = body.get("preview_id").and_then(Value::as_str) else {
                return bad_request(
                    "preview_id",
                    "`config.update` needs `preview_id`, from `config.diff` of the same patch",
                );
            };
            What::Update { patch, preview_id }
        }
        OP_UNDO => {
            let Some(id) = body.get("backup_id").and_then(Value::as_str) else {
                return bad_request("backup_id", "`config.undo` needs `backup_id`");
            };
            match backups::find(data_dir, id) {
                Ok(Some(b)) => What::Undo(b),
                Ok(None) => {
                    return bad_request("backup_id", "no such backup (`config.get` lists them)");
                }
                Err(e) => return refusal_of(OpError::Store(e)),
            }
        }
        _ => {
            return command_refusal(cmd_code::UNKNOWN_COMMAND, "unknown command", json!({}));
        }
    };
    apply(data_dir, &what).unwrap_or_else(|refused| refused)
}

/// Set dotted `key` in `v` to `to`, `null` included (a patch's "take it
/// out"), making tables on the way.
fn set_in(v: &mut Map<String, Value>, key: &str, to: Value) {
    match key.split_once('.') {
        None => {
            v.insert(key.to_owned(), to);
        }
        Some((first, rest)) => {
            let sub = v
                .entry(first.to_owned())
                .or_insert_with(|| Value::Object(Map::new()));
            if !sub.is_object() {
                *sub = Value::Object(Map::new());
            }
            if let Value::Object(m) = sub {
                set_in(m, rest, to);
            }
        }
    }
}

/// Refuse the undo of `b` when a backup made after it changed one of its
/// keys: putting `b`'s old value back could overwrite that later change
/// (the file holding `b`'s `to` again does not say nothing happened since).
fn newer_change(data_dir: &Path, b: &Backup) -> Result<(), Value> {
    // Pending ones too: their writes may be in the file.
    let all = backups::written(data_dir).map_err(|e| refusal_of(OpError::Store(e)))?;
    let newer = all.iter().skip_while(|o| o.id != b.id).skip(1);
    for o in newer {
        if let Some(c) = b
            .changes
            .iter()
            .find(|c| o.changes.iter().any(|n| n.key == c.key))
        {
            return Err(command_refusal(
                code::CONFIG_INVALID,
                "a later change touched this setting, so this one can't be undone; undo the later one first, or change the setting again",
                json!({"key": super::shown_key(&c.key), "problem": "newer_change"}),
            ));
        }
    }
    Ok(())
}

/// The patch that undoes `b` on the file as read: each key back to its
/// value before that write, only where the file still holds the value that
/// write set.
fn reverse(b: &Backup, f: &File) -> Value {
    let mut patch = Map::new();
    for c in &b.changes {
        if *super::at(&f.json, &c.key) == c.to {
            set_in(&mut patch, &c.key, c.from.clone());
        }
    }
    Value::Object(patch)
}

#[allow(clippy::too_many_lines)] // one write, in order
fn apply(data_dir: &Path, what: &What<'_>) -> Result<Value, Value> {
    let (leaves, f, reason) = match what {
        What::Update { patch, preview_id } => {
            // The patch's own checks first, as `config.diff` makes them.
            let leaves = leaves(patch).map_err(refusal_of)?;
            let f = read_file(data_dir).map_err(refusal_of)?;
            if super::preview_id(&f.hash, patch) != *preview_id {
                return Err(preview_changed());
            }
            (leaves, f, "update")
        }
        What::Undo(b) => {
            newer_change(data_dir, b)?;
            let f = read_file(data_dir).map_err(refusal_of)?;
            let patch = reverse(b, &f);
            (leaves(&patch).map_err(refusal_of)?, f, "undo")
        }
    };
    let p = plan(&f, &leaves).map_err(refusal_of)?;
    if p.changes.is_empty() {
        return Ok(json!({"ok": true, "backup_id": null, "restart_needed": false, "live": []}));
    }
    // A backup holds every old value: one shaped like a secret is not
    // written to it (nor changed by the app).
    if let Some(c) = p
        .changes
        .iter()
        .find(|c| c.from.as_str().is_some_and(secret_shaped))
    {
        return Err(command_refusal(
            code::CONFIG_SECRET_REFUSED,
            "this setting's value in connector.toml looks like a key or a token; change it by hand",
            json!({"key": c.key}),
        ));
    }
    let Some(text) = edited(&f.text, &p.changes).filter(|t| reads_as(t, &p.after)) else {
        let key = match p.changes.as_slice() {
            [one] => one.key.as_str(),
            _ => "(patch)",
        };
        return Err(command_refusal(
            code::CONFIG_INVALID,
            "connector.toml is laid out in a way the app can't change this setting in; change it by hand",
            json!({"key": key, "problem": "not_editable"}),
        ));
    };
    let id = backups::next_id(data_dir).map_err(|e| {
        batonly_core::elog!("batonly-connector: config {reason}: its backup failed: {e}");
        write_failed(BACKUPS_PATH)
    })?;
    let b = Backup {
        id,
        at: batonly_core::types::Timestamp::now().to_string(),
        changes: p
            .changes
            .iter()
            .map(|c| Changed {
                key: c.key.clone(),
                from: c.from.clone(),
                to: c.to.clone(),
            })
            .collect(),
    };
    // Not listed until the file is written: a start after a crash in
    // between settles it ([`recover`]).
    if let Err(e) = backups::save_pending(data_dir, &b) {
        batonly_core::elog!("batonly-connector: config {reason}: its backup failed: {e}");
        return Err(write_failed(BACKUPS_PATH));
    }
    match write_file(&crate::daemon::config_path(data_dir), &text, &f.hash) {
        Ok(()) => {}
        Err(WriteError::Changed) => {
            backups::remove_pending(data_dir, &b.id);
            return Err(preview_changed());
        }
        Err(WriteError::OpenLink) => {
            backups::remove_pending(data_dir, &b.id);
            return Err(command_refusal(
                code::CONFIG_INVALID,
                "connector.toml is a link into a folder that others can open, so the app won't write there; change the file by hand, or make the folder yours only",
                json!({"problem": "link_not_private"}),
            ));
        }
        Err(WriteError::Io(e)) => {
            backups::remove_pending(data_dir, &b.id);
            batonly_core::elog!("batonly-connector: config {reason}: writing connector.toml: {e}");
            return Err(write_failed(FILE_PATH));
        }
    }
    // The file is written either way; a backup not committed here is
    // committed by the next start, and the answer says so.
    let committed = backups::commit(data_dir, &b.id);
    if let Err(e) = &committed {
        batonly_core::elog!(
            "batonly-connector: config {reason}: its backup is not listed yet: {e}"
        );
    }
    backups::prune(data_dir);
    let (live, restart_needed) = super::live_of(&p.changes);
    let mut v = json!({
        "ok": true,
        "backup_id": b.id,
        "restart_needed": restart_needed,
        "live": live,
    });
    if committed.is_err() {
        v["backup_listed"] = json!(false);
    }
    Ok(v)
}

/// What [`set_hermes_bin`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HermesBinWrite {
    /// Written.
    Written,
    /// The file already named this program: nothing written.
    Unchanged,
}

/// Why [`set_hermes_bin`] wrote nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HermesBinError {
    /// `connector.toml` is missing or does not load.
    Unreadable,
    /// It is not a Hermes setup.
    NotHermes,
    /// The path can't be written as a setting (not absolute, not UTF-8,
    /// a control character), or the file's layout does not allow the edit.
    NotEditable,
    /// The file changed between the read and the write (nothing written).
    Changed,
    /// The file is a link into a folder others can open.
    LinkNotPrivate,
    /// The file could not be written (nothing changed).
    Failed,
}

/// The key [`set_hermes_bin`] sets.
const HERMES_BIN_KEY: &str = "runtime.hermes_bin";

/// Set `[runtime] hermes_bin` of the connector in `data_dir` to `bin` (#1342:
/// the Hermes program the person chose in the app). The only key the app
/// writes that names a program: not one of [`super::WRITABLE`], so
/// `config.update` still refuses it; the caller has checked the program
/// (`program_trust` as a new program, and its version) before. The write is
/// `config.update`'s: the key changed in place (every other line, comment
/// and key kept), the result read back as exactly that change and loaded as
/// the connector loads it, an owner-only temporary file synced, the file
/// read once more and its hash compared (a change meanwhile: nothing
/// written), the rename, the folder synced; a temporary file a crash left
/// is removed at the next start ([`recover`]). No backup entry:
/// `config.undo` may not set a program (it is not one of
/// [`super::WRITABLE`]), so going back is choosing again, checked again.
/// The connector reads it at its next start.
///
/// # Errors
///
/// [`HermesBinError`]; nothing is written then.
pub fn set_hermes_bin(data_dir: &Path, bin: &Path) -> Result<HermesBinWrite, HermesBinError> {
    let to = bin
        .to_str()
        .filter(|s| bin.is_absolute() && !s.chars().any(char::is_control))
        .ok_or(HermesBinError::NotEditable)?;
    let f = read_file(data_dir).map_err(|_| HermesBinError::Unreadable)?;
    let cfg = crate::daemon::config::ConnectorConfig::parse(&f.text)
        .map_err(|_| HermesBinError::Unreadable)?;
    if !matches!(
        cfg.runtime,
        crate::daemon::config::RuntimeConfig::Hermes { .. }
    ) {
        return Err(HermesBinError::NotHermes);
    }
    let from = super::at(&f.json, HERMES_BIN_KEY).clone();
    let to = Value::String(to.to_owned());
    if from == to {
        return Ok(HermesBinWrite::Unchanged);
    }
    let change = Change {
        key: HERMES_BIN_KEY.to_owned(),
        from,
        to: to.clone(),
    };
    let mut after = f.json.clone();
    super::put(&mut after, HERMES_BIN_KEY, &to);
    let text = edited(&f.text, std::slice::from_ref(&change))
        .filter(|t| reads_as(t, &after))
        .filter(|t| {
            crate::daemon::config::ConnectorConfig::parse(t).is_ok_and(|c| {
                matches!(
                    c.runtime,
                    crate::daemon::config::RuntimeConfig::Hermes { hermes_bin: Some(ref b), .. }
                        if b == bin
                )
            })
        })
        .ok_or(HermesBinError::NotEditable)?;
    match write_file(&crate::daemon::config_path(data_dir), &text, &f.hash) {
        Ok(()) => {}
        Err(e) => {
            return Err(match e {
                WriteError::Changed => HermesBinError::Changed,
                WriteError::OpenLink => HermesBinError::LinkNotPrivate,
                WriteError::Io(e) => {
                    batonly_core::elog!(
                        "batonly-connector: config hermes_bin: writing connector.toml: {e}"
                    );
                    HermesBinError::Failed
                }
            });
        }
    }
    Ok(HermesBinWrite::Written)
}

/// What [`set_lookups`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupsWrite {
    /// Written.
    Written,
    /// The agent's lookups were already so: nothing written.
    Unchanged,
}

/// Why [`set_lookups`] wrote nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupsError {
    /// `connector.toml` is missing or does not load.
    Unreadable,
    /// No `[[agents]]` entry has this ID (or more than one has).
    NoSuchAgent,
    /// The file's layout does not allow the edit (an inline `agents`
    /// array, say).
    NotEditable,
    /// The file changed between the read and the write (nothing written).
    Changed,
    /// The file is a link into a folder others can open.
    LinkNotPrivate,
    /// The file could not be written (nothing changed).
    Failed,
}

/// Set `[[agents]] lookups` of agent `agent` in the connector of
/// `data_dir` (C27, `sharing.lookups_on` and `sharing.lookups_off`): `true`
/// when `on`, and the key taken out when not (its default is off). Not
/// one of [`super::WRITABLE`] (`config.update` refuses the agents), so
/// only these two ops write it. The write is [`set_hermes_bin`]'s: the key
/// changed in place, every other line, comment and key kept, the result
/// read back as exactly that change and loaded as the connector loads it,
/// the file's hash compared before the rename. No backup entry: going back
/// is the other op. The connector reads it at its next start, which the
/// skills watch makes at a quiet moment
/// ([`crate::daemon::owner_skills_ops`]).
///
/// # Errors
///
/// [`LookupsError`]; nothing is written then.
pub fn set_lookups(data_dir: &Path, agent: &str, on: bool) -> Result<LookupsWrite, LookupsError> {
    let f = read_file(data_dir).map_err(|_| LookupsError::Unreadable)?;
    let cfg = crate::daemon::config::ConnectorConfig::parse(&f.text)
        .map_err(|_| LookupsError::Unreadable)?;
    if cfg.agents.iter().filter(|a| a.id == agent).count() != 1 {
        return Err(LookupsError::NoSuchAgent);
    }
    if cfg.lookups_on(agent) == on {
        return Ok(LookupsWrite::Unchanged);
    }
    let mut after = f.json.clone();
    let entry = after
        .get_mut("agents")
        .and_then(Value::as_array_mut)
        .and_then(|a| {
            a.iter_mut()
                .find(|t| t.get("id").and_then(Value::as_str) == Some(agent))
        })
        .and_then(Value::as_object_mut)
        .ok_or(LookupsError::NotEditable)?;
    if on {
        entry.insert("lookups".to_owned(), Value::Bool(true));
    } else {
        entry.remove("lookups");
    }
    let text = lookups_edited(&f.text, agent, on)
        .filter(|t| reads_as(t, &after))
        .filter(|t| {
            crate::daemon::config::ConnectorConfig::parse(t)
                .is_ok_and(|c| c.lookups_on(agent) == on)
        })
        .ok_or(LookupsError::NotEditable)?;
    match write_file(&crate::daemon::config_path(data_dir), &text, &f.hash) {
        Ok(()) => Ok(LookupsWrite::Written),
        Err(WriteError::Changed) => Err(LookupsError::Changed),
        Err(WriteError::OpenLink) => Err(LookupsError::LinkNotPrivate),
        Err(WriteError::Io(e)) => {
            batonly_core::elog!("batonly-connector: lookups: writing connector.toml: {e}");
            Err(LookupsError::Failed)
        }
    }
}

/// `text` with agent `agent`'s `lookups` set (`on`) or taken out, in
/// place. `None`: the file's layout does not allow it.
fn lookups_edited(text: &str, agent: &str, on: bool) -> Option<String> {
    let mut doc: toml_edit::DocumentMut = text.parse().ok()?;
    let agents = doc.get_mut("agents")?.as_array_of_tables_mut()?;
    let t = agents
        .iter_mut()
        .find(|t| t.get("id").and_then(toml_edit::Item::as_str) == Some(agent))?;
    if on {
        match t.get_mut("lookups") {
            Some(item) => {
                let mut new = toml_edit::Value::from(true);
                if let Some(old) = item.as_value() {
                    *new.decor_mut() = old.decor().clone();
                }
                *item = toml_edit::Item::Value(new);
            }
            None => {
                t.insert("lookups", toml_edit::value(true));
            }
        }
    } else {
        t.remove("lookups");
    }
    Some(doc.to_string())
}

/// A writable key's JSON value as a TOML value (`None`: none fits).
fn toml_value(v: &Value) -> Option<toml_edit::Value> {
    match v {
        Value::Bool(b) => Some((*b).into()),
        Value::Number(n) => n.as_i64().map(Into::into),
        Value::String(s) => Some(s.as_str().into()),
        _ => None,
    }
}

/// `text` with `changes` made in place: every other line, comment and key
/// as it was. `None`: the file's layout does not allow it.
fn edited(text: &str, changes: &[Change]) -> Option<String> {
    let mut doc: toml_edit::DocumentMut = text.parse().ok()?;
    for c in changes {
        let parts: Vec<&str> = c.key.split('.').collect();
        let (last, tables) = parts.split_last()?;
        let mut t: &mut dyn toml_edit::TableLike = doc.as_table_mut();
        let mut absent = false;
        for name in tables {
            if t.get(name).is_none() {
                if c.to.is_null() {
                    // Nothing to take out.
                    absent = true;
                    break;
                }
                t.insert(name, toml_edit::Item::Table(toml_edit::Table::new()));
            }
            t = t.get_mut(name)?.as_table_like_mut()?;
        }
        if absent {
            continue;
        }
        if c.to.is_null() {
            t.remove(last);
            continue;
        }
        let mut new = toml_value(&c.to)?;
        match t.get_mut(last) {
            Some(item) => {
                // The value's own comment and spacing stay.
                if let Some(old) = item.as_value() {
                    *new.decor_mut() = old.decor().clone();
                }
                *item = toml_edit::Item::Value(new);
            }
            None => {
                t.insert(last, toml_edit::Item::Value(new));
            }
        }
    }
    Some(doc.to_string())
}

/// What [`set_friends_key`] wrote: the file before and after, so the caller
/// can put it back ([`put_back_friends_key`]) when the key file's own write
/// fails after it. Neither text holds a key: the key is in its own file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FriendsKeyWritten {
    before: String,
    after: String,
}

/// Why [`set_friends_key`] wrote nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FriendsKeyError {
    /// `connector.toml` is missing or does not load.
    Unreadable,
    /// It is not a Hermes setup with a `[runtime.model]`.
    NotHermes,
    /// `[runtime.model]` is not OpenRouter's: friends' cards are served only
    /// through OpenRouter (C16).
    NotOpenRouter,
    /// The path can't be written as a setting, or the file's layout does not
    /// allow the edit.
    NotEditable,
    /// The file changed while it was being written: nothing written.
    Changed,
    /// The file is a link into a folder others can open.
    LinkNotPrivate,
    /// The file could not be written (nothing changed).
    Failed,
    /// An OpenClaw setup where copies can't be switched on: on Windows
    /// (`per_requester_windows_acl`, #668). C16 part 3.
    NoCopies,
}

/// The keys [`set_friends_key`] sets, under `[runtime.model]`.
const FRIENDS_MODEL_KEY: &str = "runtime.model.model";
const FRIENDS_ON_KEY: &str = "runtime.model.friends";
const FRIENDS_KEY_FILE_KEY: &str = "runtime.model.api_key_file";

/// The app's AI key box (C16 part 2): set a Hermes connector's
/// `[runtime.model]` to pay for friends' cards with the key in `key_file`:
/// `friends = true`, `api_key_file` naming the file, and `model` one of
/// [`batonly_proxy::friends::FRIENDS_MODELS`] (the first, unless it is one
/// already). A setup naming another key file (set by hand) is refused. The start check picks the model for the owner's region (part 1,
/// [`crate::owner_region`]); nothing here reads or writes a region. Only
/// for `provider = "openrouter"`. The write is [`set_hermes_bin`]'s (in
/// place, every other line kept, read back as exactly the change and loaded
/// as the connector loads it, the hash compared before the rename). No
/// backup entry: the caller puts the file back itself when the key file's
/// write fails after this one. `Ok(None)`: already so, nothing written.
///
/// # Errors
///
/// [`FriendsKeyError`]; nothing is written then.
pub fn set_friends_key(
    data_dir: &Path,
    key_file: &Path,
) -> Result<Option<FriendsKeyWritten>, FriendsKeyError> {
    let path = key_file
        .to_str()
        .filter(|s| key_file.is_absolute() && !s.chars().any(char::is_control))
        .ok_or(FriendsKeyError::NotEditable)?;
    let f = read_file(data_dir).map_err(|_| FriendsKeyError::Unreadable)?;
    let cfg = crate::daemon::config::ConnectorConfig::parse(&f.text)
        .map_err(|_| FriendsKeyError::Unreadable)?;
    let crate::daemon::config::RuntimeConfig::Hermes { model: Some(m), .. } = &cfg.runtime else {
        return Err(FriendsKeyError::NotHermes);
    };
    if m.provider != "openrouter" {
        return Err(FriendsKeyError::NotOpenRouter);
    }
    // A key file of the owner's own, set by hand, is not replaced.
    if m.api_key_file.as_deref().is_some_and(|f| f != key_file) {
        return Err(FriendsKeyError::NotEditable);
    }
    let friends_models = batonly_proxy::friends::FRIENDS_MODELS;
    let model = if friends_models.contains(&m.model.as_str()) {
        m.model.as_str()
    } else {
        friends_models[0]
    };
    let wanted = [
        (FRIENDS_MODEL_KEY, Value::String(model.to_owned())),
        (FRIENDS_ON_KEY, Value::Bool(true)),
        (FRIENDS_KEY_FILE_KEY, Value::String(path.to_owned())),
    ];
    let mut after = f.json.clone();
    let mut changes = Vec::new();
    for (key, to) in wanted {
        let from = super::at(&f.json, key).clone();
        if from != to {
            super::put(&mut after, key, &to);
            changes.push(Change {
                key: key.to_owned(),
                from,
                to,
            });
        }
    }
    if changes.is_empty() {
        return Ok(None);
    }
    let text = edited(&f.text, &changes)
        .filter(|t| reads_as(t, &after))
        .filter(|t| {
            crate::daemon::config::ConnectorConfig::parse(t).is_ok_and(|c| {
                matches!(
                    &c.runtime,
                    crate::daemon::config::RuntimeConfig::Hermes { model: Some(m2), .. }
                        if m2.friends
                            && m2.api_key_file.as_deref() == Some(key_file)
                            && friends_models.contains(&m2.model.as_str())
                )
            })
        })
        .ok_or(FriendsKeyError::NotEditable)?;
    write_file(&crate::daemon::config_path(data_dir), &text, &f.hash).map_err(|e| match e {
        WriteError::Changed => FriendsKeyError::Changed,
        WriteError::OpenLink => FriendsKeyError::LinkNotPrivate,
        WriteError::Io(e) => {
            batonly_core::elog!(
                "batonly-connector: config friends key: writing connector.toml: {e}"
            );
            FriendsKeyError::Failed
        }
    })?;
    Ok(Some(FriendsKeyWritten {
        before: f.text,
        after: text,
    }))
}

/// The isolation [`set_friends_copies`] gives every `[[agents]]` table.
const PER_REQUESTER: &str = "per_requester";

/// The app's AI key box for an OpenClaw setup (C16 part 3, #1417): switch
/// its copies on, paid with the key in `key_file`. Every `[[agents]]` table
/// gets `isolation = "per_requester"` (an OpenClaw connector serves one
/// kind of agent), and `[runtime.model]` is OpenRouter's with `friends =
/// true`, `api_key_file` naming the file and `model` one of
/// [`batonly_proxy::friends::FRIENDS_MODELS`] (the first, unless it is one
/// already): each friend's copy calls it through the Mode 1 proxy. At the
/// next start the connector makes a copy for every friend who has none
/// (`Copies::move_from_shared`). Refused (nothing written) on Windows
/// ([`FriendsKeyError::NoCopies`]), and for a setup edited by hand into a
/// shape the app does not change: `[mode2]`, `[sharing]
/// multiple_requesters`, a `[runtime.model]` that is not OpenRouter's or
/// names another key file, or a result that would not load
/// ([`FriendsKeyError::NotEditable`], [`FriendsKeyError::NotOpenRouter`]).
/// The write is [`set_friends_key`]'s. `Ok(None)`: already so.
///
/// # Errors
///
/// [`FriendsKeyError`]; nothing is written then.
pub fn set_friends_copies(
    data_dir: &Path,
    key_file: &Path,
) -> Result<Option<FriendsKeyWritten>, FriendsKeyError> {
    if cfg!(windows) {
        return Err(FriendsKeyError::NoCopies);
    }
    let path = key_file
        .to_str()
        .filter(|s| key_file.is_absolute() && !s.chars().any(char::is_control))
        .ok_or(FriendsKeyError::NotEditable)?;
    let f = read_file(data_dir).map_err(|_| FriendsKeyError::Unreadable)?;
    let cfg = crate::daemon::config::ConnectorConfig::parse(&f.text)
        .map_err(|_| FriendsKeyError::Unreadable)?;
    let crate::daemon::config::RuntimeConfig::Openclaw { model, .. } = &cfg.runtime else {
        return Err(FriendsKeyError::NotHermes);
    };
    if cfg.mode2.is_some() || cfg.sharing.multiple_requesters {
        return Err(FriendsKeyError::NotEditable);
    }
    if let Some(m) = model {
        if m.provider != "openrouter" {
            return Err(FriendsKeyError::NotOpenRouter);
        }
        if m.api_key_file.as_deref().is_some_and(|f| f != key_file) {
            return Err(FriendsKeyError::NotEditable);
        }
    }
    let friends_models = batonly_proxy::friends::FRIENDS_MODELS;
    let model_now = model.as_ref().map(|m| m.model.as_str());
    let chosen = model_now
        .filter(|m| friends_models.contains(m))
        .unwrap_or(friends_models[0]);
    let wanted = [
        (
            "runtime.model.provider",
            Value::String("openrouter".to_owned()),
        ),
        (FRIENDS_MODEL_KEY, Value::String(chosen.to_owned())),
        (FRIENDS_ON_KEY, Value::Bool(true)),
        (FRIENDS_KEY_FILE_KEY, Value::String(path.to_owned())),
    ];
    let mut after = f.json.clone();
    let mut changes = Vec::new();
    for (key, to) in wanted {
        let from = super::at(&f.json, key).clone();
        if from != to {
            super::put(&mut after, key, &to);
            changes.push(Change {
                key: key.to_owned(),
                from,
                to,
            });
        }
    }
    let mut isolation_changed = false;
    if let Some(agents) = after.get_mut("agents").and_then(Value::as_array_mut) {
        for a in agents {
            if a.get("isolation").and_then(Value::as_str) != Some(PER_REQUESTER)
                && let Some(t) = a.as_object_mut()
            {
                t.insert("isolation".to_owned(), json!(PER_REQUESTER));
                isolation_changed = true;
            }
        }
    }
    if changes.is_empty() && !isolation_changed {
        return Ok(None);
    }
    let text = edited(&f.text, &changes)
        .and_then(|t| with_isolation(&t, PER_REQUESTER))
        .filter(|t| reads_as(t, &after))
        .filter(|t| {
            crate::daemon::config::ConnectorConfig::parse(t).is_ok_and(|c| {
                c.per_requester_agents().len() == c.agents.len()
                    && matches!(
                        &c.runtime,
                        crate::daemon::config::RuntimeConfig::Openclaw { model: Some(m2), .. }
                            if m2.friends
                                && m2.provider == "openrouter"
                                && m2.api_key_file.as_deref() == Some(key_file)
                                && friends_models.contains(&m2.model.as_str())
                    )
            })
        })
        .ok_or(FriendsKeyError::NotEditable)?;
    write_file(&crate::daemon::config_path(data_dir), &text, &f.hash).map_err(|e| match e {
        WriteError::Changed => FriendsKeyError::Changed,
        WriteError::OpenLink => FriendsKeyError::LinkNotPrivate,
        WriteError::Io(e) => {
            batonly_core::elog!(
                "batonly-connector: config friends copies: writing connector.toml: {e}"
            );
            FriendsKeyError::Failed
        }
    })?;
    Ok(Some(FriendsKeyWritten {
        before: f.text,
        after: text,
    }))
}

/// `text` with `isolation = <to>` in every `[[agents]]` table, every other
/// line as it was. `None`: no `[[agents]]` array of tables to edit.
fn with_isolation(text: &str, to: &str) -> Option<String> {
    let mut doc: toml_edit::DocumentMut = text.parse().ok()?;
    let agents = doc.get_mut("agents")?.as_array_of_tables_mut()?;
    for t in agents.iter_mut() {
        let mut new: toml_edit::Value = to.into();
        if let Some(old) = t.get("isolation").and_then(toml_edit::Item::as_value) {
            *new.decor_mut() = old.decor().clone();
        }
        t.insert("isolation", toml_edit::Item::Value(new));
    }
    Some(doc.to_string())
}

/// Put `connector.toml` back as it was before [`set_friends_key`] wrote
/// `w`, if it is still what that wrote (a change meanwhile is kept).
///
/// # Errors
///
/// The file is no longer what was written, or could not be written.
pub fn put_back_friends_key(data_dir: &Path, w: &FriendsKeyWritten) -> Result<(), FriendsKeyError> {
    write_file(
        &crate::daemon::config_path(data_dir),
        &w.before,
        &super::file_hash(w.after.as_bytes()),
    )
    .map_err(|e| match e {
        WriteError::Changed => FriendsKeyError::Changed,
        WriteError::OpenLink => FriendsKeyError::LinkNotPrivate,
        WriteError::Io(_) => FriendsKeyError::Failed,
    })
}

/// Whether `text` reads as `after` (the file as JSON with the change) and
/// loads as the connector loads it: the edit made exactly the change.
fn reads_as(text: &str, after: &Value) -> bool {
    let Ok(table) = text.parse::<toml::Table>() else {
        return false;
    };
    serde_json::to_value(&table).is_ok_and(|v| v == *after)
        && crate::daemon::config::ConnectorConfig::parse(text).is_ok()
}

enum WriteError {
    /// The file is not the one the command read.
    Changed,
    /// The file is a link into a folder that is not owner-only
    /// ([`private_target`]).
    OpenLink,
    Io(std::io::Error),
}

/// Write `text` over `path` (the file a link points to, when it is one):
/// an owner-only temp file in the same folder, synced, then, if the file
/// still hashes to `expect`, renamed over it.
fn write_file(path: &Path, text: &str, expect: &str) -> Result<(), WriteError> {
    use std::io::Write as _;
    let target: PathBuf = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned());
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let link = std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink());
    if link && !target.parent().is_some_and(private_target) {
        return Err(WriteError::OpenLink);
    }
    let tmp = target.with_file_name(format!(".{name}.{}.batonly-tmp", backups::new_id()));
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let result = o
        .open(&tmp)
        .and_then(|mut f| {
            f.write_all(text.as_bytes())?;
            f.sync_all()
        })
        .map_err(WriteError::Io)
        .and_then(|()| {
            #[cfg(test)]
            tests::before_rename();
            let now = std::fs::read(&target).map_err(WriteError::Io)?;
            if file_hash(&now) == expect {
                Ok(())
            } else {
                Err(WriteError::Changed)
            }
        })
        .and_then(|()| std::fs::rename(&tmp, &target).map_err(WriteError::Io));
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    // The rename itself made durable (Unix; a folder can't be opened so on
    // Windows), as the app's own key write does (#1342).
    #[cfg(unix)]
    if result.is_ok()
        && let Some(dir) = target.parent()
        && let Ok(d) = std::fs::File::open(dir)
    {
        let _ = d.sync_all();
    }
    result
}

/// Whether a linked `connector.toml` may be written in `folder`: it is this
/// user's and nobody else can open it (no group or other permission bits).
#[cfg(unix)]
#[allow(clippy::verbose_bit_mask)] // permission bits read best as a mask
fn private_target(folder: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata(folder).is_ok_and(|m| {
        m.is_dir() && m.uid() == rustix::process::geteuid().as_raw() && m.mode() & 0o077 == 0
    })
}

/// On Windows the folder's access list is not read, so a linked
/// `connector.toml` is never written by the app.
#[cfg(not(unix))]
fn private_target(_folder: &Path) -> bool {
    false
}

/// At the connector's start, under its lock (no write can be running): settle
/// what a write that was cut off left. A pending backup whose every key holds
/// what that write set is committed (the file was renamed into place); any
/// other is removed. Temp files of the writer, next to `connector.toml` (its
/// target, when it is a link) and in the backups' folder, are removed. Best
/// effort; a file that does not load leaves the pending backups for a later
/// start.
pub(crate) fn recover(data_dir: &Path) {
    let path = crate::daemon::config_path(data_dir);
    let target = std::fs::canonicalize(&path).unwrap_or(path);
    if let (Some(folder), Some(name)) = (target.parent(), target.file_name()) {
        backups::sweep_temps(folder, &format!(".{}.", name.to_string_lossy()));
    }
    let pending = backups::pending(data_dir);
    if !pending.is_empty() {
        match read_file(data_dir) {
            Ok(f) => {
                for b in pending {
                    if b.changes
                        .iter()
                        .all(|c| *super::at(&f.json, &c.key) == c.to)
                    {
                        if let Err(e) = backups::commit(data_dir, &b.id) {
                            batonly_core::elog!("batonly-connector: config backup {}: {e}", b.id);
                        }
                    } else {
                        backups::remove_pending(data_dir, &b.id);
                    }
                }
                backups::prune(data_dir);
            }
            Err(_) => batonly_core::elog!(
                "batonly-connector: config backups left pending: connector.toml does not load"
            ),
        }
    }
}

#[cfg(test)]
mod friends_copies_tests;
#[cfg(test)]
mod tests;
