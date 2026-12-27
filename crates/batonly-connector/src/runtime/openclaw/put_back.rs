//! Putting back what sharing changed on B's own OpenClaw agents, when
//! sharing stops (C61; Sam, 12 Dec: "Say it once, and put them back when I
//! stop sharing").
//!
//! Sharing changes two kinds of things in B's `openclaw.json`:
//!
//! - **Four switches** the connector writes at every start (Bob's list of
//!   13 Dec): memory dreaming off, the `deep-research` plugin off, the
//!   `session-memory` hook off (session memory) and `tools.agentToAgent.allow`
//!   (part of what agents can ask of each other). Before the first write of
//!   a sharing period, the connector notes what each one was
//!   ([`note_switches`], [`SWITCHES_FILE`]); later writes in the same period
//!   only update what was written, never what it was.
//! - **Settings removed at the owner's yes** (#1516): `tools.profile`,
//!   `skills.install` and a Codex entry (`lockdown::OPENCLAW_REMOVABLE_SETTINGS`), with the values they had, in
//!   [`super::onboard_defaults::RECORD_FILE`]. That record is read, never
//!   the backup file.
//!
//! [`put_back`] writes back exactly those, with the values they had, and
//! nothing else, in one `openclaw config patch` (OpenClaw's own command,
//! backed up first like every connector write). The whole file is never put
//! back: B may have changed other settings while sharing (Dee). A switch
//! that is no longer what Batonly wrote, or a removed setting that is there
//! again, was changed by B's hand: it is left as it is now.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::OpenClawControl;
use super::onboard_defaults::{self, Removal, at};

/// The record of the four switches' values before sharing, in the
/// connector's folder. Owner-only. Its presence marks a sharing period:
/// it is made at the first write and deleted when everything is put back.
pub const SWITCHES_FILE: &str = "openclaw-sharing-switches.json";

/// The dotted names of the four switches (Bob's list of 13 Dec), in the
/// order the sentence names them.
pub const SWITCH_NAMES: [&str; 4] = [
    "plugins.entries.memory-core.config.dreaming",
    "hooks.internal.entries.session-memory",
    "plugins.entries.deep-research",
    "tools.agentToAgent.allow",
];

/// [`SWITCHES_FILE`]'s content.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Switches {
    pub version: u32,
    /// The `openclaw.json` the switches were written to.
    pub config_path: PathBuf,
    /// Each switch sharing changed (one it found already as written is not
    /// listed: nothing to put back).
    pub switches: Vec<Switch>,
}

/// One switch: what it was before sharing, and what Batonly wrote last.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Switch {
    /// Its dotted name ([`SWITCH_NAMES`]).
    pub name: String,
    /// Its value before sharing; `None` when it was not there.
    #[serde(default)]
    pub was: Option<Value>,
    /// What Batonly wrote there last.
    pub set: Value,
    /// When it was not there: the shallowest part of its dotted name that
    /// did not exist either (what Batonly's write made), taken out again
    /// when nothing else is in it by then.
    #[serde(default)]
    pub created: Option<String>,
}

/// The shallowest prefix of the dotted `name` that `root` lacks, when it
/// lacks `name` itself.
fn shallowest_missing(root: &Value, name: &str) -> Option<String> {
    let mut path = String::new();
    let mut here = root;
    for part in name.split('.') {
        if !path.is_empty() {
            path.push('.');
        }
        path.push_str(part);
        match here.get(part) {
            Some(v) => here = v,
            None => return Some(path),
        }
    }
    None
}

/// Note, before the connector writes `written` (each switch's dotted name
/// and the value it is about to get) into `current` (B's config as read),
/// what the switches were, in [`SWITCHES_FILE`] at `path`. Within a sharing
/// period (the file is there, for this config), only `set` is brought up to
/// date: what a switch was is noted once, at the start. A switch already as
/// it is about to be written is not noted (unless it changed in between
/// within the period: then it was B's change, noted as it is now).
///
/// # Errors
///
/// The file exists and can't be read, or can't be written: the caller
/// writes nothing then, since what it switches off could not be put back.
pub fn note_switches(
    path: &Path,
    config_path: &Path,
    current: &Value,
    written: &[(&str, Value)],
) -> Result<(), String> {
    let mut rec = match read_switches(path)? {
        Some(r) if r.config_path == config_path => r,
        // None yet, or for another OpenClaw config: a new period here.
        _ => Switches {
            version: 1,
            config_path: config_path.to_owned(),
            switches: Vec::new(),
        },
    };
    for (name, set) in written {
        if let Some(s) = rec.switches.iter_mut().find(|s| s.name == *name) {
            s.set = set.clone();
            continue;
        }
        let was = at(current, name);
        if was == Some(set) {
            continue;
        }
        rec.switches.push(Switch {
            name: (*name).to_owned(),
            was: was.cloned(),
            set: set.clone(),
            created: shallowest_missing(current, name),
        });
    }
    let text = serde_json::to_vec_pretty(&rec).map_err(|e| e.to_string())?;
    crate::config_backup::write_via_temp(path, &text, None)
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// The switches record at `path`; `None` when there is none.
///
/// # Errors
///
/// It exists and can't be read.
pub fn read_switches(path: &Path) -> Result<Option<Switches>, String> {
    match std::fs::read(path) {
        Ok(b) => serde_json::from_slice(&b)
            .map(Some)
            .map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// What putting back would write, from B's config `root` as it is now.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Plan {
    /// The merge patch: each setting put back at its place, `null` where
    /// one was not there before.
    pub patch: Value,
    /// The dotted names the patch sets whole (`--replace-path`).
    pub replace: Vec<String>,
    /// Put back, by dotted name.
    pub restored: Vec<String>,
    /// Changed or re-added by B's hand while sharing: left as they are.
    pub left: Vec<String>,
    /// B's config as it is to read after the patch.
    pub want: Value,
}

impl Plan {
    /// Nothing to write.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.restored.is_empty()
    }
}

/// What putting back `switches` and `removals` into `root` writes.
#[must_use]
pub fn plan(root: &Value, switches: &[Switch], removals: &[&Removal]) -> Plan {
    let mut p = Plan {
        patch: Value::Object(Map::new()),
        want: root.clone(),
        ..Plan::default()
    };
    // Each name put back, with what Batonly's write made around it.
    let mut touched: Vec<(String, Option<String>)> = Vec::new();
    for s in switches {
        if at(root, &s.name) == Some(&s.set) {
            put(&mut p.want, &s.name, s.was.clone());
            p.restored.push(s.name.clone());
            touched.push((
                s.name.clone(),
                s.created.clone().filter(|_| s.was.is_none()),
            ));
        } else {
            p.left.push(s.name.clone());
        }
    }
    for e in removals.iter().flat_map(|r| &r.entries) {
        if p.restored.contains(&e.name) || p.left.contains(&e.name) {
            continue;
        }
        if at(root, &e.name).is_none() {
            put(&mut p.want, &e.name, Some(e.value.clone()));
            p.restored.push(e.name.clone());
            touched.push((e.name.clone(), None));
        } else {
            p.left.push(e.name.clone());
        }
    }
    // What Batonly's write made and nothing else uses now goes too.
    for (_, created) in &touched {
        if let Some(c) = created
            && at(&p.want, c).is_some_and(empty_tree)
        {
            put(&mut p.want, c, None);
        }
    }
    for (name, created) in &touched {
        if let Some(v) = at(&p.want, name) {
            set_in(&mut p.patch, name, v.clone());
            p.replace.push(name.clone());
        } else {
            let at_ = created
                .as_deref()
                .filter(|c| at(&p.want, c).is_none())
                .unwrap_or(name);
            if !null_above(&p.patch, at_) {
                set_in(&mut p.patch, at_, Value::Null);
            }
        }
    }
    p
}

/// An object holding nothing but empty objects (or nothing).
fn empty_tree(v: &Value) -> bool {
    v.as_object().is_some_and(|m| m.values().all(empty_tree))
}

/// Whether the patch already removes a part of `name` above it.
fn null_above(patch: &Value, name: &str) -> bool {
    let mut prefix = String::new();
    for part in name.split('.') {
        if !prefix.is_empty() {
            prefix.push('.');
        }
        prefix.push_str(part);
        if prefix != name && at(patch, &prefix).is_some_and(Value::is_null) {
            return true;
        }
    }
    false
}

/// Set (or with `None`, remove) the dotted `name` in `root`, making the
/// objects on the way.
fn put(root: &mut Value, name: &str, v: Option<Value>) {
    if let Some(v) = v {
        set_in(root, name, v);
        return;
    }
    let (parent, last) = name.rsplit_once('.').unwrap_or(("", name));
    let pointer = if parent.is_empty() {
        String::new()
    } else {
        format!("/{}", parent.replace('.', "/"))
    };
    if let Some(m) = root.pointer_mut(&pointer).and_then(Value::as_object_mut) {
        m.remove(last);
    }
}

fn set_in(root: &mut Value, name: &str, v: Value) {
    let mut here = root;
    let mut parts = name.split('.').peekable();
    while let Some(part) = parts.next() {
        if !here.is_object() {
            *here = Value::Object(Map::new());
        }
        let Value::Object(m) = here else { return };
        if parts.peek().is_none() {
            m.insert(part.to_owned(), v);
            return;
        }
        here = m
            .entry(part.to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
    }
}

/// The mark, in the connector's folder, that the last put-back failed
/// (C61; Dee, 14 Dec: the failure is shown next to the sharing switch while
/// sharing is off, with "Put them back"). Empty; deleted when a put-back
/// works. It holds no path.
pub const FAILED_FILE: &str = "openclaw-put-back-failed";

/// Whether the last put-back in `connector_dir` failed ([`FAILED_FILE`]).
#[must_use]
pub fn put_back_failed(connector_dir: &Path) -> bool {
    connector_dir.join(FAILED_FILE).exists()
}

/// Why a put-back failed, in the words the app needs (as #1516's restore).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailCause {
    /// A connector still runs on the data folder: sharing is on.
    Running,
    /// The disk is full.
    DiskFull,
    /// Batonly may not change OpenClaw's settings file.
    NotAllowed,
    /// Another cause (in the log).
    Other,
}

/// A failed put-back: its cause, the reason for the log, and where the
/// newest copy of the settings file is (for the app's line only, never the
/// log).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutBackError {
    pub cause: FailCause,
    pub why: String,
    pub copy: Option<PathBuf>,
}

impl std::fmt::Display for PutBackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

impl std::error::Error for PutBackError {}

/// Why writing beside `config_path` fails, if it does: a small file is
/// written next to it and removed (after a failed put-back only).
#[must_use]
pub fn write_cause(config_path: &Path) -> FailCause {
    use std::io::Write as _;
    let path = crate::config_backup::resolved(config_path);
    if std::fs::metadata(&path).is_ok_and(|m| m.permissions().readonly()) {
        return FailCause::NotAllowed;
    }
    let probe = path.with_file_name(format!(".batonly-put-back-probe-{}", std::process::id()));
    let r = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .and_then(|mut f| {
            f.write_all(&vec![0u8; 64 * 1024])?;
            f.sync_all()
        });
    let _ = std::fs::remove_file(&probe);
    match r {
        Err(e) if e.kind() == std::io::ErrorKind::StorageFull => FailCause::DiskFull,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => FailCause::NotAllowed,
        _ => FailCause::Other,
    }
}

/// What [`put_back`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PutBack {
    /// Put back, by dotted name.
    pub restored: Vec<String>,
    /// Changed or re-added by B's hand while sharing: left as they are.
    pub left: Vec<String>,
}

/// Whether there is anything for [`put_back`] to look at in the
/// connector's folder `connector_dir`: a switches record, or a removal
/// record. Reads only; no OpenClaw program is run.
#[must_use]
pub fn anything_recorded(connector_dir: &Path) -> bool {
    connector_dir.join(SWITCHES_FILE).exists()
        || onboard_defaults::read_record(&connector_dir.join(onboard_defaults::RECORD_FILE))
            .is_ok_and(|r| !r.removals.is_empty())
}

/// Put back, in B's config at `config_path`, what sharing switched off and
/// what Batonly removed at B's yes, as recorded in `connector_dir` (C61),
/// through `control` (which backs the file up first). Only what Batonly
/// wrote and B has not changed since is written; then each is checked as
/// read back. When everything is done, the records of what was put back
/// are cleared (the switches record, the connector's agent-to-agent note,
/// and this config's removals); otherwise they stay, for the next stop.
///
/// The caller holds the connector's lock: no connector runs meanwhile.
///
/// # Errors
///
/// A record or the config can't be read, OpenClaw's command failed, or the
/// file does not read back as written. Nothing of the records is cleared.
pub async fn put_back(
    control: &dyn OpenClawControl,
    config_path: &Path,
    connector_dir: &Path,
) -> Result<PutBack, String> {
    let switches_path = connector_dir.join(SWITCHES_FILE);
    let record_path = connector_dir.join(onboard_defaults::RECORD_FILE);
    let ours = read_switches(&switches_path)?.filter(|s| s.config_path == config_path);
    let period = ours.is_some();
    let switches = ours.map(|s| s.switches).unwrap_or_default();
    let record = onboard_defaults::read_record(&record_path)
        .map_err(|e| format!("{}: {e}", record_path.display()))?;
    let removals: Vec<&Removal> = record
        .removals
        .iter()
        .filter(|r| r.config_path == config_path)
        .collect();
    if switches.is_empty() && removals.is_empty() {
        if period {
            clear(
                connector_dir,
                &switches_path,
                &record_path,
                config_path,
                false,
            )?;
        }
        return Ok(PutBack::default());
    }
    let (_, root) = onboard_defaults::read(config_path).map_err(|e| e.to_string())?;
    let p = plan(&root, &switches, &removals);
    if !p.is_empty() {
        control
            .patch_config(&p.patch, &p.replace)
            .await
            .map_err(|e| e.to_string())?;
        let (_, after) = onboard_defaults::read(config_path).map_err(|e| e.to_string())?;
        let wrong: Vec<&str> = p
            .restored
            .iter()
            .filter(|n| at(&after, n) != at(&p.want, n))
            .map(String::as_str)
            .collect();
        if !wrong.is_empty() {
            return Err(format!(
                "`openclaw config patch` ran, but {} do not read back as put back",
                wrong.join(", ")
            ));
        }
    }
    let a2a_noted = switches.iter().any(|s| s.name == A2A_SWITCH);
    if period {
        clear(
            connector_dir,
            &switches_path,
            &record_path,
            config_path,
            a2a_noted,
        )?;
    } else {
        clear_removals(&record_path, config_path)?;
    }
    Ok(PutBack {
        restored: p.restored,
        left: p.left,
    })
}

/// Remove the file at `p`; one that is not there is not a failure.
fn gone(p: &Path) -> Result<(), String> {
    match std::fs::remove_file(p) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", p.display())),
    }
}

/// The agent-to-agent switch's dotted name.
const A2A_SWITCH: &str = "tools.agentToAgent.allow";

/// Clear the records of a sharing period on `config_path` that is all put
/// back: its removals, the switches, and, when the agent-to-agent list was
/// noted this period (`a2a_noted`: put back, or left as B set it), the
/// connector's agent-to-agent note, so the next start reads the list as B's.
/// A list not noted (a period begun before C61, or one already as written)
/// may still be the connector's own: its note stays, so the next start
/// still derives it again.
fn clear(
    connector_dir: &Path,
    switches_path: &Path,
    record_path: &Path,
    config_path: &Path,
    a2a_noted: bool,
) -> Result<(), String> {
    clear_removals(record_path, config_path)?;
    if a2a_noted {
        gone(&connector_dir.join(super::A2A_ALLOW_FILE))?;
    }
    gone(switches_path)
}

/// Take `config_path`'s removals out of the record at `record_path` (any
/// other config's stay); the file goes when none is left.
fn clear_removals(record_path: &Path, config_path: &Path) -> Result<(), String> {
    let mut record = onboard_defaults::read_record(record_path)
        .map_err(|e| format!("{}: {e}", record_path.display()))?;
    let before = record.removals.len();
    record.removals.retain(|r| r.config_path != config_path);
    if record.removals.is_empty() {
        gone(record_path)?;
    } else if record.removals.len() != before {
        let text = serde_json::to_vec_pretty(&record).map_err(|e| e.to_string())?;
        crate::config_backup::write_via_temp(record_path, &text, None)
            .map_err(|e| format!("{}: {e}", record_path.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
