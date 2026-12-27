use super::*;
use crate::runtime::openclaw::onboard_defaults::{RECORD_FILE, Record, RemovedEntry};
use serde_json::json;
use std::sync::Mutex;

const DREAMING: &str = "plugins.entries.memory-core.config.dreaming";
const HOOK: &str = "hooks.internal.entries.session-memory";
const RESEARCH: &str = "plugins.entries.deep-research";
const A2A: &str = "tools.agentToAgent.allow";
const PROFILE: &str = "tools.profile";
const CODEX: &str = "plugins.entries.codex";

/// What the connector's template writes for the four switches.
fn written(allow: &[&str]) -> Vec<(&'static str, Value)> {
    vec![
        (DREAMING, json!({"enabled": false})),
        (HOOK, json!({"enabled": false})),
        (RESEARCH, json!({"enabled": false})),
        (A2A, json!(allow)),
    ]
}

/// `root` with `written` applied, as the connector's patch leaves it.
fn after_write(root: &Value, written: &[(&str, Value)]) -> Value {
    let mut v = root.clone();
    for (n, x) in written {
        set_in(&mut v, n, x.clone());
    }
    v
}

/// An owner's config before sharing: dreaming on with its own schedule, the
/// hook on, their own agent-to-agent list, profile "full", onboard's codex
/// entry, and other settings that are not Batonly's.
fn owners() -> Value {
    json!({
        "agents": {"entries": {"main": {}, "helper": {}}},
        "plugins": {"entries": {
            "memory-core": {"config": {"dreaming": {"enabled": true, "frequency": "0 3 * * *"}}},
            "codex": {"config": {"sessionCatalog": {"enabled": false}}}
        }},
        "hooks": {"internal": {"entries": {"session-memory": {"enabled": true}}}},
        "tools": {"profile": "full", "agentToAgent": {"allow": ["main", "helper"]}},
        "gateway": {"port": 18789}
    })
}

/// A removal record entry, as #1516 writes it.
fn removal(config: &Path, entries: &[(&str, Value)]) -> Removal {
    Removal {
        removed_at_ms: 1,
        config_path: config.to_owned(),
        entries: entries
            .iter()
            .map(|(n, v)| RemovedEntry {
                name: (*n).to_owned(),
                value: v.clone(),
            })
            .collect(),
        backup: "0000000000001-abcd".into(),
    }
}

fn without(root: &Value, names: &[&str]) -> Value {
    let mut v = root.clone();
    for n in names {
        put(&mut v, n, None);
    }
    v
}

/// Apply a merge patch with `--replace-path`s as `openclaw config patch`
/// does: each replaced path is set whole, the rest merged (RFC 7386).
fn apply(root: &Value, patch: &Value, replace: &[String]) -> Value {
    fn merge(t: &mut Value, p: &Value) {
        if let Value::Object(pm) = p {
            if !t.is_object() {
                *t = Value::Object(Map::new());
            }
            let Value::Object(tm) = t else { return };
            for (k, v) in pm {
                if v.is_null() {
                    tm.remove(k);
                } else {
                    merge(tm.entry(k.clone()).or_insert(Value::Null), v);
                }
            }
        } else {
            *t = p.clone();
        }
    }
    let mut v = root.clone();
    for r in replace {
        put(&mut v, r, None);
    }
    merge(&mut v, patch);
    v
}

/// The sharing period: note, write, and the files in a connector folder.
struct Rig {
    dir: tempfile::TempDir,
    config: PathBuf,
}

impl Rig {
    fn new(root: &Value) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("openclaw.json");
        std::fs::write(&config, serde_json::to_string_pretty(root).unwrap()).unwrap();
        Self { dir, config }
    }
    fn cdir(&self) -> &Path {
        self.dir.path()
    }
    fn read(&self) -> Value {
        json5::from_str(&std::fs::read_to_string(&self.config).unwrap()).unwrap()
    }
    fn write(&self, v: &Value) {
        std::fs::write(&self.config, serde_json::to_string_pretty(v).unwrap()).unwrap();
    }
    /// The connector's start: note, then write the switches.
    fn share(&self, allow: &[&str]) {
        let now = self.read();
        let w = written(allow);
        note_switches(&self.cdir().join(SWITCHES_FILE), &self.config, &now, &w).unwrap();
        self.write(&after_write(&now, &w));
    }
    /// #1516's removal at the owner's yes: the record, and the file without them.
    fn remove(&self, names: &[&str]) {
        let now = self.read();
        let entries: Vec<(&str, Value)> = names
            .iter()
            .map(|n| (*n, at(&now, n).unwrap().clone()))
            .collect();
        let path = self.cdir().join(RECORD_FILE);
        let mut rec = onboard_defaults::read_record(&path).unwrap();
        rec.version = 1;
        rec.removals.push(removal(&self.config, &entries));
        std::fs::write(&path, serde_json::to_vec(&rec).unwrap()).unwrap();
        self.write(&without(&now, names));
    }
    fn control(&self) -> Fake {
        Fake {
            file: self.config.clone(),
            calls: Mutex::new(Vec::new()),
            fail: false,
        }
    }
}

/// A control whose `config patch` applies the patch to the file.
struct Fake {
    file: PathBuf,
    calls: Mutex<Vec<(Value, Vec<String>)>>,
    fail: bool,
}

#[async_trait::async_trait]
impl OpenClawControl for Fake {
    async fn patch_config(
        &self,
        patch: &Value,
        replace: &[String],
    ) -> Result<(), crate::runtime::AdapterError> {
        self.calls
            .lock()
            .unwrap()
            .push((patch.clone(), replace.to_vec()));
        if self.fail {
            return Err(crate::runtime::openclaw::unreachable("patch failed"));
        }
        let now: Value = json5::from_str(&std::fs::read_to_string(&self.file).unwrap()).unwrap();
        let next = apply(&now, patch, replace);
        std::fs::write(&self.file, serde_json::to_string_pretty(&next).unwrap()).unwrap();
        Ok(())
    }
    async fn chat_history(
        &self,
        _: &str,
        _: u32,
    ) -> Result<Option<Value>, crate::runtime::AdapterError> {
        unreachable!()
    }
    async fn tools_catalog(&self, _: &str) -> Result<Value, crate::runtime::AdapterError> {
        unreachable!()
    }
    async fn tools_effective(&self, _: &str) -> Result<Value, crate::runtime::AdapterError> {
        unreachable!()
    }
    async fn live_config(&self) -> Result<Value, crate::runtime::AdapterError> {
        unreachable!()
    }
    async fn version(&self) -> Result<String, crate::runtime::AdapterError> {
        unreachable!()
    }
    async fn plugins_list(&self) -> Result<Value, crate::runtime::AdapterError> {
        unreachable!()
    }
}

/// The removed settings and the four switches are back with the same values
/// after sharing stops, the owner's other settings stay as they are now, and
/// the records are cleared.
#[tokio::test]
async fn everything_is_back_with_the_same_values() {
    let before = owners();
    let r = Rig::new(&before);
    r.remove(&[CODEX, PROFILE]);
    r.share(&["main", "helper"]);
    // Something else the owner changed while sharing stays.
    let mut now = r.read();
    now["gateway"]["port"] = json!(19000);
    r.write(&now);
    let c = r.control();
    let out = put_back(&c, &r.config, r.cdir()).await.unwrap();
    let mut want = before.clone();
    want["gateway"]["port"] = json!(19000);
    assert_eq!(r.read(), want);
    assert_eq!(out.left, Vec::<String>::new());
    let mut restored = out.restored.clone();
    restored.sort_unstable();
    let mut all = vec![DREAMING, HOOK, RESEARCH, A2A, PROFILE, CODEX];
    all.sort_unstable();
    // The agent-to-agent list was already the owner's own (nothing changed).
    all.retain(|n| *n != A2A);
    assert_eq!(restored, all);
    assert_eq!(c.calls.lock().unwrap().len(), 1, "one write");
    assert!(!r.cdir().join(SWITCHES_FILE).exists());
    assert!(!r.cdir().join(RECORD_FILE).exists());
    // A second stop has nothing to do and writes nothing.
    let c = r.control();
    assert_eq!(
        put_back(&c, &r.config, r.cdir()).await.unwrap(),
        PutBack::default()
    );
    assert_eq!(c.calls.lock().unwrap().len(), 0);
}

/// A switch that was not there before sharing is taken out again, with
/// what Batonly's write made around it; nothing is left behind.
#[tokio::test]
async fn switches_that_were_not_there_go_with_what_was_made_for_them() {
    let before = json!({"agents": {"entries": {"main": {}}}, "tools": {"profile": "full"}});
    let r = Rig::new(&before);
    r.share(&["main"]);
    assert_ne!(r.read(), before);
    let c = r.control();
    put_back(&c, &r.config, r.cdir()).await.unwrap();
    assert_eq!(r.read(), before);
    // `plugins` and `hooks` were Batonly's alone: removed whole.
    let (patch, _) = c.calls.lock().unwrap()[0].clone();
    assert_eq!(patch["plugins"], Value::Null);
    assert_eq!(patch["hooks"], Value::Null);
}

/// A switch the owner changed by hand while sharing, and a removed setting
/// they re-added, are left as they are now; the rest is put back.
#[tokio::test]
async fn what_the_owner_changed_by_hand_is_left_alone() {
    let before = owners();
    let r = Rig::new(&before);
    r.remove(&[PROFILE]);
    r.share(&["main"]);
    let mut now = r.read();
    now["tools"]["profile"] = json!("coding");
    now["plugins"]["entries"]["memory-core"]["config"]["dreaming"] = json!({"enabled": true});
    r.write(&now);
    let c = r.control();
    let out = put_back(&c, &r.config, r.cdir()).await.unwrap();
    let after = r.read();
    assert_eq!(after["tools"]["profile"], json!("coding"));
    assert_eq!(
        after["plugins"]["entries"]["memory-core"]["config"]["dreaming"],
        json!({"enabled": true})
    );
    assert_eq!(at(&after, HOOK), at(&before, HOOK));
    assert_eq!(at(&after, A2A), at(&before, A2A));
    let mut left = out.left;
    left.sort_unstable();
    assert_eq!(left, [DREAMING, PROFILE]);
}

/// Nothing was switched off or removed: nothing is written.
#[tokio::test]
async fn nothing_changed_nothing_is_written() {
    let before = after_write(&json!({"tools": {}}), &written(&["main"]));
    let r = Rig::new(&before);
    r.share(&["main"]);
    let rec = read_switches(&r.cdir().join(SWITCHES_FILE))
        .unwrap()
        .unwrap();
    assert_eq!(rec.switches, Vec::new(), "nothing to put back was noted");
    let c = r.control();
    let out = put_back(&c, &r.config, r.cdir()).await.unwrap();
    assert_eq!(out, PutBack::default());
    assert_eq!(c.calls.lock().unwrap().len(), 0);
    assert_eq!(r.read(), before);
    assert!(!r.cdir().join(SWITCHES_FILE).exists(), "the period is over");
    // No record at all: nothing is even read.
    let c = r.control();
    assert_eq!(
        put_back(&c, &r.config, r.cdir()).await.unwrap(),
        PutBack::default()
    );
    assert!(!anything_recorded(r.cdir()));
}

/// A restart while sharing writes again; what the switches were is noted
/// once, at the start of sharing, never as Batonly's own values. The
/// agent-to-agent list the connector writes last is the one compared.
#[tokio::test]
async fn a_restart_while_sharing_keeps_what_they_were() {
    let before = owners();
    let r = Rig::new(&before);
    r.share(&["main", "helper"]);
    let mut now = r.read();
    now["agents"]["entries"]["third"] = json!({});
    r.write(&now);
    r.share(&["main", "helper", "third"]);
    let rec = read_switches(&r.cdir().join(SWITCHES_FILE))
        .unwrap()
        .unwrap();
    let dreaming = rec.switches.iter().find(|s| s.name == DREAMING).unwrap();
    assert_eq!(dreaming.was, at(&before, DREAMING).cloned());
    let a2a = rec.switches.iter().find(|s| s.name == A2A).unwrap();
    assert_eq!(a2a.was, Some(json!(["main", "helper"])));
    assert_eq!(a2a.set, json!(["main", "helper", "third"]));
    put_back(&r.control(), &r.config, r.cdir()).await.unwrap();
    let after = r.read();
    assert_eq!(at(&after, A2A), Some(&json!(["main", "helper"])));
    assert_eq!(at(&after, DREAMING), at(&before, DREAMING));
}

/// Starting to share again after a stop switches them off again and notes
/// them again, from what they are then.
#[tokio::test]
async fn sharing_again_switches_them_off_again() {
    let before = owners();
    let r = Rig::new(&before);
    r.share(&["main", "helper"]);
    put_back(&r.control(), &r.config, r.cdir()).await.unwrap();
    assert_eq!(r.read(), before);
    r.share(&["main", "helper"]);
    assert_eq!(at(&r.read(), DREAMING), Some(&json!({"enabled": false})));
    put_back(&r.control(), &r.config, r.cdir()).await.unwrap();
    assert_eq!(r.read(), before);
}

/// OpenClaw's command fails: nothing of the records is cleared, so the next
/// stop tries again.
#[tokio::test]
async fn a_failed_write_keeps_the_records() {
    let before = owners();
    let r = Rig::new(&before);
    r.remove(&[PROFILE]);
    r.share(&["main"]);
    let mut c = r.control();
    c.fail = true;
    put_back(&c, &r.config, r.cdir()).await.unwrap_err();
    assert!(r.cdir().join(SWITCHES_FILE).exists());
    assert!(r.cdir().join(RECORD_FILE).exists());
    put_back(&r.control(), &r.config, r.cdir()).await.unwrap();
    assert_eq!(r.read(), before);
}

/// Another OpenClaw config's removals stay in the record, untouched.
#[tokio::test]
async fn another_configs_removals_stay() {
    let r = Rig::new(&owners());
    let other = r.dir.path().join("other.json");
    let path = r.cdir().join(RECORD_FILE);
    let rec = Record {
        version: 1,
        removals: vec![removal(&other, &[(PROFILE, json!("full"))])],
    };
    std::fs::write(&path, serde_json::to_vec(&rec).unwrap()).unwrap();
    r.remove(&[PROFILE]);
    put_back(&r.control(), &r.config, r.cdir()).await.unwrap();
    assert_eq!(r.read()["tools"]["profile"], json!("full"));
    assert_eq!(onboard_defaults::read_record(&path).unwrap(), rec);
}

/// The plan for a removed codex entry: the entry is written whole, with the
/// value it had, and nothing else.
#[test]
fn a_removed_entry_is_written_whole() {
    let entry = json!({"config": {"sessionCatalog": {"enabled": false}}});
    let root = json!({"plugins": {"entries": {"anthropic": {"enabled": true}}}});
    let cfg = PathBuf::from("/c");
    let rm = removal(&cfg, &[(CODEX, entry.clone())]);
    let p = plan(&root, &[], &[&rm]);
    assert_eq!(p.patch, json!({"plugins": {"entries": {"codex": entry}}}));
    assert_eq!(p.replace, [CODEX]);
    assert_eq!(apply(&root, &p.patch, &p.replace), p.want);
}

/// Codex is installed: #1516 removes nothing, so there is no record, and
/// nothing of Codex is put back.
#[tokio::test]
async fn codex_installed_has_nothing_to_put_back() {
    let mut before = owners();
    before["plugins"]["entries"]
        .as_object_mut()
        .unwrap()
        .remove("codex");
    let r = Rig::new(&before);
    r.share(&["main", "helper"]);
    let c = r.control();
    let out = put_back(&c, &r.config, r.cdir()).await.unwrap();
    assert!(!out.restored.iter().any(|n| n == CODEX));
    assert!(at(&r.read(), CODEX).is_none());
}

/// The record holds no secret: only the switches' names and values.
#[test]
fn the_note_is_owner_only() {
    let r = Rig::new(&owners());
    r.share(&["main"]);
    #[cfg(unix)]
    {
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(r.cdir().join(SWITCHES_FILE))
                .unwrap()
                .permissions(),
        );
        assert_eq!(mode & 0o777, 0o600);
    }
    let rec = read_switches(&r.cdir().join(SWITCHES_FILE))
        .unwrap()
        .unwrap();
    let names: Vec<&str> = rec.switches.iter().map(|s| s.name.as_str()).collect();
    assert!(names.iter().all(|n| SWITCH_NAMES.contains(n)));
}

/// The connector's agent-to-agent note goes only when the list was noted
/// this period; a list not noted (a period begun before C61) may still be
/// the connector's own, so its note stays and the next start derives it.
#[tokio::test]
async fn the_agent_to_agent_note_stays_for_a_list_not_noted() {
    let r = Rig::new(&owners());
    let a2a_note = r.cdir().join(crate::runtime::openclaw::A2A_ALLOW_FILE);
    std::fs::write(&a2a_note, "{}").unwrap();
    // B's list already as the connector writes it: not noted.
    r.share(&["main", "helper"]);
    put_back(&r.control(), &r.config, r.cdir()).await.unwrap();
    assert!(a2a_note.exists());
    // Noted (the connector changed it): the note goes, the list is B's again.
    r.share(&["main"]);
    put_back(&r.control(), &r.config, r.cdir()).await.unwrap();
    assert!(!a2a_note.exists());
    assert_eq!(at(&r.read(), A2A), Some(&json!(["main", "helper"])));
}
