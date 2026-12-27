//! B5k: the home rewrite at start. A restarted Mode 1 proxy has a new
//! port; the copy's home follows it, and nothing else changes. Test names
//! start with `b5k_home_rewrite_`: run them by exact name.

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use batonly_proxy::{ProfileId, ProfileSpec, ProxyError, Secret};

use super::*;
use crate::instances::{CarriedSkills, InstanceSettings};

const AGENT: &str = "research";
const B_KEY: &str = "sk-or-v1-b-mode1-key-not-real-0123456789";
const OLD_PORT: u16 = 18_102;
const NEW_PORT: u16 = 18_977;

#[derive(Debug, Default)]
struct Proxy {
    profiles: Mutex<BTreeMap<String, String>>,
}

#[async_trait]
impl ProxyProfiles for Proxy {
    fn add_profile(&self, id: ProfileId, spec: ProfileSpec) -> Result<(), ProxyError> {
        self.profiles
            .lock()
            .unwrap()
            .insert(id.as_str().to_owned(), spec.token.expose().to_owned());
        Ok(())
    }
    fn set_profile_enabled(&self, _id: &ProfileId, _on: bool) -> Result<(), ProxyError> {
        Ok(())
    }
    fn profile_busy(&self, _id: &ProfileId) -> bool {
        false
    }
    async fn remove_profile(&self, _id: &ProfileId) -> Result<(), ProxyError> {
        Ok(())
    }
}

fn url(port: u16) -> String {
    format!("http://127.0.0.1:{port}/v1")
}

/// A runtime over `connector` whose requester proxy is at `port`.
fn runtime(connector: &Path, port: u16) -> (Arc<HermesInstances>, ProxyRoute) {
    runtime_with(connector, port, "/nonexistent/hermes".into())
}

fn runtime_with(
    connector: &Path,
    port: u16,
    hermes_bin: PathBuf,
) -> (Arc<HermesInstances>, ProxyRoute) {
    let route = ProxyRoute {
        base_url: url(port),
        model: "fake-model".into(),
        profiles: Arc::new(Proxy::default()) as Arc<dyn ProxyProfiles>,
    };
    let cfg = HermesInstancesConfig {
        connector_dir: connector.to_path_buf(),
        agent: AGENT.into(),
        hermes_bin,
        version_gate: None,
        supervisor: SupervisorConfig::default(),
        settings: InstanceSettings::default(),
        provider: None,
        requester: Some(route.clone()),
        model_keys: vec![Secret::new(B_KEY)],
        start_attempt_timeout: Duration::from_secs(5),
        port_attempts: 3,
        probe: Arc::new(SystemProbe),
        clock: Arc::new(crate::clock::SystemClock),
        lookup: None,
    };
    (Arc::new(HermesInstances::new(cfg, Arc::new(|_| {}))), route)
}

struct Fx {
    dir: tempfile::TempDir,
    connector: PathBuf,
    id: InstanceId,
    rec: RuntimeRecord,
    spec: InstanceSpec,
}

/// A copy created and verified by a runtime whose proxy is at `OLD_PORT`.
async fn earlier_run() -> Fx {
    let dir = tempfile::tempdir().unwrap();
    let connector = dir.path().join("connector");
    std::fs::create_dir_all(&connector).unwrap();
    let connector = std::fs::canonicalize(&connector).unwrap();
    let (rt, _) = runtime(&connector, OLD_PORT);
    let id = InstanceId::mint();
    let spec = InstanceSpec {
        instance_id: id.clone(),
        agent_id: AGENT.into(),
        dir: HermesHome::instance_root_for(&connector, id.as_str()).unwrap(),
        payer: Payer::Requester,
        skills: CarriedSkills::new(Vec::new()),
    };
    crate::instances::paths::make_private_dir(&spec.dir, true).unwrap();
    let rec = rt.create(&spec).await.unwrap();
    rt.verify(&rec, &spec).await.unwrap();
    // Files of the home the rewrite must never touch.
    std::fs::write(spec.dir.join("state.db"), b"sessions-bytes").unwrap();
    std::fs::write(spec.dir.join("notes.txt"), b"user file").unwrap();
    std::fs::write(spec.dir.join("memories").join("m.md"), b"memory").unwrap();
    Fx {
        dir,
        connector,
        id,
        rec,
        spec,
    }
}

fn config(f: &Fx) -> PathBuf {
    f.spec.dir.join("config.yaml")
}

fn pin(f: &Fx) -> PathBuf {
    f.spec
        .dir
        .parent()
        .unwrap()
        .join(format!("{}.model.json", f.id.as_str()))
}

/// Every file under the copy's namespace directory (the home and every
/// beside-record: the model record, the `SOUL.md` record, ...) but the
/// home's `config.yaml`: path and bytes.
fn others(f: &Fx) -> Vec<(PathBuf, Vec<u8>)> {
    fn walk(d: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
        let mut es: Vec<_> = std::fs::read_dir(d).unwrap().map(|e| e.unwrap()).collect();
        es.sort_by_key(std::fs::DirEntry::path);
        for e in es {
            let p = e.path();
            if e.file_type().unwrap().is_dir() {
                walk(&p, out);
            } else {
                out.push((p.clone(), std::fs::read(&p).unwrap()));
            }
        }
    }
    let mut v = Vec::new();
    walk(f.spec.dir.parent().unwrap(), &mut v);
    v.retain(|(p, _)| p != &config(f));
    v
}

fn edit(path: &Path, from: &str, to: &str) {
    let t = std::fs::read_to_string(path).unwrap();
    assert!(t.contains(from), "the edit applies");
    std::fs::write(path, t.replacen(from, to, 1)).unwrap();
}

#[tokio::test]
async fn b5k_home_rewrite_restart_on_another_port_is_ready() {
    let f = earlier_run().await;
    let (rt, route) = runtime(&f.connector, NEW_PORT);
    // Without the rewrite the lockdown refuses the stale address.
    let skills = Vec::new();
    let stale = rt
        .check(&f.id, Payer::Requester, skills)
        .await
        .map_err(fields)
        .unwrap_err();
    assert!(stale.contains(&"model".to_owned()), "{stale:?}");
    rt.verify(&f.rec, &f.spec).await.unwrap();
    let c = std::fs::read_to_string(config(&f)).unwrap();
    assert!(c.contains(&format!("  base_url: \"{}\"\n", route.base_url)));
    assert!(!c.contains(&url(OLD_PORT)));
    let p = std::fs::read_to_string(pin(&f)).unwrap();
    assert!(p.contains(&route.base_url) && !p.contains(&url(OLD_PORT)));
}

fn fields(e: RuntimeError) -> Vec<String> {
    match e {
        RuntimeError::Verify { fields } => fields,
        other => panic!("not a verify error: {other:?}"),
    }
}

#[tokio::test]
async fn b5k_home_rewrite_touches_nothing_else() {
    let f = earlier_run().await;
    let before_cfg = std::fs::read_to_string(config(&f)).unwrap();
    let before = others(&f);
    let (rt, route) = runtime(&f.connector, NEW_PORT);
    rt.verify(&f.rec, &f.spec).await.unwrap();
    let after_cfg = std::fs::read_to_string(config(&f)).unwrap();
    // config.yaml: only the one value differs.
    assert_eq!(
        before_cfg.replacen(&url(OLD_PORT), &route.base_url, 1),
        after_cfg
    );
    // Every other file: the same bytes, except the model record (its one
    // value) and nothing else.
    let after = others(&f);
    assert_eq!(before.len(), after.len());
    assert!(
        before.iter().any(|(p, _)| p == &pin(&f)),
        "the model record is among the files compared"
    );
    for ((pa, a), (pb, b)) in before.iter().zip(&after) {
        assert_eq!(pa, pb);
        if pa == &pin(&f) {
            let want =
                String::from_utf8(a.clone())
                    .unwrap()
                    .replacen(&url(OLD_PORT), &route.base_url, 1);
            assert_eq!(want.as_bytes(), b.as_slice());
        } else if pa.file_name().is_some_and(|n| n == ".env") {
            // `verify` of the runtime does not write the `.env`.
            assert_eq!(a, b, ".env");
        } else {
            assert_eq!(a, b, "{pa:?}");
        }
    }
    // Owner-only.
    assert_eq!(std::fs::metadata(config(&f)).unwrap().mode() & 0o777, 0o600);
}

#[tokio::test]
async fn b5k_home_rewrite_tampered_configs_still_fail() {
    for (what, from, to) in [
        ("a tool enabled", "  - \"terminal\"\n", ""),
        (
            "another model",
            "  default: \"fake-model\"\n",
            "  default: \"other-model\"\n",
        ),
        (
            "another model line",
            "  model: \"fake-model\"\n",
            "  model: \"other-model\"\n",
        ),
        (
            "an external endpoint",
            &format!("  base_url: \"{}\"\n", url(OLD_PORT)),
            "  base_url: \"https://example.org/v1\"\n",
        ),
        (
            "a model key",
            "  api_key: \"",
            &format!("  api_key: \"{B_KEY}"),
        ),
    ] {
        let f = earlier_run().await;
        let t = std::fs::read_to_string(config(&f)).unwrap();
        if !t.contains(from) {
            // The template has no such line: not a case here.
            continue;
        }
        edit(&config(&f), from, to);
        let (rt, _) = runtime(&f.connector, NEW_PORT);
        let e = rt.verify(&f.rec, &f.spec).await;
        assert!(e.is_err(), "{what}: verify still fails after the rewrite");
    }
    // A different key reference: the connector holds the hash of the token
    // it registered, so a runtime that has verified the copy once refuses
    // another key, with the address stale as well.
    let f = earlier_run().await;
    let (rt, _) = runtime(&f.connector, NEW_PORT);
    rt.verify(&f.rec, &f.spec).await.unwrap();
    edit(&config(&f), &url(NEW_PORT), &url(OLD_PORT));
    edit(&config(&f), "  api_key: \"", "  api_key: \"x");
    edit(&pin(&f), &url(NEW_PORT), &url(OLD_PORT));
    assert!(rt.verify(&f.rec, &f.spec).await.is_err(), "another key");
    // A tampered pin (another model) fails too.
    let f = earlier_run().await;
    edit(&pin(&f), "fake-model", "other-model");
    let (rt, _) = runtime(&f.connector, NEW_PORT);
    assert!(rt.verify(&f.rec, &f.spec).await.is_err(), "tampered record");
}

#[tokio::test]
async fn b5k_home_rewrite_a_tool_enabled_fails_even_on_a_new_port() {
    // The disabled toolsets are listed in the template: removing one from
    // the list enables it.
    let f = earlier_run().await;
    let t = std::fs::read_to_string(config(&f)).unwrap();
    let line = t
        .lines()
        .find(|l| l.starts_with("  - \""))
        .expect("a disabled toolset")
        .to_owned();
    edit(&config(&f), &format!("{line}\n"), "");
    let (rt, _) = runtime(&f.connector, NEW_PORT);
    assert!(rt.verify(&f.rec, &f.spec).await.is_err());
}

#[tokio::test]
async fn b5k_home_rewrite_refuses_links() {
    // config.yaml a link to a file elsewhere.
    let f = earlier_run().await;
    let outside = f.dir.path().join("outside.yaml");
    let text = std::fs::read_to_string(config(&f)).unwrap();
    std::fs::write(&outside, &text).unwrap();
    std::fs::remove_file(config(&f)).unwrap();
    std::os::unix::fs::symlink(&outside, config(&f)).unwrap();
    let (rt, _) = runtime(&f.connector, NEW_PORT);
    assert!(rt.verify(&f.rec, &f.spec).await.is_err());
    assert_eq!(std::fs::read_to_string(&outside).unwrap(), text);
    assert!(
        std::fs::symlink_metadata(config(&f))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    // The model record a link.
    let f = earlier_run().await;
    let outside = f.dir.path().join("outside.json");
    let rec = std::fs::read_to_string(pin(&f)).unwrap();
    std::fs::write(&outside, &rec).unwrap();
    std::fs::remove_file(pin(&f)).unwrap();
    std::os::unix::fs::symlink(&outside, pin(&f)).unwrap();
    let (rt, _) = runtime(&f.connector, NEW_PORT);
    assert!(rt.verify(&f.rec, &f.spec).await.is_err());
    assert_eq!(std::fs::read_to_string(&outside).unwrap(), rec);
    // The home itself a link to a copy elsewhere.
    let f = earlier_run().await;
    let moved = f.dir.path().join("moved-home");
    std::fs::rename(&f.spec.dir, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &f.spec.dir).unwrap();
    let before = std::fs::read(moved.join("config.yaml")).unwrap();
    let (rt, _) = runtime(&f.connector, NEW_PORT);
    assert!(rt.verify(&f.rec, &f.spec).await.is_err());
    assert_eq!(std::fs::read(moved.join("config.yaml")).unwrap(), before);
    // A namespace directory above the home a link.
    let f = earlier_run().await;
    let ns = f.spec.dir.parent().unwrap().to_path_buf();
    let moved = f.dir.path().join("moved-ns");
    std::fs::rename(&ns, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &ns).unwrap();
    let before = std::fs::read(moved.join(f.id.as_str()).join("config.yaml")).unwrap();
    let (rt, _) = runtime(&f.connector, NEW_PORT);
    assert!(rt.verify(&f.rec, &f.spec).await.is_err());
    assert_eq!(
        std::fs::read(moved.join(f.id.as_str()).join("config.yaml")).unwrap(),
        before
    );
}

#[tokio::test]
async fn b5k_home_rewrite_unchanged_address_writes_nothing() {
    let f = earlier_run().await;
    let key = |p: &Path| {
        let m = std::fs::metadata(p).unwrap();
        (m.ino(), m.mtime(), m.mtime_nsec())
    };
    let (c0, p0) = (key(&config(&f)), key(&pin(&f)));
    let (rt, _) = runtime(&f.connector, OLD_PORT);
    rt.verify(&f.rec, &f.spec).await.unwrap();
    assert_eq!((key(&config(&f)), key(&pin(&f))), (c0, p0));
    // And the function says so.
    let home = HermesHome::instance_at(&f.connector, f.id.as_str()).unwrap();
    let done = home.rewrite_model_address(&url(OLD_PORT)).unwrap();
    assert_eq!(
        done,
        crate::runtime::hermes::profile::ModelRewrite::default()
    );
}

#[tokio::test]
async fn b5k_home_rewrite_a_second_restart_follows_again() {
    let f = earlier_run().await;
    let (rt, _) = runtime(&f.connector, NEW_PORT);
    rt.verify(&f.rec, &f.spec).await.unwrap();
    let (rt, _) = runtime(&f.connector, NEW_PORT + 1);
    rt.verify(&f.rec, &f.spec).await.unwrap();
    assert!(
        std::fs::read_to_string(config(&f))
            .unwrap()
            .contains(&url(NEW_PORT + 1))
    );
}

#[tokio::test]
async fn b5k_home_rewrite_leaks_nothing_in_errors() {
    const SECRET: &str = "ultra-secret-marker-93f1";
    for broken in ["missing", "garbage", "binary-ish"] {
        let f = earlier_run().await;
        match broken {
            "missing" => std::fs::remove_file(config(&f)).unwrap(),
            "garbage" => std::fs::write(
                config(&f),
                format!(
                    "{}\n: [ {SECRET}\n  api_key: {SECRET}\n",
                    crate::runtime::hermes::profile::CONFIG_HEADER
                ),
            )
            .unwrap(),
            _ => std::fs::write(config(&f), format!("not ours {SECRET}")).unwrap(),
        }
        std::fs::write(f.spec.dir.join("extra.env"), SECRET).unwrap();
        let before = std::fs::read(config(&f)).ok();
        let (rt, route) = runtime(&f.connector, NEW_PORT);
        let e = rt.verify(&f.rec, &f.spec).await.unwrap_err();
        let shown = format!("{e} {e:?}");
        assert!(!shown.contains(SECRET), "{broken}: {shown}");
        assert!(!shown.contains(f.connector.to_str().unwrap()), "{broken}");
        // No rewrite happened.
        assert_eq!(std::fs::read(config(&f)).ok(), before, "{broken}");
        let home = HermesHome::instance_at(&f.connector, f.id.as_str()).unwrap();
        let err = home.rewrite_model_address(&route.base_url).unwrap_err();
        assert!(!format!("{err} {err:?}").contains(SECRET), "{broken}");
    }
}

/// B5K-01: a record with fields the connector does not write keeps every
/// byte but the one address; the copy then fails its lockdown on the extra
/// field (nothing is silently narrowed or dropped).
#[tokio::test]
async fn b5k_home_rewrite_record_keeps_unknown_fields_byte_for_byte() {
    for extra in [
        r#","note":"kept""#,
        r#","meta":{"a":[1,2,{"b":null}],"c":"x"}"#,
        // A top-level string that holds the old address too.
        &format!(r#","other":"{}""#, url(OLD_PORT)),
    ] {
        let f = earlier_run().await;
        let t = std::fs::read_to_string(pin(&f)).unwrap();
        let t = format!("{}{extra}}}\n", t.trim_end().strip_suffix('}').unwrap());
        std::fs::write(pin(&f), &t).unwrap();
        let home = HermesHome::instance_at(&f.connector, f.id.as_str()).unwrap();
        let done = home.rewrite_model_address(&url(NEW_PORT)).unwrap();
        assert!(done.record && done.config);
        let after = std::fs::read_to_string(pin(&f)).unwrap();
        assert_eq!(
            after,
            t.replacen(
                &format!("\"base_url\":\"{}\"", url(OLD_PORT)),
                &format!("\"base_url\":\"{}\"", url(NEW_PORT)),
                1
            ),
            "{extra}: only the address changed, trailing newline included"
        );
        assert!(after.contains(extra.trim_start_matches(',')));
        // The lockdown refuses the record's extra field, before and after.
        let (rt, _) = runtime(&f.connector, NEW_PORT);
        assert!(rt.verify(&f.rec, &f.spec).await.is_err(), "{extra}");
    }
    // Same address, extra field: nothing is written, the lockdown refuses.
    let f = earlier_run().await;
    let t = std::fs::read_to_string(pin(&f)).unwrap();
    let t = format!("{},\"note\":\"x\"}}", t.strip_suffix('}').unwrap());
    std::fs::write(pin(&f), &t).unwrap();
    let (rt, _) = runtime(&f.connector, OLD_PORT);
    assert!(rt.verify(&f.rec, &f.spec).await.is_err());
    assert_eq!(std::fs::read_to_string(pin(&f)).unwrap(), t);
}

/// B5K-01: a record the rewrite cannot change surgically is refused.
#[tokio::test]
async fn b5k_home_rewrite_record_with_an_unexpected_layout_is_refused() {
    let f = earlier_run().await;
    // The address twice under the key: not one place to change.
    let t = std::fs::read_to_string(pin(&f)).unwrap();
    let t = format!(
        "{},\"base_url\":\"{}\"}}",
        t.strip_suffix('}').unwrap(),
        url(OLD_PORT)
    );
    std::fs::write(pin(&f), &t).unwrap();
    let home = HermesHome::instance_at(&f.connector, f.id.as_str()).unwrap();
    assert!(home.rewrite_model_address(&url(NEW_PORT)).is_err());
    assert_eq!(std::fs::read_to_string(pin(&f)).unwrap(), t);
}

/// A stand-in for `hermes gateway run`: it logs its start into the home and
/// stays until its parent is gone. It serves no A2A: the start cannot become
/// ready, which is what the test needs not (it stops at the spawn).
const STUB: &str = r#"#!/bin/sh
if [ "$1" = --version ]; then
  echo 'Hermes Agent vgit.b5f15a6 (2026.9.24) · stable · local b5f15a6d3188'
  echo "Install directory: $(cd "$(dirname "$0")" && pwd -P)/src"
  exit 0
fi
trap 'rm -f "$HERMES_HOME/gateway.pid"; exit 0' TERM
printf '{"pid": %s, "kind": "hermes-gateway", "start_time": %s.0}\n' "$$" "$(date +%s)" > "$HERMES_HOME/gateway.pid.tmp"
mv "$HERMES_HOME/gateway.pid.tmp" "$HERMES_HOME/gateway.pid"
echo "start $$" >> "$HERMES_HOME/stub.log"
while kill -0 "$PPID" 2>/dev/null; do sleep 0.05; done
"#;

/// B5K-02: the REAL `start_once` (no fake start) over a populated home, on
/// another proxy port than the home names: the pool-side refresh runs
/// before the lockdown, so the gateway is spawned (the stub logs its
/// start), Hermes's stale `backups/` are gone, the session data and every
/// other file are as they were, and only the two addresses changed.
///
/// Not shown here (J3 on the test machine, with the real Hermes): that the gateway
/// becomes ready on the real A2A listener and that a continued conversation
/// in the kept `state.db` answers after the restart. The stub serves no
/// A2A, so the start does not become ready.
#[tokio::test]
async fn b5k_home_rewrite_real_start_once_follows_the_proxy_over_a_populated_home() {
    use std::os::unix::fs::PermissionsExt as _;
    let f = earlier_run().await;
    // A populated home: a session directory, Hermes's stale backups.
    let home_dir = &f.spec.dir;
    std::fs::create_dir_all(home_dir.join("sessions")).unwrap();
    std::fs::write(home_dir.join("sessions").join("s1.json"), b"{\"turns\":3}").unwrap();
    std::fs::create_dir_all(home_dir.join("backups").join("config")).unwrap();
    std::fs::write(
        home_dir
            .join("backups")
            .join("config")
            .join("config.yaml.good.1"),
        std::fs::read(config(&f)).unwrap(),
    )
    .unwrap();
    std::fs::write(home_dir.join("config.yaml.bak"), b"old copy").unwrap();
    let bin_dir = f.dir.path().join("bin");
    std::fs::create_dir_all(bin_dir.join("src")).unwrap();
    let bin = bin_dir.join("hermes");
    std::fs::write(&bin, STUB).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let cfg_before = std::fs::read_to_string(config(&f)).unwrap();
    let skip = |p: &Path| {
        // The start rewrites the `.env` (port, secrets), removes the stale
        // copies, and the stub writes its own files.
        let rel = p.strip_prefix(f.spec.dir.parent().unwrap()).unwrap();
        let rel = rel.to_string_lossy();
        rel.ends_with("/.env")
            || rel.contains("/backups/")
            || rel.ends_with("config.yaml.bak")
            || rel.ends_with("stub.log")
            || rel.ends_with("gateway.log")
            // The gateway start's own clearing (not the rewrite): files
            // the connector did not write and the memory directory.
            || rel.ends_with("/notes.txt")
            || rel.contains("/memories/")
            || rel.ends_with("gateway.pid")
            || rel.contains(".batonly-gateway")
            || rel.ends_with(".pid")
    };
    let before: Vec<_> = others(&f).into_iter().filter(|(p, _)| !skip(p)).collect();

    let (rt, route) = runtime_with(&f.connector, NEW_PORT, bin);
    rt.register_profile(&f.rec).unwrap();
    rt.add_token(&f.rec, &crate::instances::runtime::RuntimeToken::mint())
        .await
        .unwrap();
    // The first call starts the gateway in the background.
    let first = rt.ensure_running(&f.id, "t1").await;
    assert!(
        !matches!(
            first,
            StartState::Unavailable {
                code: "no_task_token" | "no_home",
                ..
            }
        ),
        "the copy can start"
    );
    let log = home_dir.join("stub.log");
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while !log.exists() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let spawned = log.exists();
    let cfg_after = std::fs::read_to_string(config(&f)).unwrap();
    let after: Vec<_> = others(&f).into_iter().filter(|(p, _)| !skip(p)).collect();
    let backups_left = home_dir.join("backups").join("config").exists()
        && std::fs::read_dir(home_dir.join("backups").join("config"))
            .unwrap()
            .count()
            > 0;
    let bak_left = home_dir.join("config.yaml.bak").exists();
    rt.shutdown().await;
    assert!(
        spawned,
        "the gateway was spawned: the lockdown passed after the refresh"
    );
    assert_eq!(
        cfg_after,
        cfg_before.replacen(&url(OLD_PORT), &route.base_url, 1)
    );
    assert!(!backups_left && !bak_left, "the stale copies are gone");
    // The model record changed in its address only; every other file is
    // as it was (the session directory and `state.db` included).
    assert_eq!(
        before.iter().map(|(p, _)| p).collect::<Vec<_>>(),
        after.iter().map(|(p, _)| p).collect::<Vec<_>>(),
        "the same files"
    );
    for ((pa, a), (_, b)) in before.iter().zip(&after) {
        if pa == &pin(&f) {
            assert_eq!(
                String::from_utf8(a.clone())
                    .unwrap()
                    .replacen(&url(OLD_PORT), &route.base_url, 1)
                    .as_bytes(),
                b.as_slice()
            );
        } else {
            assert_eq!(a, b, "{pa:?}");
        }
    }
    assert!(home_dir.join("sessions").join("s1.json").exists());
}

/// B5K-04: both files are validated before either is written: a record the
/// rewrite refuses leaves `config.yaml` byte-unchanged too.
#[tokio::test]
async fn b5k_home_rewrite_a_refused_record_leaves_both_files_unchanged() {
    let f = earlier_run().await;
    let t = std::fs::read_to_string(pin(&f)).unwrap();
    let t = format!(
        "{},\"base_url\":\"{}\"}}",
        t.strip_suffix('}').unwrap(),
        url(OLD_PORT)
    );
    std::fs::write(pin(&f), &t).unwrap();
    let cfg = std::fs::read(config(&f)).unwrap();
    let home = HermesHome::instance_at(&f.connector, f.id.as_str()).unwrap();
    assert!(home.rewrite_model_address(&url(NEW_PORT)).is_err());
    assert_eq!(std::fs::read(config(&f)).unwrap(), cfg, "config.yaml");
    assert_eq!(std::fs::read_to_string(pin(&f)).unwrap(), t, "record");
}

/// B5K-04: the record's write fails after `config.yaml` was written: the
/// `config.yaml` is put back, both files are as they were, and a retry
/// repairs them.
#[tokio::test]
async fn b5k_home_rewrite_a_failed_second_write_restores_the_first() {
    use std::os::unix::fs::PermissionsExt as _;
    let f = earlier_run().await;
    let (cfg, rec) = (
        std::fs::read(config(&f)).unwrap(),
        std::fs::read(pin(&f)).unwrap(),
    );
    let ns = f.spec.dir.parent().unwrap().to_path_buf();
    // No new file can be made beside the home (the record's temp file); the
    // home itself, one level down, stays writable.
    std::fs::set_permissions(&ns, std::fs::Permissions::from_mode(0o500)).unwrap();
    // Running as root: permissions do not hold, so the write cannot be made
    // to fail this way and there is nothing to show (as in profile.rs's
    // `backups/config` test).
    let probe = ns.join("b5k-probe");
    if std::fs::write(&probe, "x").is_ok() {
        let _ = std::fs::remove_file(&probe);
        std::fs::set_permissions(&ns, std::fs::Permissions::from_mode(0o700)).unwrap();
        return;
    }
    let home = HermesHome::instance_at(&f.connector, f.id.as_str()).unwrap();
    let r = home.rewrite_model_address(&url(NEW_PORT));
    std::fs::set_permissions(&ns, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(r.is_err(), "the second write failed");
    assert_eq!(
        std::fs::read(config(&f)).unwrap(),
        cfg,
        "config.yaml put back"
    );
    assert_eq!(std::fs::read(pin(&f)).unwrap(), rec, "record untouched");
    // A retry repairs both.
    let done = home.rewrite_model_address(&url(NEW_PORT)).unwrap();
    assert!(done.config && done.record);
    let (rt, _) = runtime(&f.connector, NEW_PORT);
    rt.verify(&f.rec, &f.spec).await.unwrap();
}
