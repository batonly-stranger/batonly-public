//! C105 (#1851; Tess, Mac, fresh OpenClaw: line 2): the owner pressed
//! "Remove them" for OpenClaw's setup settings (the codex entry and
//! `skills.install`), shared, then turned sharing off and on. Put-back
//! (C61) restores them, as Sam decided, and the check asked "Remove them"
//! again. The next start removes them by itself on the owner's remembered
//! yes, by value, before its own check; so with no connector running the
//! check does not refuse what that start removes. A value other than the
//! one the owner said yes to, a connector running, or a folder that is not
//! a connector's own are judged as before.

use batonly_connector::config_backup::Store;
use batonly_connector::daemon::doctor::{Check, OPENCLAW_SETTINGS_REFUSED, Status};
use batonly_connector::runtime::openclaw::doctor::{DoctorInput, checks};
use batonly_connector::runtime::openclaw::{onboard_defaults, put_back};

use super::*;

const SETTINGS: [&str; 2] = ["plugins.entries.codex", "skills.install"];

/// The doctor's lines for `t`, from the connector's folder `cdir`.
async fn lines(t: &T, cdir: &Path, connector_running: bool) -> Vec<Check> {
    let input = DoctorInput {
        gateway_url: &t.cfg.gateway_url,
        agent_id: AGENT,
        config_path: &t.cfg.config_path,
        config_port: t.oc.port(),
        allow_unreviewed: false,
        records_dir: cdir,
        gateway_wait: Duration::ZERO,
        lookup: None,
        copies: false,
        copies_retry: false,
        connector_running,
    };
    checks(&input, t.control.as_ref()).await
}

fn line<'a>(all: &'a [Check], name: &str) -> &'a Check {
    all.iter()
        .find(|c| c.name == name)
        .unwrap_or_else(|| panic!("no {name} line"))
}

fn removable(c: &Check) -> String {
    let code = c.code.as_ref().expect("a code");
    assert_eq!(code.code, OPENCLAW_SETTINGS_REFUSED);
    code.params
        .iter()
        .find(|(k, _)| *k == "removable")
        .map(|(_, v)| v.clone())
        .unwrap_or_default()
}

#[tokio::test]
async fn off_then_on_after_remove_passes_and_a_changed_value_still_asks() {
    let codex = json!({"config": {"sessionCatalog": {"enabled": false}}});
    let install = json!({"nodeManager": "npm"});
    let mut t = setup(json!({
        "plugins": {"entries": {"codex": codex.clone()}},
        "skills": {"install": install.clone()},
    }))
    .await;
    // A connector's own folder, `<data>/connector`, as the start requires.
    let cdir = t.dir.path().join("connector");
    std::fs::create_dir_all(&cdir).unwrap();
    t.cfg.workspace_root = cdir.clone();
    t.cfg.journal_path = cdir.join("journal.json");
    let names: Vec<String> = SETTINGS.iter().map(|s| (*s).to_owned()).collect();

    // Line 1: the first check asks, the owner says "Remove them".
    let first = lines(&t, &cdir, false).await;
    assert_eq!(
        line(&first, "OpenClaw gateway settings").status,
        Status::Fail
    );
    let store = Store::open(t.dir.path()).unwrap();
    let record = cdir.join(onboard_defaults::RECORD_FILE);
    onboard_defaults::remove(
        t.control.as_ref(),
        &store,
        &t.cfg.config_path,
        AGENT,
        &names,
        &record,
    )
    .await
    .unwrap();
    let a = t.adapter().await;
    assert!(matches!(a.readiness().await, Readiness::Ready { .. }));
    drop(a);
    // Sharing off: put back as they were (C61).
    put_back::put_back(t.control.as_ref(), &t.cfg.config_path, &cdir)
        .await
        .unwrap();
    let back = t.config();
    assert_eq!(back["plugins"]["entries"]["codex"], codex);
    assert_eq!(back["skills"]["install"], install);

    // Line 2: the check before Turn sharing on does not ask again.
    let all = lines(&t, &cdir, false).await;
    let kept = line(&all, "OpenClaw gateway settings");
    assert_eq!(kept.status, Status::Pass, "{}", kept.detail);
    assert!(kept.code.is_none());
    for n in SETTINGS {
        assert!(kept.detail.contains(n), "{}", kept.detail);
    }
    let lockdown = line(&all, "Lockdown");
    assert_eq!(lockdown.status, Status::Pass, "{}", lockdown.detail);
    // A connector running: judged as before.
    let running = lines(&t, &cdir, true).await;
    let kept = line(&running, "OpenClaw gateway settings");
    assert_eq!(kept.status, Status::Fail);
    assert_eq!(removable(kept), SETTINGS.join(","));
    // Not a connector's own folder: the start would not remove them.
    let elsewhere = lines(&t, t.dir.path(), false).await;
    assert_eq!(
        line(&elsewhere, "OpenClaw gateway settings").status,
        Status::Fail
    );
    // The start removes them by itself, then serves.
    let a = t.adapter().await;
    assert!(matches!(a.readiness().await, Readiness::Ready { .. }));
    drop(a);
    let now = t.config();
    assert!(now.pointer("/plugins/entries/codex").is_none(), "{now}");
    assert!(now.pointer("/skills/install").is_none(), "{now}");

    // A value other than the one the owner said yes to: still asked.
    put_back::put_back(t.control.as_ref(), &t.cfg.config_path, &cdir)
        .await
        .unwrap();
    let mut yes: Value =
        serde_json::from_slice(&std::fs::read(onboard_defaults::yes_path(&record)).unwrap())
            .unwrap();
    for e in yes["entries"].as_array_mut().unwrap() {
        if e["name"] == "skills.install" {
            e["value"] = json!({"nodeManager": "pnpm"});
        }
    }
    std::fs::write(
        onboard_defaults::yes_path(&record),
        serde_json::to_vec(&yes).unwrap(),
    )
    .unwrap();
    let all = lines(&t, &cdir, false).await;
    let kept = line(&all, "OpenClaw gateway settings");
    assert_eq!(kept.status, Status::Fail);
    assert_eq!(removable(kept), SETTINGS.join(","));
}

/// Randy's limit: `tools.profile` is passed only when both OpenClaw
/// versions are known, as the start removes it only then.
#[tokio::test]
async fn a_remembered_tool_profile_with_a_version_not_known_still_asks() {
    let mut t = unreviewed(json!({"tools": {"profile": "full"}})).await;
    let cdir = t.dir.path().join("connector");
    std::fs::create_dir_all(&cdir).unwrap();
    t.cfg.workspace_root = cdir.clone();
    t.cfg.journal_path = cdir.join("journal.json");
    let store = Store::open(t.dir.path()).unwrap();
    let record = cdir.join(onboard_defaults::RECORD_FILE);
    let profile = vec!["tools.profile".to_owned()];
    onboard_defaults::remove(
        t.control.as_ref(),
        &store,
        &t.cfg.config_path,
        AGENT,
        &profile,
        &record,
    )
    .await
    .unwrap();
    let a = t.adapter().await;
    assert!(matches!(a.readiness().await, Readiness::Ready { .. }));
    drop(a);
    put_back::put_back(t.control.as_ref(), &t.cfg.config_path, &cdir)
        .await
        .unwrap();
    let root = t.config();
    assert_eq!(root["tools"]["profile"], json!("full"));
    let known = [Some("2026.11.4"), Some("2026.11.4")];
    assert_eq!(
        onboard_defaults::removed_by_itself(t.control.as_ref(), &root, AGENT, &record, known).await,
        Some(profile.clone())
    );
    // Both known: the check names what the start will remove.
    let all = lines(&t, &cdir, false).await;
    let kept = line(&all, "OpenClaw gateway settings");
    assert_eq!(kept.status, Status::Pass, "{}", kept.detail);
    assert!(kept.detail.contains("tools.profile"), "{}", kept.detail);
    // A version not known: the start would not remove it, so neither
    // does the check pass it.
    for versions in [[Some("2026.11.4"), None], [None, Some("2026.11.4")]] {
        assert_eq!(
            onboard_defaults::removed_by_itself(
                t.control.as_ref(),
                &root,
                AGENT,
                &record,
                versions
            )
            .await,
            None
        );
    }
    *t.control.gateway_version.lock().unwrap() = None;
    let all = lines(&t, &cdir, false).await;
    assert!(
        !all.iter()
            .any(|c| c.name == "OpenClaw gateway settings" && c.status == Status::Pass),
        "{all:#?}"
    );
}
