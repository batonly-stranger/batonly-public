//! C105 (#1851; Tess, Windows 235, 17 Dec): after the owner said "Remove"
//! to OpenClaw's codex entry, sharing that stops puts it back (C61), and
//! the next check refused it twice: on the gateway settings line with its
//! remover, and on the Lockdown line with no code. With no connector
//! running the Lockdown line now leaves out exactly the settings the
//! gateway settings line refuses (Randy's named exclusion), so the box has
//! one next step for them and the check still fails on that line. With a
//! connector running the Lockdown line refuses as before. The start is
//! unchanged (it removes the codex entry on a remembered yes in its own
//! folder, and refuses what is left before it writes).

use batonly_connector::config_backup::Store;
use batonly_connector::daemon::doctor::{OPENCLAW_SETTINGS_REFUSED, Status};
use batonly_connector::runtime::openclaw::{onboard_defaults, put_back};

use super::*;

const CODEX: &str = "plugins.entries.codex";

#[tokio::test]
async fn off_then_on_with_a_remembered_codex_removal_gives_only_the_remover() {
    let onboard = json!({"config": {"sessionCatalog": {"enabled": false}}});
    let t = setup(json!({"plugins": {"entries": {"codex": onboard.clone()}}})).await;
    // The owner's "Remove" (the yes is remembered).
    let store = Store::open(&t.dir.path().join("data")).unwrap();
    let record = t.dir.path().join(onboard_defaults::RECORD_FILE);
    onboard_defaults::remove(
        t.control.as_ref(),
        &store,
        &t.cfg.config_path,
        AGENT,
        &[CODEX.to_owned()],
        &record,
    )
    .await
    .unwrap();
    assert!(onboard_defaults::yes_path(&record).exists());
    // Sharing on, then off: the codex entry is put back.
    let a = t.adapter().await;
    assert!(matches!(a.readiness().await, Readiness::Ready { .. }));
    drop(a);
    put_back::put_back(t.control.as_ref(), &t.cfg.config_path, t.dir.path())
        .await
        .unwrap();
    assert_eq!(t.config()["plugins"]["entries"]["codex"], onboard);

    // The check before the next Turn sharing on: the gateway settings line
    // refuses it with its remover, so the check does not pass ...
    let kept = gateway_settings_line(&t).await;
    assert_eq!(kept.status, Status::Fail);
    let code = kept.code.as_ref().expect("a code");
    assert_eq!(code.code, OPENCLAW_SETTINGS_REFUSED);
    assert!(
        code.params
            .iter()
            .any(|(k, v)| *k == "removable" && v == CODEX),
        "{:?}",
        code.params
    );
    // ... and the Lockdown line, with no connector running, leaves it to
    // that line: one next step in the box.
    let line = lockdown_line(&t, false).await;
    assert_eq!(line.status, Status::Pass, "{}", line.detail);
    assert!(line.code.is_none());

    // A connector running: the Lockdown line refuses as before.
    let line = lockdown_line(&t, true).await;
    assert_eq!(line.status, Status::Fail);
    assert_eq!(lockdown_part(&line), "gateway");

    // The start is unchanged: it still refuses the entry before it writes
    // anything (here its remembered removal does not run: it acts only in
    // a connector's own `<data>/connector` folder).
    let e = OpenClawAdapter::start(t.cfg.clone(), t.control.clone())
        .await
        .expect_err("the start refuses it");
    assert!(e.to_string().contains(CODEX), "{e}");
}
