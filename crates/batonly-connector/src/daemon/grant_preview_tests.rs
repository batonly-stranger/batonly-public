//! `grant.preview` on a real daemon (fake runtime, a fixed clock, a peer
//! file): what it answers, that the issue then stores the very grant it
//! built, its refusals, and that it changes nothing.
//!
//! Not covered here: `mixed_payer` and `mode_not_served` (they need
//! per-requester copies; the preview runs the issue's own `check_grant`
//! through `publish_refusal`, which `copies_e2e` covers for the issue) and
//! `mode2_*` (they need the Mode 2 proxy; the same `publish_refusal` path,
//! covered by the issue's Mode 2 tests).

use std::sync::Arc;
use std::time::Duration;

use batonly_core::a2a::TaskState;
use batonly_core::grant::SkillPolicy;
use batonly_core::types::{DeviceId, Timestamp};
use batonly_relay_client::device_dir;
use serde_json::{Value, json};

use crate::clock::ManualClock;
use crate::daemon::config::{AgentSpec, GrantSpec, SkillSpec, StarterAsk};
use crate::daemon::{Daemon, DaemonOptions};
use crate::runtime::fake::{FakeAdapter, openclaw_like};

/// A pinned, verified device from seed `seed`, with a usable encryption
/// key unless `bad_key`.
fn pin(seed: u8, bad_key: bool) -> device_dir::StoredPeer {
    let dk = batonly_core::crypto::DeviceKey::from_seed(&[seed; 32]);
    let at = Timestamp::from_unix_millis(1_700_000_000_000);
    let enc = if bad_key { [0_u8; 32] } else { [9_u8; 32] };
    device_dir::StoredPeer {
        record: batonly_core::pairing::PeerRecord {
            device_id: dk.device_id(),
            name: None,
            enc_key: batonly_core::crypto::EncKeyStatement::sign(&dk, &enc, at),
            relay: "ws://127.0.0.1:9".into(),
            versions: vec![1],
            features: Vec::new(),
            paired_at: at,
            safety_code: batonly_core::pairing::SafetyCode::from_hash(&[0; 64]),
            safety_code_verified: true,
            safety_code_version: 2,
            safety_code_verified_at: None,
            role: batonly_core::pairing::Role::Inviter,
            own_device: false,
            joined_by_link: false,
        },
        last_seq_sent: 0,
        last_seq_received: 0,
        seen: Vec::new(),
        peer_paired_at_ms: Some(1_699_999_999_000),
    }
}

struct Rig {
    daemon: Daemon,
    fake: FakeAdapter,
    _dir: tempfile::TempDir,
    peer: DeviceId,
}

impl Rig {
    fn shared(&self) -> &super::Shared {
        &self.daemon.shared
    }

    fn wire(&self) -> &crate::daemon::wire::WireStore {
        &self.daemon.shared.sealer.wire
    }
}

/// A daemon serving agent `research` (skills `summarise`, `translate`),
/// Mode 1, on a clock that stands still, with device 2 paired (and device
/// 3 paired with a key that can't be used).
async fn rig() -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let data = device_dir::DataDir::new(dir.path());
    data.ensure_root().unwrap();
    data.save_peer(&pin(2, false)).unwrap();
    data.save_peer(&pin(3, true)).unwrap();
    let clock: Arc<dyn crate::clock::Clock> = Arc::new(ManualClock::new(
        Timestamp::from_unix_millis(1_800_000_000_000),
    ));
    let fake = FakeAdapter::new(openclaw_like(), clock.clone());
    let skill = |id: &str| SkillSpec {
        id: id.into(),
        name: None,
        description: None,
        tags: Vec::new(),
    };
    let mut o = DaemonOptions::new(
        dir.path().to_path_buf(),
        vec![AgentSpec {
            id: "research".into(),
            name: None,
            description: None,
            skills: vec![skill("summarise"), skill("translate")],
            mode3: None,
        }],
        Arc::new(fake.clone()),
    );
    o.clock = clock;
    o.tick = Duration::from_secs(3600);
    o.relay_url = Some("ws://127.0.0.1:9".into());
    let daemon = Daemon::start(o).unwrap();
    assert!(daemon.wait_ready(Duration::from_secs(30)).await);
    Rig {
        daemon,
        fake,
        _dir: dir,
        peer: pin(2, false).record.device_id,
    }
}

fn new_spec() -> GrantSpec {
    GrantSpec {
        expect_new: true,
        skills: [("summarise".to_owned(), SkillPolicy::Ask)].into(),
        plain_chat: Some(SkillPolicy::Ask),
        default_skill_policy: SkillPolicy::Ask,
        ..GrantSpec::default()
    }
}

/// `spec` as a re-issue of what `preview` built on.
fn based(spec: GrantSpec, base: &Value) -> GrantSpec {
    GrantSpec {
        expect_new: false,
        base_grant_id: Some(base["base_grant_id"].as_str().unwrap().parse().unwrap()),
        base_revision: base["base_revision"].as_u64(),
        ..spec
    }
}

fn code(v: &Value) -> &str {
    v["code"].as_str().unwrap_or_default()
}

/// What the stores hold that a preview must not change: the command rows,
/// the grant rows, the peer's grant pointer, the grant and command events, and
/// what the runtime was asked to provision.
fn snapshot(r: &Rig) -> Value {
    let store = r.shared().orch.store();
    json!({
        "commands": r.wire().last_command_n().unwrap(),
        "grants": crate::daemon::list_grants(r.daemon.shared.data_dir.as_path())
            .unwrap()
            .iter()
            .map(|(p, g)| json!([p, g.to_value()]))
            .collect::<Vec<_>>(),
        "pointer": r.wire().meta(&format!("grant/{}", r.peer)).unwrap(),
        "open": store.open_tasks().unwrap().len(),
        // The events a grant write or a queued command would emit. The log's
        // `seq` is not compared: the daemon's own background loops (relay
        // reconnect, warnings) emit other events at any moment.
        // The other kinds are produced only by those loops, the status board
        // and the executor's side of a changing op: no preview path reaches
        // them, so the claim "no event" is held by these two kinds.
        "events": r
            .shared()
            .events
            .kept()
            .into_iter()
            .filter(|e| matches!(e["type"].as_str(), Some("grant.changed" | "command.done")))
            .collect::<Vec<_>>(),
        "provisioned": r.fake.provisioned_peers().len(),
    })
}

/// The preview's unsigned grant is the one the issue then signs and
/// stores, for a new grant (but its fresh ID) and for a re-issue (the
/// whole document); the re-issue's changes are the fields that differ.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grant_preview_matches_what_issue_stores() {
    let r = rig().await;
    let s = r.shared();
    let p = s.preview_grant(&r.peer, &new_spec()).await.unwrap();
    assert!(p.base.is_none() && p.diff.widens);
    let issued = s.issue_grant(&r.peer, &new_spec()).await.unwrap();
    let mut stored = issued.clone();
    stored.signatures.clear();
    let mut built = p.grant.clone();
    built.grant_id = stored.grant_id.clone();
    assert_eq!(built, stored);
    // A re-issue: wider skill, a longer expiry, a spend cap.
    let base = s
        .preview_grant(&r.peer, &new_spec())
        .await
        .map(|p| p.to_value());
    // `expect_new` against a live grant is refused as the issue refuses it.
    assert!(base.is_err());
    let plain = GrantSpec {
        expect_new: false,
        ..new_spec()
    };
    let base = s.preview_grant(&r.peer, &plain).await.unwrap().to_value();
    assert_eq!(base["base_grant_id"], json!(issued.grant_id));
    assert_eq!(base["base_revision"], 1);
    let wider = based(
        GrantSpec {
            skills: [("summarise".to_owned(), SkillPolicy::Auto)].into(),
            expires_in_days: Some(120),
            spend_usd: Some("0.75".into()),
            ..new_spec()
        },
        &base,
    );
    let p = s.preview_grant(&r.peer, &wider).await.unwrap();
    let v = p.to_value();
    assert_eq!(v["widens"], true, "{v}");
    let fields: Vec<&str> = v["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["field"].as_str().unwrap())
        .collect();
    assert_eq!(
        fields,
        vec!["skill_policy", "caps.spend_usd", "expires_at"],
        "{v}"
    );
    assert_eq!(v["changes"][0]["skill_id"], "summarise");
    assert_eq!(v["changes"][0]["from"], "ask");
    assert_eq!(v["changes"][0]["to"], "auto");
    let issued = s.issue_grant(&r.peer, &wider).await.unwrap();
    let mut stored = issued.clone();
    stored.signatures.clear();
    assert_eq!(
        p.grant, stored,
        "the issue stored another grant than previewed"
    );
    r.daemon.shutdown().await;
}

/// The spec of the live revision previews as no change: empty, not wider,
/// based on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grant_preview_of_no_change_is_empty() {
    let r = rig().await;
    let s = r.shared();
    let g = s.issue_grant(&r.peer, &new_spec()).await.unwrap();
    let v = s
        .preview_grant(
            &r.peer,
            &GrantSpec {
                expect_new: false,
                base_grant_id: Some(g.grant_id.clone()),
                base_revision: Some(1),
                ..new_spec()
            },
        )
        .await
        .unwrap()
        .to_value();
    assert_eq!(v["changes"], json!([]), "{v}");
    assert_eq!(v["widens"], false);
    assert_eq!(v["base_revision"], 1);
    assert_eq!(v["restarts_runtime"], false);
    assert_eq!(v["affected_requesters"], json!([]));
    assert_eq!(v["running_tasks"], 0);
    assert_eq!(v["warnings"], json!([]));
    assert!(v.get("payer_switch").is_none() && v.get("starter_exposure").is_none());
    r.daemon.shutdown().await;
}

/// The refusals that need no write, coded as the issue codes them, and the
/// issue answers the same code for the same spec.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grant_preview_refusals_are_the_issues() {
    let r = rig().await;
    let s = r.shared();
    let unknown = pin(4, false).record.device_id;
    let bad_key = pin(3, true).record.device_id;
    let cases: Vec<(&DeviceId, Value, &str)> = vec![
        (&r.peer, json!({"nope": 1}), "bad_request"),
        (&r.peer, json!({"modes": "1"}), "bad_request"),
        (&unknown, json!({"expect_new": true}), "no_peer_named"),
        (&bad_key, json!({"expect_new": true}), "peer_key_unusable"),
        (
            &r.peer,
            json!({"expect_new": true, "starter": {}}),
            "starter_needs_a_paid",
        ),
        (
            &r.peer,
            json!({"expect_new": true, "kept_starter": {"research": {"tasks": 3, "spend_usd": "0.25"}}}),
            "starter_not_kept",
        ),
        // A mode this connector does not serve: the build's refusal, with
        // no code of its own.
        (
            &r.peer,
            json!({"expect_new": true, "modes": [2]}),
            "command_failed",
        ),
        (
            &r.peer,
            json!({"expect_new": true, "agents": ["nobody"]}),
            "command_failed",
        ),
    ];
    for (peer, spec, want) in cases {
        let e = s.grant_preview_answer(peer, Some(&spec)).await.unwrap_err();
        assert_eq!(code(&e), want, "{spec}: {e}");
        assert_eq!(e["ok"], false);
        // The issue refuses it with the same code.
        if want != "bad_request" {
            let parsed: GrantSpec = serde_json::from_value(spec.clone()).unwrap();
            let e = s.issue_grant(peer, &parsed).await.unwrap_err();
            assert_eq!(
                e.code().unwrap_or("command_failed"),
                want,
                "issue of {spec}: {e}"
            );
        }
    }
    // A preview needs no base: one that names a stale base is refused as
    // the issue refuses it.
    let e = s
        .grant_preview_answer(
            &r.peer,
            Some(&json!({"base_grant_id": "0190a5e0-0000-7000-8000-000000000001", "base_revision": 1})),
        )
        .await
        .unwrap_err();
    assert_eq!(code(&e), "command_failed", "{e}");
    r.daemon.shutdown().await;
}

/// A preview writes, signs, queues, provisions and emits nothing, whether
/// it answers or refuses.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::many_single_char_names)] // the rig, its daemon, a grant, a value
async fn grant_preview_changes_nothing() {
    let r = rig().await;
    let s = r.shared();
    let before = snapshot(&r);
    let p = s
        .grant_preview_answer(&r.peer, Some(&json!({"expect_new": true})))
        .await;
    assert!(p.is_ok(), "{p:?}");
    let _ = s
        .grant_preview_answer(&r.peer, Some(&json!({"expect_new": true, "starter": {}})))
        .await
        .unwrap_err();
    assert_eq!(snapshot(&r), before);
    // And over a live grant.
    let g = s.issue_grant(&r.peer, &new_spec()).await.unwrap();
    let before = snapshot(&r);
    let spec = json!({
        "base_grant_id": g.grant_id, "base_revision": 1,
        "skills": {"summarise": "auto", "translate": "auto"},
        "plain_chat": "auto", "default_skill_policy": "auto",
    });
    let v = s.grant_preview_answer(&r.peer, Some(&spec)).await.unwrap();
    assert_eq!(v["widens"], true, "{v}");
    assert_eq!(snapshot(&r), before);
    assert_eq!(s.grant_for(&r.peer).unwrap().unwrap(), g);
    r.daemon.shutdown().await;
}

/// `restarts_runtime` is what the runtime says a provisioning would do (a
/// new peer on a runtime that restarts for one); `affected_requesters` and
/// `running_tasks` are the tasks running on the shared runtime then. Once
/// the peer is provisioned, a re-issue restarts nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grant_preview_restarts_runtime_for_a_new_peer() {
    let r = rig().await;
    let s = r.shared();
    let spec = Some(json!({"expect_new": true}));
    let v = s
        .grant_preview_answer(&r.peer, spec.as_ref())
        .await
        .unwrap();
    assert_eq!(v["restarts_runtime"], false, "{v}");
    r.fake.set_provision_restarts(true);
    let other = pin(5, false).record.device_id;
    let store = s.orch.store();
    for (id, state) in [
        ("t-run", TaskState::Working),
        ("t-wait", TaskState::AuthRequired),
    ] {
        let mut t = crate::store::tests::record(id, &format!("m-{id}"), state);
        t.requester = other.clone();
        t.agent_id = "research".into();
        store.insert_task(&t, &[]).unwrap();
    }
    let v = s
        .grant_preview_answer(&r.peer, spec.as_ref())
        .await
        .unwrap();
    assert_eq!(v["restarts_runtime"], true, "{v}");
    assert_eq!(v["affected_requesters"], json!([other]));
    assert_eq!(v["running_tasks"], 1);
    let g = s.issue_grant(&r.peer, &new_spec()).await.unwrap();
    let v = s
        .grant_preview_answer(
            &r.peer,
            Some(&json!({"base_grant_id": g.grant_id, "base_revision": 1, "plain_chat": "ask"})),
        )
        .await
        .unwrap();
    assert_eq!(v["restarts_runtime"], false, "{v}");
    assert_eq!(v["running_tasks"], 0);
    r.daemon.shutdown().await;
}

/// The one parser of `grant.issue` and `grant.preview`: `{}` when absent,
/// `bad_request` for a member it does not know.
#[test]
fn grant_preview_parses_the_issues_spec() {
    let s = super::parse_grant_spec(Some(&json!({"starter": {"tasks": 2}}))).unwrap();
    assert_eq!(
        s.starter,
        Some(StarterAsk {
            tasks: Some(2),
            spend_usd: None
        })
    );
    assert_eq!(super::parse_grant_spec(None).unwrap(), GrantSpec::default());
    let e = super::parse_grant_spec(Some(&json!({"confirmed": true}))).unwrap_err();
    assert_eq!(code(&e), "bad_request");
}
