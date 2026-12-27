//! A's own say over Mode 2 sends (grant.md § Caps): the mode and the spend
//! cap are A's, every key stays within A's local ceiling, and A hears of a
//! re-issued grant that offers more than before.

#![allow(clippy::missing_panics_doc)]

use std::sync::Arc;

use batonly_client::credentials::OpenRouterProvider;
use batonly_client::credentials::mock::{MGMT_KEY, MockOpenRouter};
use batonly_client::model::Caps;
use batonly_client::requester::{KeyCeiling, Received, Requester, SendTask};
use batonly_core::crypto::{DeviceKey, EncKeyStatement, EncryptionSecret};
use batonly_core::envelope::{Payload, SealParams, new_envelope_id, seal_payload};
use batonly_core::jws::{self, DocumentType};
use batonly_core::pairing::{PeerRecord, Role, SafetyCode};
use batonly_core::types::{DeviceId, Timestamp, Usd};
use batonly_proxy::Secret;
use batonly_relay_client::device_dir::{DataDir, StoredPeer};
use serde_json::{Value, json};

/// A, paired with B, with a model key provider; B issues grants.
struct World {
    a: Requester,
    a_enc_pk: [u8; 32],
    b: DeviceKey,
    b_id: DeviceId,
    seq: u64,
    mock: MockOpenRouter,
    dir: tempfile::TempDir,
}

impl World {
    async fn new() -> Self {
        let mock = MockOpenRouter::start().await;
        let dir = tempfile::tempdir().unwrap();
        let now = Timestamp::now();
        let dd = DataDir::new(dir.path());
        let (me, _) = dd.identity(now).unwrap();
        let a_enc_pk = me.enc_keys.current().secret.public_key();
        let b = DeviceKey::generate().unwrap();
        let b_secret = EncryptionSecret::generate().unwrap();
        let b_id = b.device_id();
        dd.save_peer(&StoredPeer {
            record: PeerRecord {
                device_id: b_id.clone(),
                name: Some("Sam".into()),
                enc_key: EncKeyStatement::sign(&b, &b_secret.public_key(), now),
                relay: "ws://127.0.0.1:4100/v1/ws".into(),
                versions: vec![1],
                features: Vec::new(),
                paired_at: now,
                safety_code: SafetyCode::from_hash(&[0; 64]),
                safety_code_verified: true,
                safety_code_version: 2,
                safety_code_verified_at: None,
                role: Role::Joiner,
                own_device: false,
                joined_by_link: false,
            },
            last_seq_sent: 0,
            last_seq_received: 0,
            seen: Vec::new(),
            peer_paired_at_ms: None,
        })
        .unwrap();
        drop(me);
        let mut a = Requester::open(dir.path()).unwrap();
        a.set_credential_provider(Arc::new(
            OpenRouterProvider::new(&mock.base_url, Secret::new(MGMT_KEY)).unwrap(),
        ));
        renewals_at_once(&mut a);
        Self {
            a,
            a_enc_pk,
            b,
            b_id,
            seq: 0,
            mock,
            dir,
        }
    }

    /// B issues revision `revision` of its grant: one agent, `research`,
    /// in `modes`, with grant-level `caps`.
    fn issue(&mut self, revision: u64, modes: &Value, default_mode: u8, caps: &Value) {
        self.issue_agents(
            revision,
            &json!([agent("research", modes, default_mode)]),
            caps,
        );
    }

    /// B issues revision `revision` of its grant with `agents`.
    fn issue_agents(&mut self, revision: u64, agents: &Value, caps: &Value) {
        let mut g = json!({
            "v": 1,
            "grant_id": "019a7a3e-4000-7000-8000-000000000001",
            "revision": revision,
            "status": "active",
            "provider": self.b_id.as_str(),
            "requester": self.a.device_id().as_str(),
            "issued_at": "2026-11-12T14:05:00Z",
            "expires_at": null,
            "agents": agents,
            "caps": caps,
            "concurrent_tasks": 2,
            "timeouts": {"approval_s": 86400, "input_s": 86400},
            "restart": {},
            "mode2": {"providers": ["openrouter"], "formats": ["openai-chat-completions"]},
            "signatures": [],
        });
        let sig = jws::sign(&g, self.b.signing_key(), DocumentType::Grant).unwrap();
        g["signatures"] = json!([sig]);
        self.deliver("grant.issue", &json!({ "grant": g }));
    }

    /// Both devices hold the pair as own-device, as Mode 3 needs
    /// (mode3.md § 14.2): A's user marks B, and B's card for `research`,
    /// made for grant revision `grant_revision` and offering `modes` (the
    /// first is its default), says B marked A.
    fn own_devices(&mut self, grant_revision: u64, modes: &[u8]) {
        let b = self.b_id.clone();
        let card_modes: Vec<Value> = modes
            .iter()
            .map(|&m| match m {
                3 => json!({"mode": 3, "own_device": true, "sandbox": {
                    "image": "ghcr.io/x/tools@sha256:1829893486be257df5049ab3b7fc95afbd0fc09d89803cbc580bda1ba5386b29",
                    "size_mib": 1200,
                    "platforms": ["linux/arm64", "linux/amd64"],
                }}),
                m => json!({ "mode": m }),
            })
            .collect();
        self.a.mark_own_device(&b).unwrap();
        let mut card = json!({
            "name": "Research assistant",
            "description": "Reads and summarises.",
            "version": "1",
            "supportedInterfaces": [{
                "url": format!("batonly:{b}/agents/research"),
                "protocolBinding": "JSONRPC",
                "protocolVersion": "1.0",
            }],
            "capabilities": {"extensions": [{
                "uri": "https://batonly.ai/ext/compute/v1",
                "params": {
                    "v": 1,
                    "agent_id": "research",
                    "provider": b.as_str(),
                    "grant_id": "019a7a3e-4000-7000-8000-000000000001",
                    "grant_revision": grant_revision,
                    "card_revision": grant_revision,
                    "issued_at": "2026-11-12T14:05:00Z",
                    "modes": card_modes,
                    "default_mode": modes[0],
                    "caps": {"spend_usd": "5000"},
                },
            }]},
        });
        let sig = jws::sign(&card, self.b.signing_key(), DocumentType::AgentCard).unwrap();
        card["signatures"] = json!([sig]);
        self.deliver("card.update", &json!({ "cards": [card] }));
        assert!(self.a.holds_own_device(&b));
        self.a.mode3_send_allowed(&b, "research").unwrap();
    }

    /// A receives a `kind` payload from B.
    fn deliver(&mut self, kind: &str, body: &Value) {
        self.seq += 1;
        let now = Timestamp::now();
        let Value::Object(body) = body.clone() else {
            unreachable!()
        };
        let env = seal_payload(
            &SealParams {
                sender: &self.b,
                to: &self.a.device_id(),
                recipient_enc_pk: &self.a_enc_pk,
                id: new_envelope_id(now).unwrap(),
                ts: u64::try_from(now.unix_millis()).unwrap(),
                ttl: 3600,
            },
            &Payload::new(self.seq, kind, body),
        )
        .unwrap()
        .to_value();
        let got = self.a.receive(&env).unwrap();
        assert!(matches!(got, Received::Accepted { .. }), "{got:?}");
    }

    async fn send(&mut self, mode: Option<u8>, spend: Option<&str>) -> Result<u8, String> {
        self.send_shown(mode, spend, None).await
    }

    /// A send after A was shown the grant notices at `shown_ms`.
    async fn send_shown(
        &mut self,
        mode: Option<u8>,
        spend: Option<&str>,
        shown_ms: Option<u64>,
    ) -> Result<u8, String> {
        let req = SendTask {
            text: "Summarise this".into(),
            agent_id: Some("research".into()),
            mode,
            caps: Caps {
                spend_usd: spend.map(|s| s.parse().unwrap()),
                ..Caps::default()
            },
            notices_shown_ms: shown_ms,
            mode3: None,
            ..SendTask::default()
        };
        let b = self.b_id.clone();
        self.a
            .send_task_minting(&b, &req)
            .await
            .map(|v| v.mode)
            .map_err(|e| e.to_string())
    }

    fn minted(&self) -> usize {
        self.mock.state.all().len()
    }

    /// A's side closed and opened again (with its provider).
    fn reopen(self) -> Self {
        let World {
            a,
            a_enc_pk,
            b,
            b_id,
            seq,
            mock,
            dir,
        } = self;
        drop(a);
        let mut a = Requester::open(dir.path()).unwrap();
        a.set_credential_provider(Arc::new(
            OpenRouterProvider::new(&mock.base_url, Secret::new(MGMT_KEY)).unwrap(),
        ));
        renewals_at_once(&mut a);
        Self {
            a,
            a_enc_pk,
            b,
            b_id,
            seq,
            mock,
            dir,
        }
    }
}

/// A renewal is sized from its first read of the provider's figure: no
/// wait for it to settle (the tests of that wait set their own times).
fn renewals_at_once(a: &mut Requester) {
    a.set_renewal_settle(
        std::time::Duration::ZERO,
        std::time::Duration::ZERO,
        std::time::Duration::from_secs(3600),
    );
}

fn usd(s: &str) -> Usd {
    s.parse().unwrap()
}

/// One shared agent of a grant.
fn agent(id: &str, modes: &Value, default_mode: u8) -> Value {
    json!({
        "agent_id": id,
        "skills": {"summarise": "auto"},
        "default_skill_policy": "never",
        "modes": modes,
        "default_mode": default_mode,
    })
}

fn now_ms() -> u64 {
    u64::try_from(Timestamp::now().unix_millis()).unwrap()
}

/// A ceiling with this spend limit and a 30-hour life.
fn ceiling(spend: &str) -> KeyCeiling {
    KeyCeiling {
        spend_usd: usd(spend),
        lifetime_s: 30 * 3600,
    }
}

#[tokio::test]
async fn a_send_naming_no_mode_is_never_mode_2() {
    let mut w = World::new().await;
    // Mode 2 is the default, Mode 1 allowed: Mode 1.
    w.issue(1, &json!([1, 2]), 2, &json!({"spend_usd": "2.00"}));
    assert_eq!(w.send(None, None).await, Ok(1));
    assert_eq!(w.minted(), 0);
    // Mode 2 only: refused, nothing minted, even with a spend cap.
    w.issue(2, &json!([2]), 2, &json!({"spend_usd": "2.00"}));
    let e = w.send(None, None).await.unwrap_err();
    assert!(e.contains("--mode 2"), "{e}");
    let e = w.send(None, Some("0.50")).await.unwrap_err();
    assert!(e.contains("--mode 2"), "{e}");
    assert_eq!(w.minted(), 0);
    // Named, with A's own spend cap: Mode 2.
    assert_eq!(w.send(Some(2), Some("0.50")).await, Ok(2));
    assert_eq!(w.minted(), 1);
}

#[tokio::test]
async fn a_mode_2_send_carries_as_own_spend_cap() {
    let mut w = World::new().await;
    w.issue(
        1,
        &json!([2]),
        2,
        &json!({"spend_usd": "2.00", "wall_clock_s": 3600}),
    );
    // None of A's own: refused, not filled in from the grant's $2.00.
    let e = w.send(Some(2), None).await.unwrap_err();
    assert!(
        e.contains("mode 2 is paid by you, so it needs your own spend cap"),
        "{e}"
    );
    let e = w.send(Some(2), Some("0")).await.unwrap_err();
    assert!(
        e.contains("mode 2 is paid by you, so it needs your own spend cap"),
        "{e}"
    );
    // Above the grant's: refused before a key exists.
    let e = w.send(Some(2), Some("2.01")).await.unwrap_err();
    assert!(e.contains("above B's limit of $2.00"), "{e}");
    assert_eq!(w.minted(), 0);
    // A's own: the key's limit, and the task's cap.
    assert_eq!(w.send(Some(2), Some("0.50")).await, Ok(2));
    let keys = w.mock.state.all();
    assert_eq!(keys.len(), 1);
    #[allow(clippy::float_cmp)]
    {
        assert_eq!(keys[0].limit, 0.5);
    }
    let t = w.a.store().tasks().unwrap();
    let t = t.iter().find(|t| t.mode == 2).unwrap();
    assert_eq!(t.caps.spend_usd, Some(usd("0.50")));
    // The grant's wall-clock cap still applies where A set none.
    assert_eq!(t.caps.wall_clock_s, Some(3600));
}

/// Seconds from now until the first minted key to expire does.
fn life_s(w: &World) -> i64 {
    let keys = w.mock.state.all();
    let first = keys
        .iter()
        .filter_map(|k| k.expires_at.as_deref())
        .map(|e| e.parse::<Timestamp>().unwrap())
        .min_by_key(|t| t.unix_millis())
        .unwrap();
    (first.unix_millis() - Timestamp::now().unix_millis()) / 1000
}

#[tokio::test]
async fn every_key_stays_within_as_ceiling() {
    let mut w = World::new().await;
    // The grant allows almost anything.
    w.issue(
        1,
        &json!([2]),
        2,
        &json!({"spend_usd": "5000", "wall_clock_s": 2_592_000}),
    );
    assert_eq!(w.a.key_ceiling().unwrap(), KeyCeiling::default());
    // Above A's default ceiling of $10: refused.
    let e = w.send(Some(2), Some("50")).await.unwrap_err();
    assert!(e.contains("your own ceiling of $10.00"), "{e}");
    assert_eq!(w.minted(), 0);
    // Within it: the key lives at most the default 48 h, not 31 days.
    assert_eq!(w.send(Some(2), Some("5")).await, Ok(2));
    let life = life_s(&w);
    assert!(life <= 48 * 3600 && life > 47 * 3600, "{life}");

    // A raises the spend ceiling and shortens the life.
    w.a.set_key_ceiling(&ceiling("100")).unwrap();
    assert_eq!(w.send(Some(2), Some("50")).await, Ok(2));
    let life = life_s(&w);
    assert!(life <= 30 * 3600 && life > 29 * 3600, "{life}");
    // Nonsense is refused, and so is a key life B's 24 h wait could outlast.
    for bad in [
        KeyCeiling {
            spend_usd: usd("0"),
            lifetime_s: 30 * 3600,
        },
        KeyCeiling {
            spend_usd: usd("1"),
            lifetime_s: 24 * 3600,
        },
        KeyCeiling {
            spend_usd: usd("1"),
            lifetime_s: 100_000_000,
        },
    ] {
        assert!(w.a.set_key_ceiling(&bad).is_err(), "{bad:?}");
    }
    assert_eq!(w.a.key_ceiling().unwrap(), ceiling("100"));
}

/// The ledger rows of live keys, and the tasks' spend caps.
fn live_keys(w: &World) -> usize {
    w.a.ledger()
        .unwrap()
        .iter()
        .filter(|e| e.state == "live")
        .count()
}

fn caps_of(w: &World) -> Vec<String> {
    let mut caps: Vec<String> =
        w.a.store()
            .tasks()
            .unwrap()
            .iter()
            .filter_map(|t| t.caps.spend_usd.as_ref().map(ToString::to_string))
            .collect();
    caps.sort();
    caps
}

/// A lowers its ceiling under running tasks: their caps are lowered, and
/// a key above it has its limit lowered in place, at the provider, so its
/// task goes on within the new ceiling. Nothing is switched off for it.
#[tokio::test]
async fn lowering_the_ceiling_lowers_stored_caps_and_key_limits() {
    let mut w = World::new().await;
    w.issue(1, &json!([2]), 2, &json!({"spend_usd": "5000"}));
    w.a.set_key_ceiling(&ceiling("100")).unwrap();
    assert_eq!(w.send(Some(2), Some("50")).await, Ok(2));
    assert_eq!(w.send(Some(2), Some("3")).await, Ok(2));
    assert_eq!(live_keys(&w), 2);

    // Lowered to $5: the $50 task's cap and key, not the $3 one.
    let r = w.a.set_key_ceiling(&ceiling("5")).unwrap();
    assert_eq!(
        (r.tasks.len(), r.keys, r.keys_lowered, r.tasks_stopping),
        (1, 0, 1, 0)
    );
    assert_eq!(caps_of(&w), ["3", "5"]);
    assert_eq!(live_keys(&w), 2, "no key is released");
    let marked: Vec<_> =
        w.a.ledger()
            .unwrap()
            .into_iter()
            .filter(|e| e.ceiling_limit_usd.is_some())
            .collect();
    assert_eq!(marked.len(), 1);
    assert_eq!(marked[0].limit_usd.as_deref(), Some("50"));
    assert_eq!(marked[0].ceiling_limit_usd.as_deref(), Some("5.00"));
    assert!(!marked[0].over_ceiling);
    assert!(w.a.take_keys_wanted(), "housekeeping is due");
    // Again, before housekeeping ran: nothing more.
    let r = w.a.set_key_ceiling(&ceiling("5")).unwrap();
    assert_eq!((r.tasks.len(), r.keys, r.keys_lowered), (0, 0, 0));
    // Housekeeping lowers it at the provider: only that key, and nothing
    // is switched off.
    w.a.service_credentials().await.unwrap();
    let keys = w.mock.state.all();
    assert!(keys.iter().all(|k| !k.disabled && !k.deleted), "{keys:?}");
    let mut limits: Vec<f64> = keys.iter().map(|k| k.limit).collect();
    limits.sort_by(f64::total_cmp);
    assert!((limits[0] - 3.0).abs() < 1e-9 && (limits[1] - 5.0).abs() < 1e-9);
    let lowered = row(&w, &marked[0].credential_id);
    assert_eq!(lowered.limit_usd.as_deref(), Some("5.00"));
    assert_eq!(
        (lowered.state.as_str(), lowered.ceiling_limit_usd),
        ("live", None)
    );
    assert_eq!(*w.mock.state.limit_updates.lock().unwrap(), 1);
    // Again: nothing more, and no further update is sent.
    let r = w.a.set_key_ceiling(&ceiling("5")).unwrap();
    assert_eq!((r.tasks.len(), r.keys, r.keys_lowered), (0, 0, 0));
    w.a.service_credentials().await.unwrap();
    assert_eq!(*w.mock.state.limit_updates.lock().unwrap(), 1);

    // A shorter life releases keys that would outlive it: a lower limit
    // can't shorten a key's life.
    w.a.set_key_ceiling(&ceiling("100")).unwrap();
    let mut short = ceiling("100");
    short.lifetime_s = 26 * 3600;
    let r = w.a.set_key_ceiling(&short).unwrap();
    assert_eq!(
        (r.keys, r.keys_lowered, r.tasks_stopping),
        (2, 0, 2),
        "each key lives 30 h"
    );
    assert_eq!(live_keys(&w), 0);
    assert!(w.a.ledger().unwrap().iter().all(|e| e.over_ceiling));
}

/// The key of ledger row `credential_id` has this much noted as spent
/// (as a read of the provider's figure leaves it).
fn noted_spend(w: &World, credential_id: &str, usd: &str) {
    let mut e = row(w, credential_id);
    e.usage_usd = Some(usd.into());
    w.a.store()
        .set_meta(
            &format!("requester/ledger/{credential_id}"),
            &serde_json::to_string(&e).unwrap(),
        )
        .unwrap();
}

/// A key that has already spent more than the new ceiling allows its
/// task gets its limit set to what it spent: it is not switched off, and
/// no further call is admitted on it, so its task stops. That task is
/// counted as stopping; a task whose key is only lowered is not.
#[tokio::test]
async fn a_key_that_spent_more_than_the_new_ceiling_is_held_to_its_spend() {
    let mut w = World::new().await;
    w.issue(1, &json!([2]), 2, &json!({"spend_usd": "5000"}));
    w.a.set_key_ceiling(&ceiling("100")).unwrap();
    assert_eq!(w.send(Some(2), Some("50")).await, Ok(2));
    let spent_key = newest_key(&w, &w.a.store().tasks().unwrap()[0].local_id);
    assert_eq!(w.send(Some(2), Some("40")).await, Ok(2));
    spend(&w, &spent_key.name, 7.25);
    noted_spend(&w, &spent_key.credential_id, "7.25");
    let preview = w.a.preview_key_ceiling(&ceiling("5")).unwrap();
    let r = w.a.set_key_ceiling(&ceiling("5")).unwrap();
    assert_eq!(r, preview, "the preview says what setting it does");
    assert_eq!(
        (r.tasks.len(), r.keys, r.keys_lowered, r.tasks_stopping),
        (2, 0, 2, 1)
    );
    assert_eq!(
        row(&w, &spent_key.credential_id)
            .ceiling_limit_usd
            .as_deref(),
        Some("7.25")
    );
    w.a.service_credentials().await.unwrap();
    let at = at_provider(&w, &spent_key.name);
    assert!((at.limit - 7.25).abs() < 1e-9, "{}", at.limit);
    assert!(!at.disabled, "held to its spend, not switched off");
    assert!(w.mock.state.all().iter().all(|k| !k.disabled));
    // What it spends meanwhile counts too: the figure is read again
    // before the limit is set.
    let mut w = World::new().await;
    w.issue(1, &json!([2]), 2, &json!({"spend_usd": "5000"}));
    w.a.set_key_ceiling(&ceiling("100")).unwrap();
    assert_eq!(w.send(Some(2), Some("50")).await, Ok(2));
    let key = newest_key(&w, &w.a.store().tasks().unwrap()[0].local_id);
    let r = w.a.set_key_ceiling(&ceiling("5")).unwrap();
    assert_eq!((r.keys_lowered, r.tasks_stopping), (1, 0));
    spend(&w, &key.name, 6.5);
    w.a.service_credentials().await.unwrap();
    assert!((limit_of(&w, &key.name) - 6.5).abs() < 1e-9);
    assert_eq!(
        row(&w, &key.credential_id).limit_usd.as_deref(),
        Some("6.5")
    );
}

/// The provider does not take the lower limit (it answers the update, but
/// the key still shows the old one), or the key's figure can't be read:
/// the key is switched off instead, as a lowered ceiling did before. No
/// key stays live above the ceiling.
#[tokio::test]
async fn a_key_that_cannot_be_lowered_is_switched_off() {
    for unreadable in [false, true] {
        let mut w = World::new().await;
        w.issue(1, &json!([2]), 2, &json!({"spend_usd": "5000"}));
        w.a.set_key_ceiling(&ceiling("100")).unwrap();
        assert_eq!(w.send(Some(2), Some("50")).await, Ok(2));
        let key = newest_key(&w, &w.a.store().tasks().unwrap()[0].local_id);
        if unreadable {
            let p = at_provider(&w, &key.name);
            *w.mock.state.read_answer.lock().unwrap() = Some((
                200,
                json!({"data": {"hash": p.hash, "name": p.name, "disabled": false, "limit": 50.0, "usage": null}}),
            ));
        } else {
            *w.mock.state.ignore_limit_updates.lock().unwrap() = true;
        }
        let r = w.a.set_key_ceiling(&ceiling("5")).unwrap();
        assert_eq!((r.keys, r.keys_lowered), (0, 1));
        w.a.service_credentials().await.unwrap();
        let e = row(&w, &key.credential_id);
        assert_eq!(
            (
                e.state.as_str(),
                e.over_ceiling,
                e.ceiling_limit_usd.clone()
            ),
            ("released", true, None),
            "unreadable: {unreadable}"
        );
        *w.mock.state.read_answer.lock().unwrap() = None;
        w.a.service_credentials().await.unwrap();
        let at = at_provider(&w, &key.name);
        assert!(at.disabled || at.deleted, "unreadable: {unreadable}");
    }
}

#[tokio::test]
async fn a_store_from_before_the_ceiling_is_brought_within_it_once() {
    let mut w = World::new().await;
    w.issue(1, &json!([2]), 2, &json!({"spend_usd": "5000"}));
    w.a.set_key_ceiling(&ceiling("100")).unwrap();
    assert_eq!(w.send(Some(2), Some("50")).await, Ok(2));
    // As a store from before the ceiling: no ceiling, never applied.
    w.a.store().delete_meta("requester/key_ceiling").unwrap();
    w.a.store()
        .delete_meta("requester/key_ceiling_applied")
        .unwrap();
    let w = w.reopen();
    assert_eq!(caps_of(&w), ["10.00"], "lowered to the default ceiling");
    // Its key is to be lowered to it, not switched off.
    assert_eq!(live_keys(&w), 1);
    let rows = w.a.ledger().unwrap();
    assert_eq!(rows[0].ceiling_limit_usd.as_deref(), Some("10.00"));
    assert!(!rows[0].over_ceiling);
    // Once: opening again changes nothing.
    let before = w.a.store().tasks().unwrap()[0].version;
    let w = w.reopen();
    assert_eq!(w.a.store().tasks().unwrap()[0].version, before);
}

#[tokio::test]
async fn a_grant_that_offers_more_leaves_a_notice() {
    let mut w = World::new().await;
    // The first grant: nothing to compare with.
    w.issue(
        1,
        &json!([1]),
        1,
        &json!({"spend_usd": "2.00", "wall_clock_s": 3600, "turns": 100}),
    );
    assert_eq!(w.a.grant_notices().unwrap().len(), 0);
    // The same again: nothing new.
    w.issue(
        2,
        &json!([1]),
        1,
        &json!({"spend_usd": "2.00", "wall_clock_s": 3600, "turns": 100}),
    );
    assert_eq!(w.a.grant_notices().unwrap().len(), 0);
    // Mode 2 added, the spend cap raised, the turn cap lifted.
    w.issue(
        3,
        &json!([1, 2]),
        2,
        &json!({"spend_usd": "50", "wall_clock_s": 3600}),
    );
    let n = w.a.grant_notices().unwrap();
    assert_eq!(n.len(), 1);
    assert_eq!(n[0].peer, w.b_id);
    let text = n[0].text();
    assert!(
        text.starts_with("The other computer changed the grant"),
        "{text}"
    );
    assert!(text.contains("research now allows mode 2"), "{text}");
    assert!(
        text.contains("spend cap per task rose from $2.00 to $50"),
        "{text}"
    );
    assert!(
        text.contains("turn cap per task of 100 was lifted"),
        "{text}"
    );
    assert!(!text.contains("time cap"), "{text}");
    let codes: Vec<&str> = n[0].changes.iter().map(|c| c.change.as_str()).collect();
    assert_eq!(codes, ["mode2_added", "cap_raised", "cap_lifted"]);
    // A is shown the notice as it is: its time is what a send passes back.
    let shown = n[0].at_ms;
    // A later raise adds to the waiting notice; a second raise of the same
    // cap is collapsed into the first.
    w.issue(
        4,
        &json!([1, 2]),
        2,
        &json!({"spend_usd": "60", "wall_clock_s": 7200}),
    );
    let n = w.a.grant_notices().unwrap();
    assert_eq!(n.len(), 1);
    assert_eq!(n[0].changes.len(), 4, "{:?}", n[0].changes);
    assert!(
        n[0].text()
            .contains("spend cap per task rose from $2.00 to $60"),
        "{}",
        n[0].text()
    );
    // A send that names no shown time, or one shown before the last
    // change, leaves it: A hasn't seen all of it.
    assert_eq!(w.send(None, None).await, Ok(1));
    assert_eq!(w.send_shown(None, None, Some(shown)).await, Ok(1));
    assert_eq!(w.a.grant_notices().unwrap().len(), 1);
    // A send after A saw it clears it.
    assert_eq!(w.send_shown(None, None, Some(n[0].at_ms)).await, Ok(1));
    assert_eq!(w.a.grant_notices().unwrap().len(), 0);
    // Lower caps tell A nothing.
    w.issue(
        5,
        &json!([1, 2]),
        2,
        &json!({"spend_usd": "1.00", "wall_clock_s": 600}),
    );
    assert_eq!(w.a.grant_notices().unwrap().len(), 0);
    // Dismissed by hand.
    w.issue(
        6,
        &json!([1, 2]),
        2,
        &json!({"spend_usd": "3.00", "wall_clock_s": 600}),
    );
    assert_eq!(w.a.grant_notices().unwrap().len(), 1);
    w.a.dismiss_grant_notice(&w.b_id).unwrap();
    assert_eq!(w.a.grant_notices().unwrap().len(), 0);
}

#[tokio::test]
async fn an_agent_removed_and_shared_again_with_more_is_noticed() {
    let mut w = World::new().await;
    let caps = |spend: &str| json!({"spend_usd": spend});
    w.issue_agents(
        1,
        &json!([
            agent("research", &json!([1]), 1),
            agent("writer", &json!([1]), 1)
        ]),
        &json!({}),
    );
    // Per-agent caps: the writer's maximum is $1.
    let mut writer = agent("writer", &json!([1]), 1);
    writer["caps"] = caps("1.00");
    w.issue_agents(
        2,
        &json!([agent("research", &json!([1]), 1), writer]),
        &caps("50"),
    );
    // The writer had no maximum before: a new one is no raise. Research
    // gained one: no raise either.
    assert_eq!(w.a.grant_notices().unwrap().len(), 0);
    // The writer goes away, then comes back with Mode 2 and $40.
    w.issue_agents(3, &json!([agent("research", &json!([1]), 1)]), &caps("50"));
    assert_eq!(w.a.grant_notices().unwrap().len(), 0);
    let mut writer = agent("writer", &json!([1, 2]), 1);
    writer["caps"] = caps("40");
    w.issue_agents(
        4,
        &json!([agent("research", &json!([1]), 1), writer]),
        &caps("50"),
    );
    let n = w.a.grant_notices().unwrap();
    assert_eq!(n.len(), 1);
    let text = n[0].text();
    assert!(text.contains("writer now allows mode 2"), "{text}");
    assert!(
        text.contains("writer's spend cap per task rose from $1.00 to $40"),
        "{text}"
    );
}

#[tokio::test]
async fn ended_tasks_are_left_as_they_are() {
    // An interrupted task's `updated_at` times B's own resubmission of it:
    // lowering the ceiling must not move it (nor its cap).
    let mut w = World::new().await;
    w.issue(1, &json!([2]), 2, &json!({"spend_usd": "5000"}));
    w.a.set_key_ceiling(&ceiling("100")).unwrap();
    assert_eq!(w.send(Some(2), Some("50")).await, Ok(2));
    let mut t = w.a.store().tasks().unwrap().remove(0);
    t.state = Some(batonly_client::model::TaskState::Failed);
    t.reason = Some("interrupted".into());
    t.resubmittable = Some(true);
    t.updated_at = "2026-01-01T00:00:00Z".into();
    t.touch();
    w.a.store().put_task(&t).unwrap();
    let before = w.a.store().task(&t.local_id).unwrap().unwrap();
    let r = w.a.set_key_ceiling(&ceiling("5")).unwrap();
    assert_eq!(r.tasks.len(), 0);
    assert_eq!(r.tasks_stopping, 0, "not running");
    assert_eq!(w.a.store().task(&t.local_id).unwrap().unwrap(), before);
}

/// Only the tasks that really stop are counted: one whose key is lowered
/// in place goes on.
#[tokio::test]
async fn lowering_the_ceiling_counts_only_the_running_tasks_that_stop() {
    let mut w = World::new().await;
    w.issue(1, &json!([2]), 2, &json!({"spend_usd": "5000"}));
    w.a.set_key_ceiling(&ceiling("100")).unwrap();
    assert_eq!(w.send(Some(2), Some("50")).await, Ok(2));
    assert_eq!(w.send(Some(2), Some("40")).await, Ok(2));
    assert_eq!(w.send(Some(2), Some("1")).await, Ok(2));
    let r = w.a.preview_key_ceiling(&ceiling("5")).unwrap();
    assert_eq!((r.keys, r.keys_lowered, r.tasks_stopping), (0, 2, 0));
    // The $40 task has spent $6 already: over the new ceiling, it stops.
    let mut forty = w.a.store().tasks().unwrap();
    forty.retain(|t| t.caps.spend_usd == Some(usd("40")));
    let key = newest_key(&w, &forty[0].local_id);
    noted_spend(&w, &key.credential_id, "6");
    let preview = w.a.preview_key_ceiling(&ceiling("5")).unwrap();
    let r = w.a.set_key_ceiling(&ceiling("5")).unwrap();
    assert_eq!(r, preview);
    assert_eq!((r.keys, r.keys_lowered, r.tasks_stopping), (0, 2, 1));
}

#[tokio::test]
async fn mode_3_is_never_implicit_and_needs_as_own_spend_cap() {
    // Mode 3 spends A's model key too (mode3.md § 6). The rules hold before
    // anything is minted; the last refusal is A's approval of the sandbox.
    let mut w = World::new().await;
    w.issue(1, &json!([1, 3]), 3, &json!({"spend_usd": "5000"}));
    assert_eq!(w.send(None, None).await, Ok(1), "Mode 1, not the default 3");
    w.issue(2, &json!([3]), 3, &json!({"spend_usd": "5000"}));
    let e = w.send(None, Some("1")).await.unwrap_err();
    assert!(e.contains("name it with --mode 3"), "{e}");
    // Mode 3 runs only between own devices: until both have marked the
    // pair, a Mode 3 send is refused for that, whatever else it says.
    for spend in [None, Some("1"), Some("50")] {
        let e = w.send(Some(3), spend).await.unwrap_err();
        assert!(e.contains("only works between your own devices"), "{e}");
    }
    assert_eq!(w.minted(), 0);
    w.own_devices(2, &[3]);
    // Marked both ways, Mode 3 is still never picked for a send that
    // names no mode.
    let e = w.send(None, Some("1")).await.unwrap_err();
    assert!(e.contains("name it with --mode 3"), "{e}");
    let e = w.send(Some(3), None).await.unwrap_err();
    assert!(
        e.contains("mode 3 is paid by you, so it needs your own spend cap"),
        "{e}"
    );
    let e = w.send(Some(3), Some("0")).await.unwrap_err();
    assert!(e.contains("paid by you"), "{e}");
    let e = w.send(Some(3), Some("50")).await.unwrap_err();
    assert!(
        e.contains("your own ceiling of $10.00 per model key"),
        "{e}"
    );
    let e = w.send(Some(3), Some("1")).await.unwrap_err();
    assert!(e.contains("approve this agent's sandbox first"), "{e}");
    assert_eq!(w.minted(), 0);
}

#[tokio::test]
async fn mode_3_being_added_leaves_a_notice() {
    let mut w = World::new().await;
    w.issue(1, &json!([1]), 1, &json!({}));
    w.issue(2, &json!([1, 3]), 1, &json!({}));
    let n = w.a.grant_notices().unwrap();
    assert_eq!(n.len(), 1);
    let codes: Vec<&str> = n[0].changes.iter().map(|c| c.change.as_str()).collect();
    assert_eq!(codes, ["mode3_added"]);
    assert!(
        n[0].text().contains("research now allows mode 3"),
        "{}",
        n[0].text()
    );
    // A new agent shared in Modes 2 and 3: both.
    w.issue_agents(
        3,
        &json!([
            agent("research", &json!([1, 3]), 1),
            agent("writer", &json!([2, 3]), 2)
        ]),
        &json!({}),
    );
    let n = w.a.grant_notices().unwrap();
    let codes: Vec<(&str, &str)> = n[0]
        .changes
        .iter()
        .map(|c| (c.agent_id.as_str(), c.change.as_str()))
        .collect();
    assert_eq!(
        codes,
        [
            ("research", "mode3_added"),
            ("writer", "mode2_added"),
            ("writer", "mode3_added")
        ]
    );
}

/// A Mode 2 task that ended interrupted (resubmittable), after its key
/// was minted.
async fn interrupted_mode2_task(w: &mut World) -> batonly_client::model::TaskView {
    w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "5"}));
    assert_eq!(w.send(Some(2), Some("1")).await, Ok(2));
    let mut t = w.a.store().tasks().unwrap().remove(0);
    t.task_id = Some("b-task-1".into());
    t.state = Some(batonly_client::model::TaskState::Failed);
    t.reason = Some("interrupted".into());
    t.resubmittable = Some(true);
    t.touch();
    w.a.store().put_task(&t).unwrap();
    t
}

/// A send with no grant says what to ask the sharer for, naming Mode 3 (and
/// what naming a mode does) only for a Mode 3 send.
#[tokio::test]
async fn a_send_with_no_grant_says_what_to_ask_for() {
    let mut w = World::new().await;
    let e = w.send(Some(3), Some("1")).await.unwrap_err();
    assert!(
        e.contains("`batonly grant issue <this computer> --mode 3`"),
        "{e}"
    );
    assert!(
        e.contains("the first mode named becomes the default"),
        "{e}"
    );
    assert!(e.contains("[sharing] multiple_requesters = true"), "{e}");
    let e = w.send(None, None).await.unwrap_err();
    assert!(
        e.contains("`batonly grant issue <this computer>`, then"),
        "{e}"
    );
    assert!(e.contains("[sharing] multiple_requesters = true"), "{e}");
    assert!(!e.contains("--mode"), "{e}");
    assert_eq!(w.minted(), 0);
}

/// Send again after the sharer revoked or the grant is gone says what to
/// ask of them, naming Mode 3 for a Mode 3 task.
#[tokio::test]
async fn send_again_after_a_revoke_says_what_to_ask_for() {
    let mut w = World::new().await;
    let mut t = interrupted_mode2_task(&mut w).await;
    let row = format!("requester/grant/{}", w.b_id);
    let mut g: Value = serde_json::from_str(&w.a.store().meta(&row).unwrap().unwrap()).unwrap();
    g["status"] = json!("revoked");
    w.a.store().set_meta(&row, &g.to_string()).unwrap();
    let e = w.a.resubmit_check(&t.local_id).unwrap_err().to_string();
    assert!(
        e.contains("was revoked: ask them to run `batonly grant issue <this computer>`, then"),
        "{e}"
    );
    t.mode = 3;
    t.touch();
    w.a.store().put_task(&t).unwrap();
    assert_eq!(w.a.store().task(&t.local_id).unwrap().unwrap().mode, 3);
    let e = w.a.resubmit_check(&t.local_id).unwrap_err().to_string();
    assert!(
        e.contains("`batonly grant issue <this computer> --mode 3`"),
        "{e}"
    );
    w.a.store().delete_meta(&row).unwrap();
    let e = w.a.resubmit_check(&t.local_id).unwrap_err().to_string();
    assert!(
        e.contains("no longer has a grant from that peer: ask them"),
        "{e}"
    );
    assert_eq!(w.minted(), 1, "no key minted");
}

#[tokio::test]
async fn a_resubmission_in_a_mode_the_grant_dropped_is_refused_before_a_key() {
    let mut w = World::new().await;
    let t = interrupted_mode2_task(&mut w).await;
    assert_eq!(w.minted(), 1);
    // B's next revision shares the agent in Mode 1 only.
    w.issue(2, &json!([1]), 1, &json!({"spend_usd": "5"}));
    let e = w.a.resubmit_check(&t.local_id).unwrap_err().to_string();
    assert!(e.contains("no longer allows mode 2"), "{e}");
    let e =
        w.a.resubmit_task_minting(&t.local_id, Vec::new())
            .await
            .unwrap_err()
            .to_string();
    assert!(e.contains("no longer allows mode 2"), "{e}");
    assert_eq!(w.minted(), 1, "no key minted");
}

#[tokio::test]
async fn b_s_own_resubmission_in_a_mode_the_grant_dropped_gets_no_key() {
    let mut w = World::new().await;
    let mut old = interrupted_mode2_task(&mut w).await;
    // B resubmitted it by itself (as A seeds it), and asks for a key.
    old.resubmitted = true;
    old.touch();
    w.a.store().put_task(&old).unwrap();
    let mut new = old.clone();
    new.local_id = "auto-attempt-2".into();
    new.task_id = Some("b-task-2".into());
    new.resubmit_of = Some(old.local_id.clone());
    new.resubmitted = false;
    new.state = Some(batonly_client::model::TaskState::Working);
    w.a.store().put_task(&new).unwrap();
    w.issue(2, &json!([1]), 1, &json!({"spend_usd": "5"}));
    let key = format!("requester/credreq/{}/b-task-2", w.b_id);
    w.a.store()
        .set_meta(
            &key,
            &json!({"task_id": "b-task-2", "reason": "missing", "peer": w.b_id}).to_string(),
        )
        .unwrap();
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!(r.renewed, 0, "{r:?}");
    assert_eq!(w.minted(), 1, "no key minted");
    assert!(w.a.store().meta(&key).unwrap().is_none(), "refused");
}

#[tokio::test]
async fn a_missing_spend_cap_and_an_unreadable_ceiling_come_back_as_codes() {
    use batonly_client::requester::RequesterError;
    let mut w = World::new().await;
    w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "5"}));
    let b = w.b_id.clone();
    let req = |spend: Option<&str>| SendTask {
        text: "Summarise this".into(),
        mode: Some(2),
        caps: Caps {
            spend_usd: spend.map(usd),
            ..Caps::default()
        },
        ..SendTask::default()
    };
    match w.a.send_task_minting(&b, &req(None)).await.unwrap_err() {
        RequesterError::Coded { code, params, .. } => {
            assert_eq!(code, "spend_cap_missing");
            assert_eq!(
                Value::Object(params),
                json!({"field": "caps.spend_usd", "mode": 2})
            );
        }
        e => panic!("{e}"),
    }
    // A stored ceiling that can't be read: sends refuse, with a code.
    w.a.store()
        .set_meta("requester/key_ceiling", "not a ceiling")
        .unwrap();
    match w.a.key_ceiling().unwrap_err() {
        RequesterError::Coded { code, .. } => assert_eq!(code, "ceiling_unreadable"),
        e => panic!("{e}"),
    }
    match w
        .a
        .send_task_minting(&b, &req(Some("1")))
        .await
        .unwrap_err()
    {
        RequesterError::Coded { code, .. } => assert_eq!(code, "ceiling_unreadable"),
        e => panic!("{e}"),
    }
    assert_eq!(w.minted(), 0);
    // Setting it writes it again: sends go out.
    w.a.set_key_ceiling(&ceiling("5")).unwrap();
    assert!(w.a.send_task_minting(&b, &req(Some("1"))).await.is_ok());
    assert_eq!(w.minted(), 1);
}

/// A spend cap above A's ceiling is refused with a code naming the field,
/// the cap asked for and the ceiling; the message is the CLI's text.
#[tokio::test]
async fn a_spend_cap_above_the_ceiling_comes_back_as_a_code() {
    use batonly_client::requester::RequesterError;
    let mut w = World::new().await;
    w.issue(1, &json!([1, 2, 3]), 1, &json!({"spend_usd": "5000"}));
    // Mode 3 is looked at only between own devices.
    w.own_devices(1, &[1, 2, 3]);
    w.a.set_key_ceiling(&ceiling("2.50")).unwrap();
    let b = w.b_id.clone();
    for mode in [2, 3] {
        let req = SendTask {
            text: "Summarise this".into(),
            agent_id: Some("research".into()),
            mode: Some(mode),
            caps: Caps {
                spend_usd: Some(usd("25")),
                ..Caps::default()
            },
            ..SendTask::default()
        };
        match w.a.send_task_minting(&b, &req).await.unwrap_err() {
            RequesterError::Coded {
                code,
                params,
                message,
            } => {
                assert_eq!(code, "spend_over_ceiling");
                assert_eq!(
                    Value::Object(params),
                    json!({"field": "caps.spend_usd", "value": "25", "limit": "2.50"})
                );
                assert_eq!(
                    message,
                    "spend cap $25 is above your own ceiling of $2.50 per model key"
                );
            }
            e => panic!("{e}"),
        }
    }
    assert_eq!(w.minted(), 0);
}

/// Everything A's store holds that a ceiling pass may change: the ceiling
/// rows, the ledger and the tasks.
fn stored(w: &World) -> (Vec<(String, String)>, Vec<String>) {
    let meta = w.a.store().meta_prefixed("requester/").unwrap();
    let mut tasks: Vec<String> =
        w.a.store()
            .tasks()
            .unwrap()
            .iter()
            .map(|t| serde_json::to_string(t).unwrap())
            .collect();
    tasks.sort();
    (meta, tasks)
}

/// A preview of a ceiling answers what setting it then does, and writes
/// nothing: not the ceiling, not a cap, not a key's row.
#[tokio::test]
async fn a_preview_of_a_ceiling_matches_setting_it_and_writes_nothing() {
    let mut w = World::new().await;
    w.issue(1, &json!([2]), 2, &json!({"spend_usd": "5000"}));
    w.a.set_key_ceiling(&ceiling("100")).unwrap();
    assert_eq!(w.send(Some(2), Some("50")).await, Ok(2));
    assert_eq!(w.send(Some(2), Some("40")).await, Ok(2));
    assert_eq!(w.send(Some(2), Some("1")).await, Ok(2));
    // One of the three has ended: its key goes, but it is no running task.
    let mut ended = w.a.store().tasks().unwrap();
    ended.sort_by(|a, b| a.caps.spend_usd.cmp(&b.caps.spend_usd));
    let mut ended = ended.pop().unwrap();
    assert_eq!(ended.caps.spend_usd, Some(usd("50")));
    ended.state = Some(batonly_client::model::TaskState::Completed);
    ended.touch();
    w.a.store().put_task(&ended).unwrap();

    let before = stored(&w);
    // Whatever housekeeping the setup asked for is done with first.
    let _ = w.a.take_keys_wanted();
    let preview = w.a.preview_key_ceiling(&ceiling("5")).unwrap();
    // The ended task's key is released; the running $40 task's key is
    // lowered in place, so no running task stops.
    assert_eq!(
        (
            preview.tasks.len(),
            preview.keys,
            preview.keys_lowered,
            preview.tasks_stopping
        ),
        (1, 1, 1, 0)
    );
    assert_eq!(stored(&w), before, "a preview writes nothing");
    assert!(!w.a.take_keys_wanted(), "a preview asks for no key work");
    assert_eq!(w.a.key_ceiling().unwrap(), ceiling("100"));
    assert_eq!(live_keys(&w), 3);
    // Asked again, the same; and one that changes nothing says so.
    assert_eq!(w.a.preview_key_ceiling(&ceiling("5")).unwrap(), preview);
    let none = w.a.preview_key_ceiling(&ceiling("100")).unwrap();
    assert_eq!(
        (
            none.tasks.len(),
            none.keys,
            none.keys_lowered,
            none.tasks_stopping
        ),
        (0, 0, 0, 0)
    );
    // Out of range: refused like setting it, and still nothing written.
    for bad in ["0", "1000.000001"] {
        assert_eq!(
            w.a.preview_key_ceiling(&ceiling(bad))
                .unwrap_err()
                .to_string(),
            w.a.set_key_ceiling(&ceiling(bad)).unwrap_err().to_string(),
            "{bad}"
        );
    }
    assert_eq!(stored(&w), before);

    // Setting it does what the preview said.
    let set = w.a.set_key_ceiling(&ceiling("5")).unwrap();
    assert_eq!(set, preview);
    assert_eq!(live_keys(&w), 2, "the $1 key, and the one to be lowered");
    assert_ne!(stored(&w), before);
    // And a preview after it finds nothing left to do.
    let after = w.a.preview_key_ceiling(&ceiling("5")).unwrap();
    assert_eq!(
        (
            after.tasks.len(),
            after.keys,
            after.keys_lowered,
            after.tasks_stopping
        ),
        (0, 0, 0, 0)
    );
}

/// A dismiss that names when A was shown the notice leaves the changes
/// recorded after that; without a time, the notice goes whatever it holds.
#[tokio::test]
async fn a_dismiss_leaves_what_changed_after_a_was_shown_the_notice() {
    let mut w = World::new().await;
    w.issue(1, &json!([1]), 1, &json!({"spend_usd": "2.00"}));
    w.issue(2, &json!([1, 2]), 1, &json!({"spend_usd": "2.00"}));
    let first = w.a.grant_notices().unwrap().remove(0);
    assert_eq!(first.changes.len(), 1);
    // Shown before the notice was written: nothing A saw.
    w.a.dismiss_grant_notice_shown(&w.b_id, first.at_ms - 1)
        .unwrap();
    assert_eq!(w.a.grant_notices().unwrap(), vec![first.clone()]);
    // A is shown it; then B raises a cap.
    let shown = now_ms().max(first.at_ms);
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    w.issue(3, &json!([1, 2]), 1, &json!({"spend_usd": "50"}));
    let grown = w.a.grant_notices().unwrap().remove(0);
    assert_eq!(grown.changes.len(), 2);
    assert!(grown.at_ms > shown, "{} > {shown}", grown.at_ms);
    // Dismissing what A was shown leaves the notice, the raise with it.
    w.a.dismiss_grant_notice_shown(&w.b_id, shown).unwrap();
    assert_eq!(w.a.grant_notices().unwrap(), vec![grown.clone()]);
    // Shown again, as it is now: at the time it last changed is enough.
    w.a.dismiss_grant_notice_shown(&w.b_id, grown.at_ms)
        .unwrap();
    assert_eq!(w.a.grant_notices().unwrap().len(), 0);
    // No notice: nothing to do. And without a time, all of it goes.
    w.a.dismiss_grant_notice_shown(&w.b_id, u64::MAX).unwrap();
    w.issue(4, &json!([1, 2]), 1, &json!({"spend_usd": "60"}));
    assert_eq!(w.a.grant_notices().unwrap().len(), 1);
    w.a.dismiss_grant_notice(&w.b_id).unwrap();
    assert_eq!(w.a.grant_notices().unwrap().len(), 0);
}

/// The time of a notice is strictly later at each change, even several
/// within one millisecond: a dismiss or send with the time of the notice
/// as shown never takes a change made after it was fetched.
#[tokio::test]
async fn each_change_makes_a_notice_strictly_later() {
    let mut w = World::new().await;
    w.issue(1, &json!([1]), 1, &json!({"spend_usd": "2.00"}));
    w.issue(2, &json!([1, 2]), 1, &json!({"spend_usd": "2.00"}));
    let mut last = w.a.grant_notices().unwrap().remove(0);
    // Raises in quick succession, many within one millisecond.
    for (i, spend) in ["3", "4", "5", "6", "7", "8", "9", "10"].iter().enumerate() {
        // The app fetched the notice as it was ...
        let shown = last.at_ms;
        // ... and a raise is stored before it is drawn.
        w.issue(
            3 + i as u64,
            &json!([1, 2]),
            1,
            &json!({ "spend_usd": spend }),
        );
        let now = w.a.grant_notices().unwrap().remove(0);
        assert!(now.at_ms > shown, "{} > {shown}", now.at_ms);
        // Dismissing what was shown leaves the raise; a send likewise.
        w.a.dismiss_grant_notice_shown(&w.b_id, shown).unwrap();
        assert_eq!(w.a.grant_notices().unwrap(), vec![now.clone()]);
        last = now;
    }
    assert_eq!(w.send_shown(None, None, Some(last.at_ms - 1)).await, Ok(1));
    assert_eq!(w.a.grant_notices().unwrap().len(), 1);
    assert_eq!(w.send_shown(None, None, Some(last.at_ms)).await, Ok(1));
    assert_eq!(w.a.grant_notices().unwrap().len(), 0);
}

/// A notice after one that was dismissed is still strictly later than it,
/// even with the clock set back since: a stale `since_ms` the app still
/// holds never covers it.
#[tokio::test]
async fn a_notice_after_a_dismissed_one_is_later_even_with_the_clock_set_back() {
    let mut w = World::new().await;
    w.issue(1, &json!([1]), 1, &json!({"spend_usd": "2.00"}));
    w.issue(2, &json!([1, 2]), 1, &json!({"spend_usd": "2.00"}));
    let mut first = w.a.grant_notices().unwrap().remove(0);
    // As if the clock was an hour ahead when the notice was given: its
    // row and the device's last notice time say so.
    first.at_ms = now_ms() + 3_600_000;
    let key = format!("requester/grant_notice/{}", w.b_id);
    w.a.store()
        .set_meta(&key, &serde_json::to_string(&first).unwrap())
        .unwrap();
    w.a.store()
        .set_meta("requester/grant_notice_last_ms", &first.at_ms.to_string())
        .unwrap();
    // Shown and dismissed; then the clock is right again and B raises.
    let shown = first.at_ms;
    w.a.dismiss_grant_notice_shown(&w.b_id, shown).unwrap();
    assert_eq!(w.a.grant_notices().unwrap().len(), 0);
    w.issue(3, &json!([1, 2]), 1, &json!({"spend_usd": "50"}));
    let next = w.a.grant_notices().unwrap().remove(0);
    assert!(next.at_ms > shown, "{} > {shown}", next.at_ms);
    // The stale time the app still holds leaves it.
    w.a.dismiss_grant_notice_shown(&w.b_id, shown).unwrap();
    assert_eq!(w.a.grant_notices().unwrap(), vec![next]);
}

/// A ceiling with this spend limit and the default life (no key minted
/// under the default ceiling outlives it).
fn spend_ceiling(spend: &str) -> KeyCeiling {
    KeyCeiling {
        spend_usd: usd(spend),
        ..KeyCeiling::default()
    }
}

/// Finished keys are deleted at once (no wait for the provider's booking).
fn settle_at_once(a: &mut Requester) {
    a.set_usage_settle(std::time::Duration::ZERO);
    a.set_usage_settle_min(std::time::Duration::ZERO);
    a.set_usage_settle_max(std::time::Duration::ZERO);
}

/// The provider now reports `usd` spent on the key of ledger row `name`.
fn spend(w: &World, name: &str, usd: f64) {
    let mut keys = w.mock.state.keys.lock().unwrap();
    keys.values_mut().find(|k| k.name == name).unwrap().usage = usd;
}

/// The newest ledger row of task `local`.
fn newest_key(w: &World, local: &str) -> batonly_client::requester::LedgerEntry {
    w.a.ledger()
        .unwrap()
        .into_iter()
        .filter(|e| e.local_id == local)
        .max_by_key(|e| e.created_ms)
        .expect("a key")
}

/// The provider's limit of the key of ledger row `name`.
fn limit_of(w: &World, name: &str) -> f64 {
    let keys = w.mock.state.all();
    keys.iter().find(|k| k.name == name).expect("minted").limit
}

/// A Mode 2 task with a spend cap of `cap` that B ended interrupted
/// (resubmittable) after spending `spent`, its key deleted since.
async fn ended_after_spending(
    w: &mut World,
    cap: &str,
    spent: f64,
) -> batonly_client::model::TaskView {
    settle_at_once(&mut w.a);
    assert_eq!(w.send(Some(2), Some(cap)).await, Ok(2));
    let mut t = w.a.store().tasks().unwrap().remove(0);
    spend(w, &newest_key(w, &t.local_id).name, spent);
    t.task_id = Some("b-task-1".into());
    t.state = Some(batonly_client::model::TaskState::Failed);
    t.reason = Some("interrupted".into());
    t.resubmittable = Some(true);
    t.touch();
    w.a.store().put_task(&t).unwrap();
    for _ in 0..3 {
        w.a.service_credentials().await.unwrap();
    }
    assert_eq!(newest_key(w, &t.local_id).state, "deleted");
    w.a.store().task(&t.local_id).unwrap().unwrap()
}

/// B asks A for a key of its task `task_id`: `missing`, naming `asked`.
fn ask_for_a_key(w: &World, task_id: &str, asked: Option<&str>) -> String {
    let key = format!("requester/credreq/{}/{task_id}", w.b_id);
    let mut body = json!({"task_id": task_id, "reason": "missing", "peer": w.b_id});
    if let Some(c) = asked {
        body["credential_id"] = json!(c);
    }
    w.a.store().set_meta(&key, &body.to_string()).unwrap();
    key
}

/// `local`'s spend cap as stored.
fn cap_of(w: &World, local: &str) -> String {
    let t = w.a.store().task(local).unwrap().unwrap();
    t.caps.spend_usd.unwrap().to_string()
}

#[tokio::test]
async fn an_attempt_b_resubmitted_gets_no_more_than_the_lowered_ceiling() {
    let mut w = World::new().await;
    w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "50"}));
    let mut old = ended_after_spending(&mut w, "10", 0.0).await;
    // A lowers its ceiling to $1: the ended attempt keeps its $10 cap.
    w.a.set_key_ceiling(&ceiling("1")).unwrap();
    assert_eq!(cap_of(&w, &old.local_id), "10");
    // B resubmitted the task by itself (as A seeds it, with the old caps),
    // and asks for its first key.
    old.resubmitted = true;
    old.touch();
    w.a.store().put_task(&old).unwrap();
    let mut new = old.clone();
    new.local_id = "auto-attempt-2".into();
    new.task_id = Some("b-task-2".into());
    new.resubmit_of = Some(old.local_id.clone());
    new.resubmitted = false;
    new.state = Some(batonly_client::model::TaskState::Working);
    w.a.store().put_task(&new).unwrap();
    ask_for_a_key(&w, "b-task-2", None);
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!(r.renewed, 1, "{r:?}");
    // The key is worth the ceiling, and so is the attempt's cap from now.
    let first = newest_key(&w, "auto-attempt-2");
    #[allow(clippy::float_cmp)]
    {
        assert_eq!(limit_of(&w, &first.name), 1.0);
    }
    assert_eq!(cap_of(&w, "auto-attempt-2"), "1");
    // B spends it all and asks again: the attempt has had its $1.
    spend(&w, &first.name, 1.0);
    let key = ask_for_a_key(&w, "b-task-2", Some(&first.credential_id));
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!(r.renewed, 0, "{r:?}");
    assert!(
        w.a.store().meta(&key).unwrap().is_none(),
        "answered: no key"
    );
    assert_eq!(w.minted(), 2, "the first attempt's key and one more");
}

#[tokio::test]
async fn as_own_resubmission_gets_what_is_left_of_the_lowered_ceiling() {
    let mut w = World::new().await;
    w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "50"}));
    let old = ended_after_spending(&mut w, "10", 0.25).await;
    w.a.set_key_ceiling(&ceiling("1")).unwrap();
    assert_eq!(cap_of(&w, &old.local_id), "10");
    // $1 less the $0.25 the first attempt spent, not $10 less it.
    let r =
        w.a.resubmit_task_minting(&old.local_id, Vec::new())
            .await
            .unwrap();
    let first = newest_key(&w, &r.task.local_id);
    assert!((limit_of(&w, &first.name) - 0.75).abs() < 1e-9);
    assert_eq!(cap_of(&w, &r.task.local_id), "0.75");
    // B takes the attempt, spends its key and asks for another: none.
    let mut new = w.a.store().task(&r.task.local_id).unwrap().unwrap();
    new.task_id = Some("b-task-2".into());
    new.state = Some(batonly_client::model::TaskState::Working);
    new.touch();
    w.a.store().put_task(&new).unwrap();
    spend(&w, &first.name, 0.75);
    let key = ask_for_a_key(&w, "b-task-2", Some(&first.credential_id));
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!(r.renewed, 0, "{r:?}");
    assert!(
        w.a.store().meta(&key).unwrap().is_none(),
        "answered: no key"
    );
    assert_eq!(w.minted(), 2);

    // An attempt that already spent the ceiling leaves nothing.
    let mut w = World::new().await;
    w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "50"}));
    let old = ended_after_spending(&mut w, "10", 3.0).await;
    w.a.set_key_ceiling(&ceiling("1")).unwrap();
    let e =
        w.a.resubmit_task_minting(&old.local_id, Vec::new())
            .await
            .unwrap_err()
            .to_string();
    assert!(e.contains("spend cap is used up"), "{e}");
    assert_eq!(w.minted(), 1);
}

#[tokio::test]
async fn a_renewal_of_a_task_capped_above_the_ceiling_stops_at_the_ceiling() {
    // The stored cap is above the ceiling (the ceiling was written but
    // not applied): renewals still stop once the ceiling is spent.
    let mut w = World::new().await;
    w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "50"}));
    assert_eq!(w.send(Some(2), Some("10")).await, Ok(2));
    let mut t = w.a.store().tasks().unwrap().remove(0);
    t.task_id = Some("b-task-1".into());
    t.state = Some(batonly_client::model::TaskState::Working);
    t.touch();
    w.a.store().put_task(&t).unwrap();
    let first = newest_key(&w, &t.local_id);
    w.a.store()
        .set_meta(
            "requester/key_ceiling",
            &serde_json::to_string(&ceiling("1")).unwrap(),
        )
        .unwrap();
    spend(&w, &first.name, 1.0);
    ask_for_a_key(&w, "b-task-1", Some(&first.credential_id));
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!((r.renewed, w.minted()), (0, 1), "{r:?}");
}

#[tokio::test]
async fn lowering_the_ceiling_switches_off_a_small_key_of_a_lowered_task() {
    let mut w = World::new().await;
    w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "50"}));
    assert_eq!(w.send(Some(2), Some("10")).await, Ok(2));
    let mut t = w.a.store().tasks().unwrap().remove(0);
    t.task_id = Some("b-task-1".into());
    t.state = Some(batonly_client::model::TaskState::Working);
    t.touch();
    w.a.store().put_task(&t).unwrap();
    // It spent $9.50 of its $10 and got a renewal worth the $0.50 left,
    // less the tenth its old key keeps.
    let first = newest_key(&w, &t.local_id);
    spend(&w, &first.name, 9.5);
    ask_expiring(&w, "b-task-1", &first);
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!(r.renewed, 1, "{r:?}");
    let second = newest_key(&w, &t.local_id);
    assert!((limit_of(&w, &second.name) - 0.45).abs() < 1e-9);
    assert_eq!(second.state, "live");
    // A task of another conversation, within the new ceiling: untouched.
    assert_eq!(w.send(Some(2), Some("0.75")).await, Ok(2));

    // Lowered to $1: the $0.45 key is within it, but its task has spent
    // $9.50, so with it the task could reach $10. Nothing of the lowered
    // cap is left for it: it is switched off. The key it replaced, still
    // live beside it, is held to the $9.50 it spent. The task stops.
    let r = w.a.set_key_ceiling(&spend_ceiling("1")).unwrap();
    assert_eq!(
        (r.tasks.len(), r.keys, r.keys_lowered, r.tasks_stopping),
        (1, 1, 1, 1)
    );
    let second = newest_key(&w, &t.local_id);
    assert_eq!(second.state, "released");
    assert!(second.over_ceiling);
    assert_eq!(cap_of(&w, &t.local_id), "1");
    assert_eq!(live_keys(&w), 2, "the $0.75 task's, and the replaced key");
    w.a.service_credentials().await.unwrap();
    let off = w.mock.state.all();
    let off = off.iter().find(|k| k.name == second.name).unwrap();
    assert!(off.disabled || off.deleted);
    assert!((limit_of(&w, &first.name) - 9.5).abs() < 1e-9);
    assert!(!at_provider(&w, &first.name).disabled);
    // B asks for it again: nothing is left of the lowered cap.
    ask_for_a_key(&w, "b-task-1", Some(&second.credential_id));
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!(r.renewed, 0, "{r:?}");
    assert_eq!(w.minted(), 3);
    // Again: nothing more to do.
    let r = w.a.set_key_ceiling(&spend_ceiling("1")).unwrap();
    assert_eq!((r.tasks.len(), r.keys), (0, 0));
}

#[tokio::test]
async fn a_key_with_no_limit_on_record_is_judged_by_its_tasks_cap() {
    let mut w = World::new().await;
    w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "50"}));
    assert_eq!(w.send(Some(2), Some("8")).await, Ok(2));
    assert_eq!(w.send(Some(2), Some("0.50")).await, Ok(2));
    // Rows as an older build wrote them: no limit kept.
    for mut e in w.a.ledger().unwrap() {
        e.limit_usd = None;
        w.a.store()
            .set_meta(
                &format!("requester/ledger/{}", e.credential_id),
                &serde_json::to_string(&e).unwrap(),
            )
            .unwrap();
    }
    // The $8 task is ended (its cap is not lowered), its key still live.
    let mut big = w.a.store().tasks().unwrap();
    big.retain(|t| t.caps.spend_usd == Some(usd("8")));
    let mut big = big.remove(0);
    big.state = Some(batonly_client::model::TaskState::Failed);
    big.touch();
    w.a.store().put_task(&big).unwrap();
    let r = w.a.set_key_ceiling(&spend_ceiling("1")).unwrap();
    assert_eq!((r.tasks.len(), r.keys), (0, 1), "{r:?}");
    let row = newest_key(&w, &big.local_id);
    assert_eq!((row.state.as_str(), row.over_ceiling), ("released", true));
    assert_eq!(live_keys(&w), 1, "the $0.50 task's key stays");
    // Neither a limit nor a task on record: released.
    let mut orphan = newest_key(&w, &big.local_id);
    orphan.credential_id = "019a7a3e-4000-7000-8000-00000000abcd".into();
    orphan.local_id = "no-such-task".into();
    orphan.state = "live".into();
    orphan.over_ceiling = false;
    w.a.store()
        .set_meta(
            &format!("requester/ledger/{}", orphan.credential_id),
            &serde_json::to_string(&orphan).unwrap(),
        )
        .unwrap();
    let r = w.a.set_key_ceiling(&spend_ceiling("1")).unwrap();
    assert_eq!(r.keys, 1, "{r:?}");
}

/// The pair is flagged unverified (a safety code check failed).
fn flag_unverified(w: &mut World) {
    use batonly_core::pairing::reverify::RecordChange;
    DataDir::new(w.dir.path())
        .apply_reverify(&w.b_id, &RecordChange::Unverified)
        .unwrap();
    w.a.reload_peers().unwrap();
}

/// B moves to a new device key: A has not re-checked it yet.
fn rotate_b(w: &mut World) {
    let new = DeviceKey::generate().unwrap();
    let enc = EncKeyStatement::sign(
        &new,
        &EncryptionSecret::generate().unwrap().public_key(),
        Timestamp::now(),
    );
    let rotate = batonly_core::pairing::Rotation::sign(&w.b, &new, &enc, Timestamp::now()).unwrap();
    w.deliver("identity.update", &json!({ "rotate": rotate }));
    assert!(!w.a.knows(&w.b_id), "the old key is no longer a peer");
}

#[tokio::test]
async fn a_resubmission_to_a_pair_not_verified_is_refused_before_a_key() {
    for mid_rotation in [false, true] {
        let mut w = World::new().await;
        w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "5"}));
        // A Mode 1 task and a Mode 2 task, both interrupted.
        assert_eq!(w.send(Some(1), None).await, Ok(1));
        let mut m1 = w.a.store().tasks().unwrap().remove(0);
        m1.task_id = Some("b-task-0".into());
        m1.state = Some(batonly_client::model::TaskState::Failed);
        m1.reason = Some("interrupted".into());
        m1.resubmittable = Some(true);
        m1.touch();
        w.a.store().put_task(&m1).unwrap();
        settle_at_once(&mut w.a);
        assert_eq!(w.send(Some(2), Some("1")).await, Ok(2));
        let mut m2 = w.a.store().tasks().unwrap();
        m2.retain(|t| t.mode == 2);
        let mut m2 = m2.remove(0);
        m2.task_id = Some("b-task-1".into());
        m2.state = Some(batonly_client::model::TaskState::Failed);
        m2.reason = Some("interrupted".into());
        m2.resubmittable = Some(true);
        m2.touch();
        w.a.store().put_task(&m2).unwrap();
        for _ in 0..3 {
            w.a.service_credentials().await.unwrap();
        }
        assert_eq!(newest_key(&w, &m2.local_id).state, "deleted");
        // Verified: both could go out again.
        w.a.resubmit_check(&m1.local_id).unwrap();
        w.a.resubmit_check(&m2.local_id).unwrap();

        let why = if mid_rotation {
            rotate_b(&mut w);
            "safety code changed"
        } else {
            flag_unverified(&mut w);
            "is not verified"
        };
        let (rows, creates) = (w.a.ledger().unwrap().len(), w.minted());
        let outbox = w.a.store().outbox_pending().unwrap().len();
        for id in [&m1.local_id, &m2.local_id] {
            let e = w.a.resubmit_check(id).unwrap_err().to_string();
            assert!(e.contains(why), "{mid_rotation}: {e}");
            let e =
                w.a.resubmit_task_minting(id, Vec::new())
                    .await
                    .unwrap_err()
                    .to_string();
            assert!(e.contains(why), "{mid_rotation}: {e}");
        }
        let e = w.a.resubmit_task(&m1.local_id, Vec::new()).unwrap_err();
        assert!(e.to_string().contains(why), "{mid_rotation}: {e}");
        // Nothing was minted or queued: no ledger row, no create at the
        // provider, no new attempt.
        assert_eq!(w.a.ledger().unwrap().len(), rows, "{mid_rotation}");
        assert_eq!(w.minted(), creates, "{mid_rotation}");
        assert_eq!(
            w.a.store().outbox_pending().unwrap().len(),
            outbox,
            "{mid_rotation}"
        );
        assert_eq!(w.a.store().tasks().unwrap().len(), 2, "{mid_rotation}");
    }
}

#[tokio::test]
async fn a_key_request_for_a_device_that_is_no_peer_is_held() {
    let mut w = World::new().await;
    w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "5"}));
    assert_eq!(w.send(Some(2), Some("1")).await, Ok(2));
    let mut t = w.a.store().tasks().unwrap().remove(0);
    t.task_id = Some("b-task-1".into());
    t.state = Some(batonly_client::model::TaskState::Working);
    t.touch();
    w.a.store().put_task(&t).unwrap();
    let first = newest_key(&w, &t.local_id);
    // The pin is gone (its file was removed) while the task still runs.
    DataDir::new(w.dir.path()).remove_peer(&w.b_id).unwrap();
    let mut w = w.reopen();
    assert!(!w.a.knows(&w.b_id));
    let key = ask_for_a_key(&w, "b-task-1", Some(&first.credential_id));
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!((r.renewed, w.minted()), (0, 1), "{r:?}");
    assert_eq!(w.a.ledger().unwrap().len(), 1, "no ledger row either");
    assert!(
        w.a.store().meta(&key).unwrap().is_some(),
        "the request waits"
    );
    // Not a pair to re-verify: the task is not marked as waiting for that.
    let t = w.a.store().task(&t.local_id).unwrap().unwrap();
    assert_eq!(t.waiting_on, None);
}

#[tokio::test]
async fn a_stored_ceiling_out_of_range_counts_as_unreadable() {
    use batonly_client::requester::{MAX_KEY_SPEND_CEILING_USD, RequesterError};
    let mut w = World::new().await;
    w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "5000"}));
    // Rows `set_key_ceiling` would never write: they parse, but are out of
    // range.
    for row in [
        json!({"spend_usd": "1000000", "lifetime_s": 172_800}),
        json!({"spend_usd": "0", "lifetime_s": 172_800}),
        json!({"spend_usd": "10.00", "lifetime_s": 60}),
        json!({"spend_usd": "10.00", "lifetime_s": 4_000_000_000_u64}),
    ] {
        w.a.store()
            .set_meta("requester/key_ceiling", &row.to_string())
            .unwrap();
        match w.a.key_ceiling().unwrap_err() {
            RequesterError::Coded { code, .. } => assert_eq!(code, "ceiling_unreadable", "{row}"),
            e => panic!("{row}: {e}"),
        }
        let e = w.send(Some(2), Some("1")).await.unwrap_err();
        assert!(e.contains("can't be read"), "{row}: {e}");
        // A Mode 1 send mints no key: it still goes out.
        assert_eq!(w.send(Some(1), None).await, Ok(1), "{row}");
    }
    assert_eq!(w.minted(), 0);
    // The highest ceiling that may be set, and nothing above it.
    assert_eq!(MAX_KEY_SPEND_CEILING_USD, "1000.00");
    let e =
        w.a.set_key_ceiling(&ceiling("1000.000001"))
            .unwrap_err()
            .to_string();
    assert!(e.contains("at most $1000.00"), "{e}");
    assert!(w.a.key_ceiling().is_err(), "nothing was written");
    w.a.set_key_ceiling(&ceiling("1000")).unwrap();
    assert_eq!(w.a.key_ceiling().unwrap(), ceiling("1000"));
    assert_eq!(w.send(Some(2), Some("1000")).await, Ok(2));
}

#[tokio::test]
async fn a_ceiling_that_could_not_be_applied_is_applied_on_a_later_open() {
    let mut w = World::new().await;
    w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "5000"}));
    w.a.set_key_ceiling(&ceiling("100")).unwrap();
    assert_eq!(w.send(Some(2), Some("50")).await, Ok(2));
    // The stored ceiling can't be used when A's side opens: nothing is
    // applied, and nothing is marked as applied.
    w.a.store()
        .set_meta("requester/key_ceiling", "not a ceiling")
        .unwrap();
    w.a.store()
        .delete_meta("requester/key_ceiling_applied")
        .unwrap();
    let w = w.reopen();
    assert_eq!(caps_of(&w), ["50"]);
    assert_eq!(live_keys(&w), 1);
    assert!(
        w.a.store()
            .meta("requester/key_ceiling_applied")
            .unwrap()
            .is_none()
    );
    // Readable again (as another run of the app or the CLI left it): the
    // next open applies it.
    w.a.store()
        .set_meta(
            "requester/key_ceiling",
            &serde_json::to_string(&ceiling("5")).unwrap(),
        )
        .unwrap();
    let w = w.reopen();
    assert_eq!(caps_of(&w), ["5"]);
    assert_eq!(live_keys(&w), 1);
    assert_eq!(
        w.a.ledger().unwrap()[0].ceiling_limit_usd.as_deref(),
        Some("5.00")
    );
    assert!(
        w.a.store()
            .meta("requester/key_ceiling_applied")
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn unpairing_forgets_what_was_noted_of_the_devices_grants() {
    let mut w = World::new().await;
    w.issue(1, &json!([1]), 1, &json!({"spend_usd": "2.00"}));
    w.issue(2, &json!([1, 2]), 1, &json!({"spend_usd": "50"}));
    assert_eq!(w.a.grant_notices().unwrap().len(), 1);
    let seen = |w: &World| {
        w.a.store()
            .meta_prefixed("requester/grant_seen/")
            .unwrap()
            .len()
    };
    assert_eq!(seen(&w), 1);
    let b = w.b_id.clone();
    w.a.unpair(&b).unwrap();
    assert_eq!(w.a.grant_notices().unwrap().len(), 0);
    assert_eq!(seen(&w), 0);
    let notices =
        w.a.store()
            .meta_prefixed("requester/grant_notice/")
            .unwrap();
    assert_eq!(notices.len(), 0);
}

/// A running Mode 2 task of B's (`b-task-1`) with a spend cap of $1, and
/// its first key.
async fn running_task(
    w: &mut World,
) -> (
    batonly_client::model::TaskView,
    batonly_client::requester::LedgerEntry,
) {
    assert_eq!(w.send(Some(2), Some("1")).await, Ok(2));
    let mut t = w.a.store().tasks().unwrap().remove(0);
    t.task_id = Some("b-task-1".into());
    t.state = Some(batonly_client::model::TaskState::Working);
    t.touch();
    w.a.store().put_task(&t).unwrap();
    let first = newest_key(w, &t.local_id);
    (t, first)
}

#[tokio::test]
async fn a_renewal_needs_a_grant_that_still_allows_the_task() {
    for case in ["as it was", "mode dropped", "revoked", "expired", "gone"] {
        let mut w = World::new().await;
        w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "5"}));
        let (mut t, first) = running_task(&mut w).await;
        // Not started yet: B's restarted connector lost its key.
        t.state = Some(batonly_client::model::TaskState::Submitted);
        t.touch();
        w.a.store().put_task(&t).unwrap();
        let row = format!("requester/grant/{}", w.b_id);
        let stored = |w: &World| -> Value {
            serde_json::from_str(&w.a.store().meta(&row).unwrap().unwrap()).unwrap()
        };
        match case {
            "mode dropped" => w.issue(2, &json!([1]), 1, &json!({"spend_usd": "5"})),
            "revoked" => {
                let mut g = stored(&w);
                g["status"] = json!("revoked");
                w.a.store().set_meta(&row, &g.to_string()).unwrap();
            }
            "expired" => {
                let mut g = stored(&w);
                g["expires_at"] = json!("2020-01-01T00:00:00Z");
                w.a.store().set_meta(&row, &g.to_string()).unwrap();
            }
            "gone" => w.a.store().delete_meta(&row).unwrap(),
            _ => {}
        }
        let key = ask_for_a_key(&w, "b-task-1", Some(&first.credential_id));
        let r = w.a.service_credentials().await.unwrap();
        let renewed = usize::from(case == "as it was");
        assert_eq!((r.renewed, w.minted()), (renewed, 1 + renewed), "{case}");
        assert!(
            w.a.store().meta(&key).unwrap().is_none(),
            "{case}: answered"
        );
    }
}

/// A re-verification cut short is found at the next start: the pair is
/// flagged (and what is queued for it is looked at).
fn flag_at_next_start(w: World) -> World {
    w.a.store()
        .set_meta(
            &format!("requester/reverify_nonce/{}", w.b_id),
            "019a9b00-0000-7000-8000-000000000002",
        )
        .unwrap();
    w.reopen()
}

/// The pair is verified again.
fn verify_again(w: &mut World) {
    let dd = DataDir::new(w.dir.path());
    let mut pin = dd.load_peer(&w.b_id).unwrap().unwrap();
    assert!(!pin.record.safety_code_verified);
    pin.record.safety_code_verified = true;
    dd.save_peer(&pin).unwrap();
    w.a.reload_peers().unwrap();
}

fn row(w: &World, credential_id: &str) -> batonly_client::requester::LedgerEntry {
    let all = w.a.ledger().unwrap();
    all.into_iter()
        .find(|e| e.credential_id == credential_id)
        .unwrap()
}

#[tokio::test]
async fn a_key_still_queued_is_held_back_when_the_pair_is_flagged() {
    let mut w = World::new().await;
    w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "5"}));
    let (t, first) = running_task(&mut w).await;
    spend(&w, &first.name, 0.25);
    ask_expiring(&w, "b-task-1", &first);
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!(r.renewed, 1, "{r:?}");
    // The old key keeps $0.25 and a tenth of the $0.75 left; the new one
    // gets the rest, $0.675.
    assert!((limit_of(&w, &first.name) - 0.325).abs() < 1e-9);
    // The new key waits in the outbox: the relay hasn't confirmed it.
    let second = newest_key(&w, &t.local_id);
    let envelope = second.provide_env.clone().expect("its envelope is noted");
    let queued = |w: &World| {
        let all = w.a.store().outbox_pending().unwrap();
        all.iter().any(|e| e.envelope_id == envelope)
    };
    assert!(queued(&w));
    let mut w = flag_at_next_start(w);
    assert!(!queued(&w), "taken out of the outbox");
    // Held back, not taken as unsent: the relay may have had it already.
    let held = row(&w, &second.credential_id);
    assert_eq!((held.state.as_str(), held.unsent), ("released", false));
    assert!(held.withheld_ms.is_some());
    // The key it replaced is the task's newest again.
    let before = row(&w, &first.credential_id);
    assert_eq!(
        (before.state.as_str(), before.superseded_ms),
        ("live", None)
    );
    // It did reach B, which spent $0.10 on it before it was switched off.
    spend(&w, &second.name, 0.10);
    // While the pair is flagged B's request waits, and housekeeping
    // switches the held-back key off.
    ask_expiring(&w, "b-task-1", &before);
    let key = format!("requester/credreq/{}/b-task-1", w.b_id);
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!((r.renewed, w.minted()), (0, 2), "{r:?}");
    assert!(
        w.a.store().meta(&key).unwrap().is_some(),
        "the request waits"
    );
    let off = w.mock.state.all();
    assert!(off.iter().any(|k| k.name == second.name && k.disabled));
    // Verified again: B is answered for the key it names, the one it had
    // before. What the held-back key spent counts, and so does what it
    // could still book ($0.675 less its $0.10, not deleted yet): $0.075
    // of the $1 is left; the old key keeps $0.25 and a tenth of that.
    verify_again(&mut w);
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!((r.renewed, w.minted()), (1, 3), "{r:?}");
    let third = newest_key(&w, &t.local_id);
    assert!((limit_of(&w, &third.name) - 0.0675).abs() < 1e-9);
    assert!((limit_of(&w, &first.name) - 0.2575).abs() < 1e-9);
    assert_eq!(third.withheld_ms, None);
    // B can't go back to the held-back key, or to the one before it now
    // that a later key was sent.
    for id in [&second.credential_id, &first.credential_id] {
        let key = ask_for_a_key(&w, "b-task-1", Some(id));
        let r = w.a.service_credentials().await.unwrap();
        assert_eq!((r.renewed, w.minted()), (0, 3), "{r:?}");
        assert!(w.a.store().meta(&key).unwrap().is_none(), "refused");
    }
}

#[tokio::test]
async fn a_held_back_first_key_of_bs_own_attempt_counts_what_it_spent() {
    let mut w = World::new().await;
    w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "5"}));
    let mut old = ended_after_spending(&mut w, "1", 0.0).await;
    // B resubmitted the task by itself and asks for its first key.
    old.resubmitted = true;
    old.touch();
    w.a.store().put_task(&old).unwrap();
    let mut new = old.clone();
    new.local_id = "auto-attempt-2".into();
    new.task_id = Some("b-task-2".into());
    new.resubmit_of = Some(old.local_id.clone());
    new.resubmitted = false;
    new.state = Some(batonly_client::model::TaskState::Working);
    w.a.store().put_task(&new).unwrap();
    ask_for_a_key(&w, "b-task-2", None);
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!(r.renewed, 1, "{r:?}");
    let first = newest_key(&w, "auto-attempt-2");
    // Flagged before the relay confirmed it; it reached B all the same.
    let mut w = flag_at_next_start(w);
    assert!(row(&w, &first.credential_id).withheld_ms.is_some());
    spend(&w, &first.name, 0.10);
    w.a.service_credentials().await.unwrap();
    verify_again(&mut w);
    // B asks again, naming no key: a first key, less what that one spent.
    ask_for_a_key(&w, "b-task-2", None);
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!(r.renewed, 1, "{r:?}");
    let again = newest_key(&w, "auto-attempt-2");
    assert!((limit_of(&w, &again.name) - 0.90).abs() < 1e-9);
    assert_eq!(cap_of(&w, "auto-attempt-2"), "1");
}

#[tokio::test]
async fn rows_for_agents_no_longer_shared_are_bounded() {
    use batonly_client::requester::MAX_SEEN_GONE;
    let mut w = World::new().await;
    let rows = |w: &World| {
        w.a.store()
            .meta_prefixed("requester/grant_seen/")
            .unwrap()
            .len()
    };
    let many: Vec<Value> = (0..MAX_SEEN_GONE + 10)
        .map(|i| agent(&format!("agent{i:03}"), &json!([1]), 1))
        .collect();
    w.issue_agents(1, &json!(many), &json!({}));
    assert_eq!(rows(&w), MAX_SEEN_GONE + 10);
    // The next grant shares one other agent: its row, and the newest rows
    // of those it no longer shares, up to the bound.
    for revision in [2, 3] {
        w.issue_agents(
            revision,
            &json!([agent("research", &json!([1]), 1)]),
            &json!({}),
        );
        assert_eq!(rows(&w), MAX_SEEN_GONE + 1, "revision {revision}");
    }
    // One of those kept comes back with a mode A pays for: still noticed.
    let back = format!("agent{:03}", MAX_SEEN_GONE + 9);
    w.issue_agents(
        4,
        &json!([
            agent("research", &json!([1]), 1),
            agent(&back, &json!([1, 2]), 1)
        ]),
        &json!({}),
    );
    let n = w.a.grant_notices().unwrap();
    assert_eq!(n.len(), 1);
    assert_eq!(n[0].changes[0].agent_id, back);
}

// A renewal is sized only once the spend of the task's earlier keys has
// settled at the provider (usage.md § Renewal bound).

/// The waits of a renewal for its figure to settle, short enough to test:
/// after the keys were switched off, with the figure unchanged, at most.
fn settle_within(a: &mut Requester, after_disable_ms: u64, stable_ms: u64, max_ms: u64) {
    let ms = std::time::Duration::from_millis;
    a.set_renewal_settle(ms(after_disable_ms), ms(stable_ms), ms(max_ms));
}

/// The key of ledger row `name` at the provider.
fn at_provider(w: &World, name: &str) -> batonly_client::credentials::mock::MockKey {
    let keys = w.mock.state.all();
    keys.iter()
        .find(|k| k.name == name)
        .expect("minted")
        .clone()
}

/// The key of ledger row `name` spent `usd` that the provider has not
/// booked yet (it books late): shown only after `book()`.
fn spend_unbooked(w: &World, name: &str, usd: f64) {
    let mut keys = w.mock.state.keys.lock().unwrap();
    keys.values_mut().find(|k| k.name == name).unwrap().unbooked += usd;
}

/// A running Mode 2 task of B's (`b-task-1`) with a spend cap of `cap`,
/// and its first key.
async fn working_task(
    w: &mut World,
    cap: &str,
) -> (
    batonly_client::model::TaskView,
    batonly_client::requester::LedgerEntry,
) {
    w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "50"}));
    assert_eq!(w.send(Some(2), Some(cap)).await, Ok(2));
    let mut t = w.a.store().tasks().unwrap().remove(0);
    t.task_id = Some("b-task-1".into());
    t.state = Some(batonly_client::model::TaskState::Working);
    t.touch();
    w.a.store().put_task(&t).unwrap();
    let first = newest_key(w, &t.local_id);
    (t, first)
}

/// A Mode 2 task of B's (`b-task-1`) with a spend cap of `cap` that B
/// has not started (still queued: no `WORKING`, no start of its wall
/// clock, no usage record), and its first key: the case where an honest
/// connector asks for a `missing` renewal, after a restart.
async fn queued_task(
    w: &mut World,
    cap: &str,
) -> (
    batonly_client::model::TaskView,
    batonly_client::requester::LedgerEntry,
) {
    let (mut t, first) = working_task(w, cap).await;
    t.state = Some(batonly_client::model::TaskState::Submitted);
    t.touch();
    w.a.store().put_task(&t).unwrap();
    (t, first)
}

/// How many renewals are waiting for their figure to settle.
fn settle_rows(w: &World) -> usize {
    w.a.store()
        .meta_prefixed("requester/renewal_settle/")
        .unwrap()
        .len()
}

async fn pause(ms: u64) {
    tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
}

/// B spends its key and reports it missing before the provider has booked
/// the spend, for a task it says it never started. The key is switched
/// off first, and nothing is sized until the figure has landed and stood:
/// at the moment B asked it read $0, which would have passed for an
/// unused key. Once the spend shows, the key counts at its full limit
/// (calls may still be running on it), and nothing is left for a new one.
#[tokio::test]
async fn a_missing_renewal_waits_for_the_earlier_keys_spend_to_land() {
    let mut w = World::new().await;
    // Windows far longer than any stall of a starved runner; time passes
    // by [`age_time`], never by waiting.
    settle_within(&mut w.a, 30_000, 20_000, 600_000);
    let (t, first) = queued_task(&mut w, "10").await;
    // $9.50 spent, none of it booked yet, and no usage record from B.
    spend_unbooked(&w, &first.name, 9.5);
    let request = ask_for_a_key(&w, "b-task-1", Some(&first.credential_id));

    let r = w.a.service_credentials().await.unwrap();
    assert_eq!((r.renewed, r.settling, w.minted()), (0, 1, 1), "{r:?}");
    // Switched off before anything else: it can start no new call.
    assert!(at_provider(&w, &first.name).disabled);
    let row = newest_key(&w, &t.local_id);
    assert_eq!(row.state, "released");
    assert!(row.disabled_ms.is_some());
    assert!(w.a.store().meta(&request).unwrap().is_some(), "still asked");

    // The provider books it. Seen on the next pass: the figure moved, so
    // the wait goes on from there.
    w.mock.state.book();
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!((r.renewed, r.settling, w.minted()), (0, 1, 1), "{r:?}");
    // Not yet stood for the settle window.
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!((r.renewed, w.minted()), (0, 1), "{r:?}");

    // It stood, and the key has been off long enough: it was used, so
    // it counts at its $10 limit, and no new key is minted.
    age_time(&w, 40_000);
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!((r.renewed, r.settling, w.minted()), (0, 0, 1), "{r:?}");
    assert_eq!(
        newest_key(&w, &t.local_id).credential_id,
        first.credential_id
    );
    assert!(w.a.store().meta(&request).unwrap().is_none(), "answered");
    assert_eq!(settle_rows(&w), 0);
}

/// A task B never started, with nothing spent and nothing still to book:
/// the wait is only the settle window after the key was switched off: no
/// key on the first pass, the full cap after it.
#[tokio::test]
async fn a_missing_renewal_of_an_unused_key_takes_one_settle_window() {
    let mut w = World::new().await;
    settle_within(&mut w.a, 30_000, 5_000, 600_000);
    let (t, first) = queued_task(&mut w, "2").await;
    ask_for_a_key(&w, "b-task-1", Some(&first.credential_id));
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!((r.renewed, r.settling, w.minted()), (0, 1, 1), "{r:?}");
    // The figure has stood, but the key has not been off long enough.
    age_time(&w, 10_000);
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!((r.renewed, r.settling, w.minted()), (0, 1, 1), "{r:?}");
    age_time(&w, 30_000);
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!((r.renewed, w.minted()), (1, 2), "{r:?}");
    let second = newest_key(&w, &t.local_id);
    assert!((limit_of(&w, &second.name) - 2.0).abs() < 1e-9);
    assert!(second.unused_missing_ms.is_some());
}

/// What the keys spent keeps rising after they were switched off (calls
/// still running on a key B called missing): past the longest wait the
/// request is refused, with no key. Asked again once the figure stands,
/// B gets what is really left.
#[tokio::test]
async fn a_missing_renewal_is_refused_while_the_spend_keeps_rising() {
    let mut w = World::new().await;
    settle_within(&mut w.a, 10_000, 20_000, 60_000);
    let (t, first) = working_task(&mut w, "10").await;
    let request = ask_for_a_key(&w, "b-task-1", Some(&first.credential_id));
    let mut refused = false;
    for step in 1..=12 {
        // Another call's cost lands on the key, every pass.
        spend(&w, &first.name, 0.5 * f64::from(step));
        let r = w.a.service_credentials().await.unwrap();
        assert_eq!((r.renewed, w.minted()), (0, 1), "{r:?}");
        if w.a.store().meta(&request).unwrap().is_none() {
            refused = true;
            break;
        }
        // Fifteen seconds go by (the wait lasts a minute): the figure
        // rises again before it can stand.
        age_time(&w, 15_000);
    }
    assert!(refused, "refused at the end of the wait");
    assert!(at_provider(&w, &first.name).disabled);
    // No renewal counted, and nothing left waiting.
    assert_eq!(settle_rows(&w), 0);

    // The spend stands at last ($7 of the $10). B may ask for that key
    // again while no later one was sent; it waits again, and is then
    // answered: the key is not deleted, so the calls that kept its figure
    // rising may still book up to its $10 limit. No new key.
    spend(&w, &first.name, 7.0);
    let request = ask_for_a_key(&w, "b-task-1", Some(&first.credential_id));
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!((r.renewed, r.settling), (0, 1), "{r:?}");
    age_time(&w, 25_000);
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!((r.renewed, w.minted()), (0, 1), "{r:?}");
    assert!(w.a.store().meta(&request).unwrap().is_none(), "answered");
    assert_eq!(
        newest_key(&w, &t.local_id).credential_id,
        first.credential_id
    );
}

/// B's last usage record is below the provider's figure still to land:
/// the wait still watches the provider's own figure, so a record that
/// names part of the spend doesn't end it early. The key is sized from
/// the larger, less the slice the old key keeps.
#[tokio::test]
async fn a_usage_record_does_not_stand_in_for_a_settled_figure() {
    let mut w = World::new().await;
    settle_within(&mut w.a, 0, 20_000, 600_000);
    let (mut t, first) = working_task(&mut w, "10").await;
    // B reports $2; it spent $6, not booked yet.
    t.usage = Some(batonly_client::model::Usage {
        seq: 1,
        is_final: false,
        wall_clock_s: 5,
        turns: 1,
        cost_usd: Some("2".into()),
        cost_source: "provider_reported".into(),
        cap_hit: None,
        payer: batonly_client::model::Payer::Requester,
    });
    t.touch();
    w.a.store().put_task(&t).unwrap();
    spend_unbooked(&w, &first.name, 6.0);
    ask_expiring(&w, "b-task-1", &first);
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!((r.renewed, r.settling), (0, 1), "{r:?}");
    // Booked within the window: the figure moved, the wait starts again.
    age_time(&w, 5_000);
    w.mock.state.book();
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!((r.renewed, r.settling), (0, 1), "{r:?}");
    age_time(&w, 5_000);
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!((r.renewed, w.minted()), (0, 1), "not on B's $2: {r:?}");
    // Lowered, then sized once the figure has stood since.
    assert!(service_aging(&mut w, 25_000, |w| w.minted() >= 2).await);
    // $4 left of the cap: the old key keeps a tenth of it.
    let second = newest_key(&w, &t.local_id);
    assert!((limit_of(&w, &second.name) - 3.6).abs() < 1e-9);
    assert!((limit_of(&w, &first.name) - 6.4).abs() < 1e-9);
}

/// B asks for the key of ledger row `asked` again: it is about to expire.
fn ask_expiring(w: &World, task_id: &str, asked: &batonly_client::requester::LedgerEntry) {
    // Within the renewal window of its deadline.
    let mut row = asked.clone();
    row.deadline_ms = now_ms() + 5 * 60 * 1000;
    w.a.store()
        .set_meta(
            &format!("requester/ledger/{}", row.credential_id),
            &serde_json::to_string(&row).unwrap(),
        )
        .unwrap();
    let key = format!("requester/credreq/{}/{task_id}", w.b_id);
    let body = json!({
        "task_id": task_id,
        "reason": "expiring",
        "peer": w.b_id,
        "credential_id": row.credential_id,
    });
    w.a.store().set_meta(&key, &body.to_string()).unwrap();
}

/// A key about to expire is in use by a running task: it is never
/// switched off for its renewal. The new key waits for a figure that
/// stood, and is sized from it; the old one stays live beside it.
#[tokio::test]
async fn an_expiring_renewal_leaves_the_old_key_on_and_waits_for_the_figure() {
    let mut w = World::new().await;
    // Windows far longer than any stall of a starved runner; time passes
    // by [`age_time`], never by waiting.
    settle_within(&mut w.a, 30_000, 20_000, 600_000);
    let (t, first) = working_task(&mut w, "10").await;
    spend_unbooked(&w, &first.name, 4.0);
    ask_expiring(&w, "b-task-1", &first);
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!((r.renewed, r.settling, w.minted()), (0, 1, 1), "{r:?}");
    assert!(!at_provider(&w, &first.name).disabled, "B's calls use it");
    w.mock.state.book();
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!((r.renewed, w.minted()), (0, 1), "{r:?}");
    // It stands: the old key's limit is lowered, and the new key waits
    // until its figure has stood since (calls admitted under the old
    // limit may still be booking).
    age_time(&w, 25_000);
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!((r.renewed, r.settling, w.minted()), (0, 1, 1), "{r:?}");
    assert!((limit_of(&w, &first.name) - 4.6).abs() < 1e-9);
    assert!(row(&w, &first.credential_id).lowered_ms.is_some());
    assert!(service_aging(&mut w, 35_000, |w| w.minted() >= 2).await);
    // $6 left: the old key's limit is lowered to its $4 and a tenth of
    // that ($4.60), the new key gets the rest. Together: the $10 cap.
    let second = newest_key(&w, &t.local_id);
    assert!((limit_of(&w, &second.name) - 5.4).abs() < 1e-9);
    assert!((limit_of(&w, &first.name) - 4.6).abs() < 1e-9);
    // The old key: still live at the provider, marked as replaced.
    assert!(!at_provider(&w, &first.name).disabled);
    let old =
        w.a.ledger()
            .unwrap()
            .into_iter()
            .find(|e| e.credential_id == first.credential_id)
            .unwrap();
    assert_eq!(old.state, "live");
    assert!(old.superseded_ms.is_some());
}

/// A task that keeps working keeps its figure moving. Its expiring key's
/// limit is lowered all the same at the end of the wait (refusing would
/// end every long task at its key's expiry), with a margin counted as
/// spent on top of the figure: as much as it rose in one booking window
/// at the rate seen. B's calls are then held to the lower limit, and the
/// new key is minted once the figure stands or the wait after the
/// lowering is over.
#[tokio::test]
async fn an_expiring_renewal_of_a_busy_task_is_sized_with_a_margin() {
    let mut w = World::new().await;
    // A 9 s window of a wait of 18 s or more; one step of the loop is
    // 3 s of time (see [`age_time`]), so no stall of a runner changes how
    // much the figure rose in a window.
    settle_within(&mut w.a, 9_000, 150_000, 18_000);
    let (t, first) = working_task(&mut w, "10").await;
    spend(&w, &first.name, 1.0);
    ask_expiring(&w, "b-task-1", &first);
    let mut spent = 1.0;
    let mut renewed = false;
    for _ in 0..100 {
        let r = w.a.service_credentials().await.unwrap();
        if r.renewed == 1 {
            renewed = true;
            break;
        }
        assert_eq!((r.settling, w.minted()), (1, 1), "{r:?}");
        // Busy until the old key's limit is lowered.
        if row(&w, &first.credential_id).lowered_ms.is_none() {
            spent += 0.25;
            spend(&w, &first.name, spent);
        }
        age_time(&w, 3_000);
    }
    assert!(renewed, "minted once the figure stood after the lowering");
    assert!(!at_provider(&w, &first.name).disabled);
    let second = newest_key(&w, &t.local_id);
    let limit = limit_of(&w, &second.name);
    // Less than the cap minus the figure read last, by the margin; the
    // margin is at most half of what the figure rose during the wait (a
    // 9 s window of a wait of 18 s or more). Of what is left past
    // it, the old key keeps a tenth, or two margins if that is more (the
    // wait after the lowering lasts two such windows).
    let left = 10.0 - spent;
    let rose = spent - 1.0;
    assert!(limit < left - 1e-9, "{limit} < {left}");
    // The margin is a multiple of what the figure rose, not 0. Its size is
    // the rise over one 9 s window at the rate seen over the wait, and that
    // rate is read in real time (`rose` is counted in steps of simulated
    // time), so a loaded runner moves it: 5.44 was seen where 5.25 is the
    // nominal 1.5 * rose. So the band is wide: at least one full `rose` is
    // held back (a zero margin leaves `left`, 6.75 here, which this
    // refuses) and at most two (not over-withheld).
    assert!(
        limit <= left - 1.0 * rose + 1e-9,
        "{limit} <= {left} - 1.0 * {rose}"
    );
    assert!(
        limit >= left - 2.0 * rose - 1e-9,
        "{limit} >= {left} - 2.0 * {rose}"
    );
    // The two keys' limits together: the cap less the margin, no more.
    assert!(limit_of(&w, &first.name) + limit <= 10.0 + 1e-9);
}

/// The wait is kept in the store: a second run (a one-shot `batonly task
/// sync`, the app opened again) carries it on, and answers the request.
#[tokio::test]
async fn a_renewal_wait_carries_over_to_the_next_run() {
    let mut w = World::new().await;
    settle_within(&mut w.a, 200, 150, 60_000);
    let (t, first) = working_task(&mut w, "10").await;
    spend(&w, &first.name, 2.5);
    ask_expiring(&w, "b-task-1", &first);
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!((r.renewed, r.settling), (0, 1), "{r:?}");
    pause(250).await;
    let mut w = w.reopen();
    settle_within(&mut w.a, 200, 150, 60_000);
    // Lowered, then sized once the figure has stood since.
    assert!(service_until_minted(&mut w, 2, 20_000).await);
    // $7.50 left, less the tenth the old key keeps.
    let second = newest_key(&w, &t.local_id);
    assert!((limit_of(&w, &second.name) - 6.75).abs() < 1e-9);
}

/// The settle timings a build ships with.
#[test]
fn the_renewal_settle_times() {
    use batonly_client::requester::{
        RENEWAL_SETTLE_AFTER_DISABLE_MS, RENEWAL_SETTLE_MAX_MS, RENEWAL_SETTLE_STABLE_MS,
    };
    assert_eq!(RENEWAL_SETTLE_AFTER_DISABLE_MS, 30_000);
    assert_eq!(RENEWAL_SETTLE_STABLE_MS, 20_000);
    assert_eq!(RENEWAL_SETTLE_MAX_MS, 180_000);
}

/// With the timings a build ships with, a request seen once gets no key:
/// the wait is not something a test setting switches on.
#[tokio::test]
async fn by_default_a_renewal_is_never_sized_from_its_first_read() {
    let mut w = World::new().await;
    w.a.set_renewal_settle(
        std::time::Duration::from_millis(
            batonly_client::requester::RENEWAL_SETTLE_AFTER_DISABLE_MS,
        ),
        std::time::Duration::from_millis(batonly_client::requester::RENEWAL_SETTLE_STABLE_MS),
        std::time::Duration::from_millis(batonly_client::requester::RENEWAL_SETTLE_MAX_MS),
    );
    let (_, first) = working_task(&mut w, "10").await;
    ask_for_a_key(&w, "b-task-1", Some(&first.credential_id));
    for _ in 0..3 {
        let r = w.a.service_credentials().await.unwrap();
        assert_eq!((r.renewed, r.settling, w.minted()), (0, 1, 1), "{r:?}");
    }
    assert!(at_provider(&w, &first.name).disabled);
}

/// B's usage record for its task `b-task-1`, signed and delivered: `seq`,
/// marked final or not, with `cost` (`provider_reported`).
fn b_reports(w: &mut World, seq: u64, is_final: bool, cost: &str) {
    let mut rec = json!({
        "v": 1,
        "task_id": "b-task-1",
        "provider": w.b_id.as_str(),
        "requester": w.a.device_id().as_str(),
        "seq": seq,
        "final": is_final,
        "wall_clock_s": 1,
        "turns": 0,
        "model": {"cost_usd": cost, "cost_source": "provider_reported"},
        "signatures": [],
    });
    let sig = jws::sign(&rec, w.b.signing_key(), DocumentType::UsageRecord).unwrap();
    rec["signatures"] = json!([sig]);
    w.deliver("usage.record", &json!({ "record": rec }));
}

/// Service A's keys until `done`, every 100 ms, for at most `within_ms`.
async fn service_until(w: &mut World, within_ms: u64, done: impl Fn(&World) -> bool) -> bool {
    let end = std::time::Instant::now() + std::time::Duration::from_millis(within_ms);
    while std::time::Instant::now() < end {
        w.a.service_credentials().await.unwrap();
        if done(w) {
            return true;
        }
        pause(100).await;
    }
    false
}

/// B marks a usage record final, with nothing spent, for a task it says
/// is still queued, then reports its key missing with $9.50 of the $10
/// cap spent but not booked yet. A record B marks final ends the wait for
/// a key's spend only once A holds the task as ended, and never before
/// the key has been off for the settle window with a figure that stood:
/// the key B called missing is kept (switched off, still read) while the
/// request waits, so the spend lands before anything is sized, and the
/// key, used after all, counts at its full limit: no new key.
#[tokio::test]
async fn a_final_record_for_a_running_task_does_not_cut_the_settle_wait() {
    for final_record in [false, true] {
        let mut w = World::new().await;
        // The key must stay off this long before its figure can settle,
        // far longer than any stall of a starved runner; time passes by
        // [`age_time`], never by waiting.
        settle_within(&mut w.a, 30_000, 5_000, 600_000);
        // Without the bar, B's record would end the wait this soon.
        w.a.set_usage_settle_min(std::time::Duration::from_millis(10_000));
        w.a.set_usage_settle(std::time::Duration::from_millis(300_000));
        w.a.set_usage_settle_max(std::time::Duration::from_millis(300_000));
        let (t, first) = queued_task(&mut w, "10").await;
        if final_record {
            b_reports(&mut w, 7, true, "0");
            let stored = w.a.store().task(&t.local_id).unwrap().unwrap();
            assert!(stored.usage.as_ref().is_some_and(|u| u.is_final));
            assert!(!stored.state.unwrap().is_terminal(), "still running");
        }
        spend_unbooked(&w, &first.name, 9.5);
        ask_for_a_key(&w, "b-task-1", Some(&first.credential_id));
        // The key is switched off; 15 s go by (B's record would end the
        // wait by now), 15 s short of the 30 s its figure needs.
        w.a.service_credentials().await.unwrap();
        age_time(&w, 15_000);
        for _ in 0..3 {
            w.a.service_credentials().await.unwrap();
        }
        assert_eq!(w.minted(), 1, "final record: {final_record}");
        let kept = row(&w, &first.credential_id);
        assert_ne!(kept.state, "deleted", "{kept:?}");
        assert!(kept.disabled_ms.is_some());
        assert!(!at_provider(&w, &first.name).deleted);
        // The provider books the spend only now.
        w.mock.state.book();
        let request = format!("requester/credreq/{}/b-task-1", w.b_id);
        assert!(
            service_aging(&mut w, 20_000, |w| w
                .a
                .store()
                .meta(&request)
                .unwrap()
                .is_none())
            .await
        );
        assert_eq!(w.minted(), 1, "final record: {final_record}");
        assert_eq!(
            newest_key(&w, &t.local_id).credential_id,
            first.credential_id
        );
        // Nothing waits for the key any more, and by now (35 s off, its
        // figure settled, the provider's figure past B's $0 record) B's
        // record would let it go, were it to count while the task runs:
        // the task still runs, so the key is kept for its final record.
        age_time(&w, 20_000);
        for _ in 0..3 {
            w.a.service_credentials().await.unwrap();
        }
        let kept = row(&w, &first.credential_id);
        assert_ne!(
            kept.state, "deleted",
            "final record: {final_record}: {kept:?}"
        );
        assert!(
            !at_provider(&w, &first.name).deleted,
            "final record: {final_record}"
        );
    }
}

/// A Mode 2 task with a $10 cap that B ended interrupted (resubmittable),
/// reporting a final record of nothing spent, with $9.50 spent on its key
/// that the provider has not booked yet.
async fn ended_with_spend_unbooked(w: &mut World) -> batonly_client::model::TaskView {
    w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "50"}));
    assert_eq!(w.send(Some(2), Some("10")).await, Ok(2));
    let mut t = w.a.store().tasks().unwrap().remove(0);
    spend_unbooked(w, &newest_key(w, &t.local_id).name, 9.5);
    t.task_id = Some("b-task-1".into());
    t.state = Some(batonly_client::model::TaskState::Working);
    t.touch();
    w.a.store().put_task(&t).unwrap();
    b_reports(w, 1, true, "0");
    let mut t = w.a.store().task(&t.local_id).unwrap().unwrap();
    t.state = Some(batonly_client::model::TaskState::Failed);
    t.reason = Some("interrupted".into());
    t.resubmittable = Some(true);
    t.touch();
    w.a.store().put_task(&t).unwrap();
    t
}

/// The earlier attempt's key is deleted, its figure final, before a
/// resubmission is sized from it: never before it has been off for the
/// settle window with a figure that stood, whatever B's final record says.
/// So A's own resubmission, and the first key of one B started by itself,
/// get what is left after what was booked ($0.50), not the full cap on a
/// figure read before the spend landed.
#[tokio::test]
async fn a_resubmission_is_sized_only_from_a_settled_figure() {
    for by_b in [false, true] {
        let mut w = World::new().await;
        // The key must stay off this long before its figure can settle,
        // far longer than any stall of a starved runner; time passes by
        // [`age_time`], never by waiting.
        settle_within(&mut w.a, 30_000, 5_000, 600_000);
        w.a.set_usage_settle_min(std::time::Duration::from_millis(10_000));
        w.a.set_usage_settle(std::time::Duration::from_millis(300_000));
        w.a.set_usage_settle_max(std::time::Duration::from_millis(300_000));
        let old = ended_with_spend_unbooked(&mut w).await;
        let key = newest_key(&w, &old.local_id);
        // B's record (nothing spent) matches the booked figure (nothing
        // yet), and 15 s have passed since the key was switched off (15 s
        // short of what its figure needs): the key is still kept.
        w.a.service_credentials().await.unwrap();
        age_time(&w, 15_000);
        for _ in 0..3 {
            w.a.service_credentials().await.unwrap();
        }
        let kept = row(&w, &key.credential_id);
        assert!(kept.disabled_ms.is_some());
        assert_ne!(kept.state, "deleted", "{kept:?}");
        if by_b {
            let mut o = w.a.store().task(&old.local_id).unwrap().unwrap();
            o.resubmitted = true;
            o.touch();
            w.a.store().put_task(&o).unwrap();
            let mut new = o.clone();
            new.local_id = "auto-attempt-2".into();
            new.task_id = Some("b-task-2".into());
            new.resubmit_of = Some(o.local_id.clone());
            new.resubmitted = false;
            new.usage = None;
            new.reason = None;
            new.state = Some(batonly_client::model::TaskState::Working);
            w.a.store().put_task(&new).unwrap();
            ask_for_a_key(&w, "b-task-2", None);
            let r = w.a.service_credentials().await.unwrap();
            assert_eq!((r.renewed, w.minted()), (0, 1), "{r:?}");
        } else {
            let e =
                w.a.resubmit_task_minting(&old.local_id, Vec::new())
                    .await
                    .unwrap_err()
                    .to_string();
            assert!(e.contains("still being deleted"), "{e}");
            assert_eq!(w.minted(), 1);
        }
        // The provider books the spend: the figure lands, stands, and the
        // key goes with it noted.
        w.mock.state.book();
        let id = key.credential_id.clone();
        assert!(service_aging(&mut w, 20_000, |w| row(w, &id).state == "deleted").await);
        assert_eq!(row(&w, &id).usage_usd.as_deref(), Some("9.5"));
        let first = if by_b {
            assert!(service_until(&mut w, 20_000, |w| w.minted() == 2).await);
            newest_key(&w, "auto-attempt-2")
        } else {
            let r =
                w.a.resubmit_task_minting(&old.local_id, Vec::new())
                    .await
                    .unwrap();
            newest_key(&w, &r.task.local_id)
        };
        let limit = limit_of(&w, &first.name);
        assert!((limit - 0.5).abs() < 1e-9, "by B: {by_b}: {limit}");
    }
}

/// A key's disable is stamped when OpenRouter confirmed it, not when it
/// was asked: the key could spend until then, and the settle window counts
/// from there.
#[tokio::test]
async fn a_disable_is_stamped_when_it_is_confirmed() {
    let mut w = World::new().await;
    settle_within(&mut w.a, 60_000, 0, 600_000);
    let (_, first) = working_task(&mut w, "10").await;
    *w.mock.state.update_delay.lock().unwrap() = std::time::Duration::from_millis(400);
    ask_for_a_key(&w, "b-task-1", Some(&first.credential_id));
    let asked = now_ms();
    w.a.service_credentials().await.unwrap();
    let off = row(&w, &first.credential_id).disabled_ms.expect("disabled");
    assert!(off >= asked + 400, "{off} >= {asked} + 400");
}

/// A key the provider could not switch off (here: every disable is
/// refused) is deleted instead, and what it spent until then is booked
/// late: for the `missing` renewal it counts at its full limit, not at
/// the figure read when it was deleted.
#[tokio::test]
async fn a_key_deleted_without_being_switched_off_counts_at_its_full_limit() {
    let mut w = World::new().await;
    // No wait for the figure itself: what counts here is the delete.
    settle_within(&mut w.a, 0, 0, 60_000);
    w.a.set_usage_settle(std::time::Duration::from_millis(100));
    w.a.set_usage_settle_max(std::time::Duration::from_millis(100));
    let (t, first) = working_task(&mut w, "10").await;
    spend(&w, &first.name, 1.0);
    // Every disable fails (OpenRouter answers other calls).
    *w.mock.state.update_answer.lock().unwrap() = Some((
        500,
        json!({"error": {"code": 500, "message": "Internal Server Error"}}),
    ));
    ask_for_a_key(&w, "b-task-1", Some(&first.credential_id));
    let id = first.credential_id.clone();
    assert!(service_until(&mut w, 20_000, |w| row(w, &id).state == "deleted").await);
    let gone = row(&w, &id);
    assert!(gone.disabled_ms.is_none(), "{gone:?}");
    // Its limit ($10, the cap), not the $1 read.
    assert_eq!(gone.usage_usd.as_deref(), Some("10.00"));
    // Nothing is left of the cap: the request is answered with no key.
    assert!(
        service_until(&mut w, 20_000, |w| w
            .a
            .store()
            .meta(&format!("requester/credreq/{}/b-task-1", w.b_id))
            .unwrap()
            .is_none())
        .await
    );
    assert_eq!(w.minted(), 1);
    assert_eq!(newest_key(&w, &t.local_id).credential_id, id);
}

/// A Mode 2 task with a $10 cap that B ended interrupted, with no usage
/// record from B, and its key.
async fn ended_task(
    w: &mut World,
) -> (
    batonly_client::model::TaskView,
    batonly_client::requester::LedgerEntry,
) {
    w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "50"}));
    assert_eq!(w.send(Some(2), Some("10")).await, Ok(2));
    let mut t = w.a.store().tasks().unwrap().remove(0);
    t.task_id = Some("b-task-1".into());
    t.state = Some(batonly_client::model::TaskState::Failed);
    t.reason = Some("interrupted".into());
    t.resubmittable = Some(true);
    t.touch();
    w.a.store().put_task(&t).unwrap();
    let key = newest_key(w, &t.local_id);
    (t, key)
}

/// Nobody read a finished key's figure for longer than the longest wait
/// (A's app closed, the computer asleep), and its spend was booked
/// meanwhile. The read after the gap shows it, and the figure gets one
/// window to stand from there: the key is deleted with what it really
/// spent, not counted at its full limit for a figure that only just
/// moved.
#[tokio::test]
async fn a_key_read_again_after_a_long_gap_keeps_its_real_figure() {
    let mut w = World::new().await;
    let ms = std::time::Duration::from_millis;
    // Windows far longer than one service pass takes, even on a starved
    // runner: no pass can span one. Time passes by moving the ledger
    // row's stamps back ([`age_row`]), never by waiting.
    w.a.set_usage_settle(ms(20_000));
    w.a.set_usage_settle_max(ms(40_000));
    settle_within(&mut w.a, 100, 2_000, 60_000);
    let (_, key) = ended_task(&mut w).await;
    spend_unbooked(&w, &key.name, 9.5);
    // Disabled, nothing booked yet.
    w.a.service_credentials().await.unwrap();
    let off = row(&w, &key.credential_id);
    assert!(off.disabled_ms.is_some());
    assert_ne!(off.state, "deleted");
    // Past the longest wait with nobody looking; booked meanwhile.
    age_row(&w, &key.credential_id, 60_000);
    w.mock.state.book();
    w.a.service_credentials().await.unwrap();
    let read = row(&w, &key.credential_id);
    assert_ne!(read.state, "deleted", "one more window: {read:?}");
    assert_eq!(read.usage_usd.as_deref(), Some("9.5"));
    assert!(read.usage_gap_ms.is_some());
    // It stood (its window passes): deleted with its real figure.
    age_row(&w, &key.credential_id, 5_000);
    w.a.service_credentials().await.unwrap();
    let gone = row(&w, &key.credential_id);
    assert_eq!(gone.state, "deleted", "{gone:?}");
    assert_eq!(gone.usage_usd.as_deref(), Some("9.5"));
    assert!(at_provider(&w, &key.name).deleted);
}

/// Time passes for ledger row `credential_id`: the four stamps
/// `disabled_ms`, `usage_read_ms`, `usage_rose_ms` and `usage_gap_ms` move
/// back by `by_ms`, as if that long had gone by since. The row's other
/// times (e.g. `created_ms`, `lowered_ms`, `superseded_ms`,
/// `disable_failed_ms`, `withheld_ms`) stay put.
fn age_row(w: &World, credential_id: &str, by_ms: u64) {
    let mut e = row(w, credential_id);
    for t in [
        &mut e.disabled_ms,
        &mut e.usage_read_ms,
        &mut e.usage_rose_ms,
        &mut e.usage_gap_ms,
    ] {
        if let Some(v) = t.as_mut() {
            *v = v.saturating_sub(by_ms);
        }
    }
    w.a.store()
        .set_meta(
            &format!("requester/ledger/{}", e.credential_id),
            &serde_json::to_string(&e).unwrap(),
        )
        .unwrap();
}

/// Time passes for everything A keeps of a wait: every ledger row's
/// stamps ([`age_row`]'s four, and `lowered_ms`) and every renewal wait's
/// (`since_ms`, `figure_ms`, `read_ms`, `lowered_ms`) move back by
/// `by_ms`, as if that long had gone by since. The next pass reads the
/// provider afresh (at the real now), so a figure that has not changed
/// since has stood for at least `by_ms`. A test that needs time to pass
/// ages it, never waits: a runner stalled for seconds changes nothing.
fn age_time(w: &World, by_ms: u64) {
    for e in w.a.ledger().unwrap() {
        age_row(w, &e.credential_id, by_ms);
        let mut e = row(w, &e.credential_id);
        if let Some(v) = e.lowered_ms.as_mut() {
            *v = v.saturating_sub(by_ms);
            w.a.store()
                .set_meta(
                    &format!("requester/ledger/{}", e.credential_id),
                    &serde_json::to_string(&e).unwrap(),
                )
                .unwrap();
        }
    }
    for (key, text) in
        w.a.store()
            .meta_prefixed("requester/renewal_settle/")
            .unwrap()
    {
        let mut v: Value = serde_json::from_str(&text).unwrap();
        for field in ["since_ms", "figure_ms", "read_ms", "lowered_ms"] {
            if let Some(t) = v.get(field).and_then(Value::as_u64) {
                v[field] = json!(t.saturating_sub(by_ms));
            }
        }
        w.a.store().set_meta(&key, &v.to_string()).unwrap();
    }
}

/// Serve A's key housekeeping, `step_ms` of (aged) time passing before
/// each pass, until `done`: at most ten minutes of that time. Time moves
/// by [`age_time`], so it takes as long as the passes take, however
/// slowly the runner runs them.
async fn service_aging(w: &mut World, step_ms: u64, done: impl Fn(&World) -> bool) -> bool {
    let mut passed = 0;
    while passed <= 600_000 {
        age_time(w, step_ms);
        passed += step_ms;
        w.a.service_credentials().await.unwrap();
        if done(w) {
            return true;
        }
    }
    false
}

/// A key kept for a key request that waits is kept no longer than its own
/// deadline once its figure has settled: it goes, with that figure, while
/// the request still waits.
#[tokio::test]
async fn a_key_kept_for_a_waiting_request_goes_at_its_deadline() {
    let mut w = World::new().await;
    // The request waits a minute; the key's own figure settles at once,
    // and nothing else would keep it.
    w.a.set_usage_settle(std::time::Duration::from_millis(100));
    w.a.set_usage_settle_max(std::time::Duration::from_millis(100));
    settle_within(&mut w.a, 60_000, 0, 600_000);
    let (_, first) = working_task(&mut w, "10").await;
    spend(&w, &first.name, 2.0);
    let request = ask_for_a_key(&w, "b-task-1", Some(&first.credential_id));
    w.a.service_credentials().await.unwrap();
    pause(200).await;
    w.a.service_credentials().await.unwrap();
    assert_ne!(row(&w, &first.credential_id).state, "deleted", "kept");
    // Its deadline passes.
    let mut e = row(&w, &first.credential_id);
    e.deadline_ms = now_ms() - 1;
    w.a.store()
        .set_meta(
            &format!("requester/ledger/{}", e.credential_id),
            &serde_json::to_string(&e).unwrap(),
        )
        .unwrap();
    pause(200).await;
    w.a.service_credentials().await.unwrap();
    let gone = row(&w, &first.credential_id);
    assert_eq!(gone.state, "deleted", "{gone:?}");
    assert_eq!(gone.usage_usd.as_deref(), Some("2"));
    assert!(w.a.store().meta(&request).unwrap().is_some(), "still waits");
}

/// A key gone at the provider while its task's key request waits (deleted
/// by hand on openrouter.ai): its row is done with, its figure counted at
/// the most it could be, since what it spent can't be read to the end.
#[tokio::test]
async fn a_key_gone_while_a_request_waits_is_marked_deleted() {
    let mut w = World::new().await;
    settle_within(&mut w.a, 60_000, 20_000, 600_000);
    let (_, first) = working_task(&mut w, "10").await;
    spend(&w, &first.name, 1.0);
    ask_for_a_key(&w, "b-task-1", Some(&first.credential_id));
    w.a.service_credentials().await.unwrap();
    assert!(at_provider(&w, &first.name).disabled);
    assert_ne!(row(&w, &first.credential_id).state, "deleted");
    {
        let mut keys = w.mock.state.keys.lock().unwrap();
        keys.values_mut()
            .find(|k| k.name == first.name)
            .unwrap()
            .deleted = true;
    }
    w.a.service_credentials().await.unwrap();
    let gone = row(&w, &first.credential_id);
    assert_eq!(gone.state, "deleted", "{gone:?}");
    assert_eq!(gone.usage_usd.as_deref(), Some("10.00"));
}

/// An `expiring` renewal seen again after a gap longer than the whole
/// wait starts its wait again from there: it is not sized with a margin
/// at once for a rise spread over the gap, but from a figure that stood.
#[tokio::test]
async fn an_expiring_renewal_waits_again_after_a_gap() {
    let mut w = World::new().await;
    settle_within(&mut w.a, 0, 250, 400);
    let (t, first) = working_task(&mut w, "10").await;
    spend(&w, &first.name, 1.0);
    ask_expiring(&w, "b-task-1", &first);
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!((r.renewed, r.settling), (0, 1), "{r:?}");
    // Nobody looks for longer than the whole wait; it spent more meanwhile.
    pause(600).await;
    spend(&w, &first.name, 3.0);
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!((r.renewed, r.settling, w.minted()), (0, 1, 1), "{r:?}");
    // It stands: sized from it, no margin (once the lowered key's figure
    // has stood too).
    pause(300).await;
    assert!(service_until_minted(&mut w, 2, 20_000).await);
    // $7 left, less the tenth the old key keeps.
    let second = newest_key(&w, &t.local_id);
    assert!((limit_of(&w, &second.name) - 6.3).abs() < 1e-9);
}

/// The first read after a gap is a resubmission's: A sends an interrupted
/// task again after its key's figure went unread past the longest wait
/// (the app was closed), with spend booked meanwhile. The resubmission
/// waits one window for that figure to stand instead of counting the old
/// key at its full limit, and then gets what is really left: $0.50.
#[tokio::test]
async fn a_resubmission_after_a_long_gap_is_sized_from_the_real_figure() {
    let mut w = World::new().await;
    let ms = std::time::Duration::from_millis;
    // Windows far longer than one service pass takes, even on a starved
    // runner. Time passes by moving the ledger row's stamps back
    // ([`age_row`]), never by waiting.
    w.a.set_usage_settle(ms(20_000));
    w.a.set_usage_settle_max(ms(40_000));
    settle_within(&mut w.a, 100, 2_000, 60_000);
    let (old, key) = ended_task(&mut w).await;
    spend_unbooked(&w, &key.name, 9.5);
    // Disabled, nothing booked yet; then nobody looks past the longest
    // wait, and the spend is booked meanwhile.
    w.a.service_credentials().await.unwrap();
    assert!(row(&w, &key.credential_id).disabled_ms.is_some());
    age_row(&w, &key.credential_id, 60_000);
    w.mock.state.book();
    // A sends it again: what the old key spent is read first now.
    let e =
        w.a.resubmit_task_minting(&old.local_id, Vec::new())
            .await
            .unwrap_err()
            .to_string();
    assert!(e.contains("still being deleted"), "{e}");
    let read = row(&w, &key.credential_id);
    assert_ne!(read.state, "deleted", "{read:?}");
    assert_eq!(read.usage_usd.as_deref(), Some("9.5"));
    assert!(read.usage_gap_ms.is_some());
    // It stood: the old key goes with its real figure, and the new
    // attempt gets the rest of the cap.
    age_row(&w, &key.credential_id, 25_000);
    let r =
        w.a.resubmit_task_minting(&old.local_id, Vec::new())
            .await
            .unwrap();
    let gone = row(&w, &key.credential_id);
    assert_eq!(gone.state, "deleted", "{gone:?}");
    assert_eq!(gone.usage_usd.as_deref(), Some("9.5"));
    let first = newest_key(&w, &r.task.local_id);
    assert!((limit_of(&w, &first.name) - 0.5).abs() < 1e-9);
}

// ------------------------------------------------- limits handed out per task

/// The limits of every key of a task that is not deleted at the provider,
/// added up, USD.
fn live_limits(w: &World, local: &str) -> f64 {
    let names: Vec<String> =
        w.a.ledger()
            .unwrap()
            .into_iter()
            .filter(|e| e.local_id == local)
            .map(|e| e.name)
            .collect();
    w.mock
        .state
        .all()
        .iter()
        .filter(|k| !k.deleted && names.contains(&k.name))
        .map(|k| k.limit)
        .sum()
}

/// B keeps an unspent key open until close to its deadline and asks for
/// an `expiring` renewal. The old key's limit is lowered before the new
/// key is minted, so the two never add up to more than the cap; once the
/// relay has taken the new key, the old one is switched off after a short
/// overlap, not left live until its own deadline.
#[tokio::test]
async fn an_expiring_renewal_never_leaves_two_full_keys() {
    let mut w = World::new().await;
    // Long enough that the check right after the relay took the key is
    // well inside it, even on a slow runner.
    w.a.set_superseded_overlap(std::time::Duration::from_millis(2_000));
    let (t, first) = working_task(&mut w, "10").await;
    ask_expiring(&w, "b-task-1", &first);
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!((r.renewed, w.minted()), (1, 2), "{r:?}");
    let second = newest_key(&w, &t.local_id);
    let (p1, p2) = (at_provider(&w, &first.name), at_provider(&w, &second.name));
    // Nothing spent: the old key keeps a tenth of the cap for the calls B
    // starts before it switches, the new one the rest.
    assert!((p1.limit - 1.0).abs() < 1e-9, "{}", p1.limit);
    assert!((p2.limit - 9.0).abs() < 1e-9, "{}", p2.limit);
    assert!(!p1.disabled && !p2.disabled, "B's calls use the old key");
    assert!(live_limits(&w, &t.local_id) <= 10.0 + 1e-9);
    assert_eq!(
        row(&w, &first.credential_id).limit_usd.as_deref(),
        Some("1.00")
    );
    // While the new key's envelope waits in the outbox, the old key stays
    // on, however long.
    pause(300).await;
    w.a.service_credentials().await.unwrap();
    assert!(!at_provider(&w, &first.name).disabled);
    // The relay takes it: the overlap starts, and once it is over the old
    // key is switched off like any finished key.
    let envelope = row(&w, &second.credential_id).provide_env.unwrap();
    w.a.store().outbox_done(&envelope).unwrap();
    w.a.service_credentials().await.unwrap();
    let taken = row(&w, &second.credential_id)
        .provide_taken_ms
        .expect("noted as taken");
    let on = !at_provider(&w, &first.name).disabled;
    // Checked only if that look came within the overlap: on a runner too
    // slow for it, what follows still checks it was not cut short.
    if now_ms() - taken < 2_000 {
        assert!(on, "within the overlap");
    }
    let name = first.name.clone();
    assert!(service_until(&mut w, 20_000, |w| at_provider(w, &name).disabled).await);
    assert!(now_ms() - taken >= 2_000, "not before the overlap was over");
    assert!(!at_provider(&w, &second.name).disabled);
    // B spends both keys to their limits: the cap, no more.
    {
        let mut keys = w.mock.state.keys.lock().unwrap();
        for k in keys.values_mut() {
            k.usage = k.limit;
        }
    }
    let total: f64 = w.mock.state.all().iter().map(|k| k.usage).sum();
    assert!(total <= 10.0 + 1e-9, "{total}");
}

/// The old key's limit can't be lowered (the provider answers the update
/// but the key still shows its old limit): nothing is minted beside it,
/// and the request is answered on a later pass, once it can.
#[tokio::test]
async fn an_expiring_renewal_waits_while_the_old_limit_is_not_lowered() {
    let mut w = World::new().await;
    let (t, first) = working_task(&mut w, "10").await;
    spend(&w, &first.name, 2.0);
    *w.mock.state.ignore_limit_updates.lock().unwrap() = true;
    ask_expiring(&w, "b-task-1", &first);
    for _ in 0..3 {
        let r = w.a.service_credentials().await.unwrap();
        assert_eq!((r.renewed, w.minted()), (0, 1), "{r:?}");
        assert!(
            r.errors.iter().any(|e| e.contains("could not be lowered")),
            "{r:?}"
        );
    }
    assert!((limit_of(&w, &first.name) - 10.0).abs() < 1e-9);
    assert!(*w.mock.state.limit_updates.lock().unwrap() >= 3);
    *w.mock.state.ignore_limit_updates.lock().unwrap() = false;
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!((r.renewed, w.minted()), (1, 2), "{r:?}");
    let second = newest_key(&w, &t.local_id);
    assert!((limit_of(&w, &first.name) - 2.8).abs() < 1e-9);
    assert!((limit_of(&w, &second.name) - 7.2).abs() < 1e-9);
}

/// Serve A's key housekeeping every 100 ms until `n` keys were minted, for
/// at most `within_ms`.
async fn service_until_minted(w: &mut World, n: usize, within_ms: u64) -> bool {
    service_until(w, within_ms, |w| w.minted() >= n).await
}

/// B starts calls worth its key's whole limit, long enough to be still
/// running after the settle wait (the provider books a call when it
/// ends), and reports the key `missing`, again and again. The switched-off
/// key counts at its full limit, not at the $0 its figure stands at, so
/// no new key comes of it: the chain's keys stay within the cap.
#[tokio::test]
async fn a_missing_chain_with_calls_still_running_stays_within_the_cap() {
    let mut w = World::new().await;
    settle_within(&mut w.a, 300, 200, 1_800);
    let (t, first) = working_task(&mut w, "10").await;
    let mut newest = first;
    for _ in 1..=6 {
        {
            let mut ks = w.mock.state.keys.lock().unwrap();
            let k = ks.values_mut().find(|k| k.name == newest.name).unwrap();
            k.unbooked += k.limit;
        }
        let request = ask_for_a_key(&w, "b-task-1", Some(&newest.credential_id));
        let minted = w.minted();
        let got = service_until(&mut w, 20_000, |w| {
            w.minted() > minted || w.a.store().meta(&request).unwrap().is_none()
        })
        .await;
        assert!(got, "answered within the wait");
        if w.minted() == minted {
            break;
        }
        newest = newest_key(&w, &t.local_id);
    }
    assert_eq!(w.minted(), 1, "no key beside one that may still be booking");
    w.mock.state.book();
    let total: f64 = w.mock.state.all().iter().map(|k| k.usage).sum();
    assert!(total <= 10.0 + 1e-9, "{total}");
}

/// The same against a B that says its task never started: the first
/// `missing` is taken at its word (an honest connector's restart), once
/// per chain; the next one counts the key at its full limit, and nothing
/// is left.
#[tokio::test]
async fn a_missing_renewal_is_taken_at_bs_word_once_per_chain() {
    let mut w = World::new().await;
    settle_within(&mut w.a, 300, 200, 1_800);
    let (t, first) = queued_task(&mut w, "10").await;
    {
        let mut ks = w.mock.state.keys.lock().unwrap();
        ks.values_mut()
            .find(|k| k.name == first.name)
            .unwrap()
            .unbooked = 10.0;
    }
    ask_for_a_key(&w, "b-task-1", Some(&first.credential_id));
    assert!(service_until_minted(&mut w, 2, 20_000).await);
    let second = newest_key(&w, &t.local_id);
    assert!(second.unused_missing_ms.is_some());
    assert!((limit_of(&w, &second.name) - 10.0).abs() < 1e-9);
    // Again, for the new key, still "queued", nothing booked.
    let request = ask_for_a_key(&w, "b-task-1", Some(&second.credential_id));
    assert!(
        service_until(&mut w, 20_000, |w| w
            .a
            .store()
            .meta(&request)
            .unwrap()
            .is_none())
        .await
    );
    assert_eq!(w.minted(), 2, "no third key");
}

/// OpenRouter answers a key read with a record but no usage figure: what
/// the key spent is unknown, not $0. An `expiring` renewal waits (and A is
/// told after a while), and once the figure can be read is sized from it.
#[tokio::test]
async fn a_key_read_without_a_figure_holds_the_renewal() {
    let mut w = World::new().await;
    let (t, first) = working_task(&mut w, "10").await;
    spend(&w, &first.name, 9.0);
    let p1 = at_provider(&w, &first.name);
    *w.mock.state.read_answer.lock().unwrap() = Some((
        200,
        json!({"data": {"hash": p1.hash, "name": p1.name, "disabled": false, "limit": 10.0, "usage": null}}),
    ));
    ask_expiring(&w, "b-task-1", &first);
    for _ in 0..3 {
        let r = w.a.service_credentials().await.unwrap();
        assert_eq!((r.renewed, w.minted()), (0, 1), "{r:?}");
    }
    w.a.set_spend_hold_warn(std::time::Duration::ZERO);
    assert_eq!(w.a.spend_holds().len(), 1);
    *w.mock.state.read_answer.lock().unwrap() = None;
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!((r.renewed, w.minted()), (1, 2), "{r:?}");
    let second = newest_key(&w, &t.local_id);
    assert!((limit_of(&w, &second.name) - 0.9).abs() < 1e-9);
}

/// A Mode 2 send that names no wall clock gets A's own (what one key of
/// A's covers after the delivery allowance), not the grant's 30 days; a
/// grant can only shorten it, and one A names is kept.
#[tokio::test]
async fn a_mode_2_wall_clock_is_as_own_not_the_grants() {
    let mut w = World::new().await;
    // The newest task (local IDs are UUIDv7s: they sort by time).
    let wall_clock = |w: &World| {
        let mut ts = w.a.store().tasks().unwrap();
        ts.sort_by(|a, b| a.local_id.cmp(&b.local_id));
        ts.last().unwrap().caps.wall_clock_s
    };
    w.issue(
        1,
        &json!([1, 2]),
        1,
        &json!({"spend_usd": "50", "wall_clock_s": 2_592_000}),
    );
    assert_eq!(w.send(Some(2), Some("0.50")).await, Ok(2));
    assert_eq!(wall_clock(&w), Some(24 * 3600));
    assert!(life_s(&w) <= 48 * 3600);
    // A's lifetime ceiling sets it.
    w.a.set_key_ceiling(&ceiling("10")).unwrap();
    assert_eq!(w.send(Some(2), Some("0.50")).await, Ok(2));
    assert_eq!(wall_clock(&w), Some(6 * 3600));
    // The grant can shorten it.
    w.issue(
        2,
        &json!([1, 2]),
        1,
        &json!({"spend_usd": "50", "wall_clock_s": 600}),
    );
    assert_eq!(w.send(Some(2), Some("0.50")).await, Ok(2));
    assert_eq!(wall_clock(&w), Some(600));
}

/// A renewal is not answered once the task's wall clock has ended by A's
/// own clock, and a renewed key lives only as long as the wall clock has
/// left (and a short grace), with no second delivery allowance.
#[tokio::test]
async fn renewals_end_with_the_tasks_wall_clock() {
    let mut w = World::new().await;
    let (mut t, first) = working_task(&mut w, "10").await;
    let wall_clock_s = t.caps.wall_clock_s.unwrap();
    assert_eq!(wall_clock_s, 24 * 3600);
    // B started it so long ago that one hour of its wall clock is left.
    let started = now_ms() - (wall_clock_s - 3600) * 1000;
    t.wall_clock_started_at = Some(batonly_client::clock::rfc3339(started));
    t.touch();
    w.a.store().put_task(&t).unwrap();
    ask_expiring(&w, "b-task-1", &first);
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!((r.renewed, w.minted()), (1, 2), "{r:?}");
    let second = newest_key(&w, &t.local_id);
    let expires: Timestamp = at_provider(&w, &second.name)
        .expires_at
        .unwrap()
        .parse()
        .unwrap();
    // The hour left, and 15 minutes for the last calls (B takes no key
    // that expires within 10 minutes): not a fresh 24 h + wall clock.
    let left_s = (expires.unix_millis() - Timestamp::now().unix_millis()) / 1000;
    assert!((4400..=4500).contains(&left_s), "{left_s}");
    // Its wall clock has ended: no renewal, whatever the key's deadline.
    t = w.a.store().task(&t.local_id).unwrap().unwrap();
    t.wall_clock_started_at = Some(batonly_client::clock::rfc3339(
        now_ms() - (wall_clock_s + 1) * 1000,
    ));
    t.touch();
    w.a.store().put_task(&t).unwrap();
    ask_expiring(&w, "b-task-1", &second);
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!((r.renewed, w.minted()), (0, 2), "{r:?}");
    let request = format!("requester/credreq/{}/b-task-1", w.b_id);
    assert!(w.a.store().meta(&request).unwrap().is_none(), "refused");
}

/// B starts calls worth its key's whole limit, reports the key `missing`
/// and is refused; it then waits until A has deleted that key (its figure
/// settled at $0 while the calls still run) and names the same key again,
/// round after round. A key that reached B counts at its full limit for
/// the rest of its task, deleted or not: no key is ever minted beside it.
#[tokio::test]
async fn a_missing_key_asked_for_again_after_it_is_deleted_still_counts_in_full() {
    let mut w = World::new().await;
    let ms = std::time::Duration::from_millis;
    settle_within(&mut w.a, 300, 200, 1_800);
    w.a.set_usage_settle(ms(600));
    w.a.set_usage_settle_min(ms(150));
    w.a.set_usage_settle_max(ms(3_000));
    let (t, first) = working_task(&mut w, "10").await;
    {
        let mut ks = w.mock.state.keys.lock().unwrap();
        ks.values_mut()
            .find(|k| k.name == first.name)
            .unwrap()
            .unbooked = 10.0;
    }
    let request = format!("requester/credreq/{}/b-task-1", w.b_id);
    let answered = |w: &World| {
        w.a.store()
            .meta(&request)
            .unwrap()
            .is_none_or(|v| v.is_empty())
    };
    for _ in 0..3 {
        ask_for_a_key(&w, "b-task-1", Some(&first.credential_id));
        assert!(service_until(&mut w, 20_000, |w| w.minted() > 1 || answered(w)).await);
        assert_eq!(w.minted(), 1, "no key beside it");
        // A deletes it, its figure settled at $0.
        let cid = first.credential_id.clone();
        assert!(service_until(&mut w, 20_000, |w| row(w, &cid).state == "deleted").await);
        assert!(at_provider(&w, &first.name).deleted);
    }
    assert_eq!(
        newest_key(&w, &t.local_id).credential_id,
        first.credential_id
    );
    // The calls end and are booked: within the cap.
    w.mock.state.book();
    let total: f64 = w.mock.state.all().iter().map(|k| k.usage).sum();
    assert!(total <= 10.0 + 1e-9, "{total}");
}

/// Calls admitted on a key under its old limit are booked only when they
/// end, also after A lowered its limit for an `expiring` renewal: the new
/// key waits until the old key's figure has stood since the lowering, and
/// is sized from what landed meanwhile.
#[tokio::test]
async fn an_expiring_renewal_waits_for_calls_admitted_under_the_old_limit() {
    let mut w = World::new().await;
    // Windows far longer than one service pass takes, even on a starved
    // runner; time passes by [`age_time`], never by waiting.
    settle_within(&mut w.a, 20_000, 30_000, 600_000);
    let (t, first) = working_task(&mut w, "10").await;
    // $5 of calls in flight, not booked yet.
    spend_unbooked(&w, &first.name, 5.0);
    ask_expiring(&w, "b-task-1", &first);
    // The figure stands at $0: the old key is lowered to a tenth of the
    // cap, and no key is minted yet.
    let cid = first.credential_id.clone();
    assert!(service_aging(&mut w, 2_000, |w| row(w, &cid).lowered_ms.is_some()).await);
    assert_eq!(w.minted(), 1);
    assert!((limit_of(&w, &first.name) - 1.0).abs() < 1e-9);
    // The calls end and are booked, past the lower limit.
    w.mock.state.book();
    assert!(service_aging(&mut w, 10_000, |w| w.minted() >= 2).await);
    let second = newest_key(&w, &t.local_id);
    // Sized from the $5 that landed: the two keys stay within the cap.
    assert!((limit_of(&w, &second.name) - 5.0).abs() < 1e-9);
    let first_at = at_provider(&w, &first.name);
    assert!(first_at.usage.max(first_at.limit) + limit_of(&w, &second.name) <= 10.0 + 1e-9);
}

/// The first key of an attempt B started by itself is bound by the
/// chain's wall clock like a renewal: none once it has ended, and no
/// fresh delivery allowance on top.
#[tokio::test]
async fn bs_own_attempt_gets_no_key_past_the_chains_wall_clock() {
    for ended in [false, true] {
        let mut w = World::new().await;
        w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "50"}));
        let old = ended_after_spending(&mut w, "1", 0.25).await;
        let wall_clock_s = old.caps.wall_clock_s.unwrap();
        // B started the old attempt this long ago: an hour left, or none.
        let left_s = if ended { 0 } else { 3600 };
        let mut o = w.a.store().task(&old.local_id).unwrap().unwrap();
        o.wall_clock_started_at = Some(batonly_client::clock::rfc3339(
            now_ms() - (wall_clock_s - left_s + 1) * 1000,
        ));
        o.resubmitted = true;
        o.touch();
        w.a.store().put_task(&o).unwrap();
        let mut new = o.clone();
        new.local_id = format!("auto-attempt-{ended}");
        new.task_id = Some(format!("b-task-auto-{ended}"));
        new.resubmit_of = Some(o.local_id.clone());
        new.resubmitted = false;
        new.state = Some(batonly_client::model::TaskState::Working);
        new.usage = None;
        new.wall_clock_started_at = None;
        new.created_at = batonly_client::clock::rfc3339(now_ms());
        w.a.store().put_task(&new).unwrap();
        let before = w.minted();
        let request = ask_for_a_key(&w, &format!("b-task-auto-{ended}"), None);
        w.a.service_credentials().await.unwrap();
        assert!(w.a.store().meta(&request).unwrap().is_none(), "answered");
        if ended {
            assert_eq!(w.minted(), before, "no key past the wall clock");
        } else {
            assert_eq!(w.minted(), before + 1);
            let key = newest_key(&w, &new.local_id);
            let expires: Timestamp = at_provider(&w, &key.name)
                .expires_at
                .unwrap()
                .parse()
                .unwrap();
            let life_s = (expires.unix_millis() - Timestamp::now().unix_millis()) / 1000;
            assert!((3500..=4500).contains(&life_s), "{life_s}");
        }
    }
}

/// A task that keeps working through the lowering never lets its old
/// key's figure stand. The wait after the lowering is bounded, and the
/// old key is left enough for it: the task spends on at its rate the
/// whole time, and no call of it is refused on the old key before the new
/// one is minted. At the end of the wait the new key is sized from what
/// landed and the rate margin, and the two keys' limits still add up to
/// no more than the cap.
#[tokio::test]
async fn an_expiring_renewal_of_a_task_busy_through_the_lowering_is_minted_within_the_bound() {
    // How many waits (40 s here, 3 minutes for real) the $2 the task has
    // left lasts at its rate: one whose tenth alone would not last the
    // wait after the lowering, and one whose tenth would.
    for waits in [5.0_f64, 30.0] {
        let mut w = World::new().await;
        // A figure would have to stand for ten minutes; a wait is 40 s at
        // most, four booking windows of 10 s. The task works on while
        // that time passes by [`age_time`], 2 s a step, so no stall of a
        // runner makes it spend more in a step than its key may take.
        settle_within(&mut w.a, 10_000, 600_000, 40_000);
        let (t, first) = working_task(&mut w, "10").await;
        spend(&w, &first.name, 8.0);
        ask_expiring(&w, "b-task-1", &first);
        let per_ms = 2.0 / (waits * 40_000.0);
        let mut passed_ms = 0_u32;
        let mut renewed = false;
        while passed_ms < 600_000 {
            let r = w.a.service_credentials().await.unwrap();
            if r.renewed == 1 {
                renewed = true;
                break;
            }
            assert_eq!((r.settling, w.minted()), (1, 1), "{r:?}");
            // It spends on at its rate, before the lowering and after
            // it. A call is admitted only under the key's limit as it is
            // now: past it, B's proxy would end the task.
            let want = 8.0 + per_ms * f64::from(passed_ms);
            let limit = limit_of(&w, &first.name);
            assert!(
                want <= limit + 1e-9,
                "{waits}: a call refused before the new key came ({want} of {limit})"
            );
            spend(&w, &first.name, want);
            age_time(&w, 2_000);
            passed_ms += 2_000;
        }
        assert!(renewed, "{waits}: minted although the figure never stood");
        let old = row(&w, &first.credential_id);
        let second = newest_key(&w, &t.local_id);
        // At the end of the wait after the lowering, not when the figure
        // stood (it never did).
        let waited = second.created_ms - old.lowered_ms.expect("lowered first");
        assert!((40_000..300_000).contains(&waited), "{waits}: {waited} ms");
        // The old key was never switched off, and keeps its lower limit.
        let first_at = at_provider(&w, &first.name);
        assert!(!first_at.disabled);
        assert!(first_at.limit < 10.0 - 1e-9);
        // The cap arithmetic: the two limits together are within the
        // cap, and so is the new limit with what the old key has spent.
        let limit = limit_of(&w, &second.name);
        assert!(
            first_at.limit + limit <= 10.0 + 1e-9,
            "{waits}: {} + {limit}",
            first_at.limit
        );
        assert!(first_at.usage + limit <= 10.0 + 1e-9, "{waits}");
        assert!(live_limits(&w, &t.local_id) <= 10.0 + 1e-9);
    }
}

/// B's `expiring` request is refused after the old key's limit was
/// lowered, and B asks again. Nothing more can be lowered for the new
/// request, but calls admitted before the lowering may still be booking:
/// the new key waits until the old key's figure has stood since that
/// lowering, and is sized from what landed.
#[tokio::test]
async fn an_expiring_renewal_asked_again_after_the_lowering_still_waits_for_it() {
    let mut w = World::new().await;
    // A figure stands after 200 ms; after a lowering it must also be read
    // 5 s later, far longer than the checks below take.
    settle_within(&mut w.a, 5_000, 200, 60_000);
    let (t, first) = working_task(&mut w, "10").await;
    // $5 of calls in flight, not booked yet.
    spend_unbooked(&w, &first.name, 5.0);
    ask_expiring(&w, "b-task-1", &first);
    let cid = first.credential_id.clone();
    assert!(service_until(&mut w, 20_000, |w| row(w, &cid).lowered_ms.is_some()).await);
    assert_eq!(w.minted(), 1);
    let lowered = row(&w, &cid).lowered_ms.unwrap();
    assert!((limit_of(&w, &first.name) - 1.0).abs() < 1e-9);
    // The request is refused: by A's clock the task's wall clock is over.
    let wall_clock_s = t.caps.wall_clock_s.unwrap();
    let mut v = w.a.store().task(&t.local_id).unwrap().unwrap();
    v.wall_clock_started_at = Some(batonly_client::clock::rfc3339(
        now_ms() - (wall_clock_s + 1) * 1000,
    ));
    v.touch();
    w.a.store().put_task(&v).unwrap();
    let request = format!("requester/credreq/{}/b-task-1", w.b_id);
    for _ in 0..2 {
        w.a.service_credentials().await.unwrap();
    }
    assert!(w.a.store().meta(&request).unwrap().is_none(), "refused");
    assert_eq!((w.minted(), settle_rows(&w)), (1, 0));
    // It runs again, and B asks again: a new request, after the lowering.
    v = w.a.store().task(&t.local_id).unwrap().unwrap();
    v.wall_clock_started_at = None;
    v.touch();
    w.a.store().put_task(&v).unwrap();
    ask_expiring(&w, "b-task-1", &row(&w, &cid));
    // Its figure stands at $0 (200 ms), and the old key's limit is as low
    // as this request would set it: still no key, the lowering is young.
    // Checked for 800 ms however slowly each pass runs, well within the
    // 5 s.
    // Only passes that ended within the 5 s count: on a runner too slow
    // for them, the check after the mint below still holds.
    let asked = std::time::Instant::now();
    let (mut renewed, mut minted) = (0, 1);
    while asked.elapsed() < std::time::Duration::from_millis(800) {
        let r = w.a.service_credentials().await.unwrap();
        if now_ms() - lowered >= 5_000 {
            break;
        }
        renewed += r.renewed;
        minted = w.minted();
        pause(100).await;
    }
    assert_eq!(
        (renewed, minted),
        (0, 1),
        "not before the lowering has stood"
    );
    assert_eq!(*w.mock.state.limit_updates.lock().unwrap(), 1);
    // The calls admitted under the old limit end and are booked.
    w.mock.state.book();
    assert!(service_until_minted(&mut w, 2, 20_000).await);
    let second = newest_key(&w, &t.local_id);
    assert!(second.created_ms - lowered >= 5_000);
    // Sized from the $5 that landed: within the cap with the old key.
    assert!((limit_of(&w, &second.name) - 5.0).abs() < 1e-9);
    let first_at = at_provider(&w, &first.name);
    assert!(first_at.usage.max(first_at.limit) + limit_of(&w, &second.name) <= 10.0 + 1e-9);
}

/// A renewal of an attempt B started by itself is bound by the chain's
/// wall clock, like that attempt's first key: B reports no start for the
/// new attempt, so by its own clock alone it would run a day and more
/// from its arrival. With the chain's wall clock over, an `expiring`
/// renewal is refused; with an hour of it left, the new key lives that
/// hour.
#[tokio::test]
async fn a_renewal_of_bs_own_attempt_ends_with_the_chains_wall_clock() {
    for ended in [false, true] {
        let mut w = World::new().await;
        w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "50"}));
        let old = ended_after_spending(&mut w, "1", 0.25).await;
        let wall_clock_s = old.caps.wall_clock_s.unwrap();
        // B started the old attempt so long ago that an hour is left.
        let mut o = w.a.store().task(&old.local_id).unwrap().unwrap();
        o.wall_clock_started_at = Some(batonly_client::clock::rfc3339(
            now_ms() - (wall_clock_s - 3600) * 1000,
        ));
        o.resubmitted = true;
        o.touch();
        w.a.store().put_task(&o).unwrap();
        let task_id = format!("b-task-auto-{ended}");
        let mut new = o.clone();
        new.local_id = format!("auto-attempt-{ended}");
        new.task_id = Some(task_id.clone());
        new.resubmit_of = Some(o.local_id.clone());
        new.resubmitted = false;
        new.state = Some(batonly_client::model::TaskState::Working);
        new.usage = None;
        new.wall_clock_started_at = None;
        new.created_at = batonly_client::clock::rfc3339(now_ms());
        w.a.store().put_task(&new).unwrap();
        let request = ask_for_a_key(&w, &task_id, None);
        w.a.service_credentials().await.unwrap();
        assert!(w.a.store().meta(&request).unwrap().is_none(), "answered");
        let first = newest_key(&w, &new.local_id);
        assert!(first.auto_attempt_ms.is_some(), "noted as B's own attempt");
        let minted = w.minted();
        if ended {
            // The chain's wall clock runs out; the attempt's own has not.
            let mut o = w.a.store().task(&old.local_id).unwrap().unwrap();
            o.wall_clock_started_at = Some(batonly_client::clock::rfc3339(
                now_ms() - (wall_clock_s + 1) * 1000,
            ));
            o.touch();
            w.a.store().put_task(&o).unwrap();
        }
        ask_expiring(&w, &task_id, &first);
        let r = w.a.service_credentials().await.unwrap();
        assert!(w.a.store().meta(&request).unwrap().is_none(), "answered");
        if ended {
            assert_eq!((r.renewed, w.minted()), (0, minted), "{r:?}");
            assert!((limit_of(&w, &first.name) - 0.75).abs() < 1e-9, "untouched");
        } else {
            assert_eq!((r.renewed, w.minted()), (1, minted + 1), "{r:?}");
            let second = newest_key(&w, &new.local_id);
            let expires: Timestamp = at_provider(&w, &second.name)
                .expires_at
                .unwrap()
                .parse()
                .unwrap();
            // The hour left and the 15 minutes' grace: not the attempt's
            // own day and more.
            let life_s = (expires.unix_millis() - Timestamp::now().unix_millis()) / 1000;
            assert!((4400..=4500).contains(&life_s), "{life_s}");
        }
    }
}

/// The `CancelTask` requests A has queued.
fn cancels_queued(w: &World) -> usize {
    w.a.store()
        .meta_prefixed("requester/rpc/")
        .unwrap()
        .iter()
        .filter(|(_, v)| v.contains("CancelTask"))
        .count()
}

/// An honest connector loses the key of a task still queued, twice. The
/// first loss is taken at its word. For the second there is no safe key
/// (A can't tell an unused key from one with calls still running): none
/// is minted, and the task is ended with its reason, once, rather than
/// left waiting for a key until the lost one expires.
#[tokio::test]
async fn a_second_lost_key_of_a_queued_task_ends_the_task_with_its_reason() {
    let mut w = World::new().await;
    settle_within(&mut w.a, 300, 200, 1_800);
    let (t, first) = queued_task(&mut w, "10").await;
    ask_for_a_key(&w, "b-task-1", Some(&first.credential_id));
    assert!(service_until_minted(&mut w, 2, 20_000).await);
    let second = newest_key(&w, &t.local_id);
    assert!(second.unused_missing_ms.is_some());
    assert!((limit_of(&w, &second.name) - 10.0).abs() < 1e-9);
    let told = |w: &World| {
        let v = w.a.store().task(&t.local_id).unwrap().unwrap();
        v.timeline
            .iter()
            .filter(|l| l.text == batonly_client::requester::NO_KEY_LEFT)
            .count()
    };
    assert_eq!((told(&w), cancels_queued(&w)), (0, 0));
    // Lost again, nothing spent, still queued.
    let request = ask_for_a_key(&w, "b-task-1", Some(&second.credential_id));
    assert!(
        service_until(&mut w, 20_000, |w| w
            .a
            .store()
            .meta(&request)
            .unwrap()
            .is_none())
        .await
    );
    assert_eq!(w.minted(), 2, "no third key");
    assert!(at_provider(&w, &second.name).disabled, "switched off first");
    assert_eq!((told(&w), cancels_queued(&w)), (1, 1), "canceled, and why");
    // B's connector asks on until the cancel reaches it: nothing more.
    for _ in 0..2 {
        let request = ask_for_a_key(&w, "b-task-1", Some(&second.credential_id));
        assert!(
            service_until(&mut w, 20_000, |w| w
                .a
                .store()
                .meta(&request)
                .unwrap()
                .is_none())
            .await
        );
    }
    assert_eq!((w.minted(), told(&w), cancels_queued(&w)), (2, 1, 1));
}

/// OpenRouter can't be reached when a lowered ceiling's keys are due to
/// be lowered. That says nothing about the keys: none is switched off for
/// it. Each stays as it is, still to be lowered, and is lowered on the
/// first pass that gets an answer.
#[tokio::test]
async fn an_unreachable_provider_leaves_a_ceilings_lowering_for_the_next_pass() {
    let mut w = World::new().await;
    w.issue(1, &json!([2]), 2, &json!({"spend_usd": "5000"}));
    w.a.set_key_ceiling(&ceiling("100")).unwrap();
    assert_eq!(w.send(Some(2), Some("50")).await, Ok(2));
    assert_eq!(w.send(Some(2), Some("40")).await, Ok(2));
    let r = w.a.set_key_ceiling(&ceiling("5")).unwrap();
    assert_eq!((r.keys, r.keys_lowered, r.tasks_stopping), (0, 2, 0));
    // Nothing listens there: every call fails to connect.
    w.a.set_credential_provider(Arc::new(
        OpenRouterProvider::new("http://127.0.0.1:9", Secret::new(MGMT_KEY)).unwrap(),
    ));
    w.a.set_key_limits(
        std::time::Duration::from_secs(5),
        std::time::Duration::from_secs(2),
        std::time::Duration::ZERO,
    );
    for _ in 0..2 {
        w.a.service_credentials().await.unwrap();
        let rows = w.a.ledger().unwrap();
        assert_eq!(rows.len(), 2);
        for e in &rows {
            assert_eq!(
                (
                    e.state.as_str(),
                    e.over_ceiling,
                    e.ceiling_limit_usd.as_deref()
                ),
                ("live", false, Some("5.00")),
                "{e:?}"
            );
        }
    }
    assert_eq!(*w.mock.state.limit_updates.lock().unwrap(), 0);
    // Reachable again: lowered, and nothing was switched off.
    w.a.set_credential_provider(Arc::new(
        OpenRouterProvider::new(&w.mock.base_url, Secret::new(MGMT_KEY)).unwrap(),
    ));
    w.a.service_credentials().await.unwrap();
    for k in w.mock.state.all() {
        assert!(!k.disabled && !k.deleted, "{k:?}");
        assert!((k.limit - 5.0).abs() < 1e-9, "{k:?}");
    }
    for e in w.a.ledger().unwrap() {
        assert_eq!(
            (
                e.state.as_str(),
                e.limit_usd.as_deref(),
                e.ceiling_limit_usd
            ),
            ("live", Some("5.00"), None)
        );
        assert!(e.lowered_ms.is_some(), "noted as lowered");
    }
}

/// A's own resubmission of a task B had started carries the first
/// attempt's wall-clock start from the moment it is sent. That start says
/// nothing of the new attempt: still queued at B, it loses its key in a
/// restart, and the one `missing` renewal at B's word is its to have. It
/// is not canceled.
#[tokio::test]
async fn a_resubmitted_attempt_still_queued_gets_its_lost_key_again() {
    let mut w = World::new().await;
    w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "50"}));
    let mut old = ended_after_spending(&mut w, "10", 0.25).await;
    old.wall_clock_started_at = Some(batonly_client::clock::rfc3339(now_ms() - 60_000));
    old.touch();
    w.a.store().put_task(&old).unwrap();
    let r =
        w.a.resubmit_task_minting(&old.local_id, Vec::new())
            .await
            .unwrap();
    let first = newest_key(&w, &r.task.local_id);
    assert!((limit_of(&w, &first.name) - 9.75).abs() < 1e-9);
    let mut new = w.a.store().task(&r.task.local_id).unwrap().unwrap();
    assert!(
        new.wall_clock_started_at.is_some(),
        "the first attempt's start is carried over"
    );
    // B has it, queued, and lost its key.
    new.task_id = Some("b-task-2".into());
    new.state = Some(batonly_client::model::TaskState::Submitted);
    new.touch();
    w.a.store().put_task(&new).unwrap();
    let minted = w.minted();
    ask_for_a_key(&w, "b-task-2", Some(&first.credential_id));
    assert!(service_until(&mut w, 20_000, |w| w.minted() > minted).await);
    let second = newest_key(&w, &new.local_id);
    assert!(second.unused_missing_ms.is_some(), "taken at B's word");
    assert!((limit_of(&w, &second.name) - 9.75).abs() < 1e-9);
    let v = w.a.store().task(&new.local_id).unwrap().unwrap();
    assert!(
        v.timeline
            .iter()
            .all(|l| l.text != batonly_client::requester::NO_KEY_LEFT)
    );
    assert_eq!(cancels_queued(&w), 0, "not canceled");
}

/// B reports the start of a task only when its first key is about to
/// expire, 47 h 50 min after A sent it. A's keys pay for the 24 h delivery
/// allowance and the 24 h wall clock from the send, as the first key's own
/// life does, however late B says the task began: the renewed key lives
/// the 10 minutes left (and the grace), and past them there is none.
#[tokio::test]
async fn a_start_reported_late_does_not_stretch_the_wall_clock() {
    for late_start in [false, true] {
        let mut w = World::new().await;
        let (t, first) = queued_task(&mut w, "10").await;
        let sent_ago_ms = |min: u64| (47 * 60 + min) * 60 * 1000;
        let mut v = w.a.store().task(&t.local_id).unwrap().unwrap();
        assert_eq!(v.caps.wall_clock_s, Some(24 * 3600));
        v.created_at = batonly_client::clock::rfc3339(now_ms() - sent_ago_ms(50));
        if late_start {
            v.wall_clock_started_at = Some(batonly_client::clock::rfc3339(now_ms()));
            v.state = Some(batonly_client::model::TaskState::Working);
        }
        v.touch();
        w.a.store().put_task(&v).unwrap();
        ask_expiring(&w, "b-task-1", &first);
        let r = w.a.service_credentials().await.unwrap();
        assert_eq!((r.renewed, w.minted()), (1, 2), "late: {late_start}, {r:?}");
        let second = newest_key(&w, &t.local_id);
        let expires: Timestamp = at_provider(&w, &second.name)
            .expires_at
            .unwrap()
            .parse()
            .unwrap();
        // 10 minutes of the wall clock and 15 of grace, not another day.
        let life_s = (expires.unix_millis() - Timestamp::now().unix_millis()) / 1000;
        assert!(
            (1400..=1500).contains(&life_s),
            "late: {late_start}, {life_s}"
        );
        // Eleven minutes on, by A's clock: over, whatever B reported.
        let mut v = w.a.store().task(&t.local_id).unwrap().unwrap();
        v.created_at = batonly_client::clock::rfc3339(now_ms() - sent_ago_ms(61));
        v.touch();
        w.a.store().put_task(&v).unwrap();
        ask_expiring(&w, "b-task-1", &second);
        let r = w.a.service_credentials().await.unwrap();
        assert_eq!((r.renewed, w.minted()), (0, 2), "late: {late_start}, {r:?}");
        let request = format!("requester/credreq/{}/b-task-1", w.b_id);
        assert!(w.a.store().meta(&request).unwrap().is_none(), "refused");
    }
}

/// B has calls in flight on its key when the key's limit is lowered for
/// an `expiring` renewal, has more in flight on the key that follows, and
/// then reports that one `missing` for a task it says never started. Once
/// a key of the task had its limit lowered, no `missing` is taken at B's
/// word: there is no third key, and what the two can book stays below
/// twice the cap.
#[tokio::test]
async fn a_missing_key_is_not_taken_at_bs_word_after_a_lowering() {
    let mut w = World::new().await;
    settle_within(&mut w.a, 300, 200, 60_000);
    let (t, first) = queued_task(&mut w, "10").await;
    // Calls worth the whole limit, not booked until the end.
    spend_unbooked(&w, &first.name, 10.0);
    ask_expiring(&w, "b-task-1", &first);
    assert!(service_until_minted(&mut w, 2, 20_000).await);
    assert!(row(&w, &first.credential_id).lowered_ms.is_some());
    let second = newest_key(&w, &t.local_id);
    assert!((limit_of(&w, &second.name) - 9.0).abs() < 1e-9);
    spend_unbooked(&w, &second.name, 9.0);
    // Still "queued", every figure at $0.
    let request = ask_for_a_key(&w, "b-task-1", Some(&second.credential_id));
    assert!(
        service_until(&mut w, 20_000, |w| w
            .a
            .store()
            .meta(&request)
            .unwrap()
            .is_none())
        .await
    );
    assert_eq!(w.minted(), 2, "no third key");
    assert!(newest_key(&w, &t.local_id).unused_missing_ms.is_none());
    assert_eq!(cancels_queued(&w), 1, "ended with its reason instead");
    // Everything in flight ends and is booked.
    w.mock.state.book();
    let total: f64 = w.mock.state.all().iter().map(|k| k.usage).sum();
    assert!(total <= 19.0 + 1e-9, "{total}");
}

/// A lowers its ceiling while an `expiring` renewal waits after its
/// lowering, and again once both keys are live. The renewal is sized from
/// the lowered cap, and the pair is then lowered together: the replaced
/// key first, to what it spent, and the key that replaced it to the rest,
/// so the two add up to the new ceiling, neither to more nor to less.
#[tokio::test]
async fn a_ceiling_lowered_during_a_renewal_keeps_the_pair_within_it() {
    let mut w = World::new().await;
    settle_within(&mut w.a, 1_500, 200, 60_000);
    let (t, first) = working_task(&mut w, "10").await;
    spend(&w, &first.name, 2.0);
    ask_expiring(&w, "b-task-1", &first);
    let cid = first.credential_id.clone();
    assert!(service_until(&mut w, 20_000, |w| row(w, &cid).lowered_ms.is_some()).await);
    // Lowered to its $2 and a tenth of the $8 left; the new key waits.
    assert!((limit_of(&w, &first.name) - 2.8).abs() < 1e-9);
    // $5 now: the old key's $2.80 fits, the cap goes down.
    let r = w.a.set_key_ceiling(&spend_ceiling("5")).unwrap();
    assert_eq!(
        (r.tasks.len(), r.keys, r.keys_lowered, r.tasks_stopping),
        (1, 0, 0, 0)
    );
    assert!(service_until_minted(&mut w, 2, 20_000).await);
    let second = newest_key(&w, &t.local_id);
    // $5 less the $2 spent and the $0.80 the old key keeps.
    assert!((limit_of(&w, &second.name) - 2.2).abs() < 1e-9);
    assert!((live_limits(&w, &t.local_id) - 5.0).abs() < 1e-9);
    // Both live, the new one has spent $1: $4 now.
    spend(&w, &second.name, 1.0);
    noted_spend(&w, &second.credential_id, "1");
    let updates = *w.mock.state.limit_updates.lock().unwrap();
    let preview = w.a.preview_key_ceiling(&spend_ceiling("4")).unwrap();
    let r = w.a.set_key_ceiling(&spend_ceiling("4")).unwrap();
    assert_eq!(r, preview);
    assert_eq!(
        (r.tasks.len(), r.keys, r.keys_lowered, r.tasks_stopping),
        (1, 0, 2, 0)
    );
    w.a.service_credentials().await.unwrap();
    assert_eq!(*w.mock.state.limit_updates.lock().unwrap(), updates + 2);
    // The replaced key is held to the $2 it spent; the new one gets the
    // other $2.
    assert!((limit_of(&w, &first.name) - 2.0).abs() < 1e-9);
    assert!((limit_of(&w, &second.name) - 2.0).abs() < 1e-9);
    assert!((live_limits(&w, &t.local_id) - 4.0).abs() < 1e-9);
    for id in [&first.credential_id, &second.credential_id] {
        let e = row(&w, id);
        assert_eq!(
            (e.state.as_str(), e.ceiling_limit_usd.clone()),
            ("live", None)
        );
        assert!(e.lowered_ms.is_some());
        assert!(!at_provider(&w, &e.name).disabled);
    }
}

/// A's side stops and starts again while an `expiring` renewal waits
/// after the lowering: the wait is carried on (the old key is not lowered
/// again, and the new one is not minted early). A new key found
/// half-sent after another stop never reached B: B's request is answered
/// again, and the keys B has still add up to the cap.
#[tokio::test]
async fn a_restart_in_the_middle_of_a_renewal_carries_it_on() {
    let mut w = World::new().await;
    settle_within(&mut w.a, 1_500, 200, 60_000);
    let (t, first) = working_task(&mut w, "10").await;
    spend(&w, &first.name, 2.0);
    ask_expiring(&w, "b-task-1", &first);
    let cid = first.credential_id.clone();
    assert!(service_until(&mut w, 20_000, |w| row(w, &cid).lowered_ms.is_some()).await);
    let lowered = row(&w, &cid).lowered_ms.unwrap();
    assert_eq!(w.minted(), 1);
    let mut w = w.reopen();
    settle_within(&mut w.a, 1_500, 200, 60_000);
    assert!(service_until_minted(&mut w, 2, 20_000).await);
    let second = newest_key(&w, &t.local_id);
    assert!(second.created_ms - lowered >= 1_500, "the wait was kept");
    assert_eq!(row(&w, &cid).lowered_ms, Some(lowered));
    assert_eq!(*w.mock.state.limit_updates.lock().unwrap(), 1);
    assert!((limit_of(&w, &first.name) - 2.8).abs() < 1e-9);
    assert!((limit_of(&w, &second.name) - 7.2).abs() < 1e-9);
    // As a stop between the mint and queueing its `credential.provide`
    // leaves it: the new key pending, the old one not yet replaced.
    let mut half_sent = second.clone();
    half_sent.pending = true;
    half_sent.provide_env = None;
    let mut old = row(&w, &cid);
    old.superseded_ms = None;
    for e in [&half_sent, &old] {
        w.a.store()
            .set_meta(
                &format!("requester/ledger/{}", e.credential_id),
                &serde_json::to_string(e).unwrap(),
            )
            .unwrap();
    }
    let mut w = w.reopen();
    settle_within(&mut w.a, 1_500, 200, 60_000);
    ask_expiring(&w, "b-task-1", &old);
    assert!(service_until_minted(&mut w, 3, 20_000).await);
    assert!(row(&w, &second.credential_id).unsent, "it never reached B");
    let third = newest_key(&w, &t.local_id);
    assert!((limit_of(&w, &first.name) - 2.8).abs() < 1e-9);
    assert!((limit_of(&w, &third.name) - 7.2).abs() < 1e-9);
    assert_eq!(*w.mock.state.limit_updates.lock().unwrap(), 1);
}

/// Two live keys under a lowered ceiling: the newer one fits as it is by
/// the plan made when the ceiling is set, which counts the older key at
/// the limit it is to be lowered to. The older key books more before
/// that lowering lands, so it keeps more than planned. The newer key is
/// sized again once the older one's lowering is confirmed: the pair stays
/// within the ceiling.
#[tokio::test]
async fn a_newer_key_is_sized_again_once_the_older_keys_lowering_is_confirmed() {
    let mut w = World::new().await;
    let (t, first) = working_task(&mut w, "10").await;
    spend(&w, &first.name, 2.0);
    ask_expiring(&w, "b-task-1", &first);
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!((r.renewed, w.minted()), (1, 2), "{r:?}");
    let second = newest_key(&w, &t.local_id);
    assert!((limit_of(&w, &first.name) - 2.8).abs() < 1e-9);
    assert!((limit_of(&w, &second.name) - 7.2).abs() < 1e-9);
    let updates = *w.mock.state.limit_updates.lock().unwrap();
    // $9.50: by the plan the older key goes down to $2.30, and with that
    // the newer one's $7.20 fits.
    let preview = w.a.preview_key_ceiling(&spend_ceiling("9.5")).unwrap();
    let r = w.a.set_key_ceiling(&spend_ceiling("9.5")).unwrap();
    assert_eq!(r, preview);
    assert_eq!(
        (r.tasks.len(), r.keys, r.keys_lowered, r.tasks_stopping),
        (1, 0, 1, 0)
    );
    assert_eq!(
        row(&w, &first.credential_id).ceiling_limit_usd.as_deref(),
        Some("2.3")
    );
    // Marked to be looked at again, with the limit it has.
    assert_eq!(
        row(&w, &second.credential_id).ceiling_limit_usd.as_deref(),
        Some("7.2")
    );
    // Asked again before housekeeping ran: nothing new.
    let again = w.a.set_key_ceiling(&spend_ceiling("9.5")).unwrap();
    assert_eq!((again.keys, again.keys_lowered), (0, 0));
    // Calls on the older key are booked meanwhile: $2.60 by now.
    spend(&w, &first.name, 2.6);
    w.a.service_credentials().await.unwrap();
    // It is held to what it spent, and the newer one gives up the rest.
    assert!((limit_of(&w, &first.name) - 2.6).abs() < 1e-9);
    assert!((limit_of(&w, &second.name) - 6.9).abs() < 1e-9);
    assert!(live_limits(&w, &t.local_id) <= 9.5 + 1e-9);
    assert_eq!(*w.mock.state.limit_updates.lock().unwrap(), updates + 2);
    for id in [&first.credential_id, &second.credential_id] {
        let e = row(&w, id);
        assert_eq!(
            (e.state.as_str(), e.ceiling_limit_usd.clone()),
            ("live", None)
        );
        assert!(!at_provider(&w, &e.name).disabled);
    }
}

/// B takes the one `missing` renewal at its word on A's resubmission,
/// rejects that attempt, and tries again on A's next resubmission of the
/// same task. The rejected attempt is not on the way back from the new
/// one, but it belongs to the chain: one such renewal per chain, the
/// attempts B rejected included.
#[tokio::test]
async fn a_rejected_attempts_renewal_at_bs_word_counts_for_the_chain() {
    let mut w = World::new().await;
    w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "50"}));
    let old = ended_after_spending(&mut w, "10", 0.25).await;
    // A resubmits; B has the attempt queued and reports its key lost.
    let r1 =
        w.a.resubmit_task_minting(&old.local_id, Vec::new())
            .await
            .unwrap();
    let first = newest_key(&w, &r1.task.local_id);
    let mut one = w.a.store().task(&r1.task.local_id).unwrap().unwrap();
    one.task_id = Some("b-task-2".into());
    one.state = Some(batonly_client::model::TaskState::Submitted);
    one.touch();
    w.a.store().put_task(&one).unwrap();
    let minted = w.minted();
    ask_for_a_key(&w, "b-task-2", Some(&first.credential_id));
    assert!(service_until(&mut w, 20_000, |w| w.minted() > minted).await);
    assert!(
        newest_key(&w, &one.local_id).unused_missing_ms.is_some(),
        "taken at B's word"
    );
    // B rejects that attempt: the task may be resubmitted again.
    let mut one = w.a.store().task(&one.local_id).unwrap().unwrap();
    one.state = Some(batonly_client::model::TaskState::Rejected);
    one.touch();
    w.a.store().put_task(&one).unwrap();
    let mut o = w.a.store().task(&old.local_id).unwrap().unwrap();
    o.resubmitted = false;
    o.touch();
    w.a.store().put_task(&o).unwrap();
    let local = one.local_id.clone();
    assert!(
        service_until(&mut w, 20_000, |w| w
            .a
            .ledger()
            .unwrap()
            .iter()
            .filter(|e| e.local_id == local)
            .all(|e| e.state == "deleted"))
        .await
    );
    let r2 =
        w.a.resubmit_task_minting(&old.local_id, Vec::new())
            .await
            .unwrap();
    assert_ne!(r2.task.local_id, one.local_id);
    let first = newest_key(&w, &r2.task.local_id);
    let mut two = w.a.store().task(&r2.task.local_id).unwrap().unwrap();
    two.task_id = Some("b-task-3".into());
    two.state = Some(batonly_client::model::TaskState::Submitted);
    two.touch();
    w.a.store().put_task(&two).unwrap();
    // Lost again, "never started": not a second time in this chain.
    let minted = w.minted();
    let request = ask_for_a_key(&w, "b-task-3", Some(&first.credential_id));
    assert!(
        service_until(&mut w, 20_000, |w| w
            .a
            .store()
            .meta(&request)
            .unwrap()
            .is_none())
        .await
    );
    assert_eq!(w.minted(), minted, "no key at B's word");
    assert!(
        w.a.ledger()
            .unwrap()
            .iter()
            .filter(|e| e.local_id == two.local_id)
            .all(|e| e.unused_missing_ms.is_none())
    );
    assert_eq!(
        cancels_queued(&w),
        1,
        "the attempt is ended with its reason"
    );
}

/// B reports a key lost for a task it says never started, with calls in
/// flight on it, and is given another at its word. It then has calls in
/// flight on that one too when it asks for an `expiring` renewal. The
/// lost key counts at its full limit for everything sized after it: there
/// is no third key, the key in use is left as it is, and what can be
/// booked stays within twice the cap.
#[tokio::test]
async fn a_key_lost_at_bs_word_counts_in_full_for_a_later_expiring_renewal() {
    let mut w = World::new().await;
    settle_within(&mut w.a, 300, 200, 60_000);
    let (t, first) = queued_task(&mut w, "10").await;
    spend_unbooked(&w, &first.name, 10.0);
    ask_for_a_key(&w, "b-task-1", Some(&first.credential_id));
    assert!(service_until_minted(&mut w, 2, 20_000).await);
    let second = newest_key(&w, &t.local_id);
    assert!(second.unused_missing_ms.is_some());
    assert!((limit_of(&w, &second.name) - 10.0).abs() < 1e-9);
    // In flight on the second key as well, nothing booked.
    spend_unbooked(&w, &second.name, 10.0);
    ask_expiring(&w, "b-task-1", &second);
    let request = format!("requester/credreq/{}/b-task-1", w.b_id);
    assert!(
        service_until(&mut w, 20_000, |w| w
            .a
            .store()
            .meta(&request)
            .unwrap()
            .is_none())
        .await
    );
    assert_eq!(w.minted(), 2, "no third key");
    // The key in use is neither lowered nor switched off, and the task is
    // not canceled: it goes on with what it has.
    let at = at_provider(&w, &second.name);
    assert!((at.limit - 10.0).abs() < 1e-9 && !at.disabled, "{at:?}");
    assert_eq!(*w.mock.state.limit_updates.lock().unwrap(), 0);
    assert!(row(&w, &second.credential_id).lowered_ms.is_none());
    assert_eq!(cancels_queued(&w), 0);
    w.mock.state.book();
    let total: f64 = w.mock.state.all().iter().map(|k| k.usage).sum();
    assert!(total <= 20.0 + 1e-9, "{total}");
}

/// OpenRouter shows a lowered limit a fraction of a micro-dollar above
/// the one sent (how the number is written). That counts as lowered, and
/// the key is then counted at what it shows, not at what was asked.
#[tokio::test]
async fn a_lowered_key_counts_at_the_limit_it_shows() {
    let mut w = World::new().await;
    w.issue(1, &json!([2]), 2, &json!({"spend_usd": "5000"}));
    w.a.set_key_ceiling(&ceiling("100")).unwrap();
    assert_eq!(w.send(Some(2), Some("50")).await, Ok(2));
    let key = newest_key(&w, &w.a.store().tasks().unwrap()[0].local_id);
    let p = at_provider(&w, &key.name);
    *w.mock.state.read_answer.lock().unwrap() = Some((
        200,
        json!({"data": {"hash": p.hash, "name": p.name, "disabled": false, "limit": 5.000_000_5, "usage": 0}}),
    ));
    let r = w.a.set_key_ceiling(&ceiling("5")).unwrap();
    assert_eq!((r.keys, r.keys_lowered), (0, 1));
    w.a.service_credentials().await.unwrap();
    let e = row(&w, &key.credential_id);
    assert_eq!(
        (
            e.state.as_str(),
            e.limit_usd.as_deref(),
            e.ceiling_limit_usd
        ),
        ("live", Some("5.0000005"), None)
    );
}

/// One running task's key, $50 cap, left $5 by a lowered ceiling, not yet
/// lowered at the provider.
async fn a_key_to_lower(w: &mut World) -> batonly_client::requester::LedgerEntry {
    w.issue(1, &json!([2]), 2, &json!({"spend_usd": "5000"}));
    w.a.set_key_ceiling(&ceiling("100")).unwrap();
    assert_eq!(w.send(Some(2), Some("50")).await, Ok(2));
    let key = newest_key(w, &w.a.store().tasks().unwrap()[0].local_id);
    let r = w.a.set_key_ceiling(&ceiling("5")).unwrap();
    assert_eq!((r.keys, r.keys_lowered), (0, 1));
    key
}

/// The key's row is still to be lowered: live, not switched off.
fn still_to_lower(w: &World, credential_id: &str) {
    let e = row(w, credential_id);
    assert_eq!(
        (
            e.state.as_str(),
            e.over_ceiling,
            e.ceiling_limit_usd.as_deref()
        ),
        ("live", false, Some("5.00")),
        "{e:?}"
    );
    assert!(e.lower_failed_ms.is_some(), "{e:?}");
    assert!(!at_provider(w, &e.name).disabled);
}

/// OpenRouter answers a ceiling's lowering with a failure that may pass:
/// a 503 on the key's read, a 429 on the update. That says nothing about
/// the key: it is not switched off for it (its task goes on), and it is
/// lowered on the next pass that gets through.
#[tokio::test]
async fn a_passing_failure_leaves_a_ceilings_lowering_for_the_next_pass() {
    for on_update in [false, true] {
        let mut w = World::new().await;
        let key = a_key_to_lower(&mut w).await;
        let answer = if on_update {
            &w.mock.state.update_answer
        } else {
            &w.mock.state.read_answer
        };
        let status = if on_update { 429 } else { 503 };
        *answer.lock().unwrap() = Some((
            status,
            json!({"error": {"code": status, "message": "try again"}}),
        ));
        for _ in 0..2 {
            w.a.service_credentials().await.unwrap();
            still_to_lower(&w, &key.credential_id);
        }
        assert!((limit_of(&w, &key.name) - 50.0).abs() < 1e-9);
        *answer.lock().unwrap() = None;
        w.a.service_credentials().await.unwrap();
        let e = row(&w, &key.credential_id);
        assert_eq!(
            (
                e.state.as_str(),
                e.over_ceiling,
                e.ceiling_limit_usd.clone(),
                e.lower_failed_ms
            ),
            ("live", false, None, None),
            "on the update: {on_update}"
        );
        assert_eq!(e.limit_usd.as_deref(), Some("5.00"));
        assert!((limit_of(&w, &key.name) - 5.0).abs() < 1e-9);
        assert!(!at_provider(&w, &key.name).disabled);
    }
}

/// A failure that may pass, but keeps coming (a 5xx on every read) for
/// the settle time: the key is switched off then, not left above the
/// ceiling for good. Not before.
#[tokio::test]
async fn a_lowering_that_keeps_failing_switches_the_key_off_after_the_settle_time() {
    let mut w = World::new().await;
    w.a.set_usage_settle(std::time::Duration::from_millis(500));
    let key = a_key_to_lower(&mut w).await;
    *w.mock.state.read_answer.lock().unwrap() = Some((
        502,
        json!({"error": {"code": 502, "message": "Bad Gateway"}}),
    ));
    w.a.service_credentials().await.unwrap();
    still_to_lower(&w, &key.credential_id);
    let first = row(&w, &key.credential_id).lower_failed_ms.unwrap();
    let id = key.credential_id.clone();
    assert!(service_until(&mut w, 20_000, |w| row(w, &id).over_ceiling).await);
    let e = row(&w, &id);
    assert_eq!(
        (e.state.as_str(), e.ceiling_limit_usd.clone()),
        ("released", None)
    );
    assert!(now_ms() - first >= 500, "not before the settle time");
    // Reachable again: switched off at the provider.
    *w.mock.state.read_answer.lock().unwrap() = None;
    let name = key.name.clone();
    assert!(
        service_until(&mut w, 20_000, |w| {
            let k = at_provider(w, &name);
            k.disabled || k.deleted
        })
        .await
    );
}

/// The ceiling is lowered while an `expiring` renewal waits for its
/// figure, before the renewal lowered the old key itself. The ceiling's
/// lowering (the old key to the whole new cap) is not the renewal's own:
/// the old key is lowered again, to its figure and a slice, and the new
/// key gets the rest. The request is not dropped with the cap unspent.
#[tokio::test]
async fn a_ceiling_lowered_while_an_expiring_renewal_waits_still_renews() {
    let mut w = World::new().await;
    settle_within(&mut w.a, 300, 200, 60_000);
    let (t, first) = working_task(&mut w, "10").await;
    spend(&w, &first.name, 2.0);
    ask_expiring(&w, "b-task-1", &first);
    // The figure has not stood yet: the request waits, the old key is
    // not lowered.
    let r = w.a.service_credentials().await.unwrap();
    assert_eq!((r.renewed, r.settling, w.minted()), (0, 1, 1), "{r:?}");
    assert!(row(&w, &first.credential_id).lowered_ms.is_none());
    // $5 now: the old key is lowered to the whole new cap.
    let r = w.a.set_key_ceiling(&spend_ceiling("5")).unwrap();
    assert_eq!((r.keys, r.keys_lowered), (0, 1));
    assert!(service_until_minted(&mut w, 2, 20_000).await);
    let second = newest_key(&w, &t.local_id);
    // $3 left: the old key keeps its $2 and a tenth of that ($2.30), the
    // new key gets the rest.
    assert!((limit_of(&w, &first.name) - 2.3).abs() < 1e-9);
    assert!((limit_of(&w, &second.name) - 2.7).abs() < 1e-9);
    assert!((live_limits(&w, &t.local_id) - 5.0).abs() < 1e-9);
    let request = format!("requester/credreq/{}/b-task-1", w.b_id);
    assert!(w.a.store().meta(&request).unwrap().is_none(), "answered");
}

/// The ceiling is lowered after an `expiring` renewal lowered the old key
/// itself, while its new key waits. The ceiling's lowering of the old key
/// is not the renewal's own: the old key is lowered again, to its figure
/// and a slice of what the lowered cap leaves, and the new key gets the
/// rest. The pair adds up to the lowered cap.
#[tokio::test]
async fn a_ceiling_lowered_after_an_expiring_renewals_own_lowering_lowers_again() {
    let mut w = World::new().await;
    settle_within(&mut w.a, 1_500, 200, 60_000);
    let (t, first) = working_task(&mut w, "10").await;
    spend(&w, &first.name, 2.0);
    ask_expiring(&w, "b-task-1", &first);
    let cid = first.credential_id.clone();
    assert!(service_until(&mut w, 20_000, |w| row(w, &cid).lowered_ms.is_some()).await);
    let own = row(&w, &cid).lowered_ms.unwrap();
    // Its own lowering: its $2 and a tenth of the $8 left.
    assert!((limit_of(&w, &first.name) - 2.8).abs() < 1e-9);
    assert_eq!(w.minted(), 1);
    // $2.50 now: the old key's $2.80 is above it.
    let r = w.a.set_key_ceiling(&spend_ceiling("2.5")).unwrap();
    assert_eq!((r.keys, r.keys_lowered), (0, 1));
    assert!(service_until_minted(&mut w, 2, 20_000).await);
    let second = newest_key(&w, &t.local_id);
    // $0.50 left: the old key keeps its $2 and a tenth of that ($2.05),
    // the new key gets the rest.
    assert!((limit_of(&w, &first.name) - 2.05).abs() < 1e-9);
    assert!((limit_of(&w, &second.name) - 0.45).abs() < 1e-9);
    assert!((live_limits(&w, &t.local_id) - 2.5).abs() < 1e-9);
    // Lowered three times: its own, the ceiling's, and again for it; the
    // new key waited from the last.
    assert_eq!(*w.mock.state.limit_updates.lock().unwrap(), 3);
    let last = row(&w, &cid).lowered_ms.unwrap();
    assert!(last > own);
    assert!(second.created_ms - last >= 1_500, "waited from the last");
}

/// A ceiling's lowering fails in turns: a 503 on the read, then no answer
/// at all, then a 429 on the update. The settle time counts from the
/// first answered failure, whatever comes between (no answer neither
/// starts nor resets it); once it has passed, the key is switched off.
#[tokio::test]
async fn a_lowering_failing_in_turns_is_bounded_from_the_first_failure() {
    let mut w = World::new().await;
    let settle = 3_000;
    w.a.set_usage_settle(std::time::Duration::from_millis(settle));
    w.a.set_key_limits(
        std::time::Duration::from_secs(5),
        std::time::Duration::from_secs(2),
        std::time::Duration::ZERO,
    );
    let key = a_key_to_lower(&mut w).await;
    let id = key.credential_id.clone();
    let reachable = |w: &mut World| {
        w.a.set_credential_provider(Arc::new(
            OpenRouterProvider::new(&w.mock.base_url, Secret::new(MGMT_KEY)).unwrap(),
        ));
    };
    // A 503 on the read: the clock starts.
    *w.mock.state.read_answer.lock().unwrap() = Some((
        503,
        json!({"error": {"code": 503, "message": "Service Unavailable"}}),
    ));
    w.a.service_credentials().await.unwrap();
    still_to_lower(&w, &id);
    let first = row(&w, &id).lower_failed_ms.unwrap();
    *w.mock.state.read_answer.lock().unwrap() = None;
    // No answer at all (nothing listens there): nothing is decided, and
    // the clock is kept.
    w.a.set_credential_provider(Arc::new(
        OpenRouterProvider::new("http://127.0.0.1:9", Secret::new(MGMT_KEY)).unwrap(),
    ));
    w.a.service_credentials().await.unwrap();
    assert_eq!(row(&w, &id).lower_failed_ms, Some(first));
    assert!(!row(&w, &id).over_ceiling);
    // A 429 on the update: still counted from the first.
    reachable(&mut w);
    *w.mock.state.update_answer.lock().unwrap() = Some((
        429,
        json!({"error": {"code": 429, "message": "Too Many Requests"}}),
    ));
    w.a.service_credentials().await.unwrap();
    let e = row(&w, &id);
    assert_eq!(e.lower_failed_ms, Some(first));
    // Not switched off within the settle time (checked only if this pass
    // ended inside it, however slow the runner).
    if now_ms() - first < settle {
        still_to_lower(&w, &id);
    }
    assert!(service_until(&mut w, 20_000, |w| row(w, &id).over_ceiling).await);
    assert!(now_ms() - first >= settle, "not before the settle time");
    assert_eq!(row(&w, &id).state, "released");
    assert!(
        (limit_of(&w, &key.name) - 50.0).abs() < 1e-9,
        "never lowered"
    );
}

/// #444: what a Mode 1 send with no skill names, or the error it is
/// refused with, under an agent with `plain_chat` and `skills`.
async fn plain_chat_send(
    plain_chat: Option<&str>,
    default: &str,
    skills: &Value,
) -> Result<Option<String>, batonly_client::requester::RequesterError> {
    let mut w = World::new().await;
    let mut a = json!({
        "agent_id": "research", "skills": skills,
        "default_skill_policy": default, "modes": [1], "default_mode": 1,
    });
    if let Some(p) = plain_chat {
        a["plain_chat"] = p.into();
    }
    w.issue_agents(1, &json!([a]), &json!({}));
    let req = SendTask {
        text: "What is up?".into(),
        agent_id: Some("research".into()),
        mode: Some(1),
        ..SendTask::default()
    };
    let b = w.b_id.clone();
    w.a.send_task_minting(&b, &req).await.map(|v| v.skill_id)
}

#[tokio::test]
async fn plain_chat_sends_no_skill_when_allowed_and_picks_one_when_never() {
    let one_auto = json!({"summarise": "auto"});
    // Allowed (`auto` or `ask`, or absent with a default that allows it):
    // sent as plain chat, the `auto` skill not picked.
    for (plain, default) in [
        (Some("auto"), "never"),
        (Some("ask"), "never"),
        (None, "ask"),
    ] {
        assert_eq!(
            plain_chat_send(plain, default, &one_auto).await.unwrap(),
            None,
            "{plain:?} {default}"
        );
    }
    // `never` (or absent with a `never` default): the only `auto` skill.
    for (plain, default) in [(Some("never"), "ask"), (None, "never")] {
        assert_eq!(
            plain_chat_send(plain, default, &one_auto).await.unwrap(),
            Some("summarise".into()),
            "{plain:?} {default}"
        );
    }
}

#[tokio::test]
async fn plain_chat_never_with_no_skill_that_fits_is_refused_locally() {
    for skills in [
        json!({}),
        json!({"a": "auto", "b": "auto"}),
        json!({"a": "never"}),
    ] {
        match plain_chat_send(Some("never"), "ask", &skills).await {
            Err(batonly_client::requester::RequesterError::Coded { code, params, .. }) => {
                assert_eq!(code, "plain_chat_not_allowed");
                assert_eq!(params["field"], "skill_id");
            }
            other => panic!("{skills}: {other:?}"),
        }
    }
}

/// B's signed Agent Card for `research` as it stands for the World's grant
/// (revision 1), listing each of `loaded` as loaded for chat (#427).
fn card_loading(w: &World, loaded: &[&str]) -> Value {
    let mut card: Value = serde_json::from_str(
        &std::fs::read_to_string(format!(
            "{}/../../docs/protocol/examples/agent-card.valid.json",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap(),
    )
    .unwrap();
    let b = w.b_id.as_str();
    card["supportedInterfaces"][0]["url"] = format!("batonly:{b}/agents/research").into();
    let ext = &mut card["capabilities"]["extensions"][0]["params"];
    ext["provider"] = b.into();
    ext["grant_revision"] = 1.into();
    ext["skills"] = Value::Object(
        loaded
            .iter()
            .map(|id| ((*id).to_owned(), json!({"runs_in": ["chat"]})))
            .collect(),
    );
    card.as_object_mut().unwrap().remove("signatures");
    let sig = jws::sign(&card, w.b.signing_key(), DocumentType::AgentCard).unwrap();
    card["signatures"] = json!([sig]);
    card
}

/// #444, #427: a real card that loads a chat skill the grant makes `ask`
/// makes the summary's `plain_chat` `ask` (stricter than the grant's own
/// `auto`), names the skill, and the requester's own policy agrees: the
/// wiring from card to summary to send is in place.
#[tokio::test]
async fn a_loaded_chat_skill_makes_plain_chat_stricter_in_the_summary_and_the_requester() {
    use batonly_core::grant::SkillPolicy;
    let mut w = World::new().await;
    let agent = json!({
        "agent_id": "research", "skills": {"tone": "ask", "other": "auto"},
        "plain_chat": "auto", "default_skill_policy": "never",
        "modes": [1], "default_mode": 1,
    });
    w.issue_agents(1, &json!([agent]), &json!({}));
    let b = w.b_id.clone();
    // No card yet: the plain-chat policy alone.
    let pol = w.a.plain_chat_for(&b, Some("research")).unwrap().unwrap();
    assert_eq!((pol.policy, pol.limited_by), (SkillPolicy::Auto, None));
    let card = card_loading(&w, &["tone"]);
    w.deliver(
        "card.update",
        &json!({"cards": [card.clone()], "removed": []}),
    );
    let grant = w.a.grant(&b).unwrap().unwrap();
    let sum = batonly_client::cards::summarize(&card, &grant, &b, "Sam", Timestamp::now()).unwrap();
    assert_eq!(sum.plain_chat, SkillPolicy::Ask);
    assert_eq!(sum.plain_chat_limited_by.as_deref(), Some("tone"));
    let pol = w.a.plain_chat_for(&b, Some("research")).unwrap().unwrap();
    assert_eq!(pol.policy, SkillPolicy::Ask);
    assert_eq!(pol.limited_by.as_deref(), Some("tone"));
    // A skill that is not loaded for chat does not count.
    let card = card_loading(&w, &[]);
    let sum = batonly_client::cards::summarize(&card, &grant, &b, "Sam", Timestamp::now()).unwrap();
    assert_eq!(
        (sum.plain_chat, sum.plain_chat_limited_by),
        (SkillPolicy::Auto, None)
    );
    // The send A makes is plain chat: no skill picked.
    assert_eq!(
        w.send_plain(1, None).await.map_err(|e| e.to_string()),
        Ok(None)
    );
}

impl World {
    /// A send with no skill in `mode`.
    async fn send_plain(
        &mut self,
        mode: u8,
        spend: Option<&str>,
    ) -> Result<Option<String>, batonly_client::requester::RequesterError> {
        let req = SendTask {
            text: "What is up?".into(),
            agent_id: Some("research".into()),
            mode: Some(mode),
            caps: Caps {
                spend_usd: spend.map(|s| s.parse().unwrap()),
                ..Caps::default()
            },
            ..SendTask::default()
        };
        let b = self.b_id.clone();
        self.a.send_task_minting(&b, &req).await.map(|v| v.skill_id)
    }
}

/// A loaded skill that is `never` is on no card (the grant leaves it out),
/// but an older card can list it: A does not refuse locally and picks no
/// skill. The task goes with no skill and B refuses it with `skill_denied`.
#[tokio::test]
async fn a_loaded_never_skill_is_left_for_b_to_refuse() {
    let mut w = World::new().await;
    let a = json!({
        "agent_id": "research", "skills": {"tone": "never", "other": "auto"},
        "plain_chat": "auto", "default_skill_policy": "never",
        "modes": [1], "default_mode": 1,
    });
    w.issue_agents(1, &json!([a]), &json!({}));
    let card = card_loading(&w, &["tone"]);
    w.deliver("card.update", &json!({"cards": [card], "removed": []}));
    let b = w.b_id.clone();
    let p = w.a.plain_chat_for(&b, Some("research")).unwrap().unwrap();
    assert_eq!(p.policy, batonly_core::grant::SkillPolicy::Never);
    assert_eq!(p.limited_by.as_deref(), Some("tone"));
    // Not `never` by the plain-chat policy itself: no auto-pick either.
    assert_eq!(w.a.default_skill_for(&b, Some("research")).unwrap(), None);
    assert_eq!(
        w.send_plain(1, None).await.map_err(|e| e.to_string()),
        Ok(None)
    );
}

/// #444: a Mode 2 send refused by the plain-chat rule is refused before a
/// key is minted: no create at the provider, no ledger row.
#[tokio::test]
async fn a_mode_2_send_refused_for_plain_chat_mints_no_key() {
    let mut w = World::new().await;
    let a = json!({
        "agent_id": "research", "skills": {"a": "auto", "b": "auto"},
        "plain_chat": "never", "default_skill_policy": "ask",
        "modes": [2], "default_mode": 2,
    });
    w.issue_agents(1, &json!([a]), &json!({"spend_usd": "2.00"}));
    let rows = w.a.ledger().unwrap().len();
    match w.send_plain(2, Some("0.50")).await {
        Err(batonly_client::requester::RequesterError::Coded { code, .. }) => {
            assert_eq!(code, "plain_chat_not_allowed");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(w.minted(), 0, "no key minted");
    assert_eq!(w.a.ledger().unwrap().len(), rows, "no ledger row");
    // With one skill to pick the same send goes, and mints.
    let a = json!({
        "agent_id": "research", "skills": {"a": "auto"},
        "plain_chat": "never", "default_skill_policy": "ask",
        "modes": [2], "default_mode": 2,
    });
    w.issue_agents(2, &json!([a]), &json!({"spend_usd": "2.00"}));
    assert_eq!(
        w.send_plain(2, Some("0.50"))
            .await
            .map_err(|e| e.to_string()),
        Ok(Some("a".into()))
    );
    assert_eq!(w.minted(), 1);
}

/// Mode 3's own-device refusal comes before a send that picks no skill is
/// refused; once the pair is marked, the skill rule applies as in Mode 2,
/// still before any key.
#[tokio::test]
async fn mode_3_is_refused_before_the_skill_is() {
    let mut w = World::new().await;
    let a = json!({
        "agent_id": "research", "skills": {"a": "auto", "b": "auto", "c": "never"},
        "plain_chat": "never", "default_skill_policy": "ask",
        "modes": [3], "default_mode": 3,
    });
    w.issue_agents(1, &json!([a]), &json!({"spend_usd": "5000"}));
    // The own-device refusal (#559) comes first for an unmarked pair.
    let e = w.send_plain(3, Some("1")).await.unwrap_err().to_string();
    assert!(e.contains("only works between your own devices"), "{e}");
    w.own_devices(1, &[3]);
    match w.send_plain(3, Some("1")).await {
        Err(batonly_client::requester::RequesterError::Coded { code, .. }) => {
            assert_eq!(code, "plain_chat_not_allowed");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(w.minted(), 0);
}

/// M2-05: a Mode 2 task's view carries the provider's own figure for its
/// key, as A read it, beside B's record and never taken from it: absent
/// until final (the key deleted with a settled read), then present and
/// stable, and never there for a Mode 1 task (B's key paid). The passes
/// change nothing else in the view. A re-run is a new attempt, with its
/// own figure.
#[tokio::test]
async fn the_view_carries_the_providers_own_figure_beside_bs_record() {
    let mut w = World::new().await;
    settle_at_once(&mut w.a);
    w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "50"}));
    assert_eq!(w.send(Some(1), None).await, Ok(1));
    let mode1 = w.a.store().tasks().unwrap().remove(0).local_id;
    assert_eq!(w.send(Some(2), Some("10")).await, Ok(2));
    let mut t = w.a.store().tasks().unwrap().remove(0);
    assert_eq!(t.mode, 2);
    t.task_id = Some("b-task-1".into());
    t.state = Some(batonly_client::model::TaskState::Working);
    t.touch();
    w.a.store().put_task(&t).unwrap();
    // B says $0.50; the provider has booked $1.25 on the key.
    b_reports(&mut w, 1, false, "0.50");
    spend(&w, &newest_key(&w, &t.local_id).name, 1.25);
    let view = |w: &World, id: &str| w.a.store().task(id).unwrap().unwrap();
    // Running, its key live: no figure, also after a pass.
    w.a.service_credentials().await.unwrap();
    assert_eq!(view(&w, &t.local_id).provider_figure, None);
    // The task ends: its key is switched off, read and deleted.
    let mut t = view(&w, &t.local_id);
    t.state = Some(batonly_client::model::TaskState::Failed);
    t.reason = Some("interrupted".into());
    t.resubmittable = Some(true);
    t.touch();
    w.a.store().put_task(&t).unwrap();
    let before = view(&w, &t.local_id);
    let mut seen = None;
    for _ in 0..3 {
        w.a.service_credentials().await.unwrap();
        let now = view(&w, &t.local_id).provider_figure;
        // Absent until final, then never anything else.
        assert!(now.is_none() || now.as_deref() == Some("1.25"), "{now:?}");
        assert!(seen.is_none() || now == seen, "{seen:?} then {now:?}");
        seen = now;
    }
    assert_eq!(newest_key(&w, &t.local_id).state, "deleted");
    let t = view(&w, &t.local_id);
    assert_eq!(
        t.usage.as_ref().and_then(|u| u.cost_usd.as_deref()),
        Some("0.50")
    );
    assert_eq!(t.provider_figure.as_deref(), Some("1.25"));
    // The passes wrote the figure and nothing else (one write).
    assert_eq!(t.version, before.version + 1);
    let mut only = t.clone();
    only.provider_figure = None;
    only.version = before.version;
    // Derived from the version: not a change of its own.
    only.actions_version = before.actions_version;
    assert_eq!(only, before);
    let shown = serde_json::to_value(&t).unwrap();
    assert_eq!(shown["provider_figure"], json!("1.25"));
    // Stable: more passes leave it as it is.
    for _ in 0..2 {
        w.a.service_credentials().await.unwrap();
    }
    assert_eq!(view(&w, &t.local_id), t);
    // Mode 1: no key of A's, no figure.
    let m1 = view(&w, &mode1);
    assert_eq!(m1.mode, 1);
    assert_eq!(m1.provider_figure, None);
    assert!(
        serde_json::to_value(&m1)
            .unwrap()
            .get("provider_figure")
            .is_none()
    );

    // A's own re-run: a new attempt with no figure of its own until its
    // key is final; the first attempt keeps its own.
    let r =
        w.a.resubmit_task_minting(&t.local_id, Vec::new())
            .await
            .unwrap();
    let again = r.task.local_id.clone();
    assert_eq!(view(&w, &again).provider_figure, None);
    let mut n = view(&w, &again);
    n.task_id = Some("b-task-2".into());
    n.state = Some(batonly_client::model::TaskState::Working);
    n.touch();
    w.a.store().put_task(&n).unwrap();
    spend(&w, &newest_key(&w, &again).name, 0.5);
    let mut n = view(&w, &again);
    n.state = Some(batonly_client::model::TaskState::Completed);
    n.touch();
    w.a.store().put_task(&n).unwrap();
    for _ in 0..3 {
        w.a.service_credentials().await.unwrap();
    }
    assert_eq!(newest_key(&w, &again).state, "deleted");
    assert_eq!(view(&w, &again).provider_figure.as_deref(), Some("0.5"));
    assert_eq!(
        view(&w, &t.local_id).provider_figure.as_deref(),
        Some("1.25")
    );
}
